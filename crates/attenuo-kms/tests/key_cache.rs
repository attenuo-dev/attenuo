//! The per-tenant key cache: hits, refreshes, the three error classes, the bounds on the boot
//! and wall clocks, the size bound, handles, and recovery. Time is moved by hand; nothing
//! sleeps.

mod common;

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::mpsc;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use attenuo_kms::testing::{FakeWrapper, ManualClock};
use attenuo_kms::{
    CacheConfig, CacheConfigError, Clock, ErrorClass, KeyCache, KeyHandle, KeyPurpose, KeyWrapper,
    UnwrappedKey, WrapContext, WrapError, WrapErrorKind, Wrapped, KEY_LEN, RETRY_PAUSE,
};
use common::assert_no_key_in;
use ring::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroizing;

const CACHE: Duration = Duration::from_secs(300);
const BOUND: Duration = Duration::from_secs(900);
const SEC: Duration = Duration::from_secs(1);

fn random_key() -> [u8; KEY_LEN] {
    let mut b = [0u8; KEY_LEN];
    SystemRandom::new().fill(&mut b).unwrap();
    b
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

struct Fixture {
    clock: Arc<ManualClock>,
    kms: FakeWrapper,
    cache: KeyCache,
}

/// A key wrapped by the fake key service, with its context and bytes.
struct Key {
    ctx: WrapContext,
    wrapped: Wrapped,
    bytes: [u8; KEY_LEN],
}

impl Fixture {
    fn new() -> Self {
        Self::with(CacheConfig::default())
    }

    fn with(config: CacheConfig) -> Self {
        let clock = Arc::new(ManualClock::default());
        let cache = KeyCache::new(config, clock.clone());
        Self {
            clock,
            kms: FakeWrapper::default(),
            cache,
        }
    }

    fn key_for(&self, tenant: &str, id: &str, purpose: KeyPurpose) -> Key {
        let ctx = WrapContext::new(tenant, id, purpose).unwrap();
        let bytes = random_key();
        let wrapped = self.kms.wrap(&bytes, &ctx, soon()).unwrap();
        Key {
            ctx,
            wrapped,
            bytes,
        }
    }

    fn key(&self, tenant: &str, id: &str) -> Key {
        self.key_for(tenant, id, KeyPurpose::Dek)
    }

    fn get(&self, k: &Key) -> Result<KeyHandle, WrapError> {
        self.cache.unwrap(&self.kms, &k.wrapped, &k.ctx, soon())
    }

    /// The key comes back with its own bytes.
    fn ok(&self, k: &Key) -> KeyHandle {
        let got = self
            .get(k)
            .unwrap_or_else(|e| panic!("{}: {e}", k.ctx.key_id()));
        assert_eq!(got.expose(), &k.bytes);
        got
    }
}

#[test]
fn a_hit_makes_no_call() {
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    f.ok(&k);
    assert_eq!(f.kms.unwraps(), 1);
    for _ in 0..10 {
        f.ok(&k);
    }
    f.clock.advance(CACHE - SEC);
    f.ok(&k);
    assert_eq!(f.kms.unwraps(), 1, "hits within cache_seconds make no call");
    assert_eq!(f.cache.cached_keys("acme"), 1);
}

#[test]
fn a_refresh_makes_one_call() {
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    f.ok(&k);
    f.clock.advance(CACHE);
    f.ok(&k);
    assert_eq!(f.kms.unwraps(), 2, "one call at cache_seconds");
    // The time starts again from the refresh.
    f.clock.advance(CACHE - SEC);
    f.ok(&k);
    f.ok(&k);
    assert_eq!(f.kms.unwraps(), 2);
    f.clock.advance(SEC);
    f.ok(&k);
    assert_eq!(f.kms.unwraps(), 3);
}

#[test]
fn the_time_starts_when_the_good_call_starts() {
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    // The call itself takes 100 seconds.
    let clock = f.clock.clone();
    f.kms
        .on_unwrap(Some(Box::new(move || clock.advance(100 * SEC))));
    f.ok(&k);
    // 200 more seconds: cache_seconds from the start of the call, so a refresh, which
    // takes 100 seconds too.
    f.clock.advance(200 * SEC);
    f.ok(&k);
    assert_eq!(f.kms.unwraps(), 2);
    f.kms.on_unwrap(None);
    // The refresh's time also starts when its call started: 200 seconds on, due again.
    f.clock.advance(200 * SEC);
    f.ok(&k);
    assert_eq!(f.kms.unwraps(), 3);
}

#[test]
fn a_hit_must_match_the_purpose() {
    let f = Fixture::new();
    let d = f.key_for("acme", "k-1", KeyPurpose::Dek);
    let i = f.key_for("acme", "k-1", KeyPurpose::Index);
    for _ in 0..3 {
        f.ok(&d);
        f.ok(&i);
    }
    assert_eq!(f.kms.unwraps(), 2, "two keys, each cached");
    assert_eq!(f.cache.cached_keys("acme"), 2);
}

#[test]
fn another_wrapped_key_under_the_same_id_is_a_miss() {
    let f = Fixture::new();
    let first = f.key("acme", "dek-1");
    f.ok(&first);
    // The row is replaced: another key wrapped under the same tenant, id and purpose.
    let second = f.key("acme", "dek-1");
    f.ok(&second);
    assert_eq!(f.kms.unwraps(), 2);
    // During an outage a cached key is served only for the wrapped key it came from.
    f.clock.advance(CACHE);
    f.kms.fail_all(Some(WrapErrorKind::Unavailable));
    f.ok(&second);
    assert!(f.get(&first).is_err());
}

#[test]
fn a_key_class_error_drops_only_that_tenant() {
    for kind in [
        WrapErrorKind::KeyDenied,
        WrapErrorKind::KeyNotFound,
        WrapErrorKind::KeyDisabled,
        WrapErrorKind::UnwrapRefused,
    ] {
        let f = Fixture::new();
        let a1 = f.key("acme", "dek-1");
        let a2 = f.key("acme", "ix-1");
        let b1 = f.key("beta", "dek-1");
        let b2 = f.key("beta", "dek-2");
        for k in [&a1, &a2, &b1, &b2] {
            f.ok(k);
        }
        let h2 = f.get(&a2).unwrap();
        let held: Weak<UnwrappedKey> = Arc::downgrade(h2.key());
        let hb = f.get(&b1).unwrap();
        assert!(f.cache.is_current(&h2) && f.cache.is_current(&hb));

        // Only a1 is due for a refresh; it is refused.
        f.clock.advance(CACHE);
        f.kms.fail_tenant("acme", Some(kind));
        let e = f.get(&a1).unwrap_err();
        assert_eq!(e.kind(), kind);
        assert_eq!(e.class(), ErrorClass::Key);

        // Every acme key is gone at once, a2 too though it was not asked for, and a
        // handle given out earlier is no longer current.
        assert_eq!(f.cache.cached_keys("acme"), 0, "{kind}");
        assert!(!f.cache.is_current(&h2), "{kind}");
        drop(h2);
        assert!(held.upgrade().is_none(), "{kind}: the cache kept a copy");
        assert_eq!(f.cache.failing("acme"), Some(kind));
        let calls = f.kms.unwraps_for("acme");
        assert!(
            f.get(&a2).is_err(),
            "{kind}: a2 is not served from the cache"
        );
        assert_eq!(f.kms.unwraps_for("acme"), calls + 1);

        // beta keeps its keys and its handles.
        assert_eq!(f.cache.cached_keys("beta"), 2, "{kind}");
        assert!(f.cache.is_current(&hb), "{kind}");
        assert_eq!(f.cache.failing("beta"), None);
        let beta_calls = f.kms.unwraps_for("beta");
        f.clock.advance(SEC);
        f.ok(&b1);
        f.ok(&b2);
        assert_eq!(f.kms.unwraps_for("beta"), beta_calls + 2);
    }
}

#[test]
fn service_errors_keep_keys_until_the_bound() {
    for kind in [
        WrapErrorKind::Unavailable,
        WrapErrorKind::Timeout,
        WrapErrorKind::BadResponse,
    ] {
        let f = Fixture::new();
        let k = f.key("acme", "dek-1");
        let h = f.ok(&k);
        f.clock.advance(CACHE);
        f.kms.fail_all(Some(kind));
        f.ok(&k);
        assert!(f.cache.is_current(&h));
        assert_eq!(f.cache.failing("acme"), Some(kind));
        f.clock.advance(BOUND - CACHE - SEC);
        f.ok(&k);
        assert_eq!(f.cache.cached_keys("acme"), 1);
        f.clock.advance(SEC);
        assert!(!f.cache.is_current(&h), "{kind}: past the bound");
        let e = f.get(&k).unwrap_err();
        assert_eq!(e.kind(), kind);
        assert_eq!(
            f.cache.cached_keys("acme"),
            0,
            "{kind}: dropped at the bound"
        );
    }
}

#[test]
fn a_call_that_outlives_the_bound_does_not_serve_the_key() {
    // The key is past cache_seconds but within the bound when the call starts; the call
    // fails after the bound has passed.
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    f.ok(&k);
    f.clock.advance(BOUND - 10 * SEC);
    let clock = f.clock.clone();
    f.kms
        .on_unwrap(Some(Box::new(move || clock.advance(20 * SEC))));
    f.kms.fail_all(Some(WrapErrorKind::Timeout));
    assert!(f.get(&k).is_err());
    assert_eq!(f.cache.cached_keys("acme"), 0);
}

#[test]
fn a_use_drops_the_tenants_keys_past_the_bound() {
    let f = Fixture::new();
    let old = f.key("acme", "dek-old");
    let new = f.key("acme", "dek-new");
    f.ok(&old);
    f.clock.advance(BOUND - 100 * SEC);
    f.ok(&new);
    f.clock.advance(100 * SEC);
    // A hit on `new` makes no call and drops `old`, now at the bound.
    f.ok(&new);
    assert_eq!(f.kms.unwraps(), 2);
    assert_eq!(f.cache.cached_keys("acme"), 1);
}

#[test]
fn a_refused_shared_credential_keeps_every_tenants_keys() {
    let f = Fixture::new();
    let a = f.key("acme", "dek-1");
    let b = f.key("beta", "dek-1");
    f.ok(&a);
    f.ok(&b);
    f.clock.advance(CACHE);
    // One credential for both tenants, refused (an expired token).
    f.kms.fail_all(Some(WrapErrorKind::CredentialRefused));
    f.ok(&a);
    f.ok(&b);
    assert_eq!(f.cache.cached_keys("acme"), 1);
    assert_eq!(f.cache.cached_keys("beta"), 1);
    assert_eq!(
        f.cache.failing("acme"),
        Some(WrapErrorKind::CredentialRefused)
    );
    assert_eq!(
        f.cache.failing("beta"),
        Some(WrapErrorKind::CredentialRefused)
    );
    // Kept until the bound, like an outage, and then dropped.
    f.clock.advance(BOUND - CACHE - SEC);
    f.ok(&a);
    f.ok(&b);
    f.clock.advance(SEC);
    assert_eq!(f.get(&a).unwrap_err().class(), ErrorClass::Credential);
    assert_eq!(f.get(&b).unwrap_err().class(), ErrorClass::Credential);
    assert!(f.cache.is_empty());
}

#[test]
fn the_bound_holds_across_a_suspend() {
    // The host sleeps: the boot and wall clocks move, `Instant` does not.
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    f.ok(&k);
    f.clock.suspend(CACHE);
    f.ok(&k);
    assert_eq!(
        f.kms.unwraps(),
        2,
        "a suspend of cache_seconds makes the next use a call"
    );

    f.kms.fail_all(Some(WrapErrorKind::Unavailable));
    f.clock.suspend(BOUND);
    assert_eq!(f.cache.sweep(), 1, "a suspend past the bound drops the key");
    assert!(f.get(&k).is_err());
}

#[test]
fn the_boot_clock_alone_ends_the_bound() {
    // A suspend after which the wall clock was set back by as much: only the boot clock
    // shows that the time passed.
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    f.ok(&k);
    f.kms.fail_all(Some(WrapErrorKind::Unavailable));
    f.clock.suspend(BOUND);
    f.clock.wall_back(BOUND);
    assert!(
        f.get(&k).is_err(),
        "the key outlived the bound on the boot clock"
    );
    assert_eq!(f.cache.cached_keys("acme"), 0);
}

#[test]
fn the_bound_holds_across_a_wall_clock_jump() {
    for forward in [true, false] {
        let f = Fixture::new();
        let k = f.key("acme", "dek-1");
        f.ok(&k);
        f.kms.fail_all(Some(WrapErrorKind::Unavailable));
        if forward {
            f.clock.wall_forward(BOUND - SEC);
        } else {
            f.clock.wall_back(BOUND - SEC);
        }
        f.ok(&k);
        if forward {
            f.clock.wall_forward(SEC);
        } else {
            f.clock.wall_back(SEC);
        }
        assert!(f.get(&k).is_err(), "forward: {forward}");
        assert_eq!(f.cache.cached_keys("acme"), 0);
    }
}

#[test]
fn a_good_call_after_an_outage_restores() {
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    f.ok(&k);
    f.kms.fail_all(Some(WrapErrorKind::Unavailable));
    f.clock.advance(BOUND);
    assert!(f.get(&k).is_err());
    assert!(f.get(&k).is_err());
    assert_eq!(f.cache.failing("acme"), Some(WrapErrorKind::Unavailable));

    f.kms.fail_all(None);
    f.clock.advance(RETRY_PAUSE);
    let calls = f.kms.unwraps();
    f.ok(&k);
    assert_eq!(f.kms.unwraps(), calls + 1);
    assert_eq!(f.cache.failing("acme"), None);
    f.ok(&k);
    assert_eq!(f.kms.unwraps(), calls + 1, "cached again");

    // After a withdrawal too: the key comes back when the key service gives it again.
    f.kms.fail_tenant("acme", Some(WrapErrorKind::KeyDisabled));
    f.clock.advance(CACHE);
    assert!(f.get(&k).is_err());
    f.kms.fail_tenant("acme", None);
    f.ok(&k);
    assert_eq!(f.cache.cached_keys("acme"), 1);
    assert_eq!(f.cache.failing("acme"), None);
}

#[test]
fn the_size_bound_is_per_tenant() {
    let f = Fixture::with(CacheConfig::new(300, 900, 3).unwrap());
    let keys: Vec<Key> = (0..4).map(|i| f.key("acme", &format!("dek-{i}"))).collect();
    let theirs = f.key("beta", "dek-1");
    f.ok(&theirs);
    for k in &keys[..3] {
        f.ok(k);
    }
    f.ok(&keys[0]); // keys[1] is now acme's least recently used
    f.ok(&keys[3]);
    assert_eq!(f.cache.cached_keys("acme"), 3);
    assert_eq!(
        f.cache.cached_keys("beta"),
        1,
        "acme's reads leave beta alone"
    );
    let calls = f.kms.unwraps();
    f.ok(&keys[0]);
    f.ok(&keys[2]);
    f.ok(&keys[3]);
    assert_eq!(f.kms.unwraps(), calls, "the three most recent are held");
    f.ok(&keys[1]);
    assert_eq!(
        f.kms.unwraps(),
        calls + 1,
        "the least recently used was dropped"
    );

    // During an outage, beta still has its key, whatever acme read.
    let more: Vec<Key> = (4..10)
        .map(|i| f.key("acme", &format!("dek-{i}")))
        .collect();
    for k in &more {
        f.ok(k);
    }
    f.clock.advance(CACHE);
    f.kms.fail_all(Some(WrapErrorKind::Unavailable));
    f.ok(&theirs);
}

#[test]
fn a_key_used_during_an_outage_counts_as_recently_used() {
    let f = Fixture::with(CacheConfig::new(300, 900, 2).unwrap());
    let a = f.key("acme", "dek-a");
    let b = f.key("acme", "dek-b");
    let c = f.key("acme", "dek-c");
    f.ok(&a);
    f.ok(&b);
    f.clock.advance(CACHE);
    f.kms.fail_all(Some(WrapErrorKind::Unavailable));
    f.ok(&a); // served from the cache, and now more recent than b
    f.kms.fail_all(None);
    f.clock.advance(RETRY_PAUSE);
    f.ok(&c); // drops the least recently used: b
    f.kms.fail_all(Some(WrapErrorKind::Unavailable));
    f.ok(&a);
    assert!(f.get(&b).is_err());
}

#[test]
fn a_sweep_drops_keys_past_the_bound_without_a_call() {
    let f = Fixture::new();
    let a = f.key("acme", "dek-1");
    let b = f.key("beta", "dek-1");
    let ha = f.ok(&a);
    f.clock.advance(CACHE);
    let hb = f.ok(&b);
    f.clock.advance(BOUND - CACHE);
    assert_eq!(f.cache.sweep(), 1);
    assert_eq!(f.cache.cached_keys("acme"), 0);
    assert_eq!(f.cache.cached_keys("beta"), 1);
    assert!(!f.cache.is_current(&ha));
    assert!(f.cache.is_current(&hb));
    assert_eq!(f.kms.unwraps(), 2);
    assert_eq!(f.cache.forget_tenant("beta"), 1);
    assert!(!f.cache.is_current(&hb));
    assert!(f.cache.is_empty());
    assert_eq!(f.cache.tenants(), 0, "tenants with nothing are not kept");
}

/// A key service whose unwrap waits until the test lets it go.
struct Gate {
    inner: FakeWrapper,
    started: mpsc::SyncSender<()>,
    go: std::sync::Mutex<mpsc::Receiver<()>>,
}

impl KeyWrapper for Gate {
    fn backend(&self) -> &'static str {
        "fake"
    }
    fn key_ref(&self) -> &str {
        "fake-kek"
    }
    fn wrap(
        &self,
        key: &[u8; KEY_LEN],
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Wrapped, WrapError> {
        self.inner.wrap(key, ctx, deadline)
    }
    fn unwrap(
        &self,
        w: &Wrapped,
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, WrapError> {
        self.started.send(()).unwrap();
        self.go.lock().unwrap().recv().unwrap();
        self.inner.unwrap(w, ctx, deadline)
    }
    fn rewrap(
        &self,
        w: &Wrapped,
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Wrapped, WrapError> {
        self.inner.rewrap(w, ctx, deadline)
    }
}

#[test]
fn a_call_that_started_before_a_withdrawal_does_not_put_its_key_back() {
    let clock = Arc::new(ManualClock::default());
    let cache = KeyCache::new(CacheConfig::default(), clock.clone());
    let (started_tx, started_rx) = mpsc::sync_channel(1);
    let (go_tx, go_rx) = mpsc::channel();
    let gate = Gate {
        inner: FakeWrapper::default(),
        started: started_tx,
        go: std::sync::Mutex::new(go_rx),
    };
    let ctx = WrapContext::new("acme", "dek-1", KeyPurpose::Dek).unwrap();
    let bytes = random_key();
    let wrapped = gate.wrap(&bytes, &ctx, soon()).unwrap();
    // Another key of the tenant, refused while the first call waits.
    let refusing = FakeWrapper::default();
    let other = WrapContext::new("acme", "dek-2", KeyPurpose::Dek).unwrap();
    let other_wrapped = refusing.wrap(&random_key(), &other, soon()).unwrap();
    refusing.fail_tenant("acme", Some(WrapErrorKind::KeyDenied));

    std::thread::scope(|s| {
        let t = s.spawn(|| cache.unwrap(&gate, &wrapped, &ctx, soon()));
        started_rx.recv().unwrap();
        assert!(cache
            .unwrap(&refusing, &other_wrapped, &other, soon())
            .is_err());
        go_tx.send(()).unwrap();
        let got = t.join().unwrap().unwrap();
        assert_eq!(got.expose(), &bytes, "the caller still gets its key");
        assert!(!cache.is_current(&got), "but its handle is not current");
    });
    assert_eq!(
        cache.cached_keys("acme"),
        0,
        "and the cache does not keep it"
    );
    assert_eq!(
        cache.failing("acme"),
        Some(WrapErrorKind::KeyDenied),
        "and the withdrawal still shows"
    );
}

#[test]
fn keys_never_print_their_bytes() {
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    let got = f.get(&k).unwrap();
    for (what, shown) in [
        ("UnwrappedKey", format!("{:?} {:#?}", got.key(), got.key())),
        ("KeyHandle", format!("{got:?} {got:#?}")),
        ("KeyCache", format!("{:?} {:#?}", f.cache, f.cache)),
        ("FakeWrapper", format!("{:?} {:#?}", f.kms, f.kms)),
        ("Wrapped", format!("{:?} {:#?}", k.wrapped, k.wrapped)),
    ] {
        assert_no_key_in(&shown, &k.bytes, what);
    }
    assert_eq!(format!("{:?}", got.key()), "UnwrappedKey([redacted])");
}

#[test]
fn the_bounds_are_checked() {
    assert_eq!(
        CacheConfig::default(),
        CacheConfig::new(300, 900, 1024).unwrap()
    );
    assert!(CacheConfig::new(30, 30, 1).is_ok());
    assert!(CacheConfig::new(3600, 3600, 1).is_ok());
    assert_eq!(
        CacheConfig::new(29, 900, 1),
        Err(CacheConfigError::CacheSeconds)
    );
    assert_eq!(
        CacheConfig::new(3601, 3601, 1),
        Err(CacheConfigError::CacheSeconds)
    );
    assert_eq!(
        CacheConfig::new(300, 299, 1),
        Err(CacheConfigError::MaxUnavailableSeconds)
    );
    assert_eq!(
        CacheConfig::new(300, 3601, 1),
        Err(CacheConfigError::MaxUnavailableSeconds)
    );
    assert_eq!(
        CacheConfig::new(300, 900, 0),
        Err(CacheConfigError::MaxCachedKeys)
    );
}

#[test]
fn a_rewrapped_row_is_learned_by_its_first_good_call() {
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    let h = f.ok(&k);
    let new = Key {
        ctx: k.ctx.clone(),
        wrapped: f.kms.rewrap(&k.wrapped, &k.ctx, soon()).unwrap(),
        bytes: k.bytes,
    };
    // (The fake's rewrap is an unwrap and a wrap; count from here.)
    let calls = f.kms.unwraps();
    // The new row is a miss: one call, which gives the same key.
    f.ok(&new);
    assert_eq!(f.kms.unwraps(), calls + 1);
    assert!(
        f.cache.is_current(&h),
        "the same key keeps its handles current"
    );
    // Both rows are hits now.
    f.ok(&k);
    f.ok(&new);
    assert_eq!(f.kms.unwraps(), calls + 1);
    // And both are served during an outage, within the bound.
    f.clock.advance(CACHE);
    f.kms.fail_all(Some(WrapErrorKind::Unavailable));
    f.ok(&new);
    f.ok(&k);
}

#[test]
fn adopt_teaches_the_cache_a_rewrapped_row() {
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    f.ok(&k);
    let rewrapped = |from: &Wrapped| f.kms.rewrap(from, &k.ctx, soon()).unwrap();
    let new = rewrapped(&k.wrapped);
    let calls = f.kms.unwraps();
    assert!(f.cache.adopt(&k.ctx, &k.wrapped, &new, &f.kms));
    let as_new = Key {
        ctx: k.ctx.clone(),
        wrapped: new.clone(),
        bytes: k.bytes,
    };
    f.ok(&as_new);
    assert_eq!(f.kms.unwraps(), calls, "adopted: a hit");
    // Rewrap, then an outage: the adopted row is served within the bound.
    f.clock.advance(CACHE);
    f.kms.fail_all(Some(WrapErrorKind::Unavailable));
    f.ok(&as_new);
    // A row the cache was not told about is refused until the service answers.
    let untold = Key {
        ctx: k.ctx.clone(),
        wrapped: {
            f.kms.fail_all(None);
            let w = rewrapped(&new);
            f.kms.fail_all(Some(WrapErrorKind::Unavailable));
            w
        },
        bytes: k.bytes,
    };
    assert!(f.get(&untold).is_err());
    // A row the entry does not know teaches it nothing.
    f.kms.fail_all(None);
    let stray = Key {
        ctx: k.ctx.clone(),
        wrapped: rewrapped(&untold.wrapped),
        bytes: k.bytes,
    };
    assert!(!f
        .cache
        .adopt(&k.ctx, &untold.wrapped, &stray.wrapped, &f.kms));
    f.kms.fail_all(Some(WrapErrorKind::Unavailable));
    assert!(f.get(&stray).is_err());
    // Nor does a key the cache does not hold.
    f.kms.fail_all(None);
    let other = f.key("acme", "dek-2");
    assert!(!f.cache.adopt(&other.ctx, &other.wrapped, &new, &f.kms));
}

#[test]
fn an_entry_remembers_a_few_rows_only() {
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    f.ok(&k);
    let mut rows = vec![k.wrapped.clone()];
    for _ in 0..4 {
        let next = f.kms.rewrap(rows.last().unwrap(), &k.ctx, soon()).unwrap();
        assert!(f.cache.adopt(&k.ctx, rows.last().unwrap(), &next, &f.kms));
        rows.push(next);
    }
    // Five rows, four remembered: the newest four are hits, the first is a miss.
    let calls = f.kms.unwraps();
    for w in &rows[1..] {
        f.cache.unwrap(&f.kms, w, &k.ctx, soon()).unwrap();
    }
    assert_eq!(f.kms.unwraps(), calls);
    f.cache.unwrap(&f.kms, &rows[0], &k.ctx, soon()).unwrap();
    assert_eq!(f.kms.unwraps(), calls + 1);
}

/// The fake key service under another backend name and key reference.
struct Renamed<'a> {
    inner: &'a FakeWrapper,
    backend: &'static str,
    key_ref: &'static str,
}

impl KeyWrapper for Renamed<'_> {
    fn backend(&self) -> &'static str {
        self.backend
    }
    fn key_ref(&self) -> &str {
        self.key_ref
    }
    fn wrap(
        &self,
        key: &[u8; KEY_LEN],
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Wrapped, WrapError> {
        self.inner.wrap(key, ctx, deadline)
    }
    fn unwrap(
        &self,
        w: &Wrapped,
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, WrapError> {
        // The fake finds its keys by the wrapped bytes alone.
        self.inner
            .unwrap(&Wrapped::new(1, w.as_bytes().to_vec()), ctx, deadline)
    }
    fn rewrap(
        &self,
        w: &Wrapped,
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Wrapped, WrapError> {
        self.inner.rewrap(w, ctx, deadline)
    }
}

#[test]
fn a_row_is_known_by_backend_key_reference_and_version() {
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    f.ok(&k);
    let other_backend = Renamed {
        inner: &f.kms,
        backend: "other",
        key_ref: "fake-kek",
    };
    let other_ref = Renamed {
        inner: &f.kms,
        backend: "fake",
        key_ref: "another-kek",
    };
    let other_version = Renamed {
        inner: &f.kms,
        backend: "fake",
        key_ref: "fake-kek",
    };
    let v2 = Wrapped::new(2, k.wrapped.as_bytes().to_vec());
    let mut calls = 1;
    for (w, wrapped, what) in [
        (&other_backend, &k.wrapped, "backend"),
        (&other_ref, &k.wrapped, "key reference"),
        (&other_version, &v2, "KEK version"),
    ] {
        f.cache.unwrap(w, wrapped, &k.ctx, soon()).unwrap();
        calls += 1;
        assert_eq!(f.kms.unwraps(), calls, "another {what} is a miss");
    }
}

#[test]
fn old_keys_reaching_their_bound_leave_the_active_key_alone() {
    let clock = Arc::new(ManualClock::default());
    let cache = KeyCache::new(CacheConfig::default(), clock.clone());
    let (started_tx, started_rx) = mpsc::sync_channel(1);
    let (go_tx, go_rx) = mpsc::channel();
    let gate = Gate {
        inner: FakeWrapper::default(),
        started: started_tx,
        go: std::sync::Mutex::new(go_rx),
    };
    let fake = FakeWrapper::default();
    let wrap = |w: &dyn KeyWrapper, id: &str| {
        let ctx = WrapContext::new("acme", id, KeyPurpose::Dek).unwrap();
        let wrapped = w.wrap(&random_key(), &ctx, soon()).unwrap();
        (ctx, wrapped)
    };
    let old: Vec<_> = (0..300).map(|i| wrap(&fake, &format!("old-{i}"))).collect();
    for (c, w) in &old {
        cache.unwrap(&fake, w, c, soon()).unwrap();
    }
    clock.advance(BOUND - 100 * SEC);
    let active = wrap(&fake, "active");
    let h = cache.unwrap(&fake, &active.1, &active.0, soon()).unwrap();
    let refreshing = wrap(&gate.inner, "refreshing");
    assert!(cache.is_current(&h));

    let swept = std::thread::scope(|s| {
        let t = s.spawn(|| cache.unwrap(&gate, &refreshing.1, &refreshing.0, soon()));
        started_rx.recv().unwrap();
        // The 300 old keys reach their bound while the call is under way.
        clock.advance(100 * SEC);
        let swept = cache.sweep();
        go_tx.send(()).unwrap();
        let got = t.join().unwrap().unwrap();
        assert!(cache.is_current(&got), "the refresh is kept");
        swept
    });
    assert_eq!(swept, 300);
    assert!(
        cache.is_current(&h),
        "the active key's handle stays current"
    );
    assert_eq!(cache.cached_keys("acme"), 2);
}

#[test]
fn a_handle_to_an_evicted_or_replaced_key_is_not_current() {
    let f = Fixture::with(CacheConfig::new(300, 900, 1).unwrap());
    let a = f.key("acme", "dek-a");
    let b = f.key("acme", "dek-b");
    let ha = f.ok(&a);
    f.ok(&b);
    assert!(!f.cache.is_current(&ha), "pushed out");

    let f = Fixture::new();
    let first = f.key("acme", "dek-1");
    let h1 = f.ok(&first);
    let second = f.key("acme", "dek-1");
    let h2 = f.ok(&second);
    assert!(
        !f.cache.is_current(&h1),
        "replaced by another key under the same id"
    );
    assert!(f.cache.is_current(&h2));
}

#[test]
fn a_handle_from_another_cache_is_never_current() {
    let f = Fixture::new();
    let other = KeyCache::new(CacheConfig::default(), f.clock.clone());
    let k = f.key("acme", "dek-1");
    let h = f.ok(&k);
    let theirs = other.unwrap(&f.kms, &k.wrapped, &k.ctx, soon()).unwrap();
    assert!(other.is_current(&theirs));
    assert!(!other.is_current(&h));
    assert!(!f.cache.is_current(&theirs));
    assert!(other.with_key(&h, |_| ()).is_none());
}

#[test]
fn with_key_runs_only_while_the_handle_is_current() {
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    let h = f.ok(&k);
    assert_eq!(f.cache.with_key(&h, |key| *key), Some(k.bytes));
    f.cache.forget_tenant("acme");
    let mut ran = false;
    assert!(f.cache.with_key(&h, |_| ran = true).is_none());
    assert!(!ran);
}

/// `with_current` runs only while every handle it is given is current: a withdrawal of the
/// tenant, or one key reaching its bound or pushed out, stops it, and an empty list never
/// runs.
#[test]
fn with_current_runs_only_while_every_handle_is_current() {
    let f = Fixture::with(CacheConfig::new(300, 900, 2).unwrap());
    let dek = f.key("acme", "dek-1");
    let ix = f.key_for("acme", "ix-1", KeyPurpose::Index);
    let hd = f.ok(&dek);
    let hi = f.ok(&ix);
    assert_eq!(f.cache.with_current(&[&hd, &hi], || 7), Some(7));
    let mut ran = false;
    assert!(f.cache.with_current(&[], || ran = true).is_none());
    assert!(!ran, "an empty list checks nothing, so it never runs");

    // One key pushed out by the size bound: the pair no longer runs, the other alone does.
    let third = f.key("acme", "dek-3");
    f.ok(&f.key("acme", "dek-2"));
    f.ok(&third);
    let one_gone = [f.cache.is_current(&hd), f.cache.is_current(&hi)];
    assert!(one_gone.contains(&false), "{one_gone:?}");
    assert!(f.cache.with_current(&[&hd, &hi], || ran = true).is_none());
    assert!(!ran);

    // One key past its bound while the other was refreshed: the pair does not run.
    let f = Fixture::new();
    let hd = f.ok(&dek_in(&f, "dek-1"));
    f.clock.advance(BOUND - SEC);
    let fresh = f.key_for("acme", "ix-1", KeyPurpose::Index);
    let hi = f.ok(&fresh);
    assert!(f.cache.with_current(&[&hd, &hi], || ()).is_some());
    f.clock.advance(2 * SEC);
    assert!(f.cache.is_current(&hi));
    assert!(f.cache.with_current(&[&hd, &hi], || ran = true).is_none());
    assert!(f.cache.with_current(&[&hi], || ()).is_some());

    // A withdrawal of the tenant stops every handle of it.
    let f = Fixture::new();
    let a = f.key("acme", "dek-1");
    let b = f.key_for("acme", "ix-1", KeyPurpose::Index);
    let c = f.key("acme", "dek-2");
    let (ha, hb) = (f.ok(&a), f.ok(&b));
    f.kms.fail_tenant("acme", Some(WrapErrorKind::KeyDisabled));
    assert!(f.get(&c).is_err());
    assert!(f.cache.with_current(&[&ha, &hb], || ran = true).is_none());
    assert!(!ran);
}

/// A new key `id` of `acme` wrapped by `f`'s key service.
fn dek_in(f: &Fixture, id: &str) -> Key {
    f.key("acme", id)
}

#[test]
fn an_old_handle_stays_stale_after_a_forget_and_a_fresh_unwrap() {
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    let h = f.ok(&k);
    f.cache.forget_tenant("acme");
    assert_eq!(f.cache.tenants(), 0);
    let fresh = f.ok(&k);
    assert!(f.cache.is_current(&fresh));
    assert!(!f.cache.is_current(&h));
}

#[test]
fn forget_clears_the_failing_state() {
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    f.kms.fail_tenant("acme", Some(WrapErrorKind::KeyDisabled));
    assert!(f.get(&k).is_err());
    assert_eq!(f.cache.failing("acme"), Some(WrapErrorKind::KeyDisabled));
    assert_eq!(f.cache.tenants(), 1);
    f.cache.forget_tenant("acme");
    assert_eq!(f.cache.failing("acme"), None);
    assert_eq!(f.cache.tenants(), 0);
}

/// A key service that panics.
struct Panics;

impl KeyWrapper for Panics {
    fn backend(&self) -> &'static str {
        "panics"
    }
    fn key_ref(&self) -> &str {
        "panics"
    }
    fn wrap(&self, _: &[u8; KEY_LEN], _: &WrapContext, _: Instant) -> Result<Wrapped, WrapError> {
        panic!("the backend failed")
    }
    fn unwrap(
        &self,
        _: &Wrapped,
        _: &WrapContext,
        _: Instant,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, WrapError> {
        panic!("the backend failed")
    }
    fn rewrap(&self, _: &Wrapped, _: &WrapContext, _: Instant) -> Result<Wrapped, WrapError> {
        panic!("the backend failed")
    }
}

#[test]
fn a_backend_panic_leaves_no_call_under_way() {
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    let r = catch_unwind(AssertUnwindSafe(|| {
        f.cache.unwrap(&Panics, &k.wrapped, &k.ctx, soon())
    }));
    assert!(r.is_err());
    assert_eq!(
        f.cache.tenants(),
        0,
        "the tenant has nothing and no call under way"
    );
    f.ok(&k);
}

/// Run `during` while a first call of the gate for `acme` waits; returns its result.
fn while_a_call_waits(cache: &KeyCache, during: impl FnOnce()) -> (KeyHandle, [u8; KEY_LEN]) {
    let (started_tx, started_rx) = mpsc::sync_channel(1);
    let (go_tx, go_rx) = mpsc::channel();
    let gate = Gate {
        inner: FakeWrapper::default(),
        started: started_tx,
        go: std::sync::Mutex::new(go_rx),
    };
    let ctx = WrapContext::new("acme", "dek-1", KeyPurpose::Dek).unwrap();
    let bytes = random_key();
    let wrapped = gate.wrap(&bytes, &ctx, soon()).unwrap();
    let got = std::thread::scope(|s| {
        let t = s.spawn(|| cache.unwrap(&gate, &wrapped, &ctx, soon()));
        started_rx.recv().unwrap();
        during();
        go_tx.send(()).unwrap();
        t.join().unwrap().unwrap()
    });
    (got, bytes)
}

#[test]
fn a_forget_during_a_call_keeps_its_key_out() {
    let cache = KeyCache::new(CacheConfig::default(), Arc::new(ManualClock::default()));
    let (got, bytes) = while_a_call_waits(&cache, || {
        cache.forget_tenant("acme");
    });
    assert_eq!(got.expose(), &bytes);
    assert!(!cache.is_current(&got));
    assert_eq!(cache.cached_keys("acme"), 0);
}

#[test]
fn a_sweep_during_a_first_call_keeps_the_tenant() {
    let cache = KeyCache::new(CacheConfig::default(), Arc::new(ManualClock::default()));
    let (got, _) = while_a_call_waits(&cache, || {
        cache.sweep();
    });
    assert!(cache.is_current(&got));
    assert_eq!(cache.cached_keys("acme"), 1);
}

#[test]
fn the_time_of_the_last_good_answer_is_given_for_a_current_handle() {
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    let start = f.clock.now();
    let h = f.ok(&k);
    assert_eq!(f.cache.answered_at(&h), Some(start));
    // A hit and a failed call leave it; a good call moves it to that call's start.
    f.clock.advance(CACHE - SEC);
    f.ok(&k);
    assert_eq!(f.cache.answered_at(&h), Some(start));
    f.clock.advance(SEC);
    f.kms.fail_all(Some(WrapErrorKind::Unavailable));
    f.ok(&k);
    assert_eq!(f.cache.answered_at(&h), Some(start));
    f.kms.fail_all(None);
    f.clock.advance(RETRY_PAUSE);
    let again = f.clock.now();
    f.ok(&k);
    assert_eq!(f.cache.answered_at(&h), Some(again));
    // A handle that is not current has none.
    f.cache.forget_tenant("acme");
    assert_eq!(f.cache.answered_at(&h), None);
    // Nor once the same key is cached again under a new handle.
    f.clock.advance(SEC);
    let later = f.clock.now();
    let fresh = f.ok(&k);
    assert_eq!(f.cache.answered_at(&fresh), Some(later));
    assert_eq!(f.cache.answered_at(&h), None);
}

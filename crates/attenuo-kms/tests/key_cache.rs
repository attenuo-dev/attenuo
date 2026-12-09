//! The per-tenant key cache: hits, refreshes, the three error classes, the bounds on the boot
//! and wall clocks, the size bound, and recovery. Time is moved by hand; nothing sleeps.

use std::sync::mpsc;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use attenuo_kms::testing::{FakeWrapper, ManualClock};
use attenuo_kms::{
    CacheConfig, CacheConfigError, ErrorClass, KeyCache, KeyPurpose, KeyWrapper, UnwrappedKey,
    WrapContext, WrapError, WrapErrorKind, Wrapped, KEY_LEN,
};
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

    fn key(&self, tenant: &str, id: &str) -> Key {
        let ctx = WrapContext::new(tenant, id, KeyPurpose::Dek).unwrap();
        let bytes = random_key();
        let wrapped = self.kms.wrap(&bytes, &ctx, soon()).unwrap();
        Key {
            ctx,
            wrapped,
            bytes,
        }
    }

    fn get(&self, k: &Key) -> Result<Arc<UnwrappedKey>, WrapError> {
        self.cache.unwrap(&self.kms, &k.wrapped, &k.ctx, soon())
    }

    /// The key comes back with its own bytes.
    fn ok(&self, k: &Key) {
        let got = self
            .get(k)
            .unwrap_or_else(|e| panic!("{}: {e}", k.ctx.key_id()));
        assert_eq!(got.expose(), &k.bytes);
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
        let held: Weak<UnwrappedKey> = Arc::downgrade(&f.get(&a2).unwrap());

        // Only a1 is due for a refresh; it is refused.
        f.clock.advance(CACHE);
        f.kms.fail_tenant("acme", Some(kind));
        let e = f.get(&a1).unwrap_err();
        assert_eq!(e.kind(), kind);
        assert_eq!(e.class(), ErrorClass::Key);

        // Every acme key is gone at once, a2 too though it was not asked for.
        assert_eq!(f.cache.cached_keys("acme"), 0, "{kind}");
        assert!(held.upgrade().is_none(), "{kind}: the cache kept a copy");
        assert_eq!(f.cache.failing("acme"), Some(kind));
        let calls = f.kms.unwraps_for("acme");
        assert!(
            f.get(&a2).is_err(),
            "{kind}: a2 is not served from the cache"
        );
        assert_eq!(f.kms.unwraps_for("acme"), calls + 1);

        // beta keeps its keys; a refresh within its own time is no call.
        assert_eq!(f.cache.cached_keys("beta"), 2, "{kind}");
        assert_eq!(f.cache.failing("beta"), None);
        let beta_calls = f.kms.unwraps_for("beta");
        f.clock.advance(SEC);
        // beta's keys are past cache_seconds now too, and the key service answers for beta.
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
        f.ok(&k);
        f.clock.advance(CACHE);
        f.kms.fail_all(Some(kind));
        f.ok(&k);
        assert_eq!(f.cache.failing("acme"), Some(kind));
        f.clock.advance(BOUND - CACHE - SEC);
        f.ok(&k);
        assert_eq!(f.cache.cached_keys("acme"), 1);
        f.clock.advance(SEC);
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
    // The call's own sweep dropped beta's key as well.
    assert!(f.cache.is_empty());
    assert_eq!(f.get(&b).unwrap_err().class(), ErrorClass::Credential);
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
        // Within the bound on every clock: kept.
        if forward {
            f.clock.wall_forward(BOUND - SEC);
        } else {
            f.clock.wall_back(BOUND - SEC);
        }
        f.ok(&k);
        // One more second of wall clock: dropped, though the boot clock has not moved.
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
fn the_cache_holds_at_most_max_cached_keys() {
    let f = Fixture::with(CacheConfig::new(300, 900, 3).unwrap());
    let keys: Vec<Key> = (0..4)
        .map(|i| {
            f.key(
                if i % 2 == 0 { "acme" } else { "beta" },
                &format!("dek-{i}"),
            )
        })
        .collect();
    for k in &keys[..3] {
        f.ok(k);
    }
    f.ok(&keys[0]); // keys[1] is now the least recently used
    f.ok(&keys[3]);
    assert_eq!(f.cache.len(), 3);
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
    assert_eq!(f.cache.len(), 3);
}

#[test]
fn a_sweep_drops_keys_past_the_bound_without_a_call() {
    let f = Fixture::new();
    let a = f.key("acme", "dek-1");
    let b = f.key("beta", "dek-1");
    f.ok(&a);
    f.clock.advance(CACHE);
    f.ok(&b);
    f.clock.advance(BOUND - CACHE);
    assert_eq!(f.cache.sweep(), 1);
    assert_eq!(f.cache.cached_keys("acme"), 0);
    assert_eq!(f.cache.cached_keys("beta"), 1);
    assert_eq!(f.kms.unwraps(), 2);
    assert_eq!(f.cache.forget_tenant("beta"), 1);
    assert!(f.cache.is_empty());
}

/// A key service whose unwrap waits until the test lets it go.
struct Gate {
    inner: FakeWrapper,
    started: mpsc::SyncSender<()>,
    go: std::sync::Mutex<mpsc::Receiver<()>>,
}

impl KeyWrapper for Gate {
    fn backend(&self) -> &'static str {
        "gate"
    }
    fn key_ref(&self) -> &str {
        "gate"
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

    std::thread::scope(|s| {
        let t = s.spawn(|| cache.unwrap(&gate, &wrapped, &ctx, soon()));
        started_rx.recv().unwrap();
        cache.forget_tenant("acme");
        go_tx.send(()).unwrap();
        let got = t.join().unwrap().unwrap();
        assert_eq!(got.expose(), &bytes, "the caller still gets its key");
    });
    assert_eq!(
        cache.cached_keys("acme"),
        0,
        "but the cache does not keep it"
    );
}

#[test]
fn keys_never_print_their_bytes() {
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    let got = f.get(&k).unwrap();
    let hex: String = k.bytes.iter().map(|b| format!("{b:02x}")).collect();
    let list = format!("{:?}", k.bytes);
    for shown in [
        format!("{got:?}"),
        format!("{got:#?}"),
        format!("{:?}", f.cache),
        format!("{:?}", f.kms),
        format!("{:?}", k.wrapped),
    ] {
        assert!(!shown.contains(&hex) && !shown.contains(&list), "{shown}");
    }
    assert_eq!(format!("{got:?}"), "UnwrappedKey([redacted])");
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

#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn a_cache_marks_the_process_not_dumpable() {
    let _f = Fixture::new();
    assert_eq!(attenuo_kms::process::is_dumpable(), Some(false));
}

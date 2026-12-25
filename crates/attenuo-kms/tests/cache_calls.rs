//! How often the cache calls the key service: one call per key however many requests find it
//! due, and a pause after a failure. The cache's times are moved by hand; threads meet at a
//! gate inside the key service, and a deadline that has to pass during a call is made to pass
//! ([`KeyCache::deadlines_pass`]), so nothing sleeps and no test needs to be fast.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use attenuo_kms::testing::{FakeWrapper, ManualClock};
use attenuo_kms::{
    CacheConfig, Clock, ErrorClass, KeyCache, KeyHandle, KeyPurpose, KeyWrapper, WrapContext,
    WrapError, WrapErrorKind, Wrapped, KEY_LEN, RETRY_PAUSE,
};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroizing;

const CACHE: Duration = Duration::from_secs(300);
const BOUND: Duration = Duration::from_secs(900);
const SEC: Duration = Duration::from_secs(1);

/// What one call does when the gate opens.
#[derive(Clone, Copy)]
enum Then {
    Answer,
    Fail(WrapErrorKind),
    Panic,
}

/// A key service whose next calls can be held at a gate, each until the test lets it go.
#[derive(Default)]
struct Gated {
    inner: FakeWrapper,
    calls: AtomicU64,
    /// What the held calls do, in order; a call past the end of the list is not held.
    script: Mutex<Vec<mpsc::Receiver<Then>>>,
    entered: (Mutex<usize>, Condvar),
}

impl Gated {
    /// Hold the next call that is not held yet, until something is sent.
    fn hold(&self) -> mpsc::Sender<Then> {
        let (tx, rx) = mpsc::channel();
        self.script.lock().unwrap().push(rx);
        tx
    }

    /// Wait until `n` calls in all have reached the gate.
    fn wait_for_calls(&self, n: usize) {
        let entered = self.entered.0.lock().unwrap();
        let (entered, _) = self
            .entered
            .1
            .wait_timeout_while(entered, Duration::from_secs(20), |e| *e < n)
            .unwrap();
        assert!(*entered >= n, "{} of {n} calls came", *entered);
    }

    fn calls(&self) -> u64 {
        self.calls.load(Ordering::SeqCst)
    }
}

impl KeyWrapper for Gated {
    fn backend(&self) -> &'static str {
        "gated"
    }
    fn key_ref(&self) -> &str {
        "gated"
    }
    fn wrap(
        &self,
        key: &[u8; KEY_LEN],
        ctx: &WrapContext,
        by: Instant,
    ) -> Result<Wrapped, WrapError> {
        self.inner.wrap(key, ctx, by)
    }
    fn unwrap(
        &self,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        by: Instant,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, WrapError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let gate = {
            let mut script = self.script.lock().unwrap();
            (!script.is_empty()).then(|| script.remove(0))
        };
        *self.entered.0.lock().unwrap() += 1;
        self.entered.1.notify_all();
        match gate.map(|g| g.recv().expect("the test lets every held call go")) {
            None | Some(Then::Answer) => self.inner.unwrap(wrapped, ctx, by),
            Some(Then::Fail(kind)) => Err(WrapError::new(kind, "told to fail at the gate")),
            Some(Then::Panic) => panic!("told to panic at the gate"),
        }
    }
    fn rewrap(&self, _: &Wrapped, _: &WrapContext, _: Instant) -> Result<Wrapped, WrapError> {
        unreachable!("not used here")
    }
}

struct Fixture {
    clock: Arc<ManualClock>,
    kms: Gated,
    cache: KeyCache,
}

struct Key {
    ctx: WrapContext,
    wrapped: Wrapped,
    bytes: [u8; KEY_LEN],
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

impl Fixture {
    fn new() -> Self {
        let clock = Arc::new(ManualClock::default());
        Self {
            cache: KeyCache::new(CacheConfig::default(), clock.clone()),
            clock,
            kms: Gated::default(),
        }
    }

    fn key(&self, tenant: &str, id: &str) -> Key {
        let ctx = WrapContext::new(tenant, id, KeyPurpose::Dek).unwrap();
        let mut bytes = [0u8; KEY_LEN];
        SystemRandom::new().fill(&mut bytes).unwrap();
        let wrapped = self.kms.wrap(&bytes, &ctx, soon()).unwrap();
        Key {
            ctx,
            wrapped,
            bytes,
        }
    }

    fn get_by(&self, k: &Key, by: Instant) -> Result<KeyHandle, WrapError> {
        self.cache.unwrap(&self.kms, &k.wrapped, &k.ctx, by)
    }

    fn get(&self, k: &Key) -> Result<KeyHandle, WrapError> {
        self.get_by(k, soon())
    }

    fn ok(&self, k: &Key) -> KeyHandle {
        let h = self
            .get(k)
            .unwrap_or_else(|e| panic!("{}: {e}", k.ctx.key_id()));
        assert_eq!(h.expose(), &k.bytes);
        h
    }

    /// Until `n` requests of `acme` make a call or wait for one.
    fn wait_until_under_way(&self, n: usize) {
        let give_up = Instant::now() + Duration::from_secs(20);
        while self.cache.under_way("acme") != n {
            assert!(
                Instant::now() < give_up,
                "{} of {n} under way",
                self.cache.under_way("acme")
            );
            std::thread::yield_now();
        }
    }
}

/// `n` threads ask for `k` at once; the first of them is held at the gate until all wait,
/// `during` runs, and the call then does `then`. Their results.
fn together(
    f: &Fixture,
    k: &Key,
    n: usize,
    then: Then,
    during: impl FnOnce(),
) -> Vec<Result<KeyHandle, WrapError>> {
    std::thread::scope(|s| {
        // Made here, so that it is dropped if this thread panics: the held call then ends, and
        // the test does too.
        let go = f.kms.hold();
        let threads: Vec<_> = (0..n).map(|_| s.spawn(|| f.get(k))).collect();
        f.wait_until_under_way(n);
        during();
        go.send(then).unwrap();
        threads.into_iter().filter_map(|t| t.join().ok()).collect()
    })
}

#[test]
fn many_requests_that_find_a_key_due_make_one_call() {
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    // A first load, and a refresh.
    for call in 1..=2 {
        let got = together(&f, &k, 32, Then::Answer, || {});
        assert_eq!(got.len(), 32);
        for h in got {
            let h = h.unwrap();
            assert_eq!(h.expose(), &k.bytes);
            assert!(f.cache.is_current(&h));
        }
        assert_eq!(f.kms.calls(), call, "one call for 32 requests");
        assert_eq!(f.cache.under_way("acme"), 0);
        f.clock.advance(CACHE);
    }
}

#[test]
fn a_call_under_way_holds_up_no_other_key() {
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    let same_tenant = f.key("acme", "dek-2");
    let other_tenant = f.key("beta", "dek-1");
    let handle = f.ok(&same_tenant);
    let got = together(&f, &k, 4, Then::Answer, || {
        // On a thread of its own, so that a cache that blocks fails the test.
        std::thread::scope(|s| {
            let (tx, rx) = mpsc::channel();
            let (f, same, other, handle) = (&f, &same_tenant, &other_tenant, &handle);
            s.spawn(move || {
                f.ok(same);
                f.ok(other);
                tx.send(f.cache.with_key(handle, |b| *b)).unwrap();
            });
            let seen = rx
                .recv_timeout(Duration::from_secs(20))
                .expect("the lock is held while a request waits");
            assert_eq!(seen, Some(same_tenant.bytes));
        });
    });
    assert!(got.iter().all(Result::is_ok));
}

#[test]
fn requests_that_wait_see_a_withdrawal() {
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    let other = f.key("acme", "dek-2");
    let held = [f.ok(&k), f.ok(&other)];
    f.clock.advance(CACHE);
    let calls = f.kms.calls();
    let got = together(&f, &k, 8, Then::Fail(WrapErrorKind::KeyDisabled), || {});
    assert_eq!(got.len(), 8);
    for r in got {
        assert_eq!(r.unwrap_err().kind(), WrapErrorKind::KeyDisabled);
    }
    assert_eq!(f.kms.calls(), calls + 1);
    assert_eq!(f.cache.cached_keys("acme"), 0);
    assert!(held.iter().all(|h| !f.cache.is_current(h)));
}

#[test]
fn requests_that_wait_share_a_failed_call() {
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    // Nothing kept: each gets the call's own error.
    for r in together(&f, &k, 8, Then::Fail(WrapErrorKind::Unavailable), || {}) {
        assert_eq!(r.unwrap_err().kind(), WrapErrorKind::Unavailable);
    }
    assert_eq!(f.kms.calls(), 1);
    f.clock.advance(RETRY_PAUSE);
    f.ok(&k);
    // A kept key: each gets it.
    f.clock.advance(CACHE);
    for r in together(&f, &k, 8, Then::Fail(WrapErrorKind::Timeout), || {}) {
        assert_eq!(r.unwrap().expose(), &k.bytes);
    }
    assert_eq!(f.kms.calls(), 3);
    // Nothing kept any more once the bound passes while they wait.
    f.clock.advance(RETRY_PAUSE);
    f.ok(&k);
    f.clock.advance(CACHE);
    let got = together(&f, &k, 8, Then::Fail(WrapErrorKind::Timeout), || {
        f.clock.advance(BOUND);
    });
    assert_eq!(got.len(), 8);
    assert!(got.iter().all(Result::is_err));
}

#[test]
fn a_request_waits_only_until_its_own_deadline() {
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    let other = f.key("acme", "dek-2");
    std::thread::scope(|s| {
        let go = f.kms.hold();
        let leader = s.spawn(|| f.ok(&k));
        f.kms.wait_for_calls(1);
        let e = f
            .get_by(&k, Instant::now() + Duration::from_millis(30))
            .unwrap_err();
        assert_eq!(e.kind(), WrapErrorKind::Timeout);
        // The call itself is not late, so this is no sign of an outage.
        assert_eq!(f.cache.failing("acme"), None);
        f.ok(&other);
        go.send(Then::Answer).unwrap();
        leader.join().unwrap();
    });
    assert_eq!(f.kms.calls(), 2);
}

/// A backend that does not come back by its deadline: whoever waited reports a timeout, which
/// pauses the tenant, and after the pause another request calls instead of waiting for it. Its
/// late answer changes nothing.
#[test]
fn a_call_past_its_deadline_is_not_joined() {
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    let other = f.key("acme", "dek-2");
    f.ok(&other);
    f.ok(&k);
    f.clock.advance(CACHE);
    let start = f.clock.now();
    std::thread::scope(|s| {
        let go = f.kms.hold();
        let late = s.spawn(|| f.get(&k));
        f.kms.wait_for_calls(3);
        let waits = s.spawn(|| f.get(&k));
        f.wait_until_under_way(2);
        assert_eq!(f.cache.failing("acme"), None);
        f.cache.deadlines_pass("acme");
        // It gives up, with the kept key.
        let h = waits.join().unwrap().unwrap();
        assert_eq!(h.expose(), &k.bytes);
        assert_eq!(f.cache.failing("acme"), Some(WrapErrorKind::Timeout));
        f.ok(&other);
        assert_eq!(f.kms.calls(), 3, "paused");
        f.clock.advance(RETRY_PAUSE);
        let h = f.ok(&k);
        assert_eq!(f.kms.calls(), 4, "a call of its own");
        assert_ne!(f.cache.answered_at(&h), Some(start));
        let answered = f.cache.answered_at(&h);
        go.send(Then::Answer).unwrap();
        assert_eq!(late.join().unwrap().unwrap().expose(), &k.bytes);
        assert_eq!(
            f.cache.answered_at(&h),
            answered,
            "an older call does not set the time back"
        );
    });
    f.clock.advance(CACHE - SEC);
    f.ok(&k);
    assert_eq!(f.kms.calls(), 4);
}

/// The failure of a call that was given up long ago says nothing about the tenant once a newer
/// call was answered, for the same key or for another.
#[test]
fn a_late_failure_of_a_call_given_up_says_nothing() {
    for same_key in [true, false] {
        let f = Fixture::new();
        let k = f.key("acme", "dek-1");
        let other = f.key("acme", "dek-2");
        f.ok(&k);
        f.clock.advance(CACHE);
        std::thread::scope(|s| {
            let go = f.kms.hold();
            let late = s.spawn(|| f.get(&k));
            f.kms.wait_for_calls(2);
            f.cache.deadlines_pass("acme");
            f.ok(if same_key { &k } else { &other });
            assert_eq!(f.kms.calls(), 3);
            go.send(Then::Fail(WrapErrorKind::Unavailable)).unwrap();
            // It still has the kept key.
            assert_eq!(late.join().unwrap().unwrap().expose(), &k.bytes);
        });
        assert_eq!(f.cache.failing("acme"), None, "the same key: {same_key}");
        // Nor is there a pause.
        let new = f.key("acme", "dek-3");
        f.ok(&new);
        assert_eq!(f.kms.calls(), 4);
    }
}

/// A refusal of the key counts however late it comes: the call was given up, and another call
/// for the tenant was answered since, for another key or for the same one.
#[test]
fn a_late_refusal_of_the_key_still_withdraws() {
    for same_key in [false, true] {
        let f = Fixture::new();
        let k = f.key("acme", "dek-1");
        let other = f.key("acme", "dek-2");
        let mut held = vec![f.ok(&k), f.ok(&other)];
        f.clock.advance(CACHE);
        std::thread::scope(|s| {
            let go = f.kms.hold();
            let late = s.spawn(|| f.get(&k));
            f.kms.wait_for_calls(3);
            f.cache.deadlines_pass("acme");
            held.push(f.ok(if same_key { &k } else { &other }));
            assert_eq!(f.kms.calls(), 4, "a newer call was answered");
            assert_eq!(f.cache.failing("acme"), None);
            go.send(Then::Fail(WrapErrorKind::KeyDenied)).unwrap();
            let e = late.join().unwrap().unwrap_err();
            assert_eq!(e.kind(), WrapErrorKind::KeyDenied);
        });
        assert_eq!(f.cache.cached_keys("acme"), 0, "the same key: {same_key}");
        assert!(held.iter().all(|h| !f.cache.is_current(h)));
        assert_eq!(f.cache.failing("acme"), Some(WrapErrorKind::KeyDenied));
    }
}

/// The same while a newer call for the row is under way: its key is not kept either.
#[test]
fn a_late_refusal_withdraws_what_a_newer_call_brings() {
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    let held = f.ok(&k);
    f.clock.advance(CACHE);
    std::thread::scope(|s| {
        let go = f.kms.hold();
        let late = s.spawn(|| f.get(&k));
        f.kms.wait_for_calls(2);
        f.cache.deadlines_pass("acme");
        let go_newer = f.kms.hold();
        let newer = s.spawn(|| f.get(&k));
        f.kms.wait_for_calls(3);
        go.send(Then::Fail(WrapErrorKind::KeyDenied)).unwrap();
        assert!(late.join().unwrap().is_err());
        assert_eq!(f.cache.failing("acme"), Some(WrapErrorKind::KeyDenied));
        go_newer.send(Then::Answer).unwrap();
        let newer = newer.join().unwrap().unwrap();
        assert!(!f.cache.is_current(&newer));
    });
    assert!(!f.cache.is_current(&held));
    assert_eq!(f.cache.cached_keys("acme"), 0);
}

/// A refusal of the key from before a forget drops what is cached by then, but it is no failure
/// of the tenant as it is now.
#[test]
fn a_refusal_from_before_a_forget_sets_no_failure() {
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    let mut fresh = None;
    let got = together(&f, &k, 4, Then::Fail(WrapErrorKind::KeyDenied), || {
        f.cache.forget_tenant("acme");
        fresh = Some(f.ok(&k));
    });
    assert_eq!(got.len(), 4);
    for r in got {
        assert_eq!(r.unwrap_err().kind(), WrapErrorKind::KeyDenied);
    }
    assert!(!f.cache.is_current(&fresh.unwrap()));
    assert_eq!(f.cache.cached_keys("acme"), 0);
    assert_eq!(f.cache.failing("acme"), None);
    assert_eq!(f.cache.tenants(), 0, "nothing is left of the tenant");
}

/// The same with a failure that comes late but is still the last word: it counts.
#[test]
fn a_late_failure_with_no_answer_since_counts() {
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    std::thread::scope(|s| {
        let go = f.kms.hold();
        let late = s.spawn(|| f.get(&k));
        f.kms.wait_for_calls(1);
        f.cache.deadlines_pass("acme");
        go.send(Then::Fail(WrapErrorKind::Timeout)).unwrap();
        assert!(late.join().unwrap().is_err());
    });
    assert_eq!(f.cache.failing("acme"), Some(WrapErrorKind::Timeout));
    assert!(f.get(&k).is_err());
    assert_eq!(f.kms.calls(), 1, "paused");
}

#[test]
fn a_panic_of_the_calling_request_strands_nobody() {
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    let got = together(&f, &k, 9, Then::Panic, || {});
    assert_eq!(got.len(), 8, "one thread panicked");
    for h in got {
        let h = h.unwrap();
        assert_eq!(h.expose(), &k.bytes);
        assert!(f.cache.is_current(&h));
    }
    assert_eq!(f.kms.calls(), 2, "one of the eight called instead");
    assert_eq!(f.cache.under_way("acme"), 0);
    assert_eq!(f.cache.failing("acme"), None);
}

#[test]
fn a_forget_during_a_call_keeps_every_waiting_request_out() {
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    let mut fresh = None;
    let got = together(&f, &k, 6, Then::Answer, || {
        f.cache.forget_tenant("acme");
        // A request from after it does not wait for the older call: it makes its own.
        fresh = Some(f.ok(&k));
        assert_eq!(f.kms.calls(), 2);
        f.clock.advance(SEC);
    });
    let fresh = fresh.unwrap();
    for h in got {
        let h = h.unwrap();
        assert_eq!(h.expose(), &k.bytes);
        assert!(!f.cache.is_current(&h), "a handle from before the forget");
    }
    assert!(f.cache.is_current(&fresh));

    // The same with no request after it: nothing is put back.
    f.clock.advance(CACHE);
    let got = together(&f, &k, 6, Then::Answer, || {
        f.cache.forget_tenant("acme");
    });
    assert_eq!(got.len(), 6);
    assert_eq!(f.cache.cached_keys("acme"), 0);
    // An older call's failure says nothing about the tenant as it is now.
    let got = together(&f, &k, 6, Then::Fail(WrapErrorKind::Unavailable), || {
        f.cache.forget_tenant("acme");
    });
    assert!(got.iter().all(Result::is_err));
    assert_eq!(f.cache.failing("acme"), None);
    f.ok(&k);
}

#[test]
fn a_request_from_before_a_forget_does_not_call_after_a_panic() {
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    let got = together(&f, &k, 4, Then::Panic, || {
        f.cache.forget_tenant("acme");
    });
    assert_eq!(got.len(), 3);
    for r in got {
        assert_eq!(r.unwrap_err().kind(), WrapErrorKind::Unavailable);
    }
    assert_eq!(f.kms.calls(), 1);
    assert_eq!(f.cache.tenants(), 0);
}

/// 600 uses over a minute of an outage make one call per [`RETRY_PAUSE`], for a kept key and
/// for one that was never cached.
#[test]
fn an_outage_makes_a_bounded_number_of_calls() {
    for kind in [
        WrapErrorKind::Unavailable,
        WrapErrorKind::Timeout,
        WrapErrorKind::CredentialRefused,
    ] {
        for kept in [true, false] {
            let f = Fixture::new();
            let k = f.key("acme", "dek-1");
            if kept {
                f.ok(&k);
                f.clock.advance(CACHE);
            }
            f.kms.inner.fail_all(Some(kind));
            let before = f.kms.calls();
            for _ in 0..600 {
                match f.get(&k) {
                    Ok(h) => assert!(kept && h.expose() == &k.bytes),
                    Err(e) => assert!(!kept && e.kind() == kind, "{e}"),
                }
                f.clock.advance(SEC / 10);
            }
            assert_eq!(
                f.kms.calls() - before,
                60 / RETRY_PAUSE.as_secs(),
                "{kind}, kept: {kept}"
            );
            assert_eq!(f.cache.failing("acme"), Some(kind));
        }
    }
}

#[test]
fn a_use_during_the_pause_says_that_it_made_no_call() {
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    f.kms.inner.fail_all(Some(WrapErrorKind::CredentialRefused));
    let first = f.get(&k).unwrap_err();
    assert!(!first.detail().contains("no call"), "{first}");
    let e = f.get(&k).unwrap_err();
    assert_eq!(e.class(), ErrorClass::Credential);
    assert!(e.detail().contains("this use made no call"), "{e}");
    assert!(e.detail().contains(first.detail()), "{e}");
}

#[test]
fn a_pause_is_one_tenants_and_covers_all_its_keys() {
    let f = Fixture::new();
    let a = f.key("acme", "dek-1");
    let a2 = f.key("acme", "dek-2");
    let b = f.key("beta", "dek-1");
    f.kms
        .inner
        .fail_tenant("acme", Some(WrapErrorKind::Unavailable));
    assert!(f.get(&a).is_err());
    assert!(f.get(&a2).is_err());
    assert_eq!(f.kms.calls(), 1);
    f.ok(&b);
    assert_eq!(f.kms.calls(), 2);
}

/// A row the service gives no valid answer for pauses itself only: used without end, it does
/// not keep the tenant's good keys from being refreshed.
#[test]
fn a_row_with_a_bad_answer_does_not_pause_the_others() {
    let f = Fixture::new();
    let good = f.key("acme", "dek-1");
    let broken = f.key("acme", "dek-2");
    f.ok(&good);
    let go = f.kms.hold();
    go.send(Then::Fail(WrapErrorKind::BadResponse)).unwrap();
    assert!(f.get(&broken).is_err());
    assert_eq!(f.kms.calls(), 2);
    for _ in 0..10 {
        assert_eq!(
            f.get(&broken).unwrap_err().kind(),
            WrapErrorKind::BadResponse
        );
    }
    assert_eq!(f.kms.calls(), 2, "the broken row is paused");
    f.clock.advance(CACHE);
    let go = f.kms.hold();
    go.send(Then::Fail(WrapErrorKind::BadResponse)).unwrap();
    assert!(f.get(&broken).is_err());
    let h = f.ok(&good);
    assert_eq!(f.kms.calls(), 4);
    assert_eq!(f.cache.answered_at(&h), Some(f.clock.now()));
}

/// An answer that is not valid ends the tenant's pause only when it answers the one call let
/// through: another call began before the failure that set the pause.
#[test]
fn a_bad_answer_does_not_end_a_pause_set_meanwhile() {
    let f = Fixture::new();
    let [bad, down, bad_too, good, good_too] =
        ["dek-1", "dek-2", "dek-3", "dek-4", "dek-5"].map(|id| f.key("acme", id));
    std::thread::scope(|s| {
        let go = f.kms.hold();
        let slow = s.spawn(|| f.get(&bad));
        f.kms.wait_for_calls(1);
        f.kms
            .hold()
            .send(Then::Fail(WrapErrorKind::Unavailable))
            .unwrap();
        assert!(f.get(&down).is_err());
        go.send(Then::Fail(WrapErrorKind::BadResponse)).unwrap();
        assert!(slow.join().unwrap().is_err());
    });
    assert_eq!(f.kms.calls(), 2);
    let e = f.get(&good).unwrap_err();
    assert_eq!(e.kind(), WrapErrorKind::Unavailable);
    assert_eq!(f.kms.calls(), 2, "still paused");
    // The one call after the pause: any answer to it shows that the service is back.
    f.clock.advance(RETRY_PAUSE);
    f.kms
        .hold()
        .send(Then::Fail(WrapErrorKind::BadResponse))
        .unwrap();
    assert!(f.get(&bad_too).is_err());
    // So the others need not take turns.
    std::thread::scope(|s| {
        let go = f.kms.hold();
        let slow = s.spawn(|| f.ok(&good));
        f.kms.wait_for_calls(4);
        f.ok(&good_too);
        go.send(Then::Answer).unwrap();
        slow.join().unwrap();
    });
    assert_eq!(f.kms.calls(), 5);
}

#[test]
fn after_the_pause_one_call_is_let_through() {
    let f = Fixture::new();
    let keys: Vec<Key> = (0..8).map(|i| f.key("acme", &format!("dek-{i}"))).collect();
    let never_cached = f.key("acme", "dek-new");
    for k in &keys {
        f.ok(k);
    }
    f.clock.advance(CACHE);
    f.kms.inner.fail_all(Some(WrapErrorKind::Unavailable));
    f.ok(&keys[0]);
    let calls = f.kms.calls();
    f.clock.advance(RETRY_PAUSE);
    std::thread::scope(|s| {
        let go = f.kms.hold();
        let probe = s.spawn(|| f.ok(&keys[0]));
        f.kms.wait_for_calls(usize::try_from(calls).unwrap() + 1);
        // While it is under way no other key makes a call: kept keys are served, and a key
        // with nothing kept is refused.
        for k in &keys[1..] {
            f.ok(k);
        }
        assert!(f.get(&never_cached).is_err());
        assert_eq!(f.kms.calls(), calls + 1);
        // Its own key is served too, and does not wait for it.
        f.ok(&keys[0]);
        assert_eq!(f.kms.calls(), calls + 1);
        f.kms.inner.fail_all(None);
        go.send(Then::Answer).unwrap();
        probe.join().unwrap();
    });
    // It answered: the others are asked for again at once.
    f.ok(&never_cached);
    for k in &keys {
        f.ok(k);
    }
    assert_eq!(f.kms.calls(), calls + 1 + 1 + 7);
    assert_eq!(f.cache.failing("acme"), None);
}

#[test]
fn a_pause_does_not_stretch_the_bound() {
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    let h = f.ok(&k);
    f.kms.inner.fail_all(Some(WrapErrorKind::Unavailable));
    f.clock.advance(BOUND - SEC);
    f.ok(&k);
    assert_eq!(f.kms.calls(), 2);
    f.clock.advance(SEC);
    // Still in the pause, and at the bound: the key is gone.
    let e = f.get(&k).unwrap_err();
    assert!(e.detail().contains("no call"), "{e}");
    assert_eq!(f.kms.calls(), 2);
    assert!(!f.cache.is_current(&h));
    assert_eq!(f.cache.cached_keys("acme"), 0);
}

#[test]
fn what_ends_a_pause() {
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    let fail = |kind| {
        f.kms.inner.fail_all(Some(kind));
        assert!(f.get(&k).is_err());
        f.kms.inner.fail_all(None);
    };
    // Nothing yet.
    fail(WrapErrorKind::Unavailable);
    assert!(f.get(&k).is_err());
    // Another good answer of the key service.
    f.cache.service_answered("acme");
    f.ok(&k);
    // A forget.
    f.cache.forget_tenant("acme");
    fail(WrapErrorKind::Unavailable);
    f.cache.forget_tenant("acme");
    f.ok(&k);
    f.cache.forget_tenant("acme");
    // Its own time, also when only the wall clock moved.
    fail(WrapErrorKind::Unavailable);
    f.clock.advance(RETRY_PAUSE - Duration::from_millis(1));
    assert!(f.get(&k).is_err());
    f.clock.wall_back(2 * RETRY_PAUSE);
    f.ok(&k);
    f.cache.forget_tenant("acme");
    // A withdrawal is an answer: it pauses nothing.
    fail(WrapErrorKind::KeyDenied);
    f.ok(&k);
}

/// A caller whose deadline had passed already learns nothing about the service.
#[test]
fn a_call_without_time_pauses_nothing() {
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    f.kms.inner.fail_all(Some(WrapErrorKind::Timeout));
    assert!(f.get_by(&k, Instant::now()).is_err());
    assert_eq!(f.cache.failing("acme"), None);
    f.kms.inner.fail_all(None);
    f.ok(&k);
}

/// Many threads, keys, failures, panics and forgets at once: every use ends, with the right
/// key or an error, and nothing is left under way.
#[test]
fn nothing_is_left_under_way() {
    let f = Fixture::new();
    let keys: Vec<Key> = (0..4)
        .map(|i| f.key(["acme", "beta"][i % 2], &format!("dek-{i}")))
        .collect();
    std::thread::scope(|s| {
        for t in 0..8usize {
            let (f, keys) = (&f, &keys);
            s.spawn(move || {
                for i in 0..1500usize {
                    let n = i * 31 + t * 17;
                    match n % 23 {
                        0 => drop(f.cache.forget_tenant("acme")),
                        1 => f.kms.inner.fail_all(Some(WrapErrorKind::Unavailable)),
                        2 => f.kms.inner.fail_all(Some(WrapErrorKind::KeyDisabled)),
                        3..=6 => f.kms.inner.fail_all(None),
                        7 => f.clock.advance(SEC),
                        8 => f.kms.hold().send(Then::Panic).unwrap(),
                        9 => drop(f.cache.sweep()),
                        _ => {}
                    }
                    let k = &keys[n % 4];
                    if let Ok(Ok(h)) = catch_unwind(AssertUnwindSafe(|| f.get(k))) {
                        assert_eq!(h.expose(), &k.bytes);
                    }
                }
            });
        }
    });
    for t in ["acme", "beta"] {
        assert_eq!(f.cache.under_way(t), 0, "{t}");
        f.cache.forget_tenant(t);
    }
    assert_eq!(f.cache.tenants(), 0);
    f.kms.script.lock().unwrap().clear();
    f.kms.inner.fail_all(None);
    for k in &keys {
        f.ok(k);
    }
}

/// A use that waits for the call another made for the same row as one that may be damaged takes
/// its refusal for a withdrawal, as it would its own call's.
#[test]
fn a_use_that_waited_for_a_refused_row_withdraws() {
    for confirms in [false, true] {
        let f = Fixture::new();
        let (k, other) = (f.key("acme", "dek-1"), f.key("acme", "dek-2"));
        f.ok(&other);
        std::thread::scope(|s| {
            let go = f.kms.hold();
            let reads = s.spawn(|| f.cache.unwrap_row(&f.kms, &k.wrapped, &k.ctx, soon()));
            f.wait_until_under_way(1);
            let uses = s.spawn(|| match confirms {
                true => f.cache.confirm(&f.kms, &k.wrapped, &k.ctx, soon()),
                false => f.get(&k),
            });
            f.wait_until_under_way(2);
            go.send(Then::Fail(WrapErrorKind::KeyDisabled)).unwrap();
            for t in [reads, uses] {
                let e = t.join().unwrap().unwrap_err();
                assert_eq!(e.kind(), WrapErrorKind::KeyDisabled);
            }
        });
        assert_eq!(f.cache.cached_keys("acme"), 0, "{confirms}");
    }
}

/// A request that finds another's call for a key that is only asked about, and not kept, asks for
/// the key itself.
#[test]
fn a_use_that_waited_for_a_key_that_is_not_kept_asks_itself() {
    let f = Fixture::new();
    let k = f.key("acme", "dek-1");
    std::thread::scope(|s| {
        let go = f.kms.hold();
        let asks = s.spawn(|| f.cache.unwrap_anew(&f.kms, &k.wrapped, &k.ctx, soon()));
        f.wait_until_under_way(1);
        let uses = s.spawn(|| f.ok(&k));
        f.wait_until_under_way(2);
        go.send(Then::Answer).unwrap();
        assert!(!f.cache.is_current(&asks.join().unwrap().unwrap()));
        assert!(f.cache.is_current(&uses.join().unwrap()));
    });
    assert_eq!(f.kms.calls(), 2);
}

/// Requests that begin together have deadlines that lie a moment apart. The one whose time is over
/// first begins no other call to a backend that does not come back.
#[test]
fn a_request_whose_time_ends_just_before_the_calls_own_pauses_the_tenant() {
    let f = Fixture::new();
    let (k, other) = (f.key("acme", "dek-1"), f.key("acme", "dek-2"));
    let first = Instant::now() + Duration::from_millis(100);
    let of_the_call = first + Duration::from_millis(100);
    std::thread::scope(|s| {
        let go = f.kms.hold();
        let leader = s.spawn(|| f.get_by(&k, of_the_call));
        f.kms.wait_for_calls(1);
        let e = f.get_by(&k, first).unwrap_err();
        assert_eq!(e.kind(), WrapErrorKind::Timeout);
        assert_eq!(f.get(&other).unwrap_err().kind(), WrapErrorKind::Timeout);
        assert_eq!(f.kms.calls(), 1);
        // A good answer that comes all the same ends the pause.
        go.send(Then::Answer).unwrap();
        leader.join().unwrap().unwrap();
        f.ok(&other);
    });
}

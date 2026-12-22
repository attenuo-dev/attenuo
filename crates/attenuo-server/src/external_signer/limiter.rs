//! The limit on how many signatures a key service is asked for (ADR-0041 section 3): one
//! token bucket, shared by every signer that holds a [`Share`] of the same [`Limiter`].
//!
//! The bucket holds at most one second's worth of slots and fills at `rate` slots a second,
//! so in any span of `t` seconds at most `rate * (1 + t)` requests are sent. Every request
//! takes one slot, a retry included.
//!
//! - **The audit reserve.** One fifth of the rate, at least [`MIN_RESERVE`]. A token
//!   signature takes a slot only when the reserve is left whole after it; an audit signature
//!   takes any slot, and waits for the next one when there is none. So token load, however
//!   large, never stops the audit log from being signed.
//! - **Tenant shares.** What is not reserved is split evenly between the tenants registered
//!   now. Each earns credit at its even part, up to one second of it (at least one slot). A
//!   tenant with credit spends it. One without may still take a slot nobody holds credit for,
//!   which is how the part of an idle tenant is lent out: the idle tenant's credit is full,
//!   and what keeps coming in is free for the others. The credit itself is never lent, so a
//!   tenant that comes back finds it, whatever the others asked for meanwhile.
//!
//! What the shares promise holds while there are at least as many unreserved slots a second
//! as tenants, and while the audit log signs no more than its reserve; past that, tenants
//! with credit compete for what is left.
//!
//! All sums are whole numbers of billionths of a slot, so nothing drifts, and what is rounded
//! is rounded down.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use attenuo_token::SignatureClass;

/// One slot, in the units the bucket counts in. As there are as many of them as nanoseconds
/// in a second, `rate` slots a second are `rate` units a nanosecond.
const SLOT: u64 = 1_000_000_000;

/// The least the audit log is kept, in slots a second.
const MIN_RESERVE: u32 = 2;

/// The least `max_signatures_per_second`: with the reserve of [`MIN_RESERVE`] it leaves three
/// slots for tokens, which is what a start asks for at once (the self-test's two signatures
/// and the secret material). A lower rate could never start, and at the reserve itself it
/// would leave the token class nothing at all.
pub(crate) const MIN_RATE: u32 = 5;

/// The time, and waiting for it, so that tests move it by hand.
pub(super) trait Time: Send + Sync {
    fn now(&self) -> Instant;
    fn sleep(&self, d: Duration);
}

/// The system's time.
pub(super) struct SystemTime;

impl Time for SystemTime {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn sleep(&self, d: Duration) {
        std::thread::sleep(d);
    }
}

/// The bucket. See the module's docs.
pub(super) struct Limiter {
    rate: u32,
    time: Arc<dyn Time>,
    bucket: Mutex<Bucket>,
}

struct Bucket {
    /// The slots in the bucket, in units of 1 / [`SLOT`].
    level: u64,
    /// When it was last filled.
    at: Instant,
    /// The tenants registered now.
    tenants: BTreeMap<String, Tenant>,
}

/// One tenant's part of what is not reserved.
#[derive(Default)]
struct Tenant {
    /// What it may take whatever the other tenants ask for, in units of 1 / [`SLOT`].
    credit: u64,
    /// The [`Share`]s held for it (two while its keys are being replaced).
    holders: usize,
}

impl Limiter {
    /// A full bucket of `rate` slots a second. `rate` below [`MIN_RATE`] is the caller's to
    /// refuse.
    pub(super) fn new(rate: u32, time: Arc<dyn Time>) -> Arc<Self> {
        let at = time.now();
        Arc::new(Self {
            rate,
            time,
            bucket: Mutex::new(Bucket {
                level: u64::from(rate) * SLOT,
                at,
                tenants: BTreeMap::new(),
            }),
        })
    }

    /// A part of the limiter for `tenant`, registered until the last share of that name is
    /// dropped. It starts with no credit, so registering again and again gains nothing.
    pub(super) fn share(self: &Arc<Self>, tenant: &str) -> Share {
        let mut bucket = self.lock();
        self.fill(&mut bucket);
        bucket.tenants.entry(tenant.to_owned()).or_default().holders += 1;
        // The others' parts are smaller from now on.
        self.fill(&mut bucket);
        drop(bucket);
        Share {
            limiter: Arc::clone(self),
            tenant: tenant.to_owned(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Bucket> {
        self.bucket.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What is kept for the audit log: a fifth of the rate, rounded up.
    fn reserve(&self) -> u64 {
        u64::from(self.rate.div_ceil(5).max(MIN_RESERVE)) * SLOT
    }

    /// What is left for tokens, of a full bucket and of each second.
    fn unreserved(&self) -> u64 {
        (u64::from(self.rate) * SLOT).saturating_sub(self.reserve())
    }

    /// Add what came in since the last time, to the bucket and to each tenant's credit.
    fn fill(&self, bucket: &mut Bucket) {
        let now = self.time.now();
        // A second fills everything, so a longer time is no different (and cannot overflow).
        let elapsed = now
            .saturating_duration_since(bucket.at)
            .min(Duration::from_secs(1));
        let nanos = u64::try_from(elapsed.as_nanos()).unwrap_or(SLOT);
        bucket.at = bucket.at.max(now);
        let rate = u64::from(self.rate);
        bucket.level = (bucket.level + nanos * rate).min(rate * SLOT);
        let Some(count) = u64::try_from(bucket.tenants.len()).ok().filter(|n| *n > 0) else {
            return;
        };
        let unreserved = self.unreserved();
        let earned = u128::from(unreserved) * u128::from(nanos) / u128::from(SLOT * count);
        let earned = u64::try_from(earned).unwrap_or(u64::MAX);
        let most = (unreserved / count).max(SLOT);
        for t in bucket.tenants.values_mut() {
            t.credit = t.credit.saturating_add(earned).min(most);
        }
    }

    /// Take a slot for a token signature of `tenant`, or none.
    fn take_token(&self, tenant: &str) -> bool {
        let mut bucket = self.lock();
        self.fill(&mut bucket);
        let bucket = &mut *bucket;
        let Some(left) = bucket.level.checked_sub(SLOT) else {
            return false;
        };
        if left < self.reserve() {
            return false;
        }
        let others = bucket
            .tenants
            .iter()
            .filter(|(name, _)| name.as_str() != tenant)
            .fold(0u64, |sum, (_, t)| sum.saturating_add(t.credit));
        let Some(own) = bucket.tenants.get_mut(tenant) else {
            return false;
        };
        if own.credit >= SLOT {
            own.credit -= SLOT;
        } else {
            // A full bucket always has one slot to lend. With more tenants than unreserved
            // slots their credits can add up to more than there is, and would otherwise keep
            // each other from ever borrowing.
            let kept = others.min(self.unreserved().saturating_sub(SLOT));
            if left < self.reserve() + kept {
                return false;
            }
            // What it had saved goes with the slot it borrows. Kept, it would soon make a whole
            // slot more than the bucket holds for the credits, at another tenant's cost.
            own.credit = 0;
        }
        bucket.level = left;
        true
    }

    /// Take any slot for an audit signature, waiting for one until `deadline`. How long it
    /// waited, or `None` when no slot comes in time (it does not wait then).
    fn take_audit(&self, deadline: Instant) -> Option<Duration> {
        let mut waited = Duration::ZERO;
        loop {
            let next = {
                let mut bucket = self.lock();
                self.fill(&mut bucket);
                if let Some(left) = bucket.level.checked_sub(SLOT) {
                    bucket.level = left;
                    return Some(waited);
                }
                let missing = SLOT - bucket.level;
                Duration::from_nanos(missing.div_ceil(u64::from(self.rate.max(1))))
            };
            if next > deadline.saturating_duration_since(self.time.now()) {
                return None;
            }
            self.time.sleep(next);
            waited += next;
        }
    }
}

/// A tenant's part of a [`Limiter`], for as long as it is held.
pub(crate) struct Share {
    limiter: Arc<Limiter>,
    tenant: String,
}

impl Share {
    /// Take a slot for one request to the key service: how long it took to get one, or `None`
    /// when there is none. A token signature never waits; an audit signature waits until
    /// `deadline` at most.
    pub(super) fn take(&self, class: SignatureClass, deadline: Instant) -> Option<Duration> {
        match class {
            SignatureClass::Token => self
                .limiter
                .take_token(&self.tenant)
                .then_some(Duration::ZERO),
            SignatureClass::Audit => self.limiter.take_audit(deadline),
        }
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        let mut bucket = self.limiter.lock();
        // What came in until now came in with the tenant registered.
        self.limiter.fill(&mut bucket);
        if let Some(t) = bucket.tenants.get_mut(&self.tenant) {
            t.holders -= 1;
            if t.holders == 0 {
                bucket.tenants.remove(&self.tenant);
            }
        }
    }
}

/// A clock moved by hand; sleeping moves it.
#[cfg(test)]
pub(super) struct ManualTime {
    start: Instant,
    nanos: std::sync::atomic::AtomicU64,
}

#[cfg(test)]
impl ManualTime {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            start: Instant::now(),
            nanos: Default::default(),
        })
    }

    pub(super) fn advance(&self, d: Duration) {
        let n = u64::try_from(d.as_nanos()).unwrap();
        self.nanos.fetch_add(n, std::sync::atomic::Ordering::SeqCst);
    }

    /// The time since the start.
    pub(super) fn passed(&self) -> Duration {
        Duration::from_nanos(self.nanos.load(std::sync::atomic::Ordering::SeqCst))
    }
}

#[cfg(test)]
impl Time for ManualTime {
    fn now(&self) -> Instant {
        self.start + self.passed()
    }
    fn sleep(&self, d: Duration) {
        self.advance(d);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use SignatureClass::{Audit, Token};

    fn limiter(rate: u32) -> (Arc<Limiter>, Arc<ManualTime>) {
        let time = ManualTime::new();
        (Limiter::new(rate, time.clone()), time)
    }

    /// How many slots `share` gets of `class` right now, without waiting.
    fn drain(share: &Share, class: SignatureClass) -> usize {
        let now = share.limiter.time.now();
        std::iter::from_fn(|| share.take(class, now))
            .take(10_000)
            .count()
    }

    #[test]
    fn the_reserve_is_a_fifth_and_at_least_two() {
        for (rate, reserve) in [(5, 2), (10, 2), (11, 3), (50, 10), (u32::MAX, 858_993_459)] {
            let (l, _) = limiter(rate);
            assert_eq!(l.reserve(), reserve * SLOT, "{rate}");
            assert_eq!(l.unreserved() + l.reserve(), u64::from(rate) * SLOT);
        }
        // The lowest rate leaves what a start signs at once, and the reserve beside it.
        let (l, _) = limiter(MIN_RATE);
        let s = l.share("a");
        assert_eq!(drain(&s, Token), 3);
        assert_eq!(drain(&s, Audit), 2);
    }

    #[test]
    fn tokens_leave_the_reserve_and_are_refused_at_once() {
        let (l, time) = limiter(10);
        let s = l.share("a");
        let far = time.now() + Duration::from_secs(60);
        assert_eq!(drain(&s, Token), 8);
        assert_eq!(s.take(Token, far), None);
        assert_eq!(time.passed(), Duration::ZERO, "a token signature waited");
        assert_eq!(drain(&s, Audit), 2);
        // While the reserve is being filled again, tokens still get nothing.
        time.advance(Duration::from_millis(200));
        assert_eq!(s.take(Token, far), None);
        time.advance(Duration::from_millis(100));
        assert_eq!(drain(&s, Token), 1);
        // Idle for long: one second's worth, no more.
        time.advance(Duration::from_secs(3600));
        assert_eq!(drain(&s, Token), 8);
        assert_eq!(drain(&s, Audit), 2);
    }

    #[test]
    fn an_audit_signature_waits_for_the_next_slot_and_not_past_its_deadline() {
        let (l, time) = limiter(10);
        let s = l.share("a");
        assert_eq!(drain(&s, Audit), 10);
        // The next slot is 100 ms away.
        let soon = time.now() + Duration::from_millis(99);
        assert_eq!(s.take(Audit, soon), None);
        assert_eq!(time.passed(), Duration::ZERO, "it waited for nothing");
        let enough = time.now() + Duration::from_millis(100);
        assert_eq!(s.take(Audit, enough), Some(Duration::from_millis(100)));
        assert_eq!(time.passed(), Duration::from_millis(100));
    }

    /// One tenant at its share cannot take another's credit, and the audit reserve is lent to
    /// neither.
    #[test]
    fn a_tenant_at_its_share_leaves_the_others_theirs() {
        let (l, time) = limiter(10);
        let (a, b) = (l.share("a"), l.share("b"));
        time.advance(Duration::from_secs(1));
        assert_eq!(drain(&a, Token), 4);
        assert_eq!(drain(&b, Token), 4);
        assert_eq!(drain(&a, Token) + drain(&b, Token), 0);
        assert_eq!(drain(&a, Audit), 2);
        // A greedy tenant for ten seconds: the other still gets its whole part whenever it asks.
        time.advance(Duration::from_secs(1));
        let mut got = 0;
        for i in 0..100 {
            time.advance(Duration::from_millis(100));
            drain(&a, Token);
            if i % 10 == 9 {
                got += drain(&b, Token);
            }
        }
        assert_eq!(got, 40, "10 s at 4 a second");
    }

    /// Whatever the tenants asked for before, one with credit for `k` slots gets `k` at once
    /// while the audit log leaves its reserve alone. A borrower that kept the part of a slot it
    /// had saved would soon take one that the credit of another counts on.
    #[test]
    fn a_tenant_with_credit_gets_all_of_it() {
        for (rate, tenants) in [(10, 2), (10, 3), (20, 5), (50, 7)] {
            let (l, time) = limiter(rate);
            let all: Vec<Share> = (0..tenants).map(|i| l.share(&format!("t{i}"))).collect();
            // A fixed run of numbers that look random (xorshift), so a failure repeats.
            let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
            let mut next = |below: u64| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed % below
            };
            for step in 0..20_000 {
                time.advance(Duration::from_millis(next(120)));
                let who = usize::try_from(next(tenants)).unwrap();
                if next(8) > 0 {
                    all[who].take(Token, time.now());
                    continue;
                }
                let credit = {
                    let mut bucket = l.lock();
                    l.fill(&mut bucket);
                    bucket.tenants[&format!("t{who}")].credit / SLOT
                };
                for slot in 0..credit {
                    assert!(
                        all[who].take(Token, time.now()).is_some(),
                        "rate {rate}, {tenants} tenants, step {step}: slot {slot} of {credit}"
                    );
                }
            }
        }
    }

    /// What an idle tenant does not use is lent out: a single busy tenant of two gets the whole
    /// rate, not half of it.
    #[test]
    fn an_unused_share_is_lent_out() {
        for tenants in [2, 30] {
            let (l, time) = limiter(10);
            let all: Vec<Share> = (0..tenants).map(|i| l.share(&format!("t{i}"))).collect();
            time.advance(Duration::from_secs(1));
            drain(&all[0], Token);
            let mut got = 0;
            for _ in 0..100 {
                time.advance(Duration::from_millis(100));
                got += drain(&all[0], Token);
            }
            assert!((99..=100).contains(&got), "{tenants} tenants: {got}");
        }
    }

    /// Tenants come and go while others sign: a share that is dropped is free for the rest, a
    /// new one takes part at once, and coming back again and again gains nothing.
    #[test]
    fn a_tenant_registered_or_dropped_changes_the_shares() {
        let (l, time) = limiter(10);
        let a = l.share("a");
        time.advance(Duration::from_secs(1));
        {
            let b = l.share("b");
            // Halved at once: `a` had credit for 8.
            assert_eq!(drain(&a, Token), 8 - drain(&b, Token));
        }
        assert_eq!(l.lock().tenants.len(), 1);
        time.advance(Duration::from_secs(1));
        assert_eq!(drain(&a, Token), 8);
        // Two holders of one name are one tenant, until both are gone.
        let (b1, b2) = (l.share("b"), l.share("b"));
        assert_eq!(l.lock().tenants.len(), 2);
        drop(b1);
        assert_eq!(l.lock().tenants.len(), 2);
        drop(b2);
        assert_eq!(l.lock().tenants.len(), 1);
        // Registering anew gives no slots.
        let got: usize = (0..50).map(|_| drain(&l.share("c"), Token)).sum();
        assert_eq!(got, 0);
    }

    /// Many threads, tenants that come and go among them, and a clock moved between rounds: in
    /// no span of rounds do they get more than the rate allows, tokens never touch the
    /// reserve, and nothing is lost either.
    #[test]
    fn threads_together_never_get_more_than_the_rate() {
        const RATE: u32 = 40;
        const THREADS: usize = 8;
        const ROUNDS: usize = 60;
        const STEP: Duration = Duration::from_millis(125);
        let (l, time) = limiter(RATE);
        let granted: Vec<[AtomicU64; 2]> = (0..ROUNDS).map(|_| Default::default()).collect();
        let barrier = std::sync::Barrier::new(THREADS + 1);
        std::thread::scope(|scope| {
            for t in 0..THREADS {
                let (l, granted, barrier, time) = (&l, &granted, &barrier, &time);
                scope.spawn(move || {
                    let steady = l.share(&format!("t{}", t % 3));
                    for round in granted {
                        barrier.wait();
                        let now = time.now();
                        for i in 0..40 {
                            // Every other thread also makes a tenant for a moment.
                            let passing = (t % 2 == 0).then(|| l.share(&format!("p{t}")));
                            let share = passing.as_ref().unwrap_or(&steady);
                            if share.take(Token, now).is_some() {
                                round[1].fetch_add(1, Ordering::SeqCst);
                            }
                            // One thread also signs the audit log now and then.
                            if t == 0 && i % 8 == 0 {
                                if let Some(waited) = steady.take(Audit, now) {
                                    assert_eq!(waited, Duration::ZERO);
                                    round[0].fetch_add(1, Ordering::SeqCst);
                                }
                            }
                        }
                        barrier.wait();
                    }
                });
            }
            for _ in 0..ROUNDS {
                barrier.wait();
                barrier.wait();
                time.advance(STEP);
            }
        });
        let count = |r: &[AtomicU64; 2]| r[0].load(Ordering::SeqCst) + r[1].load(Ordering::SeqCst);
        let per_step = u64::from(RATE) / 8;
        for from in 0..ROUNDS {
            for to in from..ROUNDS {
                let sum: u64 = granted[from..=to].iter().map(count).sum();
                let most = u64::from(RATE) + per_step * u64::try_from(to - from).unwrap();
                assert!(sum <= most, "rounds {from} to {to}: {sum} > {most}");
            }
        }
        let first_tokens = granted[0][1].load(Ordering::SeqCst);
        assert!(
            first_tokens <= 32,
            "tokens took the reserve: {first_tokens}"
        );
        // Demand was far above the rate, so the bucket never overflowed: all of it was used.
        let total: u64 = granted.iter().map(count).sum();
        let all = u64::from(RATE) + per_step * u64::try_from(ROUNDS - 1).unwrap();
        assert!(total + 8 >= all, "{total} of {all}");
    }
}

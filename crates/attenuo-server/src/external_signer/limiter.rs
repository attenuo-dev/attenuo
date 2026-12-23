//! The limit on how many signatures a key service is asked for (ADR-0041 section 3): one
//! token bucket, shared by every signer that holds a [`Share`] of the same [`Limiter`].
//!
//! The server has one limiter for its connection to the key service, made at its start and
//! kept until it ends: the signers come and go with the reloads, the limiter stays, so a
//! reload hands out no new full bucket and takes no tenant's credit. The limit itself can
//! change ([`Limiter::set_rate`]), and can be absent: every signer has a share either way, so
//! a limit set by a reload holds for the signers that are already there.
//!
//! The bucket holds at most one second's worth of slots and fills at `rate` slots a second,
//! so in any span of `t` seconds at most `rate * (1 + t)` requests are sent, and the
//! [`CREDIT_LINE`] slots a keys reload of the platform may owe (below), with the higher of the
//! two rates when the limit was changed in that span. Every request takes one slot, a retry
//! included.
//!
//! - **The audit reserve.** One fifth of the rate, at least [`MIN_RESERVE`]. A token
//!   signature takes a slot only when the reserve is left whole after it; an audit signature
//!   takes any slot, and waits for the next one when there is none. So token load, however
//!   large, never stops the audit log from being signed.
//! - **Tenant shares.** What is not reserved is split evenly between the tenants that count
//!   now (below). Each earns credit at its even part, up to one second of it (at least one
//!   slot). A tenant with credit spends it. One without may still take a slot nobody holds credit for,
//!   which is how the part of an idle tenant is lent out: the idle tenant's credit is full,
//!   and what keeps coming in is free for the others. The credit itself is never lent, so a
//!   tenant that comes back finds it, whatever the others asked for meanwhile.
//! - **Who counts.** A tenant with a [`Share`] held for it, however many are, which counts
//!   once. Once the server has said which tenants sign with their keys in force
//!   ([`Limiter::set_signing`]), only those: the signer a tenant had before it was removed may
//!   live on in a request, and makes the others' parts no smaller. A share that does not count
//!   has no credit, and is lent slots as any tenant without credit is.
//! - **A tenant's signer being connected** ([`Share::connecting`]) signs its self-test, two
//!   signatures, before anything depends on it. It takes the slots of both at once, so that of
//!   many tenants read together none takes one and then fails for the other, and waits for them
//!   as long as the read of the tenant's key may take. It may use the reserve but for one slot,
//!   so token load does not stop a reload, and the audit log never waits for it longer than for
//!   one slot. What it takes comes off the tenant's own credit first.
//! - **The platform's own signer being connected** (`default` or `platform`: a start, a takeover
//!   or a keys reload by an admin) gets its self-test signed whatever the audit log asks for:
//!   the reload may be what raises a limit that is too low, or what replaces a key that must go.
//!   When there is no slot for it, it owes one, and the next to come in pays for it, before
//!   anyone gets another. It may owe [`CREDIT_LINE`] at once, and that line comes back at half
//!   the rate, so reloads sent one after another never take more than half of what comes in: the
//!   audit log waits for its next slot at most `(CREDIT_LINE + 1) / rate` seconds after one
//!   reload (0.6 s at the lowest limit), and twice that whatever is sent. One signature may
//!   take 2.1 s with the default timeouts; only a `timeout_ms` and `max_attempts` that leave it
//!   less than that wait can make a checkpoint fail for it, and the next one is tried again.
//!
//! What the shares promise holds while there are at least as many unreserved slots a second
//! as tenants ([`Limiter::crowded`] says when there are not), and while the audit log signs no
//! more than its reserve; past that, tenants with credit compete for what is left.
//!
//! All sums are whole numbers of billionths of a slot, so nothing drifts, and what is rounded
//! is rounded down.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use attenuo_token::SignatureClass;

/// One slot, in the units the bucket counts in. As there are as many of them as nanoseconds
/// in a second, `rate` slots a second are `rate` units a nanosecond.
const SLOT: u64 = 1_000_000_000;

/// The least the audit log is kept, in slots a second.
const MIN_RESERVE: u32 = 2;

/// The signatures of one self-test ([`attenuo_token::Issuer::self_test`]).
const SELF_TEST: u64 = 2;

/// How many slots the platform's own signer may owe while it is connected: its self-test.
const CREDIT_LINE: u64 = SELF_TEST;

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
pub struct Limiter {
    time: Arc<dyn Time>,
    bucket: Mutex<Bucket>,
}

struct Bucket {
    /// The slots of a second; `None` for no limit.
    rate: Option<u32>,
    /// The slots in the bucket, in units of 1 / [`SLOT`].
    level: u64,
    /// What the platform's own signers took before it came in; the bucket is empty while any
    /// is owed.
    owed: u64,
    /// What they may still take that way, up to [`CREDIT_LINE`] slots.
    line: u64,
    /// When it was last filled.
    at: Instant,
    /// The tenants a [`Share`] is held for now.
    tenants: BTreeMap<String, Tenant>,
    /// The tenants whose keys in force sign here, once the server said so
    /// ([`Limiter::set_signing`]); before that every tenant with a share counts.
    signing: Option<BTreeSet<String>>,
    /// The tenants whose tokens would be signed here if each had its keys, once the server said
    /// so ([`Limiter::set_signing`]).
    wanted: Option<usize>,
    /// What [`Limiter::crowded_anew`] answered last.
    said: Option<Crowded>,
}

/// What is kept for the audit log of `rate` slots: a fifth, rounded up.
fn reserve(rate: u32) -> u64 {
    u64::from(rate.div_ceil(5).max(MIN_RESERVE)) * SLOT
}

/// What is left for tokens of `rate` slots, of a full bucket and of each second.
fn unreserved(rate: u32) -> u64 {
    (u64::from(rate) * SLOT).saturating_sub(reserve(rate))
}

impl Bucket {
    /// Whether the tenant `name` gets a part of what is not reserved.
    fn counts(&self, name: &str) -> bool {
        self.signing.as_ref().is_none_or(|s| s.contains(name))
    }

    /// The tenants that get a part.
    fn counted(&self) -> usize {
        self.tenants.keys().filter(|n| self.counts(n)).count()
    }

    /// Add what came in until `now` to the bucket, and to the credit of each tenant that
    /// counts.
    fn fill(&mut self, now: Instant) {
        // A second fills everything, so a longer time is no different (and cannot overflow).
        let elapsed = now
            .saturating_duration_since(self.at)
            .min(Duration::from_secs(1));
        let nanos = u64::try_from(elapsed.as_nanos()).unwrap_or(SLOT);
        self.at = self.at.max(now);
        let Some(limit) = self.rate else { return };
        let rate = u64::from(limit);
        let came_in = nanos * rate;
        let paid = came_in.min(self.owed);
        self.owed -= paid;
        self.level = (self.level + came_in - paid).min(rate * SLOT);
        self.line = (self.line + came_in / 2).min(CREDIT_LINE * SLOT);
        let count = u64::try_from(self.counted()).unwrap_or(u64::MAX).max(1);
        let unreserved = unreserved(limit);
        let earned =
            u128::from(unreserved) * u128::from(nanos) / (u128::from(SLOT) * u128::from(count));
        let earned = u64::try_from(earned).unwrap_or(u64::MAX);
        let most = (unreserved / count).max(SLOT);
        let signing = self.signing.as_ref();
        for (name, t) in &mut self.tenants {
            t.credit = if signing.is_none_or(|s| s.contains(name)) {
                t.credit.saturating_add(earned).min(most)
            } else {
                0
            };
        }
    }
}

/// A limit too low for the tenants that sign through it ([`Limiter::crowded`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Crowded {
    /// The limit in force.
    pub(crate) rate: u32,
    /// The signatures a second it leaves for tokens.
    pub(crate) for_tokens: u64,
    /// The tenants whose keys are in Vault, with those that have none in force now.
    pub(crate) tenants: u64,
}

impl Crowded {
    /// The lowest limit that leaves each of the tenants one signature a second.
    fn enough(&self) -> u32 {
        // What tokens get grows by at least one slot with every five of the rate.
        let mut rate = self.rate;
        while unreserved(rate) < self.tenants.saturating_mul(SLOT) && rate < u32::MAX {
            rate += 1;
        }
        rate
    }
}

impl std::fmt::Display for Crowded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "[issuer.vault] max_signatures_per_second = {} leaves {} signatures a second for \
             tokens, and {} tenants have their keys in Vault: they compete for them, so a \
             tenant may be refused a token while others sign, and a takeover, which connects \
             every tenant again, may not get to all of them in its time. {} is the lowest limit \
             that leaves each tenant one a second",
            self.rate,
            self.for_tokens,
            self.tenants,
            self.enough()
        )
    }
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
    /// The limiter of the connection of `vault` (`[issuer.vault]`), full; with no section, or
    /// one that sets no `max_signatures_per_second`, no limit until [`Self::set_rate`] sets one.
    pub(crate) fn of(vault: Option<&crate::config::VaultSignerSection>) -> Arc<Self> {
        #[cfg(test)]
        let time = TEST_TIME
            .with(|t| t.borrow().clone())
            .map_or(Arc::new(SystemTime) as Arc<dyn Time>, |t| t);
        #[cfg(not(test))]
        let time = Arc::new(SystemTime);
        Self::with(vault.and_then(|v| v.max_signatures_per_second), time)
    }

    /// A full bucket of `rate` slots a second. `rate` below [`MIN_RATE`] is the caller's to
    /// refuse.
    #[cfg(test)]
    pub(super) fn new(rate: u32, time: Arc<dyn Time>) -> Arc<Self> {
        Self::with(Some(rate), time)
    }

    fn with(rate: Option<u32>, time: Arc<dyn Time>) -> Arc<Self> {
        let at = time.now();
        Arc::new(Self {
            time,
            bucket: Mutex::new(Bucket {
                rate,
                level: u64::from(rate.unwrap_or(0)) * SLOT,
                owed: 0,
                line: CREDIT_LINE * SLOT,
                at,
                tenants: BTreeMap::new(),
                signing: None,
                wanted: None,
                said: None,
            }),
        })
    }

    /// The limit in force; `None` for none.
    pub(crate) fn rate(&self) -> Option<u32> {
        self.lock().rate
    }

    /// Change the limit to `rate`, below [`MIN_RATE`] the caller's to refuse, or take it away.
    /// The slots there are stay, down to a second's worth of a lower limit, and none are added,
    /// so no span gets more than the higher of the two limits allows. A limit where there was
    /// none starts with a full bucket, as at a start.
    pub(crate) fn set_rate(&self, rate: Option<u32>) {
        let mut bucket = self.lock();
        // What came in until now came in at the rate before.
        self.fill(&mut bucket);
        if let (None, Some(new)) = (bucket.rate, rate) {
            bucket.level = u64::from(new) * SLOT;
            bucket.owed = 0;
        }
        // Each use of the bucket fills it first, which holds the slots and the credits to what
        // a second at this limit gives.
        bucket.rate = rate;
    }

    /// Say which tenants sign here with their keys in force: from now on only they share what
    /// is not reserved, each from its first [`Share`] on. `wanted` is how many there would be if
    /// none was without its keys: what the limit is measured against ([`Self::crowded`]).
    pub(crate) fn set_signing(&self, signing: BTreeSet<String>, wanted: usize) {
        let mut bucket = self.lock();
        self.fill(&mut bucket);
        bucket.signing = Some(signing);
        bucket.wanted = Some(wanted);
        self.fill(&mut bucket);
    }

    /// Why the limit is too low for the tenants whose keys are in Vault, those without keys now
    /// too: it leaves fewer slots a second for tokens than there are tenants. `None` when it is
    /// not, or there is no limit.
    pub(crate) fn crowded(&self) -> Option<Crowded> {
        let bucket = self.lock();
        let rate = bucket.rate?;
        let (for_tokens, tenants) = (
            unreserved(rate) / SLOT,
            u64::try_from(bucket.wanted.unwrap_or_else(|| bucket.counted())).unwrap_or(u64::MAX),
        );
        (for_tokens < tenants).then_some(Crowded {
            rate,
            for_tokens,
            tenants,
        })
    }

    /// [`Self::crowded`], when it is another answer than the last time this was asked: for a
    /// log line when it begins, changes and ends.
    pub(crate) fn crowded_anew(&self) -> Option<Option<Crowded>> {
        let now = self.crowded();
        let before = std::mem::replace(&mut self.lock().said, now);
        (now != before).then_some(now)
    }

    /// The tenants that count now, for tests.
    #[cfg(test)]
    pub(crate) fn counted(&self) -> Vec<String> {
        let bucket = self.lock();
        let counted = bucket.tenants.keys().filter(|n| bucket.counts(n));
        counted.cloned().collect()
    }

    /// The whole slots in the bucket now, for tests.
    #[cfg(test)]
    pub(crate) fn slots(&self) -> u64 {
        let mut bucket = self.lock();
        self.fill(&mut bucket);
        bucket.level / SLOT
    }

    /// A part of the limiter for `tenant`, registered until the last share of that name is
    /// dropped. It starts with no credit, so registering again and again gains nothing.
    pub(crate) fn share(self: &Arc<Self>, tenant: &str) -> Share {
        let mut bucket = self.lock();
        self.fill(&mut bucket);
        bucket.tenants.entry(tenant.to_owned()).or_default().holders += 1;
        // The others' parts are smaller from now on.
        self.fill(&mut bucket);
        drop(bucket);
        Share {
            limiter: Arc::clone(self),
            tenant: tenant.to_owned(),
            connecting: Mutex::new(None),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Bucket> {
        self.bucket.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Add what came in since the last time, to the bucket and to each tenant's credit.
    fn fill(&self, bucket: &mut Bucket) {
        bucket.fill(self.time.now());
    }

    /// What is kept for the audit log at the rate in force.
    #[cfg(test)]
    fn reserve(&self) -> u64 {
        self.rate().map_or(0, reserve)
    }

    /// What is left for tokens at the rate in force.
    #[cfg(test)]
    fn unreserved(&self) -> u64 {
        self.rate().map_or(0, unreserved)
    }

    /// Take a slot for a token signature of `tenant`, or none.
    fn take_token(&self, tenant: &str) -> bool {
        let mut bucket = self.lock();
        self.fill(&mut bucket);
        let bucket = &mut *bucket;
        let Some(rate) = bucket.rate else {
            return true;
        };
        let Some(left) = bucket.level.checked_sub(SLOT) else {
            return false;
        };
        if left < reserve(rate) {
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
            let kept = others.min(unreserved(rate).saturating_sub(SLOT));
            if left < reserve(rate) + kept {
                return false;
            }
            // What it had saved goes with the slot it borrows. Kept, it would soon make a whole
            // slot more than the bucket holds for the credits, at another tenant's cost.
            own.credit = 0;
        }
        bucket.level = left;
        true
    }

    /// Take a slot for the audit log: any there is, waiting for one until `deadline`. How long
    /// it waited, or `None` when no slot comes in time (it does not wait then).
    fn take_audit(&self, deadline: Instant) -> Option<Duration> {
        self.wait_for(deadline, |bucket, rate| {
            if bucket.level >= SLOT {
                bucket.level -= SLOT;
                return Ok(());
            }
            Err((SLOT + bucket.owed - bucket.level).div_ceil(rate))
        })
    }

    /// Take `slots` at once for a signer of `tenant` that is being connected, all but the last
    /// one there is, waiting for them until `deadline` as [`Self::take_audit`] does.
    fn take_connecting(&self, tenant: &str, slots: u64, deadline: Instant) -> Option<Duration> {
        let taken = slots * SLOT;
        self.wait_for(deadline, |bucket, rate| {
            let needed = taken + SLOT;
            if bucket.level < needed {
                return Err((needed + bucket.owed - bucket.level).div_ceil(rate));
            }
            bucket.level -= taken;
            if let Some(own) = bucket.tenants.get_mut(tenant) {
                own.credit = own.credit.saturating_sub(taken);
            }
            Ok(())
        })
    }

    /// Take a slot for a signer of the platform's own that is being connected: any but the last
    /// one there is, else one that is still to come in, as long as the line has one, waiting
    /// for the first of the two until `deadline`.
    fn take_owing(&self, deadline: Instant) -> Option<Duration> {
        self.wait_for(deadline, |bucket, rate| {
            if bucket.level >= 2 * SLOT {
                bucket.level -= SLOT;
                return Ok(());
            }
            let Some(line) = bucket.line.checked_sub(SLOT) else {
                let slot = (2 * SLOT + bucket.owed - bucket.level).div_ceil(rate);
                let line = (2 * (SLOT - bucket.line)).div_ceil(rate);
                return Err(slot.min(line));
            };
            bucket.line = line;
            bucket.owed += SLOT.saturating_sub(bucket.level);
            bucket.level = bucket.level.saturating_sub(SLOT);
            Ok(())
        })
    }

    /// Run `take` on the filled bucket with the rate in force until it takes what it wants,
    /// sleeping as many nanoseconds as it says it needs in between. The time slept in all;
    /// `None`, with no further sleep, when it would go past `deadline`. With no limit there is
    /// nothing to take.
    fn wait_for(
        &self,
        deadline: Instant,
        take: impl Fn(&mut Bucket, u64) -> Result<(), u64>,
    ) -> Option<Duration> {
        let mut waited = Duration::ZERO;
        loop {
            let next = {
                let mut bucket = self.lock();
                self.fill(&mut bucket);
                let Some(rate) = bucket.rate else {
                    return Some(waited);
                };
                match take(&mut bucket, u64::from(rate.max(1))) {
                    Ok(()) => return Some(waited),
                    Err(nanos) => Duration::from_nanos(nanos),
                }
            };
            if next > deadline.saturating_duration_since(self.time.now()) {
                return None;
            }
            self.time.sleep(next);
            waited += next;
        }
    }

    /// Tests: an audit signature that may wait `bound` for its slot.
    #[cfg(test)]
    pub(crate) fn audit_slot(&self, bound: Duration) -> Option<Duration> {
        self.take_audit(self.time.now() + bound)
    }
}

/// A tenant's part of a [`Limiter`], for as long as it is held.
pub(crate) struct Share {
    limiter: Arc<Limiter>,
    tenant: String,
    /// While the signer that holds it is being connected.
    connecting: Mutex<Option<Connecting>>,
}

/// How a signer that is being connected takes its slots.
struct Connecting {
    /// Until when it may wait for one.
    until: Instant,
    /// Slots it took and has not used.
    ahead: u64,
    /// Whether it took those of its self-test.
    begun: bool,
}

impl Share {
    /// This share, for a signer that is not in use yet: until [`Self::connected`] each of its
    /// requests may wait for a slot for as long as `limit` from now, and takes one as the
    /// module's docs say, by whether it is the platform's own or a tenant's.
    pub(super) fn connecting(self, limit: Duration) -> Self {
        *self.phase() = Some(Connecting {
            until: self.limiter.time.now() + limit,
            ahead: 0,
            begun: false,
        });
        self
    }

    /// The signer signed its self-test: from now on its tokens never wait and leave the
    /// reserve whole.
    pub(super) fn connected(&self) {
        *self.phase() = None;
    }

    /// Whether the signer is still being connected: its waits for a slot are no part of the
    /// bound of one signature.
    pub(super) fn is_connecting(&self) -> bool {
        self.phase().is_some()
    }

    fn phase(&self) -> MutexGuard<'_, Option<Connecting>> {
        self.connecting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the signer is the platform's own: the default tenant's or the platform chain's.
    fn of_platform(&self) -> bool {
        self.tenant == attenuo_core::tenant::DEFAULT_TENANT
            || self.tenant == attenuo_core::tenant::PLATFORM
    }

    /// Take a slot for one request to the key service: how long it took to get one, or `None`
    /// when there is none. A token signature never waits, and an audit signature until
    /// `deadline` at most; one of a signer being connected waits by its own limit
    /// ([`Self::connecting`]).
    pub(super) fn take(&self, class: SignatureClass, deadline: Instant) -> Option<Duration> {
        if let Some(c) = self.phase().as_mut() {
            if self.of_platform() {
                return self.limiter.take_owing(c.until);
            }
            if c.ahead > 0 {
                c.ahead -= 1;
                return Some(Duration::ZERO);
            }
            let slots = if c.begun { 1 } else { SELF_TEST };
            let waited = self.limiter.take_connecting(&self.tenant, slots, c.until)?;
            c.begun = true;
            c.ahead = slots - 1;
            return Some(waited);
        }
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

#[cfg(test)]
thread_local! {
    static TEST_TIME: std::cell::RefCell<Option<Arc<dyn Time>>> =
        const { std::cell::RefCell::new(None) };
}

/// Run `start`, which makes a server on this thread: its limiter goes by the clock answered
/// with it.
#[cfg(test)]
pub(crate) fn with_manual_time<T>(start: impl FnOnce() -> T) -> (T, Arc<ManualTime>) {
    let time = ManualTime::new();
    TEST_TIME.with(|t| *t.borrow_mut() = Some(time.clone()));
    let made = start();
    TEST_TIME.with(|t| *t.borrow_mut() = None);
    (made, time)
}

/// A clock moved by hand; sleeping moves it.
#[cfg(test)]
pub(crate) struct ManualTime {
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

    pub(crate) fn advance(&self, d: Duration) {
        let n = u64::try_from(d.as_nanos()).unwrap();
        self.nanos.fetch_add(n, std::sync::atomic::Ordering::SeqCst);
    }

    /// The time since the start.
    pub(crate) fn passed(&self) -> Duration {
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

    /// A lower limit holds at once, a higher one adds no slot: it only fills faster.
    #[test]
    fn a_changed_rate_hands_out_no_slots() {
        let (l, time) = limiter(10);
        let s = l.share("a");
        assert_eq!(drain(&s, Token), 8);
        l.set_rate(Some(50));
        assert_eq!((l.rate(), l.slots()), (Some(50), 2));
        assert_eq!(drain(&s, Token), 0, "raising the limit gave slots");
        time.advance(Duration::from_secs(1));
        assert_eq!(drain(&s, Token), 40);
        assert_eq!(drain(&s, Audit), 10);
        time.advance(Duration::from_secs(1));
        // Full at 50, then 10 a second: ten slots are left of it.
        l.set_rate(Some(10));
        assert_eq!(l.slots(), 10);
        assert_eq!(drain(&s, Token), 8);
        assert_eq!(drain(&s, Audit), 2);
        // The same limit again and again is no change.
        for _ in 0..20 {
            l.set_rate(Some(10));
        }
        assert_eq!(drain(&s, Audit), 0);
        // A tenth of a second at 10 is one slot, whatever the limit is after it.
        time.advance(Duration::from_millis(100));
        l.set_rate(Some(1_000));
        assert_eq!(l.slots(), 1);
    }

    /// Whatever the limit is changed to and when, no span of time gets more than the higher of
    /// the limits in it allows.
    #[test]
    fn no_change_of_the_rate_gives_a_burst_above_the_higher_one() {
        let (l, time) = limiter(20);
        let (a, b) = (l.share("a"), l.share("b"));
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = |below: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % below
        };
        // Each step: the time, the limit in force, and the slots taken.
        let mut steps: Vec<(Duration, u32, usize)> = Vec::new();
        let mut rate = 20;
        for _ in 0..600 {
            time.advance(Duration::from_millis(next(300)));
            if next(4) == 0 {
                rate = [5, 10, 20, 40][usize::try_from(next(4)).unwrap()];
                l.set_rate(Some(rate));
            }
            let mut got = drain(&a, Token) + drain(&b, Token);
            if next(3) == 0 {
                got += drain(&a, Audit);
            }
            steps.push((time.passed(), rate, got));
        }
        for from in 0..steps.len() {
            // The limit in force before the first step filled the bucket.
            let mut highest = steps[from.saturating_sub(1)].1;
            let mut taken = 0;
            for (at, rate, got) in &steps[from..(from + 80).min(steps.len())] {
                highest = highest.max(*rate);
                taken += got;
                let span = (*at - steps[from].0).as_secs_f64();
                let most = f64::from(highest) * (1.0 + span);
                assert!(
                    f64::from(u32::try_from(taken).unwrap()) <= most + 0.001,
                    "from step {from}: {taken} in {span} s at {highest} at most"
                );
            }
        }
    }

    /// The credit a tenant saved is its own through a change of the rate, up to what the new
    /// one gives it.
    #[test]
    fn a_changed_rate_keeps_every_tenants_credit() {
        let (l, time) = limiter(20);
        let (a, b) = (l.share("a"), l.share("b"));
        time.advance(Duration::from_secs(1));
        // `a` spends all it has; `b` keeps its eight.
        assert_eq!(drain(&a, Token), 8);
        l.set_rate(Some(40));
        assert_eq!(drain(&a, Token), 0);
        // Four now, over the larger reserve of the new limit, and the rest once that is filled.
        assert_eq!(drain(&b, Token), 4);
        time.advance(Duration::from_millis(100));
        assert_eq!(drain(&b, Token), 4);
    }

    /// With no limit nobody waits or is refused; a limit set then holds for the shares there
    /// are, and one taken away frees them.
    #[test]
    fn a_limit_can_be_added_and_taken_away() {
        let time = ManualTime::new();
        let l = Limiter::with(None, time.clone());
        let s = l.share("a");
        assert_eq!((l.rate(), l.crowded()), (None, None));
        assert_eq!(drain(&s, Token), 10_000);
        assert_eq!(drain(&s, Audit), 10_000);
        l.set_rate(Some(10));
        assert_eq!(drain(&s, Token), 8);
        assert_eq!(drain(&s, Audit), 2);
        l.set_rate(None);
        assert_eq!(drain(&s, Token), 10_000);
        assert_eq!(drain(&s.connecting(READ), Token), 10_000);
        assert_eq!(time.passed(), Duration::ZERO);
    }

    /// Only the tenants the server names share what is not reserved: a signer that a removed
    /// tenant's request still holds takes nothing from them, has no credit, and may take what
    /// is over.
    #[test]
    fn only_the_tenants_that_sign_now_count() {
        let named = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect();
        let (l, time) = limiter(10);
        let (a, gone) = (l.share("a"), l.share("gone"));
        l.set_signing(named(&["a", "gone", "no-signer"]), 2);
        assert_eq!(l.counted(), ["a", "gone"]);
        time.advance(Duration::from_secs(1));
        assert_eq!(drain(&a, Token), 4);
        // Removed, with its signer still held.
        l.set_signing(named(&["a"]), 1);
        assert_eq!(l.counted(), ["a"]);
        assert_eq!(l.lock().tenants["gone"].credit, 0);
        time.advance(Duration::from_secs(1));
        // The one slot a full bucket always lends, and nothing `a` has credit for beside it.
        assert_eq!(drain(&gone, Token), 1);
        assert_eq!(drain(&a, Token), 7);
        assert_eq!(l.lock().tenants["gone"].credit, 0);
        time.advance(Duration::from_secs(10));
        drain(&a, Token);
        time.advance(Duration::from_millis(100));
        drain(&a, Token);
        // Back again: it starts with no credit.
        l.set_signing(named(&["a", "gone"]), 2);
        assert_eq!(l.lock().tenants["gone"].credit, 0);
        assert_eq!(l.counted(), ["a", "gone"]);
        // Its new signer is there beside the old one, then alone: one tenant throughout.
        let new = l.share("gone");
        assert_eq!(l.counted(), ["a", "gone"]);
        time.advance(Duration::from_secs(1));
        drop(gone);
        assert_eq!(l.counted(), ["a", "gone"]);
        assert_eq!(
            drain(&new, Token),
            4,
            "the old signer took the credit with it"
        );
    }

    /// The longest a tenant's signer waits for its slots in these tests.
    const READ: Duration = Duration::from_secs(5);
    /// The longest one signature may take with the default timeouts.
    const BOUND: Duration = Duration::from_millis(2_100);

    /// A tenant's signer being connected takes the two slots of its self-test together, waits
    /// for them, leaves the audit log one, and is an ordinary one once connected.
    #[test]
    fn a_signer_being_connected_waits_and_leaves_the_audit_log_a_slot() {
        let (l, time) = limiter(10);
        let s = l.share("a");
        assert_eq!(drain(&s, Token), 8);
        // Tokens get nothing more; a signer of another tenant still signs its self-test. Two
        // slots are there, and it wants one more than the two it takes.
        let now = time.now();
        let new = l.share("b").connecting(READ);
        assert!(new.is_connecting());
        assert_eq!(new.take(Token, now), Some(Duration::from_millis(100)));
        assert_eq!(l.slots(), 1);
        assert_eq!(new.take(Token, now), Some(Duration::ZERO), "taken ahead");
        assert_eq!(l.slots(), 1);
        // A retry takes one more.
        assert_eq!(new.take(Token, now), Some(Duration::from_millis(100)));
        assert_eq!(l.slots(), 1);
        assert_eq!(s.take(Audit, time.now()), Some(Duration::ZERO));
        new.connected();
        assert!(!new.is_connecting());
        time.advance(Duration::from_millis(250));
        assert_eq!(new.take(Token, time.now() + Duration::from_secs(9)), None);
    }

    /// It waits as long as it was given, and not at all for slots that come later than that.
    #[test]
    fn a_signer_being_connected_waits_by_its_own_limit() {
        let (l, time) = limiter(5);
        let s = l.share("a");
        assert_eq!(drain(&s, Audit), 5);
        // Three slots at five a second are 600 ms.
        let late = l.share("b").connecting(Duration::from_millis(599));
        assert_eq!(late.take(Token, time.now() + READ), None);
        assert_eq!(time.passed(), Duration::ZERO, "it waited for nothing");
        let new = l.share("b").connecting(READ);
        assert_eq!(
            new.take(Token, time.now()),
            Some(Duration::from_millis(600))
        );
    }

    /// As many tenants get through their self-tests in a time as it has slots for two each:
    /// none takes a slot and is then late for its second.
    #[test]
    fn signers_connected_together_share_the_time_there_is() {
        let (l, time) = limiter(5);
        assert_eq!(drain(&l.share("a"), Audit), 5);
        let all: Vec<Share> = (0..16)
            .map(|i| l.share(&format!("t{i}")).connecting(READ))
            .collect();
        // Every first signature is asked for before any second one.
        let first: Vec<bool> = all
            .iter()
            .map(|s| s.take(Token, time.now()).is_some())
            .collect();
        let both = all
            .iter()
            .zip(first)
            .filter(|(s, first)| *first && s.take(Token, time.now()).is_some())
            .count();
        // 25 slots come in, and the last one there is stays.
        assert_eq!(both, 12);
    }

    /// What a tenant's signer takes while it is connected comes off that tenant's own credit
    /// first, so the others keep theirs.
    #[test]
    fn a_signer_being_connected_spends_its_tenants_credit() {
        let (l, time) = limiter(20);
        let (a, b) = (l.share("a"), l.share("b"));
        time.advance(Duration::from_secs(1));
        // Eight each.
        for _ in 0..3 {
            let new = l.share("a").connecting(READ);
            assert_eq!(new.take(Token, time.now()), Some(Duration::ZERO));
        }
        assert_eq!(l.lock().tenants["a"].credit, 2 * SLOT);
        assert_eq!(drain(&a, Token), 2);
        assert_eq!(drain(&b, Token), 8);
    }

    /// The self-test of the platform's own signer is signed at once, whatever the audit log
    /// takes, and the audit log's next signature comes well inside its bound.
    #[test]
    fn a_keys_reload_of_the_platform_signs_at_once_and_owes_its_slots() {
        for name in ["default", "platform"] {
            let (l, time) = limiter(MIN_RATE);
            let audit = l.share("default");
            let next = || audit.take(Audit, time.now() + BOUND);
            assert_eq!(drain(&audit, Audit), 5);
            for _ in 0..20 {
                assert_eq!(next(), Some(Duration::from_millis(200)));
                let new = l.share(name).connecting(READ);
                for _ in 0..SELF_TEST {
                    assert_eq!(new.take(Token, time.now()), Some(Duration::ZERO), "{name}");
                }
                new.connected();
                assert_eq!(new.take(Token, time.now()), None, "a token owes nothing");
                // Two slots owed and its own, at five a second.
                assert_eq!(next(), Some(Duration::from_millis(600)));
                // A slot of the line is back every 400 ms.
                assert_eq!(next(), Some(Duration::from_millis(200)));
            }
            // All that was sent is what the limit allows in that time.
            let sent = 5 + 20 * 5;
            assert_eq!(time.passed(), Duration::from_millis(200 * (sent - 5)));
        }
    }

    /// What the platform's signers may owe does not grow with the time in which they ask for
    /// nothing.
    #[test]
    fn no_more_than_one_self_test_is_owed_after_a_quiet_time() {
        let (l, time) = limiter(MIN_RATE);
        let audit = l.share("default");
        for _ in 0..60 {
            time.advance(Duration::from_secs(1));
            drain(&audit, Audit);
        }
        let new = l.share("default").connecting(Duration::ZERO);
        for _ in 0..CREDIT_LINE {
            assert_eq!(new.take(Token, time.now()), Some(Duration::ZERO));
        }
        assert_eq!(new.take(Token, time.now()), None);
        assert_eq!(l.lock().owed, CREDIT_LINE * SLOT);
    }

    /// What is owed under one limit is not asked for under one set after there was none.
    #[test]
    fn a_limit_set_anew_begins_with_nothing_owed() {
        let (l, time) = limiter(5);
        let audit = l.share("default");
        assert_eq!(drain(&audit, Audit), 5);
        let new = l.share("default").connecting(READ);
        for _ in 0..SELF_TEST {
            assert_eq!(new.take(Token, time.now()), Some(Duration::ZERO));
        }
        l.set_rate(None);
        l.set_rate(Some(5));
        assert_eq!(drain(&audit, Audit), 5);
        assert_eq!(
            audit.take(Audit, time.now() + BOUND),
            Some(Duration::from_millis(200))
        );
    }

    /// Reloads of the platform sent one after another take half of what comes in at most: the
    /// audit log's signatures still all come inside their bound.
    #[test]
    fn reloads_sent_one_after_another_leave_the_audit_log_its_slots() {
        let (l, time) = limiter(MIN_RATE);
        let audit = l.share("default");
        assert_eq!(drain(&audit, Audit), 5);
        let (mut tests, mut waits) = (0u32, Vec::new());
        let mut asked = time.now();
        // Both take a slot as soon as they get one, the reloads first at the same moment.
        for _ in 0..6_000 {
            let new = l.share("default").connecting(Duration::ZERO);
            while new.take(Token, time.now()).is_some() {
                tests += 1;
            }
            while audit.take(Audit, time.now()).is_some() {
                waits.push(time.now() - asked);
                asked = time.now();
            }
            time.advance(Duration::from_millis(10));
        }
        let longest = waits.iter().max().unwrap();
        assert!(*longest <= Duration::from_millis(1_210), "{longest:?}");
        // Sixty seconds at five a second, half of them and the two slots of the line.
        assert!(
            (150..=152).contains(&tests),
            "{tests} signatures of reloads"
        );
        assert!(waits.len() >= 147, "{} audit signatures", waits.len());
        // Never more in all than the module's docs say.
        let sent = u64::from(tests) + 5 + u64::try_from(waits.len()).unwrap();
        assert!(sent <= 5 * (1 + 60) + CREDIT_LINE, "{sent}");
    }

    /// Until a tenant's last share is dropped, what comes in is divided with it.
    #[test]
    fn a_tenant_that_goes_leaves_the_others_no_part_of_its_time() {
        let (l, time) = limiter(10);
        let (a, b) = (l.share("a"), l.share("b"));
        drain(&a, Token);
        assert_eq!(l.lock().tenants["a"].credit, 0);
        time.advance(Duration::from_millis(500));
        drop(b);
        // Half a second of the four slots that were its part of the eight.
        assert_eq!(l.lock().tenants["a"].credit, 2 * SLOT);
        time.advance(Duration::from_millis(250));
        l.fill(&mut l.lock());
        assert_eq!(l.lock().tenants["a"].credit, 4 * SLOT);
    }

    /// The limit is too low while it leaves less than a slot a second to each tenant, and the
    /// message names one that is enough.
    #[test]
    fn a_limit_too_low_for_its_tenants_is_said() {
        let (l, _) = limiter(5);
        let mut held: Vec<Share> = (0..3).map(|i| l.share(&format!("t{i}"))).collect();
        assert_eq!(l.crowded(), None);
        assert_eq!(l.crowded_anew(), None);
        held.push(l.share("t3"));
        let crowded = l.crowded().unwrap();
        assert_eq!(
            (crowded.rate, crowded.for_tokens, crowded.tenants),
            (5, 3, 4)
        );
        assert_eq!(l.crowded_anew(), Some(Some(crowded)));
        assert_eq!(l.crowded_anew(), None, "said twice");
        for i in 4..40 {
            held.push(l.share(&format!("t{i}")));
        }
        let crowded = l.crowded().unwrap();
        let enough = crowded.enough();
        assert!(crowded.to_string().contains(&format!("{enough} is the")));
        l.set_rate(Some(enough - 1));
        assert!(l.crowded().is_some());
        l.crowded_anew();
        l.set_rate(Some(enough));
        assert_eq!(l.crowded(), None);
        assert_eq!(l.crowded_anew(), Some(None));
        // A share nobody counts asks for nothing.
        l.set_rate(Some(5));
        l.set_signing(["t0".to_owned()].into(), 1);
        assert_eq!(l.crowded(), None);
        // A tenant that has no keys now is one the limit has to do for.
        l.set_signing(["t0".to_owned()].into(), 4);
        assert_eq!(l.crowded().unwrap().tenants, 4);
    }
}

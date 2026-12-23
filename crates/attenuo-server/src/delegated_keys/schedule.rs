//! When a delegated key is asked for, published, used and given up: arithmetic on the clock,
//! with nothing read and nothing kept.
//!
//! The times of one key, from its certificate, and those of the one after it:
//!
//! ```text
//! not_before    first use                                      last use   not_after
//!     |--LEAD-------|---------------------------------------------|--TRAIL--|
//!                               asked for     published by
//!                                   |--- ahead ---|--- ahead ---|
//!                                                         not_before of the next
//!                                                               |--LEAD--|  its first use
//! ```
//!
//! The last use of a key is the first use of the next one. The first `ahead`
//! (`jwks_publish_ahead_seconds`) after a key is asked for is there to try again in: a key
//! service that is away for less than that changes nothing for anybody.

use attenuo_token::KeyCertificate;

use crate::config::DelegatedKeyTimes;

/// How long before its first use a key may sign, in seconds. A request takes the time once and
/// may sign after a change of keys that came in between: its time is then before the first use
/// of the key, and within the key's times all the same. It also covers a clock that is set back
/// a little.
pub(crate) const LEAD: i64 = 30;
/// How long before its `not_after` a key is replaced, in seconds: what the change may be late
/// by without a token being refused.
pub(crate) const TRAIL: i64 = 30;

/// The times of the keys of one tenant, in seconds.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Schedule {
    /// From `not_before` to `not_after`.
    lifetime: i64,
    /// How long a key is published before it signs.
    ahead: i64,
    /// The longest lifetime of a token or an approval: from `not_after` to `verify_until`.
    longest: i64,
}

/// The three times of a certificate, Unix seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Times {
    pub(crate) not_before: i64,
    pub(crate) not_after: i64,
    pub(crate) verify_until: i64,
}

impl Times {
    pub(crate) fn of(certificate: &KeyCertificate) -> Self {
        Self {
            not_before: certificate.not_before,
            not_after: certificate.not_after,
            verify_until: certificate.verify_until,
        }
    }

    /// Whether the key may sign at `now`.
    pub(crate) fn sign_at(self, now: i64) -> bool {
        self.not_before <= now && now < self.not_after
    }

    /// When the key gives way to the next one.
    pub(crate) fn last_use(self) -> i64 {
        self.not_after - TRAIL
    }
}

impl Schedule {
    /// The schedule of keys with these `times`, where a token or an approval lives for at most
    /// `longest`.
    pub(crate) fn new(times: &DelegatedKeyTimes, longest: time::Duration) -> Self {
        Self {
            lifetime: times.lifetime().whole_seconds(),
            ahead: times.publish_ahead().whole_seconds(),
            longest: longest.whole_seconds().max(0),
        }
    }

    /// The times of a key that is first used at `first_use`.
    pub(crate) fn key_used_from(&self, first_use: i64) -> Times {
        let not_before = first_use - LEAD;
        let not_after = not_before + self.lifetime;
        Times {
            not_before,
            not_after,
            verify_until: not_after + self.longest,
        }
    }

    /// When the key after `signing` is asked for: long enough before the last use of `signing`
    /// to be published `ahead` before its own first use, with as much time again to try in, and
    /// not before `signing` is in use itself.
    pub(crate) fn ask_at(&self, signing: Times) -> i64 {
        let first_use = signing.not_before + LEAD;
        (signing.last_use() - 2 * self.ahead).max(first_use)
    }

    /// The first use of the key to make at `now`, `None` when none is due. `signing` and `next`
    /// are the keys this node holds.
    ///
    /// A key that is first used at `now` signs as soon as it is published: that happens when
    /// nothing else can sign, at a start, after a time without the key service and when the
    /// clock was set to a time outside those of the keys.
    pub(crate) fn due(&self, signing: Option<Times>, next: Option<Times>, now: i64) -> Option<i64> {
        let Some(signing) = signing.filter(|s| s.sign_at(now)) else {
            return next.is_none_or(|n| !n.sign_at(now)).then_some(now);
        };
        let change = signing.last_use();
        let covered = next.is_some_and(|n| n.sign_at(change.max(now)));
        (!covered && now >= self.ask_at(signing)).then(|| change.max(now))
    }

    /// Whether the key `next` takes over from `signing` at `now`: at the last use of `signing`,
    /// or at once when `signing` cannot sign, and never outside its own times.
    pub(crate) fn takes_over(signing: Option<Times>, next: Times, now: i64) -> bool {
        next.sign_at(now) && signing.is_none_or(|s| !s.sign_at(now) || now >= s.last_use())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: i64 = 1_780_000_000;

    fn schedule(lifetime: u64, ahead: u64) -> Schedule {
        let times = DelegatedKeyTimes::new(Some(lifetime), Some(ahead)).unwrap();
        Schedule::new(&times, time::Duration::hours(1))
    }

    /// For every setting within the bounds: a key is published at least `ahead` before its first
    /// use even when it is made a minute late, the two keys overlap, and what a key signs last
    /// lives out its time.
    #[test]
    fn the_times_fit_for_every_setting() {
        for (lifetime, ahead) in [
            (600, 60),
            (600, 300),
            (3_600, 300),
            (3_600, 1_800),
            (86_400, 60),
            (86_400, 43_200),
        ] {
            let s = schedule(lifetime, ahead);
            let (lifetime, ahead) = (
                i64::try_from(lifetime).unwrap(),
                i64::try_from(ahead).unwrap(),
            );
            let one = s.key_used_from(T);
            assert_eq!(one.not_after - one.not_before, lifetime);
            assert_eq!(one.verify_until, one.not_after + 3_600);
            assert!(one.sign_at(T) && one.sign_at(T - LEAD) && !one.sign_at(T - LEAD - 1));
            assert!(one.sign_at(one.not_after - 1) && !one.sign_at(one.not_after));
            let ask = s.ask_at(one);
            assert!(ask >= T, "{lifetime} {ahead}");
            assert!(one.last_use() - ask >= ahead + 60, "{lifetime} {ahead}");
            let two = s.key_used_from(one.last_use());
            assert!(two.not_before < one.last_use() && one.last_use() < one.not_after);
            assert_eq!(s.due(Some(one), None, ask - 1), None);
            assert_eq!(s.due(Some(one), None, ask), Some(one.last_use()));
            assert_eq!(s.due(Some(one), Some(two), one.last_use() - 1), None);
        }
    }

    #[test]
    fn the_next_key_takes_over_at_the_last_use_and_not_before() {
        let s = schedule(3_600, 300);
        let one = s.key_used_from(T);
        let two = s.key_used_from(one.last_use());
        let over = |now| Schedule::takes_over(Some(one), two, now);
        assert!(!over(one.last_use() - 1));
        assert!(over(one.last_use()));
        // Its `not_before` alone is no reason, though it could sign.
        assert!(two.sign_at(one.last_use() - 1));
        // The old key is past its time, or its time is ahead: the next one if it may sign.
        assert!(over(one.not_after) && over(two.not_after - 1));
        assert!(!over(two.not_after));
        assert!(!over(one.not_before - 1));
        assert!(Schedule::takes_over(None, two, two.not_before));
        assert!(!Schedule::takes_over(None, two, two.not_before - 1));
    }

    /// A key that is asked for late is first used when it should have been, or at once.
    #[test]
    fn a_late_key_is_due_until_it_is_there() {
        let s = schedule(3_600, 300);
        let one = s.key_used_from(T);
        let change = one.last_use();
        for (now, first_use) in [
            (s.ask_at(one) + 500, change),
            (change - 1, change),
            (change + 5, change + 5),
            (one.not_after, one.not_after),
            (one.not_after + 9_000, one.not_after + 9_000),
            // The clock was set back to before the key's times.
            (one.not_before - 1, one.not_before - 1),
        ] {
            assert_eq!(s.due(Some(one), None, now), Some(first_use), "{now}");
        }
        assert_eq!(s.due(None, None, T), Some(T));
        // A next key that will not be able to sign at the change is as none.
        let stale = Times {
            not_after: change,
            ..s.key_used_from(T)
        };
        assert_eq!(s.due(Some(one), Some(stale), change - 1), Some(change));
        assert_eq!(s.due(None, Some(stale), T), None);
        assert_eq!(s.due(None, Some(stale), change), Some(change));
    }
}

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
/// How many keys may be in force beyond those the schedule makes before a key that is made out
/// of turn waits ([`Schedule::wait_for_room`]), and how many of these more there may be then.
pub(crate) const SPARE: i64 = 128;
/// The most keys the schedule alone may have in force ([`Schedule::in_force`]). With
/// [`SPARE`] twice, and as many again while the times in the configuration change, the JWK Set
/// stays under 256 KiB, the most that verifiers of this project read.
pub(crate) const MOST_IN_FORCE: i64 = 512;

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

    /// When the key is first used, unless nothing else can sign before.
    pub(crate) fn first_use(self) -> i64 {
        self.not_before + LEAD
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
        (signing.last_use() - 2 * self.ahead).max(signing.first_use())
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

    /// The first use of the key to make at `now` when `signing` was certified by an authority
    /// that is replaced by now: as soon as a key that is published now may be used, and by the
    /// last use of `signing`. `None` when `signing` cannot sign, or the next key is there:
    /// [`due`](Self::due) says it then.
    pub(crate) fn due_after_a_change(
        &self,
        signing: Option<Times>,
        next: Option<Times>,
        now: i64,
    ) -> Option<i64> {
        let signing = signing.filter(|s| s.sign_at(now) && next.is_none())?;
        Some((now + self.ahead).min(signing.last_use()).max(now))
    }

    /// Whether the key `next` takes over from `signing` at `now`: at its own first use, at the
    /// last use of `signing`, or at once when `signing` cannot sign, and never outside its own
    /// times. The first two are the same but after a change of the authority
    /// ([`due_after_a_change`](Self::due_after_a_change)).
    pub(crate) fn takes_over(signing: Option<Times>, next: Times, now: i64) -> bool {
        next.sign_at(now)
            && signing.is_none_or(|s| !s.sign_at(now) || now >= next.first_use().min(s.last_use()))
    }

    /// How many keys are in force at most when each follows the one before in turn.
    pub(crate) fn in_force(&self) -> i64 {
        let every = self.lifetime - LEAD - TRAIL;
        (self.lifetime + self.longest + every - 1) / every + 1
    }

    /// For how many seconds from `now` a key that is made out of turn has to wait, `None` when
    /// it need not. `keys` are the keys in force, of whichever node.
    ///
    /// Every start and every takeover makes a key at once, and the private halves of those
    /// before are gone, so a server that starts over and over would list more and more. The
    /// first [`SPARE`] keys beyond those of the schedule are free, so no operator who restarts
    /// a server for a reason meets this. From there on one is made at a time, so far apart that
    /// no more than [`SPARE`] of them are in force together: a key is in force for
    /// `lifetime + longest`. The successor of a key that signs is never held back.
    pub(crate) fn wait_for_room(&self, keys: &[Times], now: i64) -> Option<i64> {
        let listed = keys.iter().filter(|k| now < k.verify_until);
        if i64::try_from(listed.count()).unwrap_or(i64::MAX) < self.in_force() + SPARE {
            return None;
        }
        // A key that is first used later was made in turn, and says nothing of the starts.
        let newest = keys.iter().map(|k| k.first_use()).filter(|t| *t <= now);
        let apart = (self.lifetime + self.longest + SPARE - 1) / SPARE;
        let wait = newest.max()? + apart - now;
        (wait > 0).then_some(wait)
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

    /// After a change of the authority the next key is due at once, listed for the whole lead
    /// time, and takes over then; near the end of the key in use, at its last use.
    #[test]
    fn after_a_change_of_the_authority_the_next_key_does_not_wait_for_its_turn() {
        let s = schedule(3_600, 300);
        let one = s.key_used_from(T);
        for (now, first_use) in [
            (T + 5, T + 305),
            (one.last_use() - 300, one.last_use()),
            (one.last_use() - 10, one.last_use()),
            (one.last_use() + 3, one.last_use() + 3),
        ] {
            let due = s.due_after_a_change(Some(one), None, now);
            assert_eq!(due, Some(first_use), "{now}");
            let two = s.key_used_from(first_use);
            let before = Schedule::takes_over(Some(one), two, first_use - 1);
            assert_eq!(before, first_use > one.last_use(), "{now}");
            assert!(Schedule::takes_over(Some(one), two, first_use));
            assert_eq!(s.due_after_a_change(Some(one), Some(two), now), None);
        }
        assert_eq!(s.due_after_a_change(Some(one), None, one.not_after), None);
        assert_eq!(s.due_after_a_change(None, None, T), None);
    }

    /// Keys in turn never wait, however many the times ask for; a key at every start does once
    /// there are many, and the number in force has a bound for every setting.
    #[test]
    fn a_key_out_of_turn_waits_when_many_are_in_force() {
        for (lifetime, ahead, longest) in [
            (600, 60, 60),
            (600, 300, 86_400),
            (3_600, 300, 3_600),
            (86_400, 60, 900),
        ] {
            let times = DelegatedKeyTimes::new(Some(lifetime), Some(ahead)).unwrap();
            let s = Schedule::new(&times, time::Duration::seconds(longest));
            // In turn: at most what is said, and none of them out of the bound.
            let (mut keys, mut now) = (Vec::new(), T);
            for _ in 0..3 * s.in_force() {
                keys.retain(|k: &Times| now < k.verify_until);
                let key = s.key_used_from(now);
                keys.push(key);
                now = key.last_use();
                assert!(i64::try_from(keys.len()).unwrap() <= s.in_force());
            }
            // Out of turn, a start every second: never more than twice the spare ones besides.
            let (mut keys, mut made, mut waited) = (Vec::new(), 0, 0);
            for now in T..T + 3 * (i64::try_from(lifetime).unwrap() + longest) {
                keys.retain(|k: &Times| now < k.verify_until);
                match s.wait_for_room(&keys, now) {
                    None => {
                        keys.push(s.key_used_from(now));
                        made += 1;
                    }
                    Some(wait) => {
                        assert!(made >= SPARE, "{made}");
                        waited = waited.max(wait);
                    }
                }
                let most = s.in_force() + 2 * SPARE;
                assert!(i64::try_from(keys.len()).unwrap() <= most, "{}", keys.len());
            }
            assert!(waited > 0);
            // No start waits for longer than that, so the server never stays without a key.
            assert!(waited <= (i64::try_from(lifetime).unwrap() + longest) / SPARE + 1);
        }
        let s = schedule(3_600, 300);
        assert_eq!(s.in_force(), 4);
        let full: Vec<Times> = (0..4 + SPARE).map(|i| s.key_used_from(T + i)).collect();
        let newest = T + 3 + SPARE;
        assert_eq!(s.wait_for_room(&full[1..], newest), None);
        assert_eq!(s.wait_for_room(&full, newest), Some(57));
        // A key that ended counts no more, however new the newest one is.
        let end = full[0].verify_until;
        let last = full.len() - 1;
        let mut ended = full.clone();
        ended[last] = s.key_used_from(end - 1);
        assert_eq!(s.wait_for_room(&ended, end - 1), Some(57));
        assert_eq!(s.wait_for_room(&ended, end), None);
        assert_eq!(s.wait_for_room(&full, newest + 56), Some(1));
        assert_eq!(s.wait_for_room(&full, newest + 57), None);
        // A next key that is listed already does not put it off, and one that ended is no key.
        let mut with_next = full.clone();
        with_next.push(s.key_used_from(newest + 1_000));
        assert_eq!(s.wait_for_room(&with_next, newest + 57), None);
        assert_eq!(s.wait_for_room(&full, newest + 9_000), None);
    }
}

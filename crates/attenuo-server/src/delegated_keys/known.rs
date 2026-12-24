//! The rows of the store that a [`Manager`](super::Manager) read or wrote ([`Known`]), kept for
//! a withdrawal on a clock that is wrong.

use std::time::Duration;

use time::OffsetDateTime;

/// How long before a withdrawal a key may have ended and still be marked by the store, in
/// seconds (`attenuo_audit::DelegatedKeysIn::withdraw_delegated_keys`).
const WITHDRAWN_BEFORE: i64 = 3_600;

/// The rows that were read or written in this term and may still be trusted by somebody.
///
/// A withdrawal marks the rows in force by the clock of this server. With a clock that is far
/// ahead no row is in force, and once it is put right the keys would be trusted again. So the
/// node keeps in mind which rows it had, for as long as it would have taken each to end from
/// the moment it learned of it, and one hour. That time is not of the clock that was set.
#[derive(Default)]
pub(super) struct Known(Vec<Row>);

struct Row {
    kid: String,
    verify_until: i64,
    /// When it is forgotten (a time since the start of the server): the latest of the times that
    /// each learning of it gave.
    until: Duration,
}

impl Known {
    /// Keep in mind the row of `kid`, learned of at `now` by the clock and at `since` after the
    /// start of the server. One that is known already is never forgotten earlier for that: the
    /// clock may be ahead this time.
    pub(super) fn add(
        &mut self,
        kid: &str,
        verify_until: i64,
        now: OffsetDateTime,
        since: Duration,
    ) {
        let left = verify_until.saturating_sub(now.unix_timestamp());
        let left = left.saturating_add(WITHDRAWN_BEFORE);
        let until = since.saturating_add(Duration::from_secs(u64::try_from(left).unwrap_or(0)));
        let before = self.0.iter().filter(|r| r.kid == kid).map(|r| r.until);
        let until = before.fold(until, Duration::max);
        self.0.retain(|r| r.until > since && r.kid != kid);
        self.0.push(Row {
            kid: kid.to_owned(),
            verify_until,
            until,
        });
    }

    pub(super) fn clear(&mut self) {
        self.0.clear();
    }

    fn at(&self, since: Duration) -> impl Iterator<Item = &Row> {
        self.0.iter().filter(move |r| r.until > since)
    }

    /// The time to withdraw the rows as of, so that the store marks each of these: `now`, or
    /// when the first of them ended if that is more than an hour ago by the clock. The store
    /// then marks the other rows that ended since as well, which nobody trusts any more.
    pub(super) fn withdraw_at(&self, now: OffsetDateTime, since: Duration) -> OffsetDateTime {
        let first = self.at(since).map(|r| r.verify_until).min();
        first
            .filter(|end| *end <= now.unix_timestamp() - WITHDRAWN_BEFORE)
            .and_then(|end| OffsetDateTime::from_unix_timestamp(end).ok())
            .unwrap_or(now)
    }

    /// `kids`, and after them those of these rows that are not among them.
    pub(super) fn and(&self, mut kids: Vec<String>, since: Duration) -> Vec<String> {
        for row in self.at(since) {
            if !kids.contains(&row.kid) {
                kids.push(row.kid.clone());
            }
        }
        kids
    }
}

/// The time from which a row must have been in force to be marked by a withdrawal as of `at`.
pub(super) fn marked_from(at: OffsetDateTime) -> OffsetDateTime {
    at.saturating_sub(time::Duration::seconds(WITHDRAWN_BEFORE))
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: i64 = 1_780_000_000;

    fn at(seconds: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(seconds).unwrap()
    }

    /// A row is known until an hour after its end, by the time that passed and not by a clock
    /// that is set meanwhile. A withdrawal is as of `now` unless a known row ended more than an
    /// hour before it, and then as of the first such end.
    #[test]
    fn a_row_is_known_by_the_time_that_passed() {
        let secs = Duration::from_secs;
        let mut known = Known::default();
        assert_eq!(known.withdraw_at(at(T), secs(0)), at(T));
        known.add("one", T + 100, at(T), secs(10));
        known.add("two", T + 5_000, at(T), secs(10));
        // On a clock that goes right it is always the time of the withdrawal.
        for passed in [0, 100, 3_699, 3_700, 8_600] {
            let passed_since = secs(10) + secs(passed);
            let now = at(T + i64::try_from(passed).unwrap());
            assert_eq!(known.withdraw_at(now, passed_since), now, "{passed}");
        }
        // The clock is a year ahead.
        let ahead = at(T + 31_536_000);
        assert_eq!(known.withdraw_at(ahead, secs(20)), at(T + 100));
        assert_eq!(known.withdraw_at(ahead, secs(10 + 3_699)), at(T + 100));
        assert_eq!(known.withdraw_at(ahead, secs(10 + 3_700)), at(T + 5_000));
        assert_eq!(known.withdraw_at(ahead, secs(10 + 8_600)), ahead);
        let kids = |since| known.and(vec!["three".into(), "two".into()], secs(since));
        assert_eq!(kids(20), ["three", "two", "one"]);
        assert_eq!(kids(3_710), ["three", "two"]);
        // One that ended an hour ago or more by a clock that is wrong is what the store would
        // leave out.
        let ended = at(T + 100 + 3_600);
        assert_eq!(known.withdraw_at(ended, secs(20)), at(T + 100));
        let before = at(T + 100 + 3_599);
        assert_eq!(known.withdraw_at(before, secs(20)), before);
        // Once more by the same clock: it is there once, until the same time.
        known.add("one", T + 100, at(T + 3_000), secs(3_010));
        assert_eq!(known.and(Vec::new(), secs(3_709)).len(), 2);
        assert_eq!(known.and(Vec::new(), secs(3_800)).len(), 1);
        known.clear();
        assert_eq!(known.withdraw_at(ahead, secs(20)), ahead);
    }

    /// A row that is learned of again on a clock that is ahead is kept in mind for as long as
    /// before, and one learned of again on a clock that is behind for longer.
    #[test]
    fn a_row_learned_of_again_is_never_forgotten_earlier() {
        let secs = Duration::from_secs;
        let end = T + 7_200;
        let mut known = Known::default();
        known.add("one", end, at(T), secs(0));
        known.add("one", end, at(T + 7_100), secs(10));
        // That clock is still ahead when the row is withdrawn.
        assert_eq!(known.withdraw_at(at(T + 10_900), secs(3_800)), at(end));
        assert_eq!(known.and(Vec::new(), secs(10_799)), ["one"]);
        assert!(known.and(Vec::new(), secs(10_800)).is_empty());
        known.add("one", end, at(T - 600), secs(20));
        assert_eq!(known.and(Vec::new(), secs(11_419)), ["one"]);
        assert!(known.and(Vec::new(), secs(11_420)).is_empty());
    }
}

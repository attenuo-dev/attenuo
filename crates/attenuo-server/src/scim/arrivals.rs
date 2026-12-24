//! Which call for an account came first (ADR-0045 section 8).
//!
//! Calls wait for their place in the store, and one that takes access away goes ahead of those that
//! do not ([`super::store_places`]). So a call that gives access can be made after a block that came
//! later than it, and it must not undo that block: the provider's last word was the block.
//!
//! **The rule.** Each call that changes an account has a number from its arrival on
//! ([`Arrivals::arrive`]): it gets it in front of the leader gate, where calls can wait for a takeover
//! ([`super::limits::in_flight`]). One that takes access away leaves its number at the account that it
//! names ([`Arrival::takes_access`]) before it asks the store for the change. One that gives access looks
//! there after it has looked at the account ([`Arrival::is_overtaken`]). When it finds a later number
//! than its own, it gives no access, and the provider can send it again. That one arrives later, so
//! it counts.
//!
//! **Why this holds in every order.** The one that gives access looks at the account first and here
//! second. So either it finds the number here, or the block is made after its look, and then the
//! store sees that `last_change` is another one ([`attenuo_audit::AccountUpdate::seen_last_change`]).
//! The number is left also when the block changes nothing, because the account is blocked already, or
//! fails: the word of the provider is the same.
//!
//! **What is kept.** For each text that names an account a number, and only while a call that came
//! earlier is still there. A text is kept as its hash, so that its length does not matter. Two texts
//! with the same hash cost one more call. How many there are is bounded by
//! `[admin_ui.scim] requests_per_minute` and the time that a call may take. All of it is in memory:
//! the calls that wait are on one node, the leader.

use std::collections::hash_map::RandomState;
use std::collections::{BTreeSet, HashMap};
use std::hash::BuildHasher;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use attenuo_audit::console_accounts::name_key;

/// The numbers of one server.
#[derive(Default)]
pub(crate) struct Arrivals(Arc<Mutex<State>>);

#[derive(Default)]
struct State {
    /// The number of the last call that arrived.
    last: u64,
    /// The calls that are there.
    here: BTreeSet<u64>,
    /// For each name of an account that lost access: the last call that took it.
    taken: HashMap<u64, u64>,
    hash: RandomState,
}

/// What names an account.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Name<'a> {
    Id(&'a str),
    ExternalId(&'a str),
    /// Compared as the store compares it ([`name_key`]).
    User(&'a str),
}

impl Name<'_> {
    fn hash(self, state: &RandomState) -> u64 {
        match self {
            Self::Id(id) => state.hash_one((0, id)),
            Self::ExternalId(id) => state.hash_one((1, id)),
            Self::User(name) => state.hash_one((2, name_key(name))),
        }
    }
}

/// A call that has arrived, until this is dropped.
pub(crate) struct Arrival {
    state: Arc<Mutex<State>>,
    number: u64,
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Arrivals {
    /// A call for an account is there.
    pub(crate) fn arrive(&self) -> Arrival {
        let mut state = lock(&self.0);
        state.last += 1;
        let number = state.last;
        state.here.insert(number);
        Arrival {
            state: Arc::clone(&self.0),
            number,
        }
    }

    /// Tests: how many calls have arrived.
    #[cfg(all(test, feature = "postgres"))]
    pub(crate) fn arrived(&self) -> u64 {
        lock(&self.0).last
    }

    /// Tests: how many names are kept.
    #[cfg(test)]
    pub(crate) fn kept(&self) -> usize {
        lock(&self.0).taken.len()
    }
}

impl Arrival {
    /// This call is about to take access away from the account with these names.
    pub(crate) fn takes_access(&self, names: &[Name<'_>]) {
        let mut state = lock(&self.state);
        if state.here.first().is_none_or(|first| *first >= self.number) {
            // No earlier call is there to undo it.
            return;
        }
        for name in names {
            let hash = name.hash(&state.hash);
            let last = state.taken.entry(hash).or_default();
            *last = self.number.max(*last);
        }
    }

    /// Whether a call that arrived after this one took access away from the account with one of
    /// these names, or is about to.
    pub(crate) fn is_overtaken(&self, names: &[Name<'_>]) -> bool {
        let state = lock(&self.state);
        names.iter().any(|name| {
            let taken = state.taken.get(&name.hash(&state.hash));
            taken.is_some_and(|by| *by > self.number)
        })
    }
}

impl Drop for Arrival {
    fn drop(&mut self) {
        let mut state = lock(&self.state);
        state.here.remove(&self.number);
        match state.here.first().copied() {
            // Only for those that are left.
            Some(first) if first > self.number => state.taken.retain(|_, by| *by > first),
            Some(_) => {}
            None => state.taken = HashMap::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A block counts for the calls that came before it, and for no other one, under each name that
    /// both know.
    #[test]
    fn a_block_counts_for_the_calls_that_came_before_it() {
        let all = Arrivals::default();
        let (before, block, after) = (all.arrive(), all.arrive(), all.arrive());
        let names = [Name::Id("1"), Name::ExternalId("e"), Name::User("u")];
        assert!(!before.is_overtaken(&names));
        block.takes_access(&names);
        for name in names {
            assert!(before.is_overtaken(&[Name::Id("2"), name]), "{name:?}");
            // Nor for itself: a `PATCH` can say `false` and then `true`.
            assert!(!block.is_overtaken(&[name]) && !after.is_overtaken(&[name]));
        }
        // A user name is compared without regard to case, and an `externalId` is not.
        assert!(before.is_overtaken(&[Name::User("U")]));
        assert!(!before.is_overtaken(&[Name::ExternalId("E")]));
        // The same text as another name is somebody else.
        for name in [Name::Id("e"), Name::ExternalId("u"), Name::User("1")] {
            assert!(!before.is_overtaken(&[name]), "{name:?}");
        }
        assert!(!before.is_overtaken(&[]));
    }

    /// Two blocks that are made in the other order count as the later one.
    #[test]
    fn the_later_one_of_two_blocks_counts() {
        let all = Arrivals::default();
        let _first = all.arrive();
        let early = all.arrive();
        let between = all.arrive();
        let late = all.arrive();
        late.takes_access(&[Name::Id("1")]);
        early.takes_access(&[Name::Id("1")]);
        assert!(between.is_overtaken(&[Name::Id("1")]));
    }

    /// A name is kept only while a call is there that came before the block.
    #[test]
    fn nothing_is_kept_for_calls_that_are_gone() {
        let all = Arrivals::default();
        let alone = all.arrive();
        alone.takes_access(&[Name::Id("1")]);
        assert_eq!(all.kept(), 0);
        let one = all.arrive();
        let two = all.arrive();
        one.takes_access(&[Name::Id("1")]);
        two.takes_access(&[Name::Id("2"), Name::ExternalId("2")]);
        assert_eq!(all.kept(), 3);
        drop(two);
        assert_eq!(all.kept(), 3);
        drop(alone);
        // The first that is left is `one`, and only `two` is after it.
        assert_eq!(all.kept(), 2);
        assert!(one.is_overtaken(&[Name::Id("2")]));
        drop(one);
        assert_eq!(all.kept(), 0);
    }
}

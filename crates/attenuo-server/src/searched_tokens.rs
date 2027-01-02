//! The tokens of users that the answers of an upstream are searched for (ADR-0046 section 6),
//! whichever source gave them: the exchange at a broker ([`crate::user_exchange`]) or a sign-in at
//! a tool ([`crate::user_connection`]).
//!
//! A source has a first list, of the tokens to send, and [`Known`], the second. Each token that it
//! gets goes into both, and stays in the second until it expires. The limits here hold for those
//! that are not in the first list any more. `U` is what a source knows a user by.
//!
//! Nothing here has a lock or a clock: the source has both.

use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;
use std::time::Duration;

use attenuo_proxy::{SearchList, UserCredential};

/// Tokens to search for that are no longer sent, for one user.
pub(crate) const MAX_OLDER_PER_USER: usize = 64;
/// Tokens to search for that are no longer sent, in all.
pub(crate) const MAX_OLDER: usize = 50_000;
/// Bytes of tokens to search for that are no longer sent, in all.
pub(crate) const MAX_OLDER_BYTES: usize = 64 * 1024 * 1024;

/// The second list: every token that may still be valid.
pub(crate) struct Known<U> {
    pub(crate) users: HashMap<U, OfUser>,
    /// The user of each token, by the time the token expires.
    pub(crate) users_of: ByEnd<u64, U>,
    /// The tokens that are not in the first list. A lower number was fetched earlier.
    pub(crate) older: BTreeMap<u64, U>,
    pub(crate) older_bytes: usize,
}

/// The tokens of one user.
#[derive(Default)]
pub(crate) struct OfUser {
    pub(crate) sending: BTreeMap<u64, KnownToken>,
    pub(crate) older: BTreeMap<u64, KnownToken>,
    /// The list as last asked for, and the time from which one of its tokens is expired. `None`
    /// after a change.
    pub(crate) list: Option<(SearchList, Duration)>,
}

/// A token that may still be valid.
pub(crate) struct KnownToken {
    pub(crate) credential: UserCredential,
    /// The length of the token.
    pub(crate) bytes: usize,
    /// When it is searched for no longer.
    pub(crate) until: Duration,
}

impl<U: Clone + Eq + Hash> Default for Known<U> {
    fn default() -> Self {
        Self::new()
    }
}

impl<U: Clone + Eq + Hash> Known<U> {
    pub(crate) fn new() -> Self {
        Self {
            users: HashMap::new(),
            users_of: ByEnd::new(),
            older: BTreeMap::new(),
            older_bytes: 0,
        }
    }

    /// Add a token of `user` that is in the first list. The one who gives the tokens may give the
    /// same one again (`is_same`): then the entry it has goes, so that one token does not take the
    /// room of others.
    pub(crate) fn add_for(
        &mut self,
        user: U,
        id: u64,
        mut token: KnownToken,
        is_same: impl Fn(&UserCredential) -> bool,
    ) {
        let same: Vec<(u64, Duration)> = self
            .users
            .get(&user)
            .into_iter()
            .flat_map(OfUser::tokens)
            .filter(|(_, old)| is_same(&old.credential))
            .map(|(&id, old)| (id, old.until))
            .collect();
        for (old, until) in same {
            token.until = token.until.max(until);
            self.forget(old);
        }
        self.users_of.insert(id, token.until, user.clone());
        let of = self.users.entry(user).or_default();
        of.sending.insert(id, token);
        of.list = None;
    }

    /// The token `id` is no longer in the first list, so the limits hold for it. Did one of them
    /// drop a token?
    pub(crate) fn older(&mut self, id: u64) -> bool {
        let Some((_, user)) = self.users_of.get(&id) else {
            return false;
        };
        let user = user.clone();
        let Some(of) = self.users.get_mut(&user) else {
            return false;
        };
        let Some(token) = of.sending.remove(&id) else {
            return false;
        };
        self.older_bytes += token.bytes;
        of.older.insert(id, token);
        self.older.insert(id, user);
        let mut dropped = false;
        if of.older.len() > MAX_OLDER_PER_USER {
            if let Some(&oldest) = of.older.keys().next() {
                self.forget(oldest);
                dropped = true;
            }
        }
        while self.older.len() > MAX_OLDER || self.older_bytes > MAX_OLDER_BYTES {
            let Some(&oldest) = self.older.keys().next() else {
                break;
            };
            self.forget(oldest);
            dropped = true;
        }
        dropped
    }

    /// The tokens of `user` that would be searched for without an end ([`Duration::MAX`]) are
    /// searched for until `at`.
    pub(crate) fn end_at(&mut self, user: &U, at: Duration) {
        let Some(of) = self.users.get_mut(user) else {
            return;
        };
        for (id, token) in of.sending.iter_mut().chain(of.older.iter_mut()) {
            if token.until == Duration::MAX {
                token.until = at;
                self.users_of.remove(id);
                self.users_of.insert(*id, at, user.clone());
            }
        }
    }

    /// Drop the token `id`.
    pub(crate) fn forget(&mut self, id: u64) {
        let Some(user) = self.users_of.remove(&id) else {
            return;
        };
        self.older.remove(&id);
        let Some(of) = self.users.get_mut(&user) else {
            return;
        };
        of.sending.remove(&id);
        if let Some(token) = of.older.remove(&id) {
            self.older_bytes -= token.bytes;
        }
        of.list = None;
        if of.sending.is_empty() && of.older.is_empty() {
            self.users.remove(&user);
        }
    }

    /// The tokens of `user` to search for.
    pub(crate) fn list_for(&mut self, user: &U, now: Duration) -> SearchList {
        let Some(of) = self.users.get(user) else {
            return SearchList::default();
        };
        if let Some((list, until)) = &of.list {
            if now < *until {
                return list.clone();
            }
        }
        let expired: Vec<u64> = of
            .tokens()
            .filter(|(_, token)| token.until <= now)
            .map(|(&id, _)| id)
            .collect();
        for id in expired {
            self.forget(id);
        }
        let Some(of) = self.users.get_mut(user) else {
            return SearchList::default();
        };
        let list: SearchList = of.tokens().map(|(_, t)| t.credential.clone()).collect();
        let until = of.tokens().map(|(_, t)| t.until).min().unwrap_or(now);
        of.list = Some((list.clone(), until));
        list
    }
}

impl OfUser {
    pub(crate) fn tokens(&self) -> impl Iterator<Item = (&u64, &KnownToken)> {
        self.sending.iter().chain(&self.older)
    }
}

/// A map whose entries each end at a time. An entry that has ended is still there until it is
/// removed.
pub(crate) struct ByEnd<K, V> {
    pub(crate) entries: HashMap<K, (Duration, u64, V)>,
    /// The number tells entries that end at the same time apart, in the order they came.
    pub(crate) order: BTreeMap<(Duration, u64), K>,
    next: u64,
}

impl<K: Clone + Eq + Hash, V> Default for ByEnd<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Clone + Eq + Hash, V> ByEnd<K, V> {
    pub(crate) fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: BTreeMap::new(),
            next: 0,
        }
    }

    /// Takes the place of an entry that `key` has.
    pub(crate) fn insert(&mut self, key: K, end: Duration, value: V) {
        self.remove(&key);
        let number = self.next;
        self.next += 1;
        self.order.insert((end, number), key.clone());
        self.entries.insert(key, (end, number, value));
    }

    /// The end and the value of `key`, also when it has ended.
    pub(crate) fn get(&self, key: &K) -> Option<(Duration, &V)> {
        self.entries.get(key).map(|(end, _, value)| (*end, value))
    }

    pub(crate) fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.entries.get_mut(key).map(|(_, _, value)| value)
    }

    pub(crate) fn remove(&mut self, key: &K) -> Option<V> {
        let (end, number, value) = self.entries.remove(key)?;
        self.order.remove(&(end, number));
        Some(value)
    }

    /// The key that ends first.
    pub(crate) fn first(&self) -> Option<&K> {
        self.order.values().next()
    }

    /// The key that ends first, when it has ended.
    pub(crate) fn first_ended(&self, now: Duration) -> Option<&K> {
        let ((end, _), key) = self.order.iter().next()?;
        (*end <= now).then_some(key)
    }

    pub(crate) fn keys(&self) -> impl Iterator<Item = &K> {
        self.entries.keys()
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

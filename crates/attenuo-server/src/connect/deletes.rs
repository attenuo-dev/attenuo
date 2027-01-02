//! What several pieces of work that delete connections of one user know of each other: a disconnect
//! ([`super::disconnect`]), an operator's delete ([`super::deletion`]) and a sign-in that replaces a
//! row ([`super::flow`]).
//!
//! **One record for each connection that went.** Whoever is told by the store that it deleted a row
//! has the record. When the answer of the store is lost, the row is found gone later, and then only
//! one may say so. So all of them take turns at the store ([`OfUser::turn`]) and note each row that
//! has a record ([`OfUser::went`]).
//!
//! **An operator's delete that is tried again** stops only for a later one of the same user that is
//! tried again too ([`Trying::is_last`]). The rows of which it is not known whether a delete took
//! them are here, and not with the delete that lost the answer. So they go to whichever delete the
//! store answers next. That one ends the tries of all others ([`OfUser::all_went`]), since nothing is
//! left for them: what the user connects after it stays.
//!
//! The list is one for all tenants, by the tenant's name, and has a user for as long as somebody
//! works on the user's connections.

use std::collections::{BTreeSet, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use attenuo_audit::ConnectionUser;

use super::disconnect::{Login, Row};
use crate::user_connection::ClosedToken;

/// See the module.
#[derive(Default)]
pub(super) struct Deletes {
    users: Mutex<Vec<(String, ConnectionUser, Weak<OfUser>)>>,
}

/// What is known of one user of one tenant.
#[derive(Default)]
pub(super) struct OfUser {
    turn: Arc<tokio::sync::Mutex<()>>,
    known: Mutex<Known>,
}

#[derive(Default)]
struct Known {
    next: u64,
    /// The deletes of an operator that are tried again, by the number each got.
    trying: BTreeSet<u64>,
    /// The connections that went and have a record, by their ids.
    went: HashSet<String>,
    unsure: Unsure,
}

/// The connections of which it is not known whether an operator's delete took them.
#[derive(Default)]
pub(super) struct Unsure {
    /// Each with its provider, as it was read.
    pub(super) rows: Vec<(String, Row)>,
    /// The access tokens of their entries.
    pub(super) tokens: Vec<ClosedToken>,
}

impl Deletes {
    /// The user `user` of `tenant`, to be held for as long as the work lasts.
    pub(super) fn of(&self, tenant: &str, user: &ConnectionUser) -> Arc<OfUser> {
        let mut users = self.users.lock().unwrap_or_else(PoisonError::into_inner);
        users.retain(|(_, _, of)| of.strong_count() > 0);
        let mut all = users.iter();
        let found = all.find(|(t, u, _)| t == tenant && u == user);
        if let Some(of) = found.and_then(|(_, _, of)| of.upgrade()) {
            return of;
        }
        let of = Arc::new(OfUser::default());
        users.push((tenant.to_owned(), user.clone(), Arc::downgrade(&of)));
        of
    }
}

impl OfUser {
    fn known(&self) -> MutexGuard<'_, Known> {
        self.known.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The turn at the store. It is held from before a row is deleted, or looked for, until what
    /// came of it is noted here.
    pub(super) async fn turn(&self) -> tokio::sync::OwnedMutexGuard<()> {
        Arc::clone(&self.turn).lock_owned().await
    }

    /// The connection `id` has gone, and the caller writes the record. `false` when somebody else
    /// has it already.
    pub(super) fn went(&self, id: &str) -> bool {
        self.known().went.insert(id.to_owned())
    }

    #[cfg(test)]
    pub(super) fn has_record(&self, id: &str) -> bool {
        self.known().went.contains(id)
    }

    /// The store did not say whether a delete took these.
    pub(super) fn not_known(&self, more: Unsure) {
        let mut known = self.known();
        read_again(&mut known.unsure.rows, more.rows);
        known.unsure.tokens.extend(more.tokens);
    }

    /// The store has answered, and none of the user's connections of before is there: what it did
    /// not say before, without those that have a record. No delete of before is tried again.
    pub(super) fn all_went(&self) -> Unsure {
        let mut known = self.known();
        known.trying.clear();
        let mut unsure = std::mem::take(&mut known.unsure);
        unsure
            .rows
            .retain(|(_, row)| known.went.insert(row.id.clone()));
        unsure
    }

    /// The ids of the connections of which it is not known whether they went.
    pub(super) fn unsure(&self) -> Vec<String> {
        let known = self.known();
        known
            .unsure
            .rows
            .iter()
            .map(|(_, r)| r.id.clone())
            .collect()
    }

    /// An operator's delete begins to try again.
    pub(super) fn try_again(self: &Arc<Self>) -> Trying {
        let mut known = self.known();
        known.next += 1;
        let number = known.next;
        known.trying.insert(number);
        Trying {
            of: Arc::clone(self),
            number,
        }
    }
}

/// An operator's delete that is tried again, for as long as this lives.
pub(super) struct Trying {
    of: Arc<OfUser>,
    number: u64,
}

impl Trying {
    /// Is there no later delete of the user that is tried again, and none that the store answered
    /// since? Such a one went on for this one.
    pub(super) fn is_last(&self) -> bool {
        self.of.known().trying.last() == Some(&self.number)
    }
}

impl Drop for Trying {
    fn drop(&mut self) {
        self.of.known().trying.remove(&self.number);
    }
}

/// Put the connections `now`, which were read later, in `rows`. Of one that is in both the later
/// one counts, since a refresh may have put another login in the row. One that does not open now
/// leaves what was read before.
pub(super) fn read_again(rows: &mut Vec<(String, Row)>, now: Vec<(String, Row)>) {
    for (provider, row) in now {
        match rows.iter_mut().find(|(_, before)| before.id == row.id) {
            None => rows.push((provider, row)),
            Some(_) if matches!(row.login, Login::Unreadable) => {}
            Some(before) => *before = (provider, row),
        }
    }
}

#[cfg(test)]
#[path = "deletes_tests.rs"]
mod tests;

//! The callbacks of the pages that run now and can leave something behind for a user: those of the
//! sign-ins on the page, which can make a page session, and those of the flows at the tools, which
//! can store a connection. Whoever deletes all connections of a user waits for them
//! ([`super::deletion`]).
//!
//! The list is one for all tenants, by the tenant's name. So a callback that began before its
//! tenant was disabled is still seen when the tenant is served again.
//!
//! **What is waited for** are the callbacks that run when the wait begins, and none that begins
//! later. So a wait ends: a callback of a sign-in ends with its request, and one that has a login
//! of a tool to store ends once the store and the tool have answered or their time is over.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use attenuo_audit::ConnectionUser;
use tokio::sync::Notify;

#[cfg(test)]
thread_local! {
    /// Tests: the steps of this thread's callbacks, and whether the callback was in the list then.
    pub(crate) static STEPS: std::cell::RefCell<Vec<(&'static str, bool)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// See the module.
pub(super) struct Callbacks {
    list: Mutex<List>,
    ended: Notify,
}

#[derive(Default)]
struct List {
    next: u64,
    running: BTreeMap<u64, Whose>,
}

/// A callback's tenant and user. A sign-in on the page has no user yet.
type Whose = (String, Option<ConnectionUser>);

/// A callback that runs, for as long as this lives.
pub(super) struct Running {
    of: Arc<Callbacks>,
    number: u64,
}

impl Callbacks {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            list: Mutex::default(),
            ended: Notify::new(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, List> {
        self.list.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The callback of a sign-in on the page of `tenant` begins. To be called before its code is
    /// sent.
    pub(super) fn sign_in(self: &Arc<Self>, tenant: &str) -> Running {
        self.begin((tenant.to_owned(), None))
    }

    /// The callback of a flow of `user` has a login that it will store. To be called before its
    /// last look at the page session: then either that look finds none, or this is waited for.
    pub(super) fn storing(self: &Arc<Self>, tenant: &str, user: &ConnectionUser) -> Running {
        self.begin((tenant.to_owned(), Some(user.clone())))
    }

    fn begin(self: &Arc<Self>, whose: Whose) -> Running {
        let mut list = self.lock();
        list.next += 1;
        let number = list.next;
        list.running.insert(number, whose);
        Running {
            of: Arc::clone(self),
            number,
        }
    }

    /// Tests: note `step` in [`STEPS`], of a callback of `user`, or of a sign-in on the page.
    #[cfg(test)]
    pub(super) fn note(&self, step: &'static str, tenant: &str, user: Option<&ConnectionUser>) {
        let whose = (tenant.to_owned(), user.cloned());
        let is_there = self.lock().running.values().any(|w| *w == whose);
        STEPS.with_borrow_mut(|steps| steps.push((step, is_there)));
    }

    /// Wait until the sign-ins on the page of `tenant` have ended that come back now.
    pub(super) async fn sign_ins_end(&self, tenant: &str) {
        self.end(&(tenant.to_owned(), None)).await;
    }

    /// Wait until the callbacks have ended that store a login of `user` now.
    pub(super) async fn stores_end(&self, tenant: &str, user: &ConnectionUser) {
        self.end(&(tenant.to_owned(), Some(user.clone()))).await;
    }

    async fn end(&self, whose: &Whose) {
        let last = self.lock().next;
        loop {
            let ended = self.ended.notified();
            tokio::pin!(ended);
            // From here on no end is missed.
            ended.as_mut().enable();
            let runs = |(_, w): (&u64, &Whose)| w == whose;
            if !self.lock().running.range(..=last).any(runs) {
                return;
            }
            ended.await;
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.of.lock().running.remove(&self.number);
        self.of.ended.notify_waiters();
    }
}

#[cfg(test)]
#[path = "callbacks_tests.rs"]
mod tests;

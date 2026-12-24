//! The tokens of the users of each tenant other than the default, for its upstreams with
//! `[upstreams.credential] kind = "user_exchange"` (ADR-0046 section 4).
//!
//! A tenant's state is built again after a tenants reload, a policy reload, a guard reload and
//! more, and with it its [`UserExchange`](crate::user_exchange::UserExchange). The tokens must
//! outlive that, or each such reload would send every user of the tenant to the brokers at once,
//! and an answer would no longer be searched for the tokens from before. So they are kept here,
//! by the tenant's name, each tenant's in a [`Tokens`] of its own.
//!
//! **What follows the tenants in force.** [`UserTokens::follow`] gives each tenant that is served
//! the settings of its spec ([`Tokens::put_in_force`]), so that a token got with others is not
//! sent any more, and closes the [`Tokens`] of each that is not. It is called after each change
//! of the tenants in force ([`crate::tenancy::forget_unserved`]) and by each build of a state that
//! needs one. It reads the tenants in force under its own lock, so of two calls the later one
//! never applies an older set. The set that was applied last is not applied again: every build
//! asks, and there may be thousands of tenants.
//!
//! **Who waits for it.** A build and a reload, and no request of a tenant that has its state:
//! whether a state's tokens are still its tenant's is read without a lock ([`Tokens::is_closed`]).
//! A tenant that is no longer served has its tokens closed under the lock, which costs nothing.
//! They are dropped by [`Closed`], after every lock that a request of another tenant could wait
//! for was let go. A build that is the first to see a tenant gone drops them while it holds the
//! lock of its own tenant's builds, for which only the requests that wait for that state wait.
//!
//! **What cannot come back.** A [`Tokens`] that was closed stays so, and a tenant that is served
//! again gets a new one. So a request or a fetch that began before can put nothing there: it holds
//! the closed one. A build that began before may get the new one, and gets and sends a token there
//! only when its settings are the ones in force now. A state that holds another one than its tenant has now is
//! built again ([`crate::tenant::TenantRegistry::built`]).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::in_force::InForce;
use crate::metrics::{Metrics, TenantUserTokenCounters};
use crate::tenancy::Tenants;
use crate::tenant::TenantState;
use crate::user_exchange::Tokens;

/// The tokens of one tenant's users, and the counts of its requests for them.
#[derive(Clone)]
pub(crate) struct OfTenant {
    pub(crate) tokens: Arc<Tokens>,
    pub(crate) counts: Arc<TenantUserTokenCounters>,
}

/// See the module.
#[derive(Default)]
pub(crate) struct UserTokens {
    all: Mutex<All>,
}

#[derive(Default)]
struct All {
    /// By the name of the tenant. One that never had an upstream of this kind since it was served
    /// has no entry.
    tenants: BTreeMap<String, OfTenant>,
    /// The tenants in force that [`UserTokens::follow`] applied last.
    followed: Option<Arc<Tenants>>,
}

/// The tokens that [`UserTokens::follow`] closed. Dropping this drops them, which takes a while
/// when there are many: do it with no lock held that a request of another tenant needs.
#[must_use = "drop it once every lock that other tenants need is let go"]
#[derive(Default)]
pub(crate) struct Closed(Vec<Arc<Tokens>>);

impl Drop for Closed {
    fn drop(&mut self) {
        for tokens in &self.0 {
            tokens.clear();
        }
    }
}

impl UserTokens {
    fn lock(&self) -> MutexGuard<'_, All> {
        self.all.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Bring every tenant's tokens in line with the tenants in force now (see the module). What
    /// was closed is given back, for the caller to drop.
    pub(crate) fn follow(&self, others: &InForce<Tenants>, metrics: &Metrics) -> Closed {
        let mut locked = self.lock();
        let others = others.snapshot();
        #[cfg(test)]
        if let Some(hook) = AFTER_READING.with(|h| h.borrow_mut().take()) {
            hook();
        }
        let mut closed = Closed::default();
        // The same allocation: it is held here, so no later set can have its address.
        if locked
            .followed
            .as_ref()
            .is_some_and(|f| Arc::ptr_eq(f, &others))
        {
            return closed;
        }
        // Noted again once the set was applied. A look that a panic ends leaves none, so the next
        // one is made in full, also when it finds the set from before.
        locked.followed = None;
        let all = &mut locked.tenants;
        all.retain(|name, of| {
            let served = crate::tenancy::serves(&others, name);
            if !served {
                of.tokens.close();
                closed.0.push(of.tokens.clone());
                metrics.forget_tenant_user_tokens(name);
            }
            served
        });
        #[cfg(test)]
        if let Some(hook) = HALF_APPLIED.with(|h| h.borrow_mut().take()) {
            hook();
        }
        for (name, entry) in &others.entries {
            let Some(spec) = entry.spec.as_ref().filter(|spec| spec.enabled) else {
                continue;
            };
            let settings = &spec.user_exchange;
            let upstreams = || settings.routes.keys().map(String::as_str);
            if let Some(of) = all.get(name) {
                of.tokens.put_in_force(settings);
                of.counts.of(upstreams());
            } else if !settings.routes.is_empty() {
                tracing::warn!(
                    tenant = %name,
                    "calling an upstream with the user's own token is experimental: it may \
                     change in any release (ADR-0046)"
                );
                let of = OfTenant {
                    tokens: Tokens::new(Some(name)),
                    counts: metrics.tenant_user_tokens(name),
                };
                of.tokens.put_in_force(settings);
                of.counts.of(upstreams());
                all.insert(name.clone(), of);
            }
        }
        locked.followed = Some(others);
        drop(locked);
        closed
    }

    /// Whether a [`follow`](Self::follow), or a look at one tenant, holds the lock now.
    #[cfg(test)]
    pub(crate) fn is_locked(&self) -> bool {
        matches!(
            self.all.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        )
    }

    /// Those of the tenant `name`, when it is served and has had an upstream of this kind.
    pub(crate) fn of(&self, name: &str) -> Option<OfTenant> {
        self.lock().tenants.get(name).cloned()
    }

    /// Whether `state` keeps its users' tokens where its tenant's are now, or has none to keep.
    /// The tenant's are where they were until they are closed, so no lock is needed: this is asked
    /// for each request.
    pub(crate) fn are_those_of(state: &TenantState) -> bool {
        let source = state.user_exchange.as_ref();
        source.is_none_or(|source| !source.tokens().is_closed())
    }
}

#[cfg(test)]
thread_local! {
    static AFTER_READING: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
    static HALF_APPLIED: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Run `hook` in the next [`UserTokens::follow`] on this thread, once the tenants that are gone
/// were closed and before the others are looked at.
#[cfg(test)]
pub(crate) fn half_applied(hook: Box<dyn FnOnce()>) {
    HALF_APPLIED.with(|h| *h.borrow_mut() = Some(hook));
}

/// Run `hook` in the next [`UserTokens::follow`] on this thread, right after it read the tenants
/// in force.
#[cfg(test)]
pub(crate) fn after_reading(hook: Box<dyn FnOnce()>) {
    AFTER_READING.with(|h| *h.borrow_mut() = Some(hook));
}

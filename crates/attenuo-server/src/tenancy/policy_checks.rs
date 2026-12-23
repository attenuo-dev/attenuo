//! Checking the policies of many tenants (design/tenancy-enable-and-import.md, section 4.15).
//!
//! A tenants reload and a guard reload check that every tenant's policies build with the
//! platform guard, and a takeover runs both. The build is most of their time: 1.5 ms for a
//! tenant with one policy, 155 ms with 100 tools and 200 policies. Two things keep it short.
//!
//! **What built is not built again.** [`PolicyChecks`] holds, for each tenant, the key of the
//! last build of its policies that passed in this process: the SHA-256 of everything the build
//! reads ([`PolicyInputs::key`]), taken from the bytes read in this pass. The same inputs build
//! the same engine, so a tenant with the same key passes without a build. The files are read
//! and hashed at every pass, and everything else about a tenant is checked as before.
//!
//! - Only the key is kept, never the engine: the check drops what it builds, and the state of
//!   a tenant builds its own engine from its files ([`crate::tenancy::runtime`]).
//! - A refusal is not kept, and it removes what was known. A tenant whose policies do not build
//!   is built, and refused with the reason, at every pass; one refused for another cause is
//!   built again when that is mended.
//! - The state of a tenant is built from its files only when they are the ones the last tenants
//!   reload checked ([`crate::tenancy::spec::read_checked`]), as before: a file changed since is
//!   refused there, whatever is known here.
//! - Nothing is written to disk: a new process builds every tenant once.
//! - The key is kept as soon as the tenant is checked. A pass that nobody waits for any more (a
//!   takeover that ran out of time) goes on to its end, and the next one builds only the rest.
//!
//! **Several tenants at a time.** [`in_order`] spreads the tenants over a few threads of its
//! own and gives the answers in the order of the names.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use crate::state::PolicyInputs;

/// The most tenants checked at a time, whatever the number of cores.
const AT_ONCE_MAX: usize = 8;

/// The policies this process has built, by tenant: see the module docs.
#[derive(Debug, Default)]
pub(crate) struct PolicyChecks {
    /// The key of each tenant's last build that passed: one at most for each tenant directory,
    /// since [`PolicyChecks::keep_only`] drops those of the names that are gone.
    passed: Mutex<BTreeMap<String, [u8; 32]>>,
    /// Tests: how many builds every pass together began.
    #[cfg(test)]
    pub(crate) builds: AtomicUsize,
}

impl PolicyChecks {
    /// One pass over the tenants (or over one of them), which counts what it built.
    pub(crate) fn pass(&self) -> PolicyPass<'_> {
        PolicyPass {
            checks: self,
            built: AtomicUsize::new(0),
            unchanged: AtomicUsize::new(0),
        }
    }

    /// Forget every tenant whose name `keep` does not hold.
    pub(crate) fn keep_only(&self, keep: impl Fn(&str) -> bool) {
        self.passed().retain(|name, _| keep(name));
    }

    /// Tests: the tenants whose policies are known to build.
    #[cfg(test)]
    pub(crate) fn known(&self) -> Vec<String> {
        self.passed().keys().cloned().collect()
    }

    /// Nothing runs under the lock but one read or write of the map, so a poisoned one is whole.
    fn passed(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, [u8; 32]>> {
        self.passed.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One pass: see [`PolicyChecks::pass`].
#[derive(Debug)]
pub(crate) struct PolicyPass<'a> {
    checks: &'a PolicyChecks,
    built: AtomicUsize,
    unchanged: AtomicUsize,
}

impl PolicyPass<'_> {
    /// Check that `inputs` build a policy engine: by building it, or because the last build
    /// for the same tenant that passed had the same inputs. Blocking.
    ///
    /// # Errors
    ///
    /// Why they do not build ([`PolicyInputs::build`]).
    pub(crate) fn check(&self, inputs: PolicyInputs) -> anyhow::Result<()> {
        let tenant = inputs.tenant().to_owned();
        let key = inputs.key();
        if key.is_some() && self.checks.passed().get(&tenant) == key.as_ref() {
            self.unchanged.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        self.built.fetch_add(1, Ordering::Relaxed);
        #[cfg(test)]
        self.checks.builds.fetch_add(1, Ordering::Relaxed);
        // Known only once it has built: a refusal, or a panic, leaves nothing.
        self.forget(&tenant);
        inputs.build()?;
        if let Some(key) = key {
            self.checks.passed().insert(tenant, key);
        }
        Ok(())
    }

    /// Forget the policies of `tenant`, which was refused for any cause.
    pub(crate) fn forget(&self, tenant: &str) {
        self.checks.passed().remove(tenant);
    }

    /// How many tenants' policies were built, and how many were known to build.
    pub(crate) fn counts(&self) -> (usize, usize) {
        (
            self.built.load(Ordering::Relaxed),
            self.unchanged.load(Ordering::Relaxed),
        )
    }

    /// Log [`counts`](Self::counts). A tenant that is not built logs no line of its own: this
    /// one says how many there are.
    pub(crate) fn log(&self, what: &str) {
        let (built, unchanged) = self.counts();
        tracing::info!(
            built,
            unchanged,
            "{what}: the tenants' policies are checked"
        );
    }
}

/// How many tenants are checked at a time: one for each core, at most [`AT_ONCE_MAX`].
pub(crate) fn at_once() -> usize {
    std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(AT_ONCE_MAX)
}

/// `f` of each of `items`, `at_once` at a time, the answers in the order of `items`. The
/// calling thread does its part, so a helper thread that cannot be started only makes it
/// slower. Each helper logs where the caller logs and has its runtime. Blocking.
///
/// # Panics
///
/// When `f` panics: no further item is begun, and the panic goes on in the caller once the
/// items already begun are done.
pub(crate) fn in_order<T: Sync, R: Send>(
    items: &[T],
    at_once: usize,
    f: impl Fn(&T) -> R + Sync,
) -> Vec<R> {
    /// Ends the pass when the item in hand panics.
    struct Stop<'a>(&'a AtomicUsize, usize);
    impl Drop for Stop<'_> {
        fn drop(&mut self) {
            if std::thread::panicking() {
                self.0.store(self.1, Ordering::Relaxed);
            }
        }
    }
    let next = AtomicUsize::new(0);
    let work = || {
        let _stop = Stop(&next, items.len());
        let mut done = Vec::new();
        loop {
            let i = next.fetch_add(1, Ordering::Relaxed);
            let Some(item) = items.get(i) else {
                return done;
            };
            done.push((i, f(item)));
        }
    };
    let log = tracing::dispatcher::get_default(Clone::clone);
    let span = tracing::Span::current();
    let runtime = tokio::runtime::Handle::try_current().ok();
    let helper = || {
        let _runtime = runtime.as_ref().map(tokio::runtime::Handle::enter);
        tracing::dispatcher::with_default(&log, || span.in_scope(work))
    };
    let mut done = std::thread::scope(|s| {
        let helpers: Vec<_> = (1..at_once.min(items.len()))
            .map_while(|_| {
                std::thread::Builder::new()
                    .name("attenuo-tenants".to_owned())
                    .spawn_scoped(s, helper)
                    .map_err(|e| tracing::warn!(error = %e, "a helper thread was not started"))
                    .ok()
            })
            .collect();
        let mut done = work();
        for h in helpers {
            match h.join() {
                Ok(more) => done.extend(more),
                Err(panic) => std::panic::resume_unwind(panic),
            }
        }
        done
    });
    done.sort_unstable_by_key(|(i, _)| *i);
    done.into_iter().map(|(_, r)| r).collect()
}

#[cfg(test)]
#[path = "policy_checks_tests.rs"]
mod tests;

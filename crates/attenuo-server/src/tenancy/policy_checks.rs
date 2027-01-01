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
//! - Only the key is kept, and whether a policy asks for approvals, never the engine: the check
//!   drops what it builds, and the state of a tenant builds its own engine from its files
//!   ([`crate::tenancy::runtime`]).
//! - A refusal is not kept, and it removes what was known. A tenant whose policies do not build
//!   is built, and refused with the reason, at every pass; one refused for another cause is
//!   built again when that is mended. Only these leave what is known, since none has looked at
//!   the policies: a guard reload that finds other files than those in force
//!   ([`crate::tenancy::guard`]), a tenants reload or a guard reload that did not get the
//!   tenant's files in time ([`crate::tenancy::reads::NoAnswer::Late`]), and the cluster report
//!   when the files cannot be read as a tenant's (below).
//!   Each refusal removes it where it is decided, so also in work that nobody waits for any
//!   more. A tenant's own policy reload forgets it whatever it answers but a success, a late
//!   read among them, and when it is cut off. A retire of the tenant's name forgets it too.
//! - The state of a tenant is built from its files only when they are the ones the last tenants
//!   reload checked ([`crate::tenancy::spec::read_checked`]), as before: a file changed since is
//!   refused there, whatever is known here.
//! - Nothing is written to disk: a new process builds every tenant once.
//! - The key is kept as soon as the tenant is checked. A pass that nobody waits for any more (a
//!   takeover that ran out of time) goes on to its end, its reads within their limits
//!   ([`crate::tenancy::reads::to_its_end`]). The next one builds only the rest: for
//!   a tenant the other pass has in hand it waits, and takes what that build found.
//! - Such an old pass may write the key of files that have changed since, or of a tenant that
//!   is gone or that a newer pass refused. That key is still one of inputs that did build, and
//!   other files have another.
//!   It may also remove what a newer pass wrote, and then the tenant is built once more.
//!
//! - The cluster report checks the tenants whose files changed
//!   ([`crate::tenancy::report_checks`]), and its builds count here as any other's: the load
//!   that follows finds the policies built. A refusal by the checks of a tenant's sections
//!   counts too. One by the part that reads its files does not, nor one for a token that is
//!   another's: its policies did build.
//!
//! **Several tenants at a time.** At a start [`in_order`] spreads the tenants over a few threads
//! of its own and gives the answers in the order of the names. A reload reads the files within
//! limits and checks what they gave on the blocking pool ([`crate::tenancy::reads::each`]). All
//! passes of the process together build at most [`at_once`] tenants at a time. No build reads a
//! file, so one that waits for another waits for no disk.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use attenuo_policy::PolicyEngine;

use crate::state::PolicyInputs;

/// The most tenants checked at a time, whatever the number of cores.
const AT_ONCE_MAX: usize = 8;

/// The stack of a thread that checks tenants: that of the runtime's blocking threads, where a
/// tenant's state is built, so that a build has the same room in both. `attenuo-policy` reads
/// the texts on a large stack of its own.
const STACK: usize = 2 * 1024 * 1024;

/// The policies this process has built, by tenant: see the module docs.
#[derive(Debug, Default)]
pub(crate) struct PolicyChecks {
    known: Mutex<Known>,
    /// Told whenever a build ends.
    ended: Condvar,
    /// Tests: how many builds every pass together began.
    #[cfg(test)]
    pub(crate) builds: AtomicUsize,
    /// Tests: called with the tenant's name when its build begins.
    #[cfg(test)]
    pub(crate) on_build: tests::OnBuild,
}

#[derive(Debug, Default)]
struct Known {
    /// What is kept of each tenant's last build that passed: one at most for each tenant directory,
    /// since [`PolicyChecks::keep_only`] drops those of the names that are gone. On a standby,
    /// which does not reload, those the cluster report checked stay.
    passed: BTreeMap<String, Passed>,
    /// The tenants whose policies are being built now, by any pass.
    building: BTreeSet<String>,
}

/// What is kept of a build that passed.
#[derive(Debug, Clone, Copy)]
struct Passed {
    /// The key of its inputs.
    key: [u8; 32],
    /// Whether a policy of it asks for approvals ([`PolicyEngine::asks_for_approval`]).
    asks: bool,
}

/// A build in hand: it ends when this is dropped, also by a panic.
struct InHand<'a>(&'a PolicyChecks, &'a str);

impl Drop for InHand<'_> {
    fn drop(&mut self) {
        self.0.known().building.remove(self.1);
        self.0.ended.notify_all();
    }
}

impl PolicyChecks {
    /// One pass over the tenants (or over one of them), which counts what it built.
    pub(crate) fn pass(&self) -> PolicyPass<'_> {
        self.pass_of(&Arc::default())
    }

    /// A part of the pass that counts in `counts`: a reload checks each tenant in a task of its
    /// own.
    pub(crate) fn pass_of(&self, counts: &Arc<Counts>) -> PolicyPass<'_> {
        PolicyPass {
            checks: self,
            counts: Arc::clone(counts),
        }
    }

    /// Forget every tenant whose name `keep` does not hold.
    pub(crate) fn keep_only(&self, keep: impl Fn(&str) -> bool) {
        self.known().passed.retain(|name, _| keep(name));
    }

    /// Forget the policies of `tenant`, which was refused for any cause.
    pub(crate) fn forget(&self, tenant: &str) {
        self.known().passed.remove(tenant);
    }

    /// Tests: the tenants whose policies are known to build.
    #[cfg(test)]
    pub(crate) fn names(&self) -> Vec<String> {
        self.known().passed.keys().cloned().collect()
    }

    /// Nothing runs under the lock but reads and writes of the two maps, so a poisoned one is
    /// whole.
    fn known(&self) -> MutexGuard<'_, Known> {
        self.known.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// How many tenants' policies one pass built, and how many were known to build.
#[derive(Debug, Default)]
pub(crate) struct Counts {
    built: AtomicUsize,
    unchanged: AtomicUsize,
}

impl Counts {
    /// Log the counts of a pass over all tenants; `what` is what it checks. A tenant that is
    /// not built logs no line of its own: this one says how many there are.
    pub(crate) fn log(&self, what: &str) {
        tracing::info!(
            check = what,
            built = self.built.load(Ordering::Relaxed),
            unchanged = self.unchanged.load(Ordering::Relaxed),
            "the policies of the tenants are checked"
        );
    }
}

/// One pass: see [`PolicyChecks::pass`].
#[derive(Debug)]
pub(crate) struct PolicyPass<'a> {
    checks: &'a PolicyChecks,
    counts: Arc<Counts>,
}

impl PolicyPass<'_> {
    /// Check that `inputs` build a policy engine: by building it, or because the last build
    /// for the same tenant that passed had the same inputs. A build is logged
    /// ([`PolicyInputs::build_and_log`]). Returns whether a policy of it asks for approvals.
    /// Blocking.
    ///
    /// # Errors
    ///
    /// Why they do not build ([`PolicyInputs::build`]).
    pub(crate) fn check(&self, inputs: PolicyInputs) -> anyhow::Result<bool> {
        self.check_by(inputs, PolicyInputs::build_and_log)
    }

    /// [`check`](Self::check), which logs nothing.
    ///
    /// # Errors
    ///
    /// As [`check`](Self::check).
    pub(crate) fn check_quietly(&self, inputs: PolicyInputs) -> anyhow::Result<bool> {
        self.check_by(inputs, PolicyInputs::build)
    }

    fn check_by(
        &self,
        inputs: PolicyInputs,
        build: impl FnOnce(PolicyInputs) -> anyhow::Result<(PolicyEngine, Option<String>)>,
    ) -> anyhow::Result<bool> {
        let tenant = inputs.tenant().to_owned();
        let key = inputs.key();
        let at_once = at_once();
        let mut known = self.checks.known();
        loop {
            let same = known.passed.get(&tenant).filter(|p| Some(p.key) == key);
            if let Some(passed) = same {
                self.counts.unchanged.fetch_add(1, Ordering::Relaxed);
                return Ok(passed.asks);
            }
            if !known.building.contains(&tenant) && known.building.len() < at_once {
                break;
            }
            known = self
                .checks
                .ended
                .wait(known)
                .unwrap_or_else(PoisonError::into_inner);
        }
        // Known only once it has built: a refusal, or a panic, leaves nothing.
        known.passed.remove(&tenant);
        known.building.insert(tenant.clone());
        drop(known);
        let _in_hand = InHand(self.checks, &tenant);
        self.counts.built.fetch_add(1, Ordering::Relaxed);
        #[cfg(test)]
        self.checks.builds.fetch_add(1, Ordering::Relaxed);
        #[cfg(test)]
        self.checks.on_build.call(&tenant);
        let (engine, _) = build(inputs)?;
        let asks = engine.asks_for_approval();
        if let Some(key) = key {
            let passed = Passed { key, asks };
            self.checks.known().passed.insert(tenant.clone(), passed);
        }
        Ok(asks)
    }

    /// [`PolicyChecks::forget`].
    pub(crate) fn forget(&self, tenant: &str) {
        self.checks.forget(tenant);
    }

    /// How many tenants' policies were built, and how many were known to build.
    #[cfg(test)]
    pub(crate) fn counts(&self) -> (usize, usize) {
        (
            self.counts.built.load(Ordering::Relaxed),
            self.counts.unchanged.load(Ordering::Relaxed),
        )
    }

    /// [`Counts::log`].
    pub(crate) fn log(&self, what: &str) {
        self.counts.log(what);
    }
}

/// How many tenants are checked at a time: one for each core, at most [`AT_ONCE_MAX`]. As many
/// policy reloads of tenants may be under way at a time ([`crate::tenancy::reload_lock`]).
pub(crate) fn at_once() -> usize {
    std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(AT_ONCE_MAX)
}

/// `f` of each of `items`, `at_once` at a time, the answers in the order of `items`. `f` runs
/// on threads of its own, all with the same stack ([`STACK`]) whatever the caller's is; only
/// when none can be started does the caller do the work. Each logs where the caller logs and
/// has its runtime. `f` must not use the stores: it is in no scope of the cluster's lead
/// ([`crate::cluster::scoped`]), which a Postgres store asks for. Blocking.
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
        let helpers: Vec<_> = (0..at_once.min(items.len()))
            .map_while(|_| {
                std::thread::Builder::new()
                    .name("attenuo-tenants".to_owned())
                    .stack_size(STACK)
                    .spawn_scoped(s, helper)
                    .map_err(|e| tracing::warn!(error = %e, "a helper thread was not started"))
                    .ok()
            })
            .collect();
        let mut done = if helpers.is_empty() {
            work()
        } else {
            Vec::new()
        };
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

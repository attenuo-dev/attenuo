//! The reads of files made under the lock of the tenants reload ([`super::Tenancy`]'s
//! `reload`), each with a time limit ([`crate::reload_reads`]).
//!
//! The tenants reload, the guard reload (which then takes the lock of the default tenant's
//! policy reload too), a retire and an operators reload take that lock whole, each alone. The
//! policy reloads of tenants share it ([`super::reload_lock`]): a few of them run at once, and
//! the others wait for them. A file on a network mount whose server is gone can keep a
//! read for ever, so no read under it is waited for without a limit. Only the reads have one:
//! what they gave is checked after them ([`super::spec`]), in the time that takes.
//!
//! | Reload | Read | Limit | When it is late |
//! |---|---|---|---|
//! | tenants | the list of `[tenancy] directory` | [`TENANT_READ_LIMIT`] | `500 tenants_directory_unreadable`: nothing changes |
//! | tenants | each tenant's files, [`READS_AT_ONCE`] tenants at once | [`TENANT_READ_LIMIT`] each, [`TENANTS_READ_LIMIT`] for all with the list | that tenant is named in `refused` and keeps what it had, as one whose files do not load |
//! | tenants, retire | the key files or the Vault key of a name served again, or retired with an import to judge ([`super::names`]) | [`TENANT_READ_LIMIT`] each, [`TENANTS_READ_LIMIT`] for all of one reload | that name is refused; a retire answers `503` |
//! | tenants | the first keys of the tenants added | `key_reload::KEY_READ_DEADLINE` each, `key_reload::KEY_READS_TOTAL` for all | that tenant has no keys, and is named in `without_keys` |
//! | guard | `[tenancy] guard_policies` | [`TENANT_READ_LIMIT`] | `500 guard_unreadable`: nothing changes |
//! | guard | each enabled tenant's files, checked with the new guard | as at a tenants reload | that tenant is named in `not_checked`, apart from those the guard does not fit: it is checked when its state is built again, before it serves |
//! | a tenant's policies | its files, up to five times | [`TENANT_READ_LIMIT`] each time, [`POLICY_READS_LIMIT`] for all of one reload | `503 tenant_files_not_read`: nothing changes |
//! | tenants, retire | the files of the tenants whose notifiers or export sinks changed ([`super::workers`]) | [`TENANT_READ_LIMIT`] each, [`TENANTS_READ_LIMIT`] for all | that tenant keeps the workers it has until the next change |
//! | operators | the config file | `reload_reads::READ_LIMIT` | `500 config_unreadable`: nothing changes |
//!
//! The policy reload of the default tenant, whose lock the guard reload also holds, reads its
//! policy file with `reload_reads::READ_LIMIT`. What is left under these locks is no file: the
//! store (its statements and the wait for its writer have time limits of their own) and, on
//! Postgres, the rollback reference in the checkpoint sink, whose requests have theirs.
//!
//! A tenants reload and a guard reload do not build the policies of a tenant that are known to
//! build ([`super::policy_checks`]). A late read says nothing about them, so what is known of
//! them stands. A reading of all the tenants goes on to its end when its reload is gone
//! ([`to_its_end`]), with the same limits.
//!
//! A takeover runs these reloads too, one after another. Their limits do not add up to its
//! 60 s: one read that hangs costs it that read's limit, or fails it with the reload whose file
//! it is; when many are late it fails at its 60 s, and is tried again
//! ([`crate::reload_reads`]).
//!
//! The keys reloads read under locks of their own, with
//! [`RELOADED_KEYS_LIMIT`](super::key_reload::RELOADED_KEYS_LIMIT):
//!
//! | Reload | Read | When it is late |
//! |---|---|---|
//! | a tenant's keys | its key files or its Vault key, under the tenant's lock, which a takeover waits for | `422 key_file_unreadable` (`keys_signer_failed` for a Vault key): the keys in force stay |
//! | platform keys | the platform chain's, under the lock of that reload | the same |
//!
//! A reload that waited for one of these locks, or for the tenants reload's, asks for its term
//! once it has it and before it reads. So a takeover, which waits for the same locks, waits for
//! the one reload that reads and not for those in line.
//!
//! A takeover also reads the platform chain's key, or makes it. The full rollback check reads the
//! one the node lacks, and reads it again when the one it has does not verify the sink's newest
//! checkpoint, at a reconnect on the thread that keeps the lease ([`super::platform`]). Each has
//! `key_reload::KEY_READ_DEADLINE`, and a late one fails the takeover or the check with
//! `platform_key_unavailable`.
//!
//! Two more read the keys of many tenants, `key_reload::KEY_READS_AT_ONCE` at a time, with
//! `key_reload::KEY_READ_DEADLINE` for each and `key_reload::KEY_READS_TOTAL` for all: a tenant's
//! keys reload, the claims of the tenants with no keys (a late one refuses the reload for now),
//! and a takeover, every tenant's keys (a late one leaves its tenant with none).
//!
//! The reads that no reload waits for any more go on, two of one tenant and 64 of all at most,
//! counted apart for the files and for each use of the keys ([`crate::reload_reads`]). Nothing
//! else counts with a takeover's reads of keys. The reads for a tenant's routes are two for each
//! tenants reload that checked the files, and four of one tenant over all of them.
//!
//! Not under any of these locks, and with [`TENANT_READ_LIMIT`] too: the files of a tenant whose state is
//! built for a request ([`super::runtime`]). Late ones fail the build, and the tenant answers
//! `404 tenant_unknown`. A SPIFFE state file the build found unused is set aside with the same
//! limit, and a late one is left for the next build.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::reload_reads::of_tenant;
use crate::state::AppState;

/// The longest a reload waits for one tenant's files, for the list of the tenants directory
/// or for the guard file.
pub(crate) const TENANT_READ_LIMIT: Duration = Duration::from_secs(5);

/// The longest a reload waits for the files of all the tenants.
pub(crate) const TENANTS_READ_LIMIT: Duration = Duration::from_secs(10);

/// The longest a tenant's policy reload waits for all its reads together ([`OneAfterAnother`]).
pub(crate) const POLICY_READS_LIMIT: Duration = Duration::from_secs(10);

/// How many tenants' files a reload reads at once, so that a few whose files hang do not use
/// up the time of the others.
pub(crate) const READS_AT_ONCE: usize = 16;

/// The name of a read of the list of the tenants directory.
pub(crate) const DIRECTORY: &str = "the list of the tenants directory";

/// The name of the reading of all the tenants' files, for a test's limit.
const EVERY_TENANT: &str = "the files of every tenant";

/// The time a reading of all the tenants' files has, from [`Total::start`] on
/// ([`TENANTS_READ_LIMIT`]).
pub(crate) struct Total {
    limit: Duration,
    until: Instant,
}

impl Total {
    /// Begin a reading: the list of the tenants directory, when it is part of it, counts.
    pub(crate) fn start(state: &AppState) -> Self {
        let limit = state.reload_reads.limit(EVERY_TENANT, TENANTS_READ_LIMIT);
        Self {
            limit,
            until: Instant::now() + limit,
        }
    }
}

/// Run `read`, a read of `what`, on the blocking pool, and wait for it at most
/// [`TENANT_READ_LIMIT`].
///
/// # Errors
///
/// As [`crate::reload_reads::ReloadReads::within`].
pub(crate) async fn one<T: Send + 'static>(
    state: &Arc<AppState>,
    what: &str,
    read: impl FnOnce(&AppState) -> T + Send + 'static,
) -> Result<T, String> {
    #[cfg(test)]
    let hook = state.tenancy().and_then(|t| {
        t.before_files_read
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    });
    #[cfg(test)]
    let reading = what.to_owned();
    let reader = Arc::clone(state);
    state
        .reload_reads
        .within(what, TENANT_READ_LIMIT, async move {
            reader
                .blocking(move |s| {
                    #[cfg(test)]
                    if let Some(h) = hook {
                        h(&reading);
                    }
                    read(s)
                })
                .await
        })
        .await
}

/// The name of all the reads of one policy reload of a tenant, for a test's limit.
const EVERY_POLICY_READ: &str = "every read of a policy reload";

/// The reads of one policy reload of a tenant, one after another: each has its own limit
/// ([`one`]), and all have [`POLICY_READS_LIMIT`] together. That time stands still between two
/// reads, while what the last one gave is checked.
pub(crate) struct OneAfterAnother {
    limit: Duration,
    left: Duration,
}

impl OneAfterAnother {
    pub(crate) fn start(state: &AppState) -> Self {
        let limit = state
            .reload_reads
            .limit(EVERY_POLICY_READ, POLICY_READS_LIMIT);
        Self { limit, left: limit }
    }

    /// The next read ([`one`]).
    ///
    /// # Errors
    ///
    /// As [`one`]; or the time for all is up, before this read or while it was under way.
    pub(crate) async fn one<T: Send + 'static>(
        &mut self,
        state: &Arc<AppState>,
        what: &str,
        read: impl FnOnce(&AppState) -> T + Send + 'static,
    ) -> Result<T, String> {
        let began = Instant::now();
        if !self.left.is_zero() {
            if let Ok(done) = tokio::time::timeout(self.left, one(state, what, read)).await {
                self.left = self.left.saturating_sub(began.elapsed());
                return done;
            }
            self.left = Duration::ZERO;
        }
        Err(format!(
            "not done within {} s, the limit for all the reads of one reload",
            self.limit.as_secs_f64()
        ))
    }
}

/// Why [`each`] has no answer for a tenant.
#[derive(Debug)]
pub(crate) enum NoAnswer {
    /// Its files were not read in time, or not at all since earlier reads of them have not
    /// ended: why. That says nothing about what is in them.
    Late(String),
    /// Its read or its check panicked: the log has the rest.
    Stopped,
}

impl std::fmt::Display for NoAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Late(why) => f.write_str(why),
            Self::Stopped => f.write_str("the server stopped it; its log says why"),
        }
    }
}

/// Run `pass`, a reading of all the tenants' files with its checks, to its end: also when the
/// caller goes away (a takeover that ran out of time), so that the next one finds the policies
/// checked ([`super::policy_checks`]). Its reads have their limits all the same. It must not use
/// the stores: it is in no scope of the cluster's lead.
pub(crate) async fn to_its_end<T: Send + 'static>(
    pass: impl std::future::Future<Output = T> + Send + 'static,
) -> T {
    match tokio::spawn(tracing::Instrument::in_current_span(pass)).await {
        Ok(done) => done,
        Err(e) => std::panic::resume_unwind(e.into_panic()),
    }
}

/// `names`, in order, from the one the last reading had no time for on, the ones before it at
/// the end.
fn in_turn(names: Vec<String>, first: Option<&String>) -> VecDeque<String> {
    let mut names = VecDeque::from(names);
    if let Some(at) = first.and_then(|f| names.iter().position(|n| n >= f)) {
        names.rotate_left(at);
    }
    names
}

/// The name the next reading begins with ([`Tenancy::read_first`]).
///
/// [`Tenancy::read_first`]: crate::tenancy::Tenancy::read_first
fn read_first(state: &AppState) -> Option<String> {
    let first = &state.tenancy()?.read_first;
    first.lock().unwrap_or_else(PoisonError::into_inner).clone()
}

fn set_read_first(state: &AppState, name: Option<String>) {
    if let Some(t) = state.tenancy() {
        *t.read_first.lock().unwrap_or_else(PoisonError::into_inner) = name;
    }
}

/// The first tenant that did not have its own whole limit when the time for all was up: one of
/// the reads under way (`begun`), else the first of those `waiting`.
fn first_without_its_time(
    state: &AppState,
    begun: &[(String, Instant)],
    waiting: &VecDeque<String>,
) -> Option<String> {
    let cut = begun.iter().find(|(name, since)| {
        let own = state
            .reload_reads
            .limit(&of_tenant(name), TENANT_READ_LIMIT);
        since.elapsed() < own
    });
    cut.map(|(name, _)| name).or(waiting.front()).cloned()
}

/// Run `check`, which reads no file, on the blocking pool: what the files of the tenant `name`
/// gave is checked there, with no time limit, and waited for until it is done. It goes on when
/// the caller goes away. `[tenancy] max_policy_checks` bounds the work of a check of policies.
pub(crate) async fn run_check<T: Send + 'static>(
    state: &Arc<AppState>,
    name: String,
    check: impl FnOnce() -> T + Send + 'static,
) -> T {
    state
        .blocking(move |_s| {
            #[cfg(test)]
            {
                let hook = _s.tenancy().and_then(|t| {
                    t.before_files_check
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .clone()
                });
                if let Some(h) = hook {
                    h(&of_tenant(&name));
                }
            }
            let _ = name;
            check()
        })
        .await
}

/// Read the files of each tenant of `names` with `read` and check what it gave with `check`:
/// what each tenant's check answered, or why its files are late.
///
/// Only reads have limits: one tenant's its own ([`one`]), and all of them what is left of
/// `total`, which stands still while any check runs. So a tenant is late for its disk and never
/// for the time the checks take, its own or the others', and those that were read are checked
/// also when the time of the rest is up. At most [`READS_AT_ONCE`] tenants are read or checked
/// at a time, which bounds what is held of their files.
///
/// When the time is up, the next reading begins with the first tenant this one did not give
/// its own whole limit to: under a mount where many tenants hang, it is not always the last
/// ones by name that go without.
pub(crate) async fn each<R: Send + 'static, T: Send + 'static>(
    state: &Arc<AppState>,
    total: Total,
    names: Vec<String>,
    read: impl Fn(&str) -> R + Send + Sync + 'static,
    check: impl Fn(&str, R) -> T + Send + Sync + 'static,
) -> BTreeMap<String, Result<T, NoAnswer>> {
    let (read, check) = (Arc::new(read), Arc::new(check));
    let mut left = total.until.saturating_duration_since(Instant::now());
    let mut waiting = in_turn(names, read_first(state).as_ref());
    // The reads under way, each since when, in the order they began.
    let mut begun: Vec<(String, Instant)> = Vec::new();
    // What a tenant keeps whose read or check panicked.
    let mut out: BTreeMap<String, Result<T, NoAnswer>> = waiting
        .iter()
        .map(|n| (n.clone(), Err(NoAnswer::Stopped)))
        .collect();
    let mut reads = JoinSet::new();
    let mut checks = JoinSet::new();
    let room = Arc::new(tokio::sync::Semaphore::new(super::policy_checks::at_once()));
    loop {
        if left.is_zero() && checks.is_empty() && !(begun.is_empty() && waiting.is_empty()) {
            let first = first_without_its_time(state, &begun, &waiting);
            if first.is_some() {
                set_read_first(state, first);
            }
            for name in begun.into_iter().map(|(n, _)| n).chain(waiting) {
                let why = format!(
                    "not done within {} s, the limit for the files of all the tenants",
                    total.limit.as_secs_f64()
                );
                out.insert(name, Err(NoAnswer::Late(why)));
            }
            // Dropping the set ends the waits; the reads themselves go on until they end.
            break;
        }
        while !left.is_zero() && reads.len() + checks.len() < READS_AT_ONCE {
            let Some(name) = waiting.pop_front() else {
                break;
            };
            begun.push((name.clone(), Instant::now()));
            let (state, read) = (Arc::clone(state), Arc::clone(&read));
            reads.spawn(async move {
                let of = name.clone();
                let done = one(&state, &of_tenant(&name), move |_| read(&of)).await;
                (name, done)
            });
        }
        if reads.is_empty() && checks.is_empty() {
            break;
        }
        let (now, reading_only) = (Instant::now(), checks.is_empty());
        tokio::select! {
            Some(done) = reads.join_next(), if !reads.is_empty() => match done {
                Ok((name, done)) => {
                    begun.retain(|(n, _)| *n != name);
                    match done {
                        Ok(files) => {
                            let (state, check) = (Arc::clone(state), Arc::clone(&check));
                            let room = Arc::clone(&room);
                            checks.spawn(async move {
                                let _room = room.acquire_owned().await;
                                let of = name.clone();
                                let done = run_check(&state, name.clone(), move || check(&of, files));
                                (name, done.await)
                            });
                        }
                        Err(late) => {
                            out.insert(name, Err(NoAnswer::Late(late)));
                        }
                    }
                }
                Err(e) => tracing::error!(error = %e, "a read of a tenant's files panicked"),
            },
            Some(done) = checks.join_next(), if !checks.is_empty() => match done {
                Ok((name, done)) => {
                    out.insert(name, Ok(done));
                }
                Err(e) => tracing::error!(error = %e, "a check of a tenant's files panicked"),
            },
            () = tokio::time::sleep(left), if reading_only => {}
        }
        if reading_only {
            left = left.saturating_sub(now.elapsed());
        }
    }
    out
}

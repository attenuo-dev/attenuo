//! The reads of files made under the lock of the tenants reload ([`super::Tenancy`]'s
//! `reload`), each with a time limit ([`crate::reload_reads`]).
//!
//! That lock keeps the tenants reload, the guard reload (which then takes the lock of the
//! default tenant's policy reload too), a tenant's policy reload and a retire apart, and an
//! operators reload waits for it. A file on a network mount whose server is gone can keep a
//! read for ever, so no read under it is waited for without a limit:
//!
//! | Reload | Read | Limit | When it is late |
//! |---|---|---|---|
//! | tenants | the list of `[tenancy] directory` | [`TENANT_READ_LIMIT`] | `500 tenants_directory_unreadable`: nothing changes |
//! | tenants | each tenant's files, [`READS_AT_ONCE`] tenants at once | [`TENANT_READ_LIMIT`] each, [`TENANTS_READ_LIMIT`] for all with the list | that tenant is named in `refused` and keeps what it had, as one whose files do not load |
//! | tenants, retire | the key files or the Vault key of a name served again, or retired with an import to judge ([`super::names`]) | [`TENANT_READ_LIMIT`] | that name is refused; a retire answers `503` |
//! | tenants | the first keys of the tenants added | `key_reload::KEY_READ_DEADLINE` each, `key_reload::KEY_READS_TOTAL` for all | that tenant has no keys, and is named in `without_keys` |
//! | guard | `[tenancy] guard_policies` | [`TENANT_READ_LIMIT`] | `500 guard_unreadable`: nothing changes |
//! | guard | each enabled tenant's files, checked with the new guard | as at a tenants reload | that tenant is named in `stopped`, as one the guard does not fit |
//! | a tenant's policies | its files | [`TENANT_READ_LIMIT`] each time they are read | `500 server_error`: nothing changes |
//! | operators | the config file | `reload_reads::READ_LIMIT` | `500 config_unreadable`: nothing changes |
//!
//! The policy reload of the default tenant, whose lock the guard reload also holds, reads its
//! policy file with `reload_reads::READ_LIMIT`. What is left under these locks is no file: the
//! store (its statements and the wait for its writer have time limits of their own) and, on
//! Postgres, the rollback reference in the checkpoint sink, whose requests have theirs.
//!
//! A takeover runs these reloads too, inside its 60 s. [`TENANTS_READ_LIMIT`] and the two
//! readings of every tenant's keys that follow it there (`key_reload::KEY_READS_TOTAL` each)
//! leave it 10 s.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use crate::reload_reads::of_tenant;
use crate::state::AppState;

/// The longest a reload waits for one tenant's files, for the list of the tenants directory
/// or for the guard file.
pub(crate) const TENANT_READ_LIMIT: Duration = Duration::from_secs(5);

/// The longest a reload waits for the files of all the tenants.
pub(crate) const TENANTS_READ_LIMIT: Duration = Duration::from_secs(10);

/// How many tenants' files a reload reads at once, so that a few whose files hang do not use
/// up the time of the others.
pub(crate) const READS_AT_ONCE: usize = 16;

/// The name of a read of the list of the tenants directory.
pub(crate) const DIRECTORY: &str = "the list of the tenants directory";

/// The name of the reading of all the tenants' files, for a test's limit.
const EVERY_TENANT: &str = "the files of every tenant";

/// When a reading of all the tenants' files that starts now ends.
pub(crate) fn until(state: &AppState) -> Instant {
    Instant::now() + state.reload_reads.limit(EVERY_TENANT, TENANTS_READ_LIMIT)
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
            .unwrap_or_else(std::sync::PoisonError::into_inner)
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

/// Run `read` for the files of each tenant of `names`, [`READS_AT_ONCE`] at once, and answer
/// what each gave, or why it is late: its own read was ([`one`]), or `until` came first. The
/// ones that are late change nothing for the others.
pub(crate) async fn each<T: Send + 'static>(
    state: &Arc<AppState>,
    until: Instant,
    names: Vec<String>,
    read: impl Fn(&str) -> T + Send + Sync + 'static,
) -> BTreeMap<String, Result<T, String>> {
    let read = Arc::new(read);
    let mut out: BTreeMap<String, Result<T, String>> = names
        .iter()
        .map(|name| {
            let why = format!(
                "not done within {} s, the limit for the files of all the tenants",
                state
                    .reload_reads
                    .limit(EVERY_TENANT, TENANTS_READ_LIMIT)
                    .as_secs_f64()
            );
            (name.clone(), Err(why))
        })
        .collect();
    let mut names = names.into_iter();
    let mut reads = tokio::task::JoinSet::new();
    loop {
        while reads.len() < READS_AT_ONCE {
            let Some(name) = names.next() else { break };
            let (state, read) = (Arc::clone(state), Arc::clone(&read));
            reads.spawn(async move {
                let of = name.clone();
                let done = one(&state, &of_tenant(&name), move |_| read(&of)).await;
                (name, done)
            });
        }
        match tokio::time::timeout_at(until, reads.join_next()).await {
            Ok(Some(Ok((name, done)))) => {
                out.insert(name, done);
            }
            // A read that panicked: its tenant is as one that is late.
            Ok(Some(Err(e))) => {
                tracing::error!(error = %e, "a read of a tenant's files panicked");
            }
            Ok(None) | Err(_) => break,
        }
    }
    // Dropping the set ends the waits; the reads themselves go on until they end.
    out
}

//! Which tenants a load would refuse, for the cluster report
//! (`crate::cluster_status::OnDisk::unsettled`).
//!
//! The report reads the tenants' files every few seconds and compares bytes: nothing in them is
//! checked. A takeover loads them, and keeps what it has of a tenant whose files it refuses, so
//! for that tenant it compares something else than the files say. So the files of each tenant
//! that are not those in force are checked here as a tenants reload checks them, and nothing is
//! put in force, recorded or logged.
//!
//! - **Once for each change.** The answer is kept with the digests of the files and of what they
//!   were checked with: the guard on disk, and the tokens of the platform's credentials and of
//!   the identity provider in force. Only a refusal by the part that reads the files is found
//!   again at each report: a read can fail for a cause that passes.
//! - **With the guard that is on disk**, as a takeover reloads the guard before the tenants.
//! - **Not known is refused.** Files that change while they are read, a guard that cannot be
//!   read or does not parse, a check that is late: the report then names the tenant, and the
//!   next one looks again.
//!
//! What it does not see: a CRL that runs out after the check, the operators' file when it is not
//! the one in force, and the settings of this node's own config file changed since its start.
//! Two tenants with one key are found by the load alone.

use std::collections::{BTreeMap, BTreeSet};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use attenuo_core::TenantId;

use super::digests::FileDigests;
use super::{FilesStates, Scan, Tenancy, Tenants};
use crate::state::AppState;

/// The answers of the checks, by tenant: of those whose files are not the ones in force.
#[derive(Debug, Default)]
pub(crate) struct ReportChecks(Mutex<BTreeMap<String, Checked>>);

/// Whether the files `files` of a tenant were refused, when checked with `with`.
#[derive(Debug)]
struct Checked {
    files: FileDigests,
    with: With,
    refused: bool,
}

/// What the files of a tenant are checked with, by digest. The rest is as it was at the start.
#[derive(Debug, Clone, PartialEq, Eq)]
struct With {
    /// The guard on disk, `None` without one.
    guard: Option<String>,
    /// The platform's credentials in force.
    operators: String,
    /// The identity provider's tokens in force.
    provider: Option<String>,
}

impl ReportChecks {
    fn known(&self) -> MutexGuard<'_, BTreeMap<String, Checked>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The answer for `name` with the files `files`, if they were checked with `with`.
    fn of(&self, name: &str, files: &FileDigests, with: &With) -> Option<bool> {
        let known = self.known();
        let checked = known.get(name)?;
        (checked.files == *files && checked.with == *with).then_some(checked.refused)
    }
}

/// The tenants of `found` whose files are not the ones in `held`, with the digests of their
/// files. One whose files cannot be read is not among them: the report says that itself.
pub(crate) fn changed(found: &FilesStates, held: &Tenants) -> BTreeMap<String, FileDigests> {
    let read = found
        .iter()
        .filter_map(|(name, files)| Some((name, &files.as_ref().ok()?.0)));
    read.filter(|(name, files)| {
        let held = held.entries.get(*name).and_then(|e| e.spec.as_ref());
        held.is_none_or(|spec| spec.files != **files)
    })
    .map(|(name, files)| (name.clone(), files.clone()))
    .collect()
}

/// The tenants of `found` that a tenants reload refuses because their directories do not fit
/// beside those in `held` ([`super::refuse_unfit_dirs`]). The directories of the names `retired`
/// count, as they do there.
pub(crate) fn unfit(
    found: &FilesStates,
    retired: &BTreeSet<String>,
    held: &Tenants,
    tenancy: &Tenancy,
) -> BTreeSet<String> {
    let mut scan = Scan {
        tenants: found
            .keys()
            .chain(retired)
            .map(|name| (name.clone(), Err(String::new())))
            .collect(),
        refused: Vec::new(),
    };
    super::refuse_unfit_dirs(&mut scan, held, tenancy);
    let refused = scan.tenants.into_iter();
    refused
        .filter(|(_, slot)| slot.as_ref().is_err_and(|why| !why.is_empty()))
        .map(|(name, _)| name)
        .collect()
}

/// The tenants of `changed` ([`changed`]) whose files a load refuses, or of which that is not
/// known. Blocking.
pub(crate) fn refused(
    state: &AppState,
    tenancy: &Tenancy,
    changed: &BTreeMap<String, FileDigests>,
) -> BTreeSet<String> {
    let checks = &tenancy.report_checks;
    checks.known().retain(|name, _| changed.contains_key(name));
    let all = || changed.keys().cloned().collect();
    let Ok(guard) = super::guard::file_text(tenancy) else {
        return all();
    };
    let (text, sha256) = guard.unzip();
    let platform = state.admin_credentials.snapshot();
    let with = With {
        guard: sha256,
        operators: platform.fingerprint(),
        provider: state
            .console_scim()
            .map(|scim| attenuo_core::digest::sha256_json(&scim.tokens().as_set())),
    };
    let mut refused = BTreeSet::new();
    let mut parsed = None;
    for (name, files) in changed {
        if let Some(known) = checks.of(name, files, &with) {
            if known {
                refused.insert(name.clone());
            }
            continue;
        }
        // Parsed for the first tenant that needs it: most reports need it for none.
        let guard = parsed.get_or_insert_with(|| {
            let guard = text.as_deref().map(attenuo_policy::Guard::parse);
            guard.transpose().map(|guard| guard.map(Arc::new))
        });
        let Ok(guard) = guard else {
            return all();
        };
        // A check that panics refuses the tenant at a load too ([`super::reads::NoAnswer`]).
        let checked = catch_unwind(AssertUnwindSafe(|| {
            check(state, tenancy, name, files, guard.clone())
        }));
        let answer = checked.unwrap_or(Some(true));
        if let Some(refused) = answer {
            let checked = Checked {
                files: files.clone(),
                with: with.clone(),
                refused,
            };
            checks.known().insert(name.clone(), checked);
        }
        if answer != Some(false) {
            refused.insert(name.clone());
        }
    }
    refused
}

/// Whether a load with the platform guard `guard` refuses the tenant `name`, whose files are
/// `files`: `None` when that is not known of these files, or may be otherwise at the next look.
fn check(
    state: &AppState,
    tenancy: &Tenancy,
    name: &str,
    files: &FileDigests,
    guard: Option<Arc<attenuo_policy::Guard>>,
) -> Option<bool> {
    let id = TenantId::parse(name).ok()?;
    let now = state.now();
    let cx = tenancy.load_context(now, guard);
    let read = super::spec::read_quietly(&tenancy.directory, &id, &cx).ok()?;
    if read.files() != files {
        return None;
    }
    let scan = Scan {
        tenants: [(name.to_owned(), read.check(&cx).map(|loaded| loaded.spec))].into(),
        refused: Vec::new(),
    };
    let platform = state.admin_credentials.snapshot();
    let mut scan = super::compare_tokens(scan, &platform, state.console_scim());
    Some(scan.scan_mut().tenants.values().any(Result::is_err))
}

#[cfg(test)]
#[path = "report_checks_tests.rs"]
mod tests;

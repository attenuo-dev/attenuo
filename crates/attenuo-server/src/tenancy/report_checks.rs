//! Which tenants a load would refuse, for the cluster report
//! (`crate::cluster_status::OnDisk::unsettled`).
//!
//! The report reads the tenants' files every few seconds and compares bytes: nothing in them is
//! checked. A takeover loads them, and keeps what it has of a tenant whose files it refuses, so
//! for that tenant it compares something else than the files say. So the files of each tenant
//! that are not those in force are checked here as a tenants reload checks them, and nothing is
//! put in force, recorded or logged.
//!
//! - **Files that load are checked again at each report**, so a change that no digest shows
//!   counts at once: the owner or the mode of a secret file, the state file of a SPIFFE bundle, a
//!   CRL that ran out. Their policies are not built again ([`super::policy_checks`]).
//! - **A refusal is kept for [`KEPT`]**, for the same files and the same guard: policies that do
//!   not build are built again at each check. So what puts a tenant right without a change of its
//!   files counts within that time. A refusal by the part that reads the files is not kept.
//! - **One check at a time**, so that many reports do not take the places of a takeover's builds.
//! - **With the guard that is on disk**, as a takeover reloads the guard before the tenants.
//! - **Not known is refused.** Files that change while they are read, a guard that cannot be
//!   read or does not parse, a check that is late: the report then names the tenant, and the
//!   next one looks again.
//!
//! What it does not see: the tokens in the operators' file when it is not the one in force, and
//! the settings of this node's own config file changed since its start.
//! Two tenants with one key are found by the load alone.

use std::collections::{BTreeMap, BTreeSet};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use attenuo_core::TenantId;

use super::digests::FileDigests;
use super::{FilesStates, Scan, Tenancy, Tenants};
use crate::state::AppState;

/// How long a refusal is kept.
const KEPT: Duration = Duration::from_secs(60);

/// The refusals of the checks.
#[derive(Debug, Default)]
pub(crate) struct ReportChecks {
    /// By tenant, of those whose files are not the ones in force.
    refusals: Mutex<BTreeMap<String, Refusal>>,
    /// Held by the check under way.
    checking: Mutex<()>,
}

/// The files `files` of a tenant were refused with the guard on disk whose SHA-256 is `guard`.
#[derive(Debug)]
struct Refusal {
    files: FileDigests,
    guard: Option<String>,
    until: Instant,
}

impl ReportChecks {
    fn kept(&self) -> MutexGuard<'_, BTreeMap<String, Refusal>> {
        self.refusals.lock().unwrap_or_else(PoisonError::into_inner)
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
    let _one = checks
        .checking
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let all = || changed.keys().cloned().collect();
    let Ok(guard) = super::guard::file_text(tenancy) else {
        return all();
    };
    let (text, sha256) = guard.unzip();
    checks.kept().retain(|name, kept| {
        kept.until > Instant::now()
            && kept.guard == sha256
            && changed.get(name) == Some(&kept.files)
    });
    let mut refused: BTreeSet<String> = checks.kept().keys().cloned().collect();
    let mut parsed = None;
    for (name, files) in changed {
        if refused.contains(name) {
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
        if answer == Some(true) {
            let kept = Refusal {
                files: files.clone(),
                guard: sha256.clone(),
                until: Instant::now() + KEPT,
            };
            checks.kept().insert(name.clone(), kept);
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

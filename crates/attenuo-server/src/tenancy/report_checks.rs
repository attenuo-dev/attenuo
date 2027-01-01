//! Which tenants a load would refuse, for the cluster report
//! (`crate::cluster_status::OnDisk::unsettled`).
//!
//! The report reads the tenants' files every few seconds and compares bytes: nothing in them is
//! checked. A takeover loads them, and keeps what it has of a tenant whose files it refuses, so
//! for that tenant it compares something else than the files say. So the files of each tenant
//! that are not those in force are checked here as a tenants reload checks them, and nothing is
//! put in force, recorded or logged.
//!
//! - **Files that load are checked again at each pass**, so a change that no digest shows
//!   counts at the next one: the owner or the mode of a secret file, the state file of a SPIFFE bundle, a
//!   CRL that ran out. Their policies are not built again ([`super::policy_checks`]).
//! - **A refusal is kept for [`KEPT`]**, for the same files and the same guard: policies that do
//!   not build are built again at each check. So what puts a tenant right without a change of its
//!   files counts within about that time. A refusal by the part that reads the files is not kept.
//! - **One pass at a time**, so that many reports do not take the places of a takeover's builds.
//!   What a pass found counts for a while after it ([`serves_for`]), for the same files and
//!   guard. So with many tenants, where a pass takes longer than a report waits, a later report
//!   has its answer, and the reports that waited do not repeat it. Each answer above is then
//!   later by up to the time of a pass and the time it serves.
//! - **A pause after a long pass** ([`QUICK`]). Files that change again and again do not keep a
//!   core busy: until the pause is over no pass starts, and a tenant whose files are not those of
//!   the last pass is not known. What it found of the others counts. After a quicker pass there
//!   is none, so each `GET /admin/cluster` can make one more.
//! - **With the guard that is on disk**, as a takeover reloads the guard before the tenants.
//! - **Not known is refused.** Files that change while they are read, a guard that cannot be
//!   read or does not parse, a check that is late: the report then names the tenant, and the
//!   next pass looks again.
//!
//! What it does not see:
//!
//! - a tenant whose files are those in force and that a start would refuse now (a CRL that ran
//!   out, a secret file with another mode, another guard): a takeover without a start keeps what
//!   the node has of it;
//! - the tokens in the operators' file when it is not the one in force;
//! - the settings of this node's own config file changed since its start;
//! - two tenants with one key, which the load alone finds.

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

/// A pass that took less is followed by the next one as soon as files changed. A node makes a
/// report of its own every 5 seconds, and these passes take less than a fifth of that time. Each
/// `GET /admin/cluster` makes one more.
const QUICK: Duration = Duration::from_secs(1);

/// How many times as long as a pass took the pause after it is. The passes then take a fifth of
/// the time of one core, and more only when one takes so long that the pause is the longest one.
const PAUSE: u32 = 4;

/// The longest pause, also after a pass that waited long for a file that did not answer.
const LONGEST_PAUSE: Duration = Duration::from_secs(300);

/// How long what a pass found counts, when it took `took`. From [`QUICK`] on no other pass starts
/// before that.
fn serves_for(took: Duration) -> Duration {
    if took < QUICK {
        return took;
    }
    took.saturating_mul(PAUSE).min(LONGEST_PAUSE)
}

/// The refusals of the checks.
#[derive(Debug, Default)]
pub(crate) struct ReportChecks {
    /// By tenant, of those whose files are not the ones in force.
    refusals: Mutex<BTreeMap<String, Refusal>>,
    /// The last pass, held by the one under way.
    last: Mutex<Option<Pass>>,
}

/// What a pass over the tenants `changed` found with the guard on disk `guard`.
#[derive(Debug)]
struct Pass {
    changed: BTreeMap<String, FileDigests>,
    guard: Option<String>,
    refused: BTreeSet<String>,
    until: Instant,
    /// Whether it took less than [`QUICK`].
    quick: bool,
}

impl Pass {
    /// The pass that ends now and took `took`.
    fn new(
        changed: &BTreeMap<String, FileDigests>,
        guard: Option<String>,
        refused: BTreeSet<String>,
        took: Duration,
    ) -> Self {
        Self {
            changed: changed.clone(),
            guard,
            refused,
            until: Instant::now() + serves_for(took),
            quick: took < QUICK,
        }
    }

    /// Whether it found that a load takes the tenant `name` with the files `files`.
    fn takes(&self, name: &str, files: &FileDigests) -> bool {
        self.changed.get(name) == Some(files) && !self.refused.contains(name)
    }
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

    /// For the tests: the next report starts a pass, however long the last one took.
    #[cfg(test)]
    pub(crate) fn forget_the_last(&self) {
        *self.last.lock().unwrap() = None;
    }
}

/// The tenants of `found` whose files are not the ones in `held`, with the digests of their
/// files. One whose files cannot be read is not among them: the report says that itself.
pub(crate) fn changed(found: &FilesStates, held: &Tenants) -> BTreeMap<String, FileDigests> {
    let read = found
        .iter()
        .filter_map(|(name, files)| Some((name, &files.as_ref().ok()?.files)));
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
    let mut last = checks.last.lock().unwrap_or_else(PoisonError::into_inner);
    let all = || -> BTreeSet<String> { changed.keys().cloned().collect() };
    let Ok(guard) = super::guard::file_text(tenancy) else {
        return all();
    };
    let (text, sha256) = guard.unzip();
    let began = Instant::now();
    if let Some(last) = &*last {
        let known = last.guard == sha256;
        if last.until > began && (!last.quick || (known && last.changed == *changed)) {
            let refused = changed
                .iter()
                .filter(|(name, files)| !(known && last.takes(name, files)));
            return refused.map(|(name, _)| name.clone()).collect();
        }
    }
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
            refused = all();
            break;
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
    *last = Some(Pass::new(changed, sha256, refused.clone(), began.elapsed()));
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

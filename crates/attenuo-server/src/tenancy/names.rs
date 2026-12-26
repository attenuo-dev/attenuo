//! The name guard (ADR-0039 section 12): a tenant name that was served is remembered
//! (`tenant_names`, [`attenuo_audit::names`]), and a name a platform operator retired
//! (`POST /admin/tenants/{tenant}/retire`, [`retire`]) is not served again by mistake.
//!
//! **The rule**, at a start and at each tenants reload (a takeover's included), for each
//! tenant directory found, loaded or refused:
//!
//! - a name with no row gets a `served` row (written by the leader on Postgres, by any start
//!   on SQLite; a Postgres node that does not lead only reads), unless its last act, below,
//!   retired it: then its row is missing, not new, and it is refused and gets its `retired`
//!   row back;
//! - a name whose row is `retired` is refused (`tenant_name_retired`, in the tenant's
//!   `last_error`; the others load), unless `[tenancy] reuse_names` lists it with the current
//!   confirmation, below;
//! - a `served` row whose directory is missing changes nothing: a missing directory (a mount
//!   that failed, a typo) means "not served", never "retired", and the directory coming back
//!   serves the same tenant with all its rows.
//!
//! **The last act of a name.** Every retire and every reuse writes its record first to the
//! tenant's own chain, then to the platform's records (the platform chain once the store is
//! enabled for tenancy), with the same record id, and only then changes the row (a retire on
//! Postgres commits the platform's record and the row together). A name's last act is the
//! newest `allow` record of its own chain that retired it or served it again and
//! whose twin, of the same tool, is in the platform's records: a record whose twin was never
//! written did not happen. A row that disagrees with its last act is put right where the
//! store lets the server: a `served` row whose last act retired the name is retired (both
//! stores; fail closed), and on SQLite a `retired` row whose last act served it again is
//! served (a stop between the records and the row). On Postgres the second is the schema
//! owner's step: the name stays refused and its `last_error` says so.
//!
//! **Serving a retired name again** is for the same party only: a name is reused to bring the
//! same tenant back, never to give it to another party (a new party gets a new name). The
//! refusal names everything the name would take over ([`NameCounts`]) and a digest of it, which
//! also binds the retire the row names and the digest of the directory's files; an entry
//! `{name, confirm}` of `[tenancy] reuse_names` is taken only while `confirm` is that digest
//! now, so any change in between makes it stale. The operator's confirmation is the control:
//! on top, the keys found under the name (`<keys_directory>/<name>/` or Vault, by name, not
//! from the tenant's own files) must still verify the newest checkpoint (or, with none, the
//! newest anchor) of the name's old chain (`tenant_name_reuse_keys`). That shows the key files
//! under the name are still the old chain's; it proves nothing about who dropped the
//! directory in. Then `tenant.name_reused` is written to the tenant's chain and to the
//! platform's records (the arguments' digest, as every admin record), and the row goes
//! `served`. On Postgres the server
//! may not move a row from `retired` (`tenant_names_guard`): it checks the confirmation and
//! refuses with a message that names the owner's step.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use attenuo_audit::{
    AuditError, AuditStore, ChainSigned, NameCounts, NameState, TOOL_TENANT_NAME_REUSED,
    TOOL_TENANT_RETIRED,
};
use attenuo_core::{Decision, RecordKind, TenantId};
use axum::extract::State;
use axum::http::StatusCode;
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use time::OffsetDateTime;

use crate::config::ReuseName;
use crate::error::ApiError;
use crate::operators::AdminIdentity;
use crate::routes::admin::constant_time_eq;
use crate::state::AppState;
use crate::tenancy::spec::TenantSpec;

/// The code of a directory refused because its name is retired.
pub(crate) const NAME_RETIRED: &str = "tenant_name_retired";

/// The code of a tenant dropped because the outcome of its name's retire is not known: the name
/// may be retired or not, until a tenants reload has read it again.
pub(crate) const RETIRE_UNKNOWN: &str = "tenant_retire_unknown";

/// The code of a reuse refused because the tenant's keys do not verify the old chain.
pub(crate) const REUSE_KEYS: &str = "tenant_name_reuse_keys";

/// How many of a tool's newest records of a tenant's chain are read for its last act: a
/// record whose twin is missing is passed over, so a few failed acts in a row do not hide the
/// last one that happened.
const LAST_ACTS: usize = 64;

/// What the guard may write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Writes {
    /// Nothing: a Postgres node that does not lead (its start). Retired names are refused.
    None,
    /// A Postgres leader: served rows inserted, a served row whose last act retired its name
    /// retired. The runtime role never moves a row from `retired`.
    Leader,
    /// SQLite: as a leader, and a retired row served again (a stop between a reuse's records
    /// and its row, or a confirmed reuse).
    Sqlite,
}

/// Where the platform's records are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PlatformRecords {
    /// The platform chain: the store is enabled for tenancy.
    Platform,
    /// The default chain: a server without tenancy.
    Default,
    /// Not ready: a store pending for tenancy. No reuse is written.
    NotReady,
}

/// A directory of the tenants directory: its name and, when it loaded, its spec.
pub(crate) struct Dir<'a> {
    pub(crate) name: &'a str,
    pub(crate) spec: Option<&'a TenantSpec>,
}

/// The tenant's keys for the reuse check (`Err`: why there are none), read without making a
/// key.
pub(crate) type KeysOf<'a> =
    &'a dyn Fn(&TenantSpec) -> Result<attenuo_audit::CheckpointKeys, String>;

/// Write the two records of a confirmed reuse of a name (the tenant's chain, then the
/// platform's records, one id), with the counts and their digest, for a tenant whose own keys
/// are the ones given: the id, or why not.
pub(crate) type ReuseRecords<'a> = &'a dyn Fn(
    &TenantId,
    &NameCounts,
    &str,
    &attenuo_audit::CheckpointKeys,
) -> Result<String, NotRecorded>;

/// Why the records of a reuse were not written.
pub(crate) enum NotRecorded {
    /// The import of the name's old chain does not agree with its import marker, or could not
    /// be read: that name is refused, and its chain takes no record.
    Import(crate::tenancy::imports::NoRecord),
    /// Any other cause: the whole reload is refused.
    Failed(String),
}

/// Tests: a store that is too busy for the first try of each read of the names, or gives no
/// read at all.
#[cfg(test)]
pub(crate) mod hooks {
    use std::collections::BTreeMap;
    use std::sync::{Mutex, MutexGuard, PoisonError};

    use attenuo_audit::AuditStore;

    /// How many tries were refused, by the store's address: tests run side by side.
    static BUSY: Mutex<BTreeMap<usize, usize>> = Mutex::new(BTreeMap::new());
    /// The stores that give no read, by address, each with how many it still gives first.
    static BROKEN: Mutex<BTreeMap<usize, usize>> = Mutex::new(BTreeMap::new());
    /// What runs at each step of a tenants reload ([`step`]), by the store's address.
    static STEPS: Mutex<BTreeMap<usize, StepHook>> = Mutex::new(BTreeMap::new());

    type StepHook = std::sync::Arc<dyn Fn(&str) + Send + Sync>;

    /// The step after the guard judged the names and before the open retires it settled leave
    /// their set.
    pub(crate) const JUDGED: &str = "judged";
    /// The step before the imports are read and their records written.
    pub(crate) const IMPORTS: &str = "imports";

    fn stores() -> MutexGuard<'static, BTreeMap<usize, usize>> {
        BUSY.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn broken() -> MutexGuard<'static, BTreeMap<usize, usize>> {
        BROKEN.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn key(audit: &dyn AuditStore) -> usize {
        std::ptr::from_ref(audit).cast::<()>() as usize
    }

    /// From now on `audit` refuses the first try of each read, until [`end`].
    pub(crate) fn start(audit: &dyn AuditStore) {
        stores().insert(key(audit), 0);
    }

    /// End it. How many tries were refused.
    pub(crate) fn end(audit: &dyn AuditStore) -> usize {
        stores().remove(&key(audit)).unwrap_or(0)
    }

    pub(super) fn is_busy(audit: &dyn AuditStore) -> bool {
        stores().contains_key(&key(audit))
    }

    pub(super) fn refused(audit: &dyn AuditStore) {
        *stores().entry(key(audit)).or_default() += 1;
    }

    /// From now on every read of `audit` fails, until [`mend`].
    pub(crate) fn break_reads(audit: &dyn AuditStore) {
        break_reads_after(audit, 0);
    }

    /// As [`break_reads`], once `good` more reads were given.
    pub(crate) fn break_reads_after(audit: &dyn AuditStore, good: usize) {
        broken().insert(key(audit), good);
    }

    /// End it.
    pub(crate) fn mend(audit: &dyn AuditStore) {
        broken().remove(&key(audit));
    }

    /// From now on `hook` runs, on the blocking thread, at each step ([`JUDGED`], [`IMPORTS`])
    /// of a tenants reload on `audit`, until [`no_steps`].
    pub(crate) fn on_steps(audit: &dyn AuditStore, hook: impl Fn(&str) + Send + Sync + 'static) {
        let mut steps = STEPS.lock().unwrap_or_else(PoisonError::into_inner);
        steps.insert(key(audit), std::sync::Arc::new(hook));
    }

    /// End it.
    pub(crate) fn no_steps(audit: &dyn AuditStore) {
        let mut steps = STEPS.lock().unwrap_or_else(PoisonError::into_inner);
        steps.remove(&key(audit));
    }

    pub(crate) fn step(audit: &dyn AuditStore, which: &str) {
        let steps = STEPS.lock().unwrap_or_else(PoisonError::into_inner);
        let hook = steps.get(&key(audit)).cloned();
        drop(steps);
        if let Some(hook) = hook {
            hook(which);
        }
    }

    pub(super) fn is_broken(audit: &dyn AuditStore) -> bool {
        match broken().get_mut(&key(audit)) {
            None => false,
            Some(0) => true,
            Some(good) => {
                *good -= 1;
                false
            }
        }
    }
}

/// A plain read of `audit` for the names, asked again when the store was only too busy.
fn asked<R>(
    audit: &dyn AuditStore,
    mut f: impl FnMut() -> Result<R, AuditError>,
) -> Result<R, AuditError> {
    #[cfg(test)]
    let mut busy = hooks::is_busy(audit);
    #[cfg(not(test))]
    let _ = audit;
    attenuo_audit::key_step(|| {
        #[cfg(test)]
        if std::mem::take(&mut busy) {
            hooks::refused(audit);
            return Err(AuditError::Overloaded("a busy store put in by a test"));
        }
        #[cfg(test)]
        if hooks::is_broken(audit) {
            return Err(AuditError::Storage(
                "a broken store put in by a test".into(),
            ));
        }
        f()
    })
}

/// The guard's inputs.
pub(crate) struct Guard<'a> {
    pub(crate) audit: &'a dyn AuditStore,
    pub(crate) records: PlatformRecords,
    pub(crate) writes: Writes,
    pub(crate) reuse: &'a [ReuseName],
    pub(crate) now: OffsetDateTime,
    pub(crate) keys_of: KeysOf<'a>,
    /// `None` at a start: a retired name is served again by a tenants reload only, which
    /// writes its records through the running server.
    pub(crate) reuse_records: Option<ReuseRecords<'a>>,
}

/// What a pass of the guard found.
#[derive(Debug, Default)]
pub(crate) struct Verdict {
    /// The directories refused, by name, with why (the tenant's `last_error`).
    pub(crate) refused: BTreeMap<String, String>,
    /// The names served again in this pass.
    pub(crate) reused: Vec<String>,
    /// Every name whose row is retired, with a directory or not, but for those served again
    /// in this pass.
    pub(crate) retired: BTreeSet<String>,
    /// Every name that had a row as this pass began, or whose directory it refused: retired
    /// when it is so after the pass, else served.
    pub(crate) names: BTreeMap<String, NameState>,
}

/// A name's last act ([module docs](self)).
#[derive(Debug, Clone, PartialEq, Eq)]
enum LastAct {
    None,
    /// Retired by the record with this id.
    Retired(String),
    /// Served again by the record with this id.
    Reused(String),
}

/// Records of one tool in a tenant's chain, newest first.
type ActsOfTool = (&'static str, Vec<attenuo_audit::AuditEntry>);
/// The names whose last acts are read at once: one read asked again when the store is busy, and
/// the records held in memory together, are of no more.
pub(crate) const NAMES_AT_ONCE: usize = 256;

impl Guard<'_> {
    /// Run the rule over `dirs` (every directory found, loaded or refused). Reads the names,
    /// and each found name's last act; writes what [`Writes`] allows.
    ///
    /// # Errors
    ///
    /// A read or a write of the store that failed: the caller refuses the start or the reload
    /// (fail closed), since a name it could not check might be a retired one. The calls are the
    /// platform's own work ([`attenuo_audit::platform_work`]): a tenant at its bound of
    /// connections does not refuse everyone the reload. The names, their last acts and the
    /// counts of a retired one are plain reads, asked again when the store was only too busy
    /// ([`attenuo_audit::key_step`]). A write is made once.
    pub(crate) fn run(&self, dirs: &[Dir<'_>]) -> Result<Verdict, String> {
        attenuo_audit::platform_work(|| self.check(dirs))
    }

    /// A plain read of the guard, asked again when the store was only too busy.
    fn read<R>(&self, f: impl FnMut() -> Result<R, AuditError>) -> Result<R, AuditError> {
        asked(self.audit, f)
    }

    /// [`run`](Self::run), on the thread as it is.
    fn check(&self, dirs: &[Dir<'_>]) -> Result<Verdict, String> {
        let rows: BTreeMap<String, attenuo_audit::TenantName> = self
            .read(|| self.audit.tenant_names())
            .map_err(|e| format!("the tenant names cannot be read: {e}"))?
            .into_iter()
            .map(|r| (r.tenant.as_str().to_owned(), r))
            .collect();
        let mut verdict = Verdict {
            retired: retired_of(rows.values()),
            ..Verdict::default()
        };
        let mut new = Vec::new();
        let lasts = self.last_acts(dirs)?;
        for dir in dirs {
            let Ok(id) = TenantId::parse(dir.name) else {
                continue;
            };
            let last = match lasts.get(&id) {
                Some(last) => last.clone(),
                None if self.writes == Writes::None => LastAct::None,
                None => return Err(format!("the records of tenant `{id}` were not read")),
            };
            let Some(row) = rows.get(dir.name) else {
                if let LastAct::Retired(record) = last {
                    // The row is gone and the chain says the name was retired: not a new name.
                    // The row is put back as the retire left it, so a confirmed reuse finds it.
                    let reason = self.retired_reason(&id, dir, &record, None)?;
                    self.audit
                        .tenant_names_serve(std::slice::from_ref(&id), self.now)
                        .map_err(|e| format!("the tenant names cannot be written: {e}"))?;
                    self.repair_retired(&id, &record)?;
                    verdict.refused.insert(dir.name.to_owned(), reason);
                } else {
                    new.push(id);
                }
                continue;
            };
            match (row.state, last) {
                (NameState::Served, LastAct::Retired(record)) => {
                    // The row was not changed after the records (a stop between them): the name
                    // is retired. Fail closed, and put the row right where the store may.
                    let reason = self.retired_reason(&id, dir, &record, None)?;
                    if self.writes != Writes::None {
                        // The row names the record that retired it, as a retire's own write does.
                        self.repair_retired(&id, &record)?;
                    }
                    verdict.refused.insert(dir.name.to_owned(), reason);
                }
                (NameState::Served, _) => {}
                (NameState::Retired, LastAct::Reused(record)) => {
                    if self.writes == Writes::Sqlite {
                        self.audit
                            .tenant_name_reuse(&id, &record, self.now)
                            .map_err(|e| {
                                format!("the name `{}` cannot be served: {e}", dir.name)
                            })?;
                        verdict.retired.remove(dir.name);
                        tracing::warn!(
                            tenant = %id,
                            record = %record,
                            "a retired name whose last record served it again is served (a stop \
                             between the records and the row)"
                        );
                    } else {
                        verdict.refused.insert(
                            dir.name.to_owned(),
                            format!(
                                "tenant `{}`: {NAME_RETIRED}: its row in tenant_names is retired \
                                 but its newest record (`{record}`) served it again; on Postgres \
                                 the row is put back to served by the schema owner's step, not \
                                 by the server",
                                dir.name
                            ),
                        );
                    }
                }
                (NameState::Retired, _) => {
                    match self.retired(&id, dir, row.record_id.as_deref().unwrap_or(""))? {
                        Some(reason) => {
                            verdict.refused.insert(dir.name.to_owned(), reason);
                        }
                        None => {
                            verdict.retired.remove(dir.name);
                            verdict.reused.push(dir.name.to_owned());
                        }
                    }
                }
            }
        }
        if self.writes != Writes::None && !new.is_empty() {
            self.audit
                .tenant_names_serve(&new, self.now)
                .map_err(|e| format!("the tenant names cannot be written: {e}"))?;
        }
        self.warn_stale_entries(&rows, &verdict);
        verdict.names = rows.into_keys().map(|n| (n, NameState::Served)).collect();
        for name in verdict.retired.iter().chain(verdict.refused.keys()) {
            verdict.names.insert(name.clone(), NameState::Retired);
        }
        for (name, reason) in &verdict.refused {
            tracing::warn!(tenant = %name, reason = %reason, "tenant directory refused: its name is retired");
        }
        Ok(verdict)
    }

    /// Log each entry of `reuse_names` whose name is not retired: the list must not stay a
    /// standing bypass. A name is retired when its row said so as this pass began (`rows`), or
    /// when the pass refused it: its last act retired it, with no row or a `served` one.
    fn warn_stale_entries(
        &self,
        rows: &BTreeMap<String, attenuo_audit::TenantName>,
        verdict: &Verdict,
    ) {
        for entry in self.reuse {
            let retired = verdict.refused.contains_key(&entry.name)
                || rows
                    .get(&entry.name)
                    .is_some_and(|r| r.state == NameState::Retired);
            if !retired {
                tracing::warn!(
                    tenant = %entry.name,
                    "[tenancy] reuse_names lists a name that is not retired; remove the entry"
                );
            }
        }
    }

    /// The last act of the name of each of `dirs`, read for [`NAMES_AT_ONCE`] of them at once.
    /// None is told on a Postgres node that does not lead: it cannot read the chains, and needs
    /// no last act. There a retire commits its record and its row together, and the server never
    /// writes a reuse, so a row never disagrees with what the server wrote. The row alone
    /// decides; the leader's reload reads the records again.
    fn last_acts(&self, dirs: &[Dir<'_>]) -> Result<BTreeMap<TenantId, LastAct>, String> {
        let mut lasts = BTreeMap::new();
        if self.writes == Writes::None {
            return Ok(lasts);
        }
        let ids: Vec<TenantId> = (dirs.iter())
            .filter_map(|d| TenantId::parse(d.name).ok())
            .collect();
        for ids in ids.chunks(NAMES_AT_ONCE) {
            let acts = self
                .read(|| acts_in(self.audit, ids))
                .map_err(|e| self.unread(ids, &e))?;
            for (id, acts) in ids.iter().zip(&acts) {
                let last = self
                    .read(|| last_of(self.audit, self.records, acts))
                    .map_err(|e| match of_the_store(&e) {
                        true => unread_of_all(&e),
                        false => format!(
                            "the platform's records of the name of tenant `{id}` cannot be read: \
                             {e}"
                        ),
                    })?;
                lasts.insert(id.clone(), last);
            }
        }
        Ok(lasts)
    }

    /// What is said when the records of `tenants` cannot be read together: whose do not read, and
    /// why, found by a read of one chain after another. An error of the store ([`of_the_store`])
    /// is that of no tenant and ends the search.
    fn unread(&self, tenants: &[TenantId], e: &AuditError) -> String {
        for t in tenants.iter().take_while(|_| !of_the_store(e)) {
            match self.read(|| acts_in(self.audit, std::slice::from_ref(t))) {
                Ok(_) => {}
                Err(own) if of_the_store(&own) => break,
                Err(own) => return format!("the records of tenant `{t}` cannot be read: {own}"),
            }
        }
        unread_of_all(e)
    }

    /// [`put_retired`] in the guard's store.
    fn repair_retired(&self, tenant: &TenantId, record: &str) -> Result<(), String> {
        put_retired(self.audit, tenant, record, self.now)
    }

    /// A retired name found in the directory: `Some(why)` to refuse it, `None` when a
    /// confirmed reuse served it again.
    fn retired(
        &self,
        tenant: &TenantId,
        dir: &Dir<'_>,
        retired_by: &str,
    ) -> Result<Option<String>, String> {
        let entry = self.reuse.iter().find(|e| e.name == dir.name);
        let counts = self
            .read(|| self.audit.tenant_name_counts(tenant, self.now))
            .map_err(|e| format!("the rows of tenant `{tenant}` cannot be counted: {e}"))?;
        let digest = self.confirmation(tenant, dir, retired_by, &counts)?;
        let Some(entry) = entry else {
            return self
                .retired_reason(tenant, dir, retired_by, Some((&counts, &digest)))
                .map(Some);
        };
        if !constant_time_eq(entry.confirm.as_bytes(), digest.as_bytes()) {
            let base = self.retired_reason(tenant, dir, retired_by, Some((&counts, &digest)))?;
            return Ok(Some(format!(
                "{base}; the confirm listed in [tenancy] reuse_names is not the digest of the \
                 counts now with the retire and the tenant's files: something changed since it \
                 was taken"
            )));
        }
        // Whoever is served under the name would trust a delegated token key made under it. The
        // retire withdrew them all, so one in force now was stored after it.
        if let Some(refused) = counts.keys_in_force(tenant) {
            return Ok(Some(format!(
                "tenant `{}`: {NAME_RETIRED}: the confirmation in [tenancy] reuse_names is \
                 current, but the name cannot be served again yet: {refused}",
                dir.name
            )));
        }
        match self.writes {
            Writes::Sqlite => {}
            Writes::Leader | Writes::None => {
                return Ok(Some(format!(
                    "tenant `{}`: {NAME_RETIRED}: the confirmation in [tenancy] reuse_names is \
                     current, but on Postgres a retired name is served again by the schema \
                     owner's step, not by the server (see the tenancy guide): counts {}, digest \
                     {digest}",
                    dir.name,
                    counts_text(&counts)
                )));
            }
        }
        if self.records == PlatformRecords::NotReady {
            return Ok(Some(format!(
                "tenant `{}`: {NAME_RETIRED}: the store is not enabled for tenancy yet, so the \
                 name cannot be served again with its records; try again once it is",
                dir.name
            )));
        }
        let Some(reuse_records) = self.reuse_records else {
            return Ok(Some(format!(
                "tenant `{}`: {NAME_RETIRED}: the confirmation in [tenancy] reuse_names is \
                 current; a retired name is served again by a tenants reload \
                 (`POST /admin/tenants/reload`), not at a start or a takeover",
                dir.name
            )));
        };
        let Some(spec) = dir.spec else {
            return Ok(Some(format!(
                "tenant `{}`: {NAME_RETIRED}: the confirmation is current but the tenant's \
                 files do not load, so its keys cannot be checked",
                dir.name
            )));
        };
        let verified = (self.keys_of)(spec).and_then(|k| self.keys_verify(tenant, &k).map(|()| k));
        let keys = match verified {
            Ok(keys) => keys,
            Err(why) => {
                return Ok(Some(format!(
                    "tenant `{}`: {REUSE_KEYS}: the confirmation is current but the tenant's \
                     keys do not verify the newest signed checkpoint or anchor of the name's old \
                     chain ({why}); the key files under the name must still be the old chain's",
                    dir.name
                )));
            }
        };
        let record = match reuse_records(tenant, &counts, &digest, &keys) {
            Ok(record) => record,
            // Only this directory is refused: the import of one name keeps no other tenant
            // from its reload.
            Err(NotRecorded::Import(why)) if why.retry => {
                return Ok(Some(format!(
                    "tenant `{}`: {}: the confirmation is current but the import of the name's \
                     old chain could not be read or finished (the cause is in the server log), \
                     so nothing is written in that chain and the name is not served; the next \
                     tenants reload tries again",
                    dir.name, why.code
                )));
            }
            Err(NotRecorded::Import(crate::tenancy::imports::NoRecord { code, .. })) => {
                return Ok(Some(format!(
                    "tenant `{}`: {code}: the confirmation is current but the import of the \
                     name's old chain does not agree with its import marker, or the platform's \
                     config does not pin that marker (the cause is in the server log), so \
                     nothing is written in that chain and the name is not served",
                    dir.name
                )));
            }
            Err(NotRecorded::Failed(why)) => {
                return Err(format!(
                    "the records of serving the name `{tenant}` again cannot be written: {why}"
                ));
            }
        };
        self.audit
            .tenant_name_reuse(tenant, &record, self.now)
            .map_err(|e| format!("the name `{tenant}` cannot be served again: {e}"))?;
        tracing::warn!(
            tenant = %tenant,
            record = %record,
            "a retired tenant name is served again, confirmed in [tenancy] reuse_names: remove \
             the entry"
        );
        Ok(None)
    }

    /// The digest that confirms serving the retired name of `dir` again: of the `counts`, the
    /// retire its row names and what is shown of its files under the key of the guard's store
    /// ([`crate::tenancy::digests`]; `""` when they do not load). Every guard has an open store,
    /// at a start too, so the key is always there; it is the store's own, so the digest is the
    /// same after a restart.
    fn confirmation(
        &self,
        tenant: &TenantId,
        dir: &Dir<'_>,
        retired_by: &str,
        counts: &NameCounts,
    ) -> Result<String, String> {
        let files = match dir.spec {
            None => String::new(),
            Some(spec) => {
                let key = attenuo_audit::key_step(|| self.audit.tenant_file_key())
                    .map_err(|e| format!("the store's key for the tenants' files: {e}"))?;
                spec.shown(&key).digest()
            }
        };
        let bound = attenuo_audit::ConfirmBinding {
            retired_by,
            files: &files,
        };
        Ok(counts.digest(tenant, bound))
    }

    /// The text of a retired name's refusal: with the counts and their digest when known.
    fn retired_reason(
        &self,
        tenant: &TenantId,
        dir: &Dir<'_>,
        retired_by: &str,
        counts: Option<(&NameCounts, &str)>,
    ) -> Result<String, String> {
        let owned;
        let (counts, digest) = match counts {
            Some(c) => c,
            None => {
                let c = self
                    .read(|| self.audit.tenant_name_counts(tenant, self.now))
                    .map_err(|e| format!("the rows of tenant `{tenant}` cannot be counted: {e}"))?;
                let d = self.confirmation(tenant, dir, retired_by, &c)?;
                owned = (c, d);
                (&owned.0, owned.1.as_str())
            }
        };
        Ok(format!(
            "tenant `{}`: {NAME_RETIRED}: the name was retired and is not served; a name is \
             served again only to bring the same tenant back, never to give it to another party \
             (a new party gets a new name). Serving it again takes over: {}. To serve it again \
             for the same party, list {{name = \"{}\", confirm = \"{digest}\"}} in [tenancy] \
             reuse_names",
            dir.name,
            counts_text(counts),
            dir.name
        ))
    }

    /// Whether `keys` verify the newest checkpoint of `tenant`'s chain, or with none its
    /// newest anchor.
    fn keys_verify(
        &self,
        tenant: &TenantId,
        keys: &attenuo_audit::CheckpointKeys,
    ) -> Result<(), String> {
        let chain = match self.audit.chain_meta(tenant).map_err(|e| e.to_string())? {
            Some(meta) => attenuo_audit::ChainRef::with_meta(tenant, meta)?,
            None => attenuo_audit::ChainRef::of(tenant),
        };
        let newest = self
            .audit
            .chain_checkpoints_before(tenant, u64::MAX, 1)
            .map_err(|e| e.to_string())?;
        if let Some(cp) = newest.first() {
            return keys.verify_in(&chain, cp);
        }
        let anchor = self
            .audit
            .chain_retention(tenant)
            .and_then(|r| r.newest_anchor())
            .map_err(|e| e.to_string())?;
        match anchor {
            Some(a) => keys.verify_anchor_in(&chain, &a.anchor),
            None => Err("the old chain has no signed checkpoint or anchor".into()),
        }
    }
}

/// What is said when the records of the names cannot be read for `e`, which is of no one tenant.
fn unread_of_all(e: &AuditError) -> String {
    format!("the records of the tenants cannot be read: {e}")
}

/// Whether `e` is of the whole store, which is busy, gone or led by another node, and not of the
/// records that were asked for. A column that the database itself cannot give back in its type
/// is an error of the database, and counts as one of the store.
fn of_the_store(e: &AuditError) -> bool {
    matches!(
        e,
        AuditError::Database(_)
            | AuditError::Storage(_)
            | AuditError::Poisoned
            | AuditError::NotLeader { .. }
            | AuditError::LeaderFenced { .. }
            | AuditError::Overloaded(_)
    )
}

/// The last act of `tenant`'s name in `audit` ([module docs](self)).
fn last_act_in(
    audit: &dyn AuditStore,
    records: PlatformRecords,
    tenant: &TenantId,
) -> Result<LastAct, AuditError> {
    let acts = acts_in(audit, std::slice::from_ref(tenant))?;
    last_of(audit, records, acts.first().map_or(&[], Vec::as_slice))
}

/// The newest records in the chain of each of `tenants`, in their order, that retired its name
/// or served it again, newest first of each kind.
fn acts_in(
    audit: &dyn AuditStore,
    tenants: &[TenantId],
) -> Result<Vec<Vec<ActsOfTool>>, AuditError> {
    let mut acts = vec![Vec::new(); tenants.len()];
    for tool in [TOOL_TENANT_RETIRED, TOOL_TENANT_NAME_REUSED] {
        let found = audit.chains_newest_admin(tenants, tool, LAST_ACTS)?;
        if found.len() != tenants.len() {
            let less = "the store did not answer for each tenant";
            return Err(AuditError::Storage(less.into()));
        }
        for (of, entries) in acts.iter_mut().zip(found) {
            of.push((tool, entries));
        }
    }
    Ok(acts)
}

/// The last act of a tenant's name, of the records `acts` of its chain ([`acts_in`]).
fn last_of(
    audit: &dyn AuditStore,
    records: PlatformRecords,
    acts: &[ActsOfTool],
) -> Result<LastAct, AuditError> {
    let mut best: Option<(u64, LastAct)> = None;
    for (tool, found) in acts {
        for e in found {
            let id = e.record.id.to_string();
            if twin_in(audit, records, &id, tool)? {
                if best.as_ref().is_none_or(|(seq, _)| e.seq > *seq) {
                    let act = if *tool == TOOL_TENANT_RETIRED {
                        LastAct::Retired(id)
                    } else {
                        LastAct::Reused(id)
                    };
                    best = Some((e.seq, act));
                }
                break;
            }
        }
    }
    Ok(best.map_or(LastAct::None, |(_, a)| a))
}

/// Retire the served row of `tenant` whose last act retired it: the row names that act's
/// `record`.
fn put_retired(
    audit: &dyn AuditStore,
    tenant: &TenantId,
    record: &str,
    now: OffsetDateTime,
) -> Result<(), String> {
    match audit.tenant_name_retire(tenant, record, now) {
        Ok(()) | Err(AuditError::Tenancy { .. }) => {
            tracing::warn!(
                tenant = %tenant,
                "a name whose last record retired it had no retired row and is retired (a \
                 stop between the records and the row, or a row that is gone)"
            );
            Ok(())
        }
        Err(e) => Err(format!("the name `{tenant}` cannot be retired: {e}")),
    }
}

/// Whether the platform's records in `audit` hold the `allow` of `tool` with the record id
/// `id`.
fn twin_in(
    audit: &dyn AuditStore,
    records: PlatformRecords,
    id: &str,
    tool: &str,
) -> Result<bool, AuditError> {
    let entry = match records {
        PlatformRecords::Platform => audit.chain_entry_by_record_id(&TenantId::platform(), id)?,
        PlatformRecords::Default => audit.entry_by_record_id(id)?,
        PlatformRecords::NotReady => None,
    };
    Ok(entry.is_some_and(|e| {
        e.record.tool == tool
            && e.record.kind == RecordKind::Admin
            && e.record.decision == Decision::Allow
    }))
}

/// The counts as text, for a refusal.
pub(crate) fn counts_text(c: &NameCounts) -> String {
    serde_json::to_string(c).unwrap_or_default()
}

/// The names of `rows` that are retired.
fn retired_of<'a>(rows: impl Iterator<Item = &'a attenuo_audit::TenantName>) -> BTreeSet<String> {
    rows.filter(|r| r.state == NameState::Retired)
        .map(|r| r.tenant.as_str().to_owned())
        .collect()
}

/// Every retired name of the store, read as the guard reads them.
///
/// # Errors
///
/// The store's.
#[cfg(feature = "postgres")]
pub(crate) fn retired_names(s: &AppState) -> Result<BTreeSet<String>, AuditError> {
    let audit = &**s.unscoped_audit();
    let rows = attenuo_audit::platform_work(|| attenuo_audit::key_step(|| audit.tenant_names()))?;
    Ok(retired_of(rows.iter()))
}

/// The directories of `scan`: every name found, loaded or refused, with its spec when it
/// loaded.
pub(crate) fn dirs_of(scan: &crate::tenancy::Scan) -> Vec<Dir<'_>> {
    scan.tenants
        .iter()
        .map(|(name, loaded)| Dir {
            name,
            spec: loaded.as_ref().ok(),
        })
        .collect()
}

/// Put a guard's refusals in `scan` before [`crate::tenancy::merge`]: each refused tenant is
/// refused with its reason.
pub(crate) fn refuse_in_scan(scan: &mut crate::tenancy::Scan, verdict: &Verdict) {
    for (name, reason) in &verdict.refused {
        if let Some(slot) = scan.tenants.get_mut(name) {
            *slot = Err(reason.clone());
        }
    }
}

/// After [`crate::tenancy::merge`]: a tenant refused because its name is retired keeps
/// nothing it had (it is not served, whatever it was before), so no key, worker or grant of
/// it stays. The names whose spec was dropped.
pub(crate) fn drop_refused(
    next: &mut crate::tenancy::Tenants,
    changes: &mut crate::tenancy::Changes,
    verdict: &Verdict,
) -> BTreeSet<String> {
    let mut dropped = BTreeSet::new();
    for name in verdict.refused.keys() {
        if let Some(e) = next.entries.get_mut(name) {
            if e.spec.take().is_some() {
                dropped.insert(name.clone());
            }
            e.loaded_at = None;
        }
        for r in changes.refused.iter_mut().filter(|r| &r.name == name) {
            r.kept_previous = false;
        }
    }
    dropped
}

/// Where the platform's records of `s` are.
pub(crate) fn records_of(s: &AppState) -> PlatformRecords {
    if s.platform_chain().is_enabled() {
        PlatformRecords::Platform
    } else if s.platform_records_required() {
        PlatformRecords::NotReady
    } else {
        PlatformRecords::Default
    }
}

/// What a guard of `s` that leads may write: a leader's writes on Postgres, SQLite's
/// otherwise.
pub(crate) fn writes_of(s: &AppState) -> Writes {
    #[cfg(feature = "postgres")]
    let cluster = s.leadership.cluster_store().is_some();
    #[cfg(not(feature = "postgres"))]
    let cluster = false;
    let postgres = cluster
        || s.tenancy()
            .is_some_and(|t| t.platform().store.is_postgres());
    if postgres {
        Writes::Leader
    } else {
        Writes::Sqlite
    }
}

/// The start's pass over `tenants` (every directory the start read, loaded or refused): the
/// guard with no reuse (a reuse is a tenants reload's), and each refused tenant loses its
/// spec, with the reason in its `last_error`. Before the tenants' keys go on the store, so a
/// refused tenant's chain never gets the keys of the directory that now holds its name.
///
/// # Errors
///
/// The guard's: the start is refused.
pub(crate) fn at_start(
    audit: &dyn AuditStore,
    tenants: &mut crate::tenancy::Tenants,
    reuse: &[ReuseName],
    writes: Writes,
    records: PlatformRecords,
    now: OffsetDateTime,
) -> Result<Verdict, String> {
    let dirs: Vec<Dir<'_>> = tenants
        .entries
        .iter()
        .map(|(name, e)| Dir {
            name,
            spec: e.spec.as_deref(),
        })
        .collect();
    let no_keys: KeysOf<'_> = &|_| Err("no reuse at a start".to_owned());
    let verdict = Guard {
        audit,
        records,
        writes,
        reuse,
        now,
        keys_of: no_keys,
        reuse_records: None,
    }
    .run(&dirs)?;
    for (name, reason) in &verdict.refused {
        if let Some(e) = tenants.entries.get_mut(name) {
            e.spec = None;
            e.loaded_at = None;
            e.last_error = Some(reason.clone());
        }
    }
    tenants.names = std::sync::Arc::new(verdict.names.clone());
    Ok(verdict)
}

/// The names of [`Tenancy::open_retires`](crate::tenancy::Tenancy::open_retires).
fn open_retires(
    tenancy: &crate::tenancy::Tenancy,
) -> std::sync::MutexGuard<'_, BTreeMap<TenantId, String>> {
    tenancy
        .open_retires
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Tests: the names of [`open_retires`].
#[cfg(test)]
pub(crate) fn open_names(tenancy: &crate::tenancy::Tenancy) -> Vec<String> {
    open_retires(tenancy)
        .keys()
        .map(ToString::to_string)
        .collect()
}

/// Wait, on a Postgres leader, until each retire of [`open_retires`] has ended, before the guard
/// judges its name. The name's row is read under its lock
/// ([`attenuo_audit::ClusterStore::name_settled`]), as the retire's own read back does: a plain
/// read would give the row as it was before a commit that is still to land, and the reload
/// would go on with that. Once the transaction has ended, what the guard reads is what it left.
/// That holds because every retire on Postgres writes its record and its row in one change
/// unit, which holds the row's lock until it ends: [`retire_under_lock`] refuses, before it
/// writes anything, a retire that could not be such a unit.
///
/// On SQLite there is nothing to wait for: one writer, and the guard judges every name by its
/// last act in the chains, not by its row alone.
///
/// The names it read, each with the record id of its retire: what [`forget_settled`] takes out
/// once the guard's pass is over. The guard judges a directory of such a name as any other; a
/// name with no directory is not judged, and on Postgres its row, read here, is what counts.
///
/// # Errors
///
/// The row could not be read, or its lock not be had in time: the outcome is still open.
fn settle_open_retires(
    s: &AppState,
    tenancy: &crate::tenancy::Tenancy,
) -> Result<BTreeMap<TenantId, String>, String> {
    let open = open_retires(tenancy).clone();
    #[cfg(feature = "postgres")]
    if let Some(store) = s.leadership.cluster_store() {
        attenuo_audit::platform_work(|| {
            for (tenant, record) in &open {
                let row = attenuo_audit::key_step(|| store.name_settled(tenant)).map_err(|e| {
                    format!(
                        "the name `{tenant}`, whose retire `{record}` had no known outcome, \
                         cannot be read: {e}"
                    )
                })?;
                tracing::warn!(
                    tenant = %tenant,
                    record = %record,
                    row = ?row,
                    "the outcome of a retire that was not known is read from the name's row"
                );
            }
            Ok::<_, String>(())
        })?;
    }
    #[cfg(not(feature = "postgres"))]
    let _ = s;
    Ok(open)
}

/// Take the names of `settled` out of [`open_retires`], each only while the set still holds the
/// same retire of it: a name whose retire was not read by the pass that ends stays.
fn forget_settled(tenancy: &crate::tenancy::Tenancy, settled: &BTreeMap<TenantId, String>) {
    open_retires(tenancy).retain(|tenant, record| settled.get(tenant) != Some(record));
}

/// A tenants reload's pass over `scan`, on the blocking pool in the task that owns the reload's
/// lock: only on the node that leads (a node that lost its term writes nothing). The names whose
/// retire ended as not known are settled first ([`settle_open_retires`]). A confirmed reuse
/// writes its two records as `who`.
///
/// # Errors
///
/// `503 not_leader` (and the other refusals of [`crate::cluster::Leadership::may_change`]);
/// `500 tenant_names_unavailable` when the guard could not read or write the store, or could
/// not settle such a name: the reload changes nothing.
pub(crate) fn at_reload(
    s: &AppState,
    tenancy: &crate::tenancy::Tenancy,
    who: &AdminIdentity,
    scan: &crate::tenancy::Scan,
    now: OffsetDateTime,
) -> Result<Verdict, ApiError> {
    s.leadership.may_change()?;
    let reuse = tenancy
        .platform()
        .tenancy
        .as_ref()
        .map(|t| t.reuse_names.clone())
        .unwrap_or_default();
    // All the confirmed names share one limit, from the first read on: they are read one after
    // another, while the reload holds its lock.
    let until = std::cell::OnceCell::new();
    let total = s
        .reload_reads
        .limit(KEYS_OF_NAMES, crate::tenancy::reads::TENANTS_READ_LIMIT);
    let keys_of: KeysOf<'_> = &|spec| {
        let until = until.get_or_init(|| std::time::Instant::now() + total);
        let left = until.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return Err(format!(
                "its keys were not read: the keys of the names confirmed before it took the \
                 {} s there are for all; the next tenants reload tries again",
                total.as_secs_f64()
            ));
        }
        own_keys_within(s, tenancy, spec, left).map_err(|e| e.why)
    };
    let reuse_records: ReuseRecords<'_> = &|tenant, counts, digest, keys| {
        let record = crate::routes::admin_record(
            who,
            TOOL_TENANT_NAME_REUSED,
            Decision::Allow,
            crate::routes::REASON_ADMIN_ACTION,
            Vec::new(),
            json!({"tenant": tenant.as_str(), "counts": counts, "digest": digest}),
            now,
        );
        let id = record.id.to_string();
        let failed = NotRecorded::Failed;
        let platform = crate::routes::platform_audit(s).map_err(|e| failed(e.detail))?;
        crate::tenancy::imports::finish_before_record(s, tenant, &|| Ok(keys.clone()), now)
            .map_err(NotRecorded::Import)?;
        let tenant_chain = s.stores_of(tenant.clone()).audit;
        attenuo_audit::AuditSink::append(&*tenant_chain, record.clone())
            .map_err(|e| failed(format!("the tenant's chain: {e}")))?;
        attenuo_audit::AuditSink::append(&*platform, record)
            .map_err(|e| failed(format!("the platform's records: {e}")))?;
        Ok(id)
    };
    let dirs = dirs_of(scan);
    let guard = Guard {
        audit: &**s.unscoped_audit(),
        records: records_of(s),
        writes: writes_of(s),
        reuse: &reuse,
        now,
        keys_of,
        // A takeover may still be refused for its digests: its reload writes no record, and
        // the reuse waits for the next tenants reload.
        reuse_records: (!crate::cluster_status::holding(s)).then_some(reuse_records),
    };
    let (settled, verdict) = settle_open_retires(s, tenancy)
        .and_then(|settled| Ok((settled, guard.run(&dirs)?)))
        .map_err(|why| {
            tracing::error!(why = %why, "tenants reload: the tenant names cannot be checked");
            names_unavailable()
        })?;
    #[cfg(test)]
    hooks::step(&**s.unscoped_audit(), hooks::JUDGED);
    // On Postgres each of these retires has ended and its row was read; on SQLite they leave
    // with the reload. A directory of such a name is judged by now.
    forget_settled(tenancy, &settled);
    s.metrics.name_reuse_refused(verdict.refused.len());
    // Here too, and not only once the reload has the answer: nobody may wait for it any more.
    for name in verdict.refused.keys() {
        tenancy.policy_checks.forget(name);
    }
    Ok(verdict)
}

/// The keys the files of `spec` give its tenant now, as a chain trusts them: read, never made
/// and never put in force. The caller holds the tenants reload's lock, so the read has a limit
/// ([`crate::tenancy::reads`]).
///
/// # Errors
///
/// The code of why they cannot be read, and whether that may pass; or that they were not read
/// in time, which may.
pub(super) fn own_keys_of(
    s: &AppState,
    tenancy: &crate::tenancy::Tenancy,
    spec: &TenantSpec,
) -> Result<attenuo_audit::CheckpointKeys, crate::tenancy::imports::KeysUnread> {
    own_keys_within(s, tenancy, spec, crate::tenancy::reads::TENANT_READ_LIMIT)
}

/// The name of the reads of the keys of all the names one tenants reload serves again, for a
/// test's limit.
const KEYS_OF_NAMES: &str = "the keys of the confirmed names";

/// [`own_keys_of`], waiting no longer than `left` when that is less than the limit of one read.
fn own_keys_within(
    s: &AppState,
    tenancy: &crate::tenancy::Tenancy,
    spec: &TenantSpec,
    left: std::time::Duration,
) -> Result<attenuo_audit::CheckpointKeys, crate::tenancy::imports::KeysUnread> {
    let source = tenancy.key_source();
    #[cfg(test)]
    let hook = tenancy
        .before_key_read
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let (from, platform, metrics) = (
        source.clone(),
        tenancy.shared_platform(),
        Arc::clone(&s.metrics),
    );
    let reading = spec.clone();
    let read = s.reload_reads.within_blocking(
        &crate::reload_reads::named_keys_of(spec.id.as_str()),
        left.min(crate::tenancy::reads::TENANT_READ_LIMIT),
        move || {
            #[cfg(test)]
            if let Some(h) = hook {
                h(reading.id.as_str());
            }
            let missing = crate::tenancy::keys::Missing::Fail;
            crate::tenancy::keys::read_key(&from, &platform, &reading, &metrics, missing).1
        },
    );
    read.map_err(|late| crate::tenancy::imports::KeysUnread {
        why: format!("reading its keys: {late}"),
        retry: true,
    })?
    .map(|k| k.checkpoint_keys.clone())
    .map_err(|e| crate::tenancy::imports::KeysUnread {
        why: e.code().to_owned(),
        // Vault gave no answer: what it answers next may differ. What it refused or answered
        // stays as it is until someone changes it.
        retry: matches!(
            e,
            crate::tenancy::keys::KeyLoadError::Signer { retry: true, .. }
        ),
    })
}

/// `500 tenant_names_unavailable`.
fn names_unavailable() -> ApiError {
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "server_error",
        "the tenant names could not be read or written (the cause is in the server log); a \
         name row the guard wrote before the failure stays, and a name whose retire wrote its \
         records is retired at the next start or tenants reload that finds its directory, or \
         by the next retire of it",
    )
    .with_code("tenant_names_unavailable")
}

/// The body of a retire.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RetireBody {
    /// Why the name is retired: as an access's reason
    /// ([`crate::tenancy::access::reason_problem`]).
    reason: String,
    /// Retire the name although nothing signed the tenant's chain ([`ChainSigned`]).
    #[serde(default, deserialize_with = "accepted")]
    accept_unsigned: Option<Accepted>,
}

/// A member that is `true` when it is there: any other value is refused, so that nobody takes a
/// `false` or a `"true"` for something the server read.
#[derive(Debug)]
struct Accepted;

impl<'de> Deserialize<'de> for Accepted {
    fn deserialize<D: serde::Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        if matches!(Value::deserialize(from)?, Value::Bool(true)) {
            Ok(Self)
        } else {
            let must = "`accept_unsigned` must be `true` or left out";
            Err(serde::de::Error::custom(must))
        }
    }
}

/// `null` is no way to leave the member out.
fn accepted<'de, D: serde::Deserializer<'de>>(from: D) -> Result<Option<Accepted>, D::Error> {
    Accepted::deserialize(from).map(Some)
}

/// What a retire made.
struct Retire {
    audit_id: String,
    /// The seq of the retire's record, the last of the tenant's chain.
    head_seq: u64,
    /// How far the chain was signed when the retire began.
    signed_through: Option<u64>,
}

/// `POST /admin/tenants/{tenant}/retire` with `{"reason": "...", "accept_unsigned": true}`, the
/// second member only for a chain that nothing signed (role `admin`, a platform
/// route, leader only, mounted only with tenancy on): retire the name of a tenant that is
/// disabled or has no directory, so that no directory is served under it again by mistake
/// ([module docs](self)). Under the tenants reload's lock, so no reload loads the tenant
/// between the check and the change.
///
/// Writes `tenant.retired` to the tenant's own chain first (its history ends with the retire;
/// the record keeps the digest of the arguments, not the reason's text), then
/// to the platform's records with the same record id, with the row moved to `retired` and
/// the tenant's export cursors marked inactive: on Postgres in one change unit of the
/// platform chain with the digests in force without the tenant, on SQLite the record and then
/// the rows (a stop in between is put right at the next start or tenants reload that finds a
/// directory of that name, or by the next retire of it: each reads the record back). The
/// tenant leaves the registry at once, as a reload that refuses its directory leaves it. The tenant's rows and chain stay.
///
/// Answers `{tenant, state: "retired", audit_id, head_seq, signed_through}`: the last seq of the
/// tenant's chain, which is the retire's own record, and how far the store's checkpoints and anchors
/// cover the chain (`null` for not at all). Nothing signs a chain after its tenant is disabled, so
/// what is above `signed_through` stays unsigned.
///
/// A chain with no signature of its own cannot be shown to be the tenant's later, and its name is
/// never served again (`tenant_name_reuse_keys`). So its retire is refused, unless the operator
/// accepts that: both records then have the reason
/// [`TENANT_RETIRED_UNSIGNED`](attenuo_audit::TENANT_RETIRED_UNSIGNED).
///
/// # Errors
///
/// `404 tenant_unknown` for a segment that is not a tenant name, `default`, `platform`, or a
/// name never served on this store; then, in this order, `409 tenant_retire_unknown` for a
/// name whose earlier retire ended as not known while no tenants reload has come into force
/// since, whatever its row says; `409 tenant_name_retired` for a name retired already, by its
/// row or, on SQLite, by its last act in the chains (its row is then put right);
/// `409 tenant_not_disabled` for a tenant whose directory the last tenants reload found
/// enabled or could not load; `409 tenant_chain_unsigned` for a chain with no signature of its own,
/// without `accept_unsigned`. `400 invalid_request` for a body that has another member, an
/// `accept_unsigned` that is not `true`, or no
/// reason of 1 to 500 characters with no control or invisible formatting character;
/// `503 not_leader`; `admin_action_not_audited` when a record cannot be written (nothing is
/// retired; when the store gave no clear answer this is read back first, and only when it
/// cannot be told may the name be retired: the answer says so, the tenant is dropped, and a
/// tenants reload reads the name again), or when the tenant's import does not agree or cannot
/// be read (`503` then: [`crate::tenancy::imports::finish_before_record`]);
/// `500 tenant_names_unavailable` when the row, what signs the chain or, on SQLite, the name's last
/// act cannot be read (nothing is written then), or when the row cannot be written after the records (a start
/// or a tenants reload that finds a directory of that name puts it right, or the next retire).
pub(crate) async fn retire(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(segment): axum::extract::Path<String>,
    Extension(who): Extension<AdminIdentity>,
    crate::routes::extract::Body(body): crate::routes::extract::Body,
) -> Result<Json<Value>, ApiError> {
    let Some(tenancy) = state.tenancy() else {
        // Mounted only with tenancy on; fail closed anyway.
        return Err(ApiError::not_found("tenancy is not on"));
    };
    let tenancy = Arc::clone(tenancy);
    let tenant = TenantId::parse(&segment)
        .ok()
        .filter(|t| !t.is_default() && !t.is_platform())
        .ok_or_else(crate::tenancy::routes::tenant_unknown)?;
    let parsed: RetireBody = crate::routes::parse_json(&body)?;
    let accept_unsigned = parsed.accept_unsigned.is_some();
    let reason = parsed.reason;
    if let Some(problem) = crate::tenancy::access::reason_problem(&reason) {
        return Err(ApiError::bad_request(
            "invalid_request",
            format!(
                "the reason {problem}: it must be 1 to {} characters with no control or \
                 invisible formatting character; nothing was retired",
                crate::tenancy::access::MAX_REASON
            ),
        ));
    }
    let reloading = tenancy.reload.whole().await;
    let now = state.now();
    let t = tenant.clone();
    let made = state
        .blocking(move |s| {
            let _reloading = reloading;
            s.leadership.may_change()?;
            retire_under_lock(s, &tenancy, &who, &t, &reason, accept_unsigned, now)
        })
        .await?;
    tracing::warn!(
        tenant = %tenant,
        head_seq = made.head_seq,
        signed_through = made.signed_through,
        "a tenant's name was retired"
    );
    Ok(Json(json!({
        "tenant": tenant.as_str(),
        "state": NameState::Retired.as_str(),
        "audit_id": made.audit_id,
        "head_seq": made.head_seq,
        "signed_through": made.signed_through,
    })))
}

/// How far the chain of `tenant`, which is to be retired, is signed.
///
/// # Errors
///
/// `409 tenant_chain_unsigned` for a chain with no signature of its own, unless the operator
/// accepted that; `500 tenant_names_unavailable` when it cannot be read.
fn signed_enough(
    s: &AppState,
    tenant: &TenantId,
    accept_unsigned: bool,
) -> Result<ChainSigned, ApiError> {
    let signed = s
        .unscoped_audit()
        .tenant_chain_signed(tenant)
        .map_err(|e| {
            tracing::error!(tenant = %tenant, error = %e, "retire: what signs the chain cannot be read");
            names_unavailable()
        })?;
    if signed.signed_through.is_some() || accept_unsigned {
        return Ok(signed);
    }
    Err(ApiError::new(
        StatusCode::CONFLICT,
        "tenant_chain_unsigned",
        "no checkpoint signs the tenant's audit chain, so the name could never be served again; \
         nothing was retired. To have it signed, enable the tenant and disable it again, with a \
         tenants reload after each. To retire the name all the same, send \"accept_unsigned\": true",
    ))
}

/// [`retire`]'s checks and writes, under the tenants reload's lock.
fn retire_under_lock(
    s: &AppState,
    tenancy: &crate::tenancy::Tenancy,
    who: &AdminIdentity,
    tenant: &TenantId,
    reason: &str,
    accept_unsigned: bool,
    now: OffsetDateTime,
) -> Result<Retire, ApiError> {
    let rows = s.unscoped_audit().tenant_names().map_err(|e| {
        tracing::error!(error = %e, "retire: the tenant names cannot be read");
        names_unavailable()
    })?;
    let Some(row) = rows.iter().find(|r| &r.tenant == tenant) else {
        return Err(crate::tenancy::routes::tenant_unknown());
    };
    let others = s.tenants().others();
    let entry = others.entries.get(tenant.as_str());
    // An open retire before the row: a row that says retired may still be lost at a failover,
    // and only the tenants reload makes the registry and the digests in force agree with it.
    if entry.is_some_and(|e| e.retire_unknown.is_some()) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "tenant_retire_unknown",
            "the outcome of an earlier retire of this name is not known: run a tenants \
             reload (POST /admin/tenants/reload), which reads the name again; this request \
             retired nothing",
        ));
    }
    // A retired name before the directory's state: once retired, the registry holds the tenant
    // with no spec.
    if row.state == NameState::Retired {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "tenant_name_retired",
            "the name is retired already; nothing changed",
        ));
    }
    if writes_of(s) == Writes::Sqlite {
        retired_by_its_records(s, tenant, now)?;
    }
    // The tenant as the last tenants reload left it: a directory must be a disabled
    // tenant's, loaded with no error, or not be there at all.
    if let Some(e) = entry {
        let disabled = e.last_error.is_none() && e.spec.as_ref().is_some_and(|sp| !sp.enabled);
        if !disabled {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "tenant_not_disabled",
                "only a tenant that is disabled (its tenant.toml says enabled = false and its \
                 files load) or has no directory is retired; nothing was retired",
            ));
        }
    }
    // Before anything is written: the import's records below too.
    let signed = signed_enough(s, tenant, accept_unsigned)?;
    let platform = crate::routes::platform_audit(s)?;
    // A leader on Postgres writes the platform's record and the row in one change unit of the
    // platform chain, under the lock on the row that a tenants reload waits for. The store's
    // rules give a platform record no other chain there, so no start reaches this refusal: it
    // keeps a retire on Postgres from ever being written step by step, with no such lock.
    #[cfg(feature = "postgres")]
    let unit = s
        .leadership
        .cluster_store()
        .filter(|_| platform.tenant().is_platform());
    #[cfg(feature = "postgres")]
    if unit.is_none() && writes_of(s) != Writes::Sqlite {
        return Err(crate::routes::not_audited(
            TOOL_TENANT_RETIRED,
            &ApiError::internal(
                "a retire on Postgres is written to the platform chain, which this node does \
                 not hold: the store is not enabled for tenancy; nothing was retired",
            ),
        ));
    }
    // An imported tenant retired before it was ever served: its import records first. One
    // whose import does not agree with its marker, or cannot be judged or read, is not
    // retired: its chain takes no record. The import is judged under the keys of the tenant's
    // directory. A tenant with no directory has none, and then an import with a prune anchor
    // over its record cannot be judged.
    let own_keys = || {
        let spec = s
            .tenants()
            .others()
            .entries
            .get(tenant.as_str())
            .and_then(|e| e.spec.clone())
            .ok_or_else(|| crate::tenancy::imports::KeysUnread {
                why: "the tenant has no directory to read its keys from".into(),
                retry: false,
            })?;
        own_keys_of(s, tenancy, &spec)
    };
    crate::tenancy::imports::finish_before_record(s, tenant, &own_keys, now).map_err(|why| {
        let detail = format!("the import of tenant `{tenant}`: {}", why.code);
        let e = if why.retry {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                detail,
            )
        } else {
            ApiError::internal(detail)
        };
        crate::routes::not_audited(TOOL_TENANT_RETIRED, &e)
    })?;
    let args = json!({"tenant": tenant.as_str(), "reason": reason});
    let id = uuid::Uuid::new_v4();
    let record = |decision: Decision, why: &str| {
        let allow = decision == Decision::Allow;
        let mut r = crate::routes::admin_record(
            who,
            TOOL_TENANT_RETIRED,
            decision,
            why,
            Vec::new(),
            args.clone(),
            now,
        );
        if allow {
            r.id = id;
        }
        r
    };
    let append = |audit: &attenuo_audit::TenantScoped<dyn AuditStore>, r| {
        attenuo_audit::AuditSink::append(audit, r).map(|entry| entry.seq)
    };
    let refused =
        |e: AuditError| crate::routes::not_audited(TOOL_TENANT_RETIRED, &ApiError::from(e));
    // A follow-up `deny` in a chain that may hold an `allow` of a retire that did not
    // happen, best effort: whether it was written.
    let follow_up = |audit: &attenuo_audit::TenantScoped<dyn AuditStore>| {
        let written = append(
            audit,
            record(Decision::Deny, attenuo_audit::TENANT_NOT_RETIRED),
        );
        if let Err(also) = &written {
            tracing::error!(
                tenant = %tenant,
                chain = %audit.tenant(),
                error = %also,
                "the follow-up deny of a retire not made was not audited"
            );
        }
        written.is_ok()
    };
    // A leader on Postgres writes the digests in force without the tenant with the retire:
    // every takeover after it refuses the directory and drops the tenant, so digests in force
    // that still named it would refuse the takeover (`cluster_digest_mismatch`).
    #[cfg(feature = "postgres")]
    let in_force = crate::cluster_status::in_force_unit(s, |d| d.drop_tenant(tenant.as_str()))
        .map_err(|why| crate::routes::not_audited(TOOL_TENANT_RETIRED, &ApiError::internal(why)))?;
    // Nothing is left to record from memory for the digests in force. Said wherever they were
    // not touched, and after a change unit however it ended: its digests and its row are in
    // the store together or not at all, so what is there agrees with the row.
    #[cfg(feature = "postgres")]
    let in_force_settled = |u: Option<crate::cluster_status::InForceUnit<'_>>| {
        if let Some(u) = u {
            u.write.done();
        }
    };
    // The tenant's own chain first: its history ends with the retire.
    let tenant_chain = s.stores_of(tenant.clone()).audit;
    // A chain nothing signed is retired only on the operator's word, and both records say so.
    let why = match signed.signed_through {
        Some(_) => crate::routes::REASON_ADMIN_ACTION,
        None => attenuo_audit::TENANT_RETIRED_UNSIGNED,
    };
    let allow = || record(Decision::Allow, why);
    let head_seq = match append(&tenant_chain, allow()) {
        Ok(seq) => seq,
        Err(e) => {
            #[cfg(feature = "postgres")]
            in_force_settled(in_force);
            if e.may_be_in_log() {
                follow_up(&tenant_chain);
            }
            return Err(refused(e));
        }
    };
    let id_text = id.to_string();
    let retire = |audit_id: String| Retire {
        audit_id,
        head_seq,
        signed_through: signed.signed_through,
    };
    // On Postgres: the platform chain's record and the row in one change unit.
    #[cfg(feature = "postgres")]
    if let Some(store) = unit {
        let made = retire_in_unit(store, &platform, in_force.as_ref(), tenant, allow(), now);
        let settled = match &made {
            Ok(()) => Settled::Retired,
            Err(f) => settle_unit(store, f, tenant, &id_text),
        };
        if settled == Settled::Retired {
            drop_retired(s, tenancy, tenant, None);
            crate::cluster_status::forget_kept(s, tenant.as_str());
            in_force_settled(in_force);
            return Ok(retire(id_text));
        }
        if settled == Settled::Unknown {
            // The tenant is dropped as retired (fail closed), under the in-force lock.
            drop_retired(s, tenancy, tenant, Some(&id_text));
        }
        in_force_settled(in_force);
        follow_up(&tenant_chain);
        let Err(attenuo_audit::ChangeFailed { error, .. }) = made else {
            return Err(names_unavailable());
        };
        if error.may_be_in_log() {
            follow_up(&platform);
        }
        if matches!(&error, AuditError::Tenancy { code, .. } if *code == NAME_RETIRED) {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "tenant_name_retired",
                "the name is retired already; nothing changed",
            ));
        }
        return Err(match settled {
            Settled::Unknown => not_confirmed(refused(error)),
            _ => refused(error),
        });
    }
    // The record, then the rows.
    if let Err(e) = append(&platform, allow()) {
        let settled = settle_record(s, &e, &id_text);
        if settled != Settled::Retired {
            let mut wrote = follow_up(&tenant_chain);
            if e.may_be_in_log() {
                wrote |= follow_up(&platform);
            }
            // On SQLite a commit that failed at its sync may come back when the file is next
            // recovered, until another commit is made after it: with no `deny` written, the
            // record looked for and not found may still be there after a restart.
            if settled == Settled::Served && (wrote || !e.may_be_in_log()) {
                return Err(refused(e));
            }
            // Fail closed.
            drop_retired(s, tenancy, tenant, Some(&id_text));
            return Err(not_confirmed(refused(e)));
        }
    }
    // Both records are written: the name is retired. This is SQLite, which keeps no digests
    // in force: on Postgres every retire is a leader's change unit, above.
    drop_retired(s, tenancy, tenant, None);
    if let Err(e) = s.unscoped_audit().tenant_name_retire(tenant, &id_text, now) {
        // Both records are written: the name is retired. A name with a directory gets its row
        // at the next start or tenants reload, whose guard reads the records back. The guard
        // does not look at a name with no directory: the next retire of it puts the row right
        // ([`retired_by_its_records`]), or the guard, once a directory of that name is back.
        tracing::error!(
            tenant = %tenant,
            error = %e,
            "retire: the records are written but the row was not changed; the next start or \
             tenants reload that finds the tenant's directory retires it, or the next retire"
        );
        return Err(names_unavailable());
    }
    // After the row: the kept keys of a name go only once its row says retired.
    crate::cluster_status::forget_kept(s, tenant.as_str());
    Ok(retire(id_text))
}

/// Where a retire's records and row are written one by one, a row that says served may be
/// behind them: the row could not be written, or the retire ended as not known and was made. So
/// the name's last act in the chains is asked, with the guard's own reads, before anything is
/// written. A name it retired gets its row, as the guard gives it to a directory, and no second
/// pair of records.
///
/// # Errors
///
/// `409 tenant_name_retired` for such a name; `500 tenant_names_unavailable` when the last act
/// cannot be read (nothing is written) or the row not be written.
fn retired_by_its_records(
    s: &AppState,
    tenant: &TenantId,
    now: OffsetDateTime,
) -> Result<(), ApiError> {
    let audit = &**s.unscoped_audit();
    attenuo_audit::platform_work(|| {
        let last = asked(audit, || last_act_in(audit, records_of(s), tenant)).map_err(|e| {
            tracing::error!(
                tenant = %tenant,
                error = %e,
                "retire: the records of the name cannot be read"
            );
            names_unavailable()
        })?;
        let LastAct::Retired(record) = last else {
            return Ok(());
        };
        put_retired(audit, tenant, &record, now).map_err(|why| {
            tracing::error!(why = %why, "retire: the row of a retired name cannot be written");
            names_unavailable()
        })?;
        Err(ApiError::new(
            StatusCode::CONFLICT,
            "tenant_name_retired",
            "the name is retired already: the records of an earlier retire say so, and its row \
             now does too; this request retired nothing",
        ))
    })
}

/// What a retire whose write answered with an error came to, read back before anything is
/// answered or dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Settled {
    /// The name is retired by this retire's record.
    Retired,
    /// The name is served as before.
    Served,
    /// It could not be told: the tenant is dropped and the name goes in [`open_retires`].
    Unknown,
}

/// The change unit of a retire on a Postgres leader: the digests in force without the tenant,
/// the row with the export cursors, and the platform chain's record `allow`, together.
#[cfg(feature = "postgres")]
fn retire_in_unit(
    store: &attenuo_audit::ClusterStore,
    platform: &attenuo_audit::TenantScoped<dyn AuditStore>,
    in_force: Option<&crate::cluster_status::InForceUnit<'_>>,
    tenant: &TenantId,
    allow: attenuo_core::DecisionRecord,
    now: OffsetDateTime,
) -> Result<(), attenuo_audit::ChangeFailed> {
    let not_begun = |error| attenuo_audit::ChangeFailed {
        error,
        applied: false,
        not_replicated: false,
    };
    let id = allow.id.to_string();
    let change = store
        .begin_change_in(platform.tenant())
        .map_err(not_begun)?;
    if let Some(u) = in_force {
        if let Err(e) = change.record_in_force(u.epoch, &u.digests, &u.signer) {
            return Err(change.abandon(e));
        }
    }
    if let Err(e) = change.retire_name(tenant, &id, now) {
        return Err(change.abandon(e));
    }
    let opts = attenuo_audit::ChainOptions {
        slack: false,
        synced: false,
    };
    if let Err(e) = change.chain(vec![allow], opts) {
        return Err(change.abandon(e));
    }
    change.commit()
}

/// What [`retire_in_unit`] came to when it answered `failed`. A record found in the log says
/// it committed, with the row. With no record found the commit may still land: the row is read
/// under its lock, which waits for that transaction to end
/// ([`attenuo_audit::ClusterStore::name_settled`]). A commit that may be lost at a failover
/// ([`attenuo_audit::ChangeFailed::not_replicated`]) stays unknown: a read on the primary says
/// nothing of the standby. So does a unit that says it was applied and answers another error.
#[cfg(feature = "postgres")]
pub(super) fn settle_unit(
    store: &attenuo_audit::ClusterStore,
    failed: &attenuo_audit::ChangeFailed,
    tenant: &TenantId,
    record: &str,
) -> Settled {
    if failed.not_replicated {
        return Settled::Unknown;
    }
    match failed.error {
        AuditError::OutcomeUnknown { found: true } => Settled::Retired,
        AuditError::OutcomeUnknown { found: false } => {
            match attenuo_audit::key_step(|| store.name_settled(tenant)) {
                Ok(Some((NameState::Served, _))) => Settled::Served,
                Ok(Some((NameState::Retired, Some(by)))) if by == record => Settled::Retired,
                Ok(row) => {
                    tracing::error!(
                        tenant = %tenant,
                        row = ?row,
                        "retire: the name's row is not one this retire left or found"
                    );
                    Settled::Unknown
                }
                Err(e) => {
                    tracing::error!(
                        tenant = %tenant,
                        error = %e,
                        "retire: its commit gave no answer and the name's row cannot be read"
                    );
                    Settled::Unknown
                }
            }
        }
        _ if failed.applied => {
            tracing::error!(
                tenant = %tenant,
                error = %failed.error,
                "retire: its change was committed and the step after it failed"
            );
            Settled::Unknown
        }
        _ => Settled::Served,
    }
}

/// What a retire whose records and row are written one by one came to when the append of its
/// platform record failed with `e`. The row is not written yet, so it says nothing: the
/// platform's record is looked up by its id, as the guard looks for a record's twin. This is
/// SQLite's way ([`retire_under_lock`] writes a retire on Postgres as one change unit or not at
/// all). Were it ever asked on Postgres, the answer is unknown, as a guard: a record not found
/// may still land there, and one found may be lost at a failover.
fn settle_record(s: &AppState, e: &AuditError, id: &str) -> Settled {
    let AuditError::OutcomeUnknown { found } = e else {
        return Settled::Served;
    };
    if writes_of(s) != Writes::Sqlite {
        return Settled::Unknown;
    }
    if *found {
        return Settled::Retired;
    }
    let audit = &**s.unscoped_audit();
    let twin = asked(audit, || {
        twin_in(audit, records_of(s), id, TOOL_TENANT_RETIRED)
    });
    match twin {
        Ok(true) => Settled::Retired,
        Ok(false) => Settled::Served,
        Err(e) => {
            tracing::error!(
                error = %e,
                record = id,
                "retire: its commit gave no answer and its record cannot be looked up"
            );
            Settled::Unknown
        }
    }
}

/// `refused`, with the text of a retire that could not be settled ([`Settled::Unknown`]).
fn not_confirmed(mut refused: ApiError) -> ApiError {
    refused.detail = "the store did not confirm the retire, so the name may be retired; the \
         tenant is not served until that is known. Run a tenants reload (POST \
         /admin/tenants/reload) before any other reload: it reads the name again"
        .to_owned();
    refused
}

/// After a retire: `tenant` keeps nothing it had, as a tenants reload that refuses its
/// directory leaves it (no spec, no grant; its `last_error` says the name is retired), so the
/// registry and the digests in force no longer name it before the next reload. With `open`, the
/// record id of a retire that ended as not known, the name is remembered in [`open_retires`] and
/// its `last_error` says that instead, also for a tenant with no directory, which has no other
/// place that shows it.
pub(super) fn drop_retired(
    s: &AppState,
    tenancy: &crate::tenancy::Tenancy,
    tenant: &TenantId,
    open: Option<&str>,
) {
    let name = tenant.as_str();
    // As every refusal of a tenant does: its policies are built again if the name is served
    // again, whatever this process built of them before.
    tenancy.policy_checks.forget(name);
    let mut next = (*s.tenants().others()).clone();
    let why = if let Some(record) = open {
        open_retires(tenancy).insert(tenant.clone(), record.to_owned());
        let had_directory = next.entries.contains_key(name);
        next.entries
            .entry(name.to_owned())
            .or_default()
            .retire_unknown = Some(crate::tenancy::RetireUnknown { had_directory });
        format!(
            "{RETIRE_UNKNOWN}: the store did not confirm the retire of the name, so its outcome \
             is not known and the tenant is not served; a tenants reload (POST \
             /admin/tenants/reload) reads the name again"
        )
    } else {
        open_retires(tenancy).remove(tenant);
        std::sync::Arc::make_mut(&mut next.names).insert(name.to_owned(), NameState::Retired);
        format!("{NAME_RETIRED}: the name was retired and is not served")
    };
    let Some(e) = next.entries.get_mut(name) else {
        return;
    };
    e.spec = None;
    e.loaded_at = None;
    e.last_error = Some(format!("tenant `{tenant}`: {why}"));
    let changed = s.leadership.change_memory(|c| {
        s.tenants().replace_others(c, next);
        s.admin_access.forget_tenant(tenant.as_str());
    });
    if let Err(e) = changed {
        // A node that no longer leads: the next leader's takeover refuses the directory.
        tracing::warn!(tenant = %tenant, error = ?e, "retire: the registry was not changed");
        return;
    }
    // No keys went in force and no entry of the keyring changed, so the last keys noted for
    // the other tenants stand as they are (`cluster_status::prune_kept` needs the keyring
    // lock, which is not held here); the name's own digest goes with `forget_kept`.
    crate::tenancy::forget_unserved(s);
}

//! The name guard (ADR-0039 section 12): a tenant name that was served is remembered
//! (`tenant_names`, [`attenuo_audit::names`]), and a name a platform operator retired
//! (`POST /admin/tenants/{tenant}/retire`, [`retire`]) is not served again by mistake.
//!
//! **The rule**, at a start and at each tenants reload (a takeover's included), for each
//! tenant directory found, loaded or refused:
//!
//! - a name with no row gets a `served` row (written by the leader on Postgres, by any start
//!   on SQLite; a Postgres node that does not lead only reads);
//! - a name whose row is `retired` is refused (`tenant_name_retired`, in the tenant's
//!   `last_error`; the others load), unless `[tenancy] reuse_names` lists it with the current
//!   confirmation, below;
//! - a `served` row whose directory is missing changes nothing: a missing directory (a mount
//!   that failed, a typo) means "not served", never "retired", and the directory coming back
//!   serves the same tenant with all its rows.
//!
//! **The last act of a name.** Every retire and every reuse writes its record first to the
//! tenant's own chain, then to the platform's records (the platform chain once the store is
//! enabled for tenancy), with the same record id, and only then changes the row. A name's last
//! act is the newest `allow` record of its own chain that retired it or served it again and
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
    AuditError, AuditStore, EntryFilter, NameCounts, NameState, Order, TOOL_TENANT_NAME_REUSED,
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
use crate::state::AppState;
use crate::tenancy::spec::TenantSpec;

/// The code of a directory refused because its name is retired.
pub(crate) const NAME_RETIRED: &str = "tenant_name_retired";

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

/// Tests: a store that is too busy for the first try of each read of the guard.
#[cfg(test)]
pub(crate) mod hooks {
    use std::collections::BTreeMap;
    use std::sync::{Mutex, MutexGuard, PoisonError};

    use attenuo_audit::AuditStore;

    /// How many tries were refused, by the store's address: tests run side by side.
    static BUSY: Mutex<BTreeMap<usize, usize>> = Mutex::new(BTreeMap::new());

    fn stores() -> MutexGuard<'static, BTreeMap<usize, usize>> {
        BUSY.lock().unwrap_or_else(PoisonError::into_inner)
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
    fn read<R>(&self, mut f: impl FnMut() -> Result<R, AuditError>) -> Result<R, AuditError> {
        #[cfg(test)]
        let mut busy = hooks::is_busy(self.audit);
        attenuo_audit::key_step(|| {
            #[cfg(test)]
            if std::mem::take(&mut busy) {
                hooks::refused(self.audit);
                return Err(AuditError::Overloaded("a busy store put in by a test"));
            }
            f()
        })
    }

    /// [`run`](Self::run), on the thread as it is.
    fn check(&self, dirs: &[Dir<'_>]) -> Result<Verdict, String> {
        let rows: BTreeMap<String, attenuo_audit::TenantName> = self
            .read(|| self.audit.tenant_names())
            .map_err(|e| format!("the tenant names cannot be read: {e}"))?
            .into_iter()
            .map(|r| (r.tenant.as_str().to_owned(), r))
            .collect();
        self.warn_stale_entries(&rows);
        let mut verdict = Verdict {
            retired: retired_of(rows.values()),
            ..Verdict::default()
        };
        let mut new = Vec::new();
        for dir in dirs {
            let Ok(id) = TenantId::parse(dir.name) else {
                continue;
            };
            let Some(row) = rows.get(dir.name) else {
                new.push(id);
                continue;
            };
            // A Postgres node that does not lead cannot read the chains, and needs no last
            // act: there a retire commits its record and its row together, and the server
            // never writes a reuse, so a row never disagrees with what the server wrote. The
            // row alone decides; the leader's reload reads the records again.
            let last = if self.writes == Writes::None {
                LastAct::None
            } else {
                self.read(|| self.last_act(&id)).map_err(|e| {
                    format!("the records of tenant `{}` cannot be read: {e}", dir.name)
                })?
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
        for (name, reason) in &verdict.refused {
            tracing::warn!(tenant = %name, reason = %reason, "tenant directory refused: its name is retired");
        }
        Ok(verdict)
    }

    /// Log each entry of `reuse_names` whose name is not retired: the list must not stay a
    /// standing bypass.
    fn warn_stale_entries(&self, rows: &BTreeMap<String, attenuo_audit::TenantName>) {
        for entry in self.reuse {
            let retired = rows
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

    /// The last act of `tenant`'s name ([module docs](self)).
    fn last_act(&self, tenant: &TenantId) -> Result<LastAct, AuditError> {
        let mut best: Option<(u64, LastAct)> = None;
        for tool in [TOOL_TENANT_RETIRED, TOOL_TENANT_NAME_REUSED] {
            let filter = EntryFilter {
                kinds: vec![RecordKind::Admin],
                decision: Some(Decision::Allow),
                tool: Some(tool.to_owned()),
                ..EntryFilter::default()
            };
            let hi = u64::try_from(i64::MAX).unwrap_or(u64::MAX);
            let found = self.audit.chain_entries_matching(
                tenant,
                1,
                hi,
                &filter,
                Order::Descending,
                LAST_ACTS,
            )?;
            for e in found {
                let id = e.record.id.to_string();
                if self.twin(&id, tool)? {
                    if best.as_ref().is_none_or(|(seq, _)| e.seq > *seq) {
                        let act = if tool == TOOL_TENANT_RETIRED {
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

    /// Whether the platform's records hold the `allow` of `tool` with the record id `id`.
    fn twin(&self, id: &str, tool: &str) -> Result<bool, AuditError> {
        let entry = match self.records {
            PlatformRecords::Platform => self
                .audit
                .chain_entry_by_record_id(&TenantId::platform(), id)?,
            PlatformRecords::Default => self.audit.entry_by_record_id(id)?,
            PlatformRecords::NotReady => None,
        };
        Ok(entry.is_some_and(|e| {
            e.record.tool == tool
                && e.record.kind == RecordKind::Admin
                && e.record.decision == Decision::Allow
        }))
    }

    /// Retire the served row of `tenant` whose last act retired it.
    fn repair_retired(&self, tenant: &TenantId, record: &str) -> Result<(), String> {
        match self.audit.tenant_name_retire(tenant, record, self.now) {
            Ok(()) | Err(AuditError::Tenancy { .. }) => {
                tracing::warn!(
                    tenant = %tenant,
                    "a served name whose last record retired it is retired (a stop between the \
                     records and the row)"
                );
                Ok(())
            }
            Err(e) => Err(format!("the name `{tenant}` cannot be retired: {e}")),
        }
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
        let digest = counts.digest(tenant, binding(dir, retired_by));
        let Some(entry) = entry else {
            return self
                .retired_reason(tenant, dir, retired_by, Some((&counts, &digest)))
                .map(Some);
        };
        if entry.confirm != digest {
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
                let d = c.digest(tenant, binding(dir, retired_by));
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

/// What a confirmation for `dir` binds beside the counts: the retire its row names and the
/// digest of its files (`""` when they do not load).
fn binding<'a>(dir: &Dir<'a>, retired_by: &'a str) -> attenuo_audit::ConfirmBinding<'a> {
    attenuo_audit::ConfirmBinding {
        retired_by,
        files: dir.spec.map_or("", |s| s.digest.as_str()),
    }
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
    Ok(verdict)
}

/// A tenants reload's pass over `scan`, on the blocking pool under the reload's lock: only
/// on the node that leads (a node that lost its term writes nothing). A confirmed reuse
/// writes its two records as `who`.
///
/// # Errors
///
/// `503 not_leader` (and the other refusals of [`crate::cluster::Leadership::may_change`]);
/// `500 tenant_names_unavailable` when the guard could not read or write the store: the
/// reload changes nothing.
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
    let verdict = Guard {
        audit: &**s.unscoped_audit(),
        records: records_of(s),
        writes: writes_of(s),
        reuse: &reuse,
        now,
        keys_of,
        // A takeover may still be refused for its digests: its reload writes no record, and
        // the reuse waits for the next tenants reload.
        reuse_records: (!crate::cluster_status::holding(s)).then_some(reuse_records),
    }
    .run(&dirs)
    .map_err(|why| {
        tracing::error!(why = %why, "tenants reload: the tenant names cannot be checked");
        names_unavailable()
    })?;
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
        // The key is in Vault, and the config says where: what Vault answered may change.
        retry: matches!(e, crate::tenancy::keys::KeyLoadError::Signer(_))
            && source.vault_section(&spec.id).is_ok(),
    })
}

/// `500 tenant_names_unavailable`.
fn names_unavailable() -> ApiError {
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "server_error",
        "the tenant names could not be read or written (the cause is in the server log); a \
         name row the guard wrote before the failure stays, and a retire whose records were \
         written is retired at the next start or tenants reload",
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
}

/// `POST /admin/tenants/{tenant}/retire` with `{"reason": "..."}` (role `admin`, a platform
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
/// the rows (a stop in between is put right at the next start or tenants reload, which reads
/// the record back). The tenant leaves the registry at once, as a reload that refuses its
/// directory leaves it. The tenant's rows and chain stay.
///
/// Answers `{tenant, state: "retired", audit_id}`.
///
/// # Errors
///
/// `404 tenant_unknown` for a segment that is not a tenant name, `default`, `platform`, or a
/// name never served on this store; `409 tenant_not_disabled` for a tenant whose directory
/// the last tenants reload found enabled or could not load; `409 tenant_name_retired` for a
/// name retired already; `400 invalid_request` for a body that is not `{"reason"}` with a
/// reason of 1 to 500 characters with no control or invisible formatting character; `503
/// not_leader`; `admin_action_not_audited` when a record cannot be written (nothing is
/// retired, unless the store could not tell whether the record landed: then the name may be
/// retired, and a `GET` of the tenants or the next reload shows it), or when the tenant's import
/// does not agree or cannot be read (`503` then: [`crate::tenancy::imports::finish_before_record`]);
/// `500 tenant_names_unavailable` when the row cannot be read, or cannot be written
/// after the records (on SQLite the next start or tenants reload retires it then).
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
    let reloading = Arc::clone(&tenancy.reload).lock_owned().await;
    let now = state.now();
    let t = tenant.clone();
    let audit_id = state
        .blocking(move |s| {
            let _reloading = reloading;
            s.leadership.may_change()?;
            retire_under_lock(s, &tenancy, &who, &t, &reason, now)
        })
        .await?;
    tracing::warn!(tenant = %tenant, "a tenant's name was retired");
    Ok(Json(json!({
        "tenant": tenant.as_str(),
        "state": NameState::Retired.as_str(),
        "audit_id": audit_id,
    })))
}

/// [`retire`]'s checks and writes, under the tenants reload's lock.
fn retire_under_lock(
    s: &AppState,
    tenancy: &crate::tenancy::Tenancy,
    who: &AdminIdentity,
    tenant: &TenantId,
    reason: &str,
    now: OffsetDateTime,
) -> Result<String, ApiError> {
    let rows = s.unscoped_audit().tenant_names().map_err(|e| {
        tracing::error!(error = %e, "retire: the tenant names cannot be read");
        names_unavailable()
    })?;
    // A retired name first: once retired, the registry holds the tenant with no spec.
    match rows.iter().find(|r| &r.tenant == tenant) {
        None => return Err(crate::tenancy::routes::tenant_unknown()),
        Some(r) if r.state == NameState::Retired => {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "tenant_name_retired",
                "the name is retired already; nothing changed",
            ));
        }
        Some(_) => {}
    }
    // The tenant as the last tenants reload left it: a directory must be a disabled
    // tenant's, loaded with no error, or not be there at all.
    if let Some(e) = s.tenants().others().entries.get(tenant.as_str()) {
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
    let platform = crate::routes::platform_audit(s)?;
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
        attenuo_audit::AuditSink::append(audit, r).map(drop)
    };
    let refused =
        |e: AuditError| crate::routes::not_audited(TOOL_TENANT_RETIRED, &ApiError::from(e));
    // A follow-up `deny` in a chain that may hold an `allow` of a retire that did not
    // happen, best effort.
    let follow_up = |audit: &attenuo_audit::TenantScoped<dyn AuditStore>| {
        if let Err(also) = append(audit, record(Decision::Deny, NOT_RETIRED)) {
            tracing::error!(
                tenant = %tenant,
                chain = %audit.tenant(),
                error = %also,
                "the follow-up deny of a retire not made was not audited"
            );
        }
    };
    // A leader on Postgres writes the digests in force without the tenant with the retire:
    // every takeover after it refuses the directory and drops the tenant, so digests in force
    // that still named it would refuse the takeover (`cluster_digest_mismatch`).
    #[cfg(feature = "postgres")]
    let in_force = crate::cluster_status::in_force_unit(s, |d| d.drop_tenant(tenant.as_str()))
        .map_err(|why| crate::routes::not_audited(TOOL_TENANT_RETIRED, &ApiError::internal(why)))?;
    // The tenant's own chain first: its history ends with the retire.
    let tenant_chain = s.stores_of(tenant.clone()).audit;
    if let Err(e) = append(
        &tenant_chain,
        record(Decision::Allow, crate::routes::REASON_ADMIN_ACTION),
    ) {
        if e.may_be_in_log() {
            follow_up(&tenant_chain);
        }
        return Err(refused(e));
    }
    let id_text = id.to_string();
    // On Postgres: the platform chain's record and the row in one change unit.
    #[cfg(feature = "postgres")]
    if let (Some(store), true) = (
        s.leadership.cluster_store(),
        platform.tenant().is_platform(),
    ) {
        let unit = || -> Result<(), AuditError> {
            let change = store.begin_change_in(platform.tenant())?;
            if let Some(u) = &in_force {
                if let Err(e) = change.record_in_force(u.epoch, &u.digests, &u.signer) {
                    return Err(change.abandon(e).error);
                }
            }
            if let Err(e) = change.retire_name(tenant, &id_text, now) {
                return Err(change.abandon(e).error);
            }
            let opts = attenuo_audit::ChainOptions {
                slack: false,
                synced: false,
            };
            let allow = record(Decision::Allow, crate::routes::REASON_ADMIN_ACTION);
            if let Err(e) = change.chain(vec![allow], opts) {
                return Err(change.abandon(e).error);
            }
            change.commit().map_err(|f| f.error)
        };
        if let Err(e) = unit() {
            follow_up(&tenant_chain);
            if e.may_be_in_log() {
                follow_up(&platform);
                // The unit may have committed: the tenant is dropped as retired (fail closed),
                // and the digests in force are recorded again from memory as `in_force` drops.
                drop_retired(s, tenant);
            } else if let Some(u) = in_force {
                u.write.done();
            }
            if matches!(&e, AuditError::Tenancy { code, .. } if *code == NAME_RETIRED) {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "tenant_name_retired",
                    "the name is retired already; nothing changed",
                ));
            }
            return Err(refused(e));
        }
        drop_retired(s, tenant);
        crate::cluster_status::forget_kept(s, tenant.as_str());
        if let Some(u) = in_force {
            u.write.done();
        }
        return Ok(id_text);
    }
    // The record, then the rows.
    if let Err(e) = append(
        &platform,
        record(Decision::Allow, crate::routes::REASON_ADMIN_ACTION),
    ) {
        follow_up(&tenant_chain);
        if e.may_be_in_log() {
            follow_up(&platform);
            drop_retired(s, tenant);
        }
        return Err(refused(e));
    }
    // Both records are written: the name is retired. Elsewhere than in a leader's change
    // unit (SQLite; Postgres before the store is enabled for tenancy) the digests in force,
    // when there are any, are recorded from memory as `in_force` drops.
    drop_retired(s, tenant);
    crate::cluster_status::forget_kept(s, tenant.as_str());
    if let Err(e) = s.unscoped_audit().tenant_name_retire(tenant, &id_text, now) {
        // Both records are written: the name is retired, and the next start or tenants
        // reload reads them back and retires the row.
        tracing::error!(
            tenant = %tenant,
            error = %e,
            "retire: the records are written but the row was not changed; the next start or \
             tenants reload retires it"
        );
        return Err(names_unavailable());
    }
    Ok(id_text)
}

/// After a retire: `tenant` keeps nothing it had, as a tenants reload that refuses its
/// directory leaves it (no spec, no grant; its `last_error` says the name is retired), so the
/// registry and the digests in force no longer name it before the next reload.
fn drop_retired(s: &AppState, tenant: &TenantId) {
    let mut next = (*s.tenants().others()).clone();
    let Some(e) = next.entries.get_mut(tenant.as_str()) else {
        return;
    };
    e.spec = None;
    e.loaded_at = None;
    e.last_error = Some(format!(
        "tenant `{tenant}`: {NAME_RETIRED}: the name was retired and is not served"
    ));
    let changed = s.leadership.change_memory(|c| {
        s.tenants().replace_others(c, next);
        s.admin_access.forget_tenant(tenant.as_str());
    });
    if let Err(e) = changed {
        // A node that no longer leads: the next leader's takeover refuses the directory.
        tracing::warn!(tenant = %tenant, error = ?e, "retire: the registry was not changed");
        return;
    }
    crate::cluster_status::prune_kept(s);
    crate::tenancy::forget_unserved(s);
}

/// The reason of a retire's follow-up `deny`.
const NOT_RETIRED: &str = "admin_action_not_audited";

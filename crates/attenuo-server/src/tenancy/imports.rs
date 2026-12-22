//! A tenant brought in by `attenuo tenant import` (the tenancy design, section 4.2), at a
//! start and wherever a tenant's chain is given its keys.
//!
//! **The source's keys.** The keys that signed the source's retained checkpoints and anchors
//! are kept only in the store's import marker (`tenant_import:<tenant>`), which the schema's
//! owner writes once. Every time the server gives a tenant's chain its keys (a start, a tenants
//! reload, a takeover's re-read, a tenant's keys reload), it gives them again from the marker,
//! marked as a source's ([`attenuo_audit::CheckpointTrust::with_source_keys`]): they vouch for
//! the imported section only, never for the tenant's own rows, and are never a signer, a token
//! verifier or a key of the tenant's JWKS. A marker that does not read leaves the chain with no
//! keys (fail closed).
//!
//! **The tenant's own keys.** A tenant whose keys hold a key of its own import is refused
//! (`tenant_key_imported`): a copy of the source's key must sign nothing the tenant serves. A
//! tenant whose keys hold a key of another tenant's import is refused as for any key another
//! chain holds (`tenant_key_shared`).
//!
//! **The records and the hold.** A tenant is served only once the two `tenant.import` records
//! its marker names are written ([`attenuo_audit::tenant_import::complete_import`]). Every
//! path that gives a tenant keys asks [`Imports::check`] first, with what that path may do
//! with an import whose records are missing ([`Unwritten`]):
//!
//! - a SQLite start, a tenants reload and a tenant's keys reload, each on the node that leads,
//!   write them;
//! - a Postgres start writes nothing, since the node does not lead yet: it holds the tenant;
//! - a takeover's reloads write nothing either, since a takeover may still be refused for its
//!   digests: the keys stay in memory, no request is served, and the promotion's last step
//!   ([`finish_takeover`]) writes the records before the node serves.
//!
//! A tenant whose records cannot be written or do not agree with its marker is held with no
//! keys (`tenant_import_pending`, `tenant_import_mismatch`, `tenant_import_unrecorded`): no
//! route and no worker. The hold keeps the digest of the keys read, so nodes with the same key
//! files report the same digests whether they hold the tenant or serve it
//! (`crate::cluster_status::tenant_keys_digest`). The next tenants reload, takeover or start
//! checks it again (its own keys reload cannot be reached: a tenant with no keys has no
//! routes). A tenants reload checks the tenants it finds with keys too, and holds one whose
//! import no longer agrees or cannot be read; so does the step that puts keys on a chain
//! ([`hold_refused`]), for an import that changed after the check. The store itself refuses every other first record of an
//! imported chain, so a held tenant's import can always still be finished.
//!
//! **Imports no tenant with keys stands for.** A start, a takeover and a tenants reload also
//! look at every other imported chain and import marker of the store (a tenant that is
//! disabled, has no directory, or whose keys do not load) and log the ones that do not agree
//! ([`Imports::note_others`]).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use attenuo_audit::tenant_import::{
    complete_import, import_progress, imports_named, progress_in, ImportProgress,
    TenantImportMarker, IMPORT_MARKER_PREFIX, TENANT_IMPORT_MISMATCH, TENANT_IMPORT_PENDING,
    TENANT_IMPORT_UNRECORDED, TENANT_KEY_IMPORTED,
};
use attenuo_audit::{AuditError, AuditStore, AuditTenancy, CheckpointKeys, TenancyFacts};
use attenuo_core::TenantId;
use time::OffsetDateTime;

use crate::issuer_keys::IssuerKeys;
use crate::state::AppState;
use crate::tenancy::keys::{kids_of, KeyLoadError, KeyRead, Keyring, Unjudged};

/// The keys of a tenant's import, from its marker.
#[derive(Debug, Clone)]
pub(crate) struct SourceKeys {
    /// Their `kid`s.
    pub(crate) kids: BTreeSet<String>,
    /// The keys, marked as a source's.
    pub(crate) keys: CheckpointKeys,
}

/// The keys of the import of `tenant`, from its marker, once its chain, its marker and its
/// records agree; `None` for a tenant that was not imported. An import whose records are only
/// not written yet has its keys: its chain holds nothing of its own to sign.
///
/// # Errors
///
/// [`AuditError::Tenancy`] (`tenant_import_mismatch`, `tenant_import_unrecorded`) for an import
/// that does not agree; a store fault. The chain then gets no keys.
pub(crate) fn source_keys<A: AuditTenancy + ?Sized>(
    audit: &A,
    tenant: &TenantId,
) -> Result<Option<SourceKeys>, AuditError> {
    if tenant.is_default() {
        return Ok(None);
    }
    let progress = import_progress(audit, tenant)?;
    let Some(marker) = progress.marker() else {
        return Ok(None);
    };
    Ok(Some(SourceKeys {
        kids: marker.source_kids.iter().cloned().collect(),
        keys: marker.source_keys()?,
    }))
}

/// What a path does with an import whose records are not written.
#[derive(Clone, Copy)]
pub(crate) enum Unwritten<'a> {
    /// Write them now, at the time given: the node leads and is not taking over. The lock is
    /// [`crate::tenancy::Tenancy::import_writes`]: one completion at a time.
    Write(OffsetDateTime, &'a std::sync::Mutex<()>),
    /// Leave them to the promotion's last step ([`finish_takeover`]); the keys may be put in
    /// memory.
    Later,
    /// Hold the tenant: a node that does not lead.
    Hold,
}

/// The imports of a store, read once for one pass over the tenants.
pub(crate) struct Imports {
    facts: TenancyFacts,
    /// The source's `kid`s of each import, by tenant; `Err` for a marker that does not read.
    sources: BTreeMap<String, Result<BTreeSet<String>, AuditError>>,
}

impl Imports {
    /// The imports `audit` holds: a plain read, made by any node.
    ///
    /// # Errors
    ///
    /// A store fault.
    pub(crate) fn read<A: AuditTenancy + ?Sized>(audit: &A) -> Result<Self, AuditError> {
        let facts = audit.tenancy_facts()?;
        let sources = facts
            .import_markers
            .iter()
            .filter_map(|(key, text)| {
                let name = key.strip_prefix(IMPORT_MARKER_PREFIX)?;
                let kids =
                    TenantImportMarker::parse(text).map(|m| m.source_kids.into_iter().collect());
                Some((name.to_owned(), kids))
            })
            .collect();
        Ok(Self { facts, sources })
    }

    /// Whether the tenant `name` may get `keys`: they hold no key of an import, its own
    /// (`tenant_key_imported`) or another tenant's (`tenant_key_shared`), and, for an imported
    /// tenant, its chain, its marker and its records agree and the records are written, or
    /// `unwritten` says otherwise.
    ///
    /// # Errors
    ///
    /// Why the tenant gets no keys. An import that is pending or does not agree keeps the
    /// digest of `keys`.
    pub(crate) fn check(
        &self,
        audit: &dyn AuditStore,
        name: &str,
        keys: &IssuerKeys,
        unwritten: Unwritten<'_>,
    ) -> Result<(), KeyLoadError> {
        let kids = kids_of(keys);
        for (owner, source) in &self.sources {
            let Ok(source) = source else { continue };
            let Some(kid) = kids.iter().find(|k| source.contains(*k)) else {
                continue;
            };
            return Err(if owner == name {
                own_source_key()
            } else {
                KeyLoadError::Shared(format!(
                    "its key {kid} signed the store tenant `{owner}` was imported from"
                ))
            });
        }
        let Ok(tenant) = TenantId::parse(name) else {
            return Ok(());
        };
        match self.progress(audit, &tenant, unwritten) {
            Ok(ImportProgress::NotImported | ImportProgress::Done(_)) => Ok(()),
            Ok(ImportProgress::Pending { .. }) => match unwritten {
                Unwritten::Later => Ok(()),
                _ => Err(KeyLoadError::Import(
                    TENANT_IMPORT_PENDING,
                    Unjudged::of(
                        "its import records are not written yet: the node that leads writes them"
                            .into(),
                        Some(keys),
                    ),
                )),
            },
            Err(e) => Err(held_for(e, keys)),
        }
    }

    /// Where the import into `tenant` stands, its records written first when `unwritten` says
    /// so.
    fn progress(
        &self,
        audit: &dyn AuditStore,
        tenant: &TenantId,
        unwritten: Unwritten<'_>,
    ) -> Result<ImportProgress, AuditError> {
        let progress = progress_in(audit, &self.facts, tenant)?;
        let (ImportProgress::Pending { .. }, Unwritten::Write(now, writes)) =
            (&progress, unwritten)
        else {
            return Ok(progress);
        };
        // One completion at a time: of two runs for one tenant, the store would refuse the
        // second its records, and the tenant would be held for no reason. The state is read
        // again under the lock.
        let _writing = writes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let done = complete_import(audit, tenant, now, &mut |_| Ok(()))?;
        if let ImportProgress::Done(marker) = &done {
            tracing::info!(
                tenant = %tenant,
                tenant_record = %marker.tenant_record_id,
                platform_record = %marker.platform_record_id,
                "the tenant's import is recorded in its chain and the platform chain"
            );
        }
        Ok(done)
    }

    /// [`check`](Self::check) for each tenant of `read` whose keys were read: a tenant refused
    /// gets the refusal in place of its keys.
    pub(crate) fn check_reads(
        &self,
        audit: &dyn AuditStore,
        read: BTreeMap<String, KeyRead>,
        unwritten: Unwritten<'_>,
    ) -> BTreeMap<String, KeyRead> {
        read.into_iter()
            .map(|(name, (url, keys))| {
                let keys = keys.and_then(|k| {
                    self.check(audit, &name, &k, unwritten)
                        .inspect_err(|why| log_held(&name, why))
                        .map(|()| k)
                });
                (name, (url, keys))
            })
            .collect()
    }

    /// The tenants of `keyring` with keys that [`check`](Self::check) refuses, with the keys
    /// refused and why.
    pub(crate) fn check_keyring(
        &self,
        audit: &dyn AuditStore,
        keyring: &Keyring,
        unwritten: Unwritten<'_>,
    ) -> BTreeMap<String, Refused> {
        keyring
            .iter()
            .filter_map(|(name, entry)| {
                let keys = entry.keys().ok()?;
                let why = self.check(audit, name, &keys, unwritten).err()?;
                log_held(name, &why);
                Some((name.clone(), Refused { keys, why }))
            })
            .collect()
    }

    /// The imported chains and import markers no tenant of `keyring` with keys stands for,
    /// whose chain, marker and records do not agree, by name with the code. No such tenant is
    /// served (it has no keys), and [`check`](Self::check) refuses it keys for as long as they
    /// do not agree. One whose records are only not written yet is left out: they are written
    /// when the tenant gets keys.
    pub(crate) fn others_that_disagree(
        &self,
        audit: &dyn AuditStore,
        keyring: &Keyring,
    ) -> BTreeMap<String, String> {
        imports_named(&self.facts)
            .into_iter()
            .filter(|name| !keyring.get(*name).is_some_and(|k| k.keys().is_ok()))
            .filter_map(|name| {
                let found = match TenantId::parse(name) {
                    Ok(t) => progress_in(audit, &self.facts, &t).err()?,
                    Err(_) => AuditError::Tenancy {
                        code: TENANT_IMPORT_MISMATCH,
                        detail: "an import is stored for a name that is no tenant's".into(),
                    },
                };
                Some((name.to_owned(), found.to_string()))
            })
            .collect()
    }

    /// Log each import of [`others_that_disagree`](Self::others_that_disagree) that `known`,
    /// what the last pass found, does not hold, and keep what was found there.
    pub(crate) fn note_others(
        &self,
        audit: &dyn AuditStore,
        keyring: &Keyring,
        known: &std::sync::Mutex<BTreeMap<String, String>>,
    ) {
        let found = self.others_that_disagree(audit, keyring);
        let mut known = known
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (name, why) in &found {
            if known.get(name) != Some(why) {
                tracing::error!(
                    tenant = ?name,
                    reason = %why,
                    "an import in the store does not agree with its marker: the tenant is not \
                     served"
                );
            }
        }
        *known = found;
    }
}

fn log_held(name: &str, why: &KeyLoadError) {
    tracing::error!(
        tenant = %name,
        code = why.code(),
        reason = %why,
        "a tenant is given no keys for its import"
    );
}

/// The hold of a tenant with `keys` whose import does not agree (`e` says so), or could not be
/// read or finished (any other error): its code, and the digest of `keys` kept.
pub(crate) fn held_for(e: AuditError, keys: &IssuerKeys) -> KeyLoadError {
    let (code, why) = match e {
        AuditError::Tenancy { code, detail } => (code, detail),
        e => (
            TENANT_IMPORT_PENDING,
            format!("its import records could not be checked or written: {e}"),
        ),
    };
    KeyLoadError::Import(code, Unjudged::of(why, Some(keys)))
}

/// The refusal of keys that hold a key of the tenant's own import.
pub(crate) fn own_source_key() -> KeyLoadError {
    KeyLoadError::Import(
        TENANT_KEY_IMPORTED,
        "its keys hold a key that signed the store it was imported from: give it a new signing \
         key of its own, and keep the source's keys out of its key files"
            .into(),
    )
}

/// Keys in force that a tenant may not have, and why.
pub(crate) struct Refused {
    /// The keys checked.
    pub(crate) keys: Arc<IssuerKeys>,
    /// Why the tenant may not have them.
    pub(crate) why: KeyLoadError,
}

/// Hold in `next` each tenant of `refused` that still has the keys refused there: no keys, and
/// why. A tenant given other keys since they were checked was checked by the reload that gave
/// them. The tenants held.
pub(crate) fn hold_in(next: &mut Keyring, refused: BTreeMap<String, Refused>) -> Vec<String> {
    let mut held = Vec::new();
    for (name, Refused { keys, why }) in refused {
        let Some(entry) = next.get(&name) else {
            continue;
        };
        if !entry.keys().is_ok_and(|k| Arc::ptr_eq(&k, &keys)) {
            continue;
        }
        let entry = entry.replaced(entry.issuer_url().to_owned(), Err(why));
        next.insert(name.clone(), Arc::new(entry));
        held.push(name);
    }
    held
}

/// Hold each tenant of `refused`, whose chain refused its keys as they were put on it
/// ([`crate::state::install_chain_keys`]): its import stopped agreeing after it was checked,
/// or could not be read. With its keys left in the keyring it would be served with a chain
/// nothing signs. Takes keys away only, so whatever the term. The caller holds the keyring
/// lock, and brings the workers in line after ([`crate::tenancy::forget_unserved`]).
pub(crate) fn hold_refused(s: &AppState, refused: BTreeMap<String, Refused>) {
    if refused.is_empty() {
        return;
    }
    let mut next = (*s.tenants().keyring()).clone();
    hold_in(&mut next, refused);
    s.leadership
        .hold_memory(|c| s.tenants().replace_keyring(c, Arc::new(next)));
}

/// What the path that runs on this task does with import records that are not written: the
/// reloads of a takeover leave them to its last step, every other reload writes them.
pub(crate) fn unwritten_of<'a>(
    state: &AppState,
    tenancy: &'a crate::tenancy::Tenancy,
    now: OffsetDateTime,
) -> Unwritten<'a> {
    if crate::cluster_status::holding(state) {
        Unwritten::Later
    } else {
        Unwritten::Write(now, &tenancy.import_writes)
    }
}

/// The end of a takeover, once its digests passed, the platform key is on its chain and the
/// promotion is recorded, and before the node serves: write the records of every import that
/// waits for them and check every import of the store. A tenant whose import cannot be
/// finished or does not agree is held with no keys; the takeover goes on without it.
/// Blocking.
///
/// # Errors
///
/// The store's imports cannot be read, or the takeover ended: the node does not serve.
pub(crate) fn finish_takeover(s: &AppState) -> Result<(), String> {
    let Some(tenancy) = s.tenancy() else {
        return Ok(());
    };
    let audit = &**s.unscoped_audit();
    let imports =
        Imports::read(audit).map_err(|e| format!("the tenants' imports could not be read: {e}"))?;
    // Outside the keyring lock: an append may wait on its chain.
    let checked = s.tenants().keyring();
    let write = Unwritten::Write(s.now(), &tenancy.import_writes);
    let held = imports.check_keyring(audit, &checked, write);
    if !held.is_empty() {
        let _keyring = s.tenants().lock_keyring();
        let mut next = (*s.tenants().keyring()).clone();
        let taken = hold_in(&mut next, held);
        s.leadership
            .change_memory(|c| s.tenants().replace_keyring(c, Arc::new(next)))
            .map_err(|e| format!("the held tenants could not be put in force: {}", e.detail))?;
        for name in &taken {
            crate::state::install_chain_key(s, name, None);
        }
        crate::tenancy::forget_unserved(s);
    }
    imports.note_others(audit, &s.tenants().keyring(), &tenancy.import_faults);
    Ok(())
}

/// Before the server appends a record of its own to the chain of `tenant` for a change that
/// needs no keys of it (a retire, a reused name): write the records of an import that waits
/// for them, which the store takes first. Nothing for any other tenant. A failure is logged,
/// and the append that follows is refused by the store. While a takeover holds its records
/// back it writes nothing: that takeover may still be refused.
pub(crate) fn finish_before_record(s: &AppState, tenant: &TenantId, now: OffsetDateTime) {
    let Some(tenancy) = s.tenancy() else { return };
    if crate::cluster_status::holding(s) {
        return;
    }
    let audit = &**s.unscoped_audit();
    let write = Unwritten::Write(now, &tenancy.import_writes);
    if let Err(e) = Imports::read(audit).and_then(|i| i.progress(audit, tenant, write)) {
        tracing::error!(
            tenant = %tenant,
            error = %e,
            "the tenant's import records could not be written"
        );
    }
}

/// Whether `e` is the store's refusal of a record because the chain's import is not finished
/// or does not agree with its marker.
pub(crate) fn refused_for_import(e: &AuditError) -> bool {
    matches!(
        e,
        AuditError::Tenancy { code, .. } if [
            TENANT_IMPORT_PENDING,
            TENANT_IMPORT_MISMATCH,
            TENANT_IMPORT_UNRECORDED,
        ]
        .contains(code)
    )
}

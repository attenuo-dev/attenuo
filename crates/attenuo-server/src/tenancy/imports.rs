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
//! **The pin.** The store cannot say which marker is the one the import wrote, so the
//! platform's config names each marker by its digest (`[tenancy.imports.<tenant>]`), and every
//! judging here takes those pins ([`Imports::read`], [`source_keys`]). A marker with no pin
//! holds its tenant (`tenant_import_unpinned`), and so does one that is not the marker pinned
//! (`tenant_import_mismatch`). A pin whose marker is gone refuses a start ([`check_pins`]) and
//! holds the tenant at every later judging, so deleting a marker is no way round its pin. The
//! pins are read at a start, and every node needs the same: one with no pin holds the tenant.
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
//! keys (`tenant_import_pending`, `tenant_import_mismatch`, `tenant_import_unpinned`,
//! `tenant_import_unrecorded`): no route and no worker. The hold keeps the digest of the keys read,
//! so nodes with the same key files report the same digests whether they hold the tenant or serve
//! it (`crate::cluster_status::tenant_keys_digest`). The next tenants reload, takeover or start
//! checks it again (its own keys reload cannot be reached: a tenant with no keys has no routes). A
//! tenants reload checks the tenants it finds with keys too, and holds one whose import no longer
//! agrees or cannot be read, at once, so the hold stays when that reload is refused after. The keys
//! reload of a served tenant holds it when its import does not agree under the new keys and under
//! those in force ([`Imports::check_new`]), or has no marker. So does the step that puts keys on a
//! chain ([`crate::tenancy::hold_refused`]), for an import that changed after the check. The store
//! itself refuses every other first record of an imported chain, so a held tenant's import can
//! always still be finished. It checks the marker for that first record only: for the later ones
//! the server asks before it writes one of its own in a chain it does not serve
//! ([`finish_before_record`]).
//!
//! **A record that is gone.** An import record missing below later rows counts as pruned only
//! under a prune anchor that verifies with the keys the tenant is about to get, so every check
//! is given them. Without keys such an import is not judged (`tenant_chain_unjudged`). The
//! newest anchor over the record must verify from the moment it is stored, also while its
//! prune has deleted nothing: a tenant whose keys do not verify it is held until the key that
//! signed it is back among its retired keys. A keys reload that would drop that key is refused
//! before that, and changes nothing.
//!
//! **Load.** Each store call here is made as the platform's own work and again when the store
//! was only too busy ([`attenuo_audit::key_step`]). On a Postgres store that work has a
//! connection of its own, which no request of a tenant or of the default tenant can use, but
//! for the tenants' own keys reloads: their steps take it too, one after another with all
//! others. So the tenants' other load and the default tenant's cannot take that connection;
//! many keys reloads at once on a slow store can keep it busy, and a tenant is then held (the
//! Known limits of the design's section 4.2).
//!
//! **Imports no tenant with keys stands for.** A start, a takeover and a tenants reload also
//! look at every other imported chain and import marker of the store (a tenant that is
//! disabled, has no directory, or whose keys do not load) and log the ones that do not agree
//! or cannot be judged ([`Imports::note_others`]).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use attenuo_audit::tenant_import::{
    complete_import, drops_anchor_key, import_in_facts, import_progress, imports_named,
    progress_in, ImportPins, ImportProgress, TenantImportMarker, IMPORT_MARKER_PREFIX,
    TENANT_IMPORT_MISMATCH, TENANT_IMPORT_PENDING, TENANT_IMPORT_UNJUDGED, TENANT_IMPORT_UNPINNED,
    TENANT_IMPORT_UNRECORDED, TENANT_KEY_IMPORTED,
};
use attenuo_audit::{
    key_step, AuditError, AuditStore, AuditTenancy, CheckpointKeys, CheckpointTrust, TenancyFacts,
};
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

/// The keys of the import of `tenant`, from its marker, once that marker is the one `pins`
/// names and its chain, its marker and its records agree; `None` for a tenant that was not
/// imported. An import that lacks only its two records has its keys: its chain holds nothing of its
/// own to sign. `keys` are the tenant's own, as its chain is about to be given them: a prune
/// anchor over the import record counts only when it verifies under them. `facts` are the store's
/// tenancy facts when the caller has read them, read here otherwise.
///
/// # Errors
///
/// [`AuditError::Tenancy`] (`tenant_import_mismatch`, `tenant_import_unpinned`,
/// `tenant_import_unrecorded`) for an import that does not agree; a store fault, a store too busy
/// only past the tries of [`key_step`]. The chain then gets no keys.
pub(crate) fn source_keys<A: AuditTenancy + ?Sized>(
    audit: &A,
    facts: Option<&TenancyFacts>,
    pins: &ImportPins,
    tenant: &TenantId,
    keys: &CheckpointKeys,
) -> Result<Option<SourceKeys>, AuditError> {
    if tenant.is_default() {
        return Ok(None);
    }
    let own = CheckpointTrust::of_keys(keys);
    let progress = key_step(|| match facts {
        Some(facts) => progress_in(audit, facts, pins, tenant, Some(&own)),
        None => import_progress(audit, pins, tenant, Some(&own)),
    })?;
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

/// The pins of `[tenancy.imports]` against the imports `audit` holds, at a start: a pin for a
/// name with no import marker is a mistake in the config, or the store is not the one the
/// tenant was imported into. A read any node makes.
///
/// # Errors
///
/// The first such name; a store fault.
pub(crate) fn check_pins(audit: &dyn AuditStore, pins: &ImportPins) -> anyhow::Result<()> {
    if pins.tenants().next().is_none() {
        return Ok(());
    }
    let facts = key_step(|| audit.tenancy_facts())
        .map_err(|e| anyhow::anyhow!("the tenants' imports at start: {e}"))?;
    if let Some(tenant) = pins.without_marker(&facts) {
        anyhow::bail!(
            "[tenancy.imports.{tenant}] pins an import marker, but the store has no import for \
             that name: remove the lines if the name is a mistake; if `{tenant}` was imported, \
             this is not the store it was imported into, or its marker was deleted"
        );
    }
    Ok(())
}

/// The imports of a store, read once for one pass over the tenants.
pub(crate) struct Imports {
    facts: TenancyFacts,
    /// The markers the platform's config pins.
    pins: ImportPins,
    /// The source's `kid`s of each import whose marker is the one pinned, by tenant; `Err` for
    /// a marker that does not read. One that is not pinned says nothing: its tenant is held,
    /// and it takes no key from another tenant.
    sources: BTreeMap<String, Result<BTreeSet<String>, AuditError>>,
    /// Tests: [`crate::tenancy::Tenancy::before_import_read`], in a tenant's keys reload.
    #[cfg(test)]
    hook: Option<crate::tenancy::TestHook>,
}

/// Tests: what [`crate::tenancy::Tenancy::before_import_read`] is run with before the import is
/// read under the new keys.
#[cfg(test)]
pub(crate) const ASKS_NEW: &str = "the new keys";

/// Tests: as [`ASKS_NEW`], before the import is read under the keys in force.
#[cfg(test)]
pub(crate) const ASKS_IN_FORCE: &str = "the keys in force";

/// Why a tenant that may have keys now does not get new ones ([`Imports::check_new`]).
#[derive(Debug)]
pub(crate) enum NotTaken {
    /// The new keys leave out the key that signed the prune anchor over the tenant's import
    /// record, and the import agrees under the keys the tenant has: the new keys are at fault,
    /// not the import. With what the import says of that anchor under the new keys, which names
    /// its key (`None` when it could not be asked): for the log and a hold, not for an answer.
    DropsAnchorKey(Option<String>),
    /// Any other cause ([`Imports::check`]). When the code says that the import does not agree
    /// ([`disagrees`]), it does not agree under the keys the tenant has either.
    Refused(KeyLoadError),
}

impl Imports {
    /// The imports `audit` holds, judged against `pins`: a plain read, made by any node.
    ///
    /// # Errors
    ///
    /// A store fault.
    pub(crate) fn read<A: AuditTenancy + ?Sized>(
        audit: &A,
        pins: &ImportPins,
    ) -> Result<Self, AuditError> {
        let facts = key_step(|| audit.tenancy_facts())?;
        let sources = facts
            .import_markers
            .iter()
            .filter_map(|(key, text)| {
                let name = key.strip_prefix(IMPORT_MARKER_PREFIX)?;
                let tenant = TenantId::parse(name).ok()?;
                if pins.matches(&tenant, text) != Some(true) {
                    return None;
                }
                let kids =
                    TenantImportMarker::parse(text).map(|m| m.source_kids.into_iter().collect());
                Some((name.to_owned(), kids))
            })
            .collect();
        Ok(Self {
            facts,
            pins: pins.clone(),
            sources,
            #[cfg(test)]
            hook: None,
        })
    }

    /// [`read`](Self::read) for the keys reload of a tenant of `s`.
    ///
    /// # Errors
    ///
    /// As [`read`](Self::read).
    pub(crate) fn read_for_reload(s: &AppState) -> Result<Self, AuditError> {
        #[allow(unused_mut)]
        let mut imports = Self::read(&**s.unscoped_audit(), crate::state::import_pins_of(s))?;
        #[cfg(test)]
        {
            imports.hook = s.tenancy().and_then(|t| {
                t.before_import_read
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone()
            });
        }
        Ok(imports)
    }

    #[cfg(test)]
    fn asks(&self, what: &str) {
        if let Some(hook) = &self.hook {
            hook(what);
        }
    }

    /// The `kid`s of the source's keys of the import into `name`, for a marker that reads.
    pub(crate) fn source_kids(&self, name: &str) -> Option<&BTreeSet<String>> {
        self.sources.get(name).and_then(|s| s.as_ref().ok())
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
        let own = CheckpointTrust::of_keys(&keys.checkpoint_keys);
        match self.progress(audit, &tenant, Some(&own), unwritten) {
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

    /// [`check`](Self::check) of `new`, keys that would replace `in_force`, the keys the tenant
    /// has (`None`: it has none, and there is nothing to compare with). An anchor that covers
    /// the import record must keep a key that verifies it, whether the record's row is deleted
    /// already or its prune is not finished ([`drops_anchor_key`]); and an import that does not
    /// agree under `new` is held against the tenant only when it does not agree under
    /// `in_force` either.
    ///
    /// # Errors
    ///
    /// [`NotTaken`]. When the import cannot be read under one of the two, that is
    /// `tenant_import_pending`: it says nothing of the import.
    pub(crate) fn check_new(
        &self,
        audit: &dyn AuditStore,
        name: &str,
        in_force: Option<&IssuerKeys>,
        new: &IssuerKeys,
        unwritten: Unwritten<'_>,
    ) -> Result<(), NotTaken> {
        #[cfg(test)]
        self.asks(ASKS_NEW);
        let checked = self.check(audit, name, new, unwritten);
        let (Some(in_force), Ok(tenant)) = (in_force, TenantId::parse(name)) else {
            return checked.map_err(NotTaken::Refused);
        };
        let now = CheckpointTrust::of_keys(&in_force.checkpoint_keys);
        #[cfg(test)]
        self.asks(ASKS_IN_FORCE);
        let refused = |e| NotTaken::Refused(held_for(e, new));
        match checked {
            Ok(()) => {
                let stays = kids_of(new);
                if kids_of(in_force).is_subset(&stays) {
                    return Ok(());
                }
                let next = CheckpointTrust::of_keys(&new.checkpoint_keys);
                let drops = key_step(|| {
                    drops_anchor_key(audit, &self.facts, &self.pins, &tenant, &now, &next)
                })
                .map_err(refused)?;
                if drops {
                    // The anchor was stored after the check above: ask what it says now. The
                    // records are not written here, whatever `unwritten` says.
                    let said = self.progress(audit, &tenant, Some(&next), Unwritten::Later);
                    Err(NotTaken::DropsAnchorKey(match said {
                        Err(AuditError::Tenancy { detail, .. }) => Some(detail),
                        _ => None,
                    }))
                } else {
                    Ok(())
                }
            }
            Err(KeyLoadError::Import(code, why)) if disagrees(code) => {
                match self.progress(audit, &tenant, Some(&now), unwritten) {
                    Ok(_) => Err(NotTaken::DropsAnchorKey(Some(why.shown().to_owned()))),
                    Err(e) if import_disagrees(&e) => {
                        Err(NotTaken::Refused(KeyLoadError::Import(code, why)))
                    }
                    Err(e) => Err(refused(e)),
                }
            }
            Err(why) => Err(NotTaken::Refused(why)),
        }
    }

    /// Where the import into `tenant` stands under `own`, the tenant's own keys (`None`: not at
    /// hand, see [`TENANT_IMPORT_UNJUDGED`]), its records written first when `unwritten` says
    /// so. A store too busy is asked again ([`key_step`]); both calls look up what is written
    /// before they write.
    fn progress(
        &self,
        audit: &dyn AuditStore,
        tenant: &TenantId,
        own: Option<&CheckpointTrust>,
        unwritten: Unwritten<'_>,
    ) -> Result<ImportProgress, AuditError> {
        let progress = key_step(|| progress_in(audit, &self.facts, &self.pins, tenant, own))?;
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
        let done =
            key_step(|| complete_import(audit, &self.pins, tenant, own, now, &mut |_| Ok(())))?;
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

    /// [`check_new`](Self::check_new) for each tenant of `read` whose keys were read, against
    /// the keys it has in `before`: a tenant refused gets the refusal in place of its keys.
    /// Nothing can be refused to an operator here (a takeover reads the files it finds), so a
    /// tenant whose files leave out the key of the anchor over its import record is held
    /// (`tenant_import_mismatch`) until the key is back.
    pub(crate) fn check_reads(
        &self,
        audit: &dyn AuditStore,
        before: &Keyring,
        read: BTreeMap<String, KeyRead>,
        unwritten: Unwritten<'_>,
    ) -> BTreeMap<String, KeyRead> {
        read.into_iter()
            .map(|(name, (url, keys))| {
                let had = before.get(&name).and_then(|e| e.keys().ok());
                let keys = keys.and_then(|k| {
                    self.check_new(audit, &name, had.as_deref(), &k, unwritten)
                        .map_err(|e| match e {
                            NotTaken::Refused(why) => why,
                            NotTaken::DropsAnchorKey(said) => drops_anchor(&k, said),
                        })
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
    /// when the tenant gets keys. One whose import record is gone below its oldest own row is
    /// named as not judged ([`TENANT_IMPORT_UNJUDGED`]): whether it was pruned is judged under
    /// the tenant's keys, which are not at hand here.
    pub(crate) fn others_that_disagree(
        &self,
        audit: &dyn AuditStore,
        keyring: &Keyring,
    ) -> BTreeMap<String, Fault> {
        imports_named(&self.facts, &self.pins)
            .into_iter()
            .filter(|name| !keyring.get(*name).is_some_and(|k| k.keys().is_ok()))
            .filter_map(|name| {
                let found = match TenantId::parse(name) {
                    Ok(t) => {
                        key_step(|| progress_in(audit, &self.facts, &self.pins, &t, None)).err()?
                    }
                    Err(_) => AuditError::Tenancy {
                        code: TENANT_IMPORT_MISMATCH,
                        detail: "an import is stored for a name that is no tenant's".into(),
                    },
                };
                let fault = Fault {
                    unjudged: is_unjudged(&found),
                    why: found.to_string(),
                };
                Some((name.to_owned(), fault))
            })
            .collect()
    }

    /// Log each import of [`others_that_disagree`](Self::others_that_disagree) that `known`,
    /// what the last pass found, does not hold, and keep what was found there: an error for one
    /// that does not agree, a warning for one that was not judged.
    pub(crate) fn note_others(
        &self,
        audit: &dyn AuditStore,
        keyring: &Keyring,
        known: &std::sync::Mutex<BTreeMap<String, Fault>>,
    ) {
        let found = self.others_that_disagree(audit, keyring);
        let mut known = known
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (name, why) in &found {
            if known.get(name) == Some(why) {
                continue;
            }
            if why.unjudged {
                tracing::warn!(
                    tenant = ?name,
                    code = TENANT_IMPORT_UNJUDGED,
                    reason = %why.why,
                    "an import in the store was not judged: the tenant has no keys in force"
                );
            } else {
                tracing::error!(
                    tenant = ?name,
                    reason = %why.why,
                    "an import in the store does not agree with its marker: the tenant is not \
                     served"
                );
            }
        }
        *known = found;
    }
}

/// What a pass over the imports no tenant with keys stands for found in one of them
/// ([`Imports::note_others`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Fault {
    /// It was not judged, since the tenant's keys are not at hand; else it does not agree or
    /// could not be read.
    pub(crate) unjudged: bool,
    /// Why, for the log.
    pub(crate) why: String,
}

/// The hold of a tenant whose `keys`, read where nobody can be refused, leave out the key that
/// signed the prune anchor over its import record. `said` is what the import says of that
/// anchor under `keys` ([`NotTaken::DropsAnchorKey`]): it names the key.
fn drops_anchor(keys: &IssuerKeys, said: Option<String>) -> KeyLoadError {
    let said = said.unwrap_or_else(|| "put that key back among its retired keys".into());
    KeyLoadError::Import(
        TENANT_IMPORT_MISMATCH,
        Unjudged::of(
            format!(
                "its key files leave out the key that signed the prune anchor over its \
                 `tenant.import` record, which the keys it had hold: {said}"
            ),
            Some(keys),
        ),
    )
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
        AuditError::Tenancy { code, detail } if code == TENANT_IMPORT_UNJUDGED => {
            return KeyLoadError::Unjudged(Unjudged::of(detail, Some(keys)));
        }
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

/// Keys that a tenant may not have, and why.
#[derive(Debug, Clone)]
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
    // One pass over the tenants (`KeyPass`): a store found too busy is asked once from then on.
    let pass = attenuo_audit::KeyPass::default();
    let _pass = pass.enter();
    let audit = &**s.unscoped_audit();
    let imports = Imports::read(audit, tenancy.import_pins())
        .map_err(|e| format!("the tenants' imports could not be read: {e}"))?;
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
            crate::state::close_chain(s, name);
        }
        crate::tenancy::forget_unserved(s);
    }
    imports.note_others(audit, &s.tenants().keyring(), &tenancy.import_faults);
    Ok(())
}

/// Before the server appends a record of its own to the chain of `tenant` for a change that
/// needs no keys of it (a retire, a reused name): write the records of an import that waits
/// for them, which the store takes first. Nothing for any other tenant. While a takeover holds
/// its records back it writes nothing: that takeover may still be refused.
///
/// `own_keys` reads the tenant's own keys. They are asked for first, for an imported tenant
/// only, and the import is judged under them: the newest prune anchor over its record must
/// verify, whether the record's row is still there or not. When they cannot be read, the import
/// is judged without them, and one with a prune anchor stored over its record, in either state,
/// is refused: nothing here can tell whether that anchor verifies. When the keys may be read
/// later ([`KeysUnread::retry`]), that refusal says so.
///
/// # Errors
///
/// [`NoRecord`], logged: the caller must write no record in the chain. The import does not
/// agree with its marker, or it could not be read or finished, or not judged. The store checks
/// the marker for the chain's first own record only, so it would take a later one.
pub(crate) fn finish_before_record(
    s: &AppState,
    tenant: &TenantId,
    own_keys: &dyn Fn() -> Result<CheckpointKeys, KeysUnread>,
    now: OffsetDateTime,
) -> Result<(), NoRecord> {
    let Some(tenancy) = s.tenancy() else {
        return Ok(());
    };
    if crate::cluster_status::holding(s) {
        return Ok(());
    }
    let audit = &**s.unscoped_audit();
    let write = Unwritten::Write(now, &tenancy.import_writes);
    let mut later = false;
    let finished = Imports::read(audit, tenancy.import_pins()).and_then(|imports| {
        let Some(marker) = import_in_facts(&imports.facts, &imports.pins, tenant)? else {
            return Ok(ImportProgress::NotImported);
        };
        match own_keys() {
            Ok(keys) => {
                let own = CheckpointTrust::of_keys(&keys);
                imports.progress(audit, tenant, Some(&own), write)
            }
            Err(unread) => {
                later = unread.retry;
                tracing::warn!(
                    tenant = %tenant,
                    reason = %unread.why,
                    "the tenant's own keys could not be read to judge its import"
                );
                if let Some(through) = anchored_through(audit, tenant, &marker)? {
                    return Err(AuditError::Tenancy {
                        code: TENANT_IMPORT_UNJUDGED,
                        detail: format!(
                            "a prune anchor through seq {through} is stored over the \
                             `tenant.import` record of tenant `{tenant}`, and there are no keys \
                             at hand to tell whether it verifies"
                        ),
                    });
                }
                imports.progress(audit, tenant, None, write)
            }
        }
    });
    let Err(e) = finished else {
        return Ok(());
    };
    tracing::error!(
        tenant = %tenant,
        error = %e,
        "the tenant's import does not agree or could not be read or finished: nothing is \
         written in its chain"
    );
    Err(match e {
        AuditError::Tenancy { code, .. } if disagrees(code) || code == TENANT_IMPORT_UNJUDGED => {
            NoRecord {
                code,
                retry: later && code == TENANT_IMPORT_UNJUDGED,
            }
        }
        _ => NoRecord {
            code: TENANT_IMPORT_PENDING,
            retry: true,
        },
    })
}

/// How far the newest prune anchor stored for the chain of `tenant` reaches, in either state and
/// whoever signed it, when it covers the import record of the import `marker` describes. Asked
/// under no keys, so the answer names the anchor and says nothing of its signature: the listing
/// of a chain's anchors leaves out, on Postgres, an unfinished one that does not verify under
/// the keys in force, and here there are none.
///
/// # Errors
///
/// A store fault.
fn anchored_through(
    audit: &dyn AuditStore,
    tenant: &TenantId,
    marker: &TenantImportMarker,
) -> Result<Option<u64>, AuditError> {
    let first_own = marker.source_head_seq.saturating_add(1);
    let nobody = CheckpointTrust::of_keys(&CheckpointKeys::default());
    let rows = key_step(|| {
        audit.import_rows(tenant, first_own, marker.platform_record_id, Some(&nobody))
    })?;
    Ok(rows
        .unverified_anchor
        .map(|a| a.through_seq)
        .filter(|through| *through >= first_own))
}

/// Why a tenant's own keys could not be read to judge its import ([`finish_before_record`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeysUnread {
    /// Why, for the log.
    pub(crate) why: String,
    /// Whether the cause may pass by itself: Vault did not give the key. A key file that
    /// cannot be used stays so until someone changes it.
    pub(crate) retry: bool,
}

/// Why the server writes no record of its own in an imported tenant's chain
/// ([`finish_before_record`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NoRecord {
    /// `tenant_import_mismatch`, `tenant_import_unpinned` or `tenant_import_unrecorded` for an
    /// import that does not agree, `tenant_chain_unjudged` for one that cannot be judged without
    /// the tenant's keys, `tenant_import_pending` for one that could not be read or finished now.
    pub(crate) code: &'static str,
    /// Whether the same call may do later: the store failed or was too busy, or Vault did not
    /// give the tenant's keys.
    pub(crate) retry: bool,
}

/// Whether `e` says that an import cannot be judged without the tenant's keys.
fn is_unjudged(e: &AuditError) -> bool {
    matches!(e, AuditError::Tenancy { code, .. } if *code == TENANT_IMPORT_UNJUDGED)
}

/// Whether `code` says that an import does not agree with its marker, has none, or has one the
/// platform's config does not pin, and not only that it is not finished or could not be read.
pub(crate) fn disagrees(code: &str) -> bool {
    [
        TENANT_IMPORT_MISMATCH,
        TENANT_IMPORT_UNPINNED,
        TENANT_IMPORT_UNRECORDED,
    ]
    .contains(&code)
}

/// [`disagrees`] for an answer of the store.
pub(crate) fn import_disagrees(e: &AuditError) -> bool {
    matches!(e, AuditError::Tenancy { code, .. } if disagrees(code))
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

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
//! **The records and the hold.** At a SQLite start, once the keys are in force and before the
//! server serves, the two `tenant.import` records of each imported tenant are written
//! ([`attenuo_audit::tenant_import::complete_import`]). A tenant whose records cannot be written
//! or do not agree with its marker is held with no keys (`tenant_import_pending`,
//! `tenant_import_mismatch`, `tenant_import_unrecorded`): no route and no worker. A Postgres
//! node writes nothing at its start, since it does not lead yet; there, and at a tenants reload
//! or a takeover, the records are not written by this version, and an imported tenant whose
//! records are missing is held only at a start (the known limit stated in the design's "As
//! built" note).

use std::collections::{BTreeMap, BTreeSet};

use attenuo_audit::tenant_import::{
    complete_import, marker_in, ImportPoint, ImportProgress, TenantImportMarker,
    TENANT_IMPORT_MISMATCH, TENANT_IMPORT_PENDING, TENANT_KEY_IMPORTED,
};
use attenuo_audit::{AuditError, AuditStore, AuditTenancy, CheckpointKeys};
use attenuo_core::TenantId;

use crate::tenancy::keys::{kids_of, KeyLoadError, Keyring};

/// The keys of a tenant's import, from its marker.
#[derive(Debug, Clone)]
pub(crate) struct SourceKeys {
    /// Their `kid`s.
    pub(crate) kids: BTreeSet<String>,
    /// The keys, marked as a source's.
    pub(crate) keys: CheckpointKeys,
}

/// The keys of the import of `tenant`, as its marker in `markers` holds them (key and value,
/// as [`attenuo_audit::TenancyFacts::import_markers`] holds them); `None` for a tenant with no
/// marker.
///
/// # Errors
///
/// [`AuditError::Tenancy`] (`tenant_import_mismatch`) for a marker that does not read.
pub(crate) fn source_keys_in(
    markers: &[(String, String)],
    tenant: &TenantId,
) -> Result<Option<SourceKeys>, AuditError> {
    let Some(text) = marker_in(markers, tenant) else {
        return Ok(None);
    };
    let marker = TenantImportMarker::parse(text)?;
    Ok(Some(SourceKeys {
        kids: marker.source_kids.iter().cloned().collect(),
        keys: marker.source_keys()?,
    }))
}

/// [`source_keys_in`] with the markers read from `audit`.
///
/// # Errors
///
/// As [`source_keys_in`], and a store fault.
pub(crate) fn source_keys<A: AuditTenancy + ?Sized>(
    audit: &A,
    tenant: &TenantId,
) -> Result<Option<SourceKeys>, AuditError> {
    if tenant.is_default() {
        return Ok(None);
    }
    let facts = audit.tenancy_facts()?;
    source_keys_in(&facts.import_markers, tenant)
}

/// The tenants of `keyring` whose keys hold a key of an import: their own
/// (`tenant_key_imported`) or another tenant's (`tenant_key_shared`), with why. A marker that
/// does not read holds its tenant (`tenant_import_mismatch`).
pub(crate) fn screen(
    keyring: &Keyring,
    markers: &[(String, String)],
) -> BTreeMap<String, KeyLoadError> {
    let mut sources: BTreeMap<String, Result<BTreeSet<String>, String>> = BTreeMap::new();
    for (key, text) in markers {
        let Some(name) = key.strip_prefix(attenuo_audit::tenant_import::IMPORT_MARKER_PREFIX)
        else {
            continue;
        };
        let read = TenantImportMarker::parse(text)
            .map(|m| m.source_kids.into_iter().collect())
            .map_err(|e| e.to_string());
        sources.insert(name.to_owned(), read);
    }
    let mut held = BTreeMap::new();
    for (name, entry) in keyring {
        let Ok(keys) = entry.keys() else { continue };
        let kids = kids_of(&keys);
        if let Some(Err(why)) = sources.get(name) {
            held.insert(
                name.clone(),
                KeyLoadError::Import(
                    TENANT_IMPORT_MISMATCH,
                    format!("its import marker does not read: {why}"),
                ),
            );
            continue;
        }
        for (owner, read) in &sources {
            let Ok(source) = read else { continue };
            let Some(kid) = kids.iter().find(|k| source.contains(*k)) else {
                continue;
            };
            let refusal = if owner == name {
                KeyLoadError::Import(
                    TENANT_KEY_IMPORTED,
                    format!(
                        "its key {kid} signed the store it was imported from: give it a new \
                         signing key of its own, and keep the source's keys out of its key files"
                    ),
                )
            } else {
                KeyLoadError::Shared(format!(
                    "its key {kid} signed the store tenant `{owner}` was imported from"
                ))
            };
            held.insert(name.clone(), refusal);
            break;
        }
    }
    held
}

/// Write the `tenant.import` records of each tenant of `keyring` that has keys and an import
/// (a marker in `markers`, or a chain of the imported form) whose records are not all written ([`complete_import`]), at `now`. Answers each tenant that
/// must be held, with why: its records could not be written, or what the store holds of its
/// import does not agree with its marker.
pub(crate) fn complete_all(
    audit: &dyn AuditStore,
    keyring: &Keyring,
    markers: &[(String, String)],
    now: time::OffsetDateTime,
) -> BTreeMap<String, KeyLoadError> {
    let mut held = BTreeMap::new();
    for (name, entry) in keyring {
        if entry.keys().is_err() {
            continue;
        }
        let Ok(tenant) = TenantId::parse(name) else {
            continue;
        };
        // Only a tenant with an import marker or a chain of the imported form: the others have
        // nothing to write and nothing to check.
        let imported = match audit.chain_meta(&tenant) {
            Ok(meta) => meta.is_some_and(|m| m.is_imported()),
            Err(e) => {
                held.insert(
                    name.clone(),
                    KeyLoadError::Import(
                        TENANT_IMPORT_PENDING,
                        format!("its chain's form could not be read: {e}"),
                    ),
                );
                continue;
            }
        };
        if !imported && marker_in(markers, &tenant).is_none() {
            continue;
        }
        let mut go = |_: ImportPoint| Ok(());
        match complete_import(audit, &tenant, now, &mut go) {
            Ok(ImportProgress::NotImported) => {}
            Ok(ImportProgress::Done(marker)) => {
                tracing::info!(
                    tenant = %name,
                    tenant_record = %marker.tenant_record_id,
                    platform_record = %marker.platform_record_id,
                    "the tenant's import is recorded in its chain and the platform chain"
                );
            }
            Ok(ImportProgress::Pending { .. }) => {
                held.insert(
                    name.clone(),
                    KeyLoadError::Import(
                        TENANT_IMPORT_PENDING,
                        "its import records are not written yet".into(),
                    ),
                );
            }
            Err(AuditError::Tenancy { code, detail }) => {
                held.insert(name.clone(), KeyLoadError::Import(code, detail));
            }
            Err(e) => {
                held.insert(
                    name.clone(),
                    KeyLoadError::Import(
                        TENANT_IMPORT_PENDING,
                        format!("its import records could not be written: {e}"),
                    ),
                );
            }
        }
    }
    held
}

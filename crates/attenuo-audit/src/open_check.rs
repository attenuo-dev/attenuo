//! Opening every sealed entry of a set of exports offline, to say whether it opens (ADR-0040
//! section 8, plan PR 8): what `attenuo audit verify --file ... --open` adds to the checks that
//! need no key.
//!
//! **What is trusted for what.** The caller has verified the exports first, so their entries
//! are the signed log's. The key bundle ([`KeyBundle`]) is not signed: it gives the wrapped
//! keys and nothing else. What a key must be is said by the key's own record **in the exports**
//! (`encryption.dek_created`, `encryption.index_key_created`): its commitment is hashed into
//! the chain the checkpoints sign. A bundle made up with other keys and commitments that fit
//! them opens nothing.
//!
//! **The checks of one key**, in this order, once for the run whatever the number of entries:
//!
//! 1. the bundle has a row of the id, for the purpose the entry uses it for;
//! 2. the exports hold the key's record, of this chain, and all its records agree;
//! 3. the row's commitment is the record's;
//! 4. the KEK unwraps the key, bound to the tenant, the id and the purpose ([`KeyUnwrap`]);
//! 5. the key is the one the record's commitment names.
//!
//! So no key service is asked about a key that could not be used anyway. The entry is then
//! opened by [`OpenOnlyDek::open_record`], the code the server opens a record with before it
//! signs a checkpoint over it: the envelope opens, and the record in it is the canonical one
//! whose header, keyed tags included, is the clear header.
//!
//! **What comes out** is counts, seqs and key ids ([`OpenReport`]). An opened record is dropped
//! before the next one is opened; nothing of it leaves this module.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use attenuo_core::{EncryptionInfo, TenantId};
use serde::Serialize;

use crate::chain::ChainRef;
use crate::export::Export;
use crate::key_bundle::KeyBundle;
use crate::key_check::KeyRefusal;
use crate::key_rows::{KeyRow, KeyRowPurpose};
use crate::log::AuditEntry;
use crate::record_seal::{agreed_key, key_record_of};
use crate::seal::{Commitment, IndexKey, KeyMaterial, OpenOnlyDek, RecordEnvelope};
use crate::sealed_log::DEK_CREATED_TOOL;

/// Unwraps the key of a row with a KEK. This crate knows no key service: the server crate
/// implements it.
pub trait KeyUnwrap {
    /// The key of `row`, a key row of `tenant`, bound to the tenant and to the row's id and
    /// purpose. Whether it is the key its commitment names is for the caller to check. The call
    /// takes a bounded time.
    ///
    /// # Errors
    ///
    /// [`KeyRefusal::Unavailable`] when nothing is known of the key: the key service gave no
    /// answer, or refused the caller's own credential. Any other [`KeyRefusal`] when the KEK
    /// does not give the key.
    fn unwrap_key(&self, tenant: &TenantId, row: &KeyRow) -> Result<KeyMaterial, KeyRefusal>;
}

/// Why a sealed entry was not opened. Each has a cause of its own and a way out of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NotOpened {
    /// The bundle has no row of the key: it was made before the key, or the row is gone.
    NotInBundle,
    /// No file given holds the key's record. An archive that is not among them may.
    NoKeyRecord,
    /// The KEK does not unwrap the key, or is not to be used by who asks.
    KekRefused,
    /// The key service gave no answer, or refused the caller's own credential. Nothing is known
    /// of the key.
    KeyServiceAway,
    /// The bundle's key, its commitment or its purpose is not what the audit log says.
    DoesNotMatch,
    /// The key is the right one, and the envelope does not open under it or the record in it
    /// is not the one its header describes.
    DoesNotOpen,
}

/// The entries of one class of [`NotOpened`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NotOpenedEntries {
    /// Why.
    pub class: NotOpened,
    /// How many entries.
    pub entries: u64,
    /// The lowest seq of them.
    pub first_seq: u64,
    /// The key that entry could not be opened for: its data key, or its index key. For
    /// [`NotOpened::DoesNotOpen`] its data key.
    pub first_key: String,
}

/// What [`open_exports`] found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OpenReport {
    /// Every sealed entry was opened. `true` when there is none.
    pub ok: bool,
    /// How many entries of the files are sealed.
    pub sealed_entries: u64,
    /// How many of them opened and match their header.
    pub opened: u64,
    /// The rest, by class.
    pub not_opened: Vec<NotOpenedEntries>,
    /// How many keys the KEK was asked for: each at most once.
    pub keys_asked: u64,
}

/// Why a bundle cannot be the one of these exports.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WrongBundle {
    /// It is another tenant's.
    #[error("the key bundle is of `{bundle}`, and the files are the audit log of `{chain}`")]
    OtherTenant {
        /// The tenant the bundle names.
        bundle: String,
        /// The tenant whose chain the files are.
        chain: String,
    },
    /// It has none of the keys the sealed entries name.
    #[error(
        "the key bundle has none of the {keys} data keys the files' sealed entries name: it is \
         of another store, or was made before those keys"
    )]
    NoKeyOfTheFiles {
        /// How many data keys the files name.
        keys: usize,
    },
}

/// The sealed entries of `exports`, in file order, each with its envelope.
fn sealed<'a>(
    exports: &'a [&'a Export],
) -> impl Iterator<Item = (&'a AuditEntry, &'a RecordEnvelope)> {
    let entries = exports.iter().flat_map(|e| &e.entries);
    entries.filter_map(|e| e.envelope().map(|envelope| (e, envelope)))
}

/// Whether `bundle` can be the one of `exports`, which are the chain of `tenant` (`default` and
/// `platform` included). Asks for no key.
///
/// # Errors
///
/// [`WrongBundle`].
pub fn check_bundle(
    tenant: &TenantId,
    exports: &[&Export],
    bundle: &KeyBundle,
) -> Result<(), WrongBundle> {
    if bundle.tenant() != tenant {
        return Err(WrongBundle::OtherTenant {
            bundle: bundle.tenant().as_str().to_owned(),
            chain: tenant.as_str().to_owned(),
        });
    }
    let named: BTreeSet<&str> = sealed(exports)
        .map(|(_, envelope)| envelope.header().dek.as_str())
        .collect();
    if !named.is_empty() && !bundle.keys().iter().any(|k| named.contains(k.id.as_str())) {
        return Err(WrongBundle::NoKeyOfTheFiles { keys: named.len() });
    }
    Ok(())
}

/// Open every sealed entry of `exports` with the keys of `bundle`, unwrapped by `kek` (see the
/// module docs). `exports` have verified as one log, the chain of `tenant`.
///
/// Each key is asked for at most once. After [`KeyRefusal::Unavailable`], and once `budget` is
/// used up, no further key is: the entries of the keys left are
/// [`NotOpened::KeyServiceAway`].
///
/// # Errors
///
/// [`WrongBundle`], before any key is asked for.
pub fn open_exports(
    tenant: &TenantId,
    exports: &[&Export],
    bundle: &KeyBundle,
    kek: &dyn KeyUnwrap,
    budget: Duration,
) -> Result<OpenReport, WrongBundle> {
    check_bundle(tenant, exports, bundle)?;
    let mut keys = Keys::new(tenant, exports, bundle, kek, budget);
    let (mut entries, mut opened) = (0, 0);
    let mut not_opened: BTreeMap<NotOpened, NotOpenedEntries> = BTreeMap::new();
    for (entry, envelope) in sealed(exports) {
        entries += 1;
        match keys.open(envelope) {
            Ok(()) => opened += 1,
            Err((class, key)) => {
                not_opened
                    .entry(class)
                    .and_modify(|of| {
                        of.entries += 1;
                        if entry.seq < of.first_seq {
                            of.first_seq = entry.seq;
                            of.first_key.clone_from(&key);
                        }
                    })
                    .or_insert_with(|| NotOpenedEntries {
                        class,
                        entries: 1,
                        first_seq: entry.seq,
                        first_key: key,
                    });
            }
        }
    }
    Ok(OpenReport {
        ok: opened == entries,
        sealed_entries: entries,
        opened,
        not_opened: not_opened.into_values().collect(),
        keys_asked: keys.source.asked,
    })
}

/// What an entry says of its keys: which one, for what.
type KeyName = (KeyRowPurpose, String);

/// Where a key comes from, and how often it was asked for.
struct Source<'a> {
    tenant: &'a TenantId,
    rows: BTreeMap<&'a str, &'a KeyRow>,
    /// The key records of the files, by what they name.
    records: BTreeMap<KeyName, Vec<&'a EncryptionInfo>>,
    kek: &'a dyn KeyUnwrap,
    until: Instant,
    away: bool,
    asked: u64,
}

impl Source<'_> {
    /// The key `id`, unwrapped, with the commitment its record in the files names.
    fn material(
        &mut self,
        purpose: KeyRowPurpose,
        id: &str,
    ) -> Result<(KeyMaterial, Commitment), NotOpened> {
        let row = *self.rows.get(id).ok_or(NotOpened::NotInBundle)?;
        if row.purpose != purpose {
            return Err(NotOpened::DoesNotMatch);
        }
        let records = self.records.get(&(purpose, id.to_owned()));
        let records = records.into_iter().flatten().copied();
        let info = agreed_key(records)
            .map_err(|_| NotOpened::DoesNotMatch)?
            .ok_or(NotOpened::NoKeyRecord)?;
        let commitment =
            Commitment::parse(&info.commitment).map_err(|_| NotOpened::DoesNotMatch)?;
        if row.commitment != info.commitment {
            return Err(NotOpened::DoesNotMatch);
        }
        if self.away || Instant::now() >= self.until {
            return Err(NotOpened::KeyServiceAway);
        }
        self.asked += 1;
        match self.kek.unwrap_key(self.tenant, row) {
            Ok(material) => Ok((material, commitment)),
            Err(KeyRefusal::Unavailable) => {
                self.away = true;
                Err(NotOpened::KeyServiceAway)
            }
            Err(KeyRefusal::OtherKey) => Err(NotOpened::DoesNotMatch),
            Err(KeyRefusal::OtherKek { .. } | KeyRefusal::NotUnwrapped) => {
                Err(NotOpened::KekRefused)
            }
        }
    }
}

/// The keys of one run, each looked for once, found or not.
struct Keys<'a> {
    source: Source<'a>,
    deks: BTreeMap<String, Result<OpenOnlyDek, NotOpened>>,
    index: BTreeMap<String, Result<IndexKey, NotOpened>>,
}

impl<'a> Keys<'a> {
    fn new(
        tenant: &'a TenantId,
        exports: &'a [&'a Export],
        bundle: &'a KeyBundle,
        kek: &'a dyn KeyUnwrap,
        budget: Duration,
    ) -> Self {
        let chain = ChainRef::of(tenant);
        let mut records: BTreeMap<KeyName, Vec<&EncryptionInfo>> = BTreeMap::new();
        let entries = exports.iter().flat_map(|e| &e.entries);
        for entry in entries.filter(|e| e.record.encryption.is_some()) {
            // An entry that is not a key record of this chain vouches for no key.
            let Ok(info) = key_record_of(&chain, entry) else {
                continue;
            };
            let purpose = match entry.record.tool == DEK_CREATED_TOOL {
                true => KeyRowPurpose::Dek,
                false => KeyRowPurpose::Index,
            };
            let name = (purpose, info.key_id.clone());
            records.entry(name).or_default().push(info);
        }
        Self {
            source: Source {
                tenant,
                rows: bundle.keys().iter().map(|r| (r.id.as_str(), r)).collect(),
                records,
                kek,
                until: Instant::now() + budget,
                away: false,
                asked: 0,
            },
            deks: BTreeMap::new(),
            index: BTreeMap::new(),
        }
    }

    /// Open `envelope` and drop what was in it; else why not, and for which key.
    fn open(&mut self, envelope: &RecordEnvelope) -> Result<(), (NotOpened, String)> {
        let (header, source) = (envelope.header(), &mut self.source);
        let tenant = source.tenant.as_str();
        if !self.deks.contains_key(&header.dek) {
            let found = source.material(KeyRowPurpose::Dek, &header.dek);
            let key = found.and_then(|(material, commitment)| {
                OpenOnlyDek::new(tenant, &header.dek, material, &commitment)
                    .map_err(|_| NotOpened::DoesNotMatch)
            });
            self.deks.insert(header.dek.clone(), key);
        }
        let dek = match &self.deks[&header.dek] {
            Ok(dek) => dek,
            Err(why) => return Err((*why, header.dek.clone())),
        };
        if !self.index.contains_key(&header.ix) {
            let found = source.material(KeyRowPurpose::Index, &header.ix);
            let key = found.and_then(|(material, commitment)| {
                IndexKey::new(tenant, &header.ix, material, &commitment)
                    .map_err(|_| NotOpened::DoesNotMatch)
            });
            self.index.insert(header.ix.clone(), key);
        }
        let index = match &self.index[&header.ix] {
            Ok(index) => index,
            Err(why) => return Err((*why, header.ix.clone())),
        };
        dek.open_record(index, envelope)
            .map(drop)
            .map_err(|_| (NotOpened::DoesNotOpen, header.dek.clone()))
    }
}

#[cfg(test)]
mod tests;

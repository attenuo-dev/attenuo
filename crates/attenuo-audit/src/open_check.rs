//! Opening every sealed entry of a set of exports offline, to say whether it opens (ADR-0040
//! section 8, plan PR 8): what `attenuo audit verify --file ... --open` adds to the checks that
//! need no key.
//!
//! **What is trusted for what.** The caller has verified the exports first
//! ([`VerifiedExport`]), so their entries up to the last checkpoint are the signed log's. The
//! key bundle ([`KeyBundle`]) is not signed: it gives the wrapped keys and nothing else. What a
//! key must be is said by the key's own record **in the exports** (`encryption.dek_created`,
//! `encryption.index_key_created`): its commitment is hashed into the chain the checkpoints
//! sign. A bundle made up with other keys and commitments that fit them opens nothing.
//!
//! **Which records vouch for an entry's key.**
//!
//! - The signed ones: those at or below the last seq a checkpoint covers.
//! - A record above it (the unsigned tail, which the caller accepted) only for the entries that
//!   come after it. Whoever holds the file can append such a record, so it says nothing of the
//!   entries the checkpoints sign, for them or against them.
//! - Where the files start at the chain's first entry, only a record that comes before the
//!   entry: a key's record is durable in the chain before anything is sealed under the key.
//!   Files that start later can hold the record a prune wrote again, which comes after entries
//!   it is for, and the first one is in an archive that was not given.
//!
//! **The checks of one key**, in this order, once for the run whatever the number of entries:
//!
//! 1. the bundle has a row of the id, for the purpose the entry uses it for;
//! 2. a record of the key vouches for the entry, and those that count for it agree;
//! 3. the row's commitment is the record's;
//! 4. the KEK unwraps the key, bound to the tenant, the id and the purpose ([`KeyUnwrap`]);
//! 5. the key is the one the record's commitment names.
//!
//! So no key service is asked about a key that could not be used anyway. The entry is then
//! opened by [`OpenOnlyDek::open_record`], the code the server opens a record with before it
//! signs a checkpoint over it: the envelope opens, and the record in it is the canonical one
//! whose header, keyed tags included, is the clear header.
//!
//! **Key records that disagree** make the answer not ok even when no entry of the files uses
//! the key ([`OpenReport::records_disagree`]): the signer signs over no such record
//! (`key_record_agrees`, the same function). Compared here are the records of a key taken into
//! use. The records about an outage ([`crate::sealed_log::KEY_STATE_TOOLS`]) and that the keys were
//! wrapped again ([`crate::sealed_log::REWRAP_TOOL`]) name a key too and vouch for none. The signer holds them to the key's own records before it signs; this check
//! leaves them out.
//!
//! **What comes out** is counts, seqs and key ids ([`OpenReport`]). An opened record is dropped
//! before the next one is opened; nothing of it leaves this module.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use attenuo_core::{EncryptionInfo, TenantId};
use serde::Serialize;

use crate::chain::ChainRef;
use crate::export::{Export, ExportReport};
use crate::key_bundle::KeyBundle;
use crate::key_check::KeyRefusal;
use crate::key_rows::{KeyRow, KeyRowPurpose};
use crate::log::AuditEntry;
use crate::record_seal::{key_record_agrees, key_record_of};
use crate::seal::{Commitment, IndexKey, KeyMaterial, OpenOnlyDek, RecordEnvelope, SealError};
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
    /// No record of the key vouches for the entry: no file given holds one, or the one that is
    /// there does not count for the entry ([`NotOpenedEntries::record_seq`]). An archive that is
    /// not among the files may hold one that does, unless they start at the chain's first entry
    /// ([`OpenReport::from_genesis`]): then the entry is one the server did not write there.
    NoKeyRecord,
    /// The KEK does not unwrap the key, or is not to be used by who asks.
    KekRefused,
    /// The key service gave no answer, or refused the caller's own credential. Nothing is known
    /// of the key.
    KeyServiceAway,
    /// The calls before took all the time they may take together, so the key was not asked for.
    /// Nothing is known of it.
    TimeUsedUp,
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
    /// For [`NotOpened::NoKeyRecord`]: the lowest seq at which the files hold a record of that
    /// key for that use, which does not count for that entry (the module docs). Not there when
    /// they hold none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record_seq: Option<u64>,
}

/// The keys whose own records in the files, those of the key taken into use, do not all say the
/// same of them. The server signs no checkpoint over such a record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecordsDisagree {
    /// How many keys.
    pub keys: u64,
    /// The lowest seq of a record that differs from an earlier one of its key.
    pub first_seq: u64,
    /// The key of that record.
    pub first_key: String,
}

/// What [`open_exports`] found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OpenReport {
    /// Every sealed entry was opened, and no two records of one key disagree. `true` when
    /// nothing is sealed.
    pub ok: bool,
    /// How many entries of the files are sealed.
    pub sealed_entries: u64,
    /// How many of them opened and match their header.
    pub opened: u64,
    /// The rest, by class.
    pub not_opened: Vec<NotOpenedEntries>,
    /// Records of one key that differ, whether or not an entry uses the key.
    pub records_disagree: Option<RecordsDisagree>,
    /// How many keys the KEK was asked for: each at most once.
    pub keys_asked: u64,
    /// The files start at the chain's first entry, so nothing that comes before an entry of
    /// theirs is missing: an entry with [`NotOpened::NoKeyRecord`] has no record of its key
    /// before it, which is not what the server writes. Not in the JSON, where each file's own
    /// report says it.
    #[serde(skip)]
    pub from_genesis: bool,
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

/// An export that verified, and what its verification said of it.
#[derive(Debug, Clone, Copy)]
pub struct VerifiedExport<'a> {
    export: &'a Export,
    /// The last seq a checkpoint of the file covers.
    signed_through: Option<u64>,
    /// The file starts at the chain's first entry.
    from_genesis: bool,
}

impl<'a> VerifiedExport<'a> {
    /// Whether the export holds a sealed entry.
    pub fn is_sealed(&self) -> bool {
        self.export.entries.iter().any(AuditEntry::is_sealed)
    }

    /// `export`, with the report of its verification. `None` when it did not verify: nothing in
    /// it says which keys to trust then.
    pub fn new(export: &'a Export, report: &ExportReport) -> Option<Self> {
        report.report.ok.then_some(Self {
            export,
            signed_through: report.report.last_signed_seq,
            from_genesis: report.from_genesis,
        })
    }
}

/// The sealed entries of `exports`, in file order, each with its envelope.
fn sealed<'a>(
    exports: &'a [VerifiedExport<'a>],
) -> impl Iterator<Item = (&'a AuditEntry, &'a RecordEnvelope)> {
    let entries = exports.iter().flat_map(|e| &e.export.entries);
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
    exports: &[VerifiedExport<'_>],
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
/// module docs). `exports` have verified as one log, the chain of `tenant`, and link.
///
/// Each key is asked for at most once, and none when no entry is sealed. After
/// [`KeyRefusal::Unavailable`] no further key is, and the entries of the keys left are
/// [`NotOpened::KeyServiceAway`]; once `budget` is used up none is either, and they are
/// [`NotOpened::TimeUsedUp`].
///
/// # Errors
///
/// [`WrongBundle`], before any key is asked for.
pub fn open_exports(
    tenant: &TenantId,
    exports: &[VerifiedExport<'_>],
    bundle: &KeyBundle,
    kek: &dyn KeyUnwrap,
    budget: Duration,
) -> Result<OpenReport, WrongBundle> {
    check_bundle(tenant, exports, bundle)?;
    let records = KeyRecords::of(&ChainRef::of(tenant), exports);
    let mut keys = Keys::new(tenant, bundle, kek, budget);
    let (mut entries, mut opened) = (0, 0);
    let mut not_opened: BTreeMap<NotOpened, NotOpenedEntries> = BTreeMap::new();
    for (entry, envelope) in sealed(exports) {
        entries += 1;
        match keys.open(&records, entry.seq, envelope) {
            Ok(()) => opened += 1,
            Err(Why {
                class,
                key,
                record_seq,
            }) => {
                not_opened
                    .entry(class)
                    .and_modify(|of| {
                        of.entries += 1;
                        if entry.seq < of.first_seq {
                            of.first_seq = entry.seq;
                            of.first_key.clone_from(&key);
                            of.record_seq = record_seq;
                        }
                    })
                    .or_insert_with(|| NotOpenedEntries {
                        class,
                        entries: 1,
                        first_seq: entry.seq,
                        first_key: key,
                        record_seq,
                    });
            }
        }
    }
    let records_disagree = records.disagree();
    Ok(OpenReport {
        ok: opened == entries && records_disagree.is_none(),
        sealed_entries: entries,
        opened,
        not_opened: not_opened.into_values().collect(),
        records_disagree,
        keys_asked: keys.source.asked,
        from_genesis: records.from_genesis,
    })
}

/// What the files' records say of one key.
struct KeyRecord<'a> {
    /// The key's first record in the files.
    first: &'a EncryptionInfo,
    /// The lowest seq of a record that differs from the first. The records below it say the
    /// same, so what they say is what `first` says.
    differs: Option<u64>,
    /// The lowest seq of a record of each purpose.
    seq: BTreeMap<KeyRowPurpose, u64>,
}

/// The key records of the files, by the key's id, and which of them vouch for an entry.
struct KeyRecords<'a> {
    keys: BTreeMap<&'a str, KeyRecord<'a>>,
    /// The last seq the checkpoints cover.
    signed_through: u64,
    /// The files start at the chain's first entry.
    from_genesis: bool,
}

impl<'a> KeyRecords<'a> {
    fn of(chain: &ChainRef, exports: &'a [VerifiedExport<'a>]) -> Self {
        let mut found: Vec<(u64, KeyRowPurpose, &EncryptionInfo)> = Vec::new();
        let entries = exports.iter().flat_map(|e| &e.export.entries);
        for entry in entries.filter(|e| e.record.encryption.is_some()) {
            // An entry that is not a key record of this chain vouches for no key. That includes
            // the records about an outage, whose key the signer compares.
            let Ok(info) = key_record_of(chain, entry) else {
                continue;
            };
            let purpose = match entry.record.tool == DEK_CREATED_TOOL {
                true => KeyRowPurpose::Dek,
                false => KeyRowPurpose::Index,
            };
            found.push((entry.seq, purpose, info));
        }
        found.sort_by_key(|(seq, ..)| *seq);
        let mut keys: BTreeMap<&str, KeyRecord<'_>> = BTreeMap::new();
        for (seq, purpose, info) in found {
            let key = keys.entry(&info.key_id).or_insert_with(|| KeyRecord {
                first: info,
                differs: None,
                seq: BTreeMap::new(),
            });
            if !key_record_agrees(info, [key.first]) {
                key.differs.get_or_insert(seq);
            }
            key.seq.entry(purpose).or_insert(seq);
        }
        Self {
            keys,
            // Only the last file may have an unsigned tail, so this is one seq for all of them.
            signed_through: exports
                .iter()
                .filter_map(|e| e.signed_through)
                .max()
                .unwrap_or(0),
            from_genesis: exports.iter().any(|e| e.from_genesis),
        }
    }

    /// What vouches for the use of the key `id` for `purpose` in the entry at `seq`.
    fn vouched(
        &self,
        purpose: KeyRowPurpose,
        id: &str,
        seq: u64,
    ) -> Result<&'a EncryptionInfo, NotOpened> {
        // The signed records count for every entry, one of the tail for those after it.
        let counts = self.signed_through.max(seq.saturating_sub(1));
        let key = self.keys.get(id).ok_or(NotOpened::NoKeyRecord)?;
        self.first_seq(purpose, id)
            .filter(|at| *at <= counts && (*at < seq || !self.from_genesis))
            .ok_or(NotOpened::NoKeyRecord)?;
        if key.differs.is_some_and(|differs| differs <= counts) {
            return Err(NotOpened::DoesNotMatch);
        }
        Ok(key.first)
    }

    /// The lowest seq of a record of the key `id` for `purpose`.
    fn first_seq(&self, purpose: KeyRowPurpose, id: &str) -> Option<u64> {
        self.keys.get(id)?.seq.get(&purpose).copied()
    }

    /// The keys whose records disagree.
    fn disagree(&self) -> Option<RecordsDisagree> {
        let differ = self
            .keys
            .iter()
            .filter_map(|(id, key)| Some((key.differs?, *id)));
        let (first_seq, first_key) = differ.clone().min()?;
        Some(RecordsDisagree {
            keys: differ.count() as u64,
            first_seq,
            first_key: first_key.to_owned(),
        })
    }
}

/// Where a key comes from, and how often it was asked for.
struct Source<'a> {
    tenant: &'a TenantId,
    rows: BTreeMap<&'a str, &'a KeyRow>,
    kek: &'a dyn KeyUnwrap,
    until: Instant,
    away: bool,
    asked: u64,
}

impl Source<'_> {
    /// The row of the key `id`, held to `purpose`.
    fn row(&self, purpose: KeyRowPurpose, id: &str) -> Result<&KeyRow, NotOpened> {
        match self.rows.get(id) {
            None => Err(NotOpened::NotInBundle),
            Some(row) if row.purpose != purpose => Err(NotOpened::DoesNotMatch),
            Some(row) => Ok(row),
        }
    }

    /// The key `id`, unwrapped, with the commitment `info`, its record in the files, names.
    fn material(
        &mut self,
        id: &str,
        info: &EncryptionInfo,
    ) -> Result<(KeyMaterial, Commitment), NotOpened> {
        let row = *self.rows.get(id).ok_or(NotOpened::NotInBundle)?;
        let commitment =
            Commitment::parse(&info.commitment).map_err(|_| NotOpened::DoesNotMatch)?;
        if row.commitment != info.commitment {
            return Err(NotOpened::DoesNotMatch);
        }
        if self.away {
            return Err(NotOpened::KeyServiceAway);
        }
        if Instant::now() >= self.until {
            return Err(NotOpened::TimeUsedUp);
        }
        self.asked += 1;
        match self.kek.unwrap_key(self.tenant, row) {
            Ok(material) => Ok((material, commitment)),
            Err(KeyRefusal::Unavailable { .. }) => {
                self.away = true;
                Err(NotOpened::KeyServiceAway)
            }
            Err(KeyRefusal::OtherKey) => Err(NotOpened::DoesNotMatch),
            Err(KeyRefusal::OtherKek { .. } | KeyRefusal::NotUnwrapped { .. }) => {
                Err(NotOpened::KekRefused)
            }
        }
    }
}

/// Why an entry was not opened, and for which key.
struct Why {
    class: NotOpened,
    key: String,
    record_seq: Option<u64>,
}

/// The keys of one run, each asked for once, whatever came of it. A key is kept under its id
/// alone: whatever entry it is wanted for, what vouches for it is what its first record says
/// ([`KeyRecords::vouched`]).
struct Keys<'a> {
    source: Source<'a>,
    deks: BTreeMap<String, Result<OpenOnlyDek, NotOpened>>,
    index: BTreeMap<String, Result<IndexKey, NotOpened>>,
}

/// The key `id` for `purpose` out of `kept`, or asked for and put there. Whether its record
/// vouches for it is a question of the entry at `seq`, so it is asked each time.
fn key_for<'k, K>(
    kept: &'k mut BTreeMap<String, Result<K, NotOpened>>,
    source: &mut Source<'_>,
    records: &KeyRecords<'_>,
    (purpose, id, seq): (KeyRowPurpose, &str, u64),
    make: impl FnOnce(KeyMaterial, &Commitment) -> Result<K, SealError>,
) -> Result<&'k K, Why> {
    let why = |class| Why {
        class,
        key: id.to_owned(),
        record_seq: match class {
            NotOpened::NoKeyRecord => records.first_seq(purpose, id),
            _ => None,
        },
    };
    source.row(purpose, id).map_err(why)?;
    let info = records.vouched(purpose, id, seq).map_err(why)?;
    if !kept.contains_key(id) {
        let key = source
            .material(id, info)
            .and_then(|(material, commitment)| {
                make(material, &commitment).map_err(|_| NotOpened::DoesNotMatch)
            });
        kept.insert(id.to_owned(), key);
    }
    kept[id].as_ref().map_err(|class| why(*class))
}

impl<'a> Keys<'a> {
    fn new(
        tenant: &'a TenantId,
        bundle: &'a KeyBundle,
        kek: &'a dyn KeyUnwrap,
        budget: Duration,
    ) -> Self {
        Self {
            source: Source {
                tenant,
                rows: bundle.keys().iter().map(|r| (r.id.as_str(), r)).collect(),
                kek,
                until: Instant::now() + budget,
                away: false,
                asked: 0,
            },
            deks: BTreeMap::new(),
            index: BTreeMap::new(),
        }
    }

    /// Open `envelope`, of the entry at `seq`, and drop what was in it; else why not.
    fn open(
        &mut self,
        records: &KeyRecords<'_>,
        seq: u64,
        envelope: &RecordEnvelope,
    ) -> Result<(), Why> {
        let (header, source) = (envelope.header(), &mut self.source);
        let (dek, ix) = (header.dek.as_str(), header.ix.as_str());
        let tenant = source.tenant.as_str();
        let data_key = key_for(
            &mut self.deks,
            source,
            records,
            (KeyRowPurpose::Dek, dek, seq),
            |material, commitment| OpenOnlyDek::new(tenant, dek, material, commitment),
        )?;
        let index_key = key_for(
            &mut self.index,
            source,
            records,
            (KeyRowPurpose::Index, ix, seq),
            |material, commitment| IndexKey::new(tenant, ix, material, commitment),
        )?;
        data_key
            .open_record(index_key, envelope)
            .map(drop)
            .map_err(|_| Why {
                class: NotOpened::DoesNotOpen,
                key: dek.to_owned(),
                record_seq: None,
            })
    }
}

#[cfg(test)]
mod tests;

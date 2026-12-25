//! Opening the sealed entries a checkpoint is about to cover (ADR-0040 section 2, plan PR 5): a
//! checkpoint of an encrypted chain says that the server opened every sealed entry under it.
//!
//! The signer and a prune call [`open_through`] between the read that says what they sign and
//! the signature. It reads the chain a page at a time, each page in a read of its own, from the
//! place this process opened last (or from the newest checkpoint that verifies, or from the
//! start of what the store keeps) up to the entry to sign, and opens each sealed entry with **no
//! lock of the store held and no transaction open**: a key may have to come from a key service.
//! A prune, which keeps the appends out from its first read to its commit, opens the few entries
//! that came since from memory, in its transaction ([`Within`]).
//!
//! Every entry of that run must hash and link, name the chain's tenant, and hold a record id no
//! other entry has; a clear one after the chain's encryption began
//! ([`crate::sealed_log::ends_clear_records`]) must be one such a chain takes
//! ([`crate::sealed_log::clear_after_sealed`]); and the key records of one key must agree. The
//! run ends at the entry to sign, by its hash. In an imported chain the rule on clear entries starts
//! again where the tenant's own section does ([`crate::sealed_log::starts_own_section`]).
//!
//! Where that is comes from the chain's `chain_meta` row, and who can write a SQLite file can change
//! that row under a running server. So the entries have to say the same before it counts: the one
//! before the tenant's own section hashes and names no tenant ([`source_end_problem`]), which no
//! entry that the store writes in a chain it started for its tenant does. And a chain keeps its form, so the
//! form a run found stays with the place it stopped at ([`Mark`]): a run that finds another one there
//! latches the signer.
//!
//! An entry that this server cannot have written there ([`NotOpened::Refused`]) latches the
//! signer. A key that cannot be had, or an entry that does not hash or link, fails the pass, and
//! the next pass tries again from the last page that passed.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use attenuo_core::{DecisionRecord, EncryptionInfo};
use attenuo_token::DetachedSigner;
use uuid::Uuid;

use crate::chain::{ChainMeta, ChainRef};
use crate::chain_engine::{fault, CheckpointTx};
use crate::checkpoint::{Checkpoint, CheckpointKeys, CheckpointTrust};
use crate::enable_encryption::ENABLE_ENCRYPTION_TOOL;
use crate::error::{AuditError, SealingFault};
use crate::log::AuditEntry;
use crate::record_seal::agrees_with_keys;
use crate::seal::RecordEnvelope;
use crate::sealed_log::{
    clear_after_sealed, ends_clear_records, starts_own_section, AfterSealed, KEY_RECORD_TOOLS,
};

/// Entries one page holds.
const PAGE: usize = 256;

/// The fixed texts of why an entry is one this server cannot have written there.
pub(crate) mod refusal {
    pub(crate) const OPENS: &str = "the sealed entry does not open";
    pub(crate) const TWICE: &str = "another entry holds the same record id";
    pub(crate) const CLEAR: &str = "a record in the clear stands where the log is encrypted";
    pub(crate) const KEYS: &str = "two records of one key do not agree";
    pub(crate) const FORM: &str = "the chain is not in the form it was opened in";
}

/// Why a run was not opened to its end.
#[derive(Debug)]
pub(crate) enum NotOpened {
    /// The entry at `seq` is one this server cannot have written there ([`refusal`]).
    Refused { seq: u64, why: &'static str },
    /// Anything else: a store fault, keys that cannot be had, an entry that does not hash or
    /// link ([`AuditError::Corrupt`] with a text of [`fault`]).
    Failed(AuditError),
}

impl From<AuditError> for NotOpened {
    fn from(e: AuditError) -> Self {
        Self::Failed(e)
    }
}

/// What the opening reads of one chain, in one transaction.
pub(crate) trait OpenTx: CheckpointTx {
    /// The chain in the form the store keeps it in ([`ChainRef::with_meta`]). A caller names a
    /// tenant's chain without its form.
    ///
    /// # Errors
    ///
    /// A `chain_meta` row that is no form of a chain; a store fault.
    fn stored_form(&mut self) -> Result<ChainRef, AuditError>;

    /// The entries with `after < seq <= through`, by seq, at most `limit`.
    ///
    /// # Errors
    ///
    /// [`AuditError::Corrupt`] for a row that does not decode; a store fault.
    fn entries_after(
        &mut self,
        after: u64,
        through: u64,
        limit: usize,
    ) -> Result<Vec<AuditEntry>, AuditError>;

    /// The seqs of the entries of the chain that hold the record id `id`, sealed or clear, by
    /// the store's index of the record ids.
    ///
    /// # Errors
    ///
    /// A store fault.
    fn seqs_of_record(&mut self, id: Uuid) -> Result<Vec<u64>, AuditError>;

    /// Every entry of the chain that names `tool` ([`KEY_RECORD_TOOLS`], or another tool of the
    /// server's own admin records) in the clear.
    ///
    /// # Errors
    ///
    /// As [`entries_after`](Self::entries_after).
    fn key_entries(&mut self, tool: &str) -> Result<Vec<AuditEntry>, AuditError>;

    /// The chain's newest checkpoint that verifies under a key of `own`, those this server
    /// signs the chain's checkpoints with, or under another one the store trusts for it.
    ///
    /// # Errors
    ///
    /// A store fault.
    fn verified_checkpoint(
        &mut self,
        own: &CheckpointKeys,
    ) -> Result<Option<Checkpoint>, AuditError>;
}

/// The reads of one chain, each a transaction of its own.
pub(crate) trait Reads {
    /// Run `f` in one read transaction.
    ///
    /// # Errors
    ///
    /// What `f` answers; a store fault.
    fn read<R>(
        &mut self,
        f: impl FnOnce(&mut dyn OpenTx) -> Result<R, AuditError>,
    ) -> Result<R, AuditError>;
}

/// The reads of a chain in a transaction that is open already.
pub(crate) struct Within<'a>(pub(crate) &'a mut dyn OpenTx);

impl Reads for Within<'_> {
    fn read<R>(
        &mut self,
        f: impl FnOnce(&mut dyn OpenTx) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        f(self.0)
    }
}

/// How far a chain of the form `form` was opened: through the entry at `seq`, whose hash is `hash`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Mark {
    form: ChainMeta,
    seq: u64,
    hash: String,
    sealed: AfterSealed,
}

/// How far this process opened each chain. In memory only: a restart goes by the newest
/// checkpoint that verifies.
#[derive(Debug, Default)]
pub(crate) struct Marks(Mutex<BTreeMap<ChainRef, Mark>>);

impl Marks {
    fn get(&self, chain: &ChainRef) -> Option<Mark> {
        let marks = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        marks.get(chain).cloned()
    }

    /// Whether `chain` was opened to within a page of `through`.
    pub(crate) fn near(&self, chain: &ChainRef, through: u64) -> bool {
        self.get(chain)
            .and_then(|m| through.checked_sub(m.seq))
            .is_some_and(|left| left <= PAGE as u64)
    }

    /// Keep `mark`, but for one at the start of a chain with no entry under it: an empty chain can
    /// still be given the rows, and with them the form, of an import.
    fn set(&self, chain: &ChainRef, mark: Mark) {
        if mark.seq == 0 {
            return;
        }
        let mut marks = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        marks.insert(chain.clone(), mark);
    }
}

/// How one sealed entry is opened: [`crate::record_seal::RecordSealer::open`], or that of keys
/// got ready.
pub(crate) type Open<'a> = &'a dyn Fn(&RecordEnvelope) -> Result<DecisionRecord, AuditError>;

/// Open every sealed entry of `chain`, with `open`, up to the one at `target`, `(seq, hash)`,
/// which a checkpoint is about to name. `stop` is asked before each entry: `true` gives up.
///
/// # Errors
///
/// [`NotOpened`]; [`SealingFault::Unavailable`] when `stop` said so.
pub(crate) fn open_through<S: Reads>(
    open: Open<'_>,
    signer: &DetachedSigner,
    chain: &ChainRef,
    marks: &Marks,
    target: (u64, &str),
    reads: &mut S,
    stop: &dyn Fn() -> bool,
) -> Result<(), NotOpened> {
    let (through, hash) = target;
    let own = CheckpointTrust::default()
        .with_key(signer.kid(), signer.public_key())
        .uncapped_keys();
    let mark = marks.get(chain);
    let from = reads.read(|tx| {
        let form = tx.stored_form()?;
        if let Some(mark) = mark.as_ref().filter(|m| m.form != form.meta()) {
            // The first entry that no run in the form it had has passed.
            return Ok(Err(mark.seq + 1));
        }
        let at = resume(tx, &form, &own, through, mark.filter(|m| m.seq <= through))?;
        Ok(Ok((form, at)))
    })?;
    let why = refusal::FORM;
    let (form, at) = from.map_err(|seq| NotOpened::Refused { seq, why })?;
    let Some(mut at) = at else {
        return Ok(());
    };
    marks.set(chain, at.clone());
    while at.seq < through {
        let page = reads.read(|tx| page(tx, at.seq, through))?;
        if page.is_empty() {
            return Err(corrupt(at.seq + 1, fault::MISSING).into());
        }
        for Read { entry, refused } in page {
            if stop() {
                return Err(AuditError::Sealing {
                    kind: SealingFault::Unavailable,
                    detail: "the entries under a checkpoint were not opened in time".into(),
                }
                .into());
            }
            at = opened(open, &form, &at, &entry, refused)?;
        }
        marks.set(chain, at.clone());
    }
    if at.hash == hash {
        Ok(())
    } else {
        Err(corrupt(through, fault::CHANGED).into())
    }
}

fn corrupt(seq: u64, detail: &str) -> AuditError {
    AuditError::Corrupt {
        seq,
        detail: detail.into(),
    }
}

/// Where the run to `through` starts: at `mark`, the place this process stopped last. Another
/// handle of the store can have pruned past it since, and signed what it pruned: then as with no
/// mark ([`start`]), and never at an anchor alone, which a changed file can make up.
fn resume(
    tx: &mut dyn OpenTx,
    chain: &ChainRef,
    keys: &CheckpointKeys,
    through: u64,
    mark: Option<Mark>,
) -> Result<Option<Mark>, AuditError> {
    let Some(mark) = mark else {
        return start(tx, chain, keys, through);
    };
    let anchor = tx.newest_anchor()?;
    if anchor.is_none_or(|a| a.anchor.through_seq <= mark.seq) {
        return Ok(Some(mark));
    }
    match tx.verified_checkpoint(keys)? {
        Some(cp) if cp.seq > mark.seq => start(tx, chain, keys, through),
        _ => Ok(Some(mark)),
    }
}

/// Where the run to `through` starts, with no mark: at the newest checkpoint that verifies, else
/// where what the store keeps starts, past what a prune took and past an imported section, which
/// is the source's to have signed and has to end as one does ([`source_end_problem`]). `None` when a
/// checkpoint that verifies is past `through`.
fn start(
    tx: &mut dyn OpenTx,
    chain: &ChainRef,
    keys: &CheckpointKeys,
    through: u64,
) -> Result<Option<Mark>, AuditError> {
    let own = tx.first_signed_seq()?;
    let checkpoint = tx.verified_checkpoint(keys)?.filter(|cp| cp.seq >= own);
    // Whether what names `seq` is an anchor, which nothing here verified.
    let mut anchor = false;
    let (seq, hash) = if let Some(cp) = checkpoint {
        if cp.seq > through {
            return Ok(None);
        }
        (cp.seq, cp.head_hash)
    } else {
        let pruned = tx.newest_anchor()?.map(|a| a.anchor);
        let imported = own.saturating_sub(1);
        // No prune ends in an imported section, so an anchor there says nothing.
        match pruned.filter(|a| a.through_seq >= own) {
            Some(a) => {
                anchor = true;
                (a.through_seq, a.through_hash)
            }
            None if imported == 0 => (0, chain.genesis_hash()),
            None => {
                let last = tx.entry(imported)?;
                let last = last.ok_or_else(|| corrupt(own, fault::PREDECESSOR_MISSING))?;
                if let Some(problem) = source_end_problem(chain, &last) {
                    return Err(corrupt(imported, problem));
                }
                (imported, last.entry_hash)
            }
        }
    };
    let mut sealed = AfterSealed::default();
    let before = if anchor {
        // A sound store holds nothing there, or what a prune is still deleting.
        let source = source_section(tx, chain, seq)?;
        tx.first_sealed_row(source, seq)?.is_some()
    } else {
        sealed_by(tx, seq, &hash)?
    };
    if before {
        sealed.seen();
    }
    Ok(Some(Mark {
        form: chain.meta(),
        seq,
        hash,
        sealed,
    }))
}

/// What is wrong with `last`, the entry before the tenant's own section of the imported chain
/// `chain`, as a text of [`fault`]: it does not hash, or it names a tenant. Every entry that the
/// store writes in a chain it started for its tenant names it, so none of them passes for the end of
/// a source. It is one entry, and who can write the file can write another: the rest is for the
/// check of the import's marker and pin when the server starts, and for `audit verify`.
fn source_end_problem(chain: &ChainRef, last: &AuditEntry) -> Option<&'static str> {
    if !last.hash_matches() {
        Some(fault::HASH)
    } else if chain.check_record_at(last.seq, &last.record).is_err() {
        Some(fault::TENANT)
    } else {
        None
    }
}

/// The last seq of the source's section of `chain`, when the tenant's own section starts at or below
/// `through` with the entry it has to start with ([`starts_own_section`]), right after an entry of
/// the source ([`source_end_problem`]): what is sealed up to there says nothing of the entries past
/// it. 0 in every other chain, and where one of the two is missing or damaged. A prune deletes from
/// the oldest entry on, so when it took the source's last one, none of the section is left.
fn source_section(tx: &mut dyn OpenTx, chain: &ChainRef, through: u64) -> Result<u64, AuditError> {
    let first = chain.meta().v2_from_seq();
    if !chain.meta().is_imported() || first > through {
        return Ok(0);
    }
    // Read as the look back reads entries: a damaged row tells nothing.
    let entries = match tx.entries_after(first - 2, first, 2) {
        Err(AuditError::Corrupt { .. } | AuditError::Database(_)) => Vec::new(),
        read => read?,
    };
    Ok(match &entries[..] {
        [last, import]
            if starts_own_section(chain, import)
                && import.hash_matches()
                && import.prev_hash == last.entry_hash
                && source_end_problem(chain, last).is_none() =>
        {
            first - 1
        }
        _ => 0,
    })
}

/// Whether the chain of `tx` is sealed at `seq`, where its entry has the hash `hash`: that entry or
/// one before it is one that [`ends_clear_records`]. It looks back to the newest entry that tells:
/// such a one, or a clear one that none can come before ([`clear_after_sealed`]). So it reads no more
/// than the clear entries since, however long the chain is, and does not ask the store's reader
/// version, which a changed file can lower. Where an entry is missing, or does not decode, hash or
/// link, the entries tell nothing: then every row that is left is searched ([`sealed_row`]).
/// The `tenant.import` record that starts the tenant's own section of an imported chain is such a
/// clear one, so from there the look back never reaches the source's section.
fn sealed_by(tx: &mut dyn OpenTx, seq: u64, hash: &str) -> Result<bool, AuditError> {
    let (mut at, mut hash) = (seq, hash.to_owned());
    let mut limit = 1;
    while at > 0 {
        let entries = match tx.entries_after(at.saturating_sub(limit), at, PAGE) {
            // A column of another type than the store's is the database's error in SQLite. Any
            // other fault of the database fails the search too.
            Err(AuditError::Corrupt { .. } | AuditError::Database(_)) => Vec::new(),
            read => read?,
        };
        if entries.is_empty() {
            return sealed_row(tx, at);
        }
        for entry in entries.into_iter().rev() {
            if entry.seq != at || entry.entry_hash != hash || !entry.hash_matches() {
                return sealed_row(tx, at);
            }
            if ends_clear_records(&entry) {
                return Ok(true);
            }
            if !clear_after_sealed(&entry.record) {
                return Ok(false);
            }
            at -= 1;
            hash = entry.prev_hash;
        }
        limit = PAGE as u64;
    }
    Ok(false)
}

/// Whether a row up to `through` is a sealed entry, or a clear one that names the tool of a record
/// that [`ends_clear_records`] and is that record, or does not decode. The rows of an imported
/// section count too: where the entries do not link down to it, nothing that was signed says where
/// it ends.
fn sealed_row(tx: &mut dyn OpenTx, through: u64) -> Result<bool, AuditError> {
    if tx.first_sealed_row(0, through)?.is_some() {
        return Ok(true);
    }
    for tool in KEY_RECORD_TOOLS.into_iter().chain([ENABLE_ENCRYPTION_TOOL]) {
        let found = match tx.key_entries(tool) {
            Ok(entries) => entries
                .iter()
                .any(|e| e.seq <= through && ends_clear_records(e)),
            Err(AuditError::Corrupt { .. }) => true,
            Err(e) => return Err(e),
        };
        if found {
            return Ok(true);
        }
    }
    Ok(false)
}

/// An entry of a page, and what is wrong with it beside the others of its chain.
struct Read {
    entry: AuditEntry,
    refused: Option<&'static str>,
}

/// The next entries past `after`.
fn page(tx: &mut dyn OpenTx, after: u64, through: u64) -> Result<Vec<Read>, AuditError> {
    let entries = tx.entries_after(after, through, PAGE)?;
    let mut keys = None;
    let mut page = Vec::with_capacity(entries.len());
    for entry in entries {
        let refused = if tx.seqs_of_record(entry.record.id)? != [entry.seq] {
            Some(refusal::TWICE)
        } else if let Some(info) = &entry.record.encryption {
            let known: &Vec<EncryptionInfo> = match &mut keys {
                Some(known) => known,
                None => keys.insert(recorded_keys(tx)?),
            };
            let agrees = agrees_with_keys(&entry.record.tool, info, known);
            (!agrees).then_some(refusal::KEYS)
        } else {
            None
        };
        page.push(Read { entry, refused });
    }
    Ok(page)
}

/// What the chain's key records say of each key.
fn recorded_keys(tx: &mut dyn OpenTx) -> Result<Vec<EncryptionInfo>, AuditError> {
    let mut keys = Vec::new();
    for tool in KEY_RECORD_TOOLS {
        let entries = tx.key_entries(tool)?;
        keys.extend(entries.into_iter().filter_map(|e| e.record.encryption));
    }
    Ok(keys)
}

/// `entry` checked as the one after `at`, and opened.
fn opened(
    open: Open<'_>,
    chain: &ChainRef,
    at: &Mark,
    entry: &AuditEntry,
    refused: Option<&'static str>,
) -> Result<Mark, NotOpened> {
    let seq = entry.seq;
    if seq != at.seq + 1 {
        return Err(corrupt(at.seq + 1, fault::MISSING).into());
    }
    if !entry.hash_matches() {
        return Err(corrupt(seq, fault::HASH).into());
    }
    if entry.prev_hash != at.hash {
        return Err(corrupt(seq, fault::LINK).into());
    }
    if chain.check_record_at(seq, &entry.record).is_err() {
        return Err(corrupt(seq, fault::TENANT).into());
    }
    if let Some(why) = refused {
        return Err(NotOpened::Refused { seq, why });
    }
    if !at.sealed.allows(chain, entry) {
        let why = refusal::CLEAR;
        return Err(NotOpened::Refused { seq, why });
    }
    if let Some(envelope) = entry.envelope() {
        match open(envelope) {
            Ok(_) => {}
            Err(AuditError::Sealing {
                kind: SealingFault::Refused,
                ..
            }) => {
                let why = refusal::OPENS;
                return Err(NotOpened::Refused { seq, why });
            }
            Err(e) => return Err(e.into()),
        }
    }
    let mut sealed = at.sealed;
    sealed.passed(chain, entry);
    Ok(Mark {
        form: at.form,
        seq,
        hash: entry.entry_hash.clone(),
        sealed,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use attenuo_core::TenantId;

    use super::*;
    use crate::chain_engine::memory::MemoryChain;

    impl OpenTx for MemoryChain {
        fn stored_form(&mut self) -> Result<ChainRef, AuditError> {
            Ok(self.form.clone().unwrap_or_else(ChainRef::default_chain))
        }

        fn entries_after(
            &mut self,
            after: u64,
            through: u64,
            limit: usize,
        ) -> Result<Vec<AuditEntry>, AuditError> {
            let entries = self.entries.range(after + 1..=through);
            Ok(entries.take(limit).map(|(_, (e, _))| e.clone()).collect())
        }

        /// As an index that knows one entry of each id.
        fn seqs_of_record(&mut self, id: Uuid) -> Result<Vec<u64>, AuditError> {
            let mut holds = self.entries.values().filter(|(e, _)| e.record.id == id);
            Ok(holds.next().map(|(e, _)| e.seq).into_iter().collect())
        }

        fn key_entries(&mut self, tool: &str) -> Result<Vec<AuditEntry>, AuditError> {
            let entries = self.entries.values().map(|(e, _)| e.clone());
            Ok(entries.filter(|e| e.record.tool == tool).collect())
        }

        fn verified_checkpoint(
            &mut self,
            own: &CheckpointKeys,
        ) -> Result<Option<Checkpoint>, AuditError> {
            let newest = self.checkpoints.values().next_back().cloned();
            Ok(newest.filter(|cp| own.verify_in(&ChainRef::default_chain(), cp).is_ok()))
        }
    }

    pub(crate) fn signer() -> DetachedSigner {
        let issuer = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
            issuer: "https://attenuo.test".into(),
            audience: "attenuo".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        });
        issuer.detached_signer()
    }

    fn denial(id: Uuid) -> DecisionRecord {
        crate::sealed_log::header_only_denial(
            attenuo_core::RecordKind::Decision,
            None,
            Vec::new(),
            id,
            time::OffsetDateTime::now_utc(),
        )
    }

    /// The default chain with a clear entry for each of `ids`.
    fn chain_of(ids: &[Uuid]) -> MemoryChain {
        let mut held = MemoryChain::default();
        let mut prev = None;
        for id in ids {
            let e = AuditEntry::next(prev.as_ref(), denial(*id));
            held.entries.insert(e.seq, (e.clone(), e.stored_json()));
            prev = Some(e);
        }
        held
    }

    /// Append `n` clear entries: `plain` ones, which no sealed entry can come before, or not.
    pub(crate) fn append_clear(held: &mut MemoryChain, n: usize, plain: bool) {
        for _ in 0..n {
            let mut r = denial(Uuid::new_v4());
            r.session_id = plain.then(|| "s".into());
            append(held, r);
        }
    }

    fn append(held: &mut MemoryChain, r: DecisionRecord) {
        let prev = held.entries.values().next_back().map(|(e, _)| e.clone());
        let e = AuditEntry::next(prev.as_ref(), r);
        held.entries.insert(e.seq, (e.clone(), e.stored_json()));
    }

    /// The record that encryption was turned on, and each record that has the form of a key's.
    fn records_of_encryption() -> Vec<DecisionRecord> {
        use crate::sealed_log::{key_record, KEY_STATE_TOOLS, REWRAP_TOOL};
        let (id, at) = (Uuid::new_v4, time::OffsetDateTime::now_utc());
        let info = EncryptionInfo {
            key_id: "k".into(),
            commitment: "ab".repeat(32),
            kek_backend: "file".into(),
            kek_ref: "keys/kek".into(),
            kek_version: 1,
            node: format!("node-a/{}", "0".repeat(32)),
            epoch: 1,
            made_at: at,
        };
        let enabled = crate::enable_encryption_record("ops", "file", "keys/kek", id(), at);
        let others = KEY_STATE_TOOLS.into_iter().chain([REWRAP_TOOL]);
        let tools = KEY_RECORD_TOOLS.into_iter().chain(others);
        let keys = tools.map(|t| key_record(t, info.clone(), "urn:attenuo:admin", id(), at));
        std::iter::once(enabled.unwrap()).chain(keys).collect()
    }

    /// Where a run starts, the record that encryption was turned on and those of the first keys
    /// say that the chain is sealed, however many clear entries that may follow them do, and when
    /// one of those is gone. The records about an outage, or that the keys were wrapped again, do
    /// not alone.
    #[test]
    fn a_start_finds_where_encryption_was_turned_on() {
        for (i, record) in records_of_encryption().into_iter().enumerate() {
            let starts = i <= KEY_RECORD_TOOLS.len();
            let tool = record.tool.clone();
            let mut held = MemoryChain::default();
            append_clear(&mut held, 2, true);
            assert!(!sealed_by_head(&mut held), "{tool}");
            append(&mut held, record);
            assert_eq!(sealed_by_head(&mut held), starts, "{tool}: at the head");
            append_clear(&mut held, 300, false);
            assert_eq!(sealed_by_head(&mut held), starts, "{tool}: over a page");
            held.entries.remove(&200);
            assert_eq!(sealed_by_head(&mut held), starts, "{tool}: one gone");
            held.entries.remove(&3);
            assert!(!sealed_by_head(&mut held), "{tool}: the record gone");
        }
    }

    /// A clear record right after each of those is refused, and nothing is signed over it.
    #[test]
    fn a_clear_entry_after_encryption_was_turned_on_is_refused() {
        for (i, record) in records_of_encryption().into_iter().enumerate() {
            let starts = i <= KEY_RECORD_TOOLS.len();
            let tool = record.tool.clone();
            let mut held = MemoryChain::default();
            append_clear(&mut held, 1, true);
            append(&mut held, record);
            append_clear(&mut held, 1, false);
            run(&mut held, &Marks::default(), &|| false).unwrap();
            append_clear(&mut held, 1, true);
            let answer = run(&mut held, &Marks::default(), &|| false);
            match answer {
                Err(NotOpened::Refused { seq, .. }) if starts => assert_eq!(seq, 4, "{tool}"),
                Ok(()) if !starts => {}
                other => panic!("{tool}: {other:?}"),
            }
        }
    }

    /// The record that the keys were wrapped again may name a newer version of the KEK than the
    /// key's own record. An older one, or anything else that differs, is not signed over, and the
    /// records about an outage may differ in nothing.
    #[test]
    fn a_rewrap_agrees_with_its_key_but_for_a_newer_version() {
        use crate::sealed_log::{key_record, KEY_STATE_TOOLS, REWRAP_TOOL};
        type Edit = fn(&mut EncryptionInfo);
        let edits: [(&str, Edit, bool); 10] = [
            ("the same", |_| (), true),
            ("a newer version", |i| i.kek_version = 9, true),
            ("an older version", |i| i.kek_version = 1, false),
            (
                "another commitment",
                |i| i.commitment = "cd".repeat(32),
                false,
            ),
            ("another backend", |i| i.kek_backend = "vault".into(), false),
            (
                "another reference",
                |i| i.kek_ref = "keys/other".into(),
                false,
            ),
            (
                "another node",
                |i| i.node = format!("b/{}", "0".repeat(32)),
                false,
            ),
            ("another epoch", |i| i.epoch = 2, false),
            (
                "another time",
                |i| i.made_at += time::Duration::SECOND,
                false,
            ),
            ("a key with no record", |i| i.key_id = "k2".into(), true),
        ];
        let mut own = records_of_encryption().swap_remove(1);
        own.encryption.as_mut().unwrap().kek_version = 2;
        let of = |tool: &str, info: &EncryptionInfo| {
            let (id, at) = (Uuid::new_v4(), time::OffsetDateTime::now_utc());
            key_record(tool, info.clone(), "urn:attenuo:admin", id, at)
        };
        let info = own.encryption.clone().unwrap();
        for (what, edit, agrees) in edits {
            let mut named = info.clone();
            edit(&mut named);
            for tool in KEY_STATE_TOOLS.into_iter().chain([REWRAP_TOOL]) {
                let agrees = agrees && (tool == REWRAP_TOOL || what != "a newer version");
                let mut held = MemoryChain::default();
                append(&mut held, of(KEY_RECORD_TOOLS[0], &info));
                append(&mut held, of(tool, &named));
                match run(&mut held, &Marks::default(), &|| false) {
                    Ok(()) if agrees => {}
                    Err(NotOpened::Refused { seq: 2, why }) if !agrees => {
                        assert_eq!(why, refusal::KEYS, "{tool}: {what}");
                    }
                    other => panic!("{tool}: {what}: {other:?}"),
                }
            }
        }
    }

    /// The last seq of the source's section of `imported-sealed.jsonl`.
    const SOURCE: u64 = 5;

    /// The first `n` entries of the golden log of an encrypted source that was imported: five of
    /// the source, two in the clear and three sealed, then the `tenant.import` record.
    fn imported(n: usize) -> MemoryChain {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let file = dir.join("../../testdata/sealed-logs/imported-sealed.jsonl");
        let export = crate::parse_export(&std::fs::read_to_string(file).unwrap()).unwrap();
        let form = export.header.unwrap().chain.unwrap().chain_ref().unwrap();
        assert_eq!(form.meta().v2_from_seq(), SOURCE + 1);
        let rows = export.entries.into_iter().take(n);
        MemoryChain {
            entries: rows
                .map(|e| (e.seq, (e.clone(), e.stored_json())))
                .collect(),
            form: Some(form),
            ..MemoryChain::default()
        }
    }

    fn acme() -> TenantId {
        TenantId::parse("acme").unwrap()
    }

    /// The chain of `acme` with `first` as the first entry of its own after a source.
    fn imported_form(first: u64) -> ChainRef {
        ChainRef::with_meta(&acme(), ChainMeta::imported(0, first).unwrap()).unwrap()
    }

    /// Open the chain of `acme`, which holds no sealed entry past its start, through `through`.
    fn run_acme(held: &mut MemoryChain, marks: &Marks, through: u64) -> Result<(), NotOpened> {
        let hash = held
            .entries
            .get(&through)
            .map(|(e, _)| e.entry_hash.clone());
        let hash = hash.unwrap_or_else(|| held.form.as_ref().unwrap().genesis_hash());
        let open: Open<'_> = &|_| panic!("no sealed entry");
        let (chain, reads) = (ChainRef::of(&acme()), &mut Within(held));
        open_through(
            open,
            &signer(),
            &chain,
            marks,
            (through, &hash),
            reads,
            &|| false,
        )
    }

    /// Append `r` to a chain of `acme`.
    fn append_own(held: &mut MemoryChain, mut r: DecisionRecord) {
        r.tenant = Some("acme".into());
        let form = held.form.clone().unwrap();
        let prev = held.entries.values().next_back().map(|(e, _)| e.clone());
        let e = AuditEntry::next_in(&form, prev.as_ref(), r);
        held.entries.insert(e.seq, (e.clone(), e.stored_json()));
    }

    /// An anchor that names `last` as the last entry a prune took, whose rows are not all gone.
    fn anchor_at(last: &AuditEntry) -> crate::prune::StoredAnchor {
        crate::prune::StoredAnchor {
            anchor: crate::checkpoint::Anchor {
                through_seq: last.seq,
                through_hash: last.entry_hash.clone(),
                prune_seq: last.seq + 1,
                prune_entry_hash: "ab".repeat(32),
                previous_through_seq: None,
                archive_sha256: None,
                at: "2026-12-10T09:00:00Z".into(),
                kid: "k".into(),
                signature: "s".into(),
                tenant: Some("acme".into()),
            },
            state: crate::prune::AnchorState::Deleting,
            shipped_at: None,
        }
    }

    fn key_made() -> DecisionRecord {
        let made = records_of_encryption();
        made.into_iter()
            .find(|r| r.tool == KEY_RECORD_TOOLS[0])
            .unwrap()
    }

    /// The source's encryption says nothing of the tenant's own section of an imported chain, and
    /// that of the tenant does. Where an entry between is gone, the source's counts too.
    #[test]
    fn a_start_in_an_own_section_is_not_sealed_by_the_source() {
        let sealed_at = |n: usize| sealed_by_head(&mut imported(n));
        assert!(sealed_at(5), "in the source's section");
        assert!(!sealed_at(6), "at the import record");
        assert!(!sealed_at(7), "in the clear past it");
        assert!(sealed_at(9), "past the tenant's first key");

        for own_key in [false, true] {
            let mut held = imported(6);
            if own_key {
                append_own(&mut held, key_made());
            }
            for _ in 0..4 {
                append_own(&mut held, denial(Uuid::new_v4()));
            }
            assert_eq!(sealed_by_head(&mut held), own_key, "denials only");
            held.entries.remove(&9);
            // The sealed rows of the source tell it, and so do the records of its keys.
            let mut sealed = held.clone();
            sealed.entries.retain(|seq, _| *seq > 2);
            assert!(sealed_by_head(&mut sealed), "no record of a key");
            let import = held.entries[&(SOURCE + 1)].0.record.clone();
            replaced(&mut held, SOURCE, denial(Uuid::new_v4()));
            replaced(&mut held, SOURCE + 1, import);
            held.entries.retain(|seq, _| !(3..SOURCE).contains(seq));
            assert!(held
                .entries
                .range(..=SOURCE)
                .all(|(_, (e, _))| !e.is_sealed()));
            assert!(sealed_by_head(&mut held), "no sealed row");
        }
    }

    /// Whether a run that starts at an anchor of the newest entry of `held` takes the chain as sealed.
    fn sealed_at_an_anchor(held: &mut MemoryChain) -> bool {
        let last = held.entries.values().next_back().unwrap().0.clone();
        held.anchors.insert(last.seq, anchor_at(&last));
        let form = held.stored_form().unwrap();
        let own = CheckpointKeys::default();
        let mark = start(held, &form, &own, last.seq).unwrap().unwrap();
        assert_eq!((mark.seq, mark.form), (last.seq, form.meta()));
        mark.sealed != AfterSealed::default()
    }

    /// The entry at `seq` changed, with its hash as it was.
    fn changed(held: &mut MemoryChain, seq: u64) {
        held.entries.get_mut(&seq).unwrap().0.record.at += time::Duration::SECOND;
    }

    /// A chain of [`imported`] with `r` in place of the record at `seq`, which hashes and links to
    /// the entry before it.
    fn replaced(held: &mut MemoryChain, seq: u64, r: DecisionRecord) {
        let form = held.form.clone().unwrap();
        let before = held.entries[&(seq - 1)].0.clone();
        held.entries.get_mut(&seq).unwrap().0 = AuditEntry::next_in(&form, Some(&before), r);
    }

    type Change<'a> = &'a dyn Fn(&mut MemoryChain);

    fn of_acme(r: DecisionRecord) -> DecisionRecord {
        DecisionRecord {
            tenant: Some("acme".into()),
            ..r
        }
    }

    /// The source's sealed rows count for the tenant's own section, unless the import record is
    /// there, hashes, and comes right after an entry that hashes and names no tenant, in a chain of
    /// the imported form.
    #[test]
    fn a_source_is_told_apart_by_the_two_entries_where_it_ends() {
        let sealed_with = |change: Change<'_>| {
            let mut held = imported(7);
            change(&mut held);
            sealed_at_an_anchor(&mut held)
        };
        let import = imported(6).entries[&6].0.record.clone();
        let other = || denial(Uuid::new_v4());
        assert!(!sealed_with(&|_| {}));
        // Another last entry of the source, and the import record made again after it.
        assert!(!sealed_with(&|held| {
            replaced(held, 5, other());
            replaced(held, 6, import.clone());
        }));
        let broken: [(&str, Change<'_>); 8] = [
            ("no import record", &|held| drop(held.entries.remove(&6))),
            ("no last entry", &|held| drop(held.entries.remove(&5))),
            ("the import record changed", &|held| changed(held, 6)),
            ("the last entry changed", &|held| changed(held, 5)),
            ("another record there", &|held| {
                replaced(held, 6, of_acme(other()));
            }),
            ("no link between the two", &|held| {
                replaced(held, 5, other());
            }),
            ("a last entry that names a tenant", &|held| {
                replaced(held, 5, of_acme(other()));
                replaced(held, 6, import.clone());
            }),
            ("a chain the store started", &|held| {
                held.form = Some(ChainRef::of(&acme()));
            }),
        ];
        for (what, change) in broken {
            assert!(sealed_with(change), "{what}");
        }
    }

    /// The form of a chain that the store started for its tenant, called an imported one by its
    /// row, is not taken: the entry before the first own one names the tenant. Nor with an anchor
    /// there, nor where that entry does not hash.
    #[test]
    fn a_run_starts_in_the_imported_form_after_a_source_only() {
        let native = |n: usize| {
            let mut held = MemoryChain {
                form: Some(ChainRef::of(&acme())),
                ..MemoryChain::default()
            };
            for _ in 0..n {
                append_own(&mut held, denial(Uuid::new_v4()));
            }
            held
        };
        let problem = |held: &mut MemoryChain| match run_acme(held, &Marks::default(), 5) {
            Err(NotOpened::Failed(AuditError::Corrupt { seq: 4, detail })) => detail,
            other => panic!("{other:?}"),
        };
        for anchored in [false, true] {
            let mut held = native(4);
            held.form = Some(imported_form(5));
            append_own(&mut held, imported(6).entries[&6].0.record.clone());
            if anchored {
                let last = held.entries[&4].0.clone();
                held.anchors.insert(4, anchor_at(&last));
            }
            assert_eq!(problem(&mut held), fault::TENANT, "anchored: {anchored}");
            changed(&mut held, 4);
            assert_eq!(problem(&mut held), fault::HASH, "anchored: {anchored}");
        }
        run_acme(&mut native(5), &Marks::default(), 5).unwrap();
    }

    /// A chain that was opened in one form is not opened in another one, whichever of the row's
    /// members differs and wherever the run is to end.
    #[test]
    fn a_run_latches_on_another_form_than_the_one_it_went_on_from() {
        let marks = Marks::default();
        let mut held = imported(7);
        let form = held.form.clone();
        run_acme(&mut held, &marks, 7).unwrap();
        let based = ChainMeta::imported(1, SOURCE + 1).unwrap();
        for other in [
            ChainRef::of(&acme()),
            imported_form(SOURCE + 3),
            ChainRef::with_meta(&acme(), based).unwrap(),
        ] {
            held.form = Some(other);
            for through in [6, 7] {
                let found = run_acme(&mut held, &marks, through);
                assert!(
                    matches!(found, Err(NotOpened::Refused { seq: 8, why }) if why == refusal::FORM),
                    "{through}: {found:?}"
                );
            }
        }
        held.form = form;
        run_acme(&mut held, &marks, 7).unwrap();
    }

    /// A chain with no entry has no form yet: the rows of an import can still come.
    #[test]
    fn an_empty_chain_can_still_be_imported() {
        let marks = Marks::default();
        let mut held = MemoryChain {
            form: Some(ChainRef::of(&acme())),
            ..MemoryChain::default()
        };
        run_acme(&mut held, &marks, 0).unwrap();
        run_acme(&mut imported(7), &marks, 7).unwrap();
    }

    /// The rows a prune left of the source's section say nothing past the import record either;
    /// those of the tenant's own section do, and so does the source's once that record is gone.
    #[test]
    fn a_start_at_an_anchor_leaves_out_the_source() {
        let started = |n: usize, gone: u64| {
            let mut held = imported(n);
            held.entries = held.entries.split_off(&gone);
            sealed_at_an_anchor(&mut held)
        };
        for gone in 1..=7 {
            assert!(!started(7, gone), "the rows from {gone} on are left");
        }
        assert!(started(5, 1), "in the source's section");
        assert!(started(10, 1), "a sealed entry of the tenant");
        let mut held = imported(7);
        held.entries.remove(&6);
        let form = held.stored_form().unwrap();
        assert_eq!(source_section(&mut held, &form, 7).unwrap(), 0);
        assert_eq!(source_section(&mut imported(7), &form, 5).unwrap(), 0);
        assert_eq!(source_section(&mut imported(7), &form, 6).unwrap(), SOURCE);
    }

    /// The run reads the form of the chain from the store. The caller names the chain without it,
    /// and then the source's rows that a prune left would count for the tenant's own.
    #[test]
    fn a_run_starts_in_the_form_the_store_keeps() {
        let mut held = imported(7);
        let last = held.entries[&7].0.clone();
        held.anchors.insert(7, anchor_at(&last));
        append_own(&mut held, {
            let mut r = denial(Uuid::new_v4());
            r.session_id = Some("s".into());
            r
        });
        let (seq, hash) = crate::chain_engine::ChainTx::head_link(&mut held).unwrap();
        assert_eq!(seq, 8);
        let named = ChainRef::of(&TenantId::parse("acme").unwrap());
        let open: Open<'_> = &|_| panic!("no sealed entry");
        let (marks, stop) = (Marks::default(), &|| false);
        let to_head = |held: &mut MemoryChain| {
            let reads = &mut Within(held);
            open_through(open, &signer(), &named, &marks, (seq, &hash), reads, stop)
        };
        to_head(&mut held).unwrap();
    }

    pub(crate) fn sealed_by_head(held: &mut MemoryChain) -> bool {
        let (seq, hash) = crate::chain_engine::ChainTx::head_link(held).unwrap();
        sealed_by(held, seq, &hash).unwrap()
    }

    /// Open `held` up to its newest entry; `stop` as in [`open_through`].
    fn run(
        held: &mut MemoryChain,
        marks: &Marks,
        stop: &dyn Fn() -> bool,
    ) -> Result<(), NotOpened> {
        let (seq, hash) = crate::chain_engine::ChainTx::head_link(held).unwrap();
        let open: Open<'_> = &|_| panic!("no sealed entry");
        let chain = ChainRef::default_chain();
        let reads = &mut Within(held);
        open_through(open, &signer(), &chain, marks, (seq, &hash), reads, stop)
    }

    /// A run gives up between two entries when it is told to, and opens the rest later.
    #[test]
    fn a_run_stops_when_it_is_told_to() {
        let mut held = chain_of(&[1, 2, 3].map(Uuid::from_u128));
        let marks = Marks::default();
        let asked = std::cell::Cell::new(0);
        let stop = || asked.replace(asked.get() + 1) == 1;
        let stopped = run(&mut held, &marks, &stop);
        assert!(
            matches!(
                stopped,
                Err(NotOpened::Failed(AuditError::Sealing {
                    kind: SealingFault::Unavailable,
                    ..
                }))
            ),
            "{stopped:?}"
        );
        assert_eq!(asked.get(), 2);
        run(&mut held, &marks, &|| false).unwrap();
    }

    /// The entry itself is the one that holds its record id: an index that knows only the
    /// first of two hides no copy.
    #[test]
    fn a_copy_that_the_index_does_not_know_is_refused() {
        let mut held = chain_of(&[1, 2, 1].map(Uuid::from_u128));
        let found = run(&mut held, &Marks::default(), &|| false);
        assert!(
            matches!(found, Err(NotOpened::Refused { seq: 3, why }) if why == refusal::TWICE),
            "{found:?}"
        );
    }

    /// An anchor moves the place this process stopped at only with a checkpoint past that
    /// place: a file can be given an anchor.
    #[test]
    fn an_anchor_alone_does_not_move_a_run() {
        // The second entry is a copy, which no run passes.
        let mut held = chain_of(&[1, 1, 3].map(Uuid::from_u128));
        let mut first = held.clone();
        first.entries.split_off(&2);
        let marks = Marks::default();
        run(&mut first, &marks, &|| false).unwrap();
        let hash = held.entries[&2].0.entry_hash.clone();
        held.anchors.insert(
            2,
            crate::prune::StoredAnchor {
                anchor: crate::checkpoint::Anchor {
                    through_seq: 2,
                    through_hash: hash,
                    prune_seq: 3,
                    prune_entry_hash: "ab".repeat(32),
                    previous_through_seq: None,
                    archive_sha256: None,
                    at: "2026-12-10T09:00:00Z".into(),
                    kid: "k".into(),
                    signature: "s".into(),
                    tenant: None,
                },
                state: crate::prune::AnchorState::Done,
                shipped_at: None,
            },
        );
        let found = run(&mut held, &marks, &|| false);
        assert!(
            matches!(found, Err(NotOpened::Refused { seq: 2, .. })),
            "{found:?}"
        );
        run(&mut held, &Marks::default(), &|| false).unwrap();
    }

    fn corrupt_at(r: Result<impl std::fmt::Debug, NotOpened>) -> (u64, String) {
        match r {
            Err(NotOpened::Failed(AuditError::Corrupt { seq, detail })) => (seq, detail),
            r => panic!("{r:?}"),
        }
    }

    /// An entry of the run is the next one of its chain, hashes, and links to the one before.
    #[test]
    fn a_run_takes_the_next_entry_of_its_chain_only() {
        let acme = TenantId::parse("acme").unwrap();
        let chain = ChainRef::of(&acme);
        let next = |prev: Option<&AuditEntry>, tenant: &str| {
            let mut r = denial(Uuid::new_v4());
            r.tenant = Some(tenant.into());
            AuditEntry::next_in(&chain, prev, r)
        };
        let first = next(None, "acme");
        let second = next(Some(&first), "acme");
        let at = |e: &AuditEntry| Mark {
            form: ChainMeta::NATIVE,
            seq: e.seq,
            hash: e.entry_hash.clone(),
            sealed: AfterSealed::default(),
        };
        let run = |mark: &Mark, e: &AuditEntry| {
            opened(&|_| panic!("no sealed entry"), &chain, mark, e, None)
        };
        assert_eq!(run(&at(&first), &second).unwrap(), at(&second));

        let other = next(None, "acme");
        let unlinked = next(Some(&other), "acme");
        let e = corrupt_at(run(&at(&first), &unlinked));
        assert_eq!(e, (2, fault::LINK.into()));
        let mut changed = second.clone();
        changed.record.reason = "policy_allow".into();
        assert_eq!(
            corrupt_at(run(&at(&first), &changed)),
            (2, fault::HASH.into())
        );
        let gap = next(Some(&second), "acme");
        assert_eq!(
            corrupt_at(run(&at(&first), &gap)),
            (2, fault::MISSING.into())
        );
        let foreign = next(Some(&first), "globex");
        assert_eq!(
            corrupt_at(run(&at(&first), &foreign)),
            (2, fault::TENANT.into())
        );
    }

    /// The run ends at the entry to sign, by its hash: another entry in its place is not it.
    #[test]
    fn a_run_ends_at_the_entry_to_sign() {
        let mut held = chain_of(&[1, 2, 3].map(Uuid::from_u128));
        let hash = held.entries[&3].0.entry_hash.clone();
        let (chain, marks) = (ChainRef::default_chain(), Marks::default());
        let mut to = |hash: &str| {
            let open: Open<'_> = &|_| panic!("no sealed entry");
            let reads = &mut Within(&mut held);
            let stop = &|| false;
            open_through(open, &signer(), &chain, &marks, (3, hash), reads, stop)
        };
        to(&hash).unwrap();
        assert_eq!(corrupt_at(to(&"cd".repeat(32))), (3, fault::CHANGED.into()));
    }
}

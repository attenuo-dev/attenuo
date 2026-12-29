//! The audit store's traits: what the server asks of the audit log beyond [`AuditSink`].
//!
//! [`AuditSink`] is the hash chain every sink keeps: append, head, range and verify. The file
//! store also answers queries, signs checkpoints, prunes behind signed anchors and keeps the
//! cursors of `[[audit.export]]`. Those are split into three traits, so that the server reaches
//! the log only through traits and a second backend can implement them:
//!
//! - [`AuditLog`]: the queries, the signed checkpoints and their signer, the signed verify, and
//!   the append that may use the checkpoint slack.
//! - [`AuditRetention`]: pruning behind a signed anchor (ADR-0015) and the anchors themselves.
//! - [`AuditExportCursors`]: the cursor of each `[[audit.export]]` sink (ADR-0036).
//!
//! [`AuditStore`] is all three together, implemented for every type that implements them, so
//! the server holds one `Arc<dyn AuditStore>`. [`SqliteAudit`] implements every trait. Calling
//! a method on a concrete store needs the trait that declares it in scope; on a
//! `dyn AuditStore` every method is available. What only a SQLite file has (the WAL
//! checkpointer's figures, the file's size, the schema version) stays on [`SqliteAudit`].

use std::time::Instant;

use attenuo_core::{DecisionRecord, LeaseId};
use serde_json::Value;
use time::OffsetDateTime;

use crate::chains::AuditChainsIn;
use crate::checkpoint::{Checkpoint, CheckpointKeys, SignedVerifyReport};
use crate::error::AuditError;
use crate::export::RecordFilter;
use crate::log::{AuditEntry, AuditSink};
#[cfg(doc)]
use crate::prune::PruneGuard;
use crate::prune::{
    PlanBound, PruneExpect, PruneLimits, PruneOutcome, PrunePlan, PruneStep, StoredAnchor,
};
use crate::query::{EntryFilter, Order};
use crate::record_seal::PageEntry;
#[cfg(doc)]
use crate::sqlite::{slack_eligible, SqliteAudit};
use crate::sqlite::{ExportCursor, ExportProgress, ExportSinkSpec};

/// A swap of the checkpoint signer that waited already and is not done yet
/// ([`AuditLog::prepare_checkpoint_signer`]): [`commit`](Self::commit) swaps without waiting,
/// and dropping it swaps nothing.
pub struct SignerSwap<'a> {
    commit: Box<dyn FnOnce() -> Result<String, AuditError> + 'a>,
}

impl std::fmt::Debug for SignerSwap<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignerSwap").finish_non_exhaustive()
    }
}

impl<'a> SignerSwap<'a> {
    /// A swap that `commit` makes.
    pub fn new(commit: impl FnOnce() -> Result<String, AuditError> + 'a) -> Self {
        Self {
            commit: Box::new(commit),
        }
    }

    /// Put the new signer in force; returns the `kid` of the one it replaces.
    ///
    /// # Errors
    ///
    /// As [`AuditLog::set_checkpoint_signer`].
    pub fn commit(self) -> Result<String, AuditError> {
        (self.commit)()
    }
}

/// The audit log: [`AuditSink`] plus the queries, the signed checkpoints and the signed
/// verify that the server's admin routes and timers use.
///
/// # Errors
///
/// Store faults are listed on [`AuditSink`].
pub trait AuditLog: AuditSink {
    /// [`AuditSink::append_synced`] of the record of a defensive or recovery action that has
    /// already taken effect (an operator's lease revocation, keys reload, or a reload that only
    /// removes or narrows entries, [`slack_eligible`]). Checkpoints are signed after the
    /// commit, off the write lock. An ordinary record is refused once the log holds
    /// [`ordinary_tail_limit`](crate::ordinary_tail_limit)`(every) - 1` entries past its newest
    /// checkpoint and the signer cannot catch up within the signing budget; such a record is
    /// still written up to [`slack_tail_limit`](crate::slack_tail_limit)`(every) - 1` entries
    /// past it. The signer checkpoints the head as soon as it answers again. Any other record,
    /// and any record past the slack, fails as with [`AuditSink::append`], but for the few
    /// that are held to no bound ([`held_to_no_bound`](crate::held_to_no_bound)). Only the
    /// server's admin routes of those actions call this: nothing an agent or an unauthenticated
    /// caller can cause may use the slack, but for the record of an encrypted tenant's key taken
    /// into use, which the store appends itself ([`crate::record_seal`]).
    ///
    /// # Errors
    ///
    /// As [`AuditSink::append_synced`].
    fn append_with_slack(&self, record: DecisionRecord) -> Result<AuditEntry, AuditError>;

    /// Sign the checkpoints and anchors made from now on with `signer` instead of the one
    /// given to [`SqliteAudit::with_checkpointing`] (a key rotation). What is already signed
    /// is kept as it is: each checkpoint and anchor names its own `kid`, so the old ones verify
    /// as long as their key stays in the verifying set. The swap waits for a transaction that
    /// is storing a checkpoint or an anchor to commit (it holds the key from its `kid` check to
    /// its commit), so nothing signed by the old key is stored after the swap returns: a
    /// signature that is under way with the old key is not stored, and the checkpoint is
    /// signed again with the new one. Returns the `kid` of the signer it replaces.
    ///
    /// # Errors
    ///
    /// [`AuditError::NoCheckpointSigner`] when [`SqliteAudit::with_checkpointing`] was not
    /// called.
    fn set_checkpoint_signer(
        &self,
        signer: attenuo_token::DetachedSigner,
    ) -> Result<String, AuditError>;

    /// The `kid` of the key that signs checkpoints and anchors now; `None` without
    /// [`SqliteAudit::with_checkpointing`].
    fn checkpoint_signer_kid(&self) -> Option<String>;

    /// [`prepare_checkpoint_signer`](Self::prepare_checkpoint_signer), then
    /// [`SignerSwap::commit`] at once: [`set_checkpoint_signer`](Self::set_checkpoint_signer)
    /// in two steps. The first waits (for a transaction that is storing a checkpoint or an
    /// anchor) and the second does not, so a caller can wait before it takes a lock of its own
    /// and swap under that lock. Until the swap is committed or dropped, no checkpoint or
    /// anchor is stored. The default puts nothing on hold and swaps at the commit.
    ///
    /// # Errors
    ///
    /// As [`set_checkpoint_signer`](Self::set_checkpoint_signer).
    fn prepare_checkpoint_signer(
        &self,
        signer: attenuo_token::DetachedSigner,
    ) -> Result<SignerSwap<'_>, AuditError> {
        Ok(SignerSwap::new(move || self.set_checkpoint_signer(signer)))
    }

    /// What the handle would trust for the checkpoints and anchors it reads after the keys
    /// file changed to `keys` (the server's verifying set after a keys reload: the current key
    /// and the previous ones the file lists), read from the log now and put in force by
    /// [`apply_checkpoint_trust`](Self::apply_checkpoint_trust), which reads nothing:
    ///
    /// - every key of `keys` is trusted, for every seq;
    /// - a key trusted now that `keys` leaves out stays trusted only for the rows that exist
    ///   now: when a checkpoint or an anchor it signed is in the log, its ceiling is the
    ///   highest seq of those (an anchor counts at its prune record's seq), and a row it signs
    ///   above that counts as unsigned. A ceiling above 0 that it had already is never raised (a 0
    ///   says only when the key was dropped). When it signed
    ///   nothing the log holds, it is no longer trusted;
    /// - the handle's own checkpoint signer is added when the plan is put in force.
    ///
    /// So whoever holds a dropped key cannot keep it trusted by inserting new rows signed
    /// with it, on this handle. The ceiling lives in this handle only: it is for a reload on
    /// the node that leads and trusted the key until then. A handle opened later from the same
    /// keys does not know the dropped key at all, and counts its old rows as unsigned too; a
    /// node that takes over plans with
    /// [`listed_checkpoint_trust`](Self::listed_checkpoint_trust), the same as a handle opened
    /// then, since rows inserted after another node dropped the key would set its ceiling here.
    ///
    /// Where a checkpoint that does not verify counts as unsigned (Postgres,
    /// `with_trusted_keys`), a node that never learned a key another node signed with takes
    /// that node's checkpoints for unsigned rows, and its signer then refuses the seqs they
    /// hold. The default plans nothing: the SQLite and memory logs keep every checkpoint row
    /// as signed and check signatures only in `verify`.
    ///
    /// # Errors
    ///
    /// A store fault, or more rows naming a trusted key than the scan reads before it finds
    /// one that verifies (fail closed: nothing is planned, and the caller changes nothing).
    fn plan_checkpoint_trust(
        &self,
        keys: &crate::CheckpointKeys,
    ) -> Result<crate::CheckpointTrust, AuditError> {
        let _ = keys;
        Ok(crate::CheckpointTrust::default())
    }

    /// What a handle opened now from `keys` would trust: every key of `keys`, for every seq
    /// (the handle's own checkpoint signer is added when it is put in force with
    /// [`apply_checkpoint_trust`](Self::apply_checkpoint_trust)), and a key `keys` leaves out
    /// only up to a ceiling a leader stored when it dropped the key, in a row signed by a key
    /// `keys` lists (Postgres). No ceiling is derived from the audit rows: for a node that
    /// takes over, rows read when another node may have dropped the key long before would
    /// set it too high. A key with no such stored row is not trusted at all. The default
    /// plans nothing, as [`plan_checkpoint_trust`] does.
    ///
    /// # Errors
    ///
    /// A store fault reading the stored ceilings: nothing is planned.
    ///
    /// [`plan_checkpoint_trust`]: Self::plan_checkpoint_trust
    fn listed_checkpoint_trust(
        &self,
        keys: &crate::CheckpointKeys,
    ) -> Result<crate::CheckpointTrust, AuditError> {
        let _ = keys;
        Ok(crate::CheckpointTrust::default())
    }

    /// Put `plan` in force, reading nothing. A plan from
    /// [`plan_checkpoint_trust`](Self::plan_checkpoint_trust) is checked against what is
    /// trusted at this time: a key it keeps under a ceiling that is no longer trusted stays
    /// out, a ceiling above 0 is never raised, and the handle's own checkpoint signer is trusted for
    /// every seq. A plan from [`checkpoint_trust`](Self::checkpoint_trust) is put in force as
    /// it is (a put back). The default does nothing.
    fn apply_checkpoint_trust(&self, plan: crate::CheckpointTrust) {
        let _ = plan;
    }

    /// What the handle trusts now, to put back later with
    /// [`apply_checkpoint_trust`](Self::apply_checkpoint_trust) exactly as it is. The default
    /// is empty.
    fn checkpoint_trust(&self) -> crate::CheckpointTrust {
        crate::CheckpointTrust::default()
    }

    /// [`plan_checkpoint_trust`](Self::plan_checkpoint_trust), then
    /// [`apply_checkpoint_trust`](Self::apply_checkpoint_trust) of that plan.
    ///
    /// # Errors
    ///
    /// As [`plan_checkpoint_trust`](Self::plan_checkpoint_trust): then nothing changes.
    fn trust_checkpoint_keys(&self, keys: &crate::CheckpointKeys) -> Result<(), AuditError> {
        let plan = self.plan_checkpoint_trust(keys)?;
        self.apply_checkpoint_trust(plan);
        Ok(())
    }

    /// The `kid`s that signed a checkpoint or an anchor this log still holds (a checkpoint
    /// pruned with its entries is not counted), in order. A key whose `kid` is listed must stay
    /// in the verifying set (the JWKS) for `audit verify` to pass. On a store's own log this
    /// covers the chains of every tenant too, since the store's signer signs them all; on a
    /// tenant's handle ([`TenantScoped`](crate::TenantScoped)) only that tenant's chain.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the log's lock, or
    /// [`AuditError::Database`] when the query fails.
    fn signing_kids(&self) -> Result<std::collections::BTreeSet<String>, AuditError>;

    /// The signed checkpoint of the current head, creating it if the head has none yet. Asking
    /// twice without an append in between returns the same checkpoint. The request goes to the
    /// checkpoint signer's thread and waits at most [`SIGNING_BUDGET`](crate::SIGNING_BUDGET)
    /// for its pass; no write waits on it. When appends move the head meanwhile, the
    /// checkpoint returned may be of a later head.
    ///
    /// # Errors
    ///
    /// [`AuditError::NoCheckpointSigner`] when [`SqliteAudit::with_checkpointing`] was not
    /// called, [`AuditError::Signer`] when the signer gave no usable signature or none within
    /// the budget, [`AuditError::Corrupt`] when a stored checkpoint at the head's seq disagrees
    /// with the log (nothing is signed over a conflict), [`AuditError::TimeFormat`] when `now`
    /// cannot be written as RFC 3339, or [`AuditError::Poisoned`] when a writer panicked holding
    /// the log's lock, [`AuditError::Storage`] or [`AuditError::Database`] when the signed
    /// checkpoint cannot be stored.
    fn checkpoint_signed(&self, now: OffsetDateTime) -> Result<Checkpoint, AuditError>;

    /// Checkpoint the head only if it has advanced past the newest checkpoint; `None` when
    /// there is nothing new to sign (or the log is empty). The timer behind
    /// `[audit] checkpoint_interval_seconds` calls this.
    ///
    /// # Errors
    ///
    /// As [`checkpoint_signed`](Self::checkpoint_signed), plus [`AuditError::Database`] when the head
    /// or newest checkpoint cannot be read. Nothing new to sign is `Ok(None)`.
    fn checkpoint_if_new(&self, now: OffsetDateTime) -> Result<Option<Checkpoint>, AuditError>;

    /// Sign every checkpoint the log owes now (its boundary, a prune record) and wait for it,
    /// at most the signing budget. Checkpoints are signed after the commit, off the write
    /// lock, so an append returns before its checkpoint exists; tests and tools that need the
    /// checkpoints of what they just appended call this. The server never waits for it. `Ok`
    /// for a log that signs no checkpoints.
    ///
    /// # Errors
    ///
    /// [`AuditError::Signer`] when the signer gave no usable signature, or none within the
    /// budget; [`AuditError::Corrupt`] when the log does not hold together where a checkpoint
    /// is owed; [`AuditError::Storage`] when the signatures could not be stored.
    fn settle_checkpoints(&self) -> Result<(), AuditError>;

    /// Checkpoints with `from <= seq <= to`, ascending.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the log's lock, or
    /// [`AuditError::Database`] when the query fails or a row has the wrong shape.
    fn checkpoints_between(&self, from: u64, to: u64) -> Result<Vec<Checkpoint>, AuditError>;

    /// Up to `limit` stored checkpoints with `seq < before`, newest first. It only reads:
    /// unlike [`checkpoint_signed`](Self::checkpoint_signed) it never signs one.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the log's lock, or
    /// [`AuditError::Database`] when the query fails or a row has the wrong shape.
    fn checkpoints_before(&self, before: u64, limit: usize) -> Result<Vec<Checkpoint>, AuditError>;

    /// The oldest stored checkpoint at or after `seq`: the first one whose signature covers
    /// the entry at `seq` through the hash chain. It is read as stored, not verified;
    /// [`verify_chain_signed`](Self::verify_chain_signed) checks signatures.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the log's lock, or
    /// [`AuditError::Database`] when the query fails or a row has the wrong shape. A seq past
    /// `i64::MAX` or past the newest checkpoint is `Ok(None)`.
    fn checkpoint_covering(&self, seq: u64) -> Result<Option<Checkpoint>, AuditError>;

    /// Walk the chain and verify every stored checkpoint against `keys`.
    ///
    /// The walk must cover the log as it was when the call began, one consistent view:
    /// appends made meanwhile are neither walked nor waited for, and are not held up. The
    /// SQLite store reads in one read transaction on its reader connection (see "Reads" on
    /// [`SqliteAudit`]).
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the log's lock,
    /// [`AuditError::Database`] when a query fails, or a fault decoding an entry other than a corrupt
    /// one. A corrupt entry, a broken chain and a bad checkpoint are reported in the
    /// [`SignedVerifyReport`], not as errors.
    fn verify_chain_signed(&self, keys: &CheckpointKeys) -> Result<SignedVerifyReport, AuditError>;

    /// The record of `entry`, an entry read from this log: as it is when the entry is in the
    /// clear, and opened when it is sealed ([`AuditEntry::is_sealed`]), checked against the
    /// entry's clear header. A read that is to show what a sealed entry
    /// holds goes through here.
    ///
    /// It says what the envelope holds, not that the entry is where it belongs in the chain:
    /// that is for the signer and the verifiers.
    ///
    /// It may ask a key service and wait for it, so no lock of the caller's may be held. The
    /// store holds none of its own and has no transaction open.
    ///
    /// # Errors
    ///
    /// [`AuditError::Sealing`] for a sealed entry: of kind
    /// [`Unavailable`](crate::SealingFault::Unavailable) when its keys cannot be had now, of
    /// kind [`Withdrawn`](crate::SealingFault::Withdrawn) when the tenant's key was withdrawn, of
    /// kind [`KeyRefused`](crate::SealingFault::KeyRefused) when the key service refuses the one
    /// key of this entry, whose row may be damaged, and of kind
    /// [`Refused`](crate::SealingFault::Refused) when the log has no keys for the chain or the
    /// entry does not open under them. Only the first can pass by itself. A store fault or
    /// [`AuditError::Corrupt`], when a key's row, or its record in the chain, is read.
    fn open_entry(&self, entry: &AuditEntry) -> Result<DecisionRecord, AuditError>;

    /// Whether an entry with `from <= seq <= through` is sealed ([`AuditEntry::is_sealed`]). It
    /// picks the format of an export or archive of that range
    /// ([`ExportHeader::with_sealed`](crate::ExportHeader::with_sealed)), so it goes by the
    /// stored rows alone: the same range gives the same answer at any time, until it is
    /// pruned. Ask it of a range above the newest anchor. A `through` past the head stands for
    /// the head.
    ///
    /// No row is read while the store's `min_reader_version` is below the format of sealed
    /// records, as in every store without customer-held keys. Else the rows are looked at from
    /// the newest on, until a sealed one is found.
    ///
    /// # Errors
    ///
    /// A store fault.
    fn holds_sealed(&self, from: u64, through: u64) -> Result<bool, AuditError>;

    /// The records of `entries`, entries read from this log that one answer is to show: as
    /// [`open_entry`](Self::open_entry) for each, within bounds that hold for all of them, in
    /// their order. A key service is asked until `until`, or not at all with `None`, and no more
    /// often than the keys of the chain allow for one answer; entries whose keys were not asked
    /// for are [`NotAsked`](PageEntry::NotAsked). An entry whose hash does not fit it is not
    /// opened. That an entry does not open is no error.
    ///
    /// No lock of the caller's may be held, as for [`open_entry`](Self::open_entry).
    ///
    /// # Errors
    ///
    /// A store fault or [`AuditError::Corrupt`], when a key's row, or its record in the chain,
    /// is read.
    fn open_page(
        &self,
        entries: &[AuditEntry],
        until: Option<Instant>,
    ) -> Result<Vec<PageEntry>, AuditError>;

    /// Whether this log seals the records it writes to its chain, under a key a customer holds:
    /// whether it was given the keys of the chain's tenant. Answered from memory.
    fn seals_records(&self) -> bool;

    /// Up to `limit` entries with `from_seq <= seq <= to_seq` that match `filter`, in order.
    /// An empty filter is the same as [`AuditSink::range`] bounded by `to_seq`.
    ///
    /// # Errors
    ///
    /// As [`entries_matching`](Self::entries_matching).
    fn range_filtered(
        &self,
        from_seq: u64,
        to_seq: u64,
        filter: &RecordFilter,
        limit: usize,
    ) -> Result<Vec<AuditEntry>, AuditError>;

    /// Up to `limit` entries with `lo <= seq <= hi` that match `filter`, in `order`.
    ///
    /// Fewer than `limit` entries means the whole window was read. A full page stops at its
    /// last entry, so the next page in the same direction starts just past that entry's seq.
    ///
    /// A store may narrow the rows first by whatever it indexes, but only as a first cut:
    /// every entry it returns must be decoded, checked against the record it stored, and
    /// pass [`EntryFilter::matches`]. In a sealed entry the subject, the agents, the server and
    /// the tool are keyed tags: there each of the four passes with one of the tags
    /// [`RecordSealer::record_tags`](crate::record_seal::RecordSealer::record_tags) gives. The
    /// tags are asked for before the rows are read and before the store takes a lock, so in a
    /// sealed log `hi` should be a head read before the call: past it, an entry another process
    /// seals under a new key meanwhile can be missed. A long scan must hold up neither appends
    /// nor other reads for long. The cost grows with the window, not the page: callers bound
    /// the window.
    ///
    /// The SQLite store narrows rows by the `seq` range (the primary key) and by the
    /// denormalized columns, compared as they are, never as patterns. `agent` and `lease` live in
    /// JSON array columns and are found with a `LIKE` on the element as a quoted JSON string,
    /// with its `%`, `_` and `\` escaped, so `l1` does not match `l10`. The time window is
    /// compared with `julianday` and a one-second margin. Every row the SQL returns is
    /// cross-checked against `record_json`. Rows are read on the reader connection (see
    /// "Reads" on [`SqliteAudit`]) in batches of `limit`, and its lock is released between
    /// batches.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the log's lock,
    /// [`AuditError::Database`] when a query fails, [`AuditError::Corrupt`] when a row cannot be
    /// decoded or disagrees with its `record_json`, [`AuditError::Serde`] or
    /// [`AuditError::TimeFormat`] when a filter value cannot be encoded for the query, and
    /// [`AuditError::Sealing`] when a key of a sealed log that the filter needs cannot be had.
    fn entries_matching(
        &self,
        lo: u64,
        hi: u64,
        filter: &EntryFilter,
        order: Order,
        limit: usize,
    ) -> Result<Vec<AuditEntry>, AuditError>;

    /// The entry at `seq`, if there is one.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the log's lock,
    /// [`AuditError::Database`] when the query fails, or [`AuditError::Corrupt`] when the row cannot
    /// be decoded. A seq with no entry, or one past `i64::MAX`, is `Ok(None)`.
    fn entry_at(&self, seq: u64) -> Result<Option<AuditEntry>, AuditError>;

    /// The entry whose record has id `id` (the hyphenated lower-case UUID that proxy denials
    /// and AuthZEN answers return as `decision_id`), if there is one. Uses the
    /// `audit_record_id_idx` expression index.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the log's lock,
    /// [`AuditError::Database`] when the query fails, or [`AuditError::Corrupt`] when a row cannot be
    /// decoded. An unknown id is `Ok(None)`.
    fn entry_by_record_id(&self, id: &str) -> Result<Option<AuditEntry>, AuditError>;

    /// The first entry after `after` (`seq > after`) of `kind` with this `tool` and
    /// `decision`, if any. For questions such as "was the policy reloaded after this
    /// decision?" (kind `admin`, tool `admin.policies.reload`, `allow`). It reads through the
    /// `kind` index, so it stays cheap on a long log as long as that kind is rare.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the log's lock,
    /// [`AuditError::Database`] when the query fails, or [`AuditError::Corrupt`] when the row cannot
    /// be decoded; [`AuditError::Sealing`] as for [`entries_matching`](Self::entries_matching).
    fn first_entry_after(
        &self,
        after: u64,
        kind: attenuo_core::RecordKind,
        tool: &str,
        decision: &attenuo_core::Decision,
    ) -> Result<Option<AuditEntry>, AuditError>;

    /// The issuance record (kind `root_token` or `exchange`) of each lease in `leases`, all of
    /// which belong to the chain `chain_id`. The issuance of a hop is the record whose last
    /// lease is that hop's, so its last agent is the agent the lease was issued to. Leases
    /// with no such record are absent from the result; if a lease has several, the earliest
    /// wins.
    ///
    /// Reads through the `chain_id` index and decodes only that chain's issuance records, so
    /// the cost grows with the chain, not the log.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the log's lock,
    /// [`AuditError::Database`] when the query fails, or [`AuditError::Corrupt`] when one of the
    /// chain's issuance rows cannot be decoded.
    fn issuance_records(
        &self,
        chain_id: &str,
        leases: &[&LeaseId],
    ) -> Result<Vec<AuditEntry>, AuditError>;

    /// Move what is committed into the store's main storage now, as a last step before the
    /// process exits: the server calls it once more after draining at shutdown. `None` for a
    /// store that has nothing to move. The SQLite store checkpoints the WAL into the database
    /// file and truncates it ([`SqliteAudit::checkpoint_wal`]), waiting up to the busy timeout
    /// for the locks that takes; dropping that store does it too.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the log's lock, or
    /// [`AuditError::Database`] when the step fails, including when its locks are not free in
    /// time. A store with nothing to move is `Ok(None)`.
    fn flush_storage(&self) -> Result<Option<StorageFlush>, AuditError>;
}

/// What [`AuditLog::flush_storage`] did.
///
/// `Debug` prints the store's own report as the store wrote it (for the SQLite store, its
/// [`WalCheckpoint`](crate::WalCheckpoint) figures), so a log line about an incomplete flush
/// names what was left.
#[derive(Clone, PartialEq, Eq)]
pub struct StorageFlush {
    complete: bool,
    report: String,
}

impl StorageFlush {
    /// A flush that moved everything (`complete`) or left something behind, with the store's
    /// own report of it.
    pub fn new(complete: bool, report: impl Into<String>) -> Self {
        Self {
            complete,
            report: report.into(),
        }
    }

    /// Everything committed is in the main storage.
    pub fn complete(&self) -> bool {
        self.complete
    }

    /// The store's own report, as [`Debug`](std::fmt::Debug) prints it.
    pub fn report(&self) -> &str {
        &self.report
    }
}

impl std::fmt::Debug for StorageFlush {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.report)
    }
}

/// Pruning the oldest entries of the log behind a signed anchor (ADR-0015), and the anchors.
///
/// # Errors
///
/// Store faults are listed on [`AuditSink`].
pub trait AuditRetention: Send + Sync {
    /// The last seq pruned (the newest anchor's `through_seq`), or `None` for a log never
    /// pruned.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the log's lock, or
    /// [`AuditError::Database`] when the query fails.
    fn pruned_through(&self) -> Result<Option<u64>, AuditError>;

    /// The first seq every read starts at: one above [`pruned_through`](Self::pruned_through),
    /// 1 for a log never pruned.
    ///
    /// # Errors
    ///
    /// As [`pruned_through`](Self::pruned_through).
    fn first_retained_seq(&self) -> Result<u64, AuditError>;

    /// The newest anchor and its state, if the log was ever pruned.
    ///
    /// # Errors
    ///
    /// As [`pruned_through`](Self::pruned_through).
    fn newest_anchor(&self) -> Result<Option<StoredAnchor>, AuditError>;

    /// Up to `limit` anchors with `through_seq < before`, newest first.
    ///
    /// # Errors
    ///
    /// As [`pruned_through`](Self::pruned_through).
    fn anchors_before(&self, before: u64, limit: usize) -> Result<Vec<StoredAnchor>, AuditError>;

    /// The anchors `[audit.sink]` has not delivered yet (`shipped_at` null), oldest first: the
    /// server queues them again at start-up, but for those of an imported section, which are
    /// the source store's.
    ///
    /// # Errors
    ///
    /// As [`pruned_through`](Self::pruned_through).
    fn unshipped_anchors(&self) -> Result<Vec<StoredAnchor>, AuditError>;

    /// Record that `[audit.sink]` delivered the anchor through `through_seq` at `at`. Only the
    /// first delivery is kept; an unknown anchor changes nothing. `shipped_at` is not signed:
    /// it only drives the re-queueing and the `sink_behind` guard.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the log's lock, or
    /// [`AuditError::Database`] when the update fails.
    fn mark_anchor_shipped(&self, through_seq: u64, at: OffsetDateTime) -> Result<(), AuditError>;

    /// The largest boundary the guards allow at or below `bound` (see [`PrunePlan`]). Reads
    /// only. A log with nothing to prune answers `through: None`.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the log's lock,
    /// [`AuditError::Database`] when a query fails, and [`AuditError::TimeParse`] when a stored
    /// time does not parse.
    fn prune_plan(&self, bound: PlanBound, limits: &PruneLimits) -> Result<PrunePlan, AuditError>;

    /// Prune the log through `through`, as [`SqliteAudit::prune_through`] does, refusing with
    /// [`PruneGuard::ArchiveMismatch`] unless the archive `expect` describes is the prefix the
    /// prune removes: `expect.from` is the first retained seq and `expect.through_hash` the
    /// entry hash at `through`, both checked atomically with the prune (the SQLite store checks
    /// them inside the prune's transaction). A repeat of a request that
    /// succeeded compares them with the stored anchor (`previous_through_seq + 1`, or 1, and
    /// `through_hash`). `record` builds the prune record from the prune's arguments; it is
    /// called at most once.
    ///
    /// # Errors
    ///
    /// As [`SqliteAudit::prune_through`], and [`AuditError::PruneRefused`] with
    /// [`PruneGuard::ArchiveMismatch`].
    fn prune_through_expecting(
        &self,
        through: u64,
        archive_sha256: Option<String>,
        expect: &PruneExpect,
        limits: &PruneLimits,
        record: &dyn Fn(&Value) -> DecisionRecord,
    ) -> Result<PruneOutcome, AuditError>;

    /// Verify the part of the log a prune through `through` removes, before an automatic
    /// prune makes it (`[audit.retention] prune = "auto"`), as
    /// [`AuditLog::verify_chain_signed`] does for the whole log but stopping at `through`:
    /// from the newest anchor (or genesis) the chain, every stored checkpoint up to there, and
    /// the anchors. When the newest anchor's prune record lies above `through`, the walk goes
    /// on to it, so that the anchor is checked whole. Reads only, and must not hold up appends
    /// (the SQLite store reads on its reader connection).
    ///
    /// The prefix is safe to prune when the report is `ok`, its `last_signed_seq` is at least
    /// `through` (a checkpoint at or past it verified) and its `pruned_through` is the log's
    /// boundary.
    ///
    /// # Errors
    ///
    /// As [`AuditLog::verify_chain_signed`].
    fn verify_retained_through(
        &self,
        through: u64,
        keys: &CheckpointKeys,
    ) -> Result<SignedVerifyReport, AuditError>;

    /// Write the export of `from..=through` to `out`, a page of entries at a time, in the
    /// format of `GET /admin/audit/export` (the same [`header_line`](crate::header_line),
    /// [`entry_line`](crate::entry_line) and [`checkpoint_line`](crate::checkpoint_line)):
    /// the header (with the newest anchor when `from` is the first retained seq), the
    /// entries, then the checkpoints inside the range. `exported_at` goes in the header as
    /// given, so two writes of the same range with the same `exported_at` give the same
    /// bytes. Answers the number of entries written.
    ///
    /// # Errors
    ///
    /// [`AuditError::Export`] when `from` is 0, `through` is below `from` or above the head,
    /// `from` is at or below a prune's boundary, or a prune commits while the export is
    /// written (the rows it covers would be missing); [`AuditError::Storage`] when `out`
    /// fails; and the errors of the reads.
    fn write_export(
        &self,
        from: u64,
        through: u64,
        exported_at: String,
        out: &mut dyn std::io::Write,
    ) -> Result<u64, AuditError>;

    /// One batch of the deletes of the prune that is `deleting`, if any: at most
    /// `batch_rows` entries at or below its boundary. Each batch must be atomic and short, so
    /// that appends wait little; the SQLite store runs it as one transaction under the file's
    /// write gate. The batch that finds no more rows also deletes the checkpoints below the
    /// boundary (the one at it stays) and sets the anchor `done`. Safe to call at any time
    /// and after a restart: the state of the prune is kept in the store.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the log's lock, or
    /// [`AuditError::Database`] when the transaction fails (it rolls back; the next call
    /// retries).
    fn prune_step(&self, batch_rows: usize) -> Result<PruneStep, AuditError>;
}

/// The cursor of each `[[audit.export]]` sink (ADR-0036): where it is, what is in flight,
/// and how far it holds a prune back.
///
/// # Errors
///
/// Store faults are listed on [`AuditSink`].
pub trait AuditExportCursors: Send + Sync {
    /// Register the configured sinks: create a row for each new one (at the first retained
    /// record, or after the head, as its `start` says), set each one's `max_lag_records` and
    /// mark it active, and mark every other row inactive. All of it or nothing; the SQLite
    /// store uses one transaction under the write gate. Returns every row, oldest name first.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the log's lock,
    /// [`AuditError::Database`] when a statement or the commit fails (nothing changes then),
    /// [`AuditError::TimeFormat`] when `now` cannot be written, and [`AuditError::Storage`]
    /// for a `max_lag_records` above `i64::MAX`.
    fn export_register(
        &self,
        sinks: &[ExportSinkSpec],
        now: OffsetDateTime,
    ) -> Result<Vec<ExportCursor>, AuditError>;

    /// The cursor of sink `name`, if it has a row.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the log's lock, or
    /// [`AuditError::Database`] when the query fails.
    fn export_cursor(&self, name: &str) -> Result<Option<ExportCursor>, AuditError>;

    /// Every cursor row, active or not, by name.
    ///
    /// # Errors
    ///
    /// As [`export_cursor`](Self::export_cursor).
    fn export_cursors(&self) -> Result<Vec<ExportCursor>, AuditError>;

    /// Before a batch of sink `name` through `through` is sent: record `through` as in
    /// flight, then make every record of the batch, and the mark, durable before this
    /// returns, so that they are on stable storage before the batch leaves the host. The
    /// SQLite store syncs its WAL with no lock held.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the log's lock,
    /// [`AuditError::Database`] when the write or the commit fails, and
    /// [`AuditError::Storage`] when the sink has no row or the sync fails (the batch is then
    /// not sent).
    fn export_mark_inflight(&self, name: &str, through: u64) -> Result<(), AuditError>;

    /// The blind key of sink `name`: 32 random bytes made when its row was created, kept in
    /// the row and never shown (not in [`ExportCursor`], the status or a log). With
    /// `omit_arguments` the sink sends HMAC-SHA256 of each hash under it instead of the hash,
    /// so a receiver cannot test guesses at the omitted members against `entry_hash`. `None`
    /// when the sink has no row.
    ///
    /// # Errors
    ///
    /// As [`export_cursor`](Self::export_cursor), and [`AuditError::Storage`] for a stored key
    /// that is not 32 bytes.
    fn export_blind_key(&self, name: &str) -> Result<Option<[u8; 32]>, AuditError>;

    /// The sink that holds a prune back most with the log as it is now, and the seq it lets a
    /// prune reach (its cursor, or `head - max_lag_records` when that is further); `None`
    /// when no sink is active. Reads only.
    ///
    /// # Errors
    ///
    /// As [`export_cursor`](Self::export_cursor).
    fn export_prune_hold(&self) -> Result<Option<(u64, String)>, AuditError>;

    /// Record that sink `name` delivered a batch: the cursor moves to `p.through` (never
    /// back), `last_sent_seq` to `p.last_sent` when the batch sent a record, and
    /// `pending_dropped` and `inflight_through` are cleared. When a prune moved the cursor
    /// past `p.after` meanwhile (a drop), the drop's count is kept for the next record.
    /// Returns the row as it is now. Need not be durable when this returns (the SQLite store
    /// does not sync it): a cursor lost to a power failure sends its batch again, which
    /// at-least-once allows.
    ///
    /// # Errors
    ///
    /// As [`export_mark_inflight`](Self::export_mark_inflight), and
    /// [`AuditError::TimeFormat`] when `now` cannot be written.
    fn export_commit(
        &self,
        name: &str,
        p: &ExportProgress,
        now: OffsetDateTime,
    ) -> Result<ExportCursor, AuditError>;

    /// When the log was pruned past sink `name`'s cursor while the sink was not active (a
    /// prune only moves active cursors), count the records it lost as dropped and move the
    /// cursor to the prune's boundary. Returns `(from, through)` of the drop, or `None` when
    /// the cursor is not below the log's start.
    ///
    /// # Errors
    ///
    /// As [`export_commit`](Self::export_commit).
    fn export_skip_pruned(
        &self,
        name: &str,
        now: OffsetDateTime,
    ) -> Result<Option<(u64, u64)>, AuditError>;

    /// The seq of the newest record (0 for an empty log), read without decoding it.
    ///
    /// # Errors
    ///
    /// As [`export_cursor`](Self::export_cursor).
    fn export_head(&self) -> Result<u64, AuditError>;
}

/// The whole audit store: [`AuditLog`], [`AuditRetention`] and [`AuditExportCursors`] on the
/// default chain, [`AuditChainsIn`] for every other tenant's chain, and
/// [`AuditTenancy`](crate::AuditTenancy) for the store's tenancy state. Implemented for every
/// type that implements all five, so there is nothing to implement here.
///
/// # Errors
///
/// Store faults are listed on [`AuditSink`].
pub trait AuditStore:
    AuditLog + AuditRetention + AuditExportCursors + AuditChainsIn + crate::AuditTenancy
{
    /// Tests: the store as [`Any`](std::any::Any), so that the test hooks below can reach
    /// the SQLite store. Not in a build without the `testing` feature, so code outside the
    /// tests cannot get the concrete store back from the trait object.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    fn as_any(&self) -> &dyn std::any::Any;
}

impl<T> AuditStore for T
where
    T: AuditLog
        + AuditRetention
        + AuditExportCursors
        + AuditChainsIn
        + crate::AuditTenancy
        + 'static,
{
    #[cfg(any(test, feature = "testing"))]
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// What one tenant's handle on the audit store offers ([`TenantScoped`](crate::TenantScoped)):
/// [`AuditLog`], [`AuditRetention`] and [`AuditExportCursors`], on that tenant's chain. A
/// handle has no [`AuditChainsIn`]: it cannot name another tenant's chain. Implemented for
/// every type that implements the three.
pub trait TenantAuditStore: AuditLog + AuditRetention + AuditExportCursors {}

impl<T: AuditLog + AuditRetention + AuditExportCursors + ?Sized> TenantAuditStore for T {}

/// Tests: the SQLite store's test hooks, reached through the trait object the server holds.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
impl dyn AuditStore {
    fn sqlite(&self) -> &crate::sqlite::SqliteAudit {
        self.as_any()
            .downcast_ref()
            .expect("the test hooks are those of the SQLite audit store")
    }

    /// Tests: a caller waits at most `wait` for a pass of the checkpoint signer from now on, on
    /// either store.
    pub fn set_signer_wait(&self, wait: std::time::Duration) {
        #[cfg(feature = "postgres")]
        if let Some(log) = self.as_any().downcast_ref::<crate::PostgresAudit>() {
            return log.set_signer_wait(wait);
        }
        self.sqlite().set_signer_wait(wait);
    }

    /// Tests: [`SqliteAudit::len`].
    ///
    /// # Errors
    ///
    /// As [`SqliteAudit::len`].
    pub fn len(&self) -> Result<u64, AuditError> {
        self.sqlite().len()
    }

    /// Tests: [`SqliteAudit::is_empty`].
    ///
    /// # Errors
    ///
    /// As [`SqliteAudit::is_empty`].
    pub fn is_empty(&self) -> Result<bool, AuditError> {
        self.sqlite().is_empty()
    }

    /// Tests: [`PostgresAudit::fail_next_chain_trusts`](crate::PostgresAudit::fail_next_chain_trusts).
    /// Panics when the store is not the Postgres audit store.
    #[cfg(feature = "postgres")]
    pub fn fail_next_chain_trusts(&self, n: usize) {
        self.as_any()
            .downcast_ref::<crate::PostgresAudit>()
            .expect("the hook is the Postgres audit store's")
            .fail_next_chain_trusts(n);
    }

    /// Tests: the Postgres audit store behind the trait object, for its own hooks. Panics
    /// when the store is another.
    #[cfg(feature = "postgres")]
    pub fn postgres(&self) -> &crate::PostgresAudit {
        self.as_any()
            .downcast_ref::<crate::PostgresAudit>()
            .expect("the hooks are the Postgres audit store's")
    }

    /// Tests: [`SqliteAudit::fail_prune_at_step`].
    pub fn fail_prune_at_step(&self, step: u8) {
        self.sqlite().fail_prune_at_step(step);
    }

    /// Tests: [`SqliteAudit::on_next_prune`].
    pub fn on_next_prune(&self, f: impl FnOnce() + Send + 'static) {
        self.sqlite().on_next_prune(f);
    }

    /// Tests: [`SqliteAudit::on_next_export_page`].
    pub fn on_next_export_page(&self, f: impl FnOnce() + Send + 'static) {
        self.sqlite().on_next_export_page(f);
    }

    /// Tests: [`SqliteAudit::fail_next_commit`].
    pub fn fail_next_commit(&self, fault: crate::sqlite::CommitFault, lookup_answers: bool) {
        self.sqlite().fail_next_commit(fault, lookup_answers);
    }

    /// Tests: [`SqliteAudit::fail_commit_after`].
    pub fn fail_commit_after(
        &self,
        skip: usize,
        fault: crate::sqlite::CommitFault,
        lookup_answers: bool,
    ) {
        self.sqlite().fail_commit_after(skip, fault, lookup_answers);
    }

    /// Tests: [`SqliteAudit::fail_export_syncs`].
    pub fn fail_export_syncs(&self, fail: bool) {
        self.sqlite().fail_export_syncs(fail);
    }

    /// Tests: [`SqliteAudit::with_connection`].
    ///
    /// # Errors
    ///
    /// As [`SqliteAudit::with_connection`].
    pub fn with_connection<R>(
        &self,
        f: impl FnOnce(&mut rusqlite::Connection) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        self.sqlite().with_connection(f)
    }

    /// Tests: [`SqliteAudit::prune_through`].
    ///
    /// # Errors
    ///
    /// As [`SqliteAudit::prune_through`].
    pub fn prune_through(
        &self,
        through: u64,
        archive_sha256: Option<String>,
        limits: &PruneLimits,
        record: impl FnOnce(&Value) -> DecisionRecord,
    ) -> Result<PruneOutcome, AuditError> {
        self.sqlite()
            .prune_through(through, archive_sha256, limits, record)
    }
}

//! The audit log on Postgres (ADR-0037 sections 5, 6 and 10; plan PR 6): one hash chain,
//! serialized by the lock on the one row of `audit_head`, with the checkpoints signed after the
//! commit by a signer thread (`signer.rs`), prunes behind signed anchors (`retention.rs`), the
//! export cursors (`export_cursor.rs`) and the pending records (`pending.rs`).
//!
//! **The append.** Each append is one `READ COMMITTED` transaction on the caller's thread, in
//! this order: the fence; `audit_head` locked `FOR UPDATE` (every append, prune and drain takes
//! it first, so they run one at a time across every handle and process); the newest checkpoint
//! seq; the pending records drained ([`drain_in`](super::pending)); the records that fit under
//! the bound chained in Rust ([`chain_engine::append_in`]); one multi-row `INSERT` and the head
//! moved; the drained pending rows deleted; `COMMIT` with `synchronous_commit = on`. The bound,
//! the slack, the split of a batch and the waits for the signer are the chain engine's
//! ([`chain_engine::append_batch`]), as on SQLite. There is no group commit and no writer
//! thread: concurrent appends queue on the head row's lock, each in its own transaction.
//!
//! **The database checks it too** (`triggers.sql`): each row's link and hash, its record id,
//! that the head names the newest row when the transaction commits and only moves forward, and
//! that nothing is updated or deleted (but by the prune role, under an anchor). So a bug in
//! this file, or a runtime credential in other hands, cannot write a row that breaks the chain.
//!
//! **Outcome-unknown commits** (section 10). A `COMMIT` that fails is classified: an `ERROR`
//! whose SQLSTATE means the server rolled the transaction back (`left_open` in
//! [`chain_engine::settle_commit`]: no row then proves it absent); anything else (a lost
//! connection, a missed deadline, `FATAL`, an unknown code) leaves the outcome open. Either
//! way the transaction's last record id is looked up on another connection (its hash commits
//! to every entry before it), and the engine answers as it does for SQLite. A transaction of
//! drained pending rows only is never taken as ours: another drain of the same rows writes
//! the same entries.
//!
//! **Reads.** Every read takes its floor and its rows in one `REPEATABLE READ` snapshot,
//! bounded by the head in its statement and by the read floor (`retained!`): the newest
//! anchor the prune role marked done, or a newer one that verifies under a trusted key
//! (`trust.rs`). So a prune that commits meanwhile is never seen half done. A verify reads the head, the newest seq,
//! the checkpoints and the anchors in one `REPEATABLE READ` snapshot, walks the entries a page
//! at a time, and reports a log whose newest row is not the head's as broken there. `len` is
//! counted from the head.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use attenuo_core::{DecisionRecord, LeaseId, TenantId};
use time::OffsetDateTime;
use tokio_postgres::Row;

use super::pool::Deadline;
use super::{big, get, limit, PostgresConfig, PostgresLeaseStore, Tx};
use crate::audit_store::{AuditLog, StorageFlush};
use crate::chain::ChainRef;
use crate::chain_engine::{
    self, ChainTx, CheckpointTx, CommitFailure, Committed, Item, Uncertain, SIGNING_BUDGET,
};
use crate::checkpoint::{verify_with_checkpoints, Checkpoint, CheckpointKeys, SignedVerifyReport};
use crate::error::AuditError;
use crate::export::RecordFilter;
use crate::log::{
    entry_from_columns, AuditEntry, AuditSink, EntryColumns, VerifyReport, ENTRY_HASH_VERSION,
    GENESIS_HASH, SEALED_MEMBER,
};
use crate::prune::StoredAnchor;
use crate::query::{like_contains, EntryFilter, Order, Search};
use crate::record_seal::PageEntry;
use crate::seal::TagField;

pub use crate::log::READER_VERSION;

/// The columns of an entry, in the order [`entry_of`] reads them.
macro_rules! entry_columns {
    () => {
        "seq, prev_hash, entry_hash, decision, reason, originating_subject, agents, \
         chain_depth, chain_digest, leases, server, tool, arguments_digest, session_id, \
         policy_ids, record_json, kind, chain_id"
    };
}

pub(super) use entry_columns;

/// The condition every read of `audit` adds: above the floor (the parameter named, the
/// `through_seq` of the newest anchor this handle trusts, [`Inner::floor`]: a row a prune has
/// not deleted yet is not read, and an anchor nobody signed hides nothing) and at or below the
/// head, read in the statement, so in its snapshot.
macro_rules! retained {
    ($floor:literal) => {
        concat!(
            "seq > ",
            $floor,
            "::bigint AND seq <= (SELECT seq FROM audit_head WHERE id = 1)"
        )
    };
}

pub(super) use retained;

/// Most pending records one append drains.
pub(super) const MAX_DRAIN: i64 = 256;

/// Rows one page of a verify reads.
const VERIFY_PAGE: i64 = 1000;

/// The entry of a row read with [`entry_columns`], cross-checked against its `record_json`.
pub(super) fn entry_of(row: &Row) -> Result<AuditEntry, AuditError> {
    entry_from_columns(columns_of(row)?)
}

/// [`entry_of`] for the walks of a verify ([`crate::log::entry_to_verify`]).
pub(super) fn entry_to_verify(row: &Row) -> Result<AuditEntry, AuditError> {
    crate::log::entry_to_verify(columns_of(row)?)
}

fn columns_of(row: &Row) -> Result<EntryColumns, AuditError> {
    Ok(EntryColumns {
        seq: get(row, 0)?,
        prev_hash: get(row, 1)?,
        entry_hash: get(row, 2)?,
        decision: get(row, 3)?,
        reason: get(row, 4)?,
        originating_subject: get(row, 5)?,
        agents: get(row, 6)?,
        chain_depth: get(row, 7)?,
        chain_digest: get(row, 8)?,
        leases: get(row, 9)?,
        server: get(row, 10)?,
        tool: get(row, 11)?,
        arguments_digest: get(row, 12)?,
        session_id: get(row, 13)?,
        policy_ids: get(row, 14)?,
        record_json: get(row, 15)?,
        kind: get(row, 16)?,
        chain_id: get(row, 17)?,
    })
}

/// The entry at `seq`, read on `tx`, whatever the floor.
pub(super) fn entry_at(tx: &mut Tx<'_>, seq: u64) -> Result<Option<AuditEntry>, AuditError> {
    let Ok(seq) = i64::try_from(seq) else {
        return Ok(None);
    };
    tx.query_opt(
        concat!("SELECT ", entry_columns!(), " FROM audit WHERE seq = $1"),
        &[&seq],
    )?
    .map(|r| entry_of(&r))
    .transpose()
}

/// `(head seq, newest row seq)`, read in one statement.
fn head_and_top(tx: &mut Tx<'_>) -> Result<(u64, u64), AuditError> {
    let r = tx.query_one(
        "SELECT (SELECT seq FROM audit_head WHERE id = 1), \
         (SELECT COALESCE(max(seq), 0) FROM audit)",
        &[],
    )?;
    Ok((seq_of(get(&r, 0)?)?, seq_of(get(&r, 1)?)?))
}

/// A stored seq; a negative one is a corrupt row.
pub(super) fn seq_of(v: i64) -> Result<u64, AuditError> {
    u64::try_from(v).map_err(|_| AuditError::Corrupt {
        seq: 0,
        detail: format!("negative seq {v}"),
    })
}

/// A seq as a `bigint`, saturating: for bounds, where a seq past `i64::MAX` matches nothing.
pub(super) fn bound(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

type CheckpointHook = Arc<dyn Fn(&Checkpoint) + Send + Sync>;
type AnchorHook = Arc<dyn Fn(&crate::checkpoint::Anchor) + Send + Sync>;

/// Automatic checkpointing, as on SQLite: a checkpoint every `every` entries, signed by the
/// signer thread after the commit.
pub(super) struct Checkpointing {
    /// Swapped whole by [`AuditLog::set_checkpoint_signer`]; a transaction that stores a
    /// signature holds a read lock from its `kid` check to its commit.
    pub(super) signer: RwLock<attenuo_token::DetachedSigner>,
    pub(super) every: u64,
    pub(super) on_created: Option<CheckpointHook>,
    pub(super) on_anchor: Option<AnchorHook>,
}

impl Checkpointing {
    pub(super) fn signer(&self) -> attenuo_token::DetachedSigner {
        self.signer
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// Tests: how the next append's `COMMIT` fails ([`PostgresAudit::fail_next_commit`]).
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitFault {
    /// The server refuses the commit: the head is moved past the newest row just before it,
    /// so the deferred head trigger fails the `COMMIT` and the server rolls back.
    ServerRefused,
    /// The connection is lost before the `COMMIT` is sent: the server rolls back when it sees
    /// the connection go, but the client cannot know that.
    LostBeforeCommit,
    /// The `COMMIT` goes through, and its answer is lost.
    ErrorAfterCommit,
    /// The `COMMIT` goes through with a `WARNING`, as one whose wait for a synchronous
    /// standby was cancelled does ("committed locally, but might not have been replicated").
    /// The warning is raised just before the `COMMIT`, after the count it is compared with.
    NotReplicated,
}

/// Tests: hooks a test arms on the next call.
#[cfg(any(test, feature = "testing"))]
#[derive(Default)]
pub(super) struct TestHooks {
    pub(super) commit_fault: Mutex<Option<(CommitFault, bool)>>,
    pub(super) tenant_commit_fault: Mutex<Option<CommitFault>>,
    pub(super) prune_fail_at: std::sync::atomic::AtomicU8,
    pub(super) on_prune_signed: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Run once in the next prune, right after its transaction, before it hands its record to
    /// the signer and calls its hooks.
    pub(super) on_prune_committed: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    pub(super) on_pending_insert: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Run once after a failed commit, before its lookup.
    pub(super) before_lookup: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Run once in the next prune step, after the anchor is locked and checked, before the
    /// deletes.
    pub(super) on_prune_step: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Run once in the next refund or grant, after its bound check, before its commit.
    pub(super) after_bound_check: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Appends that found the prune gate held and waited for it.
    pub(super) gate_waits: std::sync::atomic::AtomicU64,
    /// Run once in the next change unit's `chain`, after its writes, before its records.
    pub(super) before_unit_chain: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// How many unit chains go by before `before_unit_chain` runs.
    pub(super) unit_chains_to_skip: std::sync::atomic::AtomicUsize,
    /// Run once in a change unit's `commit`, before its admission check.
    pub(super) before_unit_commit: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// How many unit commits go by before `before_unit_commit` runs.
    pub(super) unit_commits_to_skip: std::sync::atomic::AtomicUsize,
    /// Run once in the next append's transaction, after its rows, before its admission
    /// check and its `COMMIT`.
    pub(super) before_append_commit: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// How many of the next `chain_apply_trust` calls fail with a store fault, after the
    /// plan's checks (where a fault puts the chain's signer alone in force).
    pub(super) trust_faults: std::sync::atomic::AtomicUsize,
    /// How many of the next `chain_set_signer` calls that set one fail with a store fault.
    pub(super) signer_faults: std::sync::atomic::AtomicUsize,
    /// How many of the next reads of a chain's imported section, each a step that gives the
    /// chain its keys, answer that the store is overloaded.
    pub(super) key_step_overloads: std::sync::atomic::AtomicUsize,
}

/// Tests: whether a fault counted in `left` is still armed; it is then used up.
#[cfg(any(test, feature = "testing"))]
pub(super) fn armed(left: &std::sync::atomic::AtomicUsize) -> bool {
    use std::sync::atomic::Ordering::SeqCst;
    let mut n = left.load(SeqCst);
    while n > 0 {
        match left.compare_exchange(n, n - 1, SeqCst, SeqCst) {
            Ok(_) => return true,
            Err(now) => n = now,
        }
    }
    false
}

#[cfg(any(test, feature = "testing"))]
fn set_hook(slot: &Mutex<Option<Box<dyn FnOnce() + Send>>>, f: impl FnOnce() + Send + 'static) {
    *slot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(f));
}

#[cfg(any(test, feature = "testing"))]
pub(super) fn take_hook(slot: &Mutex<Option<Box<dyn FnOnce() + Send>>>) {
    let hook = slot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    if let Some(hook) = hook {
        hook();
    }
}

/// Count one skip down: true when a skip was left (the hook does not run this time).
#[cfg(any(test, feature = "testing"))]
pub(super) fn skip_one(left: &std::sync::atomic::AtomicUsize) -> bool {
    use std::sync::atomic::Ordering::SeqCst;
    let mut n = left.load(SeqCst);
    while n > 0 {
        match left.compare_exchange(n, n - 1, SeqCst, SeqCst) {
            Ok(_) => return true,
            Err(now) => n = now,
        }
    }
    false
}

/// What the handle's threads and calls share.
pub(super) struct Inner {
    pub(super) store: PostgresLeaseStore,
    /// The store whose login is a member of `attenuo_prune`, for the deletes of a prune; the
    /// main store when none was given.
    pub(super) prune: Option<PostgresLeaseStore>,
    pub(super) checkpointing: Option<Checkpointing>,
    /// The keys this handle trusts: every key it signed with, and those given with
    /// [`PostgresAudit::with_trusted_keys`] (`trust.rs`).
    pub(super) trust: Arc<super::trust::Trust>,
    /// The keys of the tenants' chains (plan PR 7, [`crate::chain_keys`]): which key signs
    /// each, and what a checkpoint or anchor of it must verify under ([`Inner::trust_of`]).
    pub(super) chain_keys: crate::chain_keys::ChainKeys<super::trust::Trust>,
    pub(super) signer: super::signer::SignerState,
    pub(super) drain: super::signer::DrainState,
    pub(super) drain_interval: Duration,
    /// The prune gate: every append of this handle holds it shared for its transaction, a
    /// prune holds it whole from its first read to its commit (`retention.rs`).
    pub(super) gate: RwLock<()>,
    /// Commits of this handle, counted, for the waits of `wait_recorded`.
    pub(super) commits: Mutex<u64>,
    pub(super) committed: Condvar,
    /// How a prune's age check walks its rows, and how many one prune covers.
    pub(super) walk: super::retention::AgeWalk,
    /// The id of the checkpoint sink whose deliveries are kept in `checkpoint_deliveries`
    /// (`deliveries.rs`), when there is one.
    pub(super) delivery_sink: Option<String>,
    /// Each tenant's share of the writer (`crate::chain_share`): a tenant's appends hold a
    /// place of it, and take a connection one at a time, on the chain's turn.
    pub(super) shares: crate::chain_share::ChainShares,
    /// One turn per tenant chain: one append of a chain at a time holds a connection.
    pub(super) turns: crate::chain_share::ChainTurns,
    /// What the records are sealed with ([`PostgresAudit::set_record_sealing`]).
    pub(super) sealing: crate::record_seal::SealingSlot,
    #[cfg(any(test, feature = "testing"))]
    pub(super) hooks: TestHooks,
}

/// The audit log on Postgres (see the module docs). Implements every audit-store trait
/// ([`AuditSink`], [`AuditLog`], [`AuditRetention`](crate::AuditRetention),
/// [`AuditExportCursors`](crate::AuditExportCursors)) and [`PendingRecords`](crate::PendingRecords).
/// Experimental and behind the `postgres` feature: the server does not use it yet (plan
/// PR 11).
pub struct PostgresAudit {
    pub(super) inner: Arc<Inner>,
    signer: OnceLock<Option<super::signer::Worker>>,
    drain: OnceLock<Option<super::signer::Worker>>,
}

impl std::fmt::Debug for PostgresAudit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostgresAudit")
            .field("store", &self.inner.store)
            .finish_non_exhaustive()
    }
}

/// The default interval of the drain timer: pending records are moved into the chain at least
/// this often while any exist, with no append (ADR-0037 section 5, rule 4).
pub const DEFAULT_DRAIN_INTERVAL: Duration = Duration::from_secs(1);

/// The record format keys of `audit_meta`: the entry hash construction and
/// `min_reader_version`.
pub(super) fn format_meta(tx: &mut Tx<'_>) -> Result<BTreeMap<String, String>, AuditError> {
    tx.query(
        "SELECT key, value FROM audit_meta \
         WHERE key IN ('entry_hash', 'min_reader_version', 'import_from_sqlite')",
        &[],
    )?
    .iter()
    .map(|r| Ok((get(r, 0)?, get(r, 1)?)))
    .collect()
}

/// Refuse a record format this build cannot write or read: an entry hash construction other
/// than [`ENTRY_HASH_VERSION`], or a `min_reader_version` above [`READER_VERSION`] (or none);
/// and a schema an `attenuo store import` began to fill and did not finish
/// ([`import_verdict`]). `reader` is the record format this build reads for the schema
/// ([`crate::log::reader_for`]).
pub(super) fn format_verdict(
    meta: &BTreeMap<String, String>,
    reader: u32,
) -> Result<(), AuditError> {
    format_verdict_ignoring_import(meta, reader)?;
    import_verdict(meta.get(super::IMPORT_MARKER_KEY).map(String::as_str))
}

/// [`format_verdict`] without the import's marker, for the import itself.
pub(super) fn format_verdict_ignoring_import(
    meta: &BTreeMap<String, String>,
    reader: u32,
) -> Result<(), AuditError> {
    match meta.get("entry_hash").map(String::as_str) {
        Some(ENTRY_HASH_VERSION) => {}
        other => {
            return Err(AuditError::Storage(format!(
                "audit_meta entry_hash is {other:?}, this build writes \
                 {ENTRY_HASH_VERSION:?}: the database was written by another construction"
            )))
        }
    }
    crate::log::check_reader_version(meta.get("min_reader_version").map(String::as_str), reader)
}

/// Refuse a schema whose import marker (`import_from_sqlite`) is there and not `done`: an
/// `attenuo store import` wrote it and its copy did not commit, so the schema is not the
/// store it was to hold. No marker is a schema no import touched.
pub(super) fn import_verdict(marker: Option<&str>) -> Result<(), AuditError> {
    let Some(marker) = marker else {
        return Ok(());
    };
    let done = serde_json::from_str::<serde_json::Value>(marker)
        .ok()
        .is_some_and(|v| v["state"] == "done");
    if done {
        return Ok(());
    }
    Err(AuditError::Storage(
        "an `attenuo store import` into this Postgres schema did not finish (audit_meta \
         import_from_sqlite is not done): no server runs on it. Run the import again, or drop \
         the schema and migrate it again"
            .into(),
    ))
}

impl PostgresAudit {
    /// Open the audit log on a schema [`PostgresLeaseStore::migrate`] brought to the current
    /// version, fenced by `fence`, the [`Fence`](super::Fence) of this node's
    /// [`LeaderLease`](super::LeaderLease) (as [`PostgresLeaseStore::open`]). It refuses a
    /// database whose entry hash construction is not this build's or whose
    /// `min_reader_version` is above [`READER_VERSION`].
    ///
    /// # Errors
    ///
    /// As [`PostgresLeaseStore::open`], and [`AuditError::Storage`] for a record format this
    /// build cannot read.
    pub fn open(config: &PostgresConfig, fence: &super::Fence) -> Result<Self, AuditError> {
        let mut store = PostgresLeaseStore::open_for_key_rows(config, fence)?;
        let meta = store.read(format_meta)?;
        format_verdict(&meta, crate::log::reader_for(&config.schema))?;
        let shares = crate::chain_share::ChainShares::default();
        store.share_job_connections(shares.job_connections_shared());
        Ok(Self {
            inner: Arc::new(Inner {
                store,
                prune: None,
                checkpointing: None,
                trust: Arc::new(super::trust::Trust::default()),
                chain_keys: crate::chain_keys::ChainKeys::default(),
                signer: super::signer::SignerState::default(),
                drain: super::signer::DrainState::default(),
                drain_interval: DEFAULT_DRAIN_INTERVAL,
                gate: RwLock::new(()),
                commits: Mutex::new(0),
                committed: Condvar::new(),
                walk: super::retention::AgeWalk::default(),
                delivery_sink: None,
                shares,
                turns: crate::chain_share::ChainTurns::default(),
                sealing: crate::record_seal::SealingSlot::default(),
                #[cfg(any(test, feature = "testing"))]
                hooks: TestHooks::default(),
            }),
            signer: OnceLock::new(),
            drain: OnceLock::new(),
        })
    }

    pub(super) fn inner_mut(&mut self) -> &mut Inner {
        Arc::get_mut(&mut self.inner).expect("PostgresAudit builders must run before any call")
    }

    /// Sign checkpoints with `signer`: one every `every` entries (0 turns the automatic ones
    /// off), plus the checkpoints of the head asked for. Call before the first append.
    pub fn with_checkpointing(mut self, signer: attenuo_token::DetachedSigner, every: u64) -> Self {
        self.inner.trust.add(signer.kid(), signer.public_key());
        self.inner_mut().checkpointing = Some(Checkpointing {
            signer: RwLock::new(signer),
            every,
            on_created: None,
            on_anchor: None,
        });
        self
    }

    /// Hold the writes of this log's change units (an issuance, a renewal, an approval) to
    /// `quotas`, the tenants' quotas of the lease store the server holds
    /// ([`LeaseRegistryIn::tenant_quotas`](crate::LeaseRegistryIn::tenant_quotas)), so that
    /// what the platform sets there holds for both ([`crate::quota`]). Without it the units
    /// hold to the quotas of the log's own handle, which nothing sets.
    pub fn with_tenant_quotas(mut self, quotas: crate::TenantQuotas) -> Self {
        self.inner_mut().store.share_quotas(quotas);
        self
    }

    /// Seal the values this log's change units write, as the lease store the server holds does
    /// opened with [`PostgresLeaseStore::open_sealed`](super::PostgresLeaseStore::open_sealed).
    /// Call before the first append.
    pub fn with_value_sealing(mut self, sealing: Arc<dyn crate::value_seal::ValueSealing>) -> Self {
        self.inner_mut().store.sealing = crate::sealed_rows::StoreSealing::new(sealing);
        self
    }

    /// The run-limit keys this log's change units charge with, a copy of their own of those of the
    /// lease store ([`PostgresLeaseStore::run_limit_keys`](super::PostgresLeaseStore::run_limit_keys)).
    pub fn run_limit_keys(&self) -> crate::RunLimitKeys {
        self.inner.store.run_limit_keys()
    }

    /// Keep one connection of this log's pool
    /// ([`PLATFORM_CONNECTIONS`](crate::chain_share::PLATFORM_CONNECTIONS)) for the platform's
    /// own work ([`platform_work`](crate::platform_work) and [`key_step`](crate::key_step)):
    /// the steps that decide whether a tenant has keys, those of every tenant's keys reload
    /// among them, take that connection only, one after another. No other call takes it: not
    /// the default tenant's, another tenant's or a background job's. What the tenants and the
    /// jobs may hold is then counted from the connections left. For a server with tenancy on;
    /// without this call nothing is kept. Call before the first append.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] for a pool below
    /// [`smallest_pool`](crate::chain_share::smallest_pool).
    pub fn with_platform_connection(mut self) -> Result<Self, AuditError> {
        self.inner_mut().store.keep_platform_connection()?;
        Ok(self)
    }

    /// Trust the checkpoints and anchors signed by `keys` too (the server's JWKS, with the
    /// keys a rotation retired), besides those this handle signs with. A checkpoint or an
    /// anchor whose key the handle does not trust counts as unsigned (`trust.rs`).
    pub fn with_trusted_keys(self, keys: &CheckpointKeys) -> Self {
        for (kid, key) in keys.entries() {
            self.inner.trust.add(kid.to_owned(), key.to_vec());
        }
        self
    }

    /// The `kid`s named by checkpoint rows at or past the floor, and by anchor rows, that do
    /// not verify under a key this handle trusts, leaving out those [`signing_kids`] lists:
    /// a key left out of the JWKS, or a name the runtime role made up. For a warning only;
    /// such rows count as unsigned (`trust.rs`).
    ///
    /// [`signing_kids`]: crate::AuditLog::signing_kids
    ///
    /// # Errors
    ///
    /// A store fault.
    pub fn unverified_kids(&self) -> Result<BTreeSet<String>, AuditError> {
        let trust = &self.inner.trust;
        self.inner.store.fenced_snapshot(|tx| {
            let floor = self.inner.floor(tx)?;
            Ok(super::trust::named_kids(tx, trust, floor)?.1)
        })
    }

    /// Tests: the signatures of checkpoint and anchor rows this handle checked so far (a row
    /// it checked once, verified or not, is not checked again under the same keys).
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn signature_checks(&self) -> u64 {
        self.inner
            .trust
            .checks
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Call `hook` once for every checkpoint this handle stores, after its commit. No effect
    /// before [`with_checkpointing`](Self::with_checkpointing).
    ///
    /// The hook runs on the signer's thread, or in a prune for the checkpoint that the prune
    /// signs itself, and should only queue: while it runs, this handle signs nothing else. It
    /// must not prune this log, and must not wait for a checkpoint of it.
    pub fn with_checkpoint_hook(
        mut self,
        hook: impl Fn(&Checkpoint) + Send + Sync + 'static,
    ) -> Self {
        if let Some(c) = self.inner_mut().checkpointing.as_mut() {
            c.on_created = Some(Arc::new(hook));
        }
        self
    }

    /// Call `hook` once for every prune anchor this handle stores, after its commit. No effect
    /// before [`with_checkpointing`](Self::with_checkpointing).
    ///
    /// The hook runs in the prune, before any checkpoint of the chain at or past the prune's
    /// record is handed to the checkpoint hook, and should only queue. It must not prune this
    /// log, and must not wait for a checkpoint of it: this handle's signer hands none of this
    /// chain over until the hook has returned.
    pub fn with_anchor_hook(
        mut self,
        hook: impl Fn(&crate::checkpoint::Anchor) + Send + Sync + 'static,
    ) -> Self {
        if let Some(c) = self.inner_mut().checkpointing.as_mut() {
            c.on_anchor = Some(Arc::new(hook));
        }
        self
    }

    /// Run the deletes of a prune ([`AuditRetention::prune_step`](crate::AuditRetention::prune_step))
    /// as the login of `config`, a member of `attenuo_prune`, instead of the main login. The
    /// delete triggers refuse every other role (ADR-0037 section 8).
    ///
    /// # Errors
    ///
    /// As [`PostgresLeaseStore::open`].
    pub fn with_prune_login(mut self, config: &PostgresConfig) -> Result<Self, AuditError> {
        let prune = PostgresLeaseStore::open_for_prune(config, self.inner.store.leader_fence())?;
        self.inner_mut().prune = Some(prune);
        Ok(self)
    }

    /// Drain the pending records every `interval` while any exist (default
    /// [`DEFAULT_DRAIN_INTERVAL`]).
    pub fn with_drain_interval(mut self, interval: Duration) -> Self {
        self.inner_mut().drain_interval = interval.max(Duration::from_millis(1));
        self
    }

    /// Start the checkpoint signer and the drain timer now; the first call that needs them
    /// starts them otherwise.
    pub fn start(&self) {
        self.ensure_threads();
    }

    pub(super) fn ensure_threads(&self) {
        if self.inner.checkpointing.is_some() {
            self.signer.get_or_init(|| {
                super::signer::Worker::start(Arc::clone(&self.inner), super::signer::Job::Sign)
            });
        }
        self.drain.get_or_init(|| {
            super::signer::Worker::start(Arc::clone(&self.inner), super::signer::Job::Drain)
        });
    }

    /// Ask the signer for a pass (with a checkpoint of the head at `head_request`) and wait for
    /// it until `deadline`.
    pub(super) fn request_pass(
        &self,
        deadline: Instant,
        head_request: Option<OffsetDateTime>,
    ) -> Result<(), AuditError> {
        if let Some(held) = self.inner.store.leader_fence().scope_refusal() {
            return Err(AuditError::LeaderFenced {
                epoch: held.and_then(|e| u64::try_from(e).ok()),
            });
        }
        self.ensure_threads();
        self.inner
            .signer
            .request_and_wait(deadline, head_request, self.inner.signer_backend())
    }

    /// Seal the records of the tenants `sealing` has a sealer for, from now on
    /// ([`crate::record_seal`]). Given once, after the log is open: the tenants' key rings read
    /// this log.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] when it was given before.
    pub fn set_record_sealing(
        &self,
        sealing: Arc<dyn crate::record_seal::RecordSealing>,
    ) -> Result<(), AuditError> {
        self.inner.sealing.set(sealing)
    }

    pub(super) fn append_with(
        &self,
        record: DecisionRecord,
        slack: bool,
    ) -> Result<AuditEntry, AuditError> {
        self.ensure_threads();
        // Sealed before any connection is taken: getting the keys ready may call the key
        // service, read the key rows and append the keys' own records.
        let record = self
            .inner
            .sealing
            .item(&crate::ChainRef::default_chain(), record)?;
        let deadline = Instant::now() + SIGNING_BUDGET;
        let mut out = chain_engine::append_batch(
            vec![record],
            &[slack],
            |records, slack| self.inner.commit(records, slack),
            || self.request_pass(deadline, None),
        );
        out.pop()
            .unwrap_or_else(|| Err(chain_engine::no_entry_for_record()))
    }

    /// Every entry in `lo..=hi`, at most `n`, from `lo` up or from `hi` down, in one snapshot;
    /// an error rather than an answer over a hole: the rows past the floor are never missing.
    fn entries_between(
        &self,
        lo: u64,
        hi: u64,
        order: Order,
        n: usize,
    ) -> Result<Vec<AuditEntry>, AuditError> {
        let (from, to) = (bound(lo), bound(hi));
        let (floor, head, rows) = self.inner.store.fenced_snapshot(|tx| {
            let floor = self.inner.floor(tx)?;
            let head = super::trust::head_seq(tx)?;
            let rows = match order {
                Order::Ascending => tx.query(
                    concat!(
                        "SELECT ",
                        entry_columns!(),
                        " FROM audit WHERE seq >= $1 AND seq <= $2 AND ",
                        retained!("$4"),
                        " ORDER BY seq ASC LIMIT $3"
                    ),
                    &[&from, &to, &limit(n), &floor],
                )?,
                Order::Descending => tx.query(
                    concat!(
                        "SELECT ",
                        entry_columns!(),
                        " FROM audit WHERE seq >= $1 AND seq <= $2 AND ",
                        retained!("$4"),
                        " ORDER BY seq DESC LIMIT $3"
                    ),
                    &[&from, &to, &limit(n), &floor],
                )?,
            };
            Ok((floor, head, rows))
        })?;
        let entries = rows.iter().map(entry_of).collect::<Result<Vec<_>, _>>()?;
        let floor = seq_of(floor)?;
        let (first, last) = (lo.max(floor.saturating_add(1)), hi.min(head));
        let want = if first > last {
            0
        } else {
            usize::try_from(last - first)
                .map_or(n, |d| d.saturating_add(1))
                .min(n)
        };
        let seq_at = |i: usize| match order {
            Order::Ascending => first.saturating_add(i as u64),
            Order::Descending => last.saturating_sub(i as u64),
        };
        for i in 0..want {
            if entries.get(i).map(|e| e.seq) != Some(seq_at(i)) {
                return Err(super::trust::missing(seq_at(i), floor));
            }
        }
        Ok(entries)
    }

    /// Number of retained entries: the head's seq less the first retained seq, plus one.
    ///
    /// # Errors
    ///
    /// A store fault.
    pub fn len(&self) -> Result<u64, AuditError> {
        self.inner.store.fenced_snapshot(|tx| {
            let floor = super::trust::read_floor(tx, &self.inner.trust)?;
            let head = super::trust::head_seq(tx)?;
            Ok(head.saturating_sub(floor))
        })
    }

    /// Whether the log has no retained entries.
    ///
    /// # Errors
    ///
    /// As [`len`](Self::len).
    pub fn is_empty(&self) -> Result<bool, AuditError> {
        Ok(self.len()? == 0)
    }

    /// The newest checkpoint whose signature verifies under a key this handle trusts, if
    /// any: a row nobody signed is passed over (`trust.rs`).
    ///
    /// # Errors
    ///
    /// A store fault.
    pub fn last_checkpoint(&self) -> Result<Option<Checkpoint>, AuditError> {
        self.inner
            .store
            .fenced_snapshot(|tx| super::trust::newest_signed(tx, &self.inner.trust))
    }

    /// Whether the signer's last pass failed, and the seq of a row it found changed after
    /// this handle committed it (it then signs nothing more until a restart).
    pub fn signer_state(&self) -> (bool, Option<u64>) {
        self.inner.signer.state()
    }

    /// The checkpoint signer's state now, for the metrics (`audit_unsigned_tail` and
    /// `audit_checkpoint_signer_failing` in the server's). On a node that does not lead the
    /// unsigned tail is 0: the leader signs.
    pub fn signer_stats(&self) -> crate::SignerStats {
        let leads = self.inner.store.leader_fence().is_leading();
        self.inner.signer.stats(leads)
    }

    /// The snapshot a signed verify walks: `(head seq, newest row seq, checkpoints,
    /// anchors)`, read in one `REPEATABLE READ` transaction. The rows are not verified here:
    /// the signed verify checks each signature against the keys it is given.
    pub(super) fn verify_snapshot(
        &self,
    ) -> Result<(u64, u64, Vec<Checkpoint>, Vec<StoredAnchor>), AuditError> {
        self.inner.store.fenced_snapshot(|tx| {
            let (head, top) = head_and_top(tx)?;
            let (checkpoints, anchors) = super::trust::rows_for_verify(tx)?;
            Ok((
                head,
                top,
                checkpoints.into_iter().map(|c| c.for_verify()).collect(),
                anchors.into_iter().map(|a| a.for_verify()).collect(),
            ))
        })
    }

    /// Every entry with `after < seq <= upper`, in order, read [`VERIFY_PAGE`] rows at a time,
    /// each page one statement. A row that does not decode comes back as its error
    /// ([`AuditError::Corrupt`]) in its place; a failed query ends the walk with its error.
    ///
    /// With `top` (`(head, newest row)` of the verify's snapshot, `upper` being the head), the
    /// walk checks what only the head can say: when it ends below the head (the newest rows
    /// were deleted) or the table holds a row past the head, it ends with a
    /// [`AuditError::Corrupt`] at the first seq that is wrong, which the verify reports as the
    /// break.
    pub(super) fn entries_through(
        &self,
        after: Option<u64>,
        upper: u64,
        top: Option<(u64, u64)>,
    ) -> impl Iterator<Item = Result<AuditEntry, AuditError>> + '_ {
        let mut next: i64 = after.map_or(0, |a| bound(a).saturating_add(1));
        let upper = bound(upper);
        let mut page: std::collections::VecDeque<Result<AuditEntry, AuditError>> =
            std::collections::VecDeque::new();
        let mut done = false;
        let mut last: Option<u64> = after;
        let mut checked = top.is_none();
        std::iter::from_fn(move || loop {
            if let Some(item) = page.pop_front() {
                return Some(item);
            }
            if done {
                if !checked {
                    checked = true;
                    if let Some((head, newest)) = top {
                        let walked = last.unwrap_or(0);
                        if walked < head {
                            return Some(Err(AuditError::Corrupt {
                                seq: walked + 1,
                                detail: format!(
                                    "the audit head names seq {head}, but the log ends at seq \
                                     {walked}"
                                ),
                            }));
                        }
                        if newest > head {
                            return Some(Err(AuditError::Corrupt {
                                seq: head + 1,
                                detail: format!(
                                    "the log holds seq {newest}, past the head at seq {head}"
                                ),
                            }));
                        }
                    }
                }
                return None;
            }
            let read = self.inner.store.fenced_snapshot(|tx| {
                tx.query(
                    concat!(
                        "SELECT ",
                        entry_columns!(),
                        " FROM audit WHERE seq >= $1 AND seq <= $2 ORDER BY seq LIMIT $3"
                    ),
                    &[&next, &upper, &VERIFY_PAGE],
                )
            });
            match read {
                Ok(rows) => {
                    let n = rows.len();
                    for row in &rows {
                        // The raw seq pages on even when the row does not decode.
                        match get::<i64>(row, 0) {
                            Ok(seq) => {
                                next = seq.saturating_add(1);
                                last = u64::try_from(seq).ok().or(last);
                            }
                            Err(e) => {
                                page.push_back(Err(e));
                                done = true;
                                break;
                            }
                        }
                        page.push_back(entry_to_verify(row));
                    }
                    if i64::try_from(n).unwrap_or(i64::MAX) < VERIFY_PAGE || next > upper {
                        done = true;
                    }
                }
                Err(e) => {
                    done = true;
                    checked = true;
                    page.push_back(Err(e));
                }
            }
        })
    }

    pub(super) fn verify_signed_from(
        &self,
        upper: u64,
        top: Option<(u64, u64)>,
        checkpoints: &[Checkpoint],
        anchors: &[StoredAnchor],
        keys: &CheckpointKeys,
    ) -> Result<SignedVerifyReport, AuditError> {
        if anchors.is_empty() {
            return verify_with_checkpoints(
                self.entries_through(None, upper, top),
                checkpoints,
                keys,
                crate::checkpoint::Start::Genesis,
            );
        }
        chain_engine::verify_pruned(
            |after| self.entries_through(after, upper, top),
            checkpoints,
            anchors,
            keys,
        )
    }

    /// Up to `limit` entries of one statement over `sql` (the entry columns), for the reads.
    fn query_entries(
        &self,
        sql: &'static str,
        params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> Result<Vec<AuditEntry>, AuditError> {
        // The floor and the rows in one snapshot: a prune that commits between them is not
        // seen half done.
        let rows = self.inner.store.fenced_snapshot(|tx| {
            let floor = self.inner.floor(tx)?;
            let mut all: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = params.to_vec();
            all.push(&floor);
            tx.query(sql, &all)
        })?;
        rows.iter().map(entry_of).collect()
    }
}

#[cfg(any(test, feature = "testing"))]
impl PostgresAudit {
    /// Tests: make the next append's `COMMIT` fail as `fault` says; `lookup_answers` false
    /// makes the lookup of its last record id fail too.
    #[doc(hidden)]
    pub fn fail_next_commit(&self, fault: CommitFault, lookup_answers: bool) {
        *self
            .inner
            .hooks
            .commit_fault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((fault, lookup_answers));
    }

    /// Tests: as [`Self::fail_next_commit`], for the next append to any tenant's own chain.
    #[doc(hidden)]
    pub fn fail_next_tenant_commit(&self, fault: CommitFault) {
        *self
            .inner
            .hooks
            .tenant_commit_fault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(fault);
    }

    /// Tests: make step `step` (1 to 6) of the next prune transactions fail; 0 turns it off.
    #[doc(hidden)]
    pub fn fail_prune_at_step(&self, step: u8) {
        self.inner
            .hooks
            .prune_fail_at
            .store(step, std::sync::atomic::Ordering::SeqCst);
    }

    /// Tests: how many passes the checkpoint signer of this handle has finished, idle ones
    /// on a node that does not lead included.
    #[doc(hidden)]
    pub fn signer_passes(&self) -> u64 {
        self.inner.signer.passes()
    }

    /// Tests: run `f` once, when the next caller has asked the signer for a pass over the default
    /// chain and before it looks for its answer, with the number of that pass.
    #[doc(hidden)]
    pub fn once_a_pass_is_asked(&self, f: impl FnOnce(u64) + Send + 'static) {
        self.inner.signer.once_asked.set(f);
    }

    /// Tests: serve at most `cap` tenant chains in each signer pass.
    #[doc(hidden)]
    #[must_use]
    pub fn with_chains_per_pass(self, cap: usize) -> Self {
        self.inner.signer.set_chains_per_pass(cap);
        self
    }

    /// Tests: wait `every` before a failed signer pass is tried again (one second otherwise).
    #[doc(hidden)]
    #[must_use]
    pub fn with_signer_retry_every(self, every: std::time::Duration) -> Self {
        self.inner.signer.set_retry_every(every);
        self
    }

    /// Tests: how many appends of this handle found the prune gate held and waited for it.
    #[doc(hidden)]
    pub fn gate_waits(&self) -> u64 {
        self.inner
            .hooks
            .gate_waits
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Tests: run `f` once, after the next commit that fails and before its lookup.
    #[doc(hidden)]
    pub fn before_next_lookup(&self, f: impl FnOnce() + Send + 'static) {
        set_hook(&self.inner.hooks.before_lookup, f);
    }

    /// Tests: run `f` once, in the next refund's or grant's transaction, after its bound
    /// check and before its commit.
    #[doc(hidden)]
    pub fn after_next_bound_check(&self, f: impl FnOnce() + Send + 'static) {
        set_hook(&self.inner.hooks.after_bound_check, f);
    }

    /// Tests: run `f` once, in the next prune step's transaction, after the anchor is locked
    /// and checked and before the deletes.
    #[doc(hidden)]
    pub fn on_next_prune_step(&self, f: impl FnOnce() + Send + 'static) {
        set_hook(&self.inner.hooks.on_prune_step, f);
    }

    /// Tests: run `f` once, after the next prune signed and before its transaction.
    #[doc(hidden)]
    pub fn on_next_prune_signed(&self, f: impl FnOnce() + Send + 'static) {
        *self
            .inner
            .hooks
            .on_prune_signed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(f));
    }

    /// Tests: run `f` once, right after the transaction of the next prune of any chain, before
    /// it hands its record to the signer and calls its hooks (to have a pass run between the
    /// two). The prune holds its gate then: `f` must not append through this handle.
    #[doc(hidden)]
    pub fn on_next_prune_committed(&self, f: impl FnOnce() + Send + 'static) {
        set_hook(&self.inner.hooks.on_prune_committed, f);
    }

    /// Tests: run `f` once in the next change unit's `chain` (`RecordedChanges`), after the
    /// unit's writes and before its records are chained: the moment a node can be deposed
    /// between a change and its record.
    #[doc(hidden)]
    pub fn before_next_unit_chain(&self, f: impl FnOnce() + Send + 'static) {
        self.before_unit_chain_number(1, f);
    }

    /// Tests: [`before_next_unit_chain`](Self::before_next_unit_chain), for the `n`-th
    /// change unit to chain from now (1 is the next one).
    #[doc(hidden)]
    pub fn before_unit_chain_number(&self, n: usize, f: impl FnOnce() + Send + 'static) {
        self.inner
            .hooks
            .unit_chains_to_skip
            .store(n.saturating_sub(1), std::sync::atomic::Ordering::SeqCst);
        set_hook(&self.inner.hooks.before_unit_chain, f);
    }

    /// Tests: run `f` once in the `n`-th change unit to commit from now (1 is the next one),
    /// before its admission check and its `COMMIT`: after every write of the unit, the
    /// writes it makes after its records (a result's labels) included.
    #[doc(hidden)]
    pub fn before_unit_commit_number(&self, n: usize, f: impl FnOnce() + Send + 'static) {
        self.inner
            .hooks
            .unit_commits_to_skip
            .store(n.saturating_sub(1), std::sync::atomic::Ordering::SeqCst);
        set_hook(&self.inner.hooks.before_unit_commit, f);
    }

    /// Tests: the next `n` calls of `chain_apply_trust` fail with a store fault once the plan
    /// passed its checks, as a database that went away while the chain's keys were read: the
    /// chain is then left with a trust of its signer alone.
    #[doc(hidden)]
    pub fn fail_next_chain_trusts(&self, n: usize) {
        self.inner
            .hooks
            .trust_faults
            .store(n, std::sync::atomic::Ordering::SeqCst);
    }

    /// Tests: the next `n` calls of `chain_set_signer` that set a signer fail with a store
    /// fault: the chain is then left with no signer and no key.
    #[doc(hidden)]
    pub fn fail_next_chain_signers(&self, n: usize) {
        self.inner
            .hooks
            .signer_faults
            .store(n, std::sync::atomic::Ordering::SeqCst);
    }

    /// Tests: the next `n` reads of a chain's imported section, which each step that gives a
    /// chain its signer or its trust makes, answer that the store is overloaded.
    #[doc(hidden)]
    pub fn overload_next_key_steps(&self, n: usize) {
        self.inner
            .hooks
            .key_step_overloads
            .store(n, std::sync::atomic::Ordering::SeqCst);
    }

    /// Tests: take every connection a call of the default tenant can get now
    /// ([`super::PostgresLeaseStore::hold_shared_connections`]).
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn hold_shared_connections(&self) -> Vec<super::SharedConnectionHold<'_>> {
        self.inner.store.hold_shared_connections()
    }

    /// Tests: how many of the reads of [`overload_next_key_steps`](Self::overload_next_key_steps)
    /// were not made yet.
    #[doc(hidden)]
    pub fn key_step_overloads_left(&self) -> usize {
        self.inner
            .hooks
            .key_step_overloads
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Tests: [`PostgresLeaseStore::hold_tenant_connections`](super::PostgresLeaseStore::hold_tenant_connections)
    /// of the audit log's own store.
    #[doc(hidden)]
    pub fn hold_tenant_connections(
        &self,
        tenant: &attenuo_core::TenantId,
    ) -> Vec<super::TenantConnectionHold<'_>> {
        self.inner.store.hold_tenant_connections(tenant)
    }

    /// Tests: run `f` once in the next append's transaction (a drain of pending records
    /// too), after its rows are written and before its admission check and its `COMMIT`: it
    /// holds the fence's share lock and the audit head then.
    #[doc(hidden)]
    pub fn before_next_append_commit(&self, f: impl FnOnce() + Send + 'static) {
        set_hook(&self.inner.hooks.before_append_commit, f);
    }

    /// Tests: run `f` once, in the next pending record's transaction, after its row is
    /// inserted and before its commit.
    #[doc(hidden)]
    pub fn on_next_pending_insert(&self, f: impl FnOnce() + Send + 'static) {
        *self
            .inner
            .hooks
            .on_pending_insert
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(f));
    }

    /// Tests: how many appends and change units of `tenant`'s chain wait for its turn now.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn chain_turn_waiters(&self, tenant: &attenuo_core::TenantId) -> usize {
        self.inner.turns.waiting(tenant.as_str())
    }

    /// Tests: the lease store this log writes through (same schema, same pool).
    #[doc(hidden)]
    pub fn store(&self) -> &PostgresLeaseStore {
        &self.inner.store
    }

    /// Tests: `audit_entry_hash` of the database (the function the chain trigger hashes with).
    ///
    /// # Errors
    ///
    /// A store fault.
    #[doc(hidden)]
    pub fn sql_entry_hash(
        &self,
        seq: u64,
        prev_hash: &str,
        record_json: &str,
    ) -> Result<String, AuditError> {
        let seq = big(seq, "seq")?;
        self.inner.store.read(|tx| {
            get(
                &tx.query_one(
                    "SELECT audit_entry_hash($1, $2, $3)",
                    &[&seq, &prev_hash, &record_json],
                )?,
                0,
            )
        })
    }
}

impl Drop for PostgresAudit {
    fn drop(&mut self) {
        // The threads first: each holds the shared state, and stops when asked.
        if let Some(Some(w)) = self.drain.take() {
            w.stop();
        }
        if let Some(Some(w)) = self.signer.take() {
            w.stop();
        }
    }
}

/// The chain engine's view of one transaction on Postgres. The head is read once, locked in a
/// write transaction, and kept; rows are buffered and written by [`PgChainTx::flush`], one
/// multi-row `INSERT` and the head moved, before any other read and before the commit.
pub(super) struct PgChainTx<'a, 'c> {
    pub(super) tx: &'a mut Tx<'c>,
    /// Lock `audit_head` `FOR UPDATE` (a write transaction); a read-only snapshot reads it.
    lock: bool,
    head: Option<(u64, String)>,
    last: Option<u64>,
    rows: Vec<(AuditEntry, String)>,
    /// What counts as signed (`trust.rs`).
    pub(super) trust: &'a super::trust::Trust,
    /// How a prune's age check walks its rows (`retention.rs`).
    pub(super) walk: super::retention::AgeWalk,
    /// The sink whose verified delivery rows count an anchor as shipped (`deliveries.rs`).
    pub(super) deliveries: Option<&'a str>,
    /// Tests: the step at which a prune fails on purpose.
    #[cfg(any(test, feature = "testing"))]
    pub(super) fail_at: u8,
}

impl<'a, 'c> PgChainTx<'a, 'c> {
    pub(super) fn new(tx: &'a mut Tx<'c>, lock: bool, trust: &'a super::trust::Trust) -> Self {
        Self {
            tx,
            lock,
            head: None,
            last: None,
            rows: Vec::new(),
            trust,
            walk: super::retention::AgeWalk::default(),
            deliveries: None,
            #[cfg(any(test, feature = "testing"))]
            fail_at: 0,
        }
    }

    /// Write the buffered rows, in seq order, and move the head over them.
    pub(super) fn flush(&mut self) -> Result<(), AuditError> {
        if self.rows.is_empty() {
            return Ok(());
        }
        // The epoch the transaction's fence checked: the triggers refuse any other.
        let epoch = self.tx.epoch.ok_or_else(|| {
            AuditError::Storage("audit rows written in a transaction without the fence".into())
        })?;
        let n = self.rows.len();
        let mut seq = Vec::with_capacity(n);
        let mut prev = Vec::with_capacity(n);
        let mut hash = Vec::with_capacity(n);
        let mut id = Vec::with_capacity(n);
        let mut at = Vec::with_capacity(n);
        let mut decision = Vec::with_capacity(n);
        let mut reason = Vec::with_capacity(n);
        let mut subject = Vec::with_capacity(n);
        let mut agents = Vec::with_capacity(n);
        let mut depth = Vec::with_capacity(n);
        let mut digest = Vec::with_capacity(n);
        let mut leases = Vec::with_capacity(n);
        let mut server = Vec::with_capacity(n);
        let mut tool = Vec::with_capacity(n);
        let mut args = Vec::with_capacity(n);
        let mut session: Vec<Option<String>> = Vec::with_capacity(n);
        let mut policies = Vec::with_capacity(n);
        let mut json = Vec::with_capacity(n);
        let mut kind = Vec::with_capacity(n);
        let mut chain: Vec<Option<String>> = Vec::with_capacity(n);
        for (e, j) in &self.rows {
            let r = &e.record;
            seq.push(big(e.seq, "seq")?);
            prev.push(e.prev_hash.clone());
            hash.push(e.entry_hash.clone());
            id.push(r.id.to_string());
            at.push(super::fmt_time(r.at)?);
            decision.push(r.decision.as_str().to_owned());
            reason.push(r.reason.clone());
            subject.push(r.originating_subject.clone());
            agents.push(serde_json::to_string(&r.agents)?);
            depth.push(i64::try_from(r.chain_depth).unwrap_or(i64::MAX));
            digest.push(r.chain_digest.clone());
            leases.push(serde_json::to_string(&r.leases)?);
            server.push(r.server.clone());
            tool.push(r.tool.clone());
            args.push(r.arguments_digest.clone());
            session.push(r.session_id.clone());
            policies.push(e.policy_ids_column()?);
            json.push(j.clone());
            kind.push(r.kind.as_str().to_owned());
            chain.push(r.chain_id.clone());
        }
        self.tx.execute(
            "INSERT INTO audit (seq, prev_hash, entry_hash, record_id, at, decision, reason, \
             originating_subject, agents, chain_depth, chain_digest, leases, server, tool, \
             arguments_digest, session_id, policy_ids, record_json, kind, chain_id, epoch) \
             SELECT u.*, $21 FROM unnest($1::bigint[], $2::text[], $3::text[], $4::text[], \
             $5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $10::bigint[], \
             $11::text[], $12::text[], $13::text[], $14::text[], $15::text[], $16::text[], \
             $17::text[], $18::text[], $19::text[], $20::text[]) AS u ORDER BY 1",
            &[
                &seq, &prev, &hash, &id, &at, &decision, &reason, &subject, &agents, &depth,
                &digest, &leases, &server, &tool, &args, &session, &policies, &json, &kind, &chain,
                &epoch,
            ],
        )?;
        let (top, top_hash) = self
            .head
            .clone()
            .ok_or_else(|| AuditError::Storage("rows chained without the head".into()))?;
        let top = big(top, "seq")?;
        self.tx.execute(
            "UPDATE audit_head SET seq = $1, entry_hash = $2, epoch = $3 WHERE id = 1",
            &[&top, &top_hash, &epoch],
        )?;
        self.rows.clear();
        Ok(())
    }

    fn read_head(&mut self) -> Result<(u64, String), AuditError> {
        let row = if self.lock {
            self.tx.query_one(
                "SELECT seq, entry_hash FROM audit_head WHERE id = 1 FOR UPDATE",
                &[],
            )?
        } else {
            self.tx
                .query_one("SELECT seq, entry_hash FROM audit_head WHERE id = 1", &[])?
        };
        Ok((seq_of(get(&row, 0)?)?, get(&row, 1)?))
    }
}

impl ChainTx for PgChainTx<'_, '_> {
    fn head_link(&mut self) -> Result<(u64, String), AuditError> {
        if let Some(h) = &self.head {
            return Ok(h.clone());
        }
        let h = self.read_head()?;
        self.head = Some(h.clone());
        Ok(h)
    }

    fn newest_checkpoint_seq(&mut self) -> Result<u64, AuditError> {
        if let Some(l) = self.last {
            return Ok(l);
        }
        // The newest one that verifies: a checkpoint row nobody signed does not shorten the
        // unsigned tail.
        let l = super::trust::newest_signed_seq(self.tx, self.trust)?;
        self.last = Some(l);
        Ok(l)
    }

    fn insert_entry(&mut self, entry: &AuditEntry, record_json: &str) -> Result<(), AuditError> {
        storable(record_json)?;
        self.head_link()?;
        self.head = Some((entry.seq, entry.entry_hash.clone()));
        self.rows.push((entry.clone(), record_json.to_owned()));
        Ok(())
    }

    /// Only a checkpoint whose signature verifies (`trust.rs`): a row nobody signed is no
    /// prune boundary, no stand-in for a pruned entry, and no checkpoint of the head.
    fn checkpoint_at(&mut self, seq: u64) -> Result<Option<Checkpoint>, AuditError> {
        self.flush()?;
        super::trust::signed_checkpoint_at(self.tx, self.trust, seq)
    }

    /// A version 2 checkpoint (of a tenant's chain) is refused before anything is written.
    fn insert_checkpoint_if_absent(&mut self, cp: &Checkpoint) -> Result<bool, AuditError> {
        if let Some(problem) = crate::checkpoint::version_problem(
            &crate::chain::ChainRef::default_chain(),
            cp.seq,
            cp.tenant.as_deref(),
        ) {
            return Err(AuditError::ChainNotServed(problem));
        }
        self.flush()?;
        let seq = big(cp.seq, "seq")?;
        let n = self.tx.execute(
            "INSERT INTO checkpoints (seq, head_hash, at, kid, signature) \
             VALUES ($1, $2, $3, $4, $5) ON CONFLICT (seq) DO NOTHING",
            &[&seq, &cp.head_hash, &cp.at, &cp.kid, &cp.signature],
        )?;
        if n == 1 {
            let newest = self.last.unwrap_or(0).max(cp.seq);
            self.last = Some(newest);
            return Ok(true);
        }
        // Another row holds the seq. One whose signature this handle cannot verify is not
        // taken as signed, and cannot be replaced (no update, no delete): refused, so the
        // signer fails and the log stops at its bound until someone looks (fail closed). Most
        // often it is signed by a key this handle was not given: another node rotated its
        // key, and this one must trust the new key ([`AuditLog::trust_checkpoint_keys`]).
        if matches!(
            super::trust::checkpoint_at(self.tx, self.trust, cp.seq)?,
            super::trust::Stored::Unsigned
        ) {
            return Err(AuditError::Corrupt {
                seq: cp.seq,
                detail: chain_engine::fault::STORED_UNTRUSTED.into(),
            });
        }
        Ok(false)
    }

    fn min_reader_version(&mut self) -> Result<u32, AuditError> {
        min_reader_version_in(self.tx)
    }
}

/// The schema's `min_reader_version`, read in `tx`: the record format gate of an append
/// ([`chain_engine::append_in`]).
///
/// # Errors
///
/// A database fault, or [`AuditError::Storage`] for a value that is missing or not a version.
pub(super) fn min_reader_version_in(tx: &mut Tx<'_>) -> Result<u32, AuditError> {
    let value: Option<String> = tx
        .query_opt(
            "SELECT value FROM audit_meta WHERE key = 'min_reader_version'",
            &[],
        )?
        .map(|r| get(&r, 0))
        .transpose()?;
    value
        .as_deref()
        .and_then(crate::log::parse_reader_version)
        .ok_or_else(|| {
            AuditError::Storage(
                "audit_meta min_reader_version is missing or not a version: the schema was \
                 changed outside attenuo"
                    .into(),
            )
        })
}

impl CheckpointTx for PgChainTx<'_, '_> {
    fn entry(&mut self, seq: u64) -> Result<Option<AuditEntry>, AuditError> {
        self.flush()?;
        let Ok(seq) = i64::try_from(seq) else {
            return Ok(None);
        };
        self.tx
            .query_opt(
                concat!("SELECT ", entry_columns!(), " FROM audit WHERE seq = $1"),
                &[&seq],
            )?
            .map(|r| entry_of(&r))
            .transpose()
    }

    /// The newest anchor whose signature verifies (`trust::signed_anchor`): the signer
    /// signs the time of its prune record, and a prune names it as the previous one.
    /// With a delivery sink (a prune's transaction), an anchor whose delivery a verified
    /// row records counts as shipped, whichever node shipped it (plan PR 8).
    fn newest_anchor(&mut self) -> Result<Option<StoredAnchor>, AuditError> {
        self.flush()?;
        let mut a = super::trust::signed_anchor(self.tx, self.trust)?;
        if let (Some(sink), Some(found)) = (self.deliveries, a.as_mut()) {
            super::deliveries::mark_shipped(self.tx, self.trust, sink, found)?;
        }
        Ok(a)
    }

    fn first_sealed_row(&mut self, after: u64, through: u64) -> Result<Option<u64>, AuditError> {
        self.flush()?;
        first_sealed_in(self.tx, big(after, "seq")?, big(through, "seq")?)
    }
}

/// The first row of the default chain in `(after, through]` that is read as a sealed one
/// ([`SEALED_MEMBER`]).
pub(super) fn first_sealed_in(
    tx: &mut Tx<'_>,
    after: i64,
    through: i64,
) -> Result<Option<u64>, AuditError> {
    let row = tx.query_one(
        "SELECT min(seq) FROM audit WHERE seq > $1 AND seq <= $2 AND strpos(record_json, $3) > 0",
        &[&after, &through, &SEALED_MEMBER],
    )?;
    let min: Option<i64> = get(&row, 0)?;
    Ok(min.and_then(|s| u64::try_from(s).ok()))
}

/// Whether a server `ERROR` of SQLSTATE `code` at `COMMIT` means the transaction was rolled
/// back: a constraint or a deferred trigger refused it (`23`, `P0`), a serialization failure or
/// deadlock (`40`, but not `40003`), a data, syntax or privilege error (`22`, `42`), a lock or
/// limit error (`55`, `54`), a feature or transaction-state error (`0A`, `25`), or a canceled
/// statement (`57014`). Every other code leaves the outcome open: a connection error (`08`),
/// an operator intervention (`57P0x`), a system or internal error (`58`, `XX`),
/// `statement_completion_unknown` (`40003`, which says just that: Postgres does not raise it,
/// some servers and proxies that speak its protocol do at `COMMIT`), anything new.
pub(super) fn rolled_back(code: &str) -> bool {
    code == "57014"
        || (code != "40003"
            && matches!(
                code.get(..2),
                Some("23" | "P0" | "40" | "22" | "42" | "55" | "54" | "0A" | "25")
            ))
}

/// The error of a commit whose answer was lost on purpose (a test).
#[cfg(any(test, feature = "testing"))]
fn lost(what: &str) -> AuditError {
    // The shape a real lost connection has: a database error the server did not send.
    super::pool::db_error(std::io::Error::new(
        std::io::ErrorKind::ConnectionAborted,
        format!("the connection was lost {what} (test hook)"),
    ))
}

impl Inner {
    /// What a checkpoint or anchor of the chain of `tenant` must verify under: the chain's
    /// own keys, nothing for a chain with no keys while own keys are required, the handle's
    /// keys otherwise ([`crate::chain_keys`]).
    pub(super) fn trust_of(&self, tenant: &TenantId) -> Arc<super::trust::Trust> {
        self.chain_keys.trust_of(tenant, &self.trust)
    }

    /// The floor of a read: the `through_seq` of the newest anchor this handle trusts
    /// (`trust.rs`), read on `tx`, as the last parameter of a [`retained`] read.
    pub(super) fn floor(&self, tx: &mut Tx<'_>) -> Result<i64, AuditError> {
        big(super::trust::read_floor(tx, &self.trust)?, "seq")
    }

    /// The automatic checkpoint interval, when checkpoints are kept.
    pub(super) fn every(&self) -> Option<u64> {
        self.checkpointing.as_ref().map(|c| c.every)
    }

    /// The backend named in a timeout: the external signer's, or `key file`.
    pub(super) fn signer_backend(&self) -> &'static str {
        self.checkpointing
            .as_ref()
            .and_then(|c| c.signer().backend())
            .unwrap_or("key file")
    }

    /// One append transaction (see the module docs): the pending records drained first, then
    /// the longest prefix of `records` under the bound.
    pub(super) fn commit(&self, records: Vec<Item>, slack: bool) -> Committed {
        #[cfg(any(test, feature = "testing"))]
        let _gate = match self.gate.try_read() {
            Ok(g) => g,
            Err(_) => {
                self.hooks
                    .gate_waits
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                self.gate
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
            }
        };
        #[cfg(not(any(test, feature = "testing")))]
        let _gate = self
            .gate
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let store = &self.store;
        let mut conn = match store.pool.get() {
            Ok(c) => c,
            Err(e) => return Err(CommitFailure::NotCommitted(e, records)),
        };
        let deadline = Deadline::after(store.io_timeout());
        // The default tenant's scope: the pending rows it drains are the default tenant's
        // rows of `audit_pending`, under row-level security (schema 15). The default chain's
        // own tables have none.
        let default = attenuo_core::TenantId::default_tenant();
        let default_chain = crate::ChainRef::default_chain();
        let mut tx = match store.begin(
            &mut conn,
            deadline,
            "ISOLATION LEVEL READ COMMITTED",
            super::Scope::Tenant(&default),
        ) {
            Ok(tx) => tx,
            Err(e) => return Err(CommitFailure::NotCommitted(e, records)),
        };
        let every = self.every();
        let mut records = Some(records);
        let body = (|| -> Result<_, CommitFailure> {
            let not = |e: AuditError, r: &mut Option<Vec<Item>>| {
                CommitFailure::NotCommitted(e, r.take().unwrap_or_default())
            };
            store
                .fence(&mut tx, true)
                .and_then(|_| tx.batch("SET LOCAL synchronous_commit = on"))
                .map_err(|e| not(e, &mut records))?;
            let mut ctx = PgChainTx::new(&mut tx, true, &self.trust);
            let head = ctx.head_link().map_err(|e| not(e, &mut records))?;
            self.signer
                .check_head(&head)
                .map_err(|e| not(e, &mut records))?;
            let sealed = self.sealing.sealer(&default_chain).is_some();
            let drained = super::pending::drain_in(&mut ctx, every, sealed)
                .map_err(|e| not(e, &mut records))?;
            let appended = chain_engine::append_in(
                &mut ctx,
                records.take().unwrap_or_default(),
                every,
                chain_engine::Bound::of(slack),
            )
            .map_err(CommitFailure::from)?;
            if let Err(e) = ctx.flush() {
                return Err(CommitFailure::NotCommitted(e, appended.into_items()));
            }
            if let Err(e) = super::pending::delete_drained(&mut ctx, &drained.ids) {
                return Err(CommitFailure::NotCommitted(e, appended.into_items()));
            }
            #[cfg(any(test, feature = "testing"))]
            take_hook(&self.hooks.before_append_commit);
            // Work whose admission was withdrawn while it waited (another term, another
            // takeover attempt) commits nothing (as `PostgresLeaseStore::write_with`).
            if !store.leader_fence().admitted_here() {
                let e = AuditError::LeaderFenced {
                    epoch: store.leader_fence().held_epoch(),
                };
                return Err(CommitFailure::NotCommitted(e, appended.into_items()));
            }
            #[cfg(any(test, feature = "testing"))]
            let fault = self
                .hooks
                .commit_fault
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            #[cfg(not(any(test, feature = "testing")))]
            let fault: Option<((), bool)> = None;
            Ok((drained, appended, fault))
        })();
        let (drained, appended, fault) = match body {
            Ok(v) => v,
            Err(e) => {
                let _ = PostgresLeaseStore::finish(&mut tx, "ROLLBACK");
                return Err(e);
            }
        };
        let (left_open, error) = match self.send_commit(&mut tx, fault) {
            Ok(()) => {
                drop(tx);
                drop(conn);
                self.after_commit(&drained.entries, &appended);
                return Ok((appended.entries, appended.rest));
            }
            Err(e) => e,
        };
        drop(tx);
        drop(conn);
        // The transaction's last entry is looked up: its hash commits to every entry before
        // it. When the batch held drained pending rows only, another transaction that drained
        // the same rows from the same head wrote the same entries, so a match cannot tell whose
        // commit it was: found, not ours.
        let last: Vec<AuditEntry> = appended
            .entries
            .last()
            .or(drained.entries.last())
            .cloned()
            .into_iter()
            .collect();
        #[cfg(any(test, feature = "testing"))]
        take_hook(&self.hooks.before_lookup);
        #[cfg(any(test, feature = "testing"))]
        let found = match fault {
            Some((_, false)) => Err(AuditError::Storage("the lookup failed (test hook)".into())),
            _ => self.lookup(&last),
        };
        #[cfg(not(any(test, feature = "testing")))]
        let found = self.lookup(&last);
        let mut outcome = chain_engine::settle_commit(&last, left_open, found);
        if appended.entries.is_empty() {
            if let chain_engine::Outcome::Committed { ours } = &mut outcome {
                *ours = false;
            }
        }
        if matches!(outcome, chain_engine::Outcome::Committed { ours: true }) {
            // Committed after all: handed over to the signer as any commit. The head handed
            // over is the row just read back (`lookup` found it at that seq, of that hash).
            self.after_commit(&drained.entries, &appended);
        }
        Err(CommitFailure::Uncertain(Uncertain {
            outcome,
            error,
            written: appended.entries.len(),
            rest: appended.rest.len(),
        }))
    }

    /// Tests: how the commit on `tenant`'s chain is to fail. Its refusal is the head of that
    /// chain moved past its newest row, as the default chain's in [`Self::send_commit`].
    #[cfg(any(test, feature = "testing"))]
    pub(super) fn tenant_commit_fault(
        &self,
        tx: &mut Tx<'_>,
        tenant: &TenantId,
    ) -> Option<(CommitFault, bool)> {
        let hook = &self.hooks.tenant_commit_fault;
        let fault = hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()?;
        if fault == CommitFault::ServerRefused {
            let moved = "UPDATE tenant_audit_heads SET seq = seq + 1 WHERE tenant";
            tx.batch(&format!("{moved} = '{tenant}'"))
                .expect("the head moves");
            return None;
        }
        Some((fault, true))
    }

    /// Send `COMMIT`; on failure, whether the server ended the transaction itself with an
    /// error (`true`: it rolled back) and the error.
    #[cfg(any(test, feature = "testing"))]
    pub(super) fn send_commit(
        &self,
        tx: &mut Tx<'_>,
        fault: Option<(CommitFault, bool)>,
    ) -> Result<(), (bool, AuditError)> {
        match fault.map(|(f, _)| f) {
            Some(CommitFault::ServerRefused) => {
                // A real refusal: the head names a seq no row has, which the deferred head
                // trigger refuses at the commit.
                if let Err(e) = tx.batch("UPDATE audit_head SET seq = seq + 1 WHERE id = 1") {
                    return Err(self.commit_failed(tx, e));
                }
                self.commit_now(tx)
            }
            // Both lost faults go through `commit_failed`, so its classification of an error
            // the server did not send is what decides.
            Some(CommitFault::LostBeforeCommit) => {
                tx.conn.poison();
                tx.open = false;
                Err(self.commit_failed(tx, lost("before its commit")))
            }
            Some(CommitFault::ErrorAfterCommit) => {
                self.commit_now(tx)?;
                Err(self.commit_failed(tx, lost("after its commit")))
            }
            Some(CommitFault::NotReplicated) => {
                let before = tx.conn.warnings();
                if let Err(e) = tx.batch(
                    "DO $w$ BEGIN RAISE WARNING 'attenuo test: committed locally, but might \
                     not have been replicated'; END $w$",
                ) {
                    return Err(self.commit_failed(tx, e));
                }
                self.commit_counted(tx, before)
            }
            None => self.commit_now(tx),
        }
    }

    #[cfg(not(any(test, feature = "testing")))]
    pub(super) fn send_commit(
        &self,
        tx: &mut Tx<'_>,
        _fault: Option<((), bool)>,
    ) -> Result<(), (bool, AuditError)> {
        self.commit_now(tx)
    }

    fn commit_now(&self, tx: &mut Tx<'_>) -> Result<(), (bool, AuditError)> {
        let before = tx.conn.warnings();
        self.commit_counted(tx, before)
    }

    /// `COMMIT`, then the warnings the server sent since `before`: a `COMMIT` that came with
    /// one (Postgres sends one when the wait for a synchronous standby was cancelled: the
    /// transaction "has already committed locally, but might not have been replicated") is
    /// outcome-unknown (ADR-0037 sections 7 and 10), as a commit whose answer was lost. The
    /// lookup then finds it, and its callers are denied.
    fn commit_counted(&self, tx: &mut Tx<'_>, before: u64) -> Result<(), (bool, AuditError)> {
        let out = tx.batch("COMMIT");
        tx.open = false;
        out.map_err(|e| self.commit_failed(tx, e))?;
        if tx.conn.warnings() > before {
            return Err(self.commit_failed(tx, super::not_replicated()));
        }
        Ok(())
    }

    /// Classify a failed commit: an `ERROR` the server sent, of a class that means it
    /// rolled the transaction back, proves it absent; anything else (the connection lost, the
    /// deadline, a `FATAL`, an error of class `08`, `57P0x`, `58` or `XX`, or a code this does
    /// not know) leaves the outcome open. The connection is dropped either way.
    fn commit_failed(&self, tx: &mut Tx<'_>, e: AuditError) -> (bool, AuditError) {
        let server_rolled_back = match &e {
            AuditError::Database(db) => super::rolled_back(db),
            _ => false,
        };
        if tx.open {
            // A statement before the COMMIT failed: roll back here.
            let _ = tx.batch("ROLLBACK");
            tx.open = false;
        }
        tx.conn.poison();
        (server_rolled_back, e)
    }

    /// `(seq, entry_hash)` of the row that holds the record id of the first of `entries`
    /// (the caller passes one entry) at its seq, or else the first such row, read on another
    /// connection.
    pub(super) fn lookup(
        &self,
        entries: &[AuditEntry],
    ) -> Result<Option<(u64, String)>, AuditError> {
        let Some(first) = entries.first() else {
            return Ok(None);
        };
        let id = first.record.id.to_string();
        let seq = big(first.seq, "seq")?;
        self.store.read(|tx| {
            tx.query_opt(
                "SELECT seq, entry_hash FROM audit WHERE record_id = $1 \
                 ORDER BY seq = $2 DESC, seq LIMIT 1",
                &[&id, &seq],
            )?
            .map(|r| Ok((seq_of(get(&r, 0)?)?, get(&r, 1)?)))
            .transpose()
        })
    }

    /// After a commit: the head and the newest boundary handed to the signer, which is woken
    /// when a checkpoint is owed; the waits of `wait_recorded` woken.
    pub(super) fn after_commit(&self, drained: &[AuditEntry], appended: &chain_engine::Appended) {
        let head = appended
            .entries
            .last()
            .or(drained.last())
            .map(|e| (e.seq, e.entry_hash.clone()));
        if let Some(head) = head {
            let boundary = appended.boundary.clone().or_else(|| {
                let every = self.every().filter(|e| *e > 0)?;
                drained
                    .iter()
                    .rev()
                    .find(|e| e.seq % every == 0)
                    .map(|e| (e.seq, e.entry_hash.clone()))
            });
            let owes = appended.owes
                || self
                    .every()
                    .filter(|e| *e > 0)
                    .is_some_and(|every| head.0 - head.0 % every > appended.last);
            if self.checkpointing.is_some() {
                self.signer.note_tail(head.0, appended.last);
            }
            self.signer.hand_off(head, boundary);
            if owes {
                self.signer.wake();
            }
        }
        let mut n = self
            .commits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *n += 1;
        drop(n);
        self.committed.notify_all();
    }
}

impl AuditSink for PostgresAudit {
    fn append(&self, record: DecisionRecord) -> Result<AuditEntry, AuditError> {
        self.append_with(record, false)
    }

    /// Every append commits with `synchronous_commit = on`: this is [`append`](Self::append).
    fn append_synced(&self, record: DecisionRecord) -> Result<AuditEntry, AuditError> {
        self.append_with(record, false)
    }

    fn head(&self) -> Result<Option<AuditEntry>, AuditError> {
        Ok(self
            .query_entries(
                concat!(
                    "SELECT ",
                    entry_columns!(),
                    " FROM audit WHERE seq = (SELECT seq FROM audit_head WHERE id = 1) AND ",
                    retained!("$1")
                ),
                &[],
            )?
            .pop())
    }

    /// Fails rather than answer over a hole: the rows past the floor are never missing.
    fn range(&self, from_seq: u64, n: usize) -> Result<Vec<AuditEntry>, AuditError> {
        let from = bound(from_seq);
        let (floor, rows) = self.inner.store.fenced_snapshot(|tx| {
            let floor = self.inner.floor(tx)?;
            let rows = tx.query(
                concat!(
                    "SELECT ",
                    entry_columns!(),
                    " FROM audit WHERE seq >= $1 AND ",
                    retained!("$3"),
                    " ORDER BY seq LIMIT $2"
                ),
                &[&from, &limit(n), &floor],
            )?;
            Ok((floor, rows))
        })?;
        let entries = rows.iter().map(entry_of).collect::<Result<Vec<_>, _>>()?;
        let floor = seq_of(floor)?;
        contiguous(&entries, from_seq.max(floor.saturating_add(1)), floor)?;
        Ok(entries)
    }

    /// From the anchor this handle trusts (`trust.rs`), as the reads: an anchor nobody signed
    /// does not move where the walk starts.
    fn verify_chain(&self) -> Result<VerifyReport, AuditError> {
        let (head, top, anchor) = self.inner.store.fenced_snapshot(|tx| {
            let (head, top) = head_and_top(tx)?;
            Ok((
                head,
                top,
                super::trust::trusted_anchor(tx, &self.inner.trust)?,
            ))
        })?;
        let upper = head.max(top);
        let check = Some((head, top));
        match anchor {
            None => crate::log::verify_entries(self.entries_through(None, upper, check)),
            Some(a) => crate::log::walk_entries(
                &crate::chain::ChainRef::default_chain(),
                self.entries_through(Some(a.anchor.through_seq), upper, check),
                Some((
                    a.anchor.through_seq.saturating_add(1),
                    a.anchor.through_hash.clone(),
                )),
                |_| {},
            )
            .map(|mut r| {
                r.unauthenticated_start = Some(a.anchor.through_seq);
                r
            }),
        }
    }

    fn checkpoint(&self) -> Result<(u64, String), AuditError> {
        Ok(match self.head()? {
            Some(h) => (h.seq, h.entry_hash),
            None => (0, GENESIS_HASH.to_string()),
        })
    }
}

impl AuditLog for PostgresAudit {
    fn append_with_slack(&self, record: DecisionRecord) -> Result<AuditEntry, AuditError> {
        self.append_with(record, true)
    }

    fn set_checkpoint_signer(
        &self,
        signer: attenuo_token::DetachedSigner,
    ) -> Result<String, AuditError> {
        let c = self
            .inner
            .checkpointing
            .as_ref()
            .ok_or(AuditError::NoCheckpointSigner)?;
        // No key of a tenant's chain signs the store's own (once own keys are required), from
        // the check to the swap.
        let _changing = self.inner.chain_keys.changing();
        crate::AuditChainsIn::chain_check_kids(
            self,
            &attenuo_core::TenantId::default_tenant(),
            &[signer.kid()],
        )?;
        self.inner.trust.add(signer.kid(), signer.public_key());
        let mut current = c
            .signer
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(std::mem::replace(&mut *current, signer).kid())
    }

    fn checkpoint_signer_kid(&self) -> Option<String> {
        self.inner.checkpointing.as_ref().map(|c| c.signer().kid())
    }

    fn prepare_checkpoint_signer(
        &self,
        signer: attenuo_token::DetachedSigner,
    ) -> Result<crate::SignerSwap<'_>, AuditError> {
        let c = self
            .inner
            .checkpointing
            .as_ref()
            .ok_or(AuditError::NoCheckpointSigner)?;
        // No key of a tenant's chain: checked here, before the wait; the caller holds its own
        // lock from here to the commit (the server's keyring lock).
        {
            let _changing = self.inner.chain_keys.changing();
            crate::AuditChainsIn::chain_check_kids(
                self,
                &attenuo_core::TenantId::default_tenant(),
                &[signer.kid()],
            )?;
        }
        // Waits for a transaction storing a checkpoint or an anchor, and holds the next ones
        // off until the swap is committed or dropped.
        let mut current = c
            .signer
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let trust = &self.inner.trust;
        Ok(crate::SignerSwap::new(move || {
            trust.add(signer.kid(), signer.public_key());
            Ok(std::mem::replace(&mut *current, signer).kid())
        }))
    }

    fn plan_checkpoint_trust(
        &self,
        keys: &CheckpointKeys,
    ) -> Result<crate::CheckpointTrust, AuditError> {
        let kids: Vec<String> = keys.kids().map(str::to_owned).collect();
        crate::AuditChainsIn::chain_check_kids(
            self,
            &attenuo_core::TenantId::default_tenant(),
            &kids,
        )?;
        let trust = &self.inner.trust;
        let now = trust.state();
        let mut plan = crate::CheckpointTrust::default();
        for (kid, key) in keys.entries() {
            plan.keys.insert(kid.to_owned(), key.to_vec());
        }
        // The keys that signed a row the log holds, with the highest seq each signed: a key
        // the file no longer lists keeps that seq as its ceiling. When they cannot be read,
        // nothing is planned (the reload fails).
        // The stored ceilings too (signed rows, see `nodes`).
        let (retained, stored) = self.inner.store.snapshot(|tx| {
            let floor = self.inner.floor(tx)?;
            let retained = super::trust::named_kids(tx, trust, floor)?.0;
            Ok((retained, super::nodes::verified_ceilings(tx, keys)?))
        })?;
        let left_out: BTreeSet<&str> = now
            .keys
            .keys()
            .map(String::as_str)
            .filter(|kid| !plan.keys.contains_key(*kid))
            .collect();
        // A key that signed no such row but the newest delivery that counts of a tenant's chain
        // or of the platform chain keeps a ceiling too, 0 unless it has one. No entry of the log
        // has the seq 0, so with it the key vouches for no entry of the default chain. Its time
        // says up to when the key vouches for the deliveries of the other chains.
        let mut kept: BTreeSet<String> = left_out
            .iter()
            .filter(|kid| retained.contains_key(**kid))
            .map(|kid| (*kid).to_owned())
            .collect();
        // With no such chain yet, no delivery there can need the time of a drop.
        let others = if kept.len() < left_out.len() {
            self.other_chains()?
        } else {
            Vec::new()
        };
        if !others.is_empty() {
            let drops = self.inner.store.snapshot(|tx| {
                super::nodes::drops(tx, &now.own_uncapped_keys(), |kid| {
                    plan.keys.contains_key(kid)
                })
            })?;
            // When a chain's newest delivery cannot be told, any key may have signed it.
            match self.newest_delivery_signers(&others)? {
                Some(signers) => kept.extend(
                    signers
                        .into_iter()
                        .filter(|k| left_out.contains(k.as_str())),
                ),
                None => kept.extend(left_out.iter().map(|kid| (*kid).to_owned())),
            }
            // So does one whose time cannot be told: the signer of its first ceiling may be
            // listed now.
            kept.extend(
                drops
                    .untimed
                    .iter()
                    .filter(|k| left_out.contains(k.as_str()))
                    .cloned(),
            );
            // So does a key that signed a ceiling of one that is kept: that row says when the
            // other key was dropped, and it counts only while its signer is known
            // (`nodes::drops`). When the ceilings could not all be read, any key may be such a
            // signer.
            if drops.full {
                kept.extend(left_out.iter().map(|kid| (*kid).to_owned()));
            }
            let mut next: Vec<String> = kept.iter().cloned().collect();
            while let Some(kid) = next.pop() {
                for signer in drops.signed_by.get(&kid).into_iter().flatten() {
                    if left_out.contains(signer.as_str()) && kept.insert(signer.clone()) {
                        next.push(signer.clone());
                    }
                }
            }
        }
        for (kid, key) in now.keys {
            if !kept.contains(&kid) {
                continue;
            }
            // The lowest of the newest seq it signed that the log holds, the ceiling it is under
            // and the stored one. A 0 is none of these: it is there for its time only
            // (`nodes::verified_ceilings`).
            let signed = retained.get(&kid).copied();
            let stored = stored.get(&kid).filter(|(k, _)| *k == key).map(|s| s.1);
            let ceiling = [signed, now.ceilings.get(&kid).copied(), stored]
                .into_iter()
                .flatten()
                .filter(|&c| c > 0)
                .min()
                .unwrap_or(0);
            if signed.is_some_and(|seq| ceiling < seq) {
                tracing::warn!(
                    key = %kid,
                    ceiling,
                    signed_through = signed,
                    "the keys file leaves out an audit key that was dropped before, at a ceiling \
                     below the newest entry it signed for: what it signed above that ceiling does \
                     not verify once it is dropped again; list the key for as long as that must \
                     verify"
                );
            }
            plan.ceilings.insert(kid.clone(), ceiling);
            plan.keys.insert(kid, key);
        }
        Ok(plan)
    }

    /// The keys of `keys`, and every key a stored ceiling row names that verifies under one
    /// of them (`nodes::verified_ceilings`), up to the lowest such ceiling.
    fn listed_checkpoint_trust(
        &self,
        keys: &CheckpointKeys,
    ) -> Result<crate::CheckpointTrust, AuditError> {
        let kids: Vec<String> = keys.kids().map(str::to_owned).collect();
        crate::AuditChainsIn::chain_check_kids(
            self,
            &attenuo_core::TenantId::default_tenant(),
            &kids,
        )?;
        let stored = self
            .inner
            .store
            .snapshot(|tx| super::nodes::verified_ceilings(tx, keys))?;
        let mut plan = crate::CheckpointTrust::default();
        for (kid, key) in keys.entries() {
            plan.keys.insert(kid.to_owned(), key.to_vec());
        }
        for (kid, (key, ceiling)) in stored {
            if plan.keys.contains_key(&kid) {
                continue;
            }
            plan.ceilings.insert(kid.clone(), ceiling);
            plan.stored.insert(kid.clone());
            plan.keys.insert(kid, key);
        }
        Ok(plan)
    }

    fn apply_checkpoint_trust(&self, plan: crate::CheckpointTrust) {
        // The handle's own signer stays trusted: it signs from here on.
        let own = self
            .inner
            .checkpointing
            .as_ref()
            .map(|c| c.signer())
            .map(|s| (s.kid(), s.public_key()));
        // A source store's key vouches for a tenant's imported section only: the store's own
        // chain is given none.
        self.inner.trust.apply(plan.without_source_keys(), own);
    }

    fn checkpoint_trust(&self) -> crate::CheckpointTrust {
        self.inner.trust.state()
    }

    /// The `kid`s of the rows that verify under a key the handle trusts (`trust::named_kids`,
    /// and `trust::tenant_named_kids` for every tenant's chain): a row the runtime role
    /// inserted names any `kid` it likes, and must not stop a start.
    /// The names on the other rows are [`unverified_kids`](PostgresAudit::unverified_kids).
    fn signing_kids(&self) -> Result<BTreeSet<String>, AuditError> {
        let trust = &self.inner.trust;
        let mut kids: BTreeSet<String> = self.inner.store.snapshot(|tx| {
            let floor = self.inner.floor(tx)?;
            Ok(super::trust::named_kids(tx, trust, floor)?
                .0
                .into_keys()
                .collect())
        })?;
        // The store's signer signs every tenant's chain too: a key one of their checkpoints
        // verifies under must stay as well.
        kids.extend(self.tenant_signing_kids()?);
        Ok(kids)
    }

    fn checkpoint_signed(&self, now: OffsetDateTime) -> Result<Checkpoint, AuditError> {
        if self.inner.checkpointing.is_none() {
            return Err(AuditError::NoCheckpointSigner);
        }
        let trust = &self.inner.trust;
        let (head, existing) = self.inner.store.fenced_snapshot(|tx| {
            let r = tx.query_one("SELECT seq, entry_hash FROM audit_head WHERE id = 1", &[])?;
            let seq = seq_of(get(&r, 0)?)?;
            let hash: String = get(&r, 1)?;
            Ok(((seq, hash), super::trust::checkpoint_at(tx, trust, seq)?))
        })?;
        match existing {
            super::trust::Stored::Signed(cp) if cp.head_hash == head.1 => return Ok(cp),
            // Never sign over a conflict: the log and an earlier checkpoint disagree.
            super::trust::Stored::Signed(_) => {
                return Err(AuditError::Corrupt {
                    seq: head.0,
                    detail: chain_engine::fault::CONFLICT.into(),
                })
            }
            // A row nobody signed holds the seq, and cannot be replaced: as the signer.
            super::trust::Stored::Unsigned => {
                return Err(AuditError::Corrupt {
                    seq: head.0,
                    detail: chain_engine::fault::STORED_CONFLICT.into(),
                })
            }
            super::trust::Stored::Empty => {}
        }
        let deadline = Instant::now() + SIGNING_BUDGET;
        self.request_pass(deadline, Some(now))?;
        let signed = self.inner.store.fenced_snapshot(|tx| {
            super::trust::SignedScan::new(head.0, u64::MAX, false, super::trust::SCAN_MAX)
                .next(tx, trust)
        })?;
        signed.ok_or_else(|| {
            super::signer::timeout(
                self.inner.signer_backend(),
                "no checkpoint of the head was signed within the signing budget",
            )
        })
    }

    fn checkpoint_if_new(&self, now: OffsetDateTime) -> Result<Option<Checkpoint>, AuditError> {
        // The newest checkpoint that verifies: a row nobody signed does not make the head
        // look checkpointed.
        let (head, last) = self.inner.store.fenced_snapshot(|tx| {
            let head = super::trust::head_seq(tx)?;
            Ok((
                head,
                super::trust::newest_signed_seq(tx, &self.inner.trust)?,
            ))
        })?;
        if head == 0 || head <= last {
            return Ok(None);
        }
        self.checkpoint_signed(now).map(Some)
    }

    fn settle_checkpoints(&self) -> Result<(), AuditError> {
        if self.inner.checkpointing.is_none() {
            return Ok(());
        }
        self.request_pass(Instant::now() + SIGNING_BUDGET, None)
    }

    /// The ones that verify only (`trust.rs`), from the floor on (the one there stays, the
    /// anchor names it): an export never ships a row nobody signed.
    fn checkpoints_between(&self, from: u64, to: u64) -> Result<Vec<Checkpoint>, AuditError> {
        let trust = &self.inner.trust;
        self.inner.store.fenced_snapshot(|tx| {
            let floor = super::trust::read_floor(tx, trust)?;
            let mut walk = super::trust::SignedScan::new(from.max(floor), to, false, i64::MAX);
            let mut out = Vec::new();
            while let Some(cp) = walk.next(tx, trust)? {
                out.push(cp);
            }
            Ok(out)
        })
    }

    /// As [`checkpoints_between`](Self::checkpoints_between), newest first.
    fn checkpoints_before(&self, before: u64, n: usize) -> Result<Vec<Checkpoint>, AuditError> {
        let trust = &self.inner.trust;
        let Some(top) = before.checked_sub(1) else {
            return Ok(Vec::new());
        };
        self.inner.store.fenced_snapshot(|tx| {
            let floor = super::trust::read_floor(tx, trust)?;
            let mut walk = super::trust::SignedScan::new(floor, top, true, i64::MAX);
            let mut out = Vec::new();
            while out.len() < n {
                match walk.next(tx, trust)? {
                    Some(cp) => out.push(cp),
                    None => break,
                }
            }
            Ok(out)
        })
    }

    /// The first one at or after `seq` that verifies.
    fn checkpoint_covering(&self, seq: u64) -> Result<Option<Checkpoint>, AuditError> {
        let trust = &self.inner.trust;
        self.inner.store.fenced_snapshot(|tx| {
            let floor = super::trust::read_floor(tx, trust)?;
            super::trust::SignedScan::new(seq.max(floor), u64::MAX, false, i64::MAX).next(tx, trust)
        })
    }

    fn verify_chain_signed(&self, keys: &CheckpointKeys) -> Result<SignedVerifyReport, AuditError> {
        let (head, top, checkpoints, anchors) = self.verify_snapshot()?;
        let report = self.verify_signed_from(
            head.max(top),
            Some((head, top)),
            &checkpoints,
            &anchors,
            keys,
        )?;
        if report.ok {
            return Ok(report);
        }
        // The walk reads a page per statement, so a prune that commits (and deletes rows)
        // meanwhile can look like a break. When the anchors changed since the snapshot, walk
        // once more from a new one.
        let again = self.verify_snapshot()?;
        if again.3 == anchors {
            return Ok(report);
        }
        self.verify_signed_from(
            again.0.max(again.1),
            Some((again.0, again.1)),
            &again.2,
            &again.3,
            keys,
        )
    }

    fn open_entry(&self, entry: &AuditEntry) -> Result<DecisionRecord, AuditError> {
        self.inner.sealing.open(&ChainRef::default_chain(), entry)
    }

    fn holds_sealed(&self, from: u64, through: u64) -> Result<bool, AuditError> {
        chain_engine::holds_sealed(through, |through| {
            self.inner.store.fenced_snapshot(|tx| {
                let mut chain = PgChainTx::new(tx, false, &self.inner.trust);
                chain_engine::look_for_sealed(&mut chain, from, through)
            })
        })
    }

    fn open_page(
        &self,
        entries: &[AuditEntry],
        until: Option<Instant>,
    ) -> Result<Vec<PageEntry>, AuditError> {
        let chain = ChainRef::default_chain();
        self.inner.sealing.open_page(&chain, entries, until)
    }

    fn seals_records(&self) -> bool {
        self.inner.sealing.seals(&ChainRef::default_chain())
    }

    fn range_filtered(
        &self,
        from_seq: u64,
        to_seq: u64,
        filter: &RecordFilter,
        n: usize,
    ) -> Result<Vec<AuditEntry>, AuditError> {
        self.entries_matching(
            from_seq,
            to_seq,
            &EntryFilter::from(filter),
            Order::Ascending,
            n,
        )
    }

    fn entries_matching(
        &self,
        lo: u64,
        hi: u64,
        filter: &EntryFilter,
        order: Order,
        n: usize,
    ) -> Result<Vec<AuditEntry>, AuditError> {
        let mut out = Vec::new();
        if n == 0 {
            return Ok(out);
        }
        if filter.is_empty() {
            return self.entries_between(lo, hi, order, n);
        }
        let kinds: Option<Vec<&str>> =
            (!filter.kinds.is_empty()).then(|| filter.kinds.iter().map(|k| k.as_str()).collect());
        let decision = filter.decision.as_ref().map(attenuo_core::Decision::as_str);
        let search = Search::new(filter, &self.inner.sealing, &ChainRef::default_chain())?;
        let agent = search.agent_patterns()?;
        // The column holds a JSON array of strings: look for the element as a quoted string.
        let lease = match &filter.lease {
            Some(l) => Some(like_contains(&serde_json::to_string(&l.0)?)),
            None => None,
        };
        let since = filter.since.map(super::fmt_time).transpose()?;
        let until = filter.until.map(super::fmt_time).transpose()?;
        let batch = limit(n);
        let mut lo = bound(lo);
        let mut hi = bound(hi);
        while lo <= hi {
            let params: [&(dyn tokio_postgres::types::ToSql + Sync); 15] = [
                &lo,
                &hi,
                &kinds,
                &decision,
                &filter.reason,
                &search.subject,
                &agent,
                &lease,
                &search.server,
                &search.tool,
                &filter.chain_id,
                &since,
                &until,
                &batch,
                &filter.arguments_digest,
            ];
            // A first cut by the columns, never by a pattern of the caller's (the `LIKE`
            // patterns are escaped); every row is decoded and matched in Rust below.
            let rows = match order {
                Order::Ascending => self.query_entries(
                    concat!(
                        "SELECT ",
                        entry_columns!(),
                        " FROM audit WHERE seq >= $1 AND seq <= $2 ",
                        "AND ($3::text[] IS NULL OR kind = ANY($3)) \
                         AND ($4::text IS NULL OR decision = $4) \
                         AND ($5::text IS NULL OR reason = $5) \
                         AND ($6::text[] IS NULL OR originating_subject = ANY($6)) \
                         AND ($7::text[] IS NULL OR agents LIKE ANY($7)) \
                         AND ($8::text IS NULL OR leases LIKE $8 ESCAPE '\\') \
                         AND ($9::text[] IS NULL OR server = ANY($9)) \
                         AND ($10::text[] IS NULL OR tool = ANY($10)) \
                         AND ($11::text IS NULL OR chain_id = $11) \
                         AND ($15::text IS NULL OR arguments_digest = $15) \
                         AND ($12::text IS NULL OR at::timestamptz >= \
                              $12::timestamptz - interval '1 second') \
                         AND ($13::text IS NULL OR at::timestamptz <= \
                              $13::timestamptz + interval '1 second') AND ",
                        retained!("$16"),
                        " ORDER BY seq ASC LIMIT $14"
                    ),
                    &params,
                )?,
                Order::Descending => self.query_entries(
                    concat!(
                        "SELECT ",
                        entry_columns!(),
                        " FROM audit WHERE seq >= $1 AND seq <= $2 ",
                        "AND ($3::text[] IS NULL OR kind = ANY($3)) \
                         AND ($4::text IS NULL OR decision = $4) \
                         AND ($5::text IS NULL OR reason = $5) \
                         AND ($6::text[] IS NULL OR originating_subject = ANY($6)) \
                         AND ($7::text[] IS NULL OR agents LIKE ANY($7)) \
                         AND ($8::text IS NULL OR leases LIKE $8 ESCAPE '\\') \
                         AND ($9::text[] IS NULL OR server = ANY($9)) \
                         AND ($10::text[] IS NULL OR tool = ANY($10)) \
                         AND ($11::text IS NULL OR chain_id = $11) \
                         AND ($15::text IS NULL OR arguments_digest = $15) \
                         AND ($12::text IS NULL OR at::timestamptz >= \
                              $12::timestamptz - interval '1 second') \
                         AND ($13::text IS NULL OR at::timestamptz <= \
                              $13::timestamptz + interval '1 second') AND ",
                        retained!("$16"),
                        " ORDER BY seq DESC LIMIT $14"
                    ),
                    &params,
                )?,
            };
            let read_all = rows.len() < n;
            for entry in rows {
                let seq = bound(entry.seq);
                match order {
                    Order::Ascending => lo = seq.saturating_add(1),
                    Order::Descending => hi = seq.saturating_sub(1),
                }
                if search.matches(&entry.record) {
                    out.push(entry);
                    if out.len() == n {
                        return Ok(out);
                    }
                }
            }
            if read_all {
                break;
            }
        }
        Ok(out)
    }

    /// `None` past the head or at or below the floor; an error for a seq between them whose
    /// row is missing.
    fn entry_at(&self, seq: u64) -> Result<Option<AuditEntry>, AuditError> {
        let Ok(at) = i64::try_from(seq) else {
            return Ok(None);
        };
        let (floor, head, row) = self.inner.store.fenced_snapshot(|tx| {
            let floor = self.inner.floor(tx)?;
            let head = super::trust::head_seq(tx)?;
            let row = tx.query_opt(
                concat!(
                    "SELECT ",
                    entry_columns!(),
                    " FROM audit WHERE seq = $1 AND ",
                    retained!("$2")
                ),
                &[&at, &floor],
            )?;
            Ok((floor, head, row))
        })?;
        let floor = seq_of(floor)?;
        match row {
            Some(row) => entry_of(&row).map(Some),
            None if seq > floor && seq <= head => Err(super::trust::missing(seq, floor)),
            None => Ok(None),
        }
    }

    fn entry_by_record_id(&self, id: &str) -> Result<Option<AuditEntry>, AuditError> {
        let found = self.query_entries(
            concat!(
                "SELECT ",
                entry_columns!(),
                " FROM audit WHERE record_id = $1 AND ",
                retained!("$2"),
                " ORDER BY seq"
            ),
            &[&id],
        )?;
        Ok(found.into_iter().find(|e| e.record.id.to_string() == id))
    }

    fn first_entry_after(
        &self,
        after: u64,
        kind: attenuo_core::RecordKind,
        tool: &str,
        decision: &attenuo_core::Decision,
    ) -> Result<Option<AuditEntry>, AuditError> {
        let Ok(after) = i64::try_from(after) else {
            return Ok(None);
        };
        let chain = ChainRef::default_chain();
        let tools = self.inner.sealing.stored_as(&chain, TagField::Tool, tool)?;
        Ok(self
            .query_entries(
                concat!(
                    "SELECT ",
                    entry_columns!(),
                    " FROM audit WHERE kind = $1 AND tool = ANY($2) AND decision = $3 AND seq > $4 \
                     AND ",
                    retained!("$5"),
                    " ORDER BY seq LIMIT 1"
                ),
                &[&kind.as_str(), &tools, &decision.as_str(), &after],
            )?
            .pop())
    }

    fn issuance_records(
        &self,
        chain_id: &str,
        leases: &[&LeaseId],
    ) -> Result<Vec<AuditEntry>, AuditError> {
        let wanted: BTreeSet<&LeaseId> = leases.iter().copied().collect();
        let mut found: BTreeMap<LeaseId, AuditEntry> = BTreeMap::new();
        let rows = self.inner.store.fenced_snapshot(|tx| {
            let floor = self.inner.floor(tx)?;
            tx.query(
                concat!(
                    "SELECT ",
                    entry_columns!(),
                    " FROM audit WHERE chain_id = $1 AND kind IN ('root_token', 'exchange') \
                     AND ",
                    retained!("$2"),
                    " ORDER BY seq"
                ),
                &[&chain_id, &floor],
            )
        })?;
        for row in &rows {
            let entry = entry_of(row)?;
            let Some(last) = entry.record.leases.last() else {
                continue;
            };
            if wanted.contains(last) && !found.contains_key(last) {
                found.insert(last.clone(), entry);
            }
        }
        Ok(found.into_values().collect())
    }

    /// Nothing to move: every commit is durable in Postgres when it returns.
    fn flush_storage(&self) -> Result<Option<StorageFlush>, AuditError> {
        Ok(None)
    }
}

/// Refuse a record Postgres cannot store, before any write: one with the character U+0000 in
/// a string (canonical JSON writes it as the escape `\u0000`), which the triggers' `json`
/// functions cannot turn into text. A backslash written as text (`\\u0000` in the JSON)
/// is not that escape and passes. SQLite stores both (`differences.rs`).
///
/// # Errors
///
/// [`AuditError::Unstorable`] naming the character.
pub(super) fn storable(record_json: &str) -> Result<(), AuditError> {
    let bytes = record_json.as_bytes();
    let mut backslashes = 0usize;
    for (i, b) in bytes.iter().enumerate() {
        if *b == b'\\' {
            backslashes += 1;
            continue;
        }
        // An escape starts at an odd count of backslashes: `\\` pairs are text.
        if backslashes % 2 == 1 && bytes[i..].starts_with(b"u0000") {
            return Err(AuditError::Unstorable(
                "the record holds the character U+0000, which Postgres cannot store; nothing \
                 was written"
                    .into(),
            ));
        }
        backslashes = 0;
    }
    Ok(())
}

/// Fail unless `entries` are the seqs from `first` on, one after the other: a read never
/// answers over a hole past the floor at `floor` (`trust::read_floor`).
pub(super) fn contiguous(entries: &[AuditEntry], first: u64, floor: u64) -> Result<(), AuditError> {
    for (i, e) in entries.iter().enumerate() {
        let want = first.saturating_add(i as u64);
        if e.seq != want {
            return Err(super::trust::missing(want, floor));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::rolled_back;

    /// What a `COMMIT` error says of the transaction: rolled back, or open (then the append
    /// looks its records up).
    #[test]
    fn a_commit_error_is_a_rollback_only_when_its_code_says_so() {
        for code in [
            "23505", "23514", "P0001", "40001", "40P01", "22P02", "42501", "55P03", "54000",
            "0A000", "25P02", "57014",
        ] {
            assert!(rolled_back(code), "{code} is a rollback");
        }
        for code in [
            "40003", "08006", "08003", "57P01", "57P02", "57P03", "58000", "XX000", "53300", "",
            "4", "99999",
        ] {
            assert!(!rolled_back(code), "{code} leaves the outcome open");
        }
    }
}

//! [`SqliteLeaseStore`]: the lease registry, revocation, sessions, subjects, pruning and the
//! implementations of the store traits ([`crate::store`]).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::{Mutex, OnceLock};

use attenuo_core::fingerprint::Fingerprint;
use attenuo_core::{Charge, LeaseId, TenantId, WindowCharge};
use rusqlite::{params, Connection, OptionalExtension, Row};
use time::OffsetDateTime;

use super::approvals::{
    approval_from_row, approval_in, approvals_for_call, approvals_of_run, count_of_pending,
    count_of_run, list_of_pending, list_of_run, list_of_slice, pending_of_run, pending_of_tenant,
    slice_floor, Listed, APPROVAL_COLUMNS,
};
use super::budgets::{counter_in, prune_windows_in, refund_in, window_in};
use super::conn_lock::ConnLock;
use super::connection::{
    file_of, open_connection, open_memory_connection, with_full_sync, Durability, WriteGate,
};
use super::migrations::{migrate, SchemaState};
use super::span_counts::{self, Recorded, SpanCountMismatch};
use super::{fmt_time, parse_time};
use crate::approval::{rules, Approval, ApprovalState, ApprovalTake, Approver, Holder, LeaseCnf};
use crate::budget::{
    kind_static, summarize, ChargeOutcome, CounterKey, CounterSummary, HopLimit, ValueKey,
    USAGE_KINDS,
};
use crate::error::AuditError;
use crate::hmac_keys::{self, HmacKeys, HmacSlot, RunLimitKeysIn, SealedKeys, HMAC_KEYS};
use crate::lease::{
    ancestors_of, breadth_first, classify, prune_pass, run_state_prunable, session_prunable,
    IssuedLease, LeasePrune, LeasePruneState, LeaseRow, LeaseSelector, LeaseStatus, LeaseSubtree,
    PruneOps, RunLabel, RunStatePrune, SelectorRevocation, SessionBinding, SessionPrune,
};
use crate::sealed_approvals::{
    self, as_pending, changed_since, open_all, open_for_call, ApprovalRow, Created, Seen, Taking,
    Twins,
};
use crate::sealed_rows::{
    open_rows, open_subjects, revoke_until_stable, wanted, with_ready, with_user, Ready, Reason,
    StoreSealing, StoredLease, StoredReason, StoredReasons, TenantValues, UserWrite, Wanted,
};
use crate::spans::{
    evictions, message_room, SpanHit, SpanKey, MAX_SEQS_PER_PROBE, MAX_SPANS_PER_RUN,
};
use crate::store::{
    ApprovalStoreIn, LeaseRegistryIn, LeaseTreeIn, RunLimitsIn, RunStateIn, StoreRetention,
};
use crate::value_seal::{LeaseUser, LeaseUserCells, ValueWriter};
use crate::window::{UserKey, WindowPrune};

/// How many rows of the approvals table, of every tenant, one slice of the approvals listing
/// passes with the connection's lock held ([`SqliteLeaseStore::list_in_slices`]). More than a
/// page (`GET /admin/approvals` asks for at most 501), so that a tenant with most of the rows
/// gets its page from one slice or a few.
const LISTING_SLICE_ROWS: i64 = 1_000;

/// The most rows the approvals listing reads and sorts through an index under one hold of the
/// connection's lock: the approvals of one run, or a tenant's in state `pending`. Neither has a
/// cap of its own: a run's decided and expired approvals, and those a tenant let expire, stay
/// until the run-state prune. With more, the listing walks the table in slices.
const LISTING_INDEX_ROWS: i64 = 2_000;

/// Lease registry in SQLite.
///
/// A file-backed store runs at the [`Durability`] it was opened with, except that
/// [`revoke`](crate::LeaseRegistryIn::revoke) always commits with `synchronous=FULL`: losing a revocation
/// to a power failure would bring a revoked lease back, and revocations are rare enough that
/// their `fsync` does not matter. A [`charge`](crate::RunLimitsIn::charge) that charges a `sum` limit
/// commits with `synchronous=FULL` too, unless it is made with
/// [`charge_sync_deferred`](crate::RunLimitsIn::charge_sync_deferred), which commits it at the
/// store's level and leaves the sync to the caller's
/// [`append_synced`](crate::AuditSink::append_synced) on a [`SqliteAudit`](super::SqliteAudit) in the same file.
#[derive(Debug)]
pub struct SqliteLeaseStore {
    pub(super) conn: ConnLock,
    /// `None` for a connection this crate did not open (or an in-memory one): its pragmas are
    /// left alone.
    pub(super) durability: Option<Durability>,
    /// The database file (canonical path) of a store this crate opened on a file: the file a
    /// deferred `sum` charge's sync must cover. `None` otherwise, and then nothing is deferred.
    pub(super) file: Option<PathBuf>,
    /// Held across every write (see [`WriteGate`]); shared with a [`SqliteAudit`](super::SqliteAudit) on the same
    /// file.
    pub(super) gate: WriteGate,
    /// The keys run-limit values, span fingerprints and window users are digested under
    /// (`budget_meta`). Asked for with no lock of the store held.
    pub(super) hmac: Arc<HmacSlot>,
    /// The `rowid` of the last `lease_sessions` row a `prune_sessions` pass looked at; 0 to
    /// start from the first.
    session_cursor: Mutex<HashMap<String, i64>>,
    /// Where the next `prune_leases` pass starts (the `rowid` of the last `leases` row a pass
    /// looked at), and the run it is pruning, if any. Taken under `conn`.
    lease_prune: Mutex<HashMap<String, LeasePruneState<i64>>>,
    /// Where the next `prune_run_state` pass starts: the table (0 `budget_charges`, 1
    /// `budget_counters`, 2 `approvals`) and the `rowid` of the last row a pass looked at in
    /// it, 0 to start from the first.
    run_state_cursor: Mutex<HashMap<String, (u8, i64)>>,
    /// The tenants whose values are all sealed ([`crate::KeyRowsIn::values_sealed_at`]). Its
    /// lock is never held with `conn`.
    pub(super) sealed_since: crate::key_rows::SealedSince,
    /// What seals the values of the encrypted tenants ([`crate::value_seal`]).
    pub(super) sealing: StoreSealing,
    /// The file's schema version and what this open did to it.
    schema: SchemaState,
    /// Tests: every charge commit and the `synchronous` level it ran at.
    #[cfg(test)]
    pub(super) probe: Option<Arc<Mutex<Vec<String>>>>,
    /// Tests: run once by `take_approval` after its read, with no lock held.
    #[cfg(any(test, feature = "testing"))]
    after_approval_read: AfterRead,
    /// Tests: run once by `approvals` after a slice of its walk, with no lock of the store
    /// held.
    #[cfg(test)]
    between_listing_slices: AfterRead,
    /// Tests: run once by `approvals` at the start of a slice of its walk, with the
    /// connection's lock held.
    #[cfg(test)]
    in_listing_slice: AfterRead,
    /// The file a span-count comparison reads on a read-only connection of its own (a store
    /// on a file in WAL mode); `None` for an in-memory database or another journal mode, where
    /// the comparison runs on `conn`.
    count_check_file: Option<PathBuf>,
    /// Tests: run once by `span_count_mismatches` inside its read, before the comparison.
    #[cfg(any(test, feature = "testing"))]
    during_count_check: AfterRead,
    /// Tests: run once by `add_spans` inside the transaction that redoes a write after the
    /// count was found wrong, before (`.0`) and after (`.1`) it counts the run's rows.
    #[cfg(any(test, feature = "testing"))]
    span_redo: (RedoHook, RedoHook),
    /// Tests: run once by `register` or `register_issued` before it takes any lock of this
    /// store.
    #[cfg(any(test, feature = "testing"))]
    before_register: AfterRead,
    /// Tests: run once by `register_issued` inside its transaction, after the lease row.
    #[cfg(any(test, feature = "testing"))]
    issue_hook: crate::lease::IssueHook,
    /// Tests: run once by `register_issued` right after its `BEGIN`.
    #[cfg(any(test, feature = "testing"))]
    issue_begun: crate::lease::IssueHook,
    /// Tests: run once by `register_issued` after every write, before its `COMMIT`.
    #[cfg(any(test, feature = "testing"))]
    commit_hook: crate::lease::Hook<crate::lease::IssuedRecords>,
    /// Tests: how many `find_spans` calls ran, and how many probes they looked up in all.
    #[cfg(any(test, feature = "testing"))]
    span_lookups: (std::sync::atomic::AtomicU64, std::sync::atomic::AtomicU64),
    /// Tests: [`with_connection_page`](Self::with_connection_page).
    #[cfg(any(test, feature = "testing"))]
    pub(super) connection_page: Option<usize>,
    /// Each tenant's quotas ([`crate::quota`]).
    quotas: crate::TenantQuotas,
    /// What the opener asked this store to keep until it is closed
    /// ([`hold_until_closed`](Self::hold_until_closed)). Declared last: dropped after the
    /// connection is closed.
    held: Option<Arc<dyn std::any::Any + Send + Sync>>,
}

/// The three keys of `budget_meta`, name and value as stored.
fn hmac_rows(conn: &Connection) -> Result<BTreeMap<String, String>, AuditError> {
    let mut rows = BTreeMap::new();
    for name in HMAC_KEYS {
        let sql = format!("SELECT value FROM budget_meta WHERE key = '{name}'");
        rows.insert(name.to_owned(), conn.query_row(&sql, [], |r| r.get(0))?);
    }
    Ok(rows)
}

/// The keys of `budget_meta`, clear or, when `sealed` allows it, sealed.
fn hmac_slot(conn: &Connection, sealed: SealedKeys) -> Result<HmacSlot, AuditError> {
    let rows = hmac_rows(conn)?;
    HmacSlot::read(&rows, sealed, |rows| {
        let key = |name: &str, what: &str| {
            hex::decode(&rows[name])
                .map_err(|e| AuditError::Storage(format!("{what} is not hex: {e}")))
        };
        Ok(HmacKeys {
            value: ValueKey::new(&key("value_key", "budget value key")?),
            span: SpanKey::new(&key("span_key", "span key")?),
            user: UserKey::new(&key("user_key", "user window key")?),
        })
    })
}

impl RunLimitKeysIn for SqliteLeaseStore {
    fn sealed_run_limit_keys(&self) -> Result<Option<[String; 3]>, AuditError> {
        hmac_keys::sealed_texts(&hmac_rows(&*self.conn.lock()?)?)
    }

    fn replace_run_limit_keys(
        &self,
        before: &[String; 3],
        now: &[String; 3],
    ) -> Result<bool, AuditError> {
        hmac_keys::check_envelopes(now)?;
        let replaced = self.key_write(|tx| {
            if hmac_keys::sealed_texts(&hmac_rows(tx)?)?.as_ref() != Some(before) {
                return Ok(false);
            }
            for (name, text) in HMAC_KEYS.into_iter().zip(now) {
                let sql = "UPDATE budget_meta SET value = ?1 WHERE key = ?2";
                tx.execute(sql, [text.as_str(), name])?;
            }
            Ok(true)
        })?;
        if replaced {
            self.hmac.resealed(before, now)?;
        }
        Ok(replaced)
    }
}

/// A test hook run inside `add_spans`'s redo transaction, on its connection.
#[cfg(any(test, feature = "testing"))]
#[derive(Default)]
struct RedoHook(Mutex<Option<RedoFn>>);

/// What a [`RedoHook`] runs.
#[cfg(any(test, feature = "testing"))]
type RedoFn = Box<dyn FnOnce(&Connection) + Send>;

#[cfg(any(test, feature = "testing"))]
impl std::fmt::Debug for RedoHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RedoHook")
    }
}

#[cfg(any(test, feature = "testing"))]
impl RedoHook {
    fn run(&self, conn: &Connection) -> Result<(), AuditError> {
        let hook = self.0.lock()?.take();
        if let Some(f) = hook {
            f(conn);
        }
        Ok(())
    }
}

/// A test hook run between `take_approval`'s read and its write transaction.
#[cfg(any(test, feature = "testing"))]
#[derive(Default)]
struct AfterRead(Mutex<Option<Box<dyn FnOnce() + Send>>>);

#[cfg(any(test, feature = "testing"))]
impl std::fmt::Debug for AfterRead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AfterRead")
    }
}

impl SqliteLeaseStore {
    /// Open (or create) the registry at `path` with [`Durability::Normal`]. May be the same file
    /// as a [`SqliteAudit`](super::SqliteAudit).
    ///
    /// # Errors
    ///
    /// As [`open_with`](Self::open_with).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AuditError> {
        Self::open_with(path, Durability::default())
    }

    /// Open (or create) the registry at `path` in WAL mode with the given durability.
    /// Revocations commit with `synchronous=FULL` whatever `durability` says.
    ///
    /// # Errors
    ///
    /// [`AuditError::Database`] when the file cannot be opened or the schema cannot be created or
    /// upgraded, and [`AuditError::Storage`] when the file cannot be switched to WAL mode or a
    /// stored budget or span key is not hex; [`AuditError::Sealing`] when those keys are sealed
    /// under a customer-held key (see [`open_sealed`](Self::open_sealed)).
    pub fn open_with(path: impl AsRef<Path>, durability: Durability) -> Result<Self, AuditError> {
        Self::open_as(path.as_ref(), durability, SealedKeys::Refused)
    }

    /// [`open_with`](Self::open_with) for a store with customer-held keys: the values of the
    /// tenants `sealing` has a sealer for are written sealed, and the run-limit keys, when they
    /// are stored sealed, are opened with it at the first operation that needs one. Opening the
    /// store calls no key service.
    ///
    /// # Errors
    ///
    /// As [`open_with`](Self::open_with).
    pub fn open_sealed(
        path: impl AsRef<Path>,
        durability: Durability,
        sealing: Arc<dyn crate::value_seal::ValueSealing>,
    ) -> Result<Self, AuditError> {
        let mut store = Self::open_for_key_rows(path, durability)?;
        store.sealing = StoreSealing::new(sealing);
        Ok(store)
    }

    /// [`open_with`](Self::open_with) for the key rows only ([`KeyRowsIn`](crate::KeyRowsIn)):
    /// a sealing reads its keys through a handle like this one, before any store can be given
    /// it. On a store whose run-limit keys are sealed every operation that needs one fails with
    /// [`AuditError::Sealing`].
    ///
    /// # Errors
    ///
    /// As [`open_with`](Self::open_with).
    pub fn open_for_key_rows(
        path: impl AsRef<Path>,
        durability: Durability,
    ) -> Result<Self, AuditError> {
        Self::open_as(path.as_ref(), durability, SealedKeys::Kept)
    }

    fn open_as(
        path: &Path,
        durability: Durability,
        sealed: SealedKeys,
    ) -> Result<Self, AuditError> {
        let conn = open_connection(path, durability)?;
        let file = file_of(&conn);
        let mut store = Self::on_connection(conn, sealed)?;
        store.durability = Some(durability);
        store.file = file;
        Ok(store)
    }

    /// A registry in a private in-memory database, gone when the value is dropped.
    ///
    /// # Errors
    ///
    /// As [`from_connection`](Self::from_connection); an in-memory database should not fail to
    /// open.
    pub fn open_in_memory() -> Result<Self, AuditError> {
        Self::from_connection(open_memory_connection()?)
    }

    /// Wrap an existing connection, bringing its file to
    /// [`SCHEMA_VERSION`](crate::SCHEMA_VERSION) first (see [`schema`](Self::schema)). On a
    /// file that is already current (a [`SqliteAudit`](super::SqliteAudit) on the same file
    /// migrated it) this only reads `user_version`.
    ///
    /// # Errors
    ///
    /// [`AuditError::SchemaTooNew`] when a newer attenuo wrote the file;
    /// [`AuditError::Storage`] when a migration fails or the file holds an audit log this
    /// version refuses to adopt, its `min_reader_version` is above what this build reads, or a
    /// stored budget or span key is not hex;
    /// [`AuditError::Database`] when the schema cannot be read or written on `conn` (a read-only
    /// or foreign database, for example); [`AuditError::Sealing`] when those keys are sealed
    /// under a customer-held key (see [`open_sealed`](Self::open_sealed)).
    pub fn from_connection(conn: Connection) -> Result<Self, AuditError> {
        Self::on_connection(conn, SealedKeys::Refused)
    }

    fn on_connection(mut conn: Connection, sealed: SealedKeys) -> Result<Self, AuditError> {
        let schema = migrate(&mut conn)?;
        // A file that may hold records of a format this build does not read is not opened,
        // by the lease store either.
        super::migrations::check_reader_version(&conn, super::reader_of(&conn))?;
        let hmac = hmac_slot(&conn, sealed)?;
        let gate = WriteGate::for_file(file_of(&conn).as_deref());
        // Every run's span count is compared with its index here, and one that differs is
        // recounted and logged; a missing count table is made again. The store opens either
        // way (`span_counts`). The gate is taken only to repair.
        if !span_counts::check_at_open(&conn)?.is_clean() {
            let _turn = gate.hold();
            span_counts::repair_at_open(&mut conn)?;
        }
        let count_check_file = reader_file(&conn)?;
        Ok(Self {
            conn: ConnLock::new(conn),
            durability: None,
            file: None,
            gate,
            hmac: Arc::new(hmac),
            session_cursor: Mutex::default(),
            lease_prune: Mutex::default(),
            run_state_cursor: Mutex::default(),
            sealed_since: crate::key_rows::SealedSince::default(),
            sealing: StoreSealing::default(),
            schema,
            #[cfg(test)]
            probe: None,
            #[cfg(any(test, feature = "testing"))]
            after_approval_read: AfterRead::default(),
            #[cfg(test)]
            between_listing_slices: AfterRead::default(),
            #[cfg(test)]
            in_listing_slice: AfterRead::default(),
            count_check_file,
            #[cfg(any(test, feature = "testing"))]
            during_count_check: AfterRead::default(),
            #[cfg(any(test, feature = "testing"))]
            span_redo: Default::default(),
            #[cfg(any(test, feature = "testing"))]
            before_register: AfterRead::default(),
            #[cfg(any(test, feature = "testing"))]
            issue_hook: Default::default(),
            #[cfg(any(test, feature = "testing"))]
            issue_begun: Default::default(),
            #[cfg(any(test, feature = "testing"))]
            commit_hook: Default::default(),
            #[cfg(any(test, feature = "testing"))]
            span_lookups: Default::default(),
            #[cfg(any(test, feature = "testing"))]
            connection_page: None,
            quotas: crate::TenantQuotas::new(),
            held: None,
        })
    }

    /// The file's schema version and whether this open migrated it.
    pub fn schema(&self) -> SchemaState {
        self.schema
    }

    /// Run `f` against the underlying connection while holding the store's lock. For tests
    /// and operational tooling.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the store's lock, or whatever `f`
    /// returns.
    pub fn with_connection<R>(
        &self,
        f: impl FnOnce(&mut Connection) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        let mut conn = self.conn.lock()?;
        f(&mut conn)
    }

    /// Stop this connection from checkpointing the WAL when it commits
    /// (`wal_autocheckpoint=0`). Only for a store that shares its file with a
    /// [`SqliteAudit`](super::SqliteAudit) whose
    /// [`with_wal_checkpoints`](super::SqliteAudit::with_wal_checkpoints) is on: that
    /// checkpointer covers the whole file, and without this a token exchange that
    /// registers a lease would still run a checkpoint inline now and then. Nothing to do for
    /// an in-memory store.
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the store's lock, or
    /// [`AuditError::Database`] when the pragma is refused.
    pub fn without_wal_autocheckpoint(self) -> Result<Self, AuditError> {
        self.conn
            .lock()?
            .pragma_update(None, "wal_autocheckpoint", 0)?;
        Ok(self)
    }

    /// Have SQLite overwrite what a change of this connection deletes with zeros
    /// (`secure_delete`), so that a clear value replaced by a sealed one, or a row that was
    /// deleted, does not stay readable in the database file. For a store with customer-held
    /// keys. The copies SQLite keeps in the write-ahead log go with its next reset.
    ///
    /// # Errors
    ///
    /// The database refuses the setting.
    pub fn secure_delete(&self) -> Result<(), AuditError> {
        super::secure_delete(&*self.conn.lock()?)
    }

    /// Tests: whether [`secure_delete`](Self::secure_delete) is on.
    ///
    /// # Errors
    ///
    /// A store fault.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn secure_delete_is_on_for_tests(&self) -> Result<bool, AuditError> {
        super::secure_delete_is_on(&*self.conn.lock()?)
    }

    /// Keep `held` until this store is closed: it is dropped after the store's connection.
    /// For what must outlive every write to the file, whoever drops the store last (a
    /// server's single-writer fence).
    #[must_use]
    pub fn hold_until_closed(mut self, held: Arc<dyn std::any::Any + Send + Sync>) -> Self {
        self.held = Some(held);
        self
    }
}

impl SqliteLeaseStore {
    /// Seal the values of the tenants `sealing` has a sealer for. Test only until a server can
    /// be configured with customer keys (plan PR 7).
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn with_value_sealing(mut self, sealing: Arc<dyn crate::value_seal::ValueSealing>) -> Self {
        self.sealing = StoreSealing::new(sealing);
        self
    }

    /// Tests: how many connections a deletion of a user's reads at a time when it has to open
    /// them ([`crate::sealed_connections`]).
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn with_connection_page(mut self, rows: usize) -> Self {
        self.connection_page = Some(rows);
        self
    }

    /// The run-limit keys as the server that opened the store watches them.
    pub fn run_limit_keys(&self) -> crate::RunLimitKeys {
        crate::RunLimitKeys::of(&self.hmac)
    }

    /// The run-limit keys. They may have to be opened, which reads the store: call it with no
    /// lock of the store held.
    pub(super) fn hmac_keys(&self) -> Result<&HmacKeys, AuditError> {
        self.hmac.get(&self.sealing)
    }

    /// How an operation reads the values of `tenant`. It can read the store: call it with no
    /// lock of the store held.
    pub(super) fn values(&self, tenant: &TenantId) -> Result<TenantValues, AuditError> {
        TenantValues::new(tenant, self.sealing.tenant(tenant), || {
            Ok(crate::KeyRowsIn::values_sealed_at(self, tenant)?.is_some())
        })
    }

    /// Run `op`, one write of `tenant`'s rows that takes the store's locks itself, with the
    /// tenant's keys ready ([`with_ready`]).
    pub(super) fn sealing_write<R>(
        &self,
        tenant: &TenantId,
        op: impl FnMut(&ValueWriter<'_>) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        with_ready(|| Ready::prepare(tenant, self.sealing.tenant(tenant)), op)
    }

    /// The text of a revocation of `tenant`'s leases ([`Reason`]).
    fn reason<'a>(
        &'a self,
        tenant: &'a TenantId,
        text: &'a str,
    ) -> Reason<'a, impl FnMut(bool) -> Result<Ready, AuditError> + 'a> {
        Reason::new(text, move |_| {
            Ready::prepare(tenant, self.sealing.tenant(tenant))
        })
    }
}

impl LeaseTreeIn for SqliteLeaseStore {
    fn get(&self, tenant: &TenantId, lease: &LeaseId) -> Result<Option<LeaseRow>, AuditError> {
        Ok(self.rows(tenant, &[lease])?.remove(lease))
    }

    fn rows(
        &self,
        tenant: &TenantId,
        leases: &[&LeaseId],
    ) -> Result<BTreeMap<LeaseId, LeaseRow>, AuditError> {
        let mut stored = Vec::new();
        {
            let conn = self.conn.lock()?;
            for lease in leases {
                if let Some(row) = stored_in(&conn, tenant.as_str(), lease)? {
                    stored.push(((*lease).clone(), row));
                }
            }
        }
        open_rows(stored, || self.values(tenant))
    }

    fn expires_at(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
    ) -> Result<Option<OffsetDateTime>, AuditError> {
        let conn = self.conn.lock()?;
        Ok(get_in(&conn, tenant.as_str(), lease)?.map(|r| r.expires_at))
    }

    fn parents(
        &self,
        tenant: &TenantId,
        leases: &[&LeaseId],
    ) -> Result<BTreeMap<LeaseId, Option<LeaseId>>, AuditError> {
        let mut out = BTreeMap::new();
        for chunk in leases.chunks(PARENTS_PER_QUERY) {
            let conn = self.conn.lock()?;
            // One cached statement per chunk length; the tenant is `?1`, the ids follow.
            let sql = format!(
                "SELECT id, parent FROM leases WHERE tenant = ?1 AND id IN ({})",
                vec!["?"; chunk.len()].join(",")
            );
            let mut stmt = conn.prepare_cached(&sql)?;
            let mut rows = stmt.query(rusqlite::params_from_iter(
                std::iter::once(tenant.as_str()).chain(chunk.iter().map(|l| l.0.as_str())),
            ))?;
            while let Some(row) = rows.next()? {
                out.insert(
                    LeaseId(row.get::<_, String>(0)?),
                    row.get::<_, Option<String>>(1)?.map(LeaseId),
                );
            }
        }
        Ok(out)
    }

    fn subtree(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        max_nodes: usize,
    ) -> Result<Option<LeaseSubtree>, AuditError> {
        let read = {
            let mut conn = self.conn.lock()?;
            subtree_in(&mut conn, tenant.as_str(), lease, max_nodes)?
        };
        let Some((mut tree, reasons)) = read else {
            return Ok(None);
        };
        reasons.open_tree(&mut tree, || self.values(tenant))?;
        Ok(Some(tree))
    }
}

/// `SELECT id FROM sub`, where `sub` is lease `?1` of tenant `?2` and every lease of that
/// tenant descended from it, found through `leases_parent_idx` (a lease of another tenant
/// whose parent column names one of these is not descended from it). UNION (not UNION ALL) so an accidental cycle terminates.
/// `$limit` goes on the recursive select: `""` for the whole subtree, or a `LIMIT` that stops
/// the recursion early. Revocation and its preview ([`SqliteLeaseStore::subtree`]) both use
/// this, so the preview counts exactly the rows a revocation would change.
///
/// `+tenant` (here, in the statements around it and in the other walks by id, parent or rowid)
/// keeps a statement on the index it was written for: SQLite has no statistics of the tables,
/// and could otherwise take an index of schema 16 that starts with `tenant` for the equality
/// on `tenant` alone. Those indexes are partial (the leases not revoked, the approvals
/// pending), so only a statement with their condition can take them; the hint keeps a
/// statement on its index if one ever has it.
macro_rules! subtree_ids {
    ($limit:literal) => {
        concat!(
            "WITH RECURSIVE sub(id) AS ( \
                 SELECT id FROM leases WHERE id = ?1 AND tenant = ?2 \
                 UNION \
                 SELECT l.id FROM leases l JOIN sub ON l.parent = sub.id AND +l.tenant = ?2 ",
            $limit,
            ") SELECT id FROM sub"
        )
    };
}

/// The SQLite store's side of [`prune_pass`], inside the pass's transaction.
struct SqlitePrune<'a> {
    tx: &'a rusqlite::Transaction<'a>,
    /// The tenant of the pass: it reads and deletes only this tenant's rows.
    t: &'a str,
}

/// A lease row as `prune_pass` reads it.
fn prune_row(
    parent: Option<String>,
    expires_at: &str,
    revoked_at: Option<&str>,
) -> Result<LeaseRow, AuditError> {
    Ok(LeaseRow {
        parent: parent.map(LeaseId),
        expires_at: parse_time(expires_at)?,
        revoked_at: revoked_at.map(parse_time).transpose()?,
        revoke_reason: None,
    })
}

impl PruneOps for SqlitePrune<'_> {
    type Pos = i64;

    fn window(
        &mut self,
        after: Option<&i64>,
        limit: usize,
    ) -> Result<Vec<(i64, LeaseId, bool, LeaseRow)>, AuditError> {
        // A top is a lease with no parent, or whose parent row is gone (a store that lost
        // rows): its run is decided there, its descendants are skipped. `+l.tenant` keeps the
        // walk on the rowid, off any index that starts with the tenant (which would sort the
        // tenant's leases).
        type Seen = (i64, String, bool, Option<String>, String, Option<String>);
        let seen: Vec<Seen> = self
            .tx
            .prepare_cached(
                "SELECT l.rowid, l.id, (l.parent IS NULL OR NOT EXISTS \
                 (SELECT 1 FROM leases p WHERE p.id = l.parent AND p.tenant = l.tenant)), \
                 l.parent, l.expires_at, l.revoked_at FROM leases l \
                 WHERE l.rowid > ?1 AND +l.tenant = ?3 ORDER BY l.rowid LIMIT ?2",
            )?
            .query_map(
                params![
                    after.copied().unwrap_or(0),
                    i64::try_from(limit).unwrap_or(i64::MAX),
                    self.t
                ],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )?
            .collect::<Result<_, _>>()?;
        seen.into_iter()
            .map(|(rowid, id, top, parent, expires_at, revoked_at)| {
                let row = prune_row(parent, &expires_at, revoked_at.as_deref())?;
                Ok((rowid, LeaseId(id), top, row))
            })
            .collect()
    }

    fn children(
        &mut self,
        parent: &LeaseId,
        after: Option<&LeaseId>,
        limit: usize,
    ) -> Result<Vec<(LeaseId, LeaseRow, bool)>, AuditError> {
        // `leases_parent_idx` holds `(parent, rowid)`, so this is one index range, and the
        // `EXISTS` one probe of it per child.
        type Kid = (String, String, Option<String>, bool);
        let kids: Vec<Kid> = self
            .tx
            .prepare_cached(
                "SELECT l.id, l.expires_at, l.revoked_at, \
                 EXISTS (SELECT 1 FROM leases c WHERE c.parent = l.id AND +c.tenant = l.tenant) \
                 FROM leases l INDEXED BY leases_parent_idx WHERE l.parent = ?1 \
                 AND l.tenant = ?4 \
                 AND l.rowid > coalesce((SELECT rowid FROM leases WHERE id = ?2 AND tenant = ?4), 0) \
                 ORDER BY l.rowid LIMIT ?3",
            )?
            .query_map(
                params![
                    parent.0,
                    after.map(|a| a.0.as_str()),
                    i64::try_from(limit).unwrap_or(i64::MAX),
                    self.t
                ],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?
            .collect::<Result<_, _>>()?;
        kids.into_iter()
            .map(|(id, expires_at, revoked_at, has_kids)| {
                let row = prune_row(Some(parent.0.clone()), &expires_at, revoked_at.as_deref())?;
                Ok((LeaseId(id), row, has_kids))
            })
            .collect()
    }

    fn row(&mut self, lease: &LeaseId) -> Result<Option<LeaseRow>, AuditError> {
        get_in(self.tx, self.t, lease)
    }

    fn delete(&mut self, lease: &LeaseId) -> Result<bool, AuditError> {
        // Everything keyed by the lease first, the lease row last.
        for (table, column) in [
            ("lease_subjects", "id"),
            ("lease_bindings", "id"),
            ("lease_sessions", "chain_id"),
            ("hop_limits", "lease"),
            ("lease_resources", "id"),
            ("lease_cnf", "id"),
            ("run_labels", "chain_id"),
            // The run's span index and its count go together (`span_counts`).
            ("run_spans", "chain_id"),
            ("run_span_counts", "chain_id"),
        ] {
            self.tx
                .prepare_cached(&format!(
                    "DELETE FROM {table} WHERE {column} = ?1 AND tenant = ?2"
                ))?
                .execute([&lease.0, self.t])?;
        }
        let n = self
            .tx
            .prepare_cached("DELETE FROM leases WHERE id = ?1 AND tenant = ?2")?
            .execute([&lease.0, self.t])?;
        Ok(n > 0)
    }
}

/// What `add_spans` saw that shows the run's count is wrong.
#[derive(Debug)]
struct SpanCountDrift {
    /// The count as recorded, `None` when the run had no count row.
    recorded: Option<u64>,
    /// How it showed.
    found: &'static str,
}

/// What [`add_spans_in`] wrote.
#[derive(Debug, Clone, Copy)]
struct SpansWritten {
    /// How many fingerprints are in the index now.
    kept: usize,
    /// Some are not, of this result or of an older one.
    left_out: bool,
}

/// Say on every label of the run that its span index does not hold all
/// ([`RunLabel::left_out`]).
pub(super) const MARK_LEFT_OUT: &str =
    "UPDATE run_labels SET left_out = 1 WHERE chain_id = ?1 AND tenant = ?2 AND left_out = 0";

/// The writes of `add_spans` for a non-empty `hashes`, inside `tx`, given the run's row count
/// when it was just counted (`None`: read the recorded count). `Ok(Err(_))` when the count is
/// seen to be wrong; the caller rolls `tx` back and tries again with the rows counted.
///
/// The run's size comes from its row in `run_span_counts`, so the check reads one row however
/// large the run is. Only when the new set does not fit are the oldest results read, in `seq`
/// order, and only as far as the drop goes. The count is written once, from the rows the
/// statements report.
fn add_spans_in(
    tx: &rusqlite::Transaction<'_>,
    t: &str,
    chain_id: &str,
    seq: i64,
    hashes: &[[u8; 32]],
    counted: Option<u64>,
    message: bool,
) -> Result<Result<SpansWritten, SpanCountDrift>, AuditError> {
    let total = match counted {
        Some(n) => n,
        None => match span_counts::read_count(tx, t, chain_id)? {
            Recorded::Count(n) => n,
            Recorded::Absent if span_counts::has_rows(tx, t, chain_id)? => {
                return Ok(Err(SpanCountDrift {
                    recorded: None,
                    found: "the run has index rows but no count row",
                }));
            }
            Recorded::Absent => 0,
            Recorded::Invalid => {
                return Ok(Err(SpanCountDrift {
                    recorded: None,
                    found: "the run's count row holds no valid count",
                }));
            }
        },
    };
    let as_usize = |n: u64| {
        usize::try_from(n).map_err(|_| AuditError::Storage(format!("span count {n} out of range")))
    };
    if message {
        return add_message_spans_in(tx, t, chain_id, seq, hashes, total);
    }
    let ran_out = std::cell::Cell::new(false);
    let gone = {
        let mut oldest = tx.prepare_cached(span_counts::OLDEST_RESULTS)?;
        let mut rows = oldest.query_map(params![chain_id, t], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
        })?;
        let rows = std::iter::from_fn(|| {
            let row = rows.next();
            ran_out.set(row.is_none());
            row
        })
        .map(|row| {
            let (s, n) = row?;
            Ok::<_, AuditError>((
                u64::try_from(s).unwrap_or_default(),
                usize::try_from(n).unwrap_or_default(),
            ))
        });
        evictions(as_usize(total)?, rows, hashes.len())?
    };
    // With a right count the drop stops before the last stored result (an empty run plus a
    // set cut to the cap fits), so running out of results means the count is too high.
    if ran_out.get() {
        return Ok(Err(SpanCountDrift {
            recorded: Some(total),
            found: "the count is higher than the run's rows",
        }));
    }
    let mut deleted: u64 = 0;
    let mut inserted: u64 = 0;
    let left_out = gone.iter().any(|old| i64::try_from(*old) != Ok(seq));
    {
        let mut delete = tx.prepare_cached(span_counts::DELETE_RESULT)?;
        for old in gone {
            deleted +=
                delete.execute(params![chain_id, i64::try_from(old).unwrap_or(i64::MAX), t])?
                    as u64;
        }
        deleted += delete.execute(params![chain_id, seq, t])? as u64;
        let mut insert = tx.prepare_cached(span_counts::INSERT_SPAN)?;
        for h in hashes {
            inserted += insert.execute(params![chain_id, &h[..], seq, t])? as u64;
        }
    }
    if deleted > total {
        return Ok(Err(SpanCountDrift {
            recorded: Some(total),
            found: "the count is lower than the rows deleted",
        }));
    }
    span_counts::write_count(tx, t, chain_id, total - deleted + inserted)?;
    Ok(Ok(SpansWritten {
        kept: hashes.len(),
        left_out,
    }))
}

/// The writes of `add_message_spans` inside `tx`, given the run's count `total`: as
/// [`add_spans_in`] with nothing evicted, and only the first of `hashes` that fit in what is
/// left of [`MESSAGE_SPAN_ROOM`](crate::spans::MESSAGE_SPAN_ROOM) written.
fn add_message_spans_in(
    tx: &rusqlite::Transaction<'_>,
    t: &str,
    chain_id: &str,
    seq: i64,
    hashes: &[[u8; 32]],
    total: u64,
) -> Result<Result<SpansWritten, SpanCountDrift>, AuditError> {
    let deleted = tx
        .prepare_cached(span_counts::DELETE_RESULT)?
        .execute(params![chain_id, seq, t])? as u64;
    if deleted > total {
        return Ok(Err(SpanCountDrift {
            recorded: Some(total),
            found: "the count is lower than the rows deleted",
        }));
    }
    let held = usize::try_from(total - deleted).unwrap_or(usize::MAX);
    let room = message_room(held, hashes.len());
    let mut inserted: u64 = 0;
    {
        let mut insert = tx.prepare_cached(span_counts::INSERT_SPAN)?;
        for h in &hashes[..room] {
            inserted += insert.execute(params![chain_id, &h[..], seq, t])? as u64;
        }
    }
    if deleted > 0 || inserted > 0 {
        span_counts::write_count(tx, t, chain_id, total - deleted + inserted)?;
    }
    Ok(Ok(SpansWritten {
        kept: usize::try_from(inserted).unwrap_or(usize::MAX),
        left_out: room < hashes.len(),
    }))
}

fn revoke_in(
    conn: &mut Connection,
    t: &str,
    lease: &LeaseId,
    reason: &StoredReason<'_>,
    now: OffsetDateTime,
) -> Result<u64, AuditError> {
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    if get_in(&tx, t, lease)?.is_none() {
        return Err(AuditError::UnknownLease(lease.0.clone()));
    }
    let changed = revoke_subtree(&tx, t, lease, reason, now)?;
    tx.commit()?;
    Ok(changed as u64)
}

/// The unrevoked leases in the subtree of `lease` (itself included).
fn unrevoked_subtree(
    conn: &Connection,
    t: &str,
    lease: &LeaseId,
) -> Result<Vec<LeaseId>, AuditError> {
    let ids = conn
        .prepare_cached(concat!(
            "SELECT id FROM leases WHERE revoked_at IS NULL AND +tenant = ?2 AND id IN (",
            subtree_ids!(""),
            ")"
        ))?
        .query_map(params![lease.0, t], |r| r.get::<_, String>(0))?
        .map(|r| r.map(LeaseId))
        .collect::<Result<_, _>>()?;
    Ok(ids)
}

/// [`LeaseRegistry::preview_selected`] and [`LeaseRegistry::revoke_selected`] in one transaction
/// (`IMMEDIATE` when writing): `write` carries the reason and time of a real revocation,
/// `None` for a preview. The selector's value is always a bound parameter.
fn selected_in(
    conn: &mut Connection,
    t: &str,
    wanted: &Wanted<'_>,
    write: Option<(&StoredReason<'_>, OffsetDateTime)>,
) -> Result<SelectorRevocation, AuditError> {
    let tx = if write.is_some() {
        conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?
    } else {
        conn.transaction()?
    };
    let matched: Vec<LeaseId> = match wanted.selector {
        LeaseSelector::Subject(_) => {
            let mut stmt = tx.prepare_cached(
                "SELECT l.id FROM lease_subjects s JOIN leases l \
                 ON l.id = s.id AND l.tenant = s.tenant \
                 WHERE s.subject = ?1 AND s.tenant = ?2 AND l.revoked_at IS NULL ORDER BY l.id",
            )?;
            let mut matched = Vec::new();
            for subject in wanted.subject_values() {
                for id in stmt.query_map(params![subject, t], |r| r.get::<_, String>(0))? {
                    matched.push(LeaseId(id?));
                }
            }
            matched
        }
        LeaseSelector::Chain(root) => chain_matches_in(&tx, t, root)?,
        LeaseSelector::Session(session) => {
            let mut matched = Vec::new();
            for b in sessions_in(&tx, t, session)? {
                matched.extend(chain_matches_in(&tx, t, &b.chain_id)?);
            }
            matched
        }
    };
    let mut cascade = Vec::new();
    for m in &matched {
        cascade.extend(unrevoked_subtree(&tx, t, m)?);
    }
    let out = SelectorRevocation::from_parts(matched, cascade);
    if let Some((reason, now)) = write {
        // Revoke the matches one by one, each with the same cascade as `revoke_in`. A match
        // already revoked by an earlier match's cascade changes nothing the second time.
        for m in &out.matched {
            revoke_subtree(&tx, t, m, reason, now)?;
        }
    }
    tx.commit()?;
    Ok(out)
}

/// The writes of a revocation of `lease` inside `tx`: mark its unrevoked subtree revoked and
/// end the runs' span indexes and usage. Returns how many leases changed.
fn revoke_subtree(
    tx: &rusqlite::Transaction<'_>,
    t: &str,
    lease: &LeaseId,
    reason: &StoredReason<'_>,
    now: OffsetDateTime,
) -> Result<usize, AuditError> {
    let changed = if reason.per_lease() {
        let ids = unrevoked_subtree(tx, t, lease)?;
        let at = fmt_time(now)?;
        let mut revoke = tx.prepare_cached(
            "UPDATE leases SET revoked_at = ?3, revoke_reason = ?4 \
             WHERE revoked_at IS NULL AND tenant = ?2 AND id = ?1",
        )?;
        let mut changed = 0;
        for id in &ids {
            changed += revoke.execute(params![id.0, t, at, reason.of(id)?])?;
        }
        changed
    } else {
        tx.execute(
            concat!(
                "UPDATE leases SET revoked_at = ?3, revoke_reason = ?4 \
                 WHERE revoked_at IS NULL AND +tenant = ?2 AND id IN (",
                subtree_ids!(""),
                ")"
            ),
            params![lease.0, t, fmt_time(now)?, reason.of(lease)?],
        )?
    };
    // A revoked run's span index ends with it (`crate::spans`): chain ids are root leases.
    tx.execute(
        concat!(
            "DELETE FROM run_spans WHERE tenant = ?2 AND chain_id IN (",
            subtree_ids!(""),
            ")"
        ),
        params![lease.0, t],
    )?;
    // And the runs' span counts with it (`span_counts`): none of their rows is left.
    tx.execute(
        concat!(
            "DELETE FROM run_span_counts WHERE tenant = ?2 AND chain_id IN (",
            subtree_ids!(""),
            ")"
        ),
        params![lease.0, t],
    )?;
    // So does its run usage (`crate::budget`): the counters, and the hashed destinations that
    // the charge log holds for a refund. Token-limit counters stay readable.
    for table in ["budget_counters", "budget_charges"] {
        tx.execute(
            &format!(
                "DELETE FROM {table} WHERE tenant = ?2 AND kind IN (?3, ?4, ?5) AND lease IN ({})",
                subtree_ids!("")
            ),
            params![lease.0, t, USAGE_KINDS[0], USAGE_KINDS[1], USAGE_KINDS[2]],
        )?;
    }
    Ok(changed)
}

/// [`SqliteLeaseStore::subtree`] inside one read transaction, so the nodes, the count and the
/// ancestors describe the same moment. The reasons of the revoked leases come beside it, as
/// stored.
fn subtree_in(
    conn: &mut Connection,
    t: &str,
    lease: &LeaseId,
    max_nodes: usize,
) -> Result<Option<(LeaseSubtree, StoredReasons)>, AuditError> {
    let tx = conn.transaction()?;
    let mut reasons = StoredReasons::default();
    let Some(row) = get_in(&tx, t, lease)? else {
        return Ok(None);
    };
    // The same predicate as the UPDATE in `revoke_in`, counted instead of written.
    let would_revoke: i64 = tx
        .prepare_cached(concat!(
            "SELECT COUNT(*) FROM leases WHERE revoked_at IS NULL AND +tenant = ?2 AND id IN (",
            subtree_ids!(""),
            ")"
        ))?
        .query_row(params![lease.0, t], |r| r.get(0))?;
    // One row past the cap tells a full answer from a truncated one.
    let max_nodes = max_nodes.max(1);
    let fetch = i64::try_from(max_nodes.saturating_add(1)).unwrap_or(i64::MAX);
    let mut found = Vec::new();
    {
        let mut stmt = tx.prepare_cached(concat!(
            "SELECT id, parent, expires_at, revoked_at, revoke_reason FROM leases \
             WHERE +tenant = ?2 AND id IN (",
            subtree_ids!("LIMIT ?3"),
            ")"
        ))?;
        let mut rows = stmt.query(params![lease.0, t, fetch])?;
        while let Some(r) = rows.next()? {
            let (id, stored) = lease_row_from(r)?;
            let id = LeaseId(id);
            let row = reasons.keep(&id, stored);
            found.push((id, row));
        }
    }
    let truncated = found.len() > max_nodes;
    let mut nodes = breadth_first(lease, found);
    nodes.truncate(max_nodes);
    let ancestors = ancestors_of(lease, &row, |id| {
        Ok(stored_in(&tx, t, id)?.map(|s| reasons.keep(id, s)))
    })?;
    tx.commit()?;
    let tree = LeaseSubtree {
        nodes,
        ancestors,
        would_revoke: u64::try_from(would_revoke).unwrap_or(0),
        truncated,
        keys_unavailable: false,
    };
    Ok(Some((tree, reasons)))
}

/// What [`LeaseSelector::Chain`] matches: the unrevoked leases of the subtree of `root`, or
/// nothing when `root` is unknown or has a parent.
fn chain_matches_in(
    conn: &Connection,
    t: &str,
    root: &LeaseId,
) -> Result<Vec<LeaseId>, AuditError> {
    match get_in(conn, t, root)? {
        Some(row) if row.parent.is_none() => unrevoked_subtree(conn, t, root),
        _ => Ok(Vec::new()),
    }
}

fn sessions_in(
    conn: &Connection,
    t: &str,
    session: &str,
) -> Result<Vec<SessionBinding>, AuditError> {
    let rows: Vec<(String, String, String)> = conn
        .prepare_cached(
            "SELECT server, chain_id, bound_at FROM lease_sessions \
             WHERE tenant = ?1 AND session = ?2 ORDER BY server",
        )?
        .query_map([t, session], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<Result<_, _>>()?;
    rows.into_iter()
        .map(|(server, chain_id, at)| {
            Ok(SessionBinding {
                server,
                chain_id: LeaseId(chain_id),
                bound_at: parse_time(&at)?,
            })
        })
        .collect()
}

impl SqliteLeaseStore {
    /// [`LeaseRegistry::register_issued`] in one transaction. A row given back is the sealed
    /// user of a lease known already, for the caller to compare ([`with_user`]).
    fn issue(
        &self,
        tenant: &TenantId,
        issued: &IssuedLease,
        user: &UserWrite<'_>,
        w: &ValueWriter<'_>,
        accepted: Option<&LeaseUserCells>,
    ) -> Result<Option<LeaseUserCells>, AuditError> {
        let t = tenant.as_str();
        #[cfg(any(test, feature = "testing"))]
        self.run_before_register()?;
        let lease = &issued.lease;
        let _gate = self.gate.hold();
        let mut conn = self.conn.lock()?;
        {
            let mut prunes = self.lease_prune.lock()?;
            let prune = prunes.entry(t.to_owned()).or_default();
            prune.before_revival(lease)?;
            if let Some(p) = issued.parent.as_ref() {
                prune.after_write(p);
            }
        }
        // One `BEGIN IMMEDIATE` transaction for the ancestors' read, the lease and every
        // record that goes with it: a revocation by selector on any handle commits wholly
        // before this (and the lease is a later grant) or wholly after (and finds the lease
        // with its subject). An error anywhere drops the transaction, which rolls it all back.
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        #[cfg(any(test, feature = "testing"))]
        self.issue_begun.run(&())?;
        refuse_revoked_ancestor(&tx, t, issued.parent.as_ref())?;
        // A lease id is issued once: the same issue again, every field equal, is a no-op, and
        // anything else on a known id is refused, so nothing of a known lease is overwritten.
        if let Some(row) = get_in(&tx, t, lease)? {
            let same = row.parent == issued.parent
                && row.expires_at == parse_time(&fmt_time(issued.expires_at)?)?
                && binding_in(&tx, t, lease)?.as_deref() == Some(issued.binding.as_str())
                && resources_of(&tx, t, lease)? == issued.resources
                && lease_cnf_of(&tx, t, lease)? == LeaseCnf::Recorded(issued.cnf.clone());
            return match user_of(&tx, t, lease)? {
                Some(have) if same => user.compare(w, lease, have, accepted),
                _ => Err(AuditError::BindingConflict(lease.0.clone())),
            };
        }
        register_in(&tx, t, lease, issued.parent.as_ref(), issued.expires_at)?;
        // The tenant's quota, counted in the write's own `BEGIN IMMEDIATE` transaction, with
        // the new lease: no other write runs between the count and the commit.
        let now = issued.counted_at();
        if let Some(max) = self.quotas.cap(tenant, crate::QuotaKind::LiveLeases) {
            if issued.expires_at > now {
                crate::quota::within(
                    t,
                    crate::QuotaKind::LiveLeases,
                    Some(max),
                    live_leases(&tx, t, now)?,
                )?;
            }
        }
        #[cfg(any(test, feature = "testing"))]
        self.issue_hook.run(&())?;
        resources_in(&tx, t, lease, &issued.resources)?;
        cnf_in(&tx, t, lease, issued.cnf.as_ref())?;
        if let Some(unopened) = user_in(&tx, t, lease, user, w, accepted)? {
            return Ok(Some(unopened));
        }
        bind_in(&tx, t, lease, &issued.binding)?;
        #[cfg(any(test, feature = "testing"))]
        if self.commit_hook.is_set() {
            let records = crate::lease::IssuedRecords {
                row: get_in(&tx, t, lease)?.map(|r| (r.parent, r.expires_at)),
                binding: binding_in(&tx, t, lease)?,
                resources: resources_of(&tx, t, lease)?,
                cnf: lease_cnf_of(&tx, t, lease)?,
                user: user_of(&tx, t, lease)?.map(|u| (u.issuer, u.subject)),
            };
            self.commit_hook.run(&records)?;
        }
        tx.commit()?;
        Ok(None)
    }

    /// The recorded user of `lease`.
    fn user(&self, tenant: &TenantId, lease: &LeaseId) -> Result<Option<LeaseUser>, AuditError> {
        let stored = {
            let conn = self.conn.lock()?;
            user_of(&conn, tenant.as_str(), lease)?
        };
        stored
            .map(|cells| self.values(tenant)?.reader()?.lease_user(&lease.0, &cells))
            .transpose()
    }

    /// [`LeaseRegistry::record_subject`] (`issuer` `None`: a recorded issuer is kept and not
    /// compared) or [`LeaseRegistry::record_originating_user`] (`issuer` set: it must be the one
    /// recorded, and none recorded counts as a different one), in one write transaction.
    fn record_user(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        issuer: Option<&str>,
        subject: &str,
    ) -> Result<(), AuditError> {
        let t = tenant.as_str();
        let user = UserWrite {
            issuer,
            subject,
            exact: false,
        };
        with_user(
            &user,
            lease,
            || self.values(tenant),
            |accepted| {
                self.sealing_write(tenant, |w| {
                    let _gate = self.gate.hold();
                    let mut conn = self.conn.lock()?;
                    let tx =
                        conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                    if get_in(&tx, t, lease)?.is_none() {
                        return Err(AuditError::UnknownLease(lease.0.clone()));
                    }
                    let unopened = user_in(&tx, t, lease, &user, w, accepted)?;
                    if unopened.is_none() {
                        tx.commit()?;
                    }
                    Ok(unopened)
                })
            },
        )
    }
}

/// The ancestor check and the upsert of [`LeaseRegistry::register`], inside the caller's
/// `BEGIN IMMEDIATE` transaction, so a revocation by another handle commits wholly before
/// (and is seen here) or wholly after (and its cascade reaches this lease). One lookup by
/// primary key per ancestor.
fn register_in(
    tx: &rusqlite::Transaction<'_>,
    t: &str,
    lease: &LeaseId,
    parent: Option<&LeaseId>,
    expires_at: OffsetDateTime,
) -> Result<(), AuditError> {
    refuse_revoked_ancestor(tx, t, parent)?;
    // A lease id is unique in the whole store: when another tenant holds this one, the update
    // does not apply (no row changes) and the registration is refused, so nothing of the other
    // tenant's lease changes.
    let n = tx
        .prepare_cached(
            "INSERT INTO leases (tenant, id, parent, expires_at) VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT(id) DO UPDATE SET parent = excluded.parent, \
             expires_at = excluded.expires_at WHERE leases.tenant = excluded.tenant",
        )?
        .execute(params![
            t,
            lease.0,
            parent.map(|p| p.0.as_str()),
            fmt_time(expires_at)?
        ])?;
    if n == 0 {
        return Err(AuditError::HeldByOtherTenant(lease.0.clone()));
    }
    Ok(())
}

/// What [`LeaseRegistry::resources`] answers, on `conn`.
fn resources_of(conn: &Connection, t: &str, lease: &LeaseId) -> Result<Vec<String>, AuditError> {
    let have: Option<String> = conn
        .prepare_cached("SELECT resources FROM lease_resources WHERE id = ?1 AND tenant = ?2")?
        .query_row([&lease.0, t], |row| row.get(0))
        .optional()?;
    match have {
        None => Ok(Vec::new()),
        // A row that does not read back as the non-empty list `record_resources` writes
        // is a fault, never "unbound".
        Some(h) => match serde_json::from_str::<Vec<String>>(&h) {
            Ok(list) if !list.is_empty() => Ok(list),
            Ok(_) => Err(AuditError::Storage(format!(
                "lease_resources of {}: an empty list",
                lease.0
            ))),
            Err(e) => Err(AuditError::Storage(format!(
                "lease_resources of {}: {e}",
                lease.0
            ))),
        },
    }
}

/// What [`LeaseRegistry::lease_cnf`] answers, on `conn`.
fn lease_cnf_of(conn: &Connection, t: &str, lease: &LeaseId) -> Result<LeaseCnf, AuditError> {
    let have: Option<(Option<String>, Option<String>)> = conn
        .prepare_cached("SELECT member, thumbprint FROM lease_cnf WHERE id = ?1 AND tenant = ?2")?
        .query_row([&lease.0, t], |row| Ok((row.get(0)?, row.get(1)?)))
        .optional()?;
    // A row that does not read back as a value `record_cnf` writes is a fault, never
    // "bound to nothing".
    let fault = |what: &str| AuditError::Storage(format!("lease_cnf of {}: {what}", lease.0));
    let cnf = match have {
        None => return Ok(LeaseCnf::Unrecorded),
        Some((None, None)) => None,
        Some((Some(m), Some(t))) => {
            let c = match m.as_str() {
                attenuo_token::dpop::CNF_JKT => attenuo_token::Confirmation::Jkt(t),
                attenuo_token::dpop::CNF_X5T_S256 => attenuo_token::Confirmation::X5tS256(t),
                _ => return Err(fault("an unknown cnf member")),
            };
            if !c.is_well_formed() {
                return Err(fault("not a SHA-256 thumbprint"));
            }
            Some(c)
        }
        Some(_) => {
            return Err(fault(
                "a member without a thumbprint, or the other way round",
            ))
        }
    };
    Ok(LeaseCnf::Recorded(cnf))
}

/// The recorded issuer (if any) and subject of `lease`, as stored, on `conn`.
fn user_of(
    conn: &Connection,
    t: &str,
    lease: &LeaseId,
) -> Result<Option<LeaseUserCells>, AuditError> {
    Ok(conn
        .prepare_cached("SELECT issuer, subject FROM lease_subjects WHERE id = ?1 AND tenant = ?2")?
        .query_row([&lease.0, t], |row| {
            Ok(LeaseUserCells {
                issuer: row.get(0)?,
                subject: row.get(1)?,
            })
        })
        .optional()?)
}

/// `LeaseRevoked` naming the nearest revoked lease above `parent` (itself included), if any.
fn refuse_revoked_ancestor(
    conn: &Connection,
    t: &str,
    parent: Option<&LeaseId>,
) -> Result<(), AuditError> {
    match crate::lease::revoked_ancestor(parent, |id| get_in(conn, t, id))? {
        Some(revoked) => Err(AuditError::LeaseRevoked(revoked.0)),
        None => Ok(()),
    }
}

/// The write-once write of [`LeaseRegistry::bind`] inside the caller's transaction, for a
/// lease the caller knows exists.
fn bind_in(
    tx: &rusqlite::Transaction<'_>,
    t: &str,
    lease: &LeaseId,
    binding: &str,
) -> Result<(), AuditError> {
    match binding_in(tx, t, lease)? {
        Some(b) if b == binding => {}
        Some(_) => return Err(AuditError::BindingConflict(lease.0.clone())),
        None => {
            tx.execute(
                "INSERT INTO lease_bindings (tenant, id, binding) VALUES (?1, ?2, ?3)",
                params![t, lease.0, binding],
            )?;
        }
    }
    Ok(())
}

/// The write-once write of [`LeaseRegistry::record_resources`] inside the caller's
/// transaction, for a lease the caller knows exists. An empty list writes nothing.
fn resources_in(
    tx: &rusqlite::Transaction<'_>,
    t: &str,
    lease: &LeaseId,
    resources: &[String],
) -> Result<(), AuditError> {
    if resources.is_empty() {
        return Ok(());
    }
    let json = serde_json::to_string(resources)
        .map_err(|e| AuditError::Storage(format!("resources: {e}")))?;
    let have: Option<String> = tx
        .prepare_cached("SELECT resources FROM lease_resources WHERE id = ?1 AND tenant = ?2")?
        .query_row([&lease.0, t], |row| row.get(0))
        .optional()?;
    match have {
        Some(h) if h == json => {}
        Some(_) => return Err(AuditError::BindingConflict(lease.0.clone())),
        None => {
            tx.execute(
                "INSERT INTO lease_resources (tenant, id, resources) VALUES (?1, ?2, ?3)",
                params![t, lease.0, json],
            )?;
        }
    }
    Ok(())
}

/// The write-once write of [`LeaseRegistry::record_cnf`] inside the caller's transaction, for
/// a lease the caller knows exists and a `cnf` it has checked (`check_cnf`).
fn cnf_in(
    tx: &rusqlite::Transaction<'_>,
    t: &str,
    lease: &LeaseId,
    cnf: Option<&attenuo_token::Confirmation>,
) -> Result<(), AuditError> {
    let (member, thumbprint) = match cnf {
        Some(c) => (Some(c.member()), Some(c.value())),
        None => (None, None),
    };
    let have: Option<(Option<String>, Option<String>)> = tx
        .prepare_cached("SELECT member, thumbprint FROM lease_cnf WHERE id = ?1 AND tenant = ?2")?
        .query_row([&lease.0, t], |row| Ok((row.get(0)?, row.get(1)?)))
        .optional()?;
    match have {
        Some((m, p)) if m.as_deref() == member && p.as_deref() == thumbprint => {}
        Some(_) => return Err(AuditError::BindingConflict(lease.0.clone())),
        None => {
            tx.execute(
                "INSERT INTO lease_cnf (tenant, id, member, thumbprint) VALUES (?1, ?2, ?3, ?4)",
                params![t, lease.0, member, thumbprint],
            )?;
        }
    }
    Ok(())
}

/// The write-once write of `user` ([`LeaseRegistry::record_subject`] or
/// [`LeaseRegistry::record_originating_user`]) inside the caller's transaction, for a lease the
/// caller knows exists. A row given back is a sealed one the caller must open to compare, with
/// its transaction rolled back ([`with_user`]).
fn user_in(
    tx: &rusqlite::Transaction<'_>,
    t: &str,
    lease: &LeaseId,
    user: &UserWrite<'_>,
    w: &ValueWriter<'_>,
    accepted: Option<&LeaseUserCells>,
) -> Result<Option<LeaseUserCells>, AuditError> {
    if let Some(have) = user_of(tx, t, lease)? {
        return user.write_once().compare(w, lease, have, accepted);
    }
    let cells = w.lease_user(&lease.0, user.issuer, user.subject)?;
    tx.prepare_cached(
        "INSERT INTO lease_subjects (tenant, id, subject, issuer) VALUES (?1, ?2, ?3, ?4)",
    )?
    .execute(params![t, lease.0, cells.subject, cells.issuer])?;
    Ok(None)
}

/// The recorded user of every lease in `leases` that has one, as stored, with one `IN (...)`
/// query per [`LEASES_PER_QUERY`] leases.
fn users_in(
    conn: &Connection,
    t: &str,
    leases: &[&LeaseId],
) -> Result<BTreeMap<LeaseId, LeaseUserCells>, AuditError> {
    let mut out = BTreeMap::new();
    for chunk in leases.chunks(LEASES_PER_QUERY) {
        // One cached statement per chunk length; the tenant is `?1`, the ids follow.
        let sql = format!(
            "SELECT id, subject, issuer FROM lease_subjects WHERE tenant = ?1 AND id IN ({})",
            vec!["?"; chunk.len()].join(",")
        );
        let mut stmt = conn.prepare_cached(&sql)?;
        let mut rows = stmt.query(rusqlite::params_from_iter(
            std::iter::once(t).chain(chunk.iter().map(|l| l.0.as_str())),
        ))?;
        while let Some(row) = rows.next()? {
            let cells = LeaseUserCells {
                subject: row.get(1)?,
                issuer: row.get(2)?,
            };
            out.insert(LeaseId(row.get(0)?), cells);
        }
    }
    Ok(out)
}

fn binding_in(conn: &Connection, t: &str, lease: &LeaseId) -> Result<Option<String>, AuditError> {
    Ok(conn
        .prepare_cached("SELECT binding FROM lease_bindings WHERE id = ?1 AND tenant = ?2")?
        .query_row([&lease.0, t], |row| row.get::<_, String>(0))
        .optional()?)
}

/// Leases read per `IN (...)` query. SQLite allows 32766 parameters; chains are capped far
/// below this, but a longer list still works, in chunks.
const LEASES_PER_QUERY: usize = 64;

/// Leases read per query by [`SqliteLeaseStore::parents`]. Well under SQLite's parameter
/// limit; the statement cache holds the few chunk lengths a call uses.
const PARENTS_PER_QUERY: usize = 200;

/// `SELECT ... WHERE l.tenant = ?1 AND l.id IN (?,...,?)` with `n` id placeholders, built once
/// per `n`: each lease with its binding, one statement and so one snapshot. No index of the
/// tenant can take it: those of schema 16 are partial, and this has none of their conditions
/// (the plan test pins both tables on the key of `id` for 64 ids).
fn leases_in_sql(n: usize) -> &'static str {
    static SQL: OnceLock<Vec<String>> = OnceLock::new();
    &SQL.get_or_init(|| {
        (0..=LEASES_PER_QUERY)
            .map(|n| {
                format!(
                    "SELECT l.id, l.parent, l.expires_at, l.revoked_at, l.revoke_reason, \
                     b.binding FROM leases l LEFT JOIN lease_bindings b \
                     ON b.id = l.id AND b.tenant = l.tenant \
                     WHERE l.tenant = ?1 AND l.id IN ({})",
                    vec!["?"; n].join(",")
                )
            })
            .collect()
    })[n]
}

/// The row and the binding of every lease in `leases`, with one query (`WHERE id IN (...)`)
/// instead of one per hop. Unknown ids are absent from the result; order is unspecified.
fn rows_in(
    conn: &Connection,
    t: &str,
    leases: &[&LeaseId],
) -> Result<Vec<(String, LeaseRow, Option<String>)>, AuditError> {
    let mut out = Vec::with_capacity(leases.len());
    for chunk in leases.chunks(LEASES_PER_QUERY) {
        // One cached statement per chain length.
        let mut stmt = conn.prepare_cached(leases_in_sql(chunk.len()))?;
        let mut rows = stmt.query(rusqlite::params_from_iter(
            std::iter::once(t).chain(chunk.iter().map(|l| l.0.as_str())),
        ))?;
        while let Some(row) = rows.next()? {
            let (id, stored) = lease_row_from(row)?;
            out.push((id, stored.row, row.get(5)?));
        }
    }
    Ok(out)
}

/// Decode `id, parent, expires_at, revoked_at, revoke_reason` (in that order).
fn lease_row_from(row: &Row<'_>) -> Result<(String, StoredLease), AuditError> {
    let expires_at: String = row.get(2)?;
    let revoked_at: Option<String> = row.get(3)?;
    Ok((
        row.get::<_, String>(0)?,
        StoredLease {
            row: LeaseRow {
                parent: row.get::<_, Option<String>>(1)?.map(LeaseId),
                expires_at: parse_time(&expires_at)?,
                revoked_at: revoked_at.as_deref().map(parse_time).transpose()?,
                revoke_reason: None,
            },
            reason: row.get(4)?,
        },
    ))
}

/// The row of `lease` for a check of it: with no reason of its revocation ([`StoredLease`]).
fn get_in(conn: &Connection, t: &str, lease: &LeaseId) -> Result<Option<LeaseRow>, AuditError> {
    Ok(stored_in(conn, t, lease)?.map(|s| s.row))
}

/// The row of `lease` as stored.
fn stored_in(
    conn: &Connection,
    t: &str,
    lease: &LeaseId,
) -> Result<Option<StoredLease>, AuditError> {
    let mut stmt = conn.prepare_cached(
        "SELECT parent, expires_at, revoked_at, revoke_reason FROM leases \
         WHERE id = ?1 AND tenant = ?2",
    )?;
    let row = stmt
        .query_row([&lease.0, t], |row| {
            Ok((
                row.get::<_, Option<String>>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, Option<String>>(3)?,
            ))
        })
        .optional()?;
    match row {
        None => Ok(None),
        Some((parent, expires_at, revoked_at, reason)) => Ok(Some(StoredLease {
            row: LeaseRow {
                parent: parent.map(LeaseId),
                expires_at: parse_time(&expires_at)?,
                revoked_at: revoked_at.as_deref().map(parse_time).transpose()?,
                revoke_reason: None,
            },
            reason,
        })),
    }
}

/// How many live leases tenant `t` holds at `now` (not revoked, expiry after `now`), read
/// through the partial indexes of the leases not revoked (schema 16), from the second of `now`
/// on: neither a revoked lease nor an expired one is read. An expiry written in UTC (`Z`) at or past the second after
/// `now` is counted in SQL, through `leases_tenant_expiry_idx`; one that ends in the second of
/// `now`, and one written with another offset (`leases_tenant_offset_idx`, whose text does not
/// sort as time), is read and compared with `now` itself (`quota::second_bounds`). That last
/// read names its index (`INDEXED BY`): left to choose, SQLite 3.55 takes
/// `leases_tenant_expiry_idx`, which holds `expires_at` too, and reads every lease of the
/// tenant that is not revoked instead of the few written with another offset.
pub(super) fn live_leases(
    conn: &Connection,
    t: &str,
    now: OffsetDateTime,
) -> Result<u64, AuditError> {
    let (floor, next) = crate::quota::second_bounds(now);
    let sure: i64 = conn
        .prepare_cached(
            "SELECT count(*) FROM leases WHERE tenant = ?1 AND expires_at >= ?2 \
             AND substr(expires_at, -1) = 'Z' AND revoked_at IS NULL",
        )?
        .query_row(params![t, next], |r| r.get(0))?;
    let mut stmt = conn.prepare_cached(
        "SELECT expires_at FROM leases WHERE tenant = ?1 AND expires_at >= ?2 \
         AND expires_at < ?3 AND substr(expires_at, -1) = 'Z' AND revoked_at IS NULL \
         UNION ALL SELECT expires_at FROM leases \
         INDEXED BY leases_tenant_offset_idx WHERE tenant = ?1 \
         AND substr(expires_at, -1) <> 'Z' AND revoked_at IS NULL",
    )?;
    let mut rows = stmt.query(params![t, floor, next])?;
    let mut n = u64::try_from(sure).unwrap_or(0);
    while let Some(r) = rows.next()? {
        if parse_time(&r.get::<_, String>(0)?)? > now {
            n += 1;
        }
    }
    Ok(n)
}

impl LeaseRegistryIn for SqliteLeaseStore {
    fn register(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        parent: Option<&LeaseId>,
        expires_at: OffsetDateTime,
    ) -> Result<(), AuditError> {
        let t = tenant.as_str();
        #[cfg(any(test, feature = "testing"))]
        self.run_before_register()?;
        let _gate = self.gate.hold();
        let mut conn = self.conn.lock()?;
        {
            let mut prunes = self.lease_prune.lock()?;
            let prune = prunes.entry(t.to_owned()).or_default();
            prune.before_revival(lease)?;
            if let Some(p) = parent {
                prune.after_write(p);
            }
        }
        // One `BEGIN IMMEDIATE` transaction for the ancestors' read and the insert.
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        register_in(&tx, t, lease, parent, expires_at)?;
        tx.commit()?;
        Ok(())
    }

    fn register_issued(&self, tenant: &TenantId, issued: &IssuedLease) -> Result<(), AuditError> {
        crate::approval::check_cnf(issued.cnf.as_ref())?;
        let user = UserWrite {
            issuer: Some(&issued.issuer),
            subject: &issued.subject,
            exact: true,
        };
        with_user(
            &user,
            &issued.lease,
            || self.values(tenant),
            |accepted| {
                self.sealing_write(tenant, |w| self.issue(tenant, issued, &user, w, accepted))
            },
        )
    }

    fn revoke(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<u64, AuditError> {
        let t = tenant.as_str();
        self.reason(tenant, reason).run(|reason| {
            let _gate = self.gate.hold();
            let mut conn = self.conn.lock()?;
            // A revocation must survive a power failure even when the store runs at `normal`.
            // The answer is the revocation's: a failure to lower `synchronous` again afterwards
            // is logged, not returned, because the revocation has committed (SR-51).
            let relaxed = self
                .durability
                .filter(|d| *d != Durability::Full)
                .map(Durability::level);
            self.lease_prune
                .lock()?
                .entry(t.to_owned())
                .or_default()
                .after_write(lease);
            with_full_sync(&mut conn, relaxed, |conn| {
                revoke_in(conn, t, lease, reason, now)
            })?
        })
    }

    fn renew(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        new_expires_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<(), AuditError> {
        let t = tenant.as_str();
        let _gate = self.gate.hold();
        let mut conn = self.conn.lock()?;
        self.lease_prune
            .lock()?
            .entry(t.to_owned())
            .or_default()
            .before_revival(lease)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let revived = match get_in(&tx, t, lease)? {
            None => return Err(AuditError::UnknownLease(lease.0.clone())),
            Some(row) if row.revoked_at.is_some() => {
                return Err(AuditError::LeaseRevoked(lease.0.clone()))
            }
            Some(row) => !row.is_active(now) && new_expires_at > now,
        };
        // A lease made live again is one more live lease of the tenant, counted in this
        // transaction (the lease itself is not live, so not in the count).
        if let (true, Some(max)) = (
            revived,
            self.quotas.cap(tenant, crate::QuotaKind::LiveLeases),
        ) {
            crate::quota::within(
                t,
                crate::QuotaKind::LiveLeases,
                Some(max),
                live_leases(&tx, t, now)?.saturating_add(1),
            )?;
        }
        tx.execute(
            "UPDATE leases SET expires_at = ?2 WHERE id = ?1 AND tenant = ?3 AND revoked_at IS NULL",
            params![lease.0, fmt_time(new_expires_at)?, t],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn is_active(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        now: OffsetDateTime,
    ) -> Result<bool, AuditError> {
        let t = tenant.as_str();
        let conn = self.conn.lock()?;
        Ok(get_in(&conn, t, lease)?.is_some_and(|r| r.is_active(now)))
    }

    fn bind(&self, tenant: &TenantId, lease: &LeaseId, binding: &str) -> Result<(), AuditError> {
        let t = tenant.as_str();
        let _gate = self.gate.hold();
        let mut conn = self.conn.lock()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if get_in(&tx, t, lease)?.is_none() {
            return Err(AuditError::UnknownLease(lease.0.clone()));
        }
        bind_in(&tx, t, lease, binding)?;
        tx.commit()?;
        Ok(())
    }

    fn binding(&self, tenant: &TenantId, lease: &LeaseId) -> Result<Option<String>, AuditError> {
        let t = tenant.as_str();
        let conn = self.conn.lock()?;
        binding_in(&conn, t, lease)
    }

    fn record_resources(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        resources: &[String],
    ) -> Result<(), AuditError> {
        let t = tenant.as_str();
        if resources.is_empty() {
            return Ok(());
        }
        let _gate = self.gate.hold();
        let mut conn = self.conn.lock()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if get_in(&tx, t, lease)?.is_none() {
            return Err(AuditError::UnknownLease(lease.0.clone()));
        }
        resources_in(&tx, t, lease, resources)?;
        tx.commit()?;
        Ok(())
    }

    fn resources(&self, tenant: &TenantId, lease: &LeaseId) -> Result<Vec<String>, AuditError> {
        let t = tenant.as_str();
        let conn = self.conn.lock()?;
        resources_of(&conn, t, lease)
    }

    fn record_cnf(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        cnf: Option<&attenuo_token::Confirmation>,
    ) -> Result<(), AuditError> {
        let t = tenant.as_str();
        crate::approval::check_cnf(cnf)?;
        let _gate = self.gate.hold();
        let mut conn = self.conn.lock()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if get_in(&tx, t, lease)?.is_none() {
            return Err(AuditError::UnknownLease(lease.0.clone()));
        }
        cnf_in(&tx, t, lease, cnf)?;
        tx.commit()?;
        Ok(())
    }

    fn lease_cnf(&self, tenant: &TenantId, lease: &LeaseId) -> Result<LeaseCnf, AuditError> {
        let t = tenant.as_str();
        let conn = self.conn.lock()?;
        lease_cnf_of(&conn, t, lease)
    }

    fn record_subject(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        subject: &str,
    ) -> Result<(), AuditError> {
        self.record_user(tenant, lease, None, subject)
    }

    fn record_originating_user(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        issuer: &str,
        subject: &str,
    ) -> Result<(), AuditError> {
        self.record_user(tenant, lease, Some(issuer), subject)
    }

    fn originating_user(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
    ) -> Result<Option<(String, String)>, AuditError> {
        let user = self.user(tenant, lease)?;
        Ok(user.and_then(|u| Some((u.issuer?, u.subject))))
    }

    fn subject(&self, tenant: &TenantId, lease: &LeaseId) -> Result<Option<String>, AuditError> {
        Ok(self.user(tenant, lease)?.map(|u| u.subject))
    }

    fn subjects(
        &self,
        tenant: &TenantId,
        leases: &[&LeaseId],
    ) -> Result<BTreeMap<LeaseId, String>, AuditError> {
        let stored = {
            let conn = self.conn.lock()?;
            users_in(&conn, tenant.as_str(), leases)?
        };
        open_subjects(stored, || self.values(tenant))
    }

    fn preview_selected(
        &self,
        tenant: &TenantId,
        selector: &LeaseSelector,
    ) -> Result<SelectorRevocation, AuditError> {
        let t = tenant.as_str();
        let wanted = wanted(selector, || self.values(tenant))?;
        let mut conn = self.conn.lock()?;
        selected_in(&mut conn, t, &wanted, None)
    }

    fn revoke_selected(
        &self,
        tenant: &TenantId,
        selector: &LeaseSelector,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<SelectorRevocation, AuditError> {
        let t = tenant.as_str();
        let mut reason = self.reason(tenant, reason);
        revoke_until_stable(
            selector,
            || self.values(tenant),
            |wanted| {
                reason.run(|reason| {
                    let _gate = self.gate.hold();
                    let mut conn = self.conn.lock()?;
                    // Synced like a single revocation (SR-51).
                    let relaxed = self
                        .durability
                        .filter(|d| *d != Durability::Full)
                        .map(Durability::level);
                    let out = with_full_sync(&mut conn, relaxed, |conn| {
                        selected_in(conn, t, wanted, Some((reason, now)))
                    })??;
                    let mut prunes = self.lease_prune.lock()?;
                    let prune = prunes.entry(t.to_owned()).or_default();
                    for id in &out.revoked {
                        prune.after_write(id);
                    }
                    Ok(out)
                })
            },
        )
    }

    fn check_all(
        &self,
        tenant: &TenantId,
        leases: &[&LeaseId],
        now: OffsetDateTime,
    ) -> Result<LeaseStatus, AuditError> {
        let t = tenant.as_str();
        let rows = {
            let conn = self.conn.lock()?;
            rows_in(&conn, t, leases)?
        };
        // A chain has a handful of leases: a linear scan beats hashing them.
        Ok(classify(leases, now, |id| {
            rows.iter()
                .find(|(r, ..)| *r == id.0)
                .map(|(_, row, binding)| (row.clone(), binding.clone()))
        }))
    }

    fn tenant_quotas(&self) -> &crate::TenantQuotas {
        &self.quotas
    }

    fn check_quota(
        &self,
        tenant: &TenantId,
        kind: crate::QuotaKind,
        now: OffsetDateTime,
    ) -> Result<(), AuditError> {
        let t = tenant.as_str();
        let Some(cap) = self.quotas.cap(tenant, kind) else {
            return Ok(());
        };
        let conn = self.conn.lock()?;
        let held = match kind {
            crate::QuotaKind::LiveLeases => live_leases(&conn, t, now)?,
            crate::QuotaKind::PendingApprovals => {
                super::approvals::pending_of_tenant(&conn, t, now)?
            }
        };
        crate::quota::within(t, kind, Some(cap), held.saturating_add(1))
    }
}

impl SqliteLeaseStore {
    /// `add_spans` (a result's fingerprints, evicting the oldest sets to fit) or, with
    /// `message`, `add_message_spans` (nothing evicted). Returns how many were written.
    fn add_spans_of(
        &self,
        tenant: &TenantId,
        chain_id: &LeaseId,
        seq: u64,
        spans: &[Fingerprint],
        message: bool,
    ) -> Result<usize, AuditError> {
        let t = tenant.as_str();
        let seq = i64::try_from(seq)
            .map_err(|_| AuditError::Storage(format!("span seq {seq} out of range")))?;
        let mut hashes = hmac_keys::spans(spans, || self.hmac_keys())?;
        let over_cap = hashes.len() > MAX_SPANS_PER_RUN;
        hashes.truncate(MAX_SPANS_PER_RUN);
        let _gate = self.gate.hold();
        let mut conn = self.conn.lock()?;
        // The first try trusts the run's count. A try that finds the count wrong is rolled
        // back, and the second one counts the run's rows inside its own transaction and writes
        // from that (`span_counts`). A second disagreement fails closed: nothing is written.
        let mut drift: Option<SpanCountDrift> = None;
        loop {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            if get_in(&tx, t, chain_id)?.is_none() {
                return Err(AuditError::UnknownLease(chain_id.0.clone()));
            }
            if hashes.is_empty() {
                return Ok(0);
            }
            let counted = match &drift {
                None => None,
                Some(first) => {
                    #[cfg(any(test, feature = "testing"))]
                    self.span_redo.0.run(&tx)?;
                    let rows = span_counts::recount(&tx, t, &chain_id.0)?;
                    #[cfg(any(test, feature = "testing"))]
                    self.span_redo.1.run(&tx)?;
                    tracing::error!(
                        chain_id = %chain_id.0,
                        recorded = ?first.recorded,
                        counted = rows,
                        found = first.found,
                        "span count of a run differs from its span index; recounted"
                    );
                    Some(rows)
                }
            };
            match add_spans_in(&tx, t, &chain_id.0, seq, &hashes, counted, message)? {
                Ok(written) => {
                    if over_cap || written.left_out {
                        tx.prepare_cached(MARK_LEFT_OUT)?
                            .execute([&chain_id.0, t])?;
                    }
                    tx.commit()?;
                    return Ok(written.kept);
                }
                Err(again) if drift.is_some() => {
                    return Err(AuditError::Storage(format!(
                        "the span count of run {} disagrees with its span index after a \
                         recount ({})",
                        chain_id.0, again.found
                    )));
                }
                Err(first) => drift = Some(first),
            }
        }
    }
}

impl RunStateIn for SqliteLeaseStore {
    fn record_session(
        &self,
        tenant: &TenantId,
        session: &str,
        server: &str,
        chain_id: &LeaseId,
        now: OffsetDateTime,
    ) -> Result<bool, AuditError> {
        let t = tenant.as_str();
        let _gate = self.gate.hold();
        let mut conn = self.conn.lock()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if get_in(&tx, t, chain_id)?.is_none() {
            return Err(AuditError::UnknownLease(chain_id.0.clone()));
        }
        let inserted = tx
            .prepare_cached(
                "INSERT OR IGNORE INTO lease_sessions (tenant, session, server, chain_id, bound_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?
            .execute(params![t, session, server, chain_id.0, fmt_time(now)?])?;
        tx.commit()?;
        Ok(inserted == 1)
    }

    fn sessions(
        &self,
        tenant: &TenantId,
        session: &str,
    ) -> Result<Vec<SessionBinding>, AuditError> {
        let t = tenant.as_str();
        let conn = self.conn.lock()?;
        sessions_in(&conn, t, session)
    }

    fn add_label(
        &self,
        tenant: &TenantId,
        chain_id: &LeaseId,
        label: &RunLabel,
    ) -> Result<(), AuditError> {
        let t = tenant.as_str();
        let _gate = self.gate.hold();
        let mut conn = self.conn.lock()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if get_in(&tx, t, chain_id)?.is_none() {
            return Err(AuditError::UnknownLease(chain_id.0.clone()));
        }
        let seq = i64::try_from(label.seq)
            .map_err(|_| AuditError::Storage(format!("label seq {} out of range", label.seq)))?;
        tx.prepare_cached(
            // One row per source: the label with the smallest seq wins, and `left_out` stays
            // once any of them had it.
            "INSERT INTO run_labels (chain_id, source, decision_id, seq, at, tenant, left_out) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
             ON CONFLICT (chain_id, source) DO UPDATE SET \
               decision_id = iif(excluded.seq < seq, excluded.decision_id, decision_id), \
               at = iif(excluded.seq < seq, excluded.at, at), \
               seq = min(seq, excluded.seq), \
               left_out = max(left_out, excluded.left_out) \
             WHERE (excluded.seq < seq OR excluded.left_out > left_out) \
               AND run_labels.tenant = excluded.tenant",
        )?
        .execute(params![
            chain_id.0,
            label.source,
            label.decision_id,
            seq,
            fmt_time(label.at)?,
            t,
            label.left_out
        ])?;
        tx.commit()?;
        Ok(())
    }

    fn labels(&self, tenant: &TenantId, chain_id: &LeaseId) -> Result<Vec<RunLabel>, AuditError> {
        let t = tenant.as_str();
        let conn = self.conn.lock()?;
        // One row per source, already the first (see `add_label`). Only an exact 0 says that
        // nothing was left out.
        let mut stmt = conn.prepare_cached(
            "SELECT source, decision_id, seq, at, left_out IS NOT 0 FROM run_labels WHERE chain_id = ?1 \
             AND tenant = ?2 ORDER BY seq",
        )?;
        let rows = stmt.query_map(params![chain_id.0, t], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, bool>(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (source, decision_id, seq, at, left_out) = row?;
            let seq = u64::try_from(seq)
                .map_err(|_| AuditError::Storage(format!("label seq {seq} out of range")))?;
            out.push(RunLabel {
                source,
                decision_id,
                seq,
                at: parse_time(&at)?,
                left_out,
            });
        }
        Ok(out)
    }

    fn add_spans(
        &self,
        tenant: &TenantId,
        chain_id: &LeaseId,
        seq: u64,
        spans: &[Fingerprint],
    ) -> Result<(), AuditError> {
        self.add_spans_of(tenant, chain_id, seq, spans, false)
            .map(|_| ())
    }

    fn add_message_spans(
        &self,
        tenant: &TenantId,
        chain_id: &LeaseId,
        seq: u64,
        spans: &[Fingerprint],
    ) -> Result<usize, AuditError> {
        self.add_spans_of(tenant, chain_id, seq, spans, true)
    }

    fn find_spans(
        &self,
        tenant: &TenantId,
        chain_id: &LeaseId,
        probes: &[Fingerprint],
    ) -> Result<Vec<SpanHit>, AuditError> {
        let t = tenant.as_str();
        #[cfg(any(test, feature = "testing"))]
        {
            use std::sync::atomic::Ordering::SeqCst;
            self.span_lookups.0.fetch_add(1, SeqCst);
            self.span_lookups.1.fetch_add(probes.len() as u64, SeqCst);
        }
        let hashes = hmac_keys::probes(probes, || self.hmac_keys())?;
        let mut conn = self.conn.lock()?;
        let tx = conn.transaction()?;
        let mut hits = Vec::new();
        {
            let mut stmt = tx.prepare_cached(
                "SELECT seq FROM run_spans WHERE chain_id = ?1 AND hash = ?2 AND tenant = ?4 \
                 ORDER BY seq LIMIT ?3",
            )?;
            let limit = i64::try_from(MAX_SEQS_PER_PROBE).unwrap_or(i64::MAX);
            for (probe, h) in hashes.iter().enumerate() {
                let seqs = stmt.query_map(params![chain_id.0, &h[..], limit, t], |r| {
                    r.get::<_, i64>(0)
                })?;
                for seq in seqs {
                    let seq = seq?;
                    let seq = u64::try_from(seq)
                        .map_err(|_| AuditError::Storage(format!("span seq {seq} out of range")))?;
                    hits.push(SpanHit { probe, seq });
                }
            }
        }
        tx.commit()?;
        Ok(hits)
    }

    fn span_count_mismatches(
        &self,
        tenant: &TenantId,
    ) -> Result<Vec<SpanCountMismatch>, AuditError> {
        let t = tenant.as_str();
        // On a file in WAL mode the comparison reads on a read-only connection of its own: it
        // reads both tables whole, and on `conn` it would hold up every lease read and write
        // for as long (an admin with the viewer role can ask for it). The connection is opened
        // per call: verify is rare, and nothing is kept open between calls. In memory there is
        // no second connection, and the comparison takes `conn`'s lock.
        if let Some(file) = &self.count_check_file {
            let reader = rusqlite::Connection::open_with_flags(
                file,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                    | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            reader.busy_timeout(super::connection::BUSY_TIMEOUT)?;
            return self.compare_span_counts(&reader, t);
        }
        let conn = self.conn.lock()?;
        self.compare_span_counts(&conn, t)
    }
}

impl SqliteLeaseStore {
    /// [`span_counts::mismatches`] in one read transaction on `conn`.
    fn compare_span_counts(
        &self,
        conn: &Connection,
        t: &str,
    ) -> Result<Vec<SpanCountMismatch>, AuditError> {
        let tx = conn.unchecked_transaction()?;
        #[cfg(any(test, feature = "testing"))]
        {
            let hook = self.during_count_check.0.lock()?.take();
            if let Some(f) = hook {
                // Take the snapshot first, so the hook runs inside the read.
                tx.query_row("SELECT EXISTS (SELECT 1 FROM run_span_counts)", [], |_| {
                    Ok(())
                })?;
                f();
            }
        }
        let out = span_counts::mismatches(&tx, Some(t))?
            .into_iter()
            .map(|(_, m)| m)
            .collect();
        tx.commit()?;
        Ok(out)
    }
}

/// The file of `conn` when it is a file in WAL mode, where a second, read-only connection can
/// read while `conn` writes; `None` otherwise (in memory, or another journal mode, where a
/// reader would block the writer or see another database).
fn reader_file(conn: &Connection) -> Result<Option<PathBuf>, AuditError> {
    let Some(path) = conn.path().filter(|p| !p.is_empty()).map(PathBuf::from) else {
        return Ok(None);
    };
    let mode: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
    Ok(mode.eq_ignore_ascii_case("wal").then_some(path))
}

impl SqliteLeaseStore {
    /// The approvals of the run `chain_id` in `state`, as stored.
    fn run_approvals(
        &self,
        tenant: &TenantId,
        chain_id: &LeaseId,
        state: ApprovalState,
    ) -> Result<Vec<ApprovalRow>, AuditError> {
        let conn = self.conn.lock()?;
        approvals_of_run(&conn, tenant.as_str(), chain_id, state)
    }

    /// [`ApprovalStoreIn::approvals`], as stored: by an index when it has at most `index_rows`
    /// rows to read ([`list_by_index`](Self::list_by_index)), else in slices of the table.
    pub(super) fn list_approvals(
        &self,
        tenant: &TenantId,
        chain_id: Option<&LeaseId>,
        state: Option<ApprovalState>,
        before: i64,
        limit: usize,
        index_rows: i64,
    ) -> Result<Vec<Listed>, AuditError> {
        let by_index = self.list_by_index(tenant, chain_id, state, before, limit, index_rows)?;
        if let Some(rows) = by_index {
            return Ok(rows);
        }
        self.list_in_slices(tenant, chain_id, state, before, limit, LISTING_SLICE_ROWS)
    }

    /// The listing of one run or of a tenant's pending approvals through its index. `None`
    /// when the run or the pending set has more than `index_rows` rows, and for any other
    /// list. The rows are counted, no further than one past `index_rows`, and read in one hold
    /// of the lock, so no more are read than were counted.
    fn list_by_index(
        &self,
        tenant: &TenantId,
        chain_id: Option<&LeaseId>,
        state: Option<ApprovalState>,
        before: i64,
        limit: usize,
        index_rows: i64,
    ) -> Result<Option<Vec<Listed>>, AuditError> {
        let t = tenant.as_str();
        let limit = super::usize_to_i64(limit);
        let most = index_rows.saturating_add(1);
        if let Some(chain_id) = chain_id {
            let conn = self.conn.lock()?;
            if count_of_run(&conn, chain_id, most)? <= index_rows {
                return list_of_run(&conn, t, chain_id, state, before, limit).map(Some);
            }
        } else if state == Some(ApprovalState::Pending) {
            let conn = self.conn.lock()?;
            if count_of_pending(&conn, t, most)? <= index_rows {
                return list_of_pending(&conn, t, before, limit).map(Some);
            }
        }
        Ok(None)
    }

    /// The listing of a tenant's approvals, of the run `chain_id` and in `state` when given, with
    /// no index: the table's b-tree from `before` down, `slice` rows at a time, whoever's they
    /// are, until `limit` are found or the table ends. Each slice takes the connection's lock on
    /// its own, and when callers wait for the lock as a slice ends, others have it as often as
    /// there are of them before the next slice begins ([`ConnLock::let_waiters_in`]): the lock
    /// is not fair, so releasing it would not do. So other work on the store runs between
    /// slices, however many rows of other tenants the walk passes. An approval created meanwhile
    /// is positioned above everything still to be read, so it is not listed; one removed
    /// meanwhile moves no other. Each row is in the state it had when its slice was read.
    pub(super) fn list_in_slices(
        &self,
        tenant: &TenantId,
        chain_id: Option<&LeaseId>,
        state: Option<ApprovalState>,
        mut before: i64,
        limit: usize,
        slice: i64,
    ) -> Result<Vec<Listed>, AuditError> {
        let t = tenant.as_str();
        let mut out = Vec::new();
        while out.len() < limit {
            let held = {
                let conn = self.conn.lock()?;
                #[cfg(test)]
                self.run_in_listing_slice()?;
                let Some(floor) = slice_floor(&conn, before, slice)? else {
                    break;
                };
                let left = super::usize_to_i64(limit - out.len());
                out.extend(list_of_slice(
                    &conn, t, chain_id, state, before, floor, left,
                )?);
                before = floor;
                self.conn.taken()
            };
            #[cfg(test)]
            self.run_between_listing_slices()?;
            if out.len() < limit {
                self.conn.let_waiters_in(held);
            }
        }
        Ok(out)
    }

    /// [`ApprovalStore::create_approval`] in one transaction.
    fn create_once(
        &self,
        tenant: &TenantId,
        approval: &Approval,
        twins: &Twins,
        w: &ValueWriter<'_>,
    ) -> Result<Created, AuditError> {
        let t = tenant.as_str();
        let _gate = self.gate.hold();
        let mut conn = self.conn.lock()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let now = approval.created_at;
        let lease_expiry = rules::live_lease(
            &approval.lease,
            get_in(&tx, t, &approval.lease)?.as_ref(),
            now,
        )?;
        let pending = ApprovalState::Pending;
        let rows = if twins.by_call_hash() {
            approvals_for_call(&tx, t, &approval.chain_id, &twins.calls, pending)?
        } else {
            approvals_of_run(&tx, t, &approval.chain_id, pending)?
        };
        if let Some(found) = twins.find(approval, rows) {
            return Ok(found);
        }
        let pending = pending_of_run(&tx, t, &approval.chain_id, now)?;
        rules::below_pending_cap(&approval.chain_id, pending)?;
        // The tenant's quota, counted in this `BEGIN IMMEDIATE` transaction.
        if let Some(max) = self.quotas.cap(tenant, crate::QuotaKind::PendingApprovals) {
            crate::quota::within(
                t,
                crate::QuotaKind::PendingApprovals,
                Some(max),
                pending_of_tenant(&tx, t, now)?.saturating_add(1),
            )?;
        }
        let stored = as_pending(approval, lease_expiry);
        let cells = w.approval(&stored)?;
        tx.prepare_cached(
            "INSERT INTO approvals (id, chain_id, lease, call_hash, server, tool, arguments, \
             labels, decision_id, chain, created_at, expires_at, state, jkt, untrusted_args, \
             x5t_s256, tenant, index_incomplete, args_left_out) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, \
             ?18, ?19)",
        )?
        .execute(params![
            stored.id,
            stored.chain_id.0,
            stored.lease.0,
            cells.call_hash,
            cells.server,
            cells.tool,
            cells.arguments,
            cells.labels,
            stored.decision_id,
            cells.chain,
            fmt_time(stored.created_at)?,
            fmt_time(stored.expires_at)?,
            stored.state.as_str(),
            stored.jkt,
            cells.untrusted_args,
            stored.x5t_s256,
            t,
            stored.index_incomplete,
            i64::try_from(stored.untrusted_args_left_out).unwrap_or(i64::MAX),
        ])?;
        tx.commit()?;
        Ok(Created::New(Box::new(stored)))
    }

    /// The transaction of a take: pick among the rows `read` gives and consume the one picked.
    fn take_once(
        &self,
        tenant: &TenantId,
        taking: &Taking<'_>,
        seen: &Seen,
        decision_id: &str,
        read: impl FnOnce(&Connection) -> Result<Vec<ApprovalRow>, AuditError>,
    ) -> Result<ApprovalTake, AuditError> {
        let t = tenant.as_str();
        let _gate = self.gate.hold();
        let mut conn = self.conn.lock()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let lease = get_in(&tx, t, taking.lease)?;
        if rules::live_lease(taking.lease, lease.as_ref(), taking.now).is_err() {
            return Ok(ApprovalTake::Nothing);
        }
        let mut a = match taking.pick(seen, read(&tx)?)? {
            Ok(a) => a,
            Err(other) => return Ok(other),
        };
        let changed = tx.execute(
            "UPDATE approvals SET state = 'consumed', consumed_by = ?2 \
             WHERE id = ?1 AND tenant = ?3 AND state = 'granted'",
            params![a.id, decision_id, t],
        )?;
        if changed != 1 {
            return Ok(ApprovalTake::Nothing);
        }
        tx.commit()?;
        a.state = ApprovalState::Consumed;
        a.consumed_by = Some(decision_id.to_owned());
        Ok(ApprovalTake::Consumed(Box::new(a)))
    }
}

impl ApprovalStoreIn for SqliteLeaseStore {
    fn pending_approvals(
        &self,
        tenant: &TenantId,
        limit: usize,
    ) -> Result<Vec<Approval>, AuditError> {
        let t = tenant.as_str();
        let mut out = Vec::new();
        {
            let conn = self.conn.lock()?;
            let limit = i64::try_from(limit).unwrap_or(i64::MAX);
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT {APPROVAL_COLUMNS} FROM approvals WHERE state = 'pending' AND tenant = ?2 \
                 ORDER BY rowid LIMIT ?1"
            ))?;
            let mut rows = stmt.query(params![limit, t])?;
            while let Some(r) = rows.next()? {
                out.push(approval_from_row(r)?);
            }
        }
        open_all(out, || self.values(tenant))
    }

    fn create_approval(
        &self,
        tenant: &TenantId,
        approval: &Approval,
    ) -> Result<(Approval, bool), AuditError> {
        sealed_approvals::create(
            approval,
            || {
                if !self.sealing.seals(tenant) {
                    return Ok(Twins::clear(approval));
                }
                let pending =
                    self.run_approvals(tenant, &approval.chain_id, ApprovalState::Pending)?;
                Twins::look(approval, &pending, || self.values(tenant))
            },
            |twins| self.sealing_write(tenant, |w| self.create_once(tenant, approval, twins, w)),
            || self.values(tenant),
        )
    }

    fn approval(&self, tenant: &TenantId, id: &str) -> Result<Option<Approval>, AuditError> {
        let stored = {
            let conn = self.conn.lock()?;
            approval_in(&conn, tenant.as_str(), id)?
        };
        stored
            .map(|row| row.open(&self.values(tenant)?.reader()?))
            .transpose()
    }

    fn approvals_for_call(
        &self,
        tenant: &TenantId,
        chain_id: &LeaseId,
        call_hash: &str,
        state: ApprovalState,
    ) -> Result<Vec<Approval>, AuditError> {
        if self.sealing.seals(tenant) {
            let rows = self.run_approvals(tenant, chain_id, state)?;
            return open_for_call(rows, call_hash, || self.values(tenant));
        }
        let calls = [call_hash.to_owned()];
        let rows = {
            let conn = self.conn.lock()?;
            approvals_for_call(&conn, tenant.as_str(), chain_id, &calls, state)?
        };
        open_all(rows, || self.values(tenant))
    }

    fn approvals(
        &self,
        tenant: &TenantId,
        chain_id: Option<&LeaseId>,
        state: Option<ApprovalState>,
        before: Option<u64>,
        limit: usize,
    ) -> Result<Vec<(u64, Approval)>, AuditError> {
        // The position is the `position` column (schema version 2), an `INTEGER PRIMARY KEY
        // AUTOINCREMENT`: it follows insertion order, which is creation order, a row keeps it
        // (it is the rowid, which `VACUUM` keeps for such a column), and SQLite never gives it
        // again, even after the newest rows are deleted. A bound is always passed.
        let before = before.map_or(i64::MAX, |b| i64::try_from(b).unwrap_or(i64::MAX));
        let rows =
            self.list_approvals(tenant, chain_id, state, before, limit, LISTING_INDEX_ROWS)?;
        let (positions, found): (Vec<u64>, Vec<ApprovalRow>) = rows.into_iter().unzip();
        let found = open_all(found, || self.values(tenant))?;
        Ok(positions.into_iter().zip(found).collect())
    }

    fn decide_approval(
        &self,
        tenant: &TenantId,
        id: &str,
        grant: bool,
        approver: &Approver,
        now: OffsetDateTime,
    ) -> Result<Approval, AuditError> {
        let t = tenant.as_str();
        let unknown = || AuditError::UnknownApproval(id.to_owned());
        let seen = if self.sealing.seals(tenant) {
            let row = {
                let conn = self.conn.lock()?;
                approval_in(&conn, t, id)?.ok_or_else(unknown)?
            };
            rules::decidable(&row.facts(), now)?;
            Seen::one(tenant, &row, &self.values(tenant)?)?
        } else {
            Seen::clear(tenant, "")
        };
        self.sealing_write(tenant, |w| {
            let _gate = self.gate.hold();
            let mut conn = self.conn.lock()?;
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let row = approval_in(&tx, t, id)?.ok_or_else(unknown)?;
            let whole = seen.whole(&row)?;
            rules::decidable(&row.facts(), now)?;
            let mut a = whole.ok_or_else(|| changed_since(id))?;
            rules::live_lease(&a.lease, get_in(&tx, t, &a.lease)?.as_ref(), now)?;
            a.state = if grant {
                ApprovalState::Granted
            } else {
                ApprovalState::Declined
            };
            a.approver = Some(approver.clone());
            a.decided_at = Some(now);
            tx.execute(
                "UPDATE approvals SET state = ?2, approver_subject = ?3, approver_method = ?4, \
                 decided_at = ?5 WHERE id = ?1 AND tenant = ?6 AND state = 'pending'",
                params![
                    id,
                    a.state.as_str(),
                    w.approver_subject(id, &approver.subject)?,
                    approver.method.as_str(),
                    fmt_time(now)?,
                    t
                ],
            )?;
            tx.commit()?;
            Ok(a)
        })
    }

    fn take_approval(
        &self,
        tenant: &TenantId,
        chain_id: &LeaseId,
        lease: &LeaseId,
        call_hash: &str,
        holder: Holder<'_>,
        decision_id: &str,
        now: OffsetDateTime,
    ) -> Result<ApprovalTake, AuditError> {
        let t = tenant.as_str();
        let granted = ApprovalState::Granted;
        let taking = Taking {
            chain_id,
            lease,
            call_hash,
            holder,
            now,
        };
        // Read first, without the write gate or a write transaction (A-4): almost every call
        // has no granted approval, and then there is nothing to consume. The read can only
        // answer "nothing to consume": a row it finds is taken, or not, by the write
        // transaction below, which reads the lease and the row again under the write lock. A
        // grant committed after this read is left for the next call, as if it had landed
        // after this one.
        let seen = if self.sealing.seals(tenant) {
            let rows = self.run_approvals(tenant, chain_id, granted)?;
            taking.look(tenant, rows, || self.values(tenant))?
        } else {
            let seen = Seen::clear(tenant, call_hash);
            let rows = {
                let conn = self.conn.lock()?;
                approvals_for_call(&conn, t, chain_id, &seen.calls, granted)?
            };
            taking.any(&seen, &rows)?.then_some(seen)
        };
        #[cfg(any(test, feature = "testing"))]
        self.run_after_approval_read()?;
        let Some(seen) = seen else {
            return Ok(ApprovalTake::Nothing);
        };
        self.take_once(tenant, &taking, &seen, decision_id, |tx| {
            approvals_for_call(tx, t, chain_id, &seen.calls, granted)
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn take_approval_by_id(
        &self,
        tenant: &TenantId,
        id: &str,
        chain_id: &LeaseId,
        lease: &LeaseId,
        call_hash: &str,
        holder: Holder<'_>,
        decision_id: &str,
        now: OffsetDateTime,
    ) -> Result<ApprovalTake, AuditError> {
        let t = tenant.as_str();
        let taking = Taking {
            chain_id,
            lease,
            call_hash,
            holder,
            now,
        };
        let read = |conn: &Connection| -> Result<Vec<ApprovalRow>, AuditError> {
            Ok(approval_in(conn, t, id)?.into_iter().collect())
        };
        let seen = if self.sealing.seals(tenant) {
            let rows = {
                let conn = self.conn.lock()?;
                read(&conn)?
            };
            match taking.look(tenant, rows, || self.values(tenant))? {
                Some(seen) => seen,
                None => return Ok(ApprovalTake::Nothing),
            }
        } else {
            Seen::clear(tenant, call_hash)
        };
        self.take_once(tenant, &taking, &seen, decision_id, read)
    }

    fn restore_approval(
        &self,
        tenant: &TenantId,
        id: &str,
        decision_id: &str,
    ) -> Result<(), AuditError> {
        let t = tenant.as_str();
        let _gate = self.gate.hold();
        let conn = self.conn.lock()?;
        conn.execute(
            "UPDATE approvals SET state = 'granted', consumed_by = NULL \
             WHERE id = ?1 AND tenant = ?3 AND state = 'consumed' AND consumed_by = ?2",
            params![id, decision_id, t],
        )?;
        Ok(())
    }

    fn remove_approval(&self, tenant: &TenantId, id: &str) -> Result<(), AuditError> {
        let t = tenant.as_str();
        let _gate = self.gate.hold();
        let conn = self.conn.lock()?;
        conn.execute(
            "DELETE FROM approvals WHERE id = ?1 AND tenant = ?2",
            params![id, t],
        )?;
        Ok(())
    }
}

impl RunLimitsIn for SqliteLeaseStore {
    fn budget_used(&self, tenant: &TenantId, charges: &[Charge]) -> Result<Vec<u64>, AuditError> {
        let t = tenant.as_str();
        let keys = hmac_keys::counters(charges, || self.hmac_keys())?;
        let mut conn = self.conn.lock()?;
        // One read transaction, so every counter is read at the same moment.
        let tx = conn.transaction()?;
        keys.iter().map(|k| counter_in(&tx, t, k)).collect()
    }

    fn charge(
        &self,
        tenant: &TenantId,
        decision_id: &str,
        charges: &[Charge],
        at: OffsetDateTime,
    ) -> Result<ChargeOutcome, AuditError> {
        self.charge_with(tenant, decision_id, charges, &[], at, false)
            .map(|(outcome, _)| outcome)
    }

    fn window_used(
        &self,
        tenant: &TenantId,
        windows: &[WindowCharge],
    ) -> Result<Vec<u64>, AuditError> {
        let t = tenant.as_str();
        let keys = hmac_keys::users(tenant, windows, || self.hmac_keys())?;
        let mut conn = self.conn.lock()?;
        let tx = conn.transaction()?;
        keys.iter().map(|k| window_in(&tx, t, k)).collect()
    }

    fn charge_windowed(
        &self,
        tenant: &TenantId,
        decision_id: &str,
        charges: &[Charge],
        windows: &[WindowCharge],
        at: OffsetDateTime,
        defer: bool,
    ) -> Result<(ChargeOutcome, bool), AuditError> {
        self.charge_with(tenant, decision_id, charges, windows, at, defer)
    }

    /// Defers the sync of a `sum` charge on a file store below `durability = "full"`; any
    /// other charge commits exactly as [`charge`](crate::RunLimitsIn::charge) does.
    fn charge_sync_deferred(
        &self,
        tenant: &TenantId,
        decision_id: &str,
        charges: &[Charge],
        at: OffsetDateTime,
    ) -> Result<(ChargeOutcome, bool), AuditError> {
        self.charge_with(tenant, decision_id, charges, &[], at, true)
    }

    fn sync_file(&self) -> Option<&Path> {
        self.file.as_deref()
    }

    fn refund(
        &self,
        tenant: &TenantId,
        decision_id: &str,
        at: OffsetDateTime,
    ) -> Result<u64, AuditError> {
        let t = tenant.as_str();
        let _gate = self.gate.hold();
        let mut conn = self.conn.lock()?;
        refund_in(&mut conn, t, decision_id, at)
    }

    fn record_hop_limits(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        limits: &[HopLimit],
    ) -> Result<(), AuditError> {
        let t = tenant.as_str();
        self.sealing_write(tenant, |w| {
            let text = w.hop_limits(&lease.0, limits)?;
            let _gate = self.gate.hold();
            let conn = self.conn.lock()?;
            let changed = conn
                .prepare_cached(
                    "INSERT INTO hop_limits (lease, limits, tenant) VALUES (?1, ?2, ?3) \
                     ON CONFLICT (lease) DO UPDATE SET limits = excluded.limits \
                     WHERE hop_limits.tenant = excluded.tenant",
                )?
                .execute(params![lease.0, text, t])?;
            if changed == 0 {
                // Another tenant holds a row under this lease id.
                return Err(AuditError::HeldByOtherTenant(lease.0.clone()));
            }
            Ok(())
        })
    }

    fn hop_limits(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
    ) -> Result<Option<Vec<HopLimit>>, AuditError> {
        let t = tenant.as_str();
        let stored: Option<String> = {
            let conn = self.conn.lock()?;
            let mut stmt = conn
                .prepare_cached("SELECT limits FROM hop_limits WHERE lease = ?1 AND tenant = ?2")?;
            stmt.query_row(params![lease.0, t], |r| r.get(0))
                .optional()?
        };
        stored
            .map(|s| self.values(tenant)?.reader()?.hop_limits(&lease.0, &s))
            .transpose()
    }

    fn budget_summary(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
    ) -> Result<Vec<CounterSummary>, AuditError> {
        let t = tenant.as_str();
        let conn = self.conn.lock()?;
        let mut stmt = conn.prepare_cached(
            "SELECT cap, kind, arg, value, used FROM budget_counters \
             WHERE lease = ?1 AND tenant = ?2",
        )?;
        let rows = stmt
            .query_map(params![lease.0, t], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut keyed = Vec::with_capacity(rows.len());
        for (cap, kind, arg, value, used) in rows {
            // A kind this version does not know is skipped rather than failing the read.
            let Some(kind) = kind_static(&kind) else {
                continue;
            };
            let key = CounterKey {
                lease: lease.0.clone(),
                cap,
                kind,
                arg,
                value,
            };
            keyed.push((key, u64::try_from(used).unwrap_or(0)));
        }
        Ok(summarize(keyed.iter().map(|(k, v)| (k, *v))))
    }
}

impl StoreRetention for SqliteLeaseStore {
    fn prune_sessions(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
        retention: time::Duration,
        max_rows: usize,
    ) -> Result<SessionPrune, AuditError> {
        let t = tenant.as_str();
        let max_rows = max_rows.max(1);
        let _gate = self.gate.hold();
        let mut conn = self.conn.lock()?;
        let mut cursors = self.session_cursor.lock()?;
        let cursor = cursors.entry(t.to_owned()).or_default();
        // One write transaction from the read on: a renewal cannot revive a chain between the
        // classification and the delete. `+s.tenant` keeps the walk on the rowid: without it
        // SQLite would read the tenant's rows from the key `(tenant, session, server)` and sort
        // them all for each page.
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        type Seen = (i64, Option<String>, Option<String>);
        let seen: Vec<Seen> = tx
            .prepare_cached(
                "SELECT s.rowid, l.expires_at, l.revoked_at FROM lease_sessions s \
                 LEFT JOIN leases l ON l.id = s.chain_id AND l.tenant = s.tenant \
                 WHERE s.rowid > ?1 AND +s.tenant = ?3 ORDER BY s.rowid LIMIT ?2",
            )?
            .query_map(
                params![*cursor, i64::try_from(max_rows).unwrap_or(i64::MAX), t],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?
            .collect::<Result<_, _>>()?;
        let mut pruned = 0;
        {
            let mut delete =
                tx.prepare_cached("DELETE FROM lease_sessions WHERE rowid = ?1 AND tenant = ?2")?;
            for (rowid, expires_at, revoked_at) in &seen {
                let root = match expires_at {
                    None => None,
                    Some(at) => Some(LeaseRow {
                        parent: None,
                        expires_at: parse_time(at)?,
                        revoked_at: revoked_at.as_deref().map(parse_time).transpose()?,
                        revoke_reason: None,
                    }),
                };
                if session_prunable(root.as_ref(), now, retention) {
                    pruned += delete.execute(params![rowid, t])? as u64;
                }
            }
        }
        tx.commit()?;
        let wrapped = seen.len() < max_rows;
        *cursor = match seen.last() {
            Some((rowid, _, _)) if !wrapped => *rowid,
            _ => 0,
        };
        Ok(SessionPrune {
            examined: seen.len() as u64,
            pruned,
            wrapped,
        })
    }

    fn prune_leases(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
        retention: time::Duration,
        max_rows: usize,
    ) -> Result<LeasePrune, AuditError> {
        let t = tenant.as_str();
        let _gate = self.gate.hold();
        let mut conn = self.conn.lock()?;
        let mut states = self.lease_prune.lock()?;
        let state = states.entry(t.to_owned()).or_default();
        // One write transaction from the read on: a renewal cannot revive a run between the
        // check and the delete, and an exchange cannot register a child under a top being
        // deleted (it would need the top live, and then the top is kept). A run carried over
        // to the next pass is guarded by `state` (`before_revival`, `after_write`).
        let pass = (|| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let pass = prune_pass(
                &mut SqlitePrune { tx: &tx, t },
                state,
                now,
                retention,
                max_rows,
            )?;
            tx.commit()?;
            Ok(pass)
        })();
        if pass.is_err() {
            state.abandon_sweep();
        }
        pass
    }

    fn prune_run_state(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
        retention: time::Duration,
        max_rows: usize,
    ) -> Result<RunStatePrune, AuditError> {
        let t = tenant.as_str();
        let max_rows = max_rows.max(1);
        let _gate = self.gate.hold();
        let mut conn = self.conn.lock()?;
        let mut cursors = self.run_state_cursor.lock()?;
        let cursor = cursors.entry(t.to_owned()).or_default();
        // One write transaction from the read on: an exchange or a charge cannot slip in
        // between the check that a lease is gone and the delete.
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let mut out = RunStatePrune::default();
        let mut budget = max_rows;
        let (mut phase, mut from) = *cursor;
        while budget > 0 {
            let limit = i64::try_from(budget).unwrap_or(i64::MAX);
            let seen: Vec<i64> = match phase {
                0 => {
                    // The charge log, decided per decision: its rows share one run.
                    let window: Vec<(i64, String)> = tx
                        .prepare_cached(
                            "SELECT rowid, decision_id FROM budget_charges \
                             WHERE rowid > ?1 AND tenant = ?3 ORDER BY rowid LIMIT ?2",
                        )?
                        .query_map(params![from, limit, t], |r| Ok((r.get(0)?, r.get(1)?)))?
                        .collect::<Result<_, _>>()?;
                    let decisions: BTreeSet<&str> =
                        window.iter().map(|(_, d)| d.as_str()).collect();
                    for decision in decisions {
                        type Logged = (String, Option<String>, bool);
                        let rows: Vec<Logged> = tx
                            .prepare_cached(
                                "SELECT c.at, c.refunded_at, \
                                 EXISTS (SELECT 1 FROM leases l \
                                     WHERE l.id = c.lease AND l.tenant = c.tenant) \
                                 FROM budget_charges c WHERE c.decision_id = ?1 AND c.tenant = ?2",
                            )?
                            .query_map([decision, t], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                            .collect::<Result<_, _>>()?;
                        let mut lease_known = false;
                        let mut last: Option<OffsetDateTime> = None;
                        for (at, refunded_at, known) in &rows {
                            lease_known |= *known;
                            for when in std::iter::once(at).chain(refunded_at) {
                                let when = parse_time(when)?;
                                last = Some(last.map_or(when, |l| l.max(when)));
                            }
                        }
                        // Rows deleted earlier in this pass (another window row of it).
                        let Some(last) = last else { continue };
                        if run_state_prunable(lease_known, last, now, retention) {
                            tx.prepare_cached(
                                "DELETE FROM budget_charges WHERE decision_id = ?1 AND tenant = ?2",
                            )?
                            .execute([decision, t])?;
                            out.pruned_charges += 1;
                        }
                    }
                    window.into_iter().map(|(rowid, _)| rowid).collect()
                }
                1 => {
                    // A counter goes once its lease is gone and no charge under it is left.
                    let window: Vec<(i64, bool)> = tx
                        .prepare_cached(
                            "SELECT b.rowid, \
                             EXISTS (SELECT 1 FROM leases l \
                                 WHERE l.id = b.lease AND l.tenant = b.tenant) \
                             OR EXISTS (SELECT 1 FROM budget_charges c \
                                 WHERE c.lease = b.lease AND c.tenant = b.tenant) \
                             FROM budget_counters b WHERE b.rowid > ?1 AND b.tenant = ?3 \
                             ORDER BY b.rowid LIMIT ?2",
                        )?
                        .query_map(params![from, limit, t], |r| Ok((r.get(0)?, r.get(1)?)))?
                        .collect::<Result<_, _>>()?;
                    let mut delete = tx.prepare_cached(
                        "DELETE FROM budget_counters WHERE rowid = ?1 AND tenant = ?2",
                    )?;
                    for (rowid, kept) in &window {
                        if !kept {
                            out.pruned_counters += delete.execute(params![rowid, t])? as u64;
                        }
                    }
                    window.into_iter().map(|(rowid, _)| rowid).collect()
                }
                _ => {
                    type Seen = (i64, String, Option<String>, String, bool);
                    let window: Vec<Seen> = tx
                        .prepare_cached(
                            "SELECT a.rowid, a.created_at, a.decided_at, a.expires_at, \
                             EXISTS (SELECT 1 FROM leases l WHERE l.tenant = a.tenant \
                                     AND (l.id = a.lease OR l.id = a.chain_id)) \
                             FROM approvals a WHERE a.rowid > ?1 AND +a.tenant = ?3 \
                             ORDER BY a.rowid LIMIT ?2",
                        )?
                        .query_map(params![from, limit, t], |r| {
                            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                        })?
                        .collect::<Result<_, _>>()?;
                    let mut delete = tx
                        .prepare_cached("DELETE FROM approvals WHERE rowid = ?1 AND tenant = ?2")?;
                    for (rowid, created_at, decided_at, expires_at, known) in &window {
                        let mut last = parse_time(created_at)?.max(parse_time(expires_at)?);
                        if let Some(d) = decided_at {
                            last = last.max(parse_time(d)?);
                        }
                        if run_state_prunable(*known, last, now, retention) {
                            out.pruned_approvals += delete.execute(params![rowid, t])? as u64;
                        }
                    }
                    window.into_iter().map(|(rowid, ..)| rowid).collect()
                }
            };
            out.examined += seen.len() as u64;
            if seen.len() < budget {
                // The end of this table: on to the next one, or back to the first.
                if phase >= 2 {
                    (phase, from) = (0, 0);
                    out.wrapped = true;
                    break;
                }
                (phase, from) = (phase + 1, 0);
            } else {
                from = *seen.last().expect("a full window");
            }
            budget -= seen.len();
        }
        tx.commit()?;
        *cursor = (phase, from);
        Ok(out)
    }

    fn prune_user_windows(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
        retention: time::Duration,
        max_rows: usize,
    ) -> Result<WindowPrune, AuditError> {
        let t = tenant.as_str();
        let _gate = self.gate.hold();
        let mut conn = self.conn.lock()?;
        prune_windows_in(&mut conn, t, now, retention, max_rows)
    }
}

#[cfg(any(test, feature = "testing"))]
impl SqliteLeaseStore {
    /// How many writes have run on this store's file, by every store on it (the write gate's
    /// turns): a lease store and a [`SqliteAudit`](super::SqliteAudit) on one file count
    /// together. 0 for a store that is not on a file this crate opened. For tests and
    /// measurements.
    #[doc(hidden)]
    pub fn write_turns(&self) -> u64 {
        self.gate.turns()
    }

    /// Run `f` once, in the next [`take_approval`](ApprovalStore::take_approval), between its
    /// read and its write transaction (whether or not the read found a usable approval),
    /// with no lock of this store held. For tests.
    #[doc(hidden)]
    pub fn after_next_approval_read(&self, f: impl FnOnce() + Send + 'static) {
        *self
            .after_approval_read
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(f));
    }

    /// Run `f` once, in the next [`approvals`](ApprovalStore::approvals) that walks the table,
    /// after its first slice, with no lock of this store held (`f` may set the hook again, for
    /// the slice after it).
    #[cfg(test)]
    pub(super) fn after_next_listing_slice(&self, f: impl FnOnce() + Send + 'static) {
        *self
            .between_listing_slices
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(f));
    }

    /// Run `f` once, in the next [`span_count_mismatches`](RunState::span_count_mismatches),
    /// inside its read and before the comparison: on a file store with no lock of this store
    /// held, in memory with the connection's lock held. For tests.
    #[doc(hidden)]
    pub fn during_next_span_count_check(&self, f: impl FnOnce() + Send + 'static) {
        *self
            .during_count_check
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(f));
    }

    /// Run `f` once, in the next redo of an `add_spans` whose count was found wrong, inside
    /// the redo's transaction and on its connection: `before` the run's rows are counted, or
    /// after. For tests.
    #[doc(hidden)]
    pub fn in_next_span_redo(&self, before: bool, f: impl FnOnce(&Connection) + Send + 'static) {
        let hook = if before {
            &self.span_redo.0
        } else {
            &self.span_redo.1
        };
        *hook
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(f));
    }

    /// Run `f` once, at the start of the next [`register`](LeaseRegistry::register) or
    /// [`register_issued`](LeaseRegistry::register_issued), before it takes any lock of this
    /// store: what another request (a revocation, say) does between a caller's checks and its
    /// register. For tests.
    #[doc(hidden)]
    pub fn before_next_register(&self, f: impl FnOnce() + Send + 'static) {
        *self
            .before_register
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(f));
    }

    /// How many [`find_spans`](RunState::find_spans) calls this store has answered, and how
    /// many probes they looked up in all (each probe is one indexed query). For tests that
    /// must show a lookup was not made, without timing it.
    #[doc(hidden)]
    pub fn span_lookups(&self) -> (u64, u64) {
        use std::sync::atomic::Ordering::SeqCst;
        (
            self.span_lookups.0.load(SeqCst),
            self.span_lookups.1.load(SeqCst),
        )
    }

    /// Run `f` once, in the next [`register_issued`](LeaseRegistry::register_issued), inside
    /// its transaction after the lease row is written and before the records that go with it,
    /// with this store's write gate and connection held: `f` must not call this store (start a
    /// thread that does, and do not wait for it; another handle on the same file may read). An
    /// `Err` from `f` fails the call there, and the transaction rolls back. For tests.
    #[doc(hidden)]
    pub fn in_next_issue(&self, f: impl FnOnce() -> Result<(), AuditError> + Send + 'static) {
        self.issue_hook.set(move |_: &()| f());
    }

    /// Run `f` once, in the next [`register_issued`](LeaseRegistry::register_issued) that
    /// writes a lease, right after its `BEGIN` and before any read, with this store's write
    /// gate and connection held: `f` must not call this store. For tests (another connection
    /// on the file can show whether the write lock is already held).
    #[doc(hidden)]
    pub fn after_next_issue_begin(
        &self,
        f: impl FnOnce() -> Result<(), AuditError> + Send + 'static,
    ) {
        self.issue_begun.set(move |_: &()| f());
    }

    /// Run `f` once, in the next [`register_issued`](LeaseRegistry::register_issued) that
    /// writes a lease, after every write and just before its `COMMIT`, with what the
    /// transaction then holds of the lease. An `Err` from `f` fails the call and the
    /// transaction rolls back. For tests.
    #[doc(hidden)]
    pub fn before_next_issue_commit(
        &self,
        f: impl FnOnce(&crate::lease::IssuedRecords) -> Result<(), AuditError> + Send + 'static,
    ) {
        self.commit_hook.set(f);
    }

    fn run_before_register(&self) -> Result<(), AuditError> {
        let hook = self.before_register.0.lock()?.take();
        if let Some(f) = hook {
            f();
        }
        Ok(())
    }

    /// Tests: run `f` once, at the start of the next slice of a walk of
    /// [`approvals`](ApprovalStore::approvals), with the connection's lock held (`f` may set
    /// the hook again, for the slice after it).
    #[cfg(test)]
    pub(super) fn in_next_listing_slice(&self, f: impl FnOnce() + Send + 'static) {
        *self
            .in_listing_slice
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(f));
    }

    #[cfg(test)]
    fn run_in_listing_slice(&self) -> Result<(), AuditError> {
        let hook = self.in_listing_slice.0.lock()?.take();
        if let Some(f) = hook {
            f();
        }
        Ok(())
    }

    #[cfg(test)]
    fn run_between_listing_slices(&self) -> Result<(), AuditError> {
        let hook = self.between_listing_slices.0.lock()?.take();
        if let Some(f) = hook {
            f();
        }
        Ok(())
    }

    fn run_after_approval_read(&self) -> Result<(), AuditError> {
        let hook = self.after_approval_read.0.lock()?.take();
        if let Some(f) = hook {
            f();
        }
        Ok(())
    }
}

#[cfg(test)]
impl SqliteLeaseStore {
    /// Log every charge that commits (with its `synchronous` level) into `log`.
    pub(super) fn with_probe(mut self, log: Arc<Mutex<Vec<String>>>) -> Self {
        self.probe = Some(log);
        self
    }
}

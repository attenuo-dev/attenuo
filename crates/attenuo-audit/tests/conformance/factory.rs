//! The backend factory every case runs against, and its implementations: the memory stores,
//! SQLite on a file, SQLite in memory (`:memory:`, as the server opens it without a file), and,
//! with the crate's `postgres` feature, Postgres ([`Postgres`], made by `postgres.rs` from the
//! test database's URL).
//!
//! A factory opens a fresh, empty database with [`Factory::open`] (or [`Factory::open_with`],
//! for a log that signs checkpoints) and a second handle on the same database with
//! [`Factory::open_second`]: what a second server process, or a second pool connection, would
//! see. What a backend cannot do is said by its capabilities ([`Cap`]), never found out by a
//! case at run time: a case names the capabilities it needs (`main.rs`), and the one list of
//! skips (`skips.rs`) says which cases each backend skips and why.

use std::fmt::Debug;
use std::path::PathBuf;
use std::sync::Arc;

use attenuo_audit::value_seal::testing::TestSealing;
use attenuo_audit::{
    AuditChainsIn, AuditError, AuditLog, AuditSink, AuditStore, AuditTenancy, ConsoleAccountStore,
    ConsoleSessionStore, DelegatedKeysIn, KeyHistoryIn, KeyRowsIn, LeasePrune, LeaseStore,
    LeaseTree, LeaseTreeIn, MemoryAudit, MemoryLeaseStore, NodeMarker, NoticeOutbox,
    NoticeOutboxIn, PendingRecords, RecordedChanges, RecordedChangesIn, ReplayOutcome, ReplayStore,
    RunLimitKeysIn, RunStatePrune, SessionPrune, SetValuesSealed, SqliteAudit, SqliteLeaseStore,
    StoreRetention, TenantAuditStore, TenantLeaseStore, TenantScoped, TwoStep, UserConnectionsIn,
    WindowPrune,
};
use attenuo_core::TenantId;
use attenuo_token::DetachedSigner;
use time::OffsetDateTime;

/// Something a backend may or may not offer. Each case lists the ones it needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Cap {
    /// [`Factory::open_second`]: a second handle on the same database, whose writes the first
    /// handle sees and the other way round.
    SecondHandle,
    /// The notice outbox ([`NoticeOutbox`]).
    Outbox,
    /// The whole audit store ([`AuditStore`]): signed checkpoints, the slack, prunes behind
    /// anchors, export. Without it a backend offers [`AuditSink`] only.
    SignedLog,
    /// [`Factory::edit`]: change stored audit rows behind the store's back, as someone with
    /// write access to the database could, so that a case can check that verify finds it.
    RawEdit,
    /// Pending records (ADR-0037 section 5, [`PendingRecords`]): a revocation, refund or grant
    /// written with its record outside the chain, drained by the next append. Postgres only.
    PendingRecords,
    /// The node marker ([`NodeMarker`]): the DPoP restart fence's `dpop_max_iat`.
    NodeMarker,
    /// The lease tree reads ([`LeaseTree`]) of the admin console.
    LeaseTree,
    /// Recorded changes that are atomic ([`RecordedChanges::atomic`]): a change and its
    /// records commit together, or neither does. Postgres only; the others apply each write
    /// and append the records after it.
    AtomicRecords,
    /// [`Factory::plant_bad_key_row`]: leave a key row in a form the store's own checks
    /// refuse, as someone with write access to the database could; and
    /// [`Factory::plant_bad_delegated_key`], the same for a delegated token key, and
    /// [`Factory::edit_key_history`], for the key history.
    RawKeyRows,
    /// The store seals the values of its tenants with the keys it is given
    /// ([`Options::sealing`]). The memory store takes none.
    Sealing,
}

impl Cap {
    /// Every capability, so that a check over all of them cannot miss a new one (the match
    /// below fails to compile when one is added and not listed).
    pub const ALL: [Cap; 10] = [
        Cap::SecondHandle,
        Cap::Outbox,
        Cap::SignedLog,
        Cap::RawEdit,
        Cap::PendingRecords,
        Cap::NodeMarker,
        Cap::LeaseTree,
        Cap::AtomicRecords,
        Cap::RawKeyRows,
        Cap::Sealing,
    ];

    #[allow(dead_code)]
    fn listed(self) {
        match self {
            Cap::SecondHandle
            | Cap::Outbox
            | Cap::SignedLog
            | Cap::RawEdit
            | Cap::PendingRecords
            | Cap::NodeMarker
            | Cap::LeaseTree
            | Cap::AtomicRecords
            | Cap::RawKeyRows
            | Cap::Sealing => {}
        }
    }
}

/// The unscoped lease store a backend implements: every tenant's rows, each call naming its
/// tenant, the replay markers, the console's sign-ins, sessions, accounts and groups (platform
/// rows), the delegated token keys, the connections of users, and the key rows of customer-held
/// encryption keys, with the test helper that sets a tenant's sealing time.
pub trait RawLeases:
    LeaseStore
    + ReplayStore
    + LeaseTreeIn
    + ConsoleSessionStore
    + ConsoleAccountStore
    + KeyRowsIn
    + RunLimitKeysIn
    + DelegatedKeysIn
    + UserConnectionsIn
    + SetValuesSealed
    + Debug
{
}

impl<
        T: LeaseStore
            + ReplayStore
            + LeaseTreeIn
            + ConsoleSessionStore
            + ConsoleAccountStore
            + KeyRowsIn
            + RunLimitKeysIn
            + DelegatedKeysIn
            + UserConnectionsIn
            + SetValuesSealed
            + Debug
            + ?Sized,
    > RawLeases for T
{
}

/// What a handle of one tenant forwards that has no scoped twin in the crate: the retention
/// passes (a platform job names its tenant on each call), for the handle's tenant, and the
/// replay markers (one set for the whole store).
pub trait Unscoped {
    fn prune_sessions(
        &self,
        now: OffsetDateTime,
        retention: time::Duration,
        max_rows: usize,
    ) -> Result<SessionPrune, AuditError>;
    fn prune_leases(
        &self,
        now: OffsetDateTime,
        retention: time::Duration,
        max_rows: usize,
    ) -> Result<LeasePrune, AuditError>;
    fn prune_run_state(
        &self,
        now: OffsetDateTime,
        retention: time::Duration,
        max_rows: usize,
    ) -> Result<RunStatePrune, AuditError>;
    fn prune_user_windows(
        &self,
        now: OffsetDateTime,
        retention: time::Duration,
        max_rows: usize,
    ) -> Result<WindowPrune, AuditError>;
    fn use_all_once(
        &self,
        keys: &[(&str, i64)],
        now: i64,
        capacity: usize,
    ) -> Result<ReplayOutcome, AuditError>;
    fn replay_markers(&self) -> Result<usize, AuditError>;
    fn is_used(&self, key: &str, now: i64) -> Result<bool, AuditError>;
}

impl<S: StoreRetention + ReplayStore + ?Sized> Unscoped for TenantScoped<S> {
    fn prune_sessions(
        &self,
        now: OffsetDateTime,
        retention: time::Duration,
        max_rows: usize,
    ) -> Result<SessionPrune, AuditError> {
        self.unscoped()
            .prune_sessions(self.tenant(), now, retention, max_rows)
    }
    fn prune_leases(
        &self,
        now: OffsetDateTime,
        retention: time::Duration,
        max_rows: usize,
    ) -> Result<LeasePrune, AuditError> {
        self.unscoped()
            .prune_leases(self.tenant(), now, retention, max_rows)
    }
    fn prune_run_state(
        &self,
        now: OffsetDateTime,
        retention: time::Duration,
        max_rows: usize,
    ) -> Result<RunStatePrune, AuditError> {
        self.unscoped()
            .prune_run_state(self.tenant(), now, retention, max_rows)
    }
    fn prune_user_windows(
        &self,
        now: OffsetDateTime,
        retention: time::Duration,
        max_rows: usize,
    ) -> Result<WindowPrune, AuditError> {
        self.unscoped()
            .prune_user_windows(self.tenant(), now, retention, max_rows)
    }
    fn use_all_once(
        &self,
        keys: &[(&str, i64)],
        now: i64,
        capacity: usize,
    ) -> Result<ReplayOutcome, AuditError> {
        self.unscoped().use_all_once(keys, now, capacity)
    }
    fn replay_markers(&self) -> Result<usize, AuditError> {
        self.unscoped().replay_markers()
    }
    fn is_used(&self, key: &str, now: i64) -> Result<bool, AuditError> {
        self.unscoped().is_used(key, now)
    }
}

/// The unscoped audit log a backend implements: the default tenant's chain, every other
/// tenant's chain by name ([`AuditChainsIn`]), the store's tenancy state ([`AuditTenancy`]),
/// and every tenant's key history ([`KeyHistoryIn`]).
pub trait RawLog: AuditSink + AuditChainsIn + AuditTenancy + KeyHistoryIn {}

impl<T: AuditSink + AuditChainsIn + AuditTenancy + KeyHistoryIn + ?Sized> RawLog for T {}

/// The lease store as the cases use it: one tenant's handle on the store, with the retention
/// passes for that tenant and the replay markers.
pub trait Leases: TenantLeaseStore + Unscoped + Debug {}

impl<T: TenantLeaseStore + Unscoped + Debug + ?Sized> Leases for T {}

/// The tenant the second run of every case uses (`main.rs`).
pub const OTHER_TENANT: &str = "tenant-b";

/// How to open the audit log.
#[derive(Clone, Default)]
pub struct Options {
    /// Sign a checkpoint every `.1` entries with `.0` ([`Cap::SignedLog`] only).
    pub checkpoints: Option<(DetachedSigner, u64)>,
    /// Seal every tenant's values with these keys ([`Sealed`]).
    pub sealing: Option<Arc<TestSealing>>,
    /// How many connections a deletion of a user's reads at a time, instead of its own number.
    pub connection_page: Option<usize>,
    /// How many connections each Postgres store of the database may open, instead of the
    /// factory's own number.
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub pool_size: Option<usize>,
}

/// One handle on a database, for one tenant.
pub struct Db {
    /// The tenant of [`Db::leases`], [`Db::tree`], [`Db::recorded`] and [`Db::pending`].
    pub tenant: TenantId,
    /// The unscoped store, every tenant's rows: for the cases that set up two tenants.
    pub raw: Arc<dyn RawLeases>,
    /// The tenant's handle on [`Db::raw`].
    pub leases: Arc<dyn Leases>,
    /// `Some` exactly when the factory has [`Cap::Outbox`]: the tenant's handle on
    /// [`Db::raw_outbox`], made as [`Db::leases`] is.
    pub outbox: Option<Arc<dyn NoticeOutbox>>,
    /// The unscoped outbox, every tenant's notices: for the cases that set up two tenants.
    pub raw_outbox: Option<Arc<dyn NoticeOutboxIn>>,
    /// The tenant's chain ([`TenantScoped`] over [`Db::raw_log`], as the server makes a
    /// tenant's log): for a tenant other than the default, that tenant's own chain.
    pub log: Arc<dyn AuditSink>,
    /// `Some` exactly when the factory has [`Cap::SignedLog`]: the tenant's handle on the whole
    /// audit store, made as [`Db::log`] is.
    pub audit: Option<Arc<dyn TenantAuditStore>>,
    /// The unscoped log, every tenant's chain: for the cases that set up two chains.
    pub raw_log: Arc<dyn RawLog>,
    /// The unscoped side of [`Db::audit`], for the test hooks and [`Factory::edit`].
    pub raw_audit: Option<Arc<dyn AuditStore>>,
    /// `Some` exactly when the factory has [`Cap::NodeMarker`].
    pub marker: Option<Arc<dyn NodeMarker>>,
    /// `Some` exactly when the factory has [`Cap::PendingRecords`].
    pub pending: Option<Arc<dyn PendingRecords>>,
    /// `Some` exactly when the factory has [`Cap::LeaseTree`].
    pub tree: Option<Arc<dyn LeaseTree>>,
    /// Changes written with their records: atomic exactly when the factory has
    /// [`Cap::AtomicRecords`].
    pub recorded: Arc<dyn RecordedChanges>,
    /// The unscoped side of [`Db::recorded`], for [`Db::in_tenant`].
    raw_recorded: Arc<dyn RecordedChangesIn>,
    /// Whether the factory has [`Cap::PendingRecords`] and [`Cap::LeaseTree`].
    has_pending: bool,
    has_tree: bool,
    /// The database file, kept alive as long as a handle on it is, and the options it was
    /// opened with, for [`Factory::open_second`].
    file: Option<(Arc<tempfile::TempDir>, PathBuf, Options)>,
    /// The Postgres schema of this database, dropped with its last handle.
    #[cfg(feature = "postgres")]
    pg: Option<Arc<pg::Schema>>,
}

/// The parts a factory opens, before they are bound to a tenant.
struct Parts {
    raw: Arc<dyn RawLeases>,
    outbox: Option<Arc<dyn NoticeOutboxIn>>,
    log: Arc<dyn RawLog>,
    audit: Option<Arc<dyn AuditStore>>,
    marker: Option<Arc<dyn NodeMarker>>,
    recorded: Arc<dyn RecordedChangesIn>,
    has_pending: bool,
    has_tree: bool,
    file: Option<(Arc<tempfile::TempDir>, PathBuf, Options)>,
    #[cfg(feature = "postgres")]
    pg: Option<Arc<pg::Schema>>,
}

impl Parts {
    /// The parts, bound to the default tenant.
    fn bind(self) -> Db {
        bound(
            TenantId::default_tenant(),
            Bound {
                raw: self.raw,
                outbox: self.outbox,
                raw_log: self.log,
                raw_audit: self.audit,
                marker: self.marker,
                raw_recorded: self.recorded,
                has_pending: self.has_pending,
                has_tree: self.has_tree,
                file: self.file,
                #[cfg(feature = "postgres")]
                pg: self.pg,
            },
        )
    }
}

/// The unscoped parts of a [`Db`], which [`bound`] scopes to a tenant.
struct Bound {
    raw: Arc<dyn RawLeases>,
    outbox: Option<Arc<dyn NoticeOutboxIn>>,
    raw_log: Arc<dyn RawLog>,
    raw_audit: Option<Arc<dyn AuditStore>>,
    marker: Option<Arc<dyn NodeMarker>>,
    raw_recorded: Arc<dyn RecordedChangesIn>,
    has_pending: bool,
    has_tree: bool,
    file: Option<(Arc<tempfile::TempDir>, PathBuf, Options)>,
    #[cfg(feature = "postgres")]
    pg: Option<Arc<pg::Schema>>,
}

/// The handles of `tenant` on the parts `b`, each made with [`TenantScoped::new`], as the
/// server makes a tenant's stores.
fn bound(tenant: TenantId, b: Bound) -> Db {
    let scoped_recorded = Arc::new(TenantScoped::new(tenant.clone(), b.raw_recorded.clone()));
    let log: Arc<dyn AuditSink> = Arc::new(TenantScoped::new(tenant.clone(), b.raw_log.clone()));
    let audit = b.raw_audit.clone().map(|a| {
        let scoped: Arc<dyn TenantAuditStore> = Arc::new(TenantScoped::new(tenant.clone(), a));
        scoped
    });
    let outbox = b.outbox.clone().map(|o| {
        let scoped: Arc<dyn NoticeOutbox> = Arc::new(TenantScoped::new(tenant.clone(), o));
        scoped
    });
    Db {
        leases: Arc::new(TenantScoped::new(tenant.clone(), b.raw.clone())),
        tree: b.has_tree.then(|| {
            let tree: Arc<dyn LeaseTree> =
                Arc::new(TenantScoped::new(tenant.clone(), b.raw.clone()));
            tree
        }),
        pending: b.has_pending.then(|| {
            let p: Arc<dyn PendingRecords> = scoped_recorded.clone();
            p
        }),
        recorded: scoped_recorded,
        tenant,
        raw: b.raw,
        outbox,
        raw_outbox: b.outbox,
        log,
        audit,
        raw_log: b.raw_log,
        raw_audit: b.raw_audit,
        marker: b.marker,
        raw_recorded: b.raw_recorded,
        has_pending: b.has_pending,
        has_tree: b.has_tree,
        file: b.file,
        #[cfg(feature = "postgres")]
        pg: b.pg,
    }
}

impl Db {
    /// This handle again, sharing its stores: what a second thread of the same process uses.
    pub fn same(&self) -> Db {
        self.for_tenant(self.tenant.clone())
    }

    /// A handle on the same database and stores for `tenant` (made with
    /// [`TenantScoped::new`], as the server makes a tenant's stores).
    pub fn in_tenant(&self, tenant: &str) -> Db {
        self.for_tenant(TenantId::parse(tenant).expect("a tenant name"))
    }

    /// The default tenant's handles on the same database, whichever tenant this one is.
    pub fn in_default(&self) -> Db {
        self.for_tenant(TenantId::default_tenant())
    }

    fn for_tenant(&self, tenant: TenantId) -> Db {
        bound(
            tenant,
            Bound {
                raw: self.raw.clone(),
                outbox: self.raw_outbox.clone(),
                raw_log: self.raw_log.clone(),
                raw_audit: self.raw_audit.clone(),
                marker: self.marker.clone(),
                raw_recorded: self.raw_recorded.clone(),
                has_pending: self.has_pending,
                has_tree: self.has_tree,
                file: self.file.clone(),
                #[cfg(feature = "postgres")]
                pg: self.pg.clone(),
            },
        )
    }

    /// The genesis hash of the handle's chain: the default chain's zeros, or the tenant's
    /// version 2 genesis.
    pub fn genesis(&self) -> String {
        attenuo_audit::ChainRef::of(&self.tenant).genesis_hash()
    }

    /// Whether this handle is the default tenant's, whose chain is the log's own tables.
    pub fn is_default(&self) -> bool {
        self.tenant == TenantId::default_tenant()
    }

    /// The outbox; the case must need [`Cap::Outbox`].
    pub fn outbox(&self) -> &(dyn NoticeOutbox + 'static) {
        self.outbox
            .as_deref()
            .expect("a case that uses the outbox needs Cap::Outbox")
    }

    /// The tenant's handle on the whole audit store; the case must need [`Cap::SignedLog`].
    pub fn audit(&self) -> &(dyn TenantAuditStore + 'static) {
        self.audit
            .as_deref()
            .expect("a case that uses the signed log needs Cap::SignedLog")
    }

    /// The unscoped audit store, every tenant's chain; the case must need [`Cap::SignedLog`].
    pub fn raw_audit(&self) -> &(dyn AuditStore + 'static) {
        self.raw_audit
            .as_deref()
            .expect("a case that uses the signed log needs Cap::SignedLog")
    }

    /// The node marker; the case must need [`Cap::NodeMarker`].
    pub fn marker(&self) -> &(dyn NodeMarker + 'static) {
        self.marker
            .as_deref()
            .expect("a case that uses the node marker needs Cap::NodeMarker")
    }

    /// The pending records; the case must need [`Cap::PendingRecords`].
    pub fn pending(&self) -> &(dyn PendingRecords + 'static) {
        self.pending
            .as_deref()
            .expect("a case that uses pending records needs Cap::PendingRecords")
    }

    /// The lease tree reads; the case must need [`Cap::LeaseTree`].
    pub fn tree(&self) -> &(dyn LeaseTree + 'static) {
        self.tree
            .as_deref()
            .expect("a case that uses the lease tree needs Cap::LeaseTree")
    }
}

/// A change to stored audit rows made behind the store's back ([`Cap::RawEdit`]).
#[derive(Debug, Clone)]
pub enum Edit {
    /// Replace the tool name inside the stored record of `seq`, keeping its hashes.
    RecordTool { seq: u64, from: String, to: String },
    /// Delete the entry at `seq`.
    DeleteEntry(u64),
    /// Swap the entries at `a` and `b`, each keeping its own hashes.
    SwapEntries(u64, u64),
    /// Set the `head_hash` of the stored checkpoint at `seq`.
    CheckpointHeadHash { seq: u64, hash: String },
    /// Delete the stored checkpoint at `seq`.
    DeleteCheckpoint(u64),
    /// Write the import marker `text` of `tenant`, as the import command does.
    ImportMarker { tenant: String, text: String },
}

/// A backend under test.
pub trait Factory: Sync {
    /// `memory`, `sqlite`, `sqlite-memory` or `postgres`: the name the skip list and the
    /// messages use.
    fn name(&self) -> &'static str;

    /// What this backend offers.
    fn caps(&self) -> &'static [Cap];

    /// A fresh, empty database, with the log opened as `opts` says.
    fn open_with(&self, opts: Options) -> Db;

    /// A fresh, empty database with default options.
    fn open(&self) -> Db {
        self.open_with(Options::default())
    }

    /// A second handle on the database of `db`, opened with the same options
    /// ([`Cap::SecondHandle`] only).
    fn open_second(&self, db: &Db) -> Db;

    /// Change stored audit rows of `db` ([`Cap::RawEdit`] only).
    fn edit(&self, db: &Db, edit: Edit);

    /// Leave the key row `id` of `db`'s tenant in a form that the store's checks at insert
    /// refuse, past those checks ([`Cap::RawKeyRows`] only).
    fn plant_bad_key_row(&self, _db: &Db, _id: &str) {
        panic!(
            "{} cannot change key rows behind the store (no Cap::RawKeyRows)",
            self.name()
        )
    }

    /// Insert a row of `delegated_keys` for `db`'s tenant that is the row `from` under the name
    /// `kid`, so that its certificate names another key ([`Cap::RawKeyRows`] only).
    fn plant_bad_delegated_key(&self, _db: &Db, _from: &str, _kid: &str) {
        panic!(
            "{} cannot write delegated keys behind the store (no Cap::RawKeyRows)",
            self.name()
        )
    }

    /// Run `sql`, a change of `key_history`, past the guards and the checks of the table
    /// ([`Cap::RawKeyRows`] only).
    fn edit_key_history(&self, _db: &Db, _sql: &str) {
        panic!(
            "{} cannot change the key history behind the store (no Cap::RawKeyRows)",
            self.name()
        )
    }

    /// A handle on the database of `db` with no sealing, as a process that was given none has
    /// ([`Cap::RawKeyRows`] only, as the five after it).
    fn open_unsealed(&self, _db: &Db) -> Db {
        panic!("{} has no second handle", self.name())
    }

    /// A handle on the database of `db` after the step that turns encryption on: its run-limit
    /// keys are sealed under `keys`, and it is opened with them.
    fn open_sealed(&self, _db: &Db, _keys: &Arc<TestSealing>) -> Db {
        panic!("{} has no second handle", self.name())
    }

    /// How many fingerprints the span index holds whose stored hash is `hash`, in hex.
    fn span_rows(&self, _db: &Db, _hash: &str) -> u64 {
        panic!("{} cannot read rows behind the store", self.name())
    }

    /// Run `sql` on the lease store's tables, behind the store.
    fn exec(&self, _db: &Db, _sql: &str) {
        panic!("{} cannot change rows behind the store", self.name())
    }

    /// Run `sql`, which changes rows of `user_connections`, with the guards of the table off, as
    /// someone who can write the database could.
    fn exec_past_the_guards(&self, _db: &Db, _sql: &str) {
        panic!("{} cannot change rows behind the store", self.name())
    }

    /// The one value `sql` selects as text, or `None` when it is `NULL` or there is no row.
    fn value(&self, _db: &Db, _sql: &str) -> Option<String> {
        panic!("{} cannot read rows behind the store", self.name())
    }

    /// The SQL of the bytes column `column` read as text, and of the literal `text` as bytes.
    fn bytes_sql(&self, _column: &str, _text: &str) -> (String, String) {
        panic!("{} has no SQL", self.name())
    }

    /// Everything the lease store's tables hold, as text: on SQLite the bytes of the database
    /// file and of the files beside it.
    fn dump(&self, _db: &Db) -> String {
        panic!("{} cannot read rows behind the store", self.name())
    }

    /// Whether this backend has `cap`.
    fn has(&self, cap: Cap) -> bool {
        self.caps().contains(&cap)
    }

    /// Whether the databases handed to the cases are for [`OTHER_TENANT`] ([`OtherTenant`]).
    fn tenant_run(&self) -> bool {
        false
    }
}

impl<F: Factory + ?Sized> Factory for &F {
    fn name(&self) -> &'static str {
        (**self).name()
    }

    fn caps(&self) -> &'static [Cap] {
        (**self).caps()
    }

    fn open_with(&self, opts: Options) -> Db {
        (**self).open_with(opts)
    }

    fn open_second(&self, db: &Db) -> Db {
        (**self).open_second(db)
    }

    fn edit(&self, db: &Db, edit: Edit) {
        (**self).edit(db, edit);
    }

    fn plant_bad_key_row(&self, db: &Db, id: &str) {
        (**self).plant_bad_key_row(db, id);
    }

    fn plant_bad_delegated_key(&self, db: &Db, from: &str, kid: &str) {
        (**self).plant_bad_delegated_key(db, from, kid);
    }

    fn edit_key_history(&self, db: &Db, sql: &str) {
        (**self).edit_key_history(db, sql);
    }

    fn exec(&self, db: &Db, sql: &str) {
        (**self).exec(db, sql);
    }

    fn value(&self, db: &Db, sql: &str) -> Option<String> {
        (**self).value(db, sql)
    }

    fn tenant_run(&self) -> bool {
        (**self).tenant_run()
    }
}

/// The backend `F`, with every database handed to the cases for [`OTHER_TENANT`], while the
/// default tenant of the same database holds rows of its own ([`seed_default`]): the second
/// run of every case (`main.rs`). A store that let a statement reach the other tenant's rows
/// would see them in an answer, a count or a prune.
pub struct OtherTenant<F>(pub F);

impl<F: Factory> Factory for OtherTenant<F> {
    fn name(&self) -> &'static str {
        self.0.name()
    }

    fn caps(&self) -> &'static [Cap] {
        self.0.caps()
    }

    fn open_with(&self, opts: Options) -> Db {
        let db = self.0.open_with(opts);
        seed_default(&*db.leases);
        db.in_tenant(OTHER_TENANT)
    }

    fn open_second(&self, db: &Db) -> Db {
        self.0.open_second(db)
    }

    fn edit(&self, db: &Db, edit: Edit) {
        self.0.edit(db, edit);
    }

    fn plant_bad_key_row(&self, db: &Db, id: &str) {
        self.0.plant_bad_key_row(db, id);
    }

    fn plant_bad_delegated_key(&self, db: &Db, from: &str, kid: &str) {
        self.0.plant_bad_delegated_key(db, from, kid);
    }

    fn edit_key_history(&self, db: &Db, sql: &str) {
        self.0.edit_key_history(db, sql);
    }

    fn exec(&self, db: &Db, sql: &str) {
        self.0.exec(db, sql);
    }

    fn value(&self, db: &Db, sql: &str) -> Option<String> {
        self.0.value(db, sql)
    }

    fn tenant_run(&self) -> bool {
        true
    }
}

/// The backend `F` with the values of every tenant and of the platform sealed ([`TestSealing`])
/// and an index key that changes at every third use, so the rows of a case are tagged under
/// several keys. Every tenant a case runs for, and the platform, whose rows the console's
/// sessions are, counts as sealed throughout (`values_sealed_at` is set), so a value a
/// store wrote clear is refused by the read that finds it, except in the cases of
/// [`SETS_THE_SEALING_TIME`].
pub struct Sealed<F>(pub F);

/// The cases that check the sealing time itself, from a database with none set.
pub const SETS_THE_SEALING_TIME: &[&str] = &[
    "key_rows_a_second_handle_sees_them",
    "key_rows_the_sealing_time_of_values_is_each_tenants_own",
];

thread_local! {
    /// The case this thread runs, set by `run` (`main.rs`).
    pub static RUNNING: std::cell::Cell<&'static str> = const { std::cell::Cell::new("") };
}

/// The cases that check what a store with no keys does: their databases get none.
pub const WITHOUT_KEYS: &[&str] = &["user_connections_a_store_without_keys_keeps_none"];

impl<F: Factory> Factory for Sealed<F> {
    fn name(&self) -> &'static str {
        self.0.name()
    }

    fn caps(&self) -> &'static [Cap] {
        self.0.caps()
    }

    fn open_with(&self, mut opts: Options) -> Db {
        if !WITHOUT_KEYS.contains(&RUNNING.get()) {
            opts.sealing = Some(Arc::new(TestSealing::rotating(3)));
        }
        let db = self.0.open_with(opts);
        if !SETS_THE_SEALING_TIME.contains(&RUNNING.get()) {
            let at = time::macros::datetime!(2026-12-01 00:00 UTC);
            let other = TenantId::parse(OTHER_TENANT).expect("a tenant name");
            for t in [TenantId::default_tenant(), TenantId::platform(), other] {
                db.raw
                    .set_values_sealed_at_for_tests(&t, Some(at))
                    .expect("set the sealing time");
            }
        }
        db
    }

    fn open_second(&self, db: &Db) -> Db {
        self.0.open_second(db)
    }

    fn edit(&self, db: &Db, edit: Edit) {
        self.0.edit(db, edit);
    }

    fn plant_bad_key_row(&self, db: &Db, id: &str) {
        self.0.plant_bad_key_row(db, id);
    }

    fn plant_bad_delegated_key(&self, db: &Db, from: &str, kid: &str) {
        self.0.plant_bad_delegated_key(db, from, kid);
    }

    fn edit_key_history(&self, db: &Db, sql: &str) {
        self.0.edit_key_history(db, sql);
    }

    fn exec(&self, db: &Db, sql: &str) {
        self.0.exec(db, sql);
    }

    fn value(&self, db: &Db, sql: &str) -> Option<String> {
        self.0.value(db, sql)
    }

    fn tenant_run(&self) -> bool {
        self.0.tenant_run()
    }
}

/// Rows in the default tenant under the names the cases use (the subjects, the originating
/// user, the session digests, a server), on leases of their own: some live, one long expired
/// (so a retention pass that reached them would take it). Lease ids are unique across a SQL
/// store, so the leases here are named apart from the cases' own.
pub fn seed_default(s: &dyn Leases) {
    use attenuo_audit::RunLabel;
    use attenuo_core::{Charge, LeaseId, LimitKind};
    let live = time::macros::datetime!(2100-01-01 00:00 UTC);
    let old = time::macros::datetime!(2000-01-01 00:00 UTC);
    let root = LeaseId::new("seed-root");
    let child = LeaseId::new("seed-child");
    let gone = LeaseId::new("seed-gone");
    s.register(&root, None, live).unwrap();
    s.register(&child, Some(&root), live).unwrap();
    s.register(&gone, None, old).unwrap();
    for (l, who) in [(&root, "alice"), (&child, "alice"), (&gone, "bob")] {
        s.record_subject(l, who).unwrap();
    }
    s.record_originating_user(&root, "https://idp.example", "alice")
        .unwrap();
    s.bind(&root, "seed-binding").unwrap();
    for n in 1..=3 {
        let session = format!("5e5510110000000000000000000000000000000000000000000000000000000{n}");
        s.record_session(&session, "github", &root, old).unwrap();
        s.record_session(&session, "fs", &gone, old).unwrap();
    }
    let label = RunLabel {
        source: "github/read_web".into(),
        decision_id: "seed-label".into(),
        seq: 1,
        at: old,
        left_out: false,
    };
    s.add_label(&root, &label).unwrap();
    s.add_label(&gone, &label).unwrap();
    let charge = Charge {
        hop: 0,
        cap: 0,
        lease: root.clone(),
        kind: LimitKind::Calls,
        arg: None,
        value: None,
        amount: 1,
        max: 5,
        usage: false,
    };
    s.charge("seed-decision", &[charge], old).unwrap();
}

/// The memory stores: [`MemoryLeaseStore`] and [`MemoryAudit`].
pub struct Memory;

impl Factory for Memory {
    fn name(&self) -> &'static str {
        "memory"
    }

    fn caps(&self) -> &'static [Cap] {
        &[Cap::LeaseTree]
    }

    fn open_with(&self, opts: Options) -> Db {
        assert!(
            opts.checkpoints.is_none(),
            "the memory log signs no checkpoints (no Cap::SignedLog)"
        );
        let leases = Arc::new(MemoryLeaseStore::new());
        let log = Arc::new(MemoryAudit::new());
        Parts {
            raw: leases.clone(),
            outbox: None,
            log: log.clone(),
            audit: None,
            marker: None,
            recorded: Arc::new(TwoStep::locked(leases, log.clone()).with_chains(log)),
            has_pending: false,
            has_tree: true,
            file: None,
            #[cfg(feature = "postgres")]
            pg: None,
        }
        .bind()
    }

    fn open_second(&self, _: &Db) -> Db {
        panic!("the memory stores have no second handle (no Cap::SecondHandle)")
    }

    fn edit(&self, _: &Db, _: Edit) {
        panic!("the memory log has no rows to edit (no Cap::RawEdit)")
    }
}

/// SQLite: [`SqliteLeaseStore`] and [`SqliteAudit`] on one file in a temporary directory, as
/// the server opens them. A second handle opens the same file again.
pub struct Sqlite;

/// The stores of a SQLite database, `log` signing checkpoints as `opts` says.
fn sqlite_db(
    mut leases: SqliteLeaseStore,
    mut log: SqliteAudit,
    opts: &Options,
    file: Option<(Arc<tempfile::TempDir>, PathBuf, Options)>,
) -> Db {
    if let Some((signer, every)) = &opts.checkpoints {
        log = log.with_checkpointing(signer.clone(), *every);
    }
    if let (Some(sealing), None) = (&opts.sealing, &file) {
        leases = leases.with_value_sealing(sealing.clone());
    }
    if let Some(rows) = opts.connection_page {
        leases = leases.with_connection_page(rows);
    }
    let log = Arc::new(log);
    let leases = Arc::new(leases);
    let as_log: Arc<dyn AuditLog> = log.clone();
    let recorded = Arc::new(TwoStep::new(leases.clone(), as_log).with_chains(log.clone()));
    Parts {
        raw: leases.clone(),
        outbox: Some(leases.clone()),
        log: log.clone(),
        audit: Some(log),
        marker: Some(leases),
        recorded,
        has_pending: false,
        has_tree: true,
        file,
        #[cfg(feature = "postgres")]
        pg: None,
    }
    .bind()
}

/// Change stored audit rows of a SQLite log behind its back: the default chain's tables, or,
/// for a handle of another tenant, that tenant's rows of `tenant_audit` and
/// `tenant_checkpoints`, whose guards against a change are dropped first, as someone who can
/// write the file could.
fn sqlite_edit(db: &Db, edit: Edit) {
    let audit = db.raw_audit();
    let sql = |sql: &str, params: &[&dyn rusqlite::ToSql]| {
        audit
            .with_connection(|c| {
                let changed = c.execute(sql, params)?;
                assert_eq!(changed, 1, "the edit changed {changed} rows: {sql}");
                Ok(())
            })
            .expect("edit the SQLite database");
    };
    let seq = |s: u64| i64::try_from(s).expect("a seq SQLite holds");
    let tenant = db.tenant.as_str().to_string();
    let (entries, checkpoints, mine) = if db.is_default() {
        ("audit", "checkpoints", "?9 = ?9")
    } else {
        audit
            .with_connection(|c| {
                c.execute_batch(
                    "DROP TRIGGER IF EXISTS tenant_audit_no_update; \
                     DROP TRIGGER IF EXISTS tenant_audit_no_delete; \
                     DROP TRIGGER IF EXISTS tenant_audit_delete; \
                     DROP TRIGGER IF EXISTS tenant_checkpoints_no_update; \
                     DROP TRIGGER IF EXISTS tenant_checkpoints_no_delete; \
                     DROP TRIGGER IF EXISTS tenant_checkpoints_delete;",
                )?;
                Ok(())
            })
            .expect("drop the tenant chain guards");
        ("tenant_audit", "tenant_checkpoints", "tenant = ?9")
    };
    match edit {
        Edit::RecordTool { seq: s, from, to } => {
            let json: String = audit
                .with_connection(|c| {
                    Ok(c.query_row(
                        &format!(
                            "SELECT record_json FROM {entries} WHERE seq = ?1 AND {}",
                            mine.replace("?9", "?2")
                        ),
                        rusqlite::params![seq(s), tenant],
                        |r| r.get(0),
                    )?)
                })
                .expect("read the row");
            let from = format!("\"tool\":\"{from}\"");
            assert!(json.contains(&from), "{json}");
            let edited = json.replace(&from, &format!("\"tool\":\"{to}\""));
            sql(
                &format!(
                    "UPDATE {entries} SET record_json = ?1, tool = ?2 WHERE seq = ?3 AND {}",
                    mine.replace("?9", "?4")
                ),
                &[&edited, &to, &seq(s), &tenant],
            );
        }
        Edit::DeleteEntry(s) => sql(
            &format!(
                "DELETE FROM {entries} WHERE seq = ?1 AND {}",
                mine.replace("?9", "?2")
            ),
            &[&seq(s), &tenant],
        ),
        Edit::SwapEntries(a, b) => {
            let t = mine.replace("?9", "?3");
            sql(
                &format!("UPDATE {entries} SET seq = ?1 WHERE seq = ?2 AND {t}"),
                &[&i64::MAX, &seq(a), &tenant],
            );
            sql(
                &format!("UPDATE {entries} SET seq = ?1 WHERE seq = ?2 AND {t}"),
                &[&seq(a), &seq(b), &tenant],
            );
            sql(
                &format!("UPDATE {entries} SET seq = ?1 WHERE seq = ?2 AND {t}"),
                &[&seq(b), &i64::MAX, &tenant],
            );
        }
        Edit::CheckpointHeadHash { seq: s, hash } => sql(
            &format!(
                "UPDATE {checkpoints} SET head_hash = ?1 WHERE seq = ?2 AND {}",
                mine.replace("?9", "?3")
            ),
            &[&hash, &seq(s), &tenant],
        ),
        Edit::DeleteCheckpoint(s) => sql(
            &format!(
                "DELETE FROM {checkpoints} WHERE seq = ?1 AND {}",
                mine.replace("?9", "?2")
            ),
            &[&seq(s), &tenant],
        ),
        Edit::ImportMarker { tenant, text } => sql(
            "INSERT INTO audit_meta (key, value) VALUES ('tenant_import:' || ?1, ?2)",
            &[&tenant, &text],
        ),
    }
}

/// Store the run-limit keys of the file of `log` sealed, as turning encryption on does, unless
/// they are.
fn seal_hmac_keys(log: &SqliteAudit, sealing: &TestSealing) {
    log.with_connection(|c| {
        let rows: Vec<(String, String)> = c
            .prepare("SELECT key, value FROM budget_meta WHERE value NOT LIKE '{%'")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<_, _>>()?;
        for (name, text) in rows {
            let sealed = sealing.sealer("default").hmac_key(&name, &text);
            c.execute(
                "UPDATE budget_meta SET value = ?1 WHERE key = ?2",
                [&sealed, &name],
            )?;
        }
        Ok(())
    })
    .expect("seal the run-limit keys");
}

impl Sqlite {
    fn open_file(dir: Arc<tempfile::TempDir>, path: PathBuf, opts: Options) -> Db {
        let log = SqliteAudit::open(&path).expect("open the SQLite audit log");
        let leases = match &opts.sealing {
            Some(sealing) => {
                seal_hmac_keys(&log, sealing);
                let (level, sealing) = (Default::default(), sealing.clone());
                SqliteLeaseStore::open_sealed(&path, level, sealing)
            }
            // Of a file whose keys were sealed ([`Factory::open_unsealed`]), or a clear one.
            None => SqliteLeaseStore::open_for_key_rows(&path, Default::default()),
        }
        .expect("open the SQLite lease store");
        let file = Some((dir, path, opts.clone()));
        sqlite_db(leases, log, &opts, file)
    }
}

impl Factory for Sqlite {
    fn name(&self) -> &'static str {
        "sqlite"
    }

    fn caps(&self) -> &'static [Cap] {
        &[
            Cap::SecondHandle,
            Cap::Outbox,
            Cap::SignedLog,
            Cap::RawEdit,
            Cap::NodeMarker,
            Cap::LeaseTree,
            Cap::RawKeyRows,
            Cap::Sealing,
        ]
    }

    fn open_with(&self, opts: Options) -> Db {
        let dir = Arc::new(tempfile::tempdir().expect("a temporary directory"));
        let path = dir.path().join("attenuo.sqlite");
        Self::open_file(dir, path, opts)
    }

    fn open_second(&self, db: &Db) -> Db {
        let (dir, path, opts) = db.file.clone().expect("a SQLite handle has its file");
        Self::open_file(dir, path, opts).for_tenant(db.tenant.clone())
    }

    fn edit(&self, db: &Db, edit: Edit) {
        sqlite_edit(db, edit);
    }

    fn open_unsealed(&self, db: &Db) -> Db {
        let (dir, path, opts) = db.file.clone().expect("a SQLite handle has its file");
        let opts = Options {
            sealing: None,
            ..opts
        };
        Self::open_file(dir, path, opts).for_tenant(db.tenant.clone())
    }

    fn open_sealed(&self, db: &Db, keys: &Arc<TestSealing>) -> Db {
        let (dir, path, opts) = db.file.clone().expect("a SQLite handle has its file");
        let opts = Options {
            sealing: Some(keys.clone()),
            ..opts
        };
        Self::open_file(dir, path, opts).for_tenant(db.tenant.clone())
    }

    fn span_rows(&self, db: &Db, hash: &str) -> u64 {
        let sql = format!("SELECT CAST(count(*) AS TEXT) FROM run_spans WHERE hash = x'{hash}'");
        self.value(db, &sql).unwrap().parse().unwrap()
    }

    fn exec(&self, db: &Db, sql: &str) {
        db.raw_audit()
            .with_connection(|c| Ok(c.execute_batch(sql)?))
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
    }

    fn exec_past_the_guards(&self, db: &Db, sql: &str) {
        db.raw_audit()
            .with_connection(|c| {
                let guards: Vec<(String, String)> = c
                    .prepare(
                        "SELECT name, sql FROM sqlite_master \
                         WHERE type = 'trigger' AND tbl_name = 'user_connections'",
                    )?
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<Result<_, _>>()?;
                assert_eq!(guards.len(), 2);
                let off: String = guards
                    .iter()
                    .map(|(name, _)| format!("DROP TRIGGER {name}; "))
                    .collect();
                let on: String = guards.iter().map(|(_, sql)| format!("{sql}; ")).collect();
                Ok(c.execute_batch(&format!("BEGIN IMMEDIATE; {off}{sql}; {on}COMMIT"))?)
            })
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
    }

    fn value(&self, db: &Db, sql: &str) -> Option<String> {
        db.raw_audit()
            .with_connection(|c| {
                let mut stmt = c.prepare(sql)?;
                let mut rows = stmt.query([])?;
                Ok(match rows.next()? {
                    Some(r) => r.get::<_, Option<String>>(0)?,
                    None => None,
                })
            })
            .unwrap_or_else(|e| panic!("{sql}: {e}"))
    }

    fn bytes_sql(&self, column: &str, text: &str) -> (String, String) {
        (
            format!("CAST({column} AS TEXT)"),
            format!("CAST('{}' AS BLOB)", text.replace('\'', "''")),
        )
    }

    fn dump(&self, db: &Db) -> String {
        let (dir, _, _) = db.file.clone().expect("a SQLite handle has its file");
        let mut out = String::new();
        for entry in std::fs::read_dir(dir.path()).expect("list the directory") {
            let path = entry.expect("a directory entry").path();
            let bytes = std::fs::read(&path).expect("read a file of the database");
            out.push_str(&String::from_utf8_lossy(&bytes));
        }
        out
    }

    /// A commitment in capitals, which the table's own check refuses; a writer of the file
    /// sets `ignore_check_constraints`. The log's connection reaches the lease store's
    /// table: both are on the one file.
    fn plant_bad_key_row(&self, db: &Db, id: &str) {
        let tenant = db.tenant.as_str().to_string();
        db.raw_audit()
            .with_connection(|c| {
                c.execute_batch("PRAGMA ignore_check_constraints = ON")?;
                let changed = c.execute(
                    "UPDATE encryption_keys SET commitment = upper(commitment) \
                     WHERE tenant = ?1 AND dek_id = ?2",
                    rusqlite::params![tenant, id],
                )?;
                c.execute_batch("PRAGMA ignore_check_constraints = OFF")?;
                assert_eq!(changed, 1, "the key row {id} of {tenant}");
                Ok(())
            })
            .expect("change the key row");
    }

    fn plant_bad_delegated_key(&self, db: &Db, from: &str, kid: &str) {
        let tenant = db.tenant.as_str().to_string();
        db.raw_audit()
            .with_connection(|c| {
                let n = c.execute(
                    "INSERT INTO delegated_keys SELECT tenant, ?3, node, epoch, certified_by, \
                     not_before, not_after, verify_until, certificate, created_at, withdrawn_at \
                     FROM delegated_keys WHERE tenant = ?1 AND kid = ?2",
                    rusqlite::params![tenant, from, kid],
                )?;
                assert_eq!(n, 1, "the delegated key {from} of {tenant}");
                Ok(())
            })
            .expect("write the delegated key");
    }

    /// A writer of the file drops the triggers and sets `ignore_check_constraints`.
    fn edit_key_history(&self, db: &Db, sql: &str) {
        db.raw_audit()
            .with_connection(|c| {
                c.execute_batch(
                    "DROP TRIGGER IF EXISTS key_history_next; \
                     DROP TRIGGER IF EXISTS key_history_no_update; \
                     DROP TRIGGER IF EXISTS key_history_no_delete; \
                     PRAGMA ignore_check_constraints = ON",
                )?;
                let changed = c.execute(sql, [])?;
                c.execute_batch("PRAGMA ignore_check_constraints = OFF")?;
                assert_ne!(changed, 0, "{sql}");
                Ok(())
            })
            .expect("change the key history");
    }
}

/// SQLite in memory: [`SqliteLeaseStore::open_in_memory`] and [`SqliteAudit::open_in_memory`],
/// two databases in the process, as the server opens them for `sqlite_path = ":memory:"`. No
/// second handle reaches either.
pub struct SqliteMemory;

impl Factory for SqliteMemory {
    fn name(&self) -> &'static str {
        "sqlite-memory"
    }

    fn caps(&self) -> &'static [Cap] {
        &[
            Cap::Outbox,
            Cap::SignedLog,
            Cap::RawEdit,
            Cap::NodeMarker,
            Cap::LeaseTree,
            Cap::Sealing,
        ]
    }

    fn open_with(&self, opts: Options) -> Db {
        let leases = SqliteLeaseStore::open_in_memory().expect("an in-memory lease store");
        let log = SqliteAudit::open_in_memory().expect("an in-memory audit log");
        sqlite_db(leases, log, &opts, None)
    }

    fn open_second(&self, _: &Db) -> Db {
        panic!("an in-memory SQLite database has no second handle (no Cap::SecondHandle)")
    }

    fn edit(&self, db: &Db, edit: Edit) {
        sqlite_edit(db, edit);
    }
}

/// What the Postgres backend offers: its lease store, with the outbox, the tree reads and the
/// node marker, and its audit log ([`attenuo_audit::PostgresAudit`]) with pending records, on
/// one database many handles reach. Here even in a build without the backend, so that the
/// skip list is checked against it in every build.
pub const POSTGRES_CAPS: &[Cap] = &[
    Cap::SecondHandle,
    Cap::Outbox,
    Cap::SignedLog,
    Cap::RawEdit,
    Cap::PendingRecords,
    Cap::NodeMarker,
    Cap::LeaseTree,
    Cap::AtomicRecords,
    Cap::RawKeyRows,
    Cap::Sealing,
];

#[cfg(feature = "postgres")]
pub use pg::Postgres;

#[cfg(feature = "postgres")]
mod pg {
    use std::sync::Arc;

    use attenuo_audit::{PasswordSource, PostgresAudit, PostgresConfig, PostgresLeaseStore};

    use attenuo_audit::value_seal::testing::TestSealing;

    use super::{Db, Edit, Factory, Options, Parts, POSTGRES_CAPS};
    use crate::factory::Cap;

    /// [`PostgresLeaseStore`] and [`PostgresAudit`] on a schema of their own per database (a
    /// fresh, random name, migrated by [`Factory::open`] and dropped with the database's last
    /// handle), on the test database. Each handle opens its own stores, as a second server
    /// process would.
    ///
    /// **Row-level security.** On a cluster made for the tests
    /// (`ATTENUO_TEST_POSTGRES_THROWAWAY=1`, as in CI) the handles' stores run as
    /// [`RLS_ROLE`] (made here when missing): not a superuser and without `BYPASSRLS`, so
    /// every case runs with the tenant tables' row-level security in force (schema 13), which
    /// the migration forces on the tables' owner too. A statement that reached another
    /// tenant's rows, or a transaction that set no tenant, shows as a failed case. The role
    /// is a member of the test login (the owner of every schema made here) and of
    /// `attenuo_prune`, so it keeps what the cases had as the test login: the owner's leave to
    /// write an audit row dated ahead (the prune cases date theirs) and the prune's deletes.
    /// Elsewhere the handles run as the test login, a superuser, which row-level security
    /// does not hold.
    pub struct Postgres {
        base: PostgresConfig,
        /// [`RLS_ROLE`] exists and the handles run as it.
        roles: bool,
    }

    /// The role the handles' stores run as on a cluster made for the tests.
    pub const RLS_ROLE: &str = "attenuo_conformance";

    /// First statement of the batches that create the test roles: an advisory lock held to the
    /// end of the batch's transaction. Roles are cluster-wide, so the key is a fixed number.
    const ROLE_SETUP_LOCK: &str = "SELECT pg_advisory_xact_lock(4174410012);";

    /// One database of the suite: its schema, the options its log is opened with, and a
    /// handle that drops the schema when the last [`Db`] on it goes.
    pub(super) struct Schema {
        config: PostgresConfig,
        /// The config the handles' stores open with: as [`RLS_ROLE`] when
        /// [`Postgres::roles`], else the test login's.
        runtime: PostgresConfig,
        opts: Options,
        admin: PostgresLeaseStore,
        /// The schema's leader fence: its lease is taken when the schema is made, and every
        /// handle on it is opened with it, as the stores of one leading node would be.
        fence: attenuo_audit::Fence,
    }

    impl Drop for Schema {
        fn drop(&mut self) {
            let sql = format!("DROP SCHEMA IF EXISTS {} CASCADE", self.config.schema);
            if let Err(e) = self.admin.execute_batch(&sql) {
                eprintln!("conformance: could not drop {}: {e}", self.config.schema);
            }
        }
    }

    impl Postgres {
        /// The factory for the database at `url` (no password in it; `PGPASSWORD` gives one
        /// when set), checked by migrating and dropping one schema.
        pub fn connect(url: &str) -> Result<Self, String> {
            let mut base = PostgresConfig::new(url);
            if std::env::var_os("PGPASSWORD").is_some() {
                base.password = PasswordSource::Env("PGPASSWORD".into());
            }
            base.pool_size = 8;
            base.checkout_timeout = std::time::Duration::from_secs(30);
            base.io_timeout = std::time::Duration::from_secs(30);
            let mut f = Self { base, roles: false };
            let probe = f.schema(Options::default()).map_err(|e| e.to_string())?;
            if std::env::var("ATTENUO_TEST_POSTGRES_THROWAWAY").as_deref() == Ok("1") {
                probe
                    .admin
                    .execute_batch(
                        "DO $$ BEGIN IF (SELECT count(*) FROM pg_roles WHERE rolname IN \
                         ('attenuo_runtime', 'attenuo_prune')) < 2 THEN \
                         RAISE EXCEPTION 'no roles'; END IF; END $$",
                    )
                    .or_else(|_| {
                        // Several tests of this binary connect at once, and on a new cluster
                        // each finds no roles: the lock makes the script run one at a time
                        // (it is held to the end of the batch's implicit transaction), and
                        // the script creates only what is missing.
                        probe.admin.execute_batch(&format!(
                            "{ROLE_SETUP_LOCK} {}",
                            attenuo_audit::postgres::ROLES_SQL
                        ))
                    })
                    .map_err(|e| format!("the roles of roles.sql: {e}"))?;
                probe
                    .admin
                    .execute_batch(&format!(
                        "{ROLE_SETUP_LOCK} DO $$ BEGIN \
                         IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{RLS_ROLE}') THEN \
                         CREATE ROLE {RLS_ROLE} NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB \
                         NOCREATEROLE; END IF; \
                         IF NOT pg_has_role('{RLS_ROLE}', current_user, 'MEMBER') THEN \
                         EXECUTE format('GRANT %I TO {RLS_ROLE}', current_user); END IF; \
                         IF NOT pg_has_role('{RLS_ROLE}', 'attenuo_prune', 'MEMBER') THEN \
                         GRANT attenuo_prune TO {RLS_ROLE}; END IF; END $$"
                    ))
                    .map_err(|e| format!("the role {RLS_ROLE}: {e}"))?;
                f.roles = true;
                // The cases run under row-level security, or not at all.
                let probe = f.schema(Options::default()).map_err(|e| e.to_string())?;
                let store = PostgresLeaseStore::open(&probe.runtime, &probe.fence)
                    .map_err(|e| e.to_string())?;
                let active = store
                    .with_raw_tx(|tx| {
                        tx.value_text(
                            "SELECT current_user::text || ' ' || row_security_active('leases')",
                        )
                    })
                    .map_err(|e| e.to_string())?;
                if active != format!("{RLS_ROLE} true") {
                    return Err(format!(
                        "row-level security is not in force for the cases: {active}"
                    ));
                }
            } else {
                eprintln!(
                    "conformance: the Postgres cases run as the test login, which row-level \
                     security does not hold; set ATTENUO_TEST_POSTGRES_THROWAWAY=1 on a cluster \
                     made for the tests to run them as the runtime role"
                );
            }
            Ok(f)
        }

        fn schema(&self, opts: Options) -> Result<Arc<Schema>, attenuo_audit::AuditError> {
            let mut config = self.base.clone();
            if let Some(size) = opts.pool_size {
                config.pool_size = size;
                config.checkout_timeout = std::time::Duration::from_secs(5);
            }
            config.schema = format!("conformance_{}", uuid::Uuid::new_v4().simple());
            PostgresLeaseStore::migrate(&config)?;
            let fence = attenuo_audit::postgres::lead_for_tests(&config)?;
            let admin = PostgresLeaseStore::open(&config, &fence)?;
            if let Some(sealing) = &opts.sealing {
                seal_hmac_keys(&admin, sealing)?;
            }
            let mut runtime = config.clone();
            if self.roles {
                runtime.session_role = Some(RLS_ROLE.into());
            }
            Ok(Arc::new(Schema {
                config,
                runtime,
                opts,
                admin,
                fence,
            }))
        }

        fn handle(schema: Arc<Schema>) -> Db {
            let sealing = schema.opts.sealing.clone();
            Self::handle_with(schema, sealing)
        }

        fn handle_with(schema: Arc<Schema>, sealing: Option<Arc<TestSealing>>) -> Db {
            let (runtime, fence) = (&schema.runtime, &schema.fence);
            let mut leases = match &sealing {
                Some(s) => PostgresLeaseStore::open_sealed(runtime, fence, s.clone()),
                None => PostgresLeaseStore::open_for_key_rows(runtime, fence),
            }
            .expect("open the Postgres store");
            if let Some(rows) = schema.opts.connection_page {
                leases = leases.with_connection_page(rows);
            }
            let leases = Arc::new(leases);
            // The log's units write with the lease store's quotas, as the server opens them.
            let mut log = PostgresAudit::open(&schema.runtime, &schema.fence)
                .expect("open the Postgres audit log")
                .with_tenant_quotas(
                    attenuo_audit::LeaseRegistryIn::tenant_quotas(&*leases).clone(),
                );
            if let Some((signer, every)) = &schema.opts.checkpoints {
                log = log.with_checkpointing(signer.clone(), *every);
            }
            if let Some(sealing) = &sealing {
                log = log.with_value_sealing(sealing.clone());
            }
            let log = Arc::new(log);
            Parts {
                raw: leases.clone(),
                outbox: Some(leases.clone()),
                log: log.clone(),
                audit: Some(log.clone()),
                marker: Some(leases),
                recorded: log,
                has_pending: true,
                has_tree: true,
                file: None,
                pg: Some(schema),
            }
            .bind()
        }
    }

    /// Store the run-limit keys of the schema of `admin` sealed, as turning encryption on does.
    fn seal_hmac_keys(
        admin: &PostgresLeaseStore,
        sealing: &TestSealing,
    ) -> Result<(), attenuo_audit::AuditError> {
        for name in ["value_key", "span_key", "user_key"] {
            let clear = format!("SELECT value FROM budget_meta WHERE key = '{name}'");
            admin.with_write_tx(|_, tx| {
                let text = tx.value_text(&clear)?;
                let sealed = sealing.sealer("default").hmac_key(name, &text);
                tx.batch(&format!(
                    "UPDATE budget_meta SET value = '{sealed}' WHERE key = '{name}'"
                ))
            })?;
        }
        Ok(())
    }

    /// `text` as a SQL string literal.
    fn lit(text: &str) -> String {
        format!("'{}'", text.replace('\'', "''"))
    }

    impl Factory for Postgres {
        fn name(&self) -> &'static str {
            "postgres"
        }

        fn caps(&self) -> &'static [Cap] {
            POSTGRES_CAPS
        }

        fn open_with(&self, opts: Options) -> Db {
            Self::handle(self.schema(opts).expect("a fresh Postgres schema"))
        }

        fn open_second(&self, db: &Db) -> Db {
            Self::handle(db.pg.clone().expect("a Postgres handle has its schema"))
                .for_tenant(db.tenant.clone())
        }

        /// The change, as the owner or a superuser could make it: the triggers that keep the
        /// audit tables append-only are off for the transaction (`session_replication_role =
        /// replica`, which takes a superuser), the table constraints are not.
        fn edit(&self, db: &Db, edit: Edit) {
            let schema = db.pg.clone().expect("a Postgres handle has its schema");
            // The default chain's tables, or that tenant's rows of the tenant chain tables.
            let (entries, checkpoints, mine) = if db.is_default() {
                ("audit", "checkpoints", "TRUE".to_string())
            } else {
                (
                    "tenant_audit",
                    "tenant_checkpoints",
                    format!("tenant = {}", lit(db.tenant.as_str())),
                )
            };
            let statements: Vec<String> = match edit {
                Edit::RecordTool { seq, from, to } => {
                    let from = lit(&format!("\"tool\":\"{from}\""));
                    vec![format!(
                        "UPDATE {entries} SET record_json = replace(record_json, {from}, {}), \
                         tool = {} WHERE seq = {seq} AND {mine} AND strpos(record_json, {from}) > 0",
                        lit(&format!("\"tool\":\"{to}\"")),
                        lit(&to),
                    )]
                }
                Edit::DeleteEntry(seq) => {
                    vec![format!(
                        "DELETE FROM {entries} WHERE seq = {seq} AND {mine}"
                    )]
                }
                // Through a free seq: the key is checked row by row, and `seq > 0` holds.
                Edit::SwapEntries(a, b) => {
                    let tmp = i64::MAX;
                    vec![
                        format!("UPDATE {entries} SET seq = {tmp} WHERE seq = {a} AND {mine}"),
                        format!("UPDATE {entries} SET seq = {a} WHERE seq = {b} AND {mine}"),
                        format!("UPDATE {entries} SET seq = {b} WHERE seq = {tmp} AND {mine}"),
                    ]
                }
                Edit::CheckpointHeadHash { seq, hash } => vec![format!(
                    "UPDATE {checkpoints} SET head_hash = {} WHERE seq = {seq} AND {mine}",
                    lit(&hash)
                )],
                Edit::DeleteCheckpoint(seq) => vec![format!(
                    "DELETE FROM {checkpoints} WHERE seq = {seq} AND {mine}"
                )],
                Edit::ImportMarker { tenant, text } => vec![format!(
                    "INSERT INTO audit_meta (key, value) VALUES ({}, {})",
                    lit(&format!("tenant_import:{tenant}")),
                    lit(&text)
                )],
            };
            // Each statement must change a row, or the edit is not what the case asked for.
            let body: String = statements
                .iter()
                .map(|s| {
                    format!("{s}; IF NOT FOUND THEN RAISE EXCEPTION 'the edit changed nothing'; END IF; ")
                })
                .collect();
            let sql = format!("DO $edit$ BEGIN {body}END $edit$");
            schema
                .admin
                .with_write_tx(|_, tx| {
                    tx.batch(&format!(
                        "SET LOCAL session_replication_role = replica; {sql}"
                    ))
                })
                .expect("edit the Postgres database");
        }

        fn open_unsealed(&self, db: &Db) -> Db {
            let schema = db.pg.as_ref().expect("a Postgres handle has its schema");
            Self::handle_with(schema.clone(), None).for_tenant(db.tenant.clone())
        }

        fn open_sealed(&self, db: &Db, keys: &Arc<TestSealing>) -> Db {
            let schema = db.pg.clone().expect("a Postgres handle has its schema");
            seal_hmac_keys(&schema.admin, keys).expect("seal the run-limit keys");
            Self::handle_with(schema, Some(keys.clone())).for_tenant(db.tenant.clone())
        }

        fn span_rows(&self, db: &Db, hash: &str) -> u64 {
            let sql = format!("SELECT count(*) FROM run_spans WHERE hash = '\\x{hash}'::bytea");
            self.value(db, &sql).unwrap().parse().unwrap()
        }

        fn exec(&self, db: &Db, sql: &str) {
            let schema = db.pg.clone().expect("a Postgres handle has its schema");
            schema
                .admin
                .with_write_tx(|_, tx| tx.batch(sql))
                .unwrap_or_else(|e| panic!("{sql}: {e}"));
        }

        fn exec_past_the_guards(&self, db: &Db, sql: &str) {
            self.exec(
                db,
                &format!("SET LOCAL session_replication_role = replica; {sql}"),
            );
        }

        fn value(&self, db: &Db, sql: &str) -> Option<String> {
            let schema = db.pg.clone().expect("a Postgres handle has its schema");
            // `n` for no value, so that an empty text is told from none.
            let sql = format!("SELECT coalesce((SELECT 'v' || ({sql})::text), 'n')");
            let text = schema
                .admin
                .with_write_tx(|_, tx| tx.value_text(&sql))
                .unwrap_or_else(|e| panic!("{sql}: {e}"));
            text.strip_prefix('v').map(str::to_owned)
        }

        fn bytes_sql(&self, column: &str, text: &str) -> (String, String) {
            (
                format!("convert_from({column}, 'UTF8')"),
                format!("convert_to({}, 'UTF8')", lit(text)),
            )
        }

        fn dump(&self, db: &Db) -> String {
            [
                "approvals",
                "notice_outbox",
                "lease_subjects",
                "hop_limits",
                "leases",
                "lease_bindings",
                "console_used_sign_ins",
                "console_sessions",
                "user_connections",
            ]
            .iter()
            .map(|table| {
                // A row as text shows bytes in hexadecimal.
                let row = if *table == "notice_outbox" {
                    "r::text || convert_from(r.body, 'UTF8')"
                } else {
                    "r::text"
                };
                let sql = format!("SELECT string_agg({row}, ' ') FROM {table} r");
                self.value(db, &sql).unwrap_or_default()
            })
            .collect()
        }

        /// A creation time of the stored form that is no time (30 February): the form is a
        /// table check, the cast that refuses it is a trigger, which a superuser turns off
        /// (`session_replication_role = replica`).
        fn plant_bad_key_row(&self, db: &Db, id: &str) {
            let schema = db.pg.clone().expect("a Postgres handle has its schema");
            let sql = format!(
                "DO $edit$ BEGIN UPDATE encryption_keys SET created_at = \
                 '2026-02-30T00:00:00Z' WHERE tenant = {} AND dek_id = {}; IF NOT FOUND THEN \
                 RAISE EXCEPTION 'the edit changed nothing'; END IF; END $edit$",
                lit(db.tenant.as_str()),
                lit(id)
            );
            schema
                .admin
                .with_write_tx(|_, tx| {
                    tx.batch(&format!(
                        "SET LOCAL session_replication_role = replica; {sql}"
                    ))
                })
                .expect("change the key row");
        }

        fn plant_bad_delegated_key(&self, db: &Db, from: &str, kid: &str) {
            let schema = db.pg.clone().expect("a Postgres handle has its schema");
            let tenant = lit(db.tenant.as_str());
            let sql = format!(
                "SET LOCAL attenuo.tenant = {tenant}; DO $edit$ BEGIN INSERT INTO \
                 delegated_keys SELECT tenant, {}, node, epoch, certified_by, not_before, \
                 not_after, verify_until, certificate, created_at, withdrawn_at FROM \
                 delegated_keys WHERE tenant = {tenant} AND kid = {}; IF NOT FOUND THEN RAISE \
                 EXCEPTION 'the edit changed nothing'; END IF; END $edit$",
                lit(kid),
                lit(from)
            );
            schema
                .admin
                .with_write_tx(|_, tx| tx.batch(&sql))
                .expect("write the delegated key");
        }

        /// The owner drops the checks; the triggers are off for the transaction
        /// (`session_replication_role = replica`, which takes a superuser).
        fn edit_key_history(&self, db: &Db, sql: &str) {
            let schema = db.pg.clone().expect("a Postgres handle has its schema");
            schema
                .admin
                .with_write_tx(|_, tx| {
                    tx.batch(&format!(
                        "ALTER TABLE key_history DROP CONSTRAINT IF EXISTS \
                         key_history_event_check, DROP CONSTRAINT IF EXISTS key_history_longest, \
                         DROP CONSTRAINT IF EXISTS key_history_n_check, \
                         DROP CONSTRAINT IF EXISTS key_history_at_check; \
                         SET LOCAL session_replication_role = replica; \
                         DO $edit$ BEGIN {sql}; IF NOT FOUND THEN RAISE EXCEPTION \
                         'the edit changed nothing'; END IF; END $edit$"
                    ))
                })
                .expect("change the key history");
        }
    }
}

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

use attenuo_audit::{
    AuditError, AuditLog, AuditSink, AuditStore, ConsoleSessionStore, LeasePrune, LeaseStore,
    LeaseTree, LeaseTreeIn, MemoryAudit, MemoryLeaseStore, NodeMarker, NoticeOutbox,
    PendingRecords, RecordedChanges, RecordedChangesIn, ReplayOutcome, ReplayStore, RunStatePrune,
    SessionPrune, SqliteAudit, SqliteLeaseStore, StoreRetention, TenantLeaseStore, TenantScoped,
    TwoStep, WindowPrune,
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
}

impl Cap {
    /// Every capability, so that a check over all of them cannot miss a new one (the match
    /// below fails to compile when one is added and not listed).
    pub const ALL: [Cap; 8] = [
        Cap::SecondHandle,
        Cap::Outbox,
        Cap::SignedLog,
        Cap::RawEdit,
        Cap::PendingRecords,
        Cap::NodeMarker,
        Cap::LeaseTree,
        Cap::AtomicRecords,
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
            | Cap::AtomicRecords => {}
        }
    }
}

/// The unscoped lease store a backend implements: every tenant's rows, each call naming its
/// tenant, the replay markers, and the console's sign-ins and sessions (platform rows).
pub trait RawLeases: LeaseStore + ReplayStore + LeaseTreeIn + ConsoleSessionStore + Debug {}

impl<T: LeaseStore + ReplayStore + LeaseTreeIn + ConsoleSessionStore + Debug + ?Sized> RawLeases
    for T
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
}

/// One handle on a database, for one tenant.
pub struct Db {
    /// The tenant of [`Db::leases`], [`Db::tree`], [`Db::recorded`] and [`Db::pending`].
    pub tenant: TenantId,
    /// The unscoped store, every tenant's rows: for the cases that set up two tenants.
    pub raw: Arc<dyn RawLeases>,
    /// The tenant's handle on [`Db::raw`].
    pub leases: Arc<dyn Leases>,
    /// `Some` exactly when the factory has [`Cap::Outbox`].
    pub outbox: Option<Arc<dyn NoticeOutbox>>,
    pub log: Arc<dyn AuditSink>,
    /// `Some` exactly when the factory has [`Cap::SignedLog`].
    pub audit: Option<Arc<dyn AuditStore>>,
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
    outbox: Option<Arc<dyn NoticeOutbox>>,
    log: Arc<dyn AuditSink>,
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
        let tenant = TenantId::default_tenant();
        let scoped_recorded = Arc::new(TenantScoped::new(tenant.clone(), self.recorded.clone()));
        Db {
            leases: Arc::new(TenantScoped::new(tenant.clone(), self.raw.clone())),
            tree: self.has_tree.then(|| {
                let tree: Arc<dyn LeaseTree> =
                    Arc::new(TenantScoped::new(tenant.clone(), self.raw.clone()));
                tree
            }),
            pending: self.has_pending.then(|| {
                let p: Arc<dyn PendingRecords> = scoped_recorded.clone();
                p
            }),
            recorded: scoped_recorded,
            tenant,
            raw: self.raw,
            outbox: self.outbox,
            log: self.log,
            audit: self.audit,
            marker: self.marker,
            raw_recorded: self.recorded,
            has_pending: self.has_pending,
            has_tree: self.has_tree,
            file: self.file,
            #[cfg(feature = "postgres")]
            pg: self.pg,
        }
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

    fn for_tenant(&self, tenant: TenantId) -> Db {
        let scoped_recorded =
            Arc::new(TenantScoped::new(tenant.clone(), self.raw_recorded.clone()));
        Db {
            leases: Arc::new(TenantScoped::new(tenant.clone(), self.raw.clone())),
            tree: self.has_tree.then(|| {
                let tree: Arc<dyn LeaseTree> =
                    Arc::new(TenantScoped::new(tenant.clone(), self.raw.clone()));
                tree
            }),
            pending: self.has_pending.then(|| {
                let p: Arc<dyn PendingRecords> = scoped_recorded.clone();
                p
            }),
            recorded: scoped_recorded,
            tenant,
            raw: self.raw.clone(),
            outbox: self.outbox.clone(),
            log: self.log.clone(),
            audit: self.audit.clone(),
            marker: self.marker.clone(),
            raw_recorded: self.raw_recorded.clone(),
            has_pending: self.has_pending,
            has_tree: self.has_tree,
            file: self.file.clone(),
            #[cfg(feature = "postgres")]
            pg: self.pg.clone(),
        }
    }

    /// The outbox; the case must need [`Cap::Outbox`].
    pub fn outbox(&self) -> &(dyn NoticeOutbox + 'static) {
        self.outbox
            .as_deref()
            .expect("a case that uses the outbox needs Cap::Outbox")
    }

    /// The whole audit store; the case must need [`Cap::SignedLog`].
    pub fn audit(&self) -> &(dyn AuditStore + 'static) {
        self.audit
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

    /// Whether this backend has `cap`.
    fn has(&self, cap: Cap) -> bool {
        self.caps().contains(&cap)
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
            recorded: Arc::new(TwoStep::locked(leases, log)),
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
    leases: SqliteLeaseStore,
    mut log: SqliteAudit,
    opts: &Options,
    file: Option<(Arc<tempfile::TempDir>, PathBuf, Options)>,
) -> Db {
    if let Some((signer, every)) = &opts.checkpoints {
        log = log.with_checkpointing(signer.clone(), *every);
    }
    let log = Arc::new(log);
    let leases = Arc::new(leases);
    let as_log: Arc<dyn AuditLog> = log.clone();
    Parts {
        raw: leases.clone(),
        outbox: Some(leases.clone()),
        log: log.clone(),
        audit: Some(log),
        marker: Some(leases.clone()),
        recorded: Arc::new(TwoStep::new(leases, as_log)),
        has_pending: false,
        has_tree: true,
        file,
        #[cfg(feature = "postgres")]
        pg: None,
    }
    .bind()
}

/// Change stored audit rows of a SQLite log behind its back.
fn sqlite_edit(db: &Db, edit: Edit) {
    let audit = db.audit();
    let sql = |sql: &str, params: &[&dyn rusqlite::ToSql]| {
        audit
            .with_connection(|c| {
                c.execute(sql, params)?;
                Ok(())
            })
            .expect("edit the SQLite database");
    };
    let seq = |s: u64| i64::try_from(s).expect("a seq SQLite holds");
    match edit {
        Edit::RecordTool { seq: s, from, to } => {
            let json: String = audit
                .with_connection(|c| {
                    Ok(c.query_row(
                        "SELECT record_json FROM audit WHERE seq = ?1",
                        [seq(s)],
                        |r| r.get(0),
                    )?)
                })
                .expect("read the row");
            let from = format!("\"tool\":\"{from}\"");
            assert!(json.contains(&from), "{json}");
            let edited = json.replace(&from, &format!("\"tool\":\"{to}\""));
            sql(
                "UPDATE audit SET record_json = ?1, tool = ?2 WHERE seq = ?3",
                &[&edited, &to, &seq(s)],
            );
        }
        Edit::DeleteEntry(s) => sql("DELETE FROM audit WHERE seq = ?1", &[&seq(s)]),
        Edit::SwapEntries(a, b) => {
            sql("UPDATE audit SET seq = -1 WHERE seq = ?1", &[&seq(a)]);
            sql(
                "UPDATE audit SET seq = ?1 WHERE seq = ?2",
                &[&seq(a), &seq(b)],
            );
            sql("UPDATE audit SET seq = ?1 WHERE seq = -1", &[&seq(b)]);
        }
        Edit::CheckpointHeadHash { seq: s, hash } => sql(
            "UPDATE checkpoints SET head_hash = ?1 WHERE seq = ?2",
            &[&hash, &seq(s)],
        ),
    }
}

impl Sqlite {
    fn open_file(dir: Arc<tempfile::TempDir>, path: PathBuf, opts: Options) -> Db {
        let log = SqliteAudit::open(&path).expect("open the SQLite audit log");
        let leases = SqliteLeaseStore::open(&path).expect("open the SQLite lease store");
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
];

#[cfg(feature = "postgres")]
pub use pg::Postgres;

#[cfg(feature = "postgres")]
mod pg {
    use std::sync::Arc;

    use attenuo_audit::{PasswordSource, PostgresAudit, PostgresConfig, PostgresLeaseStore};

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
                        probe
                            .admin
                            .execute_batch(attenuo_audit::postgres::ROLES_SQL)
                    })
                    .map_err(|e| format!("the roles of roles.sql: {e}"))?;
                probe
                    .admin
                    .execute_batch(&format!(
                        "DO $$ BEGIN \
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
            config.schema = format!("conformance_{}", uuid::Uuid::new_v4().simple());
            PostgresLeaseStore::migrate(&config)?;
            let fence = attenuo_audit::postgres::lead_for_tests(&config)?;
            let admin = PostgresLeaseStore::open(&config, &fence)?;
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
            let leases = Arc::new(
                PostgresLeaseStore::open(&schema.runtime, &schema.fence)
                    .expect("open the Postgres store"),
            );
            let mut log = PostgresAudit::open(&schema.runtime, &schema.fence)
                .expect("open the Postgres audit log");
            if let Some((signer, every)) = &schema.opts.checkpoints {
                log = log.with_checkpointing(signer.clone(), *every);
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
            let statements: Vec<String> = match edit {
                Edit::RecordTool { seq, from, to } => {
                    let from = lit(&format!("\"tool\":\"{from}\""));
                    vec![format!(
                        "UPDATE audit SET record_json = replace(record_json, {from}, {}), \
                         tool = {} WHERE seq = {seq} AND strpos(record_json, {from}) > 0",
                        lit(&format!("\"tool\":\"{to}\"")),
                        lit(&to),
                    )]
                }
                Edit::DeleteEntry(seq) => vec![format!("DELETE FROM audit WHERE seq = {seq}")],
                // Through a free seq: the key is checked row by row, and `seq > 0` holds.
                Edit::SwapEntries(a, b) => {
                    let tmp = i64::MAX;
                    vec![
                        format!("UPDATE audit SET seq = {tmp} WHERE seq = {a}"),
                        format!("UPDATE audit SET seq = {a} WHERE seq = {b}"),
                        format!("UPDATE audit SET seq = {b} WHERE seq = {tmp}"),
                    ]
                }
                Edit::CheckpointHeadHash { seq, hash } => vec![format!(
                    "UPDATE checkpoints SET head_hash = {} WHERE seq = {seq}",
                    lit(&hash)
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
    }
}

//! The backend factory every case runs against, and its two implementations here: the memory
//! stores and SQLite. A Postgres factory comes with the Postgres backend (`postgres.rs`).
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
    AuditSink, AuditStore, LeaseStore, MemoryAudit, MemoryLeaseStore, NoticeOutbox, ReplayStore,
    SqliteAudit, SqliteLeaseStore,
};
use attenuo_token::DetachedSigner;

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
    /// Pending records (ADR-0037 section 5): a revocation, refund or grant written with its
    /// record outside the chain, drained by the next append. Postgres only, from PR 6; no
    /// backend has it yet.
    PendingRecords,
}

/// The lease store as the cases use it: every lease-store trait and the replay markers.
pub trait Leases: LeaseStore + ReplayStore + Debug {}

impl<T: LeaseStore + ReplayStore + Debug + ?Sized> Leases for T {}

/// How to open the audit log.
#[derive(Clone, Default)]
pub struct Options {
    /// Sign a checkpoint every `.1` entries with `.0` ([`Cap::SignedLog`] only).
    pub checkpoints: Option<(DetachedSigner, u64)>,
}

/// One handle on a database.
pub struct Db {
    pub leases: Arc<dyn Leases>,
    /// `Some` exactly when the factory has [`Cap::Outbox`].
    pub outbox: Option<Arc<dyn NoticeOutbox>>,
    pub log: Arc<dyn AuditSink>,
    /// `Some` exactly when the factory has [`Cap::SignedLog`].
    pub audit: Option<Arc<dyn AuditStore>>,
    /// The database file, kept alive as long as a handle on it is, and the options it was
    /// opened with, for [`Factory::open_second`].
    file: Option<(Arc<tempfile::TempDir>, PathBuf, Options)>,
}

impl Db {
    /// This handle again, sharing its stores: what a second thread of the same process uses.
    pub fn same(&self) -> Db {
        Db {
            leases: self.leases.clone(),
            outbox: self.outbox.clone(),
            log: self.log.clone(),
            audit: self.audit.clone(),
            file: self.file.clone(),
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
    /// `memory`, `sqlite` or `postgres`: the name the skip list and the messages use.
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

/// The memory stores: [`MemoryLeaseStore`] and [`MemoryAudit`].
pub struct Memory;

impl Factory for Memory {
    fn name(&self) -> &'static str {
        "memory"
    }

    fn caps(&self) -> &'static [Cap] {
        &[]
    }

    fn open_with(&self, opts: Options) -> Db {
        assert!(
            opts.checkpoints.is_none(),
            "the memory log signs no checkpoints (no Cap::SignedLog)"
        );
        Db {
            leases: Arc::new(MemoryLeaseStore::new()),
            outbox: None,
            log: Arc::new(MemoryAudit::new()),
            audit: None,
            file: None,
        }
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

impl Sqlite {
    fn open_file(dir: Arc<tempfile::TempDir>, path: PathBuf, opts: Options) -> Db {
        let mut log = SqliteAudit::open(&path).expect("open the SQLite audit log");
        if let Some((signer, every)) = &opts.checkpoints {
            log = log.with_checkpointing(signer.clone(), *every);
        }
        let log = Arc::new(log);
        let leases = Arc::new(SqliteLeaseStore::open(&path).expect("open the SQLite lease store"));
        Db {
            leases: leases.clone(),
            outbox: Some(leases),
            log: log.clone(),
            audit: Some(log),
            file: Some((dir, path, opts)),
        }
    }
}

impl Factory for Sqlite {
    fn name(&self) -> &'static str {
        "sqlite"
    }

    fn caps(&self) -> &'static [Cap] {
        &[Cap::SecondHandle, Cap::Outbox, Cap::SignedLog, Cap::RawEdit]
    }

    fn open_with(&self, opts: Options) -> Db {
        let dir = Arc::new(tempfile::tempdir().expect("a temporary directory"));
        let path = dir.path().join("attenuo.sqlite");
        Self::open_file(dir, path, opts)
    }

    fn open_second(&self, db: &Db) -> Db {
        let (dir, path, opts) = db.file.clone().expect("a SQLite handle has its file");
        Self::open_file(dir, path, opts)
    }

    fn edit(&self, db: &Db, edit: Edit) {
        let audit = db.audit();
        let sql = |sql: &str, params: &[&dyn rusqlite::ToSql]| {
            audit
                .with_connection(|c| {
                    c.execute(sql, params)?;
                    Ok(())
                })
                .expect("edit the SQLite file");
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
}

//! What the cases moved from the older test files expect of their stores: `stores()` and
//! `sinks()` gave one store per backend; here they give the one backend under test, opened
//! by its factory, so the moved bodies run unchanged.

use std::ops::Deref;

use attenuo_audit::AuditSink;

use crate::factory::{Cap, Db, Factory, Leases};

/// A lease store opened by a factory, used as the moved cases used a `Box<dyn LeaseStore>` (now one tenant's handle).
pub struct Store(Db);

impl Deref for Store {
    type Target = dyn Leases;

    fn deref(&self) -> &Self::Target {
        &*self.0.leases
    }
}

impl AsRef<dyn Leases> for Store {
    fn as_ref(&self) -> &(dyn Leases + 'static) {
        &*self.0.leases
    }
}

/// An audit log opened by a factory, used as the moved cases used a `Box<dyn AuditSink>`.
pub struct Sink(Db);

impl Deref for Sink {
    type Target = dyn AuditSink;

    fn deref(&self) -> &Self::Target {
        &*self.0.log
    }
}

impl AsRef<dyn AuditSink> for Sink {
    fn as_ref(&self) -> &(dyn AuditSink + 'static) {
        &*self.0.log
    }
}

impl Sink {
    /// The genesis the log's chain starts from: the default chain's, or the tenant's.
    pub fn genesis(&self) -> String {
        self.0.genesis()
    }
}

/// The lease store of a fresh database of `f`, named as the backend.
pub fn stores(f: &dyn Factory) -> Vec<(&'static str, Store)> {
    vec![(f.name(), Store(f.open()))]
}

/// The audit log of a fresh database of `f`, named as the backend.
pub fn sinks(f: &dyn Factory) -> Vec<(&'static str, Sink)> {
    vec![(f.name(), Sink(f.open()))]
}

/// A second handle on `db` for the concurrent cases: a handle of its own where the backend
/// has [`Cap::SecondHandle`], otherwise `db` again, shared between the threads (see the
/// narrowed cases in `skips.rs`).
pub fn other_handle(f: &dyn Factory, db: &Db) -> Db {
    if f.has(Cap::SecondHandle) {
        f.open_second(db)
    } else {
        db.same()
    }
}

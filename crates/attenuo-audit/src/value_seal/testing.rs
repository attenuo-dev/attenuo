//! Test only: a [`ValueSealing`] over the real sealing code (`seal.rs`), with keys held in
//! memory and no key service, store or audit chain. The tests of the codecs and of the stores
//! use it; the server has its own.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use attenuo_core::tenant::{TenantId, PLATFORM};
use zeroize::Zeroizing;

use super::{ReadySealer, TenantSealer, ValueSealing, ValueTag};
use crate::error::{AuditError, SealingFault};
use crate::seal::{Cell, IndexKey, SealError, SealingDek, TagField, ValueEnvelope};

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn fault(cell: &Cell<'_>, e: &SealError) -> AuditError {
    AuditError::Sealing {
        kind: SealingFault::Refused,
        detail: format!("{}.{}: {e}", cell.table, cell.column),
    }
}

fn no_key(id: &str) -> AuditError {
    AuditError::Sealing {
        kind: SealingFault::Refused,
        detail: format!("no key `{id}`"),
    }
}

/// The keys of one tenant: its data key, and its index keys in the order they were made.
struct Keys {
    tenant: String,
    dek: SealingDek,
    indexes: Mutex<Vec<Arc<IndexKey>>>,
}

impl Keys {
    fn index(&self) -> Arc<IndexKey> {
        lock(&self.indexes).last().expect("an index key").clone()
    }
}

/// The sealer of one tenant. A clone shares its keys.
#[derive(Clone)]
pub struct TestSealer(Arc<Keys>);

impl TestSealer {
    /// A sealer of `tenant` with keys of its own.
    pub fn new(tenant: &str) -> Self {
        let sealer = Self(Arc::new(Keys {
            tenant: tenant.to_owned(),
            dek: SealingDek::generate(tenant, "dek-1").expect("a test key").0,
            indexes: Mutex::default(),
        }));
        sealer.rotate_index();
        sealer
    }

    /// Make a new index key: every later [`TenantSealer::prepare`] tags under it.
    pub fn rotate_index(&self) {
        let mut indexes = lock(&self.0.indexes);
        let id = format!("ix-{}", indexes.len() + 1);
        let (key, _) = IndexKey::generate(&self.0.tenant, &id).expect("a test key");
        indexes.push(Arc::new(key));
    }
}

impl TenantSealer for TestSealer {
    fn tenant(&self) -> &str {
        &self.0.tenant
    }

    fn prepare(&self) -> Result<Arc<dyn ReadySealer>, AuditError> {
        Ok(Arc::new(TestReady {
            keys: self.0.clone(),
            index: self.0.index(),
        }))
    }

    fn open(&self, cell: &Cell<'_>, text: &str) -> Result<Zeroizing<Vec<u8>>, AuditError> {
        let envelope = ValueEnvelope::parse(text).map_err(|e| fault(cell, &e))?;
        self.0
            .dek
            .open_value(cell, &envelope)
            .map_err(|e| fault(cell, &e))
    }

    fn tag_under(&self, ix: &str, field: TagField, value: &str) -> Result<String, AuditError> {
        lock(&self.0.indexes)
            .iter()
            .find(|k| k.id() == ix)
            .map(|k| k.tag(field, value))
            .ok_or_else(|| no_key(ix))
    }

    fn lookup_tags(
        &self,
        field: TagField,
        value: &str,
        _fresh: bool,
    ) -> Result<Vec<String>, AuditError> {
        Ok(lock(&self.0.indexes)
            .iter()
            .map(|k| k.tag(field, value))
            .collect())
    }
}

struct TestReady {
    keys: Arc<Keys>,
    index: Arc<IndexKey>,
}

impl ReadySealer for TestReady {
    fn seal(&self, cell: &Cell<'_>, plain: &[u8]) -> Result<String, AuditError> {
        self.keys
            .dek
            .seal_value(cell, plain)
            .map(|e| e.to_json())
            .map_err(|e| fault(cell, &e))
    }

    fn tag(&self, field: TagField, value: &str) -> Result<ValueTag, AuditError> {
        Ok(ValueTag {
            tag: self.index.tag(field, value),
            ix: self.index.id().to_owned(),
        })
    }
}

/// Every tenant encrypted, each with a [`TestSealer`] of its own made at its first use.
#[derive(Default)]
pub struct TestSealing(Mutex<BTreeMap<String, TestSealer>>);

impl TestSealing {
    /// The sealer of the tenant called `name`.
    pub fn sealer(&self, name: &str) -> TestSealer {
        lock(&self.0)
            .entry(name.to_owned())
            .or_insert_with(|| TestSealer::new(name))
            .clone()
    }
}

impl ValueSealing for TestSealing {
    fn tenant(&self, tenant: &TenantId) -> Option<Arc<dyn TenantSealer>> {
        Some(Arc::new(self.sealer(tenant.as_str())))
    }

    fn platform(&self) -> Option<Arc<dyn TenantSealer>> {
        Some(Arc::new(self.sealer(PLATFORM)))
    }
}

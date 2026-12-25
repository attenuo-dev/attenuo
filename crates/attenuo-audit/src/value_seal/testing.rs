//! Test only: a [`ValueSealing`] over the real sealing code (`seal.rs`), with keys held in
//! memory and no key service, store or audit chain. The tests of the codecs and of the stores
//! use it; the server has its own.
//!
//! Every call that a real sealer may block in is counted and can be watched or refused
//! ([`TestSealing::on_call`]), so a test can say when a store uses a key, that it holds no
//! lock then, and what it does when the key cannot be had.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use attenuo_core::tenant::{TenantId, PLATFORM};
use zeroize::Zeroizing;

use super::{IndexTag, ReadySealer, TenantSealer, ValueSealing, ValueTag};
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

/// A call of a [`TenantSealer`], each of which can block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    /// [`TenantSealer::prepare`].
    Prepare,
    /// [`TenantSealer::open`] of a cell of this table and column.
    Open(String, String),
    /// [`TenantSealer::tag_under`].
    Tag,
    /// [`TenantSealer::lookup_tags`], or [`TenantSealer::lookup_each`].
    Lookup {
        /// Its `fresh`; that of `lookup_each` is `true`.
        fresh: bool,
    },
}

type OnCall = Arc<dyn Fn(&str, &Call) -> Result<(), AuditError> + Send + Sync>;
type Once = Box<dyn FnOnce() + Send>;

/// What the sealers of one [`TestSealing`] share: what they count and what they are told.
#[derive(Default)]
struct Watch {
    calls: AtomicU64,
    prepares: AtomicU64,
    /// A new index key every this many prepares, or 0 for never.
    rotate_every: AtomicU64,
    /// How many of the next seals and tags of a ready sealer are refused.
    dropped: Mutex<u64>,
    /// How many index keys, the oldest first, a lookup with no `fresh` knows, or 0 for all.
    remembered: AtomicUsize,
    on_call: Mutex<Option<OnCall>>,
    /// Run once, when the next lookup has its tags.
    after_lookup: Mutex<Option<Once>>,
    /// Run once, when a ready sealer is next given a value of this column.
    at_seal: Mutex<Option<(String, Once)>>,
}

impl Watch {
    fn call(&self, tenant: &str, call: &Call) -> Result<(), AuditError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let hook = lock(&self.on_call).clone();
        hook.map_or(Ok(()), |f| f(tenant, call))
    }

    /// [`SealingFault::Unavailable`] while [`TestSealing::drop_ready`] says so.
    fn ready(&self) -> Result<(), AuditError> {
        let mut left = lock(&self.dropped);
        if *left == 0 {
            return Ok(());
        }
        *left -= 1;
        Err(unavailable("the key in use was dropped"))
    }
}

/// The error of a key service that does not answer.
pub fn unavailable(why: &str) -> AuditError {
    AuditError::Sealing {
        kind: SealingFault::Unavailable,
        detail: why.to_owned(),
    }
}

/// The keys of one tenant: its data keys and its index keys, each in the order they were made.
struct Keys {
    tenant: String,
    deks: Mutex<Vec<Arc<SealingDek>>>,
    indexes: Mutex<Vec<Arc<IndexKey>>>,
    /// The index keys that cannot be used, and why ([`TestSealer::break_index`]).
    broken: Mutex<BTreeMap<String, SealingFault>>,
    watch: Arc<Watch>,
}

impl Keys {
    /// The data key in use.
    fn dek(&self) -> Arc<SealingDek> {
        lock(&self.deks).last().expect("a data key").clone()
    }

    fn index(&self) -> Arc<IndexKey> {
        lock(&self.indexes).last().expect("an index key").clone()
    }

    /// The tag of `value` under the index key `key`, unless that one is broken.
    fn tag(&self, key: &IndexKey, field: TagField, value: &str) -> Result<String, AuditError> {
        match lock(&self.broken).get(key.id()) {
            Some(kind) => Err(AuditError::Sealing {
                kind: *kind,
                detail: format!("the index key `{}` is broken", key.id()),
            }),
            None => Ok(key.tag(field, value)),
        }
    }

    /// The end of a lookup: what [`TestSealing::after_next_lookup`] asked for.
    fn looked_up(&self) {
        let after = lock(&self.watch.after_lookup).take();
        if let Some(f) = after {
            f();
        }
    }
}

/// The sealer of one tenant. A clone shares its keys.
#[derive(Clone)]
pub struct TestSealer(Arc<Keys>);

impl TestSealer {
    /// A sealer of `tenant` with keys of its own.
    pub fn new(tenant: &str) -> Self {
        Self::watched(tenant, Arc::default())
    }

    fn watched(tenant: &str, watch: Arc<Watch>) -> Self {
        let sealer = Self(Arc::new(Keys {
            tenant: tenant.to_owned(),
            deks: Mutex::default(),
            indexes: Mutex::default(),
            broken: Mutex::default(),
            watch,
        }));
        sealer.rotate_dek();
        sealer.rotate_index();
        sealer
    }

    /// Make a new data key: every later seal is under it. The older ones still open.
    pub fn rotate_dek(&self) {
        let mut deks = lock(&self.0.deks);
        let id = format!("dek-{}", deks.len() + 1);
        let (key, _) = SealingDek::generate(&self.0.tenant, &id).expect("a test key");
        deks.push(Arc::new(key));
    }

    /// Make a new index key: every later [`TenantSealer::prepare`] tags under it.
    pub fn rotate_index(&self) {
        let mut indexes = lock(&self.0.indexes);
        let id = format!("ix-{}", indexes.len() + 1);
        let (key, _) = IndexKey::generate(&self.0.tenant, &id).expect("a test key");
        indexes.push(Arc::new(key));
    }

    /// The index key `id` alone cannot be used from now on, for the reason `fault`, or can
    /// again with `None`: no value is looked up or checked under it. A ready sealer still tags.
    pub fn break_index(&self, id: &str, fault: Option<SealingFault>) {
        let mut broken = lock(&self.0.broken);
        match fault {
            Some(kind) => broken.insert(id.to_owned(), kind),
            None => broken.remove(id),
        };
    }

    /// The row `name` of `budget_meta` (a run-limit key, `text` in hex) as the step that turns
    /// encryption on stores it. No call is counted and no hook runs.
    pub fn hmac_key(&self, name: &str, text: &str) -> String {
        let row_key = [crate::seal::KeyPart::Text(name)];
        self.0
            .dek()
            .seal_value(&crate::hmac_keys::cell(&row_key), text.as_bytes())
            .expect("a run-limit key is sealed")
            .to_json()
    }

    /// The id of the index key in use.
    pub fn index_id(&self) -> String {
        self.0.index().id().to_owned()
    }
}

impl TenantSealer for TestSealer {
    fn tenant(&self) -> &str {
        &self.0.tenant
    }

    fn prepare(&self) -> Result<Arc<dyn ReadySealer>, AuditError> {
        let watch = &self.0.watch;
        watch.call(&self.0.tenant, &Call::Prepare)?;
        let n = watch.prepares.fetch_add(1, Ordering::SeqCst) + 1;
        let every = watch.rotate_every.load(Ordering::SeqCst);
        if every > 0 && n.is_multiple_of(every) {
            self.rotate_index();
        }
        Ok(Arc::new(TestReady {
            keys: self.0.clone(),
            index: self.0.index(),
        }))
    }

    fn open(&self, cell: &Cell<'_>, text: &str) -> Result<Zeroizing<Vec<u8>>, AuditError> {
        let call = Call::Open(cell.table.to_owned(), cell.column.to_owned());
        self.0.watch.call(&self.0.tenant, &call)?;
        let envelope = ValueEnvelope::parse(text).map_err(|e| fault(cell, &e))?;
        // A key this sealer never had: the one in use does not open what it sealed.
        let of_it = |k: &&Arc<SealingDek>| k.id() == envelope.dek();
        let dek = lock(&self.0.deks).iter().find(of_it).cloned();
        dek.unwrap_or_else(|| self.0.dek())
            .open_value(cell, &envelope)
            .map_err(|e| fault(cell, &e))
    }

    fn tag_under(&self, ix: &str, field: TagField, value: &str) -> Result<String, AuditError> {
        self.0.watch.call(&self.0.tenant, &Call::Tag)?;
        let key = lock(&self.0.indexes).iter().find(|k| k.id() == ix).cloned();
        self.0.tag(&*key.ok_or_else(|| no_key(ix))?, field, value)
    }

    fn lookup_tags(
        &self,
        field: TagField,
        value: &str,
        fresh: bool,
    ) -> Result<Vec<String>, AuditError> {
        self.0.watch.call(&self.0.tenant, &Call::Lookup { fresh })?;
        let known = match self.0.watch.remembered.load(Ordering::SeqCst) {
            n if n > 0 && !fresh => n,
            _ => usize::MAX,
        };
        let tags = lock(&self.0.indexes)
            .iter()
            .take(known)
            .map(|k| self.0.tag(k, field, value))
            .collect::<Result<_, _>>()?;
        self.0.looked_up();
        Ok(tags)
    }

    fn lookup_each(&self, field: TagField, value: &str) -> Result<Vec<IndexTag>, AuditError> {
        let call = Call::Lookup { fresh: true };
        self.0.watch.call(&self.0.tenant, &call)?;
        let tags = lock(&self.0.indexes)
            .iter()
            .map(|k| IndexTag {
                ix: k.id().to_owned(),
                tag: self.0.tag(k, field, value),
            })
            .collect();
        self.0.looked_up();
        Ok(tags)
    }
}

struct TestReady {
    keys: Arc<Keys>,
    index: Arc<IndexKey>,
}

impl ReadySealer for TestReady {
    fn seal(&self, cell: &Cell<'_>, plain: &[u8]) -> Result<String, AuditError> {
        self.keys.watch.ready()?;
        let at_seal = lock(&self.keys.watch.at_seal).take_if(|(column, _)| column == cell.column);
        if let Some((_, f)) = at_seal {
            f();
        }
        self.keys
            .dek()
            .seal_value(cell, plain)
            .map(|e| e.to_json())
            .map_err(|e| fault(cell, &e))
    }

    fn tag(&self, field: TagField, value: &str) -> Result<ValueTag, AuditError> {
        self.keys.watch.ready()?;
        Ok(ValueTag {
            tag: self.index.tag(field, value),
            ix: self.index.id().to_owned(),
        })
    }
}

/// Every tenant encrypted, each with a [`TestSealer`] of its own made at its first use.
#[derive(Default)]
pub struct TestSealing {
    sealers: Mutex<BTreeMap<String, TestSealer>>,
    watch: Arc<Watch>,
}

impl TestSealing {
    /// Sealers that make a new index key at every `every`th prepare, so that the rows of one
    /// tenant are tagged under several.
    pub fn rotating(every: u64) -> Self {
        let out = Self::default();
        out.watch.rotate_every.store(every, Ordering::SeqCst);
        out
    }

    /// The sealer of the tenant called `name`.
    pub fn sealer(&self, name: &str) -> TestSealer {
        lock(&self.sealers)
            .entry(name.to_owned())
            .or_insert_with(|| TestSealer::watched(name, self.watch.clone()))
            .clone()
    }

    /// Run `f` with the tenant and the call at the start of every call that can block. An
    /// error of it is the call's answer.
    pub fn on_call(
        &self,
        f: impl Fn(&str, &Call) -> Result<(), AuditError> + Send + Sync + 'static,
    ) {
        *lock(&self.watch.on_call) = Some(Arc::new(f));
    }

    /// Undo [`on_call`](Self::on_call).
    pub fn no_hook(&self) {
        *lock(&self.watch.on_call) = None;
    }

    /// Run `f` once, when the next lookup has its tags and before the store gets them: what
    /// another process does then, the lookup did not see.
    pub fn after_next_lookup(&self, f: impl FnOnce() + Send + 'static) {
        *lock(&self.watch.after_lookup) = Some(Box::new(f));
    }

    /// Run `f` once, when a ready sealer next seals a value of the column `column`: inside the
    /// transaction of a store that seals there.
    pub fn at_next_seal(&self, column: &str, f: impl FnOnce() + Send + 'static) {
        *lock(&self.watch.at_seal) = Some((column.to_owned(), Box::new(f)));
    }

    /// How many calls that can block were made.
    pub fn calls(&self) -> u64 {
        self.watch.calls.load(Ordering::SeqCst)
    }

    /// The next `n` seals and tags of a ready sealer find their key dropped
    /// ([`SealingFault::Unavailable`]).
    pub fn drop_ready(&self, n: u64) {
        *lock(&self.watch.dropped) = n;
    }

    /// A lookup with no `fresh` knows only the `n` oldest index keys, as a process does that
    /// has not read the ones another made since. 0 for all.
    pub fn remember(&self, n: usize) {
        self.watch.remembered.store(n, Ordering::SeqCst);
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

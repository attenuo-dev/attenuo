//! Test only: a [`RecordSealing`] over the real sealing code (`seal.rs`), with keys held in
//! memory and no key service. The tests of the stores use it; the server has its own.

use std::cell::Cell;
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::Instant;

use attenuo_core::{DecisionRecord, EncryptionInfo, TenantId};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{ChainKeyRecords, PageOpener, ReadyRecordSealer, RecordSealer, RecordSealing};
use crate::error::{AuditError, SealingFault};
use crate::key_rows::{KeyRow, KeyRowPurpose, KeyRowState, KeyRowsIn};
use crate::seal::{IndexKey, RecordEnvelope, SealingDek, TagField};
use crate::sealed_log::{key_record, DEK_CREATED_TOOL, INDEX_KEY_CREATED_TOOL};

const NODE: &str = "node-1/00112233445566778899aabbccddeeff";
const SUBJECT: &str = "urn:attenuo:admin:key-ring";

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The error of keys that cannot be had for now.
pub fn unavailable() -> AuditError {
    AuditError::Sealing {
        kind: SealingFault::Unavailable,
        detail: "a test".into(),
    }
}

/// One tenant's data key and index key.
pub struct TestKeys {
    tenant: TenantId,
    /// The data key.
    pub dek: SealingDek,
    /// The index key.
    pub index: IndexKey,
}

/// The sealer of one tenant.
pub struct TestRecordSealer {
    keys: TestKeys,
    log: Weak<dyn ChainKeyRecords>,
    recorded: Mutex<bool>,
    /// The answers of the next calls of `prepare`; past them it does its work.
    prepare_faults: Mutex<VecDeque<AuditError>>,
    seal_faults: Mutex<VecDeque<AuditError>>,
    /// The answers of the next calls of `open`.
    open_faults: Mutex<VecDeque<AuditError>>,
    /// The answers of the next calls of `record_tags`.
    tag_faults: Mutex<VecDeque<AuditError>>,
    /// The index key that took the place of the first ([`TestRecordSealer::new_index_key`]).
    later: OnceLock<IndexKey>,
    /// Run once, after the next call of `open` of a sealer.
    after_open: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Run once, within the next call of `prepare`.
    within_prepare: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    prepared: AtomicUsize,
    opened: AtomicUsize,
    /// How every call that asks the key service fails, while it does.
    down: Mutex<Option<SealingFault>>,
    /// The key service gives no answer to an `open` while this is set.
    hangs: Mutex<bool>,
    answers: Condvar,
    /// A page opens with the keys it has ([`TestRecordSealer::keep_in_memory`]).
    in_memory: AtomicBool,
    /// Leave the key records out.
    pub skip_records: AtomicBool,
}

fn refused(e: crate::seal::SealError) -> AuditError {
    AuditError::Sealing {
        kind: SealingFault::Refused,
        detail: e.to_string(),
    }
}

impl TestRecordSealer {
    /// From now on no key can be had, for the reason `fault`; with `None` they can again.
    pub fn go_down(&self, fault: Option<SealingFault>) {
        *lock(&self.down) = fault;
    }

    fn asks(&self) -> Result<(), AuditError> {
        lock(&self.down).map_or(Ok(()), |kind| {
            Err(AuditError::Sealing {
                kind,
                detail: "the keys are down".into(),
            })
        })
    }

    fn open_record(&self, envelope: &RecordEnvelope) -> Result<DecisionRecord, AuditError> {
        self.opened.fetch_add(1, Ordering::SeqCst);
        self.asks()?;
        if let Some(e) = lock(&self.open_faults).pop_front() {
            return Err(e);
        }
        let index = self.index_keys().find(|k| k.id() == envelope.header().ix);
        let index = index.unwrap_or(&self.keys.index);
        self.keys.dek.open_record(index, envelope).map_err(refused)
    }

    /// The index keys, in the order they were taken into use.
    fn index_keys(&self) -> impl Iterator<Item = &IndexKey> {
        std::iter::once(&self.keys.index).chain(self.later.get())
    }

    /// Seal under another index key from now on, once. Its row and its record are left out.
    pub fn new_index_key(&self) {
        let made = IndexKey::generate(self.keys.tenant.as_str(), "ix-2");
        let set = self.later.set(made.expect("a test key").0);
        assert!(set.is_ok(), "a second index key was made before");
    }

    /// From now on an `open` that asks the key service has no answer, until this is called with
    /// `false`.
    pub fn hang(&self, on: bool) {
        *lock(&self.hangs) = on;
        self.answers.notify_all();
    }

    fn wait_for_an_answer(&self) {
        let hangs = lock(&self.hangs);
        let answered = self.answers.wait_while(hangs, |hangs| *hangs);
        drop(answered.unwrap_or_else(PoisonError::into_inner));
    }

    /// From now on a page that may not ask for a key opens with the keys, as if they were in
    /// memory. Else it has none.
    pub fn keep_in_memory(&self) {
        self.in_memory.store(true, Ordering::SeqCst);
    }

    /// The next call of `record_tags` answers `e`, after those told before it.
    pub fn fail_tags(&self, e: AuditError) {
        lock(&self.tag_faults).push_back(e);
    }

    /// The keys.
    pub fn keys(&self) -> &TestKeys {
        &self.keys
    }

    /// The next call of `prepare` answers `e`, after those told before it.
    pub fn fail_prepare(&self, e: AuditError) {
        lock(&self.prepare_faults).push_back(e);
    }

    /// The next seal answers `e`, after those told before it.
    pub fn fail_seal(&self, e: AuditError) {
        lock(&self.seal_faults).push_back(e);
    }

    /// The next call of `open` answers `e`, after those told before it.
    pub fn fail_open(&self, e: AuditError) {
        lock(&self.open_faults).push_back(e);
    }

    /// `open` does its work again.
    pub fn open_faults_end(&self) {
        lock(&self.open_faults).clear();
    }

    /// Run `hook` once, when the sealer has opened the next record: not one opened with keys
    /// got ready, under a lock of the store.
    pub fn after_open(&self, hook: impl FnOnce() + Send + 'static) {
        *lock(&self.after_open) = Some(Box::new(hook));
    }

    /// Run `hook` once, within the next call of `prepare`, as a key service that takes its time.
    pub fn within_prepare(&self, hook: impl FnOnce() + Send + 'static) {
        *lock(&self.within_prepare) = Some(Box::new(hook));
    }

    /// How often a record was opened, or tried to be.
    pub fn opened(&self) -> usize {
        self.opened.load(Ordering::SeqCst)
    }

    /// How often `prepare` was called.
    pub fn prepared(&self) -> usize {
        self.prepared.load(Ordering::SeqCst)
    }

    /// The key records of this tenant, as `prepare` writes them: the index key's first.
    pub fn key_records(&self, at: OffsetDateTime) -> [DecisionRecord; 2] {
        let k = &self.keys;
        let record = |tool: &str, id: &str, commitment: String| {
            let info = EncryptionInfo {
                key_id: id.to_owned(),
                commitment,
                kek_backend: "file".into(),
                kek_ref: "keys/kek".into(),
                kek_version: 1,
                node: NODE.into(),
                epoch: 1,
                made_at: at,
            };
            key_record(tool, info, SUBJECT, Uuid::new_v4(), at)
        };
        [
            record(
                INDEX_KEY_CREATED_TOOL,
                k.index.id(),
                k.index.commitment().to_string(),
            ),
            record(DEK_CREATED_TOOL, k.dek.id(), k.dek.commitment().to_string()),
        ]
    }
}

/// The keys of a [`TestRecordSealer`], got ready.
struct TestReady(Arc<TestRecordSealer>);

impl ReadyRecordSealer for TestReady {
    fn seal(&self, record: &DecisionRecord) -> Result<RecordEnvelope, AuditError> {
        if let Some(e) = lock(&self.0.seal_faults).pop_front() {
            return Err(e);
        }
        let index = self.0.index_keys().last().expect("the first");
        self.0.keys.dek.seal_record(index, record).map_err(refused)
    }

    fn open(&self, envelope: &RecordEnvelope) -> Result<DecisionRecord, AuditError> {
        self.0.open_record(envelope)
    }
}

/// What [`RecordSealing::tenant`] gives of a [`TestRecordSealer`].
struct Handle(Arc<TestRecordSealer>);

impl RecordSealer for Handle {
    fn prepare(&self) -> Result<Arc<dyn ReadyRecordSealer>, AuditError> {
        let s = &self.0;
        s.prepared.fetch_add(1, Ordering::SeqCst);
        let hook = lock(&s.within_prepare).take();
        if let Some(hook) = hook {
            hook();
        }
        s.asks()?;
        if let Some(e) = lock(&s.prepare_faults).pop_front() {
            return Err(e);
        }
        let mut recorded = lock(&s.recorded);
        if !*recorded && !s.skip_records.load(Ordering::SeqCst) {
            let log = s
                .log
                .upgrade()
                .ok_or_else(|| AuditError::Storage("the log is closed".into()))?;
            for r in s.key_records(OffsetDateTime::now_utc()) {
                log.append_key_record(&s.keys.tenant, r)?;
            }
            *recorded = true;
        }
        Ok(Arc::new(TestReady(s.clone())))
    }

    fn open(&self, envelope: &RecordEnvelope) -> Result<DecisionRecord, AuditError> {
        self.0.wait_for_an_answer();
        let opened = self.0.open_record(envelope);
        let hook = lock(&self.0.after_open).take();
        if let Some(hook) = hook {
            hook();
        }
        opened
    }

    fn record_tags(&self, field: TagField, value: &str) -> Result<Vec<String>, AuditError> {
        self.0.asks()?;
        if let Some(e) = lock(&self.0.tag_faults).pop_front() {
            return Err(e);
        }
        // The newest first: no search may go by the order of the tags.
        let tags = self.0.index_keys().map(|k| k.tag(field, value));
        let mut tags: Vec<_> = tags.collect();
        tags.reverse();
        Ok(tags)
    }

    fn page(&self, until: Option<Instant>) -> Result<Box<dyn PageOpener>, AuditError> {
        Ok(Box::new(TestPage {
            sealer: Self(self.0.clone()),
            until,
            down: Cell::new(false),
        }))
    }
}

/// The entries of one answer. Every key is one that would have to be asked for, but after
/// [`TestRecordSealer::keep_in_memory`].
struct TestPage {
    sealer: Handle,
    until: Option<Instant>,
    down: Cell<bool>,
}

impl PageOpener for TestPage {
    fn open(&self, envelope: &RecordEnvelope) -> Result<Option<DecisionRecord>, AuditError> {
        if self.until.is_none_or(|t| Instant::now() >= t) {
            let sealer = &self.sealer.0;
            if sealer.in_memory.load(Ordering::SeqCst) {
                return sealer.open_record(envelope).map(Some);
            }
            return Ok(None);
        }
        if self.down.get() {
            return Err(AuditError::Sealing {
                kind: SealingFault::Unavailable,
                detail: "the keys are down".into(),
            });
        }
        let opened = RecordSealer::open(&self.sealer, envelope);
        if let Err(AuditError::Sealing { kind, .. }) = &opened {
            self.down.set(*kind == SealingFault::Unavailable);
        }
        opened.map(Some)
    }
}

/// The tenants named at [`TestRecordSealing::new`] encrypted, each with keys of its own.
pub struct TestRecordSealing(BTreeMap<TenantId, Arc<TestRecordSealer>>);

impl TestRecordSealing {
    /// Keys for each of `tenants`, their rows stored in `rows`, their records to be written to
    /// `log`.
    pub fn new(
        tenants: &[TenantId],
        rows: &dyn KeyRowsIn,
        log: Weak<dyn ChainKeyRecords>,
    ) -> Arc<Self> {
        let sealer = |t: &TenantId| {
            let (dek, _) = SealingDek::generate(t.as_str(), "dek-1").expect("a test key");
            let (index, _) = IndexKey::generate(t.as_str(), "ix-1").expect("a test key");
            for (purpose, id, commitment) in [
                (KeyRowPurpose::Index, index.id(), index.commitment()),
                (KeyRowPurpose::Dek, dek.id(), dek.commitment()),
            ] {
                let row = KeyRow {
                    id: id.to_owned(),
                    purpose,
                    kek_backend: "file".into(),
                    kek_ref: "keys/kek".into(),
                    kek_version: 1,
                    wrapped: vec![7; 60],
                    commitment: commitment.to_string(),
                    state: KeyRowState::Active,
                    claimed_by: Some(NODE.into()),
                    claimed_epoch: Some(1),
                    created_at: OffsetDateTime::now_utc(),
                    retired_at: None,
                };
                assert!(rows.insert_key_row(t, &row).expect("a key row"));
            }
            Arc::new(TestRecordSealer {
                keys: TestKeys {
                    tenant: t.clone(),
                    dek,
                    index,
                },
                log: log.clone(),
                recorded: Mutex::default(),
                prepare_faults: Mutex::default(),
                seal_faults: Mutex::default(),
                open_faults: Mutex::default(),
                tag_faults: Mutex::default(),
                later: OnceLock::new(),
                after_open: Mutex::default(),
                within_prepare: Mutex::default(),
                prepared: AtomicUsize::default(),
                opened: AtomicUsize::default(),
                down: Mutex::default(),
                hangs: Mutex::default(),
                answers: Condvar::default(),
                in_memory: AtomicBool::default(),
                skip_records: AtomicBool::default(),
            })
        };
        Arc::new(Self(
            tenants.iter().map(|t| (t.clone(), sealer(t))).collect(),
        ))
    }

    /// The sealer of `tenant`.
    pub fn sealer(&self, tenant: &TenantId) -> &Arc<TestRecordSealer> {
        &self.0[tenant]
    }
}

impl RecordSealing for TestRecordSealing {
    fn tenant(&self, tenant: &TenantId) -> Option<Arc<dyn RecordSealer>> {
        let sealer = self.0.get(tenant)?;
        Some(Arc::new(Handle(sealer.clone())))
    }
}

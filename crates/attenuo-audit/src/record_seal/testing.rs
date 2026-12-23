//! Test only: a [`RecordSealing`] over the real sealing code (`seal.rs`), with keys held in
//! memory and no key service. The tests of the stores use it; the server has its own.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use attenuo_core::{DecisionRecord, EncryptionInfo, TenantId};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{ChainKeyRecords, ReadyRecordSealer, RecordSealer, RecordSealing};
use crate::error::{AuditError, SealingFault};
use crate::key_rows::{KeyRow, KeyRowPurpose, KeyRowState, KeyRowsIn};
use crate::seal::{IndexKey, RecordEnvelope, SealingDek};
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
    keys: Arc<TestKeys>,
    log: Weak<dyn ChainKeyRecords>,
    recorded: Mutex<bool>,
    /// The answers of the next calls of `prepare`; past them it does its work.
    prepare_faults: Mutex<VecDeque<AuditError>>,
    seal_faults: Arc<Mutex<VecDeque<AuditError>>>,
    prepared: AtomicUsize,
    /// Leave the key records out.
    pub skip_records: AtomicBool,
}

impl TestRecordSealer {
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

struct TestReady {
    keys: Arc<TestKeys>,
    faults: Arc<Mutex<VecDeque<AuditError>>>,
}

impl ReadyRecordSealer for TestReady {
    fn seal(&self, record: &DecisionRecord) -> Result<RecordEnvelope, AuditError> {
        if let Some(e) = lock(&self.faults).pop_front() {
            return Err(e);
        }
        self.keys
            .dek
            .seal_record(&self.keys.index, record)
            .map_err(|e| AuditError::Sealing {
                kind: SealingFault::Refused,
                detail: e.to_string(),
            })
    }
}

/// What [`RecordSealing::tenant`] gives of a [`TestRecordSealer`].
struct Handle(Arc<TestRecordSealer>);

impl RecordSealer for Handle {
    fn prepare(&self) -> Result<Arc<dyn ReadyRecordSealer>, AuditError> {
        let s = &self.0;
        s.prepared.fetch_add(1, Ordering::SeqCst);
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
        Ok(Arc::new(TestReady {
            keys: s.keys.clone(),
            faults: s.seal_faults.clone(),
        }))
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
                keys: Arc::new(TestKeys {
                    tenant: t.clone(),
                    dek,
                    index,
                }),
                log: log.clone(),
                recorded: Mutex::default(),
                prepare_faults: Mutex::default(),
                seal_faults: Arc::default(),
                prepared: AtomicUsize::default(),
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

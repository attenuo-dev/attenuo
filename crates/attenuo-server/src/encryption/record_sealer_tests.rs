//! Tests of the record sealer and the key records over a real audit log: a store file whose
//! default chain and whose tenant `acme`'s are sealed with rings of the fake key service
//! (`ring_tests.rs`).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use attenuo_audit::record_seal::{ChainKeyRecords, RecordSealer, RecordSealing};
use attenuo_audit::seal::TagField;
use attenuo_audit::sealed_log::{key_record, DEK_CREATED_TOOL, INDEX_KEY_CREATED_TOOL};
use attenuo_audit::value_seal::TenantSealer;
use attenuo_audit::{
    AuditChainsIn, AuditEntry, AuditError, AuditSink, ChainOptions, KeyRowPurpose, SealingFault,
    SqliteAudit, SqliteLeaseStore,
};
use attenuo_core::{DecisionRecord, EncryptionInfo, TenantId};
use attenuo_kms::WrapErrorKind;
use time::Duration;

use super::chain_keys::ChainKeys;
use super::ring::{ChainCommitments, KeyRecord, KeyRing, RingConfig, RingParts};
use super::ring_tests::{node, record, tenant, Fx, ACME, GLOBEX};
use super::sealer::{KeyRecorder, RingSealer};

/// The tenants with a ring.
struct Rings(BTreeMap<TenantId, (Arc<KeyRing>, Arc<RingSealer>)>);

impl RecordSealing for Rings {
    fn tenant(&self, tenant: &TenantId) -> Option<Arc<dyn RecordSealer>> {
        let (_, sealer) = self.0.get(tenant)?;
        Some(sealer.clone())
    }
}

/// One process over the store file.
struct Process {
    log: Arc<SqliteAudit>,
    keys: Arc<ChainKeys>,
    rings: Arc<Rings>,
}

impl Process {
    fn start(fx: &Fx, path: &Path) -> Self {
        attenuo_audit::read_as_sealed_build_for_tests(&path.to_string_lossy());
        let log = Arc::new(SqliteAudit::open(path).unwrap());
        let rows = Arc::new(SqliteLeaseStore::open(path).unwrap());
        let of: Arc<dyn ChainKeyRecords> = log.clone();
        let keys = Arc::new(ChainKeys::new(Arc::downgrade(&of)));
        let rings = [TenantId::default_tenant(), tenant(ACME)].map(|t| {
            let parts = RingParts {
                store: rows.clone(),
                wrapper: fx.wrapper.clone(),
                cache: fx.cache.clone(),
                clock: fx.clock.clone(),
                chain: keys.clone(),
                node: node(),
                config: RingConfig::default(),
            };
            let ring = Arc::new(KeyRing::new(t.clone(), parts).unwrap());
            let sealer = Arc::new(RingSealer::new(ring.clone(), keys.clone()));
            (t, (ring, sealer))
        });
        let rings = Arc::new(Rings(BTreeMap::from(rings)));
        log.set_record_sealing(rings.clone()).unwrap();
        Self { log, keys, rings }
    }

    fn append(&self, t: &TenantId, r: DecisionRecord) -> Result<AuditEntry, AuditError> {
        if t.is_default() {
            self.log.append(r)
        } else {
            let opts = ChainOptions {
                synced: false,
                slack: false,
            };
            self.log.chain_append(t, r, opts)
        }
    }

    fn entries(&self, t: &TenantId) -> Vec<AuditEntry> {
        if t.is_default() {
            self.log.range(1, 1000).unwrap()
        } else {
            self.log.chain_range(t, 1, 1000).unwrap()
        }
    }

    fn verifies(&self, t: &TenantId) {
        let report = if t.is_default() {
            self.log.verify_chain().unwrap()
        } else {
            self.log.chain_verify(t).unwrap()
        };
        assert!(report.ok, "{t}: {report:?}");
    }

    /// The tool of each entry in the clear, and of a sealed one its record opened.
    fn shape(&self, t: &TenantId) -> Vec<String> {
        let (ring, _) = &self.rings.0[t];
        self.entries(t)
            .iter()
            .map(|e| match e.envelope() {
                None => e.record.tool.clone(),
                Some(envelope) => {
                    let opened = ring.open_record(envelope).unwrap();
                    assert_eq!(opened.originating_subject, "user:alice");
                    format!("sealed {}", opened.tool)
                }
            })
            .collect()
    }
}

/// A new store file whose `min_reader_version` is that of a store with sealed records.
fn store(dir: &tempfile::TempDir) -> std::path::PathBuf {
    let path = dir.path().join("audit.sqlite");
    drop(SqliteAudit::open(&path).unwrap());
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch("UPDATE audit_meta SET value = '3' WHERE key = 'min_reader_version'")
        .unwrap();
    path
}

fn encrypted() -> [TenantId; 2] {
    [TenantId::default_tenant(), tenant(ACME)]
}

/// The record of `t`: the default chain's records name no tenant.
fn of(t: &TenantId) -> DecisionRecord {
    let mut r = record(ACME);
    r.tenant = (!t.is_default()).then(|| t.to_string());
    r
}

const SEALED: &str = "sealed create_issue";

/// The keys' records go before the first record sealed under them, once; a value sealed after
/// that writes no more of them; and a new process writes the record of its own data key only,
/// and opens what the first one sealed.
#[test]
fn a_ring_seals_the_records_of_a_log_that_holds_its_key_records() {
    let dir = tempfile::tempdir().unwrap();
    let path = store(&dir);
    let mut fx = Fx::new();
    let first = Process::start(&fx, &path);
    let keys = [INDEX_KEY_CREATED_TOOL, DEK_CREATED_TOOL];
    for t in encrypted() {
        for _ in 0..2 {
            first.append(&t, of(&t)).unwrap();
        }
        assert_eq!(first.shape(&t), [keys[0], keys[1], SEALED, SEALED], "{t}");
        let (_, sealer) = &first.rings.0[&t];
        TenantSealer::prepare(&**sealer).unwrap();
        assert_eq!(first.entries(&t).len(), 4);
        first.verifies(&t);
    }
    let index = |p: &Process, t: &TenantId| p.keys.index_keys(t).unwrap();
    let before = encrypted().map(|t| index(&first, &t));
    drop(first);

    fx.restart();
    let second = Process::start(&fx, &path);
    for (t, before) in encrypted().into_iter().zip(before) {
        second.append(&t, of(&t)).unwrap();
        let want = [keys[0], keys[1], SEALED, SEALED, keys[1], SEALED];
        assert_eq!(second.shape(&t), want, "{t}");
        assert_eq!(before.len(), 1);
        assert_eq!(index(&second, &t), before);
        second.verifies(&t);
    }
}

/// While the key service is down nothing is written, and the caller is told that the keys
/// cannot be had; the first append after it comes back writes the key records and its own.
#[test]
fn a_key_service_that_is_down_stops_the_records_of_an_encrypted_tenant_only() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fx::new();
    let p = Process::start(&fx, &store(&dir));
    fx.wrapper.fail_all(Some(WrapErrorKind::Unavailable));
    for t in encrypted() {
        let e = p.append(&t, of(&t)).unwrap_err();
        let AuditError::Sealing { kind, detail } = &e else {
            panic!("{e:?}");
        };
        assert_eq!(*kind, SealingFault::Unavailable);
        assert!(!detail.contains("alice"), "{detail}");
        assert!(p.entries(&t).is_empty(), "{t}");
    }
    p.append(&tenant(GLOBEX), of(&tenant(GLOBEX))).unwrap();
    fx.wrapper.fail_all(None);
    // Past the ring's pause after a key that could not be made.
    fx.clock.advance(std::time::Duration::from_secs(120));
    for t in encrypted() {
        p.append(&t, of(&t)).unwrap();
        assert_eq!(p.shape(&t).len(), 3, "{t}");
    }
}

/// The first records of a chain sealed at once by many callers: the keys are made once, their
/// records are written once and before every sealed record, and no record is lost.
#[test]
fn keys_first_used_by_many_callers_are_recorded_once() {
    const CALLERS: usize = 8;
    let dir = tempfile::tempdir().unwrap();
    let p = Process::start(&Fx::new(), &store(&dir));
    let start = std::sync::Barrier::new(2 * CALLERS);
    std::thread::scope(|s| {
        for t in encrypted() {
            for _ in 0..CALLERS {
                let (p, start, t) = (&p, &start, t.clone());
                s.spawn(move || {
                    start.wait();
                    p.append(&t, of(&t)).unwrap();
                });
            }
        }
    });
    for t in encrypted() {
        let mut want = vec![INDEX_KEY_CREATED_TOOL, DEK_CREATED_TOOL];
        want.extend([SEALED; CALLERS]);
        assert_eq!(p.shape(&t), want, "{t}");
        p.verifies(&t);
    }
}

/// The key records a ring still has to write, of a store with none in its chain.
fn pending(p: &Process, t: &TenantId) -> Vec<KeyRecord> {
    let (_, records) = p.rings.0[t].0.prepare_values().unwrap();
    assert_eq!(records.len(), 2);
    records
}

/// A key's record is written once, whoever asks and however often; a key that the chain names
/// with another commitment, another service or another time is refused, and so is one whose
/// two records disagree.
#[test]
fn a_keys_record_is_written_once_and_never_changed() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fx::new();
    let p = Process::start(&fx, &store(&dir));
    for t in encrypted() {
        let records = pending(&p, &t);
        let dek = records
            .iter()
            .find(|r| r.event.tool() == DEK_CREATED_TOOL)
            .unwrap();
        let committed = |id: &str| p.keys.committed(&t, KeyRowPurpose::Dek, id);
        assert!(committed(&dek.key_id).unwrap().is_none());
        assert!(p.keys.index_keys(&t).unwrap().is_empty());
        // The first of the two written by a try that failed after it.
        p.keys.record(&t, &records[..1]).unwrap();
        for _ in 0..2 {
            p.keys.record(&t, &records).unwrap();
            assert_eq!(p.entries(&t).len(), 2, "{t}");
        }
        let found = committed(&dek.key_id).unwrap().unwrap();
        assert_eq!(found.commitment, dek.commitment);
        assert_eq!(found.made_at, dek.made_at);
        assert!(committed("another").unwrap().is_none());
        // An index key of that id is another key.
        let as_index = p.keys.committed(&t, KeyRowPurpose::Index, &dek.key_id);
        assert!(as_index.unwrap().is_none());

        let refused = |r: Result<(), AuditError>| {
            let e = r.unwrap_err();
            let AuditError::Sealing { kind, detail } = &e else {
                panic!("{e:?}");
            };
            assert_eq!(*kind, SealingFault::Refused);
            assert!(detail.contains(&dek.key_id), "{detail}");
        };
        let other = records.iter().find(|r| r.key_id != dek.key_id).unwrap();
        let mut commitment = dek.clone();
        commitment.commitment = other.commitment.clone();
        let mut service = dek.clone();
        service.kek_ref = "another".into();
        let mut time = dek.clone();
        time.made_at += Duration::seconds(1);
        for changed in [commitment, service, time.clone()] {
            refused(p.keys.record(&t, &[changed]));
        }
        assert_eq!(p.entries(&t).len(), 2);

        // A second record of the key that says something else, past the check above.
        let there = p.log.key_records(&t, DEK_CREATED_TOOL).unwrap().remove(0);
        let mut info = there.encryption.unwrap();
        let append = |info: &EncryptionInfo| {
            let id = uuid::Uuid::new_v4();
            let r = key_record(
                DEK_CREATED_TOOL,
                info.clone(),
                "urn:attenuo:admin:key-ring",
                id,
                there.at,
            );
            p.log.append_key_record(&t, r).unwrap();
        };
        append(&info);
        committed(&dek.key_id).unwrap().expect("a copy that agrees");
        info.made_at = time.made_at;
        append(&info);
        refused(committed(&dek.key_id).map(drop));
        refused(p.keys.record(&t, std::slice::from_ref(dek)));
    }
}

/// The key records do not hold the log open; once it is closed they answer with an error, and
/// never that there is no such key.
#[test]
fn the_key_records_of_a_closed_log_are_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fx::new();
    let p = Process::start(&fx, &store(&dir));
    let t = tenant(ACME);
    p.append(&t, of(&t)).unwrap();
    let (keys, open) = (p.keys.clone(), Arc::downgrade(&p.log));
    let (_, sealer) = p.rings.0[&t].clone();
    drop(p);
    assert!(open.upgrade().is_none());
    assert!(keys.index_keys(&t).is_err());
    assert!(keys.committed(&t, KeyRowPurpose::Dek, "d").is_err());
    assert!(keys.record(&t, &[]).is_err());
    assert!(sealer.lookup_tags(TagField::Subject, "a", true).is_err());
}

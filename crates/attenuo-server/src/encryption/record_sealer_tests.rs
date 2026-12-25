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
    AuditChainsIn, AuditEntry, AuditError, AuditLog, AuditRetention, AuditSink, AuditStore,
    ChainOptions, EntryFilter, KeyRowPurpose, Order, PruneExpect, PruneLimits, SealingFault,
    SqliteAudit, SqliteLeaseStore, PRUNE_TOOL,
};
use attenuo_core::{Decision, DecisionRecord, EncryptionInfo, RecordKind, TenantId, ToolCall};
use attenuo_kms::WrapErrorKind;
use attenuo_token::{Issuer, IssuerConfig};
use time::{Duration, OffsetDateTime};

use super::chain_keys::ChainKeys;
use super::ring::{ChainCommitments, KeyRecord, KeyRing, RingConfig, RingParts};
use super::ring_tests::{node, record, tenant, Fx, ACME, GLOBEX};
use super::sealer::{KeyRecorder, RingSealer};

/// The tenants with a ring.
pub(super) struct Rings(pub(super) BTreeMap<TenantId, (Arc<KeyRing>, Arc<RingSealer>)>);

impl RecordSealing for Rings {
    fn tenant(&self, tenant: &TenantId) -> Option<Arc<dyn RecordSealer>> {
        let (_, sealer) = self.0.get(tenant)?;
        Some(sealer.clone())
    }
}

/// One process over the store file.
pub(super) struct Process {
    pub(super) log: Arc<SqliteAudit>,
    keys: Arc<ChainKeys>,
    pub(super) rings: Arc<Rings>,
}

impl Process {
    pub(super) fn start(fx: &Fx, path: &Path) -> Self {
        Self::over(fx, path, |log| log)
    }

    /// As [`Self::start`], with rings of `config`.
    pub(super) fn with_rings(fx: &Fx, path: &Path, config: RingConfig) -> Self {
        Self::made(fx, path, config, |log| log)
    }

    /// As [`Self::start`], with checkpoints that `issuer` signs when asked.
    fn signing(fx: &Fx, path: &Path, issuer: &Issuer) -> Self {
        Self::over(fx, path, |log| {
            log.with_checkpointing(issuer.detached_signer(), 0)
        })
    }

    fn over(fx: &Fx, path: &Path, with: impl FnOnce(SqliteAudit) -> SqliteAudit) -> Self {
        Self::made(fx, path, RingConfig::default(), with)
    }

    fn made(
        fx: &Fx,
        path: &Path,
        config: RingConfig,
        with: impl FnOnce(SqliteAudit) -> SqliteAudit,
    ) -> Self {
        attenuo_audit::read_as_sealed_build_for_tests(&path.to_string_lossy());
        let log = Arc::new(with(SqliteAudit::open(path).unwrap()));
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
                may_write: Arc::new(|| Ok(())),
                first_keys: true,
                config,
            };
            let ring = Arc::new(KeyRing::new(t.clone(), parts).unwrap());
            let sealer = Arc::new(RingSealer::new(ring.clone(), keys.clone()));
            (t, (ring, sealer))
        });
        let rings = Arc::new(Rings(BTreeMap::from(rings)));
        log.set_record_sealing(rings.clone()).unwrap();
        Self { log, keys, rings }
    }

    pub(super) fn append(&self, t: &TenantId, r: DecisionRecord) -> Result<AuditEntry, AuditError> {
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

    pub(super) fn entries(&self, t: &TenantId) -> Vec<AuditEntry> {
        if t.is_default() {
            self.log.range(1, 1000).unwrap()
        } else {
            self.log.chain_range(t, 1, 1000).unwrap()
        }
    }

    fn checkpoint(&self, t: &TenantId) -> Result<u64, AuditError> {
        let now = OffsetDateTime::now_utc();
        let signed = if t.is_default() {
            self.log.checkpoint_signed(now)
        } else {
            self.log.chain_checkpoint_signed(t, now)
        };
        signed.map(|cp| cp.seq)
    }

    /// Prune `t`'s chain through `through`, to the last delete.
    fn prune(&self, t: &TenantId, through: u64) {
        let limits = PruneLimits {
            min_age: Duration::ZERO,
            sink: None,
            now: OffsetDateTime::now_utc(),
        };
        let by = |arguments: &serde_json::Value| {
            let call = ToolCall::new("attenuo", PRUNE_TOOL, arguments.clone());
            let mut r = of(t);
            r.kind = RecordKind::Admin;
            r.decision = Decision::Allow;
            r.server = call.server.clone();
            r.tool = call.tool.clone();
            r.arguments_digest = call.arguments_digest();
            r
        };
        let expect = PruneExpect::default();
        let run = |log: &dyn AuditRetention| {
            log.prune_through_expecting(through, None, &expect, &limits, &by)
                .unwrap();
            while !log.prune_step(100).unwrap().done {}
        };
        if t.is_default() {
            run(&*self.log);
        } else {
            run(&*self.log.chain_retention(t).unwrap());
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

/// The default tenant's ring over the store of a server under test, with the fake key service.
pub(crate) struct ServerKeys {
    fx: Fx,
    _keys: Arc<LogOf>,
}

/// The key records of the audit log of a server.
struct LogOf(Arc<dyn AuditStore>);

impl LogOf {
    fn log(&self) -> &SqliteAudit {
        (*self.0).as_any().downcast_ref().unwrap()
    }
}

impl ChainKeyRecords for LogOf {
    fn append_key_record(&self, t: &TenantId, r: DecisionRecord) -> Result<AuditEntry, AuditError> {
        self.log().append_key_record(t, r)
    }

    fn append_key_state(&self, t: &TenantId, r: DecisionRecord) -> Result<AuditEntry, AuditError> {
        self.log().append_key_state(t, r)
    }

    fn key_records(&self, t: &TenantId, tool: &str) -> Result<Vec<DecisionRecord>, AuditError> {
        self.log().key_records(t, tool)
    }

    fn key_states(&self, t: &TenantId) -> Result<Vec<DecisionRecord>, AuditError> {
        self.log().key_states(t)
    }

    fn append_rewrap(&self, t: &TenantId, r: DecisionRecord) -> Result<AuditEntry, AuditError> {
        self.log().append_rewrap(t, r)
    }

    fn rewraps(&self, t: &TenantId) -> Result<Vec<DecisionRecord>, AuditError> {
        self.log().rewraps(t)
    }
}

impl ServerKeys {
    /// Seal the records of the default tenant's chain in `log` from now on. `rows` is a handle of
    /// the same store file.
    pub(crate) fn seal(log: &Arc<dyn AuditStore>, rows: SqliteLeaseStore) -> Self {
        let of = Arc::new(LogOf(log.clone()));
        let fx = Fx::new();
        let weak: std::sync::Weak<dyn ChainKeyRecords> = {
            let of: Arc<dyn ChainKeyRecords> = of.clone();
            Arc::downgrade(&of)
        };
        let keys = Arc::new(ChainKeys::new(weak));
        let t = TenantId::default_tenant();
        let parts = RingParts {
            store: Arc::new(rows),
            wrapper: fx.wrapper.clone(),
            cache: fx.cache.clone(),
            clock: fx.clock.clone(),
            chain: keys.clone(),
            node: node(),
            first_keys: true,
            may_write: Arc::new(|| Ok(())),
            config: RingConfig::default(),
        };
        let ring = Arc::new(KeyRing::new(t.clone(), parts).unwrap());
        let sealer = Arc::new(RingSealer::new(ring.clone(), keys));
        let rings = Arc::new(Rings(BTreeMap::from([(t, (ring, sealer))])));
        of.log().set_record_sealing(rings).unwrap();
        Self { fx, _keys: of }
    }

    /// The data key in use is too old from now on, and so is every answer of the key service.
    pub(crate) fn a_day_passes(&self) {
        self.fx.clock.advance(RingConfig::default().dek_max_age);
    }

    /// The key service refuses the data key `id`, or every key.
    pub(crate) fn withdraw(&self, id: Option<&str>) {
        let kind = WrapErrorKind::KeyDisabled;
        match id {
            Some(id) => self.fx.wrapper.refuse_key(id, kind),
            None => self.fx.wrapper.fail_all(Some(kind)),
        }
    }

    /// How often the key service was asked.
    pub(crate) fn calls(&self) -> u64 {
        self.fx.wrapper.calls()
    }
}

/// A new store file whose `min_reader_version` is that of a store with sealed records.
pub(super) fn store(dir: &tempfile::TempDir) -> std::path::PathBuf {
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

/// A log that two processes sealed, each under a data key of its own, open in the second one, for
/// the tests of what reads such a log. The key service is the fake one.
pub(crate) struct TwoKeys {
    fx: Fx,
    now: Process,
    /// The data key of the first process, of each encrypted tenant.
    old: BTreeMap<TenantId, String>,
    _dir: tempfile::TempDir,
}

impl TwoKeys {
    /// `old` records in the chain of each encrypted tenant under the first key, and `new` under
    /// the one the second process seals with.
    pub(crate) fn new(old: usize, new: usize) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = store(&dir);
        let mut fx = Fx::new();
        let first = Process::start(&fx, &path);
        let mut deks = BTreeMap::new();
        for t in encrypted() {
            for _ in 0..old {
                let e = first.append(&t, of(&t)).unwrap();
                deks.insert(t.clone(), e.envelope().unwrap().header().dek.clone());
            }
        }
        drop(first);
        fx.restart();
        let now = Process::start(&fx, &path);
        let two = Self {
            fx,
            now,
            old: deks,
            _dir: dir,
        };
        for t in encrypted() {
            (0..new).for_each(|_| two.append(&t));
        }
        two
    }

    /// The key service refuses the old key of `t` from now on, and no other.
    pub(crate) fn refuse_the_old_key(&self, t: &TenantId) {
        let kind = WrapErrorKind::KeyDisabled;
        self.fx.wrapper.refuse_key(&self.old[t], kind);
    }

    /// Append one record to the chain of `t`, under the key of the second process.
    pub(crate) fn append(&self, t: &TenantId) {
        let e = self.now.append(t, of(t)).unwrap();
        assert_ne!(e.envelope().unwrap().header().dek, self.old[t]);
    }

    /// How many keys the key service was asked to unwrap for `t`.
    pub(crate) fn unwraps(&self, t: &TenantId) -> u64 {
        self.fx.wrapper.unwraps_for(t.as_str())
    }

    pub(crate) fn log(&self) -> &Arc<SqliteAudit> {
        &self.now.log
    }
}

/// The record of `t`: the default chain's records name no tenant.
pub(super) fn of(t: &TenantId) -> DecisionRecord {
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

/// While the key service is down no record that needs a key is written, and the caller is told
/// that the keys cannot be had; a denial has its header only. The first append after it comes
/// back writes the key records and its own.
#[test]
fn a_key_service_that_is_down_stops_the_records_of_an_encrypted_tenant_only() {
    let dir = tempfile::tempdir().unwrap();
    let fx = Fx::new();
    let p = Process::start(&fx, &store(&dir));
    fx.wrapper.fail_all(Some(WrapErrorKind::Unavailable));
    for t in encrypted() {
        let mut allowed = of(&t);
        allowed.decision = Decision::Allow;
        let e = p.append(&t, allowed).unwrap_err();
        let AuditError::Sealing { kind, detail } = &e else {
            panic!("{e:?}");
        };
        assert_eq!(*kind, SealingFault::Unavailable);
        assert!(!detail.contains("alice"), "{detail}");
        assert!(p.entries(&t).is_empty(), "{t}");
        let denied = p.append(&t, of(&t)).unwrap();
        assert!(denied.is_header_only(), "{t}: {denied:?}");
        assert_eq!(p.entries(&t), [denied], "{t}");
    }
    p.append(&tenant(GLOBEX), of(&tenant(GLOBEX))).unwrap();
    fx.wrapper.fail_all(None);
    // Past the ring's pause after a key that could not be made.
    fx.clock.advance(std::time::Duration::from_secs(120));
    for t in encrypted() {
        p.append(&t, of(&t)).unwrap();
        let shape = p.shape(&t);
        assert_eq!(shape[0], "", "{t}: the denial names no tool");
        let keys = [DEK_CREATED_TOOL, INDEX_KEY_CREATED_TOOL];
        assert!(
            shape[1..3].iter().all(|r| keys.contains(&r.as_str())),
            "{t}"
        );
        assert_eq!(shape[3..], [SEALED], "{t}");
        p.verifies(&t);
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

/// A search finds the records sealed under every index key of the chain, also under one that
/// another process made since this one last read them; and fails when the key service refuses
/// one of the keys.
#[test]
fn a_search_finds_the_records_under_every_index_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = store(&dir);
    let mut fx = Fx::new();
    let find = |p: &Process, t: &TenantId| {
        let filter = EntryFilter {
            subject: Some("user:alice".into()),
            tool: Some("create_issue".into()),
            ..EntryFilter::default()
        };
        let (order, log) = (Order::Ascending, &p.log);
        let found = if t.is_default() {
            log.entries_matching(1, 1000, &filter, order, 100)
        } else {
            log.chain_entries_matching(t, 1, 1000, &filter, order, 100)
        };
        found.map(|all| all.iter().map(|e| e.seq).collect::<Vec<_>>())
    };
    let first = Process::start(&fx, &path);
    for t in encrypted() {
        first.append(&t, of(&t)).unwrap();
        assert_eq!(find(&first, &t).unwrap(), [3], "{t}");
    }
    fx.clock.advance(RingConfig::default().index_key_max_age);
    fx.restart();
    let second = Process::start(&fx, &path);
    for t in encrypted() {
        second.append(&t, of(&t)).unwrap();
        assert_eq!(second.keys.index_keys(&t).unwrap().len(), 2, "{t}");
        for p in [&first, &second] {
            assert_eq!(find(p, &t).unwrap(), [3, 6], "{t}");
        }
    }
    fx.wrapper.refuse_unwrap(Some(WrapErrorKind::KeyDenied));
    fx.restart();
    let third = Process::start(&fx, &path);
    for t in encrypted() {
        let e = find(&third, &t).unwrap_err();
        assert!(matches!(e, AuditError::Sealing { .. }), "{t}: {e}");
    }
}

fn issuer() -> Issuer {
    Issuer::generate(IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: Duration::minutes(5),
    })
}

/// A prune takes the records of the keys and leaves the chain with copies of them, so the ring
/// still finds each of its index keys, and the next process opens what is left and signs it.
#[test]
fn a_ring_goes_on_after_a_prune_of_its_key_records() {
    let dir = tempfile::tempdir().unwrap();
    let path = store(&dir);
    let mut fx = Fx::new();
    let issuer = issuer();
    let first = Process::signing(&fx, &path, &issuer);
    let mut index = Vec::new();
    for t in encrypted() {
        first.append(&t, of(&t)).unwrap();
        let through = first.checkpoint(&t).unwrap();
        assert_eq!(through, 3, "{t}");
        first.append(&t, of(&t)).unwrap();
        let before = first.keys.index_keys(&t).unwrap();
        first.prune(&t, through);
        let want = [
            SEALED,
            DEK_CREATED_TOOL,
            INDEX_KEY_CREATED_TOOL,
            "sealed admin.audit.prune",
        ];
        assert_eq!(first.shape(&t), want, "{t}");
        assert_eq!(first.keys.index_keys(&t).unwrap(), before, "{t}");
        first.append(&t, of(&t)).unwrap();
        index.push(before);
    }
    drop(first);
    fx.restart();
    let second = Process::signing(&fx, &path, &issuer);
    for (t, before) in encrypted().into_iter().zip(index) {
        second.append(&t, of(&t)).unwrap();
        assert_eq!(second.shape(&t).len(), 7, "{t}");
        assert_eq!(second.keys.index_keys(&t).unwrap(), before, "{t}");
        second.checkpoint(&t).unwrap();
        second.verifies(&t);
    }
}

/// Keys got ready open what is sealed under them, and say of anything else that they do not
/// have the key: whoever holds a lock lets it go and asks the ring.
#[test]
fn keys_got_ready_open_their_own_records_only() {
    let dir = tempfile::tempdir().unwrap();
    let path = store(&dir);
    let mut fx = Fx::new();
    let first = Process::start(&fx, &path);
    for t in encrypted() {
        first.append(&t, of(&t)).unwrap();
    }
    drop(first);
    fx.restart();
    let second = Process::start(&fx, &path);
    for t in encrypted() {
        second.append(&t, of(&t)).unwrap();
        let entries = second.entries(&t);
        let sealed: Vec<_> = entries.iter().filter_map(AuditEntry::envelope).collect();
        let (_, sealer) = &second.rings.0[&t];
        let ready = RecordSealer::prepare(&**sealer).unwrap();
        let calls = fx.wrapper.calls();
        let e = ready.open(sealed[0]).unwrap_err();
        assert!(
            matches!(
                e,
                AuditError::Sealing {
                    kind: SealingFault::Unavailable,
                    ..
                }
            ),
            "{t}: {e}"
        );
        assert_eq!(ready.open(sealed[1]).unwrap().tool, "create_issue", "{t}");
        assert_eq!(fx.wrapper.calls(), calls, "{t}: from memory");
        RecordSealer::open(&**sealer, sealed[0]).unwrap();
    }
}

/// A key row that was changed does not give its key, so nothing is signed over the entries under
/// it: the key service refuses the wrapped key of another row, and a commitment that is not
/// the chain's latches the signer.
#[test]
fn nothing_is_signed_under_a_changed_key_row() {
    let other_key = "wrapped = (SELECT wrapped FROM encryption_keys o \
                     WHERE o.tenant = k.tenant AND o.purpose = 'index')";
    let other_commitment = "commitment = replace(hex(zeroblob(32)), '0', 'a')";
    for (change, latches) in [(other_key, false), (other_commitment, true)] {
        let dir = tempfile::tempdir().unwrap();
        let path = store(&dir);
        let mut fx = Fx::new();
        let issuer = issuer();
        let first = Process::signing(&fx, &path, &issuer);
        for t in encrypted() {
            first.append(&t, of(&t)).unwrap();
        }
        drop(first);
        // A later process has keys of its own, so the row changed is not that of the newest one,
        // which a server asks for to know the key service.
        fx.clock.advance(std::time::Duration::from_secs(1));
        fx.restart();
        let later = Process::signing(&fx, &path, &issuer);
        for t in encrypted() {
            later.append(&t, of(&t)).unwrap();
        }
        drop(later);
        let conn = rusqlite::Connection::open(&path).unwrap();
        let triggers: Vec<String> = conn
            .prepare(
                "SELECT name FROM sqlite_master WHERE type = 'trigger' \
                 AND tbl_name = 'encryption_keys'",
            )
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        for name in triggers {
            let drop = format!("DROP TRIGGER \"{name}\"");
            conn.execute_batch(&drop).unwrap();
        }
        let sql = format!(
            "UPDATE encryption_keys AS k SET {change} WHERE purpose = 'dek' \
             AND created_at = (SELECT min(created_at) FROM encryption_keys)"
        );
        assert_eq!(conn.execute(&sql, []).unwrap(), 2);
        fx.restart();
        let second = Process::signing(&fx, &path, &issuer);
        let e = second.checkpoint(&TenantId::default_tenant()).unwrap_err();
        match e {
            AuditError::SignerLatched { seq } => assert!(latches && seq == 3, "{change}: {seq}"),
            AuditError::Sealing { kind, .. } => {
                assert!(
                    !latches && kind == SealingFault::KeyRefused,
                    "{change}: {kind:?}"
                );
            }
            e => panic!("{change}: {e}"),
        }
        assert!(second.log.checkpoints_between(0, 100).unwrap().is_empty());
    }
}

/// A page of a chain sealed under the keys of three processes, as a fourth shows it. Each key is
/// asked for once while they can be had. A key service that is down gets one call for the page,
/// and one that refuses the tenant's key gets no more than one for each data key, and one more
/// for each of the two newest keys, by which the page knows that the refusal is not of one row.
#[test]
fn a_page_asks_the_key_service_no_more_than_once_for_a_key() {
    use super::shown_entry_tests::KEY_WITHDRAWN;
    use crate::routes::shown_entry::{shown_until, KEY_UNAVAILABLE, OPENED, PAGE_TIME};
    const EACH: usize = 3;
    let dir = tempfile::tempdir().unwrap();
    let path = store(&dir);
    let mut fx = Fx::new();
    let t = TenantId::default_tenant();
    for _ in 0..3 {
        let p = Process::start(&fx, &path);
        for _ in 0..EACH {
            p.append(&t, of(&t)).unwrap();
        }
        drop(p);
        fx.restart();
    }
    let page = |fx: &Fx| {
        let p = Process::start(fx, &path);
        let entries = p.entries(&t);
        let before = fx.wrapper.calls();
        let until = Some(std::time::Instant::now() + PAGE_TIME);
        let shown = shown_until(&*p.log, &entries, until).unwrap().entries;
        let contents: Vec<_> = shown
            .iter()
            .filter_map(|v| v.get("content")?.as_str().map(str::to_owned))
            .collect();
        (contents, fx.wrapper.calls() - before)
    };
    let all = |content: &str| vec![content.to_owned(); 3 * EACH];
    assert_eq!(page(&fx), (all(OPENED), 4));

    fx.restart();
    fx.wrapper.fail_all(Some(WrapErrorKind::Unavailable));
    assert_eq!(page(&fx), (all(KEY_UNAVAILABLE), 1));

    fx.restart();
    fx.wrapper.fail_all(Some(WrapErrorKind::KeyDisabled));
    let (contents, calls) = page(&fx);
    assert_eq!(contents, all(KEY_WITHDRAWN));
    assert!(calls <= 5, "{calls}");
}

//! Tests of the key ring, with the memory store, the fake key service and a clock moved by
//! hand. The "chain" here is a map the tests fill from the key records the ring hands out,
//! as the audit writer of plan PR 5 will.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use attenuo_audit::seal::{Cell, KeyPart, RecordEnvelope, SealError};
use attenuo_audit::{AuditError, KeyRow, KeyRowPurpose, KeyRowState, KeyRowsIn, MemoryLeaseStore};
use attenuo_core::{DecisionRecord, TenantId};
use attenuo_kms::testing::{FakeWrapper, ManualClock};
use attenuo_kms::{
    CacheConfig, Clock, KeyCache, KeyPurpose, KeyWrapper, WrapContext, WrapErrorKind, Wrapped,
};
use time::OffsetDateTime;

use super::ring::{
    BatchItem, ChainCommitments, ChainKey, KeyEvent, KeyRecord, KeyRing, NodeClaim, RingConfig,
    RingError, RingParts, SealedRecord, MAX_INDEX_CANDIDATES,
};

const ACME: &str = "acme";
const GLOBEX: &str = "globex";

fn tenant(name: &str) -> TenantId {
    TenantId::parse(name).unwrap()
}

/// The commitments "in the chain": what the tests wrote from the ring's key records.
#[derive(Default)]
struct Chain {
    held: Mutex<HashMap<(String, KeyRowPurpose, String), ChainKey>>,
    written: Mutex<Vec<KeyRecord>>,
    lookups: AtomicU64,
}

impl Chain {
    fn write(&self, records: &[KeyRecord]) {
        let mut held = self.held.lock().unwrap();
        for r in records {
            let purpose = match r.event {
                KeyEvent::DekCreated => KeyRowPurpose::Dek,
                KeyEvent::IndexKeyCreated => KeyRowPurpose::Index,
            };
            held.insert(
                (r.tenant.as_str().to_owned(), purpose, r.key_id.clone()),
                ChainKey {
                    commitment: r.commitment.clone(),
                    made_at: r.made_at,
                },
            );
        }
        self.written.lock().unwrap().extend(records.iter().cloned());
    }

    fn count(&self, event: KeyEvent) -> usize {
        self.written
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.event == event)
            .count()
    }
}

impl ChainCommitments for Chain {
    fn committed(
        &self,
        tenant: &TenantId,
        purpose: KeyRowPurpose,
        id: &str,
    ) -> Result<Option<ChainKey>, AuditError> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        Ok(self
            .held
            .lock()
            .unwrap()
            .get(&(tenant.as_str().to_owned(), purpose, id.to_owned()))
            .cloned())
    }
}

/// The memory store, with a switch that fails inserts and a way to change a row as an
/// attacker with write access to the table would.
#[derive(Default)]
struct Rows {
    inner: MemoryLeaseStore,
    fail_insert: AtomicBool,
    changed: Mutex<HashMap<(String, String), KeyRow>>,
}

impl Rows {
    fn change(&self, t: &str, row: KeyRow) {
        self.changed
            .lock()
            .unwrap()
            .insert((t.to_owned(), row.id.clone()), row);
    }

    fn all(&self, t: &str) -> Vec<KeyRow> {
        self.inner.key_rows(&tenant(t)).unwrap()
    }

    fn of(&self, t: &str, purpose: KeyRowPurpose) -> Vec<KeyRow> {
        self.all(t)
            .into_iter()
            .filter(|r| r.purpose == purpose)
            .collect()
    }

    fn row(&self, t: &str, id: &str) -> KeyRow {
        self.inner.key_row(&tenant(t), id).unwrap().unwrap()
    }
}

impl KeyRowsIn for Rows {
    fn insert_key_row(&self, tenant: &TenantId, row: &KeyRow) -> Result<bool, AuditError> {
        if self.fail_insert.load(Ordering::SeqCst) {
            return Err(AuditError::Storage("the test failed the insert".into()));
        }
        self.inner.insert_key_row(tenant, row)
    }

    fn key_row(&self, tenant: &TenantId, id: &str) -> Result<Option<KeyRow>, AuditError> {
        let changed = self
            .changed
            .lock()
            .unwrap()
            .get(&(tenant.as_str().to_owned(), id.to_owned()))
            .cloned();
        match changed {
            Some(r) => Ok(Some(r)),
            None => self.inner.key_row(tenant, id),
        }
    }

    fn key_rows(&self, tenant: &TenantId) -> Result<Vec<KeyRow>, AuditError> {
        let changed = self.changed.lock().unwrap();
        let mut rows: Vec<KeyRow> = self
            .inner
            .key_rows(tenant)?
            .into_iter()
            .map(|r| {
                changed
                    .get(&(tenant.as_str().to_owned(), r.id.clone()))
                    .cloned()
                    .unwrap_or(r)
            })
            .collect();
        rows.sort_by(|a, b| (a.created_at, &a.id).cmp(&(b.created_at, &b.id)));
        Ok(rows)
    }

    fn activate_spare(
        &self,
        tenant: &TenantId,
        id: &str,
        node: &str,
        epoch: u64,
    ) -> Result<bool, AuditError> {
        self.inner.activate_spare(tenant, id, node, epoch)
    }

    fn retire_key_row(
        &self,
        tenant: &TenantId,
        id: &str,
        at: OffsetDateTime,
    ) -> Result<bool, AuditError> {
        self.inner.retire_key_row(tenant, id, at)
    }
}

/// What every ring of a test shares, as the processes of one deployment share the store,
/// the key service and the chain (each process has its own cache; the tests make a new
/// cache with [`Fx::restart`]).
struct Fx {
    rows: Arc<Rows>,
    wrapper: Arc<FakeWrapper>,
    clock: Arc<ManualClock>,
    cache_config: CacheConfig,
    cache: Arc<KeyCache>,
    chain: Arc<Chain>,
}

impl Fx {
    fn new() -> Self {
        Self::with_cache(CacheConfig::default())
    }

    fn with_cache(cache_config: CacheConfig) -> Self {
        let clock = Arc::new(ManualClock::default());
        Self {
            rows: Arc::default(),
            wrapper: Arc::default(),
            cache: Arc::new(KeyCache::new(cache_config, clock.clone())),
            cache_config,
            clock,
            chain: Arc::default(),
        }
    }

    /// A new cache, as a new process has.
    fn restart(&mut self) {
        self.cache = Arc::new(KeyCache::new(self.cache_config, self.clock.clone()));
    }

    /// The wall time now.
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::from(self.clock.now().wall)
    }

    /// Ask `cache` for key `row` of `t`, as another use of the cache would.
    fn unwrap_row(&self, cache: &KeyCache, t: &str, row: &KeyRow) {
        let purpose = match row.purpose {
            KeyRowPurpose::Dek => KeyPurpose::Dek,
            KeyRowPurpose::Index => KeyPurpose::Index,
        };
        let ctx = WrapContext::new(t, &row.id, purpose).unwrap();
        let wrapped = Wrapped::new(row.kek_version, row.wrapped.clone());
        cache
            .unwrap(
                &*self.wrapper,
                &wrapped,
                &ctx,
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap();
    }

    fn ring_with(&self, t: &str, node: NodeClaim, config: RingConfig) -> KeyRing {
        KeyRing::new(
            tenant(t),
            RingParts {
                store: self.rows.clone(),
                wrapper: self.wrapper.clone(),
                cache: self.cache.clone(),
                clock: self.clock.clone(),
                chain: self.chain.clone(),
                node,
                config,
            },
        )
        .unwrap()
    }

    /// A ring of a new process on node `node-a`.
    fn ring(&self, t: &str) -> KeyRing {
        self.ring_with(t, node(), RingConfig::default())
    }

    /// Seal `record()` of `t` and write its key records, as the audit writer does when its
    /// batch commits.
    fn seal_and_write(&self, ring: &KeyRing, t: &str) -> SealedRecord {
        let sealed = ring.seal_record(&record(t)).unwrap();
        self.chain.write(sealed.key_records());
        ring.confirm_recorded(sealed.key_records());
        sealed
    }
}

fn node() -> NodeClaim {
    NodeClaim::for_process("node-a", 7).unwrap()
}

fn record(t: &str) -> DecisionRecord {
    serde_json::from_value(serde_json::json!({
        "id": uuid::Uuid::new_v4().to_string(),
        "at": "2026-12-09T10:00:00Z",
        "kind": "decision",
        "chain_id": "lease-root",
        "decision": "deny",
        "reason": "policy_deny",
        "originating_subject": "user:alice",
        "agents": ["agent:planner"],
        "chain_depth": 1,
        "chain_digest": "cd",
        "leases": ["lease-root"],
        "server": "github",
        "tool": "create_issue",
        "arguments_digest": "ad",
        "tenant": t
    }))
    .unwrap()
}

fn cell(t: &str) -> Cell<'_> {
    Cell {
        tenant: t,
        table: "leases",
        column: "subject",
        row_key: &[KeyPart::Int(1)],
    }
}

fn dek_of(sealed: &SealedRecord) -> String {
    sealed.envelope().header().dek.clone()
}

/// Past the cache's `cache_seconds`, so the next use asks the key service.
fn past_cache(fx: &Fx) {
    fx.clock.advance(Duration::from_secs(301));
}

#[test]
fn a_process_that_seals_nothing_makes_no_key() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    assert!(fx.rows.all(ACME).is_empty());
    assert_eq!(fx.wrapper.unwraps(), 0);
    assert_eq!(ring.active_dek(), None);
    drop(ring);
    assert!(fx.rows.all(ACME).is_empty());
}

#[test]
fn the_first_seal_makes_one_dek_and_one_index_key_and_hands_their_records_first() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    let first = ring.seal_record(&record(ACME)).unwrap();
    let rows = fx.rows.all(ACME);
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| r.state == KeyRowState::Active));
    let dek = dek_of(&first);
    assert_eq!(ring.active_dek().as_deref(), Some(dek.as_str()));

    // The records come first in the batch: the index key's, the DEK's, then the envelope.
    let batch = first.batch();
    assert_eq!(batch.len(), 3);
    assert!(
        matches!(batch[0], BatchItem::Key(r) if r.event == KeyEvent::IndexKeyCreated
            && r.key_id == first.envelope().header().ix)
    );
    assert!(
        matches!(batch[1], BatchItem::Key(r) if r.event == KeyEvent::DekCreated
            && r.key_id == dek)
    );
    assert!(matches!(batch[2], BatchItem::Sealed(e) if e == first.envelope()));
    for r in first.key_records() {
        let row = fx.rows.row(ACME, &r.key_id);
        assert_eq!(row.commitment, r.commitment.to_string());
        assert_eq!(r.kek_backend, "fake");
        assert_eq!(Some(r.node.as_str()), row.claimed_by.as_deref());
    }

    // Until the caller says they were written, every seal hands them out again.
    let again = ring.seal_record(&record(ACME)).unwrap();
    assert_eq!(again.key_records(), first.key_records());
    assert_eq!(dek_of(&again), dek);
    fx.chain.write(again.key_records());
    ring.confirm_recorded(again.key_records());
    let after = ring.seal_record(&record(ACME)).unwrap();
    assert!(after.key_records().is_empty());
    assert_eq!(after.batch().len(), 1);
    assert_eq!(fx.rows.all(ACME).len(), 2, "no further key");
}

#[test]
fn nothing_is_sealed_when_the_dek_row_does_not_commit() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    fx.rows.fail_insert.store(true, Ordering::SeqCst);
    assert!(matches!(
        ring.seal_record(&record(ACME)),
        Err(RingError::Store(_))
    ));
    assert!(matches!(
        ring.seal_value(&cell(ACME), b"value"),
        Err(RingError::Store(_))
    ));
    assert!(matches!(ring.maintain(), Err(RingError::Store(_))));
    // The key is unwrapped (and so usable) only after its row is committed.
    assert_eq!(fx.wrapper.unwraps(), 0);
    assert_eq!(ring.active_dek(), None);
    assert_eq!(ring.spare_dek(), None);

    fx.rows.fail_insert.store(false, Ordering::SeqCst);
    fx.seal_and_write(&ring, ACME);
    assert_eq!(fx.rows.all(ACME).len(), 2);
}

#[test]
fn a_crash_loop_makes_one_dek_per_sealing_process_and_one_index_key() {
    let mut fx = Fx::new();
    for _ in 0..5 {
        fx.restart();
        let ring = fx.ring(ACME);
        fx.seal_and_write(&ring, ACME);
    }
    assert_eq!(fx.chain.count(KeyEvent::DekCreated), 5);
    assert_eq!(fx.chain.count(KeyEvent::IndexKeyCreated), 1);
    assert_eq!(fx.rows.of(ACME, KeyRowPurpose::Dek).len(), 5);
    assert_eq!(fx.rows.of(ACME, KeyRowPurpose::Index).len(), 1);
}

#[test]
fn an_index_key_whose_record_was_not_written_is_not_reused() {
    let mut fx = Fx::new();
    let ring = fx.ring(ACME);
    // Sealed, but the process stopped before its batch committed.
    ring.seal_record(&record(ACME)).unwrap();
    drop(ring);
    fx.restart();
    let ring = fx.ring(ACME);
    let sealed = fx.seal_and_write(&ring, ACME);
    assert_eq!(fx.rows.of(ACME, KeyRowPurpose::Index).len(), 2);
    assert!(sealed
        .key_records()
        .iter()
        .any(|r| r.event == KeyEvent::IndexKeyCreated));
}

#[test]
fn a_crash_loop_that_only_maintains_makes_one_spare_per_half_age() {
    let mut fx = Fx::new();
    let mut made = 0;
    for _ in 0..5 {
        fx.restart();
        let ring = fx.ring(ACME);
        made += usize::from(ring.maintain().unwrap().spare_made);
    }
    assert_eq!(made, 1);
    assert_eq!(fx.rows.of(ACME, KeyRowPurpose::Dek).len(), 1);
    assert_eq!(fx.chain.count(KeyEvent::DekCreated), 0, "no key records");

    // Another node name is counted on its own.
    let other = fx.ring_with(
        ACME,
        NodeClaim::for_process("node-b", 7).unwrap(),
        RingConfig::default(),
    );
    assert!(other.maintain().unwrap().spare_made);

    // Half `dek_max_age` later, one more for node-a.
    fx.clock.advance(RingConfig::default().dek_max_age / 2);
    for _ in 0..3 {
        fx.restart();
        let ring = fx.ring(ACME);
        made += usize::from(ring.maintain().unwrap().spare_made);
    }
    assert_eq!(made, 2);
}

#[test]
fn a_spare_is_used_only_by_the_process_that_made_it() {
    let mut fx = Fx::new();
    let claim = node();
    let a = fx.ring_with(ACME, claim.clone(), RingConfig::default());
    assert!(a.maintain().unwrap().spare_made);
    let spare = a.spare_dek().unwrap();
    assert_eq!(fx.rows.row(ACME, &spare).state, KeyRowState::Spare);

    // Another process, and a ring built again with the same node id, make their own DEK.
    fx.restart();
    let b = fx.ring(ACME);
    assert_ne!(dek_of(&fx.seal_and_write(&b, ACME)), spare);
    let same = fx.ring_with(ACME, claim.clone(), RingConfig::default());
    assert_ne!(dek_of(&fx.seal_and_write(&same, ACME)), spare);
    assert_eq!(fx.rows.row(ACME, &spare).state, KeyRowState::Spare);

    // The process that made it takes it into use, with its record at the first seal.
    let sealed = a.seal_record(&record(ACME)).unwrap();
    assert_eq!(dek_of(&sealed), spare);
    assert!(sealed
        .key_records()
        .iter()
        .any(|r| r.event == KeyEvent::DekCreated && r.key_id == spare));
    let row = fx.rows.row(ACME, &spare);
    assert_eq!(row.state, KeyRowState::Active);
    assert_eq!(row.claimed_by.as_deref(), Some(claim.node()));
    assert_eq!(a.spare_dek(), None);
}

#[test]
fn a_spare_whose_row_moved_on_is_not_used() {
    let fx = Fx::new();
    let a = fx.ring(ACME);
    a.maintain().unwrap();
    let spare = a.spare_dek().unwrap();
    // Another process retired the row (or a later run of the timer did).
    let at = OffsetDateTime::from(fx.clock.now().wall);
    assert!(fx.rows.retire_key_row(&tenant(ACME), &spare, at).unwrap());
    let sealed = fx.seal_and_write(&a, ACME);
    assert_ne!(dek_of(&sealed), spare);
    assert_eq!(fx.rows.row(ACME, &spare).state, KeyRowState::Retired);
}

#[test]
fn a_dek_is_retired_at_its_seal_limit_and_at_its_age() {
    let fx = Fx::new();
    let config = RingConfig {
        max_seals_per_dek: 2,
        ..RingConfig::default()
    };
    let ring = fx.ring_with(ACME, node(), config);
    let first = dek_of(&fx.seal_and_write(&ring, ACME));
    assert_eq!(dek_of(&fx.seal_and_write(&ring, ACME)), first);
    let second = dek_of(&fx.seal_and_write(&ring, ACME));
    assert_ne!(second, first);
    assert_eq!(fx.rows.row(ACME, &first).state, KeyRowState::Retired);

    fx.clock.advance(config.dek_max_age);
    let third = dek_of(&fx.seal_and_write(&ring, ACME));
    assert_ne!(third, second);
    assert_eq!(fx.rows.row(ACME, &second).state, KeyRowState::Retired);
    assert_eq!(fx.rows.row(ACME, &third).state, KeyRowState::Active);
}

#[test]
fn the_timer_retires_spares_at_max_age() {
    let mut fx = Fx::new();
    let age = RingConfig::default().dek_max_age;
    // A spare of a process that stopped.
    let gone = fx.ring(ACME);
    gone.maintain().unwrap();
    let old = gone.spare_dek().unwrap();
    drop(gone);
    fx.restart();
    let ring = fx.ring(ACME);
    fx.clock.advance(age / 2);
    let done = ring.maintain().unwrap();
    assert_eq!((done.spare_made, done.retired), (true, 0));
    let own = ring.spare_dek().unwrap();
    assert_eq!(fx.rows.row(ACME, &old).state, KeyRowState::Spare);

    // The stopped process's spare is retired at its age; this one's own spare, half as old,
    // is kept across the idle half day, and no other is made.
    fx.clock.advance(age / 2);
    let done = ring.maintain().unwrap();
    assert_eq!((done.spare_made, done.retired), (false, 1));
    assert_eq!(fx.rows.row(ACME, &old).state, KeyRowState::Retired);
    assert_eq!(fx.rows.row(ACME, &own).state, KeyRowState::Spare);
    assert_eq!(ring.spare_dek().as_deref(), Some(own.as_str()));

    // Its own spare is retired at its age, by its own holder, and a new one is made.
    fx.clock.advance(age / 2);
    let done = ring.maintain().unwrap();
    assert_eq!((done.spare_made, done.retired), (true, 1));
    assert_eq!(fx.rows.row(ACME, &own).state, KeyRowState::Retired);
    let new = ring.spare_dek().unwrap();
    assert_ne!(new, own);
    assert_eq!(fx.rows.of(ACME, KeyRowPurpose::Dek).len(), 3);
}

#[test]
fn another_process_opens_with_the_keys_read_back_and_checked_once() {
    let mut fx = Fx::new();
    let writer = fx.ring(ACME);
    let sealed = fx.seal_and_write(&writer, ACME);
    let value = writer.seal_value(&cell(ACME), b"value").unwrap();
    assert!(value.key_records.is_empty(), "already written");
    // The writer opens with its own keys.
    let opened = writer.open_record(sealed.envelope()).unwrap();
    assert_eq!(opened.tenant.as_deref(), Some(ACME));

    fx.restart();
    let reader = fx.ring(ACME);
    let lookups = fx.chain.lookups.load(Ordering::SeqCst);
    let opened = reader.open_record(sealed.envelope()).unwrap();
    assert_eq!(opened.tenant.as_deref(), Some(ACME));
    assert_eq!(
        *reader.open_value(&cell(ACME), &value.envelope).unwrap(),
        b"value".to_vec()
    );
    assert_eq!(fx.chain.lookups.load(Ordering::SeqCst), lookups + 2);
    reader.open_record(sealed.envelope()).unwrap();
    assert_eq!(
        fx.chain.lookups.load(Ordering::SeqCst),
        lookups + 2,
        "the keys are kept"
    );
    // A process that reads keys never seals with them: its first seal makes its own DEK.
    let own = fx.seal_and_write(&reader, ACME);
    assert_ne!(dek_of(&own), dek_of(&sealed));
}

/// A row as an attacker with write access to the table may leave it, then a new process
/// opens the envelope.
fn open_after_change(change: impl FnOnce(&Fx, &SealedRecord) -> Option<KeyRow>) -> RingError {
    let mut fx = Fx::new();
    let writer = fx.ring(ACME);
    let sealed = fx.seal_and_write(&writer, ACME);
    if let Some(row) = change(&fx, &sealed) {
        fx.rows.change(ACME, row);
    }
    fx.restart();
    fx.ring(ACME).open_record(sealed.envelope()).unwrap_err()
}

#[test]
fn an_untouched_row_opens() {
    let mut fx = Fx::new();
    let writer = fx.ring(ACME);
    let sealed = fx.seal_and_write(&writer, ACME);
    fx.restart();
    fx.ring(ACME).open_record(sealed.envelope()).unwrap();
}

#[test]
fn a_row_with_another_keys_commitment_and_wrapped_key_is_refused() {
    let err = open_after_change(|fx, sealed| {
        // Another DEK of the same tenant, its row put under the id of the first.
        let other_ring = fx.ring(ACME);
        let other = dek_of(&fx.seal_and_write(&other_ring, ACME));
        let mut row = fx.rows.row(ACME, &other);
        row.id = dek_of(sealed);
        Some(row)
    });
    assert!(matches!(err, RingError::CommitmentMismatch(_)), "{err:?}");
}

#[test]
fn a_row_with_its_commitment_and_another_key_is_refused() {
    let err = open_after_change(|fx, sealed| {
        // The row keeps its commitment; its wrapped key is another key, wrapped for the
        // same context so that the key service gives it back.
        let id = dek_of(sealed);
        let ctx = WrapContext::new(ACME, &id, KeyPurpose::Dek).unwrap();
        let mut other = [0u8; 32];
        other[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        other[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        let wrapped = fx
            .wrapper
            .wrap(&other, &ctx, Instant::now() + Duration::from_secs(5))
            .unwrap();
        let mut row = fx.rows.row(ACME, &id);
        row.wrapped = wrapped.as_bytes().to_vec();
        Some(row)
    });
    assert!(matches!(err, RingError::CommitmentMismatch(_)), "{err:?}");
}

#[test]
fn a_row_whose_commitment_alone_was_changed_is_refused_before_the_key_service() {
    let mut fx = Fx::new();
    let writer = fx.ring(ACME);
    let sealed = fx.seal_and_write(&writer, ACME);
    let other_ring = fx.ring(ACME);
    let other = dek_of(&fx.seal_and_write(&other_ring, ACME));
    let mut row = fx.rows.row(ACME, &dek_of(&sealed));
    row.commitment = fx.rows.row(ACME, &other).commitment;
    fx.rows.change(ACME, row);
    fx.restart();
    let unwraps = fx.wrapper.unwraps();
    let err = fx.ring(ACME).open_record(sealed.envelope()).unwrap_err();
    assert!(matches!(err, RingError::CommitmentMismatch(_)), "{err:?}");
    assert_eq!(
        fx.wrapper.unwraps(),
        unwraps,
        "refused before the key service"
    );
}

#[test]
fn a_key_with_no_commitment_in_the_chain_is_refused() {
    let mut fx = Fx::new();
    let writer = fx.ring(ACME);
    let sealed = writer.seal_record(&record(ACME)).unwrap();
    fx.restart();
    let err = fx.ring(ACME).open_record(sealed.envelope()).unwrap_err();
    assert!(matches!(err, RingError::NotCommitted(_)), "{err:?}");
}

#[test]
fn a_key_row_used_as_the_other_kind_is_refused() {
    let err = open_after_change(|fx, sealed| {
        let mut row = fx.rows.row(ACME, &dek_of(sealed));
        row.purpose = KeyRowPurpose::Index;
        Some(row)
    });
    assert!(matches!(err, RingError::WrongPurpose(_)), "{err:?}");
}

#[test]
fn another_tenants_row_copied_in_is_refused() {
    let mut fx = Fx::new();
    let theirs = fx.ring(GLOBEX);
    let sealed = fx.seal_and_write(&theirs, GLOBEX);
    // Their DEK row copied into acme's rows, and their envelope given to acme.
    let row = fx.rows.row(GLOBEX, &dek_of(&sealed));
    assert!(fx.rows.insert_key_row(&tenant(ACME), &row).unwrap());
    fx.restart();
    let ours = fx.ring(ACME);
    let err = ours.open_record(sealed.envelope()).unwrap_err();
    assert!(matches!(err, RingError::NotCommitted(_)), "{err:?}");
}

#[test]
fn a_ring_neither_opens_nor_seals_for_another_tenant() {
    let fx = Fx::new();
    let acme = fx.ring(ACME);
    let globex = fx.ring(GLOBEX);
    let sealed = fx.seal_and_write(&acme, ACME);
    let err = globex.open_record(sealed.envelope()).unwrap_err();
    assert!(matches!(err, RingError::UnknownKey(_)), "{err:?}");
    assert!(matches!(
        acme.seal_record(&record(GLOBEX)),
        Err(RingError::Seal(SealError::WrongTenant))
    ));
    assert!(matches!(
        acme.seal_value(&cell(GLOBEX), b"value"),
        Err(RingError::Seal(SealError::WrongTenant))
    ));
    // Still so once globex has keys of its own.
    fx.seal_and_write(&globex, GLOBEX);
    let copy = RecordEnvelope::parse(&sealed.envelope().to_json()).unwrap();
    assert!(matches!(
        globex.open_record(&copy),
        Err(RingError::UnknownKey(_))
    ));
}

#[test]
fn a_key_withdrawn_while_the_ring_holds_it_fails_the_next_use() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    let sealed = fx.seal_and_write(&ring, ACME);
    let value = ring.seal_value(&cell(ACME), b"value").unwrap();
    fx.wrapper
        .fail_tenant(ACME, Some(WrapErrorKind::KeyDisabled));
    // Within `cache_seconds` the kept key is still used: the cache's bound.
    ring.seal_record(&record(ACME)).unwrap();

    past_cache(&fx);
    assert!(matches!(
        ring.seal_record(&record(ACME)),
        Err(RingError::Withdrawn(WrapErrorKind::KeyDisabled))
    ));
    assert_eq!(ring.active_dek(), None, "every key object dropped");
    assert!(matches!(
        ring.open_record(sealed.envelope()),
        Err(RingError::Withdrawn(_))
    ));
    assert!(matches!(
        ring.open_value(&cell(ACME), &value.envelope),
        Err(RingError::Withdrawn(_))
    ));
    assert!(matches!(
        ring.seal_value(&cell(ACME), b"value"),
        Err(RingError::Withdrawn(_))
    ));

    // The dropped DEK's row is retired: nothing seals with it again.
    assert_eq!(
        fx.rows.row(ACME, &dek_of(&sealed)).state,
        KeyRowState::Retired
    );

    // The key is given back: a new DEK, never the dropped one.
    fx.wrapper.fail_tenant(ACME, None);
    let after = fx.seal_and_write(&ring, ACME);
    assert_ne!(dek_of(&after), dek_of(&sealed));
    ring.open_record(sealed.envelope()).unwrap();
}

#[test]
fn a_held_spare_is_dropped_when_its_key_is_withdrawn() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    ring.maintain().unwrap();
    let spare = ring.spare_dek().unwrap();
    fx.wrapper
        .fail_tenant(ACME, Some(WrapErrorKind::KeyNotFound));
    past_cache(&fx);
    assert!(matches!(ring.maintain(), Err(RingError::Withdrawn(_))));
    assert_eq!(ring.spare_dek(), None);
    assert_eq!(fx.rows.row(ACME, &spare).state, KeyRowState::Retired);
    fx.wrapper.fail_tenant(ACME, None);
    assert_ne!(dek_of(&fx.seal_and_write(&ring, ACME)), spare);
}

#[test]
fn an_outage_keeps_the_held_key_until_the_cache_bound_then_fails() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    let first = dek_of(&fx.seal_and_write(&ring, ACME));
    fx.wrapper.fail_all(Some(WrapErrorKind::Unavailable));
    past_cache(&fx);
    // An outage within `max_unavailable_seconds`: the key stays in use.
    assert_eq!(dek_of(&fx.seal_and_write(&ring, ACME)), first);
    fx.clock.advance(Duration::from_secs(900));
    assert!(matches!(
        ring.seal_record(&record(ACME)),
        Err(RingError::Unavailable(_))
    ));
}

#[test]
fn a_key_dropped_between_the_check_and_the_seal_is_asked_for_again() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    let first = dek_of(&fx.seal_and_write(&ring, ACME));
    let cache = fx.cache.clone();
    *ring.hooks.before_use.lock().unwrap() = Some(Box::new(move || {
        cache.forget_tenant(ACME);
    }));
    let unwraps = fx.wrapper.unwraps();
    let sealed = fx.seal_and_write(&ring, ACME);
    assert!(ring.hooks.before_use.lock().unwrap().is_none());
    // The seal under the forgotten handles did not run: both keys were asked for again, and
    // the key service gave the same DEK back, which is kept.
    assert_eq!(fx.wrapper.unwraps(), unwraps + 2);
    assert_eq!(dek_of(&sealed), first);
    assert_eq!(fx.rows.all(ACME).len(), 2, "no key made");
}

#[test]
fn a_key_withdrawn_between_the_check_and_the_seal_fails_the_seal() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    fx.seal_and_write(&ring, ACME);
    let (cache, wrapper) = (fx.cache.clone(), fx.wrapper.clone());
    let row = fx.rows.of(ACME, KeyRowPurpose::Dek).remove(0);
    let clock = fx.clock.clone();
    *ring.hooks.before_use.lock().unwrap() = Some(Box::new(move || {
        // The key is disabled and another use of the cache finds out.
        wrapper.fail_tenant(ACME, Some(WrapErrorKind::KeyDisabled));
        clock.advance(Duration::from_secs(301));
        let ctx = WrapContext::new(ACME, &row.id, KeyPurpose::Dek).unwrap();
        let wrapped = Wrapped::new(row.kek_version, row.wrapped.clone());
        let deadline = Instant::now() + Duration::from_secs(5);
        assert!(cache.unwrap(&*wrapper, &wrapped, &ctx, deadline).is_err());
    }));
    assert!(matches!(
        ring.seal_record(&record(ACME)),
        Err(RingError::Withdrawn(WrapErrorKind::KeyDisabled))
    ));
    assert_eq!(ring.active_dek(), None);
    let dek = fx.rows.of(ACME, KeyRowPurpose::Dek).remove(0);
    assert_eq!(dek.state, KeyRowState::Retired);
}

#[test]
fn the_limits_are_checked() {
    let fx = Fx::new();
    let bad = [
        RingConfig {
            max_seals_per_dek: 1,
            ..RingConfig::default()
        },
        RingConfig {
            max_seals_per_dek: attenuo_audit::seal::MAX_SEALS_PER_DEK + 1,
            ..RingConfig::default()
        },
        RingConfig {
            dek_max_age: Duration::ZERO,
            ..RingConfig::default()
        },
        RingConfig {
            index_key_max_age: Duration::ZERO,
            ..RingConfig::default()
        },
        RingConfig {
            max_opened_keys: 0,
            ..RingConfig::default()
        },
        RingConfig {
            kms_timeout: Duration::ZERO,
            ..RingConfig::default()
        },
    ];
    for config in bad {
        let parts = RingParts {
            store: fx.rows.clone(),
            wrapper: fx.wrapper.clone(),
            cache: fx.cache.clone(),
            clock: fx.clock.clone(),
            chain: fx.chain.clone(),
            node: node(),
            config,
        };
        assert!(matches!(
            KeyRing::new(tenant(ACME), parts),
            Err(RingError::Invalid(_))
        ));
    }
    for id in ["node-a", "node-a/xyz", "/0123", ""] {
        assert!(NodeClaim::new(id, 1).is_err(), "{id}");
    }
    assert!(NodeClaim::new(node().node(), u64::MAX).is_err());
    let claim = node();
    assert_eq!(claim.name(), "node-a");
    assert_eq!(claim.epoch(), 7);
}

#[test]
fn the_opened_keys_are_bounded() {
    let mut fx = Fx::new();
    let mut sealed = Vec::new();
    for _ in 0..3 {
        fx.restart();
        let w = fx.ring(ACME);
        sealed.push(fx.seal_and_write(&w, ACME));
    }
    fx.restart();
    let config = RingConfig {
        max_opened_keys: 2,
        ..RingConfig::default()
    };
    let reader = fx.ring_with(ACME, node(), config);
    let lookups = || fx.chain.lookups.load(Ordering::SeqCst);
    for s in &sealed {
        reader.open_record(s.envelope()).unwrap();
    }
    // Three DEKs and one index key opened, two kept: the first DEK is read again.
    let before = lookups();
    reader.open_record(sealed[0].envelope()).unwrap();
    assert!(lookups() > before);
}

#[test]
fn a_refused_wrap_drops_the_tenants_keys() {
    let fx = Fx::new();
    let config = RingConfig {
        max_seals_per_dek: 2,
        ..RingConfig::default()
    };
    let ring = fx.ring_with(ACME, node(), config);
    fx.seal_and_write(&ring, ACME);
    fx.seal_and_write(&ring, ACME);
    assert!(fx.cache.cached_keys(ACME) > 0);
    // The DEK is used up, and the key service refuses the wrap of the next one. Within
    // `cache_seconds` nothing else asked it, so only the wrap finds the withdrawal.
    fx.wrapper.fail_tenant(ACME, Some(WrapErrorKind::KeyDenied));
    assert!(matches!(
        ring.seal_record(&record(ACME)),
        Err(RingError::Withdrawn(WrapErrorKind::KeyDenied))
    ));
    assert_eq!(
        fx.cache.cached_keys(ACME),
        0,
        "the tenant's cache was dropped"
    );
    assert_eq!(ring.active_dek(), None);
}

/// A value is sealed under the DEK alone, so the DEK's own refresh is what finds the
/// withdrawal: no index key is asked for first.
#[test]
fn a_withdrawn_key_fails_the_next_value_seal() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    fx.seal_and_write(&ring, ACME);
    fx.wrapper
        .fail_tenant(ACME, Some(WrapErrorKind::KeyDisabled));
    past_cache(&fx);
    assert!(matches!(
        ring.seal_value(&cell(ACME), b"value"),
        Err(RingError::Withdrawn(WrapErrorKind::KeyDisabled))
    ));
    assert_eq!(ring.active_dek(), None);
}

/// A key row no chain record vouches for, as the runtime role could insert one: random
/// wrapped bytes and commitment, claimed by `node`, dated `created_at`.
fn planted_row(purpose: KeyRowPurpose, node: &NodeClaim, created_at: OffsetDateTime) -> KeyRow {
    let prefix = match purpose {
        KeyRowPurpose::Dek => "dek",
        KeyRowPurpose::Index => "ix",
    };
    let hex = || uuid::Uuid::new_v4().simple().to_string();
    KeyRow {
        id: format!("{prefix}-{}", hex()),
        purpose,
        kek_backend: "fake".into(),
        kek_ref: "fake-kek".into(),
        kek_version: 1,
        wrapped: uuid::Uuid::new_v4().as_bytes().to_vec(),
        commitment: format!("{}{}", hex(), hex()),
        state: KeyRowState::Active,
        claimed_by: Some(node.node().to_owned()),
        claimed_epoch: Some(node.epoch()),
        created_at,
        retired_at: None,
    }
}

fn ten_years() -> Duration {
    Duration::from_secs(10 * 365 * 86_400)
}

#[test]
fn an_idle_key_is_kept_past_the_cache_bound() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    let dek = dek_of(&fx.seal_and_write(&ring, ACME));
    // Half a day on, a spare is due.
    fx.clock.advance(RingConfig::default().dek_max_age / 2);
    ring.maintain().unwrap();
    let spare = ring.spare_dek().unwrap();
    let rows = fx.rows.all(ACME).len();
    let records = fx.chain.written.lock().unwrap().len();
    // Idle past `max_unavailable_seconds` (900) with the key service healthy: the cache let
    // the keys go, and the next use asks the key service and keeps the same keys.
    for _ in 0..3 {
        fx.clock.advance(Duration::from_secs(1000));
        let done = ring.maintain().unwrap();
        assert_eq!((done.spare_made, done.retired), (false, 0));
        assert_eq!(ring.spare_dek().as_deref(), Some(spare.as_str()));
        let sealed = fx.seal_and_write(&ring, ACME);
        assert_eq!(dek_of(&sealed), dek);
        assert!(sealed.key_records().is_empty());
        fx.clock.advance(Duration::from_secs(1000));
        let value = ring.seal_value(&cell(ACME), b"value").unwrap();
        assert_eq!(value.envelope.dek(), dek);
    }
    assert_eq!(fx.rows.all(ACME).len(), rows, "no key made");
    assert_eq!(fx.chain.written.lock().unwrap().len(), records);
    assert_eq!(fx.rows.row(ACME, &dek).state, KeyRowState::Active);
}

#[test]
fn a_cache_whose_bound_is_its_cache_time_keeps_the_keys() {
    let fx = Fx::with_cache(CacheConfig::new(300, 300, 1024).unwrap());
    let ring = fx.ring(ACME);
    let dek = dek_of(&fx.seal_and_write(&ring, ACME));
    for _ in 0..3 {
        past_cache(&fx);
        assert_eq!(dek_of(&fx.seal_and_write(&ring, ACME)), dek);
    }
    assert_eq!(fx.rows.all(ACME).len(), 2);
}

#[test]
fn keys_pushed_out_of_the_cache_are_asked_for_again_not_made_anew() {
    let mut fx = Fx::with_cache(CacheConfig::new(300, 900, 4).unwrap());
    let config = RingConfig {
        max_opened_keys: 1,
        ..RingConfig::default()
    };
    let ring = fx.ring_with(ACME, node(), config);
    let cache = fx.cache.clone();
    let dek = dek_of(&fx.seal_and_write(&ring, ACME));
    fx.clock.advance(RingConfig::default().dek_max_age / 2);
    ring.maintain().unwrap();
    let spare = ring.spare_dek().unwrap();
    // Three other processes seal; this process's cache is then asked for their DEKs, which
    // pushes out every key of the ring's own.
    for _ in 0..3 {
        fx.restart();
        let other = fx.ring_with(ACME, node(), config);
        fx.seal_and_write(&other, ACME);
    }
    for row in fx.rows.of(ACME, KeyRowPurpose::Dek) {
        if row.id != dek && row.id != spare {
            fx.unwrap_row(&cache, ACME, &row);
        }
    }
    let rows = fx.rows.all(ACME).len();
    let unwraps = fx.wrapper.unwraps();
    let sealed = ring.seal_record(&record(ACME)).unwrap();
    assert_eq!(dek_of(&sealed), dek);
    assert!(sealed.key_records().is_empty());
    assert!(fx.wrapper.unwraps() > unwraps, "asked for again");
    assert!(!ring.maintain().unwrap().spare_made);
    assert_eq!(ring.spare_dek().as_deref(), Some(spare.as_str()));
    assert_eq!(fx.rows.all(ACME).len(), rows, "no key made");
}

#[test]
fn a_ring_at_the_smallest_cache_seals_and_opens_without_making_keys() {
    let mut fx = Fx::with_cache(CacheConfig::new(300, 900, 4).unwrap());
    let config = RingConfig {
        max_opened_keys: 1,
        ..RingConfig::default()
    };
    let ring = fx.ring_with(ACME, node(), config);
    let dek = dek_of(&fx.seal_and_write(&ring, ACME));
    ring.maintain().unwrap();
    let mut theirs = Vec::new();
    for _ in 0..2 {
        fx.restart();
        let other = fx.ring_with(ACME, node(), config);
        theirs.push(fx.seal_and_write(&other, ACME));
    }
    let rows = fx.rows.all(ACME).len();
    for _ in 0..2 {
        for sealed in &theirs {
            ring.open_record(sealed.envelope()).unwrap();
        }
        assert_eq!(dek_of(&fx.seal_and_write(&ring, ACME)), dek);
        assert!(!ring.maintain().unwrap().spare_made);
    }
    assert_eq!(fx.rows.all(ACME).len(), rows, "no key made");
}

#[test]
fn the_opened_keys_must_fit_in_the_cache_beside_the_rings_own() {
    let fx = Fx::with_cache(CacheConfig::new(300, 900, 4).unwrap());
    let parts = |max_opened_keys| RingParts {
        store: fx.rows.clone(),
        wrapper: fx.wrapper.clone(),
        cache: fx.cache.clone(),
        clock: fx.clock.clone(),
        chain: fx.chain.clone(),
        node: node(),
        config: RingConfig {
            max_opened_keys,
            ..RingConfig::default()
        },
    };
    assert!(matches!(
        KeyRing::new(tenant(ACME), parts(2)),
        Err(RingError::Invalid(_))
    ));
    KeyRing::new(tenant(ACME), parts(1)).unwrap();
    // The default limits fit the default cache.
    let fx = Fx::new();
    fx.ring(ACME);
}

#[test]
fn index_rows_no_chain_record_vouches_for_do_not_make_an_index_key_at_each_start() {
    let mut fx = Fx::new();
    let first = fx.ring(ACME);
    let ix = fx
        .seal_and_write(&first, ACME)
        .envelope()
        .header()
        .ix
        .clone();
    drop(first);
    // Rows the runtime role planted: a full search's worth dated far ahead, and one dated
    // now, newer than the real key.
    let planter = node();
    for _ in 0..MAX_INDEX_CANDIDATES {
        let row = planted_row(KeyRowPurpose::Index, &planter, fx.now() + ten_years());
        assert!(fx.rows.insert_key_row(&tenant(ACME), &row).unwrap());
    }
    fx.clock.advance(Duration::from_secs(60));
    let row = planted_row(KeyRowPurpose::Index, &planter, fx.now());
    assert!(fx.rows.insert_key_row(&tenant(ACME), &row).unwrap());
    let index_rows = fx.rows.of(ACME, KeyRowPurpose::Index).len();
    for _ in 0..3 {
        fx.restart();
        let ring = fx.ring(ACME);
        let sealed = fx.seal_and_write(&ring, ACME);
        assert_eq!(sealed.envelope().header().ix, ix);
    }
    assert_eq!(fx.rows.of(ACME, KeyRowPurpose::Index).len(), index_rows);
}

#[test]
fn an_index_keys_age_is_the_chains_not_its_rows() {
    let mut fx = Fx::new();
    let first = fx.ring(ACME);
    let ix = fx
        .seal_and_write(&first, ACME)
        .envelope()
        .header()
        .ix
        .clone();
    drop(first);
    fx.clock
        .advance(RingConfig::default().index_key_max_age + Duration::from_secs(60));
    // A writer of the table dates the old key's row now.
    let mut row = fx.rows.row(ACME, &ix);
    row.created_at = fx.now();
    fx.rows.change(ACME, row);
    fx.restart();
    let ring = fx.ring(ACME);
    let sealed = fx.seal_and_write(&ring, ACME);
    assert_ne!(
        sealed.envelope().header().ix,
        ix,
        "the old key is past its age"
    );
    assert_eq!(fx.rows.of(ACME, KeyRowPurpose::Index).len(), 2);
}

#[test]
fn a_dek_row_dated_ahead_does_not_stop_the_spare() {
    let fx = Fx::new();
    let claim = node();
    let row = planted_row(KeyRowPurpose::Dek, &claim, fx.now() + ten_years());
    assert!(fx.rows.insert_key_row(&tenant(ACME), &row).unwrap());
    let ring = fx.ring_with(ACME, claim, RingConfig::default());
    assert!(ring.maintain().unwrap().spare_made);
}

#[test]
fn seals_before_the_confirmation_each_carry_the_same_key_records() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    let records: Vec<Vec<KeyRecord>> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..4)
            .map(|_| s.spawn(|| ring.seal_record(&record(ACME)).unwrap()))
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap().key_records().to_vec())
            .collect()
    });
    // One DEK and one index key were made; every seal carries both records, the same ones.
    assert_eq!(fx.rows.all(ACME).len(), 2);
    assert_eq!(records[0].len(), 2);
    assert!(records.iter().all(|r| *r == records[0]));
    ring.confirm_recorded(&records[0]);
    assert!(ring
        .seal_record(&record(ACME))
        .unwrap()
        .key_records()
        .is_empty());
}

#[test]
fn a_withdrawn_key_fails_the_next_open_of_a_kept_key() {
    let mut fx = Fx::new();
    let writer = fx.ring(ACME);
    let sealed = fx.seal_and_write(&writer, ACME);
    let value = writer.seal_value(&cell(ACME), b"value").unwrap();
    fx.restart();
    let reader = fx.ring(ACME);
    reader.open_record(sealed.envelope()).unwrap();
    reader.open_value(&cell(ACME), &value.envelope).unwrap();
    fx.wrapper
        .fail_tenant(ACME, Some(WrapErrorKind::KeyDisabled));
    past_cache(&fx);
    // The reader's kept keys and the writer's own: the first use after the withdrawal is
    // an open.
    assert!(matches!(
        reader.open_record(sealed.envelope()),
        Err(RingError::Withdrawn(_))
    ));
    assert!(matches!(
        writer.open_value(&cell(ACME), &value.envelope),
        Err(RingError::Withdrawn(_))
    ));
}

#[test]
fn a_withdrawn_index_key_fails_an_open_whose_dek_is_fresh() {
    let mut fx = Fx::new();
    let writer = fx.ring(ACME);
    let first = fx.seal_and_write(&writer, ACME);
    fx.restart();
    let second_writer = fx.ring(ACME);
    let second = fx.seal_and_write(&second_writer, ACME);
    assert_eq!(first.envelope().header().ix, second.envelope().header().ix);
    fx.restart();
    let reader = fx.ring(ACME);
    reader.open_record(first.envelope()).unwrap();
    fx.clock.advance(Duration::from_secs(200));
    // The second DEK is asked for now; the index key was asked for 200 seconds ago.
    reader.open_record(second.envelope()).unwrap();
    fx.clock.advance(Duration::from_secs(150));
    fx.wrapper
        .fail_tenant(ACME, Some(WrapErrorKind::KeyDisabled));
    // The DEK is within `cache_seconds` and needs no call; the index key is past it.
    assert!(matches!(
        reader.open_record(second.envelope()),
        Err(RingError::Withdrawn(_))
    ));
}

/// A hook that withdraws the tenant's key between the refresh and the use: the key service
/// refuses and another use of the cache finds out.
fn withdraw_before_use(fx: &Fx, ring: &KeyRing) {
    let (cache, wrapper, clock) = (fx.cache.clone(), fx.wrapper.clone(), fx.clock.clone());
    let row = fx.rows.of(ACME, KeyRowPurpose::Dek).remove(0);
    *ring.hooks.before_use.lock().unwrap() = Some(Box::new(move || {
        wrapper.fail_tenant(ACME, Some(WrapErrorKind::KeyDisabled));
        clock.advance(Duration::from_secs(301));
        let ctx = WrapContext::new(ACME, &row.id, KeyPurpose::Dek).unwrap();
        let wrapped = Wrapped::new(row.kek_version, row.wrapped.clone());
        let deadline = Instant::now() + Duration::from_secs(5);
        assert!(cache.unwrap(&*wrapper, &wrapped, &ctx, deadline).is_err());
    }));
}

#[test]
fn a_key_withdrawn_between_the_check_and_the_use_fails_every_use() {
    type Use = Box<dyn Fn(&KeyRing, &SealedRecord, &attenuo_audit::seal::ValueEnvelope) -> bool>;
    let uses: Vec<(&str, Use)> = vec![
        (
            "seal_value",
            Box::new(|r, _, _| r.seal_value(&cell(ACME), b"value").is_ok()),
        ),
        (
            "open_record",
            Box::new(|r, s, _| r.open_record(s.envelope()).is_ok()),
        ),
        (
            "open_value",
            Box::new(|r, _, v| r.open_value(&cell(ACME), v).is_ok()),
        ),
    ];
    for (name, used) in uses {
        let fx = Fx::new();
        let ring = fx.ring(ACME);
        let sealed = fx.seal_and_write(&ring, ACME);
        let value = ring.seal_value(&cell(ACME), b"value").unwrap().envelope;
        withdraw_before_use(&fx, &ring);
        assert!(!used(&ring, &sealed, &value), "{name} used a withdrawn key");
        assert!(ring.hooks.before_use.lock().unwrap().is_none(), "{name}");
    }
}

fn index_of(sealed: &SealedRecord) -> String {
    sealed.envelope().header().ix.clone()
}

#[test]
fn an_index_row_whose_commitment_alone_was_changed_is_refused() {
    let err = open_after_change(|fx, sealed| {
        let mut row = fx.rows.row(ACME, &index_of(sealed));
        row.commitment = "0".repeat(64);
        Some(row)
    });
    assert!(matches!(err, RingError::CommitmentMismatch(_)), "{err:?}");
}

#[test]
fn an_index_row_with_its_commitment_and_another_key_is_refused() {
    let err = open_after_change(|fx, sealed| {
        let id = index_of(sealed);
        let ctx = WrapContext::new(ACME, &id, KeyPurpose::Index).unwrap();
        let mut other = [0u8; 32];
        other[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        other[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        let wrapped = fx
            .wrapper
            .wrap(&other, &ctx, Instant::now() + Duration::from_secs(5))
            .unwrap();
        let mut row = fx.rows.row(ACME, &id);
        row.wrapped = wrapped.as_bytes().to_vec();
        Some(row)
    });
    assert!(matches!(err, RingError::CommitmentMismatch(_)), "{err:?}");
}

#[test]
fn an_index_key_is_retired_at_its_age() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    let first = index_of(&fx.seal_and_write(&ring, ACME));
    fx.clock
        .advance(RingConfig::default().index_key_max_age - Duration::from_secs(60));
    assert_eq!(index_of(&fx.seal_and_write(&ring, ACME)), first);
    fx.clock.advance(Duration::from_secs(60));
    let second = index_of(&fx.seal_and_write(&ring, ACME));
    assert_ne!(second, first);
    assert_eq!(fx.rows.row(ACME, &first).state, KeyRowState::Retired);
    assert_eq!(fx.rows.row(ACME, &second).state, KeyRowState::Active);
}

#[test]
fn a_spare_is_due_at_half_use() {
    let fx = Fx::new();
    let config = RingConfig {
        max_seals_per_dek: 4,
        ..RingConfig::default()
    };
    let ring = fx.ring_with(ACME, node(), config);
    fx.seal_and_write(&ring, ACME);
    // A young DEK row of this node: by age no spare is due.
    assert!(!ring.maintain().unwrap().spare_made);
    fx.seal_and_write(&ring, ACME);
    assert!(ring.maintain().unwrap().spare_made, "half the seals made");
}

#[test]
fn a_dek_that_refuses_at_its_limit_is_retired_and_the_seal_made_again() {
    let fx = Fx::new();
    let ring = Arc::new(fx.ring(ACME));
    let first = dek_of(&fx.seal_and_write(&ring, ACME));
    let weak = Arc::downgrade(&ring);
    // Another seal used the last encryption between the check and this seal.
    *ring.hooks.before_use.lock().unwrap() = Some(Box::new(move || {
        weak.upgrade()
            .unwrap()
            .set_active_seals_used_for_tests(attenuo_audit::seal::MAX_SEALS_PER_DEK);
    }));
    let sealed = fx.seal_and_write(&ring, ACME);
    assert_ne!(dek_of(&sealed), first);
    assert_eq!(fx.rows.row(ACME, &first).state, KeyRowState::Retired);
}

#[test]
fn a_spare_is_asked_for_again_before_it_is_taken_into_use() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    ring.maintain().unwrap();
    let spare = ring.spare_dek().unwrap();
    fx.wrapper
        .fail_tenant(ACME, Some(WrapErrorKind::KeyDisabled));
    past_cache(&fx);
    assert!(matches!(
        ring.seal_value(&cell(ACME), b"value"),
        Err(RingError::Withdrawn(_))
    ));
    assert_eq!(fx.rows.row(ACME, &spare).state, KeyRowState::Retired);
}

#[test]
fn the_timer_keeps_its_own_spare_whatever_its_row_says() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    ring.maintain().unwrap();
    let spare = ring.spare_dek().unwrap();
    // A writer of the table dates the spare's row a day back.
    let mut row = fx.rows.row(ACME, &spare);
    row.created_at -= RingConfig::default().dek_max_age;
    fx.rows.change(ACME, row);
    let done = ring.maintain().unwrap();
    assert_eq!(done.retired, 0);
    assert_eq!(fx.rows.row(ACME, &spare).state, KeyRowState::Spare);
    assert_eq!(dek_of(&fx.seal_and_write(&ring, ACME)), spare);
}

#[test]
fn a_withdrawn_own_index_key_fails_an_open_whose_dek_is_fresh() {
    let fx = Fx::new();
    let config = RingConfig {
        max_seals_per_dek: 2,
        ..RingConfig::default()
    };
    let ring = fx.ring_with(ACME, node(), config);
    let first = fx.seal_and_write(&ring, ACME);
    fx.seal_and_write(&ring, ACME);
    fx.clock.advance(Duration::from_secs(200));
    // The DEK is used up: a new one, asked for now; the index key was asked for 200
    // seconds ago.
    let second = fx.seal_and_write(&ring, ACME);
    assert_ne!(dek_of(&second), dek_of(&first));
    fx.clock.advance(Duration::from_secs(150));
    fx.wrapper
        .fail_tenant(ACME, Some(WrapErrorKind::KeyDisabled));
    assert!(matches!(
        ring.open_record(second.envelope()),
        Err(RingError::Withdrawn(_))
    ));
}

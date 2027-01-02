//! Tests of the key ring, with the memory store, the fake key service and a clock moved by
//! hand. The "chain" here is a map the tests fill from the key records the ring hands out,
//! as the audit writer of plan PR 5 will.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use attenuo_audit::seal::{Cell, KeyPart, RecordEnvelope, SealError, TagField};
use attenuo_audit::{
    AuditError, KeyRow, KeyRowPurpose, KeyRowState, KeyRowsIn, MemoryLeaseStore, Rewrapped,
};
use attenuo_core::{DecisionRecord, TenantId};
use attenuo_kms::testing::{FakeWrapper, ManualClock};
use attenuo_kms::{
    CacheConfig, Clock, KeyCache, KeyPurpose, KeyWrapper, WrapContext, WrapError, WrapErrorKind,
    Wrapped, KEY_LEN, RETRY_PAUSE,
};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use super::ring::{
    warns_of_many, BatchItem, ChainCommitments, ChainKey, CommittedKeys, HeldView, KeyEvent,
    KeyRecord, KeyRing, NodeClaim, RingConfig, RingError, RingParts, SealedRecord, MAKE_BACKOFF,
    MANY_DEKS, MAX_INDEX_CANDIDATES, MAX_REFUSED_ROWS, REFUSED_FOR, RESERVED_KEYS,
};

pub(super) const ACME: &str = "acme";
pub(super) const GLOBEX: &str = "globex";

pub(super) fn tenant(name: &str) -> TenantId {
    TenantId::parse(name).unwrap()
}

/// The commitments "in the chain": what the tests wrote from the ring's key records.
#[derive(Default)]
pub(super) struct Chain {
    held: Mutex<HashMap<(String, KeyRowPurpose, String), ChainKey>>,
    pub(super) written: Mutex<Vec<KeyRecord>>,
    pub(super) lookups: AtomicU64,
    pub(super) lists: AtomicU64,
    /// Fail the next list of the index keys.
    pub(super) fail_list: AtomicBool,
    /// Fail the next question for the newest key.
    fail_newest: AtomicBool,
    /// Leave this index key out of the lists.
    pub(super) left_out: Mutex<Option<String>>,
}

impl Chain {
    pub(super) fn write(&self, records: &[KeyRecord]) {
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

    /// The chain holds no key record any more.
    pub(super) fn forget_all(&self) {
        self.held.lock().unwrap().clear();
    }

    pub(super) fn count(&self, event: KeyEvent) -> usize {
        self.written
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.event == event)
            .count()
    }
}

impl ChainCommitments for Chain {
    fn newest(
        &self,
        tenant: &TenantId,
        purpose: KeyRowPurpose,
    ) -> Result<Option<String>, AuditError> {
        let event = match purpose {
            KeyRowPurpose::Dek => KeyEvent::DekCreated,
            KeyRowPurpose::Index => KeyEvent::IndexKeyCreated,
        };
        if self.fail_newest.swap(false, Ordering::SeqCst) {
            return Err(AuditError::Storage("the chain cannot be read".into()));
        }
        let written = self.written.lock().unwrap();
        let of = written
            .iter()
            .filter(|r| r.tenant == *tenant && r.event == event);
        Ok(of.max_by_key(|r| r.made_at).map(|r| r.key_id.clone()))
    }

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

    fn all_committed(
        &self,
        tenant: &TenantId,
        purpose: KeyRowPurpose,
    ) -> Result<CommittedKeys, AuditError> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        let held = self.held.lock().unwrap();
        Ok(held
            .iter()
            .filter(|((t, p, _), _)| t == tenant.as_str() && *p == purpose)
            .map(|((_, _, id), key)| (id.clone(), Ok(key.clone())))
            .collect())
    }

    fn index_keys(&self, tenant: &TenantId) -> Result<Vec<String>, AuditError> {
        self.lists.fetch_add(1, Ordering::SeqCst);
        if self.fail_list.swap(false, Ordering::SeqCst) {
            return Err(AuditError::Storage("the chain cannot be read".into()));
        }
        let left_out = self.left_out.lock().unwrap().clone();
        Ok(self
            .held
            .lock()
            .unwrap()
            .keys()
            .filter(|(t, p, _)| t == tenant.as_str() && *p == KeyRowPurpose::Index)
            .map(|(_, _, id)| id.clone())
            .filter(|id| left_out.as_ref() != Some(id))
            .collect())
    }
}

/// A hook the store runs once.
pub(super) type RowsHook = Mutex<Option<Box<dyn FnOnce(&MemoryLeaseStore) + Send>>>;

/// The memory store, with switches that fail inserts, spare activations and the next
/// retires, a way to change a row as an attacker with write access to the table would, and
/// hooks run once after the next read of all the rows and at the next spare activation.
#[derive(Default)]
pub(super) struct Rows {
    inner: MemoryLeaseStore,
    fail_insert: AtomicBool,
    fail_activate: AtomicBool,
    pub(super) fail_retires: Mutex<u64>,
    pub(super) changed: Mutex<HashMap<(String, String), KeyRow>>,
    after_rows: RowsHook,
    on_activate: RowsHook,
    /// The rows a read of one row does not find: deleted since.
    pub(super) gone: Mutex<std::collections::HashSet<String>>,
    /// Calls of any method.
    pub(super) calls: AtomicU64,
}

impl Rows {
    fn run(&self, hook: &RowsHook) {
        let hook = hook.lock().unwrap().take();
        if let Some(hook) = hook {
            hook(&self.inner);
        }
    }
}

impl Rows {
    pub(super) fn change(&self, t: &str, row: KeyRow) {
        self.changed
            .lock()
            .unwrap()
            .insert((t.to_owned(), row.id.clone()), row);
    }

    pub(super) fn all(&self, t: &str) -> Vec<KeyRow> {
        self.inner.key_rows(&tenant(t)).unwrap()
    }

    pub(super) fn of(&self, t: &str, purpose: KeyRowPurpose) -> Vec<KeyRow> {
        self.all(t)
            .into_iter()
            .filter(|r| r.purpose == purpose)
            .collect()
    }

    pub(super) fn row(&self, t: &str, id: &str) -> KeyRow {
        self.inner.key_row(&tenant(t), id).unwrap().unwrap()
    }
}

impl KeyRowsIn for Rows {
    fn insert_key_row(&self, tenant: &TenantId, row: &KeyRow) -> Result<bool, AuditError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_insert.load(Ordering::SeqCst) {
            return Err(AuditError::Storage("the test failed the insert".into()));
        }
        self.inner.insert_key_row(tenant, row)
    }

    fn key_row(&self, tenant: &TenantId, id: &str) -> Result<Option<KeyRow>, AuditError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.gone.lock().unwrap().contains(id) {
            return Ok(None);
        }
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
        self.calls.fetch_add(1, Ordering::SeqCst);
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
        drop(changed);
        self.run(&self.after_rows);
        Ok(rows)
    }

    fn activate_spare(
        &self,
        tenant: &TenantId,
        id: &str,
        node: &str,
        epoch: u64,
    ) -> Result<bool, AuditError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.run(&self.on_activate);
        if self.fail_activate.load(Ordering::SeqCst) {
            return Err(AuditError::Storage("the test failed the activation".into()));
        }
        self.inner.activate_spare(tenant, id, node, epoch)
    }

    fn retire_key_row(
        &self,
        tenant: &TenantId,
        id: &str,
        at: OffsetDateTime,
    ) -> Result<bool, AuditError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let fail = {
            let mut left = self.fail_retires.lock().unwrap();
            let fail = *left > 0;
            *left = left.saturating_sub(1);
            fail
        };
        if fail {
            return Err(AuditError::Storage("the test failed the retire".into()));
        }
        self.inner.retire_key_row(tenant, id, at)
    }

    fn retire_spare_row(
        &self,
        tenant: &TenantId,
        id: &str,
        at: OffsetDateTime,
    ) -> Result<bool, AuditError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.retire_spare_row(tenant, id, at)
    }

    fn replace_wrapped_key(
        &self,
        tenant: &TenantId,
        id: &str,
        before: &[u8],
        now: &Rewrapped,
    ) -> Result<bool, AuditError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.replace_wrapped_key(tenant, id, before, now)
    }

    fn values_sealed_at(&self, tenant: &TenantId) -> Result<Option<OffsetDateTime>, AuditError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.values_sealed_at(tenant)
    }
}

/// The fake key service, with more ways to go wrong: unwraps refused while wraps still
/// work, the other way round, unwraps of chosen key ids failed, and another key given back for one key id. It counts
/// its wraps, and keeps the ids of the keys it was asked for.
#[derive(Default)]
pub(super) struct Kek {
    inner: FakeWrapper,
    refuse_unwrap: Mutex<Option<WrapErrorKind>>,
    refuse_wrap: Mutex<Option<WrapErrorKind>>,
    pub(super) refuse_keys: Mutex<HashMap<String, WrapErrorKind>>,
    other_key_for: Mutex<Option<String>>,
    /// Run once inside the next unwrap, with no lock of the fake held, so it may use the ring.
    within_unwrap: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// The same for the next wrap, also one that is refused.
    within_wrap: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// From the next wrap on, unwraps are refused as by a KEK that wrapped none of the keys.
    another_from_next_wrap: AtomicBool,
    wraps: AtomicU64,
    asked: Mutex<Vec<String>>,
}

impl Kek {
    pub(super) fn refuse_wrap(&self, kind: Option<WrapErrorKind>) {
        *self.refuse_wrap.lock().unwrap() = kind;
    }

    pub(super) fn refuse_key(&self, id: &str, kind: WrapErrorKind) {
        self.refuse_keys.lock().unwrap().insert(id.to_owned(), kind);
    }

    pub(super) fn refuse_key_no_more(&self, id: &str) {
        self.refuse_keys.lock().unwrap().remove(id);
    }

    pub(super) fn refuse_unwrap(&self, kind: Option<WrapErrorKind>) {
        *self.refuse_unwrap.lock().unwrap() = kind;
    }

    pub(super) fn give_other_key_for(&self, id: Option<&str>) {
        *self.other_key_for.lock().unwrap() = id.map(str::to_owned);
    }

    pub(super) fn wraps(&self) -> u64 {
        self.wraps.load(Ordering::SeqCst)
    }

    /// How often it was asked for the key `id`.
    pub(super) fn asked_for(&self, id: &str) -> usize {
        let asked = self.asked.lock().unwrap();
        asked.iter().filter(|of| *of == id).count()
    }

    /// Calls of either kind.
    pub(super) fn calls(&self) -> u64 {
        self.wraps() + self.unwraps()
    }
}

impl std::ops::Deref for Kek {
    type Target = FakeWrapper;

    fn deref(&self) -> &FakeWrapper {
        &self.inner
    }
}

impl KeyWrapper for Kek {
    fn backend(&self) -> &'static str {
        self.inner.backend()
    }

    fn key_ref(&self) -> &str {
        self.inner.key_ref()
    }

    fn wrap(
        &self,
        key: &[u8; KEY_LEN],
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Wrapped, WrapError> {
        self.wraps.fetch_add(1, Ordering::SeqCst);
        let hook = self.within_wrap.lock().unwrap().take();
        if let Some(hook) = hook {
            hook();
        }
        if let Some(kind) = *self.refuse_wrap.lock().unwrap() {
            return Err(WrapError::new(kind, "the test refused the wrap"));
        }
        if self.another_from_next_wrap.swap(false, Ordering::SeqCst) {
            self.refuse_unwrap(Some(WrapErrorKind::UnwrapRefused));
        }
        self.inner.wrap(key, ctx, deadline)
    }

    fn unwrap(
        &self,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, WrapError> {
        self.asked.lock().unwrap().push(ctx.key_id().to_owned());
        let mut key = self.inner.unwrap(wrapped, ctx, deadline)?;
        let hook = self.within_unwrap.lock().unwrap().take();
        if let Some(hook) = hook {
            hook();
        }
        if let Some(kind) = *self.refuse_unwrap.lock().unwrap() {
            return Err(WrapError::new(kind, "the test refused the unwrap"));
        }
        if let Some(kind) = self.refuse_keys.lock().unwrap().get(ctx.key_id()) {
            return Err(WrapError::new(*kind, "the test refused this key"));
        }
        if self.other_key_for.lock().unwrap().as_deref() == Some(ctx.key_id()) {
            key[0] ^= 1;
        }
        Ok(key)
    }

    fn rewrap(
        &self,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Wrapped, WrapError> {
        self.inner.rewrap(wrapped, ctx, deadline)
    }
}

/// What every ring of a test shares, as the processes of one deployment share the store,
/// the key service and the chain (each process has its own cache; the tests make a new
/// cache with [`Fx::restart`]).
pub(super) struct Fx {
    pub(super) rows: Arc<Rows>,
    pub(super) wrapper: Arc<Kek>,
    pub(super) clock: Arc<ManualClock>,
    cache_config: CacheConfig,
    pub(super) cache: Arc<KeyCache>,
    pub(super) chain: Arc<Chain>,
    /// Whether the node of every ring stands by: it may not write.
    stands_by: Arc<AtomicBool>,
    /// [`RingParts::first_keys`] of the next ring.
    first_keys: bool,
}

impl Fx {
    pub(super) fn new() -> Self {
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
            stands_by: Arc::default(),
            first_keys: true,
        }
    }

    /// A new cache, as a new process has.
    pub(super) fn restart(&mut self) {
        self.cache = Arc::new(KeyCache::new(self.cache_config, self.clock.clone()));
    }

    /// The KEK works again, and the cache's pause after its last failure is over.
    fn kek_answers_again(&self) {
        self.wrapper.fail_all(None);
        self.wrapper.refuse_unwrap(None);
        self.clock.advance(RETRY_PAUSE);
    }

    /// The wall time now.
    pub(super) fn now(&self) -> OffsetDateTime {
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

    pub(super) fn ring_with(&self, t: &str, node: NodeClaim, config: RingConfig) -> KeyRing {
        let stands_by = self.stands_by.clone();
        KeyRing::new(
            tenant(t),
            RingParts {
                store: self.rows.clone(),
                wrapper: self.wrapper.clone(),
                cache: self.cache.clone(),
                clock: self.clock.clone(),
                chain: self.chain.clone(),
                node,
                first_keys: self.first_keys,
                may_write: Arc::new(move || {
                    if stands_by.load(Ordering::SeqCst) {
                        return Err(AuditError::LeaderFenced { epoch: None });
                    }
                    Ok(())
                }),
                config,
            },
        )
        .unwrap()
    }

    /// A ring of a new process on node `node-a`.
    pub(super) fn ring(&self, t: &str) -> KeyRing {
        self.ring_with(t, node(), RingConfig::default())
    }

    /// Seal `record()` of `t` and write its key records, as the audit writer does when its
    /// batch commits.
    pub(super) fn seal_and_write(&self, ring: &KeyRing, t: &str) -> SealedRecord {
        let sealed = ring.seal_record(&record(t)).unwrap();
        self.chain.write(sealed.key_records());
        ring.confirm_recorded(sealed.key_records());
        sealed
    }
}

pub(super) fn node() -> NodeClaim {
    NodeClaim::for_process("node-a", 7).unwrap()
}

pub(super) fn record(t: &str) -> DecisionRecord {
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

pub(super) fn cell(t: &str) -> Cell<'_> {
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
pub(super) fn past_cache(fx: &Fx) {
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

/// What the metrics show of a ring: no number of index keys before the chain was read, which is
/// not "none", and the keys once they are made.
#[test]
fn a_ring_counts_the_index_keys_once_the_chain_was_read() {
    let fx = Fx::new();
    fx.seal_and_write(&fx.ring(ACME), ACME);
    let ring = fx.ring(ACME);
    let used = ring.in_use();
    assert_eq!((used.dek, used.index, used.index_keys), (None, None, None));
    ring.count_index_keys().unwrap();
    assert_eq!(ring.in_use().index_keys, Some(1));
    fx.seal_and_write(&ring, ACME);
    let used = ring.in_use();
    assert!(used.dek.is_some_and(|(_, seals)| seals > 0), "{used:?}");
    assert!(used.index.is_some(), "{used:?}");
    assert_eq!(used.index_keys, Some(1), "it goes on with the one it found");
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

    // The key is given back: a new DEK, never the dropped one, once the back-off the
    // refused wrap set has passed.
    fx.wrapper.fail_tenant(ACME, None);
    fx.clock.advance(MAKE_BACKOFF);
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
            max_opened_keys: 1,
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
            may_write: Arc::new(|| Ok(())),
            first_keys: true,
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
pub(super) fn planted_row(
    purpose: KeyRowPurpose,
    node: &NodeClaim,
    created_at: OffsetDateTime,
) -> KeyRow {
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
fn keys_that_left_the_cache_are_asked_for_again_not_made_anew() {
    let mut fx = Fx::with_cache(CacheConfig::new(300, 900, 5).unwrap());
    let config = RingConfig {
        max_opened_keys: 2,
        ..RingConfig::default()
    };
    let ring = fx.ring_with(ACME, node(), config);
    let cache = fx.cache.clone();
    let dek = dek_of(&fx.seal_and_write(&ring, ACME));
    fx.clock.advance(RingConfig::default().dek_max_age / 2);
    ring.maintain().unwrap();
    let spare = ring.spare_dek().unwrap();
    // Three other processes seal; this process's cache is then asked for their DEKs, which
    // pushes out none of the ring's own.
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
    ring.seal_record(&record(ACME)).unwrap();
    assert_eq!(fx.wrapper.unwraps(), unwraps);
    cache.forget_tenant(ACME);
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
    let mut fx = Fx::with_cache(CacheConfig::new(300, 900, 5).unwrap());
    let config = RingConfig {
        max_opened_keys: 2,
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
    let fx = Fx::with_cache(CacheConfig::new(300, 900, 5).unwrap());
    let parts = |max_opened_keys| RingParts {
        store: fx.rows.clone(),
        wrapper: fx.wrapper.clone(),
        cache: fx.cache.clone(),
        clock: fx.clock.clone(),
        chain: fx.chain.clone(),
        node: node(),
        may_write: Arc::new(|| Ok(())),
        first_keys: true,
        config: RingConfig {
            max_opened_keys,
            ..RingConfig::default()
        },
    };
    for refused in [1, 3] {
        assert!(matches!(
            KeyRing::new(tenant(ACME), parts(refused)),
            Err(RingError::Invalid(_))
        ));
    }
    KeyRing::new(tenant(ACME), parts(2)).unwrap();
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

/// The key service gives a key for the newest data key's row, and it is not the one the chain vouches for:
/// no other is made beside it.
#[test]
fn no_key_is_made_beside_a_data_key_row_with_another_key() {
    let mut fx = Fx::new();
    let sealed = fx.seal_and_write(&fx.ring(ACME), ACME);
    let id = dek_of(&sealed);
    let ctx = WrapContext::new(ACME, &id, KeyPurpose::Dek).unwrap();
    let mut other = [0u8; 32];
    other[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    let soon = Instant::now() + Duration::from_secs(5);
    let wrapped = fx.wrapper.wrap(&other, &ctx, soon).unwrap();
    let mut row = fx.rows.row(ACME, &id);
    row.wrapped = wrapped.as_bytes().to_vec();
    fx.rows.change(ACME, row);
    fx.restart();
    let before = (fx.rows.all(ACME).len(), fx.wrapper.wraps());
    let err = fx
        .ring(ACME)
        .seal_record(&record(ACME))
        .map(drop)
        .unwrap_err();
    assert!(matches!(err, RingError::CommitmentMismatch(_)), "{err:?}");
    assert_eq!((fx.rows.all(ACME).len(), fx.wrapper.wraps()), before);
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
    // The DEK is used up: a new one. Later the DEK alone is asked for again, so the index key
    // was asked for longer ago.
    let second = fx.seal_and_write(&ring, ACME);
    assert_ne!(dek_of(&second), dek_of(&first));
    fx.clock.advance(Duration::from_secs(200));
    let row = fx.rows.row(ACME, &dek_of(&second));
    let ctx = WrapContext::new(ACME, &row.id, KeyPurpose::Dek).unwrap();
    let wrapped = Wrapped::new(row.kek_version, row.wrapped);
    let soon = Instant::now() + Duration::from_secs(5);
    fx.cache
        .unwrap_anew(&*fx.wrapper, &wrapped, &ctx, soon)
        .unwrap();
    fx.clock.advance(Duration::from_secs(150));
    fx.wrapper
        .fail_tenant(ACME, Some(WrapErrorKind::KeyDisabled));
    assert!(matches!(
        ring.open_record(second.envelope()),
        Err(RingError::Withdrawn(_))
    ));
}

// ---------------------------------------------------------------------------------------
// The KEK out of reach past the cache's bound, a KEK that does not give keys back, a forget
// while an operation runs, and the spare as it is taken into use.

/// A ring with an active DEK, a spare, its index key and one opened DEK of another process.
fn full_ring(fx: &mut Fx) -> (Arc<KeyRing>, SealedRecord, SealedRecord) {
    let other = fx.ring(ACME);
    let theirs = fx.seal_and_write(&other, ACME);
    drop(other);
    fx.restart();
    let ring = Arc::new(fx.ring(ACME));
    let ours = fx.seal_and_write(&ring, ACME);
    fx.clock.advance(RingConfig::default().dek_max_age / 2);
    assert!(ring.maintain().unwrap().spare_made);
    ring.open_record(theirs.envelope()).unwrap();
    let held = ring.held_for_tests();
    assert!(held.active.is_some() && held.spare.is_some() && held.index.is_some());
    assert_eq!(held.opened, [dek_of(&theirs)]);
    (ring, ours, theirs)
}

#[test]
fn an_outage_past_the_cache_bound_drops_every_key_the_ring_holds() {
    let mut fx = Fx::new();
    let (ring, _, _) = full_ring(&mut fx);
    let held = ring.held_for_tests();
    fx.wrapper.fail_all(Some(WrapErrorKind::Unavailable));
    // Within `max_unavailable_seconds` (900) the timer keeps every key.
    fx.clock.advance(Duration::from_secs(600));
    ring.maintain().unwrap();
    assert_eq!(ring.held_for_tests(), held);
    // Past it, the timer drops them all, with no seal or open to ask.
    fx.clock.advance(Duration::from_secs(400));
    assert!(matches!(ring.maintain(), Err(RingError::Unavailable(_))));
    assert_eq!(ring.held_for_tests(), HeldView::default());
    // The sealing DEKs' rows are retired; the index key's row is kept, to be read again.
    let state = |id: &Option<String>| fx.rows.row(ACME, id.as_deref().unwrap()).state;
    assert_eq!(state(&held.active), KeyRowState::Retired);
    assert_eq!(state(&held.spare), KeyRowState::Retired);
    assert_eq!(state(&held.index), KeyRowState::Active);
}

#[test]
fn after_an_outage_past_the_bound_the_next_seal_makes_a_new_dek_and_reads_the_index_key_again() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    let first = fx.seal_and_write(&ring, ACME);
    fx.wrapper.fail_all(Some(WrapErrorKind::Unavailable));
    fx.clock.advance(Duration::from_secs(1000));
    // A value seal asks for the DEK alone, and drops it.
    assert!(matches!(
        ring.seal_value(&cell(ACME), b"value"),
        Err(RingError::Unavailable(_))
    ));
    assert_eq!(ring.active_dek(), None);
    assert_eq!(
        fx.rows.row(ACME, &dek_of(&first)).state,
        KeyRowState::Retired
    );
    assert!(matches!(
        ring.seal_record(&record(ACME)),
        Err(RingError::Unavailable(_))
    ));
    assert_eq!(ring.held_for_tests(), HeldView::default());
    // The KEK answers again: a new DEK, the same index key read from its row, and what was
    // sealed before still opens.
    fx.kek_answers_again();
    let after = fx.seal_and_write(&ring, ACME);
    assert_ne!(dek_of(&after), dek_of(&first));
    assert_eq!(index_of(&after), index_of(&first));
    assert_eq!(after.key_records().len(), 1, "only the new DEK's record");
    ring.open_record(first.envelope()).unwrap();
}

#[test]
fn an_idle_ring_whose_timer_runs_keeps_its_keys_while_the_kek_answers() {
    let mut fx = Fx::new();
    let (ring, ours, theirs) = full_ring(&mut fx);
    let held = ring.held_for_tests();
    let rows = fx.rows.all(ACME);
    for _ in 0..10 {
        fx.clock.advance(Duration::from_secs(1000));
        ring.maintain().unwrap();
    }
    let now = ring.held_for_tests();
    assert_eq!(
        (&now.active, &now.spare, &now.index),
        (&held.active, &held.spare, &held.index)
    );
    assert!(
        now.opened.is_empty(),
        "an opened key the cache let go of is dropped, with no call"
    );
    assert!(fx.rows.all(ACME) == rows, "no row made or retired");
    let sealed = fx.seal_and_write(&ring, ACME);
    assert_eq!(dek_of(&sealed), dek_of(&ours));
    assert!(sealed.key_records().is_empty());
    ring.open_record(theirs.envelope()).unwrap();
}

#[test]
fn an_outage_within_the_cache_bound_keeps_the_same_keys_for_every_use() {
    let mut fx = Fx::new();
    let (ring, ours, theirs) = full_ring(&mut fx);
    let held = ring.held_for_tests();
    let rows = fx.rows.all(ACME).len();
    fx.wrapper.fail_all(Some(WrapErrorKind::Unavailable));
    fx.clock.advance(Duration::from_secs(600));
    assert_eq!(dek_of(&fx.seal_and_write(&ring, ACME)), dek_of(&ours));
    ring.seal_value(&cell(ACME), b"value").unwrap();
    ring.open_record(theirs.envelope()).unwrap();
    ring.maintain().unwrap();
    assert_eq!(ring.held_for_tests(), held);
    // The KEK answers again after the bound: the same keys, asked for again.
    fx.wrapper.fail_all(None);
    fx.clock.advance(Duration::from_secs(600));
    assert_eq!(dek_of(&fx.seal_and_write(&ring, ACME)), dek_of(&ours));
    ring.maintain().unwrap();
    assert_eq!(
        (ring.active_dek(), ring.spare_dek()),
        (held.active, held.spare)
    );
    assert_eq!(fx.rows.all(ACME).len(), rows, "no key made");
}

#[test]
fn a_kek_that_wraps_but_does_not_unwrap_costs_one_call_per_back_off_and_no_row() {
    // A DEK: the ring seals twice, then its DEK is at its limit and the next is made.
    let fx = Fx::new();
    let config = RingConfig {
        max_seals_per_dek: 2,
        ..RingConfig::default()
    };
    let ring = fx.ring_with(ACME, node(), config);
    fx.seal_and_write(&ring, ACME);
    fx.seal_and_write(&ring, ACME);
    fx.wrapper.refuse_unwrap(Some(WrapErrorKind::Unavailable));
    let (rows, calls) = (fx.rows.all(ACME).len(), fx.wrapper.calls());
    for _ in 0..20 {
        assert!(matches!(
            ring.seal_record(&record(ACME)),
            Err(RingError::Unavailable(_))
        ));
        ring.maintain().unwrap();
    }
    assert_eq!(
        fx.rows.all(ACME).len(),
        rows,
        "no row of a key that is not used"
    );
    assert_eq!(fx.wrapper.calls(), calls + 2, "one wrap and one unwrap");
    // After the back-off, one more try.
    fx.clock.advance(MAKE_BACKOFF);
    for _ in 0..20 {
        assert!(ring.seal_record(&record(ACME)).is_err());
    }
    assert_eq!(fx.rows.all(ACME).len(), rows);
    assert_eq!(
        fx.wrapper.calls(),
        calls + 3,
        "asked before a key is wrapped"
    );
    let deks = fx.rows.of(ACME, KeyRowPurpose::Dek);
    assert!(
        deks.iter().all(|r| r.state == KeyRowState::Retired),
        "no row is left for a key nothing uses"
    );
    // The KEK gives keys back again: the next seal after the back-off works.
    fx.wrapper.refuse_unwrap(None);
    assert!(ring.seal_record(&record(ACME)).is_err());
    fx.clock.advance(MAKE_BACKOFF);
    fx.seal_and_write(&ring, ACME);

    // An index key, the first key a new ring makes.
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    fx.wrapper.refuse_unwrap(Some(WrapErrorKind::Unavailable));
    for _ in 0..20 {
        assert!(ring.seal_record(&record(ACME)).is_err());
    }
    let rows = fx.rows.all(ACME);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].state, KeyRowState::Retired);
    assert_eq!(fx.wrapper.calls(), 2);
}

/// Forget the ring on the `n`th call to the KEK from now (counting from 1).
fn forget_on_call(fx: &Fx, ring: &Arc<KeyRing>, n: u64) {
    let weak = Arc::downgrade(ring);
    let calls = AtomicU64::new(0);
    fx.wrapper.on_unwrap(Some(Box::new(move || {
        if calls.fetch_add(1, Ordering::SeqCst) + 1 == n {
            if let Some(ring) = weak.upgrade() {
                ring.forget();
            }
        }
    })));
}

#[test]
fn a_forget_during_a_call_to_the_kek_keeps_no_key_under_the_new_handle() {
    let fx = Fx::new();
    let ring = Arc::new(fx.ring(ACME));
    let first = fx.seal_and_write(&ring, ACME);
    // Idle past the bound: the next use asks the KEK, and the ring is forgotten meanwhile.
    fx.clock.advance(Duration::from_secs(1000));
    forget_on_call(&fx, &ring, 1);
    let rows = fx.rows.all(ACME).len();
    let lookups = fx.chain.lookups.load(Ordering::SeqCst);
    assert!(matches!(
        ring.seal_record(&record(ACME)),
        Err(RingError::Dropped)
    ));
    fx.wrapper.on_unwrap(None);
    assert_eq!(ring.held_for_tests(), HeldView::default());
    assert_eq!(fx.rows.all(ACME).len(), rows, "no key made");
    assert_eq!(
        fx.chain.lookups.load(Ordering::SeqCst),
        lookups,
        "no index row read after the forget"
    );
    assert_eq!(
        fx.rows.row(ACME, &dek_of(&first)).state,
        KeyRowState::Retired
    );
}

/// A ring with a spare whose active DEK is at its limit, so the next seal takes the spare.
fn spare_due_at_next_seal(fx: &Fx, ring: &KeyRing) -> String {
    fx.seal_and_write(ring, ACME);
    fx.clock.advance(RingConfig::default().dek_max_age / 2);
    ring.maintain().unwrap();
    ring.set_active_seals_used_for_tests(RingConfig::default().max_seals_per_dek);
    ring.spare_dek().unwrap()
}

#[test]
fn a_forget_while_the_spare_is_taken_into_use_installs_nothing_and_retires_it() {
    let fx = Fx::new();
    let ring = Arc::new(fx.ring(ACME));
    let spare = spare_due_at_next_seal(&fx, &ring);
    past_cache(&fx);
    // The index key is asked for first, then the spare.
    forget_on_call(&fx, &ring, 2);
    let rows = fx.rows.all(ACME).len();
    assert!(matches!(
        ring.seal_record(&record(ACME)),
        Err(RingError::Dropped)
    ));
    fx.wrapper.on_unwrap(None);
    assert_eq!(ring.held_for_tests(), HeldView::default());
    assert_eq!(fx.rows.row(ACME, &spare).state, KeyRowState::Retired);
    assert_eq!(fx.rows.all(ACME).len(), rows, "no key made");
}

#[test]
fn a_store_fault_as_the_spare_is_taken_into_use_keeps_the_spare() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    let spare = spare_due_at_next_seal(&fx, &ring);
    fx.rows.fail_activate.store(true, Ordering::SeqCst);
    assert!(matches!(
        ring.seal_record(&record(ACME)),
        Err(RingError::Store(_))
    ));
    assert_eq!(ring.spare_dek().as_deref(), Some(spare.as_str()));
    assert_eq!(fx.rows.row(ACME, &spare).state, KeyRowState::Spare);
    fx.rows.fail_activate.store(false, Ordering::SeqCst);
    let sealed = fx.seal_and_write(&ring, ACME);
    assert_eq!(dek_of(&sealed), spare);
    assert_eq!(fx.rows.row(ACME, &spare).state, KeyRowState::Active);
}

#[test]
fn a_spare_that_leaves_the_cache_as_it_is_taken_into_use_is_retired() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    let spare = spare_due_at_next_seal(&fx, &ring);
    let cache = fx.cache.clone();
    *ring.hooks.before_activate.lock().unwrap() = Some(Box::new(move || {
        cache.forget_tenant(ACME);
    }));
    let sealed = fx.seal_and_write(&ring, ACME);
    assert!(ring.hooks.before_activate.lock().unwrap().is_none());
    assert_ne!(dek_of(&sealed), spare);
    assert_eq!(fx.rows.row(ACME, &spare).state, KeyRowState::Retired);
    assert_eq!(ring.spare_dek(), None);
}

#[test]
fn a_spares_key_record_is_dated_when_it_is_taken_into_use() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    let spare = spare_due_at_next_seal(&fx, &ring);
    fx.clock.advance(Duration::from_secs(3600));
    let at = fx.now();
    let sealed = fx.seal_and_write(&ring, ACME);
    assert_eq!(dek_of(&sealed), spare);
    let made = sealed
        .key_records()
        .iter()
        .find(|r| r.key_id == spare)
        .unwrap()
        .made_at;
    assert_eq!(made, at);
    assert!(fx.rows.row(ACME, &spare).created_at < at);
}

/// Drop the tenant's keys from the cache in each of the next `n` refreshes of the ring,
/// between the cache's answer and the check of the handle.
fn drop_in_refreshes(ring: &Arc<KeyRing>, cache: Arc<KeyCache>, n: usize) {
    if n == 0 {
        return;
    }
    let weak = Arc::downgrade(ring);
    *ring.hooks.after_unwrap.lock().unwrap() = Some(Box::new(move || {
        cache.forget_tenant(ACME);
        if let Some(ring) = weak.upgrade() {
            drop_in_refreshes(&ring, cache, n - 1);
        }
    }));
}

#[test]
fn a_key_dropped_from_the_cache_within_a_refresh_is_asked_for_once_more() {
    let fx = Fx::new();
    let ring = Arc::new(fx.ring(ACME));
    let dek = dek_of(&fx.seal_and_write(&ring, ACME));
    let rows = fx.rows.all(ACME).len();
    drop_in_refreshes(&ring, fx.cache.clone(), 1);
    let value = ring.seal_value(&cell(ACME), b"value").unwrap();
    assert_eq!(value.envelope.dek(), dek);
    assert_eq!(fx.rows.row(ACME, &dek).state, KeyRowState::Active);
    assert_eq!(fx.rows.all(ACME).len(), rows, "no key made");
    // Dropped in both tries: this seal fails and the DEK is kept, since the KEK gave it back.
    drop_in_refreshes(&ring, fx.cache.clone(), 2);
    assert!(matches!(
        ring.seal_value(&cell(ACME), b"value"),
        Err(RingError::NotKept)
    ));
    assert_eq!(fx.rows.row(ACME, &dek).state, KeyRowState::Active);
    let value = ring.seal_value(&cell(ACME), b"value").unwrap();
    assert_eq!(value.envelope.dek(), dek);
    assert_eq!(fx.rows.all(ACME).len(), rows, "no key made");
}

#[test]
fn an_open_never_lets_go_of_the_rings_own_dek() {
    let fx = Fx::new();
    let ring = Arc::new(fx.ring(ACME));
    let sealed = fx.seal_and_write(&ring, ACME);
    let dek = dek_of(&sealed);
    let value = ring.seal_value(&cell(ACME), b"value").unwrap();
    // Dropped in both tries of the DEK's refresh: the open reads the key from its row.
    drop_in_refreshes(&ring, fx.cache.clone(), 2);
    ring.open_record(sealed.envelope()).unwrap();
    assert_eq!(ring.active_dek().as_deref(), Some(dek.as_str()));
    assert_eq!(ring.held_for_tests().opened, std::slice::from_ref(&dek));
    assert_eq!(fx.rows.row(ACME, &dek).state, KeyRowState::Active);
    // The KEK gives back another key for it: the open fails, and the DEK is still held.
    fx.clock.advance(Duration::from_secs(1000));
    fx.wrapper.give_other_key_for(Some(&dek));
    assert!(matches!(
        ring.open_value(&cell(ACME), &value.envelope),
        Err(RingError::CommitmentMismatch(_))
    ));
    assert_eq!(ring.active_dek().as_deref(), Some(dek.as_str()));
    assert_eq!(fx.rows.row(ACME, &dek).state, KeyRowState::Active);
    // The next seal lets it go.
    assert!(matches!(
        ring.seal_value(&cell(ACME), b"value"),
        Err(RingError::CommitmentMismatch(_))
    ));
    assert_eq!(ring.active_dek(), None);
    assert_eq!(fx.rows.row(ACME, &dek).state, KeyRowState::Retired);
}

#[test]
fn a_kept_key_the_kek_gives_back_as_another_is_let_go_and_its_row_retired() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    let dek = dek_of(&fx.seal_and_write(&ring, ACME));
    fx.clock.advance(Duration::from_secs(1000));
    fx.wrapper.give_other_key_for(Some(&dek));
    assert!(matches!(
        ring.seal_value(&cell(ACME), b"value"),
        Err(RingError::CommitmentMismatch(_))
    ));
    assert_eq!(ring.active_dek(), None);
    assert_eq!(fx.rows.row(ACME, &dek).state, KeyRowState::Retired);
}

/// The smallest cache the ring works with: its own three keys and the two of one open. A config
/// asks for more, so that a page of the audit log has room beside them.
const SMALLEST_CACHE: usize = RESERVED_KEYS + 2;

/// The setting at the smallest cache: `max_cached_keys` less the ring's own keys.
fn at_the_smallest_cache() -> RingConfig {
    RingConfig {
        max_opened_keys: SMALLEST_CACHE - RESERVED_KEYS,
        ..RingConfig::default()
    }
}

fn three_records_under_keys_of_their_own(fx: &mut Fx) -> Vec<SealedRecord> {
    records_under_keys_of_their_own(fx, 3, at_the_smallest_cache())
}

/// Records of `n` other processes, each under a DEK and an index key of its own, then a
/// new process whose ring makes its own index key too.
fn records_under_keys_of_their_own(fx: &mut Fx, n: usize, config: RingConfig) -> Vec<SealedRecord> {
    let retire_index_rows = |fx: &Fx| {
        for row in fx.rows.of(ACME, KeyRowPurpose::Index) {
            fx.rows
                .inner
                .retire_key_row(&tenant(ACME), &row.id, fx.now())
                .unwrap();
        }
    };
    let mut out = Vec::new();
    for _ in 0..n {
        retire_index_rows(fx);
        fx.restart();
        let other = fx.ring_with(ACME, node(), config);
        out.push(fx.seal_and_write(&other, ACME));
    }
    retire_index_rows(fx);
    fx.restart();
    out
}

#[test]
fn at_the_smallest_cache_an_open_of_two_keys_from_rows_leaves_the_rings_own_in_the_cache() {
    let mut fx = Fx::with_cache(CacheConfig::new(300, 900, SMALLEST_CACHE).unwrap());
    let theirs = three_records_under_keys_of_their_own(&mut fx);
    let ring = fx.ring_with(ACME, node(), at_the_smallest_cache());
    fx.seal_and_write(&ring, ACME);
    fx.clock.advance(RingConfig::default().dek_max_age / 2);
    assert!(ring.maintain().unwrap().spare_made);
    let unwraps = fx.wrapper.unwraps();
    ring.open_record(theirs[0].envelope()).unwrap();
    assert_eq!(fx.wrapper.unwraps(), unwraps + 2, "the open read two keys");
    ring.seal_value(&cell(ACME), b"value").unwrap();
    fx.seal_and_write(&ring, ACME);
    ring.maintain().unwrap();
    assert_eq!(
        fx.wrapper.unwraps(),
        unwraps + 2,
        "the ring's own keys stayed in the cache"
    );
}

#[test]
fn at_the_smallest_cache_three_overlapping_opens_of_keys_from_rows_all_open() {
    let mut fx = Fx::with_cache(CacheConfig::new(300, 900, SMALLEST_CACHE).unwrap());
    let theirs = three_records_under_keys_of_their_own(&mut fx);
    let ring = Arc::new(fx.ring_with(ACME, node(), at_the_smallest_cache()));
    fx.seal_and_write(&ring, ACME);
    ring.maintain().unwrap();
    // The first open has its keys when the other two run to their end.
    let (r, b, c) = (ring.clone(), theirs[1].clone(), theirs[2].clone());
    *ring.hooks.before_use.lock().unwrap() = Some(Box::new(move || {
        r.open_record(b.envelope()).unwrap();
        r.open_record(c.envelope()).unwrap();
    }));
    ring.open_record(theirs[0].envelope()).unwrap();
    assert!(ring.hooks.before_use.lock().unwrap().is_none());
    for _ in 0..3 {
        for t in &theirs {
            ring.open_record(t.envelope()).unwrap();
        }
    }
}

#[test]
fn the_index_search_tries_at_most_eight_rows() {
    for (planted, new_key) in [
        (MAX_INDEX_CANDIDATES - 1, false),
        (MAX_INDEX_CANDIDATES, true),
    ] {
        let mut fx = Fx::new();
        let first = fx.ring(ACME);
        let ix = index_of(&fx.seal_and_write(&first, ACME));
        drop(first);
        // Rows no chain record vouches for, newer than the real key, dated now.
        fx.clock.advance(Duration::from_secs(60));
        for _ in 0..planted {
            let row = planted_row(KeyRowPurpose::Index, &node(), fx.now());
            assert!(fx.rows.insert_key_row(&tenant(ACME), &row).unwrap());
        }
        fx.restart();
        let ring = fx.ring(ACME);
        let sealed = fx.seal_and_write(&ring, ACME);
        assert_eq!(index_of(&sealed) != ix, new_key, "{planted} rows planted");
    }
}

#[test]
fn an_index_row_dated_up_to_the_skew_ahead_is_still_tried() {
    for (ahead, kept) in [(299, true), (301, false)] {
        let mut fx = Fx::new();
        let first = fx.ring(ACME);
        let ix = index_of(&fx.seal_and_write(&first, ACME));
        drop(first);
        let mut row = fx.rows.row(ACME, &ix);
        row.created_at = fx.now() + Duration::from_secs(ahead);
        fx.rows.change(ACME, row);
        fx.restart();
        let ring = fx.ring(ACME);
        let sealed = fx.seal_and_write(&ring, ACME);
        assert_eq!(index_of(&sealed) == ix, kept, "{ahead} s ahead");
    }
}

#[test]
fn a_dek_row_dated_up_to_the_skew_ahead_stops_the_timed_spare() {
    for (ahead, made) in [(299, false), (301, true)] {
        let fx = Fx::new();
        let claim = node();
        let row = planted_row(
            KeyRowPurpose::Dek,
            &claim,
            fx.now() + Duration::from_secs(ahead),
        );
        assert!(fx.rows.insert_key_row(&tenant(ACME), &row).unwrap());
        let ring = fx.ring_with(ACME, claim, RingConfig::default());
        assert_eq!(ring.maintain().unwrap().spare_made, made, "{ahead} s ahead");
    }
}

#[test]
fn a_forget_drops_every_key_and_retires_the_sealing_rows() {
    let mut fx = Fx::new();
    let (ring, ours, theirs) = full_ring(&mut fx);
    let held = ring.held_for_tests();
    assert!(fx.cache.cached_keys(ACME) > 0);
    ring.forget();
    assert_eq!(ring.held_for_tests(), HeldView::default());
    assert_eq!(
        fx.cache.cached_keys(ACME),
        0,
        "the tenant's cache is forgotten too"
    );
    let state = |id: &str| fx.rows.row(ACME, id).state;
    assert_eq!(state(held.active.as_deref().unwrap()), KeyRowState::Retired);
    assert_eq!(state(held.spare.as_deref().unwrap()), KeyRowState::Retired);
    assert_eq!(state(held.index.as_deref().unwrap()), KeyRowState::Active);
    assert_eq!(
        state(&dek_of(&theirs)),
        KeyRowState::Active,
        "not this ring's"
    );
    let after = fx.seal_and_write(&ring, ACME);
    assert_ne!(dek_of(&after), dek_of(&ours));
    assert_eq!(index_of(&after), index_of(&ours));
    ring.open_record(ours.envelope()).unwrap();
}

#[test]
fn a_spare_whose_row_cannot_be_retired_is_still_let_go() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    assert!(ring.maintain().unwrap().spare_made);
    let spare = ring.spare_dek().unwrap();
    fx.clock.advance(RingConfig::default().dek_max_age);
    // The ring's own retire of the spare fails; the timer's pass over the rows retires it.
    *fx.rows.fail_retires.lock().unwrap() = 1;
    let done = ring.maintain().unwrap();
    assert_eq!((done.retired, done.spare_made), (1, true));
    assert_ne!(ring.spare_dek().as_deref(), Some(spare.as_str()));
    assert_eq!(fx.rows.row(ACME, &spare).state, KeyRowState::Retired);
    // A forget whose retires fail still drops the keys; the rows stay as they were.
    let held = ring.held_for_tests();
    *fx.rows.fail_retires.lock().unwrap() = 10;
    ring.forget();
    assert_eq!(ring.held_for_tests(), HeldView::default());
    let row = fx.rows.row(ACME, held.spare.as_deref().unwrap());
    assert_eq!(row.state, KeyRowState::Spare);
}

#[test]
fn a_key_made_while_the_ring_is_forgotten_is_not_kept_and_its_row_is_retired() {
    // The index key (the first call to the KEK, its unwrap back), then the DEK (the third: the
    // second holds the KEK to the index key), then a spare the timer makes.
    for (call, purpose, maintain) in [
        (1, KeyRowPurpose::Index, false),
        (3, KeyRowPurpose::Dek, false),
        (1, KeyRowPurpose::Dek, true),
    ] {
        let fx = Fx::new();
        let ring = Arc::new(fx.ring(ACME));
        forget_on_call(&fx, &ring, call);
        let out = if maintain {
            ring.maintain().map(|_| ())
        } else {
            ring.seal_record(&record(ACME)).map(|_| ())
        };
        fx.wrapper.on_unwrap(None);
        assert!(matches!(out, Err(RingError::Dropped)), "{purpose:?}");
        assert_eq!(ring.held_for_tests(), HeldView::default());
        let made = fx.rows.of(ACME, purpose).pop().unwrap();
        assert_eq!(made.state, KeyRowState::Retired, "{purpose:?}");
    }
}

// ---------------------------------------------------------------------------------------
// The cache's bound from the last good answer, a forget after the keys are checked, the
// back-off, keys read from rows that the KEK refuses, and the spare under a forget.

/// Records of `n` other processes, each under a DEK of its own and the index key they share.
fn records_of_other_processes(fx: &mut Fx, n: usize) -> Vec<SealedRecord> {
    let mut out = Vec::new();
    for _ in 0..n {
        fx.restart();
        let other = fx.ring_with(ACME, node(), at_the_smallest_cache());
        out.push(fx.seal_and_write(&other, ACME));
    }
    fx.restart();
    out
}

#[test]
fn one_failed_call_for_a_key_that_left_the_cache_keeps_the_key() {
    let mut fx = Fx::with_cache(CacheConfig::new(300, 900, SMALLEST_CACHE).unwrap());
    let theirs = records_of_other_processes(&mut fx, 4);
    let ring = fx.ring_with(ACME, node(), at_the_smallest_cache());
    let dek = dek_of(&fx.seal_and_write(&ring, ACME));
    // Opens of four DEKs read from rows leave the ring's own DEK in the cache, which then loses it.
    for t in &theirs {
        ring.open_record(t.envelope()).unwrap();
    }
    ring.seal_value(&cell(ACME), b"value").unwrap();
    fx.cache.forget_tenant(ACME);
    let held = ring.held_for_tests();
    let rows = fx.rows.all(ACME);
    // One call to the KEK fails, well within `max_unavailable_seconds` of its last answer.
    fx.wrapper.fail_all(Some(WrapErrorKind::Unavailable));
    let unwraps = fx.wrapper.unwraps();
    assert!(matches!(
        ring.seal_value(&cell(ACME), b"value"),
        Err(RingError::Unavailable(_))
    ));
    assert!(fx.wrapper.unwraps() > unwraps, "the DEK was asked for");
    assert!(matches!(ring.maintain(), Err(RingError::Unavailable(_))));
    assert_eq!(ring.active_dek().as_deref(), Some(dek.as_str()));
    assert_eq!(ring.held_for_tests().index, held.index);
    assert!(fx.rows.all(ACME) == rows, "no row made or retired");
    // The next good call seals under the same DEK.
    fx.kek_answers_again();
    assert_eq!(
        ring.seal_value(&cell(ACME), b"value")
            .unwrap()
            .envelope
            .dek(),
        dek
    );
    assert_eq!(dek_of(&fx.seal_and_write(&ring, ACME)), dek);
    assert_eq!(fx.rows.row(ACME, &dek).state, KeyRowState::Active);
    assert_eq!(fx.rows.all(ACME).len(), rows.len(), "no key made");
}

/// The cache's pause after a failed unwrap does not cost a new key: the wrap that worked
/// shows that the KEK answers, so the key is asked for back at once.
#[test]
fn a_new_key_is_had_back_although_an_unwrap_failed_just_before() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    fx.wrapper.fail_all(Some(WrapErrorKind::Unavailable));
    let ctx = WrapContext::new(ACME, "dek-1", KeyPurpose::Dek).unwrap();
    let (none, soon) = (
        Wrapped::new(1, vec![0; 60]),
        Instant::now() + Duration::from_secs(5),
    );
    let failed = fx.cache.unwrap(&*fx.wrapper, &none, &ctx, soon);
    assert!(failed.is_err());
    fx.wrapper.fail_all(None);
    // In the pause: a value seal makes a DEK.
    let sealed = ring.seal_value(&cell(ACME), b"value").unwrap();
    let id = sealed.key_records[0].key_id.clone();
    assert_eq!(ring.active_dek(), Some(id.clone()));
    assert_eq!(fx.rows.row(ACME, &id).state, KeyRowState::Active);
}

/// In the pause after a failure the KEK is not asked whether it has the store's keys either, so
/// no key is made then.
#[test]
fn the_pause_after_a_failure_holds_for_the_question_before_a_new_key() {
    let mut fx = Fx::new();
    let theirs = records_of_other_processes(&mut fx, 1);
    let ring = fx.ring(ACME);
    fx.wrapper.fail_all(Some(WrapErrorKind::Unavailable));
    assert!(ring.open_record(theirs[0].envelope()).is_err());
    fx.wrapper.fail_all(None);
    let calls = fx.wrapper.calls();
    for _ in 0..3 {
        let e = ring
            .seal_value(&cell(ACME), b"value")
            .map(drop)
            .unwrap_err();
        assert!(matches!(e, RingError::Unavailable(_)), "{e:?}");
    }
    assert_eq!(fx.wrapper.calls(), calls);
    fx.clock.advance(MAKE_BACKOFF);
    ring.seal_value(&cell(ACME), b"value").unwrap();
}

/// A minute of an outage with ten opens and seals a second makes one call per pause, not one
/// per use.
#[test]
fn an_outage_does_not_turn_every_use_into_a_call() {
    let mut fx = Fx::new();
    let (ring, ours, theirs) = full_ring(&mut fx);
    fx.wrapper.fail_all(Some(WrapErrorKind::CredentialRefused));
    past_cache(&fx);
    let calls = fx.wrapper.calls();
    for _ in 0..600 {
        ring.seal_value(&cell(ACME), b"value").unwrap();
        ring.open_record(ours.envelope()).unwrap();
        ring.open_record(theirs.envelope()).unwrap();
        fx.clock.advance(Duration::from_millis(100));
    }
    assert_eq!(fx.wrapper.calls() - calls, 60 / RETRY_PAUSE.as_secs());
}

#[test]
fn the_cache_bound_runs_from_the_kek_s_last_good_answer() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    let dek = dek_of(&fx.seal_and_write(&ring, ACME));
    // A good answer at 600 s, then the key leaves the cache and the KEK goes away.
    fx.clock.advance(Duration::from_secs(600));
    ring.seal_value(&cell(ACME), b"value").unwrap();
    fx.cache.forget_tenant(ACME);
    fx.wrapper.fail_all(Some(WrapErrorKind::Unavailable));
    // At 1000 s the key is older than the bound but its last answer is not: kept.
    fx.clock.advance(Duration::from_secs(400));
    assert!(matches!(
        ring.seal_value(&cell(ACME), b"value"),
        Err(RingError::Unavailable(_))
    ));
    assert_eq!(ring.active_dek().as_deref(), Some(dek.as_str()));
    assert_eq!(fx.rows.row(ACME, &dek).state, KeyRowState::Active);
    // At 1500 s the last answer is 900 s old: the key is let go and its row retired.
    fx.clock.advance(Duration::from_secs(500));
    assert!(matches!(
        ring.seal_value(&cell(ACME), b"value"),
        Err(RingError::Unavailable(_))
    ));
    assert_eq!(ring.active_dek(), None);
    assert_eq!(fx.rows.row(ACME, &dek).state, KeyRowState::Retired);
}

#[test]
fn a_forget_after_the_keys_are_checked_stops_every_use() {
    type Use = Box<dyn Fn(&KeyRing, &SealedRecord, &attenuo_audit::seal::ValueEnvelope) -> bool>;
    let uses: Vec<(&str, Use)> = vec![
        (
            "seal_record",
            Box::new(|r, _, _| r.seal_record(&record(ACME)).is_ok()),
        ),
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
        let ring = Arc::new(fx.ring(ACME));
        let sealed = fx.seal_and_write(&ring, ACME);
        let value = ring.seal_value(&cell(ACME), b"value").unwrap().envelope;
        // Every key object dropped, the cache left as it is: the handles are still current,
        // and only the ring's generation stops the use.
        let weak = Arc::downgrade(&ring);
        *ring.hooks.before_use.lock().unwrap() = Some(Box::new(move || {
            weak.upgrade().unwrap().drop_all_for_tests();
        }));
        assert!(!used(&ring, &sealed, &value), "{name} ran after a forget");
        assert!(ring.hooks.before_use.lock().unwrap().is_none(), "{name}");
        assert_eq!(ring.held_for_tests(), HeldView::default(), "{name}");
    }
}

#[test]
fn seals_behind_a_failed_wrap_make_one_call_to_the_kek() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    fx.wrapper.fail_all(Some(WrapErrorKind::Unavailable));
    std::thread::scope(|s| {
        let seals: Vec<_> = (0..8)
            .map(|_| s.spawn(|| ring.seal_value(&cell(ACME), b"value")))
            .collect();
        for seal in seals {
            assert!(matches!(
                seal.join().unwrap(),
                Err(RingError::Unavailable(_))
            ));
        }
    });
    for _ in 0..8 {
        assert!(matches!(
            ring.seal_record(&record(ACME)),
            Err(RingError::Unavailable(_))
        ));
    }
    assert_eq!(fx.wrapper.wraps(), 1);
    assert_eq!(fx.wrapper.unwraps(), 0);
    assert!(fx.rows.all(ACME).is_empty());
    // After the back-off, one more try; the KEK answers.
    fx.wrapper.fail_all(None);
    fx.clock.advance(MAKE_BACKOFF);
    fx.seal_and_write(&ring, ACME);
}

#[test]
fn the_back_off_answers_the_failure_that_armed_it() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    fx.wrapper.refuse_unwrap(Some(WrapErrorKind::KeyDisabled));
    assert!(matches!(
        ring.seal_value(&cell(ACME), b"value"),
        Err(RingError::Withdrawn(WrapErrorKind::KeyDisabled))
    ));
    let calls = fx.wrapper.calls();
    for _ in 0..3 {
        assert!(matches!(
            ring.seal_value(&cell(ACME), b"value"),
            Err(RingError::Withdrawn(WrapErrorKind::KeyDisabled))
        ));
    }
    assert_eq!(fx.wrapper.calls(), calls, "held back");
}

#[test]
fn a_key_dropped_from_the_cache_as_it_is_made_does_not_hold_back_the_next() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    // The cache forgets the tenant in both unwraps of the new index key: the key does not
    // come back current, with no failure of the KEK.
    let cache = fx.cache.clone();
    let drops = AtomicU64::new(0);
    fx.wrapper.on_unwrap(Some(Box::new(move || {
        if drops.fetch_add(1, Ordering::SeqCst) < 2 {
            cache.forget_tenant(ACME);
        }
    })));
    assert!(matches!(
        ring.seal_record(&record(ACME)),
        Err(RingError::NotKept)
    ));
    fx.wrapper.on_unwrap(None);
    let rows = fx.rows.all(ACME);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].state, KeyRowState::Retired);
    // No back-off: the next seal makes its keys at once.
    fx.seal_and_write(&ring, ACME);
}

/// `r` is the refusal of the row of key `id` alone, which says nothing of the tenant's KEK.
pub(super) fn is_row_refused<T>(r: Result<T, RingError>, id: &str) {
    match r {
        Err(RingError::RowRefused { id: of, kind }) => {
            assert_eq!((&*of, kind), (id, WrapErrorKind::UnwrapRefused));
        }
        Err(e) => panic!("{e:?}"),
        Ok(_) => panic!("the key {id} was used"),
    }
}

/// Give the row of key `id` the wrapped bytes of key `from`: its commitment is unchanged,
/// so it passes the check against the chain, and the KEK refuses to unwrap it.
pub(super) fn swap_wrapped(fx: &Fx, id: &str, from: &str) {
    let mut row = fx.rows.row(ACME, id);
    row.wrapped = fx.rows.row(ACME, from).wrapped;
    fx.rows.change(ACME, row);
}

#[test]
fn an_open_of_a_key_whose_row_the_kek_refuses_keeps_the_rings_own_keys() {
    let mut fx = Fx::new();
    let other = fx.ring(ACME);
    let theirs = fx.seal_and_write(&other, ACME);
    drop(other);
    fx.restart();
    let ring = fx.ring(ACME);
    let ours = fx.seal_and_write(&ring, ACME);
    fx.clock.advance(RingConfig::default().dek_max_age / 2);
    assert!(ring.maintain().unwrap().spare_made);
    let held = ring.held_for_tests();
    swap_wrapped(&fx, &dek_of(&theirs), &dek_of(&ours));
    is_row_refused(ring.open_record(theirs.envelope()), &dek_of(&theirs));
    assert_eq!(ring.held_for_tests(), held);
    let state = |id: &Option<String>| fx.rows.row(ACME, id.as_deref().unwrap()).state;
    assert_eq!(state(&held.active), KeyRowState::Active);
    assert_eq!(state(&held.spare), KeyRowState::Spare);
    // The ring's own keys are asked for again and still given back.
    let rows = fx.rows.all(ACME).len();
    assert_eq!(dek_of(&fx.seal_and_write(&ring, ACME)), dek_of(&ours));
    assert!(!ring.maintain().unwrap().spare_made);
    assert_eq!(ring.held_for_tests(), held);
    assert_eq!(fx.rows.all(ACME).len(), rows, "no key made");
}

/// Two index keys that the chain vouches for, and a new process. The KEK refuses the row of the
/// older one, whose date puts it first in a search.
fn with_a_damaged_index_row() -> (Fx, SealedRecord, SealedRecord) {
    let mut fx = Fx::new();
    let first = fx.seal_and_write(&fx.ring(ACME), ACME);
    let mut row = fx.rows.row(ACME, &index_of(&first));
    // Out of the way while the next process makes its own.
    let retired = KeyRow {
        state: KeyRowState::Retired,
        ..row.clone()
    };
    fx.rows.change(ACME, retired);
    fx.clock.advance(Duration::from_secs(1));
    fx.restart();
    let second = fx.seal_and_write(&fx.ring(ACME), ACME);
    assert_ne!(index_of(&first), index_of(&second));
    row.wrapped = fx.rows.row(ACME, &dek_of(&first)).wrapped;
    row.created_at = fx.now() + Duration::from_secs(1);
    fx.rows.change(ACME, row);
    fx.restart();
    (fx, first, second)
}

#[test]
fn an_index_row_the_kek_refuses_is_skipped_and_retires_nothing() {
    let (mut fx, first, second) = with_a_damaged_index_row();
    let ring = fx.ring(ACME);
    let asked = fx.wrapper.asked_for(&index_of(&first));
    let sealed = fx.seal_and_write(&ring, ACME);
    assert_eq!(fx.wrapper.asked_for(&index_of(&first)), asked + 1);
    assert_eq!(index_of(&sealed), index_of(&second), "the next one is used");
    let dek = dek_of(&sealed);
    for _ in 0..3 {
        assert_eq!(dek_of(&fx.seal_and_write(&ring, ACME)), dek);
    }
    // A second new process skips it too, and retires no DEK of its own.
    fx.restart();
    let next = fx.ring(ACME);
    let theirs = dek_of(&fx.seal_and_write(&next, ACME));
    fx.seal_and_write(&next, ACME);
    for id in [&dek_of(&first), &dek_of(&second), &dek, &theirs] {
        assert_eq!(fx.rows.row(ACME, id).state, KeyRowState::Active, "{id}");
    }
    assert_eq!(fx.rows.of(ACME, KeyRowPurpose::Dek).len(), 4);
}

#[test]
fn a_key_dropped_from_the_cache_in_the_index_search_ends_the_search() {
    let mut fx = Fx::new();
    let first = fx.ring(ACME);
    let ix = index_of(&fx.seal_and_write(&first, ACME));
    drop(first);
    fx.restart();
    let ring = fx.ring(ACME);
    let cache = fx.cache.clone();
    // The first two calls hold the KEK to the newest keys; the third is the search's.
    let calls = AtomicU64::new(0);
    fx.wrapper.on_unwrap(Some(Box::new(move || {
        if calls.fetch_add(1, Ordering::SeqCst) == 2 {
            cache.forget_tenant(ACME);
        }
    })));
    let wraps = fx.wrapper.wraps();
    assert!(matches!(
        ring.seal_record(&record(ACME)),
        Err(RingError::NotKept)
    ));
    fx.wrapper.on_unwrap(None);
    assert_eq!(fx.wrapper.wraps(), wraps, "no key made");
    assert_eq!(index_of(&fx.seal_and_write(&ring, ACME)), ix);
}

#[test]
fn a_kek_out_of_reach_for_an_index_row_ends_the_search() {
    let mut fx = Fx::new();
    let first = fx.ring(ACME);
    let ix = index_of(&fx.seal_and_write(&first, ACME));
    drop(first);
    fx.restart();
    let ring = fx.ring(ACME);
    // Wraps would work; the unwrap of the row does not.
    fx.wrapper.refuse_unwrap(Some(WrapErrorKind::Unavailable));
    let rows = fx.rows.all(ACME).len();
    assert!(matches!(
        ring.seal_record(&record(ACME)),
        Err(RingError::Unavailable(_))
    ));
    assert_eq!(fx.wrapper.wraps(), 2, "the first process's two keys only");
    assert_eq!(fx.rows.all(ACME).len(), rows, "no key made");
    // The KEK answers again; the search is tried once the back-off has passed.
    fx.kek_answers_again();
    fx.clock.advance(MAKE_BACKOFF);
    assert_eq!(index_of(&fx.seal_and_write(&ring, ACME)), ix);
}

#[test]
fn a_refusal_of_the_active_dek_ends_the_timers_run() {
    let mut fx = Fx::new();
    let (ring, _, _) = full_ring(&mut fx);
    fx.wrapper
        .fail_tenant(ACME, Some(WrapErrorKind::KeyDisabled));
    past_cache(&fx);
    let unwraps = fx.wrapper.unwraps();
    assert!(matches!(
        ring.maintain(),
        Err(RingError::Withdrawn(WrapErrorKind::KeyDisabled))
    ));
    assert_eq!(
        fx.wrapper.unwraps(),
        unwraps + 1,
        "one call, for the active DEK"
    );
    assert_eq!(ring.held_for_tests(), HeldView::default());
}

#[test]
fn the_timer_does_not_retire_a_spare_row_taken_into_use_as_it_runs() {
    let mut fx = Fx::new();
    let other = fx.ring_with(
        ACME,
        NodeClaim::for_process("node-b", 1).unwrap(),
        RingConfig::default(),
    );
    assert!(other.maintain().unwrap().spare_made);
    let spare = other.spare_dek().unwrap();
    let claimed = fx.rows.row(ACME, &spare);
    fx.restart();
    let ring = fx.ring(ACME);
    fx.clock.advance(RingConfig::default().dek_max_age);
    // Between the timer's read of the rows and its retire, the other process takes its
    // spare into use.
    let t = tenant(ACME);
    *fx.rows.after_rows.lock().unwrap() = Some(Box::new(move |inner: &MemoryLeaseStore| {
        let (node, epoch) = (claimed.claimed_by.unwrap(), claimed.claimed_epoch.unwrap());
        assert!(inner.activate_spare(&t, &claimed.id, &node, epoch).unwrap());
    }));
    let done = ring.maintain().unwrap();
    assert_eq!(done.retired, 0);
    assert_eq!(fx.rows.row(ACME, &spare).state, KeyRowState::Active);
}

#[test]
fn a_seal_that_started_before_a_forget_does_not_take_the_new_spare() {
    let fx = Fx::new();
    let ring = Arc::new(fx.ring(ACME));
    // The seal finds no DEK; before it waits to make one the ring is forgotten and the
    // timer makes a spare.
    let weak = Arc::downgrade(&ring);
    *ring.hooks.before_making.lock().unwrap() = Some(Box::new(move || {
        let ring = weak.upgrade().unwrap();
        ring.forget();
        assert!(ring.maintain().unwrap().spare_made);
    }));
    assert!(matches!(
        ring.seal_value(&cell(ACME), b"value"),
        Err(RingError::Dropped)
    ));
    let spare = ring.spare_dek().expect("the spare is still held");
    assert_eq!(fx.rows.row(ACME, &spare).state, KeyRowState::Spare);
    assert_eq!(fx.rows.all(ACME).len(), 1, "no key made by the old seal");
}

#[test]
fn a_forget_during_the_active_deks_refresh_makes_no_key() {
    let fx = Fx::new();
    let ring = Arc::new(fx.ring(ACME));
    let dek = dek_of(&fx.seal_and_write(&ring, ACME));
    past_cache(&fx);
    forget_on_call(&fx, &ring, 1);
    let (rows, wraps) = (fx.rows.all(ACME).len(), fx.wrapper.wraps());
    assert!(matches!(
        ring.seal_value(&cell(ACME), b"value"),
        Err(RingError::Dropped)
    ));
    fx.wrapper.on_unwrap(None);
    assert_eq!(fx.wrapper.wraps(), wraps, "no key made");
    assert_eq!(fx.rows.all(ACME).len(), rows);
    assert_eq!(fx.rows.row(ACME, &dek).state, KeyRowState::Retired);
}

#[test]
fn a_forget_during_a_failed_spare_activation_lets_the_spare_go() {
    let fx = Fx::new();
    let ring = Arc::new(fx.ring(ACME));
    let spare = spare_due_at_next_seal(&fx, &ring);
    fx.rows.fail_activate.store(true, Ordering::SeqCst);
    let weak = Arc::downgrade(&ring);
    *fx.rows.on_activate.lock().unwrap() = Some(Box::new(move |_: &MemoryLeaseStore| {
        weak.upgrade().unwrap().forget();
    }));
    assert!(matches!(
        ring.seal_record(&record(ACME)),
        Err(RingError::Store(_))
    ));
    assert_eq!(ring.held_for_tests(), HeldView::default());
    assert_eq!(fx.rows.row(ACME, &spare).state, KeyRowState::Retired);
}

#[test]
fn a_dek_made_while_a_seal_waited_is_used_by_that_seal() {
    let fx = Fx::new();
    let ring = Arc::new(fx.ring(ACME));
    let weak = Arc::downgrade(&ring);
    *ring.hooks.before_making.lock().unwrap() = Some(Box::new(move || {
        weak.upgrade()
            .unwrap()
            .seal_value(&cell(ACME), b"value")
            .unwrap();
    }));
    let value = ring.seal_value(&cell(ACME), b"value").unwrap();
    assert!(ring.hooks.before_making.lock().unwrap().is_none());
    let deks = fx.rows.of(ACME, KeyRowPurpose::Dek);
    assert_eq!(deks.len(), 1);
    assert_eq!(value.envelope.dek(), deks[0].id);
}

#[test]
fn an_index_key_made_while_a_seal_waited_is_used_by_that_seal() {
    let fx = Fx::new();
    let ring = Arc::new(fx.ring(ACME));
    let weak = Arc::downgrade(&ring);
    *ring.hooks.before_making.lock().unwrap() = Some(Box::new(move || {
        weak.upgrade().unwrap().seal_record(&record(ACME)).unwrap();
    }));
    let sealed = ring.seal_record(&record(ACME)).unwrap();
    assert!(ring.hooks.before_making.lock().unwrap().is_none());
    let ixs = fx.rows.of(ACME, KeyRowPurpose::Index);
    assert_eq!(ixs.len(), 1);
    assert_eq!(index_of(&sealed), ixs[0].id);
    assert_eq!(fx.rows.of(ACME, KeyRowPurpose::Dek).len(), 1);
}

#[test]
fn a_forget_during_the_index_keys_refresh_in_an_open_reads_no_row() {
    let fx = Fx::new();
    let ring = Arc::new(fx.ring(ACME));
    let sealed = fx.seal_and_write(&ring, ACME);
    past_cache(&fx);
    // The DEK's refresh is the first call; the forget comes in the index key's.
    forget_on_call(&fx, &ring, 2);
    let lookups = fx.chain.lookups.load(Ordering::SeqCst);
    assert!(matches!(
        ring.open_record(sealed.envelope()),
        Err(RingError::Dropped)
    ));
    fx.wrapper.on_unwrap(None);
    assert_eq!(fx.chain.lookups.load(Ordering::SeqCst), lookups);
    assert_eq!(ring.held_for_tests(), HeldView::default());
}

#[test]
fn one_failed_call_within_the_bound_keeps_the_index_key_and_the_spare_for_every_use() {
    let mut fx = Fx::new();
    let (ring, ours, _) = full_ring(&mut fx);
    // The cache lets go of every key; a good call has the active DEK back alone.
    fx.cache.forget_tenant(ACME);
    ring.seal_value(&cell(ACME), b"value").unwrap();
    let held = ring.held_for_tests();
    fx.wrapper.fail_all(Some(WrapErrorKind::Unavailable));
    assert!(matches!(
        ring.open_record(ours.envelope()),
        Err(RingError::Unavailable(_))
    ));
    assert!(matches!(
        ring.seal_record(&record(ACME)),
        Err(RingError::Unavailable(_))
    ));
    assert!(matches!(ring.maintain(), Err(RingError::Unavailable(_))));
    let now = ring.held_for_tests();
    assert_eq!(
        (&now.active, &now.spare, &now.index),
        (&held.active, &held.spare, &held.index)
    );
    // The active DEK is at its limit: the spare cannot be asked for, and is kept.
    ring.set_active_seals_used_for_tests(RingConfig::default().max_seals_per_dek);
    assert!(matches!(
        ring.seal_value(&cell(ACME), b"value"),
        Err(RingError::Unavailable(_))
    ));
    let spare = held.spare.unwrap();
    assert_eq!(ring.spare_dek().as_deref(), Some(spare.as_str()));
    assert_eq!(fx.rows.row(ACME, &spare).state, KeyRowState::Spare);
    let index = fx.rows.row(ACME, held.index.as_deref().unwrap());
    assert_eq!(index.state, KeyRowState::Active);
    // The KEK answers: the spare and the same index key seal.
    fx.kek_answers_again();
    let sealed = fx.seal_and_write(&ring, ACME);
    assert_eq!(dek_of(&sealed), spare);
    assert_eq!(index_of(&sealed), index_of(&ours));
}

#[test]
fn a_forget_while_the_kek_cannot_give_the_spare_back_lets_the_spare_go() {
    let fx = Fx::new();
    let ring = Arc::new(fx.ring(ACME));
    let spare = spare_due_at_next_seal(&fx, &ring);
    past_cache(&fx);
    fx.wrapper.fail_all(Some(WrapErrorKind::Unavailable));
    forget_on_call(&fx, &ring, 1);
    assert!(matches!(
        ring.seal_value(&cell(ACME), b"value"),
        Err(RingError::Unavailable(_))
    ));
    fx.wrapper.on_unwrap(None);
    assert_eq!(ring.held_for_tests(), HeldView::default());
    assert_eq!(fx.rows.row(ACME, &spare).state, KeyRowState::Retired);
}

#[test]
fn a_forget_during_a_failed_refresh_of_the_active_dek_answers_that_the_keys_were_dropped() {
    let fx = Fx::new();
    let ring = Arc::new(fx.ring(ACME));
    let dek = dek_of(&fx.seal_and_write(&ring, ACME));
    fx.wrapper.fail_all(Some(WrapErrorKind::Unavailable));
    fx.clock.advance(Duration::from_secs(1000));
    forget_on_call(&fx, &ring, 1);
    let rows = fx.rows.all(ACME).len();
    assert!(matches!(
        ring.seal_value(&cell(ACME), b"value"),
        Err(RingError::Dropped)
    ));
    fx.wrapper.on_unwrap(None);
    assert_eq!(fx.rows.all(ACME).len(), rows, "no key made");
    assert_eq!(fx.rows.row(ACME, &dek).state, KeyRowState::Retired);
}

#[test]
fn a_refusal_of_a_key_the_ring_just_made_drops_every_key() {
    let fx = Fx::new();
    let config = RingConfig {
        max_seals_per_dek: 2,
        ..RingConfig::default()
    };
    let ring = fx.ring_with(ACME, node(), config);
    fx.seal_and_write(&ring, ACME);
    fx.seal_and_write(&ring, ACME);
    // The DEK is used up; the key service wraps the next one and refuses to give it back.
    fx.wrapper.refuse_unwrap(Some(WrapErrorKind::KeyDisabled));
    assert!(matches!(
        ring.seal_value(&cell(ACME), b"value"),
        Err(RingError::Withdrawn(WrapErrorKind::KeyDisabled))
    ));
    assert_eq!(ring.held_for_tests(), HeldView::default());
}

// ---------------------------------------------------------------------------------------
// The back-off, a forget and a refusal of another key (plan PR 5, "As built", items 1 to 4).

#[test]
fn seals_behind_a_kek_out_of_reach_for_an_index_row_make_one_call() {
    let mut fx = Fx::new();
    let first = fx.ring(ACME);
    fx.seal_and_write(&first, ACME);
    drop(first);
    fx.restart();
    let ring = fx.ring(ACME);
    fx.wrapper.refuse_unwrap(Some(WrapErrorKind::Unavailable));
    let calls = fx.wrapper.calls();
    for _ in 0..8 {
        assert!(matches!(
            ring.seal_record(&record(ACME)),
            Err(RingError::Unavailable(_))
        ));
    }
    assert_eq!(
        fx.wrapper.calls(),
        calls + 1,
        "one read of the index row, then the back-off"
    );
    fx.clock.advance(MAKE_BACKOFF);
    assert!(ring.seal_record(&record(ACME)).is_err());
    assert_eq!(
        fx.wrapper.calls(),
        calls + 2,
        "one more try after the back-off"
    );
}

#[test]
fn a_refused_wrap_holds_back_the_next_key() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    fx.wrapper.fail_tenant(ACME, Some(WrapErrorKind::KeyDenied));
    for _ in 0..5 {
        assert!(matches!(
            ring.seal_value(&cell(ACME), b"value"),
            Err(RingError::Withdrawn(WrapErrorKind::KeyDenied))
        ));
    }
    assert_eq!(fx.wrapper.wraps(), 1, "one wrap per back-off");
    fx.wrapper.fail_tenant(ACME, None);
    fx.clock.advance(MAKE_BACKOFF);
    ring.seal_value(&cell(ACME), b"value").unwrap();
}

#[test]
fn a_forget_during_a_call_to_the_kek_makes_no_further_call() {
    let fx = Fx::new();
    let ring = Arc::new(fx.ring(ACME));
    fx.seal_and_write(&ring, ACME);
    // Idle past the cache's bound: the next seal asks the KEK, and the ring is forgotten
    // during that call.
    fx.clock.advance(Duration::from_secs(1000));
    forget_on_call(&fx, &ring, 1);
    let unwraps = fx.wrapper.unwraps();
    assert!(matches!(
        ring.seal_record(&record(ACME)),
        Err(RingError::Dropped)
    ));
    fx.wrapper.on_unwrap(None);
    assert_eq!(
        fx.wrapper.unwraps(),
        unwraps + 1,
        "no call after the forget"
    );
    assert_eq!(fx.cache.cached_keys(ACME), 0, "no key left in the cache");
}

#[test]
fn a_forget_during_an_open_makes_no_further_call() {
    let mut fx = Fx::new();
    let writer = fx.ring(ACME);
    let sealed = fx.seal_and_write(&writer, ACME);
    drop(writer);
    fx.restart();
    let reader = Arc::new(fx.ring(ACME));
    reader.open_record(sealed.envelope()).unwrap();
    fx.clock.advance(Duration::from_secs(1000));
    // The refresh of the kept DEK is the first call; the forget comes in it. Neither the
    // refresh nor a read of the key from its row asks again.
    forget_on_call(&fx, &reader, 1);
    let unwraps = fx.wrapper.unwraps();
    assert!(matches!(
        reader.open_record(sealed.envelope()),
        Err(RingError::Dropped)
    ));
    fx.wrapper.on_unwrap(None);
    assert_eq!(
        fx.wrapper.unwraps(),
        unwraps + 1,
        "no call after the forget"
    );
    assert_eq!(fx.cache.cached_keys(ACME), 0, "no key left in the cache");
}

#[test]
fn a_seal_under_way_at_a_forget_does_not_run_once_the_cache_forgot_the_tenant() {
    let fx = Fx::new();
    let ring = Arc::new(fx.ring(ACME));
    fx.seal_and_write(&ring, ACME);
    let (start_forget, forget_starts) = std::sync::mpsc::channel::<()>();
    let (at_mid, mid_reached) = std::sync::mpsc::channel::<()>();
    let (go_on, goes_on) = std::sync::mpsc::channel::<()>();
    // The forget stops once the cache forgot the tenant, before it returns, until the seal
    // has finished.
    *ring.hooks.mid_forget.lock().unwrap() = Some(Box::new(move || {
        at_mid.send(()).unwrap();
        goes_on.recv().unwrap();
    }));
    // The seal has checked its keys; it starts the forget and waits until the forget is at
    // that point. Its handles are then no longer current, and it asks for its keys again.
    *ring.hooks.before_use.lock().unwrap() = Some(Box::new(move || {
        start_forget.send(()).unwrap();
        mid_reached.recv().unwrap();
    }));
    let forgetter = {
        let ring = ring.clone();
        std::thread::spawn(move || {
            forget_starts.recv().unwrap();
            ring.forget();
        })
    };
    let sealed = ring.seal_value(&cell(ACME), b"value");
    go_on.send(()).unwrap();
    forgetter.join().unwrap();
    assert!(
        matches!(sealed, Err(RingError::Dropped)),
        "a seal ran after the cache forgot the tenant: {sealed:?}"
    );
    assert_eq!(ring.held_for_tests(), HeldView::default());
}

#[test]
fn a_refusal_at_the_refresh_of_a_kept_opened_key_keeps_the_rings_own_keys() {
    let mut fx = Fx::new();
    let (ring, _, theirs) = full_ring(&mut fx);
    let held = ring.held_for_tests();
    fx.wrapper
        .refuse_key(&dek_of(&theirs), WrapErrorKind::UnwrapRefused);
    past_cache(&fx);
    let unwraps = fx.wrapper.unwraps();
    is_row_refused(ring.open_record(theirs.envelope()), &dek_of(&theirs));
    assert_eq!(
        fx.wrapper.unwraps(),
        unwraps + 4,
        "the refused key, then the active DEK, the spare and the index key"
    );
    let now = ring.held_for_tests();
    assert_eq!(
        (&now.active, &now.spare, &now.index),
        (&held.active, &held.spare, &held.index),
        "the ring's own keys are given back and kept"
    );
    let state = |id: &Option<String>| fx.rows.row(ACME, id.as_deref().unwrap()).state;
    assert_eq!(state(&held.active), KeyRowState::Active);
    assert_eq!(state(&held.spare), KeyRowState::Spare);
    let rows = fx.rows.all(ACME).len();
    assert_eq!(
        Some(dek_of(&fx.seal_and_write(&ring, ACME))),
        held.active,
        "the same DEK seals"
    );
    assert_eq!(fx.rows.all(ACME).len(), rows, "no key made");
}

#[test]
fn an_open_refused_for_the_rings_own_dek_lets_its_keys_go_and_writes_no_row() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    let sealed = fx.seal_and_write(&ring, ACME);
    fx.clock.advance(RingConfig::default().dek_max_age / 2);
    assert!(ring.maintain().unwrap().spare_made);
    let held = ring.held_for_tests();
    fx.wrapper
        .fail_tenant(ACME, Some(WrapErrorKind::KeyDisabled));
    past_cache(&fx);
    assert!(matches!(
        ring.open_record(sealed.envelope()),
        Err(RingError::Withdrawn(WrapErrorKind::KeyDisabled))
    ));
    assert_eq!(
        ring.held_for_tests(),
        HeldView::default(),
        "no key object outlives the refusal"
    );
    let state = |id: &Option<String>| fx.rows.row(ACME, id.as_deref().unwrap()).state;
    assert_eq!(
        state(&held.active),
        KeyRowState::Active,
        "an open writes no row"
    );
    assert_eq!(
        state(&held.spare),
        KeyRowState::Spare,
        "an open writes no row"
    );
    // The next seal retires them, and makes no key while the KEK refuses.
    assert!(matches!(
        ring.seal_value(&cell(ACME), b"value"),
        Err(RingError::Withdrawn(_))
    ));
    assert_eq!(state(&held.active), KeyRowState::Retired);
    assert_eq!(state(&held.spare), KeyRowState::Retired);
}

#[test]
fn a_refused_read_of_a_key_from_its_row_drops_the_rings_own_keys_when_the_kek_refuses_them() {
    let mut fx = Fx::new();
    let other = fx.ring(ACME);
    let theirs = fx.seal_and_write(&other, ACME);
    drop(other);
    fx.restart();
    let ring = fx.ring(ACME);
    let ours = fx.seal_and_write(&ring, ACME);
    fx.wrapper
        .fail_tenant(ACME, Some(WrapErrorKind::KeyDisabled));
    // Within `cache_seconds` the ring's own keys need no call; the read of the other
    // process's DEK from its row does, and is refused.
    assert!(matches!(
        ring.open_record(theirs.envelope()),
        Err(RingError::Withdrawn(WrapErrorKind::KeyDisabled))
    ));
    assert_eq!(
        ring.held_for_tests(),
        HeldView::default(),
        "the ring's own keys were asked for, refused and let go at once"
    );
    assert_eq!(
        fx.rows.row(ACME, &dek_of(&ours)).state,
        KeyRowState::Active,
        "an open writes no row"
    );
    // The timer retires it.
    ring.maintain().unwrap();
    assert_eq!(
        fx.rows.row(ACME, &dek_of(&ours)).state,
        KeyRowState::Retired
    );
}

/// What the refusal of a key read from its row says depends on the ring's own keys: given back,
/// it is that row alone, whatever the KEK says; refused the last time they were asked for, the
/// tenant's key is withdrawn. A ring that has none, as after a start, goes by the newest of the
/// store in their place.
#[test]
fn a_refused_row_is_a_withdrawal_only_when_the_kek_or_the_rings_own_keys_say_so() {
    let refused = WrapErrorKind::UnwrapRefused;
    let gone = WrapErrorKind::KeyDisabled;
    let mut fx = Fx::new();
    let theirs = fx.seal_and_write(&fx.ring(ACME), ACME);
    // The newest key of the store is not the one refused.
    fx.seal_and_write(&fx.ring(ACME), ACME);
    fx.restart();
    let id = dek_of(&theirs);
    let is_withdrawn =
        |ring: &KeyRing, kind: WrapErrorKind| match ring.open_record(theirs.envelope()) {
            Err(RingError::Withdrawn(k)) => assert_eq!(k, kind),
            other => panic!("{:?}", other.err()),
        };

    // A ring with no key of its own yet.
    let ring = fx.ring(ACME);
    let is_alone = |ring: &KeyRing, kind: WrapErrorKind| {
        let e = ring.open_record(theirs.envelope()).err();
        assert!(
            matches!(&e, Some(RingError::RowRefused { id: of, kind: k }) if *of == id && *k == kind),
            "{e:?}"
        );
    };
    for kind in [refused, gone] {
        fx.wrapper.refuse_key(&id, kind);
        is_alone(&ring, kind);
        fx.clock.advance(REFUSED_FOR);
    }
    fx.wrapper.fail_tenant(ACME, Some(gone));
    is_withdrawn(&ring, gone);
    fx.wrapper.fail_tenant(ACME, None);

    // With its own keys given back.
    fx.seal_and_write(&ring, ACME);
    is_alone(&ring, gone);

    // Its own keys refused: it lets them go, and goes by that answer until a key is given back.
    fx.wrapper.fail_tenant(ACME, Some(gone));
    fx.clock.advance(REFUSED_FOR);
    is_withdrawn(&ring, gone);
    assert_eq!(ring.held_for_tests(), HeldView::default());
    fx.wrapper.fail_tenant(ACME, None);
    fx.wrapper.refuse_key(&id, refused);
    is_withdrawn(&ring, refused);
    fx.clock.advance(Duration::from_secs(120));
    fx.seal_and_write(&ring, ACME);
    is_row_refused(ring.open_record(theirs.envelope()), &id);
}

/// A ring that has no key of its own cannot ask for the newest of the store either: a KEK that said
/// of the row that it is gone or disabled is taken at its word, and one that only did not open the
/// wrapped key has said nothing yet.
#[test]
fn a_refused_row_goes_by_its_own_refusal_when_the_newest_keys_cannot_be_asked() {
    let refused = WrapErrorKind::UnwrapRefused;
    let gone = WrapErrorKind::KeyDisabled;
    for kind in [refused, gone] {
        let mut fx = Fx::new();
        let theirs = records_of_other_processes(&mut fx, 3);
        let ring = fx.ring(ACME);
        ring.open_record(theirs[0].envelope()).unwrap();
        // The newest of the store is asked for by its index key first.
        fx.wrapper
            .refuse_key(&index_of(&theirs[2]), WrapErrorKind::Unavailable);
        fx.wrapper.refuse_key(&dek_of(&theirs[1]), kind);
        let e = ring.open_record(theirs[1].envelope()).unwrap_err();
        if kind == gone {
            assert!(matches!(e, RingError::Withdrawn(k) if k == gone), "{e:?}");
            assert_eq!(ring.held_for_tests().opened, [""; 0]);
        } else {
            assert!(matches!(e, RingError::Unavailable(_)), "{e:?}");
            assert_eq!(ring.held_for_tests().opened.len(), 2);
        }
    }
}

/// A seal makes the ring's keys while an open asks what the refusal of a row means, and the KEK
/// refuses them too: the open lets them go and writes no row. The timer retires theirs.
#[test]
fn an_open_that_meets_keys_made_meanwhile_writes_no_row() {
    let gone = WrapErrorKind::KeyDisabled;
    let mut fx = Fx::new();
    let theirs = records_of_other_processes(&mut fx, 2);
    let ring = Arc::new(fx.ring(ACME));
    let id = dek_of(&theirs[0]);
    fx.wrapper.refuse_key(&id, gone);
    let made = Arc::new(Mutex::new(None));
    let (seals, kek, out) = (ring.clone(), fx.wrapper.clone(), made.clone());
    let another = theirs[1].clone();
    *ring.hooks.before_newest.lock().unwrap() = Some(Box::new(move || {
        let sealed = seals.seal_value(&cell(ACME), b"value").unwrap();
        *out.lock().unwrap() = Some(sealed.envelope.dek().to_owned());
        // The refusal of one more row: what was learned of the KEK as the keys were made is old.
        kek.refuse_key(&dek_of(&another), WrapErrorKind::UnwrapRefused);
        is_row_refused(seals.open_record(another.envelope()), &dek_of(&another));
        kek.fail_tenant(ACME, Some(gone));
    }));
    let e = ring.open_record(theirs[0].envelope()).unwrap_err();
    assert!(matches!(e, RingError::Withdrawn(k) if k == gone), "{e:?}");
    let made = made.lock().unwrap().take().expect("a key was made");
    assert_eq!(ring.held_for_tests(), HeldView::default());
    assert_eq!(fx.rows.row(ACME, &made).state, KeyRowState::Active);
    ring.maintain().ok();
    assert_eq!(fx.rows.row(ACME, &made).state, KeyRowState::Retired);
}

/// A page that may make no call learns nothing of a kept key that is due: the key stays, and the
/// next use reads the chain no more and its row only to see whether it was wrapped again.
#[test]
fn a_page_that_may_not_ask_leaves_the_kept_keys() {
    let mut fx = Fx::new();
    let theirs = records_of_other_processes(&mut fx, 1);
    let ring = fx.ring(ACME);
    ring.open_record(theirs[0].envelope()).unwrap();
    let kept = ring.held_for_tests();
    assert_eq!(kept.opened.len(), 2);
    past_cache(&fx);
    let e = ring.open_record_on(&ring.page(None), theirs[0].envelope());
    assert!(matches!(e, Err(RingError::NotAsked)), "{:?}", e.err());
    assert_eq!(ring.held_for_tests(), kept);
    let read = fx.rows.calls.load(Ordering::SeqCst);
    ring.open_record(theirs[0].envelope()).unwrap();
    // The two keys are asked for again, each after a look at its row. None is read anew.
    assert_eq!(fx.rows.calls.load(Ordering::SeqCst), read + 2);
    assert_eq!(ring.held_for_tests(), kept);
}

/// Readers do not take from the ring what it seals with: a page of five entries under keys of
/// their own, in a cache of eight, leaves the ring's own keys there, and an outage right after
/// it stops no seal within the bound.
#[test]
fn a_page_of_many_keys_leaves_the_ring_its_own_for_an_outage() {
    let mut fx = Fx::with_cache(CacheConfig::new(300, 900, 8).unwrap());
    let config = RingConfig {
        max_opened_keys: 8 - RESERVED_KEYS,
        max_unwraps_per_request: 10,
        ..RingConfig::default()
    };
    let theirs = records_under_keys_of_their_own(&mut fx, 5, config);
    let ring = fx.ring_with(ACME, node(), config);
    let ours = dek_of(&fx.seal_and_write(&ring, ACME));
    let until = Some(Instant::now() + Duration::from_secs(600));
    let page = ring.page(until);
    for t in &theirs {
        ring.open_record_on(&page, t.envelope()).unwrap();
    }
    assert_eq!(fx.cache.cached_keys(ACME), 8, "the cache is full");
    fx.wrapper.fail_all(Some(WrapErrorKind::Unavailable));
    fx.clock.advance(Duration::from_secs(400));
    assert_eq!(dek_of(&fx.seal_and_write(&ring, ACME)), ours);
    // Its keys go at the bound all the same.
    fx.clock.advance(Duration::from_secs(500));
    let e = ring.seal_record(&record(ACME)).err();
    assert!(matches!(e, Some(RingError::Unavailable(_))), "{e:?}");
}

/// The ring asks for its own data key as it looks for an index key to seal with, and the KEK does
/// not answer: nothing is known of the tenant's keys, so none leaves the cache, and what was sealed
/// with before the outage goes on.
#[test]
fn a_search_for_an_index_key_that_cannot_be_judged_drops_no_key() {
    let mut fx = Fx::new();
    let short = RingConfig {
        index_key_max_age: Duration::from_secs(200),
        ..RingConfig::default()
    };
    let ring = fx.ring_with(ACME, node(), short);
    let dek = dek_of(&fx.seal_and_write(&ring, ACME));
    fx.clock.advance(Duration::from_secs(201));
    fx.restart();
    let younger = fx.ring_with(ACME, node(), short);
    let index = index_of(&fx.seal_and_write(&younger, ACME));
    fx.wrapper.refuse_key(&index, WrapErrorKind::KeyDisabled);
    fx.wrapper.refuse_key(&dek, WrapErrorKind::Timeout);
    let asked = fx.wrapper.asked_for(&index);
    let e = ring.seal_record(&record(ACME)).err();
    assert!(matches!(e, Some(RingError::Unavailable(_))), "{e:?}");
    assert_eq!(fx.wrapper.asked_for(&index), asked + 1, "the row was tried");
    fx.wrapper.fail_all(Some(WrapErrorKind::Unavailable));
    fx.clock.advance(Duration::from_secs(10));
    let value = ring.seal_value(&cell(ACME), b"value").unwrap();
    assert_eq!(value.envelope.dek(), dek);
}

/// The times at which a node that made a data key at each of `made` says that it makes too many.
fn said_at(made: &[i64]) -> Vec<i64> {
    let at = |s: &i64| OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(*s);
    let due = |n: &usize| {
        let so_far = made[..=*n].iter().enumerate();
        warns_of_many(so_far.map(|(i, s)| (at(s), i == *n))).is_some()
    };
    (0..made.len()).filter(due).map(|n| made[n]).collect()
}

/// The line is due at the eleventh key within an hour, and after that once an hour at most.
#[test]
fn too_many_data_keys_are_told_once_an_hour() {
    let every = |seconds: i64, n: i64| (0..n).map(|i| i * seconds).collect::<Vec<_>>();
    let many = i64::try_from(MANY_DEKS).unwrap();
    assert_eq!(said_at(&every(1, many)), [0_i64; 0]);
    assert_eq!(said_at(&every(360, 100)), [0_i64; 0], "ten in each hour");
    assert_eq!(said_at(&every(359, 12)), [3590]);
    assert_eq!(said_at(&every(1, 100)), [10]);
    let long = said_at(&every(30, 3 * 120));
    assert_eq!(long, [300, 3900, 7500]);
    // A clock set back: the keys dated after the one just made are not in its hour.
    let mut back = every(1, 10);
    back.push(-1);
    assert_eq!(said_at(&back), [0_i64; 0]);
}

/// A node that makes data keys again and again, a new process each time, says so once an hour.
/// Another node's keys are not counted.
#[test]
fn a_node_that_makes_many_data_keys_says_so() {
    let mut fx = Fx::new();
    let mut said = Vec::new();
    for n in 0..60 {
        fx.restart();
        let other = NodeClaim::for_process("node-b", 7).unwrap();
        let config = RingConfig::default();
        if n < 5 {
            fx.ring_with(ACME, other, config)
                .seal_value(&cell(ACME), b"value")
                .unwrap();
        }
        let ring = fx.ring(ACME);
        let lines = lines_at(tracing::Level::WARN, || {
            ring.seal_value(&cell(ACME), b"value").unwrap();
        });
        let told = lines
            .iter()
            .filter(|l| l.contains("data keys of one tenant"));
        said.extend(told.map(|l| {
            assert!(l.contains("node=\"node-a\""), "{l}");
            let made = l.rsplit("made=").next().unwrap();
            (n, made.trim().parse::<usize>().unwrap())
        }));
        fx.clock.advance(Duration::from_secs(90));
    }
    assert_eq!(said, [(10, 11), (50, 40)]);
}

/// What `f` logs at `level` or above, line by line.
pub(super) fn lines_at(level: tracing::Level, f: impl FnOnce()) -> Vec<String> {
    #[derive(Clone, Default)]
    struct Buf(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    // A dispatcher that lives as long as the process keeps tracing's cached interest in these
    // events, which other tests meet with no subscriber.
    static KEEP: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
    KEEP.get_or_init(|| tracing::Dispatch::new(tracing_subscriber::registry()));
    let buf = Buf::default();
    let w = buf.clone();
    let sub = tracing_subscriber::fmt()
        .with_writer(move || w.clone())
        .with_ansi(false)
        .with_max_level(level)
        .finish();
    tracing::subscriber::with_default(sub, f);
    let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    text.lines().map(str::to_owned).collect()
}

/// A refusal of the ring's own key that a forget overtook says nothing of the keys asked for
/// after it: a row's key refused then is that row's alone.
#[test]
fn a_refusal_a_forget_overtook_is_not_kept() {
    let mut fx = Fx::new();
    let theirs = fx.seal_and_write(&fx.ring(ACME), ACME);
    fx.restart();
    let ring = Arc::new(fx.ring(ACME));
    fx.seal_and_write(&ring, ACME);
    past_cache(&fx);
    fx.wrapper.refuse_unwrap(Some(WrapErrorKind::KeyDisabled));
    forget_on_call(&fx, &ring, 1);
    assert!(ring.seal_record(&record(ACME)).is_err());
    fx.wrapper.on_unwrap(None);
    fx.wrapper.refuse_unwrap(None);
    fx.wrapper
        .refuse_key(&dek_of(&theirs), WrapErrorKind::UnwrapRefused);
    fx.clock.advance(Duration::from_secs(120));
    assert_eq!(ring.held_for_tests(), HeldView::default());
    is_row_refused(ring.open_record(theirs.envelope()), &dek_of(&theirs));
}

/// A key the KEK gives back undoes the last refusal of the ring's own keys, also while the ring
/// has none of its own again.
#[test]
fn a_key_given_back_after_a_refusal_undoes_it() {
    let refused = WrapErrorKind::UnwrapRefused;
    let mut fx = Fx::new();
    let theirs = fx.seal_and_write(&fx.ring(ACME), ACME);
    let good = fx.seal_and_write(&fx.ring(ACME), ACME);
    fx.restart();
    let ring = fx.ring(ACME);
    fx.seal_and_write(&ring, ACME);
    past_cache(&fx);
    let withdrawn = |ring: &KeyRing| {
        let e = ring.open_record(theirs.envelope()).err();
        assert!(matches!(e, Some(RingError::Withdrawn(_))), "{e:?}");
    };
    fx.wrapper
        .fail_tenant(ACME, Some(WrapErrorKind::KeyDisabled));
    withdrawn(&ring);
    fx.wrapper.fail_tenant(ACME, None);
    fx.wrapper.refuse_key(&dek_of(&theirs), refused);
    withdrawn(&ring);
    fx.clock.advance(Duration::from_secs(120));
    ring.open_record(good.envelope()).unwrap();
    let held = ring.held_for_tests();
    assert_eq!((held.active, held.spare, held.index), (None, None, None));
    is_row_refused(ring.open_record(theirs.envelope()), &dek_of(&theirs));
}

/// The ring's own keys say what the refusal of a row's key means only when the KEK gave one of
/// them back. When the ring is told to forget its keys as it asks, or the KEK gives back another
/// key, that is not known, and the refusal says it itself.
#[test]
fn own_keys_that_were_not_judged_do_not_make_a_refusal_one_of_the_row() {
    let gone = WrapErrorKind::KeyDisabled;
    for forget in [true, false] {
        let mut fx = Fx::new();
        let theirs = fx.seal_and_write(&fx.ring(ACME), ACME);
        fx.restart();
        let ring = Arc::new(fx.ring(ACME));
        let own = fx.seal_and_write(&ring, ACME);
        fx.wrapper.refuse_key(&dek_of(&theirs), gone);
        // The call for the row's key, then the one for the ring's own.
        if forget {
            forget_on_call(&fx, &ring, 2);
        } else {
            fx.wrapper.give_other_key_for(Some(&dek_of(&own)));
        }
        let e = ring.open_record(theirs.envelope()).err();
        assert!(
            matches!(e, Some(RingError::Withdrawn(k)) if k == gone),
            "forget: {forget}: {e:?}"
        );
        fx.wrapper.on_unwrap(None);
        fx.wrapper.give_other_key_for(None);
        past_cache(&fx);
        fx.seal_and_write(&ring, ACME);
        let e = ring.open_record(theirs.envelope()).err();
        assert!(
            matches!(&e, Some(RingError::RowRefused { id, .. }) if *id == dek_of(&theirs)),
            "forget: {forget}: {e:?}"
        );
    }
}

/// One own key the KEK gives back is enough, also when the next one is not judged: the key service
/// works for the tenant, so what it refuses is the row, whatever it says of it.
#[test]
fn one_own_key_given_back_makes_a_refusal_one_of_the_row() {
    let gone = WrapErrorKind::KeyDisabled;
    let mut fx = Fx::new();
    let theirs = fx.seal_and_write(&fx.ring(ACME), ACME);
    fx.restart();
    let ring = fx.ring(ACME);
    let own = fx.seal_and_write(&ring, ACME);
    fx.wrapper.refuse_key(&dek_of(&theirs), gone);
    fx.wrapper.give_other_key_for(Some(&index_of(&own)));
    let e = ring.open_record(theirs.envelope()).err();
    assert!(
        matches!(&e, Some(RingError::RowRefused { id, .. }) if *id == dek_of(&theirs)),
        "{e:?}"
    );
}

/// A key the KEK gave back to a use that a refusal of the ring's own key overtook says nothing of
/// the answers after it: the ring still goes by the refusal.
#[test]
fn a_key_given_back_before_a_refusal_does_not_undo_it() {
    let refused = WrapErrorKind::UnwrapRefused;
    let mut fx = Fx::new();
    let theirs = fx.seal_and_write(&fx.ring(ACME), ACME);
    let late = fx.seal_and_write(&fx.ring(ACME), ACME);
    fx.restart();
    let ring = Arc::new(fx.ring(ACME));
    fx.seal_and_write(&ring, ACME);
    past_cache(&fx);
    // The KEK has answered the use of `late`, and before that use goes on another one finds the
    // ring's own keys refused.
    let weak = Arc::downgrade(&ring);
    let kek = fx.wrapper.clone();
    let id = dek_of(&theirs);
    let row = id.clone();
    let their_envelope = theirs.envelope().clone();
    *ring.hooks.after_answer.lock().unwrap() = Some(Box::new(move || {
        kek.fail_tenant(ACME, Some(WrapErrorKind::KeyDisabled));
        let ring = weak.upgrade().unwrap();
        assert!(matches!(
            ring.open_record(&their_envelope),
            Err(RingError::Withdrawn(_))
        ));
        kek.fail_tenant(ACME, None);
        kek.refuse_key(&row, refused);
    }));
    assert!(matches!(
        ring.open_record(late.envelope()),
        Err(RingError::Dropped)
    ));
    assert!(ring.hooks.after_answer.lock().unwrap().is_none());
    let e = ring.open_record(theirs.envelope()).err();
    assert!(
        matches!(e, Some(RingError::Withdrawn(k)) if k == refused),
        "{e:?}"
    );
}

/// Have the KEK refuse another key of the tenant in the next `n` builds of a key object,
/// between the cache's answer and the build.
fn refuse_another_in_builds(ring: &Arc<KeyRing>, cache: Arc<KeyCache>, n: usize) {
    if n == 0 {
        return;
    }
    let weak = Arc::downgrade(ring);
    *ring.hooks.before_build.lock().unwrap() = Some(Box::new(move || {
        refuse_another_key(&cache);
        if let Some(ring) = weak.upgrade() {
            refuse_another_in_builds(&ring, cache, n - 1);
        }
    }));
}

#[test]
fn a_refusal_of_another_key_as_a_new_key_comes_back_holds_back_nothing() {
    let fx = Fx::new();
    let ring = Arc::new(fx.ring(ACME));
    // Once: the new index key is asked for again, and the seal goes on with it.
    refuse_another_in_builds(&ring, fx.cache.clone(), 1);
    fx.seal_and_write(&ring, ACME);
    assert_eq!(fx.rows.all(ACME).len(), 2, "one index key and one DEK");
    // In both tries: the seal fails and the new key's row is retired. The healthy make is not
    // taken as a withdrawal: the next seal makes its keys at once.
    ring.forget();
    refuse_another_in_builds(&ring, fx.cache.clone(), 2);
    assert!(matches!(
        ring.seal_value(&cell(ACME), b"value"),
        Err(RingError::NotKept)
    ));
    assert!(ring.hooks.before_build.lock().unwrap().is_none());
    ring.seal_value(&cell(ACME), b"value").unwrap();
}

#[test]
fn a_withdrawn_kek_after_a_restart_is_asked_once_per_back_off() {
    let mut fx = Fx::new();
    let first = fx.ring(ACME);
    fx.seal_and_write(&first, ACME);
    drop(first);
    fx.restart();
    let ring = fx.ring(ACME);
    fx.wrapper
        .fail_tenant(ACME, Some(WrapErrorKind::KeyDisabled));
    let calls = fx.wrapper.calls();
    for _ in 0..5 {
        assert!(matches!(
            ring.seal_record(&record(ACME)),
            Err(RingError::Withdrawn(WrapErrorKind::KeyDisabled))
        ));
    }
    assert_eq!(
        fx.wrapper.calls(),
        calls + 2,
        "the newest index key and the newest data key; then the back-off"
    );
}

#[test]
fn a_call_to_the_kek_a_forget_overtakes_leaves_no_key_in_the_cache() {
    let fx = Fx::new();
    let ring = Arc::new(fx.ring(ACME));
    let sealed = fx.seal_and_write(&ring, ACME);
    past_cache(&fx);
    for open in [false, true] {
        // The whole forget runs after the operation checked the generation and before its
        // call, so the cache takes the call for one made after the forget.
        let weak = Arc::downgrade(&ring);
        *ring.hooks.before_unwrap.lock().unwrap() = Some(Box::new(move || {
            weak.upgrade().unwrap().forget();
        }));
        let failed = if open {
            ring.open_record(sealed.envelope()).unwrap_err()
        } else {
            ring.seal_record(&record(ACME)).unwrap_err()
        };
        assert!(matches!(failed, RingError::Dropped), "{failed:?}");
        assert!(ring.hooks.before_unwrap.lock().unwrap().is_none());
        assert_eq!(fx.cache.cached_keys(ACME), 0, "no key left in the cache");
        assert_eq!(ring.held_for_tests(), HeldView::default());
    }
}

#[test]
fn a_seal_that_starts_during_a_forget_uses_none_of_the_forgotten_keys() {
    let fx = Fx::new();
    let ring = Arc::new(fx.ring(ACME));
    let old = dek_of(&fx.seal_and_write(&ring, ACME));
    let weak = Arc::downgrade(&ring);
    *ring.hooks.mid_forget.lock().unwrap() = Some(Box::new(move || {
        let ring = weak.upgrade().unwrap();
        assert_eq!(ring.held_for_tests(), HeldView::default());
        let sealed = ring.seal_value(&cell(ACME), b"value").unwrap();
        assert_ne!(sealed.envelope.dek(), old);
    }));
    ring.forget();
    assert!(ring.hooks.mid_forget.lock().unwrap().is_none());
    assert_eq!(ring.held_for_tests(), HeldView::default());
    assert_eq!(fx.cache.cached_keys(ACME), 0, "no key left in the cache");
    let deks = fx.rows.of(ACME, KeyRowPurpose::Dek);
    assert_eq!(deks.len(), 2);
    assert!(deks.iter().all(|r| r.state == KeyRowState::Retired));
}

#[test]
fn every_use_but_an_open_retires_the_rows_an_open_let_go_of() {
    type Use = fn(&KeyRing);
    let uses: [(&str, Use); 5] = [
        ("seal_record", |r| {
            r.seal_record(&record(ACME)).unwrap();
        }),
        ("seal_value", |r| {
            r.seal_value(&cell(ACME), b"value").unwrap();
        }),
        ("prepare_values", |r| {
            r.prepare_values().unwrap();
        }),
        ("maintain", |r| {
            r.maintain().unwrap();
        }),
        ("forget", KeyRing::forget),
    ];
    for (name, used) in uses {
        let fx = Fx::new();
        let ring = fx.ring(ACME);
        let sealed = fx.seal_and_write(&ring, ACME);
        let state = || fx.rows.row(ACME, &dek_of(&sealed)).state;
        fx.wrapper
            .fail_tenant(ACME, Some(WrapErrorKind::KeyDisabled));
        past_cache(&fx);
        ring.open_record(sealed.envelope()).unwrap_err();
        ring.open_record(sealed.envelope()).unwrap_err();
        assert_eq!(state(), KeyRowState::Active, "{name}");
        // The KEK answers again, so nothing in the use itself drops the keys.
        fx.wrapper.fail_tenant(ACME, None);
        used(&ring);
        assert_eq!(state(), KeyRowState::Retired, "{name}");
    }
}

#[test]
fn a_refused_index_row_drops_the_rings_own_dek_when_the_kek_refuses_it_too() {
    let mut fx = Fx::new();
    let first = fx.ring(ACME);
    fx.seal_and_write(&first, ACME);
    drop(first);
    fx.restart();
    let ring = fx.ring(ACME);
    // A value seal makes the DEK alone; the first record seal then looks for an index key.
    ring.seal_value(&cell(ACME), b"value").unwrap();
    let dek = ring.active_dek().unwrap();
    let rows = fx.rows.all(ACME).len();
    fx.wrapper
        .fail_tenant(ACME, Some(WrapErrorKind::KeyDisabled));
    let calls = fx.wrapper.calls();
    assert!(matches!(
        ring.seal_record(&record(ACME)),
        Err(RingError::Withdrawn(WrapErrorKind::KeyDisabled))
    ));
    assert_eq!(fx.wrapper.calls(), calls + 2, "the index row, then the DEK");
    assert_eq!(ring.held_for_tests(), HeldView::default());
    assert_eq!(fx.rows.row(ACME, &dek).state, KeyRowState::Retired);
    assert!(ring.seal_record(&record(ACME)).is_err());
    assert_eq!(fx.wrapper.calls(), calls + 2, "held back");
    assert_eq!(fx.rows.all(ACME).len(), rows, "no key made");
}

#[test]
fn a_forget_after_the_keys_are_checked_makes_no_further_call() {
    type Use = Box<dyn Fn(&KeyRing, &SealedRecord, &attenuo_audit::seal::ValueEnvelope) -> bool>;
    let uses: Vec<(&str, Use)> = vec![
        (
            "seal_record",
            Box::new(|r, _, _| r.seal_record(&record(ACME)).is_ok()),
        ),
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
        let ring = Arc::new(fx.ring(ACME));
        let sealed = fx.seal_and_write(&ring, ACME);
        let value = ring.seal_value(&cell(ACME), b"value").unwrap().envelope;
        let weak = Arc::downgrade(&ring);
        *ring.hooks.before_use.lock().unwrap() = Some(Box::new(move || {
            weak.upgrade().unwrap().forget();
        }));
        let calls = fx.wrapper.calls();
        assert!(!used(&ring, &sealed, &value), "{name} ran after a forget");
        assert!(ring.hooks.before_use.lock().unwrap().is_none(), "{name}");
        assert_eq!(fx.wrapper.calls(), calls, "{name} called the KEK again");
        assert_eq!(fx.cache.cached_keys(ACME), 0, "{name}");
    }
}

#[test]
fn a_forget_while_a_seal_waits_to_make_its_first_key_makes_no_call() {
    let fx = Fx::new();
    let ring = Arc::new(fx.ring(ACME));
    let weak = Arc::downgrade(&ring);
    *ring.hooks.before_making.lock().unwrap() = Some(Box::new(move || {
        weak.upgrade().unwrap().forget();
    }));
    assert!(matches!(
        ring.seal_record(&record(ACME)),
        Err(RingError::Dropped)
    ));
    assert_eq!(fx.wrapper.wraps(), 0);
    assert!(fx.rows.all(ACME).is_empty());
}

#[test]
fn a_kept_opened_key_the_kek_withdraws_takes_the_rings_own_keys_with_it() {
    let mut fx = Fx::new();
    let (ring, _, theirs) = full_ring(&mut fx);
    past_cache(&fx);
    fx.wrapper
        .fail_tenant(ACME, Some(WrapErrorKind::KeyDisabled));
    let active = ring.active_dek().unwrap();
    let unwraps = fx.wrapper.unwraps();
    assert!(matches!(
        ring.open_record(theirs.envelope()),
        Err(RingError::Withdrawn(WrapErrorKind::KeyDisabled))
    ));
    assert_eq!(ring.held_for_tests(), HeldView::default());
    assert_eq!(
        fx.rows.row(ACME, &active).state,
        KeyRowState::Active,
        "an open writes no row"
    );
    assert_eq!(
        fx.wrapper.unwraps(),
        unwraps + 2,
        "the first of the ring's own keys refused ends the asking"
    );
}

/// Have the KEK refuse another key of the tenant in `n` refreshes of the ring, after the
/// next `skip`, between the cache's answer and the check of the handle.
fn refuse_another_in_refreshes(ring: &Arc<KeyRing>, cache: Arc<KeyCache>, skip: usize, n: usize) {
    if n == 0 {
        return;
    }
    let weak = Arc::downgrade(ring);
    *ring.hooks.after_unwrap.lock().unwrap() = Some(Box::new(move || {
        let (skip, n) = if skip > 0 {
            (skip - 1, n)
        } else {
            refuse_another_key(&cache);
            (0, n - 1)
        };
        if let Some(ring) = weak.upgrade() {
            refuse_another_in_refreshes(&ring, cache, skip, n);
        }
    }));
}

/// Another key of the tenant is refused: the cache drops the tenant's keys and records a
/// key-level failure.
fn refuse_another_key(cache: &KeyCache) {
    let other = Kek::default();
    other.fail_all(Some(WrapErrorKind::KeyDenied));
    let ctx = WrapContext::new(ACME, "dek-other", KeyPurpose::Dek).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    assert!(cache
        .unwrap(&other, &Wrapped::new(1, vec![1; 60]), &ctx, deadline)
        .is_err());
}

#[test]
fn refusals_of_another_key_during_an_open_let_none_of_the_rings_own_keys_go() {
    // The DEK is asked for first, then the index key.
    for skip in [0, 1] {
        let fx = Fx::new();
        let ring = Arc::new(fx.ring(ACME));
        let sealed = fx.seal_and_write(&ring, ACME);
        let held = ring.held_for_tests();
        refuse_another_in_refreshes(&ring, fx.cache.clone(), skip, 2);
        // The key is read from its row for this open.
        ring.open_record(sealed.envelope()).unwrap();
        assert!(ring.hooks.after_unwrap.lock().unwrap().is_none());
        let now = ring.held_for_tests();
        assert_eq!(
            (now.active, now.spare, now.index),
            (held.active, held.spare, held.index),
            "skip {skip}"
        );
    }
}

#[test]
fn a_refused_index_row_and_refusals_of_another_key_do_not_end_the_search() {
    let mut fx = Fx::new();
    let first = fx.ring(ACME);
    let refused = index_of(&fx.seal_and_write(&first, ACME));
    drop(first);
    fx.restart();
    let ring = Arc::new(fx.ring(ACME));
    ring.seal_value(&cell(ACME), b"value").unwrap();
    let dek = ring.active_dek();
    fx.wrapper
        .refuse_key(&refused, WrapErrorKind::UnwrapRefused);
    // The ring asks for its own DEK after the refusal of the row; both tries meet a refusal
    // of another key. The KEK gave the DEK back, so nothing of the ring's is refused.
    refuse_another_in_refreshes(&ring, fx.cache.clone(), 0, 2);
    let sealed = fx.seal_and_write(&ring, ACME);
    assert!(ring.hooks.after_unwrap.lock().unwrap().is_none());
    assert_ne!(index_of(&sealed), refused);
    assert_eq!(Some(dek_of(&sealed)), dek);
}

#[test]
fn an_open_refused_for_the_rings_own_index_key_lets_its_keys_go_and_writes_no_row() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    let sealed = fx.seal_and_write(&ring, ACME);
    past_cache(&fx);
    fx.wrapper
        .refuse_key(&index_of(&sealed), WrapErrorKind::KeyDisabled);
    assert!(matches!(
        ring.open_record(sealed.envelope()),
        Err(RingError::Withdrawn(WrapErrorKind::KeyDisabled))
    ));
    assert_eq!(ring.held_for_tests(), HeldView::default());
    assert_eq!(
        fx.rows.row(ACME, &dek_of(&sealed)).state,
        KeyRowState::Active,
        "an open writes no row"
    );
}

#[test]
fn a_key_taken_from_the_cache_during_a_forget_does_not_stay_in_the_ring() {
    let mut fx = Fx::new();
    let (ring, ours, theirs) = full_ring(&mut fx);
    let weak = Arc::downgrade(&ring);
    let old = dek_of(&ours);
    // The ring dropped its keys and the cache still holds them.
    *ring.hooks.within_forget.lock().unwrap() = Some(Box::new(move || {
        let ring = weak.upgrade().unwrap();
        assert_eq!(ring.held_for_tests(), HeldView::default());
        ring.open_record(theirs.envelope()).unwrap();
        let sealed = ring.seal_record(&record(ACME)).unwrap();
        assert_ne!(dek_of(&sealed), old);
        let held = ring.held_for_tests();
        assert!(held.active.is_some() && held.index.is_some() && !held.opened.is_empty());
    }));
    ring.forget();
    assert!(ring.hooks.within_forget.lock().unwrap().is_none());
    assert_eq!(ring.held_for_tests(), HeldView::default());
    let sealing = fx.rows.of(ACME, KeyRowPurpose::Dek);
    let live = sealing.iter().filter(|r| r.state != KeyRowState::Retired);
    assert_eq!(live.count(), 1, "the other process's DEK alone");
}

#[test]
fn a_call_that_a_forget_overtook_costs_a_later_seal_nothing() {
    let fx = Fx::new();
    let ring = Arc::new(fx.ring(ACME));
    fx.seal_and_write(&ring, ACME);
    past_cache(&fx);
    // During the call for the index key the ring is forgotten, and another seal makes its
    // keys. The first operation then leaves the cache as it is.
    let weak = Arc::downgrade(&ring);
    *fx.wrapper.within_unwrap.lock().unwrap() = Some(Box::new(move || {
        let ring = weak.upgrade().unwrap();
        ring.forget();
        ring.seal_value(&cell(ACME), b"value").unwrap();
    }));
    assert!(matches!(
        ring.seal_record(&record(ACME)),
        Err(RingError::Dropped)
    ));
    assert_eq!(fx.cache.cached_keys(ACME), 1, "the later seal's DEK");
    let calls = fx.wrapper.calls();
    ring.seal_value(&cell(ACME), b"value").unwrap();
    assert_eq!(fx.wrapper.calls(), calls);
}

#[test]
fn refusals_of_another_key_cost_a_seal_or_a_run_of_the_timer_none_of_the_rings_own_keys() {
    let refused = |r: Result<(), RingError>| {
        assert!(matches!(r, Err(RingError::NotKept)), "{r:?}");
    };
    // The index key in a seal.
    let fx = Fx::new();
    let ring = Arc::new(fx.ring(ACME));
    fx.seal_and_write(&ring, ACME);
    let held = ring.held_for_tests();
    refuse_another_in_refreshes(&ring, fx.cache.clone(), 0, 2);
    refused(ring.seal_record(&record(ACME)).map(|_| ()));
    assert_eq!(ring.held_for_tests(), held);
    // The index key in a run of the timer, after the active DEK.
    refuse_another_in_refreshes(&ring, fx.cache.clone(), 1, 2);
    refused(ring.maintain().map(|_| ()));
    assert_eq!(ring.held_for_tests(), held);
    // The spare as it is taken into use.
    let spare = spare_due_at_next_seal(&fx, &ring);
    refuse_another_in_refreshes(&ring, fx.cache.clone(), 0, 2);
    refused(ring.seal_value(&cell(ACME), b"value").map(|_| ()));
    assert_eq!(ring.spare_dek().as_deref(), Some(spare.as_str()));
    assert_eq!(fx.rows.row(ACME, &spare).state, KeyRowState::Spare);
    ring.seal_value(&cell(ACME), b"value").unwrap();
    assert_eq!(ring.active_dek().as_deref(), Some(spare.as_str()));
}

#[test]
fn a_kek_out_of_reach_for_the_rings_own_keys_ends_the_index_search() {
    let mut fx = Fx::new();
    let first = fx.ring(ACME);
    let refused = index_of(&fx.seal_and_write(&first, ACME));
    drop(first);
    fx.restart();
    let ring = Arc::new(fx.ring(ACME));
    ring.seal_value(&cell(ACME), b"value").unwrap();
    let held = ring.held_for_tests();
    fx.wrapper
        .refuse_key(&refused, WrapErrorKind::UnwrapRefused);
    let dek = held.active.as_deref().unwrap();
    fx.wrapper.refuse_key(dek, WrapErrorKind::Unavailable);
    let calls = fx.wrapper.calls();
    for _ in 0..3 {
        assert!(matches!(
            ring.seal_record(&record(ACME)),
            Err(RingError::Unavailable(_))
        ));
    }
    assert_eq!(fx.wrapper.calls(), calls + 2, "the row, the DEK, no wrap");
    assert_eq!(ring.held_for_tests(), held);
}

#[test]
fn a_row_the_store_could_not_retire_is_retired_by_a_later_use() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    let sealed = fx.seal_and_write(&ring, ACME);
    let state = || fx.rows.row(ACME, &dek_of(&sealed)).state;
    *fx.rows.fail_retires.lock().unwrap() = 1;
    ring.forget();
    assert_eq!(state(), KeyRowState::Active);
    ring.seal_value(&cell(ACME), b"value").unwrap();
    assert_eq!(state(), KeyRowState::Retired);
}

#[test]
fn a_withdrawal_an_open_finds_drops_every_opened_key_of_a_ring_that_seals_nothing() {
    let mut fx = Fx::new();
    let theirs = records_of_other_processes(&mut fx, 2);
    let ring = fx.ring(ACME);
    for sealed in &theirs {
        ring.open_record(sealed.envelope()).unwrap();
    }
    assert!(ring.held_for_tests().opened.len() > 2);
    past_cache(&fx);
    fx.wrapper
        .fail_tenant(ACME, Some(WrapErrorKind::KeyDisabled));
    assert!(matches!(
        ring.open_record(theirs[0].envelope()),
        Err(RingError::Withdrawn(WrapErrorKind::KeyDisabled))
    ));
    assert_eq!(ring.held_for_tests(), HeldView::default());
}

#[test]
fn a_run_of_the_timer_goes_on_after_refusals_of_another_key() {
    let mut fx = Fx::new();
    let (ring, _, _) = full_ring(&mut fx);
    let held = ring.held_for_tests();
    refuse_another_in_refreshes(&ring, fx.cache.clone(), 0, 2);
    assert!(matches!(ring.maintain(), Err(RingError::NotKept)));
    let now = ring.held_for_tests();
    assert_eq!(
        (now.active, now.spare, now.index),
        (held.active, held.spare, held.index)
    );
    assert!(now.opened.is_empty(), "{:?}", now.opened);
}

/// A node that may not write asks the KEK for no new key: not in a seal and not on the timer.
/// It still reads. Once it may write it makes its keys at once: a refusal of the store holds
/// back nothing.
#[test]
fn a_node_that_may_not_write_makes_no_call_to_make_a_key() {
    let mut fx = Fx::new();
    let other = fx.ring(ACME);
    let theirs = fx.seal_and_write(&other, ACME);
    drop(other);
    fx.restart();
    let ring = fx.ring(ACME);
    let rows = fx.rows.all(ACME).len();
    fx.stands_by.store(true, Ordering::SeqCst);
    fx.clock.advance(RingConfig::default().dek_max_age);
    let wraps = fx.wrapper.wraps();
    let fenced = |e: Option<RingError>| {
        assert!(
            matches!(
                e,
                Some(RingError::Store(AuditError::LeaderFenced { epoch: None }))
            ),
            "{e:?}"
        );
    };
    fenced(ring.seal_record(&record(ACME)).err());
    fenced(ring.seal_value(&cell(ACME), b"value").err());
    fenced(ring.prepare_values().err());
    fenced(ring.maintain().err());
    assert_eq!(fx.wrapper.wraps(), wraps, "no key was sent to be wrapped");
    assert_eq!(fx.rows.all(ACME).len(), rows);
    ring.open_record(theirs.envelope()).unwrap();

    fx.stands_by.store(false, Ordering::SeqCst);
    fx.seal_and_write(&ring, ACME);
    assert!(fx.wrapper.wraps() > wraps);
}

/// Another process's record under a key whose row the KEK refuses, and a ring that has keys of
/// its own.
fn with_a_damaged_row() -> (Fx, KeyRing, SealedRecord, SealedRecord) {
    let mut fx = Fx::new();
    let other = fx.ring(ACME);
    let theirs = fx.seal_and_write(&other, ACME);
    drop(other);
    fx.restart();
    let ring = fx.ring(ACME);
    let ours = fx.seal_and_write(&ring, ACME);
    swap_wrapped(&fx, &dek_of(&theirs), &dek_of(&ours));
    (fx, ring, theirs, ours)
}

/// A row the KEK refused is answered for with the same error and no call for [`REFUSED_FOR`],
/// and seals go on meanwhile with no call either. Then the KEK is asked again.
#[test]
fn a_refused_row_is_answered_for_with_no_call_for_a_while() {
    let (fx, ring, theirs, ours) = with_a_damaged_row();
    let id = dek_of(&theirs);
    is_row_refused(ring.open_record(theirs.envelope()), &id);
    let (calls, held) = (fx.wrapper.calls(), ring.held_for_tests());
    for _ in 0..5 {
        is_row_refused(ring.open_record(theirs.envelope()), &id);
        assert_eq!(dek_of(&fx.seal_and_write(&ring, ACME)), dek_of(&ours));
    }
    fx.clock.advance(REFUSED_FOR - Duration::from_secs(1));
    is_row_refused(ring.open_record(theirs.envelope()), &id);
    assert_eq!(fx.wrapper.calls(), calls, "no call");
    assert_eq!(ring.held_for_tests(), held);
    // A refusal answered from memory is not a new one: it does not last longer for being used.
    fx.clock.advance(Duration::from_secs(1));
    is_row_refused(ring.open_record(theirs.envelope()), &id);
    assert!(fx.wrapper.calls() > calls, "asked again");
    let calls = fx.wrapper.calls();
    is_row_refused(ring.open_record(theirs.envelope()), &id);
    assert_eq!(fx.wrapper.calls(), calls, "and remembered again");
}

/// A key the KEK gives again after a refusal of its row works once the refusal is forgotten: at
/// the latest after [`REFUSED_FOR`], at once for a row that was repaired, and at once after a
/// forget of the tenant.
#[test]
fn a_refused_row_that_comes_back_is_used_again() {
    let kind = WrapErrorKind::UnwrapRefused;
    let mut fx = Fx::new();
    let other = fx.ring(ACME);
    let theirs = fx.seal_and_write(&other, ACME);
    drop(other);
    fx.restart();
    let id = dek_of(&theirs);
    let refuse = |ring: &KeyRing| {
        fx.wrapper.refuse_key(&id, kind);
        is_row_refused(ring.open_record(theirs.envelope()), &id);
        fx.wrapper.refuse_keys.lock().unwrap().clear();
        is_row_refused(ring.open_record(theirs.envelope()), &id);
    };
    let ring = fx.ring(ACME);
    fx.seal_and_write(&ring, ACME);
    refuse(&ring);
    fx.clock.advance(REFUSED_FOR);
    ring.open_record(theirs.envelope()).unwrap();

    // The cache holds the key by now, and an open would not ask for it.
    ring.forget();
    fx.seal_and_write(&ring, ACME);
    refuse(&ring);
    ring.forget();
    ring.open_record(theirs.envelope()).unwrap();

    let (fx, ring, theirs, _) = with_a_damaged_row();
    let id = dek_of(&theirs);
    is_row_refused(ring.open_record(theirs.envelope()), &id);
    fx.rows.changed.lock().unwrap().clear();
    ring.open_record(theirs.envelope()).unwrap();
}

/// A withdrawal of the tenant's keys is not a refused row: it is not remembered, so the keys
/// work again with the next call. Nor does it end what is remembered of a refused row; while
/// the ring's own keys are refused that row's error is the withdrawal, with no call for it.
#[test]
fn a_withdrawal_is_not_remembered_and_keeps_what_is() {
    let gone = WrapErrorKind::KeyDisabled;
    let withdrawn = |r: Result<DecisionRecord, RingError>, kind: WrapErrorKind| match r {
        Err(RingError::Withdrawn(k)) => assert_eq!(k, kind),
        other => panic!("{:?}", other.err()),
    };
    let (mut fx, ring, damaged, _) = with_a_damaged_row();
    drop(ring);
    fx.restart();
    let third = fx.ring(ACME);
    let good = fx.seal_and_write(&third, ACME);
    drop(third);
    fx.restart();
    let ring = fx.ring(ACME);
    fx.seal_and_write(&ring, ACME);
    is_row_refused(ring.open_record(damaged.envelope()), &dek_of(&damaged));

    fx.wrapper.fail_tenant(ACME, Some(gone));
    withdrawn(ring.open_record(good.envelope()), gone);
    assert_eq!(ring.held_for_tests(), HeldView::default());
    let calls = fx.wrapper.calls();
    withdrawn(
        ring.open_record(damaged.envelope()),
        WrapErrorKind::UnwrapRefused,
    );
    assert_eq!(fx.wrapper.calls(), calls, "no call for the refused row");

    fx.wrapper.fail_tenant(ACME, None);
    ring.open_record(good.envelope()).unwrap();
    let calls = fx.wrapper.calls();
    is_row_refused(ring.open_record(damaged.envelope()), &dek_of(&damaged));
    assert_eq!(fx.wrapper.calls(), calls, "still remembered");
}

/// The rows remembered are at most [`MAX_REFUSED_ROWS`]: past them the longest remembered is
/// asked for again, and no other.
#[test]
fn the_refused_rows_remembered_are_bounded() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    let sealed = fx.seal_and_write(&ring, ACME);
    let row = fx.rows.row(ACME, &index_of(&sealed));
    let ids: Vec<String> = (0..=MAX_REFUSED_ROWS).map(|n| format!("ix-{n}")).collect();
    let key = |id: &str| (ACME.to_owned(), KeyRowPurpose::Index, id.to_owned());
    let vouched = fx.chain.held.lock().unwrap()[&key(&row.id)].clone();
    for id in &ids {
        fx.rows
            .insert_key_row(
                &tenant(ACME),
                &KeyRow {
                    id: id.clone(),
                    ..row.clone()
                },
            )
            .unwrap();
        fx.chain
            .held
            .lock()
            .unwrap()
            .insert(key(id), vouched.clone());
        // Wrapped for another key id, so refused; each a little after the last.
        is_row_refused(ring.tag_under(id, TagField::Subject, "alice"), id);
        fx.clock.advance(Duration::from_millis(100));
    }
    let asks = |id: &str| {
        let calls = fx.wrapper.unwraps();
        is_row_refused(ring.tag_under(id, TagField::Subject, "alice"), id);
        fx.wrapper.unwraps() > calls
    };
    assert!(!asks(&ids[1]), "the second of them is still remembered");
    assert!(!asks(&ids[MAX_REFUSED_ROWS]), "and the last");
    assert!(asks(&ids[0]), "the first was dropped");
    assert!(asks(&ids[1]), "for which the next went");
    assert!(!asks(&ids[MAX_REFUSED_ROWS]));
}

/// The search for an index key to seal with skips a row the KEK refused before with no call.
#[test]
fn the_search_for_an_index_key_remembers_a_refused_row() {
    let (fx, first, second) = with_a_damaged_index_row();
    let ring = fx.ring(ACME);
    assert_eq!(index_of(&fx.seal_and_write(&ring, ACME)), index_of(&second));
    let damaged = index_of(&first);
    let asked = fx.wrapper.asked_for(&damaged);
    for _ in 0..3 {
        // Each seal searches again: the ring let go of its keys.
        ring.let_go();
        assert_eq!(index_of(&fx.seal_and_write(&ring, ACME)), index_of(&second));
    }
    assert_eq!(fx.wrapper.asked_for(&damaged), asked, "not asked for again");
    fx.clock.advance(REFUSED_FOR);
    ring.let_go();
    fx.seal_and_write(&ring, ACME);
    assert_eq!(fx.wrapper.asked_for(&damaged), asked + 1);
}

/// The KEK is another one than the keys of the store were wrapped with: it wraps, and does not
/// give one of them back. A ring that has no key any more makes none with it, seals nothing and
/// says so, until the right one is there again.
#[test]
fn nothing_is_made_or_sealed_with_another_kek_than_the_stores() {
    let refused = WrapErrorKind::UnwrapRefused;
    for restarted in [false, true] {
        let mut fx = Fx::new();
        let mut ring = fx.ring(ACME);
        let sealed = fx.seal_and_write(&ring, ACME);
        if restarted {
            fx.restart();
            ring = fx.ring(ACME);
        } else {
            ring.forget();
        }
        fx.wrapper.refuse_unwrap(Some(refused));
        let (rows, wraps) = (fx.rows.all(ACME).len(), fx.wrapper.wraps());
        let expected = index_of(&sealed);
        for _ in 0..3 {
            for e in [
                ring.seal_record(&record(ACME)).map(drop).unwrap_err(),
                ring.seal_value(&cell(ACME), b"value")
                    .map(drop)
                    .unwrap_err(),
                ring.check_newest().unwrap_err(),
            ] {
                assert!(
                    matches!(&e, RingError::WrongKey(id) if *id == expected),
                    "{e:?}"
                );
            }
            ring.maintain().ok();
            fx.clock.advance(MAKE_BACKOFF);
        }
        assert_eq!(
            (fx.rows.all(ACME).len(), fx.wrapper.wraps()),
            (rows, wraps),
            "no key made"
        );
        assert_eq!(ring.held_for_tests(), HeldView::default());
        fx.wrapper.refuse_unwrap(None);
        let after = fx.seal_and_write(&ring, ACME);
        assert_eq!(index_of(&after), index_of(&sealed));
        ring.open_record(sealed.envelope()).unwrap();
    }
}

/// A ring with no key of its own asks for the newest of the store when a row is refused. Once the
/// KEK gave none of them back, the refusal of the next row means the same, and asks for that row
/// alone.
#[test]
fn the_newest_keys_are_not_asked_for_at_each_refused_row() {
    let mut fx = Fx::new();
    let others = records_of_other_processes(&mut fx, 4);
    let ring = fx.ring(ACME);
    fx.wrapper.refuse_unwrap(Some(WrapErrorKind::UnwrapRefused));
    let mut calls = Vec::new();
    for theirs in &others[..3] {
        let before = fx.wrapper.calls();
        let e = ring.open_record(theirs.envelope()).unwrap_err();
        assert!(
            matches!(e, RingError::WrongKey(_) | RingError::Withdrawn(_)),
            "{e:?}"
        );
        calls.push(fx.wrapper.calls() - before);
    }
    assert_eq!(calls, [3, 1, 1]);
}

/// A row is refused, the ring has no key of its own, and the newest keys of the store say nothing
/// of the KEK: a fault of the store, or a newest key with no row. The refusal is not remembered,
/// so the row is asked for again at its next use.
#[test]
fn a_refusal_that_the_store_cannot_judge_is_not_remembered() {
    for missing in [false, true] {
        let mut fx = Fx::new();
        let others = records_of_other_processes(&mut fx, 2);
        let (first, newest) = (dek_of(&others[0]), dek_of(&others[1]));
        let ring = fx.ring(ACME);
        fx.wrapper.refuse_key(&first, WrapErrorKind::UnwrapRefused);
        if missing {
            fx.rows.gone.lock().unwrap().insert(newest);
            is_row_refused(ring.open_record(others[0].envelope()), &first);
        } else {
            fx.chain.fail_newest.store(true, Ordering::SeqCst);
            let e = ring.open_record(others[0].envelope()).unwrap_err();
            assert!(matches!(e, RingError::Store(_)), "{e:?}");
        }
        fx.wrapper.refuse_keys.lock().unwrap().clear();
        ring.open_record(others[0].envelope()).unwrap();
    }
}

/// One of the two newest keys is refused and the other comes back: the KEK is the store's, and the
/// row of the first is damaged, or was wrapped with a version that is disabled. A new key is made
/// in its place, what was sealed under it is refused alone, and it opens again once the row does.
#[test]
fn one_refused_row_of_the_newest_two_does_not_stop_the_store() {
    for kind in [WrapErrorKind::UnwrapRefused, WrapErrorKind::KeyDisabled] {
        for of in [KeyRowPurpose::Index, KeyRowPurpose::Dek] {
            for restarted in [false, true] {
                let mut fx = Fx::new();
                let mut ring = fx.ring(ACME);
                let sealed = fx.seal_and_write(&ring, ACME);
                let damaged = match of {
                    KeyRowPurpose::Index => index_of(&sealed),
                    KeyRowPurpose::Dek => dek_of(&sealed),
                };
                if restarted {
                    fx.restart();
                    ring = fx.ring(ACME);
                } else {
                    ring.forget();
                }
                fx.wrapper.refuse_key(&damaged, kind);
                ring.check_newest().unwrap();
                let after = fx.seal_and_write(&ring, ACME);
                assert_ne!(dek_of(&after), dek_of(&sealed));
                let same_index = index_of(&after) == index_of(&sealed);
                assert_eq!(same_index, of == KeyRowPurpose::Dek);
                let e = ring.open_record(sealed.envelope()).unwrap_err();
                assert!(
                    matches!(&e, RingError::RowRefused { id, .. } if *id == damaged),
                    "{e:?}"
                );
                ring.open_record(after.envelope()).unwrap();
                fx.wrapper.refuse_keys.lock().unwrap().clear();
                fx.clock.advance(REFUSED_FOR);
                ring.open_record(sealed.envelope()).unwrap();
            }
        }
    }
}

/// One of the two newest keys is refused as they are asked for: the keys in memory stay, since the
/// other one comes back.
#[test]
fn a_refused_newest_row_drops_no_key_that_is_in_memory() {
    let mut fx = Fx::new();
    let others = records_of_other_processes(&mut fx, 3);
    let ring = fx.ring(ACME);
    ring.open_record(others[0].envelope()).unwrap();
    let held = fx.cache.cached_keys(ACME);
    for theirs in &others[1..] {
        fx.wrapper
            .refuse_key(&dek_of(theirs), WrapErrorKind::UnwrapRefused);
    }
    is_row_refused(ring.open_record(others[1].envelope()), &dek_of(&others[1]));
    assert_eq!(fx.cache.cached_keys(ACME), held);
    let calls = fx.wrapper.calls();
    ring.open_record(others[0].envelope()).unwrap();
    assert_eq!(fx.wrapper.calls(), calls);
}

/// The keys are let go of between the two steps of the check at a start or a takeover, as the
/// timer of the term before can do. The check is made once more, and passes.
#[test]
fn a_check_whose_keys_are_let_go_of_is_made_again() {
    let mut fx = Fx::new();
    fx.seal_and_write(&fx.ring(ACME), ACME);
    fx.restart();
    let ring = Arc::new(fx.ring(ACME));
    let (weak, before) = (Arc::downgrade(&ring), fx.wrapper.calls());
    let calls = AtomicU64::new(0);
    fx.wrapper.on_unwrap(Some(Box::new(move || {
        // After the two newest keys were asked for, as the first of them is read.
        if calls.fetch_add(1, Ordering::SeqCst) == 2 {
            weak.upgrade().unwrap().forget();
        }
    })));
    ring.check_newest().unwrap();
    assert_eq!(
        fx.wrapper.calls() - before,
        3 + 4,
        "asked again from the start"
    );
}

/// A KEK that is changed after it was held to the store and before it wraps the new key: the
/// row of that key is not written.
#[test]
fn a_kek_changed_before_the_wrap_leaves_no_row() {
    let mut fx = Fx::new();
    let sealed = fx.seal_and_write(&fx.ring(ACME), ACME);
    fx.restart();
    let ring = fx.ring(ACME);
    let (rows, wraps) = (fx.rows.all(ACME).len(), fx.wrapper.wraps());
    fx.wrapper
        .another_from_next_wrap
        .store(true, Ordering::SeqCst);
    let e = ring.seal_record(&record(ACME)).map(drop).unwrap_err();
    assert!(matches!(e, RingError::Withdrawn(_)), "{e:?}");
    assert_eq!(fx.wrapper.wraps(), wraps + 1);
    assert_eq!(fx.rows.all(ACME).len(), rows);
    // Then no key is wrapped either.
    fx.clock.advance(MAKE_BACKOFF);
    let e = ring.seal_record(&record(ACME)).map(drop).unwrap_err();
    assert!(matches!(e, RingError::WrongKey(_)), "{e:?}");
    assert_eq!(fx.wrapper.wraps(), wraps + 1);
    fx.wrapper.refuse_unwrap(None);
    fx.clock.advance(MAKE_BACKOFF);
    let after = fx.seal_and_write(&ring, ACME);
    assert_eq!(index_of(&after), index_of(&sealed));
}

/// A store that was encrypted has an index key and a data key. A chain that vouches for none of
/// one kind, and a key of it that has no row, refuse every seal: no first key is made there.
#[test]
fn a_ring_of_an_encrypted_store_makes_no_first_key() {
    let mut fx = Fx::new();
    fx.first_keys = false;
    let fails = |fx: &Fx| {
        let (rows, wraps) = (fx.rows.all(ACME).len(), fx.wrapper.wraps());
        let ring = fx.ring(ACME);
        let e = ring.seal_record(&record(ACME)).map(drop).unwrap_err();
        assert_eq!(ring.check_newest().unwrap_err().to_string(), e.to_string());
        assert_eq!((fx.rows.all(ACME).len(), fx.wrapper.wraps()), (rows, wraps));
        e
    };
    assert!(matches!(fails(&fx), RingError::NoKeys("index key")));
    fx.first_keys = true;
    let first = fx.ring(ACME);
    let sealed = first.seal_record(&record(ACME)).unwrap();
    // The record of its data key is not in the chain.
    fx.chain.write(&sealed.key_records()[..1]);
    fx.first_keys = false;
    assert!(matches!(fails(&fx), RingError::NoKeys("data key")));
    fx.chain.write(&sealed.key_records()[1..]);
    fx.restart();
    fx.rows.gone.lock().unwrap().insert(dek_of(&sealed));
    assert!(matches!(fails(&fx), RingError::UnknownKey(id) if id == dek_of(&sealed)));
    fx.rows.gone.lock().unwrap().clear();
    fx.seal_and_write(&fx.ring(ACME), ACME);
}

/// The smallest cache that the section takes for its unwraps leaves the ring that many opened
/// keys beside its own.
#[test]
fn a_section_at_its_bound_leaves_the_ring_its_unwraps() {
    let section: crate::config::EncryptionSection = toml::from_str(
        "backend = \"file\"\nkey_path = \"/k\"\nmax_cached_keys = 8\nmax_unwraps_per_request = 5",
    )
    .unwrap();
    section.check().unwrap();
    assert_eq!(RingConfig::from_section(&section).max_opened_keys, 5);
}

// ---------------------------------------------------------------------------------------
// How long a process without its keys waits for a key service that is back.

/// A process that starts on a store with keys while the key service is away.
fn started_in_an_outage() -> (Fx, Arc<KeyRing>, SealedRecord) {
    let mut fx = Fx::new();
    let first = fx.ring(ACME);
    let sealed = fx.seal_and_write(&first, ACME);
    drop(first);
    fx.restart();
    let ring = Arc::new(fx.ring(ACME));
    fx.wrapper.refuse_unwrap(Some(WrapErrorKind::Unavailable));
    (fx, ring, sealed)
}

#[track_caller]
fn unavailable<T>(answer: Result<T, RingError>) {
    let Err(e) = answer else {
        panic!("the key service is away");
    };
    assert!(matches!(e, RingError::Unavailable(_)), "{e}");
}

/// The first seal comes after the cache's pause and not after the back-off, also when a use
/// that made no call was refused in the pause: the two waits do not add up.
#[test]
fn the_first_seal_after_an_outage_waits_for_the_pause_only() {
    let (fx, ring, _) = started_in_an_outage();
    unavailable(ring.seal_record(&record(ACME)));
    let calls = fx.wrapper.calls();
    fx.wrapper.refuse_unwrap(None);
    let second = Duration::from_secs(1);
    for _ in 1..RETRY_PAUSE.as_secs() {
        fx.clock.advance(second);
        unavailable(ring.seal_record(&record(ACME)));
    }
    assert_eq!(fx.wrapper.calls(), calls, "no call in the pause");
    fx.clock.advance(second);
    fx.seal_and_write(&ring, ACME);

    // The pause is that of an open, and the first seal comes near its end.
    let (fx, ring, sealed) = started_in_an_outage();
    unavailable(ring.open_record(sealed.envelope()));
    let calls = fx.wrapper.calls();
    fx.wrapper.refuse_unwrap(None);
    fx.clock.advance(RETRY_PAUSE - second);
    unavailable(ring.seal_record(&record(ACME)));
    assert_eq!(fx.wrapper.calls(), calls, "no call in the pause");
    fx.clock.advance(second);
    fx.seal_and_write(&ring, ACME);
}

/// A wrap that found nobody sets no pause of the cache; the next key waits as long as one.
#[test]
fn a_wrap_that_found_nobody_is_tried_again_after_the_pause() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    fx.wrapper.refuse_wrap(Some(WrapErrorKind::Timeout));
    for _ in 0..5 {
        unavailable(ring.seal_record(&record(ACME)));
    }
    assert_eq!(fx.wrapper.wraps(), 1);
    fx.clock.advance(RETRY_PAUSE - Duration::from_secs(1));
    unavailable(ring.seal_record(&record(ACME)));
    assert_eq!(fx.wrapper.wraps(), 1);
    fx.wrapper.refuse_wrap(None);
    fx.clock.advance(Duration::from_secs(1));
    fx.seal_and_write(&ring, ACME);
}

/// While the cache's one call after a pause is under way, a seal does not read the store again
/// and again: it is refused for a second at least.
#[test]
fn a_seal_behind_the_caches_own_try_reads_the_store_once_a_second() {
    let (fx, ring, sealed) = started_in_an_outage();
    unavailable(ring.open_record(sealed.envelope()));
    fx.clock.advance(RETRY_PAUSE);
    let after_the_first = Arc::new(AtomicU64::new(u64::MAX));
    let (behind, rows, more) = (ring.clone(), fx.rows.clone(), after_the_first.clone());
    *fx.wrapper.within_unwrap.lock().unwrap() = Some(Box::new(move || {
        let asked = || rows.calls.load(Ordering::SeqCst);
        unavailable(behind.seal_record(&record(ACME)));
        let after_one = asked();
        for _ in 0..5 {
            unavailable(behind.seal_record(&record(ACME)));
        }
        more.store(asked() - after_one, Ordering::SeqCst);
    }));
    unavailable(ring.open_record(sealed.envelope()));
    assert_eq!(after_the_first.load(Ordering::SeqCst), 0);
}

/// A seal in a thread of its own.
fn sealing(ring: &Arc<KeyRing>) -> Receiver<Result<(), RingError>> {
    let (tell, told) = std::sync::mpsc::channel();
    let ring = ring.clone();
    std::thread::spawn(move || tell.send(ring.seal_record(&record(ACME)).map(drop)));
    told
}

/// The answer of `seal`, which waits for nothing.
#[track_caller]
fn at_once(seal: &Receiver<Result<(), RingError>>) -> Result<(), RingError> {
    let answer = seal.recv_timeout(Duration::from_secs(10));
    answer.expect("an answer while the call runs")
}

/// `seal` has no answer yet.
#[track_caller]
fn waits(seal: &Receiver<Result<(), RingError>>) {
    let early = seal.recv_timeout(Duration::from_millis(200));
    assert!(early.is_err(), "it did not wait: {early:?}");
}

type Hook = Box<dyn FnOnce() + Send>;

/// For a hook of the KEK: a seal that comes now waits, and its answer goes to the receiver.
fn one_that_waits(ring: &Arc<KeyRing>) -> (Hook, Receiver<Receiver<Result<(), RingError>>>) {
    let (tell, told) = std::sync::mpsc::channel();
    let ring = ring.clone();
    let hook = move || {
        let seal = sealing(&ring);
        waits(&seal);
        tell.send(seal).unwrap();
    };
    (Box::new(hook), told)
}

/// The hook of [`one_that_waits`] ran, and its seal came through.
#[track_caller]
fn came_through(told: &Receiver<Receiver<Result<(), RingError>>>) {
    let seal = told.try_recv().expect("the key service was asked");
    at_once(&seal).unwrap();
}

/// One seal tries a key service that was away; the others do not wait for its call.
#[test]
fn a_seal_does_not_wait_for_the_try_of_another() {
    let (fx, ring, _) = started_in_an_outage();
    unavailable(ring.seal_record(&record(ACME)));
    let call = RingConfig::default().kms_timeout;
    // Also when the try begins as late as a first one can still run.
    for after in [RETRY_PAUSE, RETRY_PAUSE + call - Duration::from_secs(1)] {
        fx.clock.advance(after);
        let (tell, told) = std::sync::mpsc::channel();
        let behind = ring.clone();
        *fx.wrapper.within_unwrap.lock().unwrap() = Some(Box::new(move || {
            tell.send(at_once(&sealing(&behind))).unwrap();
        }));
        unavailable(ring.seal_record(&record(ACME)));
        unavailable(told.try_recv().expect("the key service was asked"));
    }

    // The same behind a wrap.
    let fx = Fx::new();
    let ring = Arc::new(fx.ring(ACME));
    fx.wrapper.refuse_wrap(Some(WrapErrorKind::Timeout));
    unavailable(ring.seal_record(&record(ACME)));
    fx.clock.advance(RETRY_PAUSE);
    let (tell, told) = std::sync::mpsc::channel();
    let behind = ring.clone();
    *fx.wrapper.within_wrap.lock().unwrap() = Some(Box::new(move || {
        tell.send(at_once(&sealing(&behind))).unwrap();
    }));
    unavailable(ring.seal_record(&record(ACME)));
    unavailable(told.try_recv().expect("the key service was asked"));
}

/// As above for a ring that has its index key and no data key: it has the index key given back
/// before it makes a data key.
#[test]
fn a_seal_does_not_wait_for_the_try_for_a_data_key() {
    let fx = Fx::new();
    let ring = Arc::new(fx.ring(ACME));
    let kek = fx.wrapper.clone();
    *fx.wrapper.within_wrap.lock().unwrap() = Some(Box::new(move || {
        let then = kek.clone();
        *kek.within_wrap.lock().unwrap() = Some(Box::new(move || {
            then.refuse_wrap(Some(WrapErrorKind::Timeout));
        }));
    }));
    unavailable(ring.seal_record(&record(ACME)));
    assert_eq!(fx.rows.of(ACME, KeyRowPurpose::Index).len(), 1);
    assert_eq!(fx.rows.of(ACME, KeyRowPurpose::Dek).len(), 0);

    fx.wrapper.refuse_unwrap(Some(WrapErrorKind::Timeout));
    fx.clock.advance(RETRY_PAUSE);
    let (tell, told) = std::sync::mpsc::channel();
    let behind = ring.clone();
    *fx.wrapper.within_unwrap.lock().unwrap() = Some(Box::new(move || {
        tell.send(at_once(&sealing(&behind))).unwrap();
    }));
    unavailable(ring.seal_record(&record(ACME)));
    unavailable(told.try_recv().expect("the key service was asked"));

    // With a key service that opens keys and does not wrap, a try is two calls.
    fx.wrapper.refuse_unwrap(None);
    for _ in 0..2 {
        fx.clock.advance(RETRY_PAUSE);
        let calls = fx.wrapper.calls();
        unavailable(ring.seal_record(&record(ACME)));
        assert_eq!(fx.wrapper.calls() - calls, 2);
    }
}

/// The others are refused only while the key service that was away is asked: not once it
/// answered, in the same try or before it, and not after a failure that is old.
#[test]
fn a_seal_waits_for_a_key_service_that_answers() {
    // In the first call after an old failure, and after one of the timer that went well.
    let call = RingConfig::default().kms_timeout;
    for (later, timer) in [(RETRY_PAUSE + call, false), (RETRY_PAUSE, true)] {
        let (fx, ring, _) = started_in_an_outage();
        unavailable(ring.seal_record(&record(ACME)));
        fx.wrapper.refuse_unwrap(None);
        fx.clock.advance(later);
        if timer {
            ring.could_make_a_key().unwrap();
        }
        let (hook, told) = one_that_waits(&ring);
        *fx.wrapper.within_unwrap.lock().unwrap() = Some(hook);
        fx.seal_and_write(&ring, ACME);
        came_through(&told);
    }

    // In the second call of the first try that goes well.
    let (fx, ring, _) = started_in_an_outage();
    unavailable(ring.seal_record(&record(ACME)));
    fx.wrapper.refuse_unwrap(None);
    fx.clock.advance(RETRY_PAUSE);
    let (hook, told) = one_that_waits(&ring);
    let kek = fx.wrapper.clone();
    *fx.wrapper.within_unwrap.lock().unwrap() = Some(Box::new(move || {
        *kek.within_unwrap.lock().unwrap() = Some(hook);
    }));
    fx.seal_and_write(&ring, ACME);
    came_through(&told);

    // As it makes the DEK, once the index key was found.
    let (fx, ring, _) = started_in_an_outage();
    unavailable(ring.seal_record(&record(ACME)));
    fx.wrapper.refuse_unwrap(None);
    fx.clock.advance(RETRY_PAUSE);
    let (hook, told) = one_that_waits(&ring);
    *fx.wrapper.within_wrap.lock().unwrap() = Some(hook);
    fx.seal_and_write(&ring, ACME);
    came_through(&told);
}

/// The same on a store without keys, where the first call is a wrap.
#[test]
fn a_seal_waits_for_the_first_keys_of_a_key_service_that_answers() {
    let first_try = || {
        let fx = Fx::new();
        let ring = Arc::new(fx.ring(ACME));
        fx.wrapper.refuse_wrap(Some(WrapErrorKind::Timeout));
        unavailable(ring.seal_record(&record(ACME)));
        fx.wrapper.refuse_wrap(None);
        fx.clock.advance(RETRY_PAUSE);
        (fx, ring)
    };
    // As the index key is asked back, right after its wrap.
    let (fx, ring) = first_try();
    let (hook, told) = one_that_waits(&ring);
    *fx.wrapper.within_unwrap.lock().unwrap() = Some(hook);
    fx.seal_and_write(&ring, ACME);
    came_through(&told);

    // As the DEK is wrapped, once the index key was made.
    let (fx, ring) = first_try();
    let (hook, told) = one_that_waits(&ring);
    let kek = fx.wrapper.clone();
    *fx.wrapper.within_wrap.lock().unwrap() = Some(Box::new(move || {
        *kek.within_wrap.lock().unwrap() = Some(hook);
    }));
    fx.seal_and_write(&ring, ACME);
    came_through(&told);
}

/// A seal waits for another that asks no key service, whatever the last failure was: for one
/// that takes the spare, here.
#[test]
fn a_seal_waits_for_one_that_takes_the_spare() {
    let fx = Fx::new();
    let ring = Arc::new(fx.ring(ACME));
    fx.seal_and_write(&ring, ACME);
    fx.clock.advance(RingConfig::default().dek_max_age / 2);
    assert!(ring.maintain().unwrap().spare_made);
    ring.set_active_seals_used_for_tests(RingConfig::default().max_seals_per_dek);
    ring.failed_for_tests(RETRY_PAUSE, away());
    let turn = ring.hold_making_for_tests();
    let seal = sealing(&ring);
    waits(&seal);
    drop(turn);
    at_once(&seal).unwrap();

    // Nor is a try that ended taken for one under way.
    let fx = Fx::new();
    let ring = Arc::new(fx.ring(ACME));
    fx.wrapper.refuse_wrap(Some(WrapErrorKind::Timeout));
    for _ in 0..2 {
        unavailable(ring.seal_record(&record(ACME)));
        fx.clock.advance(RETRY_PAUSE);
    }
    fx.wrapper.refuse_wrap(None);
    let turn = ring.hold_making_for_tests();
    let seal = sealing(&ring);
    waits(&seal);
    drop(turn);
    at_once(&seal).unwrap();
}

/// A refusal that the timer gets while a seal asks the key service does not end a try that goes
/// well.
#[test]
fn a_try_that_goes_well_is_not_ended_by_the_timer() {
    let (fx, ring, _) = started_in_an_outage();
    unavailable(ring.seal_record(&record(ACME)));
    fx.wrapper.refuse_unwrap(None);
    fx.clock.advance(RETRY_PAUSE);
    let timer = ring.clone();
    *fx.wrapper.within_unwrap.lock().unwrap() = Some(Box::new(move || {
        timer.failed_for_tests(Duration::from_secs(1), away());
    }));
    fx.seal_and_write(&ring, ACME);
}

/// A due key is asked for once in a pause, however many seals use it meanwhile, and they all go
/// on with the key as it is kept.
#[test]
fn seals_with_a_due_key_make_one_call_in_a_pause() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    fx.seal_and_write(&ring, ACME);
    fx.wrapper.fail_all(Some(WrapErrorKind::Unavailable));
    fx.clock.advance(CacheConfig::default().cache_for());
    let calls = fx.wrapper.calls();
    for round in 1..=3 {
        for _ in 0..10 {
            fx.seal_and_write(&ring, ACME);
        }
        assert_eq!(fx.wrapper.calls(), calls + round, "round {round}");
        fx.clock.advance(RETRY_PAUSE);
    }
}

/// A try that wrote a row is not repeated after the pause: a key service that wraps and does
/// not give the key back costs one row per back-off.
#[test]
fn a_try_that_wrote_a_row_waits_the_whole_back_off() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    fx.wrapper.refuse_unwrap(Some(WrapErrorKind::Unavailable));
    unavailable(ring.seal_record(&record(ACME)));
    assert_eq!(fx.rows.all(ACME).len(), 1);
    let second = Duration::from_secs(1);
    fx.clock.advance(MAKE_BACKOFF - second);
    unavailable(ring.seal_record(&record(ACME)));
    assert_eq!(fx.rows.all(ACME).len(), 1);
    fx.wrapper.refuse_unwrap(None);
    fx.clock.advance(second);
    fx.seal_and_write(&ring, ACME);
}

fn away() -> RingError {
    RingError::Unavailable(WrapError::new(WrapErrorKind::Timeout, "away"))
}

/// A failure that comes in late does not shorten the time after a row was written.
#[test]
fn a_later_failure_does_not_shorten_the_back_off() {
    let fx = Fx::new();
    let ring = fx.ring(ACME);
    fx.wrapper.refuse_unwrap(Some(WrapErrorKind::Unavailable));
    unavailable(ring.seal_record(&record(ACME)));
    fx.wrapper.refuse_unwrap(None);
    ring.failed_for_tests(RETRY_PAUSE, away());
    let second = Duration::from_secs(1);
    fx.clock.advance(MAKE_BACKOFF - second);
    unavailable(ring.seal_record(&record(ACME)));
    assert_eq!(fx.rows.all(ACME).len(), 1);
    // One that lasts longer than what is left counts.
    ring.failed_for_tests(RETRY_PAUSE, away());
    fx.clock.advance(RETRY_PAUSE - second);
    unavailable(ring.seal_record(&record(ACME)));
    fx.clock.advance(second);
    fx.seal_and_write(&ring, ACME);
}

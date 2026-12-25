//! Tests of a rewrap ([`super::rewrap`]), over a store file whose default chain is sealed with a
//! ring of the fake key service, which has versions as a key at Vault has. A run that is cut off,
//! two runs at once, a key service that does not do its part, and what every node has of the keys
//! once the old version is disabled. The whole server is in `store_tests/rewrap_tests.rs`.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use attenuo_audit::record_seal::{ChainKeyRecords, RecordSealer, RecordSealing};
use attenuo_audit::sealed_log::{DEK_CREATED_TOOL, REWRAP_TOOL};
use attenuo_audit::value_seal::TenantSealer;
use attenuo_audit::{
    AuditEntry, AuditError, AuditSink, KeyRow, KeyRowPurpose, KeyRowState, KeyRowsIn, Rewrapped,
    RunLimitKeysIn, SealingFault, SqliteAudit, SqliteLeaseStore,
};
use attenuo_core::{DecisionRecord, TenantId};
use attenuo_kms::{KeyCache, KeyPurpose, KeyWrapper, WrapErrorKind};
use time::OffsetDateTime;

use super::chain_keys::ChainKeys;
use super::record_sealer_tests;
use super::rewrap::{Bounds, End, NotRewrapped, RewrapRun, Run, Stop, Why};
use super::ring::{HeldView, KeyRing, RingConfig, RingError, RingParts, MAKE_BACKOFF};
use super::ring_tests::{lines_at, node, past_cache, Fx};
use super::sealer::RingSealer;

const BY: &str = "urn:attenuo:admin:ops";

fn us() -> TenantId {
    TenantId::default_tenant()
}

/// What happens at the next replacement of a wrapped key.
enum Fault {
    /// The process ends before it is made.
    Before,
    /// It is made, and its answer is lost.
    AnswerLost,
    /// Something else happens to the store first.
    First(Box<dyn FnOnce(&SqliteLeaseStore) + Send>),
}

/// The key rows of a store file, with faults.
struct Rows {
    inner: SqliteLeaseStore,
    /// The replacements to let through before `fault`.
    fault: Mutex<Option<(usize, Fault)>>,
    replaced: AtomicU64,
    /// One row cannot be read.
    unreadable: AtomicBool,
}

impl Rows {
    /// At the replacement after `after` more of them.
    fn fail_after(&self, after: usize, fault: Fault) {
        *self.fault.lock().unwrap() = Some((after, fault));
    }

    fn fault_now(&self) -> Option<Fault> {
        let mut fault = self.fault.lock().unwrap();
        match &mut *fault {
            Some((0, _)) => fault.take().map(|(_, f)| f),
            Some((after, _)) => {
                *after -= 1;
                None
            }
            None => None,
        }
    }

    fn all(&self) -> Vec<KeyRow> {
        self.inner.key_rows(&us()).unwrap()
    }

    fn versions(&self) -> Vec<u32> {
        self.all().iter().map(|r| r.kek_version).collect()
    }
}

fn cut_off() -> AuditError {
    AuditError::Storage("cut off here".into())
}

impl KeyRowsIn for Rows {
    fn insert_key_row(&self, t: &TenantId, row: &KeyRow) -> Result<bool, AuditError> {
        self.inner.insert_key_row(t, row)
    }
    fn key_row(&self, t: &TenantId, id: &str) -> Result<Option<KeyRow>, AuditError> {
        if self.unreadable.load(Ordering::SeqCst) {
            return Err(AuditError::Storage("no answer from the store".into()));
        }
        self.inner.key_row(t, id)
    }
    fn key_rows(&self, t: &TenantId) -> Result<Vec<KeyRow>, AuditError> {
        self.inner.key_rows(t)
    }
    fn activate_spare(
        &self,
        t: &TenantId,
        id: &str,
        node: &str,
        epoch: u64,
    ) -> Result<bool, AuditError> {
        self.inner.activate_spare(t, id, node, epoch)
    }
    fn retire_key_row(
        &self,
        t: &TenantId,
        id: &str,
        at: OffsetDateTime,
    ) -> Result<bool, AuditError> {
        self.inner.retire_key_row(t, id, at)
    }
    fn retire_spare_row(
        &self,
        t: &TenantId,
        id: &str,
        at: OffsetDateTime,
    ) -> Result<bool, AuditError> {
        self.inner.retire_spare_row(t, id, at)
    }
    fn replace_wrapped_key(
        &self,
        t: &TenantId,
        id: &str,
        before: &[u8],
        now: &Rewrapped,
    ) -> Result<bool, AuditError> {
        let fault = self.fault_now();
        match fault {
            Some(Fault::Before) => return Err(cut_off()),
            Some(Fault::First(f)) => f(&self.inner),
            Some(Fault::AnswerLost) => {
                assert!(self.inner.replace_wrapped_key(t, id, before, now)?);
                return Err(cut_off());
            }
            None => {}
        }
        let replaced = self.inner.replace_wrapped_key(t, id, before, now)?;
        self.replaced
            .fetch_add(u64::from(replaced), Ordering::SeqCst);
        Ok(replaced)
    }
    fn values_sealed_at(&self, t: &TenantId) -> Result<Option<OffsetDateTime>, AuditError> {
        self.inner.values_sealed_at(t)
    }
}

/// The store of the keys of the run limits: it counts how often they are sealed again.
#[derive(Default)]
struct Limits {
    resealed: AtomicU64,
    fails: Mutex<bool>,
    /// What happens before the next time.
    first: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl RunLimitKeysIn for Limits {
    fn sealed_run_limit_keys(&self) -> Result<Option<[String; 3]>, AuditError> {
        Ok(None)
    }
    fn replace_run_limit_keys(&self, _: &[String; 3], _: &[String; 3]) -> Result<bool, AuditError> {
        Ok(false)
    }
    fn reseal_run_limit_keys(&self, sealer: &dyn TenantSealer) -> Result<bool, AuditError> {
        if let Some(first) = self.first.lock().unwrap().take() {
            first();
        }
        sealer.prepare()?;
        if *self.fails.lock().unwrap() {
            return Err(cut_off());
        }
        self.resealed.fetch_add(1, Ordering::SeqCst);
        Ok(true)
    }
}

/// The store file, its key service and its time.
struct Site {
    fx: Fx,
    _dir: tempfile::TempDir,
    path: std::path::PathBuf,
}

/// One node over the store file, with its own key cache.
struct Node {
    log: Arc<SqliteAudit>,
    rows: Arc<Rows>,
    limits: Limits,
    ring: Arc<KeyRing>,
    sealer: Arc<RingSealer>,
}

/// The records of the default chain are sealed with this ring.
struct Sealing(Arc<RingSealer>);

impl RecordSealing for Sealing {
    fn tenant(&self, tenant: &TenantId) -> Option<Arc<dyn RecordSealer>> {
        tenant.is_default().then(|| self.0.clone() as _)
    }
}

impl Site {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = record_sealer_tests::store(&dir);
        attenuo_audit::read_as_sealed_build_for_tests(&path.to_string_lossy());
        Self {
            fx: Fx::new(),
            _dir: dir,
            path,
        }
    }

    fn node(&self) -> Node {
        let fx = &self.fx;
        let log = Arc::new(SqliteAudit::open(&self.path).unwrap());
        let rows = Arc::new(Rows {
            inner: SqliteLeaseStore::open(&self.path).unwrap(),
            fault: Mutex::default(),
            replaced: AtomicU64::new(0),
            unreadable: AtomicBool::new(false),
        });
        let of: Arc<dyn ChainKeyRecords> = log.clone();
        let keys = Arc::new(ChainKeys::new(Arc::downgrade(&of)));
        let cache = KeyCache::new(Default::default(), fx.clock.clone());
        let parts = RingParts {
            store: rows.clone(),
            wrapper: fx.wrapper.clone(),
            cache: Arc::new(cache),
            clock: fx.clock.clone(),
            chain: keys.clone(),
            node: node(),
            may_write: Arc::new(|| Ok(())),
            first_keys: true,
            config: RingConfig::default(),
        };
        let ring = Arc::new(KeyRing::new(us(), parts).unwrap());
        let sealer = Arc::new(RingSealer::new(ring.clone(), keys));
        log.set_record_sealing(Arc::new(Sealing(sealer.clone())))
            .unwrap();
        Node {
            log,
            rows,
            limits: Limits::default(),
            ring,
            sealer,
        }
    }

    /// A node, and a store with a retired data key, one in use, a spare and an index key, all of
    /// the first version. The KEK then has a second one.
    fn rotated(&self) -> Node {
        let first = self.node();
        first.seals();
        first.ring.forget();
        drop(first);
        self.fx.clock.advance(Duration::from_secs(1));
        let node = self.node();
        node.seals();
        self.fx
            .clock
            .advance(RingConfig::default().dek_max_age / 2 + Duration::from_secs(1));
        node.seals();
        assert!(node.ring.maintain().unwrap().spare_made);
        let states: Vec<_> = node.rows.all().iter().map(|r| r.state).collect();
        for (state, n) in [
            (KeyRowState::Retired, 1),
            (KeyRowState::Active, 2),
            (KeyRowState::Spare, 1),
        ] {
            let of = states.iter().filter(|s| **s == state).count();
            assert_eq!(of, n, "{states:?}");
        }
        assert_eq!(node.rows.versions(), [1; 4]);
        self.fx.wrapper.wrap_with(2);
        node
    }

    /// The first version is disabled, and every answer about a key is too old.
    fn disable_the_old_version(&self) {
        self.fx.wrapper.allow_from(2);
        past_cache(&self.fx);
    }
}

impl Node {
    fn seals(&self) -> AuditEntry {
        let entry = self.log.append(record_sealer_tests::of(&us())).unwrap();
        assert!(entry.is_sealed());
        entry
    }

    fn entries(&self) -> Vec<AuditEntry> {
        self.log.range(1, 1000).unwrap()
    }

    /// Every sealed entry opens, a new one is sealed, and the chain verifies.
    fn works(&self) {
        for entry in self.entries().iter().filter(|e| e.is_sealed()) {
            let opened = self.ring.open_record(entry.envelope().unwrap()).unwrap();
            assert_eq!(opened.originating_subject, "user:alice");
        }
        self.seals();
        let report = self.log.verify_chain().unwrap();
        assert!(report.ok, "{report:?}");
    }

    fn rewrap_within(&self, bounds: &Bounds) -> RewrapRun {
        Run {
            ring: &self.ring,
            sealer: &*self.sealer,
            log: &*self.log,
            run_limits: Some(&self.limits),
            by: BY,
        }
        .run(bounds)
    }

    fn rewrap(&self) -> RewrapRun {
        self.rewrap_within(&Bounds::default())
    }

    /// The records of a rewrap in the chain.
    fn recorded(&self) -> Vec<DecisionRecord> {
        self.log.rewraps(&us()).unwrap()
    }

    fn resealed(&self) -> u64 {
        self.limits.resealed.load(Ordering::SeqCst)
    }

    fn held(&self) -> HeldView {
        self.ring.held_for_tests()
    }
}

/// `run` finished, after `rewrapped` rows, with none left.
#[track_caller]
fn finished(run: &RewrapRun, rewrapped: usize) {
    assert!(matches!(run.end, End::Finished), "{run:?}");
    assert_eq!((run.rewrapped, run.left), (rewrapped, 0), "{run:?}");
    assert_eq!(run.version, Some(2));
    assert_eq!(run.next, None);
    assert!(run.not_rewrapped.is_empty(), "{run:?}");
}

/// Every key in every state is wrapped again, the chain says so once, and the first version can be
/// disabled: this node, one that was not told and one that starts then go on with the keys they
/// have. A second run has nothing to do.
#[test]
fn after_a_rewrap_no_node_needs_the_old_version() {
    let site = Site::new();
    let node = site.rotated();
    let other = site.node();
    other.works();
    let (held, others) = (node.held(), other.held());
    let before = node.rows.all();
    // The other node sealed with a key of its own, which was wrapped by the second version.
    let mut versions = node.rows.versions();
    versions.sort_unstable();
    assert_eq!(versions, [1, 1, 1, 1, 2]);

    finished(&node.rewrap(), 4);
    for (was, is) in before.iter().zip(node.rows.all()) {
        assert_eq!(is.kek_version, 2);
        assert_eq!(is.wrapped == was.wrapped, was.kek_version == 2);
        let but_for_the_wrap = KeyRow {
            kek_version: was.kek_version,
            wrapped: was.wrapped.clone(),
            ..is
        };
        assert_eq!(but_for_the_wrap, *was);
    }
    let [named] = &node.recorded()[..] else {
        panic!("one record: {:?}", node.recorded());
    };
    assert_eq!(
        (named.tool.as_str(), &*named.originating_subject),
        (REWRAP_TOOL, BY)
    );
    let named = named.encryption.clone().unwrap();
    let deks = node.log.key_records(&us(), DEK_CREATED_TOOL).unwrap();
    let deks = deks.into_iter().filter_map(|r| r.encryption);
    let newest = deks.max_by_key(|k| k.made_at).unwrap();
    assert_eq!(named.kek_version, 2);
    assert_eq!(named.key_id, newest.key_id);
    assert_eq!(node.resealed(), 1);

    let calls = node.rows.replaced.load(Ordering::SeqCst);
    finished(&node.rewrap(), 0);
    assert_eq!(node.rows.replaced.load(Ordering::SeqCst), calls);
    assert_eq!((node.recorded().len(), node.resealed()), (1, 1));

    site.disable_the_old_version();
    node.works();
    other.works();
    assert_eq!(node.held().active, held.active);
    assert_eq!(node.held().spare, held.spare);
    assert_eq!(node.held().index, held.index);
    assert_eq!(other.held().active, others.active);
    assert_eq!(other.held().index, others.index);
    node.ring.maintain().unwrap();
    other.ring.maintain().unwrap();
    assert_eq!(node.held().spare, held.spare);
    site.node().works();
    assert!(node.log.key_states(&us()).unwrap().is_empty());
}

/// Without a rewrap the same is a withdrawal: the test above shows something.
#[test]
fn without_a_rewrap_a_disabled_version_takes_the_keys() {
    let site = Site::new();
    let node = site.rotated();
    site.disable_the_old_version();
    let entries = node.entries();
    let sealed = entries.iter().rev().find(|e| e.is_sealed()).unwrap();
    let opened = node.ring.open_record(sealed.envelope().unwrap());
    assert!(
        matches!(
            opened,
            Err(RingError::Withdrawn(WrapErrorKind::KeyDisabled))
        ),
        "{opened:?}"
    );
    assert_eq!(node.held(), HeldView::default());
    let run = node.rewrap();
    assert!(
        matches!(run.end, End::Stopped(Stop::Keys(RingError::Withdrawn(_)))),
        "{run:?}"
    );
    assert_eq!(node.rows.versions()[0], 1);
}

/// Cut off before any of its writes, a run leaves rows that open, all of them, and the next run
/// does what is left and no more. The record is written by the run that finds nothing left.
#[test]
fn a_run_that_is_cut_off_is_gone_on_with() {
    for done in 0..4 {
        for lost in [false, true] {
            let site = Site::new();
            let node = site.rotated();
            let fault = match lost {
                true => Fault::AnswerLost,
                false => Fault::Before,
            };
            node.rows.fail_after(done, fault);
            let run = node.rewrap();
            if lost {
                // The row says that the write was made.
                finished(&run, 4);
                continue;
            }
            let at = format!("after {done}");
            assert!(
                matches!(run.end, End::Stopped(Stop::Store(_))),
                "{at}: {run:?}"
            );
            assert_eq!((run.rewrapped, run.left), (done, 4 - done));
            assert!(node.recorded().is_empty(), "{at}");
            assert_eq!(node.resealed(), 0, "{at}");
            node.works();
            // The process that goes on is another one.
            let next = site.node();
            next.works();
            let made = next.rows.all().len();
            finished(&next.rewrap(), 4 - done);
            assert_eq!(next.rows.all().len(), made);
            assert_eq!(next.recorded().len(), 1, "{at}");
            site.disable_the_old_version();
            node.works();
            next.works();
        }
    }
}

/// Cut off after the last row, at the keys of the run limits or at the record: the next run finds
/// no row to do, and does the rest.
#[test]
fn a_run_cut_off_before_its_record_is_finished_by_the_next() {
    let site = Site::new();
    let node = site.rotated();
    *node.limits.fails.lock().unwrap() = true;
    let run = node.rewrap();
    assert!(
        matches!(run.end, End::Stopped(Stop::RunLimits(_))),
        "{run:?}"
    );
    assert_eq!((run.rewrapped, run.left), (4, 0));
    assert!(node.recorded().is_empty());
    let next = site.node();
    finished(&next.rewrap(), 0);
    assert_eq!((next.recorded().len(), next.resealed()), (1, 1));
    let report = next.log.verify_chain().unwrap();
    assert!(report.ok, "{report:?}");
}

/// Batches of one row, each run going on after the last: every row once. A row that never opens
/// does not hold the others up, and is named by the run that met it.
#[test]
fn runs_within_bounds_go_through_all_the_rows() {
    let site = Site::new();
    let node = site.rotated();
    let bad = node.rows.all()[0].clone();
    site.fx
        .wrapper
        .refuse_key(&bad.id, WrapErrorKind::UnwrapRefused);
    let mut bounds = Bounds {
        rows: Some(1),
        ..Bounds::default()
    };
    // The fake wraps again by its own unwrap, so the refusal is met at the new wrapped key.
    let (mut named, mut left) = (Vec::new(), Vec::new());
    loop {
        let run = node.rewrap_within(&bounds);
        named.extend(run.not_rewrapped);
        left.push(run.left);
        match run.end {
            End::AtItsBounds => bounds.after = run.next,
            End::RowsLeft => break,
            end => panic!("{end:?}"),
        }
    }
    assert_eq!(left, [4, 3, 2, 1]);
    let why = Why::KeyService(WrapErrorKind::UnwrapRefused);
    let of_bad = NotRewrapped {
        id: bad.id.clone(),
        kek_version: 1,
        why,
    };
    assert_eq!(named, [of_bad]);
    assert!(node.recorded().is_empty() && node.resealed() == 0);
    // Whatever time there is, one row is tried.
    site.fx.wrapper.refuse_keys.lock().unwrap().clear();
    bounds = Bounds {
        until: Some(Instant::now()),
        ..Bounds::default()
    };
    finished(&node.rewrap_within(&bounds), 1);
    assert_eq!(node.recorded().len(), 1);
}

/// A run goes on for the time it has, whatever a call to the key service may take. With none left
/// it stops after its first row.
#[test]
fn a_run_begins_no_row_after_its_time() {
    let site = Site::new();
    let node = site.rotated();
    let bounds = Bounds {
        until: Some(Instant::now() + RingConfig::default().kms_timeout),
        ..Bounds::default()
    };
    finished(&node.rewrap_within(&bounds), 4);

    let site = Site::new();
    let node = site.rotated();
    let past = Bounds {
        until: Some(Instant::now()),
        ..Bounds::default()
    };
    let run = node.rewrap_within(&past);
    assert!(matches!(run.end, End::AtItsBounds), "{run:?}");
    assert_eq!((run.rewrapped, run.left), (1, 3));
    assert_eq!(run.next.as_deref(), Some(&*node.rows.all()[0].id));
}

/// Of two runs at once each row takes the first one's wrapped key, and both say what is true.
#[test]
fn of_two_runs_at_once_each_row_takes_one_wrapped_key() {
    let site = Site::new();
    let node = site.rotated();
    let other = Arc::new(site.node());
    let (theirs, runs) = (other.clone(), Arc::new(Mutex::new(None)));
    let keep = runs.clone();
    node.rows.fail_after(
        1,
        Fault::First(Box::new(move |_| {
            *keep.lock().unwrap() = Some(theirs.rewrap());
        })),
    );
    let run = node.rewrap();
    finished(&runs.lock().unwrap().take().unwrap(), 3);
    finished(&run, 1);
    // The other node made a data key of its own.
    assert_eq!(node.rows.versions(), [2; 5]);
    site.disable_the_old_version();
    node.works();
    other.works();
}

/// A key that is retired, and a spare that is taken into use, while they are wrapped again: both
/// changes stand.
#[test]
fn a_change_of_state_during_a_rewrap_stands() {
    let site = Site::new();
    let node = site.rotated();
    let rows = node.rows.all();
    for row in rows.iter().filter(|r| r.state != KeyRowState::Retired) {
        let (id, state, by) = (row.id.clone(), row.state, row.claimed_by.clone().unwrap());
        let epoch = row.claimed_epoch.unwrap();
        let change = move |store: &SqliteLeaseStore| {
            let changed = match state {
                KeyRowState::Spare => store.activate_spare(&us(), &id, &by, epoch),
                _ => store.retire_key_row(&us(), &id, OffsetDateTime::now_utc()),
            };
            assert!(changed.unwrap());
        };
        let id = &row.id;
        let place = rows.iter().position(|r| r.id == *id).unwrap();
        // The rows before it are done by the runs before.
        let bounds = Bounds {
            rows: Some(1),
            after: (place > 0).then(|| rows[place - 1].id.clone()),
            ..Bounds::default()
        };
        node.rows.fail_after(0, Fault::First(Box::new(change)));
        assert_eq!(node.rewrap_within(&bounds).rewrapped, 1);
        let is = node.rows.key_row(&us(), id).unwrap().unwrap();
        let now = match state {
            KeyRowState::Spare => KeyRowState::Active,
            _ => KeyRowState::Retired,
        };
        assert_eq!((is.state, is.kek_version), (now, 2), "{state:?}");
    }
}

/// A key service whose answering node has not seen the rotation: the rows stay due, no version goes
/// down, and nothing says it is done.
#[test]
fn an_older_version_than_the_newest_is_not_stored() {
    let site = Site::new();
    let node = site.rotated();
    let one = Bounds {
        rows: Some(1),
        ..Bounds::default()
    };
    // A key made with the new version, so the chain knows of it.
    site.fx.clock.advance(RingConfig::default().dek_max_age);
    node.ring.forget();
    node.seals();
    assert_eq!(node.rewrap_within(&one).rewrapped, 1);
    let before = node.rows.all();
    site.fx.wrapper.wrap_with(1);
    let run = node.rewrap();
    assert_eq!(run.version, Some(2));
    assert!(matches!(run.end, End::RowsLeft), "{run:?}");
    assert_eq!((run.rewrapped, run.left), (0, 3));
    assert!(run.not_rewrapped.iter().all(|r| r.why == Why::OlderVersion));
    assert_eq!(node.rows.all(), before);
    assert!(node.recorded().is_empty());
    site.fx.wrapper.wrap_with(2);
    finished(&node.rewrap(), 3);
}

/// What the key service wrapped is unwrapped and compared before it takes the row's place: with
/// another key in it the row stays, and with a row that its chain does not name nothing is asked.
#[test]
fn a_row_is_replaced_only_by_the_key_its_record_names() {
    let site = Site::new();
    let node = site.rotated();
    let rows = node.rows.all();
    let retired = rows.iter().find(|r| r.state == KeyRowState::Retired);
    let id = &retired.unwrap().id;
    site.fx.wrapper.give_other_key_for(Some(id));
    let run = node.rewrap();
    assert!(matches!(run.end, End::RowsLeft), "{run:?}");
    assert_eq!((run.rewrapped, run.left), (3, 1));
    assert_eq!(
        (&run.not_rewrapped[0].id, run.not_rewrapped[0].why),
        (id, Why::OtherKey)
    );
    assert_eq!(node.rows.key_row(&us(), id).unwrap().as_ref(), retired);
    site.fx.wrapper.give_other_key_for(None);

    // The row has another key's commitment, and the wrapped key of its own.
    let other = &rows.iter().find(|r| r.id != *id).unwrap().commitment;
    let db = rusqlite::Connection::open(&site.path).unwrap();
    let set = "UPDATE encryption_keys SET commitment = ?1 WHERE dek_id = ?2";
    assert_eq!(db.execute(set, [other, id]).unwrap(), 1);
    let asked = site.fx.wrapper.asked_for(id);
    let run = node.rewrap();
    assert_eq!(run.not_rewrapped[0].why, Why::ChangedRow);
    assert_eq!(site.fx.wrapper.asked_for(id), asked);
    assert!(node.recorded().is_empty());
}

/// The key service goes out in the middle: the run says what it did and what is left, the keys in
/// memory serve on, and no key is lost.
#[test]
fn an_outage_in_the_middle_ends_the_run_and_nothing_else() {
    let site = Site::new();
    let node = site.rotated();
    let kek = site.fx.wrapper.clone();
    let out = move |_: &SqliteLeaseStore| kek.fail_all(Some(WrapErrorKind::Unavailable));
    node.rows.fail_after(1, Fault::First(Box::new(out)));
    let held = node.held();
    let run = node.rewrap();
    assert!(
        matches!(run.end, End::Stopped(Stop::Keys(RingError::Unavailable(_)))),
        "{run:?}"
    );
    assert_eq!((run.rewrapped, run.left), (2, 2));
    // Past `cache_seconds`, so each key is asked for, and within `max_unavailable_seconds`.
    past_cache(&site.fx);
    node.seals();
    assert_eq!(node.held().active, held.active);
    site.fx.wrapper.fail_all(None);
    site.fx.clock.advance(attenuo_kms::RETRY_PAUSE);
    finished(&node.rewrap(), 2);
}

/// A node that may not write does not begin.
#[test]
fn a_node_that_does_not_lead_does_not_begin() {
    let site = Site::new();
    let node = site.rotated();
    let calls = site.fx.wrapper.calls();
    let standby = |ring: &KeyRing| {
        let parts = RingParts {
            store: ring.store.clone(),
            wrapper: ring.wrapper.clone(),
            cache: ring.cache.clone(),
            clock: site.fx.clock.clone(),
            chain: ring.chain.clone(),
            node: super::ring_tests::node(),
            may_write: Arc::new(|| Err(AuditError::LeaderFenced { epoch: None })),
            first_keys: false,
            config: ring.config,
        };
        KeyRing::new(us(), parts).unwrap()
    };
    let run = Run {
        ring: &standby(&node.ring),
        sealer: &*node.sealer,
        log: &*node.log,
        run_limits: None,
        by: BY,
    }
    .run(&Bounds::default());
    let fenced = matches!(
        run.end,
        End::Stopped(Stop::Store(AuditError::LeaderFenced { .. }))
    );
    assert!(fenced, "{run:?}");
    assert_eq!(site.fx.wrapper.calls(), calls);
}

/// The row of a key in use is damaged after a rewrap by another node: the ring goes by the wrapped
/// key it has, says so, and withdraws nothing. When that is refused too, it is a withdrawal.
#[test]
fn a_damaged_row_of_a_key_in_use_withdraws_nothing() {
    let site = Site::new();
    let node = site.rotated();
    let held = node.held();
    let index = held.index.clone().unwrap();
    let db = rusqlite::Connection::open(&site.path).unwrap();
    let set = "UPDATE encryption_keys SET wrapped = zeroblob(16) WHERE dek_id = ?1";
    assert_eq!(db.execute(set, [&index]).unwrap(), 1);
    past_cache(&site.fx);
    let lines = lines_at(tracing::Level::WARN, || {
        node.seals();
    });
    let said = lines.iter().filter(|l| l.contains(&index)).count();
    assert_eq!(said, 1, "{lines:#?}");
    assert_eq!(node.held(), held);
    // A refusal of another key has the ring's own judged: they are asked for in the same way.
    let retired = node
        .rows
        .all()
        .into_iter()
        .find(|r| r.state == KeyRowState::Retired);
    let retired = retired.unwrap().id;
    let refused = WrapErrorKind::UnwrapRefused;
    site.fx.wrapper.refuse_key(&retired, refused);
    let opened = node.ring.dek_opens(&retired);
    assert!(
        matches!(opened, Err(RingError::RowRefused { .. })),
        "{opened:?}"
    );
    assert_eq!(node.held().index, held.index);
    site.disable_the_old_version();
    let sealed = TenantSealer::prepare(&*node.sealer);
    assert!(sealed.is_err());
    assert_eq!(node.held(), HeldView::default());
}

/// A ring whose store does not answer goes by the wrapped keys it has. When those are refused by
/// then it is a withdrawal, as for any key: it is not put off because the row could not be read,
/// and once it can be, the ring has its keys back.
#[test]
fn a_store_that_does_not_answer_leaves_the_wrapped_keys_of_before() {
    let site = Site::new();
    let node = site.rotated();
    let held = node.held();
    past_cache(&site.fx);
    node.rows.unreadable.store(true, Ordering::SeqCst);
    let calls = site.fx.wrapper.calls();
    node.seals();
    assert!(site.fx.wrapper.calls() > calls, "the keys were asked for");
    assert_eq!(node.held(), held);

    let run = site.node().rewrap();
    assert!(matches!(run.end, End::Finished), "{run:?}");
    site.disable_the_old_version();
    let refused = TenantSealer::prepare(&*node.sealer).map(drop).unwrap_err();
    assert!(
        matches!(&refused, AuditError::Sealing { kind, .. } if *kind == SealingFault::Withdrawn),
        "{refused:?}"
    );
    assert_eq!(node.held(), HeldView::default());
    node.rows.unreadable.store(false, Ordering::SeqCst);
    site.fx.clock.advance(MAKE_BACKOFF);
    node.works();
}

/// The row of a key in use was put back as it was before the rewrap: the ring keeps the wrapped key
/// of the newer version, and needs the old one no more than before.
#[test]
fn an_older_row_does_not_take_the_place_of_a_newer_wrapped_key() {
    let site = Site::new();
    let node = site.rotated();
    let before = node.rows.all();
    finished(&node.rewrap(), 4);
    past_cache(&site.fx);
    node.works();
    let held = node.held();
    let db = rusqlite::Connection::open(&site.path).unwrap();
    for row in &before {
        let set = "UPDATE encryption_keys SET wrapped = ?2, kek_version = 1 WHERE dek_id = ?1";
        assert_eq!(db.execute(set, (&row.id, &row.wrapped)).unwrap(), 1);
    }
    past_cache(&site.fx);
    node.seals();
    site.disable_the_old_version();
    node.seals();
    assert_eq!(node.held(), held);
}

/// Sealing the keys of the run limits again makes a data key, and a part of the key service that has
/// not seen the new version wraps it: the run says that a row is left and writes no record. The
/// next one does that row.
#[test]
fn a_key_that_the_run_makes_itself_is_seen_before_the_record() {
    let site = Site::new();
    let node = site.rotated();
    let (wrapper, ring) = (site.fx.wrapper.clone(), node.ring.clone());
    *node.limits.first.lock().unwrap() = Some(Box::new(move || {
        wrapper.wrap_with(1);
        ring.forget();
    }));
    let run = node.rewrap();
    assert!(matches!(run.end, End::RowsLeft), "{run:?}");
    assert_eq!((run.rewrapped, run.left), (4, 1));
    assert!(node.recorded().is_empty());
    site.fx.wrapper.wrap_with(2);
    finished(&node.rewrap(), 1);
    assert_eq!(node.recorded().len(), 1);
}

/// A key that was wrapped and has no row yet is waited for: the run reads the rows once it has one.
#[test]
fn a_run_waits_for_a_key_that_is_being_made() {
    let site = Site::new();
    let node = site.rotated();
    let making = node.ring.hold_making_for_tests();
    std::thread::scope(|s| {
        let run = s.spawn(|| node.rewrap());
        let until = Instant::now() + Duration::from_secs(30);
        while node.rows.versions() != [2; 4] {
            assert!(Instant::now() < until, "the rows are done meanwhile");
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(200));
        assert!(!run.is_finished(), "it waits");
        let mut late = node.rows.all().remove(0);
        (late.id, late.kek_version) = ("dek-late".into(), 1);
        assert!(node.rows.insert_key_row(&us(), &late).unwrap());
        drop(making);
        let run = run.join().unwrap();
        assert!(matches!(run.end, End::RowsLeft), "{run:?}");
        assert_eq!((run.rewrapped, run.left), (4, 1));
    });
    assert!(node.recorded().is_empty());
}

/// A page of a read that may make no call leaves a key out and drops none, and one that may makes
/// one call for each key, with the wrapped key that the row has now.
#[test]
fn a_page_reads_the_row_of_a_key_that_was_wrapped_again() {
    let site = Site::new();
    let node = site.rotated();
    let other = site.node();
    other.works();
    finished(&node.rewrap(), 4);
    site.disable_the_old_version();
    let held = other.held();
    let entries = other.entries();
    let sealed: Vec<_> = entries.iter().filter_map(|e| e.envelope()).collect();
    let page = other.ring.page(None);
    for envelope in &sealed {
        let e = other.ring.open_record_on(&page, envelope).unwrap_err();
        assert!(matches!(e, RingError::NotAsked), "{e:?}");
    }
    assert_eq!(other.held(), held);
    let calls = site.fx.wrapper.calls();
    let page = other
        .ring
        .page(Some(Instant::now() + Duration::from_secs(60)));
    for envelope in &sealed {
        other.ring.open_record_on(&page, envelope).unwrap();
    }
    let keys: BTreeSet<_> = sealed.iter().map(|e| e.header().dek.clone()).collect();
    let index_keys = 1;
    let calls = calls + (keys.len() + index_keys) as u64;
    assert_eq!(site.fx.wrapper.calls(), calls);
    assert_eq!(other.held(), held);
    // The ring has the new wrapped keys now, and the cache their answers.
    let page = other.ring.page(None);
    for envelope in &sealed {
        other.ring.open_record_on(&page, envelope).unwrap();
    }
    assert_eq!(site.fx.wrapper.calls(), calls);
}

/// The key service refuses one row, and the ring has its own keys judged. They were wrapped again
/// and the old version is disabled, which this node was not told: they are asked for by their rows,
/// and stay.
#[test]
fn a_refused_row_after_a_rewrap_takes_no_key_in_use() {
    let site = Site::new();
    let node = site.rotated();
    let other = site.node();
    other.seals();
    let held = other.held();
    finished(&node.rewrap(), 4);
    // The cache still has the answers about the old wrapped keys.
    site.fx.wrapper.allow_from(2);
    let rows = node.rows.all();
    let retired = rows.iter().find(|r| r.state == KeyRowState::Retired);
    let retired = &retired.unwrap().id;
    site.fx
        .wrapper
        .refuse_key(retired, WrapErrorKind::UnwrapRefused);
    let opened = other.ring.dek_opens(retired);
    assert!(
        matches!(opened, Err(RingError::RowRefused { .. })),
        "{opened:?}"
    );
    assert_eq!(other.held(), held);
    other.seals();
    assert_eq!(other.held(), held);
}

/// The row of the key in use has a wrapped key that opens and gives another key: the ring goes on
/// with the one it has.
#[test]
fn a_row_with_another_key_takes_no_key_in_use() {
    let site = Site::new();
    let node = site.rotated();
    let held = node.held();
    let active = held.active.clone().unwrap();
    let ctx = node.ring.context(&active, KeyPurpose::Dek).unwrap();
    let until = node.ring.deadline();
    let theirs = site.fx.wrapper.wrap(&[7; 32], &ctx, until).unwrap();
    let row = node.rows.key_row(&us(), &active).unwrap().unwrap();
    let now = Rewrapped {
        kek_backend: row.kek_backend,
        kek_ref: row.kek_ref,
        kek_version: 2,
        wrapped: theirs.as_bytes().to_vec(),
    };
    let store = &node.rows.inner;
    assert!(store
        .replace_wrapped_key(&us(), &active, &row.wrapped, &now)
        .unwrap());
    past_cache(&site.fx);
    let lines = lines_at(tracing::Level::WARN, || {
        node.seals();
    });
    let said = lines.iter().filter(|l| l.contains(&active)).count();
    assert_eq!(said, 1, "{lines:#?}");
    assert_eq!(node.held(), held);
}

/// The node that ran it knows its keys by their new rows: with the key service out right after, it
/// opens and seals until the cache's bound, as before a rewrap.
#[test]
fn an_outage_after_a_rewrap_takes_no_key_in_use() {
    let site = Site::new();
    let node = site.rotated();
    node.works();
    finished(&node.rewrap(), 4);
    let wrapper = &site.fx.wrapper;
    wrapper.fail_all(Some(WrapErrorKind::Unavailable));
    past_cache(&site.fx);
    let calls = wrapper.calls();
    node.works();
    assert!(wrapper.calls() > calls, "the answers are too old");
}

/// A part of the key service that has not seen the new version yet wraps one more key with the old
/// one, after a run finished. The next run wraps it again, and the chain says a second time that
/// every key is done.
#[test]
fn a_key_that_was_made_late_with_the_old_version_is_done_by_the_next_run() {
    let site = Site::new();
    let node = site.rotated();
    finished(&node.rewrap(), 4);
    assert_eq!((node.recorded().len(), node.resealed()), (1, 1));
    site.fx.wrapper.wrap_with(1);
    site.fx.clock.advance(RingConfig::default().dek_max_age);
    node.seals();
    assert!(node.rows.versions().contains(&1), "a key was made");
    site.fx.wrapper.wrap_with(2);
    let run = node.rewrap();
    assert!(matches!(run.end, End::Finished), "{run:?}");
    assert!(run.rewrapped > 0);
    assert_eq!((node.recorded().len(), node.resealed()), (2, 2));
    site.disable_the_old_version();
    node.works();
}

/// The cache of that node was told of the new wrapped keys: when the next term begins in the
/// outage, its ring has no key of its own and reads the rows, and what was sealed still opens.
#[test]
fn a_term_that_begins_in_an_outage_after_a_rewrap_reads_on() {
    let site = Site::new();
    let node = site.rotated();
    node.works();
    finished(&node.rewrap(), 4);
    site.fx.wrapper.fail_all(Some(WrapErrorKind::Unavailable));
    assert!(node.ring.let_go());
    assert_eq!(node.held(), HeldView::default());
    let entries = node.entries();
    let sealed: Vec<_> = entries.iter().filter_map(|e| e.envelope()).collect();
    assert!(sealed.len() > 2);
    for envelope in sealed {
        let opened = node.ring.open_record(envelope).unwrap();
        assert_eq!(opened.originating_subject, "user:alice");
    }
}

/// A node that was not told of a rewrap makes a key while the cache still answers for its own: the
/// key service is held to the store by the row as it is now, and nothing is withdrawn.
#[test]
fn a_key_made_after_a_rewrap_elsewhere_is_held_to_the_row_of_now() {
    let site = Site::new();
    let node = site.rotated();
    let other = site.node();
    other.seals();
    let half = RingConfig::default().dek_max_age / 2 + Duration::from_secs(1);
    site.fx.clock.advance(half);
    other.seals();
    let held = other.held();
    assert_eq!(held.spare, None);
    let run = node.rewrap();
    assert!(matches!(run.end, End::Finished), "{run:?}");
    site.fx.wrapper.allow_from(2);
    assert!(other.ring.maintain().unwrap().spare_made);
    let now = other.held();
    assert_eq!((now.active, now.index), (held.active, held.index));
    other.works();
}

/// An answer about one key that is not valid is of its row, and the others are done.
#[test]
fn an_answer_that_is_not_valid_leaves_one_row() {
    let site = Site::new();
    let node = site.rotated();
    let rows = node.rows.all();
    let retired = rows.iter().find(|r| r.state == KeyRowState::Retired);
    let id = &retired.unwrap().id;
    let kind = WrapErrorKind::BadResponse;
    site.fx.wrapper.refuse_key(id, kind);
    let run = node.rewrap();
    assert!(matches!(run.end, End::RowsLeft), "{run:?}");
    assert_eq!((run.rewrapped, run.left), (3, 1));
    let [left] = &run.not_rewrapped[..] else {
        panic!("one row: {run:?}");
    };
    assert_eq!((&left.id, left.why), (id, Why::KeyService(kind)));
    assert!(node.recorded().is_empty());
}

/// A key service with one version, as a key file is, has nothing to wrap again and no record of it.
#[test]
fn a_kek_with_one_version_has_no_rewrap() {
    let site = Site::new();
    let node = site.rotated();
    site.fx.wrapper.wrap_with(1);
    let run = node.rewrap();
    assert!(matches!(run.end, End::Finished), "{run:?}");
    assert_eq!((run.version, run.rewrapped, run.left), (Some(1), 0, 0));
    assert!(node.recorded().is_empty() && node.resealed() == 0);
}

/// A spare that was wrapped again while it waited is taken into use with a record that names the
/// version it has now.
#[test]
fn a_spare_that_was_wrapped_again_is_taken_into_use() {
    let site = Site::new();
    let node = site.rotated();
    let spare = node.held().spare.unwrap();
    finished(&node.rewrap(), 4);
    site.disable_the_old_version();
    let age = RingConfig::default().dek_max_age / 2;
    site.fx.clock.advance(age);
    node.seals();
    assert_eq!(node.held().active.as_ref(), Some(&spare));
    let deks = node.log.key_records(&us(), DEK_CREATED_TOOL).unwrap();
    let of = deks.iter().filter_map(|r| r.encryption.as_ref());
    let of = of.into_iter().find(|k| k.key_id == spare).unwrap();
    assert_eq!(of.kek_version, 2);
    node.works();
    assert_eq!(
        node.rows
            .all()
            .iter()
            .filter(|r| r.purpose == KeyRowPurpose::Index)
            .count(),
        1
    );
}

/// The same soon after the rewrap, while the cache gives the spare without a call to the KEK.
#[test]
fn a_spare_taken_into_use_soon_after_a_rewrap_names_the_version_of_its_row() {
    let site = Site::new();
    let node = site.rotated();
    let age = RingConfig::default().dek_max_age / 2;
    let soon = Duration::from_secs(10);
    site.fx.clock.advance(age - soon);
    node.works();
    // The timer asks for the spare too, so the cache has it.
    node.ring.maintain().unwrap();
    let spare = node.held().spare.unwrap();
    finished(&node.rewrap(), 4);
    site.fx.clock.advance(soon);
    node.seals();
    assert_eq!(node.held().active.as_ref(), Some(&spare));
    let deks = node.log.key_records(&us(), DEK_CREATED_TOOL).unwrap();
    let mut named = deks.iter().filter_map(|r| r.encryption.as_ref());
    let named = named.find(|k| k.key_id == spare).unwrap();
    assert_eq!(named.kek_version, 2);
}

/// The KEK was rotated once more during the run, and a key was made with the newest version. The
/// record would say too little: the rows are held to that version, and the next run does them.
#[test]
fn a_rotation_during_a_run_leaves_rows_and_not_a_fault() {
    let site = Site::new();
    let node = site.rotated();
    let (wrapper, ring) = (site.fx.wrapper.clone(), node.ring.clone());
    let sealer = node.sealer.clone();
    *node.limits.first.lock().unwrap() = Some(Box::new(move || {
        wrapper.wrap_with(3);
        ring.forget();
        TenantSealer::prepare(&*sealer).map(drop).unwrap();
    }));
    let run = node.rewrap();
    assert!(matches!(run.end, End::RowsLeft), "{run:?}");
    assert_eq!((run.version, run.left), (Some(3), 4));
    assert!(node.recorded().is_empty());
    let run = node.rewrap();
    assert!(matches!(run.end, End::Finished), "{run:?}");
    assert_eq!((run.version, run.rewrapped, run.left), (Some(3), 4, 0));
    assert_eq!(node.recorded().len(), 1);
    assert_eq!(node.rows.versions(), [3; 5]);
}

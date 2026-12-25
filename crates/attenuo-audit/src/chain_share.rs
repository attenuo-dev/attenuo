//! Each tenant's share of the audit writer (ADR-0039 section 8, "Audit writer queue"; plan
//! PR 11).
//!
//! The writer is one for the whole store: on SQLite one thread with one bounded queue
//! (`[audit] append_queue_max`), on Postgres the store's connection pool. Without a share, one
//! tenant that appends faster than the writer can write fills the queue (SQLite) or holds
//! every connection while it waits for its own chain's head (Postgres), and every other
//! tenant's append is refused or waits behind it.
//!
//! [`ChainShares`] holds a cap for each chain of a tenant other than the default: at most that
//! many of the chain's appends may be waiting for the writer or being written at once. It also
//! holds one cap for all those chains together ([`ChainShares::set_tenants_total`]), below the
//! writer's whole, so that the tenants together always leave room for the default chain, even
//! when several of them are at their shares. One more append past either cap is refused at once
//! with [`AuditError::Overloaded`] ([`SHARE_FULL`]), before it takes a place in the queue or a
//! connection, and its caller fails closed. The platform sets the caps (the server sets one for
//! each tenant it serves, from `[tenancy] audit_queue_max` and the tenant's own `[limits]`). A
//! chain with no cap (the default chain, a tenant the server never set one for) is not limited
//! by a share, only by the writer's own bounds.
//!
//! An append to a sealed chain gets its keys ready first, which can wait for the tenant's key
//! service. While it does it holds its place in its own chain's share, and one among the
//! appends of all tenants that wait for keys, a count of its own with the same cap; it takes a
//! place of the total only when it has its keys. So a key service that hangs takes nothing from
//! the tenants whose records are in the clear, and holds at most as many threads as the total.
//!
//! A revocation is never refused for its share: an append that may use the slack at the
//! chain's bound ([`ChainOptions::slack`](crate::ChainOptions)) is let through, as the bound
//! lets it through, so that a tenant's flood cannot hold off a revocation of its leases. Such
//! appends are not counted either, and on Postgres take no turn and no place among the
//! tenant's connections. They are the records of an operator's action that changed something (a lease
//! revocation, a keys reload, a reload that only removes or narrows entries, a budget refund),
//! sent by an admin of the platform or of that tenant; nothing an agent or an unauthenticated
//! caller can cause uses them, but for the record of an encrypted tenant's key taken into use,
//! which any record of the tenant may need first ([`crate::record_seal`]). The `tenant.import`
//! record of an imported chain, which the server writes once before it gives the tenant its
//! keys, goes the same way: other tenants at their total do not keep a tenant from its keys.
//! Only the writer's own bounds and the in-flight caps of the admin
//! routes that send them hold them back.
//!
//!On Postgres an append, and a change unit of a tenant (an issuance, a renewal, an
//! approval: from its first write to its commit), takes its chain's turn first (`ChainTurns`:
//! one at a time per chain, the others waiting in order up to the store's lock timeout,
//! holding no connection), then a place among the tenant's connections
//! (`postgres::TenantConns`, waited for up to 250 ms), then a connection. So the appends and
//! units of one chain hold one connection at a time, which waits on the chain's head row at
//! most the lock timeout; past it the call answers [`AuditError::Overloaded`]
//! ([`CHAIN_BUSY`]). A tenant's chain with no share yet, once the
//! server set a default cap ([`ChainShares::set_default_cap`]), gets a share of that cap made
//! under the lock shares are dropped under, never no limit.
//!
//! The share is counted by a guard ([`ShareHold`]), taken before the append and given back when
//! the append returns, panics or is abandoned: a count is never left held, and never goes
//! below zero. A tenant the platform no longer serves keeps its share, with its count, for as
//! long as appends hold it ([`ChainShares::retain`]), so that serving it again at once gives it
//! the same share, never a second one beside the places still held.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use attenuo_core::TenantId;

use crate::chain::ChainRef;
use crate::error::AuditError;

/// The answer of an append refused for its chain's share, or for the share of all tenants.
pub const SHARE_FULL: &str = "the tenant's share of the audit writer is full";

/// The answer of a call of a tenant refused because the tenant, or all tenants together, hold
/// their bound of the store's connections (Postgres).
pub const CONNECTIONS_FULL: &str = "the tenant's share of the store's connections is full";

/// The answer of an append of a tenant's chain that waited too long for its turn, or for the
/// lock of its chain's head (Postgres): the chain is busy, not broken.
pub const CHAIN_BUSY: &str = "the tenant's audit chain is busy";

/// The answer of a write counted against a tenant's quota that waited too long for the lock
/// that orders such writes (Postgres, [`crate::quota`]): the tenant's writes are busy, not
/// broken, and nothing was written.
pub const QUOTA_BUSY: &str = "the tenant's quota is busy";

/// Whether an [`AuditError::Overloaded`] reason is a tenant's share refusing it
/// ([`SHARE_FULL`], [`CONNECTIONS_FULL`], [`CHAIN_BUSY`] or [`QUOTA_BUSY`]): an overload of
/// one tenant, not a fault of the store.
pub fn is_tenant_share(reason: &str) -> bool {
    reason == SHARE_FULL
        || reason == CONNECTIONS_FULL
        || reason == CHAIN_BUSY
        || reason == QUOTA_BUSY
}

/// A kind of background work on tenant chains that has one store connection of its own
/// (Postgres), outside every tenant's bound: the checkpoint signer with the drain of pending
/// records (the store's own threads), the record of what the audit sink delivered, a tenant's
/// notifiers (their outbox reads and writes) and a tenant's export sinks (their reads of the
/// chain and their cursors).
///
/// The kind belongs to the thread doing the work, not to the store method it calls: a call
/// made for a tenant's request takes that tenant's place, whatever it calls. The server marks
/// its background threads with [`BackgroundJob::run`]; the store marks its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BackgroundJob {
    /// The checkpoint signer and the drain of pending records.
    Signer,
    /// The record of a delivery to the audit sink, and of an anchor it shipped.
    Delivery,
    /// A tenant's `[approvals.notify]` and `[leases.notify]`: the delivery thread's settling
    /// of each notice and the backlog it reads, and the expiry and prune loop.
    Notify,
    /// A tenant's `[[audit.export]]` sinks: each step's reads of the chain and its cursor
    /// writes.
    Export,
}

thread_local! {
    static JOB: std::cell::Cell<Option<BackgroundJob>> = const { std::cell::Cell::new(None) };
}

impl BackgroundJob {
    /// Every kind, in the order of [`JobConnections`].
    pub const ALL: [Self; 4] = [Self::Signer, Self::Delivery, Self::Notify, Self::Export];

    /// The kind's name, as the `job` label of a metric names it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Signer => "signer",
            Self::Delivery => "delivery",
            Self::Notify => "notify",
            Self::Export => "export",
        }
    }

    fn index(self) -> usize {
        match self {
            Self::Signer => 0,
            Self::Delivery => 1,
            Self::Notify => 2,
            Self::Export => 3,
        }
    }

    /// Run `f` on this thread as this kind of background work: its store calls for a tenant
    /// take the kind's connection, not the tenant's place. The kind before comes back after,
    /// also when `f` unwinds.
    pub fn run<R>(self, f: impl FnOnce() -> R) -> R {
        struct Back(Option<BackgroundJob>);
        impl Drop for Back {
            fn drop(&mut self) {
                JOB.with(|j| j.set(self.0));
            }
        }
        let _back = Back(JOB.with(|j| j.replace(Some(self))));
        f()
    }

    /// The kind this thread runs as ([`BackgroundJob::run`]), if any.
    pub fn current() -> Option<Self> {
        JOB.with(std::cell::Cell::get)
    }
}

thread_local! {
    static PLATFORM_WORK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The connections of a Postgres pool that a server with tenancy on keeps for the platform's
/// own work ([`platform_work`]): no call of the default tenant, of another tenant or of a
/// [`BackgroundJob`] takes them.
pub const PLATFORM_CONNECTIONS: usize = 1;

/// The connections of a pool of `size` left to every other call once
/// [`PLATFORM_CONNECTIONS`] are kept: `None` when that leaves none. The bounds of the tenants
/// and of the jobs are counted from these.
#[cfg(feature = "postgres")]
pub(crate) fn shared_connections(size: usize) -> Option<usize> {
    size.checked_sub(PLATFORM_CONNECTIONS).filter(|n| *n > 0)
}

/// The smallest pool a server may have: one connection, and with tenancy on
/// [`PLATFORM_CONNECTIONS`] more.
pub const fn smallest_pool(tenancy_on: bool) -> usize {
    if tenancy_on {
        1 + PLATFORM_CONNECTIONS
    } else {
        1
    }
}

/// Run `f` on this thread as the platform's own work: its store calls for a tenant take none
/// of the tenants' places ([`CONNECTIONS_FULL`]). On a Postgres store that keeps a connection
/// for this work (`PostgresAudit::with_platform_connection`, tenancy on) they take that one,
/// one after another; on any other they take one as the default tenant's calls do. For the
/// steps that decide whether a tenant has keys (its chain is judged, its import read, its
/// signer and trust put on its chain): neither the tenant's own calls nor another tenant's may
/// hold those off. The rows a call may read stay those of its tenant. What ran before comes
/// back after, also when `f` unwinds.
pub fn platform_work<R>(f: impl FnOnce() -> R) -> R {
    struct Back(bool);
    impl Drop for Back {
        fn drop(&mut self) {
            PLATFORM_WORK.with(|p| p.set(self.0));
        }
    }
    let _back = Back(PLATFORM_WORK.with(|p| p.replace(true)));
    f()
}

/// Whether this thread runs [`platform_work`].
#[cfg(feature = "postgres")]
pub(crate) fn is_platform_work() -> bool {
    PLATFORM_WORK.with(std::cell::Cell::get)
}

thread_local! {
    /// Whether this thread is in a [`key_step`].
    static IN_KEY_STEP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The pass this thread makes its [`key_step`]s for, if any.
    static KEY_PASS: std::cell::RefCell<Option<KeyPass>> = const { std::cell::RefCell::new(None) };
}

/// One pass over many chains' key steps: one tenants reload, a takeover's re-read, one start.
/// Once a [`key_step`] of the pass ended as load after its last try, every later one of the
/// pass is made once, with no pause: the store is known to be too busy, and what waits for the
/// pass waits no longer than it must. A clone is the same pass, for the steps the pass makes on
/// another thread. A new pass starts fresh.
#[derive(Debug, Clone, Default)]
pub struct KeyPass(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl KeyPass {
    /// Count this thread's key steps to the pass until the guard is dropped. What was counted
    /// before is back then.
    #[must_use = "the pass is left when the guard is dropped"]
    pub fn enter(&self) -> InKeyPass {
        InKeyPass {
            before: KEY_PASS.with(|p| p.replace(Some(self.clone()))),
            _thread: std::marker::PhantomData,
        }
    }

    /// How often a key step of the pass is made now.
    fn tries(&self) -> u32 {
        if self.0.load(std::sync::atomic::Ordering::Relaxed) {
            1
        } else {
            KEY_STEP_TRIES
        }
    }

    /// A key step of the pass ended as load.
    fn overloaded(&self) {
        self.0.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

/// This thread's key steps count to a pass ([`KeyPass::enter`]).
#[derive(Debug)]
pub struct InKeyPass {
    before: Option<KeyPass>,
    /// The guard belongs to the thread that made it.
    _thread: std::marker::PhantomData<*const ()>,
}

impl Drop for InKeyPass {
    fn drop(&mut self) {
        KEY_PASS.with(|p| p.replace(self.before.take()));
    }
}

/// How often [`key_step`] makes a call the store was too busy for.
pub const KEY_STEP_TRIES: u32 = 3;

/// How long [`key_step`] waits before its second try; twice that before the third.
const KEY_STEP_PAUSE: Duration = Duration::from_millis(50);

/// [`platform_work`] for one store call of the step that gives a tenant's chain its keys, made
/// again when the store was only too busy to answer ([`is_load`]), [`KEY_STEP_TRIES`] times at
/// most. A busy store says nothing of the tenant, and a fault at this step takes its keys away.
/// The reads of the tenants' names at a start and a tenants reload are made in the same way.
/// `f` must be a call that wrote nothing when it answers such an error. A step made inside
/// another is made once: only the outermost one is tried again, so the tries never multiply.
/// In a pass where a step ended as load it is made once too ([`KeyPass`]).
///
/// # Errors
///
/// What `f` answered last: at once for any other error.
pub fn key_step<R>(mut f: impl FnMut() -> Result<R, AuditError>) -> Result<R, AuditError> {
    struct Out;
    impl Drop for Out {
        fn drop(&mut self) {
            IN_KEY_STEP.with(|i| i.set(false));
        }
    }
    if IN_KEY_STEP.with(|i| i.replace(true)) {
        return platform_work(f);
    }
    let _out = Out;
    let pass = KEY_PASS.with(|p| p.borrow().clone());
    let tries = pass.as_ref().map_or(KEY_STEP_TRIES, KeyPass::tries);
    let mut tried = 1;
    loop {
        match platform_work(&mut f) {
            Err(e) if is_load(&e) && tried < tries => {
                tracing::warn!(error = %e, tried, "the store was too busy for a step of a tenant's keys or a read of its name: trying again");
                std::thread::sleep(KEY_STEP_PAUSE * tried);
                tried += 1;
            }
            out => {
                if let (Err(e), Some(pass)) = (&out, &pass) {
                    if is_load(e) {
                        pass.overloaded();
                    }
                }
                return out;
            }
        }
    }
}

/// Whether `e` says only that the store was too busy to make the call: an
/// [`AuditError::Overloaded`], a Postgres pool with no connection free within its checkout
/// timeout, or an SQLite file another connection kept locked past the busy timeout. The call
/// wrote nothing.
pub fn is_load(e: &AuditError) -> bool {
    match e {
        AuditError::Overloaded(_) => true,
        AuditError::Database(db) => {
            #[cfg(feature = "postgres")]
            if db
                .downcast_ref::<crate::postgres::PoolExhausted>()
                .is_some()
            {
                return true;
            }
            db.downcast_ref::<rusqlite::Error>()
                .and_then(rusqlite::Error::sqlite_error_code)
                .is_some_and(|c| {
                    matches!(
                        c,
                        rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                    )
                })
        }
        _ => false,
    }
}

/// How often background work waited for its connection, and was refused one after waiting
/// (Postgres), by kind ([`BackgroundJob`]).
#[derive(Debug, Default)]
pub struct JobConnections {
    waits: [AtomicU64; 4],
    refusals: [AtomicU64; 4],
}

impl JobConnections {
    /// The times `job` found no connection free at once and waited.
    pub fn waits(&self, job: BackgroundJob) -> u64 {
        self.waits[job.index()].load(Ordering::Relaxed)
    }

    /// The times `job` waited and was refused ([`AuditError::Overloaded`]).
    pub fn refusals(&self, job: BackgroundJob) -> u64 {
        self.refusals[job.index()].load(Ordering::Relaxed)
    }

    #[cfg(feature = "postgres")]
    pub(crate) fn waited(&self, job: BackgroundJob) {
        self.waits[job.index()].fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(feature = "postgres")]
    pub(crate) fn refused(&self, job: BackgroundJob) {
        self.refusals[job.index()].fetch_add(1, Ordering::Relaxed);
    }
}

/// The shares of the chains of the tenants other than the default (see the module docs).
#[derive(Debug)]
pub struct ChainShares {
    by_tenant: Mutex<BTreeMap<TenantId, Arc<ChainShare>>>,
    /// The places of all tenants' chains together.
    total: Arc<Places>,
    /// The places of all tenants' appends that get their keys ready, with the cap of `total`.
    for_keys: Arc<Places>,
    /// The cap a tenant's chain gets when it has no share yet ([`ChainShares::set_default_cap`]);
    /// `usize::MAX`: none, such a chain is not limited.
    default_cap: AtomicUsize,
    /// The waits and refusals of background work for its connections (Postgres).
    jobs: Arc<JobConnections>,
}

impl Default for ChainShares {
    fn default() -> Self {
        Self {
            by_tenant: Mutex::new(BTreeMap::new()),
            total: Arc::new(Places::new(usize::MAX)),
            for_keys: Arc::new(Places::new(usize::MAX)),
            default_cap: AtomicUsize::new(usize::MAX),
            jobs: Arc::default(),
        }
    }
}

/// A count of places held and its cap.
#[derive(Debug)]
struct Places {
    cap: AtomicUsize,
    held: AtomicUsize,
}

impl Places {
    fn new(cap: usize) -> Self {
        Self {
            cap: AtomicUsize::new(cap.max(1)),
            held: AtomicUsize::new(0),
        }
    }

    /// Take one place if the count is below the cap.
    fn try_take(&self) -> bool {
        let cap = self.cap.load(Ordering::Acquire);
        let mut held = self.held.load(Ordering::Acquire);
        loop {
            if held >= cap {
                return false;
            }
            match self.held.compare_exchange_weak(
                held,
                held + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(now) => held = now,
            }
        }
    }

    /// Give back one place taken by [`Places::try_take`].
    fn give_back(&self) {
        self.held.fetch_sub(1, Ordering::AcqRel);
    }
}

/// The share of one tenant's chain.
#[derive(Debug)]
pub struct ChainShare {
    places: Places,
    /// Whether the platform serves the tenant now.
    served: AtomicBool,
    /// Appends refused for the share so far.
    refused: AtomicU64,
}

impl ChainShare {
    fn new(cap: usize) -> Self {
        Self {
            places: Places::new(cap),
            served: AtomicBool::new(true),
            refused: AtomicU64::new(0),
        }
    }

    /// The cap.
    pub fn cap(&self) -> usize {
        self.places.cap.load(Ordering::Acquire)
    }

    /// Appends holding the share now.
    pub fn held(&self) -> usize {
        self.places.held.load(Ordering::Acquire)
    }

    /// Appends refused for the share so far.
    pub fn refused(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }
}

/// One place of a chain's share and of the tenants' total, given back when dropped. While an
/// append waits for its keys, the second is one of those that wait and not of the total.
#[derive(Debug)]
pub struct ShareHold {
    share: Arc<ChainShare>,
    /// The total, or the count of those that wait for keys.
    among: Arc<Places>,
}

impl ShareHold {
    /// The share this place is of.
    pub fn share(&self) -> &ChainShare {
        &self.share
    }

    /// Give the place among all tenants back and take one of `places`; the chain's own is kept.
    /// Refused as [`ChainShares::hold`] when they are all held.
    fn moved_to(mut self, places: &Arc<Places>) -> Result<Self, AuditError> {
        if !places.try_take() {
            self.share.refused.fetch_add(1, Ordering::Relaxed);
            return Err(AuditError::Overloaded(SHARE_FULL));
        }
        std::mem::replace(&mut self.among, Arc::clone(places)).give_back();
        Ok(self)
    }
}

impl Drop for ShareHold {
    fn drop(&mut self) {
        // Each hold took one place of each once, so neither goes below zero.
        self.among.give_back();
        self.share.places.give_back();
    }
}

impl ChainShares {
    /// Set the cap of `tenant`'s chain (at least 1) and mark it served, keeping its count;
    /// the default tenant and the platform chain have no share and are ignored.
    pub fn set(&self, tenant: &TenantId, cap: usize) {
        if tenant.is_default() || tenant.is_platform() {
            return;
        }
        let mut map = self.lock();
        match map.get(tenant) {
            Some(s) => {
                s.places.cap.store(cap.max(1), Ordering::Release);
                s.served.store(true, Ordering::Release);
            }
            None => {
                map.insert(tenant.clone(), Arc::new(ChainShare::new(cap)));
            }
        }
    }

    /// Set the cap of all tenants' chains together (at least 1). Places held past a lower cap
    /// stay held; no new one is given until the count is below it.
    pub fn set_tenants_total(&self, cap: usize) {
        self.total.cap.store(cap.max(1), Ordering::Release);
        self.for_keys.cap.store(cap.max(1), Ordering::Release);
    }

    /// Set the cap a tenant's chain gets while the platform has set it none (a tenant served
    /// a moment before its share is set): its share is made then, with this cap, not served
    /// until [`set`](Self::set), and it takes a place of the tenants' total like any other.
    pub fn set_default_cap(&self, cap: usize) {
        self.default_cap.store(cap.max(1), Ordering::Release);
    }

    /// How often background work waited for its connection, and was refused one (Postgres;
    /// always zero on SQLite and in memory).
    pub fn job_connections(&self) -> &JobConnections {
        &self.jobs
    }

    /// [`job_connections`](Self::job_connections), shared.
    pub fn job_connections_shared(&self) -> Arc<JobConnections> {
        Arc::clone(&self.jobs)
    }

    /// The cap of all tenants' chains together.
    pub fn tenants_total(&self) -> usize {
        self.total.cap.load(Ordering::Acquire)
    }

    /// The places all tenants' chains hold now.
    pub fn tenants_held(&self) -> usize {
        self.total.held.load(Ordering::Acquire)
    }

    /// Stop serving the share of every tenant `keep` refuses: one that no append holds is
    /// dropped, one still held is kept, with its cap and count, until it is not held at a
    /// later call (or the tenant is served again with [`ChainShares::set`]).
    pub fn retain(&self, keep: &dyn Fn(&TenantId) -> bool) {
        self.lock().retain(|t, s| {
            if keep(t) {
                return true;
            }
            s.served.store(false, Ordering::Release);
            s.held() > 0
        });
    }

    /// The share of `tenant`'s chain, when it has one (served or still held).
    pub fn get(&self, tenant: &TenantId) -> Option<Arc<ChainShare>> {
        self.lock().get(tenant).cloned()
    }

    /// The tenants served now that have a share.
    pub fn tenants(&self) -> Vec<TenantId> {
        self.lock()
            .iter()
            .filter(|(_, s)| s.served.load(Ordering::Acquire))
            .map(|(t, _)| t.clone())
            .collect()
    }

    /// A place of the share of `chain` for one append, or `None` when the append is not
    /// limited by a share (the default chain, the platform chain, a chain with no share, an
    /// append that may use the slack). The platform chain is not a tenant's: it takes no
    /// share and no place of the tenants' total, so tenants at their shares never hold off
    /// the platform's records (a takeover's promotion among them); it counts in the writer's
    /// own bounds only, as the default chain does.
    ///
    /// # Errors
    ///
    /// [`AuditError::Overloaded`] ([`SHARE_FULL`]) when the chain's cap of appends, or the
    /// tenants' total, hold it already.
    pub fn hold(&self, chain: &ChainRef, slack: bool) -> Result<Option<ShareHold>, AuditError> {
        self.hold_among(&self.total, chain, slack)
    }

    /// [`hold`](Self::hold) for one append whose keys `get_keys` gets ready, which can wait for a
    /// key service when `asks` says so: a place of the total is taken after it then. What it gives
    /// is given back with the place.
    ///
    /// # Errors
    ///
    /// As [`hold`](Self::hold), and [`AuditError::Overloaded`] too when all tenants' appends that
    /// wait for keys are at the cap of the total; the errors of `get_keys`.
    pub(crate) fn hold_with_keys<T>(
        &self,
        chain: &ChainRef,
        slack: bool,
        asks: bool,
        get_keys: impl FnOnce() -> Result<T, AuditError>,
    ) -> Result<(Option<ShareHold>, T), AuditError> {
        let first = if asks { &self.for_keys } else { &self.total };
        let held = self.hold_among(first, chain, slack)?;
        let keys = get_keys()?;
        let held = match held {
            Some(held) if asks => Some(held.moved_to(&self.total)?),
            held => held,
        };
        Ok((held, keys))
    }

    fn hold_among(
        &self,
        among: &Arc<Places>,
        chain: &ChainRef,
        slack: bool,
    ) -> Result<Option<ShareHold>, AuditError> {
        if slack {
            return Ok(None);
        }
        let Some(tenant) = chain.tenant().filter(|t| !t.is_platform()) else {
            return Ok(None);
        };
        // Found (or made) and taken under the lock that `retain` drops shares under, so a
        // share is never taken from after it was dropped, and a tenant served again never
        // gets a second share beside places still held.
        let mut map = self.lock();
        let share = match map.get(tenant) {
            Some(s) => Arc::clone(s),
            None => {
                let cap = self.default_cap.load(Ordering::Acquire);
                if cap == usize::MAX {
                    return Ok(None);
                }
                let made = Arc::new(ChainShare::new(cap));
                made.served.store(false, Ordering::Release);
                map.insert(tenant.clone(), Arc::clone(&made));
                made
            }
        };
        #[cfg(test)]
        if let Some(hook) = BEFORE_HOLD.with(std::cell::Cell::take) {
            hook(self);
        }
        // The tenant's own place first, so that a tenant at its share takes nothing of the
        // others; then the one among all tenants, giving the own place back when that is full.
        if !share.places.try_take() {
            share.refused.fetch_add(1, Ordering::Relaxed);
            return Err(AuditError::Overloaded(SHARE_FULL));
        }
        if !among.try_take() {
            share.places.give_back();
            share.refused.fetch_add(1, Ordering::Relaxed);
            return Err(AuditError::Overloaded(SHARE_FULL));
        }
        drop(map);
        Ok(Some(ShareHold {
            share,
            among: Arc::clone(among),
        }))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<TenantId, Arc<ChainShare>>> {
        self.by_tenant
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// One turn per tenant chain (Postgres): at most one append of a chain at a time holds a
/// place among its tenant's connections and a connection, and waits on its chain's head row;
/// the others wait here, holding neither, in the order they came (each takes a ticket, and the
/// turn passes to the oldest ticket still waiting). A wait ends at its deadline: the waiter
/// leaves the queue, so it never holds up the ones behind it.
#[cfg(feature = "postgres")]
#[derive(Debug, Default)]
pub(crate) struct ChainTurns {
    by_chain: Mutex<BTreeMap<String, Arc<Turn>>>,
}

#[cfg(feature = "postgres")]
#[derive(Debug, Default)]
struct Turn {
    state: Mutex<TurnState>,
    passed: std::sync::Condvar,
}

#[cfg(feature = "postgres")]
#[derive(Debug, Default)]
struct TurnState {
    next: u64,
    queue: std::collections::VecDeque<u64>,
    held: bool,
    /// Holders and waiters, so the turn is dropped from the map when no one needs it.
    users: usize,
}

/// A chain's turn, held until dropped.
#[cfg(feature = "postgres")]
#[derive(Debug)]
pub(crate) struct TurnHold<'a> {
    turns: &'a ChainTurns,
    chain: String,
    turn: Arc<Turn>,
}

#[cfg(feature = "postgres")]
impl ChainTurns {
    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Arc<Turn>>> {
        self.by_chain
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Wait for the turn of `chain`, at most `wait`.
    ///
    /// # Errors
    ///
    /// [`AuditError::Overloaded`] ([`CHAIN_BUSY`]) when the wait ends first.
    pub(crate) fn take(
        &self,
        chain: &str,
        wait: std::time::Duration,
    ) -> Result<TurnHold<'_>, AuditError> {
        let until = std::time::Instant::now() + wait;
        let turn = {
            let mut map = self.lock();
            let turn = Arc::clone(map.entry(chain.to_owned()).or_default());
            turn.lock().users += 1;
            turn
        };
        let hold = TurnHold {
            turns: self,
            chain: chain.to_owned(),
            turn: Arc::clone(&turn),
        };
        let mut st = turn.lock();
        let ticket = st.next;
        st.next += 1;
        st.queue.push_back(ticket);
        loop {
            if !st.held && st.queue.front() == Some(&ticket) {
                st.queue.pop_front();
                st.held = true;
                return Ok(hold);
            }
            let left = until.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                st.queue.retain(|t| *t != ticket);
                drop(st);
                // The one behind may be first now.
                turn.passed.notify_all();
                // `hold` is dropped without the turn: it only gives its use back.
                let mut hold = hold;
                hold.leave(false);
                return Err(AuditError::Overloaded(CHAIN_BUSY));
            }
            st = turn
                .passed
                .wait_timeout(st, left)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
    }

    /// The chains with a turn in use or waited for.
    #[cfg(test)]
    pub(crate) fn chains(&self) -> usize {
        self.lock().len()
    }

    /// Tests: how many wait for the turn of `chain` now.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn waiting(&self, chain: &str) -> usize {
        self.lock().get(chain).map_or(0, |t| t.lock().queue.len())
    }
}

#[cfg(feature = "postgres")]
impl Turn {
    fn lock(&self) -> std::sync::MutexGuard<'_, TurnState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(feature = "postgres")]
impl TurnHold<'_> {
    /// Give the turn back (when `held`) and this use of it; drop the turn from the map when
    /// no one uses it.
    fn leave(&mut self, held: bool) {
        let mut map = self.turns.lock();
        let mut st = self.turn.lock();
        if held {
            st.held = false;
        }
        st.users -= 1;
        let unused = st.users == 0;
        drop(st);
        if unused {
            map.remove(&self.chain);
        }
        drop(map);
        self.turn.passed.notify_all();
        // Marks this hold as left, so its drop does nothing more.
        self.chain.clear();
    }
}

#[cfg(feature = "postgres")]
impl Drop for TurnHold<'_> {
    fn drop(&mut self) {
        if !self.chain.is_empty() {
            self.leave(true);
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Tests: run once on this thread between looking up a share and taking its place.
    static BEFORE_HOLD: std::cell::Cell<Option<fn(&ChainShares)>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(name: &str) -> TenantId {
        TenantId::parse(name).unwrap()
    }

    /// Appends that wait for their keys have a count of their own beside the total: at its cap
    /// one more of them is refused, and one that needs no keys is not. Each place is given back,
    /// also when the keys cannot be had.
    #[test]
    fn appends_that_wait_for_keys_are_counted_apart() {
        let shares = ChainShares::default();
        let [a, b, c] = ["a-1", "b-1", "c-1"].map(|n| ChainRef::of(&t(n)));
        for chain in [&a, &b, &c] {
            shares.set(chain.tenant().unwrap(), 2);
        }
        shares.set_tenants_total(2);
        let full = |r: Result<(), AuditError>| matches!(r, Err(AuditError::Overloaded(m)) if m == SHARE_FULL);
        let append = |chain: &ChainRef, sealed: bool, within: &dyn Fn()| {
            let keys = || {
                within();
                Ok(())
            };
            shares.hold_with_keys(chain, false, sealed, keys).map(drop)
        };
        append(&a, true, &|| {
            append(&a, true, &|| {
                assert_eq!(shares.tenants_held(), 0);
                assert!(full(append(&b, true, &|| panic!(
                    "its keys are not asked for"
                ))));
                append(&c, false, &|| assert_eq!(shares.tenants_held(), 1)).unwrap();
                assert!(full(append(&a, false, &|| ())), "its own share is full");
            })
            .unwrap();
            assert_eq!(shares.tenants_held(), 0);
        })
        .unwrap();
        append(&b, true, &|| ()).unwrap();

        let e = AuditError::Storage("no keys".into());
        let failed = shares.hold_with_keys(&a, false, true, || Err::<(), _>(e));
        assert!(matches!(failed, Err(AuditError::Storage(_))));
        let (held, ()) = shares.hold_with_keys(&a, false, true, || Ok(())).unwrap();
        assert_eq!(shares.tenants_held(), 1);
        assert_eq!(shares.for_keys.held.load(Ordering::Acquire), 0);
        drop(held);
        assert_eq!(shares.tenants_held(), 0);
        assert_eq!(shares.for_keys.held.load(Ordering::Acquire), 0);
        assert_eq!(shares.get(a.tenant().unwrap()).unwrap().held(), 0);
    }

    /// Once a step of a pass ended as load, each later one of the pass is made once, on another
    /// thread too; a step that ended otherwise changes nothing. Outside the pass, and in a new
    /// one, a step has all its tries, and leaving an inner pass goes back to the outer one.
    #[test]
    fn a_pass_whose_step_was_overloaded_asks_once_from_then_on() {
        let made = &std::sync::atomic::AtomicU32::new(0);
        let count = |f: &dyn Fn()| {
            made.store(0, std::sync::atomic::Ordering::SeqCst);
            f();
            made.load(std::sync::atomic::Ordering::SeqCst)
        };
        let answers = |e: fn() -> AuditError| {
            move || {
                key_step(|| -> Result<(), AuditError> {
                    made.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Err(e())
                })
                .unwrap_err();
            }
        };
        let busy = answers(|| AuditError::Overloaded("busy"));
        let broken = answers(|| AuditError::Storage("broken".into()));
        let pass = KeyPass::default();
        {
            let _in = pass.enter();
            assert_eq!(count(&broken), 1);
            assert_eq!([count(&busy), count(&busy), count(&busy)], [3, 1, 1]);
            {
                let other = KeyPass::default();
                let _in = other.enter();
                assert_eq!([count(&busy), count(&busy)], [3, 1]);
            }
            assert_eq!(count(&busy), 1, "back in the outer pass");
        }
        assert_eq!([count(&busy), count(&busy)], [3, 3], "in no pass");
        std::thread::scope(|s| {
            s.spawn(|| {
                let _in = pass.enter();
                assert_eq!(count(&busy), 1, "the same pass on another thread");
            });
        });
    }

    /// A step inside a step is made once, so a store that stays too busy is asked
    /// [`KEY_STEP_TRIES`] times in all, whatever the depth. The step after one that ended, or
    /// panicked, is an outermost one again.
    #[test]
    fn only_the_outermost_key_step_is_tried_again() {
        let made = std::cell::Cell::new(0);
        let busy = || {
            made.set(made.get() + 1);
            Err::<(), _>(AuditError::Overloaded(CONNECTIONS_FULL))
        };
        let nested = || key_step(|| key_step(|| key_step(busy)));
        for _ in 0..2 {
            made.set(0);
            assert!(matches!(nested(), Err(AuditError::Overloaded(_))));
            assert_eq!(made.get(), KEY_STEP_TRIES);
        }
        let quiet = std::panic::catch_unwind(|| {
            key_step(|| -> Result<(), AuditError> { std::panic::resume_unwind(Box::new(())) })
        });
        assert!(quiet.is_err());
        made.set(0);
        assert!(key_step(busy).is_err());
        assert_eq!(made.get(), KEY_STEP_TRIES);
        // Any other error is answered at once.
        made.set(0);
        let broken = key_step(|| {
            made.set(made.get() + 1);
            Err::<(), _>(AuditError::Storage("broken".into()))
        });
        assert!(broken.is_err());
        assert_eq!(made.get(), 1);
    }

    /// An SQLite file another connection keeps locked past the busy timeout is a busy store;
    /// one with a table missing is not.
    #[test]
    fn a_locked_sqlite_file_is_load() {
        let dir = tempfile::tempdir().unwrap();
        let open = || {
            let c = rusqlite::Connection::open(dir.path().join("busy.db")).unwrap();
            c.busy_timeout(Duration::from_millis(1)).unwrap();
            c
        };
        let (writer, other) = (open(), open());
        writer
            .execute_batch("CREATE TABLE t (n); BEGIN IMMEDIATE")
            .unwrap();
        let write = |sql: &str| AuditError::from(other.execute_batch(sql).unwrap_err());
        let locked = write("INSERT INTO t VALUES (1)");
        assert!(is_load(&locked), "{locked:?}");
        writer.execute_batch("ROLLBACK").unwrap();
        let missing = write("INSERT INTO nothing VALUES (1)");
        assert!(!is_load(&missing), "{missing:?}");
    }

    /// A share is taken under the lock `retain` drops shares under: a `retain` that would
    /// drop it (idle, no longer kept) waits until the place is taken, and then keeps it, so no
    /// place is ever held in a share no longer counted.
    #[test]
    fn a_share_is_held_under_the_lock_it_is_dropped_under() {
        let shares = ChainShares::default();
        let a = t("alpha");
        shares.set(&a, 2);
        // The drop runs between looking up the share and taking it whenever the lock is free
        // there; it never is.
        BEFORE_HOLD.with(|h| {
            h.set(Some(|s: &ChainShares| {
                let free = s.by_tenant.try_lock().is_ok();
                if free {
                    s.retain(&|_| false);
                }
            }));
        });
        let one = shares.hold(&ChainRef::of(&a), false).unwrap().unwrap();
        shares.retain(&|_| false);
        assert!(
            shares.get(&a).is_some_and(|s| Arc::ptr_eq(&s, &one.share)),
            "kept, no longer served, while its place is held"
        );
        drop(one);
        shares.retain(&|_| false);
        assert!(shares.get(&a).is_none());
    }

    #[test]
    fn a_share_refuses_past_its_cap_and_gives_back_on_drop() {
        let shares = ChainShares::default();
        let (a, b) = (t("alpha"), t("beta"));
        shares.set(&a, 2);
        let chain_a = ChainRef::of(&a);
        let one = shares.hold(&chain_a, false).unwrap().unwrap();
        let two = shares.hold(&chain_a, false).unwrap().unwrap();
        assert!(matches!(
            shares.hold(&chain_a, false),
            Err(AuditError::Overloaded(SHARE_FULL))
        ));
        assert_eq!(shares.get(&a).unwrap().refused(), 1);
        // Another chain, a chain with no share, the default chain and a revocation pass.
        assert!(shares.hold(&ChainRef::of(&b), false).unwrap().is_none());
        assert!(shares
            .hold(&ChainRef::default_chain(), false)
            .unwrap()
            .is_none());
        assert!(shares.hold(&chain_a, true).unwrap().is_none());
        drop(one);
        let three = shares.hold(&chain_a, false).unwrap().unwrap();
        drop((two, three));
        assert_eq!(shares.get(&a).unwrap().held(), 0);
        assert_eq!(shares.tenants_held(), 0);
    }

    /// Two tenants each below their own share are held to the total together, and a place
    /// refused for the total takes nothing of the tenant's own share.
    #[test]
    fn the_tenants_together_are_held_to_their_total() {
        let shares = ChainShares::default();
        let (a, b) = (t("alpha"), t("beta"));
        shares.set(&a, 4);
        shares.set(&b, 4);
        shares.set_tenants_total(6);
        let mut held = Vec::new();
        for _ in 0..4 {
            held.push(shares.hold(&ChainRef::of(&a), false).unwrap().unwrap());
        }
        for _ in 0..2 {
            held.push(shares.hold(&ChainRef::of(&b), false).unwrap().unwrap());
        }
        assert!(matches!(
            shares.hold(&ChainRef::of(&b), false),
            Err(AuditError::Overloaded(SHARE_FULL))
        ));
        assert_eq!(
            shares.get(&b).unwrap().held(),
            2,
            "the refused place was given back"
        );
        assert_eq!(shares.tenants_held(), 6);
        // The default chain and a revocation are not counted.
        assert!(shares
            .hold(&ChainRef::default_chain(), false)
            .unwrap()
            .is_none());
        assert!(shares.hold(&ChainRef::of(&b), true).unwrap().is_none());
        held.pop();
        assert!(shares.hold(&ChainRef::of(&b), false).unwrap().is_some());
        drop(held);
        assert_eq!(shares.tenants_held(), 0);
    }

    /// A tenant no longer served keeps its share while it is held, so serving it again gives
    /// the same share with its count, never a second one; once not held it is dropped.
    #[test]
    fn a_share_held_when_its_tenant_goes_is_kept_until_given_back() {
        let shares = ChainShares::default();
        let a = t("alpha");
        shares.set(&a, 1);
        let held = shares.hold(&ChainRef::of(&a), false).unwrap().unwrap();
        shares.retain(&|_| false);
        assert!(shares.tenants().is_empty());
        let kept = shares.get(&a).expect("kept while held");
        // Its requests still in flight are held to it.
        assert!(shares.hold(&ChainRef::of(&a), false).is_err());
        shares.set(&a, 1);
        assert!(Arc::ptr_eq(&kept, &shares.get(&a).unwrap()));
        assert!(
            shares.hold(&ChainRef::of(&a), false).is_err(),
            "the old place still counts"
        );
        drop(held);
        assert_eq!(kept.held(), 0);
        shares.retain(&|_| false);
        assert!(shares.get(&a).is_none(), "dropped once not held");
    }

    #[test]
    fn a_panic_while_holding_gives_the_place_back() {
        let shares = Arc::new(ChainShares::default());
        let a = t("alpha");
        shares.set(&a, 1);
        let s = Arc::clone(&shares);
        let a2 = a.clone();
        let r = std::thread::spawn(move || {
            let _held = s.hold(&ChainRef::of(&a2), false).unwrap();
            panic!("an append that panics");
        })
        .join();
        assert!(r.is_err());
        assert_eq!(shares.get(&a).unwrap().held(), 0);
        assert_eq!(shares.tenants_held(), 0);
        assert!(shares.hold(&ChainRef::of(&a), false).unwrap().is_some());
    }

    /// A tenant's chain with no share yet (served a moment before the server set its share)
    /// gets one of the default cap, not served, and takes a place of the tenants' total: it
    /// is never unlimited. It is dropped like any share no longer served once not held.
    #[test]
    fn a_chain_with_no_share_yet_gets_the_default_cap() {
        let shares = ChainShares::default();
        let a = TenantId::parse("alpha").unwrap();
        let chain = ChainRef::of(&a);
        assert!(
            shares.hold(&chain, false).unwrap().is_none(),
            "no default: unlimited"
        );
        shares.set_tenants_total(3);
        shares.set_default_cap(2);
        let one = shares.hold(&chain, false).unwrap().unwrap();
        let two = shares.hold(&chain, false).unwrap().unwrap();
        assert!(matches!(
            shares.hold(&chain, false),
            Err(AuditError::Overloaded(SHARE_FULL))
        ));
        assert_eq!(shares.tenants_held(), 2);
        assert!(shares.tenants().is_empty(), "made, not served");
        // Set while held: the same share, served, with its count.
        shares.set(&a, 4);
        assert_eq!(shares.get(&a).unwrap().held(), 2);
        drop((one, two));
        shares.retain(&|_| false);
        assert!(shares.get(&a).is_none());
    }

    #[test]
    fn the_default_tenant_has_no_share() {
        let shares = ChainShares::default();
        shares.set(&TenantId::default_tenant(), 1);
        assert!(shares.tenants().is_empty());
    }

    /// The platform chain is no tenant's: with the tenants at their total and a default cap
    /// set, its appends take no share and no place of the total, and a cap set for it is
    /// ignored. So tenants that fill their shares never hold off the platform's records.
    #[test]
    fn the_platform_chain_takes_no_tenants_share() {
        let shares = ChainShares::default();
        let a = t("alpha");
        let platform = TenantId::platform();
        shares.set_tenants_total(1);
        shares.set_default_cap(1);
        shares.set(&a, 1);
        shares.set(&platform, 1);
        assert!(shares.get(&platform).is_none(), "no share is made for it");
        let held = shares.hold(&ChainRef::of(&a), false).unwrap().unwrap();
        assert_eq!(shares.tenants_held(), 1, "the tenants' total is full");
        for _ in 0..3 {
            assert!(shares
                .hold(&ChainRef::of(&platform), false)
                .unwrap()
                .is_none());
        }
        assert!(shares.get(&platform).is_none());
        assert_eq!(shares.tenants_held(), 1);
        drop(held);
    }

    /// A chain's turn: one holder at a time, the waiters served in the order they came; a
    /// waiter whose deadline passes leaves the queue (it holds up no one) and is answered
    /// `CHAIN_BUSY`; another chain's turn is never held up by it.
    #[cfg(feature = "postgres")]
    #[test]
    fn a_chains_turn_is_fair_and_bounded() {
        use std::time::Duration;
        let turns = ChainTurns::default();
        let first = turns.take("alpha", Duration::from_secs(5)).unwrap();
        // Another chain is not held up.
        drop(turns.take("beta", Duration::from_millis(1)).unwrap());
        // A waiter past its deadline is refused, and leaves nothing behind.
        let started = std::time::Instant::now();
        assert!(matches!(
            turns.take("alpha", Duration::from_millis(30)),
            Err(AuditError::Overloaded(CHAIN_BUSY))
        ));
        assert!(started.elapsed() < Duration::from_secs(5));
        // Waiters in order: each takes a ticket before the next starts.
        let order = Mutex::new(Vec::new());
        std::thread::scope(|s| {
            let (turns, order) = (&turns, &order);
            let (ready_tx, ready_rx) = std::sync::mpsc::channel();
            for i in 0..3 {
                let ready_tx = ready_tx.clone();
                s.spawn(move || {
                    let t = turns.take("alpha", Duration::from_secs(10));
                    ready_tx.send(()).unwrap();
                    order.lock().unwrap().push(i);
                    drop(t.unwrap());
                });
                // Wait until this waiter is queued: its ticket is the last one.
                let until = std::time::Instant::now() + Duration::from_secs(5);
                loop {
                    let queued = {
                        let map = turns.lock();
                        let turn = map.get("alpha").unwrap();
                        let st = turn.lock();
                        st.queue.len()
                    };
                    if queued == i + 1 {
                        break;
                    }
                    assert!(std::time::Instant::now() < until, "waiter {i} never queued");
                    std::thread::yield_now();
                }
            }
            drop(first);
            for _ in 0..3 {
                ready_rx.recv_timeout(Duration::from_secs(10)).unwrap();
            }
        });
        assert_eq!(*order.lock().unwrap(), [0, 1, 2]);
        assert_eq!(turns.chains(), 0, "no turn is kept once nobody uses it");
    }
}

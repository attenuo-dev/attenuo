//! The keys of one running server (ADR-0040): [`Encryption`], what the audit log and the lease
//! store seal with. One per server, over one key service and one key cache.
//!
//! **Not reachable yet**, as the ring: no config that has `[encryption]` starts.
//!
//! # Whose keys
//!
//! With tenancy off there is one tenant with keys, the default one. The platform's own rows
//! (console sessions) have no chain of their own that anyone signs, so they are sealed under
//! the default tenant's keys too, as cells of the platform's tables. Any other tenant gets a
//! sealer that refuses everything, never none at all: a store that is told of no sealer writes
//! clear rows.
//!
//! # Terms
//!
//! A key row names the node that made the key and its epoch, and a ring has one epoch for its
//! life. So each epoch this node leads at has a ring of its own, made from memory alone at the
//! first use. The ring of an earlier epoch is put aside, and the timer lets go of its keys
//! ([`Encryption::run`]): that writes rows, which a use that only reads must not do.
//!
//! # Outages
//!
//! Each time the keys to seal with are asked for, the outcome is noted (`outage.rs`). It gives
//! the state readiness shows, one log line at each change of it, and the records about an
//! outage in the tenant's chain, which the timer writes.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, TryLockError, Weak};
use std::time::{Duration, Instant};

use attenuo_audit::record_seal::{
    ChainKeyRecords, PageOpener, ReadyRecordSealer, RecordSealer, RecordSealing,
};
use attenuo_audit::seal::{Cell, RecordEnvelope, TagField};
use attenuo_audit::sealed_log::{key_record, DEK_CREATED_TOOL, INDEX_KEY_CREATED_TOOL};
use attenuo_audit::value_seal::{IndexTag, ReadySealer, TenantSealer, ValueSealing, ValueTag};
use attenuo_audit::{AuditError, KeyRowsIn, SealingFault};
use attenuo_core::{DecisionRecord, TenantId};
use attenuo_kms::{Clock, KeyCache, KeyWrapper};
use zeroize::Zeroizing;

use super::chain_keys::{newest_key, ChainKeys, SUBJECT};
use super::outage::{KeyState, Outages};
use super::ring::{InUse, KeyRing, MayWrite, NodeClaim, RingConfig, RingError, RingParts};
use super::run_limits::RunLimits;
use super::sealer::RingSealer;
use crate::config::EncryptionSection;

/// How often the timer runs at most ([`Encryption::period`]).
const PERIOD: Duration = Duration::from_secs(30);

/// Which epoch this node leads at, and whether it may write now.
#[derive(Clone)]
pub struct Epochs {
    now: Arc<dyn Fn() -> Option<u64> + Send + Sync>,
    may_write: MayWrite,
}

impl Epochs {
    /// The one node of a SQLite store: epoch 1 for good.
    pub fn one_node() -> Self {
        Self {
            now: Arc::new(|| Some(1)),
            may_write: Arc::new(|| Ok(())),
        }
    }

    /// The epochs of a node with a leader lease, as `fence` has them.
    #[cfg(feature = "postgres")]
    pub fn of(fence: &attenuo_audit::postgres::Fence) -> Self {
        let (now, may) = (fence.clone(), fence.clone());
        Self {
            now: Arc::new(move || now.epoch()),
            may_write: Arc::new(move || match may.is_leading() {
                true => Ok(()),
                false => Err(AuditError::LeaderFenced {
                    epoch: may.held_epoch(),
                }),
            }),
        }
    }
}

/// The stores the keys live in, given once they are open ([`Encryption::keep_keys_in`]).
struct Stores {
    /// A handle of its own: the store that seals holds the rings, so it cannot be theirs.
    rows: Arc<dyn KeyRowsIn>,
    /// The log holds the rings too, so this must not hold it.
    log: Weak<dyn ChainKeyRecords>,
    epochs: Epochs,
    /// Whether a tenant without keys may be given its first ones.
    first_keys: bool,
}

/// The sealer of the epoch led at now, and those of before that still hold keys.
#[derive(Default)]
struct Terms {
    now: Option<(u64, Arc<RingSealer>)>,
    old: Vec<Arc<RingSealer>>,
}

pub(super) struct Inner {
    tenant: TenantId,
    wrapper: Arc<dyn KeyWrapper>,
    cache: Arc<KeyCache>,
    clock: Arc<dyn Clock>,
    config: RingConfig,
    /// This process, for as long as it runs: `<name>/<32 hex digits>`.
    node: NodeClaim,
    stores: OnceLock<Stores>,
    terms: Mutex<Terms>,
    pub(super) outages: Arc<Outages>,
    pub(super) run_limits: RunLimits,
    /// Held by the run of the timer.
    running: Mutex<()>,
}

/// The keys of one server. See the module docs. A clone is the same keys.
#[derive(Clone)]
pub struct Encryption(pub(super) Arc<Inner>);

/// [`Encryption`], not held.
pub struct WeakKeys(Weak<Inner>);

impl WeakKeys {
    /// The keys, while something holds them.
    pub fn upgrade(&self) -> Option<Encryption> {
        self.0.upgrade().map(Encryption)
    }
}

impl fmt::Debug for Encryption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Encryption")
            .field("tenant", &self.0.tenant)
            .field("node", &self.0.node)
            .finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Encryption {
    /// The keys of a server with `section`, whose KEK is `wrapper`, on the node `name`. It
    /// calls no key service.
    ///
    /// # Errors
    ///
    /// Limits out of range, or a node name that cannot stand in a key row.
    pub fn new(
        section: &EncryptionSection,
        wrapper: Arc<dyn KeyWrapper>,
        clock: Arc<dyn Clock>,
        name: &str,
    ) -> anyhow::Result<Self> {
        let cache = Arc::new(KeyCache::new(section.cache_config()?, clock.clone()));
        Ok(Self(Arc::new(Inner {
            tenant: TenantId::default_tenant(),
            wrapper,
            cache,
            outages: Arc::new(Outages::new(clock.clone())),
            clock,
            config: RingConfig::from_section(section),
            node: NodeClaim::for_process(name, 0)?,
            stores: OnceLock::new(),
            terms: Mutex::default(),
            run_limits: RunLimits::default(),
            running: Mutex::default(),
        })))
    }

    /// Keep the key rows in `rows` and the keys' records in `log`, of a store that was
    /// encrypted: it has keys, and a chain that vouches for none is an error. Called once, when
    /// the stores are open and before any of them seals or opens.
    ///
    /// # Errors
    ///
    /// It was called before.
    pub fn keep_keys_in(
        &self,
        rows: Arc<dyn KeyRowsIn>,
        log: Weak<dyn ChainKeyRecords>,
        epochs: Epochs,
    ) -> Result<(), AuditError> {
        self.keep(Stores {
            rows,
            log,
            epochs,
            first_keys: false,
        })
    }

    /// [`Encryption::keep_keys_in`] of a store that is being encrypted: its first keys are made.
    #[cfg(test)]
    pub(super) fn keep_first_keys_in(
        &self,
        rows: Arc<dyn KeyRowsIn>,
        log: Weak<dyn ChainKeyRecords>,
    ) -> Result<(), AuditError> {
        self.keep(Stores {
            rows,
            log,
            epochs: Epochs::one_node(),
            first_keys: true,
        })
    }

    fn keep(&self, stores: Stores) -> Result<(), AuditError> {
        self.0
            .stores
            .set(stores)
            .map_err(|_| AuditError::Storage("the stores of the keys were given before".into()))
    }

    /// How long the timer waits between two runs: 30 seconds, or half of `cache_seconds` when
    /// that is shorter, so that an idle server asks for its keys again before they go.
    pub fn period(&self) -> Duration {
        let half = self.0.cache.config().cache_for() / 2;
        half.clamp(Duration::from_secs(1), PERIOD)
    }

    /// Whether the keys work, as last seen.
    pub fn state(&self) -> KeyState {
        let failing = self.0.cache.failing(self.0.tenant.as_str()).is_some();
        match self.0.outages.state(failing) {
            KeyState::Up | KeyState::Degraded if self.0.run_limits.are_refused() => {
                KeyState::RunLimitKeys
            }
            state => state,
        }
    }

    /// Resolves when a record about an outage waits for the timer.
    pub async fn record_due(&self) {
        self.0.outages.record_due().await;
    }

    /// The keys, not held.
    pub fn downgrade(&self) -> WeakKeys {
        WeakKeys(Arc::downgrade(&self.0))
    }

    /// The keys that records and values are sealed with now, for the metrics: from memory alone.
    /// `None` when none was made or read yet, or this node does not lead.
    pub(super) fn in_use(&self) -> Option<InUse> {
        let leads = |s: &&Stores| (s.epochs.now)().is_some();
        self.0.stores.get().filter(leads)?;
        let terms = lock(&self.0.terms);
        let (_, sealer) = terms.now.as_ref()?;
        Some(sealer.ring.in_use())
    }

    /// The keys the cache holds, for the metrics.
    pub fn cached_keys(&self) -> usize {
        self.0.cache.len()
    }

    /// Read the newest data key and the newest index key that the tenant's chain vouches for
    /// from their rows, have the key service unwrap them, and hold them to their commitments: a
    /// start with the wrong key is refused at once. No key is made: the first seal does. A key
    /// service that cannot be used, and a key that was withdrawn, are noted, and the server runs
    /// without its keys until they are back; the ring then asks the same before it makes a key
    /// ([`KeyRing::check_newest`]). Whether the chain has a record of an outage that did not end is
    /// read first.
    ///
    /// # Errors
    ///
    /// The key service answers, and does not open a key that it wrapped; a chain that vouches
    /// for no key; a key that does not match its commitment, or has no row; a store fault.
    pub fn check_keys(&self) -> anyhow::Result<()> {
        let inner = &self.0;
        let sealer = inner.current()?;
        let log = inner.log()?;
        let states = log.key_states(&inner.tenant)?;
        let tools = states.iter().map(|r| r.tool.as_str());
        inner.outages.recall(tools);
        let Err(e) = sealer.ring.check_newest() else {
            inner.outages.seen(None);
            return Ok(());
        };
        match &e {
            RingError::WrongKey(id) => {
                let of = |tool| newest_key(&*log, &inner.tenant, tool).ok().flatten();
                let newest = [INDEX_KEY_CREATED_TOOL, DEK_CREATED_TOOL].map(of);
                let mut newest = newest.into_iter().flatten().filter(|k| k.key_id == *id);
                anyhow::bail!(
                    "[encryption] the key at {} is not the one this store's keys were wrapped \
                     with (`{id}`, wrapped with {}). Put the right key there",
                    inner.wrapper.key_ref(),
                    newest.next().map_or_else(String::new, |k| k.kek_ref),
                )
            }
            RingError::Unavailable(_) | RingError::Withdrawn(_) => {
                inner.outages.seen(Some(&e));
                Ok(())
            }
            _ => Err(anyhow::Error::new(e)
                .context("[encryption] the newest keys of this store cannot be used")),
        }
    }

    /// One run of the timer, on a thread that may block: let go of the keys of earlier terms,
    /// ask for this term's again (which keeps them while the key service answers, makes the
    /// spare and retires keys at their age), forget what the cache may not hold any longer, ask
    /// again during an outage whether there are keys to seal with, open the keys of the run limits
    /// that are not open yet, and write the records about an outage. On a node that does
    /// not lead every key goes. A run while another is at it does nothing.
    pub fn run(&self) {
        let inner = &self.0;
        let _running = match inner.running.try_lock() {
            Ok(running) => running,
            Err(TryLockError::Poisoned(p)) => p.into_inner(),
            Err(TryLockError::WouldBlock) => return,
        };
        let leads = inner
            .stores
            .get()
            .is_some_and(|s| (s.epochs.now)().is_some());
        let sealer = match inner.current() {
            Ok(sealer) if leads => sealer,
            _ => return inner.rest(),
        };
        inner.let_go_of_old_terms();
        let mut ask = inner.outages.ask_again();
        if let Err(e) = sealer.ring.maintain() {
            tracing::debug!(error = %e, "the keys of [encryption] could not all be looked after");
            ask = true;
        }
        if let Err(e) = sealer.ring.count_index_keys() {
            tracing::debug!(error = %e, "the index keys of the audit log could not be counted");
        }
        inner.cache.sweep();
        if ask {
            sealer.ask_again();
        }
        if let Err(e) = self.open_run_limit_keys() {
            tracing::debug!(error = %e, "the keys of the run limits could not be asked for");
        }
        inner.outages.settle();
        if let Err(e) = inner.write_records() {
            tracing::warn!(
                error = %e,
                "a record about an outage of the keys could not be written: it is tried again"
            );
        }
    }
}

impl Inner {
    fn stores(&self) -> Result<&Stores, AuditError> {
        self.stores
            .get()
            .ok_or_else(|| AuditError::Storage("the store of the keys is not open yet".into()))
    }

    pub(super) fn log(&self) -> Result<Arc<dyn ChainKeyRecords>, AuditError> {
        let log = self.stores()?.log.upgrade();
        log.ok_or_else(|| AuditError::Storage("the audit log is closed".into()))
    }

    /// The sealer of the epoch this node leads at, made now, from memory alone, when it is a
    /// new one. The epoch is read under the lock, so an older one never replaces a newer.
    pub(super) fn current(&self) -> Result<Arc<RingSealer>, AuditError> {
        let stores = self.stores()?;
        let mut terms = lock(&self.terms);
        let Some(epoch) = (stores.epochs.now)() else {
            // Past its lease for a moment, perhaps: its keys still open what it reads, and the
            // ring makes no key without leave to write.
            return match &terms.now {
                Some((_, sealer)) => Ok(sealer.clone()),
                None => Err(AuditError::LeaderFenced { epoch: None }),
            };
        };
        if let Some((_, sealer)) = terms.now.as_ref().filter(|(e, _)| *e == epoch) {
            return Ok(sealer.clone());
        }
        let sealer = Arc::new(self.sealer_at(stores, epoch).map_err(|e| match e {
            RingError::Store(e) => e,
            e => AuditError::Storage(format!("the key ring: {e}")),
        })?);
        if let Some((_, before)) = terms.now.replace((epoch, sealer.clone())) {
            before.ring.end_term();
            terms.old.push(before);
        }
        Ok(sealer)
    }

    fn sealer_at(&self, stores: &Stores, epoch: u64) -> Result<RingSealer, RingError> {
        let chain = Arc::new(ChainKeys::new(stores.log.clone()));
        let parts = RingParts {
            store: stores.rows.clone(),
            wrapper: self.wrapper.clone(),
            cache: self.cache.clone(),
            clock: self.clock.clone(),
            chain: chain.clone(),
            node: NodeClaim::new(self.node.node(), epoch)?,
            may_write: stores.epochs.may_write.clone(),
            first_keys: stores.first_keys,
            config: self.config,
        };
        let ring = Arc::new(KeyRing::new(self.tenant.clone(), parts)?);
        Ok(RingSealer::new(ring, chain).noted_by(self.outages.clone()))
    }

    /// Let go of the keys of the terms before this one. A ring whose rows could not all be
    /// retired is asked again at the next run.
    fn let_go_of_old_terms(&self) {
        let old = std::mem::take(&mut lock(&self.terms).old);
        let left: Vec<_> = old.into_iter().filter(|s| !s.ring.let_go()).collect();
        lock(&self.terms).old.extend(left);
    }

    /// A node that does not lead seals nothing and its reads are refused: it holds no key. What
    /// is left of its last terms (rows to retire) waits until it leads again.
    fn rest(&self) {
        let mut terms = lock(&self.terms);
        // What the keys did in a term that is over is not the state of this node.
        self.outages.rest();
        self.run_limits.rest();
        let last = terms.now.take();
        terms.old.extend(last.map(|(_, sealer)| sealer));
        let old = terms.old.clone();
        drop(terms);
        for sealer in old {
            sealer.ring.forget();
        }
        self.cache.sweep();
    }

    /// Write the records about an outage that wait, oldest first. Each is in the form of a key
    /// record and names the newest data key, which the chain vouches for already.
    fn write_records(&self) -> Result<(), AuditError> {
        while let Some(due) = self.outages.next_due() {
            let log = self.log()?;
            let newest = newest_key(&*log, &self.tenant, DEK_CREATED_TOOL)?;
            let Some(key) = newest else {
                // No key was ever used here, so nothing was lost with it.
                self.outages.written(&due);
                continue;
            };
            let record = key_record(due.tool, key, SUBJECT, due.id, due.at);
            match log.append_key_state(&self.tenant, record) {
                Ok(_) => {}
                Err(e) if e.may_be_in_log() => tracing::warn!(
                    error = %e,
                    tool = due.tool,
                    "whether a record about an outage of the keys was written is not known: it \
                     is not written again"
                ),
                Err(e) => return Err(e),
            }
            self.outages.written(&due);
        }
        Ok(())
    }
}

impl RecordSealing for Encryption {
    fn tenant(&self, tenant: &TenantId) -> Option<Arc<dyn RecordSealer>> {
        Some(if *tenant == self.0.tenant {
            Arc::new(OfTenant(self.0.clone()))
        } else {
            Arc::new(NoKeys(tenant.clone()))
        })
    }
}

impl ValueSealing for Encryption {
    fn tenant(&self, tenant: &TenantId) -> Option<Arc<dyn TenantSealer>> {
        Some(if *tenant == self.0.tenant {
            Arc::new(OfTenant(self.0.clone()))
        } else {
            Arc::new(NoKeys(tenant.clone()))
        })
    }

    fn platform(&self) -> Option<Arc<dyn TenantSealer>> {
        Some(Arc::new(OfPlatform(OfTenant(self.0.clone()))))
    }
}

/// The default tenant's sealer: at each use the one of the epoch led at then.
struct OfTenant(Arc<Inner>);

impl RecordSealer for OfTenant {
    fn prepare(&self) -> Result<Arc<dyn ReadyRecordSealer>, AuditError> {
        RecordSealer::prepare(&*self.0.current()?)
    }
    fn open(&self, envelope: &RecordEnvelope) -> Result<DecisionRecord, AuditError> {
        RecordSealer::open(&*self.0.current()?, envelope)
    }
    fn record_tags(&self, field: TagField, value: &str) -> Result<Vec<String>, AuditError> {
        self.0.current()?.record_tags(field, value)
    }
    fn page(&self, until: Option<Instant>) -> Result<Box<dyn PageOpener>, AuditError> {
        self.0.current()?.page(until)
    }
}

impl TenantSealer for OfTenant {
    fn tenant(&self) -> &str {
        self.0.tenant.as_str()
    }
    fn prepare(&self) -> Result<Arc<dyn ReadySealer>, AuditError> {
        TenantSealer::prepare(&*self.0.current()?)
    }
    fn open(&self, cell: &Cell<'_>, text: &str) -> Result<Zeroizing<Vec<u8>>, AuditError> {
        TenantSealer::open(&*self.0.current()?, cell, text)
    }
    fn tag_under(&self, ix: &str, field: TagField, value: &str) -> Result<String, AuditError> {
        self.0.current()?.tag_under(ix, field, value)
    }
    fn lookup_tags(
        &self,
        field: TagField,
        value: &str,
        fresh: bool,
    ) -> Result<Vec<String>, AuditError> {
        self.0.current()?.lookup_tags(field, value, fresh)
    }
    fn lookup_each(&self, field: TagField, value: &str) -> Result<Vec<IndexTag>, AuditError> {
        self.0.current()?.lookup_each(field, value)
    }
}

/// The sealer of the platform's own rows, under the default tenant's keys: a cell of the
/// platform is sealed and opened as the cell of the same table under the default tenant. No
/// table holds rows of both, so the table's name keeps the two apart.
struct OfPlatform(OfTenant);

/// `cell`, a cell of the platform, as one of `tenant`.
fn as_tenants<'a>(cell: &Cell<'a>, tenant: &'a str) -> Result<Cell<'a>, AuditError> {
    if cell.tenant != TenantId::platform().as_str() {
        return Err(AuditError::Sealing {
            kind: SealingFault::Refused,
            detail: format!("{}.{} is no cell of the platform", cell.table, cell.column),
        });
    }
    Ok(Cell {
        tenant,
        table: cell.table,
        column: cell.column,
        row_key: cell.row_key,
    })
}

struct ReadyPlatform {
    ready: Arc<dyn ReadySealer>,
    tenant: TenantId,
}

impl ReadySealer for ReadyPlatform {
    fn seal(&self, cell: &Cell<'_>, plain: &[u8]) -> Result<String, AuditError> {
        self.ready
            .seal(&as_tenants(cell, self.tenant.as_str())?, plain)
    }
    fn tag(&self, field: TagField, value: &str) -> Result<ValueTag, AuditError> {
        self.ready.tag(field, value)
    }
}

impl TenantSealer for OfPlatform {
    fn tenant(&self) -> &str {
        attenuo_core::tenant::PLATFORM
    }
    fn prepare(&self) -> Result<Arc<dyn ReadySealer>, AuditError> {
        Ok(Arc::new(ReadyPlatform {
            ready: TenantSealer::prepare(&self.0)?,
            tenant: self.0 .0.tenant.clone(),
        }))
    }
    fn open(&self, cell: &Cell<'_>, text: &str) -> Result<Zeroizing<Vec<u8>>, AuditError> {
        let cell = as_tenants(cell, self.0 .0.tenant.as_str())?;
        TenantSealer::open(&self.0, &cell, text)
    }
    fn tag_under(&self, ix: &str, field: TagField, value: &str) -> Result<String, AuditError> {
        self.0.tag_under(ix, field, value)
    }
    fn lookup_tags(
        &self,
        field: TagField,
        value: &str,
        fresh: bool,
    ) -> Result<Vec<String>, AuditError> {
        self.0.lookup_tags(field, value, fresh)
    }
    fn lookup_each(&self, field: TagField, value: &str) -> Result<Vec<IndexTag>, AuditError> {
        self.0.lookup_each(field, value)
    }
}

/// The sealer of a tenant this server has no keys for: everything is refused.
struct NoKeys(TenantId);

impl NoKeys {
    fn refused<T>(&self) -> Result<T, AuditError> {
        Err(AuditError::Sealing {
            kind: SealingFault::Refused,
            detail: format!("tenant `{}` has no keys on this server", self.0.as_str()),
        })
    }
}

impl RecordSealer for NoKeys {
    fn prepare(&self) -> Result<Arc<dyn ReadyRecordSealer>, AuditError> {
        self.refused()
    }
    fn open(&self, _: &RecordEnvelope) -> Result<DecisionRecord, AuditError> {
        self.refused()
    }
    fn record_tags(&self, _: TagField, _: &str) -> Result<Vec<String>, AuditError> {
        self.refused()
    }
    fn page(&self, _: Option<Instant>) -> Result<Box<dyn PageOpener>, AuditError> {
        Ok(Box::new(Self(self.0.clone())))
    }
}

impl PageOpener for NoKeys {
    fn open(&self, _: &RecordEnvelope) -> Result<Option<DecisionRecord>, AuditError> {
        self.refused()
    }
}

impl TenantSealer for NoKeys {
    fn tenant(&self) -> &str {
        self.0.as_str()
    }
    fn prepare(&self) -> Result<Arc<dyn ReadySealer>, AuditError> {
        self.refused()
    }
    fn open(&self, _: &Cell<'_>, _: &str) -> Result<Zeroizing<Vec<u8>>, AuditError> {
        self.refused()
    }
    fn tag_under(&self, _: &str, _: TagField, _: &str) -> Result<String, AuditError> {
        self.refused()
    }
    fn lookup_tags(&self, _: TagField, _: &str, _: bool) -> Result<Vec<String>, AuditError> {
        self.refused()
    }
    fn lookup_each(&self, _: TagField, _: &str) -> Result<Vec<IndexTag>, AuditError> {
        self.refused()
    }
}

#[cfg(test)]
mod tests;

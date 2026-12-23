//! The rollback checks of ADR-0037 section 7 on the server's side (plan PR 8), with the
//! Postgres store.
//!
//! A database that lost commits (a failover to a standby that was behind, a restore from a
//! backup) can look whole from inside. Two checks find it:
//!
//! - **The cheap check** runs in the leader lease at every tick, on every node
//!   ([`attenuo_audit::LeaderLease`]): the audit head never moves back, and the row at the
//!   head it saw keeps its hash (unless it was pruned).
//! - **The full check** ([`FullCheck`]) compares the database with the reference kept outside
//!   it: the newest checkpoint the sink acknowledged, read back from the sink
//!   ([`crate::sink::reference`]), the deliveries the database records, and the export
//!   cursors. It does so for the default chain, then for each tenant's chain, each read
//!   from that chain's own place in the sink and compared with that chain's rows (plan PR 5,
//!   part 5c), so one chain rolled back while the others stay is found. It runs at start (a failure refuses the start), at each takeover (a failure
//!   refuses it) and before the lease uses a connection it opened again or one that found a
//!   new timeline (a failure stops the node renewing).
//!
//! A rollback found by either is kept in memory until the process ends: the node never leads
//! again, and every leader-only route answers `503 audit_rollback_detected`. A restart forgets
//! it; the full check at start finds it again only below what the sink holds, so one only the
//! cheap check saw (in the unsigned tail) is lost (a known limit). The operator follows the
//! recovery runbook (`docs/guides/postgres-durability.md`) before restarting any node.
//!
//! What the node last found is kept in [`Facts`], which `GET /admin/cluster` and the metrics
//! show.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use attenuo_audit::postgres::{judge_reference, judge_within, Reference};
use attenuo_audit::{
    ChainRef, CheckpointKeys, PostgresAudit, ReplicationMode, ReplicationReport, RollbackReference,
    RollbackVerdict,
};
use attenuo_core::TenantId;
use serde_json::{json, Value};

use crate::cluster::ClusterCounters;
use crate::sink::reference::ReadReference;

pub use crate::cluster::{ROLLBACK_DETECTED, ROLLBACK_DETECTED_DETAIL};

/// When the full check ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum When {
    /// At start: a failure refuses the start.
    Start,
    /// At a takeover, before the promotion record: a failure refuses the takeover.
    Takeover,
    /// After the lease's connection was opened again, or the timeline changed.
    Reconnect,
}

impl When {
    /// `start`, `takeover` or `reconnect`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Takeover => "takeover",
            Self::Reconnect => "reconnect",
        }
    }
}

/// One run of the full check.
#[derive(Debug, Clone)]
pub struct CheckRun {
    /// When it ran.
    pub when: When,
    /// Unix seconds.
    pub at: u64,
    /// The reference's seq (`None`: the sink holds none, or none was read), or the verdict.
    pub outcome: Result<Option<u64>, RollbackVerdict>,
}

impl CheckRun {
    fn json(&self) -> Value {
        let (result, seq, detail) = match &self.outcome {
            Ok(seq) => ("ok", *seq, None),
            Err(RollbackVerdict::Rollback(why)) => ("rollback", None, Some(why.clone())),
            Err(RollbackVerdict::Unavailable(why)) => ("unavailable", None, Some(why.clone())),
        };
        json!({
            "when": self.when.as_str(),
            "at": self.at,
            "result": result,
            "reference_seq": seq,
            "detail": detail,
        })
    }
}

/// What the node last found about replication and rollback.
#[derive(Debug, Clone, Default)]
pub struct Facts {
    /// The replication mode attested.
    pub mode: Option<ReplicationMode>,
    /// Whether a reference is required.
    pub reference: RollbackReference,
    /// What can be read back: `s3`, `webhook`, or none.
    pub reference_kind: Option<&'static str>,
    /// What the last tick of the lease found.
    pub report: Option<ReplicationReport>,
    /// Why the last tick refused the replication settings, if it did.
    pub refused: Option<String>,
    /// Why the node found the database rolled back, if it did. Kept until the process ends.
    pub rollback: Option<String>,
    /// The Postgres timeline the lease's connection last read, where the login may read it.
    pub timeline: Option<i64>,
    /// The last run of the full check.
    pub last_check: Option<CheckRun>,
}

impl Facts {
    /// The node's view, for `GET /admin/cluster` under `replication`.
    pub fn json(&self) -> Value {
        let report = self.report.as_ref().map(|r| {
            json!({
                "synchronous_commit": r.synchronous_commit,
                "synchronous_standby_names": r.synchronous_standby_names,
                "standbys": r.standbys.iter().map(|s| json!({
                    "name": s.name,
                    "state": s.state,
                    "sync_state": s.sync_state,
                })).collect::<Vec<_>>(),
                "warning": r.warning,
            })
        });
        json!({
            "mode": self.mode.map(ReplicationMode::as_str),
            "ok": self.refused.is_none() && self.rollback.is_none(),
            "refused": self.refused,
            "settings": report,
            "timeline": self.timeline,
            "rollback_reference": self.reference.as_str(),
            "reference": self.reference_kind,
            "rollback_detected": self.rollback.is_some(),
            "rollback": self.rollback,
            "last_full_check": self.last_check.as_ref().map(CheckRun::json),
        })
    }
}

/// [`Facts`], shared by the lease's thread, the full check and the readers, with the
/// counters the metrics read.
#[derive(Debug, Clone, Default)]
pub struct SharedFacts(Arc<Mutex<Facts>>, Arc<ClusterCounters>);

impl SharedFacts {
    /// Facts that also count on `counters` (the node's).
    pub fn counted(counters: Arc<ClusterCounters>) -> Self {
        Self(Arc::default(), counters)
    }

    /// The facts; a poisoned lock is still read.
    pub fn lock(&self) -> MutexGuard<'_, Facts> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keep a rollback found (the first reason stays), and log it once.
    pub fn rollback(&self, why: &str) {
        let mut f = self.lock();
        if f.rollback.is_none() {
            tracing::error!(
                reason = %why,
                "{ROLLBACK_DETECTED}: the database lost audit entries this node saw or \
                 shipped; this node does not lead again until it restarts. Follow the recovery \
                 runbook in the Postgres durability guide before you restart any node"
            );
            f.rollback = Some(why.to_owned());
        }
        self.1.rollback_detected.store(1, Ordering::Relaxed);
    }

    /// Count a run of the full check.
    fn count(&self, out: &Result<Option<u64>, RollbackVerdict>) {
        let i = match out {
            Ok(_) => 0,
            Err(RollbackVerdict::Rollback(_)) => 1,
            Err(RollbackVerdict::Unavailable(_)) => 2,
        };
        self.1.full_checks[i].fetch_add(1, Ordering::Relaxed);
    }

    /// Why the node found a rollback, if it did.
    pub fn rollback_detected(&self) -> Option<String> {
        self.lock().rollback.clone()
    }
}

/// The full rollback check: the sink's newest checkpoint against the database.
pub struct FullCheck {
    audit: Arc<PostgresAudit>,
    reference: Option<Box<dyn ReadReference>>,
    keys: CheckpointKeys,
    required: bool,
    facts: SharedFacts,
    registered: Vec<TenantId>,
    /// The tenants registered now, once the server has a registry to read
    /// ([`FullCheck::follow_registry`]): a takeover judges the tenants in force then, not
    /// those of the start.
    registry: std::sync::OnceLock<RegisteredNow>,
    /// What holds the tenants a reconnect's run could not judge under their keys
    /// ([`FullCheck::hold_at_reconnect`]): set once, by a server with tenancy on.
    reconnect_hold: std::sync::OnceLock<ReconnectHold>,
    /// The tenants whose chain the last start or takeover run could not judge under their
    /// keys (the sink holds a checkpoint of the chain that does not verify under them), and
    /// why: they are held, with no keys, until their chain is judged
    /// ([`FullCheck::take_held`]).
    held: Mutex<std::collections::BTreeMap<TenantId, String>>,
    /// Whether a tenant this check cannot judge under its keys is held rather than failing
    /// the run ([`FullCheck::holding`]): only where the caller takes its keys away.
    holds: bool,
    /// Whether the platform chain is judged at every run, listed or not
    /// ([`FullCheck::judging_platform`]).
    platform: bool,
    /// What installs the platform chain's key when the node holds none
    /// ([`FullCheck::load_platform_key_with`]).
    platform_key: std::sync::OnceLock<PlatformKeyLoad>,
    /// What keeps whether a run could judge the platform chain
    /// ([`FullCheck::tell_platform_judged`]).
    platform_judged: std::sync::OnceLock<PlatformJudged>,
    /// Tests: called right after a run read whether the database holds the platform chain.
    #[cfg(test)]
    pub(crate) after_platform_read: std::sync::OnceLock<Box<dyn Fn() + Send + Sync>>,
}

/// What holds the tenants a reconnect's run of the check held: it starts taking their keys and
/// their chains' signers away and having their workers follow (`crate::tenancy::hold_tenants`),
/// on a task of its own, so the lease's thread that runs the check never waits on a lock of the
/// server. The run that starts it fails; a later run passes once the keys are gone.
pub type ReconnectHold = Box<dyn Fn(std::collections::BTreeMap<TenantId, String>) + Send + Sync>;

/// What puts the platform chain's key on the store when the node holds none yet: the key a
/// node started without (the store was pending, its key not made yet), read, checked and
/// installed before the platform chain is judged (`crate::tenancy::platform::load_missing_key`).
/// The error is why it could not be, and the run fails with it.
pub type PlatformKeyLoad = Box<dyn Fn() -> Result<(), String> + Send + Sync>;

/// What is told whether a run could judge the platform chain, for `/readyz`
/// (`crate::tenancy::platform::PlatformChain::judged_by_the_check`). A rollback found is not
/// told: the facts keep it.
pub(crate) type PlatformJudged =
    Box<dyn Fn(Result<(), crate::tenancy::platform::ChainTrouble>) + Send + Sync>;

/// What names the tenants registered now (`crate::tenant::TenantRegistry::registered_check`).
pub type RegisteredNow = Arc<dyn Fn() -> Vec<TenantId> + Send + Sync>;

impl std::fmt::Debug for FullCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FullCheck")
            .field("reference", &self.reference.as_ref().map(|r| r.kind()))
            .field("required", &self.required)
            .finish_non_exhaustive()
    }
}

impl FullCheck {
    /// The check of `audit` against `reference` (what the sink can read back, if anything),
    /// whose checkpoint must verify under one of `keys`. `required`: no reference that can be
    /// read is a failure.
    ///
    /// `registered` names the tenants known from outside the database (the tenant registry
    /// read from files, plan PR 6). The check judges every tenant chain the database lists and
    /// every registered tenant: a database restored, or a standby that lags, from before a
    /// chain was born lists no row of that chain, and the sink is then the only witness of it.
    /// With tenancy off the registry holds no other tenant, so the list is empty. With tenancy
    /// on the start passes every tenant its registry loaded, then the checks that follow read
    /// the registry in force at each run ([`FullCheck::follow_registry`]).
    pub fn new(
        audit: Arc<PostgresAudit>,
        reference: Option<Box<dyn ReadReference>>,
        keys: CheckpointKeys,
        required: bool,
        facts: SharedFacts,
        registered: Vec<TenantId>,
    ) -> Self {
        Self {
            audit,
            reference,
            keys,
            required,
            facts,
            registered,
            registry: std::sync::OnceLock::new(),
            reconnect_hold: std::sync::OnceLock::new(),
            held: Mutex::new(std::collections::BTreeMap::new()),
            holds: false,
            platform: false,
            platform_key: std::sync::OnceLock::new(),
            platform_judged: std::sync::OnceLock::new(),
            #[cfg(test)]
            after_platform_read: std::sync::OnceLock::new(),
        }
    }

    /// The same check, judging the platform chain at every run when `on`, whether the
    /// database lists it or not, with the default chain's rules: it is never held and never
    /// passed unjudged. A chain with no key, or whose newest checkpoint in the sink does not
    /// verify under its key, fails the run; a database that holds no platform chain while the
    /// sink holds a checkpoint of it fails the run too. Set by a start with tenancy on.
    #[must_use]
    pub fn judging_platform(mut self, on: bool) -> Self {
        self.platform = on;
        self
    }

    /// From now on, a run that finds no key on the platform chain first calls `load`, which
    /// reads, checks and installs it, and judges the chain under what is then installed: a
    /// node that started while the store was pending holds no platform key, and another node
    /// may have made it and started the chain since. Set once, by a server with tenancy on; a
    /// second call changes nothing. Without it, or when `load` fails, a platform chain the
    /// database holds and the node has no key for fails the run, as before.
    pub fn load_platform_key_with(&self, load: PlatformKeyLoad) {
        let _ = self.platform_key.set(load);
    }

    /// Tests: whether [`FullCheck::load_platform_key_with`] was set.
    #[cfg(test)]
    pub(crate) fn loads_a_platform_key(&self) -> bool {
        self.platform_key.get().is_some()
    }

    /// From now on, tell `told` whether each run that comes to the platform chain could judge
    /// it. Set once, by a server with tenancy on; a second call changes nothing.
    pub(crate) fn tell_platform_judged(&self, told: PlatformJudged) {
        let _ = self.platform_judged.set(told);
    }

    /// The same check, holding a tenant whose chain it cannot judge under its keys when `on`,
    /// rather than failing the run: at a start or a takeover ([`FullCheck::take_held`]), and
    /// at a reconnect once [`FullCheck::hold_at_reconnect`] says how. Only a start with
    /// tenancy on sets it: there the start takes a held tenant's keys away, a takeover judges
    /// its chain again before its keys go in force, and a reconnect takes them away. Without
    /// it (tenancy off, where nothing would take the keys away) such a chain fails the run as
    /// [`RollbackVerdict::Unavailable`], with a reference required or not.
    #[must_use]
    pub fn holding(mut self, on: bool) -> Self {
        self.holds = on;
        self
    }

    /// From now on, judge the tenants `now` names (the registry in force at each run) in place
    /// of those given to [`FullCheck::new`]. Set once; a second call changes nothing.
    pub fn follow_registry(&self, now: RegisteredNow) {
        let _ = self.registry.set(now);
    }

    /// From now on, a reconnect's run holds a tenant whose chain it cannot judge under its
    /// keys (`hold` takes them away), as a start's and a takeover's do, in a check that holds
    /// ([`FullCheck::holding`]): one tenant's chain, or one object in the sink at one tenant's
    /// place, never keeps the node from renewing for good. The run that starts the hold still
    /// fails, so the check stays owed; the next run finds the chain with no keys and passes.
    /// Set once; a second call changes nothing. Without it a reconnect fails on such a chain.
    pub fn hold_at_reconnect(&self, hold: ReconnectHold) {
        let _ = self.reconnect_hold.set(hold);
    }

    /// Whether a run at `when` may hold a tenant rather than fail.
    fn may_hold(&self, when: When) -> bool {
        self.holds && (when != When::Reconnect || self.reconnect_hold.get().is_some())
    }

    /// The tenants the last start or takeover run held, and why, taken: the caller takes their
    /// keys away (at a start) or judges their chain again under the keys it reads (at a
    /// takeover), so none of them is served with a chain that was not judged.
    pub fn take_held(&self) -> std::collections::BTreeMap<TenantId, String> {
        std::mem::take(&mut *self.held.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// The tenants registered from outside the database, now.
    fn registered(&self) -> Vec<TenantId> {
        self.registry
            .get()
            .map_or_else(|| self.registered.clone(), |now| now())
    }

    /// The same check, keeping what it finds in `facts` from now on (with the last run so
    /// far).
    #[must_use]
    pub fn with_facts(mut self, facts: SharedFacts) -> Self {
        let last = self.facts.lock().last_check.clone();
        if let Some(why) = self.facts.rollback_detected() {
            facts.rollback(&why);
        }
        if let Some(run) = last {
            facts.count(&run.outcome);
            facts.lock().last_check = Some(run);
        }
        self.facts = facts;
        self
    }

    /// Run the check, keep its outcome in the facts (a rollback for good), and answer it.
    /// Blocks: it reads the sink over the network and the database.
    ///
    /// # Errors
    ///
    /// [`RollbackVerdict::Rollback`] when the database lost what the reference attests;
    /// [`RollbackVerdict::Unavailable`] when the check could not be made and the node may not
    /// go on without it.
    pub fn run(&self, when: When) -> Result<Option<u64>, RollbackVerdict> {
        let out = self.judge(when);
        if let Err(RollbackVerdict::Rollback(why)) = &out {
            self.facts.rollback(why);
        }
        if let Err(RollbackVerdict::Unavailable(why)) = &out {
            tracing::warn!(when = when.as_str(), reason = %why, "the full rollback check could not be made");
        }
        self.facts.count(&out);
        let at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.facts.lock().last_check = Some(CheckRun {
            when,
            at,
            outcome: out.clone(),
        });
        out
    }

    /// The default chain's check, then each tenant chain's (plan PR 5, part 5c): a chain
    /// rolled back while the others stay is found. The tenants are those the database lists
    /// (`chain_meta`) together with the registered ones ([`FullCheck::new`]). Answers the
    /// default chain's reference seq.
    fn judge(&self, when: When) -> Result<Option<u64>, RollbackVerdict> {
        let mut held = std::collections::BTreeMap::new();
        let seq = self.judge_chain(&ChainRef::default_chain(), &self.keys)?;
        let listed = self.audit.tenant_chains().map_err(|e| {
            RollbackVerdict::Unavailable(format!("the tenant chains could not be listed: {e}"))
        })?;
        let mut all: std::collections::BTreeMap<TenantId, bool> =
            self.registered().into_iter().map(|t| (t, false)).collect();
        if self.platform {
            let held = self.platform_in_database().map_err(|e| {
                RollbackVerdict::Unavailable(format!(
                    "whether the database holds the platform chain could not be read: {e}"
                ))
            })?;
            all.insert(TenantId::platform(), held);
            #[cfg(test)]
            if let Some(hook) = self.after_platform_read.get() {
                hook();
            }
        }
        all.extend(listed.into_iter().map(|t| (t, true)));
        for (t, in_database) in all {
            if t.is_default() {
                continue;
            }
            let chain = ChainRef::of(&t);
            let mut keys = self.keys_for(&chain);
            if t.is_platform() {
                if keys.is_empty() {
                    if let Some(load) = self.platform_key.get() {
                        load().map_err(|why| named(&t, RollbackVerdict::Unavailable(why)))?;
                        keys = self.keys_for(&chain);
                    }
                }
                let judged = self.judge_platform(&chain, &keys, in_database);
                if let Some(told) = self.platform_judged.get() {
                    use crate::tenancy::platform::ChainTrouble;
                    match &judged {
                        Ok(()) => told(Ok(())),
                        // A store with no platform chain yet needs no key of it.
                        Err(RollbackVerdict::Unavailable(_)) if keys.is_empty() && in_database => {
                            told(Err(ChainTrouble::NoKey));
                        }
                        Err(RollbackVerdict::Unavailable(_)) => told(Err(ChainTrouble::Unjudged)),
                        Err(RollbackVerdict::Rollback(_)) => {}
                    }
                }
                judged.map_err(|v| named(&t, v))?;
                continue;
            }
            if keys.is_empty() {
                self.pass_unjudged(&chain, in_database)
                    .map_err(|v| named(&t, v))?;
                continue;
            }
            // A checkpoint of the chain in the sink that its keys do not verify: whether the
            // chain was lost cannot be told, required reference or not (optional means only
            // that a sink holding nothing is fine). In a check that holds
            // ([`FullCheck::holding`]) the tenant is held, with no keys: by the caller at a
            // start or a takeover, by [`FullCheck::hold_at_reconnect`] at a reconnect.
            // Otherwise (tenancy off: nothing would take the keys away) the run fails.
            if let Some(why) = self.unverified(&chain, &keys) {
                // What the database holds of the chain is still checked on its own, as for a
                // chain with no key ([`FullCheck::pass_unjudged`]): a delivery recorded above
                // its head is a rollback whatever the sink holds.
                if in_database {
                    self.judge_in_database(&chain).map_err(|v| named(&t, v))?;
                }
                if !self.may_hold(when) {
                    return Err(named(&t, RollbackVerdict::Unavailable(why)));
                }
                tracing::error!(
                    tenant = %t,
                    reason = %why,
                    "the full rollback check could not judge a tenant's chain under its keys: \
                     the tenant is held with no keys and fails closed until its chain is judged"
                );
                self.facts
                    .1
                    .rollback_unjudged
                    .fetch_add(1, Ordering::Relaxed);
                held.insert(t, why);
                continue;
            }
            let out = if in_database {
                self.judge_chain(&chain, &keys).map(|_| ())
            } else {
                self.judge_unborn(&chain, &keys)
            };
            out.map_err(|v| named(&t, v))?;
        }
        if when == When::Reconnect {
            // The hold runs on a task of its own, so this run cannot tell when it is done: the
            // run starts it and fails, the check stays owed, and the node renews nothing until
            // a later run finds each such chain with no keys (the hold took them,
            // [`FullCheck::pass_unjudged`]). A hold that never lands leaves the node not
            // renewing, never serving the tenant on keys that were not judged. Until it lands
            // the tenant's chain may still take an append under its old key: the node's lease
            // has not run out yet, as with any other failed reconnect check.
            if let Some((t, why)) = held.first_key_value() {
                if let Some(hold) = self.reconnect_hold.get() {
                    hold(held.clone());
                }
                return Err(named(
                    t,
                    RollbackVerdict::Unavailable(format!(
                        "{why}; the tenant is being held with no keys, and the check runs again"
                    )),
                ));
            }
        } else {
            *self.held.lock().unwrap_or_else(PoisonError::into_inner) = held;
        }
        Ok(seq)
    }

    /// Whether what of `tenant`'s chain the sink holds or may yet receive verifies under
    /// `keys`, the keys a reload would put in force: the newest checkpoint of the chain in the
    /// sink, and each checkpoint of the chain above the newest delivery recorded, which the
    /// sink's queue may still ship with the signature it was made with, whatever key signs
    /// the chain by then. `Ok` when they all do, when there are none, or when the node has no
    /// reference it can read back; why not otherwise, a sink or a database that cannot be read
    /// included. A reload that drops a key asks it: keys that do not verify the sink's newest
    /// checkpoint leave the chain unjudged at the next takeover, restart or reconnect.
    ///
    /// A checkpoint the timer signs with the old key after this answer and before the reload
    /// puts the new keys in force is not seen: the drop is refused again only once it is
    /// delivered, and the chain is held, with no keys, until it is judged.
    ///
    /// # Errors
    ///
    /// Why a checkpoint does not verify, or that the sink or the database could not be read.
    /// The text is fixed for a read that failed (it goes into an answer, and the error may
    /// name a bucket or a host): the detail is logged.
    pub fn reference_verifies(
        &self,
        tenant: &TenantId,
        keys: &CheckpointKeys,
    ) -> Result<(), String> {
        let Some(reference) = self.reference.as_ref() else {
            return Ok(());
        };
        let chain = ChainRef::of(tenant);
        let delivered = self.audit.delivered_through_in(&chain).map_err(|e| {
            tracing::warn!(tenant = %tenant, error = %e, "the deliveries of a tenant's checkpoints could not be read");
            "the deliveries of its checkpoints could not be read".to_owned()
        })?;
        match reference.newest_in(Some(tenant.as_str()), delivered.unwrap_or(0)) {
            Ok(None) => {}
            Ok(Some(s)) => keys.verify_in(&chain, &s.checkpoint).map_err(|why| {
                format!(
                    "the newest checkpoint of its chain in the sink (seq {}) does not verify \
                     under the new keys: {why}",
                    s.checkpoint.seq
                )
            })?,
            Err(e) => {
                tracing::warn!(tenant = %tenant, error = %e, "the sink could not be read");
                return Err("the sink could not be read".to_owned());
            }
        }
        let owed = attenuo_audit::AuditChainsIn::chain_checkpoints_between(
            &*self.audit,
            tenant,
            delivered.map_or(0, |d| d.saturating_add(1)),
            u64::MAX,
        )
        .map_err(|e| {
            tracing::warn!(tenant = %tenant, error = %e, "the checkpoints of a tenant's chain could not be read");
            "the checkpoints of its chain could not be read".to_owned()
        })?;
        for cp in &owed {
            keys.verify_in(&chain, cp).map_err(|why| {
                format!(
                    "a checkpoint of its chain not yet delivered to the sink (seq {}) does not \
                     verify under the new keys, and would be shipped as it was signed: {why}",
                    cp.seq
                )
            })?;
        }
        Ok(())
    }

    /// Why `chain`'s newest checkpoint in the sink does not verify under `keys`, when the sink
    /// holds one that does not; `None` when it holds none, it verifies, or the sink cannot be
    /// read (the check proper answers that). A tenant's chain only.
    fn unverified(&self, chain: &ChainRef, keys: &CheckpointKeys) -> Option<String> {
        let reference = self.reference.as_ref()?;
        let hint = self
            .audit
            .delivered_through_in(chain)
            .ok()
            .flatten()
            .unwrap_or(0);
        match reference.newest_in(chain.tenant().map(TenantId::as_str), hint) {
            Ok(Some(s)) => keys.verify_in(chain, &s.checkpoint).err().map(|why| {
                format!(
                    "the newest checkpoint of its chain in the sink (seq {}) does not verify \
                     under the tenant's keys: {why}",
                    s.checkpoint.seq
                )
            }),
            _ => None,
        }
    }

    /// Judge the chain of `tenant` under `keys`, the keys it is about to be given, before they
    /// go in force: the hold of a tenant whose chain the full check could not judge, since the
    /// store held no key of it (`FullCheck::pass_unjudged`). A tenant's keys are put in force
    /// only when this passes, so no chain is served before it was judged under the keys it is
    /// served with. A checkpoint of the chain in the sink that `keys` do not verify leaves it
    /// unjudged, required reference or not. A rollback found here is kept in the facts; the
    /// caller also has the lease give the lead up (`crate::cluster::Leadership::found_rollback`),
    /// as a takeover's check does. Blocks: it reads the sink and the database, each database
    /// read as a step of the tenant's keys ([`attenuo_audit::key_step`]). One read is no such
    /// step: for the platform chain, `platform_in_database` asks on the shared connections
    /// whether the database holds it. Load on those can refuse a takeover there; it holds no
    /// tenant.
    ///
    /// # Errors
    ///
    /// As [`FullCheck::run`], for this chain alone, with the tenant named.
    pub fn judge_tenant(
        &self,
        tenant: &TenantId,
        keys: &CheckpointKeys,
    ) -> Result<(), RollbackVerdict> {
        let chain = ChainRef::of(tenant);
        // The database reads of this check are key steps: the load of the default tenant and of
        // the other tenants must not leave the tenant without keys.
        let out = attenuo_audit::key_step(|| self.audit.tenant_chains())
            .and_then(|mut listed| {
                if tenant.is_platform() && self.platform_in_database()? {
                    listed.push(TenantId::platform());
                }
                Ok(listed)
            })
            .map_err(|e| {
                RollbackVerdict::Unavailable(format!("the tenant chains could not be listed: {e}"))
            })
            .and_then(|listed| {
                if keys.is_empty() {
                    Err(RollbackVerdict::Unavailable(
                        "there is no key to judge it by".into(),
                    ))
                } else if let Some(why) = self.unverified(&chain, keys) {
                    Err(RollbackVerdict::Unavailable(why))
                } else if listed.contains(tenant) {
                    self.judge_chain(&chain, keys).map(|_| ())
                } else {
                    self.judge_unborn(&chain, keys)
                }
            })
            .map_err(|v| named(tenant, v));
        match &out {
            Err(RollbackVerdict::Rollback(why)) => self.facts.rollback(why),
            Err(RollbackVerdict::Unavailable(why)) => tracing::warn!(
                tenant = %tenant,
                reason = %why,
                "a tenant's chain could not be judged before its keys go in force: the tenant \
                 has no keys and fails closed"
            ),
            Ok(()) => {}
        }
        out
    }

    /// The keys a checkpoint of `chain` in the sink must verify under: the node's keys for the
    /// default chain; for a tenant's chain, the keys the store holds for that chain alone
    /// (plan PR 7), so a checkpoint signed by another tenant's key or by the platform key is
    /// no reference for it.
    fn keys_for(&self, chain: &ChainRef) -> CheckpointKeys {
        match chain.tenant() {
            None => self.keys.clone(),
            Some(t) => attenuo_audit::AuditChainsIn::chain_trust(&*self.audit, t).uncapped_keys(),
        }
    }

    /// A tenant chain the store holds no key for (a tenant whose key could not be read or was
    /// refused, one disabled or removed, or a chain of a tenant never registered here): no
    /// checkpoint of it can be told from one a writer to the sink planted, so it is not judged
    /// against the sink, required reference or not. It never passes as judged: a checkpoint of
    /// it in the sink is logged and counted (`cluster_rollback_unjudged_total`), and the
    /// tenant is held, since a chain with no key is signed by nothing and its tenant serves no
    /// route; the chain is judged under its keys before they go in force
    /// ([`FullCheck::judge_tenant`]). Refusing the start or the takeover instead would let one
    /// tenant's unreadable key, a disabled tenant, or an object planted in the sink stop every
    /// node. What the database holds of the chain is still checked on its own (its deliveries
    /// and export cursors against its head).
    fn pass_unjudged(&self, chain: &ChainRef, in_database: bool) -> Result<(), RollbackVerdict> {
        if in_database {
            self.judge_in_database(chain)?;
        }
        let tenant = chain.tenant().map(TenantId::as_str);
        if let Some(Ok(Some(s))) = self.reference.as_ref().map(|r| r.newest_in(tenant, 0)) {
            tracing::error!(
                tenant = tenant.unwrap_or_default(),
                seq = s.checkpoint.seq,
                "the full rollback check could not judge a tenant's chain: this node holds no key \
                 of it, so its checkpoint in the sink cannot be told from a planted object. The \
                 tenant has no keys and fails closed; its chain is judged under its keys before \
                 they go in force"
            );
            self.facts
                .1
                .rollback_unjudged
                .fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Whether the database holds the platform chain: a row or an anchor of it. The listing of
    /// the tenant chains names no platform chain (`platform` is not a tenant name), so it is
    /// read from the store's tenancy facts.
    fn platform_in_database(&self) -> Result<bool, attenuo_audit::AuditError> {
        let facts = attenuo_audit::AuditTenancy::tenancy_facts(&*self.audit)?;
        Ok(facts.platform_rows || facts.platform_anchor.is_some())
    }

    /// The platform chain's check: the default chain's rules, never a tenant's. With a key, as
    /// any chain: its newest checkpoint in the sink must verify under the key, and the chain
    /// is judged against it (or, when the database holds no platform chain, a checkpoint of
    /// it in the sink is a rollback). With no key (a store whose platform key is made at the
    /// end of turning tenancy on), the database must hold no platform chain and the sink no
    /// checkpoint of it, or the run fails: such a chain cannot be judged.
    fn judge_platform(
        &self,
        chain: &ChainRef,
        keys: &CheckpointKeys,
        in_database: bool,
    ) -> Result<(), RollbackVerdict> {
        if keys.is_empty() {
            if in_database {
                return Err(RollbackVerdict::Unavailable(
                    "the platform chain has no key to judge it by; it is never served unjudged"
                        .into(),
                ));
            }
            let tenant = chain.tenant().map(TenantId::as_str);
            return match self.reference.as_ref().map(|r| r.newest_in(tenant, 0)) {
                None | Some(Ok(None)) => Ok(()),
                Some(Ok(Some(s))) => Err(RollbackVerdict::Unavailable(format!(
                    "the sink holds a checkpoint of the platform chain (seq {}), but the \
                     database holds no platform chain and this node no platform key",
                    s.checkpoint.seq
                ))),
                Some(Err(_)) if !self.required => Ok(()),
                Some(Err(why)) => Err(RollbackVerdict::Unavailable(format!(
                    "the sink's newest checkpoint of the platform chain could not be read \
                     ({why}), and a rollback reference is required"
                ))),
            };
        }
        if let Some(why) = self.unverified(chain, keys) {
            return Err(RollbackVerdict::Unavailable(why));
        }
        if in_database {
            return self.judge_chain(chain, keys).map(|_| ());
        }
        match self.judge_unborn(chain, keys) {
            // Whether the database holds the chain was read before the sink. Another node may
            // have written the chain's first record since, and its checkpoint reached the sink
            // (the loader then read the key that node made): read it again, now that the sink
            // was read, before a rollback is called. A checkpoint the sink held then was made
            // after a record this read sees.
            Err(RollbackVerdict::Rollback(why)) => match self.platform_in_database() {
                Ok(true) => self.judge_chain(chain, keys).map(|_| ()),
                Ok(false) => Err(RollbackVerdict::Rollback(why)),
                Err(e) => Err(RollbackVerdict::Unavailable(format!(
                    "whether the database holds the platform chain could not be read: {e}"
                ))),
            },
            other => other,
        }
    }

    /// The part of the check that needs no reference: what the database holds of `chain` (its
    /// recorded deliveries and its anchor) against its head ([`judge_within`]).
    fn judge_in_database(&self, chain: &ChainRef) -> Result<(), RollbackVerdict> {
        let view = self.audit.rollback_view_in(chain, None).map_err(|e| {
            RollbackVerdict::Unavailable(format!("the database could not be read: {e}"))
        })?;
        judge_within(&view)
    }

    /// The check of a registered tenant whose chain the database does not hold, under `keys`
    /// (not empty): a checkpoint of that chain in the sink that verifies means the chain was
    /// born and the database lost it (a rollback); a sink that holds nothing for it passes.
    fn judge_unborn(&self, chain: &ChainRef, keys: &CheckpointKeys) -> Result<(), RollbackVerdict> {
        let tenant = chain.tenant().map(TenantId::as_str);
        let read = match &self.reference {
            None if !self.required => return Ok(()),
            None => Err(
                "no [audit.sink] can be read back (S3, or a webhook with reference_url)"
                    .to_string(),
            ),
            Some(r) => r.newest_in(tenant, 0),
        };
        match read {
            Ok(None) => Ok(()),
            Ok(Some(s)) => match keys.verify_in(chain, &s.checkpoint) {
                Ok(()) => Err(RollbackVerdict::Rollback(format!(
                    "the database holds no such chain, but the sink holds its checkpoint at \
                     seq {}: the database lost a chain that was attested outside it",
                    s.checkpoint.seq
                ))),
                Err(why) if self.required => Err(RollbackVerdict::Unavailable(format!(
                    "the newest checkpoint in the sink (seq {}) does not verify under a key \
                     this node trusts: {why}",
                    s.checkpoint.seq
                ))),
                Err(_) => Ok(()),
            },
            Err(why) if self.required => Err(RollbackVerdict::Unavailable(format!(
                "the sink's newest checkpoint could not be read ({why}), and a rollback \
                 reference is required"
            ))),
            Err(_) => Ok(()),
        }
    }

    /// The check of one chain: the newest checkpoint of that chain in the sink, read from the
    /// chain's own place there, against that chain's rows, checkpoints, anchor and deliveries.
    fn judge_chain(
        &self,
        chain: &ChainRef,
        keys: &CheckpointKeys,
    ) -> Result<Option<u64>, RollbackVerdict> {
        let tenant = chain.tenant().map(TenantId::as_str);
        let hint = self.audit.delivered_through_in(chain).map_err(|e| {
            RollbackVerdict::Unavailable(format!("the deliveries could not be read: {e}"))
        })?;
        let view_of = |seq: Option<u64>| {
            self.audit.rollback_view_in(chain, seq).map_err(|e| {
                RollbackVerdict::Unavailable(format!("the database could not be read: {e}"))
            })
        };
        let read: Result<Option<Reference>, String> = match &self.reference {
            // None attested: only what the database holds is checked.
            None if !self.required => {
                judge_within(&view_of(None)?)?;
                return Ok(None);
            }
            None => {
                Err("no [audit.sink] can be read back (S3, or a webhook with reference_url)".into())
            }
            Some(r) => r.newest_in(tenant, hint.unwrap_or(0)).and_then(|shipped| {
                shipped
                    .map(|s| {
                        // Whoever can write to the sink cannot make a reference: it must
                        // verify under a key this node trusts, as a checkpoint of this chain.
                        keys.verify_in(chain, &s.checkpoint).map_err(|why| {
                            format!(
                                "the newest checkpoint in the sink (seq {}) does not verify \
                                 under a key this node trusts: {why}",
                                s.checkpoint.seq
                            )
                        })?;
                        Ok(Reference {
                            seq: s.checkpoint.seq,
                            head_hash: s.checkpoint.head_hash,
                            signature: s.checkpoint.signature,
                        })
                    })
                    .transpose()
            }),
        };
        let seq = read.as_ref().ok().and_then(|r| r.as_ref().map(|r| r.seq));
        let view = view_of(seq)?;
        judge_reference(
            &view,
            read.as_ref().map(Option::as_ref).map_err(String::as_str),
            self.required,
        )?;
        Ok(seq)
    }
}

/// `v` with the tenant whose chain it is about named.
fn named(t: &TenantId, v: RollbackVerdict) -> RollbackVerdict {
    let named = |why: String| format!("the chain of tenant `{t}`: {why}");
    match v {
        RollbackVerdict::Rollback(why) => RollbackVerdict::Rollback(named(why)),
        RollbackVerdict::Unavailable(why) => RollbackVerdict::Unavailable(named(why)),
    }
}

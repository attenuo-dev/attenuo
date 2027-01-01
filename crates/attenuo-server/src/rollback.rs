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
//!   part 5c), so one chain rolled back while the others stay is found. It runs at start (a
//!   failure refuses the start), at each takeover (a failure refuses it) and before the lease
//!   uses a connection it opened again or one that found a new timeline (a failure stops the
//!   node renewing).
//!
//! **Many tenants.** What the full check reads of the tenants' chains it reads for
//! [`CHAINS_PER_READ`] of them at a time (`FullCheck::read`): one statement for each kind of
//! row, and [`crate::sink::reference::READS_AT_ONCE`] chains from the sink side by side. Each
//! chain is then judged alone, by its own rows, answer and keys, in the order of the names, so
//! the outcome does not depend on which answer came first. All reads of the sink in one run
//! share one time ([`When::sink_time`]); a chain that the sink did not answer for by then is
//! one it could not be read for: [`RollbackVerdict::Unavailable`] where a reference is required
//! or the database records a delivery of it, else judged by the database alone, logged and
//! counted.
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
use std::time::{Duration, Instant};

use attenuo_audit::postgres::{
    judge_reference, judge_within, Reference, RollbackReads, RollbackView, CHAINS_PER_READ,
};
use attenuo_audit::{
    ChainRef, Checkpoint, CheckpointKeys, CheckpointTrust, PostgresAudit, ReplicationMode,
    ReplicationReport, RollbackReference, RollbackVerdict,
};
use attenuo_core::TenantId;
use serde_json::{json, Value};

use crate::cluster::ClusterCounters;
use crate::sink::reference::{Answer, Ask, ReadReference};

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

    /// How long one run may wait for the sink's answers about the platform's and the tenants'
    /// chains that it judges, all together (the reads of the database are not counted).
    /// A takeover has [`RELOAD_TIMEOUT`](crate::cluster::RELOAD_TIMEOUT) for everything it does
    /// and a reconnect holds the lease's thread up, so both get half a minute: at 100 ms for a
    /// chain, enough for 4,800 of them. A start has no such limit and gets longer.
    pub const fn sink_time(self) -> Duration {
        match self {
            Self::Start => Duration::from_secs(300),
            Self::Takeover | Self::Reconnect => SINK_TIME,
        }
    }
}

/// [`When::sink_time`] but at a start, and that of [`FullCheck::judge_tenants`].
const SINK_TIME: Duration = Duration::from_secs(30);

/// What one run reads with: the database, under one trust for what the node's key signs, and
/// what is left of the time it may wait for the sink.
struct Reads {
    rows: RollbackReads,
    /// For the chains the run judges by the answer ([`When::sink_time`]).
    judged: Duration,
    /// For the chains the node holds no key of: what the sink holds of them is only logged and
    /// counted, so they have a small time of their own and never use up that of the others.
    logged: Duration,
}

impl Reads {
    fn new(rows: RollbackReads, judged: Duration) -> Self {
        Self {
            rows,
            judged,
            logged: judged / 6,
        }
    }
}

/// A chain to judge.
struct Due {
    tenant: TenantId,
    chain: ChainRef,
    /// The keys it is judged under; none for a chain this node holds no key of.
    keys: CheckpointKeys,
    /// The trust `keys` are of, taken with them: the rows the database holds of the chain are
    /// judged under it, whatever keys the chain has by then.
    trust: CheckpointTrust,
    /// How many chains were kept to wait for an answer of the sink before the keys were taken
    /// ([`Shown`]).
    kept: u64,
    /// Whether the database listed it.
    in_database: bool,
}

impl Due {
    fn new(tenant: TenantId, trust: CheckpointTrust, kept: u64, in_database: bool) -> Self {
        Self {
            chain: ChainRef::of(&tenant),
            tenant,
            keys: trust.uncapped_keys(),
            trust,
            kept,
            in_database,
        }
    }
}

/// What the sink holds of a chain, read once: every question of the check is answered by this
/// one answer.
enum Newest {
    /// No sink that can be read back.
    NoSink,
    /// It could not be read, and why.
    NotRead(String),
    /// The sink did not answer in the time the check has for it.
    Late,
    /// The sink holds no checkpoint of the chain.
    Nothing,
    /// Its newest checkpoint, which verifies as one of this chain under the chain's keys.
    Verified(Reference),
    /// Its newest checkpoint does not: its seq and head hash, and why.
    Unverified {
        seq: u64,
        head_hash: String,
        why: String,
    },
}

impl Newest {
    /// `answer` (`None`: no sink can be read back) for the chain `chain` under `keys`. Whoever
    /// can write to the sink cannot make a reference: it must verify under one of `keys`, as a
    /// checkpoint of this chain.
    fn of(answer: Option<Answer>, chain: &ChainRef, keys: &CheckpointKeys) -> Self {
        Self::judged_by(answer, |cp| keys.verify_in(chain, cp))
    }

    /// [`Newest::of`] with `verify` to say whether the checkpoint verifies.
    fn judged_by(
        answer: Option<Answer>,
        verify: impl FnOnce(&Checkpoint) -> Result<(), String>,
    ) -> Self {
        match answer {
            None => Self::NoSink,
            Some(Answer::NotRead(why)) => Self::NotRead(why),
            Some(Answer::Late) => Self::Late,
            Some(Answer::Read(None)) => Self::Nothing,
            Some(Answer::Read(Some(s))) => match verify(&s.checkpoint) {
                Ok(()) => Self::Verified(Reference {
                    seq: s.checkpoint.seq,
                    head_hash: s.checkpoint.head_hash,
                    signature: s.checkpoint.signature,
                }),
                Err(why) => Self::Unverified {
                    seq: s.checkpoint.seq,
                    head_hash: s.checkpoint.head_hash,
                    why,
                },
            },
        }
    }

    /// Whether the sink was asked and gave no answer.
    fn no_answer(&self) -> bool {
        matches!(self, Self::NotRead(_) | Self::Late)
    }

    /// The seq of the reference, when there is one.
    fn seq(&self) -> Option<u64> {
        match self {
            Self::Verified(r) => Some(r.seq),
            _ => None,
        }
    }

    /// [`judge_reference`] of `view` against this; without a sink that can be read back, where
    /// none is required, only what the database holds is checked. A sink that did not
    /// answer in time is one that could not be read.
    ///
    /// `delivered` is the newest delivery the database recorded before the sink was asked. The
    /// sink's answer must be at or past that one. A delivery recorded since then (in `view`)
    /// may be of a checkpoint the sink took after it answered, so it says nothing against the
    /// answer; it is held to the chain's head as every delivery is.
    fn judge(
        &self,
        view: &RollbackView,
        delivered: Option<u64>,
        required: bool,
    ) -> Result<(), RollbackVerdict> {
        judge_within(view)?;
        let mut view = view.clone();
        if matches!(self, Self::Nothing | Self::Verified(_)) {
            view.delivered_seq = delivered;
        }
        let view = &view;
        let unverified;
        let reference = match self {
            Self::NoSink if !required => return Ok(()),
            Self::NoSink => Err(NO_SINK),
            Self::NotRead(why) => Err(why.as_str()),
            Self::Late => Err(LATE),
            Self::Nothing => Ok(None),
            Self::Verified(r) => Ok(Some(r)),
            Self::Unverified { seq, why, .. } => {
                unverified = format!(
                    "the newest checkpoint in the sink (seq {seq}) does not verify under a key \
                     this node trusts: {why}"
                );
                Err(unverified.as_str())
            }
        };
        judge_reference(view, reference, required)
    }

    /// The check of a chain the database does not hold: a checkpoint of it in the sink that
    /// verifies means the chain was born and the database lost it (a rollback); a sink that
    /// holds nothing for it passes.
    fn judge_unborn(&self, required: bool) -> Result<(), RollbackVerdict> {
        let why = match self {
            Self::Nothing => return Ok(()),
            Self::Verified(r) => {
                return Err(RollbackVerdict::Rollback(format!(
                    "the database holds no such chain, but the sink holds its checkpoint at seq \
                     {}: the database lost a chain that was attested outside it",
                    r.seq
                )))
            }
            Self::Unverified { seq, why, .. } => {
                return Err(RollbackVerdict::Unavailable(format!(
                    "the newest checkpoint in the sink (seq {seq}) does not verify under a key \
                     this node trusts: {why}"
                )))
            }
            Self::NoSink | Self::NotRead(_) | Self::Late if !required => return Ok(()),
            Self::NoSink => NO_SINK,
            Self::NotRead(why) => why,
            Self::Late => LATE,
        };
        Err(RollbackVerdict::Unavailable(format!(
            "the sink's newest checkpoint could not be read ({why}), and a rollback reference is \
             required"
        )))
    }
}

/// Why there is no reference to read.
const NO_SINK: &str = "no [audit.sink] can be read back (S3, or a webhook with reference_url)";

/// Why a chain the sink did not answer for in time was not read.
const LATE: &str = "the sink did not answer in the time the check has for it";

/// What was read of one chain ([`FullCheck::read`]).
struct Seen {
    newest: Newest,
    /// The newest delivery the database recorded before the sink was asked, or why the chain's
    /// deliveries could not be read.
    delivered: Result<Option<u64>, String>,
    /// What the database holds of the chain, or why that could not be read; `None` when it
    /// holds no such chain.
    view: Option<Result<RollbackView, String>>,
    /// Of a chain with no key: whether the database holds the record that `newest` is a
    /// checkpoint of, or a prune anchor that names it ([`FullCheck::holds_records`]).
    record: bool,
}

/// What was read of the default chain under one trust ([`FullCheck::read_default`]).
struct DefaultSeen {
    newest: Newest,
    /// Whether the key of the verified `newest` is under a ceiling: one the keys file dropped.
    capped: bool,
    /// As in [`Seen`].
    delivered: Result<Option<u64>, String>,
    view: Result<RollbackView, String>,
    /// What read the rows, under that trust.
    rows: RollbackReads,
}

/// Why a checkpoint of a dropped key is no proof of a loss.
const OF_A_DROPPED_KEY: &str = "the checkpoint in the sink is signed by a key the keys file \
                                dropped, so it is no proof that the database lost anything, \
                                and it cannot be the reference";

impl DefaultSeen {
    fn judge(&self, required: bool) -> Result<(), RollbackVerdict> {
        let delivered = self.delivered.as_ref().map_err(|e| {
            RollbackVerdict::Unavailable(format!("the deliveries could not be read: {e}"))
        })?;
        let view = self.view.as_ref().map_err(|e| unread(e))?;
        match self.newest.judge(view, *delivered, required) {
            // Whoever holds a dropped key can sign another checkpoint with it. What the database
            // shows by itself stays a rollback.
            Err(RollbackVerdict::Rollback(why)) if self.capped && judge_within(view).is_ok() => {
                Err(RollbackVerdict::Unavailable(format!(
                    "{why}; {OF_A_DROPPED_KEY}"
                )))
            }
            judged => judged,
        }
    }
}

/// What came of one chain that is neither rolled back nor impossible to judge.
#[derive(Debug, PartialEq, Eq)]
enum Judged {
    /// Judged, and it passed.
    Passed,
    /// Not judged: the node holds no key of it. What there is to tell of the chain, if anything.
    NoKey(Option<InSink>),
    /// Its newest checkpoint in the sink does not verify under its keys, and why: whether the
    /// chain was lost cannot be told.
    Unverified(String),
}

/// What the sink shows of a chain with no key.
#[derive(Debug, Clone, PartialEq, Eq)]
enum InSink {
    /// Its newest checkpoint is at `seq`. `held`: the database holds the record that this
    /// checkpoint is of, or a prune anchor that names it. Where it does not, the database lost records or holds another history,
    /// or the checkpoint is a planted one: without a key nobody can tell which.
    Checkpoint { seq: u64, held: bool },
    /// Nothing to compare the chain with, and why: the sink's answer could not be read, or it is
    /// older than what the database says was delivered.
    Unread(String),
}

impl InSink {
    /// The sink's newest checkpoint is at `seq`, and `record` says whether the database holds the
    /// record at that seq. The chain itself must be there and reach it too: at seq 0 there is no
    /// row, and the hash there says nothing of whether the database has the chain.
    fn at(seq: u64, record: bool, seen: &Seen) -> Self {
        let head = seen.view.as_ref().and_then(|v| v.as_ref().ok());
        let held = record && head.is_some_and(|v| v.head_seq >= seq);
        Self::Checkpoint { seq, held }
    }

    /// What there is to tell of a chain with no key. Nothing when there is no sink to read, when
    /// the sink holds nothing of the chain and no delivery of it counts, and for a late answer,
    /// which [`FullCheck::count_late`] logs and counts.
    fn of(seen: &Seen) -> Option<Self> {
        let delivered = match (&seen.newest, &seen.delivered) {
            (Newest::NoSink | Newest::Late, _) => return None,
            (Newest::NotRead(why), _) => return Some(Self::Unread(why.clone())),
            (_, Err(why)) => {
                let why = format!("the deliveries could not be read: {why}");
                return Some(Self::Unread(why));
            }
            (_, Ok(delivered)) => *delivered,
        };
        let newest = match &seen.newest {
            Newest::Unverified { seq, .. } => Some(*seq),
            newest => newest.seq(),
        };
        match (newest, delivered) {
            (None, None) => None,
            (Some(seq), delivered) if delivered.is_none_or(|d| d <= seq) => {
                Some(Self::at(seq, seen.record, seen))
            }
            (newest, delivered) => Some(Self::Unread(format!(
                "the sink holds {}, but the database records a delivery through seq {}",
                newest.map_or("no checkpoint".into(), |seq| format!(
                    "none newer than seq {seq}"
                )),
                delivered.unwrap_or_default(),
            ))),
        }
    }
}

/// Judge the chain of `due` by what was read of it.
fn judge_one(due: &Due, seen: &Seen, required: bool) -> Result<Judged, RollbackVerdict> {
    let view = seen
        .view
        .as_ref()
        .map(|v| v.as_ref().map_err(|e| unread(e)))
        .transpose();
    if let (None, Ok(Some(seq))) = (&seen.view, &seen.delivered) {
        // As a delivery above the head of a chain that is there, whatever the sink holds.
        return Err(lost_chain(*seq));
    }
    if due.keys.is_empty() {
        // What the database holds of the chain is still checked on its own.
        if let Some(view) = view? {
            judge_within(view)?;
        }
        return Ok(Judged::NoKey(InSink::of(seen)));
    }
    if let Newest::Unverified { seq, why, .. } = &seen.newest {
        // As for a chain with no key: a delivery recorded above its head is a rollback
        // whatever the sink holds.
        if let Some(view) = view? {
            judge_within(view)?;
        }
        return Ok(Judged::Unverified(not_verified(&due.tenant, *seq, why)));
    }
    let delivered = seen.delivered.as_ref().map_err(|e| {
        RollbackVerdict::Unavailable(format!("the deliveries could not be read: {e}"))
    })?;
    match view? {
        Some(view) => seen.newest.judge(view, *delivered, required)?,
        None => seen.newest.judge_unborn(required)?,
    }
    Ok(Judged::Passed)
}

/// Why the chain of `tenant` cannot be judged by its newest checkpoint in the sink, at `seq`.
fn not_verified(tenant: &TenantId, seq: u64, why: &str) -> String {
    let whose = if tenant.is_platform() {
        "platform's"
    } else {
        "tenant's"
    };
    format!(
        "the newest checkpoint of its chain in the sink (seq {seq}) does not verify under the \
         {whose} keys: {why}"
    )
}

/// The database records a delivery at `seq` of a chain it does not hold.
fn lost_chain(seq: u64) -> RollbackVerdict {
    RollbackVerdict::Rollback(format!(
        "the database holds no such chain, but records a delivery of its checkpoint at seq \
         {seq}: the database lost a chain that was attested outside it"
    ))
}

/// The database could not be read, and why.
fn unread(e: &dyn std::fmt::Display) -> RollbackVerdict {
    RollbackVerdict::Unavailable(format!("the database could not be read: {e}"))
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

/// A chain that is not passed while the sink gives no answer for it, and why.
struct Shown {
    why: String,
    /// The keys it was judged under, or would have been.
    kids: Vec<String>,
    /// How many reconnect runs in a row failed since then, because the tenant has other keys
    /// now and the sink gives no answer ([`SILENT_RUNS`]).
    silent: u32,
    /// Its place among all that were kept: an answer judged under keys that were taken before
    /// it was kept does not end it.
    no: u64,
}

/// How many runs of a reconnect fail for a tenant whose keys changed since the sink showed a
/// checkpoint that does not verify, while the sink gives no answer for its chain. The sink may
/// only be slow after a keys reload, and a hold lasts until a reload. The run after them holds
/// the tenant, so that one chain does not keep the node from renewing. An answer of the sink
/// starts the count again.
pub const SILENT_RUNS: u32 = 2;

/// The full rollback check: the sink's newest checkpoint against the database.
pub struct FullCheck {
    audit: Arc<PostgresAudit>,
    reference: Option<Box<dyn ReadReference>>,
    required: bool,
    facts: SharedFacts,
    registered: Vec<TenantId>,
    /// The tenants registered now, once the server has a registry to read
    /// ([`FullCheck::follow_registry`]): a takeover judges the tenants in force then, not
    /// those of the start.
    registry: std::sync::OnceLock<RegisteredNow>,
    /// Whether a tenant is one not meant to be served now ([`FullCheck::resting_by`]), if this
    /// server has tenants.
    resting: Mutex<Option<RestingNow>>,
    /// The chains that a takeover's run passed with no key, while its takeover waits to tell them
    /// ([`FullCheck::keep_keyless`]); `None` when none does.
    keyless: Mutex<Option<Vec<Keyless>>>,
    /// What holds the tenants a reconnect's run could not judge under their keys
    /// ([`FullCheck::hold_at_reconnect`]): set once, by a server with tenancy on.
    reconnect_hold: std::sync::OnceLock<ReconnectHold>,
    /// The tenants whose chain the last start or takeover run could not judge under their
    /// keys (the sink holds a checkpoint of the chain that does not verify under them), and
    /// why: they are held, with no keys, until their chain is judged
    /// ([`FullCheck::take_held`]).
    held: Mutex<std::collections::BTreeMap<TenantId, String>>,
    /// The chains the sink showed a checkpoint of that their keys did not verify, and why, until
    /// they pass a judgement in which the sink answered, under keys taken after the entry was
    /// made ([`FullCheck::remember`]). One entry at most for each tenant, and gone with the
    /// process.
    unverified: Mutex<std::collections::BTreeMap<TenantId, Shown>>,
    /// How many were kept in `unverified` so far.
    kept: std::sync::atomic::AtomicU64,
    /// How many runs began ([`FullCheck::run`]).
    runs: std::sync::atomic::AtomicU64,
    /// The newest judgement each tenant's chain passed under keys: the number of the last run
    /// that had begun when it began, and the `kid`s ([`FullCheck::judged_since_the_last_run`]).
    judged: Mutex<std::collections::BTreeMap<TenantId, (u64, Vec<String>)>>,
    /// Whether a tenant this check cannot judge under its keys is held rather than failing
    /// the run ([`FullCheck::holding`]): only where the caller takes its keys away.
    holds: bool,
    /// Whether the platform chain is judged at every run, listed or not
    /// ([`FullCheck::judging_platform`]).
    platform: bool,
    /// What installs the platform chain's key when the node holds none
    /// ([`FullCheck::load_platform_key_with`]).
    platform_key: std::sync::OnceLock<PlatformKeyLoad>,
    /// What reads the platform chain's keys again when the sink's newest checkpoint does not
    /// verify under those the node holds ([`FullCheck::read_platform_key_again_with`]).
    platform_key_again: std::sync::OnceLock<PlatformKeyRead>,
    /// What reads the `[issuer]` keys again when those the node holds do not verify what the
    /// default chain's check read ([`FullCheck::read_issuer_keys_again_with`]).
    issuer_keys_again: std::sync::OnceLock<IssuerKeysRead>,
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

/// What reads the platform chain's keys again where the platform keeps them, held to the rules
/// of a start, and installs nothing (`crate::tenancy::platform::read_keys_again`): the leader
/// may have rotated the key since this node read it. The error is why it could not be.
pub type PlatformKeyRead = Box<dyn Fn(When) -> Result<CheckpointKeys, String> + Send + Sync>;

/// What reads the `[issuer]` keys again, as a keys reload would, and installs nothing
/// (`crate::issuer_keys::read_again`): the leader may have been given a new key since this
/// node read them. The error is why it could not be.
pub type IssuerKeysRead = Box<dyn Fn(When) -> Result<CheckpointKeys, String> + Send + Sync>;

/// What to do on a node whose platform key is not the one that signed the sink's newest
/// checkpoint of the platform chain.
const OTHER_PLATFORM_KEY: &str = "check that this node has the leader's platform key (its key \
                                  files, or its pin in `[tenancy.vault.platform]` and a \
                                  restart), and that the sink answers and holds this \
                                  cluster's checkpoints";

/// What is told whether a run could judge the platform chain, for `/readyz`
/// (`crate::tenancy::platform::PlatformChain::judged_by_the_check`). A rollback found is not
/// told: the facts keep it.
pub(crate) type PlatformJudged =
    Box<dyn Fn(Result<(), crate::tenancy::platform::ChainTrouble>) + Send + Sync>;

/// What names the tenants registered now (`crate::tenant::TenantRegistry::registered_check`).
pub type RegisteredNow = Arc<dyn Fn() -> Vec<TenantId> + Send + Sync>;

/// Whether this node knows a tenant as one that is not meant to be served now
/// (`crate::tenant::TenantRegistry::at_rest_check`).
pub(crate) type RestingNow = Arc<dyn Fn(&TenantId) -> bool + Send + Sync>;

/// A chain that a run passed because the store holds no key of it, and of which there is something
/// to tell ([`FullCheck::pass_unjudged`]).
struct Keyless {
    tenant: TenantId,
    /// What the sink shows of it.
    at: InSink,
    /// The run that passed it.
    run: u64,
}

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
    /// whose checkpoint must verify under one of the keys `audit` trusts when it is judged.
    /// `required`: no reference that can be read is a failure.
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
        required: bool,
        facts: SharedFacts,
        registered: Vec<TenantId>,
    ) -> Self {
        Self {
            audit,
            reference,
            required,
            facts,
            registered,
            registry: std::sync::OnceLock::new(),
            resting: Mutex::new(None),
            keyless: Mutex::new(None),
            reconnect_hold: std::sync::OnceLock::new(),
            held: Mutex::new(std::collections::BTreeMap::new()),
            unverified: Mutex::new(std::collections::BTreeMap::new()),
            kept: std::sync::atomic::AtomicU64::new(0),
            runs: std::sync::atomic::AtomicU64::new(0),
            judged: Mutex::new(std::collections::BTreeMap::new()),
            holds: false,
            platform: false,
            platform_key: std::sync::OnceLock::new(),
            platform_key_again: std::sync::OnceLock::new(),
            issuer_keys_again: std::sync::OnceLock::new(),
            platform_judged: std::sync::OnceLock::new(),
            #[cfg(test)]
            after_platform_read: std::sync::OnceLock::new(),
        }
    }

    /// The same check, judging the platform chain at every run when `on`, whether the
    /// database lists it or not. It is never held and never passed unjudged, which is stricter
    /// than the default chain's rule: where no reference is required, a default chain whose
    /// newest checkpoint in the sink does not verify is judged by the database alone. A
    /// platform chain with no key, or whose newest checkpoint in the sink does not
    /// verify under its key, also after the key was read again, fails the run; a database that
    /// holds no platform chain while the sink holds a checkpoint of it fails the run too. Set by
    /// a start with tenancy on.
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

    /// From now on, a run whose keys do not verify the sink's newest checkpoint of the platform
    /// chain calls `read` and judges the chain once more under the keys it answers: a node
    /// that waits as a standby reloads nothing, so after a rotation on the leader it still
    /// holds the keys of its start. Nothing is installed: a takeover installs the key it reads
    /// itself, once its digest is the one in force. Set once, by a server with tenancy on; a
    /// second call changes nothing.
    pub fn read_platform_key_again_with(&self, read: PlatformKeyRead) {
        let _ = self.platform_key_again.set(read);
    }

    /// From now on, a run whose keys do not verify the sink's newest checkpoint of the default
    /// chain, or that chain's newest delivery row, calls `read` and reads that chain once more
    /// under the keys it answers. When those verify it, the delivery rows of every other chain
    /// are read under them too, unless they leave out a key that vouched for the chain here. A
    /// node that waits as a standby reloads nothing until it takes
    /// over, so after a keys reload on the leader it still holds the keys of its start. Nothing
    /// is installed: the takeover's own reload installs the keys it reads, and compares their
    /// digest with the one in force. Set once, by a server; a second call changes nothing.
    pub fn read_issuer_keys_again_with(&self, read: IssuerKeysRead) {
        let _ = self.issuer_keys_again.set(read);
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

    /// From now on, tell a chain with no key by whether `now` knows its tenant as one that is not
    /// meant to be served ([`FullCheck::tell_keyless`]). A start with tenancy on sets it, and
    /// again once the server has its registry. Without it every such chain is told as one that
    /// should be served.
    pub(crate) fn resting_by(&self, now: RestingNow) {
        *self.resting.lock().unwrap_or_else(PoisonError::into_inner) = Some(now);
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

    /// The same check, keeping what it finds in `facts` from now on, with the last run so far
    /// and the chains counted so far: what the log told of them, the metrics count.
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
        let (so_far, on) = (&self.facts.1, &facts.1);
        for (from, to) in [
            (&so_far.rollback_unjudged, &on.rollback_unjudged),
            (&so_far.rollback_unserved, &on.rollback_unserved),
            (&so_far.rollback_late, &on.rollback_late),
        ] {
            to.fetch_add(from.load(Ordering::Relaxed), Ordering::Relaxed);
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
        // Before any key is read (`judged_since_the_last_run`).
        let run = self.runs.fetch_add(1, Ordering::SeqCst) + 1;
        let mut keyless = Vec::new();
        let out = self.judge(when, run, &mut keyless);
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
        // Last: nothing waits for what is only logged and counted. A node that takes over may
        // know its tenants from before its files changed, so its takeover tells these chains
        // once its reload has read the files (`crate::takeover`). A reconnect's run may run
        // beside it, and tells its own. So does the run of a takeover that ended meanwhile, since
        // its time was over, unless the next takeover waits for its own by now.
        if when == When::Takeover {
            let mut kept = self.keyless.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(kept) = kept.as_mut() {
                kept.append(&mut keyless);
            }
        }
        self.tell(keyless);
        out
    }

    /// The default chain's check, then each tenant chain's (plan PR 5, part 5c): a chain
    /// rolled back while the others stay is found. The tenants are those the database lists
    /// (`chain_meta`) together with the registered ones ([`FullCheck::new`]), judged in the
    /// order of their names, a page at a time ([`FullCheck::judge_page`]). Answers the default
    /// chain's reference seq.
    fn judge(
        &self,
        when: When,
        run: u64,
        keyless: &mut Vec<Keyless>,
    ) -> Result<Option<u64>, RollbackVerdict> {
        let mut held = std::collections::BTreeMap::new();
        let (seq, rows) = self.judge_default(when)?;
        let listed = self.audit.tenant_chains().map_err(|e| {
            RollbackVerdict::Unavailable(format!("the tenant chains could not be listed: {e}"))
        })?;
        let mut all: std::collections::BTreeMap<TenantId, bool> =
            self.registered().into_iter().map(|t| (t, false)).collect();
        if self.platform {
            all.insert(TenantId::platform(), self.platform_in_database()?);
            #[cfg(test)]
            if let Some(hook) = self.after_platform_read.get() {
                hook();
            }
        }
        all.extend(listed.into_iter().map(|t| (t, true)));
        let mut reads = Reads::new(rows, when.sink_time());
        let mut page: Vec<Due> = Vec::new();
        for (t, in_database) in all {
            if t.is_default() {
                continue;
            }
            let mut due = self.due(t.clone(), in_database);
            if t.is_platform() {
                // The chains before it by name first: the first that fails is the answer.
                self.judge_page(
                    when,
                    run,
                    &std::mem::take(&mut page),
                    &mut reads,
                    &mut held,
                    keyless,
                )?;
                if due.keys.is_empty() {
                    if let Some(load) = self.platform_key.get() {
                        load().map_err(|why| named(&t, RollbackVerdict::Unavailable(why)))?;
                        due = self.due(t.clone(), in_database);
                    }
                }
                let no_key = due.keys.is_empty();
                let judged = self.judge_platform(when, due, &mut reads);
                if let Some(told) = self.platform_judged.get() {
                    use crate::tenancy::platform::ChainTrouble;
                    match &judged {
                        Ok(()) => told(Ok(())),
                        // A store with no platform chain yet needs no key of it.
                        Err(RollbackVerdict::Unavailable(_)) if no_key && in_database => {
                            told(Err(ChainTrouble::NoKey));
                        }
                        Err(RollbackVerdict::Unavailable(_)) => told(Err(ChainTrouble::Unjudged)),
                        Err(RollbackVerdict::Rollback(_)) => {}
                    }
                }
                judged.map_err(|v| named(&t, v))?;
                continue;
            }
            page.push(due);
            if page.len() == CHAINS_PER_READ {
                self.judge_page(
                    when,
                    run,
                    &std::mem::take(&mut page),
                    &mut reads,
                    &mut held,
                    keyless,
                )?;
            }
        }
        self.judge_page(when, run, &page, &mut reads, &mut held, keyless)?;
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

    /// Judge the tenants' chains of `page`, in their order: the first that is rolled back or
    /// cannot be judged is the answer. A tenant with no key is passed unjudged, and one whose
    /// checkpoint in the sink its keys do not verify goes to `held`, where the run may hold.
    fn judge_page(
        &self,
        when: When,
        run: u64,
        page: &[Due],
        reads: &mut Reads,
        held: &mut std::collections::BTreeMap<TenantId, String>,
        keyless: &mut Vec<Keyless>,
    ) -> Result<(), RollbackVerdict> {
        for (due, mut seen) in page.iter().zip(self.read(page, reads)?) {
            let t = &due.tenant;
            let mut judged = judge_one(due, &seen, self.required);
            if matches!(judged, Err(RollbackVerdict::Rollback(_)))
                && self.passes_under_new_keys(due, &mut seen, &reads.rows)
            {
                judged = Ok(Judged::Passed);
            }
            let mut judged = self.remember(due, &seen, judged);
            let mut under = due.keys.clone();
            if let (
                Ok(Judged::Unverified(_)),
                Newest::Unverified {
                    seq: first,
                    head_hash,
                    ..
                },
            ) = (&judged, &seen.newest)
            {
                // The keys were taken before the page was read. A keys reload since then, and
                // a checkpoint signed with its new key, is no reason to hold the tenant: the
                // chain is read again and judged under the keys it has now.
                let again = self.due(t.clone(), seen.view.is_some());
                if !again.keys.kids().eq(due.keys.kids()) {
                    let again = &[again];
                    if let Some(seen) = self.read(again, reads)?.first() {
                        let again = &again[0];
                        let now = judge_one(again, seen, self.required);
                        // The sink had a checkpoint at `first`. No answer, none, or an older
                        // one says nothing about that one, which stands: the tenant is not
                        // passed for it.
                        let answered = match &seen.newest {
                            Newest::Verified(r) => r.seq >= *first,
                            Newest::Unverified { seq, .. } => seq >= first,
                            Newest::NoSink
                            | Newest::NotRead(_)
                            | Newest::Late
                            | Newest::Nothing => false,
                        };
                        if answered
                            || again.keys.is_empty()
                            || matches!(now, Err(RollbackVerdict::Rollback(_)))
                        {
                            under = again.keys.clone();
                            judged = match self.remember(again, seen, now) {
                                // The first answer had a checkpoint, which no key vouches for
                                // now. The higher of the two is the one to tell.
                                Ok(Judged::NoKey(at)) => {
                                    let older = match &at {
                                        None => true,
                                        Some(InSink::Checkpoint { seq, .. }) => seq < first,
                                        Some(InSink::Unread(_)) => false,
                                    };
                                    if older {
                                        let asked = [(t.clone(), *first, head_hash.as_str())];
                                        let record = self.holds_records(&reads.rows, &asked)?[0];
                                        Ok(Judged::NoKey(Some(InSink::at(*first, record, seen))))
                                    } else {
                                        Ok(Judged::NoKey(at))
                                    }
                                }
                                other => other,
                            };
                        } else if when == When::Reconnect {
                            self.waits(again);
                            // This run fails either way, and the next one judges the chain
                            // under its new keys. A hold would last until a reload.
                            return Err(named(
                                t,
                                RollbackVerdict::Unavailable(
                                    "its keys changed during the check, and the sink did not \
                                     give its newest checkpoint again"
                                        .into(),
                                ),
                            ));
                        }
                    }
                }
            }
            match judged.map_err(|v| named(t, v))? {
                Judged::Passed => self.note_judged(t, &under, run),
                Judged::NoKey(at) => keyless.extend(Self::pass_unjudged(t, at, run)),
                // A checkpoint of the chain in the sink that its keys do not verify: whether the
                // chain was lost cannot be told, required reference or not (optional means only
                // that a sink holding nothing is fine). In a check that holds
                // ([`FullCheck::holding`]) the tenant is held, with no keys: by the caller at a
                // start or a takeover, by [`FullCheck::hold_at_reconnect`] at a reconnect.
                // Otherwise (tenancy off: nothing would take the keys away) the run fails.
                Judged::Unverified(why) => {
                    // A reconnect with no answer now waits a few runs for one when the tenant's
                    // keys changed ([`SILENT_RUNS`]); then the tenant is held.
                    let silent = seen.newest.no_answer();
                    if !self.may_hold(when)
                        || (when == When::Reconnect && silent && self.waits(due))
                    {
                        return Err(named(t, RollbackVerdict::Unavailable(why)));
                    }
                    tracing::error!(
                        tenant = %t,
                        reason = %why,
                        "the full rollback check could not judge a tenant's chain under its \
                         keys: the tenant is held with no keys and fails closed until its chain \
                         is judged"
                    );
                    self.count_unjudged(1);
                    held.insert(t.clone(), why);
                }
            }
        }
        Ok(())
    }

    /// Whether the chain of `due`, found rolled back by `seen`, passes when its rows are read
    /// once more under the keys it has now. The keys were taken before the sink was asked, and a
    /// prune since then may have an anchor of a newer key. The sink is not asked again: the
    /// checkpoint it showed is the one the rows must hold, and a later one could be of the
    /// history after a loss. Without other keys, or when the rows cannot be read, the rollback
    /// stands. So does one that no key can change: a head below a delivery or below that
    /// checkpoint, or another row in its place.
    fn passes_under_new_keys(&self, due: &Due, seen: &mut Seen, rows: &RollbackReads) -> bool {
        let (Newest::Verified(reference), Some(Ok(view))) = (&seen.newest, &seen.view) else {
            return false;
        };
        let other_row = view
            .entry_at_reference
            .as_ref()
            .is_some_and(|hash| *hash != reference.head_hash);
        if judge_within(view).is_err() || view.head_seq < reference.seq || other_row {
            return false;
        }
        let now = self.trust_for(&due.tenant);
        if now.uncapped_keys().kids().eq(due.keys.kids()) {
            return false;
        }
        let read = rows.rollback_view_each_under(
            &[(due.tenant.clone(), Some(reference.seq))],
            &std::collections::BTreeMap::from([(due.tenant.clone(), now)]),
        );
        let Some(Ok(view)) = read.ok().and_then(|mut views| views.pop()) else {
            return false;
        };
        seen.view = Some(Ok(view));
        judge_one(due, seen, self.required) == Ok(Judged::Passed)
    }

    /// `judged`, the outcome of the chain of `due` by `seen`, beside what the sink showed of the
    /// chain before ([`FullCheck::read`] keeps it). Where no reference is required, a chain
    /// passes by what the database holds when the sink gives no answer. But not when the sink
    /// showed a checkpoint that does not verify: whether the chain was lost could not be told
    /// then, and silence does not tell it either. A judgement that passes by an answer of the
    /// sink, under keys taken since, ends that.
    fn remember(
        &self,
        due: &Due,
        seen: &Seen,
        judged: Result<Judged, RollbackVerdict>,
    ) -> Result<Judged, RollbackVerdict> {
        let mut unverified = self
            .unverified
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if matches!(judged, Ok(Judged::Passed)) {
            if !seen.newest.no_answer() {
                if unverified
                    .get(&due.tenant)
                    .is_some_and(|s| s.no <= due.kept)
                {
                    unverified.remove(&due.tenant);
                }
            } else if let Some(shown) = unverified.get(&due.tenant) {
                return Ok(Judged::Unverified(format!(
                    "{}; the sink gives no answer for it now",
                    shown.why
                )));
            }
        }
        judged
    }

    /// From now on, and until the process ends, the chain of `tenant` passes only a judgement
    /// in which the sink answers, under keys taken after this ([`FullCheck::remember`]), `why`
    /// being the reason: the sink showed a checkpoint of it that `keys` do not verify, or an
    /// operator had the tenant held until its chain is judged (a keys reload with
    /// `allow_hold_unjudged`).
    pub(crate) fn await_answer(&self, tenant: &TenantId, keys: &CheckpointKeys, why: String) {
        let kids = keys.kids().map(str::to_owned).collect();
        self.unverified
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                tenant.clone(),
                Shown {
                    why,
                    kids,
                    silent: 0,
                    no: self.kept.fetch_add(1, Ordering::SeqCst) + 1,
                },
            );
        // What passed before does not stand either. Dropped after the entry is there, which
        // keeps a judgement that ends now from being noted.
        self.judged
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(tenant);
    }

    /// The sink answered for the chain of `tenant`: the silent runs are counted from the start
    /// again ([`SILENT_RUNS`]).
    fn answered(&self, tenant: &TenantId) {
        let mut unverified = self
            .unverified
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(shown) = unverified.get_mut(tenant) {
            shown.silent = 0;
        }
    }

    /// Whether a reconnect's run that got no answer for the chain of `due` fails rather than
    /// hold the tenant, counted: the tenant has other keys than those the sink's checkpoint did
    /// not verify under, and fewer than [`SILENT_RUNS`] runs failed for it since.
    fn waits(&self, due: &Due) -> bool {
        let mut unverified = self
            .unverified
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(shown) = unverified.get_mut(&due.tenant) else {
            return false;
        };
        if due.keys.kids().eq(shown.kids.iter().map(String::as_str)) || shown.silent >= SILENT_RUNS
        {
            return false;
        }
        shown.silent += 1;
        true
    }

    /// Read what the check needs of each chain of `page` (none the default): the newest
    /// delivery the database records, the sink's newest checkpoint, once for a chain, then the
    /// chain's rows. The rows are read after the sink: a checkpoint the sink holds was made
    /// after rows that read sees. In the order of `page`.
    ///
    /// Whether the database holds a chain was listed before the sink was read. Another node may
    /// have written a chain's first record since, and its checkpoint reached the sink; so the
    /// chains are listed again before a chain that only the sink or a delivery names is called
    /// lost.
    ///
    /// # Errors
    ///
    /// [`RollbackVerdict::Unavailable`] when a read of the database for the whole page failed:
    /// nothing is known of any chain of it then. What failed for one chain alone, or came too
    /// late, is in its [`Seen`].
    fn read(&self, page: &[Due], reads: &mut Reads) -> Result<Vec<Seen>, RollbackVerdict> {
        // The newest delivery of each chain: what the sink must hold, and where a sink that
        // lists may start. (This node's keys vouch for a delivery, not the chain's.) A chain
        // the database did not list is asked for too: it may have been born since.
        let tenants: Vec<TenantId> = page.iter().map(|d| d.tenant.clone()).collect();
        let mut delivered = reads
            .rows
            .delivered_through_each(&tenants)
            .map_err(|e| {
                RollbackVerdict::Unavailable(format!("the deliveries could not be read: {e}"))
            })?
            .into_iter()
            .map(|d| d.map_err(|e| e.to_string()));
        let delivered: Vec<Result<Option<u64>, String>> = page
            .iter()
            .map(|_| {
                delivered
                    .next()
                    .unwrap_or_else(|| Err("nothing was read of the chain".into()))
            })
            .collect();
        let answers = self.ask(page, &delivered, reads);
        let newest: Vec<Newest> = page
            .iter()
            .zip(answers)
            .map(|(d, answer)| Newest::of(answer, &d.chain, &d.keys))
            .collect();
        // Kept now, whatever the reads of the database below give. Not of a chain with no key:
        // no checkpoint verifies then, so it says nothing of the chain.
        for (d, n) in page.iter().zip(&newest) {
            match n {
                _ if d.keys.is_empty() => {}
                Newest::Unverified { seq, why, .. } => {
                    self.await_answer(&d.tenant, &d.keys, not_verified(&d.tenant, *seq, why));
                }
                Newest::NoSink | Newest::NotRead(_) | Newest::Late => {}
                Newest::Verified(_) | Newest::Nothing => self.answered(&d.tenant),
            }
        }
        let mut in_database: Vec<bool> = page.iter().map(|d| d.in_database).collect();
        if page
            .iter()
            .zip(newest.iter().zip(&delivered))
            .any(|(d, (n, sent))| {
                let shown = matches!(n, Newest::Verified(_) | Newest::Unverified { .. });
                !d.in_database && (shown || matches!(sent, Ok(Some(_))))
            })
        {
            let now = self.held_now(page)?;
            for (here, d) in in_database.iter_mut().zip(page) {
                *here |= now.contains(&d.tenant);
            }
        }
        let asked: Vec<(TenantId, Option<u64>)> = page
            .iter()
            .zip(&newest)
            .zip(&in_database)
            .filter(|(_, here)| **here)
            .map(|((d, n), _)| (d.tenant.clone(), n.seq()))
            .collect();
        let under = page
            .iter()
            .map(|d| (d.tenant.clone(), d.trust.clone()))
            .collect();
        let mut views = reads
            .rows
            .rollback_view_each_under(&asked, &under)
            .map_err(|e| unread(&e))?
            .into_iter()
            .map(|v| v.map_err(|e| e.to_string()));
        let of_no_key: Vec<(TenantId, u64, &str)> = page
            .iter()
            .zip(&newest)
            .filter(|(d, _)| d.keys.is_empty())
            .filter_map(|(d, n)| match n {
                Newest::Unverified { seq, head_hash, .. } => {
                    Some((d.tenant.clone(), *seq, head_hash.as_str()))
                }
                _ => None,
            })
            .collect();
        let held: std::collections::BTreeSet<TenantId> = of_no_key
            .iter()
            .zip(self.holds_records(&reads.rows, &of_no_key)?)
            .filter(|(_, held)| *held)
            .map(|((t, ..), _)| t.clone())
            .collect();
        Ok(page
            .iter()
            .zip(newest)
            .zip(delivered)
            .zip(in_database)
            .map(|(((due, newest), delivered), here)| Seen {
                record: held.contains(&due.tenant),
                newest,
                delivered,
                view: here.then(|| {
                    views
                        .next()
                        .unwrap_or_else(|| Err("nothing was read of the chain".into()))
                }),
            })
            .collect())
    }

    /// Whether the database holds the record that a checkpoint of the sink is of, or, where that
    /// record was pruned, the chain's newest prune anchor ends at it and names its hash: for each
    /// tenant of `asked`, the seq and the head hash of that checkpoint. This needs no key, so it
    /// says nothing of who signed the checkpoint or the anchor. In the order of `asked`.
    fn holds_records(
        &self,
        rows: &RollbackReads,
        asked: &[(TenantId, u64, &str)],
    ) -> Result<Vec<bool>, RollbackVerdict> {
        if asked.is_empty() {
            return Ok(Vec::new());
        }
        let at: Vec<(TenantId, u64)> = asked.iter().map(|(t, s, _)| (t.clone(), *s)).collect();
        let hashes = rows.record_hashes_at(&at).map_err(|e| unread(&e))?;
        Ok(asked
            .iter()
            .map(|(t, _, hash)| hashes.get(t).is_some_and(|h| h == hash))
            .collect())
    }

    /// Ask the sink for the newest checkpoint of each chain of `page`, once for a chain, from
    /// the delivery recorded of it: the answers in the order of `page`, `None` for each without
    /// a sink that can be read back. First the chains judged by the answer, then those with no
    /// key, each kind in its part of `time`.
    fn ask(
        &self,
        page: &[Due],
        delivered: &[Result<Option<u64>, String>],
        reads: &mut Reads,
    ) -> Vec<Option<Answer>> {
        let mut out: Vec<Option<Answer>> = page.iter().map(|_| None).collect();
        let Some(sink) = &self.reference else {
            return out;
        };
        for (keyless, left) in [(false, &mut reads.judged), (true, &mut reads.logged)] {
            let (at, asks): (Vec<usize>, Vec<Ask<'_>>) = page
                .iter()
                .zip(delivered)
                .enumerate()
                .filter(|(_, (d, _))| d.keys.is_empty() == keyless)
                .map(|(i, (d, seq))| {
                    let hint = seq.as_ref().ok().copied().flatten().unwrap_or(0);
                    let tenant = Some(d.tenant.as_str());
                    (i, Ask { tenant, hint })
                })
                .unzip();
            if asks.is_empty() {
                continue;
            }
            let start = Instant::now();
            let mut answers = sink.newest_of(&asks, start + *left).into_iter();
            *left = left.saturating_sub(start.elapsed());
            let mut late = 0;
            for i in at {
                // An answer that is missing is none, never that of another chain.
                let answer = answers.next().unwrap_or(Answer::Late);
                late += u64::from(answer == Answer::Late);
                out[i] = Some(answer);
            }
            self.count_late(late, keyless);
        }
        out
    }

    /// The chains of `page` that the database holds now.
    fn held_now(
        &self,
        page: &[Due],
    ) -> Result<std::collections::BTreeSet<TenantId>, RollbackVerdict> {
        let mut now: std::collections::BTreeSet<TenantId> =
            attenuo_audit::key_step(|| self.audit.tenant_chains())
                .map_err(|e| {
                    RollbackVerdict::Unavailable(format!(
                        "the tenant chains could not be listed: {e}"
                    ))
                })?
                .into_iter()
                .collect();
        if page.iter().any(|d| d.tenant.is_platform()) && self.platform_in_database()? {
            now.insert(TenantId::platform());
        }
        Ok(now)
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
        self.judge_tenants(vec![(tenant.clone(), keys.clone())])
            .pop()
            .unwrap_or_else(|| Err(RollbackVerdict::Unavailable("nothing was judged".into())))
    }

    /// [`FullCheck::judge_tenant`] of each of `tenants` under the keys beside it: one outcome
    /// for each, in their order. The chains are listed once, and read a page at a time as in a
    /// run; a read of the database that fails for a page leaves each tenant of it unjudged. A
    /// tenant is named once: named twice, its rows are read under the last keys given for it.
    pub fn judge_tenants(
        &self,
        tenants: Vec<(TenantId, CheckpointKeys)>,
    ) -> Vec<Result<(), RollbackVerdict>> {
        let run = self.runs.load(Ordering::SeqCst);
        let kept = self.kept.load(Ordering::SeqCst);
        let rows = attenuo_audit::key_step(|| self.audit.rollback_reads().with_stored_ceilings())
            .map_err(|e| unread(&e));
        let mut page: Vec<Due> = tenants
            .into_iter()
            .map(|(t, keys)| Due::new(t, CheckpointTrust::of_keys(&keys), kept, false))
            .collect();
        // The database reads of this check are key steps: the load of the default tenant and of
        // the other tenants must not leave a tenant without keys.
        let mut reads = rows.and_then(|rows| {
            let listed = self.held_now(&page)?;
            for d in &mut page {
                d.in_database = listed.contains(&d.tenant);
            }
            Ok(Reads::new(rows, SINK_TIME))
        });
        let mut out = Vec::with_capacity(page.len());
        for page in page.chunks(CHAINS_PER_READ) {
            let seen = match &mut reads {
                Ok(reads) => self.read(page, reads),
                Err(v) => Err(v.clone()),
            };
            match seen {
                Ok(seen) => out.extend(page.iter().zip(&seen).map(|(due, seen)| {
                    let judged = judge_one(due, seen, self.required);
                    match self.remember(due, seen, judged) {
                        Ok(Judged::Passed) => Ok(()),
                        Ok(Judged::NoKey(_)) => Err(RollbackVerdict::Unavailable(
                            "there is no key to judge it by".into(),
                        )),
                        Ok(Judged::Unverified(why)) => Err(RollbackVerdict::Unavailable(why)),
                        Err(v) => Err(v),
                    }
                    .map_err(|v| named(&due.tenant, v))
                })),
                Err(v) => out.extend(page.iter().map(|d| Err(named(&d.tenant, v.clone())))),
            }
        }
        for (due, out) in page.iter().zip(&out) {
            match out {
                Err(RollbackVerdict::Rollback(why)) => self.facts.rollback(why),
                Err(RollbackVerdict::Unavailable(why)) => tracing::warn!(
                    tenant = %due.tenant,
                    reason = %why,
                    "a tenant's chain could not be judged before its keys go in force: the \
                     tenant has no keys and fails closed"
                ),
                Ok(()) => self.note_judged(&due.tenant, &due.keys, run),
            }
        }
        out
    }

    /// The chain of `tenant` passed a judgement under `keys` that began after run `run` did.
    /// Not noted when the chain waits for an answer of the sink again by now
    /// ([`FullCheck::await_answer`]): the judgement is from before that.
    fn note_judged(&self, tenant: &TenantId, keys: &CheckpointKeys, run: u64) {
        let unverified = self
            .unverified
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if unverified.contains_key(tenant) {
            return;
        }
        let mut judged = self.judged.lock().unwrap_or_else(PoisonError::into_inner);
        if judged.get(tenant).is_none_or(|(last, _)| run >= *last) {
            let kids = keys.kids().map(str::to_owned).collect();
            judged.insert(tenant.clone(), (run, kids));
        }
    }

    /// Whether the chain of `tenant` passed a judgement under `keys` that began after the last
    /// run did. Asked once the tenant's keys are on its chain and before it is served with
    /// them. A run passes a chain that has no key at that moment without a judgement
    /// ([`FullCheck::pass_unjudged`]), and a run at a reconnect is there because the database
    /// may be another one now. So keys judged before such a run began do not go in force. A
    /// run that begins after this answer reads the keys on the chain and judges it under them.
    pub(crate) fn judged_since_the_last_run(
        &self,
        tenant: &TenantId,
        keys: &CheckpointKeys,
    ) -> bool {
        let judged = self.judged.lock().unwrap_or_else(PoisonError::into_inner);
        judged.get(tenant).is_some_and(|(run, kids)| {
            *run >= self.runs.load(Ordering::SeqCst)
                && keys.kids().eq(kids.iter().map(String::as_str))
        })
    }

    /// The keys a checkpoint of the chain of `tenant` in the sink must verify under: the keys
    /// the store holds for that chain alone (plan PR 7), so a checkpoint signed by another
    /// tenant's key or by the platform key is no reference for it.
    fn trust_for(&self, tenant: &TenantId) -> CheckpointTrust {
        attenuo_audit::AuditChainsIn::chain_trust(&*self.audit, tenant)
    }

    /// The chain of `tenant` to judge under the keys it has now.
    fn due(&self, tenant: TenantId, in_database: bool) -> Due {
        let kept = self.kept.load(Ordering::SeqCst);
        let trust = self.trust_for(&tenant);
        Due::new(tenant, trust, kept, in_database)
    }

    /// A tenant chain the store holds no key for (a tenant whose key could not be read or was
    /// refused, one disabled or removed, or a chain of a tenant never registered here): no
    /// checkpoint of it can be told from one a writer to the sink planted, so it is not judged
    /// against the sink, required reference or not. It never passes as judged: a checkpoint of
    /// it in the sink (at `seq`) is told ([`FullCheck::tell`]), and
    /// the tenant is held, since a chain with no key is signed by nothing and its tenant serves
    /// no route; the chain is judged under its keys before they go in force
    /// ([`FullCheck::judge_tenant`]). Refusing the start or the takeover instead would let one
    /// tenant's unreadable key, a disabled tenant, or an object planted in the sink stop every
    /// node. What the database holds of the chain was still checked on its own (its deliveries
    /// against its head, [`judge_one`]).
    fn pass_unjudged(tenant: &TenantId, at: Option<InSink>, run: u64) -> Option<Keyless> {
        let tenant = tenant.clone();
        at.map(|at| Keyless { tenant, at, run })
    }

    /// Keep the chains that a takeover's run passes with no key from now on, until
    /// [`FullCheck::tell_keyless`].
    pub(crate) fn keep_keyless(&self) {
        let mut kept = self.keyless.lock().unwrap_or_else(PoisonError::into_inner);
        kept.get_or_insert_default();
    }

    /// Tell the chains kept since [`FullCheck::keep_keyless`] ([`FullCheck::tell`]), once: when
    /// the reload of that takeover is done, or when the takeover ended before it.
    pub(crate) fn tell_keyless(&self) {
        let kept = self
            .keyless
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        self.tell(kept.unwrap_or_default());
    }

    /// Log and count the chains that a run passed with no key while the sink holds a checkpoint
    /// of them, or while there was no telling whether it does.
    ///
    /// A chain of a tenant that is not meant to be served ([`FullCheck::resting_by`]) has no key
    /// by design, and its last checkpoint is in the sink. When the database holds the record that
    /// this checkpoint is of, or a prune anchor that names it, nothing is amiss: all of these are one line of the log, and counted
    /// by themselves (`cluster_rollback_unserved_total`). Any other one is an error, counted in
    /// `cluster_rollback_unjudged_total`: a tenant that should be served and has no keys, a name
    /// that this node does not know, a chain whose record in the database is not the one the
    /// checkpoint is of, and, in one line for all of them, the chains whose checkpoint in the
    /// sink could not be read. A chain that has keys by now and was judged under them since that
    /// run began is not told. This reads no store and no file.
    fn tell(&self, keyless: Vec<Keyless>) {
        let resting = self
            .resting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let at_rest = |t: &TenantId| resting.as_ref().is_some_and(|now| now(t));
        let (mut quiet, mut unread, mut because) = (Vec::new(), Vec::new(), None);
        for passed in keyless.into_iter().filter(|k| !self.judged_since(k)) {
            let tenant = passed.tenant;
            match passed.at {
                InSink::Unread(why) => {
                    unread.push(tenant.to_string());
                    because.get_or_insert(why);
                }
                InSink::Checkpoint { held: true, .. } if at_rest(&tenant) => {
                    quiet.push(tenant.to_string());
                }
                InSink::Checkpoint { seq, held } => {
                    tracing::error!(
                        tenant = %tenant,
                        seq,
                        in_database = held,
                        "the full rollback check could not judge a tenant's chain: this node \
                         holds no key of it, so its checkpoint in the sink (at `seq`; \
                         `in_database` says whether the database holds the record it is of, or a \
                         prune anchor that names that record) \
                         cannot be told from a planted object. The tenant has no keys and fails \
                         closed; its chain is judged under its keys before they go in force"
                    );
                    self.count_unjudged(1);
                }
            }
        }
        if let Some(why) = because {
            tracing::error!(
                chains = unread.len(),
                tenants = %crate::cluster_status::shown(&unread),
                reason = %why,
                "the full rollback check could not compare the chains of some tenants with the \
                 sink: this node holds no key of them, and there is no checkpoint in the sink to \
                 go by (`reason` is that of the first). The tenants have no keys and fail closed; \
                 each chain is judged under its keys before they go in force"
            );
            self.count_unjudged(unread.len());
        }
        if !quiet.is_empty() {
            tracing::info!(
                chains = quiet.len(),
                tenants = %crate::cluster_status::shown(&quiet),
                "the full rollback check did not judge the chains of tenants that this node \
                 knows as disabled, removed or retired: it has no keys of them. The database \
                 holds the record that the newest checkpoint in the sink is of, or a prune anchor \
                 that names it. No signature was checked. Each chain is judged under its keys \
                 before it is served again"
            );
            self.facts
                .1
                .rollback_unserved
                .fetch_add(quiet.len() as u64, Ordering::Relaxed);
        }
    }

    /// Whether the chain has keys now, and passed a judgement that began after the run that
    /// passed it with none did.
    fn judged_since(&self, passed: &Keyless) -> bool {
        let judged = self.judged.lock().unwrap_or_else(PoisonError::into_inner);
        let since = judged
            .get(&passed.tenant)
            .is_some_and(|(run, _)| *run >= passed.run);
        drop(judged);
        since && self.trust_for(&passed.tenant).kids().next().is_some()
    }

    /// Log and count `late` chains of a page the sink did not answer for in the time of the
    /// run. Each is a chain the sink could not be read for, and ends as one, but for a chain with
    /// no key, whose late answer is told by this alone: this says how many were not compared with the sink,
    /// also where the run passes.
    fn count_late(&self, late: u64, keyless: bool) {
        if late == 0 {
            return;
        }
        tracing::warn!(
            chains = late,
            keys_held = !keyless,
            "the sink did not answer in time for some chains of the full rollback check: they \
             were not compared with what the sink holds"
        );
        self.facts
            .1
            .rollback_late
            .fetch_add(late, Ordering::Relaxed);
    }

    /// Count `n` tenants' chains that were not judged against the sink.
    fn count_unjudged(&self, n: usize) {
        self.facts
            .1
            .rollback_unjudged
            .fetch_add(n as u64, Ordering::Relaxed);
    }

    /// Whether the database holds the platform chain: a row or an anchor of it. The listing of
    /// the tenant chains leaves the platform chain out, so it is read from the store's tenancy
    /// facts.
    fn platform_in_database(&self) -> Result<bool, RollbackVerdict> {
        attenuo_audit::AuditTenancy::tenancy_facts(&*self.audit)
            .map(|f| f.platform_rows || f.platform_anchor.is_some())
            .map_err(|e| {
                RollbackVerdict::Unavailable(format!(
                    "whether the database holds the platform chain could not be read: {e}"
                ))
            })
    }

    /// The platform chain's check. It is never held as a tenant's chain is. With a key, as
    /// any chain: its newest checkpoint in the sink must verify under the key, and the chain
    /// is judged against it (or, when the database holds no platform chain, a checkpoint of
    /// it in the sink is a rollback). With no key (a store whose platform key is made at the
    /// end of turning tenancy on), the database must hold no platform chain and no delivery of
    /// one, and the sink no checkpoint of it, or the run fails: such a chain cannot be judged.
    fn judge_platform(
        &self,
        when: When,
        due: Due,
        reads: &mut Reads,
    ) -> Result<(), RollbackVerdict> {
        if due.keys.is_empty() {
            if due.in_database {
                return Err(RollbackVerdict::Unavailable(
                    "the platform chain has no key to judge it by; it is never served unjudged"
                        .into(),
                ));
            }
            let platform = TenantId::platform();
            let delivered = reads
                .rows
                .delivered_through_in(&ChainRef::of(&platform))
                .map_err(|e| {
                    RollbackVerdict::Unavailable(format!("the deliveries could not be read: {e}"))
                })?;
            if let Some(seq) = delivered {
                // Another node may have started the chain since the database was asked for it.
                return Err(if self.platform_in_database()? {
                    RollbackVerdict::Unavailable(
                        "the platform chain was started during the check, and there is no key \
                         to judge it by"
                            .into(),
                    )
                } else {
                    lost_chain(seq)
                });
            }
            return match self
                .reference
                .as_ref()
                .map(|r| r.newest_in(Some(platform.as_str()), 0))
            {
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
        let page = [due];
        for (due, seen) in page.iter().zip(self.read(&page, reads)?) {
            let judged = judge_one(due, &seen, self.required);
            match self.remember(due, &seen, judged)? {
                Judged::Passed => {}
                Judged::Unverified(why) => match seen.newest {
                    Newest::Unverified { seq: first, .. } => {
                        self.judge_platform_again(when, due, first, why, reads)?;
                    }
                    _ => return Err(RollbackVerdict::Unavailable(why)),
                },
                Judged::NoKey(_) => {
                    return Err(RollbackVerdict::Unavailable(
                        "the platform chain has no key to judge it by".into(),
                    ))
                }
            }
        }
        Ok(())
    }

    /// The platform chain once more, under its keys as they are kept now
    /// ([`FullCheck::read_platform_key_again_with`]), after the keys of `held` did not verify
    /// its newest checkpoint in the sink, at `first` (`why`). Only a checkpoint of the sink at
    /// `first` or above that verifies under the keys read now, and that the database holds,
    /// passes. Anything else fails the run: as a rollback when this read finds one, else as a
    /// chain that could not be judged (no other keys, a sink that does not answer now, or one
    /// that holds nothing or only an older checkpoint now).
    fn judge_platform_again(
        &self,
        when: When,
        held: &Due,
        first: u64,
        why: String,
        reads: &mut Reads,
    ) -> Result<(), RollbackVerdict> {
        let Some(read) = self.platform_key_again.get() else {
            // A start has read the key a moment ago.
            return Err(RollbackVerdict::Unavailable(format!(
                "{why}: {OTHER_PLATFORM_KEY}"
            )));
        };
        // Before the keys are read, as in [`FullCheck::due`].
        let kept = self.kept.load(Ordering::SeqCst);
        let keys = read(when).map_err(|e| {
            RollbackVerdict::Unavailable(format!("{why}; its key could not be read again: {e}"))
        })?;
        if keys.kids().eq(held.keys.kids()) {
            return Err(RollbackVerdict::Unavailable(format!(
                "{why}; the platform key was read again and is the same: {OTHER_PLATFORM_KEY}"
            )));
        }
        let trust = CheckpointTrust::of_keys(&keys);
        let page = [Due::new(held.tenant.clone(), trust, kept, held.in_database)];
        for (due, seen) in page.iter().zip(self.read(&page, reads)?) {
            let judged = judge_one(due, &seen, self.required)?;
            // No verified checkpoint now is no pass, also where no reference is required: the
            // sink answered one before that this node could not judge.
            let answered = matches!(&seen.newest, Newest::Verified(r) if r.seq >= first);
            if !answered || !matches!(self.remember(due, &seen, Ok(judged))?, Judged::Passed) {
                return Err(RollbackVerdict::Unavailable(format!(
                    "{why}; the platform key was read again, and the sink then gave no checkpoint \
                     at seq {first} or above that verifies under it: {OTHER_PLATFORM_KEY}"
                )));
            }
        }
        tracing::info!(
            "the platform chain's newest checkpoint in the sink is signed with a key made after \
             this node read its keys; the chain was judged under the keys as they are kept now"
        );
        Ok(())
    }

    /// The default chain's check: its newest checkpoint in the sink, under the keys the node
    /// trusts now and the dropped ones with a stored ceiling, against its rows, checkpoints,
    /// anchor, deliveries and the export cursors. Answers the reference's seq, and what the run
    /// reads the other chains with.
    fn judge_default(&self, when: When) -> Result<(Option<u64>, RollbackReads), RollbackVerdict> {
        // A node that started after a keys reload dropped a key, and has not led since, holds
        // none of the key: what it signed before is read under its stored ceiling.
        let rows = self.audit.rollback_reads();
        let own = rows.node_trust();
        let rows = rows.with_stored_ceilings();
        let mut seen = self.read_default(rows.map_err(|e| unread(&e))?);
        let settled = !matches!(seen.newest, Newest::Unverified { .. })
            && seen.delivered.is_ok()
            && seen.rows.newest_delivery_counts().map_err(|e| unread(&e))?;
        if !settled {
            // A start has read the keys a moment ago: only the ceilings are read then.
            let keys = self.issuer_keys_again.get().map_or_else(
                || Ok(seen.rows.node_trust().uncapped_keys()),
                |read| read(when),
            );
            seen = self.read_default_again(&own, seen, keys)?;
        }
        seen.judge(self.required)?;
        if let Newest::Unverified { seq, why, .. } = &seen.newest {
            tracing::warn!(
                seq,
                reason = %why,
                "the newest checkpoint of the default chain in the sink does not verify under a \
                 key this node trusts: no rollback reference is required, so the chain was \
                 checked by what the database holds alone"
            );
        }
        Ok((seen.newest.seq(), seen.rows))
    }

    /// Read what the check needs of the default chain with `rows`, its checkpoint in the sink
    /// under the trust `rows` has: a key under a ceiling vouches for one at or below it, as it
    /// does for a stored one.
    fn read_default(&self, rows: RollbackReads) -> DefaultSeen {
        let delivered = rows.delivered_through().map_err(|e| e.to_string());
        let hint = delivered.as_ref().ok().copied().flatten().unwrap_or(0);
        let answer = self.reference.as_ref().map(|r| r.newest(hint).into());
        let mut capped = false;
        let newest = Newest::judged_by(answer, |cp| {
            capped = rows.node_trust().verify_default(cp)?;
            Ok(())
        });
        let view = rows.rollback_view(newest.seq()).map_err(|e| e.to_string());
        DefaultSeen {
            newest,
            capped,
            delivered,
            view,
            rows,
        }
    }

    /// The default chain once more under the `[issuer]` keys `read` as they are kept now
    /// ([`FullCheck::read_issuer_keys_again_with`]), with the ceilings the database has of the
    /// keys they leave out: the trust a takeover puts in force. What `first` showed under the
    /// keys the node holds is never lost to them:
    ///
    /// - A rollback in `first` ends the run: one the database shows by itself, and, when
    ///   `first` could be judged, one the sink's checkpoint shows.
    /// - When `first` could not be judged (its checkpoint does not verify, or its deliveries
    ///   could not be read), the second read takes its place if the sink then answers with a
    ///   checkpoint that verifies, at the seq it showed before or above. A sink that showed none
    ///   the first time need show none now.
    /// - Otherwise `first` stands, and is judged as without a second read. The second read can
    ///   only fail the run: by a rollback, or by a delivery that the keys read now vouch for and
    ///   the sink's answer is behind. The other chains are read under the keys read now only
    ///   when these leave out no key of `own`, the ones the node held before the stored ceilings
    ///   were read, except one dropped with a stored ceiling.
    fn read_default_again(
        &self,
        own: &CheckpointTrust,
        first: DefaultSeen,
        read: Result<CheckpointKeys, String>,
    ) -> Result<DefaultSeen, RollbackVerdict> {
        if let Ok(view) = &first.view {
            judge_within(view)?;
        }
        let first_shown = match &first.newest {
            Newest::Verified(r) => Some((r.seq, &r.head_hash)),
            Newest::Unverified { seq, head_hash, .. } => Some((*seq, head_hash)),
            _ => None,
        };
        let shown = first_shown.map(|(seq, _)| seq);
        let judged = first.delivered.is_ok() && !matches!(first.newest, Newest::Unverified { .. });
        if judged {
            if let Err(rollback @ RollbackVerdict::Rollback(_)) = first.judge(self.required) {
                return Err(rollback);
            }
        }
        let held = first.rows.node_trust();
        let read = read.and_then(|keys| {
            attenuo_audit::AuditLog::listed_checkpoint_trust(&*self.audit, &keys)
                .map_err(|e| e.to_string())
        });
        let mut rows = first.rows;
        let why = match read {
            Err(e) => format!("the [issuer] keys could not be read again: {e}"),
            Ok(trust) if trust.kids().eq(held.kids()) && trust.ceilings().eq(held.ceilings()) => {
                "the [issuer] keys of this node's config are the ones it holds: check that it has \
                 the leader's key files, or its external signer's settings"
                    .to_owned()
            }
            Ok(trust) => {
                let mut second = self.read_default(self.audit.rollback_reads_under(trust));
                let verified = second.newest.seq();
                let reached = verified.is_some_and(|seq| shown.is_none_or(|at| seq >= at));
                if !judged && (reached || shown.is_none()) {
                    tracing::info!(
                        "the default chain's newest checkpoint or delivery is signed with a key \
                         this node did not hold: judging the chain under the [issuer] keys as \
                         they are kept now"
                    );
                    return Ok(second);
                }
                if let Err(rollback @ RollbackVerdict::Rollback(_)) = second.judge(self.required) {
                    return Err(rollback);
                }
                let why = match shown {
                    _ if reached => "the sink's newest checkpoint verifies under the [issuer] \
                                     keys as they are kept now too"
                        .to_owned(),
                    Some(at) => format!(
                        "under the [issuer] keys as they are kept now, the sink gave no \
                         checkpoint that verifies, at seq {at} or above"
                    ),
                    None => "under the [issuer] keys as they are kept now, the sink gave no \
                             checkpoint that verifies either"
                        .to_owned(),
                };
                if let Some((seq, head_hash)) = first_shown.filter(|_| !reached) {
                    second.newest = Newest::Unverified {
                        seq,
                        head_hash: head_hash.clone(),
                        why: why.clone(),
                    };
                }
                // Rows that none of these keys signed say nothing against keys that did, and
                // neither does a delivery the verified checkpoint covers.
                let ahead =
                    matches!(second.delivered, Ok(Some(d)) if shown.is_none_or(|at| d > at));
                if !judged || ahead || (reached && second.delivered.is_ok()) {
                    second.judge(false)?;
                }
                let now = second.rows.node_trust();
                let kept: Vec<_> = now.kids().collect();
                if reached && own.kids().all(|kid| kept.contains(&kid)) {
                    rows = second.rows;
                }
                why
            }
        };
        if judged {
            tracing::warn!(
                reason = %why,
                "the newest delivery row of the default chain does not count under the keys \
                 this node holds; the chain is judged under those keys, and the [issuer] keys as \
                 they are kept now showed nothing against it"
            );
        }
        let with = |e: String| format!("{e}; {why}");
        Ok(DefaultSeen {
            newest: match first.newest {
                Newest::Unverified {
                    seq,
                    head_hash,
                    why,
                } => Newest::Unverified {
                    seq,
                    head_hash,
                    why: with(why),
                },
                other => other,
            },
            delivered: first.delivered.map_err(with),
            capped: first.capped,
            view: first.view,
            rows,
        })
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

#[cfg(test)]
mod tests;

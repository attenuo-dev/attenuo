//! The leader fence on Postgres (ADR-0037 section 2; plan PR 7): one node leads and writes,
//! the others wait as standbys, and the database's epoch decides which.
//!
//! **Two rows** (version 1 of the schema): `cluster_epoch` names the epoch of the node that
//! leads, and only a takeover changes it; `cluster_lease` is the leader's lease, whose
//! `lease_until` is the database's time. The leader renews the lease on a connection of its
//! own, outside the pool ([`LeaderLease`]), and a renewal touches only `cluster_lease`, so it
//! never waits for a write: every write of the stores holds `cluster_epoch` `FOR SHARE` for its
//! transaction, which only a takeover waits for.
//!
//! **The rules** (ADR-0037 section 2):
//!
//! 1. *Renew.* `UPDATE cluster_lease SET lease_until = now() + ttl WHERE node_id = me AND
//!    epoch = mine`, in its own transaction with `synchronous_commit = on`. A renewal counts
//!    only when its `COMMIT` answered and the server sent no `WARNING` meanwhile (Postgres
//!    warns when a commit's wait for a synchronous standby was cancelled: "committed locally,
//!    but might not have been replicated"). An error, a missed deadline, a lost connection or
//!    such a warning: not renewed.
//! 2. *Take over.* Once `lease_until < now()` (the database's clock), in one transaction: the
//!    lease is read without a lock (a live lease: nothing more, so a standby's tick never
//!    holds up a renewal), locked and read again, given to this node with the epoch one more,
//!    then `cluster_epoch` is raised to it. The second statement waits for every write that holds the share lock, so a write
//!    of the old epoch commits before the takeover or is refused after it.
//! 3. *Fence every write.* The first statement of every write transaction of the stores is
//!    `SELECT cluster_fence($mine)`, which reads `cluster_epoch` at that epoch `FOR SHARE` as
//!    the schema's owner; false: [`AuditError::LeaderFenced`] and a rollback. The triggers check it again: an audit row
//!    or a head of another epoch than the leader's is refused.
//! 4. *Fence the enforcement reads.* The lease checks, approval-token signing, and the admin
//!    and export reads compare the epoch in the snapshot they read; another epoch:
//!    [`AuditError::NotLeader`].
//! 5. *Fence itself.* A node measures its lease on its own monotonic clock from the moment it
//!    sent the last renewal that was confirmed. With less than [`LeaderConfig::margin`] of the
//!    TTL left, its [`Fence`] stops answering: every write and fenced read of its stores is
//!    refused before it reaches the database. So a node stops before its lease can be taken,
//!    as long as its clock does not run slower than the database's by more than the margin.
//!    This is a second line, not the fence: rules 3 and 4 are.
//! 6. *Resume or step down.* A renewal that finds the lease still naming this node and its
//!    epoch resumes it (no one else led meanwhile). One that finds another node or epoch makes
//!    it a standby: its [`Fence`] holds no epoch from then on.
//!
//! The triggers (`triggers.sql`) keep the runtime role to these rules too: the epoch only
//! goes up by one, by a takeover of a lease that ran out, both rows name the same node and
//! epoch at every commit, and no lease runs more than 60 seconds past the database's clock.
//!
//! **What this module does not do** (the server's half, plan PR 7b): run the ticks on a
//! timer, end streams and answer `503 not_leader` at the self-fence, `/leaderz`, the pod
//! label, the takeover steps (reload, promotion record, DPoP fence, jobs), standbys' digests
//! and `GET /admin/cluster`.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::pool::{Deadline, PgConn};
use super::{get, Connector, PostgresConfig, Tx};
use crate::error::AuditError;

/// The longest lease a node may take: the triggers refuse a `lease_until` more than this past
/// the database's clock.
pub const MAX_LEADER_TTL: Duration = Duration::from_secs(60);

/// The default bound on the gap between a node's clock and the database's
/// ([`LeaderConfig::max_clock_skew`]): 2 seconds.
pub const DEFAULT_MAX_CLOCK_SKEW: Duration = Duration::from_secs(2);

/// The gap between this node's wall clock and the database's, measured in every lease
/// transaction: the database's `clock_timestamp()` less the middle of the local times
/// taken just before and just after the query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockSkew {
    /// The database's clock less this node's, in microseconds: positive when this node's
    /// clock is behind.
    pub micros: i64,
    /// How far off the measure may be: half the query's round trip, in microseconds.
    pub uncertainty_micros: i64,
}

impl ClockSkew {
    /// The gap in seconds (signed, as [`micros`](Self::micros)).
    pub fn seconds(&self) -> f64 {
        self.micros as f64 / 1e6
    }

    /// Whether the gap is surely more than `bound`: by more than the bound plus the
    /// measure's uncertainty. A slow round trip never counts against the node.
    pub fn exceeds(&self, bound: Duration) -> bool {
        let bound = i64::try_from(bound.as_micros()).unwrap_or(i64::MAX);
        self.micros.unsigned_abs() > bound.saturating_add(self.uncertainty_micros).unsigned_abs()
    }
}

/// How a node holds the leader lease (ADR-0037 section 2). Defaults: TTL 5 s, a renewal every
/// second, a self-fence margin of 1 s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaderConfig {
    /// The node's name, shown in `cluster_lease.node_id` with a random suffix of this process
    /// (`<name>/<32 hex digits>`), so that two processes never share an id. Printable ASCII,
    /// 1 to 64 bytes.
    pub node_name: String,
    /// How long a renewal or a takeover holds the lease, by the database's clock. At most
    /// [`MAX_LEADER_TTL`].
    pub ttl: Duration,
    /// How often the server ticks ([`LeaderLease::tick`]); used here only to check that a
    /// renewal fits in the lease before the self-fence.
    pub renew_every: Duration,
    /// The self-fence margin: a node stops acting this long before its lease runs out by
    /// its own clock, measured from the moment it sent its last confirmed renewal.
    pub margin: Duration,
    /// The largest gap between this node's clock and the database's at which it takes the
    /// lease over ([`ClockSkew::exceeds`]). A leader whose clock drifts past it keeps
    /// leading: the lease runs on the database's clock and on this process's monotonic
    /// clock, and the server logs the gap loudly. Default [`DEFAULT_MAX_CLOCK_SKEW`].
    pub max_clock_skew: Duration,
}

impl LeaderConfig {
    /// `node_name` with the defaults.
    pub fn new(node_name: impl Into<String>) -> Self {
        Self {
            node_name: node_name.into(),
            ttl: Duration::from_secs(5),
            renew_every: Duration::from_secs(1),
            margin: Duration::from_secs(1),
            max_clock_skew: DEFAULT_MAX_CLOCK_SKEW,
        }
    }

    fn check(&self) -> Result<(), AuditError> {
        let refuse = |why: &str| Err(AuditError::Storage(format!("leader config: {why}")));
        let name = &self.node_name;
        if name.is_empty() || name.len() > 64 || !name.bytes().all(|b| (0x21..0x7f).contains(&b)) {
            return refuse("`node_name` is 1 to 64 printable ASCII bytes, without spaces");
        }
        if self.ttl > MAX_LEADER_TTL || self.ttl < Duration::from_millis(10) {
            return refuse("`ttl` is 10 ms to 60 s");
        }
        if self.margin < Duration::from_millis(1) || self.margin >= self.ttl {
            return refuse("`margin` is at least 1 ms and less than `ttl`");
        }
        if self.max_clock_skew < Duration::from_millis(1) || self.max_clock_skew > MAX_LEADER_TTL {
            return refuse("`max_clock_skew` is 1 ms to 60 s");
        }
        if self.renew_every < Duration::from_millis(1) || self.renew_every >= self.ttl - self.margin
        {
            return refuse(
                "`renew_every` is at least 1 ms and less than `ttl` minus `margin`, so a \
                 renewal comes before the self-fence",
            );
        }
        Ok(())
    }

    /// The deadline of one tick, and the server-side timeouts of its transaction (three
    /// quarters of it, so the server usually ends a stuck statement before the client gives
    /// up on the connection): a renewal confirmed later than this is of no use, the node has
    /// fenced itself by then.
    fn budget(&self) -> Duration {
        self.ttl - self.margin
    }
}

#[derive(Debug, Default)]
struct FenceState {
    /// The epoch this node leads with, while it holds one.
    epoch: Option<i64>,
    /// Until when it may act on it (its last confirmed renewal plus the TTL, less the margin).
    until: Option<Instant>,
    /// Tests: act on `epoch` with no time limit.
    #[cfg(any(test, feature = "testing"))]
    pinned: bool,
    /// Whether the stores act only inside a [`FenceScope`] the admission allows
    /// ([`Fence::require_admission`]).
    admission_required: bool,
    /// What the server let act at the epoch held, as the node takes over: cleared with the
    /// epoch, and by an epoch that changes.
    admission: Option<Admission>,
    /// Tests: the admission the last deposition cleared, which [`Fence::pin_for_tests`]
    /// gives back at the same epoch (a node whose clock stopped has not noticed it).
    #[cfg(any(test, feature = "testing"))]
    stash: Option<Admission>,
}

/// What a node lets act at one epoch, as its takeover goes (see [`Fence::require_admission`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Admission {
    epoch: i64,
    /// The server's term of that epoch: one count per time the node entered it.
    term: u64,
    /// The takeover attempt in that term: a failed attempt's work is refused in the next.
    attempt: u64,
    phase: Phase,
}

/// How far a takeover went, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Phase {
    /// The takeover's own work runs ([`FenceScope::Takeover`]).
    Takeover,
    /// The keys are reloaded: the store's own threads (the checkpoint signer and the drain)
    /// may run too ([`FenceScope::Background`]).
    Background,
    /// The takeover is done: requests and jobs of the term act ([`FenceScope::Term`]).
    Serving,
}

/// Who acts on a store, set for the current thread by [`FenceScope::run`]: what a [`Fence`]
/// that [requires admission](Fence::require_admission) checks before every write and fenced
/// read. A store call with no scope is refused on such a fence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FenceScope {
    /// A request or a job admitted while the node served at `epoch` in `term`: it acts only
    /// while that is still the pair admitted, so work admitted before a takeover never acts
    /// after it.
    Term {
        /// The server's term.
        term: u64,
        /// The epoch of that term.
        epoch: u64,
    },
    /// The takeover of `epoch` in `term`, before the node serves: its reload of the files
    /// and their records. Each attempt has its own number, so the work of an attempt that
    /// failed (a step cut off at its time limit) acts in no later one.
    Takeover {
        /// The server's term.
        term: u64,
        /// The epoch taken over.
        epoch: u64,
        /// The attempt.
        attempt: u64,
    },
    /// The store's own threads (the checkpoint signer, the drain): they act once the
    /// takeover of the epoch held has reloaded its keys.
    Background,
    /// The server's own threads (notice delivery, approval expiry, audit export): they act
    /// only while the node serves a term whose takeover is done, whichever term that is.
    /// Each statement is checked, so none acts before a new term's reload has finished.
    Serving,
}

thread_local! {
    static SCOPE: std::cell::Cell<Option<FenceScope>> = const { std::cell::Cell::new(None) };
}

impl FenceScope {
    /// Run `f` on this thread under this scope (the scope before comes back after, also
    /// when `f` panics).
    pub fn run<R>(self, f: impl FnOnce() -> R) -> R {
        Self::enter(Some(self), f)
    }

    /// Run `f` on this thread under no scope (the scope before comes back after).
    pub fn without<R>(f: impl FnOnce() -> R) -> R {
        Self::enter(None, f)
    }

    fn enter<R>(scope: Option<Self>, f: impl FnOnce() -> R) -> R {
        struct Restore(Option<FenceScope>);
        impl Drop for Restore {
            fn drop(&mut self) {
                SCOPE.with(|s| s.set(self.0));
            }
        }
        let _restore = Restore(SCOPE.with(|s| s.replace(scope)));
        f()
    }

    /// The scope of this thread, if any.
    pub fn current() -> Option<Self> {
        SCOPE.with(std::cell::Cell::get)
    }
}

/// What the stores of one node share with its [`LeaderLease`]: the epoch the node leads with,
/// and until when it may act on it. Every write of a [`PostgresLeaseStore`] or
/// [`PostgresAudit`] opened with it is fenced with that epoch, and every fenced read compares
/// it; without one, or past the self-fence, they are refused before they reach the database.
///
/// [`PostgresLeaseStore`]: super::PostgresLeaseStore
/// [`PostgresAudit`]: super::PostgresAudit
#[derive(Clone, Default)]
pub struct Fence(Arc<Mutex<FenceState>>);

impl std::fmt::Debug for Fence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fence")
            .field("epoch", &self.epoch())
            .finish_non_exhaustive()
    }
}

impl Fence {
    /// A fence that holds no epoch: every write and fenced read is refused until a
    /// [`LeaderLease`] made with it leads.
    pub fn new() -> Self {
        Self::default()
    }

    fn state(&self) -> std::sync::MutexGuard<'_, FenceState> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The epoch the node may act on now: it leads, and its self-fence has not come.
    pub fn epoch(&self) -> Option<u64> {
        self.acting().ok().and_then(|e| u64::try_from(e).ok())
    }

    /// The epoch the fence holds, acting or not (past its self-fence): what a refusal names.
    pub fn held_epoch(&self) -> Option<u64> {
        self.state().epoch.and_then(|e| u64::try_from(e).ok())
    }

    /// Whether the node may act now ([`epoch`](Self::epoch) is `Some`).
    pub fn is_leading(&self) -> bool {
        self.acting().is_ok()
    }

    /// How long the node may still act, if it may now.
    pub fn time_left(&self) -> Option<Duration> {
        let s = self.state();
        s.epoch?;
        #[cfg(any(test, feature = "testing"))]
        if s.pinned {
            return Some(Duration::MAX);
        }
        let left = s.until?.checked_duration_since(Instant::now())?;
        (!left.is_zero()).then_some(left)
    }

    /// The epoch to act on now, or, refused, the epoch held (`None` when none is).
    pub(crate) fn acting(&self) -> Result<i64, Option<i64>> {
        Self::acting_in(&self.state())
    }

    fn acting_in(s: &FenceState) -> Result<i64, Option<i64>> {
        let Some(epoch) = s.epoch else {
            return Err(None);
        };
        #[cfg(any(test, feature = "testing"))]
        if s.pinned {
            return Ok(epoch);
        }
        match s.until {
            Some(until) if Instant::now() < until => Ok(epoch),
            _ => Err(Some(epoch)),
        }
    }

    /// The epoch a store statement acts on, on this thread: [`acting`](Self::acting), and,
    /// when the fence [requires admission](Self::require_admission), only inside a
    /// [`FenceScope`] the admission allows. Every write and fenced read of the stores asks
    /// this before it reaches the database.
    pub(crate) fn acting_here(&self) -> Result<i64, Option<i64>> {
        let s = self.state();
        let epoch = Self::acting_in(&s)?;
        if !s.admission_required {
            return Ok(epoch);
        }
        if Self::scope_allowed(&s, epoch, FenceScope::current()) {
            Ok(epoch)
        } else {
            Err(Some(epoch))
        }
    }

    /// Whether the admission of the epoch held still allows this thread's [`FenceScope`]
    /// (always, when the fence does not require admission): asked again just before a write
    /// commits, so that work whose term, or takeover attempt, was withdrawn while its
    /// transaction ran (a step cut off at its time limit that waited for a lock) commits
    /// nothing. The self-fence's clock is not looked at here (the epoch row's lock is).
    pub(crate) fn admitted_here(&self) -> bool {
        let s = self.state();
        if !s.admission_required {
            return true;
        }
        s.epoch
            .is_some_and(|epoch| Self::scope_allowed(&s, epoch, FenceScope::current()))
    }

    /// When the fence [requires admission](Self::require_admission) and the calling thread's
    /// [`FenceScope`] is not one it allows, the epoch held (as [`acting_here`](Self::acting_here)
    /// refuses); else `None`. For a call that hands its work to the store's own threads (a
    /// wait for the signer's pass), so that a caller outside its admitted term is refused
    /// there too.
    pub(crate) fn scope_refusal(&self) -> Option<Option<i64>> {
        if !self.state().admission_required {
            return None;
        }
        self.acting_here().err()
    }

    fn scope_allowed(s: &FenceState, epoch: i64, scope: Option<FenceScope>) -> bool {
        let Some(a) = s.admission.filter(|a| a.epoch == epoch) else {
            return false;
        };
        let same = |term: u64, e: u64| a.term == term && i64::try_from(e).ok() == Some(epoch);
        match scope {
            None => false,
            Some(FenceScope::Term { term, epoch: e }) => same(term, e) && a.phase == Phase::Serving,
            Some(FenceScope::Takeover {
                term,
                epoch: e,
                attempt,
            }) => same(term, e) && a.attempt == attempt && a.phase < Phase::Serving,
            Some(FenceScope::Background) => a.phase >= Phase::Background,
            Some(FenceScope::Serving) => a.phase == Phase::Serving,
        }
    }

    /// From now on, a store statement acts only inside a [`FenceScope`] that the admission of
    /// the epoch held allows ([`begin_takeover`](Self::begin_takeover),
    /// [`open_background`](Self::open_background), [`admit`](Self::admit)); with no scope it
    /// is refused as a statement of a node that does not lead is. The server sets this, so
    /// that nothing acts at an epoch before its takeover is done, and nothing admitted in one
    /// term acts in another (ADR-0037 section 2). Without it (the default) the fence answers
    /// as before.
    pub fn require_admission(&self) {
        self.state().admission_required = true;
    }

    /// Whether the store's own threads may act now ([`FenceScope::Background`]): the
    /// node leads, and the takeover of its epoch reloaded its keys (always, when the fence
    /// does not require admission).
    pub fn background_allowed(&self) -> bool {
        let s = self.state();
        match Self::acting_in(&s) {
            Ok(epoch) => {
                !s.admission_required
                    || Self::scope_allowed(&s, epoch, Some(FenceScope::Background))
            }
            Err(_) => false,
        }
    }

    /// Attempt `attempt` of the takeover of `epoch` in `term` begins: [`FenceScope::Takeover`]
    /// of that attempt may act, and that of any other attempt no more. False, and nothing
    /// changes, when the fence does not hold `epoch`.
    pub fn begin_takeover(&self, epoch: u64, term: u64, attempt: u64) -> bool {
        self.move_to(epoch, term, attempt, Phase::Takeover)
    }

    /// That attempt has reloaded its keys: the store's own threads may act too. False when
    /// the fence does not hold `epoch`, or that attempt is not under way.
    pub fn open_background(&self, epoch: u64, term: u64, attempt: u64) -> bool {
        self.move_to(epoch, term, attempt, Phase::Background)
    }

    /// That attempt is done: [`FenceScope::Term`] of (`epoch`, `term`) acts, and the
    /// takeover's own scope no more. False when the fence does not hold `epoch`, or that
    /// attempt is not under way.
    pub fn admit(&self, epoch: u64, term: u64, attempt: u64) -> bool {
        self.move_to(epoch, term, attempt, Phase::Serving)
    }

    /// Nothing is admitted any more (a failed takeover, a step down).
    pub fn withdraw(&self) {
        self.state().admission = None;
    }

    /// The (epoch, term) admitted to serve, if any, while the fence holds that epoch.
    pub fn admitted(&self) -> Option<(u64, u64)> {
        let s = self.state();
        let a = s.admission.filter(|a| a.phase == Phase::Serving)?;
        (s.epoch == Some(a.epoch)).then(|| (u64::try_from(a.epoch).unwrap_or(0), a.term))
    }

    fn move_to(&self, epoch: u64, term: u64, attempt: u64, phase: Phase) -> bool {
        let mut s = self.state();
        let Ok(epoch) = i64::try_from(epoch) else {
            return false;
        };
        if s.epoch != Some(epoch) {
            return false;
        }
        let ok = match (s.admission, phase) {
            (_, Phase::Takeover) => true,
            (Some(a), _) => {
                a.epoch == epoch && a.term == term && a.attempt == attempt && a.phase < phase
            }
            (None, _) => false,
        };
        if ok {
            s.admission = Some(Admission {
                epoch,
                term,
                attempt,
                phase,
            });
        }
        ok
    }

    /// Lead with `epoch` until `until`.
    fn set(&self, epoch: i64, until: Instant) {
        let mut s = self.state();
        if s.epoch != Some(epoch) {
            s.admission = None;
        }
        s.epoch = Some(epoch);
        s.until = Some(until);
    }

    /// Hold no epoch.
    fn clear(&self) {
        let mut s = self.state();
        s.epoch = None;
        s.until = None;
        s.admission = None;
        #[cfg(any(test, feature = "testing"))]
        {
            s.pinned = false;
        }
    }

    /// The database's epoch is not `epoch` (a fenced statement found another): hold no epoch
    /// from now on, if `epoch` is still the one held. Epochs only grow, so this node cannot
    /// lead at `epoch` again.
    pub(crate) fn deposed(&self, epoch: i64) {
        let mut s = self.state();
        if s.epoch == Some(epoch) {
            s.epoch = None;
            s.until = None;
            #[cfg(any(test, feature = "testing"))]
            {
                s.stash = s.admission;
            }
            s.admission = None;
            #[cfg(any(test, feature = "testing"))]
            {
                s.pinned = false;
            }
        }
    }

    /// Tests: until when the node may act, as set by its last confirmed renewal or takeover.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn until_for_tests(&self) -> Option<Instant> {
        self.state().until
    }

    /// Tests: act on `epoch` with no time limit, as a node whose clock stopped would (a VM
    /// paused). The database's fence still decides.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn pin_for_tests(&self, epoch: u64) {
        let mut s = self.state();
        let e = i64::try_from(epoch).ok();
        if s.epoch != e {
            s.admission = s.stash.filter(|a| Some(a.epoch) == e);
        }
        s.epoch = e;
        s.until = None;
        s.pinned = true;
    }
}

/// What a [`LeaderLease::tick`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaderRole {
    /// This node leads at `epoch`: it renewed its lease or took it over, and may act until
    /// its self-fence ([`Fence::time_left`]).
    Leader {
        /// The epoch.
        epoch: u64,
    },
    /// Another node holds a lease that has not run out (or nobody ever held one and this
    /// node did not take it: it was taken meanwhile).
    Standby {
        /// The node the lease names, if any.
        leader: Option<String>,
        /// The epoch it names.
        epoch: u64,
    },
}

/// The lease row as read.
struct LeaseRow {
    node_id: Option<String>,
    epoch: i64,
    expired: bool,
}

/// A node's hold on the leader lease (see the module docs), on a connection of its own
/// outside the pool, opened again after it breaks. Not thread-safe by itself: one thread
/// ticks it (the server's timer, plan PR 7b); the [`Fence`] it hands out is what the stores
/// share.
pub struct LeaderLease {
    connector: Connector,
    config: LeaderConfig,
    node_id: String,
    conn: Option<PgConn>,
    fence: Fence,
    /// The epoch the lease row named this node with at its last confirmed renewal or
    /// takeover, kept across failed renewals (rule 6: a renewal later may resume it).
    epoch: Option<i64>,
    /// When the last confirmed renewal or takeover was sent.
    last_sent: Option<Instant>,
    #[cfg(any(test, feature = "testing"))]
    warn_next: bool,
    /// Tests: run once in the next takeover attempt, right after its probe of the lease.
    #[cfg(any(test, feature = "testing"))]
    after_probe: Option<Box<dyn FnOnce() + Send>>,
    /// Tests: run once at the start of the next renewal, before its transaction.
    #[cfg(any(test, feature = "testing"))]
    before_renewal: Option<Box<dyn FnOnce() + Send>>,
    /// The last measure of the clock gap ([`clock_skew`](Self::clock_skew)).
    skew: Option<ClockSkew>,
    /// Takeovers this node did not try because its clock was too far off.
    skew_refusals: u64,
    /// Tests: added to this node's clock in the measure, in microseconds.
    #[cfg(any(test, feature = "testing"))]
    clock_offset: i64,
}

impl std::fmt::Debug for LeaderLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeaderLease")
            .field("node_id", &self.node_id)
            .field("epoch", &self.epoch)
            .field("fence", &self.fence)
            .finish_non_exhaustive()
    }
}

/// Whether a session at `client_min_messages = level` is sent `WARNING`s.
fn warnings_reach_the_client(level: &str) -> bool {
    matches!(
        level.to_ascii_lowercase().as_str(),
        "debug5"
            | "debug4"
            | "debug3"
            | "debug2"
            | "debug1"
            | "debug"
            | "log"
            | "notice"
            | "warning"
    )
}

/// `d` in whole milliseconds, at least 1, as Postgres takes a timeout.
fn ms(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX).max(1)
}

impl LeaderLease {
    /// A lease holder for this process on the database of `config`, with a [`Fence`] of its
    /// own ([`fence`](Self::fence)): give it to the stores this node opens. It holds nothing
    /// until a [`tick`](Self::tick) or [`try_take_over`](Self::try_take_over) wins the lease.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] for a config this crate refuses.
    pub fn new(config: &PostgresConfig, leader: LeaderConfig) -> Result<Self, AuditError> {
        leader.check()?;
        let connector = Connector::new(config)?;
        let suffix = {
            use ring::rand::SecureRandom;
            let mut b = [0u8; 16];
            ring::rand::SystemRandom::new()
                .fill(&mut b)
                .map_err(|_| AuditError::Storage("could not generate a node id".into()))?;
            hex::encode(b)
        };
        Ok(Self {
            connector,
            node_id: format!("{}/{suffix}", leader.node_name),
            config: leader,
            conn: None,
            fence: Fence::new(),
            epoch: None,
            last_sent: None,
            #[cfg(any(test, feature = "testing"))]
            warn_next: false,
            #[cfg(any(test, feature = "testing"))]
            after_probe: None,
            #[cfg(any(test, feature = "testing"))]
            before_renewal: None,
            skew: None,
            skew_refusals: 0,
            #[cfg(any(test, feature = "testing"))]
            clock_offset: 0,
        })
    }

    /// This process's id in `cluster_lease.node_id`.
    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    /// The fence the stores of this node share.
    pub fn fence(&self) -> Fence {
        self.fence.clone()
    }

    /// The config.
    pub fn config(&self) -> &LeaderConfig {
        &self.config
    }

    /// The gap between this node's clock and the database's at the last lease transaction
    /// that measured it, if any did.
    pub fn clock_skew(&self) -> Option<ClockSkew> {
        self.skew
    }

    /// How many takeovers this node did not try because its clock was further from the
    /// database's than [`LeaderConfig::max_clock_skew`].
    pub fn skew_refusals(&self) -> u64 {
        self.skew_refusals
    }

    /// When the last confirmed renewal or takeover was sent, on this process's clock.
    pub fn last_renewed(&self) -> Option<Instant> {
        self.last_sent
    }

    /// One tick of the server's timer: renew the lease while this node holds an epoch (rule
    /// 1; rule 6 when it finds another node), else take it over when it ran out (rule 2).
    ///
    /// # Errors
    ///
    /// A renewal or takeover that could not be confirmed (an error, a missed deadline, a lost
    /// connection, a `WARNING` such as the not-replicated one): nothing is extended, and the
    /// [`Fence`] runs out at its self-fence unless a later tick succeeds.
    pub fn tick(&mut self) -> Result<LeaderRole, AuditError> {
        if self.epoch.is_some() {
            if let Some(epoch) = self.renew()? {
                return Ok(LeaderRole::Leader { epoch });
            }
        }
        self.try_take_over()
    }

    /// The open connection, opened again when it broke.
    fn conn(&mut self) -> Result<&mut PgConn, AuditError> {
        if self.conn.as_ref().is_some_and(|c| !c.usable(Duration::MAX)) {
            self.conn = None;
        }
        if self.conn.is_none() {
            self.conn = Some(self.connector.connect()?);
        }
        Ok(self.conn.as_mut().expect("opened above"))
    }

    /// Run `f` in one `READ COMMITTED` transaction with `synchronous_commit = on` on the
    /// lease's connection, under the tick's deadline. `f` answers whether to commit. The
    /// answer is `Ok` only when the commit (or rollback) answered and no `WARNING` came
    /// during the transaction; on any failure the connection is dropped.
    fn transaction<R>(
        &mut self,
        f: impl FnOnce(&mut Tx<'_>, &str, i64, ClockSkew) -> Result<(bool, R), AuditError>,
    ) -> Result<R, AuditError> {
        let budget = self.config.budget();
        let server = ms(budget * 3 / 4);
        let ttl = ms(self.config.ttl);
        let node_id = self.node_id.clone();
        #[cfg(any(test, feature = "testing"))]
        let warn = std::mem::take(&mut self.warn_next);
        #[cfg(any(test, feature = "testing"))]
        let offset = self.clock_offset;
        #[cfg(not(any(test, feature = "testing")))]
        let offset = 0i64;
        let mut measured = None;
        let conn = self.conn()?;
        let before = conn.warnings();
        let deadline = Deadline::after(budget);
        let mut tx = Tx {
            conn,
            deadline,
            schema: "",
            open: true,
            epoch: None,
        };
        let out: Result<R, AuditError> = (|| {
            // `client_min_messages` first: a role or database set to `error` would keep the
            // server's warnings (the not-replicated one among them) from this connection, and
            // a renewal would count that should not.
            tx.batch(&format!(
                "BEGIN ISOLATION LEVEL READ COMMITTED; SET LOCAL client_min_messages = warning; \
                 SET LOCAL lock_timeout = {server}; \
                 SET LOCAL statement_timeout = {server}; \
                 SET LOCAL idle_in_transaction_session_timeout = {server}; \
                 SET LOCAL synchronous_commit = on"
            ))?;
            // The clock gap, on the same round trip budget: one short query.
            let local = || -> i64 {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX))
                    .unwrap_or(0);
                now.saturating_add(offset)
            };
            let before = local();
            let db: i64 = get(
                &tx.query_one(
                    "SELECT (extract(epoch FROM clock_timestamp()) * 1000000)::bigint",
                    &[],
                )?,
                0,
            )?;
            let after = local();
            let half = (after.saturating_sub(before) / 2).max(0);
            let skew = ClockSkew {
                micros: db.saturating_sub(before.saturating_add(half)),
                uncertainty_micros: half,
            };
            measured = Some(skew);
            let (commit, r) = f(&mut tx, &node_id, ttl, skew)?;
            #[cfg(any(test, feature = "testing"))]
            if warn {
                tx.batch(
                    "DO $w$ BEGIN RAISE WARNING 'attenuo test: a warning in a renewal'; END $w$",
                )?;
            }
            // Still in force at the commit: nothing in the transaction raised it.
            let level: String = get(&tx.query_one("SHOW client_min_messages", &[])?, 0)?;
            if !warnings_reach_the_client(&level) {
                return Err(AuditError::Storage(format!(
                    "the leader lease was not confirmed: the session's client_min_messages is \
                     {level}, which hides the server's warnings"
                )));
            }
            tx.batch(if commit { "COMMIT" } else { "ROLLBACK" })?;
            tx.open = false;
            Ok(r)
        })();
        let failed = out.is_err() || tx.open;
        if tx.open {
            let _ = tx.batch("ROLLBACK");
            tx.open = false;
        }
        let warned = tx.conn.warnings() > before;
        if failed || warned {
            tx.conn.poison();
            drop(tx);
            self.conn = None;
        } else {
            drop(tx);
        }
        if measured.is_some() {
            self.skew = measured;
        }
        let r = out?;
        if warned {
            return Err(AuditError::Storage(
                "the leader lease was not confirmed: the server sent a warning with its commit \
                 (a commit not replicated to a synchronous standby is one)"
                    .into(),
            ));
        }
        Ok(r)
    }

    /// Renew the lease (rule 1). `Some(epoch)` when renewed: the [`Fence`] may act until the
    /// send time plus the TTL, less the margin. `None` when the lease names another node or
    /// epoch: this node is a standby from now on (rule 6), its fence holds no epoch.
    ///
    /// # Errors
    ///
    /// Not renewed (see [`tick`](Self::tick)). The fence is left as it was: it runs out at its
    /// self-fence.
    pub fn renew(&mut self) -> Result<Option<u64>, AuditError> {
        let Some(epoch) = self.epoch else {
            return Ok(None);
        };
        #[cfg(any(test, feature = "testing"))]
        if let Some(hook) = self.before_renewal.take() {
            hook();
        }
        let sent = Instant::now();
        let renewed = self.transaction(|tx, me, ttl, _| {
            let n = tx.execute(
                "UPDATE cluster_lease SET lease_until = now() + $3::bigint * interval '1 \
                 millisecond' WHERE id = 1 AND node_id = $1 AND epoch = $2",
                &[&me, &epoch, &ttl],
            )?;
            Ok((n == 1, n == 1))
        })?;
        if !renewed {
            self.epoch = None;
            self.fence.clear();
            return Ok(None);
        }
        self.confirmed(epoch, sent);
        Ok(u64::try_from(epoch).ok())
    }

    fn confirmed(&mut self, epoch: i64, sent: Instant) {
        self.epoch = Some(epoch);
        self.last_sent = Some(sent);
        self.fence
            .set(epoch, sent + (self.config.ttl - self.config.margin));
    }

    /// Take the lease over if it ran out by the database's clock (rule 2), or adopt it if it
    /// names this process already (a takeover whose answer was lost); then lead.
    ///
    /// # Errors
    ///
    /// Not confirmed (see [`tick`](Self::tick)); this node holds no epoch then.
    pub fn try_take_over(&mut self) -> Result<LeaderRole, AuditError> {
        let sent = Instant::now();
        #[cfg(any(test, feature = "testing"))]
        let probed = self.after_probe.take();
        let bound = self.config.max_clock_skew;
        let mut refused = false;
        let out = self.transaction(|tx, me, ttl, skew| {
            let read = |tx: &mut Tx<'_>, sql: &'static str| -> Result<LeaseRow, AuditError> {
                let row = tx.query_one(sql, &[])?;
                Ok(LeaseRow {
                    node_id: get(&row, 0)?,
                    epoch: get(&row, 1)?,
                    expired: get(&row, 2)?,
                })
            };
            // A probe without a row lock first: a standby that finds a live lease (every tick
            // of every standby) must not lock the row, or a leader's renewal would wait for it.
            let row = read(
                tx,
                "SELECT node_id, epoch, lease_until < now() FROM cluster_lease WHERE id = 1",
            )?;
            #[cfg(any(test, feature = "testing"))]
            if let Some(hook) = probed {
                hook();
            }
            if row.node_id.as_deref() == Some(me) || !row.expired {
                return Ok((false, Err(row)));
            }
            // A node whose clock is too far from the database's does not take over: as a
            // leader it would judge token, lease and approval expiry by a wrong clock.
            if skew.exceeds(bound) {
                refused = true;
                return Ok((false, Err(row)));
            }
            // It looks run out: lock it and look again.
            let row = read(
                tx,
                "SELECT node_id, epoch, lease_until < now() FROM cluster_lease WHERE id = 1 \
                 FOR UPDATE",
            )?;
            if row.node_id.as_deref() == Some(me) || !row.expired {
                return Ok((false, Err(row)));
            }
            let epoch: i64 = get(
                &tx.query_one(
                    "UPDATE cluster_lease SET node_id = $1, epoch = epoch + 1, \
                     lease_until = now() + $2::bigint * interval '1 millisecond' \
                     WHERE id = 1 AND lease_until < now() RETURNING epoch",
                    &[&me, &ttl],
                )?,
                0,
            )?;
            // Waits for every write that holds the epoch `FOR SHARE`.
            let n = tx.execute(
                "UPDATE cluster_epoch SET epoch = $1::bigint, node_id = $2 \
                 WHERE id = 1 AND epoch = $1::bigint - 1",
                &[&epoch, &me],
            )?;
            if n != 1 {
                return Err(AuditError::Storage(
                    "the leader epoch does not follow the lease's: the takeover is rolled back"
                        .into(),
                ));
            }
            Ok((true, Ok(epoch)))
        });
        if refused {
            self.skew_refusals += 1;
        }
        match out {
            Ok(Ok(epoch)) => {
                self.confirmed(epoch, sent);
                Ok(LeaderRole::Leader {
                    epoch: u64::try_from(epoch).unwrap_or(0),
                })
            }
            Ok(Err(row)) if row.node_id.as_deref() == Some(self.node_id.as_str()) => {
                // Ours already: a takeover whose answer was lost, or a renewal that failed.
                // Confirm it with a renewal before acting on it.
                self.epoch = Some(row.epoch);
                match self.renew()? {
                    Some(epoch) => Ok(LeaderRole::Leader { epoch }),
                    None => Ok(LeaderRole::Standby {
                        leader: None,
                        epoch: u64::try_from(row.epoch).unwrap_or(0),
                    }),
                }
            }
            Ok(Err(row)) => {
                self.epoch = None;
                self.fence.clear();
                Ok(LeaderRole::Standby {
                    leader: row.node_id,
                    epoch: u64::try_from(row.epoch).unwrap_or(0),
                })
            }
            Err(e) => {
                self.epoch = None;
                self.fence.clear();
                Err(e)
            }
        }
    }

    /// As [`tick`](Self::tick), but it never takes the lease over: it renews the lease when
    /// this node leads, and otherwise only reads who holds it, without a row lock. For a node
    /// that must not lead for a while (its takeover reload failed, and it waits before it
    /// tries again), so a standby stays a standby.
    ///
    /// # Errors
    ///
    /// Not confirmed (see [`tick`](Self::tick)); this node holds no epoch then.
    pub fn observe(&mut self) -> Result<LeaderRole, AuditError> {
        if self.epoch.is_some() {
            if let Some(epoch) = self.renew()? {
                return Ok(LeaderRole::Leader { epoch });
            }
        }
        self.epoch = None;
        self.fence.clear();
        let (leader, epoch) = self.transaction(|tx, _, _, _| {
            let row = tx.query_one("SELECT node_id, epoch FROM cluster_lease WHERE id = 1", &[])?;
            let leader: Option<String> = get(&row, 0)?;
            let epoch: i64 = get(&row, 1)?;
            Ok((false, (leader, epoch)))
        })?;
        Ok(LeaderRole::Standby {
            leader,
            epoch: u64::try_from(epoch).unwrap_or(0),
        })
    }

    /// Stop leading: the fence holds no epoch from now on, then the lease is let go
    /// (`lease_until` set in the past), so a standby can take over at its next tick without
    /// waiting for the TTL. A write already past the fence still commits, before the
    /// takeover (it holds the share lock the takeover waits for).
    ///
    /// # Errors
    ///
    /// The release could not be confirmed: the fence holds no epoch all the same, and the
    /// lease runs out at its TTL.
    pub fn step_down(&mut self) -> Result<(), AuditError> {
        self.fence.clear();
        let Some(epoch) = self.epoch.take() else {
            return Ok(());
        };
        self.transaction(|tx, me, _, _| {
            tx.execute(
                "UPDATE cluster_lease SET lease_until = '-infinity' \
                 WHERE id = 1 AND node_id = $1 AND epoch = $2",
                &[&me, &epoch],
            )?;
            Ok((true, ()))
        })
    }

    /// Tests: the backend process id of the lease's connection (opened if needed).
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn backend_pid(&mut self) -> Result<i32, AuditError> {
        let deadline = Deadline::after(self.config.budget());
        let conn = self.conn()?;
        let rows = conn.query("SELECT pg_backend_pid()", &[], deadline)?;
        rows.first()
            .ok_or_else(|| AuditError::Storage("no pid".into()))
            .and_then(|r| get(r, 0))
    }

    /// Tests: the next renewal or takeover gets a `WARNING` from the server in its
    /// transaction, before its `COMMIT`, as a commit whose wait for a synchronous standby was
    /// cancelled does.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn warn_on_next_transaction(&mut self) {
        self.warn_next = true;
    }

    /// Tests: add `offset` (positive or negative) to this node's clock wherever the lease
    /// measures the clock gap, as a node whose clock is off would.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn set_clock_offset_for_tests(&mut self, offset: std::time::Duration, ahead: bool) {
        let m = i64::try_from(offset.as_micros()).unwrap_or(i64::MAX);
        self.clock_offset = if ahead { m } else { -m };
    }

    /// Tests: run `f` once in the next takeover attempt, right after its first read of the
    /// lease, with its transaction open.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn after_next_probe(&mut self, f: impl FnOnce() + Send + 'static) {
        self.after_probe = Some(Box::new(f));
    }

    /// Tests: run `f` once at the start of the next renewal, before its transaction begins
    /// (a renewal in flight that has not reached the database yet).
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn before_next_renewal(&mut self, f: impl FnOnce() + Send + 'static) {
        self.before_renewal = Some(Box::new(f));
    }
}

/// Tests: lead `config`'s database at once and for good: take the lease over (it must have
/// run out, as on a fresh schema), and pin the fence ([`Fence::pin_for_tests`]) so that it
/// never fences itself. The lease row runs out after its TTL; nothing renews it.
///
/// # Errors
///
/// What the takeover fails with, or [`AuditError::Storage`] when another node leads.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub fn lead_for_tests(config: &PostgresConfig) -> Result<Fence, AuditError> {
    let mut lease = LeaderLease::new(config, LeaderConfig::new("test"))?;
    match lease.try_take_over()? {
        LeaderRole::Leader { epoch } => {
            let fence = lease.fence();
            fence.pin_for_tests(epoch);
            Ok(fence)
        }
        LeaderRole::Standby { leader, .. } => Err(AuditError::Storage(format!(
            "another node leads: {leader:?}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clock_gap_counts_only_past_the_bound_plus_the_uncertainty() {
        let bound = Duration::from_secs(2);
        let gap = |micros, uncertainty_micros| ClockSkew {
            micros,
            uncertainty_micros,
        };
        assert!(!gap(2_000_000, 0).exceeds(bound));
        assert!(gap(2_000_001, 0).exceeds(bound));
        assert!(gap(-2_000_001, 0).exceeds(bound));
        assert!(!gap(-2_400_000, 500_000).exceeds(bound));
        assert!(gap(2_600_000, 500_000).exceeds(bound));
        assert!((gap(-1_500_000, 0).seconds() + 1.5).abs() < 1e-9);
    }

    #[test]
    fn the_clock_bound_is_checked() {
        let mut c = LeaderConfig::new("n");
        c.max_clock_skew = Duration::ZERO;
        assert!(c.check().is_err());
        c.max_clock_skew = Duration::from_secs(61);
        assert!(c.check().is_err());
        c.max_clock_skew = Duration::from_millis(1);
        assert!(c.check().is_ok());
    }

    #[test]
    fn only_levels_at_or_below_warning_let_warnings_through() {
        for level in [
            "debug5", "DEBUG1", "debug", "log", "notice", "warning", "Warning",
        ] {
            assert!(warnings_reach_the_client(level), "{level}");
        }
        for level in ["error", "fatal", "panic", "", "info"] {
            assert!(!warnings_reach_the_client(level), "{level}");
        }
    }

    #[test]
    fn the_leader_config_is_checked() {
        assert!(LeaderConfig::new("node-a").check().is_ok());
        let bad = |edit: fn(&mut LeaderConfig)| {
            let mut c = LeaderConfig::new("n");
            edit(&mut c);
            c.check().is_err()
        };
        assert!(bad(|c| c.node_name = String::new()));
        assert!(bad(|c| c.node_name = "a b".into()));
        assert!(bad(|c| c.node_name = "x".repeat(65)));
        assert!(bad(|c| c.ttl = Duration::from_secs(61)));
        assert!(bad(|c| c.margin = c.ttl));
        assert!(bad(|c| c.margin = Duration::ZERO));
        assert!(bad(|c| c.renew_every = Duration::from_secs(4)));
        assert!(bad(|c| c.renew_every = Duration::ZERO));
    }

    /// A fence acts only on an epoch it holds and only before its self-fence; a deposition
    /// of the epoch it holds clears it, one of another epoch does not.
    #[test]
    fn a_fence_acts_until_its_self_fence() {
        let f = Fence::new();
        assert_eq!(f.acting(), Err(None));
        f.set(3, Instant::now() + Duration::from_secs(60));
        assert_eq!(f.acting(), Ok(3));
        assert_eq!(f.epoch(), Some(3));
        assert!(f.time_left().is_some());
        f.set(3, Instant::now());
        assert_eq!(f.acting(), Err(Some(3)));
        assert!(f.time_left().is_none());
        f.set(4, Instant::now() + Duration::from_secs(60));
        f.deposed(3);
        assert_eq!(f.acting(), Ok(4));
        f.deposed(4);
        assert_eq!(f.acting(), Err(None));
        f.pin_for_tests(5);
        assert_eq!(f.acting(), Ok(5));
        f.deposed(5);
        assert_eq!(f.acting(), Err(None));
    }

    /// Admission moves forward only from a takeover begun for the same (epoch, term) and
    /// attempt: with none begun, or after a withdrawal, neither the stores' own threads nor
    /// the term are admitted; it never moves back; and a later attempt of the same pair
    /// shuts the earlier one's scope out.
    #[test]
    fn admission_needs_a_takeover_begun() {
        let f = Fence::new();
        f.require_admission();
        f.set(3, Instant::now() + Duration::from_secs(60));
        let takeover = |attempt| {
            Some(FenceScope::Takeover {
                term: 1,
                epoch: 3,
                attempt,
            })
        };
        // None begun.
        assert!(!f.open_background(3, 1, 1));
        assert!(!f.admit(3, 1, 1));
        assert!(!f.background_allowed());
        assert_eq!(f.admitted(), None);
        // Begun, then withdrawn (a failed takeover): refused again.
        assert!(f.begin_takeover(3, 1, 1));
        assert!(Fence::scope_allowed(&f.state(), 3, takeover(1)));
        f.withdraw();
        assert!(!Fence::scope_allowed(&f.state(), 3, takeover(1)));
        assert!(!f.open_background(3, 1, 1));
        assert!(!f.admit(3, 1, 1));
        assert!(!f.background_allowed());
        assert_eq!(f.admitted(), None);
        // A second attempt of the same pair: the first one's scope is refused.
        assert!(f.begin_takeover(3, 1, 2));
        assert!(!Fence::scope_allowed(&f.state(), 3, takeover(1)));
        assert!(Fence::scope_allowed(&f.state(), 3, takeover(2)));
        assert!(!f.open_background(3, 1, 1), "an earlier attempt");
        assert!(!f.admit(3, 1, 1), "an earlier attempt");
        // Begun: forward only, for its own pair and attempt only.
        assert!(!f.open_background(3, 2, 2));
        assert!(!f.background_allowed());
        assert!(f.open_background(3, 1, 2));
        assert!(f.background_allowed());
        assert!(!f.open_background(3, 1, 2), "no step back or in place");
        assert!(f.admit(3, 1, 2));
        assert_eq!(f.admitted(), Some((3, 1)));
        assert!(!Fence::scope_allowed(&f.state(), 3, takeover(2)));
        assert!(!f.admit(3, 1, 2));
        f.withdraw();
        assert_eq!(f.admitted(), None);
        assert!(!f.background_allowed());
        assert!(!f.admit(3, 1, 2));
    }
}

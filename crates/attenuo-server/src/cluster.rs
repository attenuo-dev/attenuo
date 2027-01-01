//! Whether this node leads, and the self-fence that follows from it (ADR-0037 section 2; plan
//! PR 7b).
//!
//! **One leader.** On SQLite (and in memory) the node is the only one: it leads for good
//! ([`Leadership::single`]) and nothing here changes what it does. On Postgres (the `postgres`
//! feature, reached only through `crate::AppState::from_config_on_postgres` until the server
//! config takes it, plan PR 11) the node holds the database's leader lease
//! (`attenuo_audit::LeaderLease`) or waits as a standby, and a thread of its own ticks the
//! lease every `renew_every`.
//!
//! **The role** is the pair (role, epoch) a tick answers, never one of them alone: a tick can
//! answer `Leader` at a higher epoch with no `Standby` in between (whoever holds the runtime
//! credential can release the lease and take it again in this node's name), and a node that
//! stepped down can take its own lease back at the same epoch. [`RoleState::term`] counts the
//! times the node entered a leader pair it was not in, so a watcher that misses the values in
//! between still sees each takeover.
//!
//! **The self-fence** is the `gate` middleware, a layer of every router but the metrics listener's. A node
//! that does not serve ([`Leadership::serving_epoch`] is `None`: a standby, a node whose last
//! confirmed renewal is older than its TTL less the margin, or a node the database found
//! deposed) answers every route of [`LEADER_ONLY_ROUTES`] with `503 not_leader`, before
//! anything else runs. Only the routes of [`ANY_NODE_ROUTES`] are served on every node: the
//! probes, `/leaderz` and the console's static files. The public keys, the metadata and
//! `GET /admin/whoami` are leader-only: a standby answers from the files it loaded, which may
//! be older than the leader's. A path no route matches is leader-only. A request that began while the
//! node served at epoch `E` and ends after it lost `E` is answered `503 not_leader` too, what
//! its handler answered notwithstanding: that is how a node that had not noticed its
//! deposition (the database refused one of its statements on the way, see
//! `attenuo_audit::Fence`) answers like one that had.
//!
//! The rules that make this a second line, not the fence: on Postgres every write and every
//! enforcement read of the stores is fenced by the database's epoch (plan PR 7a), so no path
//! can answer allow, forward a call or commit a change of a deposed node. What this module
//! adds is the answer (`503 not_leader`, so a client goes to the leader), the end of open
//! streams (their re-check, [`crate::authz::ServerAuthorizer`], refuses at once on a node that
//! does not serve), and quiet background jobs on a standby.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{MatchedPath, Request, State};
use axum::middleware::Next;
use axum::response::Response;
use tokio::sync::watch;

mod scope;
mod workers;

pub use scope::{admitted_term, scoped, Scope, ScopedBody};
pub use workers::{term_of, Workers};

/// The `error_description` (and code) of the answer of a node that does not lead.
pub const NOT_LEADER: &str = "not_leader";

/// The error code of a node that found the database rolled back.
pub const ROLLBACK_DETECTED: &str = "audit_rollback_detected";

/// The detail of [`ROLLBACK_DETECTED`].
pub const ROLLBACK_DETECTED_DETAIL: &str =
    "this node found that the database lost audit entries it had seen or shipped; it does not \
     lead again until it restarts (see the Postgres durability guide)";

/// The `detail` of `503 not_leader`.
pub const NOT_LEADER_DETAIL: &str =
    "this node does not lead the cluster; retry, and the load balancer sends the request to the leader";

/// What this node is, as its last tick (or the database's last refusal) found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// It leads at this epoch (0 on SQLite, where there is no epoch).
    Leader {
        /// The database's epoch.
        epoch: u64,
    },
    /// Another node holds a live lease.
    Standby,
    /// No tick has answered yet, or the last one failed and the node holds no epoch.
    Unknown,
}

/// The role, and how many times the node entered a leader pair (role, epoch) it was not in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoleState {
    /// The role.
    pub role: Role,
    /// Bumped each time `role` becomes `Leader { epoch }` from anything else, `Leader` at
    /// another epoch included. A watcher keys its takeover work on it.
    pub term: u64,
}

impl RoleState {
    /// `self` with `role` put in: the term goes up when `role` is a leader pair `self` was not.
    fn with(self, role: Role) -> Self {
        let entered = matches!(role, Role::Leader { .. }) && role != self.role;
        Self {
            role,
            term: self.term + u64::from(entered),
        }
    }
}

/// Is `role` a leader role?
fn leads(role: Role) -> bool {
    matches!(role, Role::Leader { .. })
}

enum Kind {
    /// SQLite or memory: the only node, leading for good.
    Single,
    /// Tests: what [`Leadership::set_serving`] last set; `u64::MAX` is "not serving".
    Manual(AtomicU64),
    /// Postgres: the leader lease and its thread.
    #[cfg(feature = "postgres")]
    Lease(lease::LeaseNode),
}

/// What a node runs at each new term before it serves (the takeover reload, set by
/// [`crate::takeover`]), given the (term, epoch) it takes over: `Ok` when every reloadable
/// file set is in force. It runs under [`Scope::Takeover`] of that pair.
pub type TakeoverHook = Box<
    dyn Fn(
            (u64, u64),
        )
            -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send>>
        + Send
        + Sync,
>;

/// What puts back the file sets a takeover reload changed, when it failed (`false`), or
/// drops what it kept to do so, when it succeeded (`true`); set by [`crate::takeover`]. It
/// runs on the blocking pool, after the stores' admission was withdrawn.
pub type TakeoverUndo = Box<dyn Fn(bool) + Send + Sync>;

/// The longest wait between two takeover reloads after failed ones.
pub const MAX_RELOAD_BACKOFF: Duration = Duration::from_secs(30);

/// The wait after the first failed takeover reload; it doubles with each failure in a row,
/// up to [`MAX_RELOAD_BACKOFF`].
pub const FIRST_RELOAD_BACKOFF: Duration = Duration::from_secs(1);

/// The longest a takeover reload may run. The lease is renewed meanwhile (the node does not
/// serve, and the stores admit only the reload's own work), so a reload may take longer than
/// the lease's TTL; past this bound it fails, the node steps down and another node may lead.
pub const RELOAD_TIMEOUT: Duration = Duration::from_secs(60);

/// The node's wait after failed takeover reloads, across terms: while it runs, the node does
/// not try to take the lease (with one) and no request starts a reload.
#[derive(Debug, Default)]
pub(crate) struct Backoff {
    /// Failed reloads in a row.
    failures: u32,
    /// No reload, and no takeover, before this.
    until: Option<tokio::time::Instant>,
    /// The failure reasons logged in this wait: each is logged once per wait.
    logged: Vec<String>,
    /// When the takeover reload running now reaches its time limit: past it the node is held
    /// off too (the lease's thread steps down even if the reload's own task cannot).
    reload_deadline: Option<tokio::time::Instant>,
    /// The (term, epoch) whose step down was sent to the lease's thread and not carried out
    /// yet: no takeover is tried until it is (another attempt of that pair would run while
    /// a step of the failed one may still be under way).
    stepping_down: Option<(u64, u64)>,
}

impl Backoff {
    /// Whether the wait runs at `now`.
    pub(crate) fn holding(&self, now: tokio::time::Instant) -> bool {
        self.until.is_some_and(|u| now < u)
    }

    /// Whether the node must not lead at `now`: the wait runs, or a takeover reload runs past
    /// its time limit.
    #[cfg(any(feature = "postgres", test))]
    pub(crate) fn held_off(&self, now: tokio::time::Instant) -> bool {
        self.holding(now) || self.reload_deadline.is_some_and(|d| now >= d)
    }

    /// A reload failed for `reason` at `now`: the wait, and whether to log this reason
    /// (once per reason per wait).
    fn failed(&mut self, now: tokio::time::Instant, reason: &str) -> (Duration, bool) {
        self.failures = self.failures.saturating_add(1);
        let wait = FIRST_RELOAD_BACKOFF
            .saturating_mul(1u32 << (self.failures - 1).min(16))
            .min(MAX_RELOAD_BACKOFF);
        let renewed = !self.holding(now);
        self.until = Some(now + wait);
        if renewed {
            self.logged.clear();
        }
        let log = !self.logged.iter().any(|r| r == reason);
        if log {
            self.logged.push(reason.to_owned());
        }
        (wait, log)
    }
}

/// Counters of this node's leadership, read by the metrics.
#[derive(Debug, Default)]
pub struct ClusterCounters {
    /// Takeover reloads: `[ok, failed]`.
    pub takeover_reloads: [AtomicU64; 2],
    /// Ticks of the lease that panicked (the thread goes on).
    pub tick_panics: AtomicU64,
    /// Takeover reloads that panicked (counted in the failed ones too).
    pub takeover_panics: AtomicU64,
    /// Takeover reloads cut off at their time limit (counted in the failed ones too).
    pub takeover_timeouts: AtomicU64,
    /// Takeovers not tried because the node waits after failed reloads.
    pub takeover_backoffs: AtomicU64,
    /// Withdrawals of the stores' admission after a failed takeover reload (tests read it).
    pub withdrawals: AtomicU64,
    /// Requests of leader-only routes the gate let in (tests read it).
    pub admitted: AtomicU64,
    /// Runs of the background jobs, by [`Job`] (tests read them).
    pub job_runs: [AtomicU64; 4],
    /// Takeovers refused because the digests of this node's files differ from the digests
    /// in force, by set ([`crate::cluster_status::DRIFT_SETS`]).
    pub takeover_digest_mismatches: [AtomicU64; crate::cluster_status::DRIFT_SETS.len()],
    /// Whether this node's files differ from the digests in force, by set
    /// ([`crate::cluster_status::DRIFT_SETS`]), at its last check (`1`) or not (`0`).
    pub digest_drift: [AtomicU64; crate::cluster_status::DRIFT_SETS.len()],
    /// One more than the number of tenants whose import pin differs from the leader's, at this
    /// node's last report; `0` when that is not known. Shown only: nothing decides on it.
    pub import_pins_differing: AtomicU64,
    /// Takeovers this node did not try because its clock was too far from the database's.
    pub takeover_skew_refusals: AtomicU64,
    /// The last gap between this node's clock and the database's, in microseconds (the
    /// database's less this node's), and whether one was measured.
    pub clock_skew_micros: std::sync::atomic::AtomicI64,
    /// Whether [`clock_skew_micros`](Self::clock_skew_micros) holds a measure.
    pub clock_skew_known: std::sync::atomic::AtomicBool,
    /// Key ceilings the leader wanted to store and found a lower row for (the ceiling of an
    /// earlier drop), or found capped at the audit head.
    pub key_ceiling_conflicts: AtomicU64,
    /// Chains of tenants a full rollback check could not judge against the sink, of a tenant that
    /// should be served or of a name nobody knows (`FullCheck::tell_keyless`), whose checkpoint in
    /// the sink does not verify under its keys, or with no key while the sink shows another
    /// record than the database holds, or no checkpoint to go by.
    pub rollback_unjudged: AtomicU64,
    /// Chains a full rollback check did not judge because their tenant is disabled, removed or
    /// retired, and so has no keys; the database holds the record the sink's checkpoint is of, or
    /// a prune anchor that names it.
    pub rollback_unserved: AtomicU64,
    /// Chains of a full rollback check that the sink did not answer for in the time the run has
    /// for it.
    pub rollback_late: AtomicU64,
    /// Reads of a chain's deliveries that found rows and none that counts: the audit store's
    /// own count (`PostgresAudit::deliveries_unknown`), given with the cluster tables.
    pub deliveries_unknown: std::sync::OnceLock<Arc<AtomicU64>>,
    /// `1` while the last tick of the lease refused the replication settings, `0` otherwise.
    pub replication_refused: AtomicU64,
    /// `1` while the last tick of the lease found a replication warning (no standby in sync,
    /// or `async_accepted`), `0` otherwise.
    pub replication_warning: AtomicU64,
    /// `1` once the node found the database rolled back (for good in this process).
    pub rollback_detected: AtomicU64,
    /// Runs of the full rollback check: `[ok, rollback, unavailable]`.
    pub full_checks: [AtomicU64; 3],
    /// Requests that wait at the gate now for the takeover reload of the term the node holds.
    pub gate_waiting: AtomicU64,
    /// Requests the gate answered `503 not_leader` because the takeover reload was not done
    /// within [`GATE_WAIT`], or [`GATE_WAITERS`] requests waited already (tests read it).
    pub gate_gave_up: AtomicU64,
    /// Not `0` while the digests in force wait to be recorded again, `0` once a record of them
    /// is written: the digests of what this leader enforces could not be recorded after a
    /// change, or name keys whose reload was ended by a hold. Its report tick records them. The
    /// value is the number of the newest mark, so that a record does not clear a later one.
    pub in_force_unrecorded: AtomicU64,
}

/// How long a request of a leader-only route waits at the gate for the takeover reload of the
/// term its node holds. A reload that takes longer answers it `503 not_leader`, as a standby
/// would; the reload itself goes on (finding A5).
pub const GATE_WAIT: Duration = Duration::from_secs(5);

/// How many requests may wait at the gate at once for a takeover reload; more are answered
/// `503 not_leader` at once. The gate runs inside `[limits] max_in_flight` too, when that is
/// set, so its waiters also count against that cap.
pub const GATE_WAITERS: u64 = 512;

/// The background jobs that run on the leader only.
#[derive(Debug, Clone, Copy)]
pub enum Job {
    /// The checkpoint timer.
    Checkpoint = 0,
    /// Lease maintenance.
    LeaseMaintenance = 1,
    /// The automatic prune of the audit log.
    AutoPrune = 2,
    /// The read of what each chain still owes the checkpoint sink.
    SinkOwed = 3,
}

impl ClusterCounters {
    /// Count one run of `job`.
    pub(crate) fn job_ran(&self, job: Job) {
        self.job_runs[job as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// The runs of `job` so far.
    pub fn job_runs(&self, job: Job) -> u64 {
        self.job_runs[job as usize].load(Ordering::Relaxed)
    }
}

/// Proof that the work on this thread may change what the node enforces from memory now:
/// made only by [`Leadership::change_memory`], after its check and under its lock, by
/// [`Leadership::put_back_memory`], and by [`Changing::unshared`] from the only handle to a
/// state that does not serve yet. Every write of a set in force takes one
/// ([`crate::in_force`]), so the compiler holds each such write to the check.
pub(crate) struct Changing<'a> {
    _held: std::marker::PhantomData<&'a ()>,
}

impl Changing<'_> {
    fn new() -> Self {
        Self {
            _held: std::marker::PhantomData,
        }
    }

    /// Tests: a proof made outside `change_memory`, for unit tests that swap a set directly.
    #[cfg(test)]
    pub(crate) fn for_tests() -> Changing<'static> {
        Changing::new()
    }

    /// A proof made from `&mut AppState`: the only handle to a state, so one that no request,
    /// reload or takeover can reach (each needs the shared `Arc<AppState>`, and the takeover
    /// hook is installed on that). For the install of tenancy before the state serves
    /// (`AppState::install_tenancy`), the one caller.
    pub(crate) fn unshared(_only: &mut crate::AppState) -> Changing<'static> {
        Changing::new()
    }
}

/// This node's place in the cluster (see the module docs). One per [`crate::AppState`].
pub struct Leadership {
    kind: Kind,
    role: Arc<watch::Sender<RoleState>>,
    /// The (term, epoch) whose takeover reload finished: the node serves only at that pair.
    ready: std::sync::Mutex<Option<(u64, u64)>>,
    /// One takeover reload at a time.
    reloading: tokio::sync::Mutex<()>,
    takeover: std::sync::OnceLock<TakeoverHook>,
    undo: std::sync::OnceLock<TakeoverUndo>,
    /// The (term, epoch, attempt) of the takeover reload that runs now: its own work may
    /// change what the node enforces from memory ([`change_memory`](Self::change_memory)).
    taking_over: std::sync::Mutex<Option<(u64, u64, u64)>>,
    /// Takeover attempts begun: each has its own number ([`Scope::Takeover`]).
    attempts: AtomicU64,
    /// Held by every in-memory change of enforcement state, from its check to its end, and
    /// by the end of a takeover: a change either ends before the takeover's end, or is
    /// checked after it.
    changing: std::sync::Mutex<()>,
    counters: Arc<ClusterCounters>,
    /// The wait after failed takeover reloads, shared with the lease's thread.
    backoff: Arc<std::sync::Mutex<Backoff>>,
    /// The longest a takeover reload may run.
    reload_timeout: std::sync::Mutex<Duration>,
    /// Held by a leader's reload from the record of the digests in force to its swap, so
    /// that two reloads of different sets never record each other's sets out of date
    /// ([`crate::cluster_status`]). A leader's cluster report takes it for two short reads when
    /// the record or a key ceiling does not verify and it did not read its keys.
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub(crate) in_force_lock: std::sync::Mutex<()>,
    /// How many changes asked to have the digests in force recorded after them
    /// (`crate::cluster_status::record_in_force_now`).
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub(crate) in_force_asked: AtomicU64,
    /// The epoch of the last try to record them for such changes, and how many had asked when it
    /// began: it holds what each of those changed, so none of them needs a record of its own.
    /// Read and written under `in_force_lock` only.
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub(crate) in_force_tried: std::sync::Mutex<(u64, u64)>,
    /// The new keys of the tenants whose keys reload recorded them in force ahead of its swap,
    /// by tenant name, from that record until the reload ends: every record of the digests in
    /// force made meanwhile names them while the reload can still put them in force
    /// (`crate::cluster_status::record_ahead`).
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub(crate) in_force_ahead:
        std::sync::Mutex<std::collections::BTreeMap<String, crate::cluster_status::KeysAhead>>,
    /// The digests of the tenants' last keys in force, by tenant name, and which tenants with
    /// no keys now are held to theirs: noted by this node's last takeover from the digests in
    /// force, and by its reloads (`crate::cluster_status::KeptKeys`).
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub(crate) kept_keys: std::sync::Mutex<crate::cluster_status::KeptKeys>,
    /// The files an operator accepted over one record of the digests in force
    /// ([`accept_cluster_digests`](Self::accept_cluster_digests)).
    accepted_digests: std::sync::Mutex<Option<crate::cluster_status::DigestOverride>>,
    /// The last refused takeover of this node, and what a load refused, for
    /// `GET /admin/cluster`.
    refusals: std::sync::Mutex<crate::cluster_status::Refusals>,
    /// The records of the takeover attempt that runs, held back until its promotion record
    /// is written ([`crate::cluster_status::hold`]).
    pub(crate) held_records: crate::cluster_status::HeldRecords,
    /// The cluster tables (Postgres).
    #[cfg(feature = "postgres")]
    cluster_store: std::sync::OnceLock<attenuo_audit::ClusterStore>,
    /// What the node found about replication and rollback (Postgres, plan PR 8).
    #[cfg(feature = "postgres")]
    facts: crate::rollback::SharedFacts,
    /// The full rollback check (Postgres, plan PR 8).
    #[cfg(feature = "postgres")]
    full_check: std::sync::OnceLock<Arc<crate::rollback::FullCheck>>,
}

impl std::fmt::Debug for Leadership {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Leadership")
            .field("state", &*self.role.borrow())
            .field("serving_epoch", &self.serving_epoch())
            .finish_non_exhaustive()
    }
}

impl Leadership {
    /// The only node (SQLite, memory): it leads for good, at epoch 0.
    pub fn single() -> Self {
        Self::of(
            Kind::Single,
            Arc::new(watch::Sender::new(RoleState {
                role: Role::Leader { epoch: 0 },
                term: 1,
            })),
            Arc::default(),
            Arc::default(),
            RELOAD_TIMEOUT,
        )
    }

    fn of(
        kind: Kind,
        role: Arc<watch::Sender<RoleState>>,
        counters: Arc<ClusterCounters>,
        backoff: Arc<std::sync::Mutex<Backoff>>,
        reload_timeout: Duration,
    ) -> Self {
        #[cfg(test)]
        hang_watchdog::hang_watchdog();
        Self {
            kind,
            role,
            ready: std::sync::Mutex::new(None),
            reloading: tokio::sync::Mutex::new(()),
            takeover: std::sync::OnceLock::new(),
            undo: std::sync::OnceLock::new(),
            taking_over: std::sync::Mutex::new(None),
            attempts: AtomicU64::new(0),
            changing: std::sync::Mutex::new(()),
            counters,
            backoff,
            reload_timeout: std::sync::Mutex::new(reload_timeout),
            in_force_lock: std::sync::Mutex::new(()),
            in_force_asked: AtomicU64::new(0),
            in_force_tried: std::sync::Mutex::default(),
            in_force_ahead: std::sync::Mutex::default(),
            kept_keys: std::sync::Mutex::default(),
            accepted_digests: std::sync::Mutex::new(None),
            refusals: std::sync::Mutex::default(),
            held_records: std::sync::Mutex::new(None),
            #[cfg(feature = "postgres")]
            cluster_store: std::sync::OnceLock::new(),
            #[cfg(feature = "postgres")]
            facts: crate::rollback::SharedFacts::default(),
            #[cfg(feature = "postgres")]
            full_check: std::sync::OnceLock::new(),
        }
    }

    /// Let a takeover of this node go ahead although the digests of its files differ from
    /// the digests in force (or the record of those does not verify), for a change made on
    /// purpose while no leader ran. `value` is `<combined>@<epoch>.<seq>`: the combined digest
    /// of the files the takeover puts in force, and the record of the digests in force it
    /// overrides, exactly as the takeover's refusal log line and `GET /admin/cluster`
    /// (`in_force.accept_value`) show it. It is honoured only while that record is the newest
    /// one: the takeover it lets through writes a newer one, so it is spent for good, and a
    /// node started again with the same flag does not use it again. Replaces an earlier one.
    ///
    /// # Errors
    ///
    /// `value` is not of that form.
    pub fn accept_cluster_digests(&self, value: &str) -> Result<(), String> {
        let parsed = crate::cluster_status::DigestOverride::parse(value)?;
        tracing::warn!(
            accepted = %parsed.value(),
            "a takeover accepts files that differ from the digests in force, if their combined \
             digest is this one and the record of the digests in force is still this one"
        );
        *self
            .accepted_digests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(parsed);
        Ok(())
    }

    /// The acceptance of changed files, if any ([`accept_cluster_digests`](Self::accept_cluster_digests)).
    pub(crate) fn accepted_digests(&self) -> Option<crate::cluster_status::DigestOverride> {
        self.accepted_digests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Forget the acceptance once a takeover used it (it is spent anyway: the takeover wrote
    /// a newer record of the digests in force).
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub(crate) fn accepted_digests_used(&self) {
        *self
            .accepted_digests
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    /// What this node keeps of refusals for its report. Held for one statement at a time.
    pub(crate) fn refusals(&self) -> std::sync::MutexGuard<'_, crate::cluster_status::Refusals> {
        self.refusals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Keep the value that would have accepted the files of a refused takeover, and what its
    /// load refused.
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub(crate) fn note_refused_takeover(
        &self,
        value: Option<crate::cluster_status::DigestOverride>,
        load: crate::cluster_status::LoadRefusals,
    ) {
        let mut refusals = self.refusals();
        refusals.value = value;
        refusals.takeover = Some(load);
    }

    /// A takeover went ahead: nothing is left of a refused one, and what is in memory is what
    /// its load left.
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub(crate) fn forget_refused_takeover(&self) {
        let mut refusals = self.refusals();
        refusals.value = None;
        refusals.takeover = None;
    }

    /// The value that would have accepted the files of this node's last refused takeover.
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub(crate) fn refused_override(&self) -> Option<crate::cluster_status::DigestOverride> {
        self.refusals().value.clone()
    }

    /// Tests: a node whose role the test sets with [`set_serving`](Self::set_serving), starting
    /// as `serving` says. It changes only what the server's own rules read (the gate, the jobs,
    /// the stream re-check, the probes); a store keeps its own fence.
    #[doc(hidden)]
    pub fn manual(serving: Option<u64>) -> Self {
        let l = Self::of(
            Kind::Manual(AtomicU64::new(u64::MAX)),
            Arc::new(watch::Sender::new(RoleState {
                role: Role::Unknown,
                term: 0,
            })),
            Arc::default(),
            Arc::default(),
            RELOAD_TIMEOUT,
        );
        l.set_serving(serving);
        l
    }

    /// Tests: lead at `epoch`, or (`None`) stand by. Only for [`manual`](Self::manual).
    ///
    /// # Panics
    ///
    /// On any other kind, or at epoch `u64::MAX`.
    #[doc(hidden)]
    pub fn set_serving(&self, epoch: Option<u64>) {
        let Kind::Manual(at) = &self.kind else {
            panic!("set_serving is for a manual leadership only");
        };
        assert_ne!(epoch, Some(u64::MAX));
        at.store(epoch.unwrap_or(u64::MAX), Ordering::SeqCst);
        let role = epoch.map_or(Role::Standby, |epoch| Role::Leader { epoch });
        self.publish(role);
    }

    /// Put `role` in, telling watchers only when it changed.
    fn publish(&self, role: Role) {
        publish(&self.role, role);
    }

    /// Whether this node is the only one, leading for good (SQLite, memory).
    pub fn is_single(&self) -> bool {
        matches!(self.kind, Kind::Single)
    }

    /// The epoch the node holds and may act on by its fence, whether or not it serves yet.
    fn held_epoch(&self) -> Option<u64> {
        match &self.kind {
            Kind::Single => Some(0),
            Kind::Manual(at) => Some(at.load(Ordering::SeqCst)).filter(|&e| e != u64::MAX),
            #[cfg(feature = "postgres")]
            Kind::Lease(node) => node.fence.epoch(),
        }
    }

    /// Whether this node is in the term `term` and may act at its `epoch` by its fence, whether
    /// or not it serves yet. The epoch alone does not say it: a node that takes its own
    /// released lease again leads at the same epoch in a new term.
    pub(crate) fn holds(&self, term: u64, epoch: u64) -> bool {
        self.held_epoch() == Some(epoch) && self.state().term == term
    }

    /// The (term, epoch) this node may serve at now, `None` when it may not: it does not lead,
    /// its self-fence has come, the database found it deposed, the published role is not that
    /// leader pair yet, or the takeover reload of this term has not finished
    /// ([`ensure_ready`](Self::ensure_ready)). Read live, at every request.
    pub fn serving(&self) -> Option<(u64, u64)> {
        let epoch = self.held_epoch()?;
        if self.is_single() {
            return Some((1, epoch));
        }
        let state = self.state();
        if state.role != (Role::Leader { epoch }) {
            return None;
        }
        let ready = *self
            .ready
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if ready != Some((state.term, epoch)) {
            return None;
        }
        // With a lease, the stores admit the same pair (`ensure_ready`): what the gate lets
        // in, they let act.
        #[cfg(feature = "postgres")]
        if let Kind::Lease(node) = &self.kind {
            if node.fence.admitted() != Some((epoch, state.term)) {
                return None;
            }
            // A rollback found: never again in this process, from the moment it is found
            // (the lease steps down at its next step).
            if self.facts.rollback_detected().is_some() {
                return None;
            }
        }
        Some((state.term, epoch))
    }

    /// Whether the work on this thread may act now: when it was admitted in a term
    /// ([`Scope::Term`]), the node still serves that very (term, epoch); otherwise the node
    /// serves. A stream's re-check asks this, so a stream opened in one term ends when
    /// another is served.
    pub fn serves_admitted(&self) -> bool {
        match admitted_term() {
            Some(pair) => self.serving() == Some(pair),
            None => self.is_serving(),
        }
    }

    /// Whether the work on this thread may change what this node enforces from memory now
    /// (see [`change_memory`](Self::change_memory)).
    pub(crate) fn may_change_memory(&self) -> bool {
        if self.is_single() {
            return true;
        }
        match Scope::current() {
            Some(Scope::Term { term, epoch }) => self.serving() == Some((term, epoch)),
            Some(Scope::Takeover {
                term,
                epoch,
                attempt,
            }) => {
                *self
                    .taking_over
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    == Some((term, epoch, attempt))
                    && self.held_epoch() == Some(epoch)
                    && self.state().term == term
            }
            None => false,
        }
    }

    /// Run `hold`, a change that only takes keys away (a tenant held because the full
    /// rollback check could not judge its chain under its keys at a reconnect,
    /// `crate::tenancy::hold_tenants`; or because its import does not agree or its
    /// chain did not take its keys, `crate::tenancy::hold_refused`), whatever the term: a hold never adds a key or a
    /// tenant, so a request of another term cannot loosen what the node enforces through it,
    /// and the node must hold the tenant whether it leads or not. One change at a time, as
    /// [`change_memory`](Self::change_memory).
    pub(crate) fn hold_memory<R>(&self, hold: impl FnOnce(&Changing<'_>) -> R) -> R {
        let _one = self
            .changing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        hold(&Changing::new())
    }

    /// Run `change`, a change of what this node enforces from memory (a reload's swap of
    /// policies, operators, agents and peps, keys and the audit signer, the TLS
    /// certificate), only when the work on this thread may still act: a request in the
    /// (term, epoch) it was admitted in, while the node serves that very pair; the takeover
    /// reload of its own pair while it runs. The server's own threads act in a term too
    /// ([`Workers`]).
    /// Otherwise `503 not_leader`, and nothing changes. The caller holds the set's reload
    /// lock: a takeover reloads every set under the same locks, so a change that passed the
    /// check just before the node left its term is reloaded over by the next takeover.
    /// Every such change in the server goes through here: `change` gets the [`Changing`]
    /// proof that each write of a set in force takes ([`crate::in_force`]), and a test reads
    /// the sources too. `change` reads no store: what it puts in force is made before (the
    /// lock is held by every change, and by the end of a takeover). One exception: the platform
    /// keys reload (`crate::tenancy::platform_keys`) puts its new keys on the store here (on
    /// Postgres the trust's step reads the store), and when the store fails it puts back the
    /// signer and the trust it read before, which reads the store again: a few store calls,
    /// each of which ends, more of them while the store fails. They run under the same lock,
    /// so a takeover's changes cannot come between. The term is checked once, at the start:
    /// a term lost during `change` does not stop it. Apart from that, on Postgres it waits for
    /// nothing. On SQLite the audit signer swap, which the log does in one step at its
    /// commit ([`attenuo_audit::AuditLog::prepare_checkpoint_signer`]'s default), waits there
    /// for a transaction that stores a checkpoint (a short one): SQLite has one node, so no
    /// takeover waits behind it.
    ///
    /// # Errors
    ///
    /// `503 not_leader` when the work may not act now.
    pub(crate) fn change_memory<R>(
        &self,
        change: impl FnOnce(&Changing<'_>) -> R,
    ) -> Result<R, crate::error::ApiError> {
        let _one = self
            .changing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.may_change()?;
        Ok(change(&Changing::new()))
    }

    /// Tests: whether a change of what this node enforces holds the lock every such change
    /// holds from its check to its end ([`change_memory`](Self::change_memory)) now.
    #[cfg(test)]
    pub(crate) fn changing_is_held_for_tests(&self) -> bool {
        matches!(
            self.changing.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        )
    }

    /// `Ok` when the work on this thread may change what this node enforces from memory now
    /// (the check of [`change_memory`](Self::change_memory), made again there). A reload asks
    /// it before it writes its record, so that work admitted in another term writes none; a
    /// term lost between the record and the swap still leaves the record with nothing
    /// swapped (the swap is refused).
    ///
    /// # Errors
    ///
    /// `503 not_leader` when the work may not act now.
    pub(crate) fn may_change(&self) -> Result<(), crate::error::ApiError> {
        if self.may_change_memory() {
            return Ok(());
        }
        tracing::warn!(
            scope = ?Scope::current(),
            "a change of what this node enforces was refused: its request's term is not the \
             one served"
        );
        Err(attenuo_audit::AuditError::NotLeader { epoch: None }.into())
    }

    /// Run `put_back`, which puts back the sets a failed takeover reload changed, with the
    /// [`Changing`] proof their writes take: only from the undo of that takeover
    /// ([`install_takeover_undo`](Self::install_takeover_undo)), after the stores' admission
    /// was withdrawn and the takeover's own work ended, so that no other change passes its
    /// check meanwhile. `None`, and nothing runs, while a takeover runs or while the node
    /// serves (a test reads the sources for its callers).
    pub(crate) fn put_back_memory<R>(
        &self,
        put_back: impl FnOnce(&Changing<'_>) -> R,
    ) -> Option<R> {
        let _one = self
            .changing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self
            .taking_over
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
        {
            tracing::error!("a put back was asked while a takeover runs: nothing is put back");
            return None;
        }
        if self.is_serving() {
            tracing::error!("a put back was asked while the node serves: nothing is put back");
            return None;
        }
        Some(put_back(&Changing::new()))
    }

    /// The takeover on this thread ([`Scope::Takeover`]) has put the file's keys in force
    /// (the verifying set, the trusted checkpoint keys and the audit signer) and its digest
    /// check passed: the stores' own threads (the checkpoint signer, the drain) may act from
    /// now on. Nothing outside a takeover.
    pub fn keys_in_force(&self) {
        let Some(Scope::Takeover {
            term,
            epoch,
            attempt,
        }) = Scope::current()
        else {
            return;
        };
        #[cfg(feature = "postgres")]
        if let Kind::Lease(node) = &self.kind {
            if !node.fence.background_allowed() && !node.fence.open_background(epoch, term, attempt)
            {
                tracing::warn!(
                    term,
                    epoch,
                    "the takeover's keys are in force, but the node no longer holds its epoch"
                );
            }
        }
        let _ = (term, epoch, attempt);
    }

    /// Tests: how many reload records the takeover that runs now holds back (the reloads
    /// done so far); 0 outside a takeover.
    #[doc(hidden)]
    pub fn takeover_records_held(&self) -> usize {
        self.held_records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map_or(0, |(_, list)| list.len())
    }

    /// Tests: the longest a takeover reload may run from now on.
    #[doc(hidden)]
    pub fn set_reload_timeout(&self, limit: Duration) {
        *self
            .reload_timeout
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = limit;
    }

    /// Tests: the wait after failed takeover reloads that runs now ends `left` from now.
    #[doc(hidden)]
    pub fn set_reload_wait(&self, left: Duration) {
        let mut backoff = self
            .backoff
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(until) = backoff.until.as_mut() {
            *until = tokio::time::Instant::now() + left;
        }
    }

    /// Whether the node waits after failed takeover reloads now.
    pub fn backing_off(&self) -> bool {
        self.backoff
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .holding(tokio::time::Instant::now())
    }

    /// The epoch of [`serving`](Self::serving).
    pub fn serving_epoch(&self) -> Option<u64> {
        self.serving().map(|(_, epoch)| epoch)
    }

    /// The leader pair whose takeover reload is owed: the fence holds `epoch`, the published
    /// role is `Leader { epoch }` at `term`, that pair is not ready, and no step down sent
    /// after a failed reload waits to be carried out.
    fn owed(&self) -> Option<(u64, u64)> {
        if self.is_single() {
            return None;
        }
        if self
            .backoff
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .stepping_down
            .is_some()
        {
            return None;
        }
        let epoch = self.held_epoch()?;
        let state = self.state();
        if state.role != (Role::Leader { epoch }) {
            return None;
        }
        let ready = *self
            .ready
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (ready != Some((state.term, epoch))).then_some((state.term, epoch))
    }

    /// Set what runs at each new term before the node serves. The first call wins.
    pub fn install_takeover(&self, hook: TakeoverHook) {
        let _ = self.takeover.set(hook);
    }

    /// Set what puts back the sets a failed takeover reload changed. The first call wins.
    pub fn install_takeover_undo(&self, undo: TakeoverUndo) {
        let _ = self.undo.set(undo);
    }

    /// The counters the metrics read.
    pub fn counters(&self) -> Arc<ClusterCounters> {
        Arc::clone(&self.counters)
    }

    /// Run the takeover reload when this node entered a leader pair (a new term) whose reload
    /// has not run: every request of a leader-only route, `/leaderz` and the job timers call it
    /// before they read [`serving`](Self::serving). One reload runs at a time; the callers
    /// that wait find it done. Without a hook (tests that build a router of their own) the
    /// term is ready at once.
    ///
    /// With a lease, the stores admit the takeover's own work only
    /// (`attenuo_audit::Fence::begin_takeover`) until it is done, then the term's
    /// (`attenuo_audit::Fence::admit`): nothing else acts at the epoch before the reload
    /// finished, and nothing admitted in another term acts in this one.
    ///
    /// A reload that fails, panics or runs past its time limit leaves the node not serving:
    /// it steps down (a standby may take over) and waits before it tries again, twice as
    /// long after each failure in a row, at most [`MAX_RELOAD_BACKOFF`]; while it waits it
    /// does not take the lease, and no request starts a reload. A node that holds a new term
    /// during the wait steps down at once.
    ///
    /// The reload runs in a task of its own: a caller that goes away (a client that hung up)
    /// changes nothing, and every outcome (done, failed, put back, stepped down) happens
    /// whether or not anyone still waits.
    pub async fn ensure_ready(self: &Arc<Self>) {
        let Some(pair) = self.owed() else {
            return;
        };
        let me = Arc::clone(self);
        // A panic in the task is a bug: the caller finds the node not serving.
        let _ = tokio::spawn(async move { me.take_over(pair).await }).await;
    }

    /// [`ensure_ready`](Self::ensure_ready) for a request at the gate: it waits at most
    /// `wait`, and only while fewer than `waiters` requests wait already; past either the
    /// caller goes on (and finds the node not serving), and the reload goes on in its own task.
    async fn ensure_ready_bounded(self: &Arc<Self>, wait: Duration, waiters: u64) {
        if self.owed().is_none() {
            return;
        }
        /// Counts one waiter for as long as it lives.
        struct Waiting<'a>(&'a AtomicU64);
        impl Drop for Waiting<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        let before = self.counters.gate_waiting.fetch_add(1, Ordering::SeqCst);
        let _waiting = Waiting(&self.counters.gate_waiting);
        if before >= waiters
            || tokio::time::timeout(wait, self.ensure_ready())
                .await
                .is_err()
        {
            self.counters.gate_gave_up.fetch_add(1, Ordering::Relaxed);
            tracing::debug!(
                "a request did not wait longer for the takeover reload: answered 503 not_leader"
            );
        }
    }

    /// The body of [`ensure_ready`](Self::ensure_ready), in its own task.
    async fn take_over(self: Arc<Self>, pair: (u64, u64)) {
        let _one = self.reloading.lock().await;
        if self.owed() != Some(pair) {
            return;
        }
        if self.backing_off() {
            self.counters
                .takeover_backoffs
                .fetch_add(1, Ordering::Relaxed);
            self.step_down(pair);
            return;
        }
        let (term, epoch) = pair;
        // A number of its own: defence in depth behind the rule that no takeover starts while
        // a step down waits (`owed`), which today keeps two attempts of one pair apart.
        let attempt = self.attempts.fetch_add(1, Ordering::SeqCst) + 1;
        if !self.begin_takeover(pair, attempt) {
            // The epoch went meanwhile: nothing to take over.
            return;
        }
        *self
            .taking_over
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((term, epoch, attempt));
        let limit = *self
            .reload_timeout
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.backoff
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .reload_deadline = Some(tokio::time::Instant::now() + limit);
        let outcome = match self.takeover.get() {
            Some(hook) => {
                use futures_util::FutureExt as _;
                let run = std::panic::AssertUnwindSafe(scoped(
                    Some(Scope::Takeover {
                        term,
                        epoch,
                        attempt,
                    }),
                    hook(pair),
                ))
                .catch_unwind();
                match tokio::time::timeout(limit, run).await {
                    Ok(Ok(r)) => r,
                    Ok(Err(_)) => {
                        self.counters
                            .takeover_panics
                            .fetch_add(1, Ordering::Relaxed);
                        Err("the takeover reload panicked".to_owned())
                    }
                    Err(_) => {
                        self.counters
                            .takeover_timeouts
                            .fetch_add(1, Ordering::Relaxed);
                        Err(format!(
                            "the takeover reload did not finish within {} ms",
                            limit.as_millis()
                        ))
                    }
                }
            }
            None => Ok(()),
        };
        // The takeover's own work ends here: a reload step still running on the blocking
        // pool (cut off at the time limit) changes nothing from now on. The end waits for a
        // change that passed its check: on the blocking pool, not on this worker.
        let me = Arc::clone(&self);
        if tokio::task::spawn_blocking(move || me.end_takeover())
            .await
            .is_err()
        {
            self.end_takeover();
        }
        let outcome = outcome.and_then(|()| {
            if self.admit(pair, attempt) {
                Ok(())
            } else {
                Err("the node lost its epoch during the takeover reload".to_owned())
            }
        });
        match outcome {
            Ok(()) => {
                if let Some(undo) = self.undo.get() {
                    undo(true);
                }
                self.counters.takeover_reloads[0].fetch_add(1, Ordering::Relaxed);
                *self
                    .backoff
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Backoff::default();
                *self
                    .ready
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(pair);
                tracing::info!(term, epoch, "takeover reload done: this node serves");
            }
            Err(e) => {
                self.counters.takeover_reloads[1].fetch_add(1, Ordering::Relaxed);
                // Nothing is admitted any more, then the sets are put back: no store work
                // runs at the epoch with the sets of the failed reload, or half put back.
                self.withdraw();
                let me = Arc::clone(&self);
                let put_back = tokio::task::spawn_blocking(move || {
                    if let Some(undo) = me.undo.get() {
                        undo(false);
                    }
                })
                .await;
                if put_back.is_err() {
                    tracing::error!("putting back the sets of a failed takeover reload panicked");
                }
                let (wait, log) = self
                    .backoff
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .failed(tokio::time::Instant::now(), &e);
                if log {
                    tracing::error!(
                        term,
                        epoch,
                        error = %e,
                        wait_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
                        "takeover reload failed: this node does not serve and steps down; it \
                         waits, then tries again when it next takes the lease"
                    );
                }
                self.step_down(pair);
            }
        }
    }

    /// Tests: why the takeover reloads of the wait running now failed.
    #[cfg(all(test, feature = "postgres"))]
    pub(crate) fn takeover_failures(&self) -> Vec<String> {
        self.backoff
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .logged
            .clone()
    }

    /// Tests: as a node where the takeover attempt `attempt` of `(term, epoch)` runs
    /// (`Some`), or none does (`None`).
    #[cfg(test)]
    pub(crate) fn set_taking_over_for_tests(&self, running: Option<(u64, u64, u64)>) {
        *self
            .taking_over
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = running;
    }

    /// How long the takeover that runs has left before its time limit; nothing when none runs.
    pub(crate) fn takeover_time_left(&self) -> Duration {
        let deadline = self
            .backoff
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .reload_deadline;
        deadline.map_or(Duration::ZERO, |d| {
            d.saturating_duration_since(tokio::time::Instant::now())
        })
    }

    /// Whether the takeover attempt `attempt` of `(term, epoch)` runs now: begun and not yet
    /// ended (finished, failed or cut off at its time limit).
    pub(crate) fn runs_takeover(&self, term: u64, epoch: u64, attempt: u64) -> bool {
        *self
            .taking_over
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            == Some((term, epoch, attempt))
    }

    /// The takeover's own work may change nothing more in memory; a change that passed its
    /// check before has ended.
    fn end_takeover(&self) {
        let _one = self
            .changing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *self
            .taking_over
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        self.backoff
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .reload_deadline = None;
    }

    /// The stores admit the takeover of `pair` (with a lease): false when the fence no
    /// longer holds its epoch.
    fn begin_takeover(&self, (term, epoch): (u64, u64), attempt: u64) -> bool {
        match &self.kind {
            #[cfg(feature = "postgres")]
            Kind::Lease(node) => node.fence.begin_takeover(epoch, term, attempt),
            _ => {
                let _ = (term, epoch, attempt);
                true
            }
        }
    }

    /// The stores admit the term `pair` (with a lease), and the takeover's own work no more.
    fn admit(&self, (term, epoch): (u64, u64), attempt: u64) -> bool {
        match &self.kind {
            #[cfg(feature = "postgres")]
            Kind::Lease(node) => node.fence.admit(epoch, term, attempt),
            _ => {
                let _ = (term, epoch, attempt);
                true
            }
        }
    }

    /// The stores admit nothing at the epoch held (with a lease).
    fn withdraw(&self) {
        self.counters.withdrawals.fetch_add(1, Ordering::Relaxed);
        #[cfg(feature = "postgres")]
        if let Kind::Lease(node) = &self.kind {
            node.fence.withdraw();
        }
    }

    /// Give up the lead of `pair` after a failed takeover reload. A step down of a pair the
    /// node is no longer in (it lost that term and entered another meanwhile) is ignored.
    fn step_down(&self, pair: (u64, u64)) {
        match &self.kind {
            Kind::Single => {}
            Kind::Manual(at) => {
                let state = self.state();
                if state.term != pair.0 || self.held_epoch() != Some(pair.1) {
                    return;
                }
                at.store(u64::MAX, Ordering::SeqCst);
                self.publish(Role::Standby);
            }
            #[cfg(feature = "postgres")]
            Kind::Lease(node) => {
                // No takeover is tried until the lease's thread carried it out.
                self.backoff
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .stepping_down = Some(pair);
                node.send(lease::Command::StepDown(pair));
            }
        }
    }

    /// Give up the lead of the term this node serves, for `why`: another node takes over. This one
    /// tries again when it next takes the lease, and its takeover holds it to the same rule.
    /// Nothing on a node that does not serve, or without a lease.
    pub(crate) fn give_up(&self, why: &str) {
        let Some(pair) = self.serving().filter(|_| !self.is_single()) else {
            return;
        };
        tracing::error!(
            term = pair.0,
            epoch = pair.1,
            error = why,
            "this node gives up its lead"
        );
        self.step_down(pair);
    }

    /// Stop the lease thread and give the lease up, at a server's stop: a tick in flight ends
    /// first, then the thread steps down and ends, and this returns once it has. From then on
    /// the node never renews the lease, even while a request or a task still holds the state
    /// (the lease thread otherwise stops only when the state is dropped). It blocks: call it
    /// off the async runtime. Nothing without a lease; again, nothing.
    pub fn shutdown(&self) {
        match &self.kind {
            Kind::Single | Kind::Manual(_) => {}
            #[cfg(feature = "postgres")]
            Kind::Lease(node) => node.stop(),
        }
    }

    /// Whether the thread that ticks the lease runs (always true without a lease). `/healthz`
    /// answers 503 when it stopped: the node could never lead again.
    pub fn ticking(&self) -> bool {
        match &self.kind {
            Kind::Single | Kind::Manual(_) => true,
            #[cfg(feature = "postgres")]
            Kind::Lease(node) => node.alive(),
        }
    }

    /// Whether this node may serve now ([`serving_epoch`](Self::serving_epoch) is `Some`).
    pub fn is_serving(&self) -> bool {
        self.serving_epoch().is_some()
    }

    /// The role and term as last published.
    pub fn state(&self) -> RoleState {
        *self.role.borrow()
    }

    /// A receiver of every change of [`state`](Self::state).
    pub fn subscribe(&self) -> watch::Receiver<RoleState> {
        self.role.subscribe()
    }

    /// Whether the database answered this node lately: always on a single node; with a lease,
    /// a tick answered (renewed, took over, or found another leader) within the TTL. `/readyz`
    /// reads it on a standby, whose fenced stores it cannot read.
    pub fn database_answers(&self) -> bool {
        match &self.kind {
            Kind::Single | Kind::Manual(_) => true,
            #[cfg(feature = "postgres")]
            Kind::Lease(node) => node.database_answers(),
        }
    }

    /// Whether this node holds a leader lease (Postgres), so probes say its role.
    pub fn has_lease(&self) -> bool {
        !self.is_single()
    }
}

/// Put `role` in `tx`, telling watchers only when it changed.
fn publish(tx: &watch::Sender<RoleState>, role: Role) {
    tx.send_if_modified(|s| {
        if s.role == role {
            return false;
        }
        let next = s.with(role);
        if leads(role) {
            tracing::info!(
                ?role,
                term = next.term,
                "this node leads: it serves requests"
            );
        } else if leads(s.role) {
            tracing::warn!(
                ?role,
                "this node no longer leads: it answers 503 not_leader and its jobs stop"
            );
        }
        *s = next;
        true
    });
}

/// Resolves when `rx` sees a term it had not seen (the node entered a leader pair), at once if
/// it has one unseen already; never when the sender is gone (a single node, whose term never
/// moves after start).
pub(crate) async fn next_takeover(rx: &mut watch::Receiver<RoleState>, seen: &mut u64) {
    loop {
        let term = rx.borrow_and_update().term;
        if term != *seen {
            *seen = term;
            return;
        }
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// The timer of a background job (the checkpoint timer, lease maintenance, the automatic
/// prune): a tick of its period while the node serves, and at once after a takeover, so a new
/// leader starts its jobs without waiting a period. On a node that does not serve the ticks
/// run nothing: a standby's jobs are quiet, and its stores would refuse them anyway.
pub(crate) struct JobTimer {
    tick: tokio::time::Interval,
    rx: watch::Receiver<RoleState>,
    seen: u64,
}

impl JobTimer {
    /// The first tick is one `period` from now.
    pub(crate) fn new(period: std::time::Duration, leadership: &Leadership) -> Self {
        let mut tick = tokio::time::interval(period);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.reset();
        let mut rx = leadership.subscribe();
        let seen = rx.borrow_and_update().term;
        Self { tick, rx, seen }
    }

    /// Resolves when the job should run: at a tick, or a takeover, while `leadership` serves;
    /// with the scope the run goes under ([`Scope::Term`] of the pair served), so a run that
    /// outlives the term acts no more.
    pub(crate) async fn next(&mut self, leadership: &Arc<Leadership>) -> Option<Scope> {
        loop {
            tokio::select! {
                _ = self.tick.tick() => {}
                () = next_takeover(&mut self.rx, &mut self.seen) => {}
            }
            leadership.ensure_ready().await;
            if let Some((term, epoch)) = leadership.serving() {
                return Some(Scope::Term { term, epoch });
            }
        }
    }
}

/// The routers the gate wraps. A route is served on every node only on the routers its
/// [`ANY_NODE_ROUTES`] entry names: the same template on another router is leader-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Listener {
    /// The main listener ([`crate::router`]), with the admin routes when they are mounted there.
    Main,
    /// The `[admin] listen` listener ([`crate::admin_router`]).
    Admin,
    /// The console listener ([`crate::admin_ui::router`]).
    Console,
    /// The identity provider's listener (the `scim` module). Every route there is leader-only.
    Scim,
}

const MAIN: &[Listener] = &[Listener::Main];
/// Where the admin routes are mounted: the main listener, or `[admin] listen`.
const ADMIN: &[Listener] = &[Listener::Main, Listener::Admin];
const CONSOLE: &[Listener] = &[Listener::Console];

/// The routes every node serves, leader or not, by router, each with the reason. Every other
/// route is leader-only ([`LEADER_ONLY_ROUTES`]); a test reads the sources and fails for a
/// route in neither list, and the server tests fail for an entry its router does not mount.
pub const ANY_NODE_ROUTES: &[(&[Listener], &str, &str)] = &[
    (MAIN, "/healthz", "liveness: the process runs"),
    (
        MAIN,
        "/readyz",
        "readiness: healthy, also on a standby, so rollouts and disruption budgets work",
    ),
    (
        MAIN,
        "/leaderz",
        "says whether this node leads; load balancers route on it",
    ),
    (
        ADMIN,
        "/admin/cluster",
        "reads only (role admin): what this node holds, its files' digests and the cluster \
         tables, so a standby shows its own drift",
    ),
    (CONSOLE, "/", "the console listener's redirect to its page"),
    (
        CONSOLE,
        "/admin/ui",
        "the console listener's redirect to its page",
    ),
    (CONSOLE, "/favicon.svg", "a static file of the console"),
    (
        CONSOLE,
        crate::admin_ui::UI_PREFIX,
        "the console's page, a static file",
    ),
    (CONSOLE, "/admin/ui/{file}", "the console's static files"),
];

/// The routes only the leader serves, each with the reason; a node that does not serve answers
/// them `503 not_leader`.
pub const LEADER_ONLY_ROUTES: &[(&str, &str)] = &[
    (
        "/admin/ui/login",
        "console sign-in: starts at the counters of the store, which only the leader reads",
    ),
    (
        "/admin/ui/callback",
        "console sign-in: writes the mark of the used sign-in and a session to the store",
    ),
    ("/admin/ui/logout", "ends a console session"),
    (
        "/admin/ui/step-up",
        "console step-up: reads the session, and starts a sign-in at the counters of the store",
    ),
    (
        "/admin/console/sessions/revoke",
        "deletes console sessions from the store, with its record",
    ),
    (
        "/admin/console/accounts",
        "reads the console accounts and their groups from the store",
    ),
    (
        "/admin/console/groups",
        "reads the groups of the console accounts from the store",
    ),
    (
        "/scim/v2/Users",
        "reads the console accounts, or creates one, with its record",
    ),
    (
        "/scim/v2/Users/{id}",
        "reads, changes or deletes a console account, with its record",
    ),
    (
        "/scim/v2/Groups",
        "reads the groups of the console accounts, or creates one, and ends sessions",
    ),
    (
        "/scim/v2/Groups/{id}",
        "reads, changes or deletes a group, and ends sessions",
    ),
    (
        "/scim/v2/ServiceProviderConfig",
        "checks the provider's token against the ones the leader has in force",
    ),
    ("/scim/v2/ResourceTypes", "as /scim/v2/ServiceProviderConfig"),
    (
        "/scim/v2/ResourceTypes/{id}",
        "as /scim/v2/ServiceProviderConfig",
    ),
    ("/scim/v2/Schemas", "as /scim/v2/ServiceProviderConfig"),
    ("/scim/v2/Schemas/{id}", "as /scim/v2/ServiceProviderConfig"),
    ("/scim/v2/Me", "as /scim/v2/ServiceProviderConfig"),
    ("/scim/v2/Bulk", "as /scim/v2/ServiceProviderConfig"),
    (
        "/token",
        "issues a token: replay markers and a lease are written",
    ),
    ("/token/renew", "extends a lease"),
    (
        "/access/v1/evaluation",
        "a decision: lease check and audit record",
    ),
    (
        "/access/v1/evaluations",
        "decisions: lease checks and audit records",
    ),
    (
        "/access/v1/search/action",
        "reads the leases and writes a search record",
    ),
    ("/mcp/{server}", "decides, records and forwards calls"),
    (
        "/ext-authz/v1/mcp/{server}",
        "decides and records for a gateway",
    ),
    (
        "/approvals/{id}",
        "reads or decides an approval, signs an approval token",
    ),
    (
        "/admin/root-token",
        "mints a root token and registers its lease",
    ),
    ("/admin/leases/revoke", "revokes leases"),
    ("/admin/leases/{lease_id}", "reads a lease"),
    ("/admin/leases/{lease_id}/revoke", "revokes a lease"),
    ("/admin/leases/{lease_id}/tree", "reads a lease tree"),
    ("/admin/budgets/refund", "refunds a charge, with its record"),
    ("/admin/audit", "reads the audit log"),
    ("/admin/audit/verify", "reads the audit log"),
    ("/admin/audit/entries/{seq}", "reads the audit log"),
    ("/admin/audit/records/{id}", "reads the audit log"),
    ("/admin/audit/checkpoints", "reads the audit log"),
    ("/admin/audit/checkpoint", "may sign a checkpoint"),
    ("/admin/audit/export", "reads the audit log"),
    ("/admin/audit/export/sinks", "reads the export cursors"),
    ("/admin/audit/prune/plan", "reads the audit log"),
    ("/admin/audit/prune", "prunes the audit log"),
    ("/admin/audit/anchors", "reads the audit log"),
    (
        "/admin/encryption/keys",
        "gives out the key rows, with its record",
    ),
    (
        "/admin/encryption/rewrap",
        "replaces wrapped keys, with its record",
    ),
    (
        "/admin/policies",
        "the policy set the leader enforces; a standby has not loaded its files into force",
    ),
    ("/admin/policies/check", "as /admin/policies"),
    ("/admin/policies/evaluate", "as /admin/policies"),
    (
        "/admin/policies/reload",
        "a reload acts on the leader, with its record",
    ),
    (
        "/admin/operators/reload",
        "a reload acts on the leader, with its record",
    ),
    (
        "/admin/agents/reload",
        "a reload acts on the leader, with its record",
    ),
    (
        "/admin/keys/reload",
        "a reload acts on the leader, with its record",
    ),
    (
        "/admin/tls/reload",
        "a reload acts on the leader, with its record",
    ),
    (
        "/admin/tenants",
        "the tenants the leader holds; a standby's may be older (mounted only with tenancy on)",
    ),
    (
        "/admin/tenants/reload",
        "a reload acts on the leader, with its record (mounted only with tenancy on)",
    ),
    (
        "/admin/tenants/{tenant}/access",
        "a grant acts on the leader, which keeps it, with its records (mounted only with \
         tenancy on)",
    ),
    (
        "/admin/tenants/{tenant}/retire",
        "a retire acts on the leader, with its records (mounted only with tenancy on)",
    ),
    (
        "/admin/guard/reload",
        "a reload acts on the leader, with its record (mounted only with tenancy on)",
    ),
    (
        "/admin/platform/audit",
        "reads the platform chain (mounted only with tenancy on)",
    ),
    (
        "/admin/platform/audit/verify",
        "reads the platform chain (mounted only with tenancy on)",
    ),
    (
        "/admin/platform/audit/entries/{seq}",
        "reads the platform chain (mounted only with tenancy on)",
    ),
    (
        "/admin/platform/audit/records/{id}",
        "reads the platform chain (mounted only with tenancy on)",
    ),
    (
        "/admin/platform/audit/checkpoints",
        "reads the platform chain (mounted only with tenancy on)",
    ),
    (
        "/admin/platform/audit/checkpoint",
        "may sign a checkpoint of the platform chain (mounted only with tenancy on)",
    ),
    (
        "/admin/platform/audit/export",
        "reads the platform chain (mounted only with tenancy on)",
    ),
    (
        "/admin/platform/audit/keys",
        "the platform chain's keys the leader holds; a standby's may be older (mounted only \
         with tenancy on)",
    ),
    (
        "/admin/platform/keys/reload",
        "a reload acts on the leader, with its record (mounted only with tenancy on)",
    ),
    ("/admin/approvals", "reads approvals"),
    ("/admin/approvals/{id}", "reads or decides an approval"),
    (
        "/.well-known/jwks.json",
        "the keys a standby loaded may be older than the leader's: a client that fetched them \
         there could trust a key the leader retired",
    ),
    (
        "/.well-known/attenuo-key-certificates.json",
        "the certificates of the keys in the JWKS, from the node that serves it",
    ),
    (
        "/.well-known/attenuo-audit-keys.json",
        "the keys that verify the audit log, as /.well-known/jwks.json: a standby's may be older",
    ),
    (
        "/.well-known/authzen-configuration",
        "metadata of the node that decides; one source with the keys",
    ),
    (
        "/.well-known/oauth-protected-resource",
        "metadata of the node that serves the resource (RFC 9728)",
    ),
    (
        "/.well-known/oauth-protected-resource/mcp/{server}",
        "metadata of the node that serves the resource (RFC 9728)",
    ),
    (
        "/.well-known/oauth-authorization-server",
        "metadata of the node that issues tokens (RFC 8414)",
    ),
    // The routes of the tenants other than the default (plan PR 8, mounted only with tenancy
    // on): each as the default tenant's route it serves, for the same reason.
    ("/t/{tenant}/token", "as /token"),
    ("/t/{tenant}/token/renew", "as /token/renew"),
    (
        "/t/{tenant}/access/v1/evaluation",
        "as /access/v1/evaluation",
    ),
    (
        "/t/{tenant}/access/v1/evaluations",
        "as /access/v1/evaluations",
    ),
    (
        "/t/{tenant}/access/v1/search/action",
        "as /access/v1/search/action",
    ),
    ("/t/{tenant}/approvals/{id}", "as /approvals/{id}"),
    ("/t/{tenant}/mcp/{server}", "as /mcp/{server}"),
    (
        "/t/{tenant}/ext-authz/v1/mcp/{server}",
        "as /ext-authz/v1/mcp/{server}",
    ),
    (
        "/t/{tenant}/.well-known/jwks.json",
        "as /.well-known/jwks.json",
    ),
    (
        "/t/{tenant}/.well-known/attenuo-key-certificates.json",
        "as /.well-known/attenuo-key-certificates.json",
    ),
    (
        "/t/{tenant}/.well-known/attenuo-audit-keys.json",
        "as /.well-known/attenuo-audit-keys.json",
    ),
    (
        "/.well-known/authzen-configuration/t/{tenant}",
        "as /.well-known/authzen-configuration",
    ),
    (
        "/.well-known/oauth-protected-resource/t/{tenant}",
        "as /.well-known/oauth-protected-resource",
    ),
    (
        "/.well-known/oauth-protected-resource/t/{tenant}/mcp/{server}",
        "as /.well-known/oauth-protected-resource/mcp/{server}",
    ),
    (
        "/.well-known/oauth-authorization-server/t/{tenant}",
        "as /.well-known/oauth-authorization-server",
    ),
    (
        "/t/{tenant}",
        "answers 404 only, but resolves the tenant (its state is built on the leader)",
    ),
    (
        "/t/{tenant}/{*rest}",
        "answers 404 only, but resolves the tenant (its state is built on the leader)",
    ),
    (
        "/admin/whoami",
        "names the caller from the operators the node loaded: a standby's may still list an \
         operator the leader removed",
    ),
    // The admin routes of the tenants other than the default (plan PR 10, mounted only with
    // tenancy on): each as the default tenant's admin route it serves.
    (
        "/t/{tenant}/admin/whoami",
        "as /admin/whoami, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/readyz",
        "a tenant's readiness: reads the tenant's audit head and the state of its notifiers and \
         export sinks, which run on the leader (and a platform admin's access lives on the leader)",
    ),
    (
        "/admin/readyz",
        "mounted only in the tenants' handler router, reached through /t/{tenant}/admin/readyz \
         (above)",
    ),
    (
        "/t/{tenant}/admin/leases/revoke",
        "as /admin/leases/revoke, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/leases/{lease_id}",
        "as /admin/leases/{lease_id}, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/leases/{lease_id}/revoke",
        "as /admin/leases/{lease_id}/revoke, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/leases/{lease_id}/tree",
        "as /admin/leases/{lease_id}/tree, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/budgets/refund",
        "as /admin/budgets/refund, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/audit",
        "as /admin/audit, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/audit/verify",
        "as /admin/audit/verify, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/audit/entries/{seq}",
        "as /admin/audit/entries/{seq}, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/audit/records/{id}",
        "as /admin/audit/records/{id}, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/audit/checkpoints",
        "as /admin/audit/checkpoints, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/audit/checkpoint",
        "as /admin/audit/checkpoint, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/audit/export",
        "as /admin/audit/export, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/audit/export/sinks",
        "as /admin/audit/export/sinks, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/encryption/keys",
        "as /admin/encryption/keys, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/policies",
        "as /admin/policies, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/policies/evaluate",
        "as /admin/policies/evaluate, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/policies/reload",
        "as /admin/policies/reload, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/keys/reload",
        "as /admin/keys/reload, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/approvals",
        "as /admin/approvals, for the tenant (and a platform admin's access lives on the leader)",
    ),
    (
        "/t/{tenant}/admin/approvals/{id}",
        "as /admin/approvals/{id}, for the tenant (and a platform admin's access lives on the leader)",
    ),
];

/// Whether `route` (a matched route template, `None` for a path no route matched) is served
/// on every node by the router `on`.
pub fn any_node(on: Listener, route: Option<&str>) -> bool {
    route.is_some_and(|r| {
        ANY_NODE_ROUTES
            .iter()
            .any(|(at, p, _)| *p == r && at.contains(&on))
    })
}

/// `503 not_leader` with `Retry-After: 1`, in the route's shape: JSON-RPC on `/mcp/{server}`,
/// the REST error shape elsewhere.
pub(crate) fn not_leader(mcp: bool) -> Response {
    crate::limits::unavailable(mcp, NOT_LEADER, NOT_LEADER_DETAIL)
}

/// Why `leadership` does not serve, as the gate answers it: `503 audit_rollback_detected`
/// once the node found the database rolled back (plan PR 8), `503 not_leader` otherwise.
fn not_serving(leadership: &Leadership, mcp: bool) -> Response {
    #[cfg(feature = "postgres")]
    if leadership.rollback_detected().is_some() {
        return crate::limits::unavailable(
            mcp,
            crate::rollback::ROLLBACK_DETECTED,
            crate::rollback::ROLLBACK_DETECTED_DETAIL,
        );
    }
    let _ = leadership;
    not_leader(mcp)
}

/// The self-fence (see the module docs): a leader-only route on a node that does not serve is
/// `503 not_leader`, before anything else runs; and so is one that began while the node served
/// at an epoch and ended after it lost it.
pub(crate) async fn gate(
    State((leadership, on)): State<(Arc<Leadership>, Listener)>,
    req: Request,
    next: Next,
) -> Response {
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(MatchedPath::as_str);
    if any_node(on, route) {
        // Served on every node; on one that serves, as a request of its term (a probe of the
        // leader reads its stores).
        let scope = leadership
            .serving()
            .map(|(term, epoch)| Scope::Term { term, epoch });
        let answer = scoped(scope, next.run(req)).await;
        return in_scope(scope, answer);
    }
    let mcp = crate::limits::is_mcp_route(&req);
    // A new term is served only once its takeover reload is done (checked by `serving`). The
    // wait is bounded, in time and in the number of requests that wait (finding A5).
    leadership
        .ensure_ready_bounded(GATE_WAIT, GATE_WAITERS)
        .await;
    let Some(serving) = leadership.serving() else {
        return not_serving(&leadership, mcp);
    };
    let scope = Some(Scope::Term {
        term: serving.0,
        epoch: serving.1,
    });
    leadership.counters.admitted.fetch_add(1, Ordering::Relaxed);
    let answer = scoped(scope, next.run(req)).await;
    // Another term or epoch, or none, at the end: the answer is not that of the node that
    // began it.
    if leadership.serving() != Some(serving) {
        tracing::warn!(
            term = serving.0,
            epoch = serving.1,
            "a request ended after this node lost its term: answered 503 not_leader"
        );
        return not_serving(&leadership, mcp);
    }
    in_scope(scope, answer)
}

/// `answer` with its body polled under `scope`: a stream's frames, and the re-checks that
/// run as they are made, act as the request that opened it was admitted.
fn in_scope(scope: Option<Scope>, answer: Response) -> Response {
    let (parts, body) = answer.into_parts();
    Response::from_parts(parts, ScopedBody::wrap(scope, body))
}

#[cfg(feature = "postgres")]
pub(crate) mod lease {
    //! The thread that ticks the leader lease (Postgres).

    use std::sync::mpsc;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use attenuo_audit::{ClockSkew, Fence, LeaderLease, LeaderRole};
    use tokio::sync::watch;

    use super::{publish, Backoff, ClusterCounters, Role, RoleState};
    use crate::rollback::SharedFacts;

    /// What the test hooks ask of the thread.
    pub(super) enum Command {
        /// Tick now and answer with the role.
        Tick(mpsc::Sender<Result<Role, String>>),
        /// Stop or start the timer's ticks (a node whose ticks stopped, as a paused process),
        /// then answer: no tick is in flight once the answer came.
        Pause(bool, mpsc::Sender<()>),
        /// Run this on the lease, then answer.
        With(Box<dyn FnOnce(&mut LeaderLease) + Send>, mpsc::Sender<()>),
        /// Give up the lease of this (term, epoch) (its takeover reload failed): another
        /// node may take it. Ignored when the node is no longer in that pair.
        StepDown((u64, u64)),
        /// The full rollback check found the database rolled back: the lease keeps it (the
        /// node never leads again in this process) and steps down.
        Rollback(String),
        /// Tests: the next tick panics.
        PanicNextTick,
        /// Tests: the thread ends at once, without stepping down (a thread that died).
        Exit,
    }

    pub(crate) struct LeaseNode {
        pub(super) fence: Fence,
        node_id: String,
        ttl: Duration,
        /// When a tick last got an answer from the database.
        answered: Arc<Mutex<Option<Instant>>>,
        commands: Mutex<Option<mpsc::Sender<Command>>>,
        thread: Mutex<Option<std::thread::JoinHandle<()>>>,
        /// The last clock gap the lease measured.
        skew: Arc<Mutex<Option<ClockSkew>>>,
        /// The bound of the clock gap ([`attenuo_audit::LeaderConfig::max_clock_skew`]).
        max_skew: Duration,
    }

    /// The longest wait after ticks that panicked, in renewal periods.
    const MAX_BACKOFF_PERIODS: u32 = 16;

    impl LeaseNode {
        /// Tick `lease` once now (so a lone node leads before it serves its first request),
        /// then on a thread every `renew_every`.
        pub(super) fn start(
            mut lease: LeaderLease,
            role: Arc<watch::Sender<RoleState>>,
            counters: Arc<ClusterCounters>,
            backoff: Arc<Mutex<Backoff>>,
            facts: SharedFacts,
        ) -> std::io::Result<Self> {
            let fence = lease.fence();
            let node_id = lease.node_id().to_owned();
            let ttl = lease.config().ttl;
            let every = lease.config().renew_every;
            let answered = Arc::new(Mutex::new(None));
            let skew = Arc::new(Mutex::new(None));
            let max_skew = lease.config().max_clock_skew;
            let mut ticker = Ticker {
                skew: Arc::clone(&skew),
                max_skew,
                skew_logged: false,
                refusals_seen: 0,
                fence: fence.clone(),
                role,
                answered: answered.clone(),
                failing: false,
                counters,
                panic_next: false,
                panics_in_a_row: 0,
                backoff,
                facts,
                warned: None,
            };
            let _ = ticker.guarded_tick(&mut lease);
            let (tx, rx) = mpsc::channel();
            let thread = std::thread::Builder::new()
                .name("attenuo-leader-lease".into())
                .spawn(move || ticker.run(lease, &rx, every))?;
            Ok(Self {
                fence,
                node_id,
                ttl,
                answered,
                commands: Mutex::new(Some(tx)),
                thread: Mutex::new(Some(thread)),
                skew,
                max_skew,
            })
        }

        pub(super) fn clock_skew(&self) -> (Option<ClockSkew>, Duration) {
            (
                *self
                    .skew
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
                self.max_skew,
            )
        }

        pub(super) fn node_id(&self) -> &str {
            &self.node_id
        }

        pub(super) fn database_answers(&self) -> bool {
            self.answered
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_some_and(|at| at.elapsed() < self.ttl)
        }

        /// Whether the thread runs: it ends only when the node is stopped or dropped, so a
        /// thread that ended otherwise has died.
        pub(super) fn alive(&self) -> bool {
            self.thread
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
                .is_some_and(|t| !t.is_finished())
        }

        pub(super) fn send(&self, c: Command) -> bool {
            self.commands
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
                .is_some_and(|tx| tx.send(c).is_ok())
        }
    }

    impl LeaseNode {
        /// Stop the thread and wait for it: a tick in flight ends first, then the thread
        /// steps down (so a standby takes over at its next tick rather than after the TTL)
        /// and ends. Once this returns the node renews no more, whoever still holds it.
        /// Again, nothing.
        pub(super) fn stop(&self) {
            self.commands
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            if let Some(t) = self
                .thread
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
            {
                let _ = t.join();
            }
        }
    }

    impl Drop for LeaseNode {
        fn drop(&mut self) {
            self.stop();
        }
    }

    struct Ticker {
        fence: Fence,
        role: Arc<watch::Sender<RoleState>>,
        answered: Arc<Mutex<Option<Instant>>>,
        failing: bool,
        counters: Arc<ClusterCounters>,
        /// Tests: panic in the next tick.
        panic_next: bool,
        panics_in_a_row: u32,
        /// The node's wait after failed takeover reloads: no takeover while it runs.
        backoff: Arc<Mutex<Backoff>>,
        /// Where the last clock gap goes ([`LeaseNode::clock_skew`]).
        skew: Arc<Mutex<Option<ClockSkew>>>,
        max_skew: Duration,
        /// Whether the gap past the bound was logged, so it is logged once per episode.
        skew_logged: bool,
        /// The lease's refusals for the clock counted so far.
        refusals_seen: u64,
        /// What the node found about replication and rollback ([`SharedFacts`]).
        facts: SharedFacts,
        /// The replication refusal or warning last logged, so each is logged once.
        warned: Option<String>,
    }

    impl Ticker {
        fn run(&mut self, mut lease: LeaderLease, rx: &mpsc::Receiver<Command>, every: Duration) {
            let mut paused = false;
            let mut next = Instant::now() + every;
            loop {
                let wait = next.saturating_duration_since(Instant::now());
                match rx.recv_timeout(wait) {
                    Ok(Command::Tick(reply)) => {
                        let _ = reply.send(self.guarded_tick(&mut lease));
                    }
                    Ok(Command::StepDown(pair)) => {
                        // The epoch held, past the self-fence too: a reload that failed after
                        // it still gives the lease up (the step down names that epoch).
                        let held = self.fence.held_epoch();
                        if stale_step_down(pair, self.role.borrow().term, held) {
                            tracing::info!(
                                term = pair.0,
                                epoch = pair.1,
                                "a step down of a term this node already left: ignored"
                            );
                        } else {
                            if let Err(e) = lease.step_down() {
                                tracing::warn!(error = %e, "stepping down failed: the lease runs out at its TTL");
                            }
                            publish(&self.role, Role::Standby);
                        }
                        // Carried out (or not owed): a takeover may be tried again.
                        let mut b = self
                            .backoff
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if b.stepping_down == Some(pair) {
                            b.stepping_down = None;
                        }
                    }
                    Ok(Command::Rollback(why)) => {
                        lease.set_rollback(&why);
                        self.facts.rollback(&why);
                        if let Err(e) = lease.step_down() {
                            tracing::warn!(error = %e, "stepping down failed: the lease runs out at its TTL");
                        }
                        publish(&self.role, Role::Standby);
                    }
                    Ok(Command::PanicNextTick) => self.panic_next = true,
                    Ok(Command::Exit) => return,
                    Ok(Command::Pause(p, done)) => {
                        paused = p;
                        let _ = done.send(());
                    }
                    Ok(Command::With(f, done)) => {
                        f(&mut lease);
                        self.publish_fence();
                        let _ = done.send(());
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        if paused {
                            // The fence still runs out on its own clock.
                            self.publish_fence();
                        } else {
                            let _ = self.guarded_tick(&mut lease);
                        }
                        // After ticks that panicked, wait longer: twice as long each time, at
                        // most `MAX_BACKOFF_PERIODS` periods.
                        let periods = 1u32 << self.panics_in_a_row.min(4);
                        next = Instant::now() + every * periods.min(MAX_BACKOFF_PERIODS);
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        if let Err(e) = lease.step_down() {
                            tracing::warn!(error = %e, "stepping down at stop failed: the lease runs out at its TTL");
                        }
                        publish(&self.role, Role::Standby);
                        return;
                    }
                }
            }
        }

        /// The role the fence says, after a step that did not tick.
        fn publish_fence(&self) {
            let role = match self.fence.epoch() {
                Some(epoch) => Role::Leader { epoch },
                None if matches!(self.role.borrow().role, Role::Leader { .. }) => Role::Unknown,
                None => self.role.borrow().role,
            };
            publish(&self.role, role);
        }

        /// [`tick`](Self::tick), with a panic caught: it is logged and counted, the fence runs
        /// out on its own clock (nothing was renewed), and the thread goes on.
        fn guarded_tick(&mut self, lease: &mut LeaderLease) -> Result<Role, String> {
            let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.tick(lease)));
            match out {
                Ok(out) => {
                    self.panics_in_a_row = 0;
                    out
                }
                Err(_) => {
                    self.panics_in_a_row = self.panics_in_a_row.saturating_add(1);
                    self.counters
                        .tick_panics
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    tracing::error!(
                        in_a_row = self.panics_in_a_row,
                        "the leader lease tick panicked; the next tick waits longer"
                    );
                    self.publish_fence();
                    Err("the tick panicked".into())
                }
            }
        }

        fn tick(&mut self, lease: &mut LeaderLease) -> Result<Role, String> {
            if std::mem::take(&mut self.panic_next) {
                panic!("a tick made to panic by a test");
            }
            // While the node waits after failed takeover reloads, or its takeover reload runs
            // past its time limit, it does not lead: it does not take the lease, and one it
            // still holds it gives up at once, with no request or job needed, so a healthy
            // standby takes over at its next tick instead of after this node's wait.
            let held_off = self
                .backoff
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .held_off(tokio::time::Instant::now());
            let out = if held_off {
                match lease.observe() {
                    Ok(LeaderRole::Leader { epoch }) => {
                        tracing::warn!(
                            epoch,
                            "this node holds the lease while it waits after a failed takeover \
                             reload: it steps down"
                        );
                        lease.step_down().map(|()| LeaderRole::Standby {
                            leader: None,
                            epoch,
                        })
                    }
                    other => other,
                }
            } else {
                lease.tick()
            };
            self.clock(lease, &out);
            self.replication(lease, &out);
            let role = match &out {
                Ok(LeaderRole::Leader { epoch }) => Role::Leader { epoch: *epoch },
                Ok(LeaderRole::Standby { .. }) => Role::Standby,
                // Not renewed: the fence keeps its epoch until its self-fence.
                Err(_) => self
                    .fence
                    .epoch()
                    .map_or(Role::Unknown, |epoch| Role::Leader { epoch }),
            };
            match &out {
                Ok(_) => {
                    *self
                        .answered
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Instant::now());
                    if self.failing {
                        tracing::info!("the leader lease answers again");
                    }
                    self.failing = false;
                }
                Err(e) => {
                    if !self.failing {
                        tracing::warn!(error = %e, "the leader lease tick failed; tried again at the next tick");
                    }
                    self.failing = true;
                }
            }
            // Renewed at the same epoch after the self-fence came: the stores withdrew the
            // admission of the term before (`Fence::take_lapse`), so the node takes the epoch
            // up as a new term, with a takeover of its own, and nothing of the old one acts.
            if self.fence.take_lapse() && self.role.borrow().role == role {
                tracing::warn!(
                    ?role,
                    "the self-fence came before the lease was renewed: the node takes its epoch \
                     up as a new term"
                );
                publish(&self.role, Role::Unknown);
            }
            publish(&self.role, role);
            out.map(|_| role).map_err(|e| e.to_string())
        }
    }

    impl Ticker {
        /// Keep what the tick found about replication and rollback ([`SharedFacts`]), and
        /// log a refusal or a warning of the replication settings when it changes.
        fn replication(
            &mut self,
            lease: &LeaderLease,
            out: &Result<LeaderRole, attenuo_audit::AuditError>,
        ) {
            use attenuo_audit::AuditError;
            let report = lease.replication_report().cloned();
            {
                let mut f = self.facts.lock();
                match out {
                    Err(AuditError::ReplicationRefused(why)) => f.refused = Some(why.clone()),
                    Ok(_) => f.refused = None,
                    // Not read this tick: the last finding stands.
                    Err(_) => {}
                }
                if report.is_some() {
                    f.report.clone_from(&report);
                }
                if lease.timeline().is_some() {
                    f.timeline = lease.timeline();
                }
            }
            if let Some(why) = lease.rollback() {
                self.facts.rollback(why);
            }
            let refused = matches!(out, Err(AuditError::ReplicationRefused(_)));
            if refused || out.is_ok() {
                self.counters
                    .replication_refused
                    .store(u64::from(refused), std::sync::atomic::Ordering::Relaxed);
            }
            self.counters.replication_warning.store(
                u64::from(report.as_ref().is_some_and(|r| r.warning.is_some())),
                std::sync::atomic::Ordering::Relaxed,
            );
            let now = match out {
                Err(AuditError::ReplicationRefused(why)) => Some(format!("refused: {why}")),
                _ => report
                    .as_ref()
                    .and_then(|r| r.warning.as_ref())
                    .map(|w| format!("warning: {w}")),
            };
            if now != self.warned {
                match (&now, out) {
                    (Some(_), Err(AuditError::ReplicationRefused(why))) => tracing::error!(
                        reason = %why,
                        "the Postgres replication settings do not give what [store] replication \
                         attests: this node does not lead (a leader steps down) until they do"
                    ),
                    (Some(w), _) => tracing::warn!(reason = %w, "Postgres replication"),
                    (None, _) if self.warned.is_some() => {
                        tracing::info!("the Postgres replication settings are as attested again");
                    }
                    (None, _) => {}
                }
                self.warned = now;
            }
        }

        /// Keep the clock gap the tick measured, count the takeovers it refused for it, and
        /// log a gap past the bound loudly, once until it is back within. A leader keeps
        /// leading with such a gap: the lease runs on the database's clock and on this
        /// process's monotonic clock (ADR-0037, PR 7b-2a as built).
        fn clock(
            &mut self,
            lease: &LeaderLease,
            out: &Result<LeaderRole, attenuo_audit::AuditError>,
        ) {
            use std::sync::atomic::Ordering;
            let skew = lease.clock_skew();
            *self
                .skew
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = skew;
            if let Some(s) = skew {
                self.counters
                    .clock_skew_micros
                    .store(s.micros, Ordering::Relaxed);
                self.counters
                    .clock_skew_known
                    .store(true, Ordering::Relaxed);
            }
            let refusals = lease.skew_refusals();
            if refusals > self.refusals_seen {
                self.counters
                    .takeover_skew_refusals
                    .fetch_add(refusals - self.refusals_seen, Ordering::Relaxed);
                self.refusals_seen = refusals;
                tracing::warn!(
                    skew_seconds = skew.map(|s| s.seconds()),
                    max_seconds = self.max_skew.as_secs_f64(),
                    "this node did not take the leader lease over: its clock is further from \
                     the database's than the bound"
                );
            }
            let over = skew.is_some_and(|s| s.exceeds(self.max_skew));
            if over && !self.skew_logged {
                if matches!(out, Ok(LeaderRole::Leader { .. })) {
                    tracing::error!(
                        skew_seconds = skew.map(|s| s.seconds()),
                        max_seconds = self.max_skew.as_secs_f64(),
                        "this leader's clock is further from the database's than the bound: \
                         token, lease and approval expiry are judged by a wrong clock; fix the \
                         clock (it keeps leading)"
                    );
                } else {
                    tracing::warn!(
                        skew_seconds = skew.map(|s| s.seconds()),
                        max_seconds = self.max_skew.as_secs_f64(),
                        "this node's clock is further from the database's than the bound: it \
                         does not take the leader lease over until it is back within"
                    );
                }
                self.skew_logged = true;
            } else if !over && skew.is_some() {
                self.skew_logged = false;
            }
        }
    }

    /// Whether a step down of `pair` comes too late: the node is in another term now, or no
    /// longer holds that epoch. `held` is the epoch the fence holds, acting or not: a node
    /// past its self-fence still holds its epoch in the lease row until another node takes it,
    /// so its step down is not too late.
    pub(super) fn stale_step_down(pair: (u64, u64), term: u64, held: Option<u64>) -> bool {
        pair.0 != term || held != Some(pair.1)
    }
}

#[cfg(feature = "postgres")]
impl Leadership {
    /// A node on Postgres: `lease` is ticked once now and then by a thread of its own; the
    /// stores of the node must be opened with `lease.fence()`. Dropping it stops the thread,
    /// which steps down first.
    ///
    /// # Errors
    ///
    /// When the thread cannot be started.
    pub fn with_lease(lease: attenuo_audit::LeaderLease) -> std::io::Result<Self> {
        let role = Arc::new(watch::Sender::new(RoleState {
            role: Role::Unknown,
            term: 0,
        }));
        let counters = Arc::new(ClusterCounters::default());
        let backoff = Arc::new(std::sync::Mutex::new(Backoff::default()));
        // Before the first tick: from it on, the stores act only as admitted (`ensure_ready`).
        lease.fence().require_admission();
        // The lease is renewed while the reload runs (see `RELOAD_TIMEOUT`).
        let timeout = RELOAD_TIMEOUT;
        let facts = crate::rollback::SharedFacts::counted(Arc::clone(&counters));
        {
            let mut f = facts.lock();
            f.mode = lease.replication();
        }
        let node = lease::LeaseNode::start(
            lease,
            role.clone(),
            Arc::clone(&counters),
            Arc::clone(&backoff),
            facts.clone(),
        )?;
        let mut me = Self::of(Kind::Lease(node), role, counters, backoff, timeout);
        me.facts = facts;
        Ok(me)
    }

    /// What the node found about replication and rollback (plan PR 8), with a lease.
    pub fn replication_facts(&self) -> Option<crate::rollback::Facts> {
        self.node().map(|_| self.facts.lock().clone())
    }

    /// The node's [`crate::rollback::SharedFacts`], with a lease.
    pub fn shared_facts(&self) -> Option<crate::rollback::SharedFacts> {
        self.node().map(|_| self.facts.clone())
    }

    /// Why the node found the database rolled back, if it did (plan PR 8): it then never
    /// leads again in this process, and every leader-only route answers
    /// `503 audit_rollback_detected`.
    pub fn rollback_detected(&self) -> Option<String> {
        self.node().and(self.facts.rollback_detected())
    }

    /// Give the node its full rollback check (plan PR 8), and have the lease run it before
    /// it uses a connection it opened again. The first call wins.
    pub fn set_full_check(&self, check: crate::rollback::FullCheck) {
        let check = Arc::new(check);
        if self.full_check.set(Arc::clone(&check)).is_err() {
            return;
        }
        let Some(node) = self.node() else { return };
        let job = Box::new(move |l: &mut attenuo_audit::LeaderLease| {
            l.set_reconnect_check(Box::new(move || {
                check.run(crate::rollback::When::Reconnect).map(|_| ())
            }));
        });
        let (done, wait) = std::sync::mpsc::channel();
        if node.send(lease::Command::With(job, done)) {
            let _ = wait.recv();
        }
    }

    /// Say what the node's rollback reference is (for the facts): whether one is required,
    /// and what can be read back (`s3`, `webhook`).
    pub fn note_reference(
        &self,
        reference: attenuo_audit::RollbackReference,
        kind: Option<&'static str>,
    ) {
        let mut f = self.facts.lock();
        f.reference = reference;
        f.reference_kind = kind;
    }

    /// The full rollback check, once set.
    pub fn full_check(&self) -> Option<&Arc<crate::rollback::FullCheck>> {
        self.full_check.get()
    }

    /// The full check found a rollback (`why`): keep it, and have the lease keep it and step
    /// down. Does not wait for the lease's thread.
    pub fn found_rollback(&self, why: &str) {
        self.facts.rollback(why);
        if let Some(node) = self.node() {
            node.send(lease::Command::Rollback(why.to_owned()));
        }
    }

    fn node(&self) -> Option<&lease::LeaseNode> {
        match &self.kind {
            Kind::Lease(n) => Some(n),
            _ => None,
        }
    }

    /// This node's id in the lease row, with a lease.
    pub fn node_id(&self) -> Option<&str> {
        self.node().map(lease::LeaseNode::node_id)
    }

    /// Give the node its cluster tables. The first call wins.
    pub fn set_cluster_store(&self, store: attenuo_audit::ClusterStore) {
        if let Some(audit) = store.audit() {
            let _ = self
                .counters
                .deliveries_unknown
                .set(audit.deliveries_unknown());
        }
        let _ = self.cluster_store.set(store);
    }

    /// The cluster tables, with a lease.
    pub fn cluster_store(&self) -> Option<&attenuo_audit::ClusterStore> {
        self.cluster_store.get()
    }

    /// The last gap measured between this node's clock and the database's, and the bound
    /// above which it does not take over, with a lease.
    pub fn clock_skew(&self) -> Option<(Option<attenuo_audit::ClockSkew>, Duration)> {
        self.node().map(lease::LeaseNode::clock_skew)
    }

    /// The fence the node's stores share, with a lease.
    pub fn fence(&self) -> Option<&attenuo_audit::Fence> {
        self.node().map(|n| &n.fence)
    }

    /// Tests: tick now, on the lease's thread, and wait for the role it found.
    ///
    /// # Errors
    ///
    /// The tick's error, or no lease.
    #[doc(hidden)]
    pub fn tick_now(&self) -> Result<Role, String> {
        let (tx, rx) = std::sync::mpsc::channel();
        if !self
            .node()
            .is_some_and(|n| n.send(lease::Command::Tick(tx)))
        {
            return Err("no lease thread".into());
        }
        rx.recv().map_err(|e| e.to_string())?
    }

    /// Tests: stop (`true`) or start again the timer's ticks, as a process paused would.
    #[doc(hidden)]
    pub fn pause_ticks(&self, paused: bool) {
        let (tx, rx) = std::sync::mpsc::channel();
        if self
            .node()
            .is_some_and(|n| n.send(lease::Command::Pause(paused, tx)))
        {
            // Carried out: a tick that was in flight has ended.
            let _ = rx.recv();
        }
    }

    /// Tests: make the lease thread's next tick panic.
    #[doc(hidden)]
    pub fn panic_next_tick(&self) {
        if let Some(n) = self.node() {
            n.send(lease::Command::PanicNextTick);
        }
    }

    /// Tests: end the lease thread at once, without stepping down, as a thread that died.
    #[doc(hidden)]
    pub fn kill_ticks(&self) {
        if let Some(n) = self.node() {
            n.send(lease::Command::Exit);
        }
    }

    /// Tests: run `f` on the lease, on its thread, and wait for it.
    #[doc(hidden)]
    pub fn with_lease_for_tests<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut attenuo_audit::LeaderLease) -> R + Send + 'static,
    ) -> Option<R> {
        let node = self.node()?;
        let (tx, rx) = std::sync::mpsc::channel();
        let (done, wait) = std::sync::mpsc::channel();
        let job = Box::new(move |l: &mut attenuo_audit::LeaderLease| {
            let _ = tx.send(f(l));
        });
        if !node.send(lease::Command::With(job, done)) {
            return None;
        }
        wait.recv().ok()?;
        rx.recv().ok()
    }
}

#[cfg(test)]
#[allow(unreachable_pub)]
#[path = "../../attenuo-audit/tests/common/hang_watchdog.rs"]
mod hang_watchdog;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_term_counts_each_entry_into_a_leader_pair() {
        let s = RoleState {
            role: Role::Unknown,
            term: 0,
        };
        let s = s.with(Role::Leader { epoch: 3 });
        assert_eq!(s.term, 1);
        // The same pair again: no entry.
        assert_eq!(s.with(Role::Leader { epoch: 3 }).term, 1);
        // A higher epoch with no standby in between: an entry.
        let s = s.with(Role::Leader { epoch: 4 });
        assert_eq!(s.term, 2);
        // Stepped down, then the same epoch again: an entry.
        let s = s.with(Role::Standby).with(Role::Leader { epoch: 4 });
        assert_eq!(s.term, 3);
        assert_eq!(s.with(Role::Unknown).term, 3);
    }

    /// A watcher that misses the values in between still sees a takeover: the node stepped
    /// down and took the same epoch back before the watcher looked.
    #[tokio::test]
    async fn a_watcher_sees_a_takeover_it_did_not_watch_happen() {
        let l = Leadership::manual(Some(4));
        let mut rx = l.subscribe();
        let mut seen = 0;
        next_takeover(&mut rx, &mut seen).await;
        assert_eq!(seen, 1);
        l.set_serving(None);
        l.set_serving(Some(4));
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            next_takeover(&mut rx, &mut seen),
        )
        .await
        .expect("the takeover is seen");
        assert_eq!(seen, 2);
        assert_eq!(l.state().role, Role::Leader { epoch: 4 });
    }

    /// A job timer runs nothing while the node does not serve, however many periods pass, and
    /// runs at once when the node takes over, without waiting for the next period.
    #[tokio::test(start_paused = true)]
    async fn a_job_timer_is_quiet_on_a_standby_and_runs_at_once_on_takeover() {
        use std::time::Duration;
        let period = Duration::from_secs(60);
        let l = Arc::new(Leadership::manual(None));
        let mut timer = JobTimer::new(period, &l);
        let start = tokio::time::Instant::now();
        // Ten periods on a standby: no run. With paused time the runtime jumps over the ticks.
        let quiet = tokio::time::timeout(period * 10, timer.next(&l)).await;
        assert!(quiet.is_err(), "a standby's job ran");
        // Take over half a period before the next tick: the job runs now.
        tokio::time::advance(period / 2).await;
        let at = tokio::time::Instant::now();
        l.set_serving(Some(1));
        let scope = tokio::time::timeout(Duration::from_secs(1), timer.next(&l))
            .await
            .expect("the job runs at the takeover");
        assert_eq!(tokio::time::Instant::now(), at, "it waited for a tick");
        // The run acts in the term it was started in, and no other (not as the server's own
        // threads, which act in whatever term is served).
        let term = l.state().term;
        assert_eq!(scope, Some(Scope::Term { term, epoch: 1 }));
        // While serving, it runs once a period.
        let before = tokio::time::Instant::now();
        timer.next(&l).await;
        let waited = tokio::time::Instant::now() - before;
        assert!(waited <= period, "{waited:?}");
        assert!(tokio::time::Instant::now() - start >= period * 10);
        // Stepped down: quiet again.
        l.set_serving(None);
        let quiet = tokio::time::timeout(period * 3, timer.next(&l)).await;
        assert!(quiet.is_err(), "a job ran after the step down");
    }

    #[test]
    fn single_and_manual_serve_as_set() {
        let s = Leadership::single();
        assert_eq!(s.serving_epoch(), Some(0));
        assert!(s.is_single() && !s.has_lease());
        let m = Leadership::manual(None);
        assert_eq!(m.serving_epoch(), None);
        m.set_serving(Some(7));
        assert_eq!(m.state().role, Role::Leader { epoch: 7 });
        // Not before the takeover reload of the term.
        assert_eq!(m.serving_epoch(), None);
    }

    /// A node serves a new term only once that term's takeover reload is done, checked at
    /// every read; a failed reload steps down and the next term tries again. Each entry into a
    /// leader pair is a new term: a re-take at the same epoch, and a higher epoch with no
    /// standby in between.
    #[tokio::test(start_paused = true)]
    async fn a_new_term_is_served_only_after_its_takeover_reload() {
        let l = Arc::new(Leadership::manual(None));
        let runs = Arc::new(AtomicU64::new(0));
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (r, f) = (runs.clone(), fail.clone());
        l.install_takeover(Box::new(move |_| {
            let (r, f) = (r.clone(), f.clone());
            Box::pin(async move {
                r.fetch_add(1, Ordering::SeqCst);
                if f.load(Ordering::SeqCst) {
                    Err("a broken file".to_owned())
                } else {
                    Ok(())
                }
            })
        }));
        l.set_serving(Some(1));
        assert_eq!(l.serving(), None, "served before its reload");
        l.ensure_ready().await;
        assert_eq!(l.serving(), Some((1, 1)));
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        // Ready: no second reload.
        l.ensure_ready().await;
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        // A higher epoch with no standby in between: a new term.
        l.set_serving(Some(2));
        assert_eq!(l.serving(), None);
        l.ensure_ready().await;
        assert_eq!(l.serving(), Some((2, 2)));
        // Stepped down and back at the same epoch: a new term again.
        l.set_serving(None);
        l.set_serving(Some(2));
        assert_eq!(l.serving(), None);
        // A reload that fails: not served, stepped down, counted.
        fail.store(true, Ordering::SeqCst);
        l.ensure_ready().await;
        assert_eq!(l.serving(), None);
        assert_eq!(l.state().role, Role::Standby);
        assert_eq!(l.counters().takeover_reloads[1].load(Ordering::SeqCst), 1);
        // The next term after the wait tries again.
        fail.store(false, Ordering::SeqCst);
        tokio::time::advance(FIRST_RELOAD_BACKOFF).await;
        l.set_serving(Some(3));
        l.ensure_ready().await;
        assert_eq!(l.serving(), Some((4, 3)));
        assert_eq!(runs.load(Ordering::SeqCst), 4);
        assert_eq!(l.counters().takeover_reloads[0].load(Ordering::SeqCst), 3);
    }

    /// A hook for tests: counts its runs, and answers what `answer` says when they run.
    fn counting_hook(
        l: &Leadership,
        answer: impl Fn(
                u64,
            )
                -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send>>
            + Send
            + Sync
            + 'static,
    ) -> Arc<AtomicU64> {
        let runs = Arc::new(AtomicU64::new(0));
        let r = runs.clone();
        l.install_takeover(Box::new(move |_| {
            let n = r.fetch_add(1, Ordering::SeqCst) + 1;
            answer(n)
        }));
        runs
    }

    /// Two callers that find the same term owed (a request and a job timer) run its reload
    /// once: the second, which waited for the first, finds it done.
    #[tokio::test]
    async fn callers_that_wait_for_a_reload_find_it_done() {
        let l = Arc::new(Leadership::manual(None));
        let gate = Arc::new(tokio::sync::Notify::new());
        let g = gate.clone();
        let runs = counting_hook(&l, move |_| {
            let g = g.clone();
            Box::pin(async move {
                g.notified().await;
                Ok(())
            })
        });
        l.set_serving(Some(1));
        let (a, b) = (l.clone(), l.clone());
        let first = tokio::spawn(async move { a.ensure_ready().await });
        // The first holds the reload; the second waits on it.
        while runs.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        let second = tokio::spawn(async move { b.ensure_ready().await });
        tokio::task::yield_now().await;
        gate.notify_one();
        first.await.unwrap();
        // Should the second run the hook again, it would wait here for good.
        tokio::time::timeout(Duration::from_secs(10), second)
            .await
            .expect("the second caller found the term ready")
            .unwrap();
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        assert_eq!(l.serving(), Some((1, 1)));
    }

    /// Finding A5: a request at the gate waits for a takeover reload at most [`GATE_WAIT`],
    /// then is answered `503 not_leader` while the reload goes on; and no more than a set
    /// number of requests wait at once. Before, every leader-only request parked until the
    /// reload ended, outside the in-flight cap.
    #[tokio::test(start_paused = true)]
    async fn a_request_waits_for_a_takeover_reload_a_bounded_time() {
        use axum::routing::get;
        use tower::ServiceExt;
        let l = Arc::new(Leadership::manual(None));
        let release = Arc::new(tokio::sync::Notify::new());
        let r = release.clone();
        let runs = counting_hook(&l, move |_| {
            let r = r.clone();
            Box::pin(async move {
                r.notified().await;
                Ok(())
            })
        });
        l.set_serving(Some(1));
        let app = axum::Router::new()
            .route("/token", get(|| async { "ok" }))
            .layer(axum::middleware::from_fn_with_state(
                (l.clone(), Listener::Main),
                gate,
            ));
        let started = tokio::time::Instant::now();
        let r = app
            .clone()
            .oneshot(
                Request::get("/token")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), 503);
        let body = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
        assert!(String::from_utf8_lossy(&body).contains("not_leader"));
        assert!(started.elapsed() >= GATE_WAIT);
        assert!(started.elapsed() < GATE_WAIT + Duration::from_secs(1));
        let c = l.counters();
        assert_eq!(c.gate_gave_up.load(Ordering::SeqCst), 1);
        assert_eq!(c.gate_waiting.load(Ordering::SeqCst), 0);
        // The reload went on; once done, the term is served.
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        assert_eq!(l.serving(), None);
        release.notify_one();
        let r = app
            .oneshot(
                Request::get("/token")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        assert_eq!(c.gate_gave_up.load(Ordering::SeqCst), 1);
    }

    /// Finding A5: past the cap of waiters, a request at the gate does not wait at all.
    #[tokio::test]
    async fn no_more_requests_wait_for_a_takeover_reload_than_the_cap() {
        let l = Arc::new(Leadership::manual(None));
        let release = Arc::new(tokio::sync::Notify::new());
        let r = release.clone();
        counting_hook(&l, move |_| {
            let r = r.clone();
            Box::pin(async move {
                r.notified().await;
                Ok(())
            })
        });
        l.set_serving(Some(1));
        let long = Duration::from_secs(3600);
        let waiters: Vec<_> = (0..2)
            .map(|_| {
                let l = l.clone();
                tokio::spawn(async move { l.ensure_ready_bounded(long, 2).await })
            })
            .collect();
        let c = l.counters();
        while c.gate_waiting.load(Ordering::SeqCst) < 2 {
            tokio::task::yield_now().await;
        }
        // The third does not wait for the reload.
        tokio::time::timeout(Duration::from_secs(10), l.ensure_ready_bounded(long, 2))
            .await
            .expect("a request past the cap does not wait");
        assert_eq!(c.gate_gave_up.load(Ordering::SeqCst), 1);
        assert_eq!(l.serving(), None);
        release.notify_one();
        for w in waiters {
            w.await.unwrap();
        }
        assert_eq!(l.serving(), Some((1, 1)));
        assert_eq!(c.gate_waiting.load(Ordering::SeqCst), 0);
        assert_eq!(c.gate_gave_up.load(Ordering::SeqCst), 1);
    }

    /// A caller that goes away while the takeover reload runs (a client that hung up) changes
    /// nothing: the reload runs on in its own task, and every outcome happens with no one
    /// waiting. A success serves the term; a failure is counted, withdraws the stores'
    /// admission before it puts the sets back, and steps down.
    #[tokio::test]
    async fn a_caller_that_goes_away_changes_nothing() {
        for fails in [false, true] {
            let l = Arc::new(Leadership::manual(None));
            let gate = Arc::new(tokio::sync::Notify::new());
            let g = gate.clone();
            let runs = counting_hook(&l, move |_| {
                let g = g.clone();
                Box::pin(async move {
                    g.notified().await;
                    if fails {
                        Err("a broken file".to_owned())
                    } else {
                        Ok(())
                    }
                })
            });
            // What the undo saw: (succeeded, withdrawals before it).
            let undone = Arc::new(std::sync::Mutex::new(Vec::new()));
            let (u, c) = (undone.clone(), l.counters());
            l.install_takeover_undo(Box::new(move |ok| {
                u.lock()
                    .unwrap()
                    .push((ok, c.withdrawals.load(Ordering::SeqCst)));
            }));
            l.set_serving(Some(1));
            let term = l.state().term;
            let gone = tokio::time::timeout(Duration::from_millis(50), l.ensure_ready()).await;
            assert!(gone.is_err(), "the caller waited for the reload");
            assert_eq!(runs.load(Ordering::SeqCst), 1);
            gate.notify_one();
            // The reload's own task holds this until its end; no caller runs it again.
            drop(
                tokio::time::timeout(Duration::from_secs(10), l.reloading.lock())
                    .await
                    .expect("the reload ends"),
            );
            assert_eq!(runs.load(Ordering::SeqCst), 1);
            let c = l.counters();
            if fails {
                assert_eq!(c.takeover_reloads[1].load(Ordering::SeqCst), 1);
                assert_eq!(*undone.lock().unwrap(), [(false, 1)]);
                assert_eq!(l.state().role, Role::Standby);
                assert!(l.backing_off());
                assert!(!l.is_serving());
            } else {
                assert_eq!(c.takeover_reloads[0].load(Ordering::SeqCst), 1);
                assert_eq!(*undone.lock().unwrap(), [(true, 0)]);
                assert_eq!(l.serving(), Some((term, 1)));
            }
        }
    }

    /// After a failed reload the node waits before it tries again, twice as long after each
    /// failure in a row, at most `MAX_RELOAD_BACKOFF`: a term it holds meanwhile is stepped
    /// down at once, with no reload, however many requests come. A success ends the wait.
    #[tokio::test(start_paused = true)]
    async fn failed_reloads_back_off_across_terms() {
        let l = Arc::new(Leadership::manual(None));
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let f = fail.clone();
        let runs = counting_hook(&l, move |_| {
            let f = f.load(Ordering::SeqCst);
            Box::pin(async move {
                if f {
                    Err("a broken file".to_owned())
                } else {
                    Ok(())
                }
            })
        });
        let mut epoch = 0;
        let mut take = |l: &Leadership| {
            epoch += 1;
            l.set_serving(Some(epoch));
        };
        take(&l);
        l.ensure_ready().await;
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        assert_eq!(l.state().role, Role::Standby);
        assert!(l.backing_off());
        // Within the first wait: a new term is stepped down, many callers run nothing.
        tokio::time::advance(FIRST_RELOAD_BACKOFF / 2).await;
        take(&l);
        for _ in 0..50 {
            l.ensure_ready().await;
        }
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        assert_eq!(l.state().role, Role::Standby);
        assert_eq!(l.counters().takeover_backoffs.load(Ordering::SeqCst), 1);
        // After it: a reload, which fails again, and the wait doubles.
        tokio::time::advance(FIRST_RELOAD_BACKOFF / 2).await;
        take(&l);
        l.ensure_ready().await;
        assert_eq!(runs.load(Ordering::SeqCst), 2);
        tokio::time::advance(FIRST_RELOAD_BACKOFF * 3 / 2).await;
        assert!(l.backing_off(), "the second wait is twice the first");
        tokio::time::advance(FIRST_RELOAD_BACKOFF / 2).await;
        assert!(!l.backing_off());
        // Many failures in a row: never a wait longer than the cap.
        for n in 3..12 {
            take(&l);
            l.ensure_ready().await;
            assert_eq!(runs.load(Ordering::SeqCst), n);
            tokio::time::advance(MAX_RELOAD_BACKOFF).await;
        }
        // A success ends it: the next failure waits the first wait again.
        fail.store(false, Ordering::SeqCst);
        take(&l);
        l.ensure_ready().await;
        assert!(l.is_serving());
        assert!(!l.backing_off());
        fail.store(true, Ordering::SeqCst);
        take(&l);
        l.ensure_ready().await;
        tokio::time::advance(FIRST_RELOAD_BACKOFF).await;
        assert!(!l.backing_off());
    }

    /// One failure reason is logged once per wait: the second failure in a wait of the same
    /// reason is not, another reason is.
    #[test]
    fn a_failure_reason_is_logged_once_per_wait() {
        let mut b = Backoff::default();
        let t = tokio::time::Instant::now();
        assert!(b.failed(t, "a").1);
        assert!(!b.failed(t, "a").1, "same reason, same wait");
        assert!(b.failed(t, "b").1);
        let (wait, _) = b.failed(t, "a");
        assert_eq!(wait, FIRST_RELOAD_BACKOFF * 8);
        assert!(b.failed(t + MAX_RELOAD_BACKOFF, "a").1, "a new wait");
    }

    /// A takeover reload that runs past its time limit holds the node off (the lease's
    /// thread gives the lease up), from its limit on, with no wait after failures running.
    #[test]
    fn a_reload_past_its_limit_holds_the_node_off() {
        let t = tokio::time::Instant::now();
        let mut b = Backoff::default();
        assert!(!b.held_off(t));
        b.reload_deadline = Some(t + Duration::from_secs(60));
        assert!(!b.held_off(t + Duration::from_secs(59)));
        assert!(b.held_off(t + Duration::from_secs(60)));
        assert!(!b.holding(t + Duration::from_secs(60)), "no wait runs");
        b.reload_deadline = None;
        assert!(!b.held_off(t + Duration::from_secs(60)));
    }

    /// Only work of the term served changes what the node enforces from memory: a request
    /// of another term is refused, at another epoch or at the same one; the takeover's own
    /// work only while that takeover runs; work with no scope never.
    #[tokio::test]
    async fn only_work_of_the_term_served_changes_memory() {
        let l = Arc::new(Leadership::manual(None));
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (lh, sh) = (Arc::downgrade(&l), seen.clone());
        l.install_takeover(Box::new(move |_| {
            let (l, seen) = (lh.upgrade().unwrap(), sh.clone());
            Box::pin(async move {
                seen.lock().unwrap().push(l.change_memory(|_| ()).is_ok());
                // No put back while a takeover runs.
                seen.lock()
                    .unwrap()
                    .push(l.put_back_memory(|_| ()).is_none());
                Ok(())
            })
        }));
        let change = |scope: Option<Scope>| {
            let l = l.clone();
            async move { scoped(scope, async move { l.change_memory(|_| ()).is_ok() }).await }
        };
        l.set_serving(Some(1));
        l.ensure_ready().await;
        let (term, epoch) = l.serving().unwrap();
        assert_eq!(
            *seen.lock().unwrap(),
            [true, true],
            "the takeover's own work, and no put back meanwhile"
        );
        assert!(
            l.put_back_memory(|_| ()).is_none(),
            "nor while the node serves"
        );
        let this = Some(Scope::Term { term, epoch });
        assert!(change(this).await);
        assert!(!change(None).await);
        // The takeover is over: its scope changes nothing more.
        assert!(
            !change(Some(Scope::Takeover {
                term,
                epoch,
                attempt: 1
            }))
            .await
        );
        // Lost and taken back at the same epoch: another term.
        l.set_serving(None);
        assert!(
            l.put_back_memory(|_| ()).is_some(),
            "once it no longer serves"
        );
        assert!(!change(this).await);
        l.set_serving(Some(epoch));
        l.ensure_ready().await;
        assert_eq!(l.serving(), Some((term + 1, epoch)));
        assert!(
            !change(this).await,
            "a request of the term before, same epoch"
        );
        assert!(
            change(Some(Scope::Term {
                term: term + 1,
                epoch
            }))
            .await
        );
        // Another epoch.
        l.set_serving(Some(epoch + 1));
        l.ensure_ready().await;
        assert!(
            !change(Some(Scope::Term {
                term: term + 1,
                epoch
            }))
            .await
        );
    }

    /// A takeover's own work changes nothing once the node lost the pair it takes over
    /// while the reload runs: the epoch went (the term stays the same), or the node took the
    /// same epoch back in a new term. Each check is needed on its own (round four of the
    /// PR 7b-1 review: mutants M3b and M3).
    #[tokio::test]
    async fn a_takeover_that_lost_its_pair_changes_nothing() {
        let l = Arc::new(Leadership::manual(None));
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (weak, sh) = (Arc::downgrade(&l), seen.clone());
        counting_hook(&l, move |n| {
            let (l, seen) = (weak.upgrade().unwrap(), sh.clone());
            Box::pin(async move {
                if n == 1 {
                    let mut s = seen.lock().unwrap();
                    s.push(l.change_memory(|_| ()).is_ok());
                    // The epoch went: the term is the same.
                    let term = l.state().term;
                    l.set_serving(None);
                    assert_eq!(l.state().term, term);
                    s.push(l.change_memory(|_| ()).is_ok());
                    // The same epoch, taken back in a new term.
                    l.set_serving(Some(1));
                    assert_eq!(l.state().term, term + 1);
                    s.push(l.change_memory(|_| ()).is_ok());
                }
                Ok(())
            })
        });
        l.set_serving(Some(1));
        l.ensure_ready().await;
        assert_eq!(*seen.lock().unwrap(), [true, false, false]);
    }

    /// Each takeover attempt has its own number: the work of one attempt changes nothing
    /// while another of the same (term, epoch) runs (round four of the PR 7b-1 review, P1).
    #[tokio::test]
    async fn only_the_running_takeover_attempt_changes_memory() {
        let l = Arc::new(Leadership::manual(Some(1)));
        let (term, epoch) = (l.state().term, 1);
        *l.taking_over.lock().unwrap() = Some((term, epoch, 2));
        let change = |attempt| {
            let l = l.clone();
            async move {
                scoped(
                    Some(Scope::Takeover {
                        term,
                        epoch,
                        attempt,
                    }),
                    async move { l.change_memory(|_| ()).is_ok() },
                )
                .await
            }
        };
        assert!(!change(1).await, "an earlier attempt");
        assert!(change(2).await);
        assert!(!change(3).await);
        *l.taking_over.lock().unwrap() = None;
        assert!(!change(2).await, "the attempt ended");
    }

    /// Every takeover attempt runs under a number of its own, never reused (round five of
    /// the PR 7b-1 review, mutant S8). Two attempts of one (term, epoch) cannot both start
    /// today (no takeover starts while a step down waits), so the number is a second line
    /// behind that rule; this pins that it differs between attempts.
    #[tokio::test]
    async fn each_takeover_attempt_has_a_number_of_its_own() {
        let l = Arc::new(Leadership::manual(None));
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sh = seen.clone();
        l.install_takeover(Box::new(move |_| {
            let seen = sh.clone();
            Box::pin(async move {
                if let Some(Scope::Takeover { attempt, .. }) = Scope::current() {
                    seen.lock().unwrap().push(attempt);
                }
                Ok(())
            })
        }));
        for _ in 0..3 {
            l.set_serving(Some(1));
            l.ensure_ready().await;
            l.set_serving(None);
        }
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 3, "{seen:?}");
        let distinct: std::collections::BTreeSet<_> = seen.iter().collect();
        assert_eq!(
            distinct.len(),
            3,
            "an attempt number was used again: {seen:?}"
        );
    }

    /// A step down sent for a term the node already left (it lost that term during the
    /// reload and entered another) is ignored: the new term is not given up.
    #[tokio::test]
    async fn a_step_down_of_a_term_left_meanwhile_is_ignored() {
        let l = Arc::new(Leadership::manual(None));
        let weak = Arc::downgrade(&l);
        counting_hook(&l, move |n| {
            let l = weak.upgrade().unwrap();
            Box::pin(async move {
                if n == 1 {
                    // Lost and taken back during the reload: a new term.
                    l.set_serving(None);
                    l.set_serving(Some(1));
                    Err("a broken file".to_owned())
                } else {
                    Ok(())
                }
            })
        });
        l.set_serving(Some(1));
        let term = l.state().term;
        l.ensure_ready().await;
        assert_eq!(l.state().role, Role::Leader { epoch: 1 });
        assert_eq!(l.state().term, term + 1);
        #[cfg(feature = "postgres")]
        {
            assert!(lease::stale_step_down((1, 4), 2, Some(4)));
            assert!(lease::stale_step_down((2, 4), 2, Some(5)));
            // `None`: the fence was cleared (stepped down, or found deposed).
            assert!(lease::stale_step_down((2, 4), 2, None));
            // The epoch held, whether or not the self-fence came: not too late.
            assert!(!lease::stale_step_down((2, 4), 2, Some(4)));
        }
    }

    /// A reload that hangs is cut off at its time limit, and one that panics is caught: each
    /// is counted, the node does not serve and steps down, the cut-off attempt no longer
    /// runs, and the task that ran it (a job timer's) goes on.
    #[tokio::test(start_paused = true)]
    async fn a_hung_or_panicking_reload_steps_down() {
        let l = Arc::new(Leadership::manual(None));
        l.set_reload_timeout(Duration::from_millis(500));
        counting_hook(&l, |n| {
            Box::pin(async move {
                if n == 1 {
                    std::future::pending::<()>().await;
                } else if n == 2 {
                    panic!("a takeover reload made to panic by a test");
                }
                Ok(())
            })
        });
        l.set_serving(Some(1));
        let a = l.clone();
        // An hour is far past the limit: with paused time a reload that is never cut off
        // fails here at once instead of hanging the test.
        tokio::time::timeout(
            Duration::from_secs(3600),
            tokio::spawn(async move { a.ensure_ready().await }),
        )
        .await
        .expect("the reload was cut off")
        .expect("the task goes on");
        let c = l.counters();
        assert_eq!(c.takeover_timeouts.load(Ordering::SeqCst), 1);
        assert_eq!(c.takeover_reloads[1].load(Ordering::SeqCst), 1);
        assert_eq!(l.state().role, Role::Standby);
        // The cut-off attempt has ended: its step, still pending, gets no record written
        // (`cluster_status::hold`) and changes nothing in memory.
        assert_eq!(
            *l.taking_over.lock().unwrap(),
            None,
            "the cut-off attempt still runs"
        );
        tokio::time::advance(MAX_RELOAD_BACKOFF).await;
        let mut timer = JobTimer::new(Duration::from_secs(3600), &l);
        l.set_serving(Some(2));
        let b = l.clone();
        // The job timer's own wait runs the reload, which panics.
        let job = tokio::spawn(async move {
            tokio::time::timeout(Duration::from_secs(1), timer.next(&b)).await
        });
        assert!(job.await.is_ok(), "a panic in the hook ended the job task");
        assert_eq!(c.takeover_panics.load(Ordering::SeqCst), 1);
        assert_eq!(c.takeover_reloads[1].load(Ordering::SeqCst), 2);
        assert_eq!(l.state().role, Role::Standby);
        assert!(!l.is_serving());
    }

    /// The gate runs a request, the blocking-pool work it queues and the body of its answer
    /// under the term it admitted the request in; the takeover reload runs under its own
    /// scope; a stream re-check made in another term than its request's is refused.
    #[tokio::test]
    async fn work_runs_under_the_term_it_was_admitted_in() {
        use axum::routing::get;
        use tower::ServiceExt;
        let l = Arc::new(Leadership::manual(Some(1)));
        let in_reload = Arc::new(std::sync::Mutex::new(None));
        let seen = in_reload.clone();
        l.install_takeover(Box::new(move |_| {
            let seen = seen.clone();
            Box::pin(async move {
                *seen.lock().unwrap() = Some(Scope::current());
                Ok(())
            })
        }));
        let lb = l.clone();
        let app = axum::Router::new()
            .route(
                "/token",
                get(move || {
                    let l = lb.clone();
                    async move {
                        let carry = crate::telemetry::Carry::capture();
                        let on_pool = tokio::task::spawn_blocking(move || {
                            carry.run(|| (Scope::current(), admitted_term()))
                        })
                        .await
                        .unwrap();
                        let first = admitted_term();
                        let l2 = l.clone();
                        // A stream: each frame says its scope and whether its term is served.
                        let frames = futures_util::stream::unfold(0, move |n| {
                            let l = l2.clone();
                            async move {
                                (n < 2).then(|| {
                                    let line =
                                        format!("{:?} {};", admitted_term(), l.serves_admitted());
                                    (
                                        Ok::<_, std::io::Error>(axum::body::Bytes::from(line)),
                                        n + 1,
                                    )
                                })
                            }
                        });
                        let _ = l;
                        (
                            [
                                ("x-first", format!("{first:?}")),
                                ("x-pool", format!("{on_pool:?}")),
                            ],
                            axum::body::Body::from_stream(frames),
                        )
                    }
                }),
            )
            .layer(axum::middleware::from_fn_with_state(
                (l.clone(), Listener::Main),
                gate,
            ));
        let r = app
            .clone()
            .oneshot(
                Request::get("/token")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(
            *in_reload.lock().unwrap(),
            Some(Some(Scope::Takeover {
                term: 1,
                epoch: 1,
                attempt: 1
            }))
        );
        let h = |k: &str| r.headers()[k].to_str().unwrap().to_owned();
        assert_eq!(h("x-first"), "Some((1, 1))");
        assert_eq!(
            h("x-pool"),
            "(Some(Term { term: 1, epoch: 1 }), Some((1, 1)))"
        );
        // The node loses the lead and takes it back (a new term) before the body is read:
        // the frames are still made under the first term, which is not served any more.
        l.set_serving(None);
        l.set_serving(Some(1));
        l.ensure_ready().await;
        assert_eq!(l.serving(), Some((2, 1)));
        let body = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
        assert_eq!(body, "Some((1, 1)) false;Some((1, 1)) false;");
        assert_eq!(Scope::current(), None);
    }

    /// Every place the server crate starts work that runs apart from the request that
    /// queued it (a thread, a task, the blocking pool, a job timer) is listed here with how
    /// that work gets its scope ([`Scope`]), so a new one fails this test until it says.
    /// Work with no scope is refused by the Postgres stores, so a place missed here fails
    /// closed; this list is what makes it work at all.
    #[test]
    fn every_place_that_starts_work_says_how_it_is_scoped() {
        const SPAWNS: &[&str] = &[
            "tokio::spawn(",
            "spawn_blocking(",
            "std::thread::spawn(",
            "std::thread::Builder::new()",
            "JobTimer::new(",
            "handle.spawn(",
            "h.spawn(",
            "self.rt.spawn(",
        ];
        // (file, how many, how the work is scoped)
        const PLACES: &[(&str, usize, &str)] = &[
            ("state.rs", 1, "AppState::blocking: Carry takes the caller's scope along"),
            ("authz/pipeline.rs", 1, "on_blocking_pool: Carry takes the caller's scope along"),
            ("cluster.rs", 4, "the lease thread: it reaches the stores through LeaderLease only, which is not fenced; the takeover's own task (its reload runs under Scope::Takeover); the end of a takeover and the put back of a failed one (no store)"),
            ("lib.rs", 26, "listeners and their shutdown, the job timers (each run under Scope::Term of its JobTimer), the timer that tries again a tenant's notifier that could not start (a reconcile, under the lock of forget_unserved, as at a tenants reload; a notifier it starts is gated as any other), sink shutdown waits (the tenants' notifiers and export sinks among them), the leader lease stop at the end of run (it reaches only the lease thread); no store access of their own; the cluster report task, which reaches only the ClusterStore, whose report and reads take no admission (advisory rows, written on every node); the pod label task, which reads the leadership and the DPoP fence in memory and calls the Kubernetes API, no store; the timer of the keys of [encryption] and its run on a thread that may block, under Scope::Term of its JobTimer, whose rows and records go through stores that check the term, and which on a node that does not lead only forgets keys"),
            ("auto_prune.rs", 2, "its JobTimer; each run is a task under Scope::Term of the pair it was started in"),
            ("notify.rs", 2, "the approval expiry and outbox prune threads: with a gate (Workers), each step under Scope::Term of the term it began in, nothing while the node does not serve"),
            ("sink/owed.rs", 2, "its JobTimer; each page of what the sink is owed is a task under Scope::Term of the pair the run was started in"),
            ("sink.rs", 1, "the delivery thread: with a gate (Workers), each delivery and its settling under Scope::Term of the item's term, nothing while the node does not serve"),
            ("audit_export/mod.rs", 1, "the export thread: with a gate (Workers), each step under Scope::Term of the term it began in, its cursors registered again at each new term"),
            ("delegated_keys/mod.rs", 1, "the thread that keeps the delegated token keys: with a leader lease each step is under Scope::Term of the term served, and a step whose term ended changes nothing; the only node of a store has no scope"),
            ("dpop.rs", 1, "the DPoP liveness beat: on SQLite a write to its file; with a gate (Workers), each write under Scope::Term, none while the node does not serve"),
            ("external_signer/core.rs", 2, "the external signer's thread: no store"),
            ("external_signer/pkcs11/login.rs", 1, "the thread that reads an HSM's PIN file again: no store"),
            ("external_signer/pkcs11/module.rs", 1, "the thread that loads the PKCS#11 module at a start or a keys reload: no store"),
            ("external_signer/pkcs11/workers.rs", 1, "the threads that call the PKCS#11 module: no store"),
            ("external_signer/test_vault.rs", 2, "tests only: the threads of the Vault the tests start, no store"),
            ("cloud/refresh.rs", 1, "the thread that refreshes a cloud signer's credentials (AWS or Google Cloud) over HTTP: no store"),
            ("client_spiffe_endpoint.rs", 1, "fetches a SPIFFE bundle: no store"),
            ("client_spiffe.rs", 2, "fetches a SPIFFE bundle, with the place of the request that starts it, and writes its file, without: no store"),
            ("issuer_keys.rs", 1, "on_blocking_pool: reads key files, no store"),
            ("tenancy/reads.rs", 1, "a reload's reading of all the tenants' files and the checks of them, which go on when the reload is gone: no store, no scope"),
            ("reload_reads.rs", 2, "a reload's or a cluster report's read of its files, or a reload's connection to Vault, in a task or on a thread of its own: no store"),
            ("listen.rs", 1, "the accept loop: each request goes through the gate"),
            ("telemetry.rs", 2, "the OpenTelemetry exporter: no store"),
            ("idp/jwks.rs", 1, "the IdP key fetch, with the place of the request that starts it: no store"),
            ("user_exchange/memory.rs", 1, "a request to a token broker for a user's token (ADR-0046): it keeps the place of the request that causes it, and reads and writes no store"),
            ("user_exchange/source.rs", 1, "the signature of the statement for a token broker: it reads and writes no store, and the task of memory.rs it is made for has no scope that could go along"),
            ("tenancy/routes.rs", 1, "the build of a tenant's state for its routes: a task under the Scope of the request that started it (cluster::scoped), which that request and the ones after it await"),
            ("tenancy/taken_out.rs", 3, "the drop of a tenant's state that is out of force, on the blocking pool or a thread of its own, and the watch over an open stream of one: no store, no scope"),
            ("routes/opened_export.rs", 1, "the lines of an opened copy: a task under the Scope of its request (cluster::scoped)"),
            ("tenancy/policy_checks.rs", 1, "the threads that check the tenants' files and policies, which the reload that starts them waits for: no store, no scope"),
            ("tenancy/egress.rs", 2, "the thread that reads this host's interface addresses for the egress rule's check of the server's own listeners: no store, no scope; the lookup of a name, a call of the system resolver, with the place of its request; no store"),
            ("tenancy/readiness.rs", 1, "the read of a tenant's chain head for its readiness: a task under the Scope of the request that started it (cluster::scoped), whose result every request that asks meanwhile shares"),
            (
                "console_oidc/mod.rs",
                3,
                "the audit record of a console sign-in or step-up, and that of a logout or \
                 revocation (audit_standing), on the default tenant's handle, awaited by its \
                 request or by its to_the_end task: Carry takes the scope of either along; what \
                 such a request writes and records (to_the_end): a task under the Scope of the \
                 request that started it (cluster::scoped)",
            ),
            (
                "console_oidc/sessions.rs",
                1,
                "a console sign-in or session store call, awaited by its request on the leader \
                 or by the maintenance pass: Carry takes the scope of either along; a fenced write \
                 on Postgres",
            ),
            (
                "oidc_client/mod.rs",
                1,
                "the one fetch of an identity provider's discovery document that every sign-in \
                 in need of it awaits: no store, and the document decides nothing on this node",
            ),
            ("main.rs", 1, "the process's signal wait: no store"),
        ];
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        fn rs_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(dir).unwrap() {
                let path = e.unwrap().path();
                if path.is_dir() {
                    rs_files(&path, out);
                } else if path.extension().is_some_and(|x| x == "rs") {
                    out.push(path);
                }
            }
        }
        rs_files(&root, &mut files);
        let mut found = std::collections::BTreeMap::new();
        for file in &files {
            let name = file
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if name.ends_with("_tests.rs") || name.ends_with("/tests.rs") {
                continue;
            }
            let text = std::fs::read_to_string(file).unwrap();
            let text = text.split("\n#[cfg(test)]\nmod ").next().unwrap();
            let code: String = text
                .lines()
                .filter(|l| !l.trim_start().starts_with("//"))
                .collect::<Vec<_>>()
                .join("\n");
            let n: usize = SPAWNS.iter().map(|p| code.matches(p).count()).sum();
            if n > 0 {
                found.insert(name, n);
            }
        }
        let listed: std::collections::BTreeMap<String, usize> = PLACES
            .iter()
            .map(|(f, n, why)| {
                assert!(!why.is_empty());
                ((*f).to_owned(), *n)
            })
            .collect();
        assert_eq!(
            found, listed,
            "a place that starts work apart from its request changed: say in PLACES how its \
             work gets its scope (crate::cluster::Scope)"
        );
    }

    /// The sources of the server, without tests, comments, and (with `squeeze`) blanks.
    fn sources(squeeze: bool) -> Vec<(String, String)> {
        sources_of("src", "", squeeze)
    }

    /// The sources of the proxy crate, which the server mounts (its MCP sessions and the
    /// answers it awaits), named `proxy/<path>`.
    fn proxy_sources(squeeze: bool) -> Vec<(String, String)> {
        sources_of("../attenuo-proxy/src", "proxy/", squeeze)
    }

    /// The non-test sources under `dir` (from this crate's manifest), named `prefix` and
    /// their path under it, without the test modules and comment lines, and with no blanks
    /// when `squeeze`.
    fn sources_of(dir: &str, prefix: &str, squeeze: bool) -> Vec<(String, String)> {
        fn rs_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(dir).unwrap() {
                let path = e.unwrap().path();
                if path.is_dir() {
                    rs_files(&path, out);
                } else if path.extension().is_some_and(|x| x == "rs") {
                    out.push(path);
                }
            }
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(dir);
        let mut files = Vec::new();
        rs_files(&root, &mut files);
        let mut out = Vec::new();
        for file in &files {
            let name = format!(
                "{prefix}{}",
                file.strip_prefix(&root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            );
            if name.ends_with("_tests.rs") || name.ends_with("/tests.rs") {
                continue;
            }
            let text = std::fs::read_to_string(file).unwrap();
            let text = text.split("\n#[cfg(test)]\nmod ").next().unwrap();
            let lines = text.lines().filter(|l| !l.trim_start().starts_with("//"));
            let code = if squeeze {
                lines
                    .flat_map(|l| l.chars().filter(|c| !c.is_whitespace()))
                    .collect()
            } else {
                lines.collect::<Vec<_>>().join("\n")
            };
            out.push((name, code));
        }
        out.sort();
        out
    }

    /// How often `code`, squeezed, takes the lock of the tenants' reloads
    /// (`tenancy::reload_lock::ReloadLock`), whole or for one tenant: by the names of its two
    /// methods, whatever the lock is called there and however its wait is awaited.
    fn takers_of_the_reload_lock(code: &str) -> usize {
        // Another `whole`, which takes no lock: the pool of the MCP sessions of all tenants.
        const NO_LOCK: &str = "session_shares.whole()";
        let called = [
            ".whole(",
            ".of_tenant(",
            "ReloadLock::whole",
            "ReloadLock::of_tenant",
        ];
        let called: usize = called.iter().map(|c| code.matches(c).count()).sum();
        called - code.matches(NO_LOCK).count()
    }

    /// [`takers_of_the_reload_lock`] sees each of these ways to write a taker. It does not see a
    /// call through a renamed import of the type.
    #[test]
    fn a_taker_of_the_reload_lock_is_seen_by_any_name() {
        for (code, takers) in [
            ("let_held=tenancy.reload.whole().await;", 1),
            ("letlock=&tenancy.reload;let_held=lock.whole().await;", 1),
            ("timeout(LIMIT,lock.of_tenant(&id)).await", 1),
            ("ReloadLock::whole(&tenancy.reload).await", 1),
            ("lock.whole().await;lock.of_tenant(&id).await;", 2),
            ("with_session_pool(state.session_shares.whole());", 0),
            ("crate::reload_reads::of_tenant(id.as_str())", 0),
        ] {
            assert_eq!(takers_of_the_reload_lock(code), takers, "{code}");
        }
    }

    /// Every reload that reads files or keys under a lock of the tenants' or the platform chain's
    /// asks for its term as soon as it has it, before it reads: a takeover takes the same locks,
    /// and stands behind any number of them. A new taker of such a lock fails this test until it
    /// does the same, or says here why it need not.
    #[test]
    fn every_reload_under_a_lock_of_the_tenants_asks_for_its_term_first() {
        // (file, how it takes the last lock it needs, right before it asks)
        const RELOADS: &[(&str, &str)] = &[
            (
                "routes/admin.rs",
                "crate::tenancy::lock_tenants_reload(&state)",
            ),
            ("tenancy/admin.rs", "tenancy.reload.whole()"),
            (
                "tenancy/guard.rs",
                "Arc::clone(&default.policy_reload).lock_owned()",
            ),
            (
                "tenancy/key_reload.rs",
                "Arc::clone(&entry.reload).lock_owned()",
            ),
            (
                "tenancy/platform_keys.rs",
                "Arc::clone(&state.platform_chain().reload).lock_owned()",
            ),
            ("tenancy/policy_reload.rs", "tenancy.reload.of_tenant(&id)"),
        ];
        // The other takers, one in each file: the helper that takes the tenants reload's lock,
        // the takeover's wait for every tenant's, and a retire, which asks on the blocking pool
        // before it reads.
        const OTHERS: &[&str] = &[
            "tenancy/mod.rs",
            "tenancy/key_reload.rs",
            "tenancy/names.rs",
        ];
        for (name, code) in sources(true) {
            let code = code.replace("crate::tenancy::key_reload::may_still", "may_still");
            let reload = RELOADS.iter().find(|(file, _)| *file == name);
            let taken = code.matches(".reload).lock_owned()").count()
                + takers_of_the_reload_lock(&code)
                + code
                    .matches("=crate::tenancy::lock_tenants_reload(")
                    .count();
            let known = usize::from(reload.is_some()) + usize::from(OTHERS.contains(&&*name));
            assert_eq!(
                taken, known,
                "{name}: takers of a lock of the tenants' reloads"
            );
            let asks = code.matches("may_still_change(").count()
                - code.matches("fnmay_still_change(").count();
            assert_eq!(
                asks,
                usize::from(reload.is_some()),
                "{name}: asks for a term"
            );
            if let Some((_, lock)) = reload {
                let at_once = format!("{lock}.await;may_still_change(");
                assert!(code.contains(&at_once), "{name}: asks later than it could");
            }
        }
    }

    /// Every change of what the node enforces from memory goes through
    /// [`Leadership::change_memory`], which refuses work whose term is not the one served
    /// (round three of the PR 7b-1 review: a reload admitted in term 1 swapped the keys in term
    /// 3). A call of a mutator of the sets in force outside it fails this test, unless listed
    /// with its reason; so does a new field of interior mutability anywhere in the server,
    /// until it says what it holds and why a request of another term cannot loosen it.
    #[test]
    fn every_change_of_what_the_node_enforces_checks_the_term() {
        const GUARDED: &str = "inside Leadership::change_memory";
        const PUT_BACK: &str = "inside Leadership::put_back_memory, the put back of a failed \
                                takeover, after the stores' admission was withdrawn";
        const KEYRING: &str = "inside tenancy::put_keyring_in_force, which runs it inside \
                               Leadership::change_memory with the keyring";
        const HOLD_OR_GUARDED: &str = "each inside Leadership::hold_memory or \
                                       Leadership::change_memory. In hold_memory three \
                                       (hold_tenants, hold_refused and hold_one, counted under \
                                       hold_memory): the held tenants' entries lose their \
                                       keys, nothing else changes. In change_memory the two of \
                                       put_keyring_in_force: the new keyring with the tenants \
                                       that get keys held, then with their keys once their \
                                       chains have them";
        const DELEGATED: &str = "one inside Leadership::change_memory: the certificates of the \
                                 store and the keys the leader made; one inside \
                                 Leadership::hold_memory, on a node that does not lead any \
                                 more, and at the begin of a term before the rows are read: \
                                 the keys in force without the delegated ones, so nothing is \
                                 trusted or signed with that was not before";
        const INSTALL: &str = "AppState::install_tenancy, on the only handle to a state that \
                               does not serve yet (Changing::unshared from &mut AppState), at \
                               a start with tenancy on";
        // The mutators of the sets in force, as they read with no blanks. The sets in an
        // `InForce` cell take the `Changing` proof that only `change_memory` and
        // `put_back_memory` make, so the compiler checks them first; the audit log's signer
        // and trust (another crate) only here.
        const MUTATORS: &[&str] = &[
            ".swap(",
            ".put_back(",
            "set_checkpoint_signer(",
            "SignerSwap::commit",
            "trust_checkpoint_keys(",
            "apply_checkpoint_trust(",
            ".loaded_policies.update(",
            ".loaded_policies.replace(",
            "put_back_memory(",
            "Changing::for_tests(",
            "Changing::unshared(",
            ".replace_others(",
            ".put_back_others(",
            ".replace_keyring(",
            ".replace_guard(",
            "chain_set_signer(",
            "chain_apply_trust(",
            "chains_give_keys(",
            "hold_memory(",
        ];
        // (file, mutator, how many, why it may run)
        const CALLS: &[(&str, &str, usize, &str)] = &[
            ("routes/keys.rs", ".swap(", 2, GUARDED),
            ("routes/keys.rs", "SignerSwap::commit", 1, GUARDED),
            ("routes/keys.rs", "apply_checkpoint_trust(", 1, GUARDED),
            ("routes/admin.rs", ".swap(", 4, GUARDED),
            ("routes/admin.rs", ".loaded_policies.update(", 1, GUARDED),
            ("routes/tls_reload.rs", ".swap(", 1, GUARDED),
            ("takeover.rs", ".swap(", 4, PUT_BACK),
            ("takeover.rs", ".put_back(", 3, PUT_BACK),
            ("takeover.rs", "SignerSwap::commit", 1, PUT_BACK),
            ("takeover.rs", "apply_checkpoint_trust(", 1, PUT_BACK),
            ("takeover.rs", ".loaded_policies.replace(", 1, PUT_BACK),
            ("takeover.rs", ".put_back_others(", 1, PUT_BACK),
            ("tenancy/admin.rs", ".replace_others(", 1, KEYRING),
            ("tenancy/key_reload.rs", ".swap(", 1, GUARDED),
            ("tenancy/key_reload.rs", ".replace_keyring(", 3, GUARDED),
            ("tenancy/imports.rs", ".replace_keyring(", 1, GUARDED),
            ("takeover.rs", ".replace_keyring(", 1, PUT_BACK),
            ("takeover.rs", ".replace_guard(", 1, PUT_BACK),
            ("tenancy/guard.rs", ".swap(", 1, GUARDED),
            ("delegated_keys/manager.rs", ".swap(", 2, DELEGATED),
            (
                "delegated_keys/manager.rs",
                "hold_memory(",
                1,
                "hold_none: the delegated keys of a node that does not lead any more, or that \
                 has not read the rows of its term yet, leave its memory. It only takes keys \
                 away, so whatever the term it loosens nothing",
            ),
            ("tenancy/guard.rs", ".loaded_policies.update(", 1, GUARDED),
            ("tenancy/guard.rs", ".replace_guard(", 1, GUARDED),
            ("tenancy/policy_reload.rs", ".replace_others(", 1, GUARDED),
            ("tenancy/names.rs", ".replace_others(", 1, GUARDED),
            (
                "tenancy/mod.rs",
                "hold_memory(",
                3,
                "hold_tenants: a reconnect's hold of tenants whose chain the full rollback check \
                 could not judge; hold_refused and hold_one: the hold of tenants whose import \
                 does not agree or whose chain did not take their keys. They only take keys \
                 away, so a request of another term cannot loosen what the node enforces \
                 through them",
            ),
            ("tenancy/mod.rs", ".replace_keyring(", 5, HOLD_OR_GUARDED),
            (
                "tenancy/platform.rs",
                "chain_set_signer(",
                2,
                "install: the platform chain's key, at a start before the store's signer runs \
                 and before the state serves, or in a takeover before its promotion, while no \
                 request is admitted to the new term, or by the full check's loader on a node \
                 that holds no platform key yet; the second call takes the signer just set off \
                 again when the trust is refused; no request writes to the platform chain",
            ),
            (
                "tenancy/platform.rs",
                "chain_apply_trust(",
                2,
                "install, as above; the second puts the trust back as it was when the new \
                 one is refused",
            ),
            // The platform keys reload puts the signer in force before back after a failed
            // swap, in the swap's own change_memory.
            ("tenancy/platform_keys.rs", "chain_set_signer(", 1, GUARDED),
            ("tenancy/platform_keys.rs", "chain_apply_trust(", 1, GUARDED),
            ("state.rs", ".swap(", 2, INSTALL),
            ("state.rs", ".loaded_policies.replace(", 1, INSTALL),
            ("state.rs", ".replace_guard(", 1, INSTALL),
            ("state.rs", ".replace_keyring(", 1, INSTALL),
            (
                "state.rs",
                "chain_set_signer(",
                2,
                "give_chain_key (a tenant's signer) and close_chain_on (the signer set to none, \
                 which only takes a key away): run only after change_memory passed for the \
                 change that gives the keys (a tenants or tenant keys reload, which return \
                 first when it refuses, or a takeover's re-read and its platform keys step; \
                 put_keyring_in_force closes the chains again when it refuses the last step), \
                 put_back_memory (a failed takeover, which also puts the tenants' chain keys \
                 back just before, after the stores' admission was withdrawn), hold_memory (a \
                 reconnect's hold, which installs no key: the held chains' signer and trust \
                 taken away), or \
                 AppState::install_tenancy before the state serves",
            ),
            (
                "state.rs",
                "chain_apply_trust(",
                2,
                "give_chain_key and close_chain_on, as chain_set_signer above",
            ),
            (
                "state.rs",
                "chains_give_keys(",
                2,
                "install_chain_keys_on: the chains closed, then the chains given keys, as \
                 chain_set_signer above",
            ),
            ("state.rs", ".replace_others(", 1, INSTALL),
            ("state.rs", "Changing::unshared(", 1, INSTALL),
            (
                "takeover.rs",
                "put_back_memory(",
                1,
                "the undo of a failed takeover, which the leadership runs after it withdrew \
                 the stores' admission and ended the takeover's own work",
            ),
            (
                "external_signer/pkcs11/login.rs",
                ".swap(",
                1,
                "whether an HSM's PIN file is being read again: an atomic flag, not a set in force",
            ),
            (
                "client_spiffe_endpoint.rs",
                ".swap(",
                1,
                "an atomic flag, not a set in force",
            ),
            (
                "encryption/run_limits.rs",
                ".swap(",
                2,
                "a log flag, which readiness and the metrics read too",
            ),
            ("forwarded.rs", ".swap(", 1, "a log counter"),
            ("listen.rs", ".swap(", 1, "a log flag"),
            ("metrics.rs", ".swap(", 1, "a metric"),
            ("telemetry.rs", ".swap(", 1, "the exporter's state"),
        ];
        // (file, interior-mutable fields, what they hold)
        //
        // Only this crate and attenuo-proxy are scanned. attenuo-kms is not: its Vault client's
        // token says which credential attenuo presents to Vault, not what this node allows or
        // refuses, and every node reads its own token file. Its key cache (`cache.rs`) is not a
        // set in force either: it drops keys by its own bounds, in any term. A server has one with
        // `[encryption]` (`encryption/service.rs`), which no config reaches yet: a key says what
        // can be opened, not what is allowed, and a node that does not lead empties it. Nor is
        // attenuo-encryption, whose `OpeningWrapper` holds the key of `[encryption]` once it is
        // open, the attempt to open it that runs and how the last one failed.
        const FIELDS: &[(&str, usize, &str)] = &[
            ("approval_tokens.rs", 1, "approval tokens already signed, each tied to the keys generation and the grant it was signed from: read only after the approval's state was read from the store"),
            ("routes/authzen.rs", 1, "one request's own state"),
            ("routes/encryption_keys.rs", 1, "what is still to be sent of one key bundle, which a clock lets go of: one answer's own state"),
            ("routes/shown_entry.rs", 1, "with tenancy on, how many reads of the audit log of each tenant may ask for keys at once: places taken and given back, which decide no call"),
            ("authz/authorizer.rs", 1, "verified chains, keyed by the keys generation they were verified under: a reload starts a new one"),
            ("authz/pipeline.rs", 4, "the run and user locks, and test hooks"),
            ("authz/quarantine.rs", 12, "holds: they only refuse; one goes only after its request's own store write or record went in, which the stores refuse outside the request's term"),
            ("authz/shared_policy.rs", 1, "the policy set in force: changed through change_memory"),
            ("audit_export/mod.rs", 6, "the export thread's state: each step acts in one term (Workers), and a batch of an earlier term is never sent; a test record of the kind of background work the thread ran as"),
            ("auto_prune.rs", 4, "the automatic prune's status, read by no decision"),
            ("client_pki.rs", 3, "certificate path answers, keyed by the CA file in force (an agents reload puts in new ones)"),
            ("client_spiffe.rs", 3, "SPIFFE bundles, fetched from their source"),
            ("client_spiffe_endpoint.rs", 6, "SPIFFE bundles, fetched from their source"),
            ("clientauth.rs", 1, "the agents and peps in force: changed through change_memory"),
            ("cluster.rs", 55, "the leadership's own state: its role, counters and gauges (the replication and rollback ones too, the unjudged references, the chains of tenants that are not served, the chains the sink was late for, the audit store's count of the chains with no delivery that counts, the import pins that are not the leader's, the requests that wait at the gate, and whether the digests in force wait to be recorded again), the clock gap, the in-force lock, how many changes asked for a record of the digests in force and which of them the last try covered, the digests a tenant keys reload recorded in force ahead of its swap, the keys digests a takeover kept for tenants it could not read, the accepted digests, and for the report alone what the last refused takeover and the last load refused, the records a takeover holds back and the full rollback check, set once at start (none of them a set in force)"),
            ("delegated_keys/mod.rs", 3, "the end of the keys' thread, the lock that holds that end off while a new key is recorded and published, and whether the thread runs"),
            ("delegated_keys/manager.rs", 8, "the keys the thread made, the certificates it read and the withdrawal still owed to the store, all of one (term, epoch) and dropped with it; the lock that makes one key at a time; the hold of a keys reload on the first of these locks; and whether its last try failed or has to wait, or the rows of a new term are not read yet, which only the metrics and readiness show. What of them is in force goes there through change_memory"),
            ("dpop.rs", 13, "proof jtis seen (only refuses more), the liveness beat, the restart and takeover fence (only rises, so only refuses more), whether a takeover set it (the refusal text only), and the check of the tenants served, set once at start"),
            ("early_close.rs", 1, "one response's own state"),
            ("encryption/measure.rs", 4, "metrics, read by no decision: the calls to the key service of [encryption] by result, the data keys made, and the log's count of records with their header only (ADR-0040)"),
            ("encryption/outage.rs", 1, "whether the keys of [encryption] work, as last seen, and the records about an outage that wait for the timer (ADR-0040): only readiness and the metrics read it"),
            ("encryption/service.rs", 3, "the keys of a server with [encryption] (ADR-0040): the stores they are kept in, given once at start; the ring of the epoch led at and those of terms before, which the timer empties; and the lock one run of the timer holds. Keys, not what the node enforces: a store refuses a write outside its term whatever key it is sealed under"),
            ("encryption/of_server.rs", 3, "the store whose answers the start rules of [encryption] are asked again before each term, and the log's count of records with their header only, for the metrics (ADR-0040): each set once at start; and the lock that lets one rewrap of wrapped keys run at a time on this node, which holds nothing"),
            ("encryption/ring.rs", 35, "one tenant's key ring (ADR-0040): the keys it keeps, whether the key service refused them, the other rows it refused lately, the handle each is used under, its wrapped key as its row had it last and when the key service last answered for it, their key records and whether they were written, their order of use, the count of forgets, the lock that makes one key at a time (and a test's hold of it), and ten test hooks; and, for one page of the audit list, on the one thread that opens it, the calls it has left, why the key service could not be used, and the chain's key records once they are read; keys, not what the node enforces, and no config reaches it yet"),
            ("encryption/run_limits.rs", 2, "the keys of the run limits that a server with [encryption] opens before it serves, given once at start, and whether they did not open (ADR-0040): only readiness and the metrics read it, and a call that needs such a key asks the store itself"),
            ("encryption/sealer.rs", 1, "a tenant's value sealer (ADR-0040): the lock under which one operation at a time writes key records to the chain; it holds nothing, and no config reaches it yet"),
            ("forwarded.rs", 4, "log counters"),
            ("idp/jwks.rs", 1, "the IdP's keys, fetched from it"),
            ("idp/wag.rs", 4, "each [[wag_issuers]] entry's count of the live replay markers its grants hold, and the most it may hold (set at start): kept by each process from its start and not read back from the store, so after a restart or a takeover an entry may hold its share again on top of the markers recorded before; and a test hook"),
            (
                "console_oidc/mod.rs",
                1,
                "the role mappings in force (changed only through change_memory, by the \
                 operators reload)",
            ),
            (
                "oidc_client/mod.rs",
                1,
                "the console's IdP discovery document, fetched from it",
            ),
            (
                "console_oidc/sessions.rs",
                3,
                "the counters of the store as last read, which a sign-in starts at (the store \
                 compares them again before it makes a session), with the count of this node's \
                 changes of them; and, tests only (cfg(test)), the store fault a test asks for",
            ),
            (
                "console_oidc/places.rs",
                2,
                "the places and turns of the callbacks that ask the identity provider, the \
                 sign-ins that a callback is completing, and which accounts have no kept place \
                 after refused codes: which callback goes first, never who may sign in",
            ),
            ("scim/accounts.rs", 2, "one call's place in the store, and the records it writes after it left the store: gone with the call, enforced nowhere"),
            ("scim/arrivals.rs", 1, "which calls of the identity provider are there, in which order they came, and which accounts lost access meanwhile: a call finds here that it was overtaken and gives no access, and what it reads after a takeover is empty with the calls gone; it only refuses, never grants"),
            ("scim/json.rs", 1, "the place in the list of operations of one body, while it is read on one thread: gone with the call, enforced nowhere"),
            ("scim/limits.rs", 1, "test hooks called between the look at an account and the write of the call, and before the look after a fault (cfg(test))"),
            ("scim/metrics.rs", 9, "metrics, read by no decision: refused tokens, refused calls, sessions ended, the accounts by their state, the groups and their members, the calls in the store and waiting for it"),
            ("scim/store_places.rs", 1, "how many calls of the identity provider are inside the store, and those that wait: a bound on work of this process, as that of limits.rs"),
            ("console_scim.rs", 1, "the identity provider's tokens in force: changed through change_memory, by the operators reload"),
            ("in_force.rs", 1, "the cell of a set in force: written only with the Changing proof that change_memory and put_back_memory make"),
            ("issuer_keys.rs", 3, "the keys in force (changed through change_memory) and their generation counter; and the body of one second of the JWKS and of the document with the keys of the audit log, made of the keys it is kept with"),
            ("limits.rs", 20, "the size of the share a tenant served before its own is set gets (set from the tenants in force after each change of them); the two fields a share made for a tenant served before its caps were set starts with (its table size and that it is served); rate windows and in-flight counts, each tenant's rate tables (made at its first request, kept while the tenant is served), each served tenant's share of the in-flight cap, admin share, places kept for its revokes, count of revokes that wait for its state and table size (set from the tenants in force after each change of them, kept while a request still holds a place), the size of each in-flight count and the places it still owes after a shrink, how many each ever gave (cfg(test)), the check of the tenants served, set once at start; and how many opened copies, and how many key bundles, of each chain hold a place, which only refuses one more: a count made late refuses more, never less"),
            ("metrics.rs", 165, "metrics, read by no decision (the access tokens of the external signers in use, for /readyz, the keys of [encryption], the metrics of the identity provider's listener and the counters of users' tokens, each set once at start, and those of each tenant with the upstreams they count, which follow the tenants in force, the tenants' notifier, export and egress series, each tenant's session share gauges, whether the tenancy digest sets are written, the store's tenancy state as last read (set once at a start with tenancy on), the count of directories refused for a retired name, the failed sign-in counters, the count of malformed client messages, the finished TLS handshakes by key exchange, the look-ups of console sessions by result, the callbacks of console sign-ins and the counts of sealed records a sink sent unopened among them)"),
            ("reload_reads.rs", 2, "the reads of the reloads that have not ended, which only refuse one more read; and the limit its tests set"),
            ("replay.rs", 4, "the cap of the share a tenant served before its own is set gets (set from the tenants in force after each change of them); the check of the tenants served, set once at start (a tenant served before its share is set gets a default one, never none); each served tenant's count of live replay markers and its generation (set from the tenants in force after each change of them, read again from the store at each seeding): a count made late refuses more, never less"),
            ("notify.rs", 12, "the notifier threads' state: the outbox cursor names its term (Workers), and a new term drops what an earlier one queued and reads the outbox again; the count of backlog reads refused for now, which only sets when the outbox is read again; the rows queued now, which a read of the outbox skips, and when the next sweep reads it again; a held notifier's backlog, set to drain for good, so it only stores; and the tests' shorter sweep and lower cap of open notices (cfg(test))"),
            (
                "operators.rs",
                2,
                "the operators in force (changed through change_memory), and the grants of \
                 POST /admin/tenants/{tenant}/access (added through change_memory after both \
                 records were written; each ends by itself after its hour)",
            ),
            ("sink.rs", 21, "the runtime and the HTTP client the lanes of the tenants' chains share, each made once; the delivery thread's state: each item names its term (Workers), a new term drops what an earlier one queued and ships what the log says is owed; the gate, the rebuild and the hook told of each delivery are set once (the hook writes the note of the delivery and changes nothing the node enforces; a test may set one in its place, cfg(test)); the lanes of the tenants' chains, each a queue of its own gated as the sink is, with its start tries and the lanes stopped and not yet joined; a lane's deliverer, built once on its own thread; and the test deliverer's records"),
            ("state.rs", 8, "the operators' reload lock; the lock that puts the tenants' shares in force one change at a time, so an older set of tenants is never set last; and what a start with tenancy on read before the stores opened (TenancyAtStart: the tenants, which the name guard changes once the store is open, the tenants' first keys, the keyring installed on the store, the platform key read, the kids put on the platform chain and the chains that took their keys for [tenancy] dropped_audit_kids, whose heads the start has signed), held by the start alone before any state serves and consumed by install_tenancy"),
            ("rollback.rs", 16, "whether a tenant is one not to be served, set by a start and by install_tenancy before the state serves, and the chains a takeover's run passed with no key until the takeover tells them, which both only decide what is logged and counted; the full check's view of the tenants registered now, set once by install_tenancy before the state serves; it reads the registry in force and changes nothing; how a reconnect holds a tenant, set once by takeover::install, which only takes keys away (Leadership::hold_memory); and the tenants the last start or takeover run held, taken by the start (which takes their keys away before the state serves) or by the takeover's re-read of the keys (which judges them before their keys go in force, under the takeover's change_memory); and what reads the platform chain's key for a node that holds none, set once by takeover::install with tenancy on, which installs a key only where none is, held to the rules of a start, before the chain is judged; what reads the platform chain's keys again when those the node holds do not verify the sink's newest checkpoint, set once by takeover::install with tenancy on, which puts no key in force; what reads the `[issuer]` keys again when those the node holds do not verify what the default chain's check read, set once by takeover::install, which puts no key in force either; what is told whether a run could judge the platform chain, set once by takeover::install with tenancy on, which only readiness shows; the chains the sink showed a checkpoint of that did not verify, which only keep a run or a judgement from passing them, and the count of them, which only keeps an older answer from ending one; the count of runs begun and, for each tenant, the last one that had begun when its chain was judged last, which only keep a tenant's keys from going in force; and a test hook called after a run read whether the database holds the platform chain (cfg(test))"),
            ("telemetry.rs", 6, "the tracing exporter's state"),
            ("tenancy/egress.rs", 5, "the origins a set of tenant clients is bound to (the key fetches learn more, up to a bound; a learnt origin only lets a client send where the egress rule already allows), the counts of refusals of the server's own listeners, and the snapshot of this host's interface addresses; none is read by a decision of policy, only by the egress check, whose answer for a new address is refused until read"),
            ("tenancy/keys.rs", 1, "a tenant's keys reload lock"),
            ("tenancy/imports.rs", 1, "a reference to the lock of tenancy/mod.rs that one completion of an import holds; it holds no state of its own"),
            ("tenancy/mod.rs", 31, "the names whose retire ended as not known, which a tenants reload reads again under their row's lock before it judges them (written and read only by the blocking tasks of a retire and of a tenants reload, each of which owns the tenants reload lock also once its request is gone; they only make a reload wait or fail); the lock one completion of a tenant's import holds while it reads and writes the import's records; the imports of the store that the last pass over them found not to agree with their marker or did not judge, kept so each is logged once and read by no decision; the reads of a tenant's chain head for readiness in flight now, so a request meanwhile shares one and a stalled read is not started again; the tenants whose key files a cluster report reads now, so a late read is not started again; the name the next reading of all the tenants' files begins with, which only orders the reads; and test hooks and test overrides (cfg(test))"),
            ("tenancy/reload_lock.rs", 2, "the lock of the tenants reload, which the policy reloads of tenants share, and the own lock of each tenant whose policy reload runs or waits"),
            ("tenancy/platform.rs", 11, "the ids of a platform key a takeover read and has not installed yet, which only keep tenants from claiming it; the platform chain's key as this node installed it, with its JWK Set and the count of installs (what the platform chain's audit reads verify with and the platform keys route shows), the platform keys reload's lock (held around a reload, changes nothing), whether the store is enabled for tenancy, and the record of the digests in force the store's marker names as the last made before the enable (PlatformChain): set at a start, by the takeover's step, by the full rollback check's loader and by the platform keys reload, each where it installs the platform key on the chain itself, the last once, from the marker; they choose the chain the platform's records go to and the key the digests in force are signed and checked with, never what a request is allowed; the store's tenancy state as last read and why the node could not take the platform chain at its last try, which only the metrics and readiness show; and test hooks the platform chain's verify runs after it took the keys and before it waits for a reload to end (cfg(test))"),
            ("tenancy/policy_checks.rs", 5, "the digest of what each tenant's policies were last built from by a check that passed: it only spares a reload the build of the same policies again, and what goes in force is built from the files; the names whose build is in hand, so another pass waits for it; how many tenants a pass built and knew, which only the log shows; the next item of a pass; and the count of builds and the build hook of the tests (cfg(test))"),
            ("tenancy/report_checks.rs", 2, "what the cluster report's last pass over the tenants with changed files found, and the refusals it keeps for a minute: only the report reads them, and nothing goes in force by them"),
            ("tenancy/spec.rs", 1, "when a tenant route last logged why the egress rule refused a URL, so a flood is written once a window; read by no decision"),
            ("tenant.rs", 26, "a tenant's loaded policies' digest (changed through change_memory; twice, in the state and in the parts it is built from), its three reload locks, the registry's other tenants and their keys (changed through change_memory by the tenants reload and a tenant's keys reload, and put back by a failed takeover), the platform guard (changed through change_memory by the guard reload, and put back by a failed takeover), the keyring lock (held around those changes, changes nothing), and the states built for the other tenants with the locks held while one is built (plan PR 8: a cache of what a tenant's spec and keys give, keyed by those very allocations, so it follows each change of them and changes nothing itself; what is out of force is taken out after each change, and each state says that it was, which only ends streams); each tenant's holds, one per name for the process's lifetime (they only refuse a lease or an approval, never allow one); the count of reloads, which only lets a failed build be tried again sooner; the MCP proxy router of a tenant's state, set once when the state is built and before it is kept (its tables are the proxy's, listed under proxy/), never changed; the notifiers and export sinks running for each tenant (plan PR 12: started and stopped by crate::tenancy::workers::reconcile under the lock of forget_unserved, after each change of the tenants in force; they decide nothing, and a state built with others is built again); whether the shutdown took them, after which no reconcile puts workers in place (set and read with their map locked); whether keys are being put in force (under the keyring lock), which only keeps the users' tokens of a tenant from being dropped meanwhile; the build hook and build count of the tests, their hook of what is kept and taken out, their hook at each step that commits, and the step they have refused (cfg(test))"),
            ("user_exchange/memory.rs", 3, "users' tokens got from a token broker (ADR-0046), each kept under the upstream, the URL, the user and the agents it was made for, with the settings each tenant's are got and sent with now (set from the tenants in force after each change of them): no decision reads them, the lease is checked after one is taken and before anything is sent, and a node that takes the lead again finds only tokens within their time; and whether the tenant went, where it is kept and where it is made, after which there are none for good"),
            ("tenancy/taken_out.rs", 1, "one answer's own stream, which is closed when the state it came from is out of force: gone with the answer, enforced nowhere"),
            ("tenancy/user_tokens.rs", 1, "where each tenant's users' tokens are kept, by the tenant's name, and the tenants that were followed last: it follows the tenants in force after each change of them, and holds no more than user_exchange/memory.rs says"),
            ("tls.rs", 2, "the certificate in force (changed through change_memory) and its reload lock"),
            ("external_signer/core.rs", 1, "an external signer's fail-fast state, one per class of signature"),
            ("external_signer/test_vault.rs", 3, "a Vault for the tests, in the tests' process: its keys, what it signed, and the flags that make it refuse and stop"),
            ("external_signer/limiter.rs", 3, "the slots of an external signer's rate limit with its rate (changed inside change_memory by the keys reload, and put back by a failed takeover), what the platform's own signers owe of them and the tenants that share them: they only refuse a signature or make it wait; whether a signer is still being connected, until when its first signatures may wait and the slots it holds for them; and the clock its tests move by hand, with the thread that makes a server by it"),
            ("external_signer/gcp_kms.rs", 3, "the access token Google refused last, and the longest message it has signed: which token is replaced and how a refusal for a size is told from another one, never what the node enforces"),
            ("external_signer/pkcs11/fake.rs", 4, "tests only (cfg(test)): the state of the module the tests make up"),
            ("external_signer/pkcs11/hsm.rs", 5, "the longest message the HSM has signed, which tells a refusal for a size from another one, the PIN an HSM's sessions log in with, the last refusal of one, and the public key that the first session read, set once, which a session's test signature is checked with: what the server signs in with at the HSM and whether a session is used, never what the node enforces"),
            ("external_signer/pkcs11/login.rs", 5, "whether an HSM's PIN file is being read, whether a login to a token is under way, the digests of the PINs the token refused and took, the unclear answers in a row and whether it said that its PIN is locked: they only refuse a login"),
            ("external_signer/pkcs11/lost.rs", 5, "how many threads did not come back from the PKCS#11 module or are closing their sessions, when each piece of work counts as a hang, and the pools that are told of it: they only decide whether a new thread is started"),
            ("external_signer/pkcs11/workers.rs", 3, "the calls that wait for the PKCS#11 module, the sessions with what is known of them and the threads that use them: they only decide which signature is asked for, when, and with which session"),
            ("external_signer/vault.rs", 1, "the last refusal of the Vault token: with which token a signature was refused and how long it may wait for the token file; it decides nothing this node allows"),
            ("cloud/refresh.rs", 2, "a cloud signer's temporary credentials (AWS or Google Cloud) and how their last refresh went, held by the provider and by its refresh thread: what the server signs in with at the key service, never what the node enforces"),
            ("proxy/label.rs", 6, "requests forwarded (calls allowed, list requests and the rest) whose answers may still arrive, the counter that names the POST holding them, and those one body has answered, claimed, or taken and not relayed yet: they pass on the answer of a call decided in its own term, and decide nothing new"),
            ("proxy/listed.rs", 1, "the tool names each upstream listed: they only narrow what is allowed"),
            ("proxy/records.rs", 1, "the bound on repeated records: it writes fewer records and decides nothing"),
            ("proxy/session.rs", 3, "MCP session owners: a request must match its session's owner, so they only refuse; each request is decided in its own term; the places a session pool holds and its most (with tenancy on, set from the tenants in force after each change of them): a share set late refuses more, never less, and a live session is never ended by it; and the registries a pool sweeps, which only drops bindings already expired"),
            ("session_shares.rs", 3, "each tenant's share of the proxy's sessions, by name, and the size of the share a tenant whose proxy is built before its share is set gets (both set from the tenants in force after each change of them): a share set late refuses more, never less, and a live session is never ended by it"),
            ("proxy/testing.rs", 36, "the test upstream's own records (the client answers and the messages it was sent among them), the responses a test authorizer was told were dropped, the upstream messages a test authorizer was asked to record and the methods it fails to record, the upstream requests it was told were refused, the malformed client messages it was told of, and the answers a test sets on it while it runs (its raw answers to initialize and other methods, the status of its answers to DELETE, whether it lost every session, the answer of a session it loses once, the held answer to a ping): tests only, the upstream's own behaviour, never what the node enforces"),
            ("proxy/user_credential.rs", 1, "the index of one list of tokens to search an answer for (ADR-0046), made once from the tokens of that list and never changed: what an answer is searched for is the list, whether its index is made or not"),
        ];
        let mut calls = std::collections::BTreeMap::new();
        for (name, code) in sources(true).into_iter().chain(proxy_sources(true)) {
            for m in MUTATORS {
                let at: Vec<usize> = code.match_indices(m).map(|(i, _)| i).collect();
                if at.is_empty() {
                    continue;
                }
                calls.insert((name.clone(), (*m).to_owned()), at.len());
                let Some((_, _, _, why)) = CALLS.iter().find(|(f, mm, _, _)| *f == name && mm == m)
                else {
                    continue;
                };
                let within = match *why {
                    GUARDED => "change_memory(",
                    PUT_BACK => "put_back_memory(",
                    KEYRING => "put_keyring_in_force(",
                    // The nearest of the two; no other call ends so in that file.
                    HOLD_OR_GUARDED | DELEGATED => "_memory(",
                    _ => continue,
                };
                for i in at {
                    // Inside the argument list of the nearest `change_memory(` (or
                    // `put_back_memory(`, `put_keyring_in_force(`) before it: the parenthesis it opens closes after
                    // the call.
                    let open = code[..i]
                        .rfind(within)
                        .unwrap_or_else(|| panic!("{name}: {m} with no {within} before it"))
                        + within.len()
                        - 1;
                    let mut depth = 0i64;
                    let close = code[open..]
                        .char_indices()
                        .find_map(|(k, c)| {
                            depth += match c {
                                '(' => 1,
                                ')' => -1,
                                _ => 0,
                            };
                            (depth == 0).then_some(open + k)
                        })
                        .unwrap_or_else(|| panic!("{name}: {within} never closes"));
                    assert!(i < close, "{name}: {m} outside {within}");
                }
            }
        }
        let listed: std::collections::BTreeMap<(String, String), usize> = CALLS
            .iter()
            .map(|(f, m, n, why)| {
                assert!(!why.is_empty());
                (((*f).to_owned(), (*m).to_owned()), *n)
            })
            .collect();
        assert_eq!(
            calls, listed,
            "a change of a set in force changed: make it go through Leadership::change_memory, \
             or say in CALLS why it may run in any term"
        );
        let field = |l: &str| {
            let l = l.trim_start();
            let Some((name, ty)) = l.split_once(':') else {
                return false;
            };
            let name = name
                .trim_start_matches("pub(crate) ")
                .trim_start_matches("pub(super) ")
                .trim_start_matches("pub ");
            !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
                && !ty.contains('=')
                && l.trim_end().ends_with(',')
                && [
                    "Mutex<",
                    "RwLock<",
                    "Atomic",
                    "ArcSwap",
                    "OnceLock<",
                    "Cell<",
                    "Condvar",
                    "InForce<",
                ]
                .iter()
                .any(|t| ty.contains(t))
        };
        let mut fields = std::collections::BTreeMap::new();
        for (name, code) in sources(false).into_iter().chain(proxy_sources(false)) {
            let n = code.lines().filter(|l| field(l)).count();
            if n > 0 {
                fields.insert(name, n);
            }
        }
        let listed: std::collections::BTreeMap<String, usize> = FIELDS
            .iter()
            .map(|(f, n, why)| {
                assert!(!why.is_empty());
                ((*f).to_owned(), *n)
            })
            .collect();
        assert_eq!(
            fields, listed,
            "interior-mutable state changed: say in FIELDS what it holds, and route a change of \
             what the node enforces through Leadership::change_memory"
        );
    }

    /// The gate: a leader-only route on a node that does not serve is refused before its
    /// handler runs; an any-node route is served; and a request during which the node lost its
    /// epoch is refused, what its handler said notwithstanding.
    #[tokio::test]
    async fn the_gate_refuses_leader_only_routes_and_requests_that_outlive_the_epoch() {
        use axum::routing::get;
        use tower::ServiceExt;
        let l = Arc::new(Leadership::manual(Some(1)));
        let ran = Arc::new(AtomicU64::new(0));
        let (lc, rc, lm, lt) = (l.clone(), ran.clone(), l.clone(), l.clone());
        let app = axum::Router::new()
            .route(
                "/token",
                get(move || {
                    let (l, ran) = (lc.clone(), rc.clone());
                    async move {
                        ran.fetch_add(1, Ordering::SeqCst);
                        // Deposed while the request runs.
                        l.set_serving(None);
                        "ok"
                    }
                }),
            )
            .route("/healthz", get(|| async { "ok" }))
            .route("/token/renew", get(|| async { "ok" }))
            .route(
                "/access/v1/evaluation",
                get(move || {
                    let l = lm.clone();
                    async move {
                        // Another epoch with no standby between, served (its reload done)
                        // before the handler answers: still not this request's term.
                        let next = l.serving_epoch().unwrap() + 1;
                        l.set_serving(Some(next));
                        l.ensure_ready().await;
                        assert_eq!(l.serving_epoch(), Some(next));
                        "ok"
                    }
                }),
            )
            .route(
                "/admin/audit",
                get(move || {
                    let l = lt.clone();
                    async move {
                        // Lost and taken back at the same epoch, served (its reload done)
                        // before the handler answers: another term, the same epoch.
                        let (term, epoch) = l.serving().unwrap();
                        l.set_serving(None);
                        l.set_serving(Some(epoch));
                        l.ensure_ready().await;
                        assert_eq!(l.serving(), Some((term + 1, epoch)));
                        "ok"
                    }
                }),
            )
            .layer(axum::middleware::from_fn_with_state(
                (l.clone(), Listener::Main),
                gate,
            ));
        let call = |path: &'static str| {
            let app = app.clone();
            async move {
                let r = app
                    .oneshot(Request::get(path).body(axum::body::Body::empty()).unwrap())
                    .await
                    .unwrap();
                let status = r.status();
                let body = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
                (status, String::from_utf8_lossy(&body).into_owned())
            }
        };
        let (status, body) = call("/token").await;
        assert_eq!(status, 503, "{body}");
        assert!(body.contains("\"not_leader\""), "{body}");
        assert_eq!(ran.load(Ordering::SeqCst), 1);
        // Now refused before the handler runs.
        let (status, _) = call("/token").await;
        assert_eq!(status, 503);
        assert_eq!(ran.load(Ordering::SeqCst), 1);
        // A path no route matches is leader-only too.
        assert_eq!(call("/nowhere").await.0, 503);
        // An any-node route is served.
        assert_eq!(call("/healthz").await.0, 200);
        // Serving again, at another epoch: the epoch is checked at the end too.
        l.set_serving(Some(2));
        assert_eq!(call("/token").await.0, 503);
        assert_eq!(ran.load(Ordering::SeqCst), 2);
        l.set_serving(Some(3));
        assert_eq!(call("/token/renew").await.0, 200);
        // A request that ends at another epoch the node serves at: refused too.
        let (status, body) = call("/access/v1/evaluation").await;
        assert_eq!(status, 503, "{body}");
        assert_eq!(call("/token/renew").await.0, 200);
        // A request that ends in another term at the same epoch: refused too.
        let (status, body) = call("/admin/audit").await;
        assert_eq!(status, 503, "{body}");
        assert_eq!(call("/token/renew").await.0, 200);
        // An any-node route of another router is leader-only here.
        let console_only = axum::Router::new()
            .route("/favicon.svg", get(|| async { "ok" }))
            .layer(axum::middleware::from_fn_with_state(
                (l.clone(), Listener::Main),
                gate,
            ));
        l.set_serving(None);
        let r = console_only
            .oneshot(
                Request::get("/favicon.svg")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), 503);
    }

    /// Every router path in the server and proxy crates (`.route(`, `.route_service(`,
    /// `.nest(` outside the test modules) is classed as served on every node or by the leader
    /// only, with a reason, and not both; every classed route is mounted somewhere. So a route
    /// added later fails here until it is classed. The gate is default-deny whatever this
    /// finds: a route in neither list is leader-only.
    #[test]
    fn every_route_is_classed_any_node_or_leader_only() {
        const CONSTANTS: &[(&str, &str)] = &[("UI_PREFIX", crate::admin_ui::UI_PREFIX)];
        fn rs_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(dir).unwrap() {
                let path = e.unwrap().path();
                if path.is_dir() {
                    rs_files(&path, out);
                } else if path.extension().is_some_and(|x| x == "rs") {
                    out.push(path);
                }
            }
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut files = Vec::new();
        rs_files(&root.join("src"), &mut files);
        rs_files(&root.join("../attenuo-proxy/src"), &mut files);
        let mut found = Vec::new();
        for file in &files {
            // A test module in a file of its own, as `mod tests` inline is skipped below.
            if file.to_string_lossy().ends_with("_tests.rs") {
                continue;
            }
            let text = std::fs::read_to_string(file).unwrap();
            let text = text.split("\n#[cfg(test)]\nmod ").next().unwrap();
            let code: String = text
                .lines()
                .filter(|l| !l.trim_start().starts_with("//"))
                .collect::<Vec<_>>()
                .join("\n");
            for call in [".route(", ".route_service(", ".nest("] {
                let mut rest = code.as_str();
                while let Some(at) = rest.find(call) {
                    rest = &rest[at + call.len()..];
                    let t = rest.trim_start();
                    let path = if let Some(after) = t.strip_prefix('"') {
                        after[..after.find('"').unwrap()].to_owned()
                    } else {
                        let ident: String = t
                            .chars()
                            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                            .collect();
                        match CONSTANTS.iter().find(|(n, _)| *n == ident) {
                            Some((_, v)) => (*v).to_owned(),
                            None => panic!(
                                "{}: {call} with a path that is not a string literal",
                                file.display()
                            ),
                        }
                    };
                    found.push(path);
                }
            }
        }
        // Routes of routers the gate does not wrap, so in neither list.
        const UNGATED: &[(&str, &str)] = &[
            ("/metrics", "the metrics listener's own router"),
            (
                "/mcp",
                "the fake MCP server of the proxy crate's testing module, never mounted by the \
                 server",
            ),
        ];
        assert!(found.len() > 40, "{found:?}");
        for path in &found {
            if UNGATED.iter().any(|(r, _)| r == path) {
                continue;
            }
            let any = ANY_NODE_ROUTES.iter().any(|(_, r, _)| r == path);
            let leader = LEADER_ONLY_ROUTES.iter().any(|(r, _)| r == path);
            assert!(
                any != leader,
                "{path}: class it in ANY_NODE_ROUTES or LEADER_ONLY_ROUTES in cluster.rs, with \
                 the reason (and say so in docs/reference/http-api.md)"
            );
        }
        let classed = ANY_NODE_ROUTES
            .iter()
            .map(|(_, r, why)| (r, why))
            .chain(LEADER_ONLY_ROUTES.iter().map(|(r, why)| (r, why)))
            .chain(UNGATED.iter().map(|(r, why)| (r, why)));
        for (r, why) in classed {
            assert!(
                found.iter().any(|f| f == r),
                "{r} is classed but not mounted"
            );
            assert!(!why.is_empty(), "{r}: no reason");
        }
        for (on, r, _) in ANY_NODE_ROUTES {
            assert!(!on.is_empty(), "{r}: on no router");
        }
    }
}

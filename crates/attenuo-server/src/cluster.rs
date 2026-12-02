//! Whether this node leads, and the self-fence that follows from it (ADR-0037 section 2; plan
//! PR 7b).
//!
//! **One leader.** On SQLite (and in memory) the node is the only one: it leads for good
//! ([`Leadership::single`]) and nothing here changes what it does. On Postgres (the `postgres`
//! feature, reached only through [`crate::AppState::from_config_on_postgres`] until the server
//! config takes it, plan PR 11) the node holds the database's leader lease
//! ([`attenuo_audit::LeaderLease`]) or waits as a standby, and a thread of its own ticks the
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
//! probes, `/leaderz`, the public keys and metadata, the console's static files, and
//! `GET /admin/whoami`. A path no route matches is leader-only. A request that began while the
//! node served at epoch `E` and ends after it lost `E` is answered `503 not_leader` too, what
//! its handler answered notwithstanding: that is how a node that had not noticed its
//! deposition (the database refused one of its statements on the way, see
//! [`attenuo_audit::Fence`]) answers like one that had.
//!
//! The rules that make this a second line, not the fence: on Postgres every write and every
//! enforcement read of the stores is fenced by the database's epoch (plan PR 7a), so no path
//! can answer allow, forward a call or commit a change of a deposed node. What this module
//! adds is the answer (`503 not_leader`, so a client goes to the leader), the end of open
//! streams (their re-check, [`crate::authz::ServerAuthorizer`], refuses at once on a node that
//! does not serve), and quiet background jobs on a standby.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use axum::extract::{MatchedPath, Request, State};
use axum::middleware::Next;
use axum::response::Response;
use tokio::sync::watch;

/// The `error_description` (and code) of the answer of a node that does not lead.
pub const NOT_LEADER: &str = "not_leader";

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
/// [`crate::takeover`]): `Ok` when every reloadable file set is in force.
pub type TakeoverHook = Box<
    dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send>>
        + Send
        + Sync,
>;

/// Counters of this node's leadership, read by the metrics.
#[derive(Debug, Default)]
pub struct ClusterCounters {
    /// Takeover reloads: `[ok, failed]`.
    pub takeover_reloads: [AtomicU64; 2],
    /// Ticks of the lease that panicked (the thread goes on).
    pub tick_panics: AtomicU64,
    /// Runs of the background jobs, by [`Job`] (tests read them).
    pub job_runs: [AtomicU64; 3],
}

/// The background jobs that run on the leader only.
#[derive(Debug, Clone, Copy)]
pub enum Job {
    /// The checkpoint timer.
    Checkpoint = 0,
    /// Lease maintenance.
    LeaseMaintenance = 1,
    /// The automatic prune of the audit log.
    AutoPrune = 2,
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

/// This node's place in the cluster (see the module docs). One per [`crate::AppState`].
pub struct Leadership {
    kind: Kind,
    role: Arc<watch::Sender<RoleState>>,
    /// The (term, epoch) whose takeover reload finished: the node serves only at that pair.
    ready: std::sync::Mutex<Option<(u64, u64)>>,
    /// One takeover reload at a time.
    reloading: tokio::sync::Mutex<()>,
    takeover: std::sync::OnceLock<TakeoverHook>,
    counters: Arc<ClusterCounters>,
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
        )
    }

    fn of(kind: Kind, role: Arc<watch::Sender<RoleState>>, counters: Arc<ClusterCounters>) -> Self {
        Self {
            kind,
            role,
            ready: std::sync::Mutex::new(None),
            reloading: tokio::sync::Mutex::new(()),
            takeover: std::sync::OnceLock::new(),
            counters,
        }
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
        (ready == Some((state.term, epoch))).then_some((state.term, epoch))
    }

    /// The epoch of [`serving`](Self::serving).
    pub fn serving_epoch(&self) -> Option<u64> {
        self.serving().map(|(_, epoch)| epoch)
    }

    /// The leader pair whose takeover reload is owed: the fence holds `epoch`, the published
    /// role is `Leader { epoch }` at `term`, and that pair is not ready.
    fn owed(&self) -> Option<(u64, u64)> {
        if self.is_single() {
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

    /// The counters the metrics read.
    pub fn counters(&self) -> Arc<ClusterCounters> {
        Arc::clone(&self.counters)
    }

    /// Run the takeover reload when this node entered a leader pair (a new term) whose reload
    /// has not run: every request of a leader-only route, `/leaderz` and the job timers call it
    /// before they read [`serving`](Self::serving). One reload runs at a time; the callers
    /// that wait find it done. When it fails the node does not serve: it steps down (a
    /// standby may take over) and tries again at the next term. Without a hook (tests that
    /// build a router of their own) the term is ready at once.
    pub async fn ensure_ready(&self) {
        let Some(pair) = self.owed() else {
            return;
        };
        let _one = self.reloading.lock().await;
        if self.owed() != Some(pair) {
            return;
        }
        let outcome = match self.takeover.get() {
            Some(hook) => hook().await,
            None => Ok(()),
        };
        match outcome {
            Ok(()) => {
                self.counters.takeover_reloads[0].fetch_add(1, Ordering::Relaxed);
                *self
                    .ready
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(pair);
                tracing::info!(
                    term = pair.0,
                    epoch = pair.1,
                    "takeover reload done: this node serves"
                );
            }
            Err(e) => {
                self.counters.takeover_reloads[1].fetch_add(1, Ordering::Relaxed);
                tracing::error!(
                    term = pair.0,
                    epoch = pair.1,
                    error = %e,
                    "takeover reload failed: this node does not serve and steps down; it tries \
                     again when it next takes the lease"
                );
                self.step_down();
            }
        }
    }

    /// Give up the lead after a failed takeover reload.
    fn step_down(&self) {
        match &self.kind {
            Kind::Single => {}
            Kind::Manual(at) => {
                at.store(u64::MAX, Ordering::SeqCst);
                self.publish(Role::Standby);
            }
            #[cfg(feature = "postgres")]
            Kind::Lease(node) => {
                node.send(lease::Command::StepDown);
            }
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

    /// Resolves when the job should run: at a tick, or a takeover, while `leadership` serves.
    pub(crate) async fn next(&mut self, leadership: &Leadership) {
        loop {
            tokio::select! {
                _ = self.tick.tick() => {}
                () = next_takeover(&mut self.rx, &mut self.seen) => {}
            }
            leadership.ensure_ready().await;
            if leadership.is_serving() {
                return;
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
}

const MAIN: &[Listener] = &[Listener::Main];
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
        MAIN,
        "/.well-known/jwks.json",
        "public keys from the files the node loaded (at start, or at its last takeover)",
    ),
    (
        MAIN,
        "/.well-known/authzen-configuration",
        "public metadata built from the config",
    ),
    (
        MAIN,
        "/.well-known/oauth-protected-resource",
        "public metadata built from the config (RFC 9728)",
    ),
    (
        MAIN,
        "/.well-known/oauth-protected-resource/mcp/{server}",
        "public metadata built from the config (RFC 9728)",
    ),
    (
        MAIN,
        "/.well-known/oauth-authorization-server",
        "public metadata built from the config (RFC 8414)",
    ),
    (
        &[Listener::Main, Listener::Admin, Listener::Console],
        "/admin/whoami",
        "the caller's own name and role, from the operators the node loaded; reads no store",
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
    ("/admin/approvals", "reads approvals"),
    ("/admin/approvals/{id}", "reads or decides an approval"),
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
        return next.run(req).await;
    }
    let mcp = req.uri().path().starts_with("/mcp/");
    // A new term is served only once its takeover reload is done (checked by `serving`).
    leadership.ensure_ready().await;
    let Some(serving) = leadership.serving() else {
        return not_leader(mcp);
    };
    let answer = next.run(req).await;
    // Another term or epoch, or none, at the end: the answer is not that of the node that
    // began it.
    if leadership.serving() != Some(serving) {
        tracing::warn!(
            term = serving.0,
            epoch = serving.1,
            "a request ended after this node lost its term: answered 503 not_leader"
        );
        return not_leader(mcp);
    }
    answer
}

#[cfg(feature = "postgres")]
pub(crate) mod lease {
    //! The thread that ticks the leader lease (Postgres).

    use std::sync::mpsc;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use attenuo_audit::{Fence, LeaderLease, LeaderRole};
    use tokio::sync::watch;

    use super::{publish, ClusterCounters, Role, RoleState};

    /// What the test hooks ask of the thread.
    pub(super) enum Command {
        /// Tick now and answer with the role.
        Tick(mpsc::Sender<Result<Role, String>>),
        /// Stop or start the timer's ticks (a node whose ticks stopped, as a paused process).
        Pause(bool),
        /// Run this on the lease, then answer.
        With(Box<dyn FnOnce(&mut LeaderLease) + Send>, mpsc::Sender<()>),
        /// Give up the lease (a takeover reload failed): another node may take it, and this
        /// one tries again at its next tick.
        StepDown,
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
        ) -> std::io::Result<Self> {
            let fence = lease.fence();
            let node_id = lease.node_id().to_owned();
            let ttl = lease.config().ttl;
            let every = lease.config().renew_every;
            let answered = Arc::new(Mutex::new(None));
            let mut ticker = Ticker {
                fence: fence.clone(),
                role,
                answered: answered.clone(),
                failing: false,
                counters,
                panic_next: false,
                panics_in_a_row: 0,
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
            })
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

        /// Whether the thread runs: it ends only when the node is dropped, so a thread that
        /// ended otherwise has died.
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

    impl Drop for LeaseNode {
        /// Stop the thread: it steps down first, so a standby takes over at its next tick
        /// rather than after the TTL.
        fn drop(&mut self) {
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

    struct Ticker {
        fence: Fence,
        role: Arc<watch::Sender<RoleState>>,
        answered: Arc<Mutex<Option<Instant>>>,
        failing: bool,
        counters: Arc<ClusterCounters>,
        /// Tests: panic in the next tick.
        panic_next: bool,
        panics_in_a_row: u32,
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
                    Ok(Command::StepDown) => {
                        if let Err(e) = lease.step_down() {
                            tracing::warn!(error = %e, "stepping down failed: the lease runs out at its TTL");
                        }
                        publish(&self.role, Role::Standby);
                    }
                    Ok(Command::PanicNextTick) => self.panic_next = true,
                    Ok(Command::Exit) => return,
                    Ok(Command::Pause(p)) => paused = p,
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
            let out = lease.tick();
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
            publish(&self.role, role);
            out.map(|_| role).map_err(|e| e.to_string())
        }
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
        let node = lease::LeaseNode::start(lease, role.clone(), Arc::clone(&counters))?;
        Ok(Self::of(Kind::Lease(node), role, counters))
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
        if let Some(n) = self.node() {
            n.send(lease::Command::Pause(paused));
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
        let l = Leadership::manual(None);
        let mut timer = JobTimer::new(period, &l);
        let start = tokio::time::Instant::now();
        // Ten periods on a standby: no run. With paused time the runtime jumps over the ticks.
        let quiet = tokio::time::timeout(period * 10, timer.next(&l)).await;
        assert!(quiet.is_err(), "a standby's job ran");
        // Take over half a period before the next tick: the job runs now.
        tokio::time::advance(period / 2).await;
        let at = tokio::time::Instant::now();
        l.set_serving(Some(1));
        tokio::time::timeout(Duration::from_secs(1), timer.next(&l))
            .await
            .expect("the job runs at the takeover");
        assert_eq!(tokio::time::Instant::now(), at, "it waited for a tick");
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
    #[tokio::test]
    async fn a_new_term_is_served_only_after_its_takeover_reload() {
        let l = Leadership::manual(None);
        let runs = Arc::new(AtomicU64::new(0));
        let fail = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (r, f) = (runs.clone(), fail.clone());
        l.install_takeover(Box::new(move || {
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
        // The next term tries again.
        fail.store(false, Ordering::SeqCst);
        l.set_serving(Some(3));
        l.ensure_ready().await;
        assert_eq!(l.serving(), Some((4, 3)));
        assert_eq!(runs.load(Ordering::SeqCst), 4);
        assert_eq!(l.counters().takeover_reloads[0].load(Ordering::SeqCst), 3);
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
        let (lc, rc, lm) = (l.clone(), ran.clone(), l.clone());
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

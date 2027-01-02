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
    fn clock(&mut self, lease: &LeaderLease, out: &Result<LeaderRole, attenuo_audit::AuditError>) {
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

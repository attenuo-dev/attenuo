//! The checkpoint signer of a SQLite audit log (ADR-0035, as amended by ADR-0037 section 6):
//! one thread per store that signs the checkpoints the log owes after their entries are
//! committed, with no transaction open and no lock held while it waits for the signer.
//!
//! **Level-triggered.** A pass derives what is owed from the store alone
//! ([`chain_engine::owed_in`]), so nothing is lost when a wake is missed, a signature fails,
//! or the process stops between an append's commit and its checkpoint: the next pass (at
//! start-up, on the next wake, or on the next poll while a pass is failing) signs it.
//!
//! **One pass.** In order:
//!
//! 1. Under the connection's lock, in a read transaction: what is owed.
//! 2. With no lock held: each target signed, each within [`SIGNING_BUDGET`] (or by the
//!    deadline of the caller that asked for the pass, when that comes first). The first
//!    failure ends the signing.
//! 3. Under the connection's lock and then the write gate (the order every writer of this
//!    store takes them), in one `IMMEDIATE` transaction committed with `synchronous=FULL`
//!    (SR-50): each signature checked against the store as it is now and stored
//!    ([`chain_engine::store_signed`]). Any failure rolls the whole transaction back.
//! 4. With no lock held: the checkpoint hook, once for each checkpoint this pass inserted, in
//!    seq order. So a checkpoint reaches the sink only once it and every entry it covers are
//!    on disk.
//!
//! **Wakes.** An append whose commit owes a checkpoint wakes the thread and does not wait. An
//! append that finds the log at its bound, [`AuditLog::checkpoint_signed`], the timer, and a
//! prune's "after" checkpoint ask for a pass and wait for it, bounded by a deadline
//! ([`SignerState::request_and_wait`]). While the last pass failed, the thread polls every
//! [`RETRY_EVERY`]: the log is checkpointed as soon as the signer answers again, with no
//! append needed. Wakes are a flag, not a queue: any number of them asks for one more pass.
//!
//! **Priority.** The thread asks for the connection before it locks it
//! ([`SignerState::want_conn`]), and appends yield to it before they lock it
//! ([`SignerState::yield_to_signer`]), so a busy log cannot starve the signer of the lock: with
//! a healthy signer the unsigned tail stays near `every` instead of growing to the bound. A
//! commit that owes a checkpoint and wakes the idle thread has appends yield to it too, until
//! its pass takes the connection, at most [`WOKEN_YIELD`] each ([`SignerState::wake_first`]).
//! Appends wait on a condition variable while it is asked for, holding nothing; the signer
//! then takes the connection and the write gate in the usual order.
//!
//! **Checks.** Before it signs, a pass makes two checks, in the read transaction of step 1.
//!
//! - Every row this process committed past the newest checkpoint (the newest boundary and the
//!   head, which each commit hands over, [`SignerState::hand_off`]) still holds the hash the
//!   commit wrote. When one does not, the row was changed after its commit, however well the
//!   change holds together: the signer **latches**. No pass of this process signs anything
//!   again, `failing` stays set with that reason, appends stop at the bound, and a prune is
//!   refused. Only a restart clears it, and a restart trusts the file as it is (see the threat
//!   model): the operator runs `attenuo audit verify` first.
//! - Each entry a checkpoint would sign ([`chain_engine::owed_in`]) decodes, its hash
//!   recomputes and it links to the entry before it. A row that fails this is refused, and the
//!   pass notes the head as seen, so the next pass signs the head instead (as a signer that
//!   missed the boundary would). The verify reports such a row. When the head row itself is
//!   bad, every pass fails and the log stops at its bound.
//!
//! A refused row is counted ([`SqliteAudit::signer_stats`](super::SqliteAudit::signer_stats))
//! and logged once, by its seq and a fixed text for the fault, never with what the row holds.
//!
//! **Failures.** A pass that fails is logged when the signer starts failing, and again when it
//! recovers; [`SqliteAudit::signer_stats`](super::SqliteAudit::signer_stats) says whether it is
//! failing now. A panic in a pass (in the signer) is caught, logged and counted as a failed
//! pass, and a panic in a hook is caught for that one call: the other hooks still run, and the
//! thread goes on. A thread that cannot start is a failing signer too.
//!
//! **Stop.** Dropping the store stops the thread: it runs one last pass, within
//! [`SIGNING_BUDGET`], to sign what is owed, and exits. The drop waits for that at most
//! [`STOP_WAIT`]; a thread still waiting on its signer then is abandoned: it writes nothing
//! more, and it exits when its signer returns.
//!
//! [`AuditLog::checkpoint_signed`]: crate::AuditLog::checkpoint_signed

use std::sync::atomic::Ordering;
use std::sync::{mpsc, Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use rusqlite::Connection;
use time::OffsetDateTime;

use super::connection::with_full_sync;
use super::log::{Inner, SqliteTx};
use crate::chain_engine::{self, fault, ChainTx as _, PruneTx as _, SIGNING_BUDGET};
use crate::checkpoint::Checkpoint;
use crate::error::AuditError;

/// How often the thread tries again while its last pass failed.
pub(super) const RETRY_EVERY: Duration = Duration::from_secs(1);

/// The longest a drop of the store waits for the thread's last pass.
pub(super) const STOP_WAIT: Duration = SIGNING_BUDGET.saturating_add(Duration::from_secs(1));

/// Why a pass signed or stored nothing, kept to answer every caller that waited on it.
#[derive(Debug, Clone)]
pub(super) enum PassError {
    /// The signer gave no usable signature in time.
    Signer(attenuo_token::SignerError),
    /// The store failed or refused (a key swapped meanwhile), as text.
    Store(String),
    /// The row at `seq` does not hold together ([`fault`]: the fixed text of what is wrong).
    Refused { seq: u64, fault: &'static str },
    /// The row at `seq` is not the one this process committed there: the signer is latched.
    Latched { seq: u64 },
}

/// What a latched signer says about the row it found changed.
pub(super) const HANDED_OFF_CHANGED: &str = "not the row this process committed there; no \
     checkpoint at or past it is signed until the server restarts";

impl std::fmt::Display for PassError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Signer(s) => write!(f, "{s}"),
            Self::Store(s) => f.write_str(s),
            Self::Refused { seq, fault } => write!(f, "corrupt audit entry at seq {seq}: {fault}"),
            Self::Latched { seq } => {
                write!(f, "corrupt audit entry at seq {seq}: {HANDED_OFF_CHANGED}")
            }
        }
    }
}

impl PassError {
    /// Never a row's content: a [`AuditError::Corrupt`] keeps only its fault's fixed text.
    fn of(e: AuditError) -> Self {
        match e {
            AuditError::Signer(s) => Self::Signer(s),
            AuditError::Corrupt { seq, detail } => Self::Refused {
                seq,
                fault: fault::class(&detail),
            },
            other => Self::Store(other.to_string()),
        }
    }

    /// The error a caller that waited on this pass gets.
    pub(super) fn to_audit(&self) -> AuditError {
        match self {
            Self::Signer(s) => AuditError::Signer(s.clone()),
            other => AuditError::Storage(format!("checkpoint not stored: {other}")),
        }
    }
}

/// What the passes and the callers that wait on them share.
#[derive(Debug, Default)]
struct Flags {
    /// A pass is asked for.
    wake: bool,
    /// The store is being dropped: one last pass, then exit.
    stop: bool,
    /// The drop gave up waiting: write nothing more.
    abandoned: bool,
    /// Passes begun and passes ended. Passes run one at a time, in order.
    started: u64,
    finished: u64,
    /// The outcome of the last pass that ended.
    last: Option<Result<(), PassError>>,
    /// A checkpoint of the head was asked for, at this time, and no pass has taken it yet.
    head_request: Option<OffsetDateTime>,
    /// The head as the signer last saw it ([`chain_engine::owed_in`]).
    observed: Option<u64>,
    /// What this process's commits wrote at the newest boundary and at the head, as
    /// `(seq, entry_hash)` ([`SignerState::hand_off`]).
    boundary: Option<(u64, String)>,
    head: Option<(u64, String)>,
    /// Passes that failed (a panic included), since the store opened.
    failed_passes: u64,
    /// A row this process committed at this seq was found changed: no pass signs again.
    latched: Option<u64>,
    /// Rows refused (each seq counted once in a row), and the last one.
    refused_rows: u64,
    last_refused: Option<u64>,
    /// The thread could not start: nothing is signed.
    start_failed: bool,
}

/// The signer's state for [`SqliteAudit::signer_stats`](super::SqliteAudit::signer_stats).
#[derive(Debug, Clone, Copy)]
pub(super) struct SignerView {
    pub(super) failing: bool,
    pub(super) failed_passes: u64,
    pub(super) refused_rows: u64,
    pub(super) latched_at: Option<u64>,
}

/// The signer's shared state, in the store's `Inner`.
#[derive(Debug, Default)]
pub(super) struct SignerState {
    flags: Mutex<Flags>,
    changed: Condvar,
    /// Held for a whole pass, so that passes never overlap.
    pass: Mutex<()>,
    /// The signer's claims on the connection ([`Self::want_conn`], [`Self::wake_first`]).
    want: Mutex<Want>,
    /// Signalled when a claim is dropped.
    yielded: Condvar,
    /// The thread is running its loop (`signer_loop`).
    running: std::sync::atomic::AtomicBool,
}

/// The signer's claims on the connection, which appends yield to.
#[derive(Debug, Default)]
struct Want {
    /// Passes waiting for the connection's lock now ([`SignerState::want_conn`]).
    waiting: u32,
    /// A commit owes a checkpoint and woke the idle thread, which has not taken the
    /// connection yet ([`SignerState::wake_first`]). Appends yield to it at most
    /// [`WOKEN_YIELD`] each, so a thread that does not come cannot hold them up.
    woken: bool,
}

/// The longest an append yields to a woken signer that has not asked for the connection yet.
pub(super) const WOKEN_YIELD: Duration = Duration::from_millis(5);

/// The longest an append yields to a pass waiting for the connection's lock. The lock is
/// normally held for one commit; when it is held longer (a hung disk), appends stop yielding
/// and go their usual way, whose waits are bounded (the append timeout), instead of waiting
/// on the signer without a bound.
pub(super) const YIELD_MAX: Duration = Duration::from_millis(100);

/// The signer's claim on the connection ([`SignerState::want_conn`]); dropping it lets the
/// appends that yielded go on.
pub(super) struct WantConn<'a>(&'a SignerState);

impl Drop for WantConn<'_> {
    fn drop(&mut self) {
        let mut w = self.0.want.lock().unwrap_or_else(PoisonError::into_inner);
        w.waiting = w.waiting.saturating_sub(1);
        // The pass has the connection now: the claim of the commit that woke it is met.
        w.woken = false;
        drop(w);
        self.0.yielded.notify_all();
    }
}

impl SignerState {
    fn flags(&self) -> MutexGuard<'_, Flags> {
        self.flags.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The signer is about to lock the connection: appends yield to it
    /// ([`Self::yield_to_signer`]) until the returned claim is dropped, right after the lock is
    /// taken.
    pub(super) fn want_conn(&self) -> WantConn<'_> {
        self.want
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .waiting += 1;
        WantConn(self)
    }

    /// An append is about to lock the connection: wait, holding nothing, while the signer
    /// wants it. A pass holds its claim only while it waits for the lock, so that wait is at
    /// most for whoever holds the connection now, and never more than [`YIELD_MAX`] (a hung
    /// commit holds no append here without a bound); the claim of a commit that woke the
    /// thread ([`Self::wake_first`]) is waited for at most [`WOKEN_YIELD`].
    pub(super) fn yield_to_signer(&self) {
        let start = Instant::now();
        let mut w = self.want.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            let until = if w.waiting > 0 {
                start + YIELD_MAX
            } else if w.woken {
                start + WOKEN_YIELD
            } else {
                return;
            };
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            w = self
                .yielded
                .wait_timeout(w, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Tests: a pass is waiting for the connection's lock now.
    #[cfg(test)]
    pub(super) fn waiting_for_conn(&self) -> bool {
        self.want
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .waiting
            > 0
    }

    /// Tests: a commit's claim for a woken thread is up ([`Self::wake_first`]).
    #[cfg(test)]
    pub(super) fn woken_claim(&self) -> bool {
        self.want
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .woken
    }

    /// Tests: hold the lock a pass takes first, so that the thread, once woken, waits before
    /// its pass begins.
    #[cfg(test)]
    pub(super) fn hold_pass(&self) -> MutexGuard<'_, ()> {
        self.pass.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A commit owes a checkpoint: wake the thread, and when it is running and idle, let
    /// appends yield to it until its pass takes the connection (each at most
    /// [`WOKEN_YIELD`]). So the appends that commit while the thread wakes up do not run the
    /// tail past the boundary. While a pass is under way (a slow signature) nothing is
    /// claimed: appends are not held up by a slow signer.
    pub(super) fn wake_first(&self) {
        let idle = {
            let f = self.flags();
            f.started == f.finished && !f.stop && !f.abandoned
        };
        if idle && self.running.load(Ordering::Acquire) {
            self.want
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .woken = true;
        }
        self.wake();
    }

    /// A commit of this process wrote `head`, and `boundary` (a multiple of `every`) when the
    /// batch had one, each as `(seq, entry_hash)`: a pass that signs one of these seqs signs
    /// it only while the row still holds that hash.
    pub(super) fn hand_off(&self, head: (u64, String), boundary: Option<(u64, String)>) {
        let mut f = self.flags();
        if let Some(b) = boundary {
            f.boundary = Some(b);
        }
        f.head = Some(head);
    }

    /// Whether the signer is failing (its last pass failed, it is latched, or its thread did
    /// not start), and its counts.
    pub(super) fn view(&self) -> SignerView {
        let f = self.flags();
        SignerView {
            failing: matches!(f.last, Some(Err(_))) || f.latched.is_some() || f.start_failed,
            failed_passes: f.failed_passes,
            refused_rows: f.refused_rows,
            latched_at: f.latched,
        }
    }

    /// The `(seq, entry_hash)` this process's commits handed over, in seq order. Read under
    /// the connection's lock, which every commit holds while it hands its rows over.
    fn committed(&self) -> Vec<(u64, String)> {
        let f = self.flags();
        let mut v: Vec<(u64, String)> = f.boundary.iter().chain(f.head.iter()).cloned().collect();
        v.sort();
        v
    }

    /// The seq the signer latched at, if it did ([`PassError::Latched`]).
    pub(super) fn latched(&self) -> Option<u64> {
        self.flags().latched
    }

    /// Count a refused row once per seq in a row; whether it is a new one (to log).
    fn count_refused(f: &mut Flags, seq: u64) -> bool {
        let new = f.last_refused != Some(seq);
        if new {
            f.refused_rows += 1;
            f.last_refused = Some(seq);
        }
        new
    }

    /// The row this process committed at `seq` was changed: latch (once), count, log.
    fn latch(&self, seq: u64) -> PassError {
        let mut f = self.flags();
        let first = f.latched.is_none();
        let seq = *f.latched.get_or_insert(seq);
        Self::count_refused(&mut f, seq);
        drop(f);
        if first {
            tracing::error!(
                seq,
                fault = HANDED_OFF_CHANGED,
                "attenuo-audit: an audit row this process committed was changed before its \
                 checkpoint was signed. The checkpoint signer stops: nothing at or past that \
                 seq is signed, and the log stops taking records at its bound of unsigned \
                 entries. Stop the server, run `attenuo audit verify`, and restore the file \
                 from a backup or the export before you start it again: a restart trusts the \
                 file as it is"
            );
        }
        PassError::Latched { seq }
    }

    /// A row that does not hold together, refused at `seq`: count it, and log it once.
    fn refuse(&self, seq: u64, fault: &'static str, head: Option<u64>) -> PassError {
        if Self::count_refused(&mut self.flags(), seq) {
            tracing::error!(
                seq,
                fault,
                head = ?head,
                "attenuo-audit: a checkpoint is owed at an audit row that does not hold \
                 together; it is not signed. The next pass signs the head instead; if the head \
                 row is the bad one, nothing more is signed and the log stops at its bound. Run \
                 `attenuo audit verify`"
            );
        }
        PassError::Refused { seq, fault }
    }

    /// The thread could not start: the signer is failing from now on, and a caller that
    /// would wait for a pass gets the signer's error at once.
    fn failed_to_start(&self) {
        let mut f = self.flags();
        f.start_failed = true;
        f.last = Some(Err(PassError::Store(
            "the checkpoint signer thread could not start".into(),
        )));
        drop(f);
        self.changed.notify_all();
    }

    /// Ask for a pass and return at once (an append whose commit owes a checkpoint).
    pub(super) fn wake(&self) {
        self.flags().wake = true;
        self.changed.notify_all();
    }

    /// The head before the first append this store makes, when the signer has not looked yet:
    /// a boundary at or below it was there before this process watched, so it is covered by
    /// a checkpoint of the head ([`chain_engine::owed_in`]).
    pub(super) fn observe_if_unset(&self, head: impl FnOnce() -> Option<u64>) {
        let mut f = self.flags();
        if f.observed.is_none() {
            f.observed = head();
        }
    }

    /// Whether a head was observed already (so that [`Self::observe_if_unset`] need not read).
    pub(super) fn observed(&self) -> bool {
        self.flags().observed.is_some()
    }

    /// Ask for a pass (with a checkpoint of the head when `head_request` is set) and wait for
    /// it to end, until `deadline`. `Ok` when that pass, or a later one, ended without error.
    ///
    /// # Errors
    ///
    /// The error of the pass, or [`attenuo_token::SignerErrorKind::Timeout`] when none ended
    /// by `deadline`.
    pub(super) fn request_and_wait(
        &self,
        deadline: Instant,
        head_request: Option<OffsetDateTime>,
        backend: &'static str,
    ) -> Result<(), AuditError> {
        let mut f = self.flags();
        if f.start_failed {
            return Err(AuditError::Signer(attenuo_token::SignerError::new(
                backend,
                attenuo_token::SignerErrorKind::Unavailable,
                "the checkpoint signer thread could not start",
            )));
        }
        if let Some(now) = head_request {
            f.head_request.get_or_insert(now);
        }
        f.wake = true;
        // The next pass to begin takes this request.
        let want = f.started + 1;
        self.changed.notify_all();
        while f.finished < want {
            if f.stop {
                return Err(timeout(backend, "the audit log is stopping"));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(timeout(
                    backend,
                    "no checkpoint was signed within the signing budget",
                ));
            }
            f = self
                .changed
                .wait_timeout(f, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        match &f.last {
            Some(Err(e)) => Err(e.to_audit()),
            _ => Ok(()),
        }
    }

    /// Tests: ask for a checkpoint of the head at `now` in the next pass, without a wake.
    #[cfg(test)]
    pub(super) fn ask_head(&self, now: OffsetDateTime) {
        self.flags().head_request.get_or_insert(now);
    }

    /// Mark the store as stopping and wake the thread for its last pass.
    pub(super) fn stop(&self) {
        let mut f = self.flags();
        f.stop = true;
        f.wake = true;
        drop(f);
        self.changed.notify_all();
    }

    /// The drop gave up on the thread: no pass writes from now on. Called with the
    /// connection's lock held, so that a pass is either storing now (and done before the lock
    /// is free) or sees this before it stores.
    pub(super) fn abandon(&self) {
        self.flags().abandoned = true;
    }

    fn abandoned(&self) -> bool {
        self.flags().abandoned
    }

    /// The thread's wait for work, until a pass is due: whether the store is stopping (the
    /// pass is then its last). While `failing`, a pass is due every [`RETRY_EVERY`] even with
    /// no wake.
    fn next_pass(&self, failing: bool) -> bool {
        let mut f = self.flags();
        let until = Instant::now() + RETRY_EVERY;
        while !f.wake && !f.stop {
            if failing {
                let left = until.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                f = self
                    .changed
                    .wait_timeout(f, left)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
            } else {
                f = self.changed.wait(f).unwrap_or_else(PoisonError::into_inner);
            }
        }
        f.wake = false;
        f.stop
    }
}

pub(super) fn timeout(backend: &'static str, detail: &str) -> AuditError {
    AuditError::Signer(attenuo_token::SignerError::new(
        backend,
        attenuo_token::SignerErrorKind::Timeout,
        detail,
    ))
}

/// How a pass reaches the connection: through its lock (the thread, and callers that hold
/// nothing), or as a connection the caller holds already (tests that run the pass inline).
pub(super) enum Conn<'a> {
    Lock(&'a Mutex<Connection>),
    #[cfg_attr(not(test), allow(dead_code))]
    Held(&'a mut Connection),
}

impl Conn<'_> {
    /// Run `f` on the connection, locking it ahead of the appends that yield to the signer.
    fn with<R>(
        &mut self,
        state: &SignerState,
        f: impl FnOnce(&mut Connection) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        match self {
            Self::Lock(m) => {
                let want = state.want_conn();
                let mut c = m.lock()?;
                drop(want);
                f(&mut c)
            }
            Self::Held(c) => f(c),
        }
    }
}

impl Inner {
    /// One pass of the signer (see the module docs). `deadline` bounds every signature it
    /// asks for, besides each one's own [`SIGNING_BUDGET`].
    ///
    /// # Errors
    ///
    /// Why nothing (or not everything owed) was signed and stored.
    pub(super) fn sign_pass(
        &self,
        mut conn: Conn<'_>,
        deadline: Option<Instant>,
    ) -> Result<(), PassError> {
        let Some(c) = &self.checkpointing else {
            return Ok(());
        };
        let state = &self.signer;
        let _one = state.pass.lock().unwrap_or_else(PoisonError::into_inner);
        let (observed, head_request) = {
            let mut f = state.flags();
            f.started += 1;
            (f.observed, f.head_request.take())
        };
        // A panic in the signer ends this pass, not the thread: it is a failed pass. Its
        // message is not logged (it can quote what was being signed), only its type.
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.pass_steps(c, &mut conn, observed, head_request, deadline)
        }))
        .unwrap_or_else(|panic| {
            tracing::error!(
                payload = panic_kind(panic.as_ref()),
                "attenuo-audit: a checkpoint signer pass panicked; it counts as a failed pass \
                 and the signer goes on"
            );
            Err((None, PassError::Store("the pass panicked".into())))
        });
        let mut f = state.flags();
        let was_failing = matches!(f.last, Some(Err(_)));
        let (head, result) = match outcome {
            Ok(head) => (Some(head), Ok(())),
            Err((head, e)) => (head, Err(e)),
        };
        if head.is_some() {
            f.observed = head;
        }
        f.finished += 1;
        if result.is_err() {
            f.failed_passes += 1;
        }
        f.last = Some(result.clone());
        let failed_passes = f.failed_passes;
        drop(f);
        state.changed.notify_all();
        match (&result, was_failing) {
            (Err(e), false) => tracing::error!(
                error = %e,
                "attenuo-audit: the checkpoint signer is failing: no checkpoint is signed until \
                 it answers again, and the log stops taking records at its bound of unsigned \
                 entries; it tries again every {} s",
                RETRY_EVERY.as_secs()
            ),
            (Ok(()), true) => tracing::warn!(
                failed_passes,
                "attenuo-audit: the checkpoint signer recovered; the checkpoints owed are signed"
            ),
            _ => {}
        }
        result
    }

    /// Steps 1 to 4 of a pass: `Ok(head read)`, or the head read (if any) and the error.
    fn pass_steps(
        &self,
        c: &super::log::Checkpointing,
        conn: &mut Conn<'_>,
        observed: Option<u64>,
        head_request: Option<OffsetDateTime>,
        deadline: Option<Instant>,
    ) -> Result<u64, (Option<u64>, PassError)> {
        let state = &self.signer;
        // 1. What is owed, in one read transaction; the rows this process committed, and each
        // entry to sign, checked.
        let owed = conn.with(state, |conn| {
            // Under the connection's lock, which each commit holds while it hands its rows
            // over: no commit comes between this snapshot and the reads below.
            let committed = state.committed();
            let tx = conn.transaction()?;
            if let Ok(tail) = unsigned_tail(&tx) {
                self.note_tail(tail);
            }
            if let Some(seq) = state.latched() {
                return Ok(Err((None, PassError::Latched { seq })));
            }
            let mut stx = SqliteTx {
                conn: &tx,
                log: None,
            };
            if let Some(seq) = handed_off_changed(&mut stx, &committed)? {
                return Ok(Err((None, state.latch(seq))));
            }
            match chain_engine::owed_in(&mut stx, c.every, observed, head_request) {
                Ok(owed) => Ok(Ok(owed)),
                // A row that does not hold together is not signed. Note the head as seen, so
                // that the next pass signs the head instead of retrying that row until the log
                // stops at its bound.
                Err(AuditError::Corrupt { seq, detail }) => {
                    let head = super::log::head_link(&tx).ok().map(|(h, _)| h);
                    Ok(Err((head, state.refuse(seq, fault::class(&detail), head))))
                }
                Err(e) => Err(e),
            }
        });
        let (head, targets) = match owed {
            Ok(Ok(owed)) => owed,
            Ok(Err(refused)) => return Err(refused),
            Err(e) => return Err((None, PassError::of(e))),
        };
        if targets.is_empty() {
            return Ok(head);
        }
        // 2. Signed with no lock held.
        let signer = c.signer();
        let mut signed: Vec<Checkpoint> = Vec::with_capacity(targets.len());
        let mut failed = None;
        for t in &targets {
            match chain_engine::sign_target(&signer, t, deadline) {
                Ok(cp) => signed.push(cp),
                Err(e) => {
                    failed = Some(e);
                    break;
                }
            }
        }
        // 3. Stored, checked against the store as it is now, synced.
        let created = if signed.is_empty() {
            Vec::new()
        } else {
            conn.with(state, |conn| self.store_pass(c, conn, &signed))
                .map_err(|e| (Some(head), PassError::of(e)))?
        };
        // 4. The hook, after the synced commit, with no lock held. A hook that panics fails
        // this pass, after the others have run: each checkpoint stored reaches its hook.
        let mut hook_panicked = false;
        if let Some(hook) = &c.on_created {
            for cp in &created {
                if let Err(panic) =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hook(cp)))
                {
                    hook_panicked = true;
                    tracing::error!(
                        seq = cp.seq,
                        payload = panic_kind(panic.as_ref()),
                        "attenuo-audit: a checkpoint hook panicked; the checkpoint is stored, \
                         and the other hooks of this pass still run"
                    );
                }
            }
        }
        match failed {
            Some(e) => Err((Some(head), PassError::of(e))),
            None if hook_panicked => Err((
                Some(head),
                PassError::Store("a checkpoint hook panicked".into()),
            )),
            None => Ok(head),
        }
    }

    /// Step 3 of a pass: the signatures in one transaction under the gate, synced; the
    /// checkpoints this inserted.
    fn store_pass(
        &self,
        c: &super::log::Checkpointing,
        conn: &mut Connection,
        signed: &[Checkpoint],
    ) -> Result<Vec<Checkpoint>, AuditError> {
        // Checked under the connection's lock: a drop that gave up on this thread holds that
        // lock to say so, so no pass writes after it.
        if self.signer.abandoned() {
            return Err(AuditError::Storage(
                "the audit log was closed before its checkpoint could be stored".into(),
            ));
        }
        // Declared before the transaction, so an early return rolls back before releasing it.
        let gate = self.gate.hold();
        // The key in force, held from its kid read to the commit: a key swap
        // (`set_checkpoint_signer`) waits for this short transaction, so no checkpoint signed
        // by a key that was retired meanwhile is stored. Taken after the gate (the order is
        // connection, gate, key), and nothing under it reads the key again.
        let current = c
            .signer
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let kid = current.kid();
        let created = with_full_sync(conn, self.relaxed_sync, |conn| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let mut created = Vec::new();
            for cp in signed {
                let (stored, inserted) = chain_engine::store_signed(
                    &mut SqliteTx {
                        conn: &tx,
                        log: None,
                    },
                    cp,
                    &kid,
                )?;
                if inserted {
                    created.push(stored);
                }
            }
            #[cfg(test)]
            {
                let seqs: Vec<String> = signed.iter().map(|cp| cp.seq.to_string()).collect();
                self.probe_commit(&tx, format!("checkpoint {}", seqs.join(",")));
                let hook = self.store_hook.lock().ok().and_then(|mut h| h.take());
                if let Some(hook) = hook {
                    hook();
                }
            }
            let tail = unsigned_tail(&tx)?;
            tx.commit()?;
            Ok::<_, AuditError>((created, tail))
        });
        drop(current);
        drop(gate);
        let (created, tail) = created??;
        self.note_tail(tail);
        Ok(created)
    }

    /// The unsigned tail is `tail` now (a commit or a checkpoint just changed it).
    pub(super) fn note_tail(&self, tail: u64) {
        self.unsigned_tail.store(tail, Ordering::Relaxed);
        #[cfg(test)]
        self.max_tail.fetch_max(tail, Ordering::Relaxed);
    }

    /// The backend named in a timeout: the external signer's, or `key file`.
    pub(super) fn signer_backend(&self) -> &'static str {
        self.checkpointing
            .as_ref()
            .and_then(|c| c.signer().backend())
            .unwrap_or("key file")
    }
}

/// The thread of a store's signer; dropping it stops the thread (see the module docs).
pub(super) struct SignerThread {
    inner: Arc<Inner>,
    done: Mutex<mpsc::Receiver<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl SignerThread {
    /// Start the thread on `inner`, with a first pass at once: whatever the store owes from
    /// before (a crash between a commit and its checkpoint) is signed with no append needed.
    pub(super) fn start(inner: Arc<Inner>) -> Option<Self> {
        let (done_tx, done) = mpsc::sync_channel(1);
        let shared = Arc::clone(&inner);
        inner.signer.wake();
        // Tests: a spawn that fails, as on a host out of threads.
        #[cfg(test)]
        let refused = inner.fail_signer_spawn;
        #[cfg(not(test))]
        let refused = false;
        let spawned = if refused {
            Err(std::io::Error::other("refused on purpose"))
        } else {
            std::thread::Builder::new()
                .name("attenuo-audit-signer".into())
                .spawn(move || {
                    signer_loop(&shared);
                    // Tests: the store and the thread are gone once this is sent and the `Arc`
                    // is dropped.
                    drop(shared);
                    let _ = done_tx.send(());
                })
        };
        match spawned {
            Ok(thread) => Some(Self {
                inner,
                done: Mutex::new(done),
                thread: Some(thread),
            }),
            // Without the thread nothing is signed: the signer is failing, and the log stops
            // at its bound, fail closed.
            Err(e) => {
                inner.signer.failed_to_start();
                tracing::error!(
                    error = %e,
                    "attenuo-audit: cannot start the checkpoint signer thread; no checkpoint is \
                     signed and the log stops at its bound of unsigned entries"
                );
                None
            }
        }
    }
}

impl Drop for SignerThread {
    fn drop(&mut self) {
        self.inner.signer.stop();
        let done = self
            .done
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .recv_timeout(STOP_WAIT);
        match done {
            Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                if let Some(t) = self.thread.take() {
                    let _ = t.join();
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                // Still waiting on its signer: it may store nothing from now on. Said under the
                // connection's lock (see `SignerState::abandon`).
                let conn = self.inner.conn.lock();
                self.inner.signer.abandon();
                drop(conn);
                tracing::error!(
                    "attenuo-audit: the checkpoint signer did not answer within {} s at \
                     shutdown and is abandoned; the checkpoints owed are signed at the next start",
                    STOP_WAIT.as_secs()
                );
                // Detached: it exits when its signer returns.
                drop(self.thread.take());
            }
        }
    }
}

fn signer_loop(inner: &Inner) {
    let state = &inner.signer;
    state.running.store(true, Ordering::Release);
    let mut failing = false;
    loop {
        let stopping = state.next_pass(failing);
        let deadline = stopping.then(|| Instant::now() + SIGNING_BUDGET);
        failing = inner.sign_pass(Conn::Lock(&inner.conn), deadline).is_err();
        if stopping {
            break;
        }
    }
    state.running.store(false, Ordering::Release);
    state
        .want
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .woken = false;
    state.yielded.notify_all();
}

/// The lowest seq past the newest checkpoint whose row is no longer what this process's commit
/// handed over (`committed`), if any: a changed hash, or a row gone.
fn handed_off_changed(
    tx: &mut SqliteTx<'_>,
    committed: &[(u64, String)],
) -> Result<Option<u64>, AuditError> {
    let last = tx.newest_checkpoint_seq()?;
    for (seq, hash) in committed.iter().filter(|(s, _)| *s > last) {
        if tx.entry_link(*seq)?.map(|(h, _)| h).as_ref() != Some(hash) {
            return Ok(Some(*seq));
        }
    }
    Ok(None)
}

/// The type of a panic's payload, for the log: never the payload itself.
fn panic_kind(payload: &(dyn std::any::Any + Send)) -> &'static str {
    if payload.is::<&str>() {
        "text"
    } else if payload.is::<String>() {
        "formatted text"
    } else {
        "another value"
    }
}

/// `head - newest checkpoint` in `conn`: the unsigned tail.
pub(super) fn unsigned_tail(conn: &Connection) -> Result<u64, AuditError> {
    let (head, _) = super::log::head_link(conn)?;
    let last = super::log::newest_checkpoint_seq(conn)?;
    Ok(head.saturating_sub(last))
}

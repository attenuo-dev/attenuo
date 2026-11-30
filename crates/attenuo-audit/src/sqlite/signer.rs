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
//! **Stop.** Dropping the store stops the thread: it runs one last pass, within
//! [`SIGNING_BUDGET`], to sign what is owed, and exits. The drop waits for that at most
//! [`STOP_WAIT`]; a thread still waiting on its signer then is abandoned: it writes nothing
//! more, and it exits when its signer returns.
//!
//! [`AuditLog::checkpoint_signed`]: crate::AuditLog::checkpoint_signed

use std::sync::{mpsc, Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use rusqlite::Connection;
use time::OffsetDateTime;

use super::connection::with_full_sync;
use super::log::{Inner, SqliteTx};
use crate::chain_engine::{self, SIGNING_BUDGET};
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
    /// The store failed or refused (a key swapped meanwhile, a conflict), as text.
    Store(String),
}

impl PassError {
    fn of(e: AuditError) -> Self {
        match e {
            AuditError::Signer(s) => Self::Signer(s),
            other => Self::Store(other.to_string()),
        }
    }

    /// The error a caller that waited on this pass gets.
    pub(super) fn to_audit(&self) -> AuditError {
        match self {
            Self::Signer(s) => AuditError::Signer(s.clone()),
            Self::Store(s) => AuditError::Storage(format!("checkpoint not stored: {s}")),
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
}

/// The signer's shared state, in the store's `Inner`.
#[derive(Debug, Default)]
pub(super) struct SignerState {
    flags: Mutex<Flags>,
    changed: Condvar,
    /// Held for a whole pass, so that passes never overlap.
    pass: Mutex<()>,
}

impl SignerState {
    fn flags(&self) -> MutexGuard<'_, Flags> {
        self.flags.lock().unwrap_or_else(PoisonError::into_inner)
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

fn timeout(backend: &'static str, detail: &str) -> AuditError {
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
    fn with<R>(
        &mut self,
        f: impl FnOnce(&mut Connection) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        match self {
            Self::Lock(m) => {
                let mut c = m.lock()?;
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
        let outcome = self.pass_steps(c, &mut conn, observed, head_request, deadline);
        let mut f = state.flags();
        let (head, result) = match outcome {
            Ok(head) => (Some(head), Ok(())),
            Err((head, e)) => (head, Err(e)),
        };
        if head.is_some() {
            f.observed = head;
        }
        f.finished += 1;
        f.last = Some(result.clone());
        drop(f);
        state.changed.notify_all();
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
        // 1. What is owed, in one read transaction.
        let (head, targets) = conn
            .with(|conn| {
                let tx = conn.transaction()?;
                chain_engine::owed_in(
                    &mut SqliteTx {
                        conn: &tx,
                        log: None,
                    },
                    c.every,
                    observed,
                    head_request,
                )
            })
            .map_err(|e| (None, PassError::of(e)))?;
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
            conn.with(|conn| self.store_pass(c, conn, &signed))
                .map_err(|e| (Some(head), PassError::of(e)))?
        };
        // 4. The hook, after the synced commit, with no lock held.
        if let Some(hook) = &c.on_created {
            created.iter().for_each(|cp| hook(cp));
        }
        match failed {
            Some(e) => Err((Some(head), PassError::of(e))),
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
        let kid = c.signer().kid();
        // Declared before the transaction, so an early return rolls back before releasing it.
        let gate = self.gate.hold();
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
            }
            tx.commit()?;
            Ok::<_, AuditError>(created)
        })?;
        drop(gate);
        created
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
        match std::thread::Builder::new()
            .name("attenuo-audit-signer".into())
            .spawn(move || {
                signer_loop(&shared);
                // Tests: the store and the thread are gone once this is sent and the `Arc`
                // is dropped.
                drop(shared);
                let _ = done_tx.send(());
            }) {
            Ok(thread) => Some(Self {
                inner,
                done: Mutex::new(done),
                thread: Some(thread),
            }),
            // Without the thread nothing is signed: the log stops at its bound, fail closed.
            Err(e) => {
                eprintln!("attenuo-audit: cannot start the checkpoint signer thread: {e}");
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
                eprintln!(
                    "attenuo-audit: the checkpoint signer did not answer within {} s at \
                     shutdown; the checkpoints owed are signed at the next start",
                    STOP_WAIT.as_secs()
                );
                // Detached: it exits when its signer returns.
                drop(self.thread.take());
            }
        }
    }
}

fn signer_loop(inner: &Inner) {
    let mut failing = false;
    loop {
        let stopping = inner.signer.next_pass(failing);
        let deadline = stopping.then(|| Instant::now() + SIGNING_BUDGET);
        failing = inner.sign_pass(Conn::Lock(&inner.conn), deadline).is_err();
        if stopping {
            return;
        }
    }
}

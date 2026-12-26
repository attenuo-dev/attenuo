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
//! 2. With no lock held but for the reads, the sealed entries under each target opened, in a
//!    chain whose records are sealed (`opening.rs`); then each target signed, each within
//!    [`SIGNING_BUDGET`](chain_engine::SIGNING_BUDGET) (or by the deadline of the caller that asked for the pass, when that
//!    comes first). The first failure ends the signing. A chain that needs a key which is not in
//!    memory gives way to the others: it is asked for beside the passes ([`crate::key_waits`]).
//! 3. Under the connection's lock and then the write gate (the order every writer of this
//!    store takes them), in one `IMMEDIATE` transaction committed with `synchronous=FULL`
//!    (SR-50): each signature checked against the store as it is now and stored
//!    ([`chain_engine::store_signed`]). Any failure rolls the whole transaction back.
//! 4. With no lock held: the checkpoint hook, once for each checkpoint this pass inserted, in
//!    seq order. So a checkpoint reaches the sink only once it and every entry it covers are
//!    on disk. No checkpoint at or past the record of a prune of its chain reaches the hook
//!    before that prune's anchor: it waits until the prune has called its own hooks
//!    ([`SignerState::hold_hooks`]). A checkpoint of the head stored just before the prune does
//!    not wait, and can come after the anchor.
//!
//! **Wakes.** An append whose commit owes a checkpoint wakes the thread and does not wait. An
//! append that finds the log at its bound, [`AuditLog::checkpoint_signed`], the timer, and a
//! prune's "after" checkpoint ask for a pass and wait for it, bounded by a deadline
//! ([`SignerState::request_and_wait`]). While the last pass failed, or the last try of a
//! tenant's chain, the thread polls every [`RETRY_EVERY`]: the log is checkpointed as soon as
//! the signer answers again, with no append needed. Wakes are a flag, not a queue: any number of
//! them asks for one more pass.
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
//! **Checks.** Three checks keep the signer from signing over a changed row.
//!
//! - Every row this process handed over (the newest boundary and the head, which each commit
//!   and each prune hands over, [`SignerState::hand_off`]) still holds the hash it wrote,
//!   until a checkpoint this process stored covers it and is still in the file
//!   (`HandedOver::floor`). This is compared under the connection's lock, in the transaction
//!   that would write or sign over the row: in every append, before its hand-off replaces the
//!   old one (`Inner::check_commit`: the head the batch chains onto, compared with the
//!   `prev_hash` the batch read anyway, and, when the batch commits a new boundary, the
//!   boundary it replaces, one indexed read); in step 1 of every pass; and in both
//!   transactions of a prune (`Inner::check_handed_off`). When a row does not hold, it was
//!   changed after its commit, however well the change holds together: the signer
//!   **latches**, and the append or prune that found it writes nothing
//!   ([`AuditError::SignerLatched`]). No pass of this process signs anything again, `failing`
//!   stays set with that reason, a prune is refused, and appends go on to the bound (with no
//!   bound at `every = 0`). Only a restart clears it, and a restart trusts the file as it is
//!   (see the threat model): the operator compares the file with a copy kept off the host
//!   first, since a consistent rewrite of unsigned rows passes `attenuo audit verify`.
//! - Each entry a checkpoint would sign ([`chain_engine::owed_in`]) decodes, its hash
//!   recomputes and it links to the entry before it. A row that fails this is refused, and the
//!   pass notes the head as seen, so the next pass signs the head instead (as a signer that
//!   missed the boundary would). The verify reports such a row. When the head row itself is
//!   bad, every pass fails and the log stops at its bound.
//! - In a chain whose records are sealed, every entry a checkpoint would cover is one this
//!   server can have written: each sealed one opens ([`crate::opening`]). One that does not
//!   latches the signer as a changed row does, and is found again after a restart.
//!
//! A refused row is counted ([`SqliteAudit::signer_stats`](super::SqliteAudit::signer_stats))
//! and logged once, by its seq and a fixed text for the fault, never with what the row holds.
//!
//! **Failures.** A pass that fails is logged when the signer starts failing, and again when it
//! recovers; [`SqliteAudit::signer_stats`](super::SqliteAudit::signer_stats) says whether it is
//! failing now. A panic in a pass (in the signer) is caught, logged and counted as a failed
//! pass. A panic in a hook is caught for that one call, logged and counted: what it was called
//! for is stored already, so the pass still succeeds and the other hooks still run. A thread
//! that cannot start is a failing signer too, and is never started again.
//!
//! **Stop.** Dropping the store stops the thread: it runs one last pass, within
//! [`SIGNING_BUDGET`](chain_engine::SIGNING_BUDGET), to sign what is owed, and exits. A chain that waits for its keys then is
//! signed when they come within that time. The drop waits for that at most
//! [`STOP_SLACK`] longer; a thread still waiting on its signer then is abandoned: it writes nothing
//! more, and it exits when its signer returns.
//!
//! [`AuditLog::checkpoint_signed`]: crate::AuditLog::checkpoint_signed

use std::collections::BTreeSet;
use std::sync::atomic::Ordering;
use std::sync::{mpsc, Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant};

use rusqlite::{Connection, OptionalExtension};
use time::OffsetDateTime;

use attenuo_core::TenantId;

use super::connection::with_full_sync;
use super::log::{Inner, SqliteTx};
use super::opening::ChainReads;
use super::tenant_chain::{chain_tails, TenantTx};
use crate::chain::ChainRef;
use crate::chain_book::{ChainBook, Link, PassAsk};
use crate::chain_engine::{self, fault, ChainTx as _, PruneTx as _, Target};
use crate::checkpoint::Checkpoint;
use crate::error::{AuditError, SealingFault};
use crate::key_waits::{self, Answer, HeadAsked, KeyWaits, Opened, Opener, TOLD_AFTER};
use crate::opening::{NotOpened, OpenTx, Reads};
use crate::record_seal::Opening;
use crate::signer_wait::{default_signer_wait, Step};

/// How often the thread tries again while its last pass failed, or the last try of a tenant's chain.
pub(super) const RETRY_EVERY: Duration = Duration::from_secs(1);

/// How much longer than its last pass may take a drop waits for a thread.
pub(super) const STOP_SLACK: Duration = Duration::from_secs(1);

/// Why a pass signed or stored nothing, kept to answer every caller that waited on it.
#[derive(Debug, Clone)]
pub(super) enum PassError {
    /// The signer gave no usable signature in time.
    Signer(attenuo_token::SignerError),
    /// The store failed or refused (a key swapped meanwhile), as text.
    Store(String),
    /// What the store holds cannot be read as what it writes ([`AuditError::is_damage`]), as text.
    Damaged(String),
    /// The row at `seq` does not hold together ([`fault`]: the fixed text of what is wrong).
    Refused { seq: u64, fault: &'static str },
    /// The row at `seq` was changed, or this server cannot have written it: the signer is
    /// latched.
    Latched { seq: u64 },
    /// The head is not the one this process wrote last: the single-writer latch is closed
    /// (`single_writer.rs`).
    SingleWriter(super::SingleWriterLatch),
    /// The chain has no key (plan PR 7, [`crate::chain_keys`]): nothing signs it.
    NoKey,
    /// The keys to open the sealed entries a checkpoint would cover cannot be used now.
    Sealing(SealingFault, String),
    /// They are asked for beside the passes ([`crate::key_waits`]). Nobody is answered with it: the
    /// chain is served by a later pass. What pass `answered` found owed is signed.
    WaitsForKeys { answered: Option<u64> },
}

impl std::fmt::Display for PassError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Signer(s) => write!(f, "{s}"),
            Self::Store(s) | Self::Damaged(s) => f.write_str(s),
            Self::Refused { seq, fault } => write!(f, "corrupt audit entry at seq {seq}: {fault}"),
            Self::Latched { seq } => write!(f, "{}", AuditError::SignerLatched { seq: *seq }),
            Self::NoKey => write!(f, "{}", AuditError::NoCheckpointSigner),
            Self::Sealing(..) => write!(f, "{}", self.to_audit()),
            Self::WaitsForKeys { .. } => {
                f.write_str("the keys of its sealed entries are asked for")
            }
            Self::SingleWriter(l) => write!(f, "{}", l.error()),
        }
    }
}

impl PassError {
    /// What `result`, the answer of a pass for a chain, says of the chain's keys.
    fn answer(result: &Result<(), Self>) -> Answer {
        match result {
            Ok(()) => Answer::Signed,
            Err(Self::Sealing(..)) => Answer::NoKeys,
            Err(_) => Answer::Failed,
        }
    }

    /// Whether the signer can get past this failure once what it asks for answers again. It cannot
    /// for a row that changed, does not hold together or cannot be read: that says something of the
    /// log itself.
    fn may_pass(&self) -> bool {
        matches!(self, Self::Signer(_) | Self::Store(_) | Self::Sealing(..))
    }

    /// Never a row's content: a [`AuditError::Corrupt`] keeps only its fault's fixed text.
    fn of(e: AuditError) -> Self {
        match e {
            AuditError::Signer(s) => Self::Signer(s),
            AuditError::Corrupt { seq, detail } => Self::Refused {
                seq,
                fault: fault::class(&detail),
            },
            AuditError::SingleWriterLatched { expected, found } => {
                Self::SingleWriter(super::SingleWriterLatch { expected, found })
            }
            AuditError::NoCheckpointSigner => Self::NoKey,
            AuditError::Sealing { kind, detail } => Self::Sealing(kind, detail),
            damage if damage.is_damage() => Self::Damaged(damage.to_string()),
            other => Self::Store(other.to_string()),
        }
    }

    /// The error a caller that waited on this pass gets.
    pub(super) fn to_audit(&self) -> AuditError {
        match self {
            Self::Signer(s) => AuditError::Signer(s.clone()),
            Self::Latched { seq } => AuditError::SignerLatched { seq: *seq },
            Self::NoKey => AuditError::NoCheckpointSigner,
            Self::Sealing(kind, detail) => AuditError::Sealing {
                kind: *kind,
                detail: detail.clone(),
            },
            Self::SingleWriter(l) => l.error(),
            other => AuditError::Storage(format!("checkpoint not stored: {other}")),
        }
    }
}

/// What the passes and the callers that wait on them share.
#[derive(Debug, Default)]
struct Flags {
    /// Tests: how long a caller waits for a pass, in place of what [`default_signer_wait`] says.
    caller_wait: Option<Duration>,
    /// What the pass that runs does now.
    step: Step,
    /// A pass is asked for.
    wake: bool,
    /// The store is being dropped: one last pass, then exit.
    stop: bool,
    /// The drop gave up waiting: write nothing more.
    abandoned: bool,
    /// Passes begun and passes ended. Passes run one at a time, in order.
    started: u64,
    finished: u64,
    /// The newest pass that answered for the default chain: every pass but one in which that chain
    /// waits for its keys.
    answered: u64,
    /// What that pass answered.
    last: Option<Result<(), PassError>>,
    /// A checkpoint of the head was asked for, at this time, and no pass has taken it yet.
    head_request: Option<HeadAsked>,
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
    /// The newest checkpoint this process stored (a pass, or a prune that checked the rows
    /// it covers first): a row handed over at or below it, and at or below the newest
    /// checkpoint in the file, is not checked again (`HandedOver::floor`). A checkpoint row
    /// this process did not store never moves it.
    trusted: u64,
    /// Hooks that panicked.
    hook_panics: u64,
    /// The chain (`None`: the default one) and the prune record's seq of each prune whose own
    /// hooks are still to be called ([`SignerState::hold_hooks`]).
    held_hooks: Vec<(Option<TenantId>, u64)>,
    /// What the signer keeps for the tenants' chains (`chain_book.rs`).
    chains: ChainBook<PassError>,
}

/// The signer's state for [`SqliteAudit::signer_stats`](super::SqliteAudit::signer_stats).
#[derive(Debug, Clone, Copy)]
pub(super) struct SignerView {
    pub(super) failing: bool,
    pub(super) failed_passes: u64,
    pub(super) refused_rows: u64,
    pub(super) latched_at: Option<u64>,
    pub(super) hook_panics: u64,
}

/// The signer's shared state, in the store's `Inner`.
#[derive(Debug, Default)]
pub(super) struct SignerState {
    flags: Mutex<Flags>,
    changed: Condvar,
    /// Held for a whole pass, so that passes never overlap.
    pass: Mutex<()>,
    /// The chains whose checkpoint waits for the keys of their sealed entries.
    pub(super) waits: KeyWaits,
    /// The store, once the signer has a thread: without one a pass runs on its caller's thread,
    /// and asks for the keys itself.
    store: OnceLock<Weak<Inner>>,
    /// The signer's claims on the connection ([`Self::want_conn`], [`Self::wake_first`]).
    want: Mutex<Want>,
    /// Signalled when a claim is dropped.
    yielded: Condvar,
    /// The thread is running its loop (`signer_loop`).
    running: std::sync::atomic::AtomicBool,
    /// The store holds a tenant's chain: seen in `chain_meta` by a pass, or written by a
    /// commit of this process. Until then a pass does not look at the tenants' chains, so a
    /// store with the default chain only takes the connection once a pass, as before.
    tenant_chains: std::sync::atomic::AtomicBool,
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

/// A prune's hold on the checkpoint hook ([`SignerState::hold_hooks`]); dropping it lets
/// what waits for it go on.
pub(super) struct HooksHeld<'a> {
    state: &'a SignerState,
    held: (Option<TenantId>, u64),
}

impl Drop for HooksHeld<'_> {
    fn drop(&mut self) {
        let mut f = self.state.flags();
        if let Some(i) = f.held_hooks.iter().position(|h| *h == self.held) {
            f.held_hooks.swap_remove(i);
        }
        drop(f);
        self.state.changed.notify_all();
    }
}

impl SignerState {
    /// The chains that have no key now, by `keyless`, at the start of pass `pass`: the callers
    /// who wait on those of `waited` are told so. It is no failure of the signer, and it takes the
    /// place of one the signer could have got past. A chain that was stopped for a row that is bad
    /// or changed, or that another process wrote to, keeps that answer.
    fn chains_without_key(
        &self,
        pass: u64,
        waited: Vec<TenantId>,
        keyless: impl Fn(&TenantId) -> bool,
    ) {
        // `keyless` takes a lock of its own: not under that of the flags.
        let kept = |e: &PassError| !e.may_pass() && !matches!(e, PassError::NoKey);
        let kept = self.flags().chains.failed(kept);
        let mut passed = self.flags().chains.failed(PassError::may_pass);
        passed.retain(keyless);
        let mut f = self.flags();
        f.chains.lost_their_keys(&passed, &PassError::NoKey);
        for t in &waited {
            if kept.contains(t) {
                f.chains.turn_away(pass, t, PassError::NoKey);
            } else {
                f.chains.served(pass, t, None, Err(PassError::NoKey));
            }
        }
        drop(f);
        self.changed.notify_all();
        for t in &waited {
            self.waits.answered(&ChainRef::of(t), Answer::Failed);
        }
    }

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

    /// A commit of this process wrote `head` on the chain of `tenant`, and `boundary` when the
    /// batch had one ([`Self::hand_off`] for a tenant's chain).
    pub(super) fn hand_off_chain(&self, tenant: &TenantId, head: Link, boundary: Option<Link>) {
        self.note_tenant_chains();
        self.flags().chains.hand_off(tenant, head, boundary);
    }

    /// A prune of `chain` is about to call its own hooks: keep the checkpoints of that chain at
    /// or past its record at `prune_seq` from the hook until the returned hold is dropped, so
    /// that none of them reaches the hook before the prune's anchor. Taken under
    /// the connection's lock, before a pass can read the prune record.
    ///
    /// A hold orders the hooks of this handle only. It does not order a checkpoint below the
    /// prune record that a pass stored before the prune and has not handed over yet: that one
    /// can still come after the anchor.
    pub(super) fn hold_hooks(&self, chain: &ChainRef, prune_seq: u64) -> HooksHeld<'_> {
        // By the tenant alone: a pass and a prune can name one chain in two forms.
        let held = (chain.tenant().cloned(), prune_seq);
        self.flags().held_hooks.push(held.clone());
        HooksHeld { state: self, held }
    }

    /// Wait while a prune of `chain` holds back what is at `seq` ([`Self::hold_hooks`]). A pass
    /// calls this for a checkpoint that is about to go to the hook, with no lock held but
    /// `pass`, which no prune takes while it has a hold. A prune calls it with the head it
    /// began from before it calls its own hooks, with no lock held, so that the hooks of an
    /// earlier prune of the chain go first.
    ///
    /// There is no cycle: a prune's own hold is at its record, one past the head it began
    /// from, so it waits only for prunes of its chain whose records are at lower seqs, and
    /// no prune waits for a pass while it has a hold.
    pub(super) fn wait_for_prune_hooks(&self, chain: &ChainRef, seq: u64) {
        let holds = |h: &(Option<TenantId>, u64)| h.0.as_ref() == chain.tenant() && h.1 <= seq;
        let mut f = self.flags();
        while f.held_hooks.iter().any(holds) {
            f = self.changed.wait(f).unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// The store holds a tenant's chain ([`Self::has_tenant_chains`]).
    fn note_tenant_chains(&self) {
        self.tenant_chains.store(true, Ordering::Release);
    }

    /// Whether a pass looks at the tenants' chains: once the store holds one, for good.
    fn has_tenant_chains(&self) -> bool {
        self.tenant_chains.load(Ordering::Acquire)
    }

    /// What the commits of `tenant`'s chain handed over.
    fn handed_chain(&self, tenant: &TenantId) -> crate::chain_book::Handed {
        self.flags().chains.handed(tenant)
    }

    /// Tests: a caller waits at most `wait` for its pass. How
    /// long one signature may take stays.
    #[cfg(any(test, feature = "testing"))]
    pub(super) fn set_caller_wait(&self, wait: Duration) {
        self.flags().caller_wait = Some(wait);
    }

    /// How long a caller waits for a pass: [`SIGNING_BUDGET`](chain_engine::SIGNING_BUDGET) in production.
    pub(super) fn caller_wait(&self) -> Duration {
        self.flags().caller_wait.unwrap_or_else(default_signer_wait)
    }

    /// Until when a caller that starts to wait now does so.
    pub(super) fn caller_deadline(&self) -> Instant {
        Instant::now() + self.caller_wait()
    }

    /// The longest a drop waits for a thread's last pass, which has [`Self::caller_wait`].
    fn stop_wait(&self) -> Duration {
        self.caller_wait() + STOP_SLACK
    }

    /// The pass that runs does `step` now.
    fn at(&self, step: Step) {
        self.flags().step = step;
    }

    /// The error of a caller that waited on the chains of `tenants` (the default chain when empty)
    /// until its time was up: it names what the signer was doing then.
    fn wait_ended(&self, tenants: &[TenantId], backend: &'static str) -> AuditError {
        let step = self.flags().step;
        let waits_for_keys = self.waits.waits(tenants);
        timeout(backend, step.wait_ended(waits_for_keys))
    }

    /// Tests: serve at most `cap` tenant chains a pass.
    #[cfg(test)]
    pub(super) fn set_chains_per_pass(&self, cap: usize) {
        self.flags().chains.set_cap(cap);
    }

    /// Ask for the chains of `tenants` in the next pass to begin (with a checkpoint of each
    /// head at `head_request`), without a wake: the pass number to wait for.
    #[cfg(test)]
    pub(super) fn ask_chains(
        &self,
        tenants: &[TenantId],
        head_request: Option<OffsetDateTime>,
    ) -> u64 {
        let mut f = self.flags();
        let want = f.started + 1;
        for tenant in tenants {
            f.chains.ask(tenant, want, head_request);
        }
        want
    }

    /// What the pass that served `tenant`'s chain answered, if it is pass `want` or later.
    #[cfg(test)]
    pub(super) fn chain_answer(
        &self,
        tenant: &TenantId,
        want: u64,
    ) -> Option<Result<(), PassError>> {
        self.flags().chains.answer(tenant, want)
    }

    /// [`Self::request_and_wait`] for the chains of `tenants`: ask for a pass that serves each chain
    /// (with a checkpoint of its head when `head_request` is set) and wait until one has served
    /// every one of them, or until `deadline`. A pass serves at most a few chains, in turn, and asks
    /// for the next pass at once while a caller waits on a chain it left out, so this waits at most
    /// one round. The answer for each of `tenants`, in their order: the error of its own pass, or
    /// [`attenuo_token::SignerErrorKind::Timeout`] when it was not served by `deadline`.
    ///
    /// # Errors
    ///
    /// The signer's thread could not start.
    pub(super) fn request_chains(
        &self,
        tenants: &[TenantId],
        deadline: Instant,
        head_request: Option<OffsetDateTime>,
        backend: &'static str,
    ) -> Result<Vec<Result<(), AuditError>>, AuditError> {
        let mut f = self.flags();
        if f.start_failed {
            return Err(AuditError::Storage(
                "the checkpoint signer thread could not start, and is not started again until \
                 the server restarts"
                    .into(),
            ));
        }
        let want = f.started + 1;
        for tenant in tenants {
            f.chains.ask(tenant, want, head_request);
        }
        f.wake = true;
        self.changed.notify_all();
        let stopping = loop {
            if tenants.iter().all(|t| f.chains.is_answered(t, want)) {
                break false;
            }
            if f.stop {
                break true;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break false;
            }
            f = self
                .changed
                .wait_timeout(f, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        };
        let answers: Vec<_> = tenants.iter().map(|t| f.chains.answer(t, want)).collect();
        f.chains.leave(tenants, want);
        drop(f);
        let answers = tenants.iter().zip(answers).map(|(t, answer)| match answer {
            Some(answer) => answer.map_err(|e| e.to_audit()),
            None if stopping => Err(timeout(backend, "the audit log is stopping")),
            None => Err(self.wait_ended(std::slice::from_ref(t), backend)),
        });
        Ok(answers.collect())
    }

    /// Tests: how many passes have ended.
    #[cfg(all(test, feature = "testing"))]
    pub(super) fn passes(&self) -> u64 {
        self.flags().finished
    }

    /// Whether the signer is failing (its last pass failed, a chain waits long for its keys, it is
    /// latched, or its thread did not start), and its counts.
    pub(super) fn view(&self) -> SignerView {
        let f = self.flags();
        SignerView {
            failing: matches!(f.last, Some(Err(_)))
                || f.latched.is_some()
                || f.start_failed
                // A chain with no key is answered `NoKey`: it fails closed on its own and is
                // no failure of the signer (plan PR 7).
                || f.chains.any_failed_but(|e| matches!(e, PassError::NoKey))
                || self.waits.any_told(),
            failed_passes: f.failed_passes,
            refused_rows: f.refused_rows,
            latched_at: f.latched,
            hook_panics: f.hook_panics,
        }
    }

    /// The `(seq, entry_hash)` this process's commits handed over, as `(head, boundary)`, and
    /// the newest checkpoint seq this process stored itself. Read under the connection's lock,
    /// which every commit holds while it hands its rows over.
    fn handed_over(&self) -> HandedOver {
        let f = self.flags();
        HandedOver {
            head: f.head.clone(),
            boundary: f.boundary.clone(),
            trusted: f.trusted,
        }
    }

    /// This process stored a checkpoint at `seq` (or pruned through it after checking the
    /// rows it covers): rows handed over at or below it need no more checks.
    pub(super) fn trust(&self, seq: u64) {
        let mut f = self.flags();
        f.trusted = f.trusted.max(seq);
    }

    /// [`trust`](Self::trust) for the chain of `tenant`: this process pruned it through `seq`
    /// after checking the rows its "before" checkpoint covers.
    pub(super) fn trust_chain(&self, tenant: &TenantId, seq: u64) {
        self.flags().chains.trust(tenant, seq);
    }

    /// A checkpoint or anchor hook panicked (logged by the caller): counted, nothing more.
    pub(super) fn hook_panicked(&self) {
        self.flags().hook_panics += 1;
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
    fn latch(&self, seq: u64) -> u64 {
        self.latch_for(seq, "the row is not the one this process committed there")
    }

    /// The row at `seq` is one this process cannot sign over, for the reason `fault`.
    fn latch_for(&self, seq: u64, fault: &'static str) -> u64 {
        let mut f = self.flags();
        let first = f.latched.is_none();
        let seq = *f.latched.get_or_insert(seq);
        Self::count_refused(&mut f, seq);
        drop(f);
        if first {
            tracing::error!(
                seq,
                fault,
                "attenuo-audit: an audit row was changed, or not written by this server, before \
                 its checkpoint was signed. The checkpoint signer stops: nothing at or past that \
                 seq is signed, and the log stops taking records at its bound of unsigned \
                 entries. Stop the server, run `attenuo audit verify`, and restore the file \
                 from a backup or the export before you start it again: a restart trusts the \
                 file as it is"
            );
        }
        seq
    }

    /// The error of a prune for `e`: an entry this server cannot have written latches the
    /// signer, as in a pass.
    pub(super) fn not_opened(&self, e: NotOpened) -> AuditError {
        match e {
            NotOpened::Refused { seq, why } => AuditError::SignerLatched {
                seq: self.latch_for(seq, why),
            },
            NotOpened::Failed(e) => e,
        }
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
                 row is the bad one, or the records of the log are sealed, nothing more is \
                 signed and the log stops at its bound. Run `attenuo audit verify`"
            );
        }
        PassError::Refused { seq, fault }
    }

    /// The thread could not start: the signer is failing from now on (nothing starts it
    /// again), and a caller that would wait for a pass gets a store error at once.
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
        // Not the signer's error, which a caller may retry: the thread is never started
        // again, so this is a store fault until the server restarts.
        if f.start_failed {
            return Err(AuditError::Storage(
                "the checkpoint signer thread could not start, and is not started again until \
                 the server restarts"
                    .into(),
            ));
        }
        if let Some(now) = head_request {
            let want = f.started + 1;
            HeadAsked::add(&mut f.head_request, HeadAsked { at: now, want });
        }
        f.wake = true;
        // The next pass to begin takes this request.
        let want = f.started + 1;
        self.changed.notify_all();
        while f.answered < want {
            if f.stop {
                return Err(timeout(backend, "the audit log is stopping"));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                drop(f);
                return Err(self.wait_ended(&[], backend));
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
        let mut f = self.flags();
        let want = f.started + 1;
        HeadAsked::add(&mut f.head_request, HeadAsked { at: now, want });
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
    pub(super) fn with<R>(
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
    /// asks for, besides each one's own [`SIGNING_BUDGET`](chain_engine::SIGNING_BUDGET).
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
        let (observed, asked, pass, ask) = {
            let mut f = state.flags();
            f.started += 1;
            let pass = f.started;
            (
                f.observed,
                f.head_request.take(),
                pass,
                f.chains.begin(pass),
            )
        };
        // A panic in the signer ends this pass, not the thread: it is a failed pass. Its
        // message is not logged (it can quote what was being signed), only its type.
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.pass_steps(c, &mut conn, observed, pass, asked.map(|a| a.at), deadline)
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
        let waits = matches!(outcome, Err((_, PassError::WaitsForKeys { .. })));
        let mut went_on = false;
        let (head, result) = match outcome {
            Ok(head) => (Some(head), Ok(())),
            Err((_, PassError::WaitsForKeys { answered })) => {
                // It has no answer yet: what was asked of it stays, and what it answered last.
                if let Some(before) = answered {
                    went_on = true;
                    let f = &mut *f;
                    key_waits::answered_in_part(&mut f.answered, &mut f.last, before);
                }
                if let Some(asked) = asked.filter(|a| answered.is_none_or(|p| a.want > p)) {
                    HeadAsked::add(&mut f.head_request, asked);
                }
                (None, f.last.clone().unwrap_or(Ok(())))
            }
            Err((head, e)) => (head, Err(e)),
        };
        if head.is_some() {
            f.observed = head;
        }
        f.finished += 1;
        if !waits {
            f.answered = pass;
            f.failed_passes += u64::from(result.is_err());
            f.last = Some(result.clone());
        }
        let failed_passes = f.failed_passes;
        drop(f);
        state.changed.notify_all();
        if went_on {
            state.waits.signed_in_part(&ChainRef::default_chain());
        } else if !waits {
            let answer = PassError::answer(&result);
            state.waits.answered(&ChainRef::default_chain(), answer);
        }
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
        // The tenants' chains, after the default chain is answered, so that a caller waiting
        // on the default chain never waits for them. A latch, or a store that is closing,
        // stops them too.
        let blocked = match &result {
            Err(e @ (PassError::Latched { .. } | PassError::SingleWriter(_))) => Some(e.clone()),
            _ if state.abandoned() => Some(PassError::Store(
                "the audit log was closed before its checkpoint could be stored".into(),
            )),
            _ => None,
        };
        // A store with no tenant chain, no caller waiting on one and none that failed (a caller
        // may ask for a chain with no record) skips that part, and takes the connection no
        // second time.
        let none_asked = ask.wanted.is_empty() && ask.failed.is_empty();
        let skip = none_asked && !state.has_tenant_chains();
        let was_unread = state.flags().chains.why_unread().is_some();
        let chains = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if skip {
                state.flags().chains.read();
                return ChainsDone {
                    failed: false,
                    more: false,
                };
            }
            self.chain_steps(c, &mut conn, &ask, pass, deadline, blocked)
        }))
        .unwrap_or_else(|panic| {
            tracing::error!(
                payload = panic_kind(panic.as_ref()),
                "attenuo-audit: the tenant chains' part of a checkpoint signer pass panicked"
            );
            let mut f = state.flags();
            for t in &ask.wanted {
                f.chains.served(
                    pass,
                    t,
                    None,
                    Err(PassError::Store("the pass panicked".into())),
                );
            }
            drop(f);
            state.changed.notify_all();
            ChainsDone {
                failed: true,
                more: false,
            }
        });
        let again = {
            let mut f = state.flags();
            f.step = Step::Idle;
            f.chains
                .after_pass(pass, chains.more, |e| matches!(e, PassError::NoKey))
                || f.chains.has_waiters()
        };
        if again {
            // A chain was left out of this pass (the cap), or a caller waits on one this pass
            // did not serve: the next pass at once. The chains whose pass failed rest
            // (`ChainBook::after_pass`): they do not count as left out, so a key that is down
            // does not keep the passes running, and they are served again when the round
            // comes back to them; a caller waiting is answered within one round.
            state.wake();
        }
        state.waits.tell_late(TOLD_AFTER);
        let unread = state.flags().chains.why_unread().cloned();
        crate::chain_book::log_unread(was_unread, unread.as_ref(), RETRY_EVERY);
        match result {
            Ok(()) if chains.failed => Err(PassError::Store(
                "a tenant chain's checkpoint was not signed".into(),
            )),
            other => other,
        }
    }

    /// Whether a chain's last pass failed and the next one can change that: the signer looks again
    /// after its pause, also when the pass that ended last left that chain out. A failure that can
    /// pass counts without a key too: the key may have gone after that pass began, and the next one
    /// takes the failure away. A chain that keeps its failure without a key asks for nothing.
    pub(super) fn a_failed_chain_wants_a_pass(&self) -> bool {
        let failed = |e: &PassError| !matches!(e, PassError::NoKey);
        let (failed, may_pass) = {
            let f = self.signer.flags();
            (
                f.chains.failed(failed),
                f.chains.failed(PassError::may_pass),
            )
        };
        !may_pass.is_empty() || failed.iter().any(|t| !self.keyless(t))
    }

    /// Whether nothing signs the chain of `tenant`: it has no key (plan PR 7).
    fn keyless(&self, tenant: &TenantId) -> bool {
        matches!(
            self.chain_keys.signer_for(tenant),
            crate::chain_keys::ChainSigner::None
        )
    }

    /// The tenants' chains in one pass (ADR-0039 section 6, point 7), after the default
    /// chain's steps, in the same four steps:
    ///
    /// 1. Under the connection's lock, in one read transaction: every chain's head and newest
    ///    checkpoint; the chains this pass serves ([`PassAsk::chosen`]: those that owe a
    ///    boundary, those whose last pass failed and those a caller waits on, in turn from past
    ///    the chain the last pass served, at most
    ///    [`CHAINS_PER_PASS`](crate::chain_book::CHAINS_PER_PASS)); for each,
    ///    its head checked against the single-writer latch, the rows its commits handed over
    ///    checked, and what it owes ([`chain_engine::owed_chain_in`]), each entry checked.
    /// 2. With no lock held: each target signed, a version 2 checkpoint of its chain. The
    ///    first failure of the signer ends the signing: every chain after it gets that error.
    /// 3. Under the connection's lock and the write gate, the key held from its kid read to
    ///    the commit, in one `IMMEDIATE` transaction committed with `synchronous=FULL`: each
    ///    chain's checkpoints checked against the store as it is now and stored, each chain in
    ///    a savepoint of its own, so that a chain whose row changed stores nothing and the
    ///    others still do.
    /// 4. No hook: a tenant's checkpoints go to the sink with their own prefix only from plan
    ///    PR 5, part 5c, on.
    ///
    /// Each chain served is answered on its own ([`ChainBook::served`]), so a chain whose row
    /// does not hold together fails alone. `more` when a chain that owes or is waited on was
    /// left out.
    fn chain_steps(
        &self,
        c: &super::log::Checkpointing,
        conn: &mut Conn<'_>,
        ask: &PassAsk,
        pass: u64,
        deadline: Option<Instant>,
        blocked: Option<PassError>,
    ) -> ChainsDone {
        let state = &self.signer;
        let answer = |results: Vec<(TenantId, Option<u64>, Result<(), PassError>)>| {
            // A chain that waits for more keys says that what an earlier pass found owed is signed
            // now. That is not so when it was opened but not signed or stored: the failure is the
            // chain's one answer then.
            let waits = |r: &_| matches!(r, Err(PassError::WaitsForKeys { .. }));
            let failed = results.iter().filter(|(_, _, r)| r.is_err() && !waits(r));
            let failed: BTreeSet<TenantId> = failed.map(|(t, _, _)| t.clone()).collect();
            let mut f = state.flags();
            let mut answered = Vec::with_capacity(results.len());
            let mut went_on = Vec::new();
            for (t, head, r) in results {
                let chain = ChainRef::of(&t);
                if waits(&r) && failed.contains(&t) {
                    continue;
                }
                if let Err(PassError::WaitsForKeys { answered: before }) = r {
                    f.chains.gives_way(pass, &t, before);
                    if before.is_some() {
                        went_on.push(chain);
                    }
                    continue;
                }
                answered.push((chain, PassError::answer(&r)));
                f.chains.served(pass, &t, head, r);
            }
            drop(f);
            state.changed.notify_all();
            for chain in &went_on {
                state.waits.signed_in_part(chain);
            }
            for (chain, answer) in &answered {
                state.waits.answered(chain, *answer);
            }
            answered.iter().any(|(_, a)| *a != Answer::Signed)
        };
        if let Some(e) = blocked {
            let failed = answer(
                ask.wanted
                    .iter()
                    .map(|t| (t.clone(), None, Err(e.clone())))
                    .collect(),
            );
            return ChainsDone {
                failed,
                more: false,
            };
        }
        let every = c.every;
        // A chain with no key (plan PR 7) is not served: its waiters are told so, and it does
        // not count as a failure of the signer, which the other chains share.
        let keyless = |t: &TenantId| self.keyless(t);
        let mut results: Vec<(TenantId, Option<u64>, Result<(), PassError>)> = Vec::new();
        let (ask, dropped) = ask.without(keyless);
        state.chains_without_key(pass, dropped, keyless);
        // Nor is a chain whose entries are being opened, beside the passes: its waiters wait on.
        let opening = state.waits.running();
        state.flags().chains.wait_on(pass, &opening);
        let mut owed: BTreeSet<TenantId> = ask.wanted.iter().cloned().collect();
        let (ask, _) = ask.without(|t| opening.contains(t));
        let ask = &ask;
        let mut unserved: Vec<(TenantId, Option<u64>, Result<(), PassError>)> = Vec::new();
        // 1. Which chains, and what each owes.
        state.at(Step::Read);
        let read = conn.with(state, |conn| {
            let tx = conn.transaction()?;
            let tails = chain_tails(&tx)?;
            let boundary = tails
                .iter()
                .filter(|(_, head, last)| every > 0 && head - head % every > *last)
                .filter(|(t, _, _)| !keyless(t))
                .map(|(t, _, _)| t.clone());
            owed.extend(boundary);
            owed.extend(ask.failed.iter().cloned());
            state.waits.owed(&owed);
            let may = owed.iter().filter(|t| !opening.contains(t)).cloned();
            let (chosen, more) = ask.chosen(may);
            state.flags().chains.round_at(chosen.last());
            let chosen = state.waits.with_first(&owed, chosen);
            let mut per = Vec::with_capacity(chosen.len());
            for t in chosen {
                let chain = ChainRef::of(&t);
                let found = (|| {
                    self.check_single_writer_chain_head(&tx, &t)?;
                    self.check_handed_off_chain(&tx, &t)?;
                    let mut ttx = TenantTx::new(&tx, &chain)
                        .ok_or_else(|| AuditError::ChainNotServed("not a tenant chain".into()))?;
                    chain_engine::owed_chain_in(
                        &mut ttx,
                        &chain,
                        every,
                        ask.observed.get(&t).copied(),
                        ask.requests.get(&t).copied(),
                        self.sealing.sealed_run(&chain),
                    )
                })();
                let found = match found {
                    Ok((head, targets)) => Ok((head, targets)),
                    Err(AuditError::Corrupt { seq, detail }) => {
                        // Not signed; the head is noted as seen, so the next pass signs the
                        // head instead of that row.
                        let head = TenantTx::new(&tx, &chain)
                            .and_then(|mut ttx| ttx.head_link().ok())
                            .map(|(h, _)| h);
                        Err((head, state.refuse(seq, fault::class(&detail), head)))
                    }
                    Err(AuditError::SignerLatched { seq }) => {
                        Err((None, PassError::Latched { seq }))
                    }
                    Err(e) => Err((None, PassError::of(e))),
                };
                per.push((t, found));
            }
            Ok((per, more))
        });
        let (per, more) = match read {
            Ok(r) => r,
            Err(e) => {
                state
                    .flags()
                    .chains
                    .unread(pass, &ask.wanted, PassError::of(e));
                state.changed.notify_all();
                // The retry reads the chains again, also when no caller waits: nothing goes on
                // at once.
                return ChainsDone {
                    failed: true,
                    more: false,
                };
            }
        };
        state.flags().chains.read();
        // A latch found on any chain stops every chain of this pass.
        if let Some(e) = per.iter().find_map(|(_, r)| match r {
            Err((_, e @ (PassError::Latched { .. } | PassError::SingleWriter(_)))) => {
                Some(e.clone())
            }
            _ => None,
        }) {
            let failed = answer(
                per.into_iter()
                    .map(|(t, _)| (t, None, Err(e.clone())))
                    .collect(),
            );
            return ChainsDone { failed, more };
        }
        // 2. Signed with no lock held, each chain with its own key (plan PR 7) or the store's.
        // A signer that fails ends the signing with that signer: every chain after it signed
        // by the same key gets that error; the chains of other keys go on.
        let store_signer = c.signer();
        let mut signer_down: std::collections::BTreeMap<String, AuditError> =
            std::collections::BTreeMap::new();
        let mut to_store: Vec<(TenantId, u64, Vec<Checkpoint>)> = Vec::new();
        let mut latched: Option<PassError> = None;
        for (t, found) in per {
            if let Some(e) = &latched {
                results.push((t, None, Err(e.clone())));
                continue;
            }
            match found {
                Err((head, e)) => results.push((t, head, Err(e))),
                Ok((head, mut targets)) => {
                    let signer = match self.chain_keys.signer_for(&t) {
                        crate::chain_keys::ChainSigner::Store => store_signer.clone(),
                        crate::chain_keys::ChainSigner::Own(s) => s,
                        crate::chain_keys::ChainSigner::None => {
                            // Its key went between the read and here.
                            unserved.push((
                                t,
                                Some(head),
                                Err(PassError::of(AuditError::NoCheckpointSigner)),
                            ));
                            continue;
                        }
                    };
                    if let Some(e) = signer_down.get(&signer.kid()) {
                        results.push((
                            t,
                            Some(head),
                            Err(PassError::of(chain_engine::copy_error(e))),
                        ));
                        continue;
                    }
                    let chain = ChainRef::of(&t);
                    // The sealed entries under each target are opened first. A chain whose
                    // entries are not opened fails alone, but a latch, which stops them all.
                    state.at(Step::Open);
                    let unopened =
                        self.open_targets(conn, &chain, &signer, &mut targets, pass, deadline);
                    state.at(Step::Sign);
                    if let Err(e) = &unopened {
                        latched = latched.or_else(|| match e {
                            PassError::Latched { .. } => Some(e.clone()),
                            _ => None,
                        });
                        results.push((t.clone(), Some(head), Err(e.clone())));
                    }
                    let mut signed = Vec::with_capacity(targets.len());
                    let mut failed = None;
                    for target in &targets {
                        match chain_engine::sign_target_in(&signer, &chain, target, deadline) {
                            Ok(cp) => signed.push(cp),
                            Err(e) => {
                                failed = Some(e);
                                break;
                            }
                        }
                    }
                    let down = failed.is_some() || unopened.is_err();
                    if let Some(e) = failed {
                        results.push((
                            t.clone(),
                            Some(head),
                            Err(PassError::of(chain_engine::copy_error(&e))),
                        ));
                        signer_down.insert(signer.kid(), e);
                        // What was signed before the failure is still stored below.
                    }
                    if !signed.is_empty() {
                        to_store.push((t, head, signed));
                    } else if !down {
                        results.push((t, Some(head), Ok(())));
                    }
                }
            }
        }
        if let Some(e) = latched {
            let all = results.into_iter().map(|(t, head, _)| (t, head));
            let all = all.chain(to_store.into_iter().map(|(t, head, _)| (t, Some(head))));
            let failed = answer(all.map(|(t, head)| (t, head, Err(e.clone()))).collect());
            answer(unserved);
            return ChainsDone { failed, more };
        }
        // Whether a chain has an answer already, which is a failure: one that waits for its keys
        // has none.
        let failed = |results: &[(TenantId, Option<u64>, Result<(), PassError>)], t: &TenantId| {
            let waits = |r: &_| matches!(r, Err(PassError::WaitsForKeys { .. }));
            results.iter().any(|(x, _, r)| x == t && !waits(r))
        };
        // 3. Stored, each chain in its own savepoint.
        if !to_store.is_empty() {
            state.at(Step::Store);
            let stored = conn.with(state, |conn| Ok(self.store_chains(c, conn, &to_store)));
            state.at(Step::HandOn);
            match stored {
                Ok(per_chain) => {
                    for ((t, head, signed), r) in to_store.into_iter().zip(per_chain) {
                        let failed_before = failed(&results, &t);
                        if let (Ok(_), Some(newest)) = (&r, signed.iter().map(|cp| cp.seq).max()) {
                            state.flags().chains.trust(&t, newest);
                        }
                        // 4. The hook, after the synced commit, with no lock held: a tenant's
                        // checkpoints are shipped too, each naming its tenant (plan PR 5, part
                        // 5c), so the sink files them under the chain's own prefix.
                        if let (Ok(created), Some(hook)) = (&r, &c.on_created) {
                            for cp in created {
                                state.wait_for_prune_hooks(&ChainRef::of(&t), cp.seq);
                                run_hook(state, "checkpoint", cp.seq, || hook(cp));
                            }
                        }
                        // A chain that waits on goes on waiting, unless this failed.
                        let waits_on = r.is_ok() && results.iter().any(|(x, _, _)| *x == t);
                        if !failed_before && !waits_on {
                            results.push((t, Some(head), r.map(|_| ()).map_err(PassError::of)));
                        }
                    }
                }
                Err(e) => {
                    let e = PassError::of(e);
                    for (t, head, _) in to_store {
                        if !failed(&results, &t) {
                            results.push((t, Some(head), Err(e.clone())));
                        }
                    }
                }
            }
        }
        let failed = answer(results);
        // Keyless chains are answered, but are no failure of the signer.
        answer(unserved);
        ChainsDone { failed, more }
    }

    /// Step 3 of [`chain_steps`](Self::chain_steps): every chain's signatures in one
    /// transaction under the gate, synced, each chain in a savepoint; one result per chain,
    /// the checkpoints it inserted.
    fn store_chains(
        &self,
        c: &super::log::Checkpointing,
        conn: &mut Connection,
        signed: &[(TenantId, u64, Vec<Checkpoint>)],
    ) -> Vec<Result<Vec<Checkpoint>, AuditError>> {
        let all = |e: &AuditError| {
            signed
                .iter()
                .map(|_| Err(chain_engine::copy_error(e)))
                .collect::<Vec<_>>()
        };
        if self.signer.abandoned() {
            return all(&AuditError::Storage(
                "the audit log was closed before its checkpoint could be stored".into(),
            ));
        }
        let gate = self.gate.hold();
        let current = c
            .signer
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let store_kid = current.kid();
        // The chains' keys too, from their kid check to the commit (plan PR 7).
        let chain_keys = self.chain_keys.hold();
        let out = with_full_sync(conn, self.relaxed_sync, |conn| {
            let mut tx =
                conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            // The connection was let go while the pass signed: nothing is stored over the rows
            // of another process (ADR-0038).
            self.check_single_writer_head(&tx)?;
            let mut out = Vec::with_capacity(signed.len());
            for (t, _, cps) in signed {
                let chain = ChainRef::of(t);
                let sp = tx.savepoint()?;
                let r = (|| {
                    self.check_single_writer_chain_head(&sp, t)?;
                    let kid = self
                        .chain_keys
                        .kid_in(&chain_keys, t, &store_kid)
                        .ok_or(AuditError::NoCheckpointSigner)?;
                    let mut ttx = TenantTx::new(&sp, &chain)
                        .ok_or_else(|| AuditError::ChainNotServed("not a tenant chain".into()))?;
                    let mut created = Vec::new();
                    for cp in cps {
                        let (stored, inserted) = chain_engine::store_signed(&mut ttx, cp, &kid)?;
                        if inserted {
                            created.push(stored);
                        }
                    }
                    Ok::<Vec<Checkpoint>, AuditError>(created)
                })();
                match r {
                    Ok(created) => {
                        sp.commit()?;
                        out.push(Ok(created));
                    }
                    Err(e) => {
                        // Dropped: rolled back to the savepoint.
                        drop(sp);
                        out.push(Err(e));
                    }
                }
            }
            #[cfg(test)]
            {
                let seqs: Vec<String> = signed
                    .iter()
                    .flat_map(|(t, _, cps)| cps.iter().map(move |cp| format!("{t}:{}", cp.seq)))
                    .collect();
                self.probe_commit(&tx, format!("checkpoint {}", seqs.join(",")));
            }
            tx.commit()?;
            Ok::<_, AuditError>(out)
        });
        drop(chain_keys);
        drop(current);
        drop(gate);
        match out {
            Ok(Ok(out)) => out,
            Ok(Err(e)) | Err(e) => all(&e),
        }
    }

    /// The single-writer latch's check of the chain of `tenant`, in a transaction under the
    /// connection's lock: its head now is the one this store wrote last on it.
    ///
    /// # Errors
    ///
    /// [`AuditError::SingleWriterLatched`] when the latch is closed, now or before; a store
    /// fault reading the head.
    pub(super) fn check_single_writer_chain_head(
        &self,
        conn: &Connection,
        tenant: &TenantId,
    ) -> Result<(), AuditError> {
        self.single.refuse_if_latched()?;
        if !self.single.watching() {
            return Ok(());
        }
        self.single.refuse_if_ack_pending(Some(tenant))?;
        let chain = ChainRef::of(tenant);
        let (seq, hash) = TenantTx::new(conn, &chain)
            .ok_or_else(|| AuditError::ChainNotServed("not a tenant chain".into()))?
            .head_link()?;
        self.single.check_chain(tenant, (seq, &hash))
    }

    /// Steps 1 to 4 of a pass: `Ok(head read)`, or the head read (if any) and the error.
    fn pass_steps(
        &self,
        c: &super::log::Checkpointing,
        conn: &mut Conn<'_>,
        observed: Option<u64>,
        pass: u64,
        head_request: Option<OffsetDateTime>,
        deadline: Option<Instant>,
    ) -> Result<u64, (Option<u64>, PassError)> {
        let state = &self.signer;
        let chain = ChainRef::default_chain();
        let sealed = self.sealing.sealed_run(&chain);
        // 1. What is owed, in one read transaction; the rows this process committed, and each
        // entry to sign, checked.
        state.at(Step::Read);
        let owed = conn.with(state, |conn| {
            // Under the connection's lock, which each commit holds while it hands its rows
            // over: no commit comes between the check of those rows and the reads below.
            let tx = conn.transaction()?;
            if let Ok(tail) = unsigned_tail(&tx) {
                self.note_tail(tail);
            }
            // In the same read: whether the tenants' part of the pass has anything to look
            // at. A failed read counts as yes, so the tenants' part reports it.
            if !state.has_tenant_chains()
                && !matches!(
                    tx.query_row("SELECT EXISTS (SELECT 1 FROM chain_meta)", [], |r| {
                        r.get::<_, bool>(0)
                    }),
                    Ok(false)
                )
            {
                state.note_tenant_chains();
            }
            match self.check_handed_off(&tx) {
                Err(AuditError::SignerLatched { seq }) => {
                    return Ok(Err((None, PassError::Latched { seq })))
                }
                other => other?,
            }
            let mut stx = SqliteTx {
                conn: &tx,
                log: None,
            };
            match chain_engine::owed_in(&mut stx, c.every, observed, head_request, sealed) {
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
        let (head, mut targets) = match owed {
            Ok(Ok(owed)) => owed,
            Ok(Err(refused)) => return Err(refused),
            Err(e) => return Err((None, PassError::of(e))),
        };
        if targets.is_empty() {
            return Ok(head);
        }
        state.at(Step::Open);
        // 2. The sealed entries under each opened, and it signed, with no lock held.
        let signer = c.signer();
        let unopened = self.open_targets(conn, &chain, &signer, &mut targets, pass, deadline);
        if let Err(e @ PassError::Latched { .. }) = unopened {
            return Err((Some(head), e));
        }
        state.at(Step::Sign);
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
        state.at(Step::Store);
        // 3. Stored, checked against the store as it is now, synced.
        let created = if signed.is_empty() {
            Vec::new()
        } else {
            conn.with(state, |conn| self.store_pass(c, conn, &signed))
                .map_err(|e| (Some(head), PassError::of(e)))?
        };
        state.at(Step::HandOn);
        // 4. The hook, after the synced commit, with no lock held. A hook that panics is
        // logged and counted; the checkpoint is stored, so the pass succeeds, and every other
        // checkpoint stored still reaches its hook.
        if let Some(hook) = &c.on_created {
            for cp in &created {
                state.wait_for_prune_hooks(&chain, cp.seq);
                run_hook(state, "checkpoint", cp.seq, || hook(cp));
            }
        }
        match failed.map_or(unopened, |e| Err(PassError::of(e))) {
            Err(e) => Err((Some(head), e)),
            Ok(()) => Ok(head),
        }
    }

    /// Open the sealed entries of `chain` up to its head, as before `signer` signs it. Nothing
    /// to do for a chain written clear.
    ///
    /// # Errors
    ///
    /// [`AuditError::SignerLatched`] for an entry this server cannot have written; what else
    /// kept an entry from being opened.
    pub(super) fn open_to_head(
        &self,
        chain: &ChainRef,
        signer: &attenuo_token::DetachedSigner,
    ) -> Result<(), AuditError> {
        if self.sealing.sealer(chain).is_none() {
            return Ok(());
        }
        let state = &self.signer;
        let conn = &mut Conn::Lock(&self.conn);
        let mut reads = ChainReads { conn, state, chain };
        let (head, hash) = reads.read(|tx| tx.head_link())?;
        let stop = || state.abandoned();
        self.sealing
            .open_through(signer, chain, (head, &hash), &mut reads, &stop)
            .map_err(|e| state.not_opened(e))
    }

    /// Open the sealed entries under each of `targets`, what the chain `chain` owes, before
    /// `signer` signs it. The first target that is not opened is taken out of `targets`, with
    /// every one after it: those before it are still signed.
    ///
    /// # Errors
    ///
    /// [`PassError::Latched`] for an entry this server cannot have written: the signer is
    /// latched, and nothing is to be signed. [`PassError::WaitsForKeys`] when a key is not in
    /// memory: the entries are opened beside the passes ([`KeyWaits`]). What else kept an entry
    /// from being opened.
    fn open_targets(
        &self,
        conn: &mut Conn<'_>,
        chain: &ChainRef,
        signer: &attenuo_token::DetachedSigner,
        targets: &mut Vec<Target>,
        pass: u64,
        deadline: Option<Instant>,
    ) -> Result<(), PassError> {
        let state = &self.signer;
        let stop = || state.abandoned() || deadline.is_some_and(|by| Instant::now() >= by);
        let beside = match conn {
            Conn::Lock(_) => state.store.get(),
            Conn::Held(_) => None,
        };
        // A pass on a connection its caller holds takes no lock.
        let mut reads = ChainReads { conn, state, chain };
        let opened = match beside {
            Some(store) => state.waits.open(
                Opener {
                    sealing: &self.sealing,
                    signer,
                    chain,
                    term: None,
                    pass,
                    reads: &mut reads,
                    stop: &stop,
                    beside: Beside(store.clone()),
                },
                targets,
            ),
            None => {
                let mut open = |t: &Target| {
                    let target = (t.seq, t.head_hash.as_str());
                    (self.sealing).open_through(signer, chain, target, &mut reads, &stop)
                };
                match targets
                    .iter()
                    .enumerate()
                    .find_map(|(i, t)| Some((i, open(t).err()?)))
                {
                    Some((i, e)) => {
                        targets.truncate(i);
                        Err(e)
                    }
                    None => Ok(Opened::All),
                }
            }
        };
        match opened {
            Ok(Opened::All) => Ok(()),
            Ok(Opened::GivesWay { answered }) => Err(PassError::WaitsForKeys { answered }),
            Err(NotOpened::Refused { seq, why }) => Err(PassError::Latched {
                seq: state.latch_for(seq, why),
            }),
            Err(NotOpened::Failed(AuditError::Corrupt { seq, detail })) => {
                Err(state.refuse(seq, fault::class(&detail), None))
            }
            Err(NotOpened::Failed(e)) => Err(PassError::of(e)),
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
            // The connection was let go while the pass signed: another process may have
            // written since. Nothing is stored over its rows (ADR-0038).
            self.check_single_writer_head(&tx)?;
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
        // Checked rows, then signed and stored by this process.
        if let Some(newest) = signed.iter().map(|cp| cp.seq).max() {
            self.signer.trust(newest);
        }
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
        let _ = inner.signer.store.set(Arc::downgrade(&inner));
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
                     signed and the log stops at its bound of unsigned entries. The thread is \
                     not started again: restart the server"
                );
                None
            }
        }
    }
}

impl Drop for SignerThread {
    fn drop(&mut self) {
        self.inner.signer.stop();
        let stop_wait = self.inner.signer.stop_wait();
        let done = self
            .done
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .recv_timeout(stop_wait);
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
                    stop_wait.as_secs()
                );
                // Detached: it exits when its signer returns.
                drop(self.thread.take());
            }
        }
    }
}

/// The opening of a chain's sealed entries beside the passes. It keeps the store open for no
/// longer than one read.
struct Beside(Weak<Inner>);

/// The reads of `chain` in `store`.
struct ReadsBeside {
    store: Weak<Inner>,
    chain: ChainRef,
}

impl Reads for ReadsBeside {
    fn read<R>(
        &mut self,
        f: impl FnOnce(&mut dyn OpenTx) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        let closed = || AuditError::Storage("the audit log is closed".into());
        let inner = self.store.upgrade().ok_or_else(closed)?;
        let (state, conn) = (&inner.signer, &mut Conn::Lock(&inner.conn));
        let chain = &self.chain;
        ChainReads { conn, state, chain }.read(f)
    }
}

impl key_waits::Job for Beside {
    fn open(&self, opening: &Opening, target: (u64, &str)) -> Result<(), NotOpened> {
        let stop = || (self.0.upgrade()).is_none_or(|inner| inner.signer.abandoned());
        let mut reads = ReadsBeside {
            store: self.0.clone(),
            chain: opening.chain.clone(),
        };
        opening.run(target, &mut reads, &stop)
    }

    fn wake(&self) {
        if let Some(inner) = self.0.upgrade() {
            inner.signer.wake();
        }
    }
}

fn signer_loop(inner: &Inner) {
    let state = &inner.signer;
    state.running.store(true, Ordering::Release);
    let mut failing = false;
    loop {
        let stopping = state.next_pass(failing);
        let pass = |by| inner.sign_pass(Conn::Lock(&inner.conn), by);
        if stopping {
            let by = state.caller_deadline();
            state.waits.close(by, || _ = pass(Some(by)));
            break;
        }
        // While a chain waits for its keys too, so that the log names it in time.
        // And for a chain that failed in an earlier pass and was left out of the last one.
        failing = pass(None).is_err() || state.waits.any() || inner.a_failed_chain_wants_a_pass();
    }
    state.running.store(false, Ordering::Release);
    state
        .want
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .woken = false;
    state.yielded.notify_all();
}

impl Inner {
    /// The rows this process handed over (the head and the newest boundary its commits wrote,
    /// past [`HandedOver::floor`]) are still what it wrote. A row that is
    /// gone passes only under a verified prune anchor that covers it (`Inner::row_holds`); a
    /// checkpoint row this process did not store is used for nothing. Called under the connection's lock, inside the
    /// transaction of a pass, a prune, or a commit.
    ///
    /// # Errors
    ///
    /// [`AuditError::SingleWriterLatched`] when the head is not the one this process wrote
    /// last ([`SqliteAudit::with_single_writer`](super::SqliteAudit::with_single_writer));
    /// [`AuditError::SignerLatched`] when the signer is latched, or latches now; a store
    /// fault.
    pub(super) fn check_handed_off(&self, conn: &Connection) -> Result<(), AuditError> {
        // First: once another process has written to the log, nothing is signed or pruned
        // over its rows (ADR-0038).
        self.check_single_writer_head(conn)?;
        if let Some(seq) = self.signer.latched() {
            return Err(AuditError::SignerLatched { seq });
        }
        let h = self.signer.handed_over();
        let floor = h.floor(conn)?;
        let past = |x: &Option<(u64, String)>| x.clone().filter(|(s, _)| *s > floor);
        for (seq, hash) in past(&h.boundary).iter().chain(past(&h.head).iter()) {
            if !self.row_holds(conn, *seq, hash)? {
                return Err(AuditError::SignerLatched {
                    seq: self.signer.latch(*seq),
                });
            }
        }
        Ok(())
    }

    /// A commit's own check, before the hand-off it is about to replace is lost: the head it
    /// chained onto (whose seq and hash the batch read already, so this costs one comparison)
    /// is still the head this process handed over last, and, when the batch commits a new
    /// boundary, the old one still holds (one indexed read, once per `every` entries). The
    /// rest is the signer's to check.
    ///
    /// Once the signer is latched there is nothing more to check: appends go on until the
    /// log reaches its bound of unsigned entries, which no checkpoint shortens any more.
    ///
    /// # Errors
    ///
    /// [`AuditError::SignerLatched`] when the signer latches now: nothing of this batch is
    /// written. A store fault.
    pub(super) fn check_commit(
        &self,
        conn: &Connection,
        appended: &chain_engine::Appended,
    ) -> Result<(), AuditError> {
        if self.signer.latched().is_some() {
            return Ok(());
        }
        let Some(first) = appended.entries.first() else {
            return Ok(());
        };
        let h = self.signer.handed_over();
        let below = first.seq - 1;
        let mut changed = None;
        if let Some((seq, hash)) = &h.head {
            let holds = match (*seq).cmp(&below) {
                // The batch read the row it chains onto: compare, whatever is signed.
                std::cmp::Ordering::Equal => *hash == first.prev_hash,
                // Rows this process wrote are gone from under the head: no prune does that,
                // since a prune's own record becomes the head.
                std::cmp::Ordering::Greater => false,
                // Another handle appended since: read the row unless it is signed.
                std::cmp::Ordering::Less => {
                    *seq <= h.floor(conn)? || self.row_holds(conn, *seq, hash)?
                }
            };
            if !holds {
                changed = Some(*seq);
            }
        }
        if changed.is_none() && appended.boundary.is_some() {
            let head_seq = h.head.as_ref().map(|x| x.0);
            if let Some((seq, hash)) = h.boundary.as_ref().filter(|(s, _)| Some(*s) != head_seq) {
                if *seq > h.floor(conn)? && !self.row_holds(conn, *seq, hash)? {
                    changed = Some(*seq);
                }
            }
        }
        match changed {
            Some(seq) => Err(AuditError::SignerLatched {
                seq: self.signer.latch(seq),
            }),
            None => Ok(()),
        }
    }

    /// The row at `seq` still has `hash`, or is gone under a prune: the newest prune anchor
    /// has a `through_seq` at or past it and verifies under a key this store has signed with
    /// (a prune of another handle deleted it). A checkpoint never excuses a missing row: a
    /// genuine one copied from another history of the log would.
    fn row_holds(&self, conn: &Connection, seq: u64, hash: &str) -> Result<bool, AuditError> {
        let mut tx = SqliteTx { conn, log: None };
        if let Some((held, _)) = tx.entry_link(seq)? {
            return Ok(held == hash);
        }
        let Some(stored) = super::retention::newest_anchor(conn)? else {
            return Ok(false);
        };
        let anchor = &stored.anchor;
        if anchor.through_seq < seq {
            return Ok(false);
        }
        let Some(c) = &self.checkpointing else {
            return Ok(false);
        };
        let known = c.known.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(known.get(&anchor.kid).is_some_and(|key| {
            attenuo_token::verify_detached(
                key,
                crate::checkpoint::ANCHOR_CONTEXT,
                &anchor.signing_payload(),
                &anchor.signature,
            )
        }))
    }
}

impl Inner {
    /// [`check_handed_off`](Self::check_handed_off) for the chain of `tenant`: the rows its
    /// commits handed over, above its floor, still hold what this process wrote.
    ///
    /// # Errors
    ///
    /// [`AuditError::SignerLatched`] when the signer is latched, or latches now; a store
    /// fault.
    pub(super) fn check_handed_off_chain(
        &self,
        conn: &Connection,
        tenant: &TenantId,
    ) -> Result<(), AuditError> {
        if let Some(seq) = self.signer.latched() {
            return Err(AuditError::SignerLatched { seq });
        }
        let h = self.signer.handed_chain(tenant);
        let floor = chain_floor(conn, tenant, h.trusted)?;
        for (seq, hash) in h.above(floor) {
            if !row_holds_chain(conn, tenant, seq, &hash)? {
                return Err(AuditError::SignerLatched {
                    seq: self.signer.latch(seq),
                });
            }
        }
        Ok(())
    }

    /// [`check_commit`](Self::check_commit) for a batch of the chain `chain`: the head it
    /// chained onto is still the head this process handed over last on that chain, and, when
    /// the batch commits a new boundary, the old one still holds.
    ///
    /// # Errors
    ///
    /// [`AuditError::SignerLatched`] when the signer latches now: nothing of this batch is
    /// written. A store fault.
    pub(super) fn check_commit_chain(
        &self,
        conn: &Connection,
        chain: &ChainRef,
        appended: &chain_engine::Appended,
    ) -> Result<(), AuditError> {
        if self.signer.latched().is_some() {
            return Ok(());
        }
        let (Some(tenant), Some(first)) = (chain.tenant(), appended.entries.first()) else {
            return Ok(());
        };
        let h = self.signer.handed_chain(tenant);
        let below = first.seq - 1;
        let mut changed = h.changed_below((below, &first.prev_hash));
        if changed.is_none() {
            if let Some((seq, hash)) = h.head.as_ref().filter(|(s, _)| *s < below) {
                // Another handle appended since: read the row unless it is signed.
                if *seq > chain_floor(conn, tenant, h.trusted)?
                    && !row_holds_chain(conn, tenant, *seq, hash)?
                {
                    changed = Some(*seq);
                }
            }
        }
        if changed.is_none() && appended.boundary.is_some() {
            let head_seq = h.head.as_ref().map(|x| x.0);
            if let Some((seq, hash)) = h.boundary.as_ref().filter(|(s, _)| Some(*s) != head_seq) {
                if *seq > chain_floor(conn, tenant, h.trusted)?
                    && !row_holds_chain(conn, tenant, *seq, hash)?
                {
                    changed = Some(*seq);
                }
            }
        }
        match changed {
            Some(seq) => Err(AuditError::SignerLatched {
                seq: self.signer.latch(seq),
            }),
            None => Ok(()),
        }
    }
}

/// The seq of `tenant`'s chain at or below which a handed-over row needs no check: the lower
/// of the newest checkpoint of that chain this process stored and the newest in the file.
fn chain_floor(conn: &Connection, tenant: &TenantId, trusted: u64) -> Result<u64, AuditError> {
    let newest: i64 = conn
        .prepare_cached("SELECT COALESCE(MAX(seq), 0) FROM tenant_checkpoints WHERE tenant = ?1")?
        .query_row([tenant.as_str()], |r| r.get(0))?;
    Ok(trusted.min(u64::try_from(newest).unwrap_or(0)))
}

/// The row of `tenant`'s chain at `seq` still has `hash` (a tenant's chain is never pruned in
/// this release, so a missing row never holds).
fn row_holds_chain(
    conn: &Connection,
    tenant: &TenantId,
    seq: u64,
    hash: &str,
) -> Result<bool, AuditError> {
    let held: Option<String> = conn
        .prepare_cached("SELECT entry_hash FROM tenant_audit WHERE tenant = ?1 AND seq = ?2")?
        .query_row(
            rusqlite::params![tenant.as_str(), i64::try_from(seq).unwrap_or(i64::MAX)],
            |r| r.get(0),
        )
        .optional()?;
    Ok(held.as_deref() == Some(hash))
}

/// What the tenants' part of a pass did ([`Inner::chain_steps`]).
struct ChainsDone {
    /// A chain it served failed.
    failed: bool,
    /// A chain that owes or is waited on was left out.
    more: bool,
}

/// What [`SignerState::handed_over`] returns.
struct HandedOver {
    head: Option<(u64, String)>,
    boundary: Option<(u64, String)>,
    trusted: u64,
}

impl HandedOver {
    /// The seq at or below which a handed-over row needs no check: the lower of the newest
    /// checkpoint this process stored (so a checkpoint row it did not store, a junk one past
    /// the head, say, never skips a check) and the newest on disk (so a checkpoint of this
    /// process that was deleted no longer covers the rows it signed). One indexed read.
    fn floor(&self, conn: &Connection) -> Result<u64, AuditError> {
        Ok(self.trusted.min(super::log::newest_checkpoint_seq(conn)?))
    }
}

/// Run one hook call, catching a panic: logged (its seq and payload type, never the payload)
/// and counted, so that the hooks after it still run.
pub(super) fn run_hook(state: &SignerState, what: &'static str, seq: u64, f: impl FnOnce()) {
    if let Err(panic) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        state.hook_panicked();
        tracing::error!(
            seq,
            hook = what,
            payload = panic_kind(panic.as_ref()),
            "attenuo-audit: a hook panicked; what it was called for is stored, and the other \
             hooks still run"
        );
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A caller of tenants' chains leaves nothing behind, with an answer or without one in time.
    #[test]
    fn a_caller_of_chains_leaves_nothing_behind() {
        let state = SignerState::default();
        let both = ["a", "b"].map(|n| TenantId::parse(n).unwrap());
        let late = state.request_chains(&both, Instant::now(), None, "test");
        let late = late.unwrap();
        let timed_out = |r: &_| matches!(r, Err(AuditError::Signer(_)));
        assert!(late.len() == 2 && late.iter().all(timed_out), "{late:?}");
        assert!(!state.flags().chains.has_callers());
        let by = Instant::now() + Duration::from_secs(30);
        let answered = std::thread::scope(|s| {
            let caller = s.spawn(|| state.request_chains(&both, by, None, "test"));
            while !state.flags().chains.has_callers() {
                std::thread::yield_now();
            }
            for tenant in &both {
                state.flags().chains.served(1, tenant, None, Ok(()));
            }
            state.changed.notify_all();
            caller.join().unwrap()
        });
        assert!(matches!(answered.unwrap()[..], [Ok(()), Ok(())]));
        assert!(!state.flags().chains.has_callers());
    }

    /// A chain whose last pass failed has no key any more. That ends a failure the signer could
    /// have got past; what a pass found wrong with the log (a bad row, another writer)
    /// stays, whoever asks, and the caller who waits is told of the key all the same.
    #[test]
    fn a_lost_key_hides_nothing_that_is_wrong_with_the_log() {
        let down = attenuo_token::SignerErrorKind::Unavailable;
        let passing = [
            PassError::Signer(attenuo_token::SignerError::new("test", down, "down")),
            PassError::Store("no connection".into()),
            PassError::Sealing(SealingFault::Unavailable, "down".into()),
        ];
        let kept = [
            PassError::Refused {
                seq: 3,
                fault: fault::HASH,
            },
            PassError::Latched { seq: 3 },
            PassError::Damaged("a column of another type".into()),
            PassError::SingleWriter(super::super::SingleWriterLatch {
                expected: 3,
                found: 4,
            }),
        ];
        let kept = kept.map(|e| (e, true));
        for (error, stays) in passing.map(|e| (e, false)).into_iter().chain(kept) {
            let state = SignerState::default();
            let [asked, quiet, keyed] = ["asked", "quiet", "keyed"].map(|n| {
                let tenant = TenantId::parse(n).unwrap();
                let failed = Err(error.clone());
                state.flags().chains.served(1, &tenant, None, failed);
                tenant
            });
            state.flags().chains.ask(&asked, 2, None);
            state.chains_without_key(2, vec![asked.clone()], |t| *t != keyed);
            let f = state.flags();
            let failed = f.chains.failed(|e| !matches!(e, PassError::NoKey));
            let expected = [&asked, &keyed, &quiet];
            let expected = if stays {
                &expected[..]
            } else {
                &expected[1..2]
            };
            assert_eq!(failed.iter().collect::<Vec<_>>(), expected, "{error}");
            let told = f.chains.answer(&asked, 2);
            assert!(matches!(told, Some(Err(PassError::NoKey))), "{error}");
        }
    }
}

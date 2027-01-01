//! The checkpoint signer and the drain timer of a Postgres audit log (ADR-0037 sections 5
//! and 6; plan PR 6): one thread each per [`PostgresAudit`](super::PostgresAudit).
//!
//! **The signer** works as SQLite's (`sqlite/signer.rs`), with a transaction where SQLite
//! takes its connection lock. A pass, in order:
//!
//! 1. In one `REPEATABLE READ` snapshot: the rows this handle handed over checked
//!    ([`Inner::check_handed_off`]), then what is owed ([`chain_engine::owed_in`]), each entry
//!    to sign checked.
//! 2. With no transaction open but for the reads, the sealed entries under each target opened,
//!    in a chain whose records are sealed (`opening.rs`); then each target signed, each within
//!    [`SIGNING_BUDGET`](chain_engine::SIGNING_BUDGET). A chain that needs a key which is not in
//!    memory gives way to the others: it is asked for beside the passes (`key_waits.rs`).
//! 3. In one write transaction behind the fence, committed with `synchronous_commit = on`,
//!    the key read lock held from its `kid` read to the commit: each signature checked against
//!    the log as it is now and stored ([`chain_engine::store_signed`]), with `INSERT ... ON
//!    CONFLICT (seq) DO NOTHING` and the stored row read back, so a checkpoint another handle
//!    (another process) stored at the same seq is the one used.
//! 4. With no transaction open: the checkpoint hook, once for each checkpoint this pass
//!    inserted. No checkpoint at or past the record of a prune of its chain by this handle
//!    reaches the hook before that prune's anchor: it waits until the prune has called its own
//!    hooks ([`SignerState::hold_hooks`]). A checkpoint of the head stored just before the prune
//!    does not wait, and can come after the anchor. Nothing orders the hooks of two handles.
//!
//! A pass needs no lock on the head: what it signs is committed, and the triggers keep a
//! committed row from changing. It is level-triggered: what is owed is read from the database,
//! so a pass of any handle signs what another handle's commit left owed.
//!
//! **The latch** is the SQLite signer's, kept minimal (plan PR 6): the head and the newest
//! boundary this handle committed are compared with the database in every pass, until a
//! checkpoint this handle stored covers them; and every append compares the head it locked with
//! the head this handle committed last ([`SignerState::check_head`]). A row that changed latches
//! the signer: nothing is signed again until a restart, and the append that found it writes
//! nothing. On Postgres the triggers make such a change take the owner or a superuser. In a chain
//! whose records are sealed, an entry this server cannot have written latches it too, and is
//! found again after a restart.
//!
//! **The drain timer** ([`Job::Drain`]): every
//! [`drain_interval`](super::PostgresAudit::with_drain_interval), or when
//! [`wait_recorded`](crate::PendingRecords::wait_recorded) asks, it looks for pending records
//! and, when there are any, runs an append of no records of its own, which drains them
//! (ADR-0037 section 5, rule 4).
//!
//! **Stop.** Dropping the handle stops both threads: the signer runs one last pass, within
//! [`SIGNING_BUDGET`](chain_engine::SIGNING_BUDGET), and the drop waits for it at most
//! [`STOP_WAIT`]; a thread still waiting on its signer then is abandoned and stores nothing
//! more.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{mpsc, Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant};

use time::OffsetDateTime;

use attenuo_core::TenantId;

use super::log::{Checkpointing, Inner, PgChainTx};
use super::opening::ChainReads;
use super::tenant_chain::PgTenantTx;
use crate::chain::ChainRef;
use crate::chain_book::{ChainBook, Handed, PassAsk};
use crate::chain_engine::{self, fault, ChainTx as _, PruneTx, Target, SIGNING_BUDGET};
use crate::checkpoint::Checkpoint;
use crate::error::{AuditError, SealingFault};
use crate::key_waits::{self, Answer, HeadAsked, KeyWaits, Opened, Opener, TOLD_AFTER};
use crate::opening::{NotOpened, OpenTx, Reads};
use crate::pass_answers::PassAnswers;
use crate::record_seal::Opening;
use crate::sqlite::SignerStats;

mod settled;

/// How often a failing signer tries again with no wake.
pub(super) const RETRY_EVERY: Duration = Duration::from_secs(1);

/// The longest a drop of the handle waits for a thread's last pass.
pub(super) const STOP_WAIT: Duration = SIGNING_BUDGET.saturating_add(Duration::from_secs(1));

/// Why a pass signed or stored nothing, kept to answer every caller that waited on it.
#[derive(Debug, Clone)]
enum PassError {
    /// The signer gave no usable signature in time.
    Signer(attenuo_token::SignerError),
    /// The store failed or refused (a key swapped meanwhile), as text.
    Store(String),
    /// What the store holds cannot be read as what it writes ([`AuditError::is_damage`]), as text.
    Damaged(String),
    /// The row at `seq` does not hold together ([`fault`]: the fixed text of what is wrong).
    Refused { seq: u64, fault: &'static str },
    /// The row at `seq` is not the one this handle committed there: the signer is latched.
    Latched { seq: u64 },
    /// The leader fence refused the pass (this node does not lead): a write
    /// ([`AuditError::LeaderFenced`]) or a read ([`AuditError::NotLeader`]), at the epoch it held.
    Fenced { write: bool, epoch: Option<u64> },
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
            Self::Fenced { .. } => write!(f, "{}", self.to_audit()),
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
            AuditError::SignerLatched { seq } => Self::Latched { seq },
            AuditError::Corrupt { seq, detail } => Self::Refused {
                seq,
                fault: fault::class(&detail),
            },
            AuditError::LeaderFenced { epoch } => Self::Fenced { write: true, epoch },
            AuditError::NotLeader { epoch } => Self::Fenced {
                write: false,
                epoch,
            },
            AuditError::NoCheckpointSigner => Self::NoKey,
            AuditError::Sealing { kind, detail } => Self::Sealing(kind, detail),
            damage if damage.is_damage() => Self::Damaged(damage.to_string()),
            other => Self::Store(other.to_string()),
        }
    }

    fn to_audit(&self) -> AuditError {
        match self {
            Self::Signer(s) => AuditError::Signer(s.clone()),
            Self::Latched { seq } => AuditError::SignerLatched { seq: *seq },
            Self::NoKey => AuditError::NoCheckpointSigner,
            Self::Sealing(kind, detail) => AuditError::Sealing {
                kind: *kind,
                detail: detail.clone(),
            },
            Self::Fenced { write: true, epoch } => AuditError::LeaderFenced { epoch: *epoch },
            Self::Fenced {
                write: false,
                epoch,
            } => AuditError::NotLeader { epoch: *epoch },
            other => AuditError::Storage(format!("checkpoint not stored: {other}")),
        }
    }
}

#[derive(Debug, Default)]
struct Flags {
    wake: bool,
    stop: bool,
    abandoned: bool,
    started: u64,
    finished: u64,
    /// What the passes answered for the default chain, and the callers who wait for it
    /// (`pass_answers.rs`).
    default: PassAnswers<PassError>,
    head_request: Option<HeadAsked>,
    observed: Option<u64>,
    /// What this handle's commits wrote at the newest boundary and at the head.
    boundary: Option<(u64, String)>,
    head: Option<(u64, String)>,
    latched: Option<u64>,
    /// The newest checkpoint this handle stored: handed-over rows at or below it (and at or
    /// below the newest checkpoint in the database) are not checked again.
    trusted: u64,
    start_failed: bool,
    last_refused: Option<u64>,
    /// The rows refused so far ([`SignerStats::refused_rows`]).
    refused_rows: u64,
    /// The passes that failed for the default chain ([`SignerStats::failed_passes`]).
    failed_passes: u64,
    /// The hooks that panicked ([`SignerStats::hook_panics`]).
    hook_panics: u64,
    /// The chain (`None`: the default one) and the prune record's seq of each prune whose own
    /// hooks are still to be called ([`SignerState::hold_hooks`]).
    held_hooks: Vec<(Option<TenantId>, u64)>,
    /// The newest head and the newest signed checkpoint of the default chain that a commit, a
    /// pass or a prune of this handle knew of, whatever the order in which two of them say so.
    /// The newest checkpoint counts under the keys trusted then: when a key is dropped, those it
    /// signed above its ceiling count here until the next one is signed.
    known: (u64, u64),
    /// The chains of the tenants other than the default (ADR-0039 section 6, point 7).
    chains: ChainBook<PassError>,
    /// Tests: the wait before a failed pass is tried again, in place of [`RETRY_EVERY`].
    retry_every: Option<Duration>,
}

/// What a handle handed over to the signer: read in one piece before a snapshot starts.
pub(super) struct HandedOff {
    latched: Option<u64>,
    head: Option<(u64, String)>,
    boundary: Option<(u64, String)>,
    trusted: u64,
}

impl Flags {
    /// Count a refused row once per seq in a row; whether it is a new one (to log).
    fn count_refused(&mut self, seq: u64) -> bool {
        let new = self.last_refused != Some(seq);
        if new {
            self.refused_rows += 1;
            self.last_refused = Some(seq);
        }
        new
    }

    /// Whether a tenant's chain counts as failing for what its own last pass answered.
    fn chain_failed(&self) -> bool {
        self.chains
            .any_chain_failed_but(|e| matches!(e, PassError::Fenced { .. } | PassError::NoKey))
    }

    /// Whether the last pass failed, as the log says once: a chain that waits for its keys is
    /// named apart.
    fn failed(&self) -> bool {
        let last =
            matches!(self.default.last(), Some(Err(e)) if !matches!(e, PassError::Fenced { .. }));
        last || self.chain_failed()
    }
}

/// The signer's shared state, in the handle's `Inner`.
#[derive(Debug, Default)]
pub(super) struct SignerState {
    flags: Mutex<Flags>,
    changed: Condvar,
    /// Held for a whole pass, so that passes of this handle never overlap.
    pass: Mutex<()>,
    /// Tests: what the next caller does between its request and its answer.
    #[cfg(any(test, feature = "testing"))]
    pub(super) once_asked: crate::pass_answers::OnceAsked,
    /// The chains whose checkpoint waits for the keys of their sealed entries.
    waits: KeyWaits,
    /// The store, once the signer has a thread: without one a pass runs on its caller's thread,
    /// and asks for the keys itself.
    store: OnceLock<Weak<Inner>>,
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
    /// place of one the signer could have got past. A chain that was stopped for a row that changed,
    /// or that the fence refused, keeps that answer.
    ///
    /// The callers are woken when the pass ends.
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
        for t in &waited {
            self.waits.answered(&ChainRef::of(t), Answer::Failed);
        }
    }

    fn flags(&self) -> MutexGuard<'_, Flags> {
        self.flags.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A commit of this handle wrote `head`, and `boundary` when the batch had one. Commits
    /// hand over after they commit, so two may come in either order: the newer seq is kept.
    pub(super) fn hand_off(&self, head: (u64, String), boundary: Option<(u64, String)>) {
        let mut f = self.flags();
        if let Some(b) = boundary {
            if f.boundary.as_ref().is_none_or(|(s, _)| b.0 >= *s) {
                f.boundary = Some(b);
            }
        }
        if f.head.as_ref().is_none_or(|(s, _)| head.0 >= *s) {
            f.head = Some(head);
        }
    }

    /// A prune of `chain` is about to call its own hooks: keep the checkpoints of that chain at
    /// or past its record at `prune_seq` from the hook until the returned hold is dropped, so
    /// that none of them reaches the hook before the prune's anchor. Taken in the prune's
    /// transaction, right before its `COMMIT`: a pass takes no prune gate, so it can read the
    /// prune record as soon as it is committed.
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

    /// The trusted floor moves to `seq` (a checkpoint this handle stored, or a prune's
    /// "before" checkpoint over rows it checked).
    pub(super) fn trust(&self, seq: u64) {
        let mut f = self.flags();
        f.trusted = f.trusted.max(seq);
    }

    /// The trusted floor of `tenant`'s chain moves to `seq` (a prune's "before" checkpoint
    /// over rows it checked), as [`Self::trust`] for the default chain.
    pub(super) fn trust_chain(&self, tenant: &TenantId, seq: u64) {
        self.flags().chains.trust(tenant, seq);
    }

    /// Tests: the passes finished.
    #[cfg(any(test, feature = "testing"))]
    pub(super) fn passes(&self) -> u64 {
        self.flags().finished
    }

    /// `(failing, latched at)`: the last pass failed, a chain waits long for its keys, the signer
    /// is latched, or its thread did not start.
    pub(super) fn state(&self) -> (bool, Option<u64>) {
        let f = self.flags();
        // A pass the leader fence refused is no fault of the signer: the node does not lead.
        let failed =
            matches!(f.default.last(), Some(Err(e)) if !matches!(e, PassError::Fenced { .. }));
        // Nor is a chain with no key (plan PR 7): it fails closed on its own.
        let chain_failed = f
            .chains
            .any_failed_but(|e| matches!(e, PassError::Fenced { .. } | PassError::NoKey));
        (
            failed
                || chain_failed
                || self.waits.any_told()
                || f.latched.is_some()
                || f.start_failed,
            f.latched,
        )
    }

    /// The default chain's head is `head` or a later entry, and its newest signed checkpoint is
    /// at `signed` or above.
    pub(super) fn note_tail(&self, head: u64, signed: u64) {
        let known = &mut self.flags().known;
        *known = (known.0.max(head), known.1.max(signed));
    }

    /// What the metrics show. A node that does not lead signs nothing, and so has no unsigned
    /// entries of its own: `leads` is false for it.
    pub(super) fn stats(&self, leads: bool) -> SignerStats {
        let (failing, latched_at) = self.state();
        let f = self.flags();
        let (head, signed) = f.known;
        SignerStats {
            unsigned_tail: if leads {
                head.saturating_sub(signed)
            } else {
                0
            },
            failing,
            failed_passes: f.failed_passes,
            refused_rows: f.refused_rows,
            latched_at,
            hook_panics: f.hook_panics,
        }
    }

    /// Run one hook call ([`run_hook`]), and count a panic.
    pub(super) fn run_hook(&self, what: &'static str, seq: u64, f: impl FnOnce()) {
        if !run_hook(what, seq, f) {
            self.flags().hook_panics += 1;
        }
    }

    /// A commit of this handle wrote `head` on the chain of `tenant`, and `boundary` when
    /// the batch had one ([`Self::hand_off`] for a tenant's chain).
    pub(super) fn hand_off_chain(
        &self,
        tenant: &TenantId,
        head: (u64, String),
        boundary: Option<(u64, String)>,
    ) {
        self.flags().chains.hand_off(tenant, head, boundary);
    }

    /// [`Self::check_head`] for the chain of `tenant`: an append chained onto `below` (its
    /// first entry's seq minus one and `prev_hash`).
    ///
    /// # Errors
    ///
    /// [`AuditError::SignerLatched`] when the signer latches now.
    pub(super) fn check_head_chain(
        &self,
        tenant: &TenantId,
        below: (u64, &str),
    ) -> Result<(), AuditError> {
        let f = self.flags();
        if f.latched.is_some() {
            return Ok(());
        }
        let changed = f.chains.handed(tenant).changed_below(below);
        drop(f);
        match changed {
            Some(seq) => Err(AuditError::SignerLatched {
                seq: self.latch(seq),
            }),
            None => Ok(()),
        }
    }

    /// Tests: serve at most `cap` tenant chains a pass.
    #[cfg(any(test, feature = "testing"))]
    pub(super) fn set_chains_per_pass(&self, cap: usize) {
        self.flags().chains.set_cap(cap);
    }

    /// Tests: wait `every` before a failed pass is tried again.
    #[cfg(any(test, feature = "testing"))]
    pub(super) fn set_retry_every(&self, every: Duration) {
        self.flags().retry_every = Some(every);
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
        let unanswered = loop {
            if tenants.iter().all(|t| f.chains.is_answered(t, want)) {
                break "";
            }
            if f.stop {
                break "the audit log is stopping";
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break "no checkpoint was signed within the signing budget";
            }
            f = self
                .changed
                .wait_timeout(f, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        };
        let answers = tenants.iter().map(|t| match f.chains.answer(t, want) {
            Some(answer) => answer.map_err(|e| e.to_audit()),
            None => Err(timeout(backend, unanswered)),
        });
        let answers = answers.collect();
        f.chains.leave(tenants, want);
        Ok(answers)
    }

    /// An append's check, under the head's lock: the head it locked is the head this handle
    /// committed last, or a later one (another handle appended since: the signer checks that
    /// row). The same seq with another hash, or a head below it, latches.
    ///
    /// # Errors
    ///
    /// [`AuditError::SignerLatched`] when the signer latches now. Once latched, appends go on
    /// to the bound, which no checkpoint shortens any more.
    pub(super) fn check_head(&self, head: &(u64, String)) -> Result<(), AuditError> {
        let f = self.flags();
        if f.latched.is_some() {
            return Ok(());
        }
        let changed = f.head.as_ref().and_then(|(seq, hash)| {
            let holds = match seq.cmp(&head.0) {
                std::cmp::Ordering::Equal => *hash == head.1,
                std::cmp::Ordering::Greater => false,
                std::cmp::Ordering::Less => true,
            };
            (!holds).then_some(*seq)
        });
        drop(f);
        match changed {
            Some(seq) => Err(AuditError::SignerLatched {
                seq: self.latch(seq),
            }),
            None => Ok(()),
        }
    }

    fn latched(&self) -> Option<u64> {
        self.flags().latched
    }

    /// The row this handle committed at `seq` was changed: latch (once), log.
    fn latch(&self, seq: u64) -> u64 {
        self.latch_for(seq, "the row is not the one this handle committed there")
    }

    /// The row at `seq` is one this handle cannot sign over, for the reason `fault`.
    fn latch_for(&self, seq: u64, fault: &'static str) -> u64 {
        let mut f = self.flags();
        let first = f.latched.is_none();
        let seq = *f.latched.get_or_insert(seq);
        f.count_refused(seq);
        drop(f);
        if first {
            tracing::error!(
                seq,
                fault,
                "attenuo-audit: an audit row in Postgres was changed, or not written by this \
                 server, before its checkpoint was signed. The checkpoint signer stops: nothing at or \
                 past that seq is signed, and the log stops taking records at its bound of \
                 unsigned entries. Run `attenuo audit verify` and restore the log before you \
                 restart: a restart trusts the database as it is"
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

    fn refuse(&self, seq: u64, fault: &'static str) -> PassError {
        let mut f = self.flags();
        let new = f.count_refused(seq);
        drop(f);
        if new {
            tracing::error!(
                seq,
                fault,
                "attenuo-audit: a checkpoint is owed at an audit row that does not hold \
                 together; it is not signed. Run `attenuo audit verify`"
            );
        }
        PassError::Refused { seq, fault }
    }

    fn failed_to_start(&self) {
        let mut f = self.flags();
        f.start_failed = true;
        f.default.never_runs(PassError::Store(
            "the checkpoint signer thread could not start".into(),
        ));
        drop(f);
        self.changed.notify_all();
    }

    /// A pass on a node that does not lead: nothing is read or signed; the callers that wait
    /// are answered with the fence's refusal, which [`state`](Self::state) does not count as
    /// a failure.
    fn idle_pass(&self, fence: &super::Fence) {
        let mut f = self.flags();
        f.started += 1;
        f.finished += 1;
        f.head_request = None;
        f.chains.read();
        let refused = PassError::Fenced {
            write: false,
            epoch: fence.held_epoch(),
        };
        let pass = f.started;
        for t in f.chains.begin(pass).wanted {
            f.chains.served(pass, &t, None, Err(refused.clone()));
        }
        f.default.answered(pass, Err(refused));
        drop(f);
        self.waits.term_ended();
        self.changed.notify_all();
    }

    /// Ask for a pass and return at once.
    pub(super) fn wake(&self) {
        self.flags().wake = true;
        self.changed.notify_all();
    }

    /// Ask for a pass (with a checkpoint of the head when `head_request` is set) and wait
    /// for it to end, until `deadline`. The answer is that of the first pass begun since that has
    /// one for the default chain, whatever a later one answered meanwhile.
    ///
    /// # Errors
    ///
    /// The error of that pass, or [`attenuo_token::SignerErrorKind::Timeout`] when none ended
    /// by `deadline`.
    pub(super) fn request_and_wait(
        &self,
        deadline: Instant,
        head_request: Option<OffsetDateTime>,
        backend: &'static str,
    ) -> Result<(), AuditError> {
        let mut f = self.flags();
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
        let want = f.started + 1;
        f.default.ask(want);
        self.changed.notify_all();
        #[cfg(any(test, feature = "testing"))]
        if let Some(then) = self.once_asked.take() {
            drop(f);
            then(want);
            f = self.flags();
        }
        let answer = loop {
            if let Some(answer) = f.default.answer(want) {
                break answer.map_err(|e| e.to_audit());
            }
            if f.stop {
                break Err(timeout(backend, "the audit log is stopping"));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break Err(timeout(
                    backend,
                    "no checkpoint was signed within the signing budget",
                ));
            }
            f = self
                .changed
                .wait_timeout(f, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        };
        f.default.leave(want);
        answer
    }

    fn stop(&self) {
        let mut f = self.flags();
        f.stop = true;
        f.wake = true;
        drop(f);
        self.changed.notify_all();
    }

    fn next_pass(&self, failing: bool) -> bool {
        let mut f = self.flags();
        let until = Instant::now() + f.retry_every.unwrap_or(RETRY_EVERY);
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

/// The drain timer's shared state.
#[derive(Debug, Default)]
pub(super) struct DrainState {
    flags: Mutex<(bool, bool)>,
    changed: Condvar,
    /// The last tenant other than the default the drain timer served: the next look starts
    /// past it, so tenants whose rows cannot be drained do not hold the others back.
    next_after: Mutex<String>,
}

impl DrainState {
    /// Ask for a drain now.
    pub(super) fn wake(&self) {
        self.flags.lock().unwrap_or_else(PoisonError::into_inner).0 = true;
        self.changed.notify_all();
    }

    fn stop(&self) {
        self.flags.lock().unwrap_or_else(PoisonError::into_inner).1 = true;
        self.changed.notify_all();
    }

    /// Wait for the next drain: `interval`, or a wake. Whether the handle is stopping.
    fn next(&self, interval: Duration) -> bool {
        let until = Instant::now() + interval;
        let mut f = self.flags.lock().unwrap_or_else(PoisonError::into_inner);
        while !f.0 && !f.1 {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            f = self
                .changed
                .wait_timeout(f, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        f.0 = false;
        f.1
    }
}

/// What a [`Worker`] thread does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Job {
    /// The checkpoint signer.
    Sign,
    /// The drain timer.
    Drain,
}

/// A thread of the handle; [`Worker::stop`] (or a drop) stops it.
pub(super) struct Worker {
    inner: Arc<Inner>,
    job: Job,
    done: Mutex<mpsc::Receiver<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Worker {
    /// Start `job` on `inner`; the signer makes a first pass at once (what the log owes from
    /// before is signed with no append needed).
    pub(super) fn start(inner: Arc<Inner>, job: Job) -> Option<Self> {
        let (done_tx, done) = mpsc::sync_channel(1);
        let shared = Arc::clone(&inner);
        if job == Job::Sign {
            let _ = inner.signer.store.set(Arc::downgrade(&inner));
            inner.signer.wake();
        }
        let name = match job {
            Job::Sign => "attenuo-audit-pg-signer",
            Job::Drain => "attenuo-audit-pg-drain",
        };
        let spawned = std::thread::Builder::new()
            .name(name.into())
            .spawn(move || {
                match job {
                    Job::Sign => signer_loop(&shared),
                    Job::Drain => drain_loop(&shared),
                }
                drop(shared);
                let _ = done_tx.send(());
            });
        match spawned {
            Ok(thread) => Some(Self {
                inner,
                job,
                done: Mutex::new(done),
                thread: Some(thread),
            }),
            Err(e) => {
                // Fail closed: without the signer nothing is signed and the log stops at its
                // bound; without the drain timer, pending records wait for the next append.
                if job == Job::Sign {
                    inner.signer.failed_to_start();
                }
                tracing::error!(
                    error = %e,
                    thread = name,
                    "attenuo-audit: cannot start a thread of the Postgres audit log; it is not \
                     started again: restart the server"
                );
                None
            }
        }
    }

    /// Stop the thread and wait for it, at most [`STOP_WAIT`].
    pub(super) fn stop(self) {
        drop(self);
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        match self.job {
            Job::Sign => self.inner.signer.stop(),
            Job::Drain => self.inner.drain.stop(),
        }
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
                self.inner.signer.flags().abandoned = true;
                tracing::error!(
                    "attenuo-audit: a thread of the Postgres audit log did not stop within {} s \
                     and is abandoned; the checkpoints owed are signed at the next start",
                    STOP_WAIT.as_secs()
                );
                drop(self.thread.take());
            }
        }
    }
}

fn signer_loop(inner: &Inner) {
    let mut failing = false;
    loop {
        let stopping = inner.signer.next_pass(failing);
        if !inner.store.leader_fence().background_allowed() {
            // A standby (ADR-0037 section 2), or a new leader whose takeover has not reloaded
            // its keys yet (a checkpoint signed now could be signed by a key the old leader
            // retired): nothing to sign, and no failure to report. A caller that waits is
            // answered at once, refused by the fence; the next look is in `RETRY_EVERY`, so a
            // new leader signs what is owed within that of its keys reload.
            inner.signer.idle_pass(inner.store.leader_fence());
            if stopping {
                break;
            }
            failing = true;
            continue;
        }
        let pass = |by| super::FenceScope::Background.run(|| inner.sign_pass(by));
        if stopping {
            let by = Instant::now() + SIGNING_BUDGET;
            inner.signer.waits.close(by, || _ = pass(Some(by)));
            break;
        }
        // While a chain waits for its keys too, so that the log names it in time.
        // And for a chain that failed in an earlier pass and was left out of the last one.
        failing =
            pass(None).is_err() || inner.signer.waits.any() || inner.a_failed_chain_wants_a_pass();
    }
}

/// The opening of a chain's sealed entries beside the passes. It keeps the store open for no
/// longer than one read.
struct Beside(Weak<Inner>);

/// The reads of `chain` in `store`, each behind the leader's fence, as those of a pass.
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
        let inner = &*self.store.upgrade().ok_or_else(closed)?;
        let chain = &self.chain;
        ChainReads { inner, chain }.read(f)
    }
}

impl key_waits::Job for Beside {
    fn open(&self, opening: &Opening, target: (u64, &str)) -> Result<(), NotOpened> {
        let stop = || (self.0.upgrade()).is_none_or(|inner| inner.signer.flags().abandoned);
        let mut reads = ReadsBeside {
            store: self.0.clone(),
            chain: opening.chain.clone(),
        };
        super::FenceScope::Background.run(|| opening.run(target, &mut reads, &stop))
    }

    fn wake(&self) {
        if let Some(inner) = self.0.upgrade() {
            inner.signer.wake();
        }
    }
}

fn drain_loop(inner: &Inner) {
    let mut failing = false;
    loop {
        if inner.drain.next(inner.drain_interval) {
            break;
        }
        if !inner.store.leader_fence().background_allowed() {
            // A standby, or a takeover before its keys reload: the leader drains. Quiet, and
            // not failing.
            failing = false;
            continue;
        }
        let result = super::FenceScope::Background.run(|| drain_pass(inner));
        match (&result, failing) {
            (Err(e), false) => tracing::warn!(
                error = %e,
                "attenuo-audit: the drain of pending audit records failed; it is tried again \
                 at the next tick"
            ),
            (Ok(()), true) => tracing::info!("attenuo-audit: pending audit records drain again"),
            _ => {}
        }
        failing = result.is_err();
    }
}

/// Most tenants other than the default one look of the drain timer lists; the rest wait for
/// the next look, which starts past the last one served.
const DRAIN_TENANTS: i64 = 1000;

/// One look of the drain timer: the default tenant's pending records first, whenever it has
/// any, then for each other tenant whose pending records wait (listed in the platform scope,
/// which reads every tenant's rows and writes none), in name order from past the last one the
/// previous look served and round again, at most [`DRAIN_TENANTS`], an append of no records
/// on that tenant's own chain, in a transaction of that tenant. So rows that cannot be
/// drained, of any number of tenants, never hold back the default chain, and hold another
/// tenant back by at most one look. The first error is returned, after every tenant was
/// tried.
fn drain_pass(inner: &Inner) -> Result<(), AuditError> {
    const DEFAULT: &str = attenuo_core::tenant::DEFAULT_TENANT;
    let after = inner
        .drain
        .next_after
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let (default_waits, tenants) = inner.store.platform_snapshot(|tx| {
        let waits: bool = super::get(
            &tx.query_one(
                "SELECT EXISTS (SELECT 1 FROM audit_pending WHERE tenant = $1)",
                &[&DEFAULT],
            )?,
            0,
        )?;
        let mut names: Vec<String> = tx
            .query(
                "SELECT DISTINCT tenant FROM audit_pending WHERE tenant <> $1 AND tenant > $2 \
                 ORDER BY tenant LIMIT $3",
                &[&DEFAULT, &after, &DRAIN_TENANTS],
            )?
            .iter()
            .map(|r| super::get::<String>(r, 0))
            .collect::<Result<_, _>>()?;
        let room = DRAIN_TENANTS - i64::try_from(names.len()).unwrap_or(DRAIN_TENANTS);
        if room > 0 {
            for r in tx.query(
                "SELECT DISTINCT tenant FROM audit_pending WHERE tenant <> $1 AND tenant <= $2 \
                 ORDER BY tenant LIMIT $3",
                &[&DEFAULT, &after, &room],
            )? {
                names.push(super::get::<String>(&r, 0)?);
            }
        }
        Ok((waits, names))
    })?;
    let mut first = if default_waits {
        inner.drain_now()
    } else {
        Ok(())
    };
    for name in tenants {
        let done = match crate::chains::stored_chain_tenant(&name) {
            Ok(t) => inner.drain_tenant_now(&crate::chain::ChainRef::of(&t), &t),
            Err(_) => Err(AuditError::Corrupt {
                seq: 0,
                detail: "a pending record names no tenant this version accepts".into(),
            }),
        };
        *inner
            .drain
            .next_after
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = name;
        if first.is_ok() {
            first = done;
        }
    }
    first
}

impl Inner {
    /// One append of no records of its own: it drains the pending records that fit.
    ///
    /// # Errors
    ///
    /// The append's error.
    pub(super) fn drain_now(&self) -> Result<(), AuditError> {
        match self.commit(Vec::new(), false) {
            Ok(_) => Ok(()),
            Err(chain_engine::CommitFailure::NotCommitted(e, _)) => Err(e),
            Err(chain_engine::CommitFailure::Uncertain(u)) => Err(u.error),
        }
    }

    /// One pass of the signer (see the module docs).
    fn sign_pass(&self, deadline: Option<Instant>) -> Result<(), PassError> {
        let Some(c) = &self.checkpointing else {
            return Ok(());
        };
        let state = &self.signer;
        let _one = state.pass.lock().unwrap_or_else(PoisonError::into_inner);
        let (observed, asked, pass, ask) = {
            let mut f = state.flags();
            f.started += 1;
            let pass = f.started;
            let ask = f.chains.begin(pass);
            (f.observed, f.head_request.take(), pass, ask)
        };
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.pass_steps(c, observed, pass, asked.map(|a| a.at), deadline)
        }))
        .unwrap_or_else(|_| Err((None, PassError::Store("the pass panicked".into()))));
        let mut f = state.flags();
        let was_failing = f.failed();
        // Logged apart: the default chain is signed all the same.
        let list_unread = |f: &Flags| -> Option<PassError> {
            let why = f.chains.why_unread();
            why.filter(|e| !matches!(e, PassError::Fenced { .. }))
                .cloned()
        };
        let was_unread = list_unread(&f).is_some();
        let waits = matches!(outcome, Err((_, PassError::WaitsForKeys { .. })));
        let mut went_on = false;
        let (head, result) = match outcome {
            Ok(head) => (Some(head), Ok(())),
            Err((_, PassError::WaitsForKeys { answered })) => {
                // It has no answer yet: what was asked of it stays, and what it answered last.
                if let Some(before) = answered {
                    went_on = true;
                    f.default.answered_in_part(before);
                }
                if let Some(asked) = asked.filter(|a| answered.is_none_or(|p| a.want > p)) {
                    HeadAsked::add(&mut f.head_request, asked);
                }
                let last = f.default.last().cloned();
                let last = last.filter(|r| !matches!(r, Err(PassError::Fenced { .. })));
                (None, last.unwrap_or(Ok(())))
            }
            Err((head, e)) => (head, Err(e)),
        };
        if head.is_some() {
            f.observed = head;
        }
        drop(f);
        if went_on {
            state.waits.signed_in_part(&ChainRef::default_chain());
        } else if !waits {
            let answer = PassError::answer(&result);
            state.waits.answered(&ChainRef::default_chain(), answer);
        }
        // The tenants' chains, after the default chain's steps and before the pass is counted
        // as finished, so that a caller of the default chain sees the pass end only once the
        // chains it served are answered too. A latch stops them as well.
        let blocked = match &result {
            Err(e @ (PassError::Latched { .. } | PassError::Fenced { .. })) => Some(e.clone()),
            _ if state.flags().abandoned => Some(PassError::Store(
                "the audit log was closed before its checkpoint could be stored".into(),
            )),
            _ => None,
        };
        let chains = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.chain_steps(c, &ask, pass, deadline, blocked)
        }))
        .unwrap_or_else(|_| {
            tracing::error!(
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
            ChainsDone {
                failed: true,
                more: false,
            }
        });
        state.waits.tell_late(TOLD_AFTER);
        let mut f = state.flags();
        f.finished += 1;
        if !waits {
            let fenced = matches!(result, Err(PassError::Fenced { .. }));
            f.failed_passes += u64::from(result.is_err() && !fenced);
            f.default.answered(pass, result.clone());
        }
        let again = f.chains.after_pass(pass, chains.more, |e| {
            matches!(e, PassError::NoKey | PassError::Fenced { .. })
        }) || f.chains.has_waiters();
        if again {
            // A chain was left out of this pass (the cap), or a caller waits on one it did not
            // serve: the next pass at once. The chains whose pass failed rest
            // (`ChainBook::after_pass`): they do not count as left out, so a key that is down
            // does not keep the passes running, and they are served again when the round
            // comes back to them.
            f.wake = true;
        }
        let unread = list_unread(&f);
        let deposed = f.chains.why_unread().cloned().filter(|_| unread.is_none());
        let chain_failing = f.chain_failed();
        drop(f);
        state.changed.notify_all();
        if deposed.is_none() {
            crate::chain_book::log_unread(was_unread, unread.as_ref(), RETRY_EVERY);
        }
        let signed = result.is_ok();
        let only_unread = signed && unread.is_some();
        let recovered = signed && !chain_failing && (only_unread || !chains.failed);
        let result = match result {
            Ok(()) if chains.failed => Err(unread.or(deposed).unwrap_or_else(|| {
                PassError::Store("a tenant chain's checkpoint was not signed".into())
            })),
            other => other,
        };
        match (&result, was_failing) {
            // Deposed during the pass: the new leader signs what is owed.
            (Err(PassError::Fenced { .. }), _) => {
                tracing::info!(
                    "attenuo-audit: the checkpoint signer stops: this node no longer leads"
                );
            }
            (Err(e), false) if !only_unread => tracing::error!(
                error = %e,
                "attenuo-audit: the checkpoint signer is failing: no checkpoint is signed until \
                 it answers again, and the log stops taking records at its bound of unsigned \
                 entries; it tries again every {} s",
                RETRY_EVERY.as_secs()
            ),
            // Also when the list of the chains could not be read: the next pass no longer knows
            // that the signer was failing.
            (_, true) if recovered => tracing::warn!(
                "attenuo-audit: the checkpoint signer recovered; the checkpoints owed are signed, \
                 except those of a tenant whose chain has no key now"
            ),
            _ => {}
        }
        result
    }

    fn pass_steps(
        &self,
        c: &Checkpointing,
        observed: Option<u64>,
        pass: u64,
        head_request: Option<OffsetDateTime>,
        deadline: Option<Instant>,
    ) -> Result<u64, (Option<u64>, PassError)> {
        let state = &self.signer;
        let chain = ChainRef::default_chain();
        let sealed = self.sealing.sealed_run(&chain);
        // 1. What is owed, in one snapshot, after the rows this handle handed over; behind
        // the fence, so a node that does not lead signs nothing and says so. The fence's
        // statement starts the snapshot, so what was handed over is read before it: a head
        // committed after the snapshot began would not be in it, and would latch the signer.
        let handed = self.handed_off();
        let owed = self.store.fenced_snapshot(|tx| {
            let mut ctx = PgChainTx::new(tx, false, &self.trust);
            // For the metrics, whatever the checks find. What is read here is not read again.
            let head = chain_engine::ChainTx::head_link(&mut ctx)?.0;
            let signed = chain_engine::ChainTx::newest_checkpoint_seq(&mut ctx)?;
            state.note_tail(head, signed);
            match self.check_handed_off_from(&mut ctx, handed) {
                Err(AuditError::SignerLatched { seq }) => {
                    return Ok(Err((None, PassError::Latched { seq })))
                }
                other => other?,
            }
            match chain_engine::owed_in(&mut ctx, c.every, observed, head_request, sealed) {
                Ok(owed) => Ok(Ok(owed)),
                // Not signed; the head is noted as seen, so the next pass signs the head.
                Err(AuditError::Corrupt { seq, detail }) => {
                    let head = chain_engine::ChainTx::head_link(&mut ctx)
                        .ok()
                        .map(|(h, _)| h);
                    Ok(Err((head, state.refuse(seq, fault::class(&detail)))))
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
        // 2. The sealed entries under each opened, and it signed, with no transaction open.
        let signer = c.signer();
        let unopened = self.open_targets(&chain, &signer, &mut targets, pass, deadline);
        if let Err(e @ PassError::Latched { .. }) = unopened {
            return Err((Some(head), e));
        }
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
        // 3. Stored, checked against the log as it is now.
        let created = if signed.is_empty() {
            Vec::new()
        } else {
            self.store_pass(c, &signed)
                .map_err(|e| (Some(head), PassError::of(e)))?
        };
        // 4. The hook, after the commit.
        if let Some(hook) = &c.on_created {
            for cp in &created {
                state.wait_for_prune_hooks(&chain, cp.seq);
                state.run_hook("checkpoint", cp.seq, || hook(cp));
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
        let mut reads = ChainReads { inner: self, chain };
        let (head, hash) = reads.read(|tx| tx.head_link())?;
        let stop = || self.signer.flags().abandoned;
        self.sealing
            .open_through(signer, chain, (head, &hash), &mut reads, &stop)
            .map_err(|e| self.signer.not_opened(e))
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
        chain: &ChainRef,
        signer: &attenuo_token::DetachedSigner,
        targets: &mut Vec<Target>,
        pass: u64,
        deadline: Option<Instant>,
    ) -> Result<(), PassError> {
        let state = &self.signer;
        let stop = || state.flags().abandoned || deadline.is_some_and(|by| Instant::now() >= by);
        let term = self.store.leader_fence().held_epoch();
        let mut reads = ChainReads { inner: self, chain };
        let opened = match state.store.get() {
            Some(store) => state.waits.open(
                Opener {
                    sealing: &self.sealing,
                    signer,
                    chain,
                    term,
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
                Err(state.refuse(seq, fault::class(&detail)))
            }
            Err(NotOpened::Failed(e)) => Err(PassError::of(e)),
        }
    }

    /// Step 3 of a pass: the checkpoints this inserted.
    fn store_pass(
        &self,
        c: &Checkpointing,
        signed: &[Checkpoint],
    ) -> Result<Vec<Checkpoint>, AuditError> {
        if self.signer.flags().abandoned {
            return Err(AuditError::Storage(
                "the audit log was closed before its checkpoint could be stored".into(),
            ));
        }
        // The key in force, held from its kid read to the commit: a key swap waits for this
        // short transaction.
        let current = c
            .signer
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let kid = current.kid();
        let created = self.store.write(|tx| {
            tx.batch("SET LOCAL synchronous_commit = on")?;
            let mut ctx = PgChainTx::new(tx, false, &self.trust);
            let mut created = Vec::new();
            for cp in signed {
                let (stored, inserted) = chain_engine::store_signed(&mut ctx, cp, &kid)?;
                if inserted {
                    created.push(stored);
                }
            }
            Ok(created)
        });
        drop(current);
        let created = created?;
        if let Some(newest) = signed.iter().map(|cp| cp.seq).max() {
            self.signer.trust(newest);
            self.signer.note_tail(newest, newest);
        }
        Ok(created)
    }

    /// The rows this handle handed over (the head and the newest boundary its commits
    /// wrote, above the trusted floor) still hold what it wrote, in `ctx`'s transaction. A row
    /// that is gone passes only under the newest prune anchor, verified under a key this handle
    /// signed with. What was handed over is read before the transaction's first statement
    /// when `ctx` is a snapshot, so that every row named is in it: use
    /// [`handed_off`](Self::handed_off) and [`check_handed_off_from`](Self::check_handed_off_from)
    /// when the snapshot starts before this is called.
    ///
    /// # Errors
    ///
    /// [`AuditError::SignerLatched`] when the signer is latched, or latches now; a store
    /// fault.
    pub(super) fn check_handed_off(&self, ctx: &mut PgChainTx<'_, '_>) -> Result<(), AuditError> {
        let handed = self.handed_off();
        self.check_handed_off_from(ctx, handed)
    }

    /// What this handle handed over, as [`check_handed_off`](Self::check_handed_off) checks it.
    pub(super) fn handed_off(&self) -> HandedOff {
        let f = self.signer.flags();
        HandedOff {
            latched: f.latched,
            head: f.head.clone(),
            boundary: f.boundary.clone(),
            trusted: f.trusted,
        }
    }

    /// [`check_handed_off`](Self::check_handed_off) of what was read before.
    pub(super) fn check_handed_off_from(
        &self,
        ctx: &mut PgChainTx<'_, '_>,
        handed: HandedOff,
    ) -> Result<(), AuditError> {
        if let Some(seq) = handed.latched.or_else(|| self.signer.latched()) {
            return Err(AuditError::SignerLatched { seq });
        }
        let floor = handed
            .trusted
            .min(chain_engine::ChainTx::newest_checkpoint_seq(ctx)?);
        for (seq, hash) in [handed.boundary, handed.head].into_iter().flatten() {
            if seq > floor && !self.row_holds(ctx, seq, &hash)? {
                return Err(AuditError::SignerLatched {
                    seq: self.signer.latch(seq),
                });
            }
        }
        Ok(())
    }

    /// [`check_handed_off`](Self::check_handed_off) for the chain of `ctx`'s tenant: each row
    /// this handle's commits handed over on that chain still holds, or is gone under the
    /// chain's trusted prune anchor. When `ctx` is a snapshot that starts before this is
    /// called: [`handed_off_chain`](Self::handed_off_chain) before it, and
    /// [`check_handed_off_chain_from`](Self::check_handed_off_chain_from).
    ///
    /// # Errors
    ///
    /// [`AuditError::SignerLatched`] when the signer is latched, or latches now; a store
    /// fault.
    pub(super) fn check_handed_off_chain(
        &self,
        ctx: &mut PgTenantTx<'_, '_>,
    ) -> Result<(), AuditError> {
        let handed = self.handed_off_chain(ctx.tenant);
        self.check_handed_off_chain_from(ctx, &handed)
    }

    /// What this handle handed over on the chain of `tenant`.
    pub(super) fn handed_off_chain(&self, tenant: &TenantId) -> Handed {
        self.signer.flags().chains.handed(tenant)
    }

    /// [`check_handed_off_chain`](Self::check_handed_off_chain) of what was read before.
    pub(super) fn check_handed_off_chain_from(
        &self,
        ctx: &mut PgTenantTx<'_, '_>,
        handed: &Handed,
    ) -> Result<(), AuditError> {
        if let Some(seq) = self.signer.latched() {
            return Err(AuditError::SignerLatched { seq });
        }
        let floor = handed
            .trusted
            .min(chain_engine::ChainTx::newest_checkpoint_seq(ctx)?);
        for (seq, hash) in handed.above(floor) {
            if !chain_row_holds(&self.trust, ctx, seq, &hash)? {
                return Err(AuditError::SignerLatched {
                    seq: self.signer.latch(seq),
                });
            }
        }
        Ok(())
    }

    fn row_holds(
        &self,
        ctx: &mut PgChainTx<'_, '_>,
        seq: u64,
        hash: &str,
    ) -> Result<bool, AuditError> {
        if let Some((held, _)) = ctx.entry_link(seq)? {
            return Ok(held == hash);
        }
        // The anchor the reads trust (`trust.rs`): done (only the prune role marks an anchor
        // done, after it checked the anchor under its keys), or under a key this handle
        // trusts: its own, or one given with `with_trusted_keys`. An anchor nobody signed is
        // passed over, so it neither hides a row nor stands in front of the trusted one. A
        // prune still deleting under a key this handle does not know latches here (fail
        // closed): restart the handle with the JWKS, or let the prune end.
        Ok(super::trust::trusted_anchor(ctx.tx, &self.trust)?
            .is_some_and(|a| a.anchor.through_seq >= seq))
    }
}

/// Whether the row of `ctx`'s chain at `seq` holds `hash`, or is gone under the chain's
/// trusted prune anchor (the prune of another handle deleted it), as `row_holds` for the
/// default chain.
fn chain_row_holds(
    trust: &super::trust::Trust,
    ctx: &mut PgTenantTx<'_, '_>,
    seq: u64,
    hash: &str,
) -> Result<bool, AuditError> {
    if let Some(e) = chain_engine::CheckpointTx::entry(ctx, seq)? {
        return Ok(e.entry_hash == hash);
    }
    Ok(
        super::trust::tenant_trusted_anchor(ctx.tx, trust, ctx.chain)?
            .is_some_and(|a| a.anchor.through_seq >= seq),
    )
}

/// What the tenants' part of a pass did: whether a chain's pass failed, and whether it left
/// out a chain that may owe (the cap).
struct ChainsDone {
    failed: bool,
    more: bool,
}

impl Inner {
    /// Whether a chain's last pass failed and the next one can change that: the signer looks again
    /// after its pause, also when the pass that ended last left that chain out. A failure that can
    /// pass counts without a key too: the key may have gone after that pass began, and the next one
    /// takes the failure away. A chain that keeps its failure without a key asks for nothing.
    fn a_failed_chain_wants_a_pass(&self) -> bool {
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
    /// chain's steps, in the same steps, each chain in transactions of its own tenant:
    ///
    /// 1. The chains and their heads, read under the platform scope
    ///    ([`list_chain_heads`](super::tenant_chain::list_chain_heads); no checkpoint row is
    ///    read there, only `trust.rs` reads those). Of those whose head moved since the signer
    ///    last read it, a page is read together, and those that owe nothing are done
    ///    ([`unsettled`](Self::unsettled)). The chains this pass serves ([`PassAsk::chosen`]):
    ///    the others of that page and of an earlier one, those whose last pass failed, those that
    ///    waited for their keys, and those a caller waits on, in turn from past the chain the
    ///    last pass served, at most [`CHAINS_PER_PASS`](crate::chain_book::CHAINS_PER_PASS). While
    ///    pages are left, one whose pass failed in this round of the pages is not among them
    ///    ([`PassAsk::together`]).
    /// 2. For each, in one snapshot of its tenant: the rows this handle's commits handed over
    ///    checked, and what it owes ([`chain_engine::owed_chain_in`]), each entry checked.
    /// 3. With no transaction open: each target signed, a version 2 checkpoint of its chain.
    ///    The first failure of the signer ends the signing: every chain after it gets that
    ///    error.
    /// 4. For each chain, in a write transaction of its tenant behind the fence, committed
    ///    with `synchronous_commit = on`, the key read lock held from its `kid` read to the
    ///    commit: each signature checked against the log as it is now and stored. No hook: a
    ///    tenant's checkpoints go to the sink only from plan PR 5, part 5c, on.
    ///
    /// Each chain served is answered on its own ([`ChainBook::served`]).
    fn chain_steps(
        &self,
        c: &Checkpointing,
        ask: &PassAsk,
        pass: u64,
        deadline: Option<Instant>,
        blocked: Option<PassError>,
    ) -> ChainsDone {
        let state = &self.signer;
        let answer = |results: Vec<(TenantId, Option<u64>, Result<(), PassError>)>| {
            let mut f = state.flags();
            let mut answered = Vec::with_capacity(results.len());
            let mut went_on = Vec::new();
            for (t, head, r) in results {
                let chain = ChainRef::of(&t);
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
        // A chain with no key (plan PR 7) is not served: its waiters are told so, and it does
        // not count as a failure of the signer, which the other chains share.
        let keyless = |t: &TenantId| self.keyless(t);
        let (ask, dropped) = ask.without(keyless);
        state.chains_without_key(pass, dropped, keyless);
        // Nor is a chain whose entries are being opened, beside the passes: its waiters wait on.
        let opening = state.waits.running();
        state.flags().chains.wait_on(pass, &opening);
        let mut owed: BTreeSet<TenantId> = ask.wanted.iter().cloned().collect();
        let (ask, _) = ask.without(|t| opening.contains(t));
        let ask = &ask;
        let mut unserved: Vec<(TenantId, Option<u64>, Result<(), PassError>)> = Vec::new();
        let heads = match super::tenant_chain::list_chain_heads(&self.store) {
            Ok(h) => h,
            Err(e) => {
                state
                    .flags()
                    .chains
                    .unread(pass, &ask.wanted, PassError::of(e));
                // The retry reads the chains again, also when no caller waits: nothing goes on
                // at once.
                return ChainsDone {
                    failed: true,
                    more: false,
                };
            }
        };
        state.flags().chains.read();
        let every = c.every;
        let mut may_owe: BTreeMap<TenantId, u64> = heads
            .into_iter()
            .filter(|(t, head)| ask.may_owe(t, *head) && !keyless(t))
            .collect();
        // One that failed and has no record is not in the list.
        for t in &ask.failed {
            may_owe.entry(t.clone()).or_insert(0);
        }
        owed.extend(may_owe.keys().cloned());
        state.waits.owed(&owed);
        may_owe.retain(|t, _| !opening.contains(t));
        let unsettled = match self.unsettled(ask, pass, every, &may_owe) {
            Ok(u) => u,
            Err(e) => {
                // This node no longer leads.
                state
                    .flags()
                    .chains
                    .unread(pass, &ask.wanted, PassError::of(e));
                return ChainsDone {
                    failed: true,
                    more: false,
                };
            }
        };
        let (chosen, more) = ask.chosen(unsettled.chains);
        let more = more || unsettled.left;
        state.flags().chains.round_at(chosen.last());
        let chosen = state.waits.with_first(&owed, chosen);
        let mut results = Vec::with_capacity(chosen.len());
        let mut to_sign = Vec::with_capacity(chosen.len());
        for t in chosen {
            let chain = ChainRef::of(&t);
            let handed = state.flags().chains.handed(&t);
            let latched = state.flags().latched;
            let trust = self.trust_of(&t);
            let read = self.store.tenant_fenced_snapshot(&t, |tx| {
                let Some(mut ctx) = PgTenantTx::new(tx, &chain, &trust, false) else {
                    return Err(AuditError::ChainNotServed("not a tenant chain".into()));
                };
                if let Some(seq) = latched {
                    return Err(AuditError::SignerLatched { seq });
                }
                let floor = handed.trusted.min(ctx.newest_checkpoint_seq()?);
                for (seq, hash) in handed.above(floor) {
                    if !chain_row_holds(&trust, &mut ctx, seq, &hash)? {
                        return Err(AuditError::SignerLatched {
                            seq: state.latch(seq),
                        });
                    }
                }
                match chain_engine::owed_chain_in(
                    &mut ctx,
                    &chain,
                    every,
                    ask.observed.get(&t).copied(),
                    ask.requests.get(&t).copied(),
                    self.sealing.sealed_run(&chain),
                ) {
                    Ok(owed) => Ok(Ok(owed)),
                    // Not signed; the head is noted as seen, so the next pass signs the head
                    // instead of that row.
                    Err(AuditError::Corrupt { seq, detail }) => {
                        let head = ctx.head_link().ok().map(|(h, _)| h);
                        Ok(Err((head, state.refuse(seq, fault::class(&detail)))))
                    }
                    Err(e) => Err(e),
                }
            });
            match read {
                Ok(Ok((head, targets))) => to_sign.push((t, head, targets)),
                Ok(Err((head, e))) => results.push((t, head, Err(e))),
                Err(AuditError::SignerLatched { seq }) => {
                    // A latch stops every chain of this pass.
                    let e = PassError::Latched { seq };
                    let mut all: Vec<_> = results
                        .into_iter()
                        .map(|(t, h, _)| (t, h, Err(e.clone())))
                        .collect();
                    all.push((t, None, Err(e.clone())));
                    all.extend(
                        to_sign
                            .into_iter()
                            .map(|(t, h, _)| (t, Some(h), Err(e.clone()))),
                    );
                    return ChainsDone {
                        failed: answer(all),
                        more,
                    };
                }
                Err(e) => results.push((t, None, Err(PassError::of(e)))),
            }
        }
        // Each chain with its own key (plan PR 7) or the store's. A signer that fails ends the
        // signing with that signer: every chain after it signed by the same key gets that
        // error; the chains of other keys go on.
        let store_signer = c.signer();
        let mut signer_down: std::collections::BTreeMap<String, AuditError> =
            std::collections::BTreeMap::new();
        let mut latched: Option<PassError> = None;
        for (t, head, mut targets) in to_sign {
            if let Some(e) = &latched {
                results.push((t, None, Err(e.clone())));
                continue;
            }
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
            let kid = signer.kid();
            if let Some(e) = signer_down.get(&kid) {
                results.push((
                    t,
                    Some(head),
                    Err(PassError::of(chain_engine::copy_error(e))),
                ));
                continue;
            }
            let chain = ChainRef::of(&t);
            // The sealed entries under each target are opened first. A chain whose entries are
            // not opened fails alone, but a latch, which stops every chain after it.
            let unopened = self.open_targets(&chain, &signer, &mut targets, pass, deadline);
            if let Err(e @ PassError::Latched { .. }) = &unopened {
                latched = Some(e.clone());
                results.push((t, Some(head), Err(e.clone())));
                continue;
            }
            let mut signed = Vec::with_capacity(targets.len());
            let mut failed: Option<AuditError> = None;
            for target in &targets {
                match chain_engine::sign_target_in(&signer, &chain, target, deadline) {
                    Ok(cp) => signed.push(cp),
                    Err(e) => {
                        failed = Some(e);
                        break;
                    }
                }
            }
            let stored = if signed.is_empty() {
                Ok(())
            } else {
                self.store_chain(c, &t, &chain, &signed)
            };
            let r = match (&failed, stored) {
                (_, Err(e)) => Err(PassError::of(e)),
                (Some(e), Ok(())) => Err(PassError::of(chain_engine::copy_error(e))),
                (None, Ok(())) => unopened,
            };
            if let Some(e) = failed {
                signer_down.insert(kid, e);
            }
            // Its head is noted as seen either way, so a boundary passed while the signer
            // could not sign is not signed late (the head is); a chain whose pass failed is
            // read again by the next pass all the same (`PassAsk::may_owe`).
            results.push((t, Some(head), r));
        }
        let failed = answer(results);
        // Keyless chains are answered, but are no failure of the signer.
        answer(unserved);
        ChainsDone { failed, more }
    }

    /// Step 4 of [`chain_steps`](Self::chain_steps) for one chain.
    fn store_chain(
        &self,
        c: &Checkpointing,
        tenant: &TenantId,
        chain: &ChainRef,
        signed: &[Checkpoint],
    ) -> Result<(), AuditError> {
        if self.signer.flags().abandoned {
            return Err(AuditError::Storage(
                "the audit log was closed before its checkpoint could be stored".into(),
            ));
        }
        let current = c
            .signer
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Read before the hold: a second read lock of the same thread can wait behind a swap.
        let trust = self.trust_of(tenant);
        // The chains' keys too, from their kid check to the commit (plan PR 7).
        let held = self.chain_keys.hold();
        let kid = self
            .chain_keys
            .kid_in(&held, tenant, &current.kid())
            .ok_or(AuditError::NoCheckpointSigner)?;
        let stored = self.store.tenant_write(tenant, |tx| {
            tx.batch("SET LOCAL synchronous_commit = on")?;
            let Some(mut ctx) = PgTenantTx::new(tx, chain, &trust, true) else {
                return Err(AuditError::ChainNotServed("not a tenant chain".into()));
            };
            let mut created = Vec::new();
            for cp in signed {
                let (stored, inserted) = chain_engine::store_signed(&mut ctx, cp, &kid)?;
                if inserted {
                    created.push(stored);
                }
            }
            Ok(created)
        });
        drop(held);
        drop(current);
        let created = stored?;
        if let Some(newest) = signed.iter().map(|cp| cp.seq).max() {
            self.signer.flags().chains.trust(tenant, newest);
        }
        // The hook, after the commit: a tenant's checkpoints are shipped too, each naming its
        // tenant (plan PR 5, part 5c), so the sink files them under the chain's own prefix.
        if let Some(hook) = &c.on_created {
            for cp in &created {
                self.signer.wait_for_prune_hooks(chain, cp.seq);
                self.signer.run_hook("checkpoint", cp.seq, || hook(cp));
            }
        }
        Ok(())
    }
}

/// Run one hook call, catching a panic: logged (its seq and the hook's kind, never the
/// payload), so that the hooks after it still run. Whether it did not panic.
fn run_hook(what: &'static str, seq: u64, f: impl FnOnce()) -> bool {
    let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).is_ok();
    if !ran {
        tracing::error!(
            seq,
            hook = what,
            "attenuo-audit: a hook panicked; what it was called for is stored, and the other \
             hooks still run"
        );
    }
    ran
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The rule of a prune's hold is the SQLite signer's: it keeps back the checkpoints of its
    /// chain from its prune record on, and none below it or of another chain.
    #[test]
    fn a_prunes_hold_keeps_back_only_the_checkpoints_of_its_chain_from_its_record_on() {
        let state = SignerState::default();
        let default = ChainRef::default_chain();
        let [a, b] = ["chain-a", "chain-b"].map(|n| ChainRef::of(&TenantId::parse(n).unwrap()));
        std::thread::scope(|s| {
            // Held in here, so that a panic below lets the threads go.
            let on_a = state.hold_hooks(&a, 3);
            let (tx, rx) = mpsc::channel();
            for asked in [(&a, 3), (&a, 2), (&default, 7), (&b, 7)] {
                let (state, tx) = (&state, tx.clone());
                s.spawn(move || {
                    state.wait_for_prune_hooks(asked.0, asked.1);
                    tx.send(asked).unwrap();
                });
            }
            let long = Duration::from_secs(30);
            let first: BTreeSet<_> = (0..3).map(|_| rx.recv_timeout(long).unwrap()).collect();
            assert_eq!(first, BTreeSet::from([(&a, 2), (&default, 7), (&b, 7)]));
            assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());
            drop(on_a);
            assert_eq!(rx.recv_timeout(long), Ok((&a, 3)));
        });
    }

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

    /// A caller of the default chain leaves nothing behind: with an answer, which it has also when
    /// the log stops before it looks, when the log stops first, and without an answer in time.
    #[test]
    fn a_caller_of_the_default_chain_leaves_nothing_behind() {
        let state = std::sync::Arc::new(SignerState::default());
        let ask = |by| state.request_and_wait(by, None, "test");
        let none_left = || !state.flags().default.has_callers();
        let timed_out = |r: &_| matches!(r, Err(AuditError::Signer(_)));
        assert!(timed_out(&ask(Instant::now())) && none_left());
        let by = Instant::now() + Duration::from_secs(30);
        let s = state.clone();
        state.once_asked.set(move |pass| {
            s.flags().default.answered(pass, Ok(()));
            s.stop();
        });
        assert!(ask(by).is_ok() && none_left());
        assert!(timed_out(&ask(by)) && none_left());
    }

    /// A node that led while a pass served a caller, and leads no more when the caller looks,
    /// answers with what was signed; and the other way round with the refusal.
    #[test]
    fn a_term_that_ends_or_begins_changes_no_answer() {
        let state = std::sync::Arc::new(SignerState::default());
        let by = Instant::now() + Duration::from_secs(30);
        let ask = || state.request_and_wait(by, None, "test");
        let signs = |s: &SignerState| {
            let mut f = s.flags();
            f.started += 1;
            let pass = f.started;
            f.default.answered(pass, Ok(()));
        };
        let refuses = |s: &SignerState| s.idle_pass(&super::super::Fence::new());
        let s = state.clone();
        state.once_asked.set(move |_| {
            signs(&s);
            refuses(&s);
        });
        assert!(ask().is_ok());
        let s = state.clone();
        state.once_asked.set(move |_| {
            refuses(&s);
            signs(&s);
        });
        assert!(matches!(ask(), Err(AuditError::NotLeader { .. })));
    }

    /// A chain whose last pass failed has no key any more. That ends a failure the signer could
    /// have got past; what a pass found wrong with the log, and a refusal of the fence,
    /// stay, whoever asks, and the caller who waits is told of the key all the same.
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
            PassError::Fenced {
                write: true,
                epoch: Some(1),
            },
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

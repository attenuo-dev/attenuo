//! The chains whose checkpoint waits for the keys of their sealed entries (ADR-0040 section 2).
//!
//! A checkpoint signer opens every sealed entry under a checkpoint before it signs. One thread
//! signs for every chain, so it never waits for a key service: a pass opens with the keys that
//! are in memory ([`SealingSlot::open_from_memory`]). A chain that needs another key gives way:
//! what is left of its [`Target`]s is opened on a thread beside the passes, and the pass goes on
//! with the other chains. The end of that thread wakes the signer. Its next pass reads the chain
//! anew, behind the same fence and with the same checks as any pass, and opens what came since
//! from memory. A target the thread opened may be signed even when the head moved past it, so a
//! chain that grows all the time has its checkpoints too. As with every target, its entry is
//! compared again when its checkpoint is stored.
//!
//! - At most [`THREADS`] such threads run for the tenants' chains, one per chain. The default
//!   chain has one of its own. A chain for which there is no thread gives way as well, and is
//!   tried again when one ends: they are given in the order in which the chains asked.
//!   One whose thread failed asks again after [`PAUSE`].
//! - A chain with a thread is left out of the passes, so it takes none of the places a pass has.
//! - What a thread did in one term of a leader says nothing in the next: it is dropped.
//! - A chain that waited for [`TOLD_AFTER`], or whose keys could not be had, is named in the log,
//!   once until they are there again, and the signer counts as failing until then.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use attenuo_core::tenant::DEFAULT_TENANT;
use attenuo_core::TenantId;
use attenuo_token::DetachedSigner;
use time::OffsetDateTime;

use crate::chain::ChainRef;
use crate::chain_engine::{copy_error, Target};
use crate::error::AuditError;
use crate::opening::{NotOpened, Reads};
use crate::record_seal::{Opening, SealingSlot};

/// The most threads that open entries of tenants' chains at once.
pub(crate) const THREADS: usize = 4;

/// How long a chain waits for its keys before the log names it.
pub(crate) const TOLD_AFTER: Duration = Duration::from_secs(2);

/// How long a chain whose thread failed has no other: as the signer waits after a pass that failed.
/// The end of a thread wakes the signer, so without it two chains whose keys cannot be had would
/// keep the passes running.
pub(crate) const PAUSE: Duration = Duration::from_secs(1);

/// The term of the leader a pass runs in; `None` on a store that has no leader.
pub(crate) type Term = Option<u64>;

/// What a pass has of the targets of one chain ([`KeyWaits::open`]).
#[derive(Debug)]
pub(crate) enum Opened {
    /// Every one is opened.
    All,
    /// The chain waits for its keys: it is signed as far as the targets left, and has no answer
    /// yet. Pass `answered` has one, whose targets are all opened now.
    GivesWay { answered: Option<u64> },
}

/// A checkpoint of the default chain's head was asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HeadAsked {
    /// The time the checkpoint is to have: that of the first who asked.
    pub(crate) at: OffsetDateTime,
    /// The first pass that may answer all who asked.
    pub(crate) want: u64,
}

impl HeadAsked {
    /// Ask `new` beside what `asked` holds.
    pub(crate) fn add(asked: &mut Option<Self>, new: Self) {
        let first = asked.filter(|a| a.want <= new.want).unwrap_or(new);
        let last = asked.map_or(new.want, |a| a.want.max(new.want));
        *asked = Some(Self {
            at: first.at,
            want: last,
        });
    }
}

/// A thread that opens the targets of one chain.
#[derive(Debug)]
struct Beside {
    term: Term,
    /// The pass that started it.
    pass: u64,
    /// How it ended; `None` while it runs.
    end: Option<End>,
}

/// The targets that a thread opened, and why it stopped before the last.
#[derive(Debug)]
struct End {
    opened: Vec<Target>,
    stopped: Option<NotOpened>,
}

/// A chain that waits, or whose keys could not be had when it was last tried.
#[derive(Debug, Clone, Copy)]
struct Behind {
    since: Instant,
    told: bool,
    /// Its place among those that want a thread, from when it asks for one until that thread ends
    /// or the chain is answered.
    turn: Option<u64>,
}

/// What a pass answered for a chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Answer {
    /// It owes nothing any more.
    Signed,
    /// Its keys cannot be had.
    NoKeys,
    /// Another failure, which says nothing of its keys.
    Failed,
}

/// What pass `pass` found owed for the default chain is signed now: `answered` is the newest pass
/// with an answer, and `last` what it was. A pass after `pass` can have failed meanwhile, and
/// answered: that stays.
pub(crate) fn answered_in_part<E>(answered: &mut u64, last: &mut Option<Result<(), E>>, pass: u64) {
    if pass > *answered {
        *answered = pass;
        *last = Some(Ok(()));
    }
}

#[derive(Debug, Default)]
struct State {
    beside: BTreeMap<ChainRef, Beside>,
    behind: BTreeMap<ChainRef, Behind>,
    /// The chains whose thread failed, and when.
    failed: BTreeMap<ChainRef, Instant>,
    /// The last turn that was given.
    turns: u64,
    /// The threads that ended so far.
    ended: u64,
    /// The store is closing: a chain that fails from now on is not tried again.
    closing: bool,
}

impl State {
    fn running(&self, chain: &ChainRef) -> bool {
        self.beside.get(chain).is_some_and(|b| b.end.is_none())
    }

    /// The threads that run for tenants' chains.
    fn taken(&self) -> usize {
        let runs = |c: &&ChainRef| self.running(c) && !c.is_default();
        self.beside.keys().filter(runs).count()
    }

    /// The tenants' chains that asked for a thread and have none, with their turns.
    fn asking(&self) -> impl Iterator<Item = (u64, &ChainRef)> {
        let asking = |(c, b): (_, &Behind)| Some((b.turn?, c));
        let asking = self.behind.iter().filter_map(asking);
        asking.filter(|(_, c)| !c.is_default() && !self.running(c))
    }

    /// Whether a thread for `chain`, which asks for one, may start: whether one is free beside
    /// those for the chains that ask since before it.
    fn has_room(&self, chain: &ChainRef) -> bool {
        let own = self.behind.get(chain).and_then(|b| b.turn);
        let first = self.asking().filter(|(turn, _)| Some(*turn) < own);
        chain.is_default() || self.taken() + first.count() < THREADS
    }

    fn gives_way(&mut self, chain: &ChainRef) {
        self.behind.entry(chain.clone()).or_insert_with(|| Behind {
            since: Instant::now(),
            told: false,
            turn: None,
        });
    }

    /// `chain` asks for a thread.
    fn asks(&mut self, chain: &ChainRef) {
        let next = self.turns + 1;
        if let Some(b) = self.behind.get_mut(chain).filter(|b| b.turn.is_none()) {
            b.turn = Some(next);
            self.turns = next;
        }
    }
}

#[derive(Debug, Default)]
struct Shared {
    state: Mutex<State>,
    end: Condvar,
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// See the module's text. Its lock is held for no other lock and no call.
#[derive(Debug, Default)]
pub(crate) struct KeyWaits(Arc<Shared>);

/// How a pass opens what one chain owes.
pub(crate) struct Opener<'a, S, J> {
    pub(crate) sealing: &'a SealingSlot,
    pub(crate) signer: &'a DetachedSigner,
    pub(crate) chain: &'a ChainRef,
    pub(crate) term: Term,
    pub(crate) pass: u64,
    pub(crate) reads: &'a mut S,
    pub(crate) stop: &'a dyn Fn() -> bool,
    /// What a thread beside the passes has of the store.
    pub(crate) beside: J,
}

/// What a thread beside the passes has of the store.
pub(crate) trait Job: Send + 'static {
    /// Run `opening` for one target, with reads of its own.
    fn open(&self, opening: &Opening, target: (u64, &str)) -> Result<(), NotOpened>;
    /// Wake the signer.
    fn wake(&self);
}

fn link(target: &Target) -> (u64, &str) {
    (target.seq, &target.head_hash)
}

impl KeyWaits {
    /// Open the entries under each of `targets`, in seq order, with the keys in memory, or have
    /// them opened beside the passes. Only what is opened is left in `targets`, with what a thread
    /// opened for an earlier pass when the chain waits on or fails.
    ///
    /// # Errors
    ///
    /// As [`SealingSlot::open_through`], from this call or from the thread that ended.
    pub(crate) fn open<S: Reads, J: Job>(
        &self,
        opener: Opener<'_, S, J>,
        targets: &mut Vec<Target>,
    ) -> Result<Opened, NotOpened> {
        let Opener {
            sealing,
            signer,
            chain,
            term,
            pass,
            reads,
            stop,
            beside,
        } = opener;
        if self.0.state().running(chain) {
            targets.clear();
            self.gives_way(chain);
            return Ok(Opened::GivesWay { answered: None });
        }
        let (before, mut end) = match self.take_end(chain, term) {
            Some((before, end)) => (Some(before), end),
            None => (None, End::none()),
        };
        if sealing.sealer(chain).is_none() {
            // As with no mark of an earlier run: what is sealed is not signed.
            end.opened.clear();
        }
        let mut left = None;
        for (i, target) in targets.iter().enumerate() {
            if end.opened.contains(target) {
                continue;
            }
            match sealing.open_from_memory(signer, chain, link(target), reads, stop) {
                Ok(None) => {}
                Ok(Some(opening)) => {
                    left = Some((i, end.stopped.take().map_or(Ok(opening), Err)));
                    break;
                }
                Err(e) => {
                    left = Some((i, Err(e)));
                    break;
                }
            }
        }
        let Some((at, opening)) = left else {
            self.goes_on(chain);
            return Ok(Opened::All);
        };
        let rest = targets.split_off(at);
        let answered = before.filter(|_| !end.opened.is_empty());
        if !end.opened.is_empty() {
            // One that was pruned meanwhile is covered by the prune's checkpoint.
            let mut kept = reads.read(|tx| {
                let mut kept = Vec::with_capacity(end.opened.len());
                for target in &end.opened {
                    if tx.entry(target.seq)?.is_some() {
                        kept.push(target.clone());
                    }
                }
                Ok(kept)
            })?;
            targets.append(&mut kept);
        }
        targets.sort_by_key(|t| t.seq);
        targets.dedup();
        let opening = opening?;
        self.start(chain, term, pass, opening, rest, beside);
        Ok(Opened::GivesWay { answered })
    }

    fn gives_way(&self, chain: &ChainRef) {
        self.0.state().gives_way(chain);
    }

    /// How the thread of `chain` ended, once, and the pass that started it: one of another term
    /// says nothing. While the store closes a failure is kept, so that every later pass has the
    /// same answer.
    fn take_end(&self, chain: &ChainRef, term: Term) -> Option<(u64, End)> {
        let mut st = self.0.state();
        let beside = st.beside.remove(chain)?;
        if beside.term != term {
            return None;
        }
        let (pass, end) = (beside.pass, beside.end?);
        if let (true, Some(e)) = (st.closing, &end.stopped) {
            let kept = End {
                opened: Vec::new(),
                stopped: Some(copy_of(e)),
            };
            let end = Some(kept);
            st.beside.insert(chain.clone(), Beside { term, pass, end });
        }
        Some((pass, end))
    }

    /// Start the thread of `chain`, for `targets`, when there is room for one.
    fn start(
        &self,
        chain: &ChainRef,
        term: Term,
        pass: u64,
        opening: Opening,
        targets: Vec<Target>,
        job: impl Job,
    ) {
        {
            let mut st = self.0.state();
            st.gives_way(chain);
            st.failed.retain(|_, at| at.elapsed() < PAUSE);
            // A store that closes tries each chain once more.
            if st.failed.contains_key(chain) && !st.closing {
                return;
            }
            st.asks(chain);
            if !st.has_room(chain) {
                return;
            }
            let end = None;
            st.beside.insert(chain.clone(), Beside { term, pass, end });
        }
        let (shared, of) = (Arc::clone(&self.0), chain.clone());
        let spawned = std::thread::Builder::new()
            .name("attenuo-audit-opener".into())
            .spawn(move || {
                let run = std::panic::AssertUnwindSafe(|| run(&job, &opening, targets));
                let end = std::panic::catch_unwind(run).unwrap_or_else(|_| {
                    End::failed("the opening of sealed audit entries panicked")
                });
                ended(&shared, &of, end);
                job.wake();
            });
        if let Err(e) = spawned {
            let why = format!("no thread to open sealed audit entries on: {e}");
            ended(&self.0, chain, End::failed(why));
        }
    }

    /// The tenants whose chains have a thread now.
    pub(crate) fn running(&self) -> BTreeSet<TenantId> {
        let st = self.0.state();
        let running = st.beside.keys().filter(|c| st.running(c));
        running.filter_map(|c| c.tenant().cloned()).collect()
    }

    /// A pass read that the tenants' chains `owed`, and no other of them, owe a checkpoint: what
    /// is known of the others is dropped.
    pub(crate) fn owed(&self, owed: &BTreeSet<TenantId>) {
        let is_owed = |c: &ChainRef| c.tenant().is_none_or(|t| owed.contains(t));
        let gone: Vec<ChainRef> = {
            let mut st = self.0.state();
            st.beside.retain(|c, b| b.end.is_none() || is_owed(c));
            st.behind.keys().filter(|c| !is_owed(c)).cloned().collect()
        };
        for chain in gone {
            self.answered(&chain, Answer::Signed);
        }
        for chain in self.running().intersection(owed).map(ChainRef::of) {
            self.gives_way(&chain);
        }
    }

    /// A pass answered for `chain`.
    pub(crate) fn answered(&self, chain: &ChainRef, answer: Answer) {
        let mut st = self.0.state();
        if st.running(chain) {
            // The answer says nothing of the keys that the thread asks for.
            return;
        }
        if !st.closing {
            st.beside.remove(chain);
        }
        if answer == Answer::NoKeys {
            st.gives_way(chain);
        }
        if answer == Answer::Failed {
            // It is named for its keys only when they are asked for again.
            st.behind.retain(|c, b| c != chain || b.told);
        }
        let mut late = false;
        if let Some(b) = st.behind.get_mut(chain) {
            b.turn = None;
            late = answer == Answer::NoKeys && !b.told;
            b.told |= late;
        }
        drop(st);
        if late {
            tell(chain);
        }
        if answer == Answer::Signed {
            self.goes_on(chain);
        }
    }

    /// `chain` waited for its keys, and had them.
    fn goes_on(&self, chain: &ChainRef) {
        let was = self.0.state().behind.remove(chain);
        if was.is_some_and(|b| b.told) {
            tell_again(chain);
        }
    }

    /// The chain `chain` waits on, but a part of what it waited for is signed.
    pub(crate) fn signed_in_part(&self, chain: &ChainRef) {
        let mut st = self.0.state();
        st.gives_way(chain);
        let Some(b) = st.behind.get_mut(chain) else {
            return;
        };
        b.since = Instant::now();
        let told = std::mem::take(&mut b.told);
        drop(st);
        if told {
            tell_again(chain);
        }
    }

    /// The chains a pass serves: before those `chosen`, in turn, the ones of `owed` that asked
    /// first for the threads that are free. They come beside what a pass serves at most.
    pub(crate) fn with_first(
        &self,
        owed: &BTreeSet<TenantId>,
        chosen: Vec<TenantId>,
    ) -> Vec<TenantId> {
        let st = self.0.state();
        let mut asking: Vec<_> = st.asking().collect();
        asking.sort_unstable();
        let first = asking.into_iter().filter_map(|(_, c)| c.tenant());
        let first = first.filter(|t| owed.contains(t));
        let mut serves: Vec<TenantId> = first.take(THREADS - st.taken()).cloned().collect();
        let others = chosen.into_iter().filter(|t| !serves.contains(t));
        let others: Vec<TenantId> = others.collect();
        serves.extend(others);
        serves
    }

    /// Name every chain in the log that has waited for `after` now.
    pub(crate) fn tell_late(&self, after: Duration) {
        let mut late = Vec::new();
        for (chain, b) in &mut self.0.state().behind {
            if !b.told && b.since.elapsed() >= after {
                b.told = true;
                late.push(chain.clone());
            }
        }
        late.iter().for_each(tell);
    }

    /// Whether a chain waits for its keys, or could not have them when it was last tried.
    pub(crate) fn any(&self) -> bool {
        let st = self.0.state();
        !st.behind.is_empty() || st.beside.values().any(|b| b.end.is_none())
    }

    /// Whether the chain of one of `tenants`, or the default chain when there is none, waits for its
    /// keys now.
    pub(crate) fn waits(&self, tenants: &[TenantId]) -> bool {
        let st = self.0.state();
        let own: Vec<ChainRef> = tenants.iter().map(ChainRef::of).collect();
        let default = [ChainRef::default_chain()];
        let chains = if own.is_empty() { &default[..] } else { &own };
        chains
            .iter()
            .any(|c| st.beside.get(c).is_some_and(|b| b.end.is_none()))
    }

    /// Whether the log names a chain that waits.
    pub(crate) fn any_told(&self) -> bool {
        self.0.state().behind.values().any(|b| b.told)
    }

    /// This node does not lead (any more): what is known of the chains is of a term that ended.
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub(crate) fn term_ended(&self) {
        let mut st = self.0.state();
        st.beside.retain(|_, b| b.end.is_none());
        st.behind.clear();
        st.failed.clear();
    }

    /// The store closes: run `pass` until no chain waits any more or `deadline` has passed, once
    /// more for every thread that ended since the last run began.
    pub(crate) fn close(&self, deadline: Instant, mut pass: impl FnMut()) {
        self.0.state().closing = true;
        loop {
            let seen = self.0.state().ended;
            pass();
            let mut st = self.0.state();
            while st.ended == seen {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() || st.beside.values().all(|b| b.end.is_some()) {
                    return;
                }
                let waited = self.0.end.wait_timeout(st, left);
                st = waited.unwrap_or_else(PoisonError::into_inner).0;
            }
        }
    }
}

impl End {
    fn none() -> Self {
        Self {
            opened: Vec::new(),
            stopped: None,
        }
    }

    fn failed(why: impl Into<String>) -> Self {
        Self {
            stopped: Some(AuditError::Storage(why.into()).into()),
            ..Self::none()
        }
    }
}

/// Open `targets` one after another, as far as they open.
fn run(job: &impl Job, opening: &Opening, targets: Vec<Target>) -> End {
    let mut end = End::none();
    for target in targets {
        if let Err(e) = job.open(opening, link(&target)) {
            end.stopped = Some(e);
            break;
        }
        end.opened.push(target);
    }
    end
}

/// The thread of `chain` ended with `end`.
fn ended(shared: &Shared, chain: &ChainRef, end: End) {
    let mut st = shared.state();
    if end.stopped.is_some() {
        st.failed.insert(chain.clone(), Instant::now());
    }
    if let Some(b) = st.beside.get_mut(chain) {
        b.end = Some(end);
    }
    if let Some(b) = st.behind.get_mut(chain) {
        b.turn = None;
    }
    st.ended += 1;
    drop(st);
    shared.end.notify_all();
}

fn copy_of(e: &NotOpened) -> NotOpened {
    match e {
        NotOpened::Refused { seq, why } => NotOpened::Refused { seq: *seq, why },
        NotOpened::Failed(e) => NotOpened::Failed(copy_error(e)),
    }
}

fn name(chain: &ChainRef) -> &str {
    chain.tenant().map_or(DEFAULT_TENANT, TenantId::as_str)
}

fn tell(chain: &ChainRef) {
    tracing::error!(
        tenant = name(chain),
        "attenuo-audit: this tenant's audit chain waits for its encryption keys: no checkpoint of \
         it is signed until they can be had, and it stops taking records at its bound of unsigned \
         entries. The chains of the other tenants are signed meanwhile"
    );
}

fn tell_again(chain: &ChainRef) {
    tracing::warn!(
        tenant = name(chain),
        "attenuo-audit: this tenant's audit chain no longer waits for its encryption keys"
    );
}

#[cfg(all(test, feature = "testing"))]
mod tests;

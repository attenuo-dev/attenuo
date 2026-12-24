//! The threads that call the module, and what each does next.
//!
//! A call blocks, and one that hangs cannot be stopped from outside. So each runs on a thread
//! of a small pool, and whoever asked for it waits no longer than its time. A call that is not
//! back by then is given up: its answer, when it comes, goes nowhere, and its thread is counted
//! as lost ([`super::lost`]) until it does come back, when it works again. Meanwhile another
//! thread takes its place, as long as fewer than [`MAX_LOST`] are lost to the module: across
//! every pool of the process, so that keys reloads do not collect hung threads. When there is
//! no thread left to ask, a call fails at once.
//!
//! [`MAX_LOST`] is where no new thread is started, and not the most that can be lost: the calls
//! under way when the eighth is lost can hang too. So at most 7 threads and those that all pools
//! have at that time are lost, the threads of dropped pools that still close included. A pool
//! has at most one thread for each session and [`MAX_OPENING`] more.
//!
//! What a call works with is a session, and a session is opened **between** the calls and never
//! inside one: it takes many times as long as a signature. A thread that has nothing better to
//! do tests a session that is doubted, or opens one that is missing
//! ([`super::sessions`] says which), while the other threads sign. That is no call of anybody's,
//! so it has bounds of its own: a test the time of a signature, an opening [`OPEN_LIMIT`]. What
//! takes longer counts as a hang.
//!
//! A call takes a good session. When there is none it waits for the test of one or for a new
//! one, until only the time is left that a signature needs ([`time_needed`]) and a tenth of its
//! time more; then it takes whatever session there is. When a session cannot be opened and no
//! other may work, the calls that wait are told why at once. When the opening was refused and no
//! call waited, or another session could still work, the next call is told as soon as none can.
//! While one that is busy may still work they wait, and the next is opened
//! [`super::sessions::RETRY_PAUSE`] later.
//!
//! An HSM that is slow is not one that hangs. When more is asked for than it signs, calls wait,
//! and one that has waited until too little of its time is left is not made: it would be given
//! up while the HSM works on it, and a thread that is fine would count as lost. Whoever asked is
//! told that the HSM is behind. A call that nobody waits for any more is never made.
//!
//! The audit log's calls are taken before the tokens', and with two or more sessions the tokens'
//! calls leave one session and one thread to it. When only one session works, tokens use it
//! too, and the audit log's call is the next one on it; but not after another session hung, for
//! as long as a new one is about to take its place. No session is opened by the last thread
//! that is there while a session could sign on it.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant};

use attenuo_token::{SignatureClass, SignerError, SignerErrorKind};

use super::fault::error;
use super::lost::{Lost, Recount, MAX_LOST};
use super::sessions::{Kept, NotOpened, Sessions, Went, MAX_OPENING};
use crate::external_signer::core::LOG_TARGET;
use crate::forwarded::Throttle;

/// Most calls that wait for a thread, for the tokens and for the rest alike. More than this
/// means that the HSM is far behind.
pub(super) const MAX_WAITING: usize = 256;
/// How many of the last calls [`time_needed`] looks at.
const RECENT: usize = 16;
/// The longest that opening a session may take, the login and its test signature included, and
/// closing one. What takes longer counts as a hang. It is what a start gives its first session,
/// so an HSM that needs more could not have started this server.
pub(super) const OPEN_LIMIT: Duration = Duration::from_secs(5);

/// The failure to open a session that has a line of its own in the log, and so a throttle of its
/// own: the lines of the kind come before it, while other sessions still sign.
const KEY_REPLACED: &str = "key_replaced";

/// How much of its time a call that waited must have left to be made: twice what the slowest of
/// the last calls took, so that an HSM that signs in 2 ms and one that needs 200 ms are both
/// asked as late as is safe. At least a tenth of `timeout`, since a thread may be woken late, and
/// at most three quarters of it, so that one that waited a little is made however slow the last
/// ones were. A call that did not wait is made whatever is left of its time: nothing here can
/// give it more, and only its caller knows why it has less.
fn time_needed(slowest: Duration, timeout: Duration) -> Duration {
    (slowest * 2).clamp(timeout / 10, timeout / 4 * 3)
}

/// What a pool asks of the module by itself.
pub(super) trait Opener<S>: Send + Sync + 'static {
    /// A new session that is logged in and has the key, by `by`.
    fn open(&self, by: Instant) -> Result<S, NotOpened>;
    /// Have a `session` make a test signature.
    fn test(&self, session: &mut S) -> Result<(), NotOpened>;
}

/// What a call is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Work {
    /// The first session of a signer, its login and its key. It is taken with the audit log's
    /// calls and made however little time is left.
    Start,
    /// A signature.
    Sign(SignatureClass),
}

impl Work {
    fn is_token(self) -> bool {
        self == Self::Sign(SignatureClass::Token)
    }
}

/// Hands an answer to whoever asked for it.
pub(super) type Deliver = Box<dyn FnOnce()>;
type SignJob<S> = dyn FnOnce(Result<&mut S, Refused>) -> (Went, Deliver) + Send;
type StartJob<S> = dyn FnOnce(Result<(), Refused>) -> (Option<S>, Deliver) + Send;

/// A call. It is told why when it is not made, and returns what hands its answer over, which
/// runs only when the call was not given up.
pub(super) enum Job<S> {
    /// A signature with a session.
    Sign(SignatureClass, Box<SignJob<S>>),
    /// What makes the first session.
    Start(Box<StartJob<S>>),
}

impl<S> Job<S> {
    fn work(&self) -> Work {
        match self {
            Self::Sign(class, _) => Work::Sign(*class),
            Self::Start(_) => Work::Start,
        }
    }
}

/// Why a call was not made.
#[derive(Debug, Clone)]
pub(super) enum Refused {
    /// Every thread it could have is lost to the module, and no new one may be started.
    AllLost,
    /// It waited for a session until too little of its time was left.
    Behind {
        waited: Duration,
        left: Duration,
        needed: Duration,
    },
    /// While it waited there was no session that works.
    NoSession {
        waited: Duration,
        /// One is being opened.
        opening: bool,
    },
    /// No session could be opened, for this reason.
    NotOpened(SignerError),
    /// [`MAX_WAITING`] calls wait already.
    Full,
    /// No thread could be started.
    NoThread(Arc<std::io::Error>),
}

/// What became of a call that was given up.
#[derive(Debug)]
pub(super) enum GivenUp {
    /// It was under way, and its thread is lost.
    UnderWay,
    /// It was not made.
    NotMade(Refused),
    /// It had ended: its answer is there.
    Ended,
}

struct Waiting<S> {
    id: u64,
    since: Instant,
    /// There was no session for it at once, or another call took it.
    waited: bool,
    /// While it waited there was no good session at all.
    without: bool,
    /// When whoever asked stops waiting.
    by: Instant,
    job: Job<S>,
}

struct UnderWay {
    work: Work,
    since: Instant,
    /// Its session.
    nth: Option<u64>,
}

/// What a thread does that nobody waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Chore {
    Open,
    /// The test of the session `nth`.
    Test(u64),
    /// Closing a session that is of no more use.
    Close,
    /// Closing one so that the next logs in.
    Reset,
}

impl Chore {
    fn limit(self, timeout: Duration) -> Duration {
        match self {
            Self::Test(_) => timeout,
            _ => OPEN_LIMIT,
        }
    }
}

struct State<S> {
    /// The calls that wait: the audit log's and a start's, and the tokens'.
    first: VecDeque<Waiting<S>>,
    tokens: VecDeque<Waiting<S>>,
    /// The calls under way that somebody waits for.
    running: HashMap<u64, UnderWay>,
    /// What is done between the calls, and when each counts as a hang.
    chores: HashMap<u64, (Chore, Instant)>,
    /// The calls that are not made, still to be told.
    refused: Vec<(Job<S>, Refused)>,
    sessions: Sessions<S>,
    /// How long the last signatures took.
    recent: VecDeque<Duration>,
    /// Which failures to open a session were logged of late: by their kind, and apart from those
    /// [`KEY_REPLACED`].
    said: BTreeMap<&'static str, Throttle>,
    /// Threads that wait for something to do or look for it next: one that was just started, or
    /// that hands over an answer, is there for the next call, and no other is started for it.
    idle: usize,
    /// Threads that are not lost.
    live: usize,
    next: u64,
    closed: bool,
}

impl<S> State<S> {
    fn line(&mut self, work: Work) -> &mut VecDeque<Waiting<S>> {
        if work.is_token() {
            &mut self.tokens
        } else {
            &mut self.first
        }
    }

    fn id(&mut self) -> u64 {
        self.next += 1;
        self.next
    }

    /// The call `id` is over, or given up: what it was, and how long it took is kept in mind.
    fn ended(&mut self, id: u64) -> Option<UnderWay> {
        let call = self.running.remove(&id)?;
        if call.work != Work::Start {
            self.recent.truncate(RECENT - 1);
            self.recent.push_front(call.since.elapsed());
        }
        Some(call)
    }

    fn needed(&self, timeout: Duration) -> Duration {
        let slowest = self.recent.iter().max().copied().unwrap_or_default();
        time_needed(slowest, timeout)
    }

    /// Why `call`, which waits no longer or may not be made, was not made.
    fn not_made(&self, call: &Waiting<S>, now: Instant, timeout: Duration) -> Refused {
        let waited = now.saturating_duration_since(call.since);
        if call.without || !self.sessions.any_good() {
            let opening = self.sessions.is_opening();
            return Refused::NoSession { waited, opening };
        }
        Refused::Behind {
            waited,
            left: call.by.saturating_duration_since(now),
            needed: self.needed(timeout),
        }
    }

    /// Every call that waits is told `why` no session could be opened.
    fn refuse_all(&mut self, why: &SignerError) {
        let all = self.first.drain(..).chain(self.tokens.drain(..));
        let before = self.refused.len();
        let refused = |call: Waiting<S>| (call.job, Refused::NotOpened(why.clone()));
        self.refused.extend(all.map(refused));
        if self.refused.len() > before {
            self.sessions.is_told();
        }
    }
}

struct Shared<S> {
    /// Its number among the pools of the module.
    id: usize,
    state: Mutex<State<S>>,
    /// There may be something to do, or the pool is closed.
    changed: Condvar,
    opener: Box<dyn Opener<S>>,
    /// Most sessions.
    most: usize,
    /// The time a call has when it does not wait.
    timeout: Duration,
    lost: Arc<Lost>,
}

/// A pool with at most `most` sessions. Dropping it closes them, each once its call is back.
pub(super) struct Pool<S: Send + 'static>(Arc<Shared<S>>);

/// A call that was taken. Dropping it gives the call up, unless it has ended.
pub(super) struct Ticket<S: Send + 'static> {
    shared: Arc<Shared<S>>,
    id: u64,
    work: Work,
}

/// What a thread does next.
enum Next<S> {
    Make(u64, Job<S>, Option<Kept<S>>),
    Refuse(Job<S>, Refused),
    Test(u64, Kept<S>),
    Open(u64),
    Reset(u64, S),
    /// A session of a pool that was dropped is closed.
    Shut(S),
    End,
    /// Nothing, until something changes or it is so late.
    Wait(Option<Instant>),
}

/// What a thread has in hand after a call.
enum Made<S> {
    Signed(Kept<S>, Went),
    First(S),
}

/// Tell whoever asked for `job` that it is not made. Never with the state locked.
fn refuse<S>(job: Job<S>, why: Refused) {
    let _ = catch_unwind(AssertUnwindSafe(|| match job {
        Job::Sign(_, job) => job(Err(why)).1(),
        Job::Start(job) => job(Err(why)).1(),
    }));
}

/// Close a session, or what else calls the module when it is dropped.
fn close<T>(it: T) {
    let _ = catch_unwind(AssertUnwindSafe(move || drop(it)));
}

/// Ask the module something with `it`. When that panics, the module's answer broke a rule of
/// `cryptoki`'s: then `it` is not to be trusted, and is closed here, apart from the panic,
/// since a second one while the first unwinds would end the process.
fn with<T, R>(mut it: T, ask: impl FnOnce(&mut T) -> R) -> Option<(T, R)> {
    match catch_unwind(AssertUnwindSafe(|| ask(&mut it))) {
        Ok(answer) => Some((it, answer)),
        Err(_) => {
            close(it);
            None
        }
    }
}

impl<S: Send + 'static> Pool<S> {
    /// A pool whose sessions `opener` opens, for calls that have `timeout` each. No thread is
    /// started yet, and there is no session before the first [`Work::Start`].
    pub(super) fn new(
        most: usize,
        timeout: Duration,
        lost: Arc<Lost>,
        opener: impl Opener<S>,
    ) -> Self {
        let shared = Arc::new(Shared {
            id: lost.next_pool(),
            state: Mutex::new(State {
                first: VecDeque::new(),
                tokens: VecDeque::new(),
                running: HashMap::new(),
                chores: HashMap::new(),
                refused: Vec::new(),
                sessions: Sessions::new(most),
                recent: VecDeque::new(),
                said: BTreeMap::new(),
                idle: 0,
                live: 0,
                next: 0,
                closed: false,
            }),
            changed: Condvar::new(),
            opener: Box::new(opener),
            most,
            timeout,
            lost,
        });
        let this: Weak<Shared<S>> = Arc::downgrade(&shared);
        shared.lost.join(this);
        Self(shared)
    }

    /// Have `job` run on one of the threads for somebody who waits until `by`. When it cannot be
    /// made after all, `job` is told why.
    ///
    /// # Errors
    ///
    /// [`Refused`], when that is known now. The job is dropped.
    pub(super) fn submit(&self, by: Instant, job: Job<S>) -> Result<Ticket<S>, Refused> {
        let shared = &self.0;
        let work = job.work();
        let mut state = shared.state();
        if state.line(work).len() >= MAX_WAITING {
            return Err(Refused::Full);
        }
        let id = state.id();
        state.line(work).push_back(Waiting {
            id,
            since: Instant::now(),
            waited: false,
            without: false,
            by,
            job,
        });
        let started = shared.staff(&mut state);
        if !shared.has_thread(&state, work) {
            let _job = state.line(work).pop_back();
            drop(state);
            return Err(started
                .err()
                .map_or(Refused::AllLost, |e| Refused::NoThread(Arc::new(e))));
        }
        shared.note_who_waits(&mut state);
        drop(state);
        shared.changed.notify_all();
        Ok(Ticket {
            shared: Arc::clone(shared),
            id,
            work,
        })
    }
}

impl<S: Send + 'static> Pool<S> {
    /// The PIN that the last opening was refused for is another one now: a session may be opened
    /// at once ([`Sessions::may_open_now`]).
    pub(super) fn may_open_now(&self) {
        self.0.state().sessions.may_open_now();
        self.0.changed.notify_all();
    }
}

#[cfg(test)]
impl<S: Send + 'static> Pool<S> {
    /// How many threads it has that are not lost.
    pub(super) fn threads(&self) -> usize {
        self.0.state().live
    }

    /// How many calls wait for a session.
    pub(super) fn waiting(&self) -> usize {
        let state = self.0.state();
        state.first.len() + state.tokens.len()
    }

    /// Nothing is under way, and nothing is to be done for the sessions.
    pub(super) fn is_quiet(&self) -> bool {
        let mut state = self.0.state();
        let quiet = state.running.is_empty() && state.chores.is_empty();
        quiet && state.sessions.is_quiet()
    }

    /// What is done between the calls has taken too long by now.
    pub(super) fn chores_are_late(&self) {
        let mut state = self.0.state();
        let now = Instant::now();
        for (id, (_, late)) in &mut state.chores {
            *late = now;
            self.0.lost.begins(self.0.id, *id, now);
        }
        drop(state);
        self.0.changed.notify_all();
    }

    /// Take away every session that nobody uses.
    pub(super) fn without_sessions(&self) -> Vec<S> {
        let mut state = self.0.state();
        std::iter::from_fn(|| state.sessions.any()).collect()
    }
}

impl<S: Send + 'static> Drop for Pool<S> {
    fn drop(&mut self) {
        let mut state = self.0.state();
        state.closed = true;
        let waiting = (
            std::mem::take(&mut state.first),
            std::mem::take(&mut state.tokens),
            std::mem::take(&mut state.refused),
        );
        drop(state);
        drop(waiting);
        self.0.changed.notify_all();
    }
}

impl<S: Send + 'static> Ticket<S> {
    /// Stop waiting for the call, and say what became of it.
    pub(super) fn give_up(self) -> GivenUp {
        self.end()
    }

    fn end(&self) -> GivenUp {
        let shared = &self.shared;
        let mut state = shared.state();
        let Some(call) = state.ended(self.id) else {
            let line = state.line(self.work);
            let at = line.iter().position(|call| call.id == self.id);
            let Some(call) = at.and_then(|at| line.remove(at)) else {
                return GivenUp::Ended;
            };
            // Threads can be lost without a word: sessions that take too long to close.
            let why = if shared.has_thread(&state, self.work) {
                state.not_made(&call, Instant::now(), shared.timeout)
            } else {
                Refused::AllLost
            };
            drop(state);
            return GivenUp::NotMade(why);
        };
        if let Some(nth) = call.nth {
            state.sessions.lost(nth, false);
        }
        state.live -= 1;
        shared.lost.gave_up();
        drop(state);
        shared.warn_of_a_hang("a call into the module did not come back in time");
        shared.lost.tell();
        GivenUp::UnderWay
    }
}

impl<S: Send + 'static> Drop for Ticket<S> {
    fn drop(&mut self) {
        self.end();
    }
}

impl<S: Send + 'static> Shared<S> {
    fn state(&self) -> MutexGuard<'_, State<S>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn warn_of_a_hang(&self, what: &str) {
        tracing::warn!(
            target: LOG_TARGET,
            lost = self.lost.count(),
            no_new_thread_at = MAX_LOST,
            "[issuer.pkcs11]: {what}; it is given up, and its thread is lost until it does"
        );
    }

    /// Whether a thread will ever take a call of `work`. A pool of one session has no thread to
    /// keep from the tokens.
    fn has_thread(&self, state: &State<S>, work: Work) -> bool {
        let kept = usize::from(work.is_token() && self.most > 1);
        state.live > kept || (self.lost.room() && state.live > 0)
    }

    /// How many of the tokens' calls may be taken now.
    fn token_places(&self, state: &mut State<S>, now: Instant) -> usize {
        let comes = state.sessions.is_opening() || self.wants_session(state, now);
        let mut most = state.sessions.for_tokens(comes);
        if !self.lost.room() && self.most > 1 {
            most = most.min(state.live.saturating_sub(1));
        }
        let running = state.running.values().filter(|c| c.work.is_token()).count();
        most.saturating_sub(running)
    }

    /// Whether a thread that looks for something to do is to open a session.
    fn wants_session(&self, state: &mut State<S>, now: Instant) -> bool {
        let waiting = state.first.len() + state.tokens.len();
        let signing = state.running.len();
        state.sessions.wants_one(signing, waiting, now)
            // The last thread is there for the sessions there are.
            && (self.lost.room() || state.idle > 1 || !state.sessions.any_usable_and_idle())
    }

    /// Start a thread when none is free, there is something to do or to look after, there is a
    /// place, and not too many are lost. That thread has another one started when it takes
    /// something and there is more.
    fn staff(self: &Arc<Self>, state: &mut State<S>) -> std::io::Result<()> {
        let nothing = state.first.is_empty()
            && state.tokens.is_empty()
            && state.refused.is_empty()
            && state.chores.is_empty()
            && state.sessions.to_test().is_none()
            && !state.sessions.any_to_reset()
            && !self.wants_session(state, Instant::now());
        if nothing
            || state.closed
            || state.idle > 0
            || state.live >= self.most + MAX_OPENING
            || !self.lost.room()
        {
            return Ok(());
        }
        let shared = Arc::clone(self);
        std::thread::Builder::new()
            .name("attenuo-pkcs11".into())
            .spawn(move || shared.work())?;
        state.live += 1;
        state.idle += 1;
        Ok(())
    }

    /// As [`Self::staff`], where nobody can be told that it failed.
    fn staff_or_warn(self: &Arc<Self>, state: &mut State<S>) {
        if let Err(e) = self.staff(state) {
            tracing::warn!(
                target: LOG_TARGET,
                error = %e,
                "[issuer.pkcs11]: no more threads could be started to ask the HSM"
            );
        }
    }

    /// Mark the calls that have no session at once, since there are more of them than good
    /// sessions that nobody uses, or than tokens may have.
    fn note_who_waits(&self, state: &mut State<S>) {
        let good = state.sessions.any_good();
        let mut free = state.sessions.good_and_idle();
        if !self.lost.room() {
            free = free.min(state.idle);
        }
        let for_tokens = free.saturating_sub(state.first.len());
        let for_tokens = self.token_places(state, Instant::now()).min(for_tokens);
        let first = state.first.iter_mut().skip(free);
        for call in first.chain(state.tokens.iter_mut().skip(for_tokens)) {
            call.waited = true;
            call.without |= !good;
        }
    }

    /// Mark all the calls that wait: a thread that could take one did not.
    fn all_wait(state: &mut State<S>) {
        let good = state.sessions.any_good();
        for call in state.first.iter_mut().chain(&mut state.tokens) {
            call.waited = true;
            call.without |= !good;
        }
    }

    /// When `call` stops waiting for a good session and takes any.
    fn at_last(&self, state: &State<S>, call: &Waiting<S>) -> Instant {
        let left = state.needed(self.timeout) + self.timeout / 10;
        call.by.checked_sub(left).unwrap_or(call.since)
    }

    /// The first call of a line that can be made or refused now, taken out of it.
    fn next_call(&self, state: &mut State<S>, work: Work, now: Instant) -> Option<Next<S>> {
        if work.is_token() && self.token_places(state, now) == 0 {
            return None;
        }
        let line = if work.is_token() {
            &state.tokens
        } else {
            &state.first
        };
        let found = line.iter().enumerate().find_map(|(at, call)| {
            if call.job.work() == Work::Start {
                return Some((at, None));
            }
            let session = state.sessions.pick(now >= self.at_last(state, call))?;
            Some((at, Some(session)))
        });
        let (at, session) = found?;
        let call = state.line(work).remove(at)?;
        if session.is_some() {
            let left = call.by.saturating_duration_since(now);
            // With nothing left, whoever asked is about to give it up.
            if left.is_zero() || (call.waited && left < state.needed(self.timeout)) {
                let why = state.not_made(&call, now, self.timeout);
                return Some(Next::Refuse(call.job, why));
            }
        }
        let kept = session.map(|at| state.sessions.take(at));
        let under_way = UnderWay {
            work: call.job.work(),
            since: now,
            nth: kept.as_ref().map(Kept::nth),
        };
        state.running.insert(call.id, under_way);
        Some(Next::Make(call.id, call.job, kept))
    }

    fn begin(&self, state: &mut State<S>, chore: Chore, now: Instant) -> u64 {
        let id = state.id();
        self.begin_as(state, id, chore, now);
        id
    }

    fn begin_as(&self, state: &mut State<S>, id: u64, chore: Chore, now: Instant) {
        let late = now + chore.limit(self.timeout);
        state.chores.insert(id, (chore, late));
        self.lost.begins(self.id, id, late);
    }

    /// Give up what is done between the calls and takes too long.
    fn sweep(&self, state: &mut State<S>, now: Instant) {
        let late = state.chores.iter().filter(|(_, (_, late))| *late <= now);
        let late: Vec<(u64, Chore)> = late.map(|(id, (chore, _))| (*id, *chore)).collect();
        if late.is_empty() {
            return;
        }
        for (id, chore) in late {
            state.chores.remove(&id);
            state.live -= 1;
            let what = match chore {
                Chore::Open => {
                    let e = error(
                        SignerErrorKind::Timeout,
                        format!(
                            "opening a session with the HSM took more than {} s",
                            OPEN_LIMIT.as_secs()
                        ),
                    );
                    self.not_opened(state, &e.into(), now);
                    "a session was not open in time"
                }
                Chore::Test(nth) => {
                    state.sessions.lost(nth, true);
                    "a test signature did not come back in time"
                }
                Chore::Reset => {
                    state.sessions.is_closed();
                    "a session was not closed in time"
                }
                Chore::Close => {
                    state.sessions.has_left();
                    "a session was not closed in time"
                }
            };
            self.warn_of_a_hang(what);
        }
        self.strand(state);
    }

    /// The calls that no thread will ever take are not made.
    fn strand(&self, state: &mut State<S>) {
        for work in [
            Work::Sign(SignatureClass::Audit),
            Work::Sign(SignatureClass::Token),
        ] {
            if !self.has_thread(state, work) {
                let calls = std::mem::take(state.line(work));
                let calls = calls.into_iter().map(|call| (call.job, Refused::AllLost));
                state.refused.extend(calls);
            }
        }
    }

    /// No session could be opened: when none may work, the calls that wait are told.
    fn not_opened(&self, state: &mut State<S>, why: &NotOpened, now: Instant) {
        if state.sessions.could_not_open(why, now) {
            state.refuse_all(&why.error);
        }
        let replaced =
            why.error.kind == SignerErrorKind::BadSignature && !state.sessions.any_good();
        let said = state.said.entry(if replaced {
            KEY_REPLACED
        } else {
            why.error.kind.label()
        });
        let Some(suppressed) = said.or_insert(Throttle::new()).warn() else {
            tracing::debug!(
                target: LOG_TARGET,
                error = %why.error.detail,
                "[issuer.pkcs11]: no new session with the HSM"
            );
            return;
        };
        if replaced {
            tracing::warn!(
                target: LOG_TARGET,
                suppressed,
                "[issuer.pkcs11]: no session with the HSM signs with the issuer's key, a new one \
                 included: the key in the token was probably replaced. Put it back, or list the \
                 new key's kid in expected_kids and reload the keys"
            );
        } else {
            tracing::warn!(
                target: LOG_TARGET,
                suppressed,
                error = %why.error.detail,
                "[issuer.pkcs11]: no new session with the HSM (suppressed: such failures not \
                 logged since the last line)"
            );
        }
    }

    /// What a thread that is free does now.
    fn next(&self, state: &mut State<S>) -> Next<S> {
        if state.closed {
            return state.sessions.any().map_or(Next::End, Next::Shut);
        }
        let now = Instant::now();
        self.sweep(state, now);
        if let Some(why) = state.sessions.refusal(now).cloned() {
            state.refuse_all(&why);
        }
        if let Some((job, why)) = state.refused.pop() {
            return Next::Refuse(job, why);
        }
        if let Some(call) = self.next_call(state, Work::Start, now) {
            return call;
        }
        if let Some(session) = state.sessions.next_to_reset() {
            return Next::Reset(self.begin(state, Chore::Reset, now), session);
        }
        let tests = |(chore, _): &(Chore, Instant)| matches!(chore, Chore::Test(_));
        if !state.chores.values().any(tests) {
            if let Some(at) = state.sessions.to_test() {
                let kept = state.sessions.take(at);
                let id = self.begin(state, Chore::Test(kept.nth()), now);
                return Next::Test(id, kept);
            }
        }
        let token = Work::Sign(SignatureClass::Token);
        if let Some(call) = self.next_call(state, token, now) {
            return call;
        }
        if self.wants_session(state, now) {
            state.sessions.begins_opening();
            return Next::Open(self.begin(state, Chore::Open, now));
        }
        Self::all_wait(state);
        let chores = state.chores.values().map(|(_, late)| *late).min();
        let calls = state.first.iter().chain(&state.tokens);
        let calls = calls.map(|call| self.at_last(state, call));
        // One that is past that time waits for a session to be free, whichever.
        let calls = calls.filter(|at| *at > now && state.sessions.any_idle());
        let waits = !(state.first.is_empty() && state.tokens.is_empty());
        let again = state.sessions.opens_again();
        let again = again.filter(|at| waits && *at > now);
        Next::Wait(calls.chain(chores).chain(again).min())
    }

    /// What a thread does until the pool closes or it is not needed any more.
    fn work(self: Arc<Self>) {
        let mut state = self.state();
        loop {
            let next = match self.next(&mut state) {
                Next::End => {
                    state.live -= 1;
                    state.idle -= 1;
                    return;
                }
                Next::Wait(until) => {
                    let left = until.map(|t| t.saturating_duration_since(Instant::now()));
                    state = match left {
                        None => self.changed.wait(state),
                        Some(left) => match self.changed.wait_timeout(state, left) {
                            Ok((state, _)) => Ok(state),
                            Err(e) => Err(PoisonError::new(e.into_inner().0)),
                        },
                    }
                    .unwrap_or_else(PoisonError::into_inner);
                    continue;
                }
                next => next,
            };
            state.idle -= 1;
            // Somebody else is there for the rest.
            self.staff_or_warn(&mut state);
            drop(state);
            if !self.run(next) {
                return;
            }
            state = self.state();
        }
    }

    /// Do `next`. Whether the thread, which is idle again then, goes on.
    fn run(self: &Arc<Self>, next: Next<S>) -> bool {
        match next {
            Next::Make(id, job, kept) => return self.make(id, job, kept),
            Next::Test(id, kept) => return self.test(id, kept),
            Next::Open(id) => return self.open(id),
            Next::Reset(id, session) => {
                close(session);
                let mut state = self.state();
                let in_time = state.chores.remove(&id).is_some();
                if in_time {
                    state.sessions.is_closed();
                }
                return self.over(state, id, in_time, None);
            }
            Next::Refuse(job, why) => refuse(job, why),
            Next::Shut(session) => {
                let close = move || drop(session);
                self.lost.while_closing(self.id, self.timeout, close);
            }
            Next::End | Next::Wait(_) => {}
        }
        self.state().idle += 1;
        true
    }

    /// The thread is free again: it, or another one, goes on.
    fn free(self: &Arc<Self>, mut state: MutexGuard<'_, State<S>>) {
        state.idle += 1;
        self.staff_or_warn(&mut state);
        drop(state);
        self.changed.notify_all();
    }

    /// Make a call. Whether the thread goes on.
    fn make(self: &Arc<Self>, id: u64, job: Job<S>, kept: Option<Kept<S>>) -> bool {
        let (made, deliver) = match (job, kept) {
            (Job::Sign(_, job), Some(kept)) => {
                let (kept, answer) = with(kept, |kept| job(Ok(&mut kept.session))).unzip();
                let (went, deliver) = answer.unzip();
                let made = kept.zip(went).map(|(kept, went)| Made::Signed(kept, went));
                (made, deliver)
            }
            (Job::Start(job), _) => {
                let answer = catch_unwind(AssertUnwindSafe(|| job(Ok(())))).ok();
                let (session, deliver) = answer.unzip();
                (session.flatten().map(Made::First), deliver)
            }
            // No signature is taken without a session.
            (Job::Sign(..), None) => (None, None),
        };
        let mut state = self.state();
        let call = state.ended(id);
        let late = call.is_none();
        let left = match made {
            Some(Made::Signed(kept, went)) if late => state.sessions.back(kept, went),
            Some(Made::Signed(kept, went)) => {
                state.sessions.signed(kept, went);
                None
            }
            Some(Made::First(session)) => {
                state.sessions.first(session);
                None
            }
            // It panicked, or there is no first session.
            None => {
                if let Some(nth) = call.and_then(|call| call.nth) {
                    state.sessions.lost(nth, false);
                }
                None
            }
        };
        if !late {
            self.free(state);
            // Without it, whoever waits is told by the closed channel.
            if let Some(deliver) = deliver {
                deliver();
            }
            return true;
        }
        // The call was given up while it ran: its answer goes nowhere.
        drop(state);
        close(left);
        self.lost.came_back();
        self.comes_back()
    }

    /// A thread that was lost is there again. Whether it has a place.
    fn comes_back(&self) -> bool {
        let mut state = self.state();
        let place = state.closed || state.live < self.most + MAX_OPENING;
        if place {
            state.live += 1;
            state.idle += 1;
        }
        drop(state);
        self.lost.tell();
        place
    }

    /// Have a session make a test signature. Whether the thread goes on.
    fn test(self: &Arc<Self>, id: u64, kept: Kept<S>) -> bool {
        let nth = kept.nth();
        let tested = with(kept, |kept| self.opener.test(&mut kept.session).is_ok());
        let mut state = self.state();
        let in_time = state.chores.remove(&id).is_some();
        let left = match tested {
            Some((kept, good)) if in_time => {
                state.sessions.tested(kept, good);
                None
            }
            Some((kept, good)) => {
                let went = if good { Went::Well } else { Went::ForGood };
                state.sessions.back(kept, went)
            }
            None => {
                state.sessions.lost(nth, in_time);
                None
            }
        };
        self.over(state, id, in_time, left)
    }

    /// Open a session. Whether the thread goes on.
    fn open(self: &Arc<Self>, id: u64) -> bool {
        let started = Instant::now();
        // The waits inside it (for another login) end a little sooner than it does.
        let by = started + OPEN_LIMIT / 10 * 9;
        let mut opened = self.open_and_test(by);
        if matches!(&opened, Err(why) if why.full) {
            let dead = {
                let mut state = self.state();
                let mine = state.chores.contains_key(&id);
                mine.then(|| state.sessions.take_dead()).flatten()
            };
            if let Some(dead) = dead {
                close(dead);
                opened = self.open_and_test(by);
            }
        }
        let mut state = self.state();
        let in_time = state.chores.remove(&id).is_some();
        let mut login_gone = false;
        let left = match opened {
            Ok((session, failures)) if in_time => {
                self.say_what_it_took(started.elapsed());
                state.sessions.opened(session, failures)
            }
            Ok((session, failures)) => state.sessions.opened_late(session, failures),
            Err(why) => {
                if in_time {
                    self.not_opened(&mut state, &why, Instant::now());
                    let lost = why.login_lost && !state.sessions.any_good();
                    login_gone = lost || state.sessions.is_resetting();
                }
                None
            }
        };
        let goes_on = self.over(state, id, in_time, left);
        if login_gone {
            self.lost.login_may_be_gone();
        }
        goes_on
    }

    /// Log how long opening a session took, as a warning when that is more than a signature may.
    fn say_what_it_took(&self, took: Duration) {
        let (ms, timeout_ms) = (took.as_millis(), self.timeout.as_millis());
        if took > self.timeout {
            tracing::warn!(
                target: LOG_TARGET,
                ms,
                timeout_ms,
                "[issuer.pkcs11]: opened a session with the HSM, which took longer than timeout_ms"
            );
        } else {
            tracing::info!(
                target: LOG_TARGET,
                ms,
                timeout_ms,
                "[issuer.pkcs11]: opened a session with the HSM"
            );
        }
    }

    /// A new session that made a test signature, and the failures there were when it began to.
    fn open_and_test(&self, by: Instant) -> Result<(S, u64), NotOpened> {
        let no_sense = || {
            NotOpened::from(error(
                SignerErrorKind::BadResponse,
                "the module's answer made no sense while a session was opened",
            ))
        };
        let opened = catch_unwind(AssertUnwindSafe(|| self.opener.open(by)));
        let session = opened.unwrap_or_else(|_| Err(no_sense()))?;
        let failures = self.state().sessions.failures();
        match with(session, |session| self.opener.test(session)) {
            None => Err(no_sense()),
            Some((session, Ok(()))) => Ok((session, failures)),
            Some((session, Err(why))) => {
                close(session);
                Err(why)
            }
        }
    }

    /// The chore `id` is over, `in_time` or not, and a session is `left` to close. Whether the
    /// thread goes on.
    fn over(
        self: &Arc<Self>,
        mut state: MutexGuard<'_, State<S>>,
        id: u64,
        in_time: bool,
        left: Option<S>,
    ) -> bool {
        if !in_time {
            drop(state);
            close(left);
            self.lost.ends(self.id, id);
            return self.comes_back();
        }
        let Some(left) = left else {
            self.lost.ends(self.id, id);
            self.free(state);
            return true;
        };
        self.begin_as(&mut state, id, Chore::Close, Instant::now());
        self.staff_or_warn(&mut state);
        drop(state);
        // The new session is there already.
        self.changed.notify_all();
        close(left);
        let mut state = self.state();
        let in_time = state.chores.remove(&id).is_some();
        if in_time {
            state.sessions.has_left();
        }
        self.over(state, id, in_time, None)
    }
}

impl<S: Send + 'static> Recount for Shared<S> {
    /// Start a thread when there is room for one, wake those that are free, and tell the calls
    /// that no thread will ever take.
    fn recount(self: Arc<Self>) {
        let mut state = self.state();
        self.staff_or_warn(&mut state);
        self.note_who_waits(&mut state);
        self.strand(&mut state);
        // There may be no thread that could tell them.
        let refused = std::mem::take(&mut state.refused);
        drop(state);
        self.changed.notify_all();
        for (job, why) in refused {
            refuse(job, why);
        }
    }

    fn login_may_be_gone(self: Arc<Self>) {
        let mut state = self.state();
        state.sessions.login_may_be_gone();
        self.staff_or_warn(&mut state);
        drop(state);
        self.changed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::super::fake::logged;
    use super::*;
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc::{channel, sync_channel, Receiver, RecvError, RecvTimeoutError, Sender};
    use SignatureClass::{Audit, Token};

    /// The time a call has: far more than any machine needs for one.
    const TIMEOUT: Duration = Duration::from_secs(60);

    /// The number of a session, which counts itself while it is open.
    struct Own(usize, Arc<AtomicUsize>);

    impl Drop for Own {
        fn drop(&mut self) {
            self.1.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// The module in place of a real one.
    #[derive(Default)]
    struct Fake {
        /// Sessions that are open.
        open: Arc<AtomicUsize>,
        /// Sessions that were opened.
        made: AtomicUsize,
        state: Mutex<FakeState>,
        changed: Condvar,
    }

    #[derive(Default)]
    struct FakeState {
        /// Opening and testing wait while this is set.
        held: bool,
        /// How many do.
        holding: usize,
        most_holding: usize,
        /// None can be opened, for this reason.
        fails: Option<NotOpened>,
        /// The HSM has no more to give than this.
        most_open: Option<usize>,
        panics: bool,
        /// These sessions fail their tests.
        bad: HashSet<usize>,
        /// Those that were tested, the new ones among them.
        tested: Vec<usize>,
    }

    impl Fake {
        fn state(&self) -> MutexGuard<'_, FakeState> {
            self.state.lock().unwrap_or_else(PoisonError::into_inner)
        }

        fn made(&self) -> usize {
            self.made.load(Ordering::SeqCst)
        }

        fn is_open(&self) -> usize {
            self.open.load(Ordering::SeqCst)
        }

        fn new_session(&self) -> Own {
            self.open.fetch_add(1, Ordering::SeqCst);
            Own(
                self.made.fetch_add(1, Ordering::SeqCst),
                Arc::clone(&self.open),
            )
        }

        fn hold(&self, held: bool) {
            self.state().held = held;
            self.changed.notify_all();
        }

        fn enter(&self) -> MutexGuard<'_, FakeState> {
            let mut state = self.state();
            state.holding += 1;
            state.most_holding = state.most_holding.max(state.holding);
            let mut state = self
                .changed
                .wait_while(state, |state| state.held)
                .unwrap_or_else(PoisonError::into_inner);
            state.holding -= 1;
            state
        }
    }

    impl Opener<Own> for Arc<Fake> {
        fn open(&self, _by: Instant) -> Result<Own, NotOpened> {
            let mut state = self.enter();
            if std::mem::take(&mut state.panics) {
                drop(state);
                panic!("odd answer");
            }
            if let Some(why) = &state.fails {
                return Err(why.clone());
            }
            if state.most_open.is_some_and(|most| self.is_open() >= most) {
                return Err(NotOpened {
                    full: true,
                    ..no(SignerErrorKind::Unavailable)
                });
            }
            Ok(self.new_session())
        }

        fn test(&self, own: &mut Own) -> Result<(), NotOpened> {
            let mut state = self.enter();
            state.tested.push(own.0);
            if state.bad.contains(&own.0) {
                return Err(no(SignerErrorKind::Unavailable));
            }
            Ok(())
        }
    }

    fn no(kind: SignerErrorKind) -> NotOpened {
        SignerError::new("test", kind, "no session").into()
    }

    struct Pooled {
        pool: Pool<Own>,
        lost: Arc<Lost>,
        fake: Arc<Fake>,
    }

    /// A pool without a session.
    fn empty_pool(most: usize, timeout: Duration, lost: &Arc<Lost>) -> Pooled {
        let fake = Arc::<Fake>::default();
        Pooled {
            pool: Pool::new(most, timeout, Arc::clone(lost), Arc::clone(&fake)),
            lost: Arc::clone(lost),
            fake,
        }
    }

    /// A pool with the sessions that a quiet one has: two, when it may have so many.
    fn pool(most: usize, lost: &Arc<Lost>) -> Pooled {
        let p = empty_pool(most, TIMEOUT, lost);
        p.start(TIMEOUT).unwrap().1.recv().unwrap();
        p.quiet(most.min(2));
        p
    }

    /// The number of the session that made a call, or why none did.
    type Answer = Receiver<Result<usize, Refused>>;
    /// A call: its ticket, its answer, and what lets it end, and how.
    type Asked = (Ticket<Own>, Answer, Sender<Went>);

    impl Pooled {
        fn start(&self, within: Duration) -> Result<(Ticket<Own>, Receiver<()>), Refused> {
            let (send, started) = sync_channel(1);
            let fake = Arc::clone(&self.fake);
            let job = move |go: Result<(), Refused>| -> (Option<Own>, Deliver) {
                let own = go.ok().map(|()| fake.new_session());
                (own, Box::new(move || send.send(()).unwrap_or(())))
            };
            let by = Instant::now() + within;
            let ticket = self.pool.submit(by, Job::Start(Box::new(job)))?;
            Ok((ticket, started))
        }

        /// Wait until there are `n` sessions that nobody uses, and nothing is done to them.
        fn quiet(&self, n: usize) {
            until("it is quiet", || {
                let state = self.pool.0.state();
                state.sessions.good_and_idle() == n && state.chores.is_empty()
            });
        }

        /// A call that ends when it is told to, asked for by somebody who waits for `within`.
        fn submit(&self, class: SignatureClass, within: Duration) -> Result<Asked, Refused> {
            self.submit_with(class, within, || ())
        }

        /// As [`Self::submit`]; `begins` runs when the call is made.
        fn submit_with(
            &self,
            class: SignatureClass,
            within: Duration,
            begins: impl FnOnce() + Send + 'static,
        ) -> Result<Asked, Refused> {
            let (go, wait) = channel::<Went>();
            let (send, answer) = sync_channel(1);
            let job = move |own: Result<&mut Own, Refused>| -> (Went, Deliver) {
                let mut went = Went::Well;
                let answer = own.map(|own| {
                    begins();
                    went = wait.recv().unwrap_or(Went::Well);
                    own.0
                });
                (went, Box::new(move || send.send(answer).unwrap_or(())))
            };
            let by = Instant::now() + within;
            let ticket = self.pool.submit(by, Job::Sign(class, Box::new(job)))?;
            Ok((ticket, answer, go))
        }

        /// As [`Self::submit`], once the call is under way.
        fn hang_for(&self, class: SignatureClass) -> Result<Asked, Refused> {
            let (begun, begins) = channel();
            let asked = self.submit_with(class, TIMEOUT, move || begun.send(()).unwrap())?;
            match begins.recv_timeout(Duration::from_secs(10)) {
                Ok(()) => Ok(asked),
                Err(_) => Err(given(&asked.1).unwrap_err()),
            }
        }

        fn hang(&self) -> Result<Asked, Refused> {
            self.hang_for(Audit)
        }

        /// A call that ends at once. The number of its session.
        fn ask(&self, went: Went) -> Result<usize, Refused> {
            self.ask_within(TIMEOUT, went)
        }

        /// As [`Self::ask`], by somebody who waits for `within`.
        fn ask_within(&self, within: Duration, went: Went) -> Result<usize, Refused> {
            let (_ticket, answer, go) = self.submit(Audit, within)?;
            // One that is refused has its answer already, and waits for nothing.
            let _ = go.send(went);
            given(&answer)
        }

        /// How many calls for tokens, and how many others, are under way.
        fn running(&self) -> (usize, usize) {
            let state = self.pool.0.state();
            let tokens = state.running.values().filter(|c| c.work.is_token());
            let tokens = tokens.count();
            (tokens, state.running.len() - tokens)
        }

        fn live(&self) -> usize {
            self.pool.0.state().live
        }

        /// No new thread may be started any more, and this pool is left with `live`: what lets
        /// the others come back.
        fn shrink_to(&self, live: usize) -> Vec<Sender<Went>> {
            self.lost.are_lost(MAX_LOST);
            assert!(self.live() >= live);
            let mut hanging = Vec::new();
            while self.live() > live {
                let (ticket, _, go) = self.hang().unwrap();
                drop(ticket);
                hanging.push(go);
            }
            hanging
        }
    }

    fn given(answer: &Answer) -> Result<usize, Refused> {
        answer.recv_timeout(Duration::from_secs(10)).unwrap()
    }

    /// Time for a thread that is free to fall asleep: from then on only a wake-up helps.
    fn falls_asleep() {
        std::thread::sleep(Duration::from_millis(50));
    }

    fn until(what: &str, done: impl Fn() -> bool) {
        for _ in 0..1000 {
            if done() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("never: {what}");
    }

    /// Calls one after the other leave the pool at one session, and one for the audit log.
    /// Calls at the same time have as many as there may be, and the rest wait their turn.
    #[test]
    fn sessions_are_opened_as_they_are_needed_up_to_the_most() {
        let p = pool(3, &Arc::default());
        for _ in 0..5 {
            p.ask(Went::Well).unwrap();
        }
        assert_eq!(p.fake.made(), 2);
        assert!(p.live() <= 2, "the threads that are free are used");
        let all = [(); 3].map(|()| p.hang().unwrap());
        let (ticket, answer, go) = p.submit(Audit, TIMEOUT).unwrap();
        go.send(Went::Well).unwrap();
        let early = answer.recv_timeout(Duration::from_millis(100));
        assert!(matches!(early, Err(RecvTimeoutError::Timeout)));
        assert_eq!(p.fake.made(), 3);
        all[0].2.send(Went::Well).unwrap();
        given(&answer).unwrap();
        // The sessions end with the pool, and nothing was ever lost.
        let (lost, fake) = (Arc::clone(&p.lost), Arc::clone(&p.fake));
        for one in &all[1..] {
            one.2.send(Went::Well).unwrap();
        }
        for one in &all {
            given(&one.1).unwrap();
        }
        drop((all, ticket, p));
        until("the sessions are closed", || fake.is_open() == 0);
        until("none is lost", || lost.count() == 0);
        assert_eq!(fake.made(), 3);
    }

    /// A call takes no longer because a session is opened: that is done beside the calls, also
    /// when nobody asks for one.
    #[test]
    fn no_call_waits_for_a_session_to_be_opened() {
        let p = pool(4, &Arc::default());
        p.fake.hold(true);
        let one = p.hang().unwrap();
        let two = p.hang().unwrap();
        until("a third is opened", || p.fake.state().holding == 1);
        two.2.send(Went::Well).unwrap();
        for _ in 0..50 {
            p.ask(Went::Well).unwrap();
        }
        assert_eq!(p.fake.made(), 2);
        // Two at a time, however many calls wait.
        let _more = [(); 9].map(|()| p.submit(Audit, TIMEOUT).unwrap());
        until("another", || p.fake.state().holding == MAX_OPENING);
        falls_asleep();
        assert_eq!(p.fake.state().most_holding, MAX_OPENING);
        p.fake.hold(false);
        until("all are there", || p.fake.made() == 4);
        one.2.send(Went::Well).unwrap();
    }

    /// A call that is given up frees its place at once. Its thread, when it is back, answers
    /// nobody, and its session is closed when its place was taken and used again when it was
    /// not.
    #[test]
    fn a_late_thread_answers_nobody() {
        let p = pool(1, &Arc::default());
        let (ticket, answer, go) = p.hang().unwrap();
        assert!(matches!(ticket.give_up(), GivenUp::UnderWay));
        assert_eq!(p.lost.count(), 1);
        assert_eq!(p.ask(Went::Well).unwrap(), 1, "another took the place");
        go.send(Went::Well).unwrap();
        until("the late thread is back", || p.lost.count() == 0);
        assert!(matches!(answer.recv(), Err(RecvError)), "no answer");
        until("one session is left", || p.fake.is_open() == 1);
        // Now it comes back before another one is open.
        p.fake.hold(true);
        let (ticket, _answer, go) = p.hang().unwrap();
        drop(ticket);
        until("another is opened", || p.fake.state().holding == 1);
        go.send(Went::Well).unwrap();
        until("the late thread is back", || p.lost.count() == 0);
        assert_eq!(p.ask(Went::Well).unwrap(), 1, "the same session");
        p.fake.hold(false);
        until("the other one was not needed", || p.fake.made() == 3);
        until("one session is left", || p.fake.is_open() == 1);
        assert_eq!(p.lost.count(), 0);
    }

    /// A signature that is wrong and comes back after its call was given up speaks against its
    /// session all the same: that one is tested before it signs again.
    #[test]
    fn a_late_wrong_signature_has_its_session_tested() {
        for (went, tested) in [(Went::Wrong, true), (Went::Well, false)] {
            let p = pool(1, &Arc::default());
            // Its place stays free.
            p.fake.hold(true);
            let (ticket, _answer, go) = p.hang().unwrap();
            drop(ticket);
            until("another is opened", || p.fake.state().holding == 1);
            go.send(went).unwrap();
            until("the late thread is back", || p.lost.count() == 0);
            if tested {
                until("it is tested", || p.fake.state().holding == 2);
            } else {
                falls_asleep();
                assert_eq!(p.fake.state().holding, 1, "nothing speaks against it");
            }
            p.fake.hold(false);
        }
    }

    /// The other signers of the module hear of a lost login only when this one has no session
    /// that signs: with one that does, the login stands.
    #[test]
    fn a_login_that_a_session_still_has_is_not_called_lost() {
        let lost = Arc::default();
        let p = pool(2, &lost);
        let told = Arc::new(ToldOfLogin::default());
        let this: Weak<ToldOfLogin> = Arc::downgrade(&told);
        lost.join(this);
        let times = || told.0.load(Ordering::SeqCst);
        p.fake.state().bad = (0..2).collect();
        p.fake.state().fails = Some(NotOpened {
            login_lost: true,
            ..no(SignerErrorKind::BadResponse)
        });
        let signs = p.hang().unwrap();
        p.ask(Went::ForGood).unwrap();
        until("no other could be opened", || {
            let state = p.pool.0.state();
            state.chores.is_empty() && state.sessions.to_test().is_none()
        });
        falls_asleep();
        assert_eq!(times(), 0);
        // Now that one fails too.
        signs.2.send(Went::MayPass).unwrap();
        given(&signs.1).unwrap();
        let _waits = p.submit(Audit, TIMEOUT).unwrap();
        until("the others are told", || times() > 0);
    }

    /// The calls that wait go on when one is given up: another session takes its place without
    /// anybody asking for more.
    #[test]
    fn a_call_that_is_given_up_leaves_its_place_to_those_that_wait() {
        let p = pool(1, &Arc::default());
        let (hangs, _, _go) = p.hang().unwrap();
        let (_ticket, answer, go) = p.submit(Audit, TIMEOUT).unwrap();
        go.send(Went::Well).unwrap();
        drop(hangs);
        assert_eq!(given(&answer).unwrap(), 1);
    }

    /// With [`MAX_LOST`] threads lost no more are started, by this pool or by another of the
    /// same module. The threads that are there can be lost too, and no more; then a call is
    /// refused at once. When one is back, calls work again.
    #[test]
    fn a_module_that_hangs_takes_a_bounded_number_of_threads() {
        let lost = Arc::default();
        let (p, reloaded) = (pool(1, &lost), empty_pool(1, TIMEOUT, &lost));
        let mut hanging = Vec::new();
        let e = loop {
            match p.hang() {
                Ok((ticket, _, go)) => {
                    drop(ticket);
                    hanging.push(go);
                }
                Err(e) => break e,
            }
            assert!(p.live() <= 1 + MAX_OPENING);
            assert!(lost.count() <= MAX_LOST + MAX_OPENING);
        };
        assert!(matches!(e, Refused::AllLost), "{e:?}");
        assert!(lost.count() >= MAX_LOST && p.live() == 0);
        assert_eq!(lost.count(), hanging.len());
        for _ in 0..20 {
            assert!(matches!(p.submit(Audit, TIMEOUT), Err(Refused::AllLost)));
            assert!(matches!(reloaded.start(TIMEOUT), Err(Refused::AllLost)));
        }
        assert_eq!(reloaded.fake.made(), 0);
        for go in hanging.drain(MAX_LOST - 1..) {
            go.send(Went::Well).unwrap();
        }
        until("some are back", || lost.count() < MAX_LOST);
        p.ask(Went::Well).unwrap();
        reloaded.start(TIMEOUT).unwrap().1.recv().unwrap();
        reloaded.ask(Went::Well).unwrap();
        drop(hanging);
        until("all are back", || lost.count() == 0);
        until("one session is left", || p.fake.is_open() == 1);
        assert!(p.live() <= 1 + MAX_OPENING, "the others have ended");
    }

    /// The calls that wait when the last thread is lost are told, and not left waiting; and
    /// only so many may wait, the tokens' and the others apart.
    #[test]
    fn nobody_waits_for_a_thread_that_never_comes() {
        let p = pool(1, &Arc::default());
        let hanging = p.shrink_to(1);
        let (last, _, go) = p.hang().unwrap();
        let lost = p.lost.count();
        let mut waiting = Vec::new();
        for class in [Token, Audit] {
            for _ in 0..MAX_WAITING {
                waiting.push(p.submit(class, TIMEOUT).unwrap());
            }
            let full = p.submit(class, TIMEOUT);
            assert!(matches!(full, Err(Refused::Full)));
        }
        // One that gives up while it waits leaves no thread lost.
        drop(waiting.pop());
        assert_eq!(p.lost.count(), lost);
        drop(last);
        for (_, answer, _) in &waiting {
            assert!(matches!(given(answer), Err(Refused::AllLost)));
        }
        drop((hanging, go));
    }

    /// Tokens' calls leave one session to the audit log, whose calls are made at once however
    /// many wait for a token. Two audit calls at a time are made as well, before any token's.
    #[test]
    fn a_session_is_kept_for_the_audit_log() {
        let p = pool(3, &Arc::default());
        let mut tokens: Vec<_> = (0..50).map(|_| p.submit(Token, TIMEOUT).unwrap()).collect();
        until("two run", || p.running() == (2, 0));
        let first = p.submit(Audit, TIMEOUT).unwrap();
        until("the audit log's runs", || p.running() == (2, 1));
        let second = p.submit(Audit, TIMEOUT).unwrap();
        // The next session that is free takes the audit log's.
        tokens[0].2.send(Went::Well).unwrap();
        until("the second runs", || p.running() == (1, 2));
        for audit in [first, second] {
            audit.2.send(Went::Well).unwrap();
            given(&audit.1).unwrap();
        }
        until("tokens go on", || p.running() == (2, 0));
        assert_eq!(p.fake.made(), 3);
        // When a token's call is given up, a thread that is there takes the next, while the
        // call that was given up goes on.
        falls_asleep();
        let (ticket, _answer, hangs) = tokens.remove(1);
        drop(ticket);
        until("two run", || p.running() == (2, 0));
        until("its session is replaced", || p.fake.made() == 4);
        assert_eq!(p.lost.count(), 1);
        hangs.send(Went::Well).unwrap();
        for (_, _, go) in &tokens {
            let _ = go.send(Went::Well);
        }
        for (_, answer, _) in &tokens {
            given(answer).unwrap();
        }
        until("the late one is back", || p.lost.count() == 0);
        until("its session is closed", || p.fake.is_open() == 3);
    }

    /// With one session there is none to keep: the audit log's calls go first.
    #[test]
    fn the_audit_log_goes_first() {
        let p = pool(1, &Arc::default());
        let (_ticket, _answer, hangs) = p.hang_for(Token).unwrap();
        let token = p.submit(Token, TIMEOUT).unwrap();
        let audit = p.submit(Audit, TIMEOUT).unwrap();
        hangs.send(Went::Well).unwrap();
        until("the audit log's runs", || p.running() == (0, 1));
        audit.2.send(Went::Well).unwrap();
        token.2.send(Went::Well).unwrap();
        given(&audit.1).unwrap();
        given(&token.1).unwrap();
    }

    /// Counts how often it is told.
    #[derive(Default)]
    struct Told(AtomicUsize);

    impl Recount for Told {
        fn recount(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }

        fn login_may_be_gone(self: Arc<Self>) {}
    }

    /// Counts how often it is told that the login may be gone.
    #[derive(Default)]
    struct ToldOfLogin(AtomicUsize);

    impl Recount for ToldOfLogin {
        fn recount(self: Arc<Self>) {}

        fn login_may_be_gone(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// The threads that are lost may be another pool's, as after a keys reload. Every pool hears
    /// of one that is lost and of one that is back, and then as many threads as there are take
    /// the calls that they may take now.
    #[test]
    fn every_pool_hears_of_a_lost_thread() {
        let lost = Arc::default();
        let (hangs, p) = (pool(2, &lost), pool(4, &lost));
        let told = Arc::new(Told::default());
        let this: Weak<Told> = Arc::downgrade(&told);
        lost.join(this);
        let times = || told.0.load(Ordering::SeqCst);
        let (ticket, _, go) = hangs.hang().unwrap();
        assert_eq!(times(), 0);
        drop(ticket);
        assert_eq!(times(), 1);
        hangs.quiet(2);

        // Four sessions, and three threads that sleep.
        let all = [(); 4].map(|()| p.hang().unwrap());
        for (_, answer, go) in &all {
            go.send(Went::Well).unwrap();
            given(answer).unwrap();
        }
        p.quiet(4);
        let _hanging = p.shrink_to(3);
        p.quiet(4);
        let tokens = [(); 3].map(|()| p.submit(Token, TIMEOUT).unwrap());
        until("two run", || p.running() == (2, 0));
        falls_asleep();
        assert_eq!(p.running(), (2, 0), "one thread is left");
        assert!(tokens[2].1.try_recv().is_err());
        p.lost.are_back();
        p.lost.are_lost(MAX_LOST - p.lost.count());
        assert!(!p.lost.room());
        go.send(Went::Well).unwrap();
        until("the third runs", || p.running() == (3, 0));
    }

    /// All the threads that sleep are woken when there is something for more than one.
    #[test]
    fn as_many_threads_are_woken_as_can_do_something() {
        let p = pool(6, &Arc::default());
        let all = [(); 6].map(|()| p.hang().unwrap());
        for (_, answer, go) in &all {
            go.send(Went::Well).unwrap();
            given(answer).unwrap();
        }
        p.quiet(6);
        let _hanging = p.shrink_to(6);
        p.quiet(6);
        // As when threads were lost without a word: the tokens may have one thread.
        let mut state = p.pool.0.state();
        state.live = 2;
        drop(state);
        let _tokens = [(); 5].map(|()| p.submit(Token, TIMEOUT).unwrap());
        until("one runs", || p.running() == (1, 0));
        falls_asleep();
        assert_eq!(p.running(), (1, 0));
        p.pool.0.state().live = 6;
        p.lost.tell();
        until("all run", || p.running() == (5, 0));
    }

    /// Threads can become lost with nobody to say so: sessions that do not close. A call that is
    /// refused then leaves the ones before it alone, and one that is given up says why.
    #[test]
    fn a_refused_call_leaves_the_others_in_the_line() {
        let p = pool(2, &Arc::default());
        let signs = p.hang_for(Token).unwrap();
        let [first, second] = [(); 2].map(|()| p.submit(Token, TIMEOUT).unwrap());
        falls_asleep();
        p.lost.are_lost(MAX_LOST);
        let live = std::mem::replace(&mut p.pool.0.state().live, 1);
        assert!(matches!(p.submit(Token, TIMEOUT), Err(Refused::AllLost)));
        let up = second.0.give_up();
        assert!(matches!(up, GivenUp::NotMade(Refused::AllLost)));
        p.pool.0.state().live = live;
        p.lost.are_back();
        signs.2.send(Went::Well).unwrap();
        first.2.send(Went::Well).unwrap();
        given(&first.1).unwrap();
    }

    /// When there is room for threads again, a pool starts all it needs for the calls that wait.
    #[test]
    fn room_for_threads_is_used_at_once() {
        let p = pool(4, &Arc::default());
        let _hanging = p.shrink_to(1);
        let _first = p.hang().unwrap();
        let _waiting = [(); 3].map(|()| p.submit(Audit, TIMEOUT).unwrap());
        assert_eq!(p.pool.waiting(), 3);
        p.lost.are_back();
        p.lost.tell();
        until("all four are made", || p.running() == (0, 4));
    }

    /// When no new thread may be started, the last one there is stays the audit log's: tokens
    /// that wait are told, and those that come are refused at once, until a thread is back. Nor
    /// is a session opened on it while there is one that signs.
    #[test]
    fn neither_tokens_nor_an_opening_take_the_last_thread() {
        let p = pool(2, &Arc::default());
        let _signs = p.hang_for(Token).unwrap();
        let waits = p.submit(Token, TIMEOUT).unwrap();
        // The threads that are left hang one after the other.
        let hanging = p.shrink_to(2);
        drop(_signs.0);
        assert!(matches!(given(&waits.1), Err(Refused::AllLost)));
        assert!(matches!(p.submit(Token, TIMEOUT), Err(Refused::AllLost)));
        // It opens one when none is left, and no second one while that one could sign.
        p.ask(Went::Well).unwrap();
        p.fake.hold(true);
        {
            let mut state = p.pool.0.state();
            while state.sessions.good_and_idle() > 1 {
                drop(state.sessions.any());
            }
        }
        for _ in 0..20 {
            p.ask(Went::Well).unwrap();
        }
        let state = p.pool.0.state();
        assert_eq!((state.live, state.chores.len()), (1, 0));
        drop(state);
        // Without a session there is nothing else to do.
        p.fake.hold(false);
        let made = p.fake.made();
        p.fake.state().bad = (0..made).collect();
        p.ask(Went::MayPass).unwrap();
        assert!(p.ask(Went::Well).unwrap() >= made);
        p.lost.are_back();
        drop(hanging);
        until("they are back", || p.lost.count() == 1);
        let token = p.submit(Token, TIMEOUT).unwrap();
        token.2.send(Went::Well).unwrap();
        given(&token.1).unwrap();
    }

    /// A call that waited until too little of its time is left is not made. It is told so when
    /// its turn comes, the next one is made, and no thread is lost.
    #[test]
    fn a_call_without_the_time_for_it_is_not_made() {
        for class in SignatureClass::ALL {
            let p = pool(1, &Arc::default());
            let (_ticket, _answer, hangs) = p.hang().unwrap();
            // Less than a tenth of the time a call has, whatever the calls before it took.
            let late = p.submit(class, TIMEOUT / 20).unwrap();
            let good = p.submit(class, TIMEOUT).unwrap();
            good.2.send(Went::Well).unwrap();
            hangs.send(Went::Well).unwrap();
            let Err(Refused::Behind { left, needed, .. }) = given(&late.1) else {
                panic!("it was made");
            };
            assert!(left < needed && needed >= TIMEOUT / 10);
            given(&good.1).unwrap();
            assert!(matches!(late.0.give_up(), GivenUp::Ended));
            assert_eq!(p.lost.count(), 0);
        }
        // One that did not wait is made, unless nothing at all is left.
        let p = pool(1, &Arc::default());
        for class in SignatureClass::ALL {
            let (_ticket, answer, go) = p.submit(class, TIMEOUT / 20).unwrap();
            go.send(Went::Well).unwrap();
            given(&answer).unwrap();
            p.quiet(1);
            let (_ticket, answer, _go) = p.submit(class, Duration::ZERO).unwrap();
            assert!(matches!(given(&answer), Err(Refused::Behind { .. })));
        }
        // A start is made with whatever is left.
        let p = empty_pool(1, TIMEOUT, &Arc::default());
        let (_ticket, started) = p.start(Duration::ZERO).unwrap();
        started.recv_timeout(Duration::from_secs(10)).unwrap();
        p.quiet(1);
    }

    /// Its session was there when the call came and is gone when a thread looks: it waited.
    #[test]
    fn a_call_that_a_thread_could_not_take_waited() {
        let p = empty_pool(1, TIMEOUT, &Arc::default());
        let shared = &p.pool.0;
        let mut state = shared.state();
        state.sessions.first(p.fake.new_session());
        let since = Instant::now();
        state.first.push_back(Waiting {
            id: 0,
            since,
            waited: false,
            without: false,
            by: since + TIMEOUT,
            job: Job::Sign(Audit, Box::new(|_| (Went::Well, Box::new(|| ())))),
        });
        shared.note_who_waits(&mut state);
        assert!(!state.first[0].waited);
        let taken = state.sessions.pick(false).unwrap();
        let taken = state.sessions.take(taken);
        assert!(matches!(shared.next(&mut state), Next::Wait(_)));
        assert!(state.first[0].waited && !state.first[0].without);
        state.sessions.signed(taken, Went::Well);
    }

    /// A call waits when there are more than sessions that are free, or than tokens may have, or
    /// when one of the audit log's comes and takes its session.
    #[test]
    fn a_call_that_is_overtaken_waited() {
        // No thread is there, so nobody takes a call.
        let p = empty_pool(4, TIMEOUT, &Arc::default());
        let shared = &p.pool.0;
        let mut state = shared.state();
        state.closed = true;
        let sessions = |state: &mut State<Own>, n: usize| {
            for _ in 0..n {
                state.sessions.first(p.fake.new_session());
            }
        };
        let waited = |state: &State<Own>| {
            let line = |calls: &VecDeque<Waiting<Own>>| -> Vec<bool> {
                calls.iter().map(|call| call.waited).collect()
            };
            (line(&state.first), line(&state.tokens))
        };
        let comes = |state: &mut State<Own>, class| {
            let since = Instant::now();
            state.line(Work::Sign(class)).push_back(Waiting {
                id: 0,
                since,
                waited: false,
                without: false,
                by: since,
                job: Job::Sign(class, Box::new(|_| (Went::Well, Box::new(|| ())))),
            });
            shared.note_who_waits(state);
        };
        sessions(&mut state, 3);
        for _ in 0..2 {
            comes(&mut state, Token);
        }
        assert_eq!(waited(&state).1, [false; 2]);
        // One of three sessions is the audit log's.
        comes(&mut state, Token);
        assert_eq!(waited(&state).1, [false, false, true]);
        for free in [2, 1, 0] {
            comes(&mut state, Audit);
            assert!(!waited(&state).0[2 - free]);
            let tokens = waited(&state).1;
            assert_eq!(tokens.iter().filter(|waited| !**waited).count(), free);
        }
        comes(&mut state, Audit);
        assert_eq!(waited(&state).0, [false, false, false, true]);
        assert!(!state.first[3].without, "there are good ones");
        // Fewer than there were, since too many threads were lost meanwhile.
        state.first.clear();
        for call in &mut state.tokens {
            call.waited = false;
        }
        (state.live, state.idle) = (2, 2);
        p.lost.are_lost(MAX_LOST);
        shared.note_who_waits(&mut state);
        assert_eq!(waited(&state).1, [false, true, true]);
        // With no good session, everybody waits for one.
        while let Some(at) = state.sessions.pick(true) {
            let kept = state.sessions.take(at);
            state.sessions.lost(kept.nth(), false);
        }
        shared.note_who_waits(&mut state);
        assert!(state.tokens.iter().all(|call| call.waited && call.without));
        (state.live, state.idle) = (0, 0);
    }

    /// A call that is given up while it waits is never made, and says that it was not.
    #[test]
    fn a_call_that_nobody_waits_for_is_not_made() {
        let p = pool(1, &Arc::default());
        let (_ticket, _answer, hangs) = p.hang().unwrap();
        for class in SignatureClass::ALL {
            let (ticket, answer, _go) = p.submit(class, TIMEOUT).unwrap();
            let up = ticket.give_up();
            assert!(matches!(up, GivenUp::NotMade(Refused::Behind { .. })));
            assert!(matches!(answer.recv(), Err(RecvError)), "it was made");
        }
        assert_eq!(p.lost.count(), 0);
        hangs.send(Went::Well).unwrap();
        p.ask(Went::Well).unwrap();
    }

    /// Twice what the slowest of the last calls took, within bounds: a call that has all its
    /// time is made even when each of the last ones was given up.
    #[test]
    fn the_time_a_call_needs_follows_the_last_calls() {
        let ms = Duration::from_millis;
        for (slowest, needed) in [(0, 100), (2, 100), (50, 100), (200, 400), (375, 750)] {
            assert_eq!(time_needed(ms(slowest), ms(1000)), ms(needed), "{slowest}");
        }
        for slowest in [400, 1_000, 60_000] {
            assert_eq!(time_needed(ms(slowest), ms(1000)), ms(750), "{slowest}");
        }
        // The last sixteen signatures count, one that was given up too, and no start does.
        let p = pool(1, &Arc::default());
        let slowest = || p.pool.0.state().recent.iter().max().copied();
        let take = |work, took| {
            let since = Instant::now().checked_sub(took).unwrap();
            let mut state = p.pool.0.state();
            let nth = None;
            state.running.insert(0, UnderWay { work, since, nth });
            assert!(state.ended(0).is_some());
        };
        take(Work::Start, ms(9_000));
        assert_eq!(slowest(), None);
        take(Work::Sign(Token), ms(5_000));
        for _ in 1..RECENT {
            take(Work::Sign(Audit), ms(0));
        }
        assert!(slowest().unwrap() >= ms(5_000));
        take(Work::Sign(Audit), ms(0));
        assert!(slowest().unwrap() < ms(5_000));
        // One that is given up counts with the time it had.
        let (ticket, _answer, _go) = p.hang().unwrap();
        for call in p.pool.0.state().running.values_mut() {
            call.since = call.since.checked_sub(ms(7_000)).unwrap();
        }
        ticket.give_up();
        assert!(slowest().unwrap() >= ms(7_000));
    }

    /// A call that panics is over, and its session with it. The thread goes on.
    #[test]
    fn a_panic_ends_the_call_and_not_the_thread() {
        let p = pool(1, &Arc::default());
        assert_eq!(p.ask(Went::Well).unwrap(), 0);
        let (send, answer) = sync_channel::<()>(1);
        let by = Instant::now() + TIMEOUT;
        let job = move |_: Result<&mut Own, Refused>| -> (Went, Deliver) {
            let _send = send;
            panic!("odd answer")
        };
        let job = Job::Sign(Audit, Box::new(job));
        let _ticket = p.pool.submit(by, job).unwrap();
        assert_eq!(answer.recv(), Err(RecvError));
        assert_eq!(p.ask(Went::Well).unwrap(), 1, "a new session");
        assert_eq!(p.lost.count(), 0);
        until("the old one is gone", || p.fake.is_open() == 1);
    }

    /// An opening that panics is no session and an answer for those that wait, and the thread
    /// goes on.
    #[test]
    fn a_panic_while_a_session_is_opened_is_an_answer() {
        let p = pool(1, &Arc::default());
        p.fake.state().bad = HashSet::from([0]);
        p.fake.state().panics = true;
        p.fake.hold(true);
        p.ask(Went::MayPass).unwrap();
        let (_ticket, answer, _go) = p.submit(Audit, TIMEOUT).unwrap();
        p.fake.hold(false);
        let Err(Refused::NotOpened(e)) = given(&answer) else {
            panic!("it was made");
        };
        assert_eq!(e.kind, SignerErrorKind::BadResponse);
        assert_eq!(p.ask(Went::Well).unwrap(), 1);
        assert_eq!(p.lost.count(), 0);
        until("the old one is closed", || p.fake.is_open() == 1);
    }

    /// One failure of an HSM that is well: the session is tested and used again, and none is
    /// opened. That holds however often it happens.
    #[test]
    fn a_failure_of_an_hsm_that_is_well_opens_no_session() {
        for most in [1, 4] {
            let p = pool(most, &Arc::default());
            let made = p.fake.made();
            p.fake.state().tested.clear();
            for n in 1..20 {
                let failed = p.ask(Went::MayPass).unwrap();
                p.ask(Went::Well).unwrap();
                p.quiet(made);
                let tested = p.fake.state().tested.clone();
                assert_eq!((tested.len(), tested.last()), (n, Some(&failed)));
            }
            assert_eq!(p.fake.made(), made);
        }
    }

    /// All sessions are gone. The calls that come wait for a new session and none takes an old
    /// one, all are replaced without anybody who asks, and the old ones are closed.
    #[test]
    fn sessions_that_are_gone_are_replaced() {
        for most in [1, 4, 16] {
            let p = pool(most, &Arc::default());
            let all: Vec<_> = (0..most).map(|_| p.hang().unwrap()).collect();
            until("all are there", || p.fake.made() == most);
            p.fake.state().bad = (0..most).collect();
            for (_, answer, go) in &all {
                go.send(Went::MayPass).unwrap();
                given(answer).unwrap();
            }
            for _ in 0..3 {
                assert!(p.ask(Went::Well).unwrap() >= most);
            }
            until("all are replaced", || p.fake.made() == 2 * most);
            until("the old ones are closed", || p.fake.is_open() == most);
            p.quiet(most);
            assert!(p.fake.state().most_holding <= MAX_OPENING + 1);
            assert_eq!(p.lost.count(), 0);
        }
    }

    /// A call waits for a good session until only the time is left that a signature needs, and
    /// a tenth more. Then it takes one that is doubted.
    #[test]
    fn a_call_waits_for_a_good_session_and_takes_any_at_last() {
        let timeout = Duration::from_secs(4);
        let p = empty_pool(2, timeout, &Arc::default());
        p.start(TIMEOUT).unwrap().1.recv().unwrap();
        p.quiet(2);
        p.fake.hold(true);
        p.ask(Went::MayPass).unwrap();
        until("it is tested", || p.fake.state().holding == 1);
        let asked = Instant::now();
        p.ask_within(timeout, Went::MayPass).unwrap();
        let took = asked.elapsed();
        // Four fifths of its time, and it had the rest to sign.
        assert!(
            took >= timeout / 10 * 8 - Duration::from_millis(1),
            "{took:?}"
        );
        assert!(took < timeout, "{took:?}");
        // One that has less than that from the start does not wait.
        p.ask_within(timeout / 100 * 18, Went::MayPass).unwrap();
        // One that gives up, or comes to its turn, too late is told that no session works.
        let taken = [(); 1].map(|()| p.pool.0.state().sessions.take(0));
        let (ticket, _answer, _go) = p.submit(Audit, TIMEOUT).unwrap();
        falls_asleep();
        let GivenUp::NotMade(Refused::NoSession { opening, .. }) = ticket.give_up() else {
            panic!("a session was there");
        };
        assert!(!opening);
        let late = p.submit(Audit, timeout / 20).unwrap();
        for kept in taken {
            p.pool.0.state().sessions.signed(kept, Went::Well);
        }
        p.lost.tell();
        let refused = given(&late.1);
        assert!(matches!(refused, Err(Refused::NoSession { .. })));
        p.fake.hold(false);
    }

    /// When no session can be opened and none works, the calls that wait are told why at once.
    /// While others sign, nobody is told.
    #[test]
    fn a_session_that_cannot_be_opened_is_an_answer() {
        let p = pool(2, &Arc::default());
        p.fake.state().fails = Some(no(SignerErrorKind::Denied));
        p.fake.state().bad = (0..2).collect();
        // One of the two is stuck. The other signs, and one is asked for beside it.
        let signs = p.hang().unwrap();
        p.ask(Went::ForGood).unwrap();
        let (_ticket, answer, go) = p.submit(Audit, TIMEOUT).unwrap();
        until("it could not be opened", || {
            let state = p.pool.0.state();
            state.chores.is_empty() && state.sessions.to_test().is_none()
        });
        falls_asleep();
        assert!(answer.try_recv().is_err());
        signs.2.send(Went::Well).unwrap();
        go.send(Went::MayPass).unwrap();
        given(&answer).unwrap();
        // Now none works. Whoever asks once somebody was told waits for the next opening.
        for _ in 0..3 {
            let Err(Refused::NotOpened(e)) = p.ask(Went::Well) else {
                panic!("it was made");
            };
            assert_eq!(e.kind, SignerErrorKind::Denied);
        }
        p.fake.state().fails = None;
        assert_eq!(p.ask(Went::Well).unwrap(), 2);
        until("the other one is replaced too", || p.fake.made() == 4);
        until("the old ones are closed", || p.fake.is_open() == 2);
    }

    /// An opening is refused when no call waits. The next call is told so at once, and does not
    /// wait for another opening: its caller may have another PIN, and little time.
    #[test]
    fn a_refusal_that_nobody_heard_is_the_answer_for_the_next_call() {
        for kind in [SignerErrorKind::Denied, SignerErrorKind::Unavailable] {
            let p = pool(1, &Arc::default());
            p.fake.state().fails = Some(no(kind));
            p.fake.state().bad = HashSet::from([0]);
            p.ask(Went::ForGood).unwrap();
            until("it could not be opened", || {
                let state = p.pool.0.state();
                state.chores.is_empty() && state.sessions.opens_again().is_some()
            });
            p.fake.state().fails = None;
            let failed_at = |at| p.pool.0.state().sessions.failed_at(at);
            if kind == SignerErrorKind::Denied {
                // The pause is not over, however busy the machine is.
                failed_at(Instant::now() + TIMEOUT);
                let Err(Refused::NotOpened(e)) = p.ask(Went::Well) else {
                    panic!("it was made");
                };
                assert_eq!(e.kind, kind);
                failed_at(Instant::now());
            }
            p.ask(Went::Well).unwrap();
        }
    }

    /// Two pools number what they do alike, and what hangs in both counts twice.
    #[test]
    fn what_hangs_in_one_pool_is_counted_apart_from_another() {
        let lost = Arc::default();
        // The same is done in both, so that what they do has the same numbers there.
        let both = [pool(2, &lost), pool(2, &lost)];
        for p in &both {
            p.fake.hold(true);
            p.ask(Went::MayPass).unwrap();
            until("it is tested", || p.fake.state().holding == 1);
        }
        for p in &both {
            p.pool.chores_are_late();
        }
        assert_eq!(lost.count(), 2);
        both[0].fake.hold(false);
        until("one is back", || lost.count() == 1);
        both[1].fake.hold(false);
        until("both are", || lost.count() == 0);
    }

    /// A test hangs, and the thread that is left is the audit log's: a token's call that waits
    /// is told so at once.
    #[test]
    fn a_test_that_hangs_strands_no_call() {
        let p = pool(2, &Arc::default());
        let _hanging = p.shrink_to(2);
        p.ask(Went::Well).unwrap();
        p.fake.hold(true);
        p.ask(Went::MayPass).unwrap();
        until("it is tested", || p.fake.state().holding == 1);
        let (_ticket, answer, _go) = p.submit(Token, TIMEOUT).unwrap();
        falls_asleep();
        p.pool.chores_are_late();
        assert!(matches!(given(&answer), Err(Refused::AllLost)));
        p.fake.hold(false);
    }

    /// Opening a session and testing one have a time of their own. After it their thread counts
    /// as lost, the calls that wait go on or are told, and another thread tries again. What
    /// comes back late is used when there is room for it.
    #[test]
    fn what_nobody_waits_for_is_given_up_too() {
        let p = pool(1, &Arc::default());
        let limits = [Chore::Open, Chore::Reset, Chore::Close, Chore::Test(1)];
        let limits = limits.map(|chore| chore.limit(TIMEOUT));
        assert_eq!(limits, [OPEN_LIMIT, OPEN_LIMIT, OPEN_LIMIT, TIMEOUT]);
        p.fake.hold(true);
        p.ask(Went::MayPass).unwrap();
        until("it is tested", || p.fake.state().holding == 1);
        assert_eq!(p.lost.count(), 0);
        p.pool.chores_are_late();
        until("a new one is opened", || p.fake.state().holding == 2);
        assert_eq!((p.lost.count(), p.fake.made()), (1, 1));
        let (_ticket, answer, _go) = p.submit(Audit, TIMEOUT).unwrap();
        p.pool.chores_are_late();
        let Err(Refused::NotOpened(e)) = given(&answer) else {
            panic!("it was made");
        };
        assert_eq!(e.kind, SignerErrorKind::Timeout);
        assert_eq!(p.lost.count(), 2);
        // The next call has another one opened. All three are back then.
        let (_ticket, answer, go) = p.submit(Audit, TIMEOUT).unwrap();
        until("a third thread", || p.fake.state().holding == 3);
        go.send(Went::Well).unwrap();
        p.fake.hold(false);
        given(&answer).unwrap();
        until("all are back", || p.lost.count() == 0);
        until("one session is left", || p.fake.is_open() == 1);
        p.quiet(1);
    }

    /// The module believes in a login that the HSM lost. No session is opened before all are
    /// closed, those in use too, and then there is one alone.
    #[test]
    fn all_sessions_are_closed_for_a_new_login() {
        let p = pool(4, &Arc::default());
        let mut all: Vec<_> = (0..4).map(|_| p.hang().unwrap()).collect();
        until("all are there", || p.fake.made() == 4);
        p.fake.state().bad = (0..4).collect();
        p.fake.state().fails = Some(NotOpened {
            login_lost: true,
            ..no(SignerErrorKind::BadResponse)
        });
        let last = all.pop().unwrap();
        for (_, answer, go) in &all {
            go.send(Went::MayPass).unwrap();
            given(answer).unwrap();
        }
        let (_ticket, answer, go) = p.submit(Audit, TIMEOUT).unwrap();
        go.send(Went::Well).unwrap();
        until("three are closed", || p.fake.is_open() == 1);
        falls_asleep();
        assert!(p.pool.0.state().chores.is_empty(), "one signs still");
        assert!(answer.try_recv().is_err());
        let mut state = p.fake.state();
        (state.fails, state.most_holding) = (None, 0);
        drop(state);
        last.2.send(Went::MayPass).unwrap();
        assert_eq!(given(&answer).unwrap(), 4);
        until("there are as many as before", || p.fake.made() == 8);
        p.quiet(4);
        assert_eq!((p.fake.is_open(), p.lost.count()), (4, 0));
    }

    /// The HSM has no session to give while a dead one is held: that one is closed first, and
    /// the new one is asked for again at once.
    #[test]
    fn a_dead_session_makes_room() {
        let p = pool(1, &Arc::default());
        p.fake.state().bad = HashSet::from([0]);
        p.fake.state().most_open = Some(1);
        p.ask(Went::MayPass).unwrap();
        assert_eq!(p.ask(Went::Well).unwrap(), 1);
        assert_eq!((p.fake.is_open(), p.fake.made()), (1, 2));
        // With no dead one, that is how many there are.
        let p = empty_pool(4, TIMEOUT, &Arc::default());
        p.fake.state().most_open = Some(1);
        p.start(TIMEOUT).unwrap().1.recv().unwrap();
        p.quiet(1);
        for class in [Token, Audit, Token] {
            let (_ticket, answer, go) = p.submit(class, TIMEOUT).unwrap();
            go.send(Went::Well).unwrap();
            given(&answer).unwrap();
        }
        assert_eq!(p.fake.made(), 1);
    }

    /// What the pool says of its sessions: what hangs and what was given up, how long opening
    /// one took, and why there is none. The last is said once in a while for each kind, however
    /// often it happens; the others are at most as many as the calls and the threads.
    #[test]
    fn the_log_says_what_is_wrong_with_the_sessions() {
        let p = pool(2, &Arc::default());
        let shared = &p.pool.0;
        let (ticket, _, go) = p.hang().unwrap();
        let out = logged(|| drop(ticket));
        assert!(out.contains("a call into the module did not come back in time"));
        assert!(out.contains("lost=1") && out.contains("no_new_thread_at=8"));
        go.send(Went::Well).unwrap();
        until("it is back", || p.lost.count() == 0);
        p.quiet(2);

        let chores = [
            (Chore::Open, "a session was not open in time"),
            (
                Chore::Test(99),
                "a test signature did not come back in time",
            ),
            (Chore::Reset, "a session was not closed in time"),
            (Chore::Close, "a session was not closed in time"),
        ];
        for (chore, says) in chores {
            let mut state = shared.state();
            // As if a thread were at it.
            state.live += 1;
            match chore {
                Chore::Open => state.sessions.begins_opening(),
                Chore::Reset => state.sessions.closes_one(),
                Chore::Close => state.sessions.leaves_one(),
                Chore::Test(_) => {}
            }
            let now = Instant::now();
            shared.begin(&mut state, chore, now);
            let late = now + TIMEOUT;
            let out = logged(|| shared.sweep(&mut state, late));
            assert!(out.contains(says), "{chore:?}: {out}");
            assert!(state.chores.is_empty());
        }

        let slow = logged(|| shared.say_what_it_took(TIMEOUT * 2));
        assert!(slow.contains("WARN") && slow.contains("took longer than timeout_ms"));
        assert!(logged(|| shared.say_what_it_took(TIMEOUT)).contains("INFO"));

        let fails = |kind, times: usize| {
            let why = no(kind);
            let mut state = shared.state();
            logged(|| {
                for _ in 0..times {
                    state.sessions.begins_opening();
                    shared.not_opened(&mut state, &why, Instant::now());
                }
            })
        };
        let lines = |out: &str| out.lines().filter(|l| l.contains("WARN")).count();
        let out = fails(SignerErrorKind::Unavailable, 1_000);
        // More than one only when this took more than ten seconds.
        assert!((1..5).contains(&lines(&out)), "{out}");
        assert!(out.contains("no new session with the HSM") && out.contains("suppressed=0"));
        // Another reason is said at once.
        let out = fails(SignerErrorKind::Denied, 1);
        assert_eq!(lines(&out), 1, "{out}");
        // A wrong signature of a new session: with good ones it is that session's.
        let out = fails(SignerErrorKind::BadSignature, 1);
        assert!(out.contains("no new session with the HSM"), "{out}");
        drop(p.pool.without_sessions());
        let out = fails(SignerErrorKind::BadSignature, 1_000);
        assert!((1..5).contains(&lines(&out)), "{out}");
        assert!(out.contains("no session with the HSM signs with the issuer's key"));
    }

    /// The key in the token is replaced, and the sessions are found out one after the other. The
    /// lines about the first ones do not hold back the one that names the key: it comes with the
    /// last session, at once.
    #[test]
    fn the_log_names_a_replaced_key_once_no_session_signs() {
        for n in [1, 2, 4, 16] {
            // No thread is started, so that nothing else happens to the sessions.
            let p = empty_pool(n, TIMEOUT, &Arc::default());
            let shared = &p.pool.0;
            let mut state = shared.state();
            state.sessions.first(p.fake.new_session());
            for _ in 1..n {
                state.sessions.begins_opening();
                assert!(state.sessions.opened(p.fake.new_session(), 0).is_none());
            }
            for left in (0..n).rev() {
                let out = logged(|| {
                    let at = state.sessions.pick(false).unwrap();
                    let kept = state.sessions.take(at);
                    state.sessions.signed(kept, Went::Wrong);
                    let at = state.sessions.to_test().unwrap();
                    let kept = state.sessions.take(at);
                    state.sessions.tested(kept, false);
                    state.sessions.begins_opening();
                    let why = no(SignerErrorKind::BadSignature);
                    shared.not_opened(&mut state, &why, Instant::now());
                });
                let named = out.contains("the key in the token was probably replaced");
                assert_eq!(named, left == 0, "{left} of {n} left: {out}");
            }
        }
    }

    /// A thread that sleeps wakes when what another one does has taken too long, though nobody
    /// says so.
    #[test]
    fn work_that_hangs_is_noticed_without_a_word() {
        let p = empty_pool(2, Duration::from_millis(200), &Arc::default());
        p.start(TIMEOUT).unwrap().1.recv().unwrap();
        p.quiet(2);
        p.fake.hold(true);
        p.ask(Went::ForGood).unwrap();
        until("a new one is opened in its place", || {
            p.fake.state().holding == 2
        });
        p.fake.hold(false);
        until("the test is back", || p.lost.count() == 0);
    }

    /// A test that comes back late and bad leaves its session in doubt: it is tested again.
    #[test]
    fn a_late_bad_test_is_no_good_one() {
        let p = pool(2, &Arc::default());
        p.fake.hold(true);
        // The younger one, in whose place none can be opened.
        let tested = p.ask(Went::ForGood).unwrap();
        until("it is tested", || p.fake.state().holding == 1);
        p.fake.state().fails = Some(no(SignerErrorKind::Unavailable));
        p.fake.state().bad = HashSet::from([tested]);
        p.pool.chores_are_late();
        until("one is opened", || p.fake.state().holding == 2);
        p.fake.hold(false);
        until("both are back", || {
            p.lost.count() == 0 && p.pool.0.state().chores.is_empty()
        });
        let state = p.fake.state();
        let tests = state.tested.iter().filter(|n| **n == tested);
        assert_eq!(tests.count(), 3, "when it was new, the late one, and again");
    }

    /// A pool that is dropped while a session is opened closes that one too.
    #[test]
    fn a_dropped_pool_ends_whatever_is_under_way() {
        for late in [false, true] {
            let p = pool(4, &Arc::default());
            p.fake.hold(true);
            let (ticket, _answer, go) = p.hang().unwrap();
            let _second = p.hang().unwrap();
            until("a third is opened", || p.fake.state().holding == 1);
            if late {
                p.pool.chores_are_late();
            }
            let (lost, fake) = (Arc::clone(&p.lost), Arc::clone(&p.fake));
            drop(p);
            assert_eq!(lost.count(), usize::from(late));
            fake.hold(false);
            go.send(Went::Well).unwrap();
            drop((ticket, _second));
            until("all are closed", || fake.is_open() == 0);
            until("none is lost", || lost.count() == 0);
        }
    }
}

//! The threads that call the module.
//!
//! A call blocks, and one that hangs cannot be stopped from outside. So each runs on a thread
//! of a small pool, and whoever asked for it waits no longer than its time. A call that is not
//! back by then is given up: its answer, when it comes, goes nowhere, and its thread is counted
//! as lost until it does come back, when it works again or, if its place was taken, ends.
//! Meanwhile another thread takes its place, as long as fewer than [`MAX_LOST`] threads are
//! lost to the module: across every pool of the process, so that keys reloads do not collect
//! hung threads. When there is no thread left to ask, a call fails at once.
//!
//! [`MAX_LOST`] is where no new thread is started, and not the most that can be lost: the calls
//! under way when the eighth is lost can hang too. So at most 7 threads and those that all pools
//! have at that time are lost.
//!
//! An HSM that is slow is not one that hangs. When more is asked for than it signs, calls wait,
//! and one that has waited until too little of its time is left ([`time_needed`]) is not made:
//! it would be given up while the HSM works on it, and a thread that is fine would count as
//! lost. Whoever asked is told that the HSM is behind. A call that nobody waits for any more
//! is never made.
//!
//! The audit log's calls are taken before the tokens', and with two or more threads the tokens'
//! calls never hold the last one. So however many tokens are asked for, the audit log has a
//! thread.
//!
//! What a thread works with (its session) is made on it, stays on it and is dropped on it.

use std::collections::{HashMap, VecDeque};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use attenuo_token::SignatureClass;

/// No new thread is started while so many are lost to a module.
pub(super) const MAX_LOST: usize = 8;
/// Most calls that wait for a thread, for the tokens and for the rest alike. More than this
/// means that the HSM is far behind.
pub(super) const MAX_WAITING: usize = 256;
/// How many of the last calls [`time_needed`] looks at.
const RECENT: usize = 16;

/// How much of its time a call that waited must have left to be made: twice what the slowest of
/// the last calls took, so that an HSM that signs in 2 ms and one that needs 200 ms are both
/// asked as late as is safe. At least a tenth of `timeout`, since a thread may be woken late, and
/// at most three quarters of it, so that a call that did not wait is always made, however slow
/// the last ones were.
fn time_needed(slowest: Duration, timeout: Duration) -> Duration {
    (slowest * 2).clamp(timeout / 10, timeout / 4 * 3)
}

/// The threads lost to one module, in every pool.
#[derive(Debug, Default)]
pub(super) struct Lost(AtomicUsize);

impl Lost {
    pub(super) fn count(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }

    fn room(&self) -> bool {
        self.count() < MAX_LOST
    }

    /// Count this thread as lost while `f` runs: something nobody waits for.
    fn during(&self, f: impl FnOnce()) {
        self.0.fetch_add(1, Ordering::SeqCst);
        let _ = catch_unwind(AssertUnwindSafe(f));
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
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
type Deliver = Box<dyn FnOnce()>;
/// A call. It is given the thread's `S`, or why it is not made, and returns what hands its
/// answer over, which runs only when the call was not given up.
type Job<S> = Box<dyn FnOnce(Result<&mut S, Refused>) -> Deliver + Send>;

/// Why a call was not made.
#[derive(Debug)]
pub(super) enum Refused {
    /// Every thread it could have is lost to the module, and no new one may be started.
    AllLost,
    /// It waited for a thread until too little of its time was left.
    Behind {
        waited: Duration,
        left: Duration,
        needed: Duration,
    },
    /// [`MAX_WAITING`] calls wait already.
    Full,
    /// No thread could be started.
    NoThread(std::io::Error),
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
    work: Work,
    since: Instant,
    /// When whoever asked stops waiting.
    by: Instant,
    job: Job<S>,
}

struct UnderWay {
    work: Work,
    since: Instant,
}

struct State<S> {
    /// The calls that wait: the audit log's and a start's, and the tokens'.
    first: VecDeque<Waiting<S>>,
    tokens: VecDeque<Waiting<S>>,
    /// The calls under way that somebody waits for.
    running: HashMap<u64, UnderWay>,
    /// How long the last signatures took.
    recent: VecDeque<Duration>,
    /// Threads that wait for a call or look for one next: one that was just started, or that
    /// hands over an answer, is there for the next call, and no other is started for it.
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

    /// The call `id` is over, or given up: what it was, and how long it took is kept in mind.
    fn ended(&mut self, id: u64) -> bool {
        let Some(call) = self.running.remove(&id) else {
            return false;
        };
        if call.work != Work::Start {
            self.recent.truncate(RECENT - 1);
            self.recent.push_front(call.since.elapsed());
        }
        true
    }

    /// Why `call`, which waits no longer or may not be made, was not made.
    fn behind(&self, call: &Waiting<S>, timeout: Duration) -> Refused {
        let slowest = self.recent.iter().max().copied().unwrap_or_default();
        let now = Instant::now();
        Refused::Behind {
            waited: now.saturating_duration_since(call.since),
            left: call.by.saturating_duration_since(now),
            needed: time_needed(slowest, timeout),
        }
    }
}

struct Shared<S> {
    state: Mutex<State<S>>,
    /// There may be a call to take, or the pool is closed.
    changed: Condvar,
    make: Box<dyn Fn() -> S + Send + Sync>,
    /// Most live threads.
    most: usize,
    /// The time a call has when it does not wait.
    timeout: Duration,
    lost: Arc<Lost>,
}

/// A pool of at most `most` live threads. Dropping it ends them, each once its call is back.
pub(super) struct Pool<S: 'static>(Arc<Shared<S>>);

/// A call that was taken. Dropping it gives the call up, unless it has ended.
pub(super) struct Ticket<S: 'static> {
    shared: Arc<Shared<S>>,
    id: u64,
    work: Work,
}

/// What a thread does next.
enum Next<S> {
    Make(u64, Job<S>),
    Refuse(Job<S>, Refused),
    Nothing,
}

/// Tell whoever asked for `job` that it is not made. Never with the state locked.
fn refuse<S>(job: Job<S>, why: Refused) {
    let _ = catch_unwind(AssertUnwindSafe(|| job(Err(why))()));
}

impl<S: 'static> Pool<S> {
    /// A pool whose threads each work with what `make` makes, for calls that have `timeout`
    /// each. No thread is started yet.
    pub(super) fn new(
        most: usize,
        timeout: Duration,
        lost: Arc<Lost>,
        make: impl Fn() -> S + Send + Sync + 'static,
    ) -> Self {
        Self(Arc::new(Shared {
            state: Mutex::new(State {
                first: VecDeque::new(),
                tokens: VecDeque::new(),
                running: HashMap::new(),
                recent: VecDeque::new(),
                idle: 0,
                live: 0,
                next: 0,
                closed: false,
            }),
            changed: Condvar::new(),
            make: Box::new(make),
            most,
            timeout,
            lost,
        }))
    }

    /// Have `job` run on one of the threads for somebody who waits until `by`. When it cannot be
    /// made after all, `job` is told why.
    ///
    /// # Errors
    ///
    /// [`Refused`], when that is known now. The job is dropped.
    pub(super) fn submit(
        &self,
        work: Work,
        by: Instant,
        job: Job<S>,
    ) -> Result<Ticket<S>, Refused> {
        let shared = &self.0;
        let mut state = shared.state();
        if state.line(work).len() >= MAX_WAITING {
            return Err(Refused::Full);
        }
        let id = state.next;
        state.next += 1;
        state.line(work).push_back(Waiting {
            id,
            work,
            since: Instant::now(),
            by,
            job,
        });
        let started = shared.staff(&mut state);
        if !shared.has_thread(&state, work) {
            let _job = state.line(work).pop_back();
            drop(state);
            return Err(started.err().map_or(Refused::AllLost, Refused::NoThread));
        }
        drop(state);
        shared.changed.notify_one();
        Ok(Ticket {
            shared: Arc::clone(shared),
            id,
            work,
        })
    }
}

impl<S: 'static> Drop for Pool<S> {
    fn drop(&mut self) {
        let mut state = self.0.state();
        state.closed = true;
        let waiting = (
            std::mem::take(&mut state.first),
            std::mem::take(&mut state.tokens),
        );
        drop(state);
        drop(waiting);
        self.0.changed.notify_all();
    }
}

impl<S: 'static> Ticket<S> {
    /// Stop waiting for the call, and say what became of it.
    pub(super) fn give_up(self) -> GivenUp {
        self.end()
    }

    fn end(&self) -> GivenUp {
        let shared = &self.shared;
        let mut state = shared.state();
        if !state.ended(self.id) {
            let line = state.line(self.work);
            let at = line.iter().position(|call| call.id == self.id);
            let Some(call) = at.and_then(|at| line.remove(at)) else {
                return GivenUp::Ended;
            };
            let why = state.behind(&call, shared.timeout);
            drop(state);
            return GivenUp::NotMade(why);
        }
        state.live -= 1;
        shared.lost.0.fetch_add(1, Ordering::SeqCst);
        tracing::warn!(
            target: crate::external_signer::core::LOG_TARGET,
            lost = shared.lost.count(),
            no_new_thread_at = MAX_LOST,
            "[issuer.pkcs11]: a call into the module did not come back in time; it is given \
             up, and its thread is lost until it does"
        );
        if let Err(e) = shared.staff(&mut state) {
            tracing::warn!(
                target: crate::external_signer::core::LOG_TARGET,
                error = %e,
                "[issuer.pkcs11]: no thread could be started in its place"
            );
        }
        // Those that no thread will ever take.
        let mut stranded = VecDeque::new();
        for work in [
            Work::Sign(SignatureClass::Audit),
            Work::Sign(SignatureClass::Token),
        ] {
            if !shared.has_thread(&state, work) {
                stranded.append(state.line(work));
            }
        }
        drop(state);
        // A thread that waits may take a token's call now.
        shared.changed.notify_one();
        for call in stranded {
            refuse(call.job, Refused::AllLost);
        }
        GivenUp::UnderWay
    }
}

impl<S: 'static> Drop for Ticket<S> {
    fn drop(&mut self) {
        self.end();
    }
}

impl<S: 'static> Shared<S> {
    fn state(&self) -> MutexGuard<'_, State<S>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Most threads that may make calls for tokens at a time: all but one of those there are or
    /// can be. A pool of one thread has none to keep.
    fn most_for_tokens(&self, state: &State<S>) -> usize {
        if self.most == 1 {
            return 1;
        }
        let there = if self.lost.room() {
            self.most
        } else {
            state.live
        };
        there.saturating_sub(1)
    }

    /// Whether a thread will ever take a call of `work`.
    fn has_thread(&self, state: &State<S>, work: Work) -> bool {
        state.live > 0 && (!work.is_token() || self.most_for_tokens(state) > 0)
    }

    /// How many of the tokens' calls may be taken now.
    fn token_places(&self, state: &State<S>) -> usize {
        let running = state.running.values().filter(|c| c.work.is_token()).count();
        self.most_for_tokens(state).saturating_sub(running)
    }

    /// Start a thread when more calls can be taken than threads wait for one, there is a place,
    /// and not too many are lost.
    fn staff(self: &Arc<Self>, state: &mut State<S>) -> std::io::Result<()> {
        let tokens = state.tokens.len().min(self.token_places(state));
        if state.closed
            || state.first.len() + tokens <= state.idle
            || state.live >= self.most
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

    /// The call that a thread, which is idle until then, takes now: the oldest of the audit
    /// log's, else the oldest of the tokens' when one of those may run.
    fn next(&self, state: &mut State<S>) -> Next<S> {
        let mut call = state.first.pop_front();
        if call.is_none() && self.token_places(state) > 0 {
            call = state.tokens.pop_front();
        }
        let Some(call) = call else {
            return Next::Nothing;
        };
        let behind = state.behind(&call, self.timeout);
        if call.work != Work::Start
            && matches!(&behind, Refused::Behind { left, needed, .. } if left < needed)
        {
            return Next::Refuse(call.job, behind);
        }
        let since = Instant::now();
        let work = call.work;
        state.running.insert(call.id, UnderWay { work, since });
        state.idle -= 1;
        Next::Make(call.id, call.job)
    }

    /// What a thread does until the pool closes or its place is taken.
    fn work(&self) {
        // Made inside a call, so that a panic there is an error of that call too.
        let mut own: Option<S> = None;
        loop {
            let next = {
                let mut state = self.state();
                loop {
                    if state.closed {
                        state.live -= 1;
                        drop(state);
                        return self.lost.during(move || drop(own));
                    }
                    match self.next(&mut state) {
                        Next::Nothing => {}
                        next => break next,
                    }
                    state = self
                        .changed
                        .wait(state)
                        .unwrap_or_else(PoisonError::into_inner);
                }
            };
            let (id, job) = match next {
                Next::Make(id, job) => (id, job),
                Next::Refuse(job, why) => {
                    refuse(job, why);
                    continue;
                }
                Next::Nothing => continue,
            };
            let answer = catch_unwind(AssertUnwindSafe(|| {
                job(Ok(own.get_or_insert_with(|| (self.make)())))
            }));
            if answer.is_err() {
                // The module's answer broke a rule of `cryptoki`'s. What the thread had in hand
                // is not to be trusted; its end is part of this call.
                let broken = own.take();
                let _ = catch_unwind(AssertUnwindSafe(move || drop(broken)));
            }
            let mut state = self.state();
            if state.ended(id) {
                state.idle += 1;
                drop(state);
                // Dropped when it panicked: whoever waits is told by the closed channel.
                if let Ok(deliver) = answer {
                    deliver();
                }
                continue;
            }
            // The call was given up while it ran: its answer goes nowhere.
            if state.closed || state.live >= self.most {
                drop(state);
                let _ = catch_unwind(AssertUnwindSafe(move || drop(own)));
                self.lost.0.fetch_sub(1, Ordering::SeqCst);
                return;
            }
            state.live += 1;
            state.idle += 1;
            self.lost.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::{channel, sync_channel, Receiver, RecvError, RecvTimeoutError, Sender};
    use SignatureClass::{Audit, Token};

    /// The time a call has: far more than any machine needs for one.
    const TIMEOUT: Duration = Duration::from_secs(60);

    /// The number of a thread, which counts itself while it lives.
    struct Own(usize, Arc<AtomicUsize>);

    impl Drop for Own {
        fn drop(&mut self) {
            self.1.fetch_sub(1, Ordering::SeqCst);
        }
    }

    struct Pooled {
        pool: Pool<Own>,
        lost: Arc<Lost>,
        /// Threads that live.
        threads: Arc<AtomicUsize>,
        made: Arc<AtomicUsize>,
    }

    fn pool(most: usize, lost: &Arc<Lost>) -> Pooled {
        let (threads, made) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (t, m) = (Arc::clone(&threads), Arc::clone(&made));
        Pooled {
            pool: Pool::new(most, TIMEOUT, Arc::clone(lost), move || {
                t.fetch_add(1, Ordering::SeqCst);
                Own(m.fetch_add(1, Ordering::SeqCst), Arc::clone(&t))
            }),
            lost: Arc::clone(lost),
            threads,
            made,
        }
    }

    /// The number of the thread that made a call, or why none did.
    type Answer = Receiver<Result<usize, Refused>>;
    /// A call: its ticket, its answer, and what lets it end.
    type Asked = (Ticket<Own>, Answer, Sender<()>);

    impl Pooled {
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
            let (go, wait) = channel::<()>();
            let (send, answer) = sync_channel(1);
            let job: Job<Own> = Box::new(move |own| {
                let answer = own.map(|own| {
                    begins();
                    let _ = wait.recv();
                    own.0
                });
                Box::new(move || send.send(answer).unwrap_or(()))
            });
            let by = Instant::now() + within;
            let ticket = self.pool.submit(Work::Sign(class), by, job)?;
            Ok((ticket, answer, go))
        }

        /// As [`Self::submit`], once the call is under way.
        fn hang_for(&self, class: SignatureClass) -> Result<Asked, Refused> {
            let (begun, begins) = channel();
            let asked = self.submit_with(class, TIMEOUT, move || begun.send(()).unwrap())?;
            begins.recv_timeout(Duration::from_secs(10)).unwrap();
            Ok(asked)
        }

        fn hang(&self) -> Result<Asked, Refused> {
            self.hang_for(Audit)
        }

        fn ask(&self) -> Result<usize, Refused> {
            let (ticket, answer, go) = self.hang()?;
            go.send(()).unwrap();
            let number = given(&answer).unwrap();
            drop(ticket);
            Ok(number)
        }

        /// How many calls for tokens, and how many others, are under way.
        fn running(&self) -> (usize, usize) {
            let state = self.pool.0.state();
            let tokens = state.running.values().filter(|c| c.work.is_token());
            let tokens = tokens.count();
            (tokens, state.running.len() - tokens)
        }
    }

    fn given(answer: &Answer) -> Result<usize, Refused> {
        answer.recv_timeout(Duration::from_secs(10)).unwrap()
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

    /// Calls one after the other use one thread, calls at the same time as many as there may
    /// be, and the rest wait their turn.
    #[test]
    fn threads_are_made_as_they_are_needed_up_to_the_most() {
        let p = pool(2, &Arc::default());
        for _ in 0..5 {
            assert_eq!(p.ask().unwrap(), 0);
        }
        let (a, b) = (p.hang().unwrap(), p.hang().unwrap());
        let (third, answer, go) = p.submit(Audit, TIMEOUT).unwrap();
        go.send(()).unwrap();
        let early = answer.recv_timeout(Duration::from_millis(100));
        assert!(matches!(early, Err(RecvTimeoutError::Timeout)));
        assert_eq!(p.made.load(Ordering::SeqCst), 2);
        a.2.send(()).unwrap();
        given(&answer).unwrap();
        b.2.send(()).unwrap();
        // The threads end with the pool, and nothing was ever lost.
        let (lost, threads) = (Arc::clone(&p.lost), Arc::clone(&p.threads));
        drop((a.0, b.0, third));
        drop(p);
        until("the threads end", || threads.load(Ordering::SeqCst) == 0);
        until("none is lost", || lost.count() == 0);
    }

    /// A call that is given up frees its place at once. Its thread, when it is back, answers
    /// nobody, and ends when its place was taken or works again when it was not.
    #[test]
    fn a_late_thread_answers_nobody() {
        let p = pool(1, &Arc::default());
        let (ticket, answer, go) = p.hang().unwrap();
        assert!(matches!(ticket.give_up(), GivenUp::UnderWay));
        assert_eq!(p.lost.count(), 1);
        assert_eq!(p.ask().unwrap(), 1, "another thread took the place");
        go.send(()).unwrap();
        until("the late thread ends", || p.lost.count() == 0);
        assert!(matches!(answer.recv(), Err(RecvError)), "no answer");
        until("one thread is left", || {
            p.threads.load(Ordering::SeqCst) == 1
        });
        // Now its place stays free, since nothing is asked meanwhile.
        let (ticket, _answer, go) = p.hang().unwrap();
        drop(ticket);
        go.send(()).unwrap();
        until("the late thread is back", || p.lost.count() == 0);
        assert_eq!(p.ask().unwrap(), 1, "the same thread");
        assert_eq!(p.made.load(Ordering::SeqCst), 2);
    }

    /// The calls that wait go on when one is given up: a new thread takes its place without
    /// anybody asking for more.
    #[test]
    fn a_call_that_is_given_up_leaves_its_place_to_those_that_wait() {
        let p = pool(1, &Arc::default());
        let (hangs, _, _go) = p.hang().unwrap();
        let (_ticket, answer, go) = p.submit(Audit, TIMEOUT).unwrap();
        go.send(()).unwrap();
        drop(hangs);
        assert_eq!(given(&answer).unwrap(), 1);
    }

    /// With [`MAX_LOST`] threads lost no more are made, by this pool or by another of the same
    /// module, and a call is refused at once; when one is back, calls work again.
    #[test]
    fn a_module_that_hangs_takes_a_bounded_number_of_threads() {
        let lost = Arc::default();
        let (p, reloaded) = (pool(1, &lost), pool(1, &lost));
        let mut hanging = Vec::new();
        for n in 0..MAX_LOST {
            assert_eq!(lost.count(), n);
            let (ticket, _, go) = p.hang().unwrap();
            drop(ticket);
            hanging.push(go);
        }
        for pool in [&p, &reloaded] {
            for _ in 0..20 {
                assert!(matches!(pool.ask(), Err(Refused::AllLost)));
            }
        }
        assert_eq!(p.made.load(Ordering::SeqCst), MAX_LOST);
        assert_eq!(reloaded.made.load(Ordering::SeqCst), 0);
        hanging.pop().unwrap().send(()).unwrap();
        until("one is back", || lost.count() < MAX_LOST);
        p.ask().unwrap();
        reloaded.ask().unwrap();
        drop(hanging);
        until("all are back", || lost.count() == 0);
    }

    /// The calls that wait when the last thread is lost are told, and not left waiting; and
    /// only so many may wait, the tokens' and the others apart.
    #[test]
    fn nobody_waits_for_a_thread_that_never_comes() {
        let p = pool(1, &Arc::default());
        let mut hanging = Vec::new();
        for _ in 1..MAX_LOST {
            let (ticket, _, go) = p.hang().unwrap();
            drop(ticket);
            hanging.push(go);
        }
        let (last, _, go) = p.hang().unwrap();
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
        assert_eq!(p.lost.count(), MAX_LOST - 1);
        drop(last);
        for (_, answer, _) in &waiting {
            assert!(matches!(given(answer), Err(Refused::AllLost)));
        }
        drop((hanging, go));
    }

    /// Tokens' calls leave one thread to the audit log, whose calls are made at once however
    /// many wait for a token. Two audit calls at a time are made as well, before any token's.
    #[test]
    fn a_thread_is_kept_for_the_audit_log() {
        let p = pool(3, &Arc::default());
        let mut tokens: Vec<_> = (0..50).map(|_| p.submit(Token, TIMEOUT).unwrap()).collect();
        until("two run", || p.running() == (2, 0));
        let first = p.submit(Audit, TIMEOUT).unwrap();
        until("the audit log's runs", || p.running() == (2, 1));
        let second = p.submit(Audit, TIMEOUT).unwrap();
        // The next thread that is free takes the audit log's.
        tokens[0].2.send(()).unwrap();
        until("the second runs", || p.running() == (1, 2));
        for audit in [first, second] {
            audit.2.send(()).unwrap();
            given(&audit.1).unwrap();
        }
        until("tokens go on", || p.running() == (2, 0));
        assert_eq!(p.made.load(Ordering::SeqCst), 3);
        // When a token's call is given up, a thread that is there takes the next.
        until("one waits", || p.pool.0.state().idle == 1);
        drop(tokens.remove(1));
        until("two run", || p.running() == (2, 0));
        for (_, _, go) in &tokens {
            let _ = go.send(());
        }
        for (_, answer, _) in &tokens {
            given(answer).unwrap();
        }
        until("the late one is back", || p.lost.count() == 0);
    }

    /// With one thread there is none to keep: the audit log's calls go first.
    #[test]
    fn the_audit_log_goes_first() {
        let p = pool(1, &Arc::default());
        let (_ticket, _answer, hangs) = p.hang_for(Token).unwrap();
        let token = p.submit(Token, TIMEOUT).unwrap();
        let audit = p.submit(Audit, TIMEOUT).unwrap();
        hangs.send(()).unwrap();
        until("the audit log's runs", || p.running() == (0, 1));
        audit.2.send(()).unwrap();
        token.2.send(()).unwrap();
        given(&audit.1).unwrap();
        given(&token.1).unwrap();
    }

    /// When no new thread may be made, the last one there is stays the audit log's: tokens that
    /// wait are told, and those that come are refused at once, until a thread is back.
    #[test]
    fn tokens_do_not_take_the_last_thread() {
        let p = pool(2, &Arc::default());
        let mut hanging = Vec::new();
        for _ in 1..MAX_LOST {
            let (ticket, _, go) = p.hang_for(Token).unwrap();
            drop(ticket);
            hanging.push(go);
        }
        let last = p.hang_for(Token).unwrap();
        // So that there are two threads.
        p.ask().unwrap();
        let waits = p.submit(Token, TIMEOUT).unwrap();
        drop(last.0);
        assert!(matches!(given(&waits.1), Err(Refused::AllLost)));
        assert!(matches!(p.submit(Token, TIMEOUT), Err(Refused::AllLost)));
        p.ask().unwrap();
        last.2.send(()).unwrap();
        until("one is back", || p.lost.count() < MAX_LOST);
        let token = p.submit(Token, TIMEOUT).unwrap();
        token.2.send(()).unwrap();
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
            good.2.send(()).unwrap();
            hangs.send(()).unwrap();
            let Err(Refused::Behind { left, needed, .. }) = given(&late.1) else {
                panic!("it was made");
            };
            assert!(left < needed && needed >= TIMEOUT / 10);
            given(&good.1).unwrap();
            assert!(matches!(late.0.give_up(), GivenUp::Ended));
            assert_eq!(p.lost.count(), 0);
        }
        // A start is made with whatever is left.
        let p = pool(1, &Arc::default());
        let (send, answer) = sync_channel(1);
        let job: Job<Own> = Box::new(move |own| {
            let made = own.is_ok();
            Box::new(move || send.send(made).unwrap_or(()))
        });
        let _ticket = p.pool.submit(Work::Start, Instant::now(), job).unwrap();
        assert!(answer.recv_timeout(Duration::from_secs(10)).unwrap());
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
        hangs.send(()).unwrap();
        p.ask().unwrap();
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
            state.running.insert(7, UnderWay { work, since });
            assert!(state.ended(7));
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
    }

    /// A call that panics is over, and its thread goes on with a new session.
    #[test]
    fn a_panic_ends_the_call_and_not_the_thread() {
        let p = pool(1, &Arc::default());
        assert_eq!(p.ask().unwrap(), 0);
        let (send, answer) = sync_channel::<()>(1);
        let by = Instant::now() + TIMEOUT;
        let job: Job<Own> = Box::new(move |_| {
            let _send = send;
            panic!("odd answer")
        });
        let _ticket = p.pool.submit(Work::Sign(Audit), by, job).unwrap();
        assert_eq!(answer.recv(), Err(RecvError));
        assert_eq!(p.ask().unwrap(), 1, "what it worked with is new");
        assert_eq!(p.lost.count(), 0);
        until("the old one is gone", || {
            p.threads.load(Ordering::SeqCst) == 1
        });
    }

    /// When what a thread works with cannot be made, that is the end of the call and not of the
    /// thread: the place is there for the next one.
    #[test]
    fn a_panic_before_the_call_keeps_the_place() {
        let tries = Arc::new(AtomicUsize::new(0));
        let (count, lost) = (Arc::clone(&tries), Arc::new(Lost::default()));
        let pool = Pool::new(1, TIMEOUT, Arc::clone(&lost), move || {
            let n = count.fetch_add(1, Ordering::SeqCst);
            assert!(n >= 2, "not yet");
            n
        });
        for n in 0..3 {
            let (send, answer) = sync_channel(1);
            let job: Job<usize> = Box::new(move |own| {
                let own = *own.unwrap();
                Box::new(move || send.send(own).unwrap_or(()))
            });
            let by = Instant::now() + TIMEOUT;
            let _ticket = pool.submit(Work::Sign(Audit), by, job).unwrap();
            let got = answer.recv_timeout(Duration::from_secs(10)).ok();
            assert_eq!(got, (n == 2).then_some(2));
            assert_eq!(pool.0.state().live, 1);
        }
        until("no thread is lost", || lost.count() == 0);
    }
}

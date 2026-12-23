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
//! What a thread works with (its session) is made on it, stays on it and is dropped on it.

use std::collections::{HashSet, VecDeque};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

/// Most threads that may be lost to a module before no new one is started.
pub(super) const MAX_LOST: usize = 8;
/// Most calls that wait for a thread. More than this means that the HSM is far behind.
const MAX_WAITING: usize = 256;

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

/// Hands an answer to whoever asked for it.
type Deliver = Box<dyn FnOnce()>;
/// A call: it works with the thread's `S` and returns what hands its answer over, which runs
/// only when the call was not given up.
type Job<S> = Box<dyn FnOnce(&mut S) -> Deliver + Send>;

/// Why a call was not taken.
#[derive(Debug)]
pub(super) enum Refused {
    /// Every thread is lost to the module, and no new one may be started.
    AllLost,
    /// [`MAX_WAITING`] calls wait already.
    Full,
    /// No thread could be started.
    NoThread(std::io::Error),
}

struct State<S> {
    waiting: VecDeque<(u64, Job<S>)>,
    /// The calls under way that somebody waits for.
    running: HashSet<u64>,
    /// Threads waiting for a call.
    idle: usize,
    /// Threads that are not lost.
    live: usize,
    next: u64,
    closed: bool,
}

struct Shared<S> {
    state: Mutex<State<S>>,
    /// There is a call to take, or the pool is closed.
    work: Condvar,
    make: Box<dyn Fn() -> S + Send + Sync>,
    /// Most live threads.
    most: usize,
    lost: Arc<Lost>,
}

/// A pool of at most `most` live threads. Dropping it ends them, each once its call is back.
pub(super) struct Pool<S: 'static>(Arc<Shared<S>>);

/// A call that was taken. Dropping it gives the call up, unless it has ended.
pub(super) struct Ticket<S: 'static> {
    shared: Arc<Shared<S>>,
    id: u64,
}

impl<S: 'static> Pool<S> {
    /// A pool whose threads each work with what `make` makes. No thread is started yet.
    pub(super) fn new(
        most: usize,
        lost: Arc<Lost>,
        make: impl Fn() -> S + Send + Sync + 'static,
    ) -> Self {
        Self(Arc::new(Shared {
            state: Mutex::new(State {
                waiting: VecDeque::new(),
                running: HashSet::new(),
                idle: 0,
                live: 0,
                next: 0,
                closed: false,
            }),
            work: Condvar::new(),
            make: Box::new(make),
            most,
            lost,
        }))
    }

    /// Have `job` run on one of the threads.
    ///
    /// # Errors
    ///
    /// [`Refused`], and the job is dropped.
    pub(super) fn submit(&self, job: Job<S>) -> Result<Ticket<S>, Refused> {
        let shared = &self.0;
        let mut state = shared.state();
        if state.waiting.len() >= MAX_WAITING {
            return Err(Refused::Full);
        }
        let id = state.next;
        state.next += 1;
        state.waiting.push_back((id, job));
        let started = shared.staff(&mut state);
        if state.live == 0 {
            state.waiting.clear();
            return Err(started.err().map_or(Refused::AllLost, Refused::NoThread));
        }
        drop(state);
        shared.work.notify_one();
        Ok(Ticket {
            shared: Arc::clone(shared),
            id,
        })
    }

    /// Whether no thread is left to ask and none may be started.
    pub(super) fn all_lost(&self) -> bool {
        self.0.state().live == 0 && !self.0.lost.room()
    }
}

impl<S: 'static> Drop for Pool<S> {
    fn drop(&mut self) {
        let mut state = self.0.state();
        state.closed = true;
        let waiting = std::mem::take(&mut state.waiting);
        drop(state);
        drop(waiting);
        self.0.work.notify_all();
    }
}

impl<S: 'static> Drop for Ticket<S> {
    fn drop(&mut self) {
        let mut state = self.shared.state();
        let mut dropped = Vec::new();
        if state.running.remove(&self.id) {
            state.live -= 1;
            self.shared.lost.0.fetch_add(1, Ordering::SeqCst);
            tracing::warn!(
                target: crate::external_signer::core::LOG_TARGET,
                lost = self.shared.lost.count(),
                most = MAX_LOST,
                "[issuer.pkcs11]: a call into the module did not come back in time; it is given \
                 up, and its thread is lost until it does"
            );
            if let Err(e) = self.shared.staff(&mut state) {
                tracing::warn!(
                    target: crate::external_signer::core::LOG_TARGET,
                    error = %e,
                    "[issuer.pkcs11]: no thread could be started in its place"
                );
            }
            // With no thread left nobody will ever take them.
            if state.live == 0 {
                dropped.extend(std::mem::take(&mut state.waiting));
            }
        } else if let Some(at) = state.waiting.iter().position(|(id, _)| *id == self.id) {
            dropped.extend(state.waiting.remove(at));
        }
        drop(state);
        drop(dropped);
    }
}

impl<S: 'static> Shared<S> {
    fn state(&self) -> MutexGuard<'_, State<S>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Start a thread when more calls wait than threads do, there is a place, and not too many
    /// are lost.
    fn staff(self: &Arc<Self>, state: &mut State<S>) -> std::io::Result<()> {
        if state.closed
            || state.waiting.len() <= state.idle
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
        Ok(())
    }

    /// What a thread does until the pool closes or its place is taken.
    fn work(&self) {
        let mut own = (self.make)();
        loop {
            let (id, job) = {
                let mut state = self.state();
                loop {
                    if state.closed {
                        state.live -= 1;
                        drop(state);
                        return self.lost.during(move || drop(own));
                    }
                    if let Some(next) = state.waiting.pop_front() {
                        state.running.insert(next.0);
                        break next;
                    }
                    state.idle += 1;
                    state = self
                        .work
                        .wait(state)
                        .unwrap_or_else(PoisonError::into_inner);
                    state.idle -= 1;
                }
            };
            let answer = catch_unwind(AssertUnwindSafe(|| job(&mut own)));
            if answer.is_err() {
                // The module's answer broke a rule of `cryptoki`'s. What the thread had in hand
                // is not to be trusted; its end is part of this call.
                let broken = std::mem::replace(&mut own, (self.make)());
                let _ = catch_unwind(AssertUnwindSafe(move || drop(broken)));
            }
            let mut state = self.state();
            if state.running.remove(&id) {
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
            self.lost.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::{channel, sync_channel, Receiver, RecvTimeoutError, Sender};
    use std::time::Duration;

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
            pool: Pool::new(most, Arc::clone(lost), move || {
                t.fetch_add(1, Ordering::SeqCst);
                Own(m.fetch_add(1, Ordering::SeqCst), Arc::clone(&t))
            }),
            lost: Arc::clone(lost),
            threads,
            made,
        }
    }

    type Asked = (Ticket<Own>, Receiver<usize>, Sender<()>);

    impl Pooled {
        /// A call that ends when it is told to, and answers with its thread's number.
        fn hang(&self) -> Result<Asked, Refused> {
            let (go, wait) = channel::<()>();
            let (send, answer) = sync_channel(1);
            let (begun, begins) = sync_channel(1);
            let ticket = self.pool.submit(Box::new(move |own| {
                let _ = begun.send(());
                let _ = wait.recv();
                let number = own.0;
                Box::new(move || send.send(number).unwrap_or(()))
            }))?;
            let _ = begins.recv_timeout(Duration::from_secs(10));
            Ok((ticket, answer, go))
        }

        fn ask(&self) -> Result<usize, Refused> {
            let (ticket, answer, go) = self.hang()?;
            go.send(()).unwrap();
            let number = answer.recv_timeout(Duration::from_secs(10)).unwrap();
            drop(ticket);
            Ok(number)
        }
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
            // It has given its answer, and may not wait for the next call yet.
            until("the thread is free", || p.pool.0.state().idle == 1);
        }
        let (a, b) = (p.hang().unwrap(), p.hang().unwrap());
        let (send, answer) = sync_channel(1);
        let _third = p
            .pool
            .submit(Box::new(move |own| {
                let number = own.0;
                Box::new(move || send.send(number).unwrap_or(()))
            }))
            .unwrap();
        let early = answer.recv_timeout(Duration::from_millis(100));
        assert_eq!(early, Err(RecvTimeoutError::Timeout));
        assert_eq!(p.made.load(Ordering::SeqCst), 2);
        a.2.send(()).unwrap();
        assert!(answer.recv_timeout(Duration::from_secs(10)).is_ok());
        b.2.send(()).unwrap();
        // The threads end with the pool, and nothing was ever lost.
        let (lost, threads) = (Arc::clone(&p.lost), Arc::clone(&p.threads));
        drop((a.0, b.0, _third));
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
        drop(ticket);
        assert_eq!(p.lost.count(), 1);
        assert_eq!(p.ask().unwrap(), 1, "another thread took the place");
        go.send(()).unwrap();
        until("the late thread ends", || p.lost.count() == 0);
        assert_eq!(answer.recv(), Err(std::sync::mpsc::RecvError), "no answer");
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
            assert!(pool.pool.all_lost());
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
    /// only so many may wait.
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
        for _ in 0..MAX_WAITING {
            let (send, answer) = sync_channel::<()>(1);
            let ticket = p
                .pool
                .submit(Box::new(move |_| {
                    Box::new(move || send.send(()).unwrap_or(()))
                }))
                .unwrap();
            waiting.push((ticket, answer));
        }
        let full = p.pool.submit(Box::new(|_| Box::new(|| ())));
        assert!(matches!(full, Err(Refused::Full)));
        // One that gives up while it waits leaves no thread lost.
        drop(waiting.pop());
        assert_eq!(p.lost.count(), MAX_LOST - 1);
        drop(last);
        for (_, answer) in &waiting {
            assert_eq!(answer.recv(), Err(std::sync::mpsc::RecvError));
        }
        drop((hanging, go));
    }

    /// A call that panics is over, and its thread goes on with a new session.
    #[test]
    fn a_panic_ends_the_call_and_not_the_thread() {
        let p = pool(1, &Arc::default());
        assert_eq!(p.ask().unwrap(), 0);
        let (send, answer) = sync_channel::<()>(1);
        let _ticket = p
            .pool
            .submit(Box::new(move |_| {
                let _send = send;
                panic!("odd answer")
            }))
            .unwrap();
        assert_eq!(answer.recv(), Err(std::sync::mpsc::RecvError));
        assert_eq!(p.ask().unwrap(), 1, "what it worked with is new");
        assert_eq!(p.lost.count(), 0);
        until("the old one is gone", || {
            p.threads.load(Ordering::SeqCst) == 1
        });
    }
}

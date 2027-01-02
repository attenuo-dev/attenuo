//! Turns for policy work, shared fairly between the tenants (ADR-0039, point 27).
//!
//! Evaluating the policy and fingerprinting a result take a core for as long as they last, and
//! a server has few cores. So with tenancy on only so many of these run at once
//! (`[limits] max_decisions_at_once`), and the turns go round the tenants that wait: each
//! tenant has one before any has a second. A tenant that waits alone may have every turn.
//!
//! A tenant that has none gets one at once, also when all are taken: it never waits for work
//! of another tenant that runs already, and the system shares the cores between them. So at
//! most as many more than the bound run as there are tenants.
//!
//! A turn covers the work on a core alone. The store is read before it is asked for and written
//! after it is back, so a slow store holds no turn. Whoever waits does so on a thread of its
//! own ([`Turns::take`] blocks), and the server starts as many threads as there can be waiters.
//!
//! Without tenancy there is no line, and nothing here runs.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use attenuo_core::tenant::TenantId;

/// The turns of a server and who waits for one.
#[derive(Debug)]
pub(crate) struct Turns {
    /// How long a decision waits for its turn ([`Turns::wait`]).
    wait: Duration,
    line: Mutex<Line>,
}

#[derive(Debug, Default)]
struct Line {
    /// How many run at once before a tenant that has a turn must wait for its next. At least one.
    places: usize,
    /// How many turns are taken. Below `places` only while nobody waits.
    taken: usize,
    /// How many of `taken` each tenant has, when it has any. A tenant with anyone waiting does.
    of: HashMap<TenantId, usize>,
    /// Who waits, oldest first, for each tenant with anyone waiting.
    waiting: HashMap<TenantId, VecDeque<Arc<Waiter>>>,
    /// The tenants of `waiting`, each once. The first has the next turn.
    order: VecDeque<TenantId>,
}

#[derive(Debug, Default)]
struct Waiter {
    /// Used with the lock of [`Turns::line`] alone.
    woken: Condvar,
    /// The turn is this waiter's. Set under the lock.
    given: AtomicBool,
}

/// A turn. It goes to the next that waits when this is dropped.
#[derive(Debug)]
pub(crate) struct Turn {
    turns: Arc<Turns>,
    tenant: TenantId,
}

/// Whether the one who asked for some work is still there. Made by [`Asker::new`] with a guard
/// that the request holds: when the request goes, its work leaves the line.
#[derive(Debug, Clone, Default)]
pub(crate) struct Asker(Arc<AskerState>);

#[derive(Debug, Default)]
struct AskerState {
    gone: AtomicBool,
    /// Where the work waits now.
    at: Mutex<Option<(Arc<Turns>, Arc<Waiter>)>>,
}

thread_local! {
    static ASKER: RefCell<Option<Asker>> = const { RefCell::new(None) };
}

/// Puts back who asked before, also when the work panics: the threads are used again.
struct PutBack(Option<Asker>);

impl Drop for PutBack {
    fn drop(&mut self) {
        ASKER.set(self.0.take());
    }
}

/// No turn, or no lock of the run, came in time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NoTurn;

/// The lock of a run, or of a user: one decision at a time.
///
/// Without tenancy it is a mutex. With tenancy the wait for it ends, and who waits longest has
/// it next, so that a later call cannot make an earlier one wait to its end: a line of its own
/// with one turn.
#[derive(Debug)]
pub(crate) struct RunLock {
    plain: Mutex<()>,
    line: Arc<Turns>,
}

/// A [`RunLock`] held until this is dropped.
#[derive(Debug)]
pub(crate) enum Held<'a> {
    Plain(#[allow(dead_code)] MutexGuard<'a, ()>),
    Turn(#[allow(dead_code)] Turn),
}

impl Default for RunLock {
    fn default() -> Self {
        Self {
            plain: Mutex::default(),
            line: Turns::new(1, Duration::ZERO),
        }
    }
}

impl RunLock {
    /// The lock. Blocks. With `until`, `None` when it was not free by then, or when the
    /// request that asked has gone. The locks of one pipeline are all asked for with `until`,
    /// or all without.
    pub(crate) fn lock(&self, until: Option<Instant>) -> Option<Held<'_>> {
        if until.is_none() {
            let held = self.plain.lock().unwrap_or_else(PoisonError::into_inner);
            return Some(Held::Plain(held));
        }
        // One lock, so one name for all who wait.
        let turn = self
            .line
            .take(&TenantId::default_tenant(), until, &Asker::current());
        turn.map(Held::Turn)
    }
}

/// Held by the request. See [`Asker`].
#[derive(Debug)]
pub(crate) struct Present(Asker);

impl Turns {
    /// `places` turns at once, at least one; a tenant's first may come on top. A decision waits
    /// `wait` for its turn at most.
    pub(crate) fn new(places: usize, wait: Duration) -> Arc<Self> {
        Arc::new(Self {
            wait,
            line: Mutex::new(Line {
                places: places.max(1),
                ..Line::default()
            }),
        })
    }

    /// How many run at once before a tenant that has a turn must wait for its next.
    pub(crate) fn places(&self) -> usize {
        self.line().places
    }

    /// How long a decision waits at most.
    pub(crate) fn wait(&self) -> Duration {
        self.wait
    }

    /// How many more may start before a tenant that has a turn must wait for its next.
    #[cfg(test)]
    pub(crate) fn free(&self) -> usize {
        let line = self.line();
        line.places.saturating_sub(line.taken)
    }

    /// How many wait now.
    #[cfg(test)]
    pub(crate) fn waiting(&self) -> usize {
        self.line().waiting.values().map(VecDeque::len).sum()
    }

    fn line(&self) -> MutexGuard<'_, Line> {
        self.line.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A turn for `tenant`, or `None` when none came until `until` (`None`: no bound) or the
    /// asker has gone. Blocks.
    pub(crate) fn take(
        self: &Arc<Self>,
        tenant: &TenantId,
        until: Option<Instant>,
        asker: &Asker,
    ) -> Option<Turn> {
        let mut line = self.line();
        if line.taken < line.places || !line.of.contains_key(tenant) {
            line.give(tenant);
            return Some(self.turn(tenant));
        }
        let me = Arc::new(Waiter::default());
        // Under the lock of the line, so that an asker who goes from here on finds the waiter.
        if !asker.waits_at(self, &me) {
            return None;
        }
        line.join(tenant, Arc::clone(&me));
        loop {
            if me.given.load(Ordering::Relaxed) {
                break;
            }
            let left = until.map(|u| u.saturating_duration_since(Instant::now()));
            if asker.gone() || left.is_some_and(|l| l.is_zero()) {
                line.leave(tenant, &me);
                drop(line);
                asker.waits_no_more();
                return None;
            }
            line = match left {
                None => me.woken.wait(line).unwrap_or_else(PoisonError::into_inner),
                Some(left) => {
                    me.woken
                        .wait_timeout(line, left)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0
                }
            };
        }
        drop(line);
        asker.waits_no_more();
        Some(self.turn(tenant))
    }

    /// A turn for `tenant`, however long it takes and whoever goes. Blocks.
    pub(crate) fn take_to_the_end(self: &Arc<Self>, tenant: &TenantId) -> Turn {
        let asker = Asker::default();
        loop {
            // Without a bound and with an asker that never goes the first answer is a turn.
            if let Some(turn) = self.take(tenant, None, &asker) {
                return turn;
            }
        }
    }

    fn turn(self: &Arc<Self>, tenant: &TenantId) -> Turn {
        Turn {
            turns: Arc::clone(self),
            tenant: tenant.clone(),
        }
    }
}

impl Line {
    /// `tenant` has one turn more.
    fn give(&mut self, tenant: &TenantId) {
        self.taken += 1;
        *self.of.entry(tenant.clone()).or_default() += 1;
    }

    /// `tenant` has one turn less.
    fn take_back(&mut self, tenant: &TenantId) {
        self.taken -= 1;
        if let Some(n) = self.of.get_mut(tenant) {
            *n -= 1;
            if *n == 0 {
                self.of.remove(tenant);
            }
        }
    }

    fn join(&mut self, tenant: &TenantId, waiter: Arc<Waiter>) {
        let of = self.waiting.entry(tenant.clone()).or_default();
        if of.is_empty() {
            self.order.push_back(tenant.clone());
        }
        of.push_back(waiter);
    }

    fn leave(&mut self, tenant: &TenantId, waiter: &Arc<Waiter>) {
        let Some(of) = self.waiting.get_mut(tenant) else {
            return;
        };
        of.retain(|w| !Arc::ptr_eq(w, waiter));
        if of.is_empty() {
            self.waiting.remove(tenant);
            self.order.retain(|t| t != tenant);
        }
    }

    /// Who has a turn now that `tenant` gave one back: its own oldest waiter when it has no
    /// other turn, else, when one is free, the oldest of the tenant that is next. That tenant
    /// goes to the end.
    fn next(&mut self, tenant: &TenantId) -> Option<Arc<Waiter>> {
        let next = if !self.of.contains_key(tenant) && self.waiting.contains_key(tenant) {
            self.order.retain(|t| t != tenant);
            tenant.clone()
        } else if self.taken < self.places {
            self.order.pop_front()?
        } else {
            return None;
        };
        let waiting = self.waiting.get_mut(&next)?;
        let waiter = waiting.pop_front();
        if waiting.is_empty() {
            self.waiting.remove(&next);
        } else {
            self.order.push_back(next.clone());
        }
        self.give(&next);
        waiter
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut line = self.turns.line();
        line.take_back(&self.tenant);
        if let Some(waiter) = line.next(&self.tenant) {
            waiter.given.store(true, Ordering::Relaxed);
            waiter.woken.notify_one();
        }
    }
}

impl Asker {
    /// The asker of some work, and the guard its request holds until the work has ended.
    pub(crate) fn new() -> (Self, Present) {
        let asker = Self::default();
        (asker.clone(), Present(asker))
    }

    /// Run `work` as what this asker asked for: [`Asker::current`] on this thread is this one.
    pub(crate) fn scope<R>(self, work: impl FnOnce() -> R) -> R {
        let before = ASKER.replace(Some(self));
        let _put_back = PutBack(before);
        work()
    }

    /// The asker of the work on this thread; one that never goes outside [`Asker::scope`].
    pub(crate) fn current() -> Self {
        ASKER.with_borrow(|a| a.clone().unwrap_or_default())
    }

    fn gone(&self) -> bool {
        self.0.gone.load(Ordering::Relaxed)
    }

    fn at(&self) -> MutexGuard<'_, Option<(Arc<Turns>, Arc<Waiter>)>> {
        self.0.at.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `false` when the asker has gone.
    fn waits_at(&self, turns: &Arc<Turns>, waiter: &Arc<Waiter>) -> bool {
        let mut at = self.at();
        if self.gone() {
            return false;
        }
        *at = Some((Arc::clone(turns), Arc::clone(waiter)));
        true
    }

    fn waits_no_more(&self) {
        *self.at() = None;
    }
}

impl Drop for Present {
    fn drop(&mut self) {
        // The lock of `at` is given back before the line's is taken: `take` has them the other
        // way round.
        let at = {
            let mut at = self.0.at();
            self.0 .0.gone.store(true, Ordering::Relaxed);
            at.take()
        };
        if let Some((turns, waiter)) = at {
            // Under the line's lock, so that the waiter is either asleep or has yet to look.
            let _line = turns.line();
            waiter.woken.notify_one();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;
    use std::sync::mpsc;

    use super::*;

    const LONG: Duration = Duration::from_secs(60);

    fn tenant(name: &str) -> TenantId {
        name.parse().unwrap()
    }

    fn soon() -> Option<Instant> {
        Some(Instant::now() + LONG)
    }

    /// Start a waiter for `of` that says `name` once it has its turn and then gives it back.
    /// Returns when it is in the line.
    fn waiter(
        turns: &Arc<Turns>,
        of: &str,
        name: &'static str,
        said: &mpsc::Sender<&'static str>,
    ) -> std::thread::JoinHandle<()> {
        let before = turns.waiting();
        let (turns_of, of, said) = (Arc::clone(turns), tenant(of), said.clone());
        let handle = std::thread::spawn(move || {
            let turn = turns_of.take(&of, soon(), &Asker::default()).unwrap();
            said.send(name).unwrap();
            drop(turn);
        });
        until(|| turns.waiting() == before + 1);
        handle
    }

    fn until(done: impl Fn() -> bool) {
        let end = Instant::now() + LONG;
        while !done() {
            assert!(Instant::now() < end, "it did not come to that");
            std::thread::yield_now();
        }
    }

    /// A turn of `of`, which has to be there at once.
    fn at_once(turns: &Arc<Turns>, of: &str) -> Turn {
        let turn = turns.take(&tenant(of), Some(Instant::now()), &Asker::default());
        turn.expect("a turn at once")
    }

    /// Nobody has a turn and nobody waits.
    fn is_empty(turns: &Turns) -> bool {
        let line = turns.line();
        line.taken == 0 && line.of.is_empty() && line.waiting.is_empty() && line.order.is_empty()
    }

    /// The turns go round the tenants that wait, each tenant's own calls in the order in which
    /// they came.
    #[test]
    fn the_next_turn_is_the_next_tenants() {
        let turns = Turns::new(4, LONG);
        // Each has one of its own all the while, so that what is free goes round.
        let held = [
            at_once(&turns, "a"),
            at_once(&turns, "b"),
            at_once(&turns, "c"),
        ];
        let first = at_once(&turns, "a");
        let (said, says) = mpsc::channel();
        let all = [
            waiter(&turns, "a", "a1", &said),
            waiter(&turns, "a", "a2", &said),
            waiter(&turns, "a", "a3", &said),
            waiter(&turns, "b", "b1", &said),
            waiter(&turns, "b", "b2", &said),
            waiter(&turns, "c", "c1", &said),
        ];
        drop(first);
        for w in all {
            w.join().unwrap();
        }
        let order: Vec<_> = says.try_iter().collect();
        assert_eq!(order, ["a1", "b1", "c1", "a2", "b2", "a3"]);
        drop(held);
        assert!(is_empty(&turns));
    }

    /// A tenant with no turn has one at once, whoever has the others; its second waits. So the
    /// most at once is the bound and one for each tenant.
    #[test]
    fn a_tenants_first_turn_is_there_at_once() {
        let turns = Turns::new(2, LONG);
        let mut of_a = vec![at_once(&turns, "a"), at_once(&turns, "a")];
        let second = |of| turns.take(&tenant(of), Some(Instant::now()), &Asker::default());
        assert!(second("a").is_none());
        let of_b = at_once(&turns, "b");
        let of_c = at_once(&turns, "c");
        assert_eq!(turns.line().taken, 4);
        assert!(second("b").is_none() && second("c").is_none());
        // One comes back, and there are still as many as the bound: nobody has it.
        let (said, says) = mpsc::channel();
        let b = waiter(&turns, "b", "b", &said);
        drop(of_a.pop());
        drop(of_c);
        assert_eq!((turns.waiting(), turns.line().taken), (1, 2));
        drop(of_a);
        b.join().unwrap();
        assert_eq!(says.recv().unwrap(), "b");
        drop(of_b);
        assert!(is_empty(&turns));
    }

    /// When a tenant's only turn comes back, its own next call goes on, also while more run
    /// than the bound and others wait longer.
    #[test]
    fn a_tenant_that_waits_has_a_turn() {
        let turns = Turns::new(1, LONG);
        let of_a = at_once(&turns, "a");
        let of_b = at_once(&turns, "b");
        let of_c = at_once(&turns, "c");
        let (said, says) = mpsc::channel();
        let a = waiter(&turns, "a", "a", &said);
        let b = [
            waiter(&turns, "b", "b1", &said),
            waiter(&turns, "b", "b2", &said),
        ];
        drop(of_b);
        for w in b {
            w.join().unwrap();
        }
        assert_eq!(says.try_iter().collect::<Vec<_>>(), ["b1", "b2"]);
        assert_eq!((turns.waiting(), turns.line().taken), (1, 2));
        drop(of_a);
        a.join().unwrap();
        drop(of_c);
        assert!(is_empty(&turns));
    }

    /// One tenant alone has every turn, and never more.
    #[test]
    fn so_many_at_once() {
        let turns = Turns::new(3, LONG);
        let (now, most) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let all_in = std::sync::Barrier::new(3);
        std::thread::scope(|s| {
            for i in 0..12 {
                let (turns, now, most, all_in) = (&turns, &now, &most, &all_in);
                s.spawn(move || {
                    let turn = turns.take(&tenant("a"), soon(), &Asker::default());
                    let turn = turn.unwrap();
                    most.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                    // Three are in at once, or this waits for ever.
                    if i < 3 {
                        all_in.wait();
                    }
                    now.fetch_sub(1, Ordering::SeqCst);
                    drop(turn);
                });
                if i == 2 {
                    until(|| turns.free() == 3 || now.load(Ordering::SeqCst) == 3);
                }
            }
        });
        assert_eq!(most.load(Ordering::SeqCst), 3);
        assert!(is_empty(&turns));
        // None at all is one.
        assert_eq!(Turns::new(0, LONG).free(), 1);
    }

    /// Who waited long enough, and whose request has gone, leaves the line and has no turn.
    #[test]
    fn a_waiter_gives_up() {
        let turns = Turns::new(1, LONG);
        let a = tenant("a");
        let first = turns.take(&a, None, &Asker::default()).unwrap();
        let end = Instant::now() + Duration::from_millis(20);
        assert!(turns.take(&a, Some(end), &Asker::default()).is_none());
        assert!(Instant::now() >= end);
        assert_eq!(turns.waiting(), 0);
        assert!(turns.line().order.is_empty());

        let (asker, present) = Asker::new();
        std::thread::scope(|s| {
            let gone = s.spawn(|| {
                asker
                    .clone()
                    .scope(|| turns.take(&a, None, &Asker::current()))
            });
            until(|| turns.waiting() == 1);
            drop(present);
            assert!(gone.join().unwrap().is_none());
        });
        assert_eq!(turns.waiting(), 0);
        // One that had gone before does not wait, and a free turn is free all the same.
        assert!(turns.take(&a, None, &asker).is_none());
        drop(first);
        assert!(turns.take(&a, None, &asker).is_some());
        assert!(is_empty(&turns));
        // A result is recorded also when its request has gone.
        drop(asker.scope(|| turns.take_to_the_end(&a)));
        assert!(!Asker::current().gone());
    }

    /// No turn is lost between those who give up and those who get one: after many of both, as
    /// many run at once as before.
    #[test]
    fn no_turn_is_lost_by_those_who_give_up() {
        let turns = Turns::new(2, LONG);
        std::thread::scope(|s| {
            for t in 0..8_u64 {
                let turns = &turns;
                s.spawn(move || {
                    let of = tenant(["a", "b", "c"][(t % 3) as usize]);
                    for i in 0..1_500 {
                        let (asker, present) = Asker::new();
                        if (i + t) % 3 == 0 {
                            drop(present);
                            drop(turns.take(&of, soon(), &asker));
                            continue;
                        }
                        let end = Instant::now() + Duration::from_micros((i * 7 + t) % 60);
                        if let Some(turn) = turns.take(&of, Some(end), &asker) {
                            std::thread::yield_now();
                            drop(turn);
                        }
                        drop(present);
                    }
                });
            }
        });
        assert!(is_empty(&turns));
    }

    /// Work that panics gives its turn back, and its thread has no asker left.
    #[test]
    fn a_turn_comes_back_after_a_panic() {
        let turns = Turns::new(1, LONG);
        let (asker, present) = Asker::new();
        drop(present);
        let work = std::panic::AssertUnwindSafe(|| {
            asker.scope(|| {
                let _turn = turns.take(&tenant("a"), None, &Asker::current());
                panic!("as planned");
            })
        });
        assert!(std::panic::catch_unwind(work).is_err());
        assert!(is_empty(&turns));
        assert!(!Asker::current().gone());
    }

    /// The lock of a run: one at a time, a wait that ends, and the longest waiting is next.
    #[test]
    fn the_wait_for_a_runs_lock_ends() {
        let lock = RunLock::default();
        let held = lock.lock(soon()).unwrap();
        let end = Instant::now() + Duration::from_millis(20);
        assert!(lock.lock(Some(end)).is_none());
        assert!(Instant::now() >= end);
        let (asker, present) = Asker::new();
        drop(present);
        let asked = Instant::now();
        assert!(asker.scope(|| lock.lock(soon())).is_none(), "nobody asks");
        assert!(asked.elapsed() < LONG / 2, "it did not wait");
        let order = Mutex::new(Vec::new());
        std::thread::scope(|s| {
            for n in 1..=3 {
                let (lock, order) = (&lock, &order);
                s.spawn(move || {
                    let _held = lock.lock(soon()).unwrap();
                    order.lock().unwrap().push(n);
                });
                while lock.line.waiting() < n {
                    std::thread::yield_now();
                }
            }
            drop(held);
        });
        assert_eq!(*order.lock().unwrap(), [1, 2, 3]);

        // Without an end it is a mutex.
        let held = lock.lock(None).unwrap();
        std::thread::scope(|s| {
            let next = s.spawn(|| lock.lock(None).is_some());
            assert!(lock.plain.try_lock().is_err());
            drop(held);
            assert!(next.join().unwrap());
        });
    }
}

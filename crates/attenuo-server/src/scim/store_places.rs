//! How many calls of the identity provider are inside the store at once (ADR-0045 section 8).
//!
//! The store is that of the gateway: on Postgres its pool of connections, on SQLite its one
//! connection. Every write here takes the one lock of the console's tables too. Without a bound,
//! a provider that sends many long lists at once fills the pool with calls that wait for that
//! lock, and a lookup of a lease finds no connection.
//!
//! So a call takes one of a few places ([`for_store`]) before it takes a thread or a connection,
//! and waits for one without either. It keeps the place for its store calls, reads and writes alike.
//! It does not keep it for the text of its answer, nor for an audit record, which can take
//! seconds when the signer is slow.
//!
//! **A call that takes access away goes first**, when it is short: a deactivate, the delete of an
//! account, or a `PATCH` that only takes a few people out of a group ([`Turn`]). A person's block does
//! not wait for the long lists of a large sync that wait as well. All the calls that are not short get
//! at most all but one of the places. With one place they share it, and then the wait is for the one
//! call that is inside.
//!
//! **The changes of groups keep the order in which they came**, and one of them is inside at a time:
//! each needs the lock of the console's tables anyway. If a list without a person went ahead of the
//! call that adds them, nobody would sign them out for it. Only the short removals do not wait in this
//! order. They may go ahead of an earlier change, because whom they name is signed out whether they
//! are stored as members or not. The other way round is not safe: if a change that adds the person
//! again went ahead of their removal, they would be a member at the provider and not here. So no
//! change of a group is let in while a short call that came before it waits or is inside.
//!
//! **No line waits for good.** The first call of a line is let in once [`TURN_AFTER`] calls of the
//! lines before it were, and no short call that came before it waits any more.
//!
//! **A call that gives up while it waits** has changed nothing: the request timeout ends it like any
//! other request.

use std::collections::VecDeque;
use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Wake, Waker};
use std::thread;
use std::time::{Duration, Instant};

use tokio::sync::oneshot;

use crate::config::StoreSection;

/// Most places, whatever the store is.
const MOST_PLACES: usize = 4;

/// The provider's part of the pool on Postgres: one connection of this many.
const POOL_PART: usize = 4;

/// So many calls of the lines before it are let in while a line waits, and then one of that line.
const TURN_AFTER: usize = 8;

/// The number of places for this store: a quarter of the pool of Postgres, and at most
/// [`MOST_PLACES`]. SQLite has one connection, so a second place would only be a second call in
/// front of the gateway's.
pub(crate) fn for_store(store: &StoreSection) -> usize {
    if store.is_postgres() {
        (store.pool_size / POOL_PART).clamp(1, MOST_PLACES)
    } else {
        1
    }
}

/// The places of one server.
#[derive(Clone)]
pub(crate) struct StorePlaces(Arc<Shared>);

struct Shared {
    places: usize,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// The number of the last call that joined a line.
    last: u64,
    /// The calls that have a place, each with its number.
    inside: Vec<(Turn, u64)>,
    /// The calls that wait, by [`Turn`].
    waiting: [VecDeque<Waiter>; Turn::ALL.len()],
    /// How many calls of the lines before it were let in while a line waited, since its last turn.
    passed: [usize; Turn::ALL.len()],
}

/// A call that waits.
struct Waiter {
    number: u64,
    give: oneshot::Sender<InStore>,
}

/// The kinds of calls, in the order in which they get a place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Turn {
    /// A call that takes access away from a few people at most, and does nothing else.
    Short,
    /// Any other change of a group. Many of them have a long list, or work that depends on how many
    /// members the group has.
    Group,
    /// One of the [`Turn::Others`] that has written its record: what the record says is not made
    /// yet.
    Recorded,
    /// A lookup, or a change of an account that takes no access away.
    Others,
}

impl Turn {
    const ALL: [Self; 4] = [Self::Short, Self::Group, Self::Recorded, Self::Others];
}

impl State {
    /// The next call to let in, and what it is.
    fn next(&mut self, places: usize) -> Option<(Waiter, Turn)> {
        for line in &mut self.waiting {
            // Those that gave up have no turn, and hold no other one up.
            while line.front().is_some_and(|w| w.give.is_closed()) {
                line.pop_front();
            }
        }
        let first_short = self.first(Turn::Short);
        let is_due = |turn: &Turn| {
            self.passed[*turn as usize] >= TURN_AFTER
                && self.may_enter(*turn, places)
                && first_short.is_none_or(|short| Some(short) > self.first(*turn))
        };
        let turn = Turn::ALL
            .into_iter()
            .find(is_due)
            .or_else(|| Turn::ALL.into_iter().find(|t| self.may_enter(*t, places)))?;
        let waiter = self.waiting[turn as usize].pop_front()?;
        Some((waiter, turn))
    }

    /// The number of the first call of a line.
    fn first(&self, turn: Turn) -> Option<u64> {
        self.waiting[turn as usize].front().map(|w| w.number)
    }

    /// Whether a call waits in this line that may go inside beside those that are there.
    fn may_enter(&self, turn: Turn, places: usize) -> bool {
        let Some(number) = self.first(turn) else {
            return false;
        };
        let not_short = self.inside.iter().filter(|(t, _)| *t != Turn::Short);
        let room = not_short.count() < places.saturating_sub(1).max(1);
        match turn {
            Turn::Short => true,
            Turn::Group => {
                room && !self.inside.iter().any(|(turn, inside)| {
                    *turn == Turn::Group || (*turn == Turn::Short && *inside < number)
                })
            }
            Turn::Recorded | Turn::Others => room,
        }
    }

    /// A call has its place.
    fn let_in(&mut self, turn: Turn, number: u64) {
        self.inside.push((turn, number));
        self.passed[turn as usize] = 0;
        for later in turn as usize + 1..Turn::ALL.len() {
            self.passed[later] = if self.waiting[later].is_empty() {
                0
            } else {
                self.passed[later] + 1
            };
        }
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn wait(self: Arc<Self>, turn: Turn) -> InStore {
        let (give, place) = oneshot::channel();
        {
            let mut state = self.lock();
            state.last += 1;
            let number = state.last;
            let waiting = &mut state.waiting[turn as usize];
            // Those that gave up, so that the line holds no more than the requests at once.
            waiting.retain(|w| !w.give.is_closed());
            waiting.push_back(Waiter { number, give });
        }
        self.let_in();
        // Its other end is in `self` until it is used.
        place.await.expect("a call that waits is let in")
    }

    /// Give every free place to a call that waits.
    fn let_in(self: &Arc<Self>) {
        let mut state = self.lock();
        while state.inside.len() < self.places {
            let Some((Waiter { number, give }, turn)) = state.next(self.places) else {
                return;
            };
            let place = InStore {
                shared: Arc::clone(self),
                turn,
                number,
                counted: true,
            };
            match give.send(place) {
                Ok(()) => state.let_in(turn, number),
                // It gave up. Its place was not counted yet.
                Err(mut place) => place.counted = false,
            }
        }
    }
}

impl StorePlaces {
    pub(crate) fn new(places: usize) -> Self {
        Self(Arc::new(Shared {
            places: places.max(1),
            state: Mutex::default(),
        }))
    }

    /// Wait for a place, for as long as the caller likes.
    pub(crate) async fn enter(&self, turn: Turn) -> InStore {
        Arc::clone(&self.0).wait(turn).await
    }

    /// How many calls have a place, and how many wait for one.
    pub(crate) fn now(&self) -> (usize, usize) {
        let state = self.0.lock();
        let waiting = state.waiting.iter().flatten();
        let waiting = waiting.filter(|w| !w.give.is_closed());
        (state.inside.len(), waiting.count())
    }
}

impl std::fmt::Debug for StorePlaces {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("StorePlaces").field(&self.now()).finish()
    }
}

/// The place of one call. It is free again when this is dropped.
pub(crate) struct InStore {
    shared: Arc<Shared>,
    turn: Turn,
    number: u64,
    /// It is among those inside.
    counted: bool,
}

impl InStore {
    /// Give the place up for a while.
    pub(crate) fn step_out(self) -> SteppedOut {
        SteppedOut {
            shared: Arc::clone(&self.shared),
            turn: match self.turn {
                Turn::Others => Turn::Recorded,
                turn => turn,
            },
        }
    }
}

impl Drop for InStore {
    fn drop(&mut self) {
        if !self.counted {
            return;
        }
        {
            let mut state = self.shared.lock();
            state.inside.retain(|(_, number)| *number != self.number);
        }
        self.shared.let_in();
    }
}

/// A call that had a place and needs one again.
pub(crate) struct SteppedOut {
    shared: Arc<Shared>,
    turn: Turn,
}

impl SteppedOut {
    /// Take a place again, one of [`Turn::Others`] in front of those that had none yet; `None` when
    /// there is none within `wait`. It blocks: the call has its thread already.
    pub(crate) fn come_back(self, wait: Duration) -> Option<InStore> {
        let until = Instant::now() + wait;
        let waker = Waker::from(Arc::new(Unpark(thread::current())));
        let mut place = pin!(self.shared.wait(self.turn));
        // Not a timer of the runtime: while a server stops, the call still ends as it should.
        loop {
            if let Poll::Ready(place) = place.as_mut().poll(&mut Context::from_waker(&waker)) {
                return Some(place);
            }
            let left = until.checked_duration_since(Instant::now())?;
            thread::park_timeout(left);
        }
    }
}

/// Wakes the thread that waits.
struct Unpark(thread::Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::pin::Pin;

    type Waiting<'a> = Pin<Box<dyn Future<Output = InStore> + 'a>>;

    /// Look once whether the call has a place now.
    fn looks(call: &mut Waiting<'_>) -> Option<InStore> {
        match call.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(place) => Some(place),
            Poll::Pending => None,
        }
    }

    fn call(places: &StorePlaces, turn: Turn) -> Waiting<'_> {
        Box::pin(places.enter(turn))
    }

    /// A call that has a place at once.
    fn inside(places: &StorePlaces, turn: Turn) -> InStore {
        looks(&mut call(places, turn)).expect("a free place")
    }

    #[test]
    fn a_store_has_a_few_places() {
        let of = |backend: &str, pool_size: usize| {
            let mut store: StoreSection =
                serde_json::from_value(serde_json::json!({ "backend": backend })).unwrap();
            store.pool_size = pool_size;
            for_store(&store)
        };
        for (pool_size, places) in [
            (1, 1),
            (2, 1),
            (7, 1),
            (8, 2),
            (15, 3),
            (16, 4),
            (20, 4),
            (200, 4),
        ] {
            assert_eq!(of("postgres", pool_size), places, "{pool_size}");
            assert!(places == 1 || places * 4 <= pool_size);
            assert_eq!(of("sqlite", pool_size), 1);
        }
    }

    /// All but one of the places for the calls that are not short, and all of them for those that are.
    #[test]
    fn a_place_is_left_for_a_short_call_that_takes_access_away() {
        for (n, turn) in [2, 3, 4]
            .into_iter()
            .flat_map(|n| [Turn::Others, Turn::Recorded].map(|turn| (n, turn)))
        {
            let places = StorePlaces::new(n);
            let mut held: Vec<InStore> = (1..n).map(|_| inside(&places, turn)).collect();
            let mut other = call(&places, turn);
            assert!(looks(&mut other).is_none(), "{n}");
            held.push(inside(&places, Turn::Short));
            assert_eq!(places.now(), (n, 1));
            let mut away = call(&places, Turn::Short);
            assert!(looks(&mut away).is_none(), "{n}");
            // The one that takes access away leaves: its place is not for the others.
            held.pop();
            assert!(looks(&mut other).is_none(), "{n}");
            drop(looks(&mut away).expect("a place"));
            held.pop();
            drop(looks(&mut other).expect("a place"));
            drop(held);
            assert_eq!(places.now(), (0, 0));
            let all: Vec<InStore> = (0..n).map(|_| inside(&places, Turn::Short)).collect();
            assert!(looks(&mut call(&places, Turn::Short)).is_none());
            drop(all);
        }
    }

    /// The order in which those of `line` get the one place, when they all wait for it.
    fn order<'n>(line: &[(&'n str, Turn)]) -> Vec<&'n str> {
        let places = StorePlaces::new(1);
        let mut inside = Some(inside(&places, Turn::Others));
        let mut line: Vec<(&str, Waiting<'_>)> = line
            .iter()
            .map(|(name, turn)| (*name, call(&places, *turn)))
            .collect();
        let mut order = Vec::new();
        while !line.is_empty() {
            assert!(line.iter_mut().all(|(_, c)| looks(c).is_none()));
            assert_eq!(places.now(), (1, line.len()));
            drop(inside.take());
            let at = line
                .iter_mut()
                .position(|(_, c)| {
                    inside = looks(c);
                    inside.is_some()
                })
                .expect("one is let in");
            order.push(line.remove(at).0);
        }
        order
    }

    /// With one place too: a short call that takes access away is the next one, then a change of a
    /// group, and then whoever has a record already, and each kind in the order in which it came.
    #[test]
    fn the_order_of_those_that_wait() {
        assert_eq!(
            order(&[
                ("other 1", Turn::Others),
                ("other 2", Turn::Others),
                ("recorded", Turn::Recorded),
                ("group 1", Turn::Group),
                ("group 2", Turn::Group),
                ("short 1", Turn::Short),
                ("short 2", Turn::Short),
            ]),
            ["short 1", "short 2", "group 1", "group 2", "recorded", "other 1", "other 2"]
        );
    }

    /// However many short calls come after it, a change of a group is let in after some of them. The
    /// count begins again after each, and those that no such change waits for do not count.
    #[test]
    fn many_short_calls_do_not_hold_a_change_of_a_group_up() {
        let shorts = |n: usize| vec![("short", Turn::Short); n];
        let line = shorts(2 * TURN_AFTER + 3);
        assert_eq!(order(&line), vec!["short"; line.len()]);
        let mut all = vec![("group 1", Turn::Group), ("group 2", Turn::Group)];
        all.push(("other", Turn::Others));
        all.extend(line);
        let eight = ["short"; TURN_AFTER];
        let expected = [
            &eight[..],
            // Its turn has come at the same time, and it is behind.
            &["group 1", "other"],
            &eight[..],
            &["group 2"],
            &["short"; 3],
        ];
        assert_eq!(order(&all), expected.concat());

        let places = StorePlaces::new(1);
        for _ in 0..2 * TURN_AFTER {
            drop(inside(&places, Turn::Short));
        }
        let held = inside(&places, Turn::Others);
        let (mut group, mut short) = (call(&places, Turn::Group), call(&places, Turn::Short));
        assert!(looks(&mut group).is_none() && looks(&mut short).is_none());
        drop(held);
        assert!(looks(&mut group).is_none() && looks(&mut short).is_some());
    }

    /// Every line has a turn while the lines before it never end: a lookup or a block that is lifted
    /// waits for eight others, and so does a call that has its record.
    #[test]
    fn no_line_waits_for_good_while_another_keeps_coming() {
        for before in [Turn::Short, Turn::Group] {
            for waits in [Turn::Group, Turn::Recorded, Turn::Others] {
                if waits as usize <= before as usize {
                    continue;
                }
                let places = StorePlaces::new(1);
                let mut held = Some(inside(&places, before));
                let mut waiting = call(&places, waits);
                assert!(looks(&mut waiting).is_none());
                let mut passed = 0;
                loop {
                    // There is always one more.
                    let mut next = call(&places, before);
                    assert!(looks(&mut next).is_none());
                    drop(held.take());
                    if looks(&mut waiting).is_some() {
                        break;
                    }
                    held = Some(looks(&mut next).expect("a place"));
                    passed += 1;
                    assert!(passed <= TURN_AFTER, "{waits:?} waits for {before:?}");
                }
                assert_eq!(passed, TURN_AFTER);
            }
        }
    }

    /// A turn goes ahead of the short calls that came later, and never of one that came before: that
    /// one can be the removal of a person whom the change of the group adds again.
    #[test]
    fn no_turn_goes_ahead_of_a_short_call_that_came_before() {
        for turn in [Turn::Group, Turn::Recorded, Turn::Others] {
            let mut line = vec![("before", Turn::Short); TURN_AFTER + 3];
            line.push(("it", turn));
            line.extend([("behind", Turn::Short); 2]);
            let expected = [&["before"; TURN_AFTER + 3][..], &["it"], &["behind"; 2]];
            assert_eq!(order(&line), expected.concat(), "{turn:?}");
        }
    }

    /// One change of a group is inside at a time, however many places there are, and none beside a
    /// short call that came before it. A short one goes inside beside it.
    #[test]
    fn the_changes_of_groups_are_made_one_after_the_other() {
        let places = StorePlaces::new(4);
        let first = inside(&places, Turn::Group);
        let mut second = call(&places, Turn::Group);
        assert!(looks(&mut second).is_none());
        // The others do not wait for them.
        let other = inside(&places, Turn::Others);
        let later = inside(&places, Turn::Short);
        drop(first);
        let second = looks(&mut second).expect("a place beside a short call that came later");
        drop(later);

        let mut third = call(&places, Turn::Group);
        assert!(looks(&mut third).is_none());
        drop(second);
        let third = looks(&mut third).expect("a place");
        let before = inside(&places, Turn::Short);
        let mut fourth = call(&places, Turn::Group);
        drop((third, other));
        assert_eq!(places.now(), (1, 0));
        assert!(looks(&mut fourth).is_none());
        assert_eq!(places.now(), (1, 1));
        drop(before);
        assert!(looks(&mut fourth).is_some());
    }

    /// A call that gave up takes no place, whether it had one coming or not.
    #[test]
    fn a_call_that_gives_up_takes_no_place() {
        let places = StorePlaces::new(1);
        let held = inside(&places, Turn::Others);
        let mut gone: Vec<Waiting<'_>> = (0..3).map(|_| call(&places, Turn::Short)).collect();
        let mut stays = call(&places, Turn::Others);
        for c in gone.iter_mut().chain([&mut stays]) {
            assert!(looks(c).is_none());
        }
        gone.truncate(1);
        assert_eq!(places.now(), (1, 2));
        drop(held);
        // The first has the place and never looks.
        assert_eq!(places.now(), (1, 1));
        drop(gone);
        assert!(looks(&mut stays).is_some());
        assert_eq!(places.now(), (0, 0));
    }

    /// It comes back in front of the calls of its kind that had no place yet.
    #[test]
    fn a_call_steps_out_and_comes_back() {
        let places = StorePlaces::new(1);
        let out = inside(&places, Turn::Others).step_out();
        assert_eq!(places.now(), (0, 0));
        let other = inside(&places, Turn::Others);
        assert!(out.come_back(Duration::from_millis(20)).is_none());
        assert_eq!(places.now(), (1, 0));
        // The place is free only once it waits for it, on its own thread.
        let out = other.step_out();
        let last = inside(&places, Turn::Short);
        let mut new = call(&places, Turn::Others);
        assert!(looks(&mut new).is_none());
        let back = thread::spawn(move || out.come_back(Duration::from_secs(60)));
        while places.now() != (1, 2) {
            thread::yield_now();
        }
        drop(last);
        let place = back.join().unwrap();
        assert!(place.is_some());
        assert!(looks(&mut new).is_none());
        drop(place);
        assert!(looks(&mut new).is_some());
    }
}

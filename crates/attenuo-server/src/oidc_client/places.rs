//! The places of the sign-in callbacks that ask the identity provider: those of the console
//! (ADR-0050 section 2), and those of the pages under `/connect` (ADR-0046 section 8).
//!
//! Only the provider can say whether a code is real, and it allows a client a number of calls.
//! So a callback needs a place of a [`Lane`] before it asks. A lane bounds the calls by number and
//! by rate. A callback that finds no place waits, for [`LaneLimits::wait`] at most, and the places go to the
//! waiting keys (client addresses) in turns, so what one key sends holds another one back by no
//! more than one turn. When the room is full, the newest of the key with the most waiting gives
//! way.
//!
//! The console has two lanes: the open one, and the one kept for known browsers and step-ups
//! (ADR-0050 section 4), whose keys are accounts. In that one a key has a share of its own, and the
//! accounts of tenants ([`Group`]) have one together. [`RefusedCodes`] says which accounts may not
//! use it. The pages have one open lane for each sign-in entry of each tenant, and no kept one,
//! since they know no browser from before; and one for each tool of each tenant, for the codes of
//! its users, with turns by user.
//!
//! All of it is in memory: only the leader serves these routes. A [`Place`] and a turn are given
//! back when they are dropped, so also when the client goes away.
//!
//! No task runs for a lane. A place that is given back goes to the next at once, and those who
//! wait look again themselves when the rate or a pause lets the next call start.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::oneshot;
use tokio::time::Instant;

use crate::metrics::SignInCallbacks;

/// How long a callback waits for a place at most.
pub(crate) const WAIT: Duration = Duration::from_secs(10);

/// The shortest time after which one who waits looks again. A place that comes free is handed
/// over when it does; the look is for a call that only the rate or a pause held back.
const LOOK_EVERY: Duration = Duration::from_millis(100);

/// After as many refused codes in a row an account has no kept place for [`UNKNOWN_FOR`].
pub(crate) const REFUSED_CODES_IN_A_ROW: u32 = 3;

/// How long an account counts as unknown after that.
pub(crate) const UNKNOWN_FOR: Duration = Duration::from_secs(600);

/// The bounds of a lane. The look-ups of sessions take their turns in one too
/// (`console_oidc/lookups.rs`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct LaneLimits {
    /// Most calls at once.
    pub(crate) places: usize,
    /// Calls that may start in a second, once the burst is used up. `None`: as many as have a
    /// place.
    pub(crate) per_second: Option<u32>,
    /// Calls that may start at once after a quiet time.
    pub(crate) burst: u32,
    /// Most callbacks that wait.
    pub(crate) room: usize,
    /// How long one waits at most.
    pub(crate) wait: Duration,
    /// Most calls at once of one key.
    pub(crate) per_key: usize,
    /// Most calls at once of all [`Group::Tenants`] together. In a full room they give way while
    /// they have more than half of it.
    pub(crate) tenants: usize,
}

impl LaneLimits {
    /// The time in which the rate gives one more call.
    fn interval(&self) -> Duration {
        self.per_second
            .map_or(Duration::ZERO, |n| Duration::from_secs(1) / n.max(1))
    }
}

/// Who a callback is of, for a lane that does not serve everyone alike.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Group {
    /// Anyone else.
    Main,
    /// Accounts whose roles all come from tenants.
    Tenants,
}

impl Group {
    fn other(self) -> Self {
        match self {
            Group::Main => Group::Tenants,
            Group::Tenants => Group::Main,
        }
    }
}

/// Whose turns a callback waits in: an address, or an account.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Key {
    tenants: bool,
    name: String,
}

/// There was no place in time, the room was full, or those of the name were sent away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NoPlace {
    /// When to try again, in seconds.
    pub(crate) retry_after: u64,
}

impl NoPlace {
    /// For one that may come back at once, to wait as another does.
    pub(crate) fn now() -> Self {
        Self { retry_after: 1 }
    }
}

/// A bounded number of places with a room to wait in.
pub(crate) struct Lane {
    limits: LaneLimits,
    state: Mutex<LaneState>,
    /// Where the numbers of the metrics go, for a lane that has some.
    counts: Option<Arc<SignInCallbacks>>,
}

#[derive(Default)]
struct LaneState {
    /// Places in use.
    used: usize,
    /// The places in use of each name that has one.
    used_by: HashMap<String, usize>,
    /// The places in use of [`Group::Tenants`].
    used_by_tenants: usize,
    /// When the next call could start if there were no burst: each start moves it one interval
    /// on, and it may be at most the burst ahead of now.
    next_free: Option<Instant>,
    /// No call starts before.
    paused_until: Option<Instant>,
    /// Those who wait, by key, oldest first; no key has an empty queue.
    waiting: HashMap<Key, VecDeque<Waiter>>,
    /// The keys of `waiting`, the one whose turn is next first.
    turns: VecDeque<Key>,
    /// The group that had the last turn: the other one goes first when both wait.
    last: Option<Group>,
    /// The number of the next who waits.
    next_number: u64,
    #[cfg(test)]
    wait: Option<Duration>,
    #[cfg(test)]
    given: u64,
    /// Places in the room that a test holds ([`Lane::hold`]).
    #[cfg(test)]
    held_room: usize,
}

struct Waiter {
    number: u64,
    answer: oneshot::Sender<Result<Place, NoPlace>>,
}

impl LaneState {
    fn room_used(&self) -> usize {
        let waiting: usize = self.waiting.values().map(VecDeque::len).sum();
        #[cfg(test)]
        let waiting = self.held_room + waiting;
        waiting
    }

    /// When the next call may start: now, or later for the rate or a pause.
    fn may_start(&self, limits: &LaneLimits, now: Instant) -> Instant {
        let burst = limits.interval() * limits.burst.saturating_sub(1);
        let by_rate = self
            .next_free
            .and_then(|t| t.checked_sub(burst))
            .unwrap_or(now);
        now.max(by_rate).max(self.paused_until.unwrap_or(now))
    }

    /// Take the one who waits as `number` under `key` out of the room.
    fn remove(&mut self, key: &Key, number: u64) -> Option<Waiter> {
        let queue = self.waiting.get_mut(key)?;
        let at = queue.iter().position(|w| w.number == number)?;
        let waiter = queue.remove(at);
        if queue.is_empty() {
            self.waiting.remove(key);
            self.turns.retain(|k| k != key);
        }
        waiter
    }

    /// Whether one more call of `key` is within what its name and its group may have at once.
    fn may_have(&self, key: &Key, limits: &LaneLimits) -> bool {
        self.used_by.get(&key.name).copied().unwrap_or(0) < limits.per_key
            && (!key.tenants || self.used_by_tenants < limits.tenants)
    }

    /// Take the one whose turn it is: the oldest of the first key, which goes to the end. The
    /// two groups take turns, and a key that has as many places as it may keeps its turn.
    fn next(&mut self, limits: &LaneLimits) -> Option<(Key, Waiter)> {
        let first = self.last.map_or(Group::Main, Group::other);
        let at = [first, first.other()].into_iter().find_map(|group| {
            self.turns
                .iter()
                .position(|k| k.tenants == (group == Group::Tenants) && self.may_have(k, limits))
        })?;
        let key = self.turns.remove(at)?;
        let queue = self.waiting.get_mut(&key)?;
        let waiter = queue.pop_front()?;
        if queue.is_empty() {
            self.waiting.remove(&key);
        } else {
            self.turns.push_back(key.clone());
        }
        Some((key, waiter))
    }

    /// Take the newest of the key with the most waiting; of several such keys, the newest of all.
    /// It is one of [`Group::Tenants`] while they have more than half of the room.
    fn newest_of_the_most(&mut self, limits: &LaneLimits) -> Option<Waiter> {
        let of_tenants: usize = self
            .waiting
            .iter()
            .filter(|(k, _)| k.tenants)
            .map(|(_, q)| q.len())
            .sum();
        let tenants_only = of_tenants > limits.room / 2;
        let (key, number) = self
            .waiting
            .iter()
            .filter(|(k, _)| k.tenants || !tenants_only)
            .filter_map(|(k, q)| Some((q.len(), q.back()?.number, k)))
            .max()
            .map(|(_, number, k)| (k.clone(), number))?;
        self.remove(&key, number)
    }
}

impl Lane {
    /// A lane with every place free and the whole burst to use.
    pub(crate) fn new(limits: LaneLimits, counts: Option<Arc<SignInCallbacks>>) -> Arc<Self> {
        Arc::new(Self {
            limits,
            state: Mutex::default(),
            counts,
        })
    }

    /// How long a callback waits for a place at most.
    #[cfg(not(test))]
    fn wait(&self) -> Duration {
        self.limits.wait
    }

    /// [`LaneLimits::wait`], or what the test set with [`Lane::wait_for`].
    #[cfg(test)]
    fn wait(&self) -> Duration {
        self.state().wait.unwrap_or(self.limits.wait)
    }

    /// Let callbacks wait for `wait`: for a test that fills the room, on a machine of any speed.
    #[cfg(test)]
    pub(crate) fn wait_for(&self, wait: Duration) {
        self.state().wait = Some(wait);
    }

    fn state(&self) -> MutexGuard<'_, LaneState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A place for a callback of `name` in `group`, at once or in turn.
    ///
    /// # Errors
    ///
    /// [`NoPlace`] after [`LaneLimits::wait`], or at once for the one that gives way in a full room and for
    /// those that [`send_away`](Self::send_away) takes out.
    pub(crate) async fn place(
        self: &Arc<Self>,
        group: Group,
        name: &str,
    ) -> Result<Place, NoPlace> {
        let key = Key {
            tenants: group == Group::Tenants,
            name: name.to_owned(),
        };
        let until = Instant::now() + self.wait();
        let (answer, mut mine) = oneshot::channel();
        let number = {
            let mut state = self.state();
            let number = state.next_number;
            state.next_number += 1;
            if !state.waiting.contains_key(&key) {
                state.turns.push_back(key.clone());
            }
            state
                .waiting
                .entry(key.clone())
                .or_default()
                .push_back(Waiter { number, answer });
            self.serve(&mut state);
            if state.room_used() > self.limits.room {
                if let Some(out) = state.newest_of_the_most(&self.limits) {
                    // One that went away needs no answer.
                    let _ = out.answer.send(Err(self.no_place(&state)));
                }
            }
            self.show(&state);
            number
        };
        // Leaves the room on every way out: a place, no place, or the client gone.
        let _turn = Turn {
            lane: self,
            key: &key,
            number,
        };
        loop {
            let look = if self.limits.per_second.is_some() {
                let state = self.state();
                state.may_start(&self.limits, Instant::now()).min(until)
            } else {
                // Only a place can be missing, and that is handed over when it comes free.
                until
            };
            tokio::select! {
                biased;
                answer = &mut mine => {
                    return answer.unwrap_or(Err(NoPlace {
                        retry_after: self.limits.wait.as_secs(),
                    }));
                }
                () = tokio::time::sleep_until(look.max(Instant::now() + LOOK_EVERY)) => {}
            }
            let mut state = self.state();
            self.serve(&mut state);
            if Instant::now() >= until {
                // Under the lock: a place given until now is in `mine`, and none comes later.
                state.remove(&key, number);
                let refused = self.no_place(&state);
                self.show(&state);
                drop(state);
                return mine.try_recv().unwrap_or(Err(refused));
            }
        }
    }

    /// Answer every callback of `name` that waits with [`NoPlace::now`]. None of them takes
    /// a place, so the rate stays for the other keys.
    pub(crate) fn send_away(&self, name: &str) {
        let mut state = self.state();
        state.turns.retain(|k| k.name != name);
        let of_name: Vec<Key> = state
            .waiting
            .keys()
            .filter(|k| k.name == name)
            .cloned()
            .collect();
        for waiter in of_name
            .iter()
            .filter_map(|k| state.waiting.remove(k))
            .flatten()
        {
            // One that went away needs no answer.
            let _ = waiter.answer.send(Err(NoPlace::now()));
        }
        // Each of them shows the numbers when it leaves ([`Turn`]).
    }

    /// How many of `name` wait, in both groups together.
    pub(crate) fn waiting(&self, name: &str) -> usize {
        let state = self.state();
        let of = |tenants| {
            let name = name.to_owned();
            let queue = state.waiting.get(&Key { tenants, name });
            queue.map_or(0, VecDeque::len)
        };
        of(false) + of(true)
    }

    /// How many wait in the group of the tenants' accounts, and in the other, for a test.
    #[cfg(test)]
    pub(crate) fn waiting_by_group(&self) -> (usize, usize) {
        let state = self.state();
        let of = |tenants| {
            let keys = state
                .waiting
                .iter()
                .filter(|(key, _)| key.tenants == tenants);
            keys.map(|(_, waiting)| waiting.len()).sum()
        };
        (of(true), of(false))
    }

    /// Every place that is free now, and with `room` every place in the room too, for a test.
    #[cfg(test)]
    pub(crate) fn hold(self: &Arc<Self>, room: bool) -> HeldPlaces {
        let mut state = self.state();
        let places = self.limits.places - state.used;
        let room = usize::from(room) * (self.limits.room - state.room_used());
        state.used += places;
        state.held_room += room;
        HeldPlaces {
            lane: self.clone(),
            places,
            room,
        }
    }

    /// How many places are free, and how many more may wait, for a test.
    #[cfg(test)]
    pub(crate) fn free(&self) -> (usize, usize) {
        let state = self.state();
        (
            self.limits.places - state.used,
            self.limits.room - state.room_used(),
        )
    }

    /// How many places it gave, for a test.
    #[cfg(test)]
    pub(crate) fn given(&self) -> u64 {
        self.state().given
    }

    /// Start no call for `pause` from now: the provider asked for less.
    pub(crate) fn pause(&self, pause: Duration) {
        let mut state = self.state();
        let until = Instant::now() + pause;
        state.paused_until = Some(state.paused_until.map_or(until, |t| t.max(until)));
    }

    /// Give the free places to those whose turn it is, as far as the rate allows.
    fn serve(self: &Arc<Self>, state: &mut LaneState) {
        let now = Instant::now();
        while state.used < self.limits.places && state.may_start(&self.limits, now) <= now {
            let Some((key, waiter)) = state.next(&self.limits) else {
                break;
            };
            let place = Place {
                lane: Some((self.clone(), key.clone())),
            };
            match waiter.answer.send(Ok(place)) {
                Ok(()) => {
                    #[cfg(test)]
                    {
                        state.given += 1;
                    }
                    state.used += 1;
                    state.used_by_tenants += usize::from(key.tenants);
                    state.last = Some(if key.tenants {
                        Group::Tenants
                    } else {
                        Group::Main
                    });
                    *state.used_by.entry(key.name).or_default() += 1;
                    let from = state.next_free.map_or(now, |t| t.max(now));
                    state.next_free = Some(from + self.limits.interval());
                }
                // It went away, and never had the place: dropping that must not give it back.
                Err(Ok(mut place)) => place.lane = None,
                Err(Err(_)) => {}
            }
        }
        self.show(state);
    }

    fn no_place(&self, state: &LaneState) -> NoPlace {
        let paused = state
            .paused_until
            .map_or(0, |t| (t - Instant::now()).as_secs() + 1);
        NoPlace {
            retry_after: paused.max(self.limits.wait.as_secs()),
        }
    }

    /// The numbers of the metrics.
    fn show(&self, state: &LaneState) {
        if let Some(counts) = &self.counts {
            counts.show(state.used, state.room_used());
        }
    }
}

/// What [`Lane::hold`] holds; dropped, it is given back.
#[cfg(test)]
pub(crate) struct HeldPlaces {
    lane: Arc<Lane>,
    places: usize,
    room: usize,
}

#[cfg(test)]
impl Drop for HeldPlaces {
    fn drop(&mut self) {
        let mut state = self.lane.state();
        state.used -= self.places;
        state.held_room -= self.room;
        self.lane.serve(&mut state);
    }
}

/// The turn of one who waits; dropped, it leaves the room.
struct Turn<'a> {
    lane: &'a Arc<Lane>,
    key: &'a Key,
    number: u64,
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let mut state = self.lane.state();
        // Its answer channel is closed or used by now, so nothing in it needs this lock.
        state.remove(self.key, self.number);
        self.lane.show(&state);
    }
}

/// The right to ask the provider now. Dropped, the place goes to the next.
pub(crate) struct Place {
    /// `None` for one that was never handed over.
    lane: Option<(Arc<Lane>, Key)>,
}

impl std::fmt::Debug for Place {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Place").finish_non_exhaustive()
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        if let Some((lane, key)) = self.lane.take() {
            let mut state = lane.state();
            state.used -= 1;
            state.used_by_tenants -= usize::from(key.tenants);
            if let Some(n) = state.used_by.get_mut(&key.name) {
                *n -= 1;
                if *n == 0 {
                    state.used_by.remove(&key.name);
                }
            }
            lane.serve(&mut state);
        }
    }
}

/// The sign-ins whose callback is being completed: one callback at a time for each.
#[derive(Default)]
pub(crate) struct UnderWay(Arc<Mutex<HashSet<[u8; 32]>>>);

impl UnderWay {
    /// Hold the sign-in with this `state` (its SHA-256), unless a callback of it holds it.
    pub(crate) fn hold(&self, state_sha256: [u8; 32]) -> Option<Held> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(state_sha256)
            .then(|| Held {
                all: self.0.clone(),
                state_sha256,
            })
    }
}

/// A sign-in that is being completed, until this is dropped.
pub(crate) struct Held {
    all: Arc<Mutex<HashSet<[u8; 32]>>>,
    state_sha256: [u8; 32],
}

impl Drop for Held {
    fn drop(&mut self) {
        self.all
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.state_sha256);
    }
}

/// The codes that the provider refused, by the account whose browser or session brought them.
/// Only for accounts that signed in here ([`crate::console_oidc`]), so there are no
/// more entries than accounts.
#[derive(Default)]
pub(crate) struct RefusedCodes(Mutex<HashMap<[u8; 16], Refused>>);

struct Refused {
    in_a_row: u32,
    last: Instant,
}

impl RefusedCodes {
    fn all(&self) -> MutexGuard<'_, HashMap<[u8; 16], Refused>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether so many codes of the account were refused that it counts as unknown now.
    pub(crate) fn too_many(&self, account: &[u8; 16]) -> bool {
        self.all()
            .get(account)
            .is_some_and(|r| r.in_a_row >= REFUSED_CODES_IN_A_ROW && r.last.elapsed() < UNKNOWN_FOR)
    }

    /// The provider refused a code of the account. True for the one after which it counts as
    /// unknown.
    pub(crate) fn refused(&self, account: &[u8; 16]) -> bool {
        let mut all = self.all();
        all.retain(|_, r| r.last.elapsed() < UNKNOWN_FOR);
        let r = all.entry(*account).or_insert(Refused {
            in_a_row: 0,
            last: Instant::now(),
        });
        // One that came while the third was under way does not begin the time again.
        if r.in_a_row >= REFUSED_CODES_IN_A_ROW {
            return false;
        }
        r.in_a_row += 1;
        r.last = Instant::now();
        r.in_a_row == REFUSED_CODES_IN_A_ROW
    }

    /// The provider took a code of the account, which does not end the time it is unknown for.
    pub(crate) fn taken(&self, account: &[u8; 16]) {
        let mut all = self.all();
        if all
            .get(account)
            .is_some_and(|r| r.in_a_row < REFUSED_CODES_IN_A_ROW)
        {
            all.remove(account);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::task::JoinHandle;

    fn lane(places: usize, per_second: u32, burst: u32, room: usize) -> Arc<Lane> {
        let limits = LaneLimits {
            places,
            per_second: Some(per_second),
            burst,
            room,
            wait: WAIT,
            per_key: places,
            tenants: places,
        };
        Lane::new(limits, Some(Arc::default()))
    }

    /// A lane where a key has at most 2 places, and the keys of tenants 3 together.
    fn shared(places: usize, room: usize) -> Arc<Lane> {
        let limits = LaneLimits {
            places,
            per_second: Some(MANY),
            burst: MANY,
            room,
            wait: WAIT,
            per_key: 2,
            tenants: 3,
        };
        Lane::new(limits, Some(Arc::default()))
    }

    /// As many places and as much rate as nobody needs.
    const MANY: u32 = 1_000_000;

    /// A callback of `key` that waits in a task, once it is in the room or has its place. The
    /// keys of tenants begin with `t`.
    async fn arrive(lane: &Arc<Lane>, key: &str) -> JoinHandle<Result<Place, NoPlace>> {
        let (lane, key) = (lane.clone(), key.to_owned());
        let group = if key.starts_with('t') {
            Group::Tenants
        } else {
            Group::Main
        };
        let task = tokio::spawn(async move { lane.place(group, &key).await });
        settle().await;
        task
    }

    /// Let every task run as far as it gets, with the clock where it is.
    async fn settle() {
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
    }

    fn room_and_used(lane: &Lane) -> (usize, usize) {
        let state = lane.state();
        assert_eq!(state.turns.len(), state.waiting.len());
        (state.room_used(), state.used)
    }

    /// The places go to the waiting keys in turns: one that sent many holds another back by one
    /// turn, and within a key the oldest is first.
    #[tokio::test(start_paused = true)]
    async fn places_go_to_the_keys_in_turns() {
        let lane = lane(1, MANY, MANY, 100);
        let mut place = lane.place(Group::Main, "a").await.unwrap();
        let mut waiting = Vec::new();
        for (n, key) in ["a", "a", "a", "b", "a", "c", "b"].into_iter().enumerate() {
            waiting.push((n, arrive(&lane, key).await));
        }
        let mut order = Vec::new();
        while !waiting.is_empty() {
            drop(place);
            settle().await;
            let ready: Vec<usize> = (0..waiting.len())
                .filter(|i| waiting[*i].1.is_finished())
                .collect();
            assert_eq!(ready.len(), 1, "one place, one callback");
            let (n, task) = waiting.remove(ready[0]);
            order.push(n);
            place = task.await.unwrap().unwrap();
        }
        assert_eq!(order, [0, 3, 5, 1, 6, 2, 4]);
        drop(place);
        assert_eq!(room_and_used(&lane), (0, 0));
    }

    /// In a full room the newest of the key with the most gives way, and of keys with as many
    /// the newest of all, which is the one that came last.
    #[tokio::test(start_paused = true)]
    async fn a_full_room_takes_from_the_key_with_the_most() {
        let lane = lane(1, MANY, MANY, 4);
        let place = lane.place(Group::Main, "a").await.unwrap();
        let a: Vec<_> = [
            arrive(&lane, "a").await,
            arrive(&lane, "a").await,
            arrive(&lane, "a").await,
        ]
        .into();
        let b = arrive(&lane, "b").await;
        assert_eq!(room_and_used(&lane), (4, 1));
        let c = arrive(&lane, "c").await;
        let state: Vec<bool> = a.iter().map(JoinHandle::is_finished).collect();
        assert_eq!(state, [false, false, true]);
        assert!(!b.is_finished() && !c.is_finished());
        // One more of the same key takes nothing from the others.
        let more = arrive(&lane, "a").await;
        assert!(more.await.unwrap().is_err());
        assert_eq!(room_and_used(&lane), (4, 1));
        // Two each: the last one to come is refused, whoever it is of.
        let b2 = arrive(&lane, "b").await;
        assert!(b2.is_finished());
        assert!(!a[1].is_finished() && !b.is_finished() && !c.is_finished());
        drop(place);
    }

    /// The callbacks of one name that wait are sent away at once, in both groups, and use up
    /// nothing: the others keep their turns and the whole rate that is left.
    #[tokio::test(start_paused = true)]
    async fn the_waiting_of_one_name_are_sent_away() {
        let lane = lane(2, 1, 4, 100);
        let first = lane.place(Group::Main, "t").await.unwrap();
        let second = lane.place(Group::Main, "b").await.unwrap();
        let mut away = Vec::new();
        for group in [Group::Main, Group::Tenants, Group::Main, Group::Main] {
            let lane = lane.clone();
            away.push(tokio::spawn(async move { lane.place(group, "t").await }));
            settle().await;
        }
        let b = arrive(&lane, "b").await;
        let c = arrive(&lane, "c").await;
        assert_eq!(room_and_used(&lane), (6, 2));
        lane.send_away("t");
        assert_eq!(room_and_used(&lane), (2, 2));
        for t in away {
            assert_eq!(t.await.unwrap().unwrap_err(), NoPlace::now());
        }
        // A name that has none waiting changes nothing.
        lane.send_away("t");
        assert!(!b.is_finished() && !c.is_finished());
        drop((first, second));
        settle().await;
        assert!(b.is_finished() && c.is_finished(), "the burst is theirs");
        assert_eq!(lane.given(), 4);
    }

    /// Which of these have a place, by their number; the ones that wait are left alone.
    fn in_place(all: &[JoinHandle<Result<Place, NoPlace>>]) -> Vec<usize> {
        (0..all.len()).filter(|i| all[*i].is_finished()).collect()
    }

    /// Take the place of `all[at]` and give it back.
    async fn end(all: &mut Vec<JoinHandle<Result<Place, NoPlace>>>, at: usize) {
        drop(all.remove(at).await.unwrap().unwrap());
        settle().await;
    }

    /// A key has no more places than its share, however many are free, and its next one when one
    /// of its own comes free. It does not hold up those behind it.
    #[tokio::test(start_paused = true)]
    async fn a_key_has_no_more_than_its_share() {
        let lane = shared(10, 100);
        let mut all = Vec::new();
        for key in ["a", "a", "a", "a", "b", "c", "b", "b"] {
            all.push(arrive(&lane, key).await);
        }
        assert_eq!(in_place(&all), [0, 1, 4, 5, 6]);
        // One of `c` ends: nobody else may have more.
        end(&mut all, 5).await;
        assert_eq!(in_place(&all), [0, 1, 4, 5]);
        // One of `a` ends: its third has the place.
        end(&mut all, 0).await;
        assert_eq!(in_place(&all), [0, 1, 3, 4]);
        drop(all);
    }

    /// The keys of tenants have no more places together than theirs, and the others the rest.
    #[tokio::test(start_paused = true)]
    async fn tenants_have_no_more_than_theirs_together() {
        let lane = shared(5, 100);
        let mut all = Vec::new();
        for key in ["t1", "t2", "t3", "t4", "t1", "a", "b", "c"] {
            all.push(arrive(&lane, key).await);
        }
        assert_eq!(in_place(&all), [0, 1, 2, 5, 6]);
        // One of the others ends: the place is not for a tenant.
        end(&mut all, 5).await;
        assert_eq!(in_place(&all), [0, 1, 2, 5, 6]);
        end(&mut all, 5).await;
        assert_eq!(in_place(&all), [0, 1, 2, 5]);
        // One of a tenant ends: the next of a tenant has it.
        end(&mut all, 0).await;
        assert_eq!(in_place(&all), [0, 1, 2, 4]);
        drop(all);
        settle().await;
        assert_eq!(room_and_used(&lane), (0, 0));
        assert_eq!(lane.state().used_by_tenants, 0);
        assert!(lane.state().used_by.is_empty());
    }

    /// The keys of tenants and the others take turns as two groups: many accounts of tenants
    /// hold an account of the platform back by one turn.
    #[tokio::test(start_paused = true)]
    async fn the_groups_take_turns() {
        let lane = shared(1, 100);
        let mut place = lane.place(Group::Main, "a").await.unwrap();
        let mut waiting = Vec::new();
        for (n, key) in ["t1", "t2", "t3", "t4", "a", "b", "t1"]
            .into_iter()
            .enumerate()
        {
            waiting.push((n, arrive(&lane, key).await));
        }
        let mut order = Vec::new();
        while !waiting.is_empty() {
            drop(place);
            settle().await;
            let at = (0..waiting.len())
                .find(|i| waiting[*i].1.is_finished())
                .unwrap();
            let (n, task) = waiting.remove(at);
            order.push(n);
            place = task.await.unwrap().unwrap();
        }
        assert_eq!(order, [0, 4, 1, 5, 2, 3, 6]);
    }

    /// Tenants give way in a full room while they have more than half of it, whatever each of
    /// their accounts has, and up to the half they are treated as the others.
    #[tokio::test(start_paused = true)]
    async fn tenants_hold_no_more_than_half_of_a_full_room() {
        let lane = shared(1, 4);
        let place = lane.place(Group::Main, "x").await.unwrap();
        let t: Vec<_> = [
            arrive(&lane, "t1").await,
            arrive(&lane, "t2").await,
            arrive(&lane, "t3").await,
        ]
        .into();
        let a = arrive(&lane, "a").await;
        assert_eq!(room_and_used(&lane), (4, 1));
        // Two of one account, and still a tenant gives way.
        let a2 = arrive(&lane, "a").await;
        assert_eq!(in_place(&t), [2]);
        assert!(!a.is_finished() && !a2.is_finished());
        // Two and two: the account with the most gives way, which is not a tenant's.
        let b = arrive(&lane, "b").await;
        assert_eq!(in_place(&t), [2]);
        assert!(!a.is_finished() && a2.is_finished() && !b.is_finished());
        // A third of a tenant takes nothing from the others.
        let more = arrive(&lane, "t4").await;
        assert!(more.is_finished());
        assert_eq!(in_place(&t), [2]);
        assert!(!a.is_finished() && !b.is_finished());
        drop(place);
    }

    /// The third refused code in a row makes an account unknown for ten minutes, a good one
    /// before it begins the row again, and one during the ten minutes does not end them.
    #[tokio::test(start_paused = true)]
    async fn refused_codes_make_an_account_unknown_for_a_time() {
        let codes = RefusedCodes::default();
        let (a, b) = ([1; 16], [2; 16]);
        assert!(!codes.refused(&a) && !codes.refused(&a));
        assert!(!codes.too_many(&a));
        codes.taken(&a);
        assert!(!codes.refused(&a) && !codes.refused(&a) && !codes.too_many(&a));
        assert!(codes.refused(&a), "the third says so");
        assert!(codes.too_many(&a) && !codes.too_many(&b));
        tokio::time::advance(Duration::from_secs(300)).await;
        assert!(!codes.refused(&a), "only the third does");
        codes.taken(&a);
        tokio::time::advance(Duration::from_secs(299)).await;
        assert!(codes.too_many(&a));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(
            !codes.too_many(&a),
            "one after the third does not make it longer"
        );
        // Nothing stays of it.
        assert!(!codes.refused(&b));
        assert_eq!(codes.all().len(), 1);
        assert!(!codes.refused(&a) && !codes.refused(&a) && !codes.too_many(&a));
    }

    /// The calls start in a burst and then at the rate, and a quiet time gives the burst back,
    /// and no more than it.
    #[tokio::test(start_paused = true)]
    async fn calls_start_at_the_rate() {
        let lane = lane(1000, 4, 6, 1000);
        for round in 0..2 {
            let begin = Instant::now();
            let mut at = Vec::new();
            for _ in 0..14 {
                drop(lane.place(Group::Main, "a").await.unwrap());
                at.push(begin.elapsed().as_millis());
            }
            assert_eq!(at[..6], [0; 6], "round {round}");
            for (i, t) in at[6..].iter().enumerate() {
                let due = 250 * (i as u128 + 1);
                assert!((due..due + 101).contains(t), "round {round}: {at:?}");
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    }

    /// Never more calls at once than places, whatever comes and goes.
    #[tokio::test(start_paused = true)]
    async fn never_more_than_the_places() {
        let lane = lane(3, MANY, MANY, 1000);
        let now = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for i in 0..60u64 {
            let (lane, now) = (lane.clone(), now.clone());
            tasks.push(tokio::spawn(async move {
                let place = lane.place(Group::Main, &format!("k{}", i % 7)).await?;
                let n = now.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                tokio::time::sleep(Duration::from_millis(50 + i)).await;
                now.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                drop(place);
                Ok::<_, NoPlace>(n)
            }));
        }
        let mut most = 0;
        for t in tasks {
            most = most.max(t.await.unwrap().unwrap());
        }
        assert_eq!(most, 3);
        assert_eq!(room_and_used(&lane), (0, 0));
    }

    /// One that waits is refused after [`WAIT`], and has left the room then.
    #[tokio::test(start_paused = true)]
    async fn the_wait_ends() {
        let lane = lane(1, MANY, MANY, 100);
        let place = lane.place(Group::Main, "a").await.unwrap();
        let begin = Instant::now();
        let refused = lane.place(Group::Main, "b").await.unwrap_err();
        assert_eq!(refused, NoPlace { retry_after: 10 });
        let waited = begin.elapsed();
        assert!(waited >= WAIT && waited <= WAIT + LOOK_EVERY, "{waited:?}");
        assert_eq!(room_and_used(&lane), (0, 1));
        drop(place);
        assert_eq!(room_and_used(&lane), (0, 0));
        lane.place(Group::Main, "b").await.unwrap();
    }

    /// A client that goes away leaves the room, and its place too when it was handed one it
    /// never took.
    #[tokio::test(start_paused = true)]
    async fn who_goes_away_leaves_nothing() {
        let lane = lane(1, MANY, MANY, 100);
        let place = lane.place(Group::Main, "a").await.unwrap();
        let gone = arrive(&lane, "b").await;
        let stays = arrive(&lane, "c").await;
        gone.abort();
        settle().await;
        assert_eq!(room_and_used(&lane), (1, 1));
        drop(place);
        drop(stays.await.unwrap().unwrap());
        // Handed over, and gone before it looked.
        let place = lane.place(Group::Main, "a").await.unwrap();
        let gone = arrive(&lane, "b").await;
        drop(place);
        gone.abort();
        settle().await;
        assert_eq!(room_and_used(&lane), (0, 0));
        lane.place(Group::Main, "c").await.unwrap();
    }

    /// A pause starts no call, a shorter one after it does not end it, and one that waits goes
    /// on by itself when it is over.
    #[tokio::test(start_paused = true)]
    async fn a_pause_holds_every_call_back() {
        let lane = lane(5, MANY, MANY, 100);
        let begin = Instant::now();
        lane.pause(Duration::from_secs(4));
        lane.pause(Duration::from_secs(1));
        drop(lane.place(Group::Main, "a").await.unwrap());
        let waited = begin.elapsed();
        assert!(
            (Duration::from_secs(4)..Duration::from_millis(4_200)).contains(&waited),
            "{waited:?}"
        );
        lane.pause(Duration::from_secs(30));
        let refused = lane.place(Group::Main, "a").await.unwrap_err();
        assert!((20..=21).contains(&refused.retry_after), "{refused:?}");
    }

    /// One callback at a time for a sign-in, and the next once it ended.
    #[test]
    fn a_sign_in_is_held_once() {
        let all = UnderWay::default();
        let held = all.hold([1; 32]).unwrap();
        assert!(all.hold([1; 32]).is_none());
        assert!(all.hold([2; 32]).is_some());
        drop(held);
        assert!(all.hold([1; 32]).is_some());
    }
}

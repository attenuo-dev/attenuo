//! The places of the sign-in callbacks that ask the identity provider (ADR-0050 section 2).
//!
//! Only the provider can say whether a code is real, and it allows the console a number of calls.
//! So a callback needs a place of a [`Lane`] before it asks. A lane bounds the calls by number and
//! by rate. A callback that finds no place waits, for [`WAIT`] at most, and the places go to the
//! waiting keys (client addresses) in turns, so what one key sends holds another one back by no
//! more than one turn. When the room is full, the newest of the key with the most waiting gives
//! way.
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
pub(super) const WAIT: Duration = Duration::from_secs(10);

/// The shortest time after which one who waits looks again. A place that comes free is handed
/// over when it does; the look is for a call that only the rate or a pause held back.
const LOOK_EVERY: Duration = Duration::from_millis(100);

/// The bounds of a lane.
#[derive(Debug, Clone, Copy)]
pub(super) struct LaneLimits {
    /// Most calls at once.
    pub(super) places: usize,
    /// Calls that may start in a second, once the burst is used up.
    pub(super) per_second: u32,
    /// Calls that may start at once after a quiet time.
    pub(super) burst: u32,
    /// Most callbacks that wait.
    pub(super) room: usize,
}

impl LaneLimits {
    /// The time in which the rate gives one more call.
    fn interval(&self) -> Duration {
        Duration::from_secs(1) / self.per_second.max(1)
    }
}

/// There was no place in time, or the room was full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct NoPlace {
    /// When to try again, in seconds.
    pub(super) retry_after: u64,
}

/// A bounded number of places with a room to wait in.
pub(super) struct Lane {
    limits: LaneLimits,
    state: Mutex<LaneState>,
    counts: Arc<SignInCallbacks>,
}

#[derive(Default)]
struct LaneState {
    /// Places in use.
    used: usize,
    /// When the next call could start if there were no burst: each start moves it one interval
    /// on, and it may be at most the burst ahead of now.
    next_free: Option<Instant>,
    /// No call starts before.
    paused_until: Option<Instant>,
    /// Those who wait, by key, oldest first; no key has an empty queue.
    waiting: HashMap<String, VecDeque<Waiter>>,
    /// The keys of `waiting`, the one whose turn is next first.
    turns: VecDeque<String>,
    /// The number of the next who waits.
    next_number: u64,
    #[cfg(test)]
    wait: Option<Duration>,
}

struct Waiter {
    number: u64,
    answer: oneshot::Sender<Result<Place, NoPlace>>,
}

impl LaneState {
    fn room_used(&self) -> usize {
        self.waiting.values().map(VecDeque::len).sum()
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
    fn remove(&mut self, key: &str, number: u64) -> Option<Waiter> {
        let queue = self.waiting.get_mut(key)?;
        let at = queue.iter().position(|w| w.number == number)?;
        let waiter = queue.remove(at);
        if queue.is_empty() {
            self.waiting.remove(key);
            self.turns.retain(|k| k != key);
        }
        waiter
    }

    /// Take the one whose turn it is: the oldest of the first key, which goes to the end.
    fn next(&mut self) -> Option<Waiter> {
        let key = self.turns.pop_front()?;
        let queue = self.waiting.get_mut(&key)?;
        let waiter = queue.pop_front();
        if queue.is_empty() {
            self.waiting.remove(&key);
        } else {
            self.turns.push_back(key);
        }
        waiter
    }

    /// Take the newest of the key with the most waiting; of several such keys, the newest of all.
    fn newest_of_the_most(&mut self) -> Option<Waiter> {
        let (key, number) = self
            .waiting
            .iter()
            .filter_map(|(k, q)| Some((q.len(), q.back()?.number, k)))
            .max()
            .map(|(_, number, k)| (k.clone(), number))?;
        self.remove(&key, number)
    }
}

impl Lane {
    /// A lane with every place free and the whole burst to use.
    pub(super) fn new(limits: LaneLimits, counts: Arc<SignInCallbacks>) -> Arc<Self> {
        Arc::new(Self {
            limits,
            state: Mutex::default(),
            counts,
        })
    }

    /// How long a callback waits for a place at most.
    #[cfg(not(test))]
    #[allow(clippy::unused_self)]
    fn wait(&self) -> Duration {
        WAIT
    }

    /// [`WAIT`], or what the test set with [`Lane::wait_for`].
    #[cfg(test)]
    fn wait(&self) -> Duration {
        self.state().wait.unwrap_or(WAIT)
    }

    /// Let callbacks wait for `wait`: for a test that fills the room, on a machine of any speed.
    #[cfg(test)]
    pub(super) fn wait_for(&self, wait: Duration) {
        self.state().wait = Some(wait);
    }

    fn state(&self) -> MutexGuard<'_, LaneState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A place for a callback of `key`, at once or in turn.
    ///
    /// # Errors
    ///
    /// [`NoPlace`] after [`WAIT`], or at once for the one that gives way in a full room.
    pub(super) async fn place(self: &Arc<Self>, key: &str) -> Result<Place, NoPlace> {
        let until = Instant::now() + self.wait();
        let (answer, mut mine) = oneshot::channel();
        let number = {
            let mut state = self.state();
            let number = state.next_number;
            state.next_number += 1;
            if !state.waiting.contains_key(key) {
                state.turns.push_back(key.to_owned());
            }
            state
                .waiting
                .entry(key.to_owned())
                .or_default()
                .push_back(Waiter { number, answer });
            self.serve(&mut state);
            if state.room_used() > self.limits.room {
                if let Some(out) = state.newest_of_the_most() {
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
            key,
            number,
        };
        loop {
            let look = {
                let state = self.state();
                state.may_start(&self.limits, Instant::now()).min(until)
            };
            tokio::select! {
                biased;
                answer = &mut mine => {
                    return answer.unwrap_or(Err(NoPlace { retry_after: WAIT.as_secs() }));
                }
                () = tokio::time::sleep_until(look.max(Instant::now() + LOOK_EVERY)) => {}
            }
            let mut state = self.state();
            self.serve(&mut state);
            if Instant::now() >= until {
                // Under the lock: a place given until now is in `mine`, and none comes later.
                state.remove(key, number);
                let refused = self.no_place(&state);
                self.show(&state);
                drop(state);
                return mine.try_recv().unwrap_or(Err(refused));
            }
        }
    }

    /// Start no call for `pause` from now: the provider asked for less.
    pub(super) fn pause(&self, pause: Duration) {
        let mut state = self.state();
        let until = Instant::now() + pause;
        state.paused_until = Some(state.paused_until.map_or(until, |t| t.max(until)));
    }

    /// Give the free places to those whose turn it is, as far as the rate allows.
    fn serve(self: &Arc<Self>, state: &mut LaneState) {
        let now = Instant::now();
        while state.used < self.limits.places && state.may_start(&self.limits, now) <= now {
            let Some(waiter) = state.next() else { break };
            let place = Place {
                lane: Some(self.clone()),
            };
            match waiter.answer.send(Ok(place)) {
                Ok(()) => {
                    state.used += 1;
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
            retry_after: paused.max(WAIT.as_secs()),
        }
    }

    /// The numbers of the metrics.
    fn show(&self, state: &LaneState) {
        self.counts.show(state.used, state.room_used());
    }
}

/// The turn of one who waits; dropped, it leaves the room.
struct Turn<'a> {
    lane: &'a Arc<Lane>,
    key: &'a str,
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
pub(super) struct Place {
    /// `None` for one that was never handed over.
    lane: Option<Arc<Lane>>,
}

impl std::fmt::Debug for Place {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Place").finish_non_exhaustive()
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        if let Some(lane) = self.lane.take() {
            let mut state = lane.state();
            state.used -= 1;
            lane.serve(&mut state);
        }
    }
}

/// The sign-ins whose callback is being completed: one callback at a time for each.
#[derive(Default)]
pub(super) struct UnderWay(Arc<Mutex<HashSet<[u8; 32]>>>);

impl UnderWay {
    /// Hold the sign-in with this `state` (its SHA-256), unless a callback of it holds it.
    pub(super) fn hold(&self, state_sha256: [u8; 32]) -> Option<Held> {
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
pub(super) struct Held {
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::task::JoinHandle;

    fn lane(places: usize, per_second: u32, burst: u32, room: usize) -> Arc<Lane> {
        let limits = LaneLimits {
            places,
            per_second,
            burst,
            room,
        };
        Lane::new(limits, Arc::default())
    }

    /// As many places and as much rate as nobody needs.
    const MANY: u32 = 1_000_000;

    /// A callback of `key` that waits in a task, once it is in the room or has its place.
    async fn arrive(lane: &Arc<Lane>, key: &str) -> JoinHandle<Result<Place, NoPlace>> {
        let (lane, key) = (lane.clone(), key.to_owned());
        let task = tokio::spawn(async move { lane.place(&key).await });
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
        let mut place = lane.place("a").await.unwrap();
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
        let place = lane.place("a").await.unwrap();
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

    /// The calls start in a burst and then at the rate, and a quiet time gives the burst back,
    /// and no more than it.
    #[tokio::test(start_paused = true)]
    async fn calls_start_at_the_rate() {
        let lane = lane(1000, 4, 6, 1000);
        for round in 0..2 {
            let begin = Instant::now();
            let mut at = Vec::new();
            for _ in 0..14 {
                drop(lane.place("a").await.unwrap());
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
                let place = lane.place(&format!("k{}", i % 7)).await?;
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
        let place = lane.place("a").await.unwrap();
        let begin = Instant::now();
        let refused = lane.place("b").await.unwrap_err();
        assert_eq!(refused, NoPlace { retry_after: 10 });
        let waited = begin.elapsed();
        assert!(waited >= WAIT && waited <= WAIT + LOOK_EVERY, "{waited:?}");
        assert_eq!(room_and_used(&lane), (0, 1));
        drop(place);
        assert_eq!(room_and_used(&lane), (0, 0));
        lane.place("b").await.unwrap();
    }

    /// A client that goes away leaves the room, and its place too when it was handed one it
    /// never took.
    #[tokio::test(start_paused = true)]
    async fn who_goes_away_leaves_nothing() {
        let lane = lane(1, MANY, MANY, 100);
        let place = lane.place("a").await.unwrap();
        let gone = arrive(&lane, "b").await;
        let stays = arrive(&lane, "c").await;
        gone.abort();
        settle().await;
        assert_eq!(room_and_used(&lane), (1, 1));
        drop(place);
        drop(stays.await.unwrap().unwrap());
        // Handed over, and gone before it looked.
        let place = lane.place("a").await.unwrap();
        let gone = arrive(&lane, "b").await;
        drop(place);
        gone.abort();
        settle().await;
        assert_eq!(room_and_used(&lane), (0, 0));
        lane.place("c").await.unwrap();
    }

    /// A pause starts no call, a shorter one after it does not end it, and one that waits goes
    /// on by itself when it is over.
    #[tokio::test(start_paused = true)]
    async fn a_pause_holds_every_call_back() {
        let lane = lane(5, MANY, MANY, 100);
        let begin = Instant::now();
        lane.pause(Duration::from_secs(4));
        lane.pause(Duration::from_secs(1));
        drop(lane.place("a").await.unwrap());
        let waited = begin.elapsed();
        assert!(
            (Duration::from_secs(4)..Duration::from_millis(4_200)).contains(&waited),
            "{waited:?}"
        );
        lane.pause(Duration::from_secs(30));
        let refused = lane.place("a").await.unwrap_err();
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

//! What the answers of the upstreams may hold in memory at once.
//!
//! An upstream chooses how large a message of its answer is and how many JSON values it has, and
//! both cost memory: the message is read, parsed, recorded and written again. So each message is
//! counted while it arrives, before it is parsed, and its cost ([`cost`]) is:
//!
//! - **small**, up to [`SMALL`]: nearly all messages. It needs nothing;
//! - **medium**, up to [`MEDIUM`]: it takes one of the medium places;
//! - **large**, up to [`largest`]: it takes one of the large places as well;
//! - more: it is refused, as one of more bytes than `max_upstream_body_bytes`.
//!
//! A message here is the whole body of a plain answer, or one event of an event stream. One that
//! finds no place waits: nothing more of it is read from the upstream until there is one. The
//! places are always taken in the same order, the medium ones before the large ones and the
//! principal's before the room's, so no two messages wait for each other.
//!
//! A place is given back when the client took the message, and when the answer ends in any other
//! way, since the answer owns it. The large place of a plain answer is given back once it was
//! written again. A message that is not whole, or not taken by the client, within
//! `upstream_response_timeout` loses its answer ([`crate::relay`]), so no place is held for ever.
//!
//! The room also counts the **streams** that are open: in the whole server, in a tenant and of one
//! principal (the chain's root lease), in [`SessionPool`]s. A call takes its place among them
//! before it is sent, as only its answer says whether it is a stream, and one that is none gives
//! it back. Listen streams have at most three quarters of each of the three, so that idle ones
//! never stand in the way of every call.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

use crate::auth::Room;
use crate::request_body::Values;
use crate::session::{SessionPlace, SessionPool};

/// The most that a small message costs.
pub const SMALL: u64 = 256 * 1024;

/// The most that a medium message costs.
pub const MEDIUM: u64 = 16 * 1024 * 1024;

/// The most that one message costs, in bodies of `max_upstream_body_bytes`.
const LARGEST_IN_BODIES: u64 = 16;

/// The most that one message may cost where a body may have `max_body` bytes: a text of that size
/// costs less, so the bytes alone never make a message cost too much.
pub fn largest(max_body: usize) -> u64 {
    LARGEST_IN_BODIES
        .saturating_mul(max_body as u64)
        .max(MEDIUM)
}

/// The bytes of memory that a message of `bytes` bytes with `values` holds at most while it is
/// read, parsed, recorded and written again: a multiple of its bytes, and as much for each JSON
/// value. They hold for every shape tried (`answer_memory_tests.rs` of the server measures the
/// dearest ones: lists in each other come closest). Not in it: what the fingerprints of a message
/// hold while they are taken, which is bounded by itself.
pub fn cost(values: &Values, bytes: usize) -> u64 {
    const EACH_BYTE: u64 = 9;
    const EACH_VALUE: u64 = 350;
    (bytes as u64)
        .saturating_mul(EACH_BYTE)
        .saturating_add((values.count() as u64).saturating_mul(EACH_VALUE))
}

/// How many places an [`AnswerRoom`] has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Places {
    /// For medium messages and the large ones.
    pub medium: usize,
    /// For large messages.
    pub large: usize,
    /// Of `medium`, for one principal.
    pub medium_each: usize,
    /// Of `large`, for one principal.
    pub large_each: usize,
}

/// The places of a proxy that serves everyone.
pub const WHOLE: Places = Places {
    medium: 64,
    large: 8,
    medium_each: 8,
    large_each: 2,
};

/// The places of the proxy of one tenant.
pub const TENANT: Places = Places {
    medium: 8,
    large: 2,
    medium_each: 4,
    large_each: 1,
};

/// Default for the most streams open at once.
pub const DEFAULT_MAX_STREAMS: usize = 4_096;

/// Default for the most streams of one principal open at once.
pub const DEFAULT_MAX_STREAMS_PER_PRINCIPAL: usize = 128;

/// The most listen streams among `most` places: all but a quarter of them, which is for
/// calls alone and never less than one place.
pub const fn listen_most(most: usize) -> usize {
    let for_calls = if most < 4 { 1 } else { most / 4 };
    most.saturating_sub(for_calls)
}

/// The room of the answers of one proxy, or of several that share it (see the module).
pub struct AnswerRoom {
    places: Places,
    medium: Arc<Semaphore>,
    large: Arc<Semaphore>,
    streams: Arc<SessionPool>,
    streams_each: usize,
    /// Called for each stream there is no place for.
    refused: Box<dyn Fn(NoStream) + Send + Sync>,
    principals: Mutex<HashMap<String, Weak<Principal>>>,
}

impl std::fmt::Debug for AnswerRoom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnswerRoom")
            .field("places", &self.places)
            .field("streams", &self.streams)
            .field("streams_each", &self.streams_each)
            .finish_non_exhaustive()
    }
}

/// Two rooms are equal only when they are the same room.
impl PartialEq for AnswerRoom {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}

impl Eq for AnswerRoom {}

/// Why there is no place for one more stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoStream {
    /// The principal has as many as it may.
    Principal,
    /// The pool of this name ([`SessionPool::named`]) is full.
    Room(&'static str),
}

/// One stream's place, given back when dropped.
pub(crate) struct StreamPlace {
    _place: SessionPlace,
    /// Kept, so that the principal's count is one as long as anything counts in it.
    _principal: Arc<Principal>,
}

impl AnswerRoom {
    /// A room with `places`, whose streams count in `streams` and of which one principal has at
    /// most `streams_each`.
    pub fn new(places: Places, streams: Arc<SessionPool>, streams_each: usize) -> Arc<Self> {
        Self::counting(places, streams, streams_each, |_| ())
    }

    /// As [`AnswerRoom::new`], with `refused` called for each stream there is no place for.
    pub fn counting(
        places: Places,
        streams: Arc<SessionPool>,
        streams_each: usize,
        refused: impl Fn(NoStream) + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            places,
            medium: Arc::new(Semaphore::new(places.medium)),
            large: Arc::new(Semaphore::new(places.large)),
            streams,
            streams_each,
            refused: Box::new(refused),
            principals: Mutex::default(),
        })
    }

    fn principals(&self) -> MutexGuard<'_, HashMap<String, Weak<Principal>>> {
        self.principals
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The part of the principal `name`, shared by all its requests in progress.
    pub(crate) fn of(self: &Arc<Self>, name: &str) -> Arc<Principal> {
        let mut principals = self.principals();
        if let Some(known) = principals.get(name).and_then(Weak::upgrade) {
            return known;
        }
        let new = Arc::new(Principal {
            name: name.to_owned(),
            medium: Arc::new(Semaphore::new(self.places.medium_each)),
            large: Arc::new(Semaphore::new(self.places.large_each)),
            streams: SessionPool::named("principal", Some(&self.streams), self.streams_each),
            room: Arc::clone(self),
        });
        principals.insert(name.to_owned(), Arc::downgrade(&new));
        new
    }

    /// The medium and the large places that are free, the streams open, and the principals with
    /// a request in progress or an answer not taken yet.
    pub fn now(&self) -> (usize, usize, usize, usize) {
        let principals = self.principals().len();
        (
            self.medium.available_permits(),
            self.large.available_permits(),
            self.streams.held(),
            principals,
        )
    }
}

/// What one principal may have of an [`AnswerRoom`].
pub(crate) struct Principal {
    name: String,
    medium: Arc<Semaphore>,
    large: Arc<Semaphore>,
    streams: Arc<SessionPool>,
    room: Arc<AnswerRoom>,
}

impl Drop for Principal {
    fn drop(&mut self) {
        let mut principals = self.room.principals();
        // The same principal may have come back since: its entry is then not this one's.
        if principals
            .get(&self.name)
            .is_some_and(|p| p.strong_count() == 0)
        {
            principals.remove(&self.name);
        }
    }
}

impl Principal {
    /// A place for one more stream, of a listen stream when `listen` is set. A request that gets
    /// none is refused.
    pub(crate) fn stream(self: &Arc<Self>, listen: bool) -> Result<StreamPlace, NoStream> {
        self.place(listen)
            .inspect_err(|full| (self.room.refused)(*full))
    }

    /// As [`Principal::stream`], for an answer that only leaves its stream out without one.
    pub(crate) fn stream_if_free(self: &Arc<Self>) -> Result<StreamPlace, NoStream> {
        self.place(false)
    }

    fn place(self: &Arc<Self>, listen: bool) -> Result<StreamPlace, NoStream> {
        match self.streams.take_for(listen) {
            Ok(place) => Ok(StreamPlace {
                _place: place,
                _principal: Arc::clone(self),
            }),
            Err(full) if Arc::ptr_eq(full, &self.streams) => Err(NoStream::Principal),
            Err(full) => Err(NoStream::Room(full.name())),
        }
    }
}

/// The places that an answer holds, for the message it has in memory. Shared by what reads the
/// answer and what hands it to the client.
#[derive(Clone)]
pub(crate) struct Held {
    slots: Arc<Mutex<Slots>>,
    /// Kept, as by a [`StreamPlace`].
    _principal: Arc<Principal>,
}

/// A place, of the principal and of the room. Free when the last clone is gone.
type Taken = Arc<[OwnedSemaphorePermit; 2]>;

#[derive(Default)]
struct Slots {
    medium: Option<Taken>,
    large: Option<Taken>,
    /// Since when, or since the message was last ready to go on. `None` while it waits.
    since: Option<Instant>,
}

impl Held {
    fn slots(&self) -> MutexGuard<'_, Slots> {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Since when the answer holds a place for what it does now, if it holds one.
    pub(crate) fn since(&self) -> Option<Instant> {
        self.slots().since
    }

    /// The message goes on to its next part: to the client, say, which has its own time for it.
    pub(crate) fn goes_on(&self) {
        let mut slots = self.slots();
        if slots.since.is_some() {
            slots.since = Some(Instant::now());
        }
    }

    /// The places as they are now, for a task that reads the message and may outlast the answer:
    /// they are not free before both are done with them. `None` for a message without a place.
    pub(crate) fn kept(&self) -> Option<Room> {
        let slots = self.slots();
        let medium = slots.medium.clone()?;
        let principal = Arc::clone(&self._principal);
        Some(Room::new((medium, slots.large.clone(), principal)))
    }

    /// The message is out of memory.
    pub(crate) fn give_back(&self) {
        *self.slots() = Slots::default();
    }

    /// Only `bytes` bytes of the message are left in memory: that is no large message any more,
    /// unless they are that many.
    pub(crate) fn only(&self, bytes: usize) {
        match bytes as u64 {
            left if left <= SMALL => self.give_back(),
            left if left <= MEDIUM => self.slots().large = None,
            _ => {}
        }
    }
}

/// More than one message may cost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TooDear;

/// Counts the message of an answer that is being read, and holds its places.
pub(crate) struct Meter {
    principal: Arc<Principal>,
    most: u64,
    empty: Values,
    values: Values,
    bytes: usize,
    held: Held,
}

impl Meter {
    /// For an answer to `principal` whose bytes are counted as `values` says, where a body has at
    /// most `max_body` bytes.
    pub(crate) fn new(principal: Arc<Principal>, values: Values, max_body: usize) -> Self {
        let held = Held {
            slots: Arc::default(),
            _principal: Arc::clone(&principal),
        };
        Self {
            principal,
            most: largest(max_body),
            empty: values.clone(),
            values,
            bytes: 0,
            held,
        }
    }

    /// The places of the answer.
    pub(crate) fn held(&self) -> Held {
        self.held.clone()
    }

    /// `bytes` more of the message are to be read: count them, and wait for the places that it
    /// needs with them.
    pub(crate) async fn read(&mut self, bytes: &[u8]) -> Result<(), TooDear> {
        self.values.read(bytes);
        self.bytes = self.bytes.saturating_add(bytes.len());
        self.reach(cost(&self.values, self.bytes)).await
    }

    /// The message will have `bytes` bytes, as its header says.
    pub(crate) async fn expect(&mut self, bytes: usize) -> Result<(), TooDear> {
        self.reach(cost(&self.values, bytes)).await
    }

    async fn reach(&mut self, cost: u64) -> Result<(), TooDear> {
        if cost > self.most {
            return Err(TooDear);
        }
        let Principal {
            medium,
            large,
            room,
            ..
        } = &*self.principal;
        if cost > SMALL && self.held.slots().medium.is_none() {
            let places = both(medium, &room.medium).await;
            let mut slots = self.held.slots();
            slots.medium = Some(Arc::new(places));
            slots.since = Some(Instant::now());
        }
        if cost > MEDIUM && self.held.slots().large.is_none() {
            // Nothing more of it is read meanwhile, so its time starts again after the wait.
            self.held.slots().since = None;
            let places = both(large, &room.large).await;
            let mut slots = self.held.slots();
            slots.large = Some(Arc::new(places));
            slots.since = Some(Instant::now());
        }
        Ok(())
    }

    /// The message was handed on and is out of memory; `rest`, already read, belongs to the next
    /// one.
    pub(crate) fn next(&mut self, rest: &[u8]) {
        self.held.give_back();
        self.values = self.empty.clone();
        self.values.read(rest);
        self.bytes = rest.len();
    }
}

/// A place in `first` and then one in `second`.
async fn both(first: &Arc<Semaphore>, second: &Arc<Semaphore>) -> [OwnedSemaphorePermit; 2] {
    let take = |places: &Arc<Semaphore>| {
        let place = Arc::clone(places).acquire_owned();
        async { place.await.expect("the places are never closed") }
    };
    [take(first).await, take(second).await]
}

#[cfg(test)]
#[path = "answer_room_tests.rs"]
mod tests;

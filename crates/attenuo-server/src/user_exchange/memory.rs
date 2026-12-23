//! The users' tokens of one tenant, in memory only, and the limits on the requests to the
//! brokers they come from (ADR-0046 sections 4 and 6).
//!
//! There are two lists. The first holds the tokens to send, one for each [`CredentialKey`]. The
//! second holds the tokens to search an upstream's answers for: every token that was fetched,
//! until the token itself expires. Both change under one lock, so a token that can be sent is
//! always searched for too.
//!
//! Every map from a user to a token has a whole [`CredentialKey`] or a whole [`CredentialUser`]
//! as its key, and a [`UserCredential`] keeps the key it was made for. The key does not name a
//! tenant, so two tenants must not share a [`TokenMemory`].
//!
//! # When the broker is asked
//!
//! A call for a key whose token is in the first list gets it at once. Otherwise one task asks
//! the broker, and every call for that key waits for the task. The task belongs to no call and
//! goes on when they all go away. However it ends, by a panic or with its runtime too, it lets
//! go of its key ([`Running`]).
//!
//! - After a fetch its key **rests** for 10 seconds, whatever came of it, or for longer when the
//!   broker or the signer said so. Until then a call gets the token, or an error from memory.
//!   After a token the upstream refused, or one that is used up already, that error is
//!   [`UserCredentialError::Unavailable`]: a later request may get another token.
//! - A broker that gave no answer is **paused** for 5 seconds, for every key: at once when there
//!   was no connection, and after a time-out when the requests of two different users got no
//!   answer since the broker last answered one ([`Unanswered`]). A connection that the broker
//!   closed without an answer pauses nothing, since the request may have been the cause: it
//!   counts for its key only.
//! - A fetch takes one of the 4 **places** of its user at the broker, and then one of the 64 of
//!   the broker, each in the order the fetches came to it. It waits up to 5 seconds for both.
//!   So a fetch that waits for its own user's place holds no place of the broker. A call for a
//!   key whose fetch waits for a place waits with it and gets the same answer, so it can wait
//!   for less than 5 seconds. A fetch that got no place was not made: its key does not rest and
//!   nothing is paused.
//!
//! # Time
//!
//! Lives are measured on [`Clock`]'s `boot` reading, which goes on while the host is suspended
//! and does not jump when the wall clock is set. The time a token may be sent for counts from
//! before the fetch. The time it is searched for counts from when the answer came, so that it
//! ends after the token does and not before.
//!
//! # The lock
//!
//! Nothing is awaited and nothing is logged under the lock. The work under it does not grow with
//! the tokens of the tenant, but for the logarithm of the ordered maps and for a hash map that
//! doubles its size now and then. What has ended is dropped by the calls and the fetches that
//! come later, at most [`SWEEP`] entries of each kind at a time. A fetch adds one entry of each
//! kind, so what has ended goes faster than new entries come. A new [`SearchList`] costs one
//! step for each token of that one user at that one upstream, and is made only after a change.
//! What it needs for the search of an answer is made by the first search, outside the lock.

use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use attenuo_kms::{Clock, ClockReading, SystemClock};
use attenuo_proxy::{
    CredentialKey, CredentialUser, Obtained, SearchList, UserCredential, UserCredentialError,
};
use time::OffsetDateTime;
use tokio::sync::{watch, Semaphore};

use super::fetch::{BrokerIndex, Fetch, FetchError, Fetched};

/// How long a key rests after a fetch.
const REST: Duration = Duration::from_secs(10);
/// The longest rest that a broker's or a signer's own `Retry-After` can ask for.
const LONGEST_REST: Duration = Duration::from_secs(60);
/// How long a broker that gave no answer is not asked.
const PAUSE: Duration = Duration::from_secs(5);
/// Fetches at once at one broker.
const PLACES: usize = 64;
/// Fetches at once at one broker for one user.
const PLACES_PER_USER: usize = 4;
/// How long a fetch waits for its places.
const PLACE_WAIT: Duration = Duration::from_secs(5);
/// A fetch that is not over by then is given up. [`Fetch::fetch`] ends long before.
const FETCH_LIMIT: Duration = Duration::from_secs(60);

/// How long before its expiry a token is not sent any more.
const EXPIRY_MARGIN: Duration = Duration::from_secs(30);
/// A token that lives for less is sent for half its life.
const SHORT_LIFE: Duration = Duration::from_secs(60);
/// How long a token is sent when the broker does not say how long it lives.
const SEND_WITHOUT_LIFE: Duration = Duration::from_secs(60);
/// How long a token is taken to live when the broker does not say.
const UNKNOWN_LIFE: Duration = Duration::from_secs(3600);
/// A longer life counts as this one: 100 years.
const LONGEST_LIFE: Duration = Duration::from_secs(100 * 365 * 24 * 3600);

/// Tokens to send at once.
const MAX_TO_SEND: usize = 10_000;
/// Bytes of tokens to send at once.
const MAX_TO_SEND_BYTES: usize = 64 * 1024 * 1024;
/// Tokens to search for that are no longer sent, for one user at one upstream.
const MAX_OLDER_PER_USER: usize = 64;
/// Tokens to search for that are no longer sent, in all.
const MAX_OLDER: usize = 50_000;
/// Bytes of tokens to search for that are no longer sent, in all.
const MAX_OLDER_BYTES: usize = 64 * 1024 * 1024;

/// How many ended entries of each kind one call drops.
const SWEEP: usize = 16;
/// The least time between two log lines of one kind.
const LOG_EVERY: Duration = Duration::from_secs(60);

/// What came of a request for a token, for a metric. Told once for each fetch, and once for
/// each call that was refused without one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Outcome {
    /// The broker gave a token.
    Fetched,
    /// The broker gives this user no token.
    UserRefused,
    /// The broker refused attenuo, or its answer cannot be used.
    Unusable,
    /// The broker answered `5xx` or `429`.
    Busy,
    /// The broker did not answer: no connection, one that it closed, or no answer in time.
    NoAnswer,
    /// The signer gave no signature.
    SignerUnavailable,
    /// The statement for the broker cannot be made, so the broker was not asked.
    NoStatement,
    /// No place came free in time, so the broker was not asked.
    NoPlace,
    /// The broker is paused, so it was not asked.
    BrokerPaused,
    /// The key rests, so the call got an error from memory.
    FromMemoryRefusal,
    /// The fetch ended without a result: a fault in attenuo.
    Broken,
}

impl Outcome {
    /// Every outcome, each at its [`index`](Self::index).
    pub(crate) const ALL: [Self; 11] = [
        Self::Fetched,
        Self::UserRefused,
        Self::Unusable,
        Self::Busy,
        Self::NoAnswer,
        Self::SignerUnavailable,
        Self::NoStatement,
        Self::NoPlace,
        Self::BrokerPaused,
        Self::FromMemoryRefusal,
        Self::Broken,
    ];

    /// Its place in [`ALL`](Self::ALL).
    pub(crate) fn index(self) -> usize {
        self as usize
    }

    /// The value of a metric's label.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Fetched => "fetched",
            Self::UserRefused => "user_refused",
            Self::Unusable => "unusable",
            Self::Busy => "busy",
            Self::NoAnswer => "no_answer",
            Self::SignerUnavailable => "signer_unavailable",
            Self::NoStatement => "no_statement",
            Self::NoPlace => "no_place",
            Self::BrokerPaused => "broker_paused",
            Self::FromMemoryRefusal => "from_memory_refusal",
            Self::Broken => "broken",
        }
    }
}

/// Is told each [`Outcome`], with the name of the upstream. Called on the request path and
/// under no lock: it must not block.
pub(crate) trait CountOutcomes: Send + Sync + 'static {
    /// One more `outcome` for `upstream`.
    fn count(&self, upstream: &str, outcome: Outcome);
}

/// The tokens of one tenant's users (see the module). Dropping it does not stop the fetches
/// that run.
pub(crate) struct TokenMemory<F: Fetch>(Arc<Inner<F>>);

struct Inner<F> {
    fetch: F,
    /// By [`BrokerIndex`].
    brokers: Vec<Broker>,
    outcomes: Arc<dyn CountOutcomes>,
    clock: Arc<dyn Clock>,
    state: Mutex<State>,
}

/// What does not change about a broker, and its places, which have their own order.
struct Broker {
    max_cache: Duration,
    places: Semaphore,
}

/// A token to send, and until when on the clock's `boot` reading.
#[derive(Clone)]
struct ToSend {
    credential: UserCredential,
    until: Duration,
}

/// What a fetch tells the calls that wait for it.
type Answer = Result<ToSend, UserCredentialError>;
/// Empty until the fetch is over.
type AnswerReceiver = watch::Receiver<Option<Answer>>;

impl<F: Fetch> TokenMemory<F> {
    /// An empty memory. `max_cache` is `max_cache_seconds` of each `[[token_brokers]]` entry, in
    /// the order of [`BrokerIndex`].
    pub(crate) fn new(
        fetch: F,
        max_cache: impl IntoIterator<Item = Duration>,
        outcomes: Arc<dyn CountOutcomes>,
    ) -> Self {
        Self::with_clock(fetch, max_cache, outcomes, Arc::new(SystemClock))
    }

    fn with_clock(
        fetch: F,
        max_cache: impl IntoIterator<Item = Duration>,
        outcomes: Arc<dyn CountOutcomes>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let brokers: Vec<Broker> = max_cache
            .into_iter()
            .map(|max_cache| Broker {
                max_cache,
                places: Semaphore::new(PLACES),
            })
            .collect();
        let state = State::new(brokers.len());
        Self(Arc::new(Inner {
            fetch,
            brokers,
            outcomes,
            clock,
            state: Mutex::new(state),
        }))
    }

    /// The longest time that a token of each broker is sent.
    #[cfg(test)]
    pub(super) fn longest(&self) -> Vec<Duration> {
        self.0.brokers.iter().map(|b| b.max_cache).collect()
    }

    /// The token to send for `key`, from memory or fetched now
    /// ([`attenuo_proxy::UserCredentialSource::credential`]). It takes at most the wait for a
    /// place and one fetch. Must be called inside a tokio runtime.
    ///
    /// # Errors
    ///
    /// A [`UserCredentialError`]: that of the last fetch while the key rests, or
    /// [`UserCredentialError::BrokerUnusable`] when the upstream of `key` has no broker.
    pub(crate) async fn credential(
        &self,
        key: &CredentialKey,
    ) -> Result<Obtained, UserCredentialError> {
        let (credential, waited) = self.get(key).await?;
        Ok(if waited {
            Obtained::after_waiting(credential)
        } else {
            Obtained::at_once(credential)
        })
    }

    /// The token for `key`, and whether anything was awaited for it.
    async fn get(
        &self,
        key: &CredentialKey,
    ) -> Result<(UserCredential, bool), UserCredentialError> {
        let inner = &self.0;
        let broker = inner
            .fetch
            .broker(key)
            .filter(|b| b.0 < inner.brokers.len())
            .ok_or(UserCredentialError::BrokerUnusable)?;
        let mut answer = match inner.with(|state, now| state.look(key, broker, now.boot)) {
            Look::Found(credential) => return Ok((credential, false)),
            Look::Refused(error, outcome) => {
                inner.outcomes.count(key.user().upstream(), outcome);
                return Err(error);
            }
            Look::Wait(answer) => answer,
            Look::Ask(to, answer) => {
                // Made before the task, so that it is dropped, and lets go of the key, also when
                // the task is never run.
                let running = Running {
                    memory: inner.clone(),
                    key: key.clone(),
                    broker,
                    to,
                    over: false,
                };
                tokio::spawn(running.run());
                answer
            }
        };
        let told = answer
            .wait_for(Option::is_some)
            .await
            .ok()
            .and_then(|a| a.clone());
        // The memory goes before what the task said: by now the upstream may have refused that
        // token to another call. The task's answer counts when the memory says nothing: the
        // broker was not asked, or the token was dropped to make room.
        inner.with(|state, now| {
            let error = match (state.in_memory(key, now.boot), told) {
                (Some(Ok(credential)), _) => return Ok((credential, true)),
                (None, Some(Ok(token))) if now.boot < token.until => {
                    return Ok((token.credential, true))
                }
                (Some(Err(error)), _) | (None, Some(Err(error))) => error,
                (None, _) => unavailable(Duration::ZERO),
            };
            Err(error)
        })
    }

    /// The token to send for `key` when it is in memory
    /// ([`attenuo_proxy::UserCredentialSource::newest`]). Only from the first list: a token that
    /// was refused or that was kept for as long as it may be is not given out again.
    pub(crate) fn newest(&self, key: &CredentialKey) -> Option<UserCredential> {
        self.0.with(|state, now| state.found(key, now.boot))
    }

    /// Every token of `user`, through any agents, that may still be valid
    /// ([`attenuo_proxy::UserCredentialSource::to_search_for`]).
    pub(crate) fn to_search_for(&self, user: &CredentialUser) -> SearchList {
        self.0.with(|state, now| state.known.list(user, now.boot))
    }

    /// The upstream refused `credential`
    /// ([`attenuo_proxy::UserCredentialSource::refused`]): it is not sent again. A newer token of
    /// the same key stays, and the refused one is still searched for.
    pub(crate) fn refused(&self, credential: &UserCredential) {
        self.0
            .with(|state, now| state.refused(credential, now.boot));
    }
}

impl<F> Inner<F> {
    /// Run `f` on the state and the time, which goes on from one call to the next. What there is
    /// to log is logged after the lock was let go.
    fn with<R>(&self, f: impl FnOnce(&mut State, ClockReading) -> R) -> R {
        // A panic under the lock cannot give a token another key: a token carries its key.
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let now = self.clock.now();
        let result = f(&mut state, now);
        let notes = std::mem::take(&mut state.notes);
        drop(state);
        for note in notes {
            note.log();
        }
        result
    }
}

impl<F: Fetch> Inner<F> {
    /// Wait for the places and ask the broker once.
    async fn ask(&self, key: &CredentialKey, broker: BrokerIndex) -> End {
        let own = PlacesOfUser::of(self, key, broker);
        let of_broker = &self.brokers[broker.0];
        let both = async { (own.places.acquire().await, of_broker.places.acquire().await) };
        let Ok((Ok(_place_of_user), Ok(_place))) = tokio::time::timeout(PLACE_WAIT, both).await
        else {
            return End::NoPlace;
        };
        // The broker may have been paused during the wait.
        let (sent, answers) = match self.with(|state, now| {
            let answers = state.may_ask(broker, now.boot)?;
            Ok((now, answers))
        }) {
            Ok(sent) => sent,
            Err(left) => return End::Paused(left),
        };
        let fetched = tokio::time::timeout(FETCH_LIMIT, self.fetch.fetch(key)).await;
        if let Ok(result) = &fetched {
            // While the places are still held, so that the fetch that gets them next sees the
            // pause.
            let error = result.as_ref().err();
            self.with(|state, now| {
                state.heard(broker, &own.user, error, answers, now.boot);
            });
        }
        match fetched {
            Err(_) => End::Broken,
            Ok(Err(error)) => End::Failed(error),
            Ok(Ok(fetched)) => match Arrived::of(key, &fetched, sent, of_broker.max_cache) {
                Some(arrived) => End::Arrived(arrived),
                None => End::NotAToken,
            },
        }
    }
}

/// The task of one fetch. It lets go of its key when it is dropped, however that comes about.
struct Running<F: Fetch> {
    memory: Arc<Inner<F>>,
    key: CredentialKey,
    broker: BrokerIndex,
    to: watch::Sender<Option<Answer>>,
    over: bool,
}

impl<F: Fetch> Running<F> {
    async fn run(mut self) {
        let end = self.memory.ask(&self.key, self.broker).await;
        self.end(end);
    }

    fn end(&mut self, end: End) {
        self.over = true;
        let key = &self.key;
        let (answer, outcome) = self.memory.with(|state, now| state.end(key, end, now.boot));
        self.to.send_replace(Some(answer));
        self.memory.outcomes.count(key.user().upstream(), outcome);
    }
}

impl<F: Fetch> Drop for Running<F> {
    fn drop(&mut self) {
        if !self.over {
            self.end(End::Broken);
        }
    }
}

/// The places of one user at one broker, for as long as someone uses them or waits for them.
struct PlacesOfUser<'m, F> {
    memory: &'m Inner<F>,
    broker: BrokerIndex,
    user: UserAtBroker,
    places: Arc<Semaphore>,
}

/// The issuer and the user key. Without the upstream: the places are those of the broker.
type UserAtBroker = (String, String);

impl<'m, F> PlacesOfUser<'m, F> {
    fn of(memory: &'m Inner<F>, key: &CredentialKey, broker: BrokerIndex) -> Self {
        let user = (
            key.user().issuer().to_owned(),
            key.user().user_key().to_owned(),
        );
        let places = memory.with(|state, _| {
            let places = &mut state.brokers[broker.0].places_of_users;
            let (places, fetches) = places
                .entry(user.clone())
                .or_insert_with(|| (Arc::new(Semaphore::new(PLACES_PER_USER)), 0));
            *fetches += 1;
            places.clone()
        });
        Self {
            memory,
            broker,
            user,
            places,
        }
    }
}

impl<F> Drop for PlacesOfUser<'_, F> {
    fn drop(&mut self) {
        self.memory.with(|state, _| {
            let places = &mut state.brokers[self.broker.0].places_of_users;
            if let Some((_, fetches)) = places.get_mut(&self.user) {
                *fetches -= 1;
                if *fetches == 0 {
                    places.remove(&self.user);
                }
            }
        });
    }
}

/// How a fetch ended.
enum End {
    NoPlace,
    /// For so long yet.
    Paused(Duration),
    Arrived(Arrived),
    /// The broker's token cannot be sent.
    NotAToken,
    Failed(FetchError),
    Broken,
}

/// A token that arrived.
struct Arrived {
    to_send: ToSend,
    bytes: usize,
    /// How long it is searched for, from now.
    life: Duration,
}

impl Arrived {
    /// `None` when the token cannot be a credential.
    fn of(
        key: &CredentialKey,
        fetched: &Fetched,
        sent: ClockReading,
        max_cache: Duration,
    ) -> Option<Self> {
        let life = fetched.expires_in.unwrap_or(UNKNOWN_LIFE).min(LONGEST_LIFE);
        let stream_end = OffsetDateTime::from(sent.wall)
            .saturating_add(time::Duration::try_from(life).unwrap_or(time::Duration::HOUR));
        let credential = UserCredential::new(key, &fetched.token, Some(stream_end)).ok()?;
        Some(Self {
            to_send: ToSend {
                credential,
                until: sent.boot + send_for(fetched.expires_in).min(max_cache),
            },
            bytes: fetched.token.len(),
            life,
        })
    }
}

/// How long a token with this `expires_in` is sent, from before it was fetched.
fn send_for(expires_in: Option<Duration>) -> Duration {
    match expires_in {
        None => SEND_WITHOUT_LIFE,
        Some(life) if life < SHORT_LIFE => life / 2,
        Some(life) => life.min(LONGEST_LIFE) - EXPIRY_MARGIN,
    }
}

/// [`UserCredentialError::Unavailable`] for the time that is `left`.
fn unavailable(left: Duration) -> UserCredentialError {
    UserCredentialError::Unavailable {
        retry_after_seconds: seconds_left(left),
    }
}

/// `left` in whole seconds, rounded up, and at least 1.
fn seconds_left(left: Duration) -> u64 {
    left.as_millis()
        .div_ceil(1000)
        .try_into()
        .unwrap_or(u64::MAX)
        .max(1)
}

/// What a call finds.
enum Look {
    Found(UserCredential),
    Refused(UserCredentialError, Outcome),
    /// Another call's fetch.
    Wait(AnswerReceiver),
    /// Nobody asks yet: the caller starts the fetch.
    Ask(watch::Sender<Option<Answer>>, AnswerReceiver),
}

/// All that changes, under one lock.
struct State {
    /// The first list, by the time from which a token is not sent any more.
    to_send: ByEnd<CredentialKey, Sending>,
    to_send_bytes: usize,
    /// The keys that rest, and the error a call gets until then when there is no token. Its
    /// `Retry-After` is filled in when it is given out.
    rests: ByEnd<CredentialKey, UserCredentialError>,
    running: HashMap<CredentialKey, AnswerReceiver>,
    /// By [`BrokerIndex`].
    brokers: Vec<BrokerState>,
    /// The second list.
    known: Known,
    next_id: u64,
    notes: Vec<Note>,
    /// When a [`Note`] of each kind was last logged.
    noted: [Option<Duration>; 3],
}

/// A token of the first list. `id` is its number in the second.
struct Sending {
    id: u64,
    credential: UserCredential,
    bytes: usize,
}

#[derive(Default)]
struct BrokerState {
    paused_until: Duration,
    /// How many requests this broker answered.
    answers: u64,
    unanswered: Unanswered,
    /// With the number of [`PlacesOfUser`] of each. The last one takes the entry away.
    places_of_users: HashMap<UserAtBroker, (Arc<Semaphore>, usize)>,
}

/// Whose requests to a broker timed out since it last answered one. The first user is enough to
/// tell whether there was a second.
#[derive(Default, PartialEq)]
enum Unanswered {
    #[default]
    NoUser,
    OneUser(UserAtBroker),
    SeveralUsers,
}

impl Unanswered {
    /// With one more request, of `user`.
    fn and(self, user: &UserAtBroker) -> Self {
        match self {
            Self::NoUser => Self::OneUser(user.clone()),
            Self::OneUser(first) if first == *user => Self::OneUser(first),
            Self::OneUser(_) | Self::SeveralUsers => Self::SeveralUsers,
        }
    }
}

impl State {
    fn new(brokers: usize) -> Self {
        Self {
            to_send: ByEnd::new(),
            to_send_bytes: 0,
            rests: ByEnd::new(),
            running: HashMap::new(),
            brokers: (0..brokers).map(|_| BrokerState::default()).collect(),
            known: Known::new(),
            next_id: 0,
            notes: Vec::new(),
            noted: [None; 3],
        }
    }

    /// The token to send for `key`.
    fn found(&self, key: &CredentialKey, now: Duration) -> Option<UserCredential> {
        let (until, sending) = self.to_send.get(key)?;
        (now < until).then(|| sending.credential.clone())
    }

    /// What the memory answers for `key`: its token, or the error while it rests.
    fn in_memory(
        &self,
        key: &CredentialKey,
        now: Duration,
    ) -> Option<Result<UserCredential, UserCredentialError>> {
        if let Some(credential) = self.found(key, now) {
            return Some(Ok(credential));
        }
        let (until, error) = self.rests.get(key)?;
        (now < until).then(|| Err(for_the_time_left(*error, until - now)))
    }

    /// What a call for `key` gets or does. After [`Look::Ask`] the key is taken: the caller has
    /// to start the fetch, and [`end`](Self::end) lets go of it.
    fn look(&mut self, key: &CredentialKey, broker: BrokerIndex, now: Duration) -> Look {
        self.sweep(now);
        match self.in_memory(key, now) {
            Some(Ok(credential)) => return Look::Found(credential),
            Some(Err(error)) => return Look::Refused(error, Outcome::FromMemoryRefusal),
            None => {}
        }
        if let Some(answer) = self.running.get(key) {
            return Look::Wait(answer.clone());
        }
        if let Err(left) = self.may_ask(broker, now) {
            return Look::Refused(unavailable(left), Outcome::BrokerPaused);
        }
        let (to, answer) = watch::channel(None);
        self.running.insert(key.clone(), answer.clone());
        Look::Ask(to, answer)
    }

    /// How many requests `broker` answered so far.
    ///
    /// # Errors
    ///
    /// The time that is left when it is paused.
    fn may_ask(&self, broker: BrokerIndex, now: Duration) -> Result<u64, Duration> {
        let broker = &self.brokers[broker.0];
        if now < broker.paused_until {
            return Err(broker.paused_until - now);
        }
        Ok(broker.answers)
    }

    /// What a request of `user` to `broker` says about the broker: it ended with `error` or with
    /// a token, and the broker had answered `answers` requests when it was made.
    fn heard(
        &mut self,
        broker: BrokerIndex,
        user: &UserAtBroker,
        error: Option<&FetchError>,
        answers: u64,
        now: Duration,
    ) {
        let broker = &mut self.brokers[broker.0];
        match error {
            None
            | Some(FetchError::UserRefused | FetchError::Unusable | FetchError::Busy { .. }) => {
                broker.answers += 1;
                broker.unanswered = Unanswered::NoUser;
            }
            Some(FetchError::NoConnection) => broker.paused_until = now + PAUSE,
            // It counts only when the broker answered nobody meanwhile. For one user alone it
            // may be the request that the broker hangs on.
            Some(FetchError::TimedOut) => {
                if answers == broker.answers {
                    broker.unanswered = std::mem::take(&mut broker.unanswered).and(user);
                    if broker.unanswered == Unanswered::SeveralUsers {
                        broker.paused_until = now + PAUSE;
                    }
                }
            }
            // Nothing was sent, or the broker closed the connection on this request.
            Some(
                FetchError::NotMade | FetchError::SignerUnavailable { .. } | FetchError::Closed,
            ) => {}
        }
    }

    /// The fetch for `key` is over: what the calls that waited for it get.
    fn end(&mut self, key: &CredentialKey, end: End, now: Duration) -> (Answer, Outcome) {
        self.running.remove(key);
        self.sweep(now);
        let mut rest = REST;
        let mut at_least = |seconds: Option<u64>| {
            let asked = Duration::from_secs(seconds.unwrap_or(0)).min(LONGEST_REST);
            rest = rest.max(asked);
        };
        let mut token = None;
        let (error, outcome) = match end {
            // The broker was not asked, so the key does not rest.
            End::NoPlace => return (Err(unavailable(Duration::ZERO)), Outcome::NoPlace),
            End::Paused(left) => return (Err(unavailable(left)), Outcome::BrokerPaused),
            End::Arrived(arrived) => {
                token = Some(arrived.to_send.clone());
                self.keep(arrived, now);
                (unavailable(REST), Outcome::Fetched)
            }
            End::NotAToken => {
                self.note(Note::NotAToken(key.user().upstream().to_owned()), now);
                (UserCredentialError::BrokerUnusable, Outcome::Unusable)
            }
            End::Broken => {
                self.note(Note::Broken(key.user().upstream().to_owned()), now);
                (unavailable(REST), Outcome::Broken)
            }
            End::Failed(error) => match error {
                FetchError::UserRefused => (UserCredentialError::UserRefused, Outcome::UserRefused),
                FetchError::Unusable => (UserCredentialError::BrokerUnusable, Outcome::Unusable),
                FetchError::NotMade => (UserCredentialError::BrokerUnusable, Outcome::NoStatement),
                FetchError::Busy {
                    retry_after_seconds,
                } => {
                    at_least(retry_after_seconds);
                    (unavailable(rest), Outcome::Busy)
                }
                FetchError::NoConnection | FetchError::TimedOut | FetchError::Closed => {
                    (unavailable(rest), Outcome::NoAnswer)
                }
                FetchError::SignerUnavailable {
                    retry_after_seconds,
                } => {
                    at_least(Some(retry_after_seconds));
                    (
                        UserCredentialError::SignerUnavailable {
                            retry_after_seconds: seconds_left(rest),
                        },
                        Outcome::SignerUnavailable,
                    )
                }
            },
        };
        self.rests.insert(key.clone(), now + rest, error);
        (token.ok_or(error), outcome)
    }

    /// Put a token in both lists, or in the second only when it is used up already. The tokens
    /// that go to make room are the ones that would be sent for the shortest time, and never the
    /// new one.
    fn keep(&mut self, arrived: Arrived, now: Duration) {
        let ToSend { credential, until } = arrived.to_send;
        let key = credential.key().clone();
        let id = self.next_id;
        self.next_id += 1;
        let token = KnownToken {
            credential: credential.clone(),
            bytes: arrived.bytes,
            until: now + arrived.life,
        };
        self.known.add(id, token);
        // One that is used up and was not swept yet.
        self.stop_sending(&key, now);
        if until <= now {
            self.older(id, now);
            return;
        }
        while self.to_send.len() >= MAX_TO_SEND
            || self.to_send_bytes + arrived.bytes > MAX_TO_SEND_BYTES
        {
            let Some(first) = self.to_send.first().cloned() else {
                break;
            };
            self.stop_sending(&first, now);
            // Only room was missing, so the key may ask again at once.
            self.rests.remove(&first);
        }
        self.to_send_bytes += arrived.bytes;
        let sending = Sending {
            id,
            credential,
            bytes: arrived.bytes,
        };
        self.to_send.insert(key, until, sending);
    }

    /// Drop the token of `key` from the first list. It stays in the second.
    fn stop_sending(&mut self, key: &CredentialKey, now: Duration) {
        if let Some(sending) = self.to_send.remove(key) {
            self.to_send_bytes -= sending.bytes;
            self.older(sending.id, now);
        }
    }

    /// The token `id` of the second list is not in the first any more.
    fn older(&mut self, id: u64, now: Duration) {
        if self.known.older(id) {
            self.note(Note::NoLongerSearched, now);
        }
    }

    fn refused(&mut self, credential: &UserCredential, now: Duration) {
        let key = credential.key();
        if self
            .to_send
            .get(key)
            .is_some_and(|(_, sending)| sending.credential == *credential)
        {
            self.stop_sending(key, now);
        }
    }

    /// Drop some of what has ended.
    fn sweep(&mut self, now: Duration) {
        for _ in 0..SWEEP {
            let Some(key) = self.to_send.first_ended(now).cloned() else {
                break;
            };
            self.stop_sending(&key, now);
        }
        for _ in 0..SWEEP {
            let Some(key) = self.rests.first_ended(now).cloned() else {
                break;
            };
            self.rests.remove(&key);
        }
        for _ in 0..SWEEP {
            let Some(&id) = self.known.users_of.first_ended(now) else {
                break;
            };
            self.known.forget(id);
        }
    }

    /// Have `note` logged, unless one of its kind was within [`LOG_EVERY`].
    fn note(&mut self, note: Note, now: Duration) {
        let last = &mut self.noted[note.kind()];
        if last.is_none_or(|last| now >= last + LOG_EVERY) {
            *last = Some(now);
            self.notes.push(note);
        }
    }
}

/// `error` as it is `left` before the key may ask again.
fn for_the_time_left(error: UserCredentialError, left: Duration) -> UserCredentialError {
    match error {
        UserCredentialError::Unavailable { .. } => unavailable(left),
        UserCredentialError::SignerUnavailable { .. } => UserCredentialError::SignerUnavailable {
            retry_after_seconds: seconds_left(left),
        },
        UserCredentialError::UserRefused | UserCredentialError::BrokerUnusable => error,
    }
}

/// A log line to write once the lock is let go. It names an upstream and never a user.
enum Note {
    NoLongerSearched,
    NotAToken(String),
    Broken(String),
}

impl Note {
    fn kind(&self) -> usize {
        match self {
            Self::NoLongerSearched => 0,
            Self::NotAToken(_) => 1,
            Self::Broken(_) => 2,
        }
    }

    fn log(self) {
        match self {
            Self::NoLongerSearched => tracing::warn!(
                max_per_user_and_upstream = MAX_OLDER_PER_USER,
                max_tokens = MAX_OLDER,
                max_bytes = MAX_OLDER_BYTES,
                "too many users' tokens that are no longer sent may still be valid; upstream \
                 answers are no longer searched for the oldest of them"
            ),
            Self::NotAToken(upstream) => tracing::error!(
                %upstream,
                "the token broker gave a token that cannot be sent to the upstream"
            ),
            Self::Broken(upstream) => tracing::error!(
                %upstream,
                "a request for a user's token ended without a result"
            ),
        }
    }
}

/// The second list: every token that may still be valid.
struct Known {
    users: HashMap<CredentialUser, OfUser>,
    /// The user of each token, by the time the token expires.
    users_of: ByEnd<u64, CredentialUser>,
    /// The tokens that are not in the first list. A lower number was fetched earlier.
    older: BTreeMap<u64, CredentialUser>,
    older_bytes: usize,
}

/// The tokens of one user at one upstream, through all agents.
#[derive(Default)]
struct OfUser {
    sending: BTreeMap<u64, KnownToken>,
    older: BTreeMap<u64, KnownToken>,
    /// The list as last asked for, and the time from which one of its tokens is expired. `None`
    /// after a change.
    list: Option<(SearchList, Duration)>,
}

struct KnownToken {
    credential: UserCredential,
    bytes: usize,
    until: Duration,
}

impl Known {
    fn new() -> Self {
        Self {
            users: HashMap::new(),
            users_of: ByEnd::new(),
            older: BTreeMap::new(),
            older_bytes: 0,
        }
    }

    /// Add a token that is in the first list. A broker may give the same token again: then the
    /// entry it has goes, so that one token does not take the room of others.
    fn add(&mut self, id: u64, mut token: KnownToken) {
        let user = token.credential.key().user().clone();
        let same: Vec<(u64, Duration)> = self
            .users
            .get(&user)
            .into_iter()
            .flat_map(OfUser::tokens)
            .filter(|(_, old)| old.credential == token.credential)
            .map(|(&id, old)| (id, old.until))
            .collect();
        for (old, until) in same {
            token.until = token.until.max(until);
            self.forget(old);
        }
        self.users_of.insert(id, token.until, user.clone());
        let of = self.users.entry(user).or_default();
        of.sending.insert(id, token);
        of.list = None;
    }

    /// The token `id` is no longer in the first list, so the limits hold for it. Did one of them
    /// drop a token?
    fn older(&mut self, id: u64) -> bool {
        let Some((_, user)) = self.users_of.get(&id) else {
            return false;
        };
        let user = user.clone();
        let Some(of) = self.users.get_mut(&user) else {
            return false;
        };
        let Some(token) = of.sending.remove(&id) else {
            return false;
        };
        self.older_bytes += token.bytes;
        of.older.insert(id, token);
        self.older.insert(id, user);
        let mut dropped = false;
        if of.older.len() > MAX_OLDER_PER_USER {
            if let Some(&oldest) = of.older.keys().next() {
                self.forget(oldest);
                dropped = true;
            }
        }
        while self.older.len() > MAX_OLDER || self.older_bytes > MAX_OLDER_BYTES {
            let Some(&oldest) = self.older.keys().next() else {
                break;
            };
            self.forget(oldest);
            dropped = true;
        }
        dropped
    }

    /// Drop the token `id`.
    fn forget(&mut self, id: u64) {
        let Some(user) = self.users_of.remove(&id) else {
            return;
        };
        self.older.remove(&id);
        let Some(of) = self.users.get_mut(&user) else {
            return;
        };
        of.sending.remove(&id);
        if let Some(token) = of.older.remove(&id) {
            self.older_bytes -= token.bytes;
        }
        of.list = None;
        if of.sending.is_empty() && of.older.is_empty() {
            self.users.remove(&user);
        }
    }

    /// The tokens of `user` to search for.
    fn list(&mut self, user: &CredentialUser, now: Duration) -> SearchList {
        let Some(of) = self.users.get(user) else {
            return SearchList::default();
        };
        if let Some((list, until)) = &of.list {
            if now < *until {
                return list.clone();
            }
        }
        let expired: Vec<u64> = of
            .tokens()
            .filter(|(_, token)| token.until <= now)
            .map(|(&id, _)| id)
            .collect();
        for id in expired {
            self.forget(id);
        }
        let Some(of) = self.users.get_mut(user) else {
            return SearchList::default();
        };
        let list: SearchList = of.tokens().map(|(_, t)| t.credential.clone()).collect();
        let until = of.tokens().map(|(_, t)| t.until).min().unwrap_or(now);
        of.list = Some((list.clone(), until));
        list
    }
}

impl OfUser {
    fn tokens(&self) -> impl Iterator<Item = (&u64, &KnownToken)> {
        self.sending.iter().chain(&self.older)
    }
}

/// A map whose entries each end at a time. An entry that has ended is still there until it is
/// removed.
struct ByEnd<K, V> {
    entries: HashMap<K, (Duration, u64, V)>,
    /// The number tells entries that end at the same time apart, in the order they came.
    order: BTreeMap<(Duration, u64), K>,
    next: u64,
}

impl<K: Clone + Eq + Hash, V> ByEnd<K, V> {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: BTreeMap::new(),
            next: 0,
        }
    }

    /// Takes the place of an entry that `key` has.
    fn insert(&mut self, key: K, end: Duration, value: V) {
        self.remove(&key);
        let number = self.next;
        self.next += 1;
        self.order.insert((end, number), key.clone());
        self.entries.insert(key, (end, number, value));
    }

    /// The end and the value of `key`, also when it has ended.
    fn get(&self, key: &K) -> Option<(Duration, &V)> {
        self.entries.get(key).map(|(end, _, value)| (*end, value))
    }

    fn remove(&mut self, key: &K) -> Option<V> {
        let (end, number, value) = self.entries.remove(key)?;
        self.order.remove(&(end, number));
        Some(value)
    }

    /// The key that ends first.
    fn first(&self) -> Option<&K> {
        self.order.values().next()
    }

    /// The key that ends first, when it has ended.
    fn first_ended(&self, now: Duration) -> Option<&K> {
        let ((end, _), key) = self.order.iter().next()?;
        (*end <= now).then_some(key)
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
#[path = "memory_tests.rs"]
pub(super) mod tests;

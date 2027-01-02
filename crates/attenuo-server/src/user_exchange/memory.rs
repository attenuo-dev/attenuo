//! The users' tokens of one tenant, in memory only, and the limits on the requests to the
//! brokers they come from (ADR-0046 sections 4 and 6).
//!
//! There are two lists. The first holds the tokens to send, one for each [`CredentialKey`]. The
//! second holds the tokens to search an upstream's answers for: every token that was fetched,
//! until the token itself expires. Both change under one lock, so a token that can be sent is
//! always searched for too.
//!
//! The first list has a whole [`CredentialKey`] as its key, and a [`UserCredential`] keeps the key
//! it was made for. The second has the user and the name of the upstream ([`UserAtUpstream`]).
//! Neither names a tenant, so two tenants must not share a [`Tokens`].
//!
//! # When the settings change
//!
//! The state of a tenant other than the default is built again while the server runs, by a
//! tenants reload for one. Its [`Tokens`] is not: every build of the state asks its own brokers
//! ([`TokenMemory`]) and keeps what it gets in the same [`Tokens`]. What the settings are is said
//! by [`Tokens::put_in_force`], and each upstream and each broker has a **number** there for as
//! long as its settings ([`super::settings`]) stay the same.
//!
//! - One whose settings are the same keeps its number and everything else.
//! - One whose settings changed gets a new number. The tokens to send that were got with the old
//!   one move to the second list, its rests and running fetches are dropped, and a broker's
//!   pause and places too. An upstream's settings hold those of its broker, so a change to a
//!   broker is one to each of its upstreams, and one to an upstream leaves its broker as it is.
//! - A [`TokenMemory`] whose settings are not those in force gets no token to send and starts no
//!   fetch. A fetch that waits for a place or for its statement when its number goes does not
//!   ask the broker: the number is looked at once more right before the connection to the broker
//!   is begun. The request of one whose connection has begun still goes out, for up to 5 seconds.
//!   A fetch that has asked puts its token in the second list only, and the calls that wait for
//!   it get [`UserCredentialError::Unavailable`]. No call with other settings waits for it.
//! - [`Tokens::close`], for a tenant that is no longer served (it is disabled, removed, retired, or
//!   held with no keys), ends everything at once, and
//!   nothing can be put there again. It costs nothing, so it may be called under a lock that
//!   others wait for. What was kept is dropped by [`Tokens::clear`], which may take a while. A
//!   tenant that is served again gets a new [`Tokens`].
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
//! - Then it has its statement signed, for which it may wait too. A pause that began during either
//!   wait counts: the broker is not asked. The time a token lives, and whether the broker answered
//!   anyone meanwhile, count from right before the connection is begun.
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
//! the tokens of the tenant, but for the logarithm of the ordered maps, for a hash map that
//! doubles its size now and then, and for one pass over the tokens to send when the settings of
//! an upstream changed. What has ended is dropped by the calls and the fetches that
//! come later, at most [`SWEEP`] entries of each kind at a time. A fetch adds one entry of each
//! kind, so what has ended goes faster than new entries come. A new [`SearchList`] costs one
//! step for each token of that one user at that one upstream, and is made only after a change.
//! What it needs for the search of an answer is made by the first search, outside the lock.

use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use attenuo_kms::{Clock, ClockReading, SystemClock};
use attenuo_proxy::{
    CredentialKey, CredentialUser, Obtained, SearchList, UserCredential, UserCredentialError,
};
use time::OffsetDateTime;
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};

use super::fetch::{Fetch, FetchError, Fetched};
use super::settings::{BrokerSettings, RouteSettings, Settings};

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
/// Statements signed at once for one tenant, whatever the number of its brokers. A signature with
/// an external signer holds a thread that all tenants share.
const SIGNATURES: usize = 16;
/// How long a fetch waits for its places.
const PLACE_WAIT: Duration = Duration::from_secs(5);
/// A fetch that is not over by then, its statement included, is given up. [`Fetch::fetch`] ends
/// long before.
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
    /// The settings of the upstream or of its broker are not the ones in force any more, so the
    /// broker was not asked. Only for a tenant other than the default, whose settings can change
    /// while the server runs.
    SettingsChanged,
}

impl Outcome {
    /// Every outcome of the default tenant, each at its [`index`](Self::index).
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

    /// Every outcome of another tenant, each at its [`index`](Self::index).
    pub(crate) const OF_A_TENANT: [Self; 12] = [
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
        Self::SettingsChanged,
    ];

    /// Its place in [`ALL`](Self::ALL) and [`OF_A_TENANT`](Self::OF_A_TENANT).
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
            Self::SettingsChanged => "settings_changed",
        }
    }
}

/// Is told each [`Outcome`], with the name of the upstream. Called on the request path and
/// under no lock: it must not block.
pub(crate) trait CountOutcomes: Send + Sync + 'static {
    /// One more `outcome` for `upstream`.
    fn count(&self, upstream: &str, outcome: Outcome);
}

/// The tokens of one tenant's users and the limits on its requests to its brokers (see the
/// module): what outlives a build of the tenant's state.
pub(crate) struct Tokens {
    /// The tenant, for log lines. `None` for the default.
    tenant: Option<String>,
    clock: Arc<dyn Clock>,
    /// The places of the signatures ([`SIGNATURES`]).
    signatures: Arc<Semaphore>,
    /// After [`close`](Self::close). Read without the lock by [`is_closed`](Self::is_closed), and
    /// under it by everything that reads or changes the state.
    closed: AtomicBool,
    state: Mutex<State>,
}

impl Tokens {
    /// Of `tenant`, or of the default. Empty, and with no settings in force, so there is no token
    /// before [`put_in_force`](Self::put_in_force).
    pub(crate) fn new(tenant: Option<&str>) -> Arc<Self> {
        Self::with_clock(tenant, Arc::new(SystemClock))
    }

    pub(super) fn with_clock(tenant: Option<&str>, clock: Arc<dyn Clock>) -> Arc<Self> {
        Arc::new(Self {
            tenant: tenant.map(str::to_owned),
            clock,
            signatures: Arc::new(Semaphore::new(SIGNATURES)),
            closed: AtomicBool::new(false),
            state: Mutex::new(State::new()),
        })
    }

    /// The tenant, `None` for the default.
    pub(super) fn tenant(&self) -> Option<&str> {
        self.tenant.as_deref()
    }

    /// A place to sign a statement in, held until the signature is there. `None` when none is free
    /// within 5 seconds.
    pub(crate) async fn place_to_sign(&self) -> Option<OwnedSemaphorePermit> {
        let place = self.signatures.clone().acquire_owned();
        tokio::time::timeout(PLACE_WAIT, place).await.ok()?.ok()
    }

    /// From now on tokens are got and sent with `settings` (see the module). The same ones again
    /// change nothing. After [`close`](Self::close) this does nothing.
    pub(crate) fn put_in_force(&self, settings: &Settings) {
        self.with(|state, now| state.put_in_force(settings, now.boot));
    }

    /// The tenant is no longer served: from now on there is nothing here, for good. It waits for
    /// no lock. Call [`clear`](Self::clear) after it, once no lock is held that others need.
    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }

    /// Was this closed? It waits for no lock, so a request may ask.
    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Drop what was kept, after [`close`](Self::close). The time it takes grows with the tokens.
    pub(crate) fn clear(&self) {
        debug_assert!(self.is_closed());
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let old = std::mem::replace(&mut *state, State::new());
        drop(state);
        drop(old);
    }

    /// Pause the broker of `upstream`, as after a failed connection.
    #[cfg(test)]
    pub(crate) fn pause_for_tests(&self, upstream: &str) {
        self.with(|state, now| {
            let broker = state.routes[upstream].numbers.broker;
            let broker = state.brokers.get_mut(&broker);
            broker.expect("a broker in force").paused_until = now.boot + PAUSE;
        });
    }

    /// How many tokens are kept in memory, also when they can no longer be used.
    #[cfg(test)]
    pub(crate) fn kept_for_tests(&self) -> usize {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.known.users_of.len() + state.to_send.len()
    }

    /// How many fetches run or wait for a place, for calls that wait for them.
    #[cfg(test)]
    pub(crate) fn calls_running_for_tests(&self) -> usize {
        self.with(|state, _| state.running.len())
    }

    /// Run `f` with the lock held, so that everything that needs it waits.
    #[cfg(test)]
    pub(crate) fn while_locked_for_tests<R>(&self, f: impl FnOnce() -> R) -> R {
        let _state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        f()
    }

    /// Run `f` on the state and the time, which goes on from one call to the next. What there is
    /// to log is logged after the lock was let go. Once closed, `f` sees an empty state and what
    /// it puts there is dropped.
    fn with<R>(&self, f: impl FnOnce(&mut State, ClockReading) -> R) -> R {
        // A panic under the lock cannot give a token another key: a token carries its key.
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let now = self.clock.now();
        let (result, notes) = if self.is_closed() {
            drop(state);
            let mut empty = State::new();
            (f(&mut empty, now), empty.notes)
        } else {
            let result = f(&mut state, now);
            let notes = std::mem::take(&mut state.notes);
            drop(state);
            (result, notes)
        };
        for note in notes {
            note.log(self.tenant.as_deref());
        }
        result
    }
}

/// The tokens of one tenant's users as one build of its state gets them: from its own brokers,
/// with its own settings ([`Fetch::settings`]), kept in the [`Tokens`] of the tenant. Dropping it
/// does not stop the fetches that run.
pub(crate) struct TokenMemory<F: Fetch>(Arc<Inner<F>>);

struct Inner<F> {
    fetch: F,
    outcomes: Arc<dyn CountOutcomes>,
    tokens: Arc<Tokens>,
}

/// The numbers of an upstream and of its broker, both in force when they were read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Numbers {
    route: u64,
    broker: u64,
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
    /// Kept in `tokens`, got with `fetch`.
    pub(crate) fn new(fetch: F, tokens: Arc<Tokens>, outcomes: Arc<dyn CountOutcomes>) -> Self {
        Self(Arc::new(Inner {
            fetch,
            outcomes,
            tokens,
        }))
    }

    /// Where the tokens are kept.
    pub(crate) fn tokens(&self) -> &Arc<Tokens> {
        &self.0.tokens
    }

    /// The token to send for `key`, from memory or fetched now
    /// ([`attenuo_proxy::UserCredentialSource::credential`]). It takes at most the wait for a
    /// place at the broker, then the wait for a place to sign, the signer's time and one request,
    /// and these three at most [`FETCH_LIMIT`]. Must be called inside a tokio runtime.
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
        let settings = inner
            .fetch
            .settings(key)
            .ok_or(UserCredentialError::BrokerUnusable)?;
        let look = |state: &mut State, now: ClockReading| state.look(key, settings, now.boot);
        let (mut answer, numbers) = match inner.tokens.with(look) {
            Look::Found(credential) => return Ok((credential, false)),
            Look::Refused(error, outcome) => {
                inner.outcomes.count(key.user().upstream(), outcome);
                return Err(error);
            }
            Look::Wait(answer, numbers) => (answer, numbers),
            Look::Ask(to, answer, numbers) => {
                // Made before the task, so that it is dropped, and lets go of the key, also when
                // the task is never run.
                let running = Running {
                    memory: inner.clone(),
                    key: key.clone(),
                    settings: settings.clone(),
                    numbers,
                    to,
                    over: false,
                };
                // It goes on when this call is gone, and keeps the place of its request.
                tokio::spawn(crate::place::along(running.run()));
                (answer, numbers)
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
        inner.tokens.with(|state, now| {
            if state.numbers(key, settings) != Some(numbers) {
                // The settings changed during the wait.
                return Err(unavailable(Duration::ZERO));
            }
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
        let settings = self.0.fetch.settings(key)?;
        self.0.tokens.with(|state, now| {
            state.numbers(key, settings)?;
            state.found(key, now.boot)
        })
    }

    /// Every token of `user`, through any agents, that may still be valid
    /// ([`attenuo_proxy::UserCredentialSource::to_search_for`]).
    pub(crate) fn to_search_for(&self, user: &CredentialUser) -> SearchList {
        self.0
            .tokens
            .with(|state, now| state.known.list(user, now.boot))
    }

    /// The upstream refused `credential`
    /// ([`attenuo_proxy::UserCredentialSource::refused`]): it is not sent again. A newer token of
    /// the same key stays, and the refused one is still searched for.
    pub(crate) fn refused(&self, credential: &UserCredential) {
        self.0
            .tokens
            .with(|state, now| state.refused(credential, now.boot));
    }
}

impl<F: Fetch> Inner<F> {
    /// May the broker be asked for `key` now? The time, and how many requests the broker answered
    /// so far.
    fn may_send(&self, key: &CredentialKey, numbers: Numbers) -> Result<(ClockReading, u64), End> {
        self.tokens.with(|state, now| {
            if !state.in_force(key, numbers) {
                return Err(End::SettingsChanged);
            }
            let answers = state
                .may_ask(numbers.broker, now.boot)
                .map_err(End::Paused)?;
            Ok((now, answers))
        })
    }

    /// Wait for the places, have the statement signed and ask the broker once.
    async fn ask(&self, key: &CredentialKey, settings: &RouteSettings, numbers: Numbers) -> End {
        let Some(own) = PlacesOfUser::of(&self.tokens, key, numbers.broker) else {
            return End::SettingsChanged;
        };
        let both = async { (own.places.acquire().await, own.of_broker.acquire().await) };
        let Ok((Ok(_place_of_user), Ok(_place))) = tokio::time::timeout(PLACE_WAIT, both).await
        else {
            return End::NoPlace;
        };
        // The settings may have changed during the wait, or the broker may have been paused. Then
        // no signature is asked for.
        if let Err(end) = self.may_send(key, numbers) {
            return end;
        }
        let limit = tokio::time::Instant::now() + FETCH_LIMIT;
        let statement = match tokio::time::timeout_at(limit, self.fetch.statement(key)).await {
            Ok(Ok(statement)) => statement,
            // Nothing was sent, so this says nothing about the broker.
            Ok(Err(error)) => return End::Failed(error),
            Err(_) => return End::Broken,
        };
        // The same may have happened while the statement was made. Nothing is waited for between
        // this and the start of the connection. What happens while that is made is not seen.
        let (sent, answers) = match self.may_send(key, numbers) {
            Ok(sent) => sent,
            Err(end) => return end,
        };
        let fetched = tokio::time::timeout_at(limit, self.fetch.fetch(key, &statement)).await;
        if let Ok(result) = &fetched {
            // While the places are still held, so that the fetch that gets them next sees the
            // pause.
            let error = result.as_ref().err();
            self.tokens.with(|state, now| {
                state.heard(numbers.broker, &own.user, error, answers, now.boot);
            });
        }
        let max_cache = Duration::from_secs(settings.broker.entry.max_cache_seconds);
        match fetched {
            Err(_) => End::Broken,
            Ok(Err(error)) => End::Failed(error),
            Ok(Ok(fetched)) => match Arrived::of(key, &fetched, sent, max_cache) {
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
    settings: Arc<RouteSettings>,
    numbers: Numbers,
    to: watch::Sender<Option<Answer>>,
    over: bool,
}

impl<F: Fetch> Running<F> {
    async fn run(mut self) {
        let end = self
            .memory
            .ask(&self.key, &self.settings, self.numbers)
            .await;
        self.end(end);
    }

    fn end(&mut self, end: End) {
        self.over = true;
        let (key, numbers) = (&self.key, self.numbers);
        let (answer, outcome) = self
            .memory
            .tokens
            .with(|state, now| state.end(key, numbers, end, now.boot));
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
struct PlacesOfUser<'m> {
    tokens: &'m Tokens,
    /// The number of the broker.
    broker: u64,
    user: UserAtBroker,
    places: Arc<Semaphore>,
    /// The places of the broker, for all users.
    of_broker: Arc<Semaphore>,
}

/// The issuer and the user key. Without the upstream: the places are those of the broker.
type UserAtBroker = (String, String);

impl<'m> PlacesOfUser<'m> {
    /// `None` when the number `broker` is not in force any more.
    fn of(tokens: &'m Tokens, key: &CredentialKey, broker: u64) -> Option<Self> {
        let user = (
            key.user().issuer().to_owned(),
            key.user().user_key().to_owned(),
        );
        let (places, of_broker) = tokens.with(|state, _| {
            let broker = state.brokers.get_mut(&broker)?;
            let (places, fetches) = broker
                .places_of_users
                .entry(user.clone())
                .or_insert_with(|| (Arc::new(Semaphore::new(PLACES_PER_USER)), 0));
            *fetches += 1;
            Some((places.clone(), broker.places.clone()))
        })?;
        Some(Self {
            tokens,
            broker,
            user,
            places,
            of_broker,
        })
    }
}

impl Drop for PlacesOfUser<'_> {
    fn drop(&mut self) {
        self.tokens.with(|state, _| {
            let Some(broker) = state.brokers.get_mut(&self.broker) else {
                return;
            };
            if let Some((_, fetches)) = broker.places_of_users.get_mut(&self.user) {
                *fetches -= 1;
                if *fetches == 0 {
                    broker.places_of_users.remove(&self.user);
                }
            }
        });
    }
}

/// How a fetch ended.
enum End {
    NoPlace,
    /// Before the broker was asked.
    SettingsChanged,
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
    Wait(AnswerReceiver, Numbers),
    /// Nobody asks yet: the caller starts the fetch.
    Ask(watch::Sender<Option<Answer>>, AnswerReceiver, Numbers),
}

/// All that changes, under one lock.
struct State {
    /// The first list, by the time from which a token is not sent any more.
    to_send: ByEnd<CredentialKey, Sending>,
    to_send_bytes: usize,
    /// The keys that rest, and the error a call gets until then when there is no token. Its
    /// `Retry-After` is filled in when it is given out.
    rests: ByEnd<CredentialKey, UserCredentialError>,
    /// The fetches made with the settings in force.
    running: HashMap<CredentialKey, AnswerReceiver>,
    /// The upstreams in force, by name.
    routes: HashMap<String, Route>,
    /// Their brokers, by number.
    brokers: HashMap<u64, BrokerState>,
    next_number: u64,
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

/// An upstream in force, with its number and that of its broker.
struct Route {
    settings: Arc<RouteSettings>,
    numbers: Numbers,
}

/// A broker in force.
struct BrokerState {
    settings: Arc<BrokerSettings>,
    places: Arc<Semaphore>,
    paused_until: Duration,
    /// How many requests this broker answered.
    answers: u64,
    unanswered: Unanswered,
    /// With the number of [`PlacesOfUser`] of each. The last one takes the entry away.
    places_of_users: HashMap<UserAtBroker, (Arc<Semaphore>, usize)>,
}

impl BrokerState {
    fn new(settings: Arc<BrokerSettings>) -> Self {
        Self {
            settings,
            places: Arc::new(Semaphore::new(PLACES)),
            paused_until: Duration::ZERO,
            answers: 0,
            unanswered: Unanswered::NoUser,
            places_of_users: HashMap::new(),
        }
    }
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
    fn new() -> Self {
        Self {
            to_send: ByEnd::new(),
            to_send_bytes: 0,
            rests: ByEnd::new(),
            running: HashMap::new(),
            routes: HashMap::new(),
            brokers: HashMap::new(),
            next_number: 0,
            known: Known::new(),
            next_id: 0,
            notes: Vec::new(),
            noted: [None; 3],
        }
    }

    fn number(&mut self) -> u64 {
        self.next_number += 1;
        self.next_number
    }

    /// See [`Tokens::put_in_force`].
    fn put_in_force(&mut self, settings: &Settings, now: Duration) {
        let mut brokers: HashMap<u64, BrokerState> = HashMap::new();
        let mut routes = HashMap::new();
        for (name, settings) in &settings.routes {
            let wanted = &settings.broker;
            let of = |brokers: &HashMap<u64, BrokerState>| {
                let same = brokers.iter().find(|(_, b)| b.settings == *wanted);
                same.map(|(number, _)| *number)
            };
            let broker = match (of(&brokers), of(&self.brokers)) {
                (Some(number), _) => number,
                (None, Some(number)) => {
                    brokers.extend(self.brokers.remove_entry(&number));
                    number
                }
                (None, None) => {
                    let number = self.number();
                    brokers.insert(number, BrokerState::new(wanted.clone()));
                    number
                }
            };
            let route = match self.routes.get(name).filter(|r| r.settings == *settings) {
                Some(same) => same.numbers.route,
                None => self.number(),
            };
            let route = Route {
                // The newest of what is equal: a build made with it finds it at once.
                settings: settings.clone(),
                numbers: Numbers { route, broker },
            };
            routes.insert(name.clone(), route);
        }
        self.drop_what_is_gone(&routes, now);
        // After it, so that a panic there leaves no old token to send with the new settings.
        self.routes = routes;
        self.brokers = brokers;
    }

    /// Stop sending the tokens of each upstream whose numbers are others in `routes`, and end its
    /// rests and its running fetches.
    fn drop_what_is_gone(&mut self, routes: &HashMap<String, Route>, now: Duration) {
        let gone = |upstream: &str| {
            let number = |routes: &HashMap<String, Route>| routes.get(upstream).map(|r| r.numbers);
            number(&self.routes) != number(routes)
        };
        if !self.routes.keys().any(|name| gone(name)) {
            return;
        }
        let of_gone = |keys: Vec<&CredentialKey>| -> Vec<CredentialKey> {
            let keys = keys.into_iter().filter(|k| gone(k.user().upstream()));
            keys.cloned().collect()
        };
        let tokens = of_gone(self.to_send.keys().collect());
        let rests = of_gone(self.rests.keys().collect());
        let running = of_gone(self.running.keys().collect());
        for key in tokens {
            self.stop_sending(&key, now);
        }
        for key in rests {
            self.rests.remove(&key);
        }
        for key in running {
            self.running.remove(&key);
        }
    }

    /// The numbers of the upstream of `key` and of its broker, when `settings` are the ones in
    /// force.
    fn numbers(&self, key: &CredentialKey, settings: &Arc<RouteSettings>) -> Option<Numbers> {
        let route = self.routes.get(key.user().upstream())?;
        (route.settings == *settings).then_some(route.numbers)
    }

    /// Are these the numbers of the upstream of `key` and of its broker now?
    fn in_force(&self, key: &CredentialKey, numbers: Numbers) -> bool {
        let route = self.routes.get(key.user().upstream());
        route.is_some_and(|route| route.numbers == numbers)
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
        (now < until).then(|| Err(for_the_time_left(error.clone(), until - now)))
    }

    /// What a call for `key` gets or does. After [`Look::Ask`] the key is taken: the caller has
    /// to start the fetch, and [`end`](Self::end) lets go of it.
    fn look(&mut self, key: &CredentialKey, settings: &Arc<RouteSettings>, now: Duration) -> Look {
        self.sweep(now);
        let Some(numbers) = self.numbers(key, settings) else {
            return Look::Refused(unavailable(Duration::ZERO), Outcome::SettingsChanged);
        };
        match self.in_memory(key, now) {
            Some(Ok(credential)) => return Look::Found(credential),
            Some(Err(error)) => return Look::Refused(error, Outcome::FromMemoryRefusal),
            None => {}
        }
        if let Some(answer) = self.running.get(key) {
            return Look::Wait(answer.clone(), numbers);
        }
        if let Err(left) = self.may_ask(numbers.broker, now) {
            return Look::Refused(unavailable(left), Outcome::BrokerPaused);
        }
        let (to, answer) = watch::channel(None);
        self.running.insert(key.clone(), answer.clone());
        Look::Ask(to, answer, numbers)
    }

    /// How many requests `broker` answered so far.
    ///
    /// # Errors
    ///
    /// The time that is left when it is paused.
    fn may_ask(&self, broker: u64, now: Duration) -> Result<u64, Duration> {
        let Some(broker) = self.brokers.get(&broker) else {
            return Err(Duration::ZERO);
        };
        if now < broker.paused_until {
            return Err(broker.paused_until - now);
        }
        Ok(broker.answers)
    }

    /// What a request of `user` to `broker` says about the broker: it ended with `error` or with
    /// a token, and the broker had answered `answers` requests when it was made. Nothing about
    /// one that is not in force any more.
    fn heard(
        &mut self,
        broker: u64,
        user: &UserAtBroker,
        error: Option<&FetchError>,
        answers: u64,
        now: Duration,
    ) {
        let Some(broker) = self.brokers.get_mut(&broker) else {
            return;
        };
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
    fn end(
        &mut self,
        key: &CredentialKey,
        numbers: Numbers,
        end: End,
        now: Duration,
    ) -> (Answer, Outcome) {
        // With other settings the key may be another fetch's by now.
        let in_force = self.in_force(key, numbers);
        if in_force {
            self.running.remove(key);
        }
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
            End::SettingsChanged => {
                return (Err(unavailable(Duration::ZERO)), Outcome::SettingsChanged)
            }
            End::Arrived(arrived) => {
                token = Some(arrived.to_send.clone());
                self.keep(arrived, in_force, now);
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
        if !in_force {
            return (Err(unavailable(Duration::ZERO)), outcome);
        }
        self.rests.insert(key.clone(), now + rest, error.clone());
        (token.ok_or(error), outcome)
    }

    /// Put a token in both lists, or in the second only when it is used up already or when the
    /// settings it was got with are not `in_force`. The tokens that go to make room are the ones
    /// that would be sent for the shortest time, and never the new one.
    fn keep(&mut self, arrived: Arrived, in_force: bool, now: Duration) {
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
        if !in_force {
            match self.to_send.get_mut(&key) {
                // A broker may give the same token with the settings in force too. Then it is
                // still sent, and only its entry in the second list is a new one.
                Some(sending) if sending.credential == credential => sending.id = id,
                _ => self.older(id, now),
            }
            return;
        }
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
        // The exchange itself asks for no sign-in.
        UserCredentialError::UserRefused
        | UserCredentialError::BrokerUnusable
        | UserCredentialError::SignInRequired(_) => error,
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

    fn log(self, tenant: Option<&str>) {
        match self {
            Self::NoLongerSearched => tracing::warn!(
                tenant,
                max_per_user_and_upstream = MAX_OLDER_PER_USER,
                max_tokens = MAX_OLDER,
                max_bytes = MAX_OLDER_BYTES,
                "too many users' tokens that are no longer sent may still be valid; upstream \
                 answers are no longer searched for the oldest of them"
            ),
            Self::NotAToken(upstream) => tracing::error!(
                tenant,
                %upstream,
                "the token broker gave a token that cannot be sent to the upstream"
            ),
            Self::Broken(upstream) => tracing::error!(
                tenant,
                %upstream,
                "a request for a user's token ended without a result"
            ),
        }
    }
}

/// The second list: every token that may still be valid.
struct Known {
    users: HashMap<UserAtUpstream, OfUser>,
    /// The user of each token, by the time the token expires.
    users_of: ByEnd<u64, UserAtUpstream>,
    /// The tokens that are not in the first list. A lower number was fetched earlier.
    older: BTreeMap<u64, UserAtUpstream>,
    older_bytes: usize,
}

/// A user at the upstream of this name, at whatever URL. A token is sent to the URL it was got
/// for and to no other. But an upstream that moved to another URL may be the same server, so its
/// answers are searched for the tokens from before too.
#[derive(Clone)]
struct UserAtUpstream(CredentialUser);

impl UserAtUpstream {
    fn parts(&self) -> [&str; 3] {
        [self.0.upstream(), self.0.issuer(), self.0.user_key()]
    }
}

impl PartialEq for UserAtUpstream {
    fn eq(&self, other: &Self) -> bool {
        self.parts() == other.parts()
    }
}

impl Eq for UserAtUpstream {}

impl Hash for UserAtUpstream {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.parts().hash(state);
    }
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
        let user = UserAtUpstream(token.credential.key().user().clone());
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
        let user = &UserAtUpstream(user.clone());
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

    fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.entries.get_mut(key).map(|(_, _, value)| value)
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

    fn keys(&self) -> impl Iterator<Item = &K> {
        self.entries.keys()
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
#[path = "memory_tests.rs"]
pub(super) mod tests;

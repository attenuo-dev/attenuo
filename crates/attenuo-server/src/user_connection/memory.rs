//! The access tokens of one tenant's users at the tools they signed in at, in memory only
//! (ADR-0046 section 8, "Use and refresh"). There is one entry for a [`Who`]: a provider, an
//! issuer and a user key. All agents of the user share it.
//!
//! # An entry
//!
//! - **Open:** it names the id of the connection and holds its access token.
//! - **Closed:** it answers for the row, whatever the row says: there is no connection that can
//!   be used. Whoever is about to delete, replace or mark a row closes the entry first
//!   ([`Connections::close`]), and makes a closed one when there is none. It is never dropped to
//!   make room. Only the one who closed it last drops it ([`Connections::drop_closed`]), and only
//!   a sign-in whose row is stored opens it ([`Connections::signed_in`]).
//! - **None:** the row counts.
//!
//! **A disconnect holds the entry closed** from the moment it is accepted until it has ended
//! ([`Connections::disconnect`]), whoever closes and drops it meanwhile. Only a sign-in whose row is
//! stored opens it before that. When the disconnect finds that row to be the user's newest one, it
//! closes the entry again ([`Connections::close_for`]). An operator's delete of all connections of
//! a user does the same at every provider ([`Connections::delete_all_of`]), and neither ends the
//! other's hold.
//!
//! # The place
//!
//! Each [`Who`] has one place, which refresh, disconnect, delete and a new sign-in take in the
//! order they came ([`Connections::place`]). Only who has it opens an entry, so [`Place`] is an
//! argument of what opens one.
//!
//! # When the settings change
//!
//! As in [`crate::user_exchange`], this outlives a build of the tenant's state, and each build
//! says which settings are in force ([`Connections::put_in_force`]). An access token whose
//! [digest](ProviderSettings::digest_for) is another one now is dropped. A build whose settings
//! are not in force gets no token and asks no tool.
//!
//! # When this node takes the lead
//!
//! The entries hold for the term in which they were made. Another node may have led since, and
//! ended a connection or stored a newer one. So with the first call in another term every entry
//! goes, open or closed, and the row counts. A refresh of an earlier term opens none after that.
//! A node that does not lead has no term: it drops its entries with the first call after that, and
//! gives nothing out.
//!
//! # When a tool does not answer
//!
//! It is paused for everyone as a broker is in step 1 (ADR-0046 section 4): at once when there is
//! no connection to it, and after a time-out when the requests of two users timed out since it
//! last answered one.
//!
//! # Tokens that are searched for
//!
//! A token goes into the list of [`crate::searched_tokens`] in the same step in which it is
//! given out for the first time. An upstream cannot repeat one that it was never sent.
//!
//! # The lock
//!
//! Nothing is awaited and nothing is logged under it. What has ended is dropped a few entries at
//! a time by the calls that come later.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use attenuo_core::log_limit::LogLimit;
use attenuo_kms::{Clock, ClockReading, SystemClock};
use attenuo_proxy::{CredentialKey, SearchList, UserCredential};
use time::OffsetDateTime;
use tokio::sync::{watch, OwnedMutexGuard, OwnedSemaphorePermit, Semaphore};

use super::kept::ends_at;
use super::settings::{ProviderSettings, Settings};
use super::under_way::UnderWay;
use crate::searched_tokens::{
    ByEnd, Known, KnownToken, MAX_OLDER, MAX_OLDER_BYTES, MAX_OLDER_PER_USER,
};
use crate::unanswered::Unanswered;
use crate::upstream_provider::Secret;

/// Requests at once at one tool.
pub(super) const PLACES: usize = 64;
/// How long a tool that gives no answer is not asked.
const PAUSE: Duration = Duration::from_secs(5);
/// How long no call is sent with a token that never ends after the upstream refused it.
const HELD: Duration = Duration::from_secs(10);
/// How long before its end an access token is not sent any more.
const EXPIRY_MARGIN: Duration = Duration::from_secs(30);
/// A token that lives for less is sent for half its life.
const SHORT_LIFE: Duration = Duration::from_secs(60);
/// How long an access token without `expires_in` is sent when it can be refreshed, how long a
/// listen stream lives that was opened with a token without an end, and how long such a token is
/// searched for after its connection ended.
const HOUR: Duration = Duration::from_secs(3600);
/// Requests at once that end a login at one tool. They have places of their own, so a slow answer
/// to them holds up no refresh.
const ENDS: usize = 16;
/// How long such a request waits for its place.
const END_WAIT: Duration = Duration::from_secs(10);
/// Disconnects of one [`Who`] at once.
const MAX_DISCONNECTS: usize = 4;
/// Open entries at once.
const MAX_OPEN: usize = 10_000;
/// Bytes of the tokens of open entries at once.
const MAX_OPEN_BYTES: usize = 64 * 1024 * 1024;
/// How many ended entries of each kind one call drops.
const SWEEP: usize = 16;
/// The least time between two log lines of one kind.
const LOG_EVERY: Duration = Duration::from_secs(60);

/// Whose connection, and at which provider. `Debug` does not show the user.
#[derive(Clone, PartialEq, Eq, Hash)]
pub(crate) struct Who {
    pub(crate) provider: String,
    pub(crate) issuer: String,
    pub(crate) user_key: String,
}

impl std::fmt::Debug for Who {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Who")
            .field("provider", &self.provider)
            .finish_non_exhaustive()
    }
}

/// Why a call gets no token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum No {
    /// The user has to sign in at the tool.
    SignIn,
    /// An operator has to act: the tool refuses attenuo, or its answer cannot be used.
    Unusable,
    /// Not now. A later request may get one, after this time.
    NotNow(Duration),
    /// The keys that open the stored login cannot be had now.
    Keys,
}

/// What a refresh tells the calls that wait for it. With `Ok` the token is in memory.
pub(super) type Told = Result<(), No>;
pub(super) type ToldReceiver = watch::Receiver<Option<Told>>;

/// The number of the term in which this node leads, another one each time it takes the lead. `None`
/// when it does not lead. It is asked under the lock of [`Connections`], so it calls nothing here.
pub(crate) type Term = Box<dyn Fn() -> Option<u64> + Send + Sync>;

/// The access tokens of one tenant's users, and the limits on the requests to the tools.
pub(crate) struct Connections {
    /// The tenant, for log lines. `None` for the default.
    tenant: Option<String>,
    clock: Arc<dyn Clock>,
    term: Term,
    closed: AtomicBool,
    log: LogLimit,
    under_way: Arc<UnderWay>,
    state: Mutex<State>,
}

/// All that changes, under one lock.
#[derive(Default)]
struct State {
    /// The settings in force, by provider.
    tools: HashMap<String, InForce>,
    /// The open entries, by the time from which their token is not sent any more. No [`Who`] is
    /// here and in `shut` at once.
    open: ByEnd<Who, Open>,
    open_bytes: usize,
    /// The closed entries, with the number of the one who closed each last.
    shut: HashMap<Who, u64>,
    /// The disconnects at work, by the number each got.
    disconnects: HashMap<Who, BTreeMap<u64, Disconnect>>,
    /// The deletes of an operator at work, by the number each got here. `false` once a sign-in was
    /// stored and opened the entry.
    deletes: HashMap<Who, BTreeMap<u64, bool>>,
    /// Those whose next refresh has to wait, and what a call gets until then.
    rests: ByEnd<Who, No>,
    running: HashMap<Who, ToldReceiver>,
    /// The place of each, and how many have it or wait for it. The last one takes it away.
    places: HashMap<Who, (Arc<tokio::sync::Mutex<()>>, usize)>,
    known: Known<Who>,
    /// Of connections that ended: the tokens of `known` with a lower number.
    ended: HashMap<Who, u64>,
    next: u64,
    /// Goes up when the tenant's keys go ([`Connections::drop_open`]) and with each new term.
    keys: u64,
    /// The term that the entries are of. `None` when this node does not lead.
    term: Option<u64>,
    dropped_from_search: bool,
}

/// What a disconnect is at.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Disconnect {
    /// It waits for its turn or does its work. The entry stays closed.
    Works,
    /// The store failed, and the delete is tried again. The entry stays closed.
    TriesAgain,
    /// A sign-in was stored and opened the entry.
    LetGo,
}

/// A provider in force.
struct InForce {
    settings: Arc<ProviderSettings>,
    places: Arc<Semaphore>,
    /// The places of the requests that end a login.
    ends: Arc<Semaphore>,
    paused_until: Duration,
    /// How many requests the tool answered.
    answers: u64,
    unanswered: Unanswered<Who>,
}

/// An open entry.
struct Open {
    /// The id of the connection.
    id: String,
    token: Secret,
    never_ends: bool,
    /// When the token ends, for the streams opened with it. `None` when it never does.
    stream_end: Option<OffsetDateTime>,
    /// How long the token is searched for.
    searched_until: Duration,
    signed_in: OffsetDateTime,
    /// The end of the connection that is stored with its token.
    stored_end: Option<OffsetDateTime>,
    /// Its number in the list to search for, once it was given out.
    listed: Option<u64>,
    /// Until when it is not sent, because the upstream refused it. Only for one that never ends.
    held_until: Duration,
}

/// A connection that is about to be open.
pub(crate) struct Opening {
    /// The id of the connection.
    pub(crate) id: String,
    /// The access token.
    pub(crate) token: Secret,
    /// How it can be sent.
    pub(crate) life: Life,
    /// When the user signed in.
    pub(crate) signed_in: OffsetDateTime,
    /// The end of the connection that is stored with its token.
    pub(crate) stored_end: Option<OffsetDateTime>,
    /// The digest of the settings that the tool was asked with.
    pub(crate) settings: String,
}

/// How long an access token lives.
#[derive(Clone, Copy)]
pub(crate) enum Life {
    /// It never ends and cannot be refreshed.
    NeverEnds,
    /// `expires_in`, if the tool said it, counted from when the request was `sent`. There is a
    /// refresh token.
    Ends {
        expires_in: Option<Duration>,
        sent: ClockReading,
    },
}

/// What a request to a tool said about the tool.
#[derive(Clone, Copy)]
pub(super) enum Heard {
    /// It answered, whatever it said.
    Answer,
    /// There was no connection.
    NoConnection,
    /// The time was over.
    TimedOut,
    /// It closed the connection, for which the request may have been the reason.
    Closed,
}

/// What a call finds.
pub(super) enum Look {
    Found(UserCredential),
    No(No),
    /// Another call's refresh.
    Wait(ToldReceiver),
    /// Nobody asks yet: the caller starts the refresh, and [`Connections::ended`] lets go.
    Ask(watch::Sender<Option<Told>>, ToldReceiver),
}

/// What the memory says to the question before the decision.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Usable {
    Yes,
    No,
    /// There is no entry: the row has to be read.
    AskRow,
    /// The settings that ask are not in force.
    NotKnown,
}

/// What [`Connections::close`] did.
#[must_use]
pub(crate) struct Closing {
    /// For [`Connections::drop_closed`].
    pub(crate) number: u64,
    /// The access token that the entry held: whoever closed the entry may ask the tool to end the
    /// login with it.
    pub(crate) token: Option<ClosedToken>,
}

/// An access token that no call gets any more.
pub(crate) struct ClosedToken {
    /// The id of its connection.
    pub(crate) id: String,
    pub(crate) token: Secret,
    /// Until when it would have been sent.
    until: Duration,
}

impl ClosedToken {
    /// Has it ended by `now`, or is it about to?
    pub(crate) fn has_ended(&self, now: ClockReading) -> bool {
        self.until <= now.boot
    }
}

/// The place of one [`Who`], for as long as this lives.
pub(crate) struct Place {
    // Let go of before the entry of `turn` is taken away.
    _held: OwnedMutexGuard<()>,
    turn: Turn,
}

impl Place {
    /// Whose place it is.
    pub(crate) fn who(&self) -> &Who {
        &self.turn.who
    }
}

/// One who has a place or waits for it.
struct Turn {
    connections: Arc<Connections>,
    who: Who,
}

impl Drop for Turn {
    fn drop(&mut self) {
        self.connections.with(|state, _| {
            if let Some((_, users)) = state.places.get_mut(&self.who) {
                *users -= 1;
                if *users == 0 {
                    state.places.remove(&self.who);
                }
            }
        });
    }
}

impl Connections {
    /// Of `tenant`, or of the default. Empty, and with no settings in force.
    /// `under_way` is the one of the whole server.
    pub(crate) fn new(tenant: Option<&str>, term: Term, under_way: Arc<UnderWay>) -> Arc<Self> {
        Self::with_clock(tenant, term, under_way, Arc::new(SystemClock))
    }

    pub(super) fn with_clock(
        tenant: Option<&str>,
        term: Term,
        under_way: Arc<UnderWay>,
        clock: Arc<dyn Clock>,
    ) -> Arc<Self> {
        Arc::new(Self {
            tenant: tenant.map(str::to_owned),
            clock,
            term,
            closed: AtomicBool::new(false),
            log: LogLimit::new(LOG_EVERY),
            under_way,
            state: Mutex::default(),
        })
    }

    pub(super) fn under_way(&self) -> &Arc<UnderWay> {
        &self.under_way
    }

    /// The tenant, `None` for the default.
    pub(super) fn tenant(&self) -> Option<&str> {
        self.tenant.as_deref()
    }

    /// The time by the clock that the entries go by.
    pub(crate) fn now(&self) -> ClockReading {
        self.clock.now()
    }

    /// Run `f` on the state and the time. Once this is closed, `f` sees an empty state and what
    /// it puts there is dropped.
    fn with<R>(&self, f: impl FnOnce(&mut State, ClockReading) -> R) -> R {
        // No step leaves a token under another user after a panic: an entry is put whole.
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let now = self.clock.now();
        if self.is_shut_down() {
            drop(state);
            return f(&mut State::default(), now);
        }
        state.enter((self.term)());
        let result = f(&mut state, now);
        let dropped = std::mem::take(&mut state.dropped_from_search);
        drop(state);
        if dropped {
            if let Some(left_out) = self.log.allow("search") {
                tracing::warn!(
                    tenant = self.tenant(),
                    left_out,
                    max_per_user_and_provider = MAX_OLDER_PER_USER,
                    max_tokens = MAX_OLDER,
                    max_bytes = MAX_OLDER_BYTES,
                    "too many users' tokens that are no longer sent may still be valid; upstream \
                     answers are no longer searched for the oldest of them"
                );
            }
        }
        result
    }

    /// From now on tokens are got and sent with `settings` (see the module).
    pub(crate) fn put_in_force(&self, settings: &Settings) {
        self.with(|state, _| state.put_in_force(settings));
    }

    /// The tenant is no longer served: from now on there is nothing here, for good. It waits for
    /// no lock. A refresh under way still stores its new refresh token, if the store takes it.
    pub(crate) fn shut_down(&self) {
        self.closed.store(true, Ordering::Release);
    }

    pub(crate) fn is_shut_down(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// The tenant's keys were withdrawn or forgotten: drop the open entries with their access
    /// tokens, so that nothing is sent without a look at a row, which needs the keys. What a
    /// refresh that runs brings is not put in memory either. Closed entries stay.
    pub(crate) fn drop_open(&self) {
        self.with(|state, _| state.drop_open());
    }

    /// Wait for the place of `who`.
    pub(crate) async fn place(self: &Arc<Self>, who: &Who) -> Place {
        let place = self.with(|state, _| {
            let (place, users) = state.places.entry(who.clone()).or_default();
            *users += 1;
            place.clone()
        });
        // Made before the wait, so that one who gives up does not stay in the count.
        let turn = Turn {
            connections: self.clone(),
            who: who.clone(),
        };
        Place {
            _held: place.lock_owned().await,
            turn,
        }
    }

    /// Close the entry of `who`, or make a closed one: from now on no call gets a token of the
    /// connection. It needs no place.
    pub(crate) fn close(&self, who: &Who) -> Closing {
        self.with(|state, now| state.close(who, now.boot))
    }

    /// As [`close`](Self::close), but only when there is no entry or an open one that names the
    /// connection `id`. `None` when the entry is another one's, or closed by another.
    pub(super) fn close_id(&self, place: &Place, id: &str) -> Option<Closing> {
        let who = place.who();
        self.with(|state, now| {
            let another = state.open.get(who).is_some_and(|(_, open)| open.id != id);
            if another || state.shut.contains_key(who) {
                return None;
            }
            Some(state.close(who, now.boot))
        })
    }

    /// It is known what became of the row: the entry goes, if nobody closed it after `number`
    /// and no sign-in opened it. It stays while a [disconnect](Self::disconnect) holds it.
    pub(crate) fn drop_closed(&self, who: &Who, number: u64) {
        self.with(|state, _| state.drop_closed(who, number));
    }

    /// A disconnect of `who` begins: close the entry, and hold it closed until
    /// [`disconnected`](Self::disconnected), whoever closes and drops it meanwhile, or until a
    /// sign-in opens it. The number is for the functions below. `None`, and nothing changes, when
    /// `MAX_DISCONNECTS` of `who` are at work already.
    pub(crate) fn disconnect(&self, who: &Who) -> Option<Closing> {
        self.with(|state, now| {
            let at_work = state.disconnects.get(who).map_or(0, BTreeMap::len);
            if at_work >= MAX_DISCONNECTS {
                return None;
            }
            let closing = state.close(who, now.boot);
            let all = state.disconnects.entry(who.clone()).or_default();
            all.insert(closing.number, Disconnect::Works);
            Some(closing)
        })
    }

    /// The disconnect `number` found that the connection `id` is the one to delete: close the entry
    /// again if a sign-in opened it. An entry that names another connection stays as it is. The
    /// access token that the entry held.
    pub(crate) fn close_for(&self, who: &Who, number: u64, id: &str) -> Option<ClosedToken> {
        self.with(|state, now| {
            if state.open.get(who).is_some_and(|(_, open)| open.id != id) {
                return None;
            }
            let own = state.disconnects.entry(who.clone()).or_default();
            let own = own.entry(number).or_insert(Disconnect::Works);
            if *own == Disconnect::LetGo {
                *own = Disconnect::Works;
            }
            if state.shut.contains_key(who) {
                return None;
            }
            let token = state.close(who, now.boot).token;
            state.shut.insert(who.clone(), number);
            token
        })
    }

    /// The store failed, and the disconnect `number` is about to try again.
    pub(crate) fn tries_again(&self, who: &Who, number: u64) {
        self.with(|state, _| {
            let all = state.disconnects.get_mut(who);
            let own = all.and_then(|all| all.get_mut(&number));
            if let Some(own) = own.filter(|own| **own == Disconnect::Works) {
                *own = Disconnect::TriesAgain;
            }
        });
    }

    /// Has the disconnect `number` still to try again? Not when a sign-in was stored since, nor
    /// when a later disconnect tries again, which goes on for the earlier ones too.
    pub(crate) fn still_tries(&self, who: &Who, number: u64) -> bool {
        self.with(|state, _| {
            let all = state.disconnects.get(who).into_iter().flatten();
            let mut trying = all.filter(|(_, at)| **at == Disconnect::TriesAgain);
            trying.next_back().is_some_and(|(last, _)| *last == number)
        })
    }

    /// The disconnect `number` has ended: the entry goes, as with
    /// [`drop_closed`](Self::drop_closed).
    pub(crate) fn disconnected(&self, who: &Who, number: u64) {
        self.with(|state, _| {
            if let Some(all) = state.disconnects.get_mut(who) {
                all.remove(&number);
                if all.is_empty() {
                    state.disconnects.remove(who);
                }
            }
            state.drop_closed(who, number);
        });
    }

    /// An operator's delete of all connections of the user `user_key` of `issuer` begins: close the
    /// entry of the user at every provider in force, and hold each closed until
    /// [`deleted`](Self::deleted), as a [disconnect](Self::disconnect) does. It counts as none, and
    /// no disconnect stops for it.
    pub(crate) fn delete_all_of(&self, issuer: &str, user_key: &str) -> Vec<(Who, Closing)> {
        self.with(|state, now| {
            let who = |provider: &String| Who {
                provider: provider.clone(),
                issuer: issuer.to_owned(),
                user_key: user_key.to_owned(),
            };
            let all: Vec<Who> = state.tools.keys().map(who).collect();
            let close = |who: Who| {
                let closing = state.close(&who, now.boot);
                let all = state.deletes.entry(who.clone()).or_default();
                all.insert(closing.number, true);
                (who, closing)
            };
            all.into_iter().map(close).collect()
        })
    }

    /// The number of an operator's delete that holds no entry of `who` yet, and leaves the one that
    /// is open now.
    pub(crate) fn hold_deleted(&self, who: &Who) -> u64 {
        self.with(|state, _| {
            let number = state.number();
            let is_open = state.open.get(who).is_some();
            let all = state.deletes.entry(who.clone()).or_default();
            all.insert(number, !is_open);
            number
        })
    }

    /// As [`close_for`](Self::close_for), for an operator's delete. `number` is `None` when it holds
    /// no entry of `who` yet. The number that it has from now on, unless the entry names another
    /// connection.
    pub(crate) fn close_deleted(
        &self,
        who: &Who,
        number: Option<u64>,
        id: &str,
    ) -> Option<Closing> {
        self.with(|state, now| {
            if state.open.get(who).is_some_and(|(_, open)| open.id != id) {
                return None;
            }
            let is_shut = state.shut.contains_key(who);
            let number = number.unwrap_or_else(|| state.number());
            let all = state.deletes.entry(who.clone()).or_default();
            all.insert(number, true);
            let mut token = None;
            if !is_shut {
                token = state.close(who, now.boot).token;
                state.shut.insert(who.clone(), number);
            }
            Some(Closing { number, token })
        })
    }

    /// The delete that has `number` for `who` has ended, as [`disconnected`](Self::disconnected).
    pub(crate) fn deleted(&self, who: &Who, number: u64) {
        self.with(|state, _| {
            if let Some(all) = state.deletes.get_mut(who) {
                all.remove(&number);
                if all.is_empty() {
                    state.deletes.remove(who);
                }
            }
            state.drop_closed(who, number);
        });
    }

    /// The row of a new sign-in is stored: the entry opens with it, whoever closed it, and no
    /// disconnect of before tries its delete again. Without effect on the calls when the settings
    /// the tool was asked with are not in force any more: then the entry goes, and the row counts.
    pub(crate) fn signed_in(&self, place: &Place, opening: Opening) {
        let who = place.who();
        self.with(|state, now| {
            let _ = state.close(who, now.boot);
            state.shut.remove(who);
            state.rests.remove(who);
            for at in state.disconnects.get_mut(who).into_iter().flatten() {
                *at.1 = Disconnect::LetGo;
            }
            for at in state.deletes.get_mut(who).into_iter().flatten() {
                *at.1 = false;
            }
            if state.digest_in_force(who, &opening.settings) {
                state.put(who, opening, now);
            }
        });
    }

    /// Put the token of a refresh, or a stored one that never ends, in memory. `false`, and
    /// nothing changes, when it must not be used: the entry is closed or names another
    /// connection, the settings that the tool was asked with are not in force any more, or the
    /// tenant's keys went since [`keys`](Self::keys) was `keys`.
    pub(super) fn open(&self, place: &Place, opening: Opening, keys: u64) -> bool {
        let who = place.who();
        self.with(|state, now| {
            let another = state.open.get(who).is_some_and(|(_, o)| o.id != opening.id);
            if another
                || state.shut.contains_key(who)
                || state.keys != keys
                || !state.digest_in_force(who, &opening.settings)
            {
                return false;
            }
            state.put(who, opening, now);
            true
        })
    }

    /// How often the tenant's keys went or another term began.
    pub(super) fn keys(&self) -> u64 {
        self.with(|state, _| state.keys)
    }

    /// Are the settings in force those that a login of `who` made with `settings` may be sent
    /// with? The digest decides, so another client secret changes nothing.
    pub(crate) fn same_digest(&self, who: &Who, settings: &ProviderSettings) -> bool {
        self.with(|state, _| {
            let digest = settings.digest_for(&who.issuer);
            digest.is_some_and(|digest| state.digest_in_force(who, digest))
        })
    }

    /// Is the entry of `who` closed, and was it `number` who closed it last?
    pub(crate) fn is_closed_by(&self, who: &Who, number: u64) -> bool {
        self.with(|state, _| state.shut.get(who) == Some(&number))
    }

    /// Tests: how many disconnects of `who` are at work, and how many have the place of `who` or wait
    /// for it.
    #[cfg(test)]
    pub(crate) fn at_work(&self, who: &Who) -> (usize, usize) {
        self.with(|state, _| {
            let disconnects = state.disconnects.get(who).map_or(0, BTreeMap::len);
            let places = state.places.get(who).map_or(0, |(_, users)| *users);
            (disconnects, places)
        })
    }

    /// Tests: the id of the connection and the access token in the open entry of `who`.
    #[cfg(test)]
    pub(crate) fn opened(&self, who: &Who) -> Option<(String, String)> {
        self.with(|state, _| {
            let (_, open) = state.open.get(who)?;
            Some((open.id.clone(), open.token.expose().to_owned()))
        })
    }

    /// Is the entry of `who` closed?
    pub(crate) fn is_closed(&self, who: &Who) -> bool {
        self.with(|state, _| state.shut.contains_key(who))
    }

    /// What the memory answers for `who` before the decision. It puts nothing there.
    pub(super) fn usable(&self, who: &Who, settings: &Arc<ProviderSettings>) -> Usable {
        self.with(|state, now| {
            if !state.in_force(settings) {
                return Usable::NotKnown;
            }
            if state.shut.contains_key(who) {
                return Usable::No;
            }
            let Some((_, open)) = state.open.get(who) else {
                return Usable::AskRow;
            };
            if open.may_be_used(settings, now) && open.held_until <= now.boot {
                Usable::Yes
            } else {
                Usable::No
            }
        })
    }

    /// What a call with `key` gets or does.
    pub(super) fn look(
        &self,
        who: &Who,
        key: &CredentialKey,
        settings: &Arc<ProviderSettings>,
    ) -> Look {
        self.with(|state, now| {
            state.sweep(now.boot);
            if !state.in_force(settings) {
                return Look::No(No::NotNow(Duration::ZERO));
            }
            match state.token(who, key, settings, now) {
                Some(Ok(found)) => return Look::Found(found),
                Some(Err(no)) => return Look::No(no),
                None => {}
            }
            if let Some(told) = state.running.get(who) {
                return Look::Wait(told.clone());
            }
            if let Err(left) = state.may_ask(who, now.boot) {
                return Look::No(No::NotNow(left));
            }
            let (to, told) = watch::channel(None);
            state.running.insert(who.clone(), told.clone());
            Look::Ask(to, told)
        })
    }

    /// The token for a call that waited for a refresh. `None` when there is no answer in memory.
    pub(super) fn after_waiting(
        &self,
        who: &Who,
        key: &CredentialKey,
        settings: &Arc<ProviderSettings>,
    ) -> Option<Result<UserCredential, No>> {
        self.with(|state, now| {
            if !state.in_force(settings) {
                return Some(Err(No::NotNow(Duration::ZERO)));
            }
            state.token(who, key, settings, now)
        })
    }

    /// The token in memory, for a request that attenuo sends on its own.
    pub(super) fn newest(
        &self,
        who: &Who,
        key: &CredentialKey,
        settings: &Arc<ProviderSettings>,
    ) -> Option<UserCredential> {
        self.after_waiting(who, key, settings)?.ok()
    }

    /// The places at the tool of `who`. `None` when it is not in force any more.
    pub(super) fn places_at_tool(&self, who: &Who) -> Option<Arc<Semaphore>> {
        self.with(|state, _| Some(state.tools.get(&who.provider)?.places.clone()))
    }

    /// The place of a request that ends a login at the tool of `who`, for as long as what this gives
    /// is held. `None` when none came free in time, and when the tool is not in force any more.
    pub(crate) async fn place_to_end(&self, who: &Who) -> Option<OwnedSemaphorePermit> {
        let ends = self.with(|state, _| Some(state.tools.get(&who.provider)?.ends.clone()))?;
        let place = tokio::time::timeout(END_WAIT, ends.acquire_owned()).await;
        place.ok()?.ok()
    }

    /// May the tool be asked for `who` now, with these settings? To be asked right before the
    /// connection is begun. How many requests the tool answered so far, for
    /// [`heard`](Self::heard).
    ///
    /// # Errors
    ///
    /// What the calls get when it may not.
    pub(super) fn may_send(&self, who: &Who, settings: &Arc<ProviderSettings>) -> Result<u64, No> {
        self.with(|state, now| {
            if !state.in_force(settings) {
                return Err(No::NotNow(Duration::ZERO));
            }
            if state.shut.contains_key(who) {
                return Err(No::SignIn);
            }
            state.may_ask(who, now.boot).map_err(No::NotNow)?;
            Ok(state
                .tools
                .get(&who.provider)
                .map_or(0, |tool| tool.answers))
        })
    }

    /// What a request of `who` to the tool that has these settings said about the tool, which had
    /// answered `answers` requests when it was sent.
    pub(super) fn heard(
        &self,
        who: &Who,
        settings: &Arc<ProviderSettings>,
        heard: Heard,
        answers: u64,
    ) {
        self.with(|state, now| {
            let tool = state.tools.get_mut(&settings.entry.name);
            let Some(tool) = tool.filter(|tool| tool.settings == *settings) else {
                return;
            };
            match heard {
                Heard::Answer => {
                    tool.answers += 1;
                    tool.unanswered = Unanswered::NoUser;
                }
                Heard::NoConnection => tool.paused_until = now.boot + PAUSE,
                Heard::TimedOut => {
                    if answers == tool.answers {
                        tool.unanswered = std::mem::take(&mut tool.unanswered).and(who);
                        if tool.unanswered == Unanswered::SeveralUsers {
                            tool.paused_until = now.boot + PAUSE;
                        }
                    }
                }
                Heard::Closed => {}
            }
        });
    }

    /// Until `rest` is over a call without a token gets `no`, and the tool is not asked.
    pub(super) fn rest(&self, who: &Who, settings: &Arc<ProviderSettings>, no: No, rest: Duration) {
        self.with(|state, now| {
            if state.in_force(settings) {
                state.rests.insert(who.clone(), now.boot + rest, no);
            }
        });
    }

    /// The refresh for `who` that `told` belongs to is over.
    pub(super) fn ended(&self, who: &Who, told: &watch::Sender<Option<Told>>) {
        self.with(|state, _| {
            let same = |r: &ToldReceiver| r.same_channel(&told.subscribe());
            if state.running.get(who).is_some_and(same) {
                state.running.remove(who);
            }
        });
    }

    /// Every token of `who` that may still be valid.
    pub(super) fn to_search_for(&self, who: &Who) -> SearchList {
        self.with(|state, now| state.known.list_for(who, now.boot))
    }

    /// The upstream refused `credential`. One that ends is dropped, unless there is a newer one.
    /// `true` for one that never ends: it is not sent for a while, and only a sign-in could
    /// replace it.
    pub(super) fn refused(&self, who: &Who, credential: &UserCredential) -> bool {
        self.with(|state, now| {
            let Some((_, open)) = state.open.get(who) else {
                return false;
            };
            if !open.is_token_of(credential) {
                return false;
            }
            if !open.never_ends {
                state.drop_token(who);
                return false;
            }
            if let Some(open) = state.open.get_mut(who) {
                open.held_until = now.boot + HELD;
            }
            true
        })
    }

    /// Is the connection that `credential` came from still there, as far as the memory knows? For
    /// the streams that were opened with it. After a connection of the user ended, only a token
    /// that was given out since is one of a connection that is there. No for a tenant that is not
    /// served any more, on a node that does not lead, and for a connection past its age.
    pub(super) fn is_still_good(&self, who: &Who, credential: &UserCredential) -> bool {
        self.with(|state, now| {
            if state.term.is_none() {
                return false;
            }
            if let (Some((_, open)), Some(tool)) =
                (state.open.get(who), state.tools.get(&who.provider))
            {
                if !open.may_be_used(&tool.settings, now) {
                    return false;
                }
            }
            let Some(before) = state.ended.get(who) else {
                return true;
            };
            let tokens = state.known.users.get(who).into_iter();
            let mut since = tokens
                .flat_map(|of| of.tokens())
                .filter(|(id, _)| *id > before);
            since.any(|(_, token)| same_token(&token.credential, credential))
        })
    }
}

/// Are these the same token, whatever upstream and agents they are for?
fn same_token(one: &UserCredential, other: &UserCredential) -> bool {
    one.has_same_token(other)
}

impl Open {
    /// When the connection ends by its age.
    fn ends_at(&self, settings: &ProviderSettings) -> OffsetDateTime {
        ends_at(self.signed_in, settings.max_days, self.stored_end)
    }

    /// Is the connection young enough, and may a token that never ends still be used?
    fn may_be_used(&self, settings: &ProviderSettings, now: ClockReading) -> bool {
        OffsetDateTime::from(now.wall) < self.ends_at(settings)
            && (!self.never_ends || settings.entry.allow_non_expiring)
    }

    fn is_token_of(&self, credential: &UserCredential) -> bool {
        UserCredential::new(credential.key(), self.token.expose(), None)
            .is_ok_and(|own| own == *credential)
    }
}

impl State {
    fn put_in_force(&mut self, settings: &Settings) {
        let before: HashMap<String, Arc<ProviderSettings>> = self
            .tools
            .iter()
            .map(|(name, tool)| (name.clone(), tool.settings.clone()))
            .collect();
        let mut tools = HashMap::new();
        for (name, settings) in &settings.providers {
            let tool = match self.tools.remove(name) {
                // The places and the pause are those of the tool, and stay with its address.
                Some(old) if old.settings.entry == settings.entry => InForce {
                    settings: settings.clone(),
                    ..old
                },
                _ => InForce {
                    settings: settings.clone(),
                    places: Arc::new(Semaphore::new(PLACES)),
                    ends: Arc::new(Semaphore::new(ENDS)),
                    paused_until: Duration::ZERO,
                    answers: 0,
                    unanswered: Unanswered::NoUser,
                },
            };
            tools.insert(name.clone(), tool);
        }
        let gone = |who: &&Who| {
            let old = before
                .get(&who.provider)
                .and_then(|s| s.digest_for(&who.issuer));
            let new = tools.get(&who.provider);
            old.is_none() || old != new.and_then(|t| t.settings.digest_for(&who.issuer))
        };
        let of_gone =
            |all: Vec<&Who>| -> Vec<Who> { all.into_iter().filter(gone).cloned().collect() };
        let open = of_gone(self.open.keys().collect());
        let rests = of_gone(self.rests.keys().collect());
        // The refresh itself goes on, and keeps the place. No later call waits for it.
        let running = of_gone(self.running.keys().collect());
        for who in open {
            self.drop_token(&who);
        }
        for who in rests {
            self.rests.remove(&who);
        }
        for who in running {
            self.running.remove(&who);
        }
        self.tools = tools;
    }

    /// Are these settings those of their provider in force? None are on a node that does not lead.
    fn in_force(&self, settings: &Arc<ProviderSettings>) -> bool {
        let tool = self.tools.get(&settings.entry.name);
        self.term.is_some() && tool.is_some_and(|tool| tool.settings == *settings)
    }

    /// Is this the digest of the settings in force for `who`? As [`in_force`](Self::in_force).
    fn digest_in_force(&self, who: &Who, digest: &str) -> bool {
        let tool = self
            .tools
            .get(&who.provider)
            .filter(|_| self.term.is_some());
        tool.and_then(|t| t.settings.digest_for(&who.issuer)) == Some(digest)
    }

    fn number(&mut self) -> u64 {
        self.next += 1;
        self.next
    }

    fn drop_open(&mut self) {
        self.keys += 1;
        let open: Vec<Who> = self.open.keys().cloned().collect();
        for who in open {
            self.drop_token(&who);
        }
    }

    /// This node leads in `term`, or does not lead: nothing that is of another one counts.
    fn enter(&mut self, term: Option<u64>) {
        if std::mem::replace(&mut self.term, term) == term {
            return;
        }
        self.drop_open();
        self.shut.clear();
        self.disconnects.clear();
        self.deletes.clear();
        self.rests = ByEnd::new();
        // The refreshes themselves go on until they see that their term is over.
        self.running.clear();
    }

    /// Drop the token of `who` and with it the open entry. It is still searched for.
    fn drop_token(&mut self, who: &Who) -> Option<Open> {
        let open = self.open.remove(who)?;
        self.open_bytes -= open.token.expose().len();
        if let Some(id) = open.listed {
            self.dropped_from_search |= self.known.older(id);
        }
        Some(open)
    }

    fn drop_closed(&mut self, who: &Who, number: u64) {
        if self.shut.get(who) != Some(&number) {
            return;
        }
        // A disconnect or a delete that holds the entry is the one to drop it now.
        let all = self.disconnects.get(who).into_iter().flatten();
        let disconnects = all.filter(|(_, at)| **at != Disconnect::LetGo);
        let all = self.deletes.get(who).into_iter().flatten();
        let deletes = all.filter(|(_, holds)| **holds);
        let holds = disconnects.map(|(n, _)| *n).chain(deletes.map(|(n, _)| *n));
        match holds.max() {
            Some(holds) => self.shut.insert(who.clone(), holds),
            None => self.shut.remove(who),
        };
    }

    fn close(&mut self, who: &Who, now: Duration) -> Closing {
        let until = self.open.get(who).map(|(until, _)| until);
        let open = self.drop_token(who);
        // One that never ends was listed for good, by this entry or by one before it.
        self.known.end_at(who, now + HOUR);
        let number = self.number();
        if self.known.users.contains_key(who) {
            self.ended.insert(who.clone(), number);
        }
        self.shut.insert(who.clone(), number);
        Closing {
            number,
            token: until.zip(open).map(|(until, open)| ClosedToken {
                id: open.id,
                token: open.token,
                until,
            }),
        }
    }

    /// Put an open entry in the place of the one there is.
    fn put(&mut self, who: &Who, opening: Opening, now: ClockReading) {
        self.drop_token(who);
        let after = |at: std::time::SystemTime, life: Duration| {
            let life = time::Duration::try_from(life).unwrap_or(time::Duration::HOUR);
            OffsetDateTime::from(at).saturating_add(life)
        };
        let (until, stream_end, searched_until) = match opening.life {
            Life::NeverEnds => (Duration::MAX, None, Duration::MAX),
            Life::Ends { expires_in, sent } => {
                let life = expires_in.unwrap_or(HOUR);
                let send_for = match expires_in {
                    None => HOUR,
                    Some(life) if life < SHORT_LIFE => life / 2,
                    Some(life) => life - EXPIRY_MARGIN,
                };
                (
                    sent.boot + send_for,
                    Some(after(sent.wall, life)),
                    now.boot + life,
                )
            }
        };
        let bytes = opening.token.expose().len();
        while self.open.len() >= MAX_OPEN || self.open_bytes + bytes > MAX_OPEN_BYTES {
            let Some(first) = self.open.first().cloned() else {
                break;
            };
            self.drop_token(&first);
            // Only room was missing, so it may be had again at once.
            self.rests.remove(&first);
        }
        self.open_bytes += bytes;
        let open = Open {
            id: opening.id,
            token: opening.token,
            never_ends: matches!(opening.life, Life::NeverEnds),
            stream_end,
            searched_until,
            signed_in: opening.signed_in,
            stored_end: opening.stored_end,
            listed: None,
            held_until: Duration::ZERO,
        };
        self.open.insert(who.clone(), until, open);
    }

    /// What the memory has for a call: its token, or why there is none. `None` when the tool or
    /// the row has to be asked.
    fn token(
        &mut self,
        who: &Who,
        key: &CredentialKey,
        settings: &ProviderSettings,
        now: ClockReading,
    ) -> Option<Result<UserCredential, No>> {
        if self.shut.contains_key(who) {
            return Some(Err(No::SignIn));
        }
        if let Some((until, open)) = self.open.get(who) {
            if !open.may_be_used(settings, now) {
                return Some(Err(No::SignIn));
            }
            if now.boot < open.held_until {
                return Some(Err(No::SignIn));
            }
            if now.boot < until {
                return Some(self.give(who, key, settings, now).ok_or(No::Unusable));
            }
            self.drop_token(who);
        }
        let (until, no) = self.rests.get(who)?;
        let left = until.checked_sub(now.boot).filter(|left| !left.is_zero())?;
        Some(Err(match no {
            No::NotNow(_) => No::NotNow(left),
            no => *no,
        }))
    }

    /// The token of the open entry of `who` as the credential of `key`. From now on it is
    /// searched for. A stream that is opened with it ends when the connection does by its age.
    fn give(
        &mut self,
        who: &Who,
        key: &CredentialKey,
        settings: &ProviderSettings,
        now: ClockReading,
    ) -> Option<UserCredential> {
        let (_, open) = self.open.get(who)?;
        let stream_end = open
            .stream_end
            .unwrap_or_else(|| OffsetDateTime::from(now.wall).saturating_add(time::Duration::HOUR))
            .min(open.ends_at(settings));
        let given = UserCredential::new(key, open.token.expose(), Some(stream_end)).ok()?;
        if open.listed.is_none() {
            let token = KnownToken {
                credential: given.clone(),
                bytes: open.token.expose().len(),
                until: open.searched_until,
            };
            let id = self.number();
            self.known
                .add_for(who.clone(), id, token, |old| same_token(old, &given));
            self.open.get_mut(who)?.listed = Some(id);
        }
        Some(given)
    }

    /// # Errors
    ///
    /// The time that is left when the tool is paused.
    fn may_ask(&self, who: &Who, now: Duration) -> Result<(), Duration> {
        let paused_until = self
            .tools
            .get(&who.provider)
            .map_or(Duration::MAX, |tool| tool.paused_until);
        match paused_until.checked_sub(now) {
            Some(left) if !left.is_zero() => Err(left),
            _ => Ok(()),
        }
    }

    /// Drop some of what has ended.
    fn sweep(&mut self, now: Duration) {
        for _ in 0..SWEEP {
            let Some(who) = self.open.first_ended(now).cloned() else {
                break;
            };
            self.drop_token(&who);
        }
        for _ in 0..SWEEP {
            let Some(who) = self.rests.first_ended(now).cloned() else {
                break;
            };
            self.rests.remove(&who);
        }
        for _ in 0..SWEEP {
            let Some(&id) = self.known.users_of.first_ended(now) else {
                break;
            };
            self.known.forget(id);
        }
        if self.ended.len() > self.known.users.len() {
            let known = &self.known.users;
            self.ended.retain(|who, _| known.contains_key(who));
        }
    }
}

#[cfg(test)]
#[path = "memory_tests.rs"]
pub(super) mod memory_tests;

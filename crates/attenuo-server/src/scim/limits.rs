//! How many calls the identity provider's listener takes: at once, in a minute, and with a wrong
//! token from one address (ADR-0045 section 8). In memory, for each node on its own; only the
//! leader answers.
//!
//! **Two counts of a minute**, each of `[admin_ui.scim] requests_per_minute`. A call that takes
//! access away is counted in the second one only, so that the number of lookups and creates in a
//! minute holds no deactivate up. That is an `active: false` that can be read, a delete, a `PUT` of
//! a group, and every `PATCH` of a group but one that only adds members and is read in full.
//!
//! **Long bodies.** The body of a call for a group can hold as many members as `max_members`
//! allows ([`group_body_limit`]), so all long bodies together have a bound too
//! ([`super::body`]).
//!
//! **Requests at once** have a bound of this listener's own ([`IN_FLIGHT`]), and are not counted in
//! `[limits] max_in_flight`: a busy proxy must not hold a deactivate up either. Requests that only
//! read take at most [`READS_IN_FLIGHT`] of the places, so slow lookups leave some for a
//! deactivate. A call with a body holds its place while the body comes. Whether it takes access
//! away is not known before that, so only `[limits] request_body_timeout_seconds` bounds calls
//! whose bodies come slowly. A long body that had to wait for room has that time from then on, and
//! `[limits] request_timeout_seconds` bounds the whole. A create or an activate that waits for its audit record holds a place
//! too, up to `[limits] request_timeout_seconds`. All of these need the provider's token: a wrong
//! one gives its place back at once.
//!
//! **Calls inside the store** have a bound too, and a much smaller one ([`super::store_places`]): they
//! must leave the store to the gateway.
//!
//! **Wrong tokens** are counted for each address, with the number of failed admin sign-ins
//! (`[limits] admin_failed_auth_per_minute`) and a table of their own. The count changes the answer
//! to a wrong token only, from 401 to 429: the right token is served whatever the count says. So
//! this is not the rule of the admin API ([`crate::limits::Limits::admin_gate`]), which refuses the
//! right token too. A call that is held up here keeps the access of a person who left, and whoever
//! can send wrong tokens from the provider's address could hold it up for ever. The price is that
//! nothing slows down a guesser, so the token must be random.

use std::sync::Arc;
use std::time::{Duration, Instant};

use attenuo_audit::{AccountCounts, GroupCounts};
use attenuo_core::log_limit::LogLimit;
use axum::extract::{MatchedPath, Request, State};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::arrivals::Arrivals;
use super::metrics::ScimMetrics;
use super::store_places::{self, StorePlaces};
use super::ScimError;
use crate::config::{ConsoleScimSection, LimitsSection, StoreSection};
use crate::limits::{
    refused_after, RateLimiter, Verdict, OVERLOADED, OVERLOADED_DETAIL, RATE_WINDOW,
};
use crate::metrics::AdminAuthFailure;
use crate::state::AppState;

/// Most requests at once. A provider sends a few at a time.
pub(crate) const IN_FLIGHT: usize = 64;

/// Most of them that only read (`GET` and `HEAD`).
pub(crate) const READS_IN_FLIGHT: usize = 48;

/// The bytes of a list of members that the body limit allows for each member: an id, a `$ref`, a
/// `type` and a `display` of 200 bytes, with some room.
const MEMBER_BYTES: usize = 512;

/// Most bytes of the body of a call for a group, with `max_members` of `[admin_ui.scim]`. A list of
/// as many members as the setting allows fits, so a full list is never refused for its size.
pub(crate) const fn group_body_limit(max_members: usize) -> usize {
    super::BODY_LIMIT.saturating_add(max_members.saturating_mul(MEMBER_BYTES))
}

/// From this share of a table on, the log warns.
const WARN_PERCENT: usize = 80;

/// How often the log says that a table is nearly full.
const WARN_EVERY: Duration = Duration::from_secs(3600);

/// Which count of the minute a call is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Share {
    /// The calls that take access away.
    TakesAway,
    /// Every other call.
    Others,
}

impl Share {
    /// The share of a call that `takes_away` access, or does not.
    pub(crate) fn of(takes_away: bool) -> Self {
        if takes_away {
            Self::TakesAway
        } else {
            Self::Others
        }
    }

    /// The label of the metric.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::TakesAway => "takes_access_away",
            Self::Others => "other_calls",
        }
    }
}

/// The counts of one server.
pub(crate) struct ScimLimits {
    max_accounts: usize,
    max_groups: usize,
    max_members: usize,
    /// The memory that calls with a long body take now.
    pub(crate) long_bodies: super::body::LongBodies,
    /// The calls that are inside the store now.
    pub(super) store_places: StorePlaces,
    /// Which of the calls for accounts came first.
    pub(super) arrivals: Arrivals,
    in_flight: Arc<Semaphore>,
    reads: Arc<Semaphore>,
    takes_away: RateLimiter,
    others: RateLimiter,
    /// Wrong tokens, by the address they came from; `None` with the limit at 0.
    wrong_tokens: Option<RateLimiter>,
    wrong_token_log: LogLimit,
    nearly_full_log: LogLimit,
    names_nobody_log: LogLimit,
    pub(crate) metrics: Arc<ScimMetrics>,
    /// Tests: what runs once at a step of the next call that changes an account.
    #[cfg(test)]
    pub(crate) hooks: std::sync::Mutex<Vec<(Step, Hook)>>,
}

/// Tests: a step of a call that changes an account.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    /// Before a change looks at the account.
    Look,
    /// Before the record of a change that gives access is written.
    FirstRecord,
    /// After a change of the store, before the accounts or the groups are counted.
    Changed,
    /// Before the records are written that follow a change.
    LateRecords,
    /// Before each of these.
    LateRecord,
    /// Between the look at the account and the write.
    Write,
    /// After a write that failed, before the account is looked at again.
    SecondLook,
}

#[cfg(test)]
type Hook = Box<dyn FnOnce() + Send>;

impl std::fmt::Debug for ScimLimits {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScimLimits")
            .field("max_accounts", &self.max_accounts)
            .finish_non_exhaustive()
    }
}

/// The place of one request among those at once.
struct Place {
    _any: OwnedSemaphorePermit,
    _read: Option<OwnedSemaphorePermit>,
}

impl ScimLimits {
    /// The limits of checked sections.
    pub(crate) fn new(
        section: &ConsoleScimSection,
        limits: &LimitsSection,
        store: &StoreSection,
    ) -> Self {
        let a_minute = || RateLimiter::new(section.requests_per_minute, RATE_WINDOW, 1);
        let store_places = StorePlaces::new(store_places::for_store(store));
        let addresses = usize::try_from(limits.rate_limit_max_keys).unwrap_or(usize::MAX);
        Self {
            max_accounts: section.max_accounts,
            max_groups: section.max_groups,
            max_members: section.max_members,
            long_bodies: super::body::LongBodies::new(
                group_body_limit(section.max_members),
                section.max_accounts.saturating_add(section.max_members),
            ),
            arrivals: Arrivals::default(),
            in_flight: Arc::new(Semaphore::new(IN_FLIGHT)),
            reads: Arc::new(Semaphore::new(READS_IN_FLIGHT)),
            takes_away: a_minute(),
            others: a_minute(),
            wrong_tokens: (limits.admin_failed_auth_per_minute > 0).then(|| {
                RateLimiter::new(limits.admin_failed_auth_per_minute, RATE_WINDOW, addresses)
            }),
            wrong_token_log: LogLimit::new(crate::failed_auth::LOG_WINDOW),
            nearly_full_log: LogLimit::new(WARN_EVERY),
            names_nobody_log: LogLimit::new(crate::failed_auth::LOG_WINDOW),
            metrics: Arc::new(ScimMetrics::new(section, store_places.clone())),
            store_places,
            #[cfg(test)]
            hooks: std::sync::Mutex::default(),
        }
    }

    /// Tests: run the hook of `step`, when one is set. It is taken out first, so that the call that
    /// it makes does not run it again.
    #[cfg(test)]
    pub(crate) fn run_hook(&self, step: Step) {
        let hook = {
            let mut hooks = self.hooks.lock().unwrap();
            let at = hooks.iter().position(|(s, _)| *s == step);
            at.map(|at| hooks.remove(at).1)
        };
        if let Some(hook) = hook {
            hook();
        }
    }

    /// Count one call in `share` at `now`.
    ///
    /// # Errors
    ///
    /// The 429 of a call past the limit.
    pub(crate) fn admit(&self, share: Share, now: Instant) -> Result<(), ScimError> {
        let limiter = match share {
            Share::TakesAway => &self.takes_away,
            Share::Others => &self.others,
        };
        let verdict = limiter.admit("", now);
        let first = matches!(verdict, Verdict::Limited { first: true, .. });
        let Some(retry_after) = refused_after(verdict) else {
            return Ok(());
        };
        self.metrics.rate_limited(share.label());
        if first {
            tracing::warn!(
                limit = "[admin_ui.scim] requests_per_minute",
                calls = share.label(),
                retry_after_seconds = retry_after,
                "the identity provider is over its limit of calls; further ones of this kind are \
                 refused until the minute ends"
            );
        }
        Err(ScimError::too_many(
            "too many calls in this minute; retry later",
            retry_after,
        ))
    }

    /// A request from `peer` had no live token: count it and log it with a bound. `Some` is the
    /// answer to send in place of the 401, for an address that sent too many wrong tokens, or one
    /// that finds the table of addresses full. A call without a token is not a guess.
    pub(crate) fn token_refused(
        &self,
        why: AdminAuthFailure,
        peer: &str,
        now: Instant,
    ) -> Option<ScimError> {
        self.metrics.token_refused(why);
        if why == AdminAuthFailure::Missing {
            tracing::debug!("a SCIM call without a bearer token");
            return None;
        }
        if let Some(suppressed) = self.wrong_token_log.allow_at(peer, now) {
            tracing::warn!(
                reason = why.label(),
                peer,
                suppressed,
                "a SCIM call without a live token of the identity provider; further ones from \
                 this address are counted in scim_auth_failures_total and logged again after a \
                 minute"
            );
        }
        let verdict = self.wrong_tokens.as_ref()?.admit(peer, now);
        let first = matches!(verdict, Verdict::Limited { first: true, .. });
        let retry_after = refused_after(verdict)?;
        self.metrics.rate_limited("wrong_tokens");
        if first {
            tracing::warn!(
                limit = "[limits] admin_failed_auth_per_minute",
                peer,
                "too many SCIM calls with a wrong token from one address; further ones are \
                 answered 429 until the minute ends, and a call with the right token is served"
            );
        }
        Some(ScimError::too_many(
            "too many calls with a wrong token from this address; retry later",
            retry_after,
        ))
    }

    /// A place for one request with `method`, held until its answer starts. `None` when there is
    /// none: [`IN_FLIGHT`] are being served, or [`READS_IN_FLIGHT`] that only read.
    fn place(&self, method: &Method) -> Option<Place> {
        let take = |places: &Arc<Semaphore>| Arc::clone(places).try_acquire_owned().ok();
        let read = if [Method::GET, Method::HEAD].contains(method) {
            Some(take(&self.reads)?)
        } else {
            None
        };
        Some(Place {
            _any: take(&self.in_flight)?,
            _read: read,
        })
    }

    /// Tests: how many places are free, of all and of those for reads.
    #[cfg(test)]
    pub(crate) fn places_left(&self) -> (usize, usize) {
        (
            self.in_flight.available_permits(),
            self.reads.available_permits(),
        )
    }

    /// Tests: how many calls are inside the store, and how many wait to be.
    #[cfg(test)]
    pub(crate) fn at_the_store(&self) -> (usize, usize) {
        self.store_places.now()
    }

    /// Tests: how many calls that may change an account have a number.
    #[cfg(all(test, feature = "postgres"))]
    pub(crate) fn calls_arrived(&self) -> u64 {
        self.arrivals.arrived()
    }

    /// Tests: how many names of accounts are kept for the calls that came before a block.
    #[cfg(test)]
    pub(crate) fn names_kept(&self) -> usize {
        self.arrivals.kept()
    }

    /// Tests: how many bytes of memory are free for calls with a long body, and how many a body of
    /// `text` bytes takes.
    #[cfg(test)]
    pub(crate) fn long_bodies_free(&self, text: usize) -> (usize, usize) {
        (self.long_bodies.free(), self.long_bodies.memory(text))
    }

    /// The most ids and operations of one call for a group. No list that is right has more: it names
    /// each member once, and one call can take out all accounts and then name all members.
    pub(crate) fn most_ids(&self) -> usize {
        self.max_accounts.saturating_add(self.max_members)
    }

    /// A call was there to take members out of the group `id`, and no account could be read in it.
    /// So it signed nobody out, and whoever was meant may be a member still.
    pub(crate) fn removal_names_nobody(&self, id: &str, now: Instant) {
        if let Some(suppressed) = self.names_nobody_log.allow_at("", now) {
            tracing::warn!(
                group = id,
                suppressed,
                "the identity provider sent a removal from a group of console accounts in which no \
                 account can be read; it was refused, and nobody was signed out for it"
            );
        }
    }

    /// The number of accounts now: for the metrics, and for the warning before the table is
    /// full.
    pub(crate) fn counted(&self, counts: AccountCounts, now: Instant) {
        self.metrics.accounts(counts);
        let (rows, most) = (counts.total(), self.max_accounts);
        if let Some(suppressed) = self.nearly_full("max_accounts", rows, most, now) {
            tracing::warn!(
                accounts = rows,
                max_accounts = most,
                deleted = counts.deleted,
                suppressed,
                "the table of console accounts is nearly full; deleted accounts stay and count. A \
                 full table refuses new accounts, never a deactivate. Raise [admin_ui.scim] \
                 max_accounts and restart"
            );
        }
    }

    /// The same for the groups and their members.
    pub(crate) fn counted_groups(&self, counts: GroupCounts, now: Instant) {
        self.metrics.groups(counts);
        for (setting, rows, most) in [
            ("max_groups", counts.groups, self.max_groups),
            ("max_members", counts.members, self.max_members),
        ] {
            if let Some(suppressed) = self.nearly_full(setting, rows, most, now) {
                tracing::warn!(
                    setting = %format_args!("[admin_ui.scim] {setting}"),
                    rows,
                    most,
                    suppressed,
                    "a table of the console's groups is nearly full. A full one refuses new groups \
                     or members, never a removal. A member counts once for each group, a deleted \
                     account too. Raise the setting and restart"
                );
            }
        }
    }

    /// Whether to warn that the table of `setting` is nearly full: how many warnings were left out
    /// since the last one.
    fn nearly_full(&self, setting: &str, rows: usize, most: usize, now: Instant) -> Option<u64> {
        if rows.saturating_mul(100) < most.saturating_mul(WARN_PERCENT) {
            return None;
        }
        self.nearly_full_log.allow_at(setting, now)
    }
}

pub(super) fn limits_of(state: &AppState) -> Result<&Arc<ScimLimits>, ScimError> {
    state.scim_limits.as_ref().ok_or_else(super::not_configured)
}

/// Middleware: at most [`IN_FLIGHT`] requests at once, and at most [`READS_IN_FLIGHT`] that only
/// read; one more is answered 503.
///
/// A call that may change an account gets its number here ([`super::arrivals`]): this is in front of
/// the leader gate, where calls can wait for a takeover and go on in another order.
pub(crate) async fn in_flight(
    State(state): State<Arc<AppState>>,
    mut req: Request,
    next: Next,
) -> Response {
    let limits = match limits_of(&state) {
        Ok(limits) => limits,
        Err(e) => return e.into_response(),
    };
    match limits.place(req.method()) {
        Some(_held) => {
            if !req.method().is_safe() && req.uri().path().starts_with("/scim/v2/Users") {
                let arrival = Arc::new(limits.arrivals.arrive());
                req.extensions_mut().insert(arrival);
            }
            next.run(req).await
        }
        None => {
            state.metrics.request_shed();
            crate::error::ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                OVERLOADED_DETAIL,
            )
            .with_description(OVERLOADED)
            .with_retry_after(1)
            .into_response()
        }
    }
}

/// Middleware: counts each call before its handler runs, when its method and path say in which count
/// it is. The handlers of the other calls count theirs once the body was read ([`count_body`]).
pub(crate) async fn count(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let path = req
        .extensions()
        .get::<MatchedPath>()
        .map_or("", MatchedPath::as_str);
    let share = match (path, req.method().as_str()) {
        ("/scim/v2/Users", "POST")
        | ("/scim/v2/Users/{id}", "PUT" | "PATCH")
        | ("/scim/v2/Groups/{id}", "PATCH") => return next.run(req).await,
        // A `PUT` of a group holds all of its members, so whoever is not on the list leaves.
        ("/scim/v2/Users/{id}", "DELETE") | ("/scim/v2/Groups/{id}", "PUT" | "DELETE") => {
            Share::TakesAway
        }
        _ => Share::Others,
    };
    match limits_of(&state).and_then(|l| l.admit(share, Instant::now())) {
        Ok(()) => next.run(req).await,
        Err(e) => e.into_response(),
    }
}

/// Count a call whose body was read, or could not be: `takes_away` when it says that a person may
/// not sign in, or can take someone out of a group.
///
/// # Errors
///
/// The 429 of a call past the limit.
pub(crate) fn count_body(state: &AppState, takes_away: bool) -> Result<(), ScimError> {
    limits_of(state)?.admit(Share::of(takes_away), Instant::now())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(per_minute: u64, wrong_tokens: u64, addresses: u64) -> ScimLimits {
        let section: ConsoleScimSection = serde_json::from_value(serde_json::json!({
            "listen": "127.0.0.1:0",
            "name": "corp-idp",
            "join_claim": "sub",
            "unknown_accounts": "refuse",
            "max_accounts": 10,
            "requests_per_minute": per_minute,
        }))
        .unwrap();
        ScimLimits::new(
            &section,
            &LimitsSection {
                admin_failed_auth_per_minute: wrong_tokens,
                rate_limit_max_keys: addresses,
                ..LimitsSection::default()
            },
            &StoreSection::default(),
        )
    }

    /// The two counts do not take from each other, in either direction, and each opens again
    /// when its minute ends.
    #[test]
    fn calls_that_take_access_away_have_a_count_of_their_own() {
        for (used, free) in [
            (Share::Others, Share::TakesAway),
            (Share::TakesAway, Share::Others),
        ] {
            let l = limits(2, 0, 10);
            let t0 = Instant::now();
            l.admit(used, t0).unwrap();
            l.admit(used, t0).unwrap();
            let refused = l.admit(used, t0).unwrap_err();
            assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(refused.retry_after, Some(60));
            l.admit(free, t0).unwrap();
            l.admit(free, t0).unwrap();
            l.admit(free, t0).unwrap_err();
            l.admit(used, t0 + RATE_WINDOW).unwrap();
            let text = l.metrics.render();
            for share in [used, free] {
                assert!(
                    text.contains(&format!(
                        "attenuo_scim_requests_rate_limited_total{{limit=\"{}\"}} 1\n",
                        share.label()
                    )),
                    "{text}"
                );
            }
        }
    }

    /// An address with too many wrong tokens gets a 429 for a further one, and no other address
    /// does. A call without a token is not a guess.
    #[test]
    fn wrong_tokens_are_bounded_for_each_address() {
        use AdminAuthFailure::{Expired, Invalid, Missing};
        let l = limits(100, 2, 10);
        let t0 = Instant::now();
        let refuse = |peer: &str, why| l.token_refused(why, peer, t0);
        for _ in 0..5 {
            assert_eq!(refuse("192.0.2.1", Missing), None);
        }
        assert_eq!(refuse("192.0.2.1", Invalid), None);
        assert_eq!(refuse("192.0.2.1", Expired), None);
        let lines = crate::scim::listener_tests::lines_of(|| {
            for _ in 0..2 {
                let refused = refuse("192.0.2.1", Invalid).unwrap();
                assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
                assert_eq!(refused.retry_after, Some(60));
            }
        });
        let once = "too many SCIM calls with a wrong token from one address";
        assert_eq!(lines.matches(once).count(), 1, "{lines}");
        assert_eq!(refuse("192.0.2.1", Missing), None);
        assert_eq!(refuse("192.0.2.2", Invalid), None);
        assert_eq!(
            l.token_refused(Invalid, "192.0.2.1", t0 + RATE_WINDOW),
            None
        );
        let text = l.metrics.render();
        for (reason, n) in [("missing", 6), ("invalid", 5), ("expired", 1)] {
            assert!(
                text.contains(&format!(
                    "attenuo_scim_auth_failures_total{{reason=\"{reason}\"}} {n}\n"
                )),
                "{text}"
            );
        }
        assert!(
            text.contains("attenuo_scim_requests_rate_limited_total{limit=\"wrong_tokens\"} 2\n")
        );
    }

    /// With the table of addresses full, a wrong token from a new one is a 429. The limit can be
    /// off.
    #[test]
    fn a_full_table_of_addresses_refuses_a_wrong_token_of_a_new_one() {
        let l = limits(100, 5, 1);
        let t0 = Instant::now();
        let refuse = |l: &ScimLimits, peer: &str| {
            l.token_refused(AdminAuthFailure::Invalid, peer, t0)
                .map(|e| e.status())
        };
        assert_eq!(refuse(&l, "192.0.2.1"), None);
        assert_eq!(refuse(&l, "192.0.2.2"), Some(StatusCode::TOO_MANY_REQUESTS));
        assert_eq!(refuse(&l, "192.0.2.1"), None);
        let off = limits(100, 0, 1);
        for _ in 0..5 {
            assert_eq!(refuse(&off, "192.0.2.1"), None);
        }
    }

    /// Requests that only read leave places for the others, and every place is given back.
    #[test]
    fn reads_leave_places_for_the_other_calls() {
        let l = limits(100, 0, 1);
        for _ in 0..2 {
            let mut held: Vec<Place> = (0..READS_IN_FLIGHT)
                .map(|n| {
                    let method = [Method::GET, Method::HEAD][n % 2].clone();
                    l.place(&method).unwrap()
                })
                .collect();
            for method in [Method::GET, Method::HEAD] {
                assert!(l.place(&method).is_none(), "{method}");
            }
            for n in 0..IN_FLIGHT - READS_IN_FLIGHT {
                let method =
                    [Method::PATCH, Method::DELETE, Method::PUT, Method::POST][n % 4].clone();
                held.push(l.place(&method).unwrap());
            }
            assert!(l.place(&Method::DELETE).is_none());
            // A read that finds no place among all of them does not keep one of the reads.
            held.remove(0);
            held.push(l.place(&Method::PATCH).unwrap());
            assert!(l.place(&Method::GET).is_none());
            held.pop();
            held.push(l.place(&Method::GET).unwrap());
        }
        // With no read at all, the others may have every place.
        let all: Vec<Place> = (0..IN_FLIGHT)
            .map(|_| l.place(&Method::PATCH).unwrap())
            .collect();
        assert!(l.place(&Method::GET).is_none());
        drop(all);
    }

    /// The warning starts at 80 percent, deleted rows included, and comes once an hour.
    #[test]
    fn a_table_that_is_nearly_full_warns_once_an_hour() {
        let l = limits(100, 0, 1);
        let t0 = Instant::now();
        let hour = WARN_EVERY;
        let warned = |rows: usize, at: Instant| {
            let lines = crate::scim::listener_tests::lines_of(|| {
                l.counted(
                    AccountCounts {
                        active: rows - 1,
                        deleted: 1,
                        ..AccountCounts::default()
                    },
                    at,
                );
            });
            lines.contains("nearly full")
        };
        assert!(!warned(7, t0));
        assert!(warned(8, t0));
        assert!(!warned(10, t0 + hour / 2));
        assert!(warned(10, t0 + hour));
        let text = l.metrics.render();
        assert!(
            text.contains("attenuo_scim_accounts{state=\"active\"} 9\n"),
            "{text}"
        );
        assert!(
            text.contains("attenuo_scim_accounts{state=\"deleted\"} 1\n"),
            "{text}"
        );
        assert!(text.contains("attenuo_scim_accounts_max 10\n"), "{text}");
    }
}

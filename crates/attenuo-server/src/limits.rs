//! `[limits]`: the in-flight cap, the request body and handler deadlines, and the per-caller
//! rate limits of `POST /token`, `/mcp/{server}` (audit finding S-4) and AuthZEN action search
//! (SR-117), and the one per tenant of a tenant's own keys reload.
//!
//! All of it is in-process and per server: with more than one replica each counts on its own
//! (one replica is the supported deployment, see the deploy guide). None of it is a security
//! property: it keeps one busy or misbehaving caller from taking the whole process down, and
//! it fails closed (a refused request is answered, never let through unchecked).
//!
//! **In-flight cap** ([`shed`]). A semaphore of `max_in_flight` permits; a request that finds
//! none is answered `503` at once (`overloaded`, `Retry-After: 1`), so a burst cannot build an
//! unbounded queue of tasks, blocked SQLite calls and buffered bodies. `/healthz` and `/readyz`
//! are not counted, so an orchestrator still sees a busy server as live and ready. A request
//! holds its permit until its answer starts and the work it handed to the blocking pool has
//! ended, and a fetch of keys, of a SPIFFE bundle or of a user's token that it started
//! ([`crate::place`]): when the client goes away or a deadline passes, they run to their end and
//! the permit stays taken until then. A streamed answer runs without one. The same holds for
//! every place below. With
//! tenancy on, a request under a served tenant's prefix (`/t/{tenant}/...`, its MCP routes
//! included) first takes a permit of that tenant's share ([`TenantShare`], `[tenancy]
//! max_in_flight`; its admin routes `/t/{tenant}/admin/*` take one of the tenant's small admin
//! share instead, so a tenant at its main share can still reach them, and the reverse; its two
//! revoke routes take none here, see below), then one of what all tenants may use together
//! ([`crate::config::tenants_total`]: the global cap less a reserve of one eighth), then one of
//! the global cap. A tenant at its share, or the tenants together at theirs, are answered the
//! same `503`, and the reserve stays for the default tenant and the platform's routes however
//! many tenants are at their shares.
//!
//! The global cap and the tenants' total are the main listener's. The admin share is the
//! tenant's on every listener that serves its admin routes: on `[admin] listen` and on the
//! console a call takes a place of that same share and of nothing else ([`admin_place`], on the
//! tenants' routes alone), so a tenant's other calls on the main listener, and other tenants',
//! refuse no operator there, and a platform route there has no cap. Admin calls sent to a main
//! listener that serves these routes count in the same share. A main listener that does not
//! serve the admin routes (`[admin] listen` is set) counts such a path in the tenant's main
//! share ([`Shed`]): a request there takes no place from the operators.
//!
//! **Kept places of a tenant's revokes** ([`revoke_place`]). The two routes that revoke leases
//! inside a tenant ([`TENANT_REVOKE_ROUTES`]) take no place of the admin share before their
//! caller is known. Once the admin gate has let the caller in, a revoke takes one of
//! [`REVOKE_PLACES`] places that no other route takes, or else a place of the admin share, and
//! holds it until its handler and that handler's blocking work are over; with both in use it is
//! answered the same `503`. So two revokes of a tenant go through however many of its other
//! admin calls run, and a request the gate refuses never holds a kept place. This is the same on
//! every listener. On the main listener such a request also needs a place of the tenants' total
//! and of the global cap, from its arrival, as every request of a tenant there. A request to these
//! routes that must wait for its tenant's state to be built (its caller is not known yet) takes
//! one of a few places of the tenant for that wait alone ([`revokes_waiting`]: a quarter of the
//! tenants' total, 1 to [`REVOKES_WAITING`]), so the revokes of one tenant cannot fill that total
//! then (unless it is 1); one more is answered the same `503`.
//!
//! **Deadlines** ([`deadlines`]). Every request body must arrive within
//! `request_body_timeout_seconds` of its headers. Every route except the proxy
//! (`/mcp/{server}` and a tenant's `/t/{tenant}/mcp/{server}`, [`is_mcp_route`]) and
//! `/admin/*` must answer within `request_timeout_seconds`; the proxy has its own upstream
//! deadlines and streams that must stay open, and an audit verify or export of a large log may
//! take longer than any sensible default. The header-read timeout is in [`crate::listen`].
//!
//! **Rate limits** ([`RateLimiter`]). A fixed window of one minute per key: a key admits `N`
//! requests in its window and refuses every further one until the window ends; a refused
//! request does not count. Over a window boundary a key can therefore send up to `2N` in less
//! than a minute, never more than `N` within one window. Memory is bounded by
//! `rate_limit_max_keys`: a key whose window has ended is dropped first, and a key inside its
//! window is never dropped, so dropping cannot reset a count. When every tracked key is inside
//! its window, a new key is refused until the oldest window ends (`table_full`), so a flood of
//! distinct callers cannot push out the count of the one being limited. The per-peer table of
//! `POST /token` is the exception: requests that authenticate an agent never enter it, so a
//! new address with client credentials is let through to authenticate, and refused only if it
//! does not ([`token_peer_limit`], SR-109). Action search has its own per-run table, apart from
//! the MCP one ([`Limits::admit_search`]). A tenant's own keys reload has one count for the
//! whole tenant, and its own policy reload another ([`Limits::admit_reload`]). Keys are run ids (root lease ids), agent ids and
//! peer addresses, never a user subject. Each tenant has its own per-run and per-agent tables
//! ([`RateTables`], [`Limits::tables_of`]), each tracking at most the tenant's
//! `rate_limit_max_keys`, so a tenant that fills one is refused `table_full` and no other
//! tenant is; the per-peer table is one for the whole server.
//!
//! **Tenant shares** ([`Limits::serve_shares`]). The shares exist only for the tenants the
//! registry serves (loaded and enabled), set from their caps at every change of the tenants
//! (a share left to its default is an even part of the tenants' total,
//! `TenantCaps::in_force`): a request reaches a share only by the name of a served tenant, so
//! a path names no share into being. A tenant served a moment before its share is set (between
//! a reload's change and its call to set the shares) gets one of the default size, made under
//! the same lock, never none. A share is taken from and dropped under one lock
//! (`Limits::take_share`), so no place is ever taken from a share already dropped. The admin
//! share is one eighth of the tenant's share, 4 to 16 ([`admin_share`]); the admin routes have
//! no request deadline, so a long verify holds its place. A changed cap resizes the share in
//! place ([`Permits`]):
//! a smaller share forgets permits as they are given back, so the old and the new size never
//! add up. A tenant removed or disabled is no longer served at once; its share is kept while
//! a request still holds one of its permits, so serving it again at once gives it the same
//! share, never a second one.
//!
//! **Opened copies** ([`Limits::start_opened_copy`]). `GET /admin/audit/export?open=true` opens
//! sealed records, and each key it needs can cost a call to a key service that holds a thread of
//! the blocking pool for as long as it takes. All handlers do their store work on that pool, and
//! a streamed answer has no place in the in-flight cap. So a copy holds a place of its own from
//! its request until it asks for no more keys: at most [`OPENED_COPIES_PER_CHAIN`] of one chain,
//! at most [`OPENED_COPIES_OF_TENANTS`] of the chains of tenants other than the default together,
//! and at most [`OPENED_COPIES`] on the server. One more is answered `503` `overloaded` before a
//! line is sent. The numbers are fixed, and hold on every listener, also with
//! `max_in_flight = 0`.
//!
//! **Key bundles** ([`Limits::start_key_bundle`]). Each `GET /admin/encryption/keys` writes a
//! synced record to the tenant's chain and makes a whole bundle in memory, up to
//! [`attenuo_audit::key_bundle::MAX_BUNDLE_BYTES`]. So a tenant, the default one included, gets at
//! most [`KEY_BUNDLES_PER_MINUTE`], whoever of its operators asks, counted before a row is read: a
//! call that finds no keys counts too, since it asked the store. And a bundle holds a place
//! until it was sent or dropped (`routes::encryption_keys`): at most [`KEY_BUNDLES_PER_TENANT`] of
//! a tenant, [`KEY_BUNDLES_OF_TENANTS`] of the tenants other than the default together, and
//! [`KEY_BUNDLES`] on the server, so there is always one for the default tenant. One more is
//! answered `503` `overloaded`, and does not count against the minute: others can hold the
//! places. These numbers are fixed too, and hold wherever those of the opened copies do.

use std::collections::{BTreeMap, HashMap};
use std::future::Future as _;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http_body::{Body as _, Frame, SizeHint};

use crate::config::LimitsSection;
use crate::console_oidc::lookups::AccountTurns;
use crate::error::ApiError;
use crate::metrics::{Metrics, RateLimitCause, RateLimitedBy, TimeoutKind};

/// The window of every rate limit.
pub(crate) const RATE_WINDOW: Duration = Duration::from_secs(60);

/// At most one log line about a full rate-limit table per this interval.
const FULL_LOG_INTERVAL: Duration = Duration::from_secs(10);

/// `error_description` of a shed request.
pub(crate) const OVERLOADED: &str = "overloaded";

/// The detail of an `overloaded` answer: it names no tenant and no count.
pub(crate) const OVERLOADED_DETAIL: &str = "the server is handling too many requests; retry later";
/// `detail` of the same refusal of a long body ([`crate::body_rooms`]).
pub(crate) const OVERLOADED_BODY_DETAIL: &str =
    "other long request bodies are in progress; retry later";
/// `error_description` of a request over a deadline.
pub(crate) const REQUEST_TIMEOUT: &str = "request_timeout";
/// `error` and `error_description` of a rate-limited request.
pub(crate) const RATE_LIMITED: &str = attenuo_proxy::auth::REASON_RATE_LIMITED;

/// The `[limits]` of one server.
pub(crate) struct Limits {
    in_flight: Option<Arc<tokio::sync::Semaphore>>,
    /// The places of the in-flight cap all tenants other than the default may hold together
    /// ([`crate::config::tenants_total`] of the cap), taken after a tenant's own share and
    /// before the global cap, so tenants at their shares, however many, leave the rest to the
    /// default tenant and the platform's routes. Taken only by a request under a served
    /// tenant's prefix.
    tenants_in_flight: Arc<Permits>,
    body_timeout: Duration,
    request_timeout: Duration,
    /// `POST /token` that authenticated no agent, per peer address (on the forwarding
    /// listener, one key per proxy address, apart from that address's key elsewhere). One
    /// table for every tenant: the request has not named an agent of any tenant yet, and the
    /// key is the address, which no tenant owns.
    pub(crate) token_peer: Option<RateLimiter>,
    /// Failed admin sign-ins, per peer address (`admin_failed_auth_per_minute`,
    /// [`Self::admin_gate`]). One table for the whole server, as `token_peer`.
    admin_peer: Option<RateLimiter>,
    /// The counters and the bounded warning of failed sign-ins ([`crate::failed_auth`]).
    pub(crate) failed_log: crate::failed_auth::FailedAuthLog,
    /// The per-run and per-agent tables of the default tenant.
    default_tables: Arc<RateTables>,
    /// The same tables for each other tenant, by name, made at its first request and kept for
    /// as long as the tenant is served (a rebuild of the tenant's state does not reset a
    /// count; a tenants reload that removes or disables it drops them). One tenant that fills
    /// its tables is refused `table_full`; the others are not. The names are the operator's
    /// tenant directories (a request reaches these tables only once its tenant was found), so
    /// the map grows with them only.
    tenant_tables: Mutex<BTreeMap<String, Arc<RateTables>>>,
    /// Whether a tenant is served now ([`Self::watch_served`]); unset, every tenant is.
    served: std::sync::OnceLock<crate::tenant::ServedCheck>,
    /// The size of the share a served tenant with none gets ([`Limits::set_default_share`]);
    /// 0 until the platform sets it.
    default_share: std::sync::atomic::AtomicUsize,
    /// What each new set of tables is made with.
    rates: Rates,
    /// The shares of the tenants served now, other than the default, by name
    /// ([`Limits::serve_shares`]). Empty with tenancy off.
    shares: Mutex<BTreeMap<String, Arc<TenantShare>>>,
    metrics: Arc<Metrics>,
    /// When a full table was last logged, so a flood of new callers logs once in a while.
    full_logged: Mutex<Option<Instant>>,
    /// The opened copies being written.
    opened_copies: Arc<ChainPlaces>,
    /// The key bundles being made or sent.
    key_bundles: Arc<ChainPlaces>,
}

/// The most opened copies of one chain at once.
pub(crate) const OPENED_COPIES_PER_CHAIN: usize = 2;

/// The most opened copies at once of all chains but the default tenant's and the platform's,
/// for which the rest of [`OPENED_COPIES`] stays, however many tenants ask.
pub(crate) const OPENED_COPIES_OF_TENANTS: usize = 6;

/// The most opened copies on the server at once.
pub(crate) const OPENED_COPIES: usize = 8;

/// The most key bundles a tenant is given in a minute ([`RATE_WINDOW`]).
pub(crate) const KEY_BUNDLES_PER_MINUTE: u64 = 10;

/// The most key bundles of one tenant at once.
pub(crate) const KEY_BUNDLES_PER_TENANT: usize = 1;

/// The most key bundles at once of all tenants but the default, for which the rest of
/// [`KEY_BUNDLES`] stays.
pub(crate) const KEY_BUNDLES_OF_TENANTS: usize = 2;

/// The most key bundles on the server at once.
pub(crate) const KEY_BUNDLES: usize = 3;

/// The places for one kind of work on a chain, so many at once.
struct ChainPlaces {
    /// Of one chain.
    per_chain: usize,
    /// Of the chains of tenants other than the default, together.
    of_tenants: usize,
    /// On the server.
    in_all: usize,
    /// The places held, by the tenant whose chain it is, `None` for the platform chain. No
    /// entry is 0.
    held: Mutex<BTreeMap<Option<attenuo_core::TenantId>, usize>>,
}

impl ChainPlaces {
    fn new(per_chain: usize, of_tenants: usize, in_all: usize) -> Arc<Self> {
        Arc::new(Self {
            per_chain,
            of_tenants,
            in_all,
            held: Mutex::default(),
        })
    }

    /// A place for the chain of `tenant` (`None`: the platform chain), if one is free.
    fn take(self: &Arc<Self>, tenant: Option<&attenuo_core::TenantId>) -> Option<ChainPlace> {
        let of = tenant.cloned();
        // Whether the chain is of a tenant other than the default.
        let other =
            |t: &Option<attenuo_core::TenantId>| t.as_ref().is_some_and(|t| !t.is_default());
        let mut held = self
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let of_this = held.get(&of).copied().unwrap_or(0);
        let of_others: usize = held.iter().filter(|(t, _)| other(t)).map(|(_, n)| n).sum();
        if of_this >= self.per_chain
            || (other(&of) && of_others >= self.of_tenants)
            || held.values().sum::<usize>() >= self.in_all
        {
            return None;
        }
        held.insert(of.clone(), of_this + 1);
        Some(ChainPlace {
            of,
            all: Arc::clone(self),
        })
    }

    /// Tests: how many places are held.
    #[cfg(test)]
    fn in_use(&self) -> usize {
        self.held.lock().unwrap().values().sum()
    }
}

/// The place of one opened copy or key bundle, given back when dropped.
pub(crate) struct ChainPlace {
    of: Option<attenuo_core::TenantId>,
    all: Arc<ChainPlaces>,
}

impl Drop for ChainPlace {
    fn drop(&mut self) {
        let mut all = self
            .all
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(held) = all.get_mut(&self.of) {
            *held -= 1;
            if *held == 0 {
                all.remove(&self.of);
            }
        }
    }
}

/// The `503` of work that finds no [`ChainPlace`], the same whichever bound is reached.
fn no_place(detail: &str) -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        detail,
    )
    .with_description(OVERLOADED)
    .with_retry_after(1)
}

impl std::fmt::Debug for RateTables {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RateTables")
            .field("token", &self.token.is_some())
            .field("mcp", &self.mcp.is_some())
            .field("authzen_search", &self.authzen_search.is_some())
            .field("upstream_messages", &self.upstream_messages.is_some())
            .field("keys_reload", &self.keys_reload.is_some())
            .field("policies_reload", &self.policies_reload.is_some())
            .finish()
    }
}

/// The settings each [`RateTables`] is made with.
#[derive(Debug, Clone, Copy)]
struct Rates {
    token: u64,
    mcp: u64,
    authzen_search: u64,
    upstream_messages: u64,
    tenant_reloads: u64,
    max_keys: usize,
}

impl Rates {
    /// The tables of `tenant` (`None` for the default tenant), each of `max_keys` keys.
    fn tables(self, tenant: Option<&str>, max_keys: usize) -> RateTables {
        let limiter = |per_minute: u64| {
            (per_minute > 0).then(|| RateLimiter::new(per_minute, RATE_WINDOW, max_keys))
        };
        RateTables {
            tenant: tenant.map(str::to_owned),
            token: limiter(self.token),
            mcp: limiter(self.mcp),
            authzen_search: limiter(self.authzen_search),
            upstream_messages: limiter(self.upstream_messages),
            keys_reload: limiter(self.tenant_reloads),
            policies_reload: limiter(self.tenant_reloads),
            key_bundles: RateLimiter::new(KEY_BUNDLES_PER_MINUTE, RATE_WINDOW, 1),
        }
    }
}

/// What one tenant other than the default may hold of the limits every tenant draws from
/// (ADR-0039 section 8), from its caps ([`crate::config::TenantCaps`]).
pub(crate) struct TenantShare {
    /// The share of the in-flight cap for the tenant's routes other than its admin routes.
    in_flight: Arc<Permits>,
    /// A small share of its own for the tenant's admin routes (`/t/{tenant}/admin/*`), so a
    /// tenant at its main share still lets its operators (and a platform admin with access)
    /// in ([`admin_share`]).
    admin: Arc<Permits>,
    /// The places kept for the tenant's revokes ([`REVOKE_PLACES`], whatever the caps), taken
    /// by [`revoke_place`] alone, once the admin gate let the caller in.
    revoke: Arc<Permits>,
    /// How many requests to the tenant's revoke routes may wait for its state to be built
    /// ([`revokes_waiting`], whatever the caps), taken by [`Limits::revoke_waits`].
    revokes_waiting: Arc<Permits>,
    /// The turns by account in front of `admin`, for requests with the cookie of a console
    /// session; made when the first comes, and again when the share has another size.
    console: Mutex<Option<AccountTurns>>,
    /// The keys each of the tenant's rate tables tracks.
    rate_keys: std::sync::atomic::AtomicUsize,
    /// Whether the platform serves the tenant now. A share no longer served is kept only
    /// while requests hold its permits, and gives none.
    served: std::sync::atomic::AtomicBool,
}

/// What [`Limits::take_share`] found for a request.
enum ShareTake {
    /// No share: the request takes the global cap only.
    None,
    /// A place of the tenant's share (none for a revoke, which takes its own after the admin
    /// gate) and one of the tenants' total, given back when dropped.
    Held(Option<Held>, Held),
    /// Refused: the tenant's share is in use, or (`true`) the tenants' total.
    Refused(String, bool),
}

impl TenantShare {
    /// A share of `max_in_flight` places for a tenant served before its caps were set.
    fn sized(max_in_flight: usize, rate_keys: usize, revokes_waiting: usize) -> Self {
        Self {
            in_flight: Arc::new(Permits::new(max_in_flight)),
            admin: Arc::new(Permits::new(admin_share(max_in_flight as u64))),
            revoke: Arc::new(Permits::new(REVOKE_PLACES)),
            revokes_waiting: Arc::new(Permits::new(revokes_waiting)),
            console: Mutex::default(),
            rate_keys: std::sync::atomic::AtomicUsize::new(rate_keys),
            served: std::sync::atomic::AtomicBool::new(true),
        }
    }

    fn new(caps: &crate::config::TenantCaps, revokes_waiting: usize) -> Self {
        Self {
            in_flight: Arc::new(Permits::new(to_usize(caps.max_in_flight))),
            admin: Arc::new(Permits::new(admin_share(caps.max_in_flight))),
            revoke: Arc::new(Permits::new(REVOKE_PLACES)),
            revokes_waiting: Arc::new(Permits::new(revokes_waiting)),
            console: Mutex::default(),
            rate_keys: std::sync::atomic::AtomicUsize::new(to_usize(caps.rate_limit_max_keys)),
            served: std::sync::atomic::AtomicBool::new(true),
        }
    }

    /// The new caps, in place: the permits held stay held and count against the new sizes.
    fn set(&self, caps: &crate::config::TenantCaps) {
        self.in_flight.resize(to_usize(caps.max_in_flight));
        self.admin.resize(admin_share(caps.max_in_flight));
        self.rate_keys
            .store(to_usize(caps.rate_limit_max_keys), Ordering::Release);
        self.served.store(true, Ordering::Release);
    }

    /// Whether no request holds a permit of it.
    fn idle(&self) -> bool {
        let Self {
            in_flight,
            admin,
            revoke,
            revokes_waiting,
            ..
        } = self;
        [in_flight, admin, revoke, revokes_waiting]
            .iter()
            .all(|places| places.in_use() == 0)
    }
}

/// How many places each tenant has for its revokes alone ([`revoke_place`]).
pub(crate) const REVOKE_PLACES: usize = 2;

/// The most requests to one tenant's revoke routes that may wait at once for its state to be
/// built ([`revokes_waiting`]).
const REVOKES_WAITING: usize = 8;

/// How many requests to one tenant's revoke routes may wait at once for its state to be built
/// ([`Limits::revoke_waits`]), with `total` places for all tenants together: a quarter of them,
/// at least 1 and at most [`REVOKES_WAITING`]. Their callers are not known yet, and on the main
/// listener each holds a place of that total.
fn revokes_waiting(total: usize) -> usize {
    (total / 4).clamp(1, REVOKES_WAITING)
}

/// The share of a tenant's admin routes: one eighth of its in-flight share, at least 4 and at
/// most 16. The admin routes have no request deadline, so a long verify holds its place.
fn admin_share(max_in_flight: u64) -> usize {
    to_usize(max_in_flight / 8).clamp(4, 16)
}

/// Permits whose number can change while some are held (a tenant's share, the tenants'
/// total). A smaller number forgets the free permits at once and each held one as it comes
/// back, until the number is reached, so the permits in use never exceed the larger of the
/// number and what was in use when it changed: a change never lets old and new add up.
pub(crate) struct Permits {
    semaphore: Arc<tokio::sync::Semaphore>,
    /// The number, and how many permits still out are to be forgotten when they come back.
    size: Mutex<(usize, usize)>,
    /// Tests: how many permits were ever given.
    #[cfg(test)]
    given: std::sync::atomic::AtomicUsize,
}

impl Permits {
    fn new(n: usize) -> Self {
        let n = n.min(tokio::sync::Semaphore::MAX_PERMITS);
        Self {
            semaphore: Arc::new(tokio::sync::Semaphore::new(n)),
            size: Mutex::new((n, 0)),
            #[cfg(test)]
            given: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, (usize, usize)> {
        self.size
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Change the number to `n` (see the type's docs).
    fn resize(&self, n: usize) {
        let n = n.min(tokio::sync::Semaphore::MAX_PERMITS);
        let mut size = self.lock();
        let (now, owed) = *size;
        if n > now {
            let mut more = n - now;
            let paid = more.min(owed);
            size.1 = owed - paid;
            more -= paid;
            self.semaphore.add_permits(more);
        } else if n < now {
            let fewer = now - n;
            let forgotten = self.semaphore.forget_permits(fewer);
            size.1 = owed + (fewer - forgotten);
        }
        size.0 = n;
    }

    /// The number of permits now.
    fn size_now(&self) -> usize {
        self.lock().0
    }

    /// The permits held now.
    fn in_use(&self) -> usize {
        let size = self.lock();
        (size.0 + size.1).saturating_sub(self.semaphore.available_permits())
    }

    /// One permit, if one is free now.
    fn try_take(self: &Arc<Self>) -> Option<Held> {
        let permit = Arc::clone(&self.semaphore).try_acquire_owned().ok()?;
        #[cfg(test)]
        self.given.fetch_add(1, Ordering::SeqCst);
        Some(Held {
            permit: Some(permit),
            of: Arc::clone(self),
        })
    }
}

/// One permit of [`Permits`], given back (or forgotten, when the number went down) when
/// dropped.
pub(crate) struct Held {
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
    of: Arc<Permits>,
}

impl Drop for Held {
    fn drop(&mut self) {
        let Some(permit) = self.permit.take() else {
            return;
        };
        let mut size = self.of.lock();
        if size.1 > 0 {
            size.1 -= 1;
            permit.forget();
        } else {
            drop(permit);
        }
    }
}

fn to_usize(v: u64) -> usize {
    usize::try_from(v).unwrap_or(usize::MAX)
}

/// A semaphore of `n` permits, at most what a semaphore holds.
fn permits(n: u64) -> Arc<tokio::sync::Semaphore> {
    Arc::new(tokio::sync::Semaphore::new(
        to_usize(n).min(tokio::sync::Semaphore::MAX_PERMITS),
    ))
}

/// The rate tables of one tenant, each bounded by `rate_limit_max_keys` on its own.
pub(crate) struct RateTables {
    /// The tenant, for its metrics; `None` for the default tenant.
    tenant: Option<String>,
    /// `POST /token`, per authenticated agent.
    token: Option<RateLimiter>,
    /// `/mcp/{server}`, per run.
    mcp: Option<RateLimiter>,
    /// `POST /access/v1/search/action`, per run; a table of its own, so searches and MCP
    /// requests do not use up each other's minute.
    authzen_search: Option<RateLimiter>,
    /// Messages an upstream sends on its own, and errors that answer no decided request, that
    /// are recorded, per run and upstream
    /// ([`Limits::admit_upstream_message`]).
    upstream_messages: Option<RateLimiter>,
    /// `POST /t/{tenant}/admin/keys/reload`, one key for the tenant. Unused by the default
    /// tenant, whose keys reload is the platform's.
    keys_reload: Option<RateLimiter>,
    /// `POST /t/{tenant}/admin/policies/reload`, as `keys_reload`: a table of its own, so the
    /// reloads of the one route do not use up the other's.
    policies_reload: Option<RateLimiter>,
    /// `GET /admin/encryption/keys`, one key for the tenant, the default one too. Always on.
    key_bundles: RateLimiter,
}

/// A reload that a tenant other than the default asks for itself ([`Limits::admit_reload`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TenantReload {
    /// `POST /t/{tenant}/admin/keys/reload`.
    Keys,
    /// `POST /t/{tenant}/admin/policies/reload`.
    Policies,
}

impl RateTables {
    /// The tenant, `None` for the default tenant.
    fn tenant(&self) -> Option<&str> {
        self.tenant.as_deref()
    }

    /// Track at most `n` keys in each table from now on. Fewer than are tracked now drops
    /// none: a new key is refused until enough windows end.
    fn set_max_keys(&self, n: usize) {
        for t in [
            &self.token,
            &self.mcp,
            &self.authzen_search,
            &self.upstream_messages,
            &self.keys_reload,
            &self.policies_reload,
        ]
        .into_iter()
        .flatten()
        {
            t.max_keys.store(n.max(1), Ordering::Release);
        }
    }
}

impl std::fmt::Debug for Limits {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Limits")
            .field("in_flight", &self.in_flight.is_some())
            .field("body_timeout", &self.body_timeout)
            .field("request_timeout", &self.request_timeout)
            .finish_non_exhaustive()
    }
}

impl Limits {
    /// `[limits] request_body_timeout_seconds`.
    pub(crate) fn body_timeout(&self) -> Duration {
        self.body_timeout
    }

    /// `[limits] request_timeout_seconds`.
    pub(crate) fn request_timeout(&self) -> Duration {
        self.request_timeout
    }

    /// The limits of a checked section ([`LimitsSection::check`]).
    pub(crate) fn new(section: &LimitsSection, metrics: Arc<Metrics>) -> Self {
        let max_keys = to_usize(section.rate_limit_max_keys);
        let rates = Rates {
            token: section.token_requests_per_minute,
            mcp: section.mcp_requests_per_minute,
            authzen_search: section.authzen_search_requests_per_minute,
            upstream_messages: section.upstream_messages_per_minute,
            tenant_reloads: section.tenant_reloads_per_minute,
            max_keys,
        };
        // With the global cap off, the tenants' total is bounded as their shares are
        // (`TenancySection::caps`).
        let whole = if section.max_in_flight == 0 {
            crate::config::MAX_LIMITS_COUNT
        } else {
            section.max_in_flight
        };
        Self {
            in_flight: (section.max_in_flight > 0).then(|| permits(section.max_in_flight)),
            tenants_in_flight: Arc::new(Permits::new(to_usize(crate::config::tenants_total(
                whole,
            )))),
            body_timeout: Duration::from_secs(section.request_body_timeout_seconds),
            request_timeout: Duration::from_secs(section.request_timeout_seconds),
            token_peer: (section.token_unauthenticated_requests_per_minute > 0).then(|| {
                RateLimiter::new(
                    section.token_unauthenticated_requests_per_minute,
                    RATE_WINDOW,
                    max_keys,
                )
            }),
            admin_peer: (section.admin_failed_auth_per_minute > 0).then(|| {
                RateLimiter::new(section.admin_failed_auth_per_minute, RATE_WINDOW, max_keys)
            }),
            failed_log: crate::failed_auth::FailedAuthLog::new(Arc::clone(&metrics)),
            default_tables: Arc::new(rates.tables(None, max_keys)),
            tenant_tables: Mutex::new(BTreeMap::new()),
            served: std::sync::OnceLock::new(),
            default_share: std::sync::atomic::AtomicUsize::new(0),
            rates,
            shares: Mutex::new(BTreeMap::new()),
            metrics,
            full_logged: Mutex::new(None),
            opened_copies: ChainPlaces::new(
                OPENED_COPIES_PER_CHAIN,
                OPENED_COPIES_OF_TENANTS,
                OPENED_COPIES,
            ),
            key_bundles: ChainPlaces::new(
                KEY_BUNDLES_PER_TENANT,
                KEY_BUNDLES_OF_TENANTS,
                KEY_BUNDLES,
            ),
        }
    }

    /// The place of an opened copy of the chain of `tenant` (`None`: the platform chain), to be
    /// held for as long as the copy may ask for a key.
    ///
    /// # Errors
    ///
    /// `503` `overloaded` with `Retry-After`, the same whichever bound is reached.
    pub(crate) fn start_opened_copy(
        &self,
        tenant: Option<&attenuo_core::TenantId>,
    ) -> Result<ChainPlace, ApiError> {
        self.opened_copies.take(tenant).ok_or_else(|| {
            tracing::info!(
                tenant = tenant.map(tracing::field::display),
                "an opened copy of the audit log is refused: as many as may are being written"
            );
            no_place("as many opened copies are being written as may be at once; retry later")
        })
    }

    /// Tests: how many opened copies are being written.
    #[cfg(test)]
    pub(crate) fn opened_copies(&self) -> usize {
        self.opened_copies.in_use()
    }

    /// Count one key bundle that an operator of `tenant` asked for at `now`, and give it its
    /// place, to be held for as long as the bundle is in memory. Called once the caller was let
    /// in and before a row is read. A refused call does not count.
    ///
    /// # Errors
    ///
    /// `429` `rate_limited` with `Retry-After` when the tenant had [`KEY_BUNDLES_PER_MINUTE`],
    /// and else `503` `overloaded` with `Retry-After` when there is no place, the same whichever
    /// bound is reached.
    pub(crate) fn start_key_bundle(
        &self,
        tenant: &attenuo_core::TenantId,
        now: Instant,
    ) -> Result<ChainPlace, ApiError> {
        let tables = self.tables_or_refuse(tenant)?;
        let counted = |verdict: Verdict| match verdict {
            Verdict::Admit => Ok(()),
            refused => Err(self.key_bundle_refused(&refused, tenant, tables.tenant())),
        };
        // First without counting: a tenant over its minute takes no place from another, not even
        // for a moment, and a call that finds no place leaves the minute as it was.
        counted(tables.key_bundles.check(tenant.as_str(), now))?;
        let place = self.key_bundles.take(Some(tenant)).ok_or_else(|| {
            tracing::info!(
                tenant = tenant.as_str(),
                "a key bundle is refused: as many as may are being made or sent"
            );
            no_place("as many key bundles are being given out as may be at once; retry later")
        })?;
        counted(tables.key_bundles.admit(tenant.as_str(), now))?;
        Ok(place)
    }

    /// The `429` of a tenant over [`KEY_BUNDLES_PER_MINUTE`], counted in the metrics and logged
    /// on its first refusal in the minute.
    fn key_bundle_refused(
        &self,
        refused: &Verdict,
        tenant: &attenuo_core::TenantId,
        of_metrics: Option<&str>,
    ) -> ApiError {
        let retry = self.refused(RateLimitedBy::KeyBundle, refused, of_metrics);
        if refused.first() {
            tracing::warn!(
                limit = "key_bundle",
                tenant = tenant.as_str(),
                retry_after_seconds = retry,
                "rate limit reached; further key bundles of this tenant are refused until the \
                 minute ends"
            );
        }
        rate_limited("too many key bundles for this tenant; retry later", retry)
    }

    /// Tests: how many key bundles are being made or sent.
    #[cfg(test)]
    pub(crate) fn key_bundles(&self) -> usize {
        self.key_bundles.in_use()
    }

    /// Ask `served` whether a tenant is served before new tables are kept for it. Set once,
    /// when the server's state is made; a later call does nothing.
    pub(crate) fn watch_served(&self, served: crate::tenant::ServedCheck) {
        let _ = self.served.set(served);
    }

    /// Set the size of the share a tenant served before its own share is set gets: the
    /// default share in force for one more tenant than those served now
    /// ([`crate::config::TenantCaps::in_force`]).
    pub(crate) fn set_default_share(&self, size: u64) {
        self.default_share
            .store(to_usize(size).max(1), Ordering::Release);
    }

    /// The default tenant's rate tables.
    pub(crate) fn default_tables(&self) -> Arc<RateTables> {
        Arc::clone(&self.default_tables)
    }

    /// The rate tables of `tenant`: the default tenant's own, or another tenant's, the same
    /// for as long as it is served.
    ///
    /// `None` for a tenant other than the default that is not served now and has no tables
    /// kept: a request still in flight for a tenant that a reload just removed or disabled is
    /// refused (`404 tenant_unknown`) rather than counted in tables of its own, so it can
    /// neither leave tables behind after the reload dropped them nor start a new count that
    /// lets it past its limit. Asked under the lock [`retain_tenants`](Self::retain_tenants)
    /// takes, so a sweep after the tenants changed sees every table made before it.
    pub(crate) fn tables_of(&self, tenant: &attenuo_core::TenantId) -> Option<Arc<RateTables>> {
        if tenant.is_default() {
            return Some(Arc::clone(&self.default_tables));
        }
        let mut tables = self
            .tenant_tables
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(t) = tables.get(tenant.as_str()) {
            return Some(Arc::clone(t));
        }
        if !self
            .served
            .get()
            .is_none_or(|served| served(tenant.as_str()))
        {
            return None;
        }
        let keys = self
            .share_of(tenant.as_str())
            .map_or(self.rates.max_keys, |s| s.rate_keys.load(Ordering::Acquire));
        let made = Arc::new(self.rates.tables(Some(tenant.as_str()), keys));
        tables.insert(tenant.as_str().to_owned(), Arc::clone(&made));
        Some(made)
    }

    /// [`tables_of`](Self::tables_of), or the refusal of a tenant no longer served.
    fn tables_or_refuse(
        &self,
        tenant: &attenuo_core::TenantId,
    ) -> Result<Arc<RateTables>, ApiError> {
        self.tables_of(tenant)
            .ok_or_else(crate::tenancy::routes::tenant_unknown)
    }

    /// Put in force the shares of `served`, the tenants other than the default the registry
    /// serves now, each with its caps: a tenant new here gets a share, one served before keeps
    /// its share with the new caps in place (its rate tables track the new number of keys),
    /// and a tenant not in `served` gives no permit from now on; its share is dropped once no
    /// request holds a permit of it, and kept until then, so a tenant served again meanwhile
    /// gets the same share back, never a second one beside the permits still held. Never
    /// called by a request.
    pub(crate) fn serve_shares(&self, served: &[(String, crate::config::TenantCaps)]) {
        let mut shares = self
            .shares
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        shares.retain(|name, share| {
            if served.iter().any(|(n, _)| n == name) {
                return true;
            }
            share.served.store(false, Ordering::Release);
            !share.idle()
        });
        let waiting = revokes_waiting(self.tenants_in_flight_total());
        for (name, caps) in served {
            match shares.get(name) {
                Some(share) => share.set(caps),
                None => {
                    shares.insert(name.clone(), Arc::new(TenantShare::new(caps, waiting)));
                }
            }
        }
        drop(shares);
        let tables = self
            .tenant_tables
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (name, caps) in served {
            if let Some(t) = tables.get(name) {
                t.set_max_keys(to_usize(caps.rate_limit_max_keys));
            }
        }
    }

    /// The share of the served tenant `name`.
    fn share_of(&self, name: &str) -> Option<Arc<TenantShare>> {
        self.shares
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(name)
            .filter(|s| s.served.load(Ordering::Acquire))
            .cloned()
    }

    /// The places a request on `path` takes before the global cap: with tenancy on, under a
    /// served tenant's prefix, a place of the tenant's share (its admin share for
    /// `/t/{tenant}/admin/*` where the listener serves those routes, `tenant_admin`; else its
    /// main share), then one of the tenants' total. A `revoke` ([`is_tenant_revoke`]) on a
    /// listener that serves the admin routes takes no place of the tenant's here
    /// ([`revoke_place`] does, once the caller is let in), only one of the total.
    fn take_share(&self, path: &str, tenant_admin: bool, revoke: bool) -> ShareTake {
        let Some((segment, inner)) = crate::tenancy::routes::split(path) else {
            return ShareTake::None;
        };
        let taken = self.with_share(segment, |share| {
            let own = if tenant_admin && revoke {
                None
            } else if tenant_admin && inner.starts_with("/admin/") {
                Some(share.admin.try_take().ok_or(false)?)
            } else {
                Some(share.in_flight.try_take().ok_or(false)?)
            };
            let total = self.tenants_in_flight.try_take().ok_or(true)?;
            Ok((own, total))
        });
        match taken {
            None => ShareTake::None,
            Some(Ok((own, total))) => ShareTake::Held(own, total),
            Some(Err(total)) => ShareTake::Refused(segment.to_owned(), total),
        }
    }

    /// Run `take` on the share of the served tenant named by `segment`, the segment as sent; a
    /// name that is not a served tenant's, encoded or not, names no share: `None`.
    ///
    /// Found and taken under the lock [`serve_shares`](Self::serve_shares) drops shares
    /// under, so a place is never taken from a share already dropped (a tenant served again
    /// would then have two). A tenant served before its share was set (between a tenants
    /// reload's swap and its call to `serve_shares`) gets one made here, of a default size
    /// (an even part of the tenants' total), never no limit.
    fn with_share<T>(&self, segment: &str, take: impl FnOnce(&TenantShare) -> T) -> Option<T> {
        let mut shares = self
            .shares
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let served_now = || self.served.get().is_some_and(|served| served(segment));
        let share = match shares.get(segment) {
            Some(s) if s.served.load(Ordering::Acquire) => Arc::clone(s),
            // A tenant removed while requests still ran and served again before its share is
            // set: the share kept, with its count and its size, is its share again.
            Some(s) if served_now() => {
                s.served.store(true, Ordering::Release);
                Arc::clone(s)
            }
            Some(_) => return None,
            None => {
                if !served_now() {
                    return None;
                }
                let size = match self.default_share.load(Ordering::Acquire) {
                    0 => {
                        let others = shares
                            .values()
                            .filter(|s| s.served.load(Ordering::Acquire))
                            .count();
                        let total = self.tenants_in_flight.size_now() as u64;
                        to_usize(crate::config::share_part(false, total, total, others + 1))
                    }
                    size => size,
                };
                let waiting = revokes_waiting(self.tenants_in_flight_total());
                let made = Arc::new(TenantShare::sized(size, self.rates.max_keys, waiting));
                shares.insert(segment.to_owned(), Arc::clone(&made));
                made
            }
        };
        #[cfg(test)]
        if let Some(hook) = BEFORE_TAKE.with(std::cell::Cell::take) {
            hook(self);
        }
        Some(take(&share))
    }

    /// A place for a request to a revoke route of `tenant` that is about to wait for the
    /// tenant's state to be built, held for that wait. Such a request has taken no place of the
    /// tenant's own ([`take_share`](Self::take_share), [`admin_place`]), and its caller is not
    /// known yet. `Ok(None)` for a tenant no longer served; `Err` when as many wait as may.
    pub(crate) fn revoke_waits(&self, tenant: &str) -> Result<Option<Held>, ()> {
        self.with_share(tenant, |share| share.revokes_waiting.try_take().ok_or(()))
            .transpose()
    }

    /// Count a request refused for one of `tenant`'s limits, log `why` at debug, and give the
    /// answer: the same for each of them ([`overloaded`]).
    pub(crate) fn refuse_of(&self, tenant: &str, why: &'static str, req: &Request) -> Response {
        self.metrics.request_shed();
        self.metrics.tenant_request_shed(tenant);
        tracing::debug!(tenant, "request refused: {why}");
        overloaded(req)
    }

    /// The turns by account at the admin share of `segment`, a tenant served now, for a share of
    /// the size it has; `new` makes them. Who waits while the size changes keeps its turn of
    /// before, and the share itself ([`Permits`]) holds the number.
    pub(crate) fn console_turns(
        &self,
        segment: &str,
        new: impl FnOnce(usize) -> AccountTurns,
    ) -> Option<AccountTurns> {
        self.with_share(segment, |share| {
            let size = share.admin.size_now();
            let mut turns = share
                .console
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match &*turns {
                Some(t) if t.places() == size => t.clone(),
                _ => turns.insert(new(size)).clone(),
            }
        })
    }

    /// Tests: how many places of `tenant`'s admin share are in use, and its size.
    #[cfg(test)]
    pub(crate) fn admin_share_of(&self, tenant: &str) -> Option<(usize, usize)> {
        let share = self.share_of(tenant)?;
        Some((share.admin.in_use(), share.admin.size_now()))
    }

    /// Tests: how many of the places kept for `tenant`'s revokes are in use.
    #[cfg(test)]
    pub(crate) fn revokes_of(&self, tenant: &str) -> Option<usize> {
        Some(self.share_of(tenant)?.revoke.in_use())
    }

    /// Tests: how many of `tenant`'s revokes wait for its state to be built.
    #[cfg(test)]
    pub(crate) fn revokes_waiting_of(&self, tenant: &str) -> Option<usize> {
        Some(self.share_of(tenant)?.revokes_waiting.in_use())
    }

    /// Tests: every free place of `tenant`'s admin share, held while the returned value lives.
    #[cfg(test)]
    pub(crate) fn take_admin_share_of(&self, tenant: &str) -> Vec<Held> {
        let share = self.share_of(tenant).unwrap();
        std::iter::from_fn(|| share.admin.try_take()).collect()
    }

    /// Tests: every free place kept for `tenant`'s revokes, held while the returned value lives.
    #[cfg(test)]
    pub(crate) fn take_revokes_of(&self, tenant: &str) -> Vec<Held> {
        let share = self.share_of(tenant).unwrap();
        std::iter::from_fn(|| share.revoke.try_take()).collect()
    }

    /// Tests: how many places were ever given of those kept for `tenant`'s revokes, of its admin
    /// share, of its main share and of the tenants' total.
    #[cfg(test)]
    pub(crate) fn given_of(&self, tenant: &str) -> [usize; 4] {
        let share = self.share_of(tenant).unwrap();
        [
            &share.revoke,
            &share.admin,
            &share.in_flight,
            &self.tenants_in_flight,
        ]
        .map(|places| places.given.load(Ordering::SeqCst))
    }

    /// Tests: how many places of the tenants' total are in use, and how many of the global cap
    /// are free.
    #[cfg(test)]
    pub(crate) fn main_places(&self) -> (usize, usize) {
        let free = self.in_flight.as_ref().unwrap().available_permits();
        (self.tenants_in_flight.in_use(), free)
    }

    /// Tests: every place of the global cap, held while the returned value lives.
    #[cfg(test)]
    pub(crate) fn take_global_cap(&self) -> tokio::sync::OwnedSemaphorePermit {
        let cap = Arc::clone(self.in_flight.as_ref().unwrap());
        let free = u32::try_from(cap.available_permits()).unwrap();
        cap.try_acquire_many_owned(free).unwrap()
    }

    /// Tests: every place of the tenants' total that is free, held while the returned value lives.
    #[cfg(test)]
    pub(crate) fn take_tenants_total(&self) -> Vec<Held> {
        std::iter::from_fn(|| self.tenants_in_flight.try_take()).collect()
    }

    /// Tests: the size of the share a tenant served before its own share is set gets.
    #[cfg(test)]
    pub(crate) fn default_share(&self) -> usize {
        self.default_share.load(Ordering::Acquire)
    }

    /// Tests: take places of `tenant`'s main share (and of the tenants' total) until one is
    /// refused; the places stay held while the returned value lives.
    #[cfg(test)]
    pub(crate) fn take_all_of(&self, tenant: &str) -> Vec<(Option<Held>, Held)> {
        let mut held = Vec::new();
        let path = format!("/t/{tenant}/token");
        while let ShareTake::Held(own, total) = self.take_share(&path, true, false) {
            held.push((own, total));
        }
        held
    }

    /// Tests: the size of `tenant`'s main share, and the share itself.
    #[cfg(test)]
    pub(crate) fn share_size(&self, tenant: &str) -> Option<(usize, Arc<TenantShare>)> {
        let share = self.share_of(tenant)?;
        Some((share.in_flight.size_now(), share))
    }

    /// Whether a request on `path` would take a place of a tenant's share: the share as
    /// [`take_share`](Self::take_share) finds it, without taking or making one.
    #[cfg(test)]
    fn has_share(&self, path: &str) -> bool {
        crate::tenancy::routes::split(path)
            .is_some_and(|(segment, _)| self.share_of(segment).is_some())
    }

    /// The names of the served tenants that have a share.
    #[cfg(test)]
    pub(crate) fn tenants_with_shares(&self) -> Vec<String> {
        self.shares
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|(_, s)| s.served.load(Ordering::Acquire))
            .map(|(n, _)| n.clone())
            .collect()
    }

    /// The places of the in-flight cap all tenants may hold together.
    pub(crate) fn tenants_in_flight_total(&self) -> usize {
        self.tenants_in_flight.lock().0
    }

    /// Drop the tables of each other tenant that `keep` does not name: a tenant removed or
    /// disabled at a tenants reload. A tenant served again later starts with new tables.
    pub(crate) fn retain_tenants(&self, keep: &dyn Fn(&str) -> bool) {
        self.tenant_tables
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|name, _| keep(name));
    }

    /// The names of the other tenants that have tables.
    #[cfg(test)]
    pub(crate) fn tenants_with_tables(&self) -> Vec<String> {
        self.tenant_tables
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .keys()
            .cloned()
            .collect()
    }

    /// Count one `/mcp/{server}` request of the run `chain_id` in `tables` (its tenant's,
    /// [`Self::tables_of`]). `Err` carries the seconds until the run may retry.
    pub(crate) fn admit_mcp(&self, tables: &RateTables, chain_id: &str) -> Result<(), u64> {
        let Some(limiter) = &tables.mcp else {
            return Ok(());
        };
        match limiter.admit(chain_id, Instant::now()) {
            Verdict::Admit => Ok(()),
            refused => {
                let retry = self.refused(RateLimitedBy::Mcp, &refused, tables.tenant());
                if refused.first() {
                    tracing::warn!(
                        limit = "mcp_requests_per_minute",
                        chain_id,
                        retry_after_seconds = retry,
                        "rate limit reached; further requests of this run are refused until \
                         the minute ends"
                    );
                }
                Err(retry)
            }
        }
    }

    /// Count one message an upstream sent on its own that the proxy is about to record for
    /// the run `chain_id`, against `[limits] upstream_messages_per_minute` of that run and
    /// upstream `server` in `tables` (its tenant's), at `now`. Over it (or with the table full
    /// of other runs inside their minute) the message is to be withheld; `first` is set once
    /// per run, upstream and minute, for its one record and log line. Off (0), every message
    /// is recorded.
    pub(crate) fn admit_upstream_message(
        &self,
        tables: &RateTables,
        chain_id: &str,
        server: &str,
        now: Instant,
    ) -> MessageBudget {
        let Some(limiter) = &tables.upstream_messages else {
            return MessageBudget::Record;
        };
        // A server name holds no `\n` (`names::check_server_name`), so the key is one pair.
        match limiter.admit(&format!("{chain_id}\n{server}"), now) {
            Verdict::Admit => MessageBudget::Record,
            refused => MessageBudget::Withhold {
                first: refused.first(),
            },
        }
    }

    /// Count one AuthZEN action search of the run `chain_id` (the chain's root lease), once the
    /// caller has authenticated and before any candidate is evaluated (SR-117).
    ///
    /// # Errors
    ///
    /// `429` `rate_limited` with `Retry-After` when the run is over
    /// `authzen_search_requests_per_minute`.
    pub(crate) fn admit_search(
        &self,
        tenant: &attenuo_core::TenantId,
        chain_id: &str,
    ) -> Result<(), ApiError> {
        let tables = self.tables_or_refuse(tenant)?;
        let Some(limiter) = &tables.authzen_search else {
            return Ok(());
        };
        match limiter.admit(chain_id, Instant::now()) {
            Verdict::Admit => Ok(()),
            refused => {
                let retry = self.refused(RateLimitedBy::AuthzenSearch, &refused, tables.tenant());
                if refused.first() {
                    tracing::warn!(
                        limit = "authzen_search_requests_per_minute",
                        chain_id,
                        retry_after_seconds = retry,
                        "rate limit reached; further action searches of this run are refused \
                         until the minute ends"
                    );
                }
                Err(rate_limited(
                    "too many action searches for this run; retry later",
                    retry,
                ))
            }
        }
    }

    /// Count one `reload` that `tenant` asked for itself, at `now`, once its caller was let in as
    /// an admin of the tenant and before any lock is waited for and any file is read: the
    /// reload reads the tenant's files or keys and writes in the store every tenant shares, and
    /// a tenants reload waits for a policy reload that is under way. One count of each route for
    /// the tenant, whoever of its admins asks; a refused request does not count, so the tenant
    /// waits at most until the minute ends.
    ///
    /// # Errors
    ///
    /// `429` `rate_limited` with `Retry-After` when the tenant is over
    /// `tenant_reloads_per_minute` with this route.
    pub(crate) fn admit_reload(
        &self,
        tenant: &attenuo_core::TenantId,
        reload: TenantReload,
        now: Instant,
    ) -> Result<(), ApiError> {
        let tables = self.tables_or_refuse(tenant)?;
        let (limiter, what) = match reload {
            TenantReload::Keys => (&tables.keys_reload, "keys"),
            TenantReload::Policies => (&tables.policies_reload, "policy"),
        };
        let Some(limiter) = limiter else {
            return Ok(());
        };
        match limiter.admit(tenant.as_str(), now) {
            Verdict::Admit => Ok(()),
            refused => {
                let by = RateLimitedBy::TenantReload;
                let retry = self.refused(by, &refused, tables.tenant());
                if refused.first() {
                    tracing::warn!(
                        limit = "tenant_reloads_per_minute",
                        tenant = tenant.as_str(),
                        reload = what,
                        retry_after_seconds = retry,
                        "rate limit reached; further reloads of this kind by this tenant are \
                         refused until the minute ends"
                    );
                }
                Err(rate_limited(
                    &format!("too many {what} reloads for this tenant; retry later"),
                    retry,
                ))
            }
        }
    }

    /// Count one `POST /token` request of the authenticated agent `agent`, and mark the
    /// request as authenticated so the peer limit does not count it ([`token_peer_limit`]).
    ///
    /// # Errors
    ///
    /// `429` `rate_limited` with `Retry-After` when the agent is over
    /// `token_requests_per_minute`.
    pub(crate) fn admit_agent(
        &self,
        mark: Option<&CallerMark>,
        tenant: &attenuo_core::TenantId,
        agent: &str,
    ) -> Result<(), ApiError> {
        if let Some(mark) = mark {
            mark.set_authenticated();
        }
        let tables = self.tables_or_refuse(tenant)?;
        let Some(limiter) = &tables.token else {
            return Ok(());
        };
        match limiter.admit(&agent_key(tenant, agent), Instant::now()) {
            Verdict::Admit => Ok(()),
            refused => Err(self.agent_refused(&refused, agent, tables.tenant())),
        }
    }

    /// [`admit_agent`](Self::admit_agent) for a workload of a `[[wag_issuers]]` entry of the
    /// default tenant, counted in `table`, the entry's own (`None` when
    /// `token_requests_per_minute` is 0), not in the `[[agents]]` table: so the workloads of
    /// one entry, however many, cannot take the places of agents or of another entry's
    /// workloads. Marks the request as authenticated.
    ///
    /// # Errors
    ///
    /// `429` `rate_limited` with `Retry-After` when the workload is over
    /// `token_requests_per_minute`, or when it is new and the entry's table is full.
    pub(crate) fn admit_workload(
        &self,
        mark: Option<&CallerMark>,
        table: Option<&RateLimiter>,
        workload: &str,
    ) -> Result<(), ApiError> {
        if let Some(mark) = mark {
            mark.set_authenticated();
        }
        let Some(limiter) = table else {
            return Ok(());
        };
        match limiter.admit(workload, Instant::now()) {
            Verdict::Admit => Ok(()),
            refused => Err(self.agent_refused(&refused, workload, None)),
        }
    }

    /// [`admit_workload`](Self::admit_workload) without counting: refuse a workload that is
    /// over `token_requests_per_minute`, or new while its entry's table is full, and mark the
    /// request as authenticated. For a WAG request, before its entry's own `requests_per_minute`
    /// is counted: a workload that will be refused anyway must not use up the entry's minute
    /// for every other workload of the entry.
    ///
    /// # Errors
    ///
    /// As [`admit_workload`](Self::admit_workload).
    pub(crate) fn check_workload(
        &self,
        mark: Option<&CallerMark>,
        table: Option<&RateLimiter>,
        workload: &str,
    ) -> Result<(), ApiError> {
        if let Some(mark) = mark {
            mark.set_authenticated();
        }
        let Some(limiter) = table else {
            return Ok(());
        };
        match limiter.check(workload, Instant::now()) {
            Verdict::Admit => Ok(()),
            refused => Err(self.agent_refused(&refused, workload, None)),
        }
    }

    /// [`admit_agent`](Self::admit_agent) without counting: refuse the authenticated agent
    /// `agent` when it is over `token_requests_per_minute`, and mark the request as
    /// authenticated. For a request whose credential is used up when it is accepted (a client
    /// assertion): it runs before that credential is recorded, so an agent over its limit
    /// writes nothing to the replay store and can send the same assertion again after
    /// `Retry-After` (SR-108). The request is counted by `admit_agent` afterwards.
    ///
    /// # Errors
    ///
    /// As [`admit_agent`](Self::admit_agent).
    pub(crate) fn check_agent(
        &self,
        mark: Option<&CallerMark>,
        tenant: &attenuo_core::TenantId,
        agent: &str,
    ) -> Result<(), ApiError> {
        if let Some(mark) = mark {
            mark.set_authenticated();
        }
        let tables = self.tables_or_refuse(tenant)?;
        let Some(limiter) = &tables.token else {
            return Ok(());
        };
        match limiter.check(&agent_key(tenant, agent), Instant::now()) {
            Verdict::Admit => Ok(()),
            refused => Err(self.agent_refused(&refused, agent, tables.tenant())),
        }
    }

    /// The `429` of an agent over `token_requests_per_minute`, counted in the metrics and
    /// logged on its first refusal in the minute.
    fn agent_refused(&self, refused: &Verdict, agent: &str, tenant: Option<&str>) -> ApiError {
        let retry = self.refused(RateLimitedBy::Token, refused, tenant);
        if refused.first() {
            tracing::warn!(
                limit = "token_requests_per_minute",
                agent,
                retry_after_seconds = retry,
                "rate limit reached; further token requests of this agent are refused until \
                 the minute ends"
            );
        }
        rate_limited("too many token requests for this agent; retry later", retry)
    }

    /// Before an admin bearer is checked, for a request from `peer` (a key of
    /// [`crate::failed_auth::request_peer`]) at `now`: a peer that has used up its failed
    /// sign-ins of the minute (`admin_failed_auth_per_minute`) is refused at once, whatever
    /// token it sends, so that a right guess past the limit is not told apart from a wrong
    /// one. A peer that is not in the table when the table is full goes on: a request that signs
    /// in never enters the table, so refusing it would refuse every operator during a flood
    /// from many addresses; one that then fails is refused as one over the limit
    /// ([`Self::admin_failed`]).
    ///
    /// # Errors
    ///
    /// `429` `admin_auth_rate_limited` with `Retry-After`.
    pub(crate) fn admin_gate(&self, peer: &str, now: Instant) -> Result<AdminGate, ApiError> {
        let Some(limiter) = &self.admin_peer else {
            return Ok(AdminGate(None));
        };
        match limiter.peek(peer, now) {
            Verdict::Admit => Ok(AdminGate(None)),
            full @ Verdict::Full { .. } => Ok(AdminGate(Some(full))),
            limited => {
                let retry = self.refused(RateLimitedBy::AdminFailedAuth, &limited, None);
                tracing::debug!("admin request refused: the peer is over its failed sign-ins");
                Err(admin_refusal(retry))
            }
        }
    }

    /// An admin sign-in from `peer` failed for `reason`: count and log it
    /// ([`crate::failed_auth::FailedAuthLog::admin`]) and, unless the request sent no bearer,
    /// count it against the peer. `Some` is the answer to send in place of the refusal: the
    /// `429` of a request that came in on a full table ([`Self::admin_gate`]).
    pub(crate) fn admin_failed(
        &self,
        gate: &AdminGate,
        reason: crate::metrics::AdminAuthFailure,
        peer: &str,
        now: Instant,
    ) -> Option<ApiError> {
        self.failed_log.admin(reason, peer, now);
        if reason == crate::metrics::AdminAuthFailure::Missing {
            return None;
        }
        let limiter = self.admin_peer.as_ref()?;
        if let Some(full) = &gate.0 {
            let retry = self.refused(RateLimitedBy::AdminFailedAuth, full, None);
            return Some(admin_refusal(retry));
        }
        // Not counted when the table filled up meanwhile: the next request from this peer
        // finds it full and is refused if it fails again.
        if limiter.admit(peer, now) == Verdict::Admit && limiter.peek(peer, now) != Verdict::Admit {
            tracing::warn!(
                limit = "admin_failed_auth_per_minute",
                peer,
                "a peer used up its failed admin sign-ins; its admin requests are refused until \
                 the minute ends"
            );
        }
        None
    }

    /// Count a refusal in the metrics, and in `tenant`'s when it names a served tenant;
    /// returns its `Retry-After` in seconds.
    fn refused(&self, by: RateLimitedBy, verdict: &Verdict, tenant: Option<&str>) -> u64 {
        let (retry, cause) = match verdict {
            Verdict::Admit => (Duration::ZERO, RateLimitCause::Limit),
            Verdict::Limited { retry_after, .. } => (*retry_after, RateLimitCause::Limit),
            Verdict::Full { retry_after } => {
                let now = Instant::now();
                let mut last = self
                    .full_logged
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if last.is_none_or(|t| now.duration_since(t) >= FULL_LOG_INTERVAL) {
                    *last = Some(now);
                    tracing::warn!(
                        limit = by.label(),
                        "rate limit table full of callers inside their minute; new callers are \
                         refused until one ends (raise [limits] rate_limit_max_keys)"
                    );
                }
                (*retry_after, RateLimitCause::TableFull)
            }
        };
        self.metrics.rate_limited(by, cause);
        if let Some(tenant) = tenant {
            self.metrics.tenant_rate_limited(tenant, by, cause);
        }
        retry_seconds(retry)
    }
}

/// What [`Limits::admin_gate`] found for a peer: `Some` holds the verdict of a peer that is
/// not in the full table, to be refused if its sign-in fails.
#[derive(Debug)]
pub(crate) struct AdminGate(Option<Verdict>);

/// The `429` of an admin request from a peer over its failed sign-ins: one answer whether the
/// peer was refused up front or after it failed on a full table, and the same for every
/// token, so it tells nothing of the token sent.
fn admin_refusal(retry: u64) -> ApiError {
    ApiError::new(
        StatusCode::TOO_MANY_REQUESTS,
        RATE_LIMITED,
        "too many failed admin sign-ins from this address; retry later",
    )
    .with_description("admin_auth_rate_limited")
    .with_retry_after(retry)
}

/// Whole seconds to wait, rounded up, at least 1.
pub(crate) fn retry_seconds(d: Duration) -> u64 {
    let secs = d.as_secs() + u64::from(d.subsec_nanos() > 0);
    secs.max(1)
}

/// The `429` of a rate-limited REST request.
pub(crate) fn rate_limited(detail: &str, retry: u64) -> ApiError {
    ApiError::new(StatusCode::TOO_MANY_REQUESTS, RATE_LIMITED, detail)
        .with_description(RATE_LIMITED)
        .with_retry_after(retry)
}

// ---------------------------------------------------------------------------------------------
// The rate limiter
// ---------------------------------------------------------------------------------------------

/// What [`RateLimiter::admit`] decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Counted and let through.
    Admit,
    /// The key is over its limit for `retry_after`. `first` is set on the first refusal of
    /// the key in its window, for a single log line.
    Limited { retry_after: Duration, first: bool },
    /// The key is new and every tracked key is inside its window: refused for `retry_after`,
    /// until the oldest window ends.
    Full { retry_after: Duration },
}

impl Verdict {
    fn first(&self) -> bool {
        matches!(self, Verdict::Limited { first: true, .. })
    }
}

/// What [`Limits::admit_upstream_message`] says of one message an upstream sent on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MessageBudget {
    /// Record it (and relay it once recorded).
    Record,
    /// Withhold it: the run's budget for the upstream is used up for the minute. `first` is set
    /// on the first message withheld in the window.
    Withhold {
        /// The first message withheld in this run's and upstream's minute.
        first: bool,
    },
}

/// The whole seconds to wait of a refusal, or `None` for [`Verdict::Admit`]: for a limiter
/// used outside [`Limits`], which counts no metric.
pub(crate) fn refused_after(v: Verdict) -> Option<u64> {
    match v {
        Verdict::Admit => None,
        Verdict::Limited { retry_after, .. } | Verdict::Full { retry_after } => {
            Some(retry_seconds(retry_after))
        }
    }
}

/// A fixed-window counter per key, with at most `max_keys` keys (see the module docs).
pub(crate) struct RateLimiter {
    limit: u64,
    window: Duration,
    /// Set again when a tenant's `rate_limit_max_keys` changes ([`RateTables::set_max_keys`]).
    max_keys: std::sync::atomic::AtomicUsize,
    table: Mutex<Table>,
}

#[derive(Default)]
struct Table {
    slots: HashMap<String, Slot>,
    /// No slot's window ends before this (a lower bound; `None` when there are no slots).
    next_end: Option<Instant>,
}

struct Slot {
    start: Instant,
    count: u64,
    warned: bool,
}

impl RateLimiter {
    /// `limit` requests per `window` per key (both at least 1), at most `max_keys` keys.
    pub(crate) fn new(limit: u64, window: Duration, max_keys: usize) -> Self {
        Self {
            limit: limit.max(1),
            window: window.max(Duration::from_millis(1)),
            max_keys: std::sync::atomic::AtomicUsize::new(max_keys.max(1)),
            table: Mutex::new(Table::default()),
        }
    }

    fn max_keys(&self) -> usize {
        self.max_keys.load(Ordering::Acquire)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Table> {
        // A panic while the table was held leaves counts that are still counts.
        self.table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Count one request of `key` at `now` if it is under its limit.
    pub(crate) fn admit(&self, key: &str, now: Instant) -> Verdict {
        let window = self.window;
        let mut t = self.lock();
        if let Some(slot) = t.slots.get_mut(key) {
            if now >= slot.start + window {
                *slot = Slot {
                    start: now,
                    count: 0,
                    warned: false,
                };
            }
            if slot.count < self.limit {
                slot.count += 1;
                return Verdict::Admit;
            }
            let first = !slot.warned;
            slot.warned = true;
            return Verdict::Limited {
                retry_after: (slot.start + window).saturating_duration_since(now),
                first,
            };
        }
        if t.slots.len() >= self.max_keys() {
            t.drop_ended(now, window);
            if t.slots.len() >= self.max_keys() {
                let end = t.next_end.unwrap_or(now + window);
                return Verdict::Full {
                    retry_after: end.saturating_duration_since(now),
                };
            }
        }
        t.slots.insert(
            key.to_owned(),
            Slot {
                start: now,
                count: 1,
                warned: false,
            },
        );
        let end = now + window;
        t.next_end = Some(t.next_end.map_or(end, |e| e.min(end)));
        // `limit` is at least 1, so a new key's first request is always under it.
        Verdict::Admit
    }

    /// What [`admit`](Self::admit) would answer for `key` at `now`, without counting:
    /// `Limited` (never `first`) when the key is over its limit, `Full` when it is new and
    /// the table is full of keys inside their window.
    pub(crate) fn peek(&self, key: &str, now: Instant) -> Verdict {
        let window = self.window;
        let mut t = self.lock();
        if let Some(slot) = t.slots.get(key) {
            let end = slot.start + window;
            if now < end && slot.count >= self.limit {
                return Verdict::Limited {
                    retry_after: end.saturating_duration_since(now),
                    first: false,
                };
            }
            return Verdict::Admit;
        }
        if t.slots.len() >= self.max_keys() {
            t.drop_ended(now, window);
            if t.slots.len() >= self.max_keys() {
                let end = t.next_end.unwrap_or(now + window);
                return Verdict::Full {
                    retry_after: end.saturating_duration_since(now),
                };
            }
        }
        Verdict::Admit
    }

    /// [`peek`](Self::peek), except that a refusal of a key over its limit is remembered as
    /// [`admit`](Self::admit) remembers it: `first` is set on the key's first refusal in its
    /// window, whichever of the two made it. Counts nothing.
    pub(crate) fn check(&self, key: &str, now: Instant) -> Verdict {
        let window = self.window;
        {
            let mut t = self.lock();
            if let Some(slot) = t.slots.get_mut(key) {
                let end = slot.start + window;
                if now < end && slot.count >= self.limit {
                    let first = !slot.warned;
                    slot.warned = true;
                    return Verdict::Limited {
                        retry_after: end.saturating_duration_since(now),
                        first,
                    };
                }
                return Verdict::Admit;
            }
        }
        self.peek(key, now)
    }

    /// How many keys are tracked.
    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.lock().slots.len()
    }
}

impl Table {
    /// Drop every slot whose window has ended (they hold no count that still matters), when
    /// one may have; recompute `next_end`.
    fn drop_ended(&mut self, now: Instant, window: Duration) {
        if self.next_end.is_some_and(|end| now < end) {
            return;
        }
        self.slots.retain(|_, s| now < s.start + window);
        self.next_end = self.slots.values().map(|s| s.start + window).min();
    }
}

// ---------------------------------------------------------------------------------------------
// Middleware
// ---------------------------------------------------------------------------------------------

/// The route templates of the MCP proxy: the default tenant's and a named tenant's.
pub(crate) const MCP_ROUTES: &[&str] = &["/mcp/{server}", "/t/{tenant}/mcp/{server}"];

/// Is this a proxy route? Its refusals use the JSON-RPC shape and it has no handler deadline.
///
/// Decided from the route the request matched, not from a path prefix, so a tenant's
/// `/t/{tenant}/mcp/{server}` is the proxy too, and a `/t/{tenant}/...` path that matched only
/// the catch-all (answered `404 tenant_unknown`) is not. A request that matched no route at all
/// falls back to the `/mcp/` prefix, as before.
pub(crate) fn is_mcp_route(req: &Request) -> bool {
    match req.extensions().get::<axum::extract::MatchedPath>() {
        Some(matched) => MCP_ROUTES.contains(&matched.as_str()),
        None => req.uri().path().starts_with("/mcp/"),
    }
}

/// The route templates that revoke leases inside a tenant, as the listeners mount them
/// (`crate::tenancy::admin_routes`).
pub(crate) const TENANT_REVOKE_ROUTES: &[&str] = &[
    "/t/{tenant}/admin/leases/revoke",
    "/t/{tenant}/admin/leases/{lease_id}/revoke",
];

/// Whether `req` matched a route that revokes leases inside a tenant. Decided from the route,
/// as [`is_mcp_route`], never from a path prefix: a request that matched another route or none
/// is not one.
pub(crate) fn is_tenant_revoke(req: &Request) -> bool {
    req.extensions()
        .get::<axum::extract::MatchedPath>()
        .is_some_and(|matched| TENANT_REVOKE_ROUTES.contains(&matched.as_str()))
}

/// Liveness, readiness and leadership, which the in-flight cap never refuses.
fn is_probe(path: &str) -> bool {
    matches!(path, "/healthz" | "/readyz" | "/leaderz")
}

/// A `503` with `Retry-After: 1` in the route's shape: JSON-RPC `-32006` on `/mcp/{server}`,
/// the REST error shape elsewhere.
pub(crate) fn unavailable(mcp: bool, description: &'static str, detail: &str) -> Response {
    if mcp {
        let body = attenuo_proxy::jsonrpc::attenuo_error(
            serde_json::Value::Null,
            attenuo_proxy::jsonrpc::CODE_UNAVAILABLE,
            description,
            format!("attenuo: temporarily unavailable: {description}"),
            Some(serde_json::json!({ "reason": description })),
        );
        let mut resp = (StatusCode::SERVICE_UNAVAILABLE, axum::Json(body)).into_response();
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        return resp;
    }
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        detail,
    )
    .with_description(description)
    .with_retry_after(1)
    .into_response()
}

/// The state of [`shed`].
#[derive(Clone)]
pub(crate) struct Shed {
    pub(crate) limits: Arc<Limits>,
    /// Whether this listener serves the tenants' admin routes. When it does not, a path of one
    /// is an unknown path, and counts as any other path of the tenant.
    pub(crate) tenant_admin: bool,
}

/// Middleware: the in-flight cap of the main listener (`[limits] max_in_flight`, see the module
/// docs). What it takes is held until the answer starts and the request's blocking work is over
/// ([`crate::place`]).
pub(crate) async fn shed(
    State(Shed {
        limits,
        tenant_admin,
    }): State<Shed>,
    req: Request,
    next: Next,
) -> Response {
    if is_probe(req.uri().path()) {
        return next.run(req).await;
    }
    // The tenant's share first (with tenancy on, under a served tenant's prefix), then the
    // tenants' total, so that a tenant at its share, or tenants at their total, take nothing
    // of the global cap.
    let revoke = is_tenant_revoke(&req);
    let share = match limits.take_share(req.uri().path(), tenant_admin, revoke) {
        ShareTake::None => None,
        ShareTake::Held(own, total) => Some((own, total)),
        ShareTake::Refused(tenant, total) => {
            let why = if total {
                "the tenants together hold what they may of max_in_flight"
            } else {
                "the tenant's share of max_in_flight is running"
            };
            return limits.refuse_of(&tenant, why, &req);
        }
    };
    let permit = match &limits.in_flight {
        None => None,
        Some(permits) => match permits.clone().try_acquire_owned() {
            Ok(permit) => Some(permit),
            Err(_) => {
                limits.metrics.request_shed();
                tracing::debug!("request refused: max_in_flight requests already running");
                return overloaded(&req);
            }
        },
    };
    crate::place::holding((share, permit), next.run(req)).await
}

/// Middleware of the tenants' admin routes on a listener without [`shed`] (`[admin] listen` and
/// the console): a place of the tenant's admin share, the one the main listener takes for these
/// routes, and none of the tenants' total or of the global cap. A revoke passes without one: it
/// takes its place once the caller is let in ([`revoke_place`]).
pub(crate) async fn admin_place(
    State(limits): State<Arc<Limits>>,
    req: Request,
    next: Next,
) -> Response {
    if is_tenant_revoke(&req) {
        return next.run(req).await;
    }
    let taken = crate::tenancy::routes::split(req.uri().path()).and_then(|(segment, _)| {
        limits.with_share(segment, |share| {
            share.admin.try_take().ok_or_else(|| segment.to_owned())
        })
    });
    let place = match taken {
        None => None,
        Some(Ok(place)) => Some(place),
        Some(Err(tenant)) => {
            return limits.refuse_of(&tenant, "the tenant's admin share is in use", &req);
        }
    };
    crate::place::holding(place, next.run(req)).await
}

/// Middleware of the two revoke handlers of a tenant, on every router of the tenants' admin
/// handlers and inside its admin gate, so a request the gate refuses never gets here: one of
/// the places kept for the tenant's revokes, else one of its admin share, held until the
/// handler and its blocking work are over ([`crate::place`]).
///
/// The tenant is the one the dispatch resolved ([`crate::tenant::RoutedTenant`]); the path is
/// the unprefixed one by now. A request whose tenant is no longer served goes on without a
/// place, as in [`admin_place`].
pub(crate) async fn revoke_place(
    State(limits): State<Arc<Limits>>,
    req: Request,
    next: Next,
) -> Response {
    let tenant = req
        .extensions()
        .get::<crate::tenant::RoutedTenant>()
        .map(|routed| routed.0.id().clone());
    let taken = tenant.as_ref().and_then(|tenant| {
        limits.with_share(tenant.as_str(), |share| {
            share
                .revoke
                .try_take()
                .or_else(|| share.admin.try_take())
                .ok_or(tenant)
        })
    });
    let place = match taken {
        None => None,
        Some(Ok(place)) => Some(place),
        Some(Err(tenant)) => {
            let why = "the places kept for the tenant's revokes and its admin share are in use";
            return limits.refuse_of(tenant.as_str(), why, &req);
        }
    };
    crate::place::holding(place, next.run(req)).await
}

/// The answer of a request the in-flight cap refuses: the same for a tenant's share and the
/// global cap, so it tells nothing of who else is running.
fn overloaded(req: &Request) -> Response {
    unavailable(is_mcp_route(req), OVERLOADED, OVERLOADED_DETAIL)
}

/// Whether `req` is an admin route: `/admin/*`, or a tenant's `/t/{tenant}/admin/*` (plan
/// PR 10), by the path as sent.
pub(crate) fn is_admin_route(req: &Request) -> bool {
    let path = req.uri().path();
    path.starts_with("/admin/")
        || crate::tenancy::routes::split(path)
            .is_some_and(|(_, inner)| path.starts_with("/t/") && inner.starts_with("/admin/"))
}

/// Middleware: the request body deadline on every route, and the handler deadline on every
/// route but the proxy ([`is_mcp_route`]) and `/admin/*` (see the module docs).
pub(crate) async fn deadlines(
    State(limits): State<Arc<Limits>>,
    req: Request,
    next: Next,
) -> Response {
    let bounded = !is_mcp_route(&req) && !is_admin_route(&req);
    let (mut parts, body) = req.into_parts();
    let body = if body.is_end_stream() {
        body
    } else {
        let body = Deadlined::new(body, limits.body_timeout, limits.metrics.clone());
        parts.extensions.insert(body.deadline.clone());
        Body::new(body)
    };
    let req = Request::from_parts(parts, body);
    // A place to keep what the request takes later ([`crate::place::keep`]), on a listener
    // without an in-flight cap too.
    let answer = crate::place::holding((), next.run(req));
    if !bounded {
        return answer.await;
    }
    match tokio::time::timeout(limits.request_timeout, answer).await {
        Ok(resp) => resp,
        Err(_) => {
            limits.metrics.request_timed_out(TimeoutKind::Handler);
            // At the callers' pace (a slow body is enough): a warn line a minute, with the
            // count left out, and the rest at debug; the metric counts each.
            static LOG: attenuo_core::log_limit::LogLimit =
                attenuo_core::log_limit::LogLimit::new(Duration::from_secs(60));
            let timeout_seconds = limits.request_timeout.as_secs();
            match LOG.allow("request_timeout") {
                Some(suppressed) => tracing::warn!(
                    timeout_seconds,
                    suppressed,
                    "request abandoned: no answer within [limits] request_timeout_seconds"
                ),
                None => tracing::debug!(
                    timeout_seconds,
                    "request abandoned: no answer within [limits] request_timeout_seconds"
                ),
            }
            unavailable(
                false,
                REQUEST_TIMEOUT,
                "the request took too long to answer; retry later",
            )
        }
    }
}

/// The error a body past `request_body_timeout_seconds` fails with.
#[derive(Debug)]
pub(crate) struct BodyTimedOut;

impl std::fmt::Display for BodyTimedOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the request body did not arrive within [limits] request_body_timeout_seconds")
    }
}

impl std::error::Error for BodyTimedOut {}

/// Is `err`, or an error it wraps, [`BodyTimedOut`]?
pub(crate) fn is_body_timeout(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut cur = Some(err);
    while let Some(e) = cur {
        if e.is::<BodyTimedOut>() {
            return true;
        }
        cur = e.source();
    }
    false
}

/// Until when the body of a request must have arrived. It is among the extensions of the request, for
/// a handler that makes the body wait: that time is not the body's.
#[derive(Clone)]
pub(crate) struct BodyDeadline(Arc<Mutex<tokio::time::Instant>>);

impl BodyDeadline {
    fn now(&self) -> tokio::time::Instant {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The body has all of `time` again from now on. The request timeout still bounds the whole.
    pub(crate) fn begin_again(&self, time: Duration) {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            tokio::time::Instant::now() + time;
    }
}

/// A request body that fails with [`BodyTimedOut`] once its deadline is over.
struct Deadlined {
    inner: Body,
    /// It is set again when it fires before the deadline, which can have moved.
    timer: Pin<Box<tokio::time::Sleep>>,
    deadline: BodyDeadline,
    metrics: Arc<Metrics>,
    fired: bool,
}

impl Deadlined {
    fn new(inner: Body, time: Duration, metrics: Arc<Metrics>) -> Self {
        let deadline = tokio::time::Instant::now() + time;
        Self {
            inner,
            timer: Box::pin(tokio::time::sleep_until(deadline)),
            deadline: BodyDeadline(Arc::new(Mutex::new(deadline))),
            metrics,
            fired: false,
        }
    }
}

impl http_body::Body for Deadlined {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        while !self.fired && self.timer.as_mut().poll(cx).is_ready() {
            let deadline = self.deadline.now();
            if deadline > self.timer.deadline() {
                self.timer.as_mut().reset(deadline);
            } else {
                self.fired = true;
                self.metrics.request_timed_out(TimeoutKind::Body);
                tracing::debug!("request body not read in time");
            }
        }
        if self.fired {
            return Poll::Ready(Some(Err(axum::Error::new(BodyTimedOut))));
        }
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        !self.fired && self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// What [`token_peer_limit`] and the `POST /token` handler tell each other about a request.
/// The handler sets it once it has authenticated an agent ([`Limits::admit_agent`],
/// [`Limits::check_agent`]), so that the request is not counted against its peer address, and
/// reads whether the request came in on a full peer table ([`Self::on_full_table`]).
#[derive(Debug, Clone, Default)]
pub(crate) struct CallerMark {
    authenticated: Arc<AtomicBool>,
    on_full_table: bool,
    certificate_only: bool,
}

impl CallerMark {
    /// The request authenticated an agent.
    fn set_authenticated(&self) {
        self.authenticated.store(true, Ordering::Release);
    }

    fn authenticated(&self) -> bool {
        self.authenticated.load(Ordering::Acquire)
    }

    /// The peer is not in the per-peer table and the table is full (SR-109): the request runs
    /// only so that it may authenticate an agent, and is refused `429` afterwards if it does
    /// not. The handler refuses it at once, before any work, unless it carries client
    /// credentials and no actor token ([`refuse_on_full_table`]).
    pub(crate) fn on_full_table(&self) -> bool {
        self.on_full_table
    }

    /// The request came in on the forwarding listener with a forwarded certificate while the
    /// listener's bucket is over its limit: it runs only so that the certificate may
    /// authenticate an agent, and is refused `429` afterwards if it does not. The handler
    /// refuses it at once unless the certificate and a client id are its only credentials
    /// ([`refuse_unless_certificate_only`]).
    pub(crate) fn certificate_only(&self) -> bool {
        self.certificate_only
    }
}

/// The `429` of a request refused by the per-peer limit, up front or after it authenticated no
/// agent: one answer for both, so a request on a full table learns nothing more than one
/// refused before it ran.
fn peer_refusal(retry: u64) -> ApiError {
    rate_limited(
        "too many unauthenticated token requests from this address; retry later",
        retry,
    )
}

/// For the `POST /token` handler, before any work: on a full peer table
/// ([`CallerMark::on_full_table`]) a request goes on only when it carries client credentials
/// (`has_client_credentials`: a secret or a client assertion) and no actor token
/// (`has_actor_token`). Client authentication costs a digest compare or one signature
/// verification against keys in the config; an actor token may need a JWKS fetch from its
/// issuer, and a request with no credential would go on to work that does not authenticate an
/// agent at all, so neither is opened (SR-109). The refusal returned here is replaced by
/// [`token_peer_limit`] with the counted one.
///
/// # Errors
///
/// `429` `rate_limited`.
pub(crate) fn refuse_on_full_table(
    mark: Option<&CallerMark>,
    has_client_credentials: bool,
    has_actor_token: bool,
) -> Result<(), ApiError> {
    if mark.is_some_and(CallerMark::on_full_table) && (!has_client_credentials || has_actor_token) {
        return Err(peer_refusal(1));
    }
    Ok(())
}

/// For the `POST /token` handler, before any work: a request marked
/// [`CallerMark::certificate_only`] goes on only when its credentials are a client id and the
/// forwarded certificate (`certificate_only`): no secret, no client assertion, no Basic
/// credentials and no actor token. A secret or an assertion could be guessed, and an actor
/// token may need a JWKS fetch; a certificate's key was proven to the proxy. The refusal
/// returned here is replaced by [`token_peer_limit`] with the counted one.
///
/// # Errors
///
/// `429` `rate_limited`.
pub(crate) fn refuse_unless_certificate_only(
    mark: Option<&CallerMark>,
    certificate_only: bool,
) -> Result<(), ApiError> {
    if mark.is_some_and(CallerMark::certificate_only) && !certificate_only {
        return Err(peer_refusal(1));
    }
    Ok(())
}

/// The key of `agent` of `tenant` in the `token_requests_per_minute` table: the agent id alone
/// for the default tenant, as before tenancy, and the tenant's name, a NUL and the agent id
/// for any other (plan PR 8), so tenants that name an agent alike have buckets of their own.
/// A tenant name holds no NUL; a default tenant's key could equal a tenant's only if the
/// platform's own config named an agent id that starts with a tenant name and a NUL.
pub(crate) fn agent_key<'a>(
    tenant: &attenuo_core::TenantId,
    agent: &'a str,
) -> std::borrow::Cow<'a, str> {
    if tenant.is_default() {
        std::borrow::Cow::Borrowed(agent)
    } else {
        std::borrow::Cow::Owned(format!("{tenant}\u{0}{agent}"))
    }
}

/// The key of a peer address: the address itself for IPv4 (and IPv4-mapped IPv6), the /64 for
/// IPv6, since one host commonly holds a whole /64. `unknown` when the request came without
/// one (a router driven without the server's accept loop).
pub(crate) fn peer_key(peer: Option<SocketAddr>) -> String {
    match peer.map(|p| p.ip()) {
        None => "unknown".to_string(),
        Some(IpAddr::V4(v4)) => v4.to_string(),
        Some(IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => {
                let s = v6.segments();
                format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
            }
        },
    }
}

/// Route middleware of `POST /token`: the per-peer limit of requests that authenticate no
/// agent (`[limits] token_unauthenticated_requests_per_minute`). A peer that has used up its
/// minute is refused before any work; otherwise the request runs, and counts against the peer
/// only when the handler did not authenticate an agent ([`CallerMark`]). The peer address is
/// never logged.
///
/// A peer that is not in the table when the table is full is not refused up front (SR-109):
/// requests that authenticate an agent are never in the table, so that would refuse every
/// agent during a flood from many addresses. The request runs with
/// [`CallerMark::on_full_table`] set; the handler refuses at once one that carries no client
/// credential or an actor token ([`refuse_on_full_table`]), and lets one with client
/// credentials authenticate. If it authenticated an agent it is answered as usual and not
/// counted here; if not, its answer is replaced by the same `429` it would have got up front,
/// counted as `table_full`, so a failed authentication learns nothing past the refusal.
///
/// On the `[server.forwarded_client_cert]` listener every peer address is the proxy's, and
/// attenuo cannot tell the clients behind it apart. There the requests that authenticate no
/// agent count in one bucket per proxy address (the key `forwarded:<address>`, apart from that
/// address's key on the other listeners), as when the proxy pointed at the main listener.
/// Once that bucket is over its limit, a request is refused up front as usual, except one
/// that carries a forwarded certificate: it runs with [`CallerMark::certificate_only`] set,
/// goes on only if a client id and the certificate are its only credentials
/// ([`refuse_unless_certificate_only`]), and is answered `429` afterwards if it authenticated
/// no agent. So guessing secrets through the proxy is limited, a made-up certificate earns
/// nothing, and a flood of failing requests cannot lock out the agents that authenticate by
/// certificate. Agents that authenticate by secret behind the proxy share the bucket, as
/// before. The proxy should still limit by client address.
pub(crate) async fn token_peer_limit(
    State(limits): State<Arc<Limits>>,
    mut req: Request,
    next: Next,
) -> Response {
    let Some(limiter) = &limits.token_peer else {
        req.extensions_mut().insert(CallerMark::default());
        return next.run(req).await;
    };
    let forwarded = req
        .extensions()
        .get::<crate::listen::ServedForwarded>()
        .is_some();
    let has_cert = req
        .extensions()
        .get::<crate::client_cert::ClientCertificate>()
        .is_some();
    let key = crate::failed_auth::request_peer(req.extensions());
    let verdict = limiter.peek(&key, Instant::now());
    let (on_full_table, certificate_only) = match verdict {
        Verdict::Admit => (false, false),
        Verdict::Full { .. } => (true, false),
        Verdict::Limited { .. } if forwarded && has_cert => (false, true),
        Verdict::Limited { .. } => {
            let retry = limits.refused(RateLimitedBy::TokenUnauthenticated, &verdict, None);
            tracing::debug!("token request refused: the peer is over its unauthenticated limit");
            return peer_refusal(retry).into_response();
        }
    };
    let mark = CallerMark {
        authenticated: Arc::default(),
        on_full_table,
        certificate_only,
    };
    req.extensions_mut().insert(mark.clone());
    let resp = next.run(req).await;
    if (on_full_table || certificate_only) && !mark.authenticated() {
        let retry = limits.refused(RateLimitedBy::TokenUnauthenticated, &verdict, None);
        tracing::debug!(
            on_full_table,
            certificate_only,
            "token request refused: the peer table is full or the forwarding listener is over \
             its limit, and the request authenticated no agent"
        );
        // A failed client authentication is still counted and logged as one.
        let failed = resp
            .extensions()
            .get::<crate::failed_auth::FailedClient>()
            .cloned();
        let mut refusal = peer_refusal(retry).into_response();
        if let Some(failed) = failed {
            refusal.extensions_mut().insert(failed);
        }
        return refusal;
    }
    if !mark.authenticated() && !certificate_only {
        let now = Instant::now();
        // Not counted when the table filled up meanwhile: the request has run already, and
        // the next one from this peer is refused by the `peek` above.
        if limiter.admit(&key, now) == Verdict::Admit && limiter.peek(&key, now) != Verdict::Admit {
            tracing::warn!(
                limit = "token_unauthenticated_requests_per_minute",
                "a peer used up its unauthenticated token requests; its token requests are \
                 refused until the minute ends"
            );
        }
    }
    resp
}

#[cfg(test)]
thread_local! {
    /// Tests: run once on this thread between looking up a share and taking its places.
    static BEFORE_TAKE: std::cell::Cell<Option<fn(&Limits)>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::ConnectInfo;

    const W: Duration = Duration::from_secs(60);

    /// Over the forwarding listener's limit, only a request whose credentials are a client
    /// id and the forwarded certificate goes on; without the mark nothing is refused here.
    #[test]
    fn over_the_forwarding_limit_only_a_certificate_alone_goes_on() {
        let mark = CallerMark {
            certificate_only: true,
            ..CallerMark::default()
        };
        assert!(refuse_unless_certificate_only(Some(&mark), true).is_ok());
        assert!(refuse_unless_certificate_only(Some(&mark), false).is_err());
        assert!(refuse_unless_certificate_only(Some(&CallerMark::default()), false).is_ok());
        assert!(refuse_unless_certificate_only(None, false).is_ok());
    }

    /// A limit of N admits N in a window, refuses the N+1st (and every later one, uncounted),
    /// and admits N again once the window has ended.
    /// `check` counts nothing, refuses what `admit` would refuse, and shares the first-refusal
    /// flag with `admit`, so the warning is logged once a minute whichever of them refused
    /// first (SR-108).
    #[test]
    fn check_counts_nothing_and_shares_the_first_refusal() {
        let l = RateLimiter::new(2, W, 100);
        let t0 = Instant::now();
        for _ in 0..5 {
            assert_eq!(l.check("agent", t0), Verdict::Admit);
        }
        assert_eq!(l.tracked(), 0, "check adds no key");
        assert_eq!(l.admit("agent", t0), Verdict::Admit);
        assert_eq!(l.admit("agent", t0), Verdict::Admit);
        assert!(matches!(
            l.check("agent", t0),
            Verdict::Limited { first: true, .. }
        ));
        assert!(matches!(
            l.check("agent", t0),
            Verdict::Limited { first: false, .. }
        ));
        assert!(matches!(
            l.admit("agent", t0),
            Verdict::Limited { first: false, .. }
        ));
        assert_eq!(l.check("agent", t0 + W), Verdict::Admit);
        // A new key on a full table is refused as `admit` would refuse it.
        let full = RateLimiter::new(1, W, 1);
        assert_eq!(full.admit("a", t0), Verdict::Admit);
        assert!(matches!(full.check("b", t0), Verdict::Full { .. }));
    }

    #[test]
    fn admits_n_refuses_n_plus_one_and_recovers_after_the_window() {
        let l = RateLimiter::new(3, W, 100);
        let t0 = Instant::now();
        for i in 0..3 {
            assert_eq!(l.admit("run", t0 + Duration::from_secs(i)), Verdict::Admit);
        }
        let v = l.admit("run", t0 + Duration::from_secs(10));
        assert_eq!(
            v,
            Verdict::Limited {
                retry_after: Duration::from_secs(50),
                first: true
            }
        );
        // Still refused, and no longer the first refusal; refusals are not counted.
        assert!(matches!(
            l.admit("run", t0 + Duration::from_secs(59)),
            Verdict::Limited { first: false, .. }
        ));
        assert_eq!(
            l.peek("run", t0 + Duration::from_secs(59)),
            Verdict::Limited {
                retry_after: Duration::from_secs(1),
                first: false
            }
        );
        // The window ended: N again, then refused.
        let t1 = t0 + W;
        assert_eq!(l.peek("run", t1), Verdict::Admit);
        for _ in 0..3 {
            assert_eq!(l.admit("run", t1), Verdict::Admit);
        }
        assert!(matches!(
            l.admit("run", t1),
            Verdict::Limited { first: true, .. }
        ));
    }

    /// Keys are counted apart: one key over its limit does not touch another.
    #[test]
    fn keys_are_independent() {
        let l = RateLimiter::new(1, W, 100);
        let t = Instant::now();
        assert_eq!(l.admit("a", t), Verdict::Admit);
        assert!(matches!(l.admit("a", t), Verdict::Limited { .. }));
        assert_eq!(l.admit("b", t), Verdict::Admit);
        assert_eq!(l.peek("c", t), Verdict::Admit);
    }

    /// The table never holds more than `max_keys`. A key inside its window is never dropped,
    /// so a flood of new keys cannot reset its count: the new keys are refused instead, until
    /// a window ends; then ended keys make room.
    #[test]
    fn a_full_table_refuses_new_keys_and_never_resets_an_active_one() {
        let l = RateLimiter::new(2, W, 100);
        let t0 = Instant::now();
        assert_eq!(l.admit("victim", t0), Verdict::Admit);
        assert_eq!(l.admit("victim", t0), Verdict::Admit);
        for i in 0..99 {
            assert_eq!(
                l.admit(&format!("k{i}"), t0 + Duration::from_secs(1)),
                Verdict::Admit
            );
        }
        assert_eq!(l.tracked(), 100);
        assert_eq!(
            l.admit("new", t0 + Duration::from_secs(2)),
            Verdict::Full {
                retry_after: Duration::from_secs(58)
            }
        );
        assert_eq!(l.tracked(), 100);
        assert!(matches!(
            l.peek("other-new", t0 + Duration::from_secs(2)),
            Verdict::Full { .. }
        ));
        // The limited key is still limited: nothing was evicted.
        assert!(matches!(
            l.admit("victim", t0 + Duration::from_secs(2)),
            Verdict::Limited { .. }
        ));
        // Once "victim"'s window ends it is dropped to make room; the others are still in
        // theirs and stay.
        assert_eq!(l.admit("new", t0 + W), Verdict::Admit);
        assert_eq!(l.tracked(), 100);
        assert!(matches!(
            l.admit("k5", t0 + W),
            Verdict::Admit | Verdict::Limited { .. }
        ));
        // After every window has ended a burst of new keys fits again.
        let later = t0 + 3 * W;
        for i in 0..100 {
            assert_eq!(l.admit(&format!("n{i}"), later), Verdict::Admit);
        }
        assert_eq!(l.tracked(), 100);
    }

    /// No key gets more than its limit within one window, however keys come and go.
    #[test]
    fn no_key_exceeds_its_limit_in_a_window_under_churn() {
        let l = RateLimiter::new(5, W, 100);
        let t0 = Instant::now();
        let mut admitted = 0;
        for step in 0..1_000u64 {
            let now = t0 + Duration::from_millis(step * 50); // 50 s in all: one window
            if l.admit("target", now) == Verdict::Admit {
                admitted += 1;
            }
            let _ = l.admit(&format!("churn{step}"), now);
        }
        assert_eq!(admitted, 5);
    }

    /// Each tenant has its own per-run and per-agent tables: one that fills its MCP, search
    /// and token tables is refused `table_full`, and another tenant and the default are
    /// admitted. A tenant's tables are the same each time they are asked for.
    #[test]
    fn each_tenant_has_its_own_rate_tables() {
        // Below the floor `[limits]` accepts (100), so the section is not checked.
        let section = LimitsSection {
            rate_limit_max_keys: 2,
            mcp_requests_per_minute: 5,
            authzen_search_requests_per_minute: 5,
            token_requests_per_minute: 5,
            ..LimitsSection::default()
        };
        let l = Limits::new(&section, Metrics::new());
        let alpha = attenuo_core::TenantId::parse("alpha").unwrap();
        let beta = attenuo_core::TenantId::parse("beta").unwrap();
        let dt = attenuo_core::TenantId::default_tenant();
        assert!(Arc::ptr_eq(
            &l.tables_of(&alpha).unwrap(),
            &l.tables_of(&alpha).unwrap()
        ));
        assert!(!Arc::ptr_eq(
            &l.tables_of(&alpha).unwrap(),
            &l.tables_of(&beta).unwrap()
        ));
        assert!(!Arc::ptr_eq(
            &l.tables_of(&alpha).unwrap(),
            &l.tables_of(&dt).unwrap()
        ));
        let a = l.tables_of(&alpha).unwrap();
        for run in ["r1", "r2"] {
            l.admit_mcp(&a, run).unwrap();
            l.admit_search(&alpha, run).unwrap();
            l.admit_agent(None, &alpha, run).unwrap();
        }
        assert!(l.admit_mcp(&a, "r3").is_err());
        assert!(l.admit_search(&alpha, "r3").is_err());
        assert!(l.admit_agent(None, &alpha, "r3").is_err());
        for t in [&beta, &dt] {
            l.admit_mcp(&l.tables_of(t).unwrap(), "r3").unwrap();
            l.admit_search(t, "r3").unwrap();
            l.admit_agent(None, t, "r3").unwrap();
        }
    }

    /// Tables are kept only for a tenant served when they are made, and none are made for a
    /// tenant no longer served: a request still in flight for a tenant that a reload just
    /// stopped serving is refused `404 tenant_unknown` (it is neither counted in tables of its
    /// own nor left with tables after the reload dropped them). A tenant served keeps its own.
    #[test]
    fn a_tenant_no_longer_served_gets_no_tables_and_is_refused() {
        let section = LimitsSection {
            token_requests_per_minute: 5,
            authzen_search_requests_per_minute: 5,
            ..LimitsSection::default()
        };
        let l = Limits::new(&section, Metrics::new());
        let served = Arc::new(Mutex::new(vec!["alpha".to_owned()]));
        let seen = Arc::clone(&served);
        l.watch_served(Arc::new(move |name: &str| {
            seen.lock().unwrap().iter().any(|s| s == name)
        }));
        let alpha = attenuo_core::TenantId::parse("alpha").unwrap();
        let beta = attenuo_core::TenantId::parse("beta").unwrap();
        l.admit_agent(None, &alpha, "a").unwrap();
        assert_eq!(l.tenants_with_tables(), ["alpha"]);
        // `alpha` removed; the reload's sweep drops its tables.
        served.lock().unwrap().clear();
        l.retain_tenants(&|name| served.lock().unwrap().iter().any(|s| s == name));
        assert!(l.tenants_with_tables().is_empty());
        // Requests that were past the tenant lookup before the reload.
        assert!(l.tables_of(&alpha).is_none());
        for refused in [
            l.admit_agent(None, &alpha, "a"),
            l.check_agent(None, &alpha, "a"),
            l.admit_search(&alpha, "run"),
            l.admit_reload(&alpha, TenantReload::Keys, Instant::now()),
            l.admit_reload(&alpha, TenantReload::Policies, Instant::now()),
        ] {
            let e = refused.unwrap_err();
            assert_eq!(e.status, axum::http::StatusCode::NOT_FOUND);
            assert_eq!(e.code, "tenant_unknown");
        }
        assert!(l.tenants_with_tables().is_empty());
        // `beta` added and served.
        served.lock().unwrap().push("beta".to_owned());
        assert!(Arc::ptr_eq(
            &l.tables_of(&beta).unwrap(),
            &l.tables_of(&beta).unwrap()
        ));
        assert_eq!(l.tenants_with_tables(), ["beta"]);
    }

    /// `authzen_search_requests_per_minute` (SR-117): off by default; on, a run gets N
    /// searches, the next is `429` `rate_limited` with `Retry-After`, another run is not
    /// touched, and its table is not the MCP one in either direction.
    #[test]
    fn the_search_limit_is_per_run_and_apart_from_the_mcp_limit() {
        let dt = attenuo_core::TenantId::default_tenant();
        let (off, _) = limits(|_| {});
        for _ in 0..1_000 {
            off.admit_search(&dt, "run-a").unwrap();
        }
        let (l, metrics) = limits(|s| {
            s.authzen_search_requests_per_minute = 2;
            s.mcp_requests_per_minute = 2;
        });
        let tables = l.tables_of(&dt).unwrap();
        // Two MCP requests of run-a spend none of its searches.
        l.admit_mcp(&tables, "run-a").unwrap();
        l.admit_mcp(&tables, "run-a").unwrap();
        l.admit_search(&dt, "run-a").unwrap();
        l.admit_search(&dt, "run-a").unwrap();
        let e = l.admit_search(&dt, "run-a").unwrap_err();
        assert_eq!(e.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(e.stable_code(), RATE_LIMITED);
        l.admit_search(&dt, "run-b").unwrap();
        // And the searches spent none of run-b's MCP requests.
        l.admit_mcp(&tables, "run-b").unwrap();
        l.admit_mcp(&tables, "run-b").unwrap();
        assert!(l.admit_mcp(&tables, "run-b").is_err());
        let m = metrics.render();
        assert!(
            m.contains(
                "attenuo_requests_rate_limited_total{limit=\"authzen_search\",cause=\"limit\"} 1\n"
            ),
            "{m}"
        );
        assert!(
            m.contains("attenuo_requests_rate_limited_total{limit=\"mcp\",cause=\"limit\"} 1\n")
        );
    }

    /// `tenant_reloads_per_minute`: ten a minute of each route for each tenant by default,
    /// whichever admin asks; the next is `429` `rate_limited` until the minute ends, however
    /// often it is asked meanwhile, and then the tenant has its ten again. The other route and
    /// another tenant are not touched, the refusals are counted by tenant and in all, and 0
    /// turns the limit off.
    #[test]
    fn a_tenants_reloads_have_a_limit_of_their_own_by_route() {
        use TenantReload::{Keys, Policies};
        let alpha = attenuo_core::TenantId::parse("alpha").unwrap();
        let beta = attenuo_core::TenantId::parse("beta").unwrap();
        for (route, other) in [(Keys, Policies), (Policies, Keys)] {
            let (l, metrics) = limits(|_| {});
            metrics.serve_tenants(&["alpha", "beta"].map(|name| crate::metrics::TenantShares {
                name: name.to_owned(),
                audit: None,
                sessions: None,
                streams: None,
            }));
            let start = Instant::now();
            for _ in 0..10 {
                l.admit_reload(&alpha, route, start).unwrap();
            }
            for second in [0_u32, 20, 40, 59] {
                let now = start + Duration::from_secs(second.into());
                let e = l.admit_reload(&alpha, route, now).unwrap_err();
                assert_eq!(e.status, StatusCode::TOO_MANY_REQUESTS);
                assert_eq!(e.stable_code(), RATE_LIMITED);
                let retry = e.retry_after.unwrap();
                assert!((1..=60 - second).contains(&retry), "{second}: {retry}");
            }
            for _ in 0..10 {
                l.admit_reload(&alpha, other, start).unwrap();
                l.admit_reload(&beta, route, start).unwrap();
            }
            let m = metrics.render();
            for line in [
                "attenuo_requests_rate_limited_total{limit=\"tenant_reload\",cause=\"limit\"} 4\n",
                "attenuo_tenant_requests_rate_limited_total{tenant=\"alpha\",\
                 limit=\"tenant_reload\",cause=\"limit\"} 4\n",
                "attenuo_tenant_requests_rate_limited_total{tenant=\"beta\",\
                 limit=\"tenant_reload\",cause=\"limit\"} 0\n",
            ] {
                assert!(m.contains(line), "{line}: {m}");
            }
            for _ in 0..10 {
                l.admit_reload(&alpha, route, start + RATE_WINDOW).unwrap();
            }
            let (off, _) = limits(|s| s.tenant_reloads_per_minute = 0);
            for _ in 0..1_000 {
                off.admit_reload(&alpha, route, start).unwrap();
            }
        }
    }

    fn limits(f: impl FnOnce(&mut LimitsSection)) -> (Arc<Limits>, Arc<Metrics>) {
        let mut section = LimitsSection::default();
        f(&mut section);
        section.check().unwrap();
        let metrics = Metrics::new();
        (Arc::new(Limits::new(&section, metrics.clone())), metrics)
    }

    /// A router with a handler that waits for `gate` (or sleeps `wait`) on every path the
    /// middleware treats differently, behind `deadlines` and `shed` as in `crate::router`.
    fn app(limits: &Arc<Limits>, gate: Arc<tokio::sync::Notify>, wait: Duration) -> axum::Router {
        use axum::routing::{get, post};
        let slow = move || {
            let gate = gate.clone();
            async move {
                tokio::select! {
                    () = gate.notified() => {}
                    () = tokio::time::sleep(wait) => {}
                }
                "done"
            }
        };
        axum::Router::new()
            .route("/token", get(slow.clone()))
            .route("/mcp/{server}", get(slow.clone()))
            .route("/admin/audit/verify", get(slow.clone()))
            .route("/healthz", get(|| async { "ok" }))
            .route(
                "/body",
                post(
                    |b: Result<Bytes, axum::extract::rejection::BytesRejection>| async move {
                        b.map(|b| b.len().to_string())
                            .map_err(crate::routes::extract::body_rejection)
                    },
                ),
            )
            .layer(axum::middleware::from_fn_with_state(
                limits.clone(),
                deadlines,
            ))
            .layer(axum::middleware::from_fn_with_state(
                Shed {
                    limits: limits.clone(),
                    tenant_admin: true,
                },
                shed,
            ))
    }

    async fn send(app: &axum::Router, method: &str, path: &str) -> Response {
        use tower::ServiceExt as _;
        let req = Request::builder()
            .method(method)
            .uri(path)
            .body(Body::empty())
            .unwrap();
        app.clone().oneshot(req).await.unwrap()
    }

    async fn json_of(resp: Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    /// A request has a place to keep what it takes on a listener with the deadlines alone, as the
    /// admin listener and the console are for their platform routes.
    #[tokio::test]
    async fn a_request_has_a_place_without_a_cap() {
        let (limits, _) = limits(|_| {});
        let held = || async { crate::place::current().is_some().to_string() };
        let app = axum::Router::new()
            .route("/place", axum::routing::get(held))
            .layer(axum::middleware::from_fn_with_state(limits, deadlines));
        let answer = send(&app, "GET", "/place").await;
        let text = axum::body::to_bytes(answer.into_body(), 100).await.unwrap();
        assert_eq!(text, "true");
    }

    /// SR-109: a full peer table does not refuse agents. Requests that authenticate an agent
    /// are never counted against their peer address, so an agent's address is never in the
    /// table. Once `rate_limit_max_keys` other addresses each sent one unauthenticated request
    /// within their minute, a request from an address not in the table still runs if it
    /// carries client credentials: an agent that authenticates is served (and not counted), one
    /// that does not is refused with the same `429` as before, counted as `table_full`. A
    /// request with no client credential, or with an actor token, is refused before any work.
    /// A peer that is in the table and over its limit is still refused before the handler
    /// runs. Before the fix the agent was refused `429` too.
    #[tokio::test]
    async fn a_full_peer_table_still_serves_an_authenticated_agent_sr109() {
        use axum::extract::Extension;
        use axum::routing::post;
        use std::sync::atomic::AtomicUsize;
        use tower::ServiceExt as _;
        let (limits, metrics) = limits(|l| {
            l.token_unauthenticated_requests_per_minute = 2;
            l.rate_limit_max_keys = 100;
        });
        // How many requests the handler saw, and how many it tried to authenticate.
        let runs = Arc::new(AtomicUsize::new(0));
        let attempts = Arc::new(AtomicUsize::new(0));
        // A stand-in for `POST /token`: `x-agent` stands for credentials that authenticate,
        // `x-secret` for client credentials that do not, `x-actor` for an actor token.
        let handler = {
            let (runs, attempts) = (runs.clone(), attempts.clone());
            move |State(limits): State<Arc<Limits>>,
                  Extension(mark): Extension<CallerMark>,
                  headers: axum::http::HeaderMap| {
                let (runs, attempts) = (runs.clone(), attempts.clone());
                async move {
                    runs.fetch_add(1, Ordering::SeqCst);
                    let has = |h: &str| headers.contains_key(h);
                    if let Err(e) = refuse_on_full_table(
                        Some(&mark),
                        has("x-agent") || has("x-secret"),
                        has("x-actor"),
                    ) {
                        return e.into_response();
                    }
                    attempts.fetch_add(1, Ordering::SeqCst);
                    match headers.get("x-agent").and_then(|v| v.to_str().ok()) {
                        Some(agent) => match limits.admit_agent(
                            Some(&mark),
                            &attenuo_core::TenantId::default_tenant(),
                            agent,
                        ) {
                            Ok(()) => StatusCode::OK.into_response(),
                            Err(e) => e.into_response(),
                        },
                        None => StatusCode::UNAUTHORIZED.into_response(),
                    }
                }
            }
        };
        let app = axum::Router::new()
            .route(
                "/token",
                post(handler).layer(axum::middleware::from_fn_with_state(
                    limits.clone(),
                    token_peer_limit,
                )),
            )
            .with_state(limits.clone());
        let send = |peer: [u8; 4], header: Option<(&'static str, &'static str)>| {
            let app = app.clone();
            async move {
                let mut req = Request::builder().method("POST").uri("/token");
                if let Some((k, v)) = header {
                    req = req.header(k, v);
                }
                let mut req = req.body(Body::empty()).unwrap();
                req.extensions_mut()
                    .insert(ConnectInfo(SocketAddr::from((peer, 40000))));
                app.oneshot(req).await.unwrap()
            }
        };
        let agent = Some(("x-agent", "coder"));
        // The agent's own address, before the flood: authenticated, never counted.
        assert_eq!(send([192, 0, 2, 1], agent).await.status(), StatusCode::OK);
        // One unauthenticated request from each of 100 other addresses fills the table.
        for i in 0..100u8 {
            let status = send([198, 51, 100, i], None).await.status();
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
        let full = || {
            metrics.render().lines().find_map(|l| {
                l.strip_prefix(
                    "attenuo_requests_rate_limited_total{limit=\"token_unauthenticated\",cause=\"table_full\"} ",
                )
                .map(|n| n.parse::<u64>().unwrap())
            })
            .unwrap_or(0)
        };
        assert_eq!(full(), 0);
        // The agent, from its address and from one never seen: served, and not counted.
        assert_eq!(send([192, 0, 2, 1], agent).await.status(), StatusCode::OK);
        assert_eq!(send([192, 0, 2, 2], agent).await.status(), StatusCode::OK);
        assert_eq!(limits.token_peer.as_ref().unwrap().tracked(), 100);
        // Client credentials that do not authenticate, from a new address: they are tried,
        // and the answer is the 429 a peer over its limit gets, not the handler's 401.
        let before = attempts.load(Ordering::SeqCst);
        let bad = send([203, 0, 113, 1], Some(("x-secret", "wrong"))).await;
        assert_eq!(attempts.load(Ordering::SeqCst), before + 1);
        assert_eq!(bad.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(bad.headers().contains_key(header::RETRY_AFTER));
        let bad = json_of(bad).await;
        // No client credential, or an actor token: refused before any authentication work.
        for header in [None, Some(("x-actor", "token"))] {
            let resp = send([203, 0, 113, 2], header).await;
            assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(json_of(resp).await, bad);
        }
        assert_eq!(attempts.load(Ordering::SeqCst), before + 1);
        assert_eq!(full(), 3);
        // A peer that is in the table and over its limit (2): refused before the handler runs,
        // with the same body, counted as `limit`.
        assert_eq!(
            send([198, 51, 100, 7], None).await.status(),
            StatusCode::UNAUTHORIZED
        );
        let ran = runs.load(Ordering::SeqCst);
        let over = send([198, 51, 100, 7], agent).await;
        assert_eq!(over.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(runs.load(Ordering::SeqCst), ran);
        assert_eq!(json_of(over).await, bad);
        assert!(metrics.render().contains(
            "attenuo_requests_rate_limited_total{limit=\"token_unauthenticated\",cause=\"limit\"} 1\n"
        ));
        assert_eq!(full(), 3);
        assert_eq!(limits.token_peer.as_ref().unwrap().tracked(), 100);
    }

    /// With `max_in_flight` requests running, the next one is refused at once with `503`,
    /// `Retry-After` and the route's error shape, while `/healthz` is still answered; once a
    /// request ends its permit is free again.
    #[tokio::test]
    async fn the_in_flight_cap_sheds_and_spares_the_probes() {
        let (limits, metrics) = limits(|l| l.max_in_flight = 1);
        let gate = Arc::new(tokio::sync::Notify::new());
        let app = app(&limits, gate.clone(), Duration::from_secs(30));
        let held = tokio::spawn({
            let app = app.clone();
            async move { send(&app, "GET", "/token").await }
        });
        // Wait until the first request holds the only permit.
        while limits.in_flight.as_ref().unwrap().available_permits() > 0 {
            tokio::task::yield_now().await;
        }
        let rest = send(&app, "GET", "/token").await;
        assert_eq!(rest.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(rest.headers()[header::RETRY_AFTER], "1");
        let v = json_of(rest).await;
        assert_eq!(v["error"], "temporarily_unavailable");
        assert_eq!(v["error_description"], OVERLOADED);

        let mcp = send(&app, "GET", "/mcp/github").await;
        assert_eq!(mcp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(mcp.headers()[header::RETRY_AFTER], "1");
        let v = json_of(mcp).await;
        assert_eq!(v["jsonrpc"], "2.0");
        assert_eq!(v["error"]["code"], attenuo_proxy::jsonrpc::CODE_UNAVAILABLE);
        assert_eq!(v["error"]["data"]["reason"], OVERLOADED);

        assert_eq!(send(&app, "GET", "/healthz").await.status(), StatusCode::OK);
        assert!(metrics.render().contains("attenuo_requests_shed_total 2\n"));

        gate.notify_one();
        assert_eq!(held.await.unwrap().status(), StatusCode::OK);
        let again = tokio::spawn({
            let app = app.clone();
            async move { send(&app, "GET", "/token").await }
        });
        while limits.in_flight.as_ref().unwrap().available_permits() > 0 {
            tokio::task::yield_now().await;
        }
        gate.notify_one();
        assert_eq!(again.await.unwrap().status(), StatusCode::OK);
    }

    fn caps(max_in_flight: u64, rate_limit_max_keys: u64) -> crate::config::TenantCaps {
        crate::config::TenantCaps {
            max_in_flight,
            rate_limit_max_keys,
            replay_capacity: 10,
            audit_queue_max: 10,
            max_live_leases: None,
            max_pending_approvals: None,
            max_policy_bytes: 1 << 20,
            max_policy_checks: 1 << 20,
            max_sessions: 10,
            max_streams: 10,
            explicit: crate::config::ExplicitShares {
                max_in_flight: true,
                replay_capacity: true,
                audit_queue_max: true,
                max_sessions: true,
                max_streams: true,
            },
        }
    }

    /// A router for the in-flight shares: `/t/{tenant}/hold` and `/t/{tenant}/admin/hold`
    /// wait until `gate` gives a permit; `/t/{tenant}/token`, `/t/{tenant}/admin/whoami`,
    /// `/token` and `/admin/audit/verify` answer at once.
    fn share_app(limits: &Arc<Limits>, gate: &Arc<tokio::sync::Semaphore>) -> axum::Router {
        use axum::routing::get;
        let hold = {
            let gate = gate.clone();
            move || {
                let gate = gate.clone();
                async move {
                    drop(gate.acquire().await.unwrap());
                    "done"
                }
            }
        };
        axum::Router::new()
            .route("/t/{tenant}/hold", get(hold.clone()))
            .route("/t/{tenant}/admin/hold", get(hold))
            .route("/t/{tenant}/token", get(|| async { "done" }))
            .route("/t/{tenant}/admin/whoami", get(|| async { "done" }))
            .route("/token", get(|| async { "done" }))
            .route("/admin/audit/verify", get(|| async { "done" }))
            .layer(axum::middleware::from_fn_with_state(
                Shed {
                    limits: limits.clone(),
                    tenant_admin: true,
                },
                shed,
            ))
    }

    /// On a main listener without the admin routes a path of one takes a place of the tenant's
    /// main share and none of its admin share.
    #[test]
    fn a_path_of_no_admin_route_takes_no_place_of_the_admin_share() {
        let (l, _) = limits(|l| l.max_in_flight = 16);
        l.serve_shares(&[("alpha".to_owned(), caps(3, 10))]);
        let path = "/t/alpha/admin/whoami";
        let held: Vec<_> = (0..3).map(|_| l.take_share(path, false, false)).collect();
        assert_eq!(l.admin_share_of("alpha"), Some((0, 4)));
        assert!(matches!(
            l.take_share("/t/alpha/token", false, false),
            ShareTake::Refused(_, false)
        ));
        drop(held);
        // A revoke's path takes a place of the main share there too.
        let revoke = l.take_share("/t/alpha/admin/leases/revoke", false, true);
        assert!(matches!(revoke, ShareTake::Held(Some(_), _)));
        assert_eq!(l.given_of("alpha"), [0, 0, 4, 4]);
        drop(revoke);
        let _admin = l.take_share(path, true, false);
        assert_eq!(l.admin_share_of("alpha"), Some((1, 4)));
    }

    /// Start a request to `path` that holds its permits until the gate opens.
    fn start(app: &axum::Router, path: &'static str) -> tokio::task::JoinHandle<Response> {
        let app = app.clone();
        tokio::spawn(async move { send(&app, "GET", path).await })
    }

    /// Wait until `done`, failing when a started request ended early or after 10 seconds.
    async fn until(
        what: &str,
        mut done: impl FnMut() -> bool,
        running: &[tokio::task::JoinHandle<Response>],
    ) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !done() {
            assert!(
                !running.iter().any(tokio::task::JoinHandle::is_finished),
                "{what}: a request that should hold its permit ended"
            );
            assert!(
                tokio::time::Instant::now() < deadline,
                "{what}: not reached in time"
            );
            tokio::task::yield_now().await;
        }
    }

    /// A tenant that runs its whole share of the in-flight cap is refused alone: its next
    /// request is `503` `overloaded` (the same body as for the global cap), while its own admin
    /// routes, another tenant, the default tenant and the platform's admin routes are served,
    /// and none of the global permits is taken by the refused request. A path under a name
    /// that is not a served tenant's (unknown, or the same name encoded) has no share. A
    /// tenant no longer served gives no permit, and served again while requests hold its old
    /// permits it gets the same share back, still held by them.
    #[tokio::test]
    async fn a_tenant_at_its_in_flight_share_is_refused_alone() {
        let (limits, metrics) = limits(|l| l.max_in_flight = 16);
        limits.serve_shares(&[
            ("alpha".to_owned(), caps(2, 100)),
            ("beta".to_owned(), caps(2, 100)),
        ]);
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let app = share_app(&limits, &gate);
        let global = limits.in_flight.clone().unwrap();
        let alpha = Arc::clone(&limits.share_of("alpha").unwrap().in_flight);
        let running = vec![start(&app, "/t/alpha/hold"), start(&app, "/t/alpha/hold")];
        until(
            "alpha holds its share",
            || alpha.in_use() == 2 && global.available_permits() == 14,
            &running,
        )
        .await;
        let refused = send(&app, "GET", "/t/alpha/token").await;
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(refused.headers()[header::RETRY_AFTER], "1");
        let v = json_of(refused).await;
        assert_eq!(v["error"], "temporarily_unavailable");
        assert_eq!(v["error_description"], OVERLOADED);
        assert_eq!(
            global.available_permits(),
            14,
            "a refused request holds nothing"
        );
        assert_eq!(limits.tenants_in_flight.in_use(), 2);
        let m = metrics.render();
        assert!(m.contains("attenuo_requests_shed_total 1\n"), "{m}");
        // Alpha's admin routes, beta, the default tenant and the platform's admin routes.
        for path in [
            "/t/alpha/admin/whoami",
            "/t/beta/token",
            "/token",
            "/admin/audit/verify",
        ] {
            assert_eq!(
                send(&app, "GET", path).await.status(),
                StatusCode::OK,
                "{path}"
            );
        }
        // Names that are not a served tenant's have no share (the global cap still holds).
        for path in ["/t/gamma/token", "/t/%61lpha/token"] {
            assert!(!limits.has_share(path), "{path}");
        }
        // Alpha is no longer served: it gives no permit, but its share is kept while held.
        limits.serve_shares(&[("beta".to_owned(), caps(2, 100))]);
        assert_eq!(limits.tenants_with_shares(), ["beta"]);
        assert!(!limits.has_share("/t/alpha/token"));
        // Served again at once: the same share, still held by the requests before.
        limits.serve_shares(&[
            ("alpha".to_owned(), caps(2, 100)),
            ("beta".to_owned(), caps(2, 100)),
        ]);
        assert!(Arc::ptr_eq(
            &alpha,
            &limits.share_of("alpha").unwrap().in_flight
        ));
        assert_eq!(
            send(&app, "GET", "/t/alpha/token").await.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "the requests before still hold the share"
        );
        gate.add_permits(2);
        for r in running {
            assert_eq!(r.await.unwrap().status(), StatusCode::OK);
        }
        assert_eq!(alpha.in_use(), 0);
        assert_eq!(limits.tenants_in_flight.in_use(), 0);
        assert_eq!(global.available_permits(), 16);
        // Not served and not held: dropped.
        limits.serve_shares(&[]);
        assert!(limits.shares.lock().unwrap().is_empty());
    }

    /// Two tenants at their shares together are held to the tenants' total (the cap less
    /// one eighth): with a global cap of 8, alpha holds its share of 4 and beta 3, beta's next
    /// request is refused, and the default tenant's routes and the platform's admin routes are
    /// still served. Without the total the two shares of 4 fill the global cap.
    #[tokio::test]
    async fn two_tenants_at_their_shares_leave_room_for_the_default_and_the_platform() {
        let (limits, _) = limits(|l| l.max_in_flight = 8);
        limits.serve_shares(&[
            ("alpha".to_owned(), caps(4, 100)),
            ("beta".to_owned(), caps(4, 100)),
        ]);
        assert_eq!(limits.tenants_in_flight_total(), 7);
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let app = share_app(&limits, &gate);
        let global = limits.in_flight.clone().unwrap();
        let mut running: Vec<_> = (0..4).map(|_| start(&app, "/t/alpha/hold")).collect();
        running.extend((0..3).map(|_| start(&app, "/t/beta/hold")));
        until(
            "the tenants hold 7",
            || global.available_permits() == 1,
            &running,
        )
        .await;
        assert_eq!(limits.tenants_in_flight.in_use(), 7);
        let refused = send(&app, "GET", "/t/beta/token").await;
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
        for path in ["/token", "/admin/audit/verify"] {
            assert_eq!(
                send(&app, "GET", path).await.status(),
                StatusCode::OK,
                "{path}"
            );
        }
        gate.add_permits(7);
        for r in running {
            assert_eq!(r.await.unwrap().status(), StatusCode::OK);
        }
        assert_eq!(global.available_permits(), 8);
    }

    /// The turns at a tenant's admin share are one set while the share has its size, and a new
    /// one when it has another. A tenant that is not served has none.
    #[test]
    fn the_turns_at_an_admin_share_follow_its_size() {
        let (l, _) = limits(|l| l.max_in_flight = 512);
        let of = |tenant: &str| {
            let base = AccountTurns::new(1);
            let turns = l.console_turns(tenant, |places| base.at_admin_share(places));
            turns.map(|t| (t.places(), t.free().0, t))
        };
        l.serve_shares(&[("alpha".to_owned(), caps(64, 10))]);
        let (places, _, turns) = of("alpha").unwrap();
        assert_eq!(places, 8);
        let held = turns.take_all(false);
        assert_eq!(of("alpha").unwrap().1, 0, "the same turns");
        l.serve_shares(&[("alpha".to_owned(), caps(128, 10))]);
        let (places, free, _) = of("alpha").unwrap();
        assert_eq!((places, free), (16, 16));
        drop(held);
        assert!(of("beta").is_none());
    }

    /// A tenant's admin routes have their own small share: with them all running, the next
    /// admin request is refused and the tenant's other routes are served; with the main share
    /// in use, its admin routes are served (the first test).
    #[tokio::test]
    async fn a_tenants_admin_routes_have_a_share_of_their_own() {
        let (limits, _) = limits(|l| l.max_in_flight = 64);
        limits.serve_shares(&[("alpha".to_owned(), caps(16, 100))]);
        let admin = Arc::clone(&limits.share_of("alpha").unwrap().admin);
        assert_eq!(admin.size_now(), 4);
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let app = share_app(&limits, &gate);
        let running: Vec<_> = (0..4).map(|_| start(&app, "/t/alpha/admin/hold")).collect();
        until(
            "alpha's admin share is in use",
            || admin.in_use() == 4,
            &running,
        )
        .await;
        assert_eq!(
            send(&app, "GET", "/t/alpha/admin/whoami").await.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            send(&app, "GET", "/t/alpha/token").await.status(),
            StatusCode::OK
        );
        gate.add_permits(4);
        for r in running {
            assert_eq!(r.await.unwrap().status(), StatusCode::OK);
        }
        assert_eq!(admin_share(16), 4);
        assert_eq!(admin_share(64), 8);
        assert_eq!(admin_share(512), 16);
        assert_eq!(admin_share(1), 4);
    }

    /// A tenant served before its share was set (between a tenants reload's swap and its
    /// call to `serve_shares`) takes a share of a default size and the tenants' total, never
    /// the global cap alone; a name not served gets none.
    #[test]
    fn a_tenant_served_before_its_share_gets_a_default_one() {
        let (l, _) = limits(|l| l.max_in_flight = 16);
        l.watch_served(Arc::new(|name: &str| name == "alpha"));
        assert!(!l.has_share("/t/alpha/token"));
        let held = l.take_all_of("alpha");
        // The tenants' total of 16 is 14, and alpha is the only tenant served.
        assert_eq!(held.len(), 14);
        assert_eq!(l.tenants_with_shares(), ["alpha"]);
        assert_eq!(l.take_revokes_of("alpha").len(), REVOKE_PLACES);
        assert!(l.take_all_of("beta").is_empty());
        assert!(!l.has_share("/t/beta/token"));
        drop(held);
        // The name as sent picks the share: the same name encoded takes none of it.
        assert!(l.take_all_of("%61lpha").is_empty());
        // Its caps once set resize the same share.
        let (_, made) = l.share_size("alpha").unwrap();
        l.serve_shares(&[("alpha".to_owned(), caps(3, 10))]);
        let (size, now) = l.share_size("alpha").unwrap();
        assert!(Arc::ptr_eq(&made, &now));
        assert_eq!(size, 3);
    }

    /// A share is taken under the lock it is dropped under: a change of the tenants that would
    /// drop it (it is idle, and no longer served) waits until the place is taken, and then
    /// keeps it, so no place is ever held in a share no longer counted.
    #[test]
    fn a_share_is_taken_under_the_lock_it_is_dropped_under() {
        let (l, _) = limits(|l| l.max_in_flight = 16);
        l.serve_shares(&[("alpha".to_owned(), caps(3, 10))]);
        // The drop runs between looking up the share and taking it whenever the lock is free
        // there; it never is.
        BEFORE_TAKE.with(|h| {
            h.set(Some(|l: &Limits| {
                let free = l.shares.try_lock().is_ok();
                if free {
                    l.serve_shares(&[]);
                }
            }));
        });
        let held = l.take_all_of("alpha");
        assert_eq!(held.len(), 3, "the share was not dropped under the take");
        let kept = || l.shares.lock().unwrap().contains_key("alpha");
        l.serve_shares(&[]);
        assert!(kept(), "kept, no longer served, while its places are held");
        drop(held);
        l.serve_shares(&[]);
        assert!(!kept());
    }

    /// A tenant removed while its requests still run, and served again before its share is
    /// set, is held to the share it kept, with its count, not left to the global cap; a
    /// tenant with no share gets the default the platform set.
    #[test]
    fn a_tenant_served_again_before_its_share_is_set_keeps_its_share() {
        let (l, _) = limits(|l| l.max_in_flight = 16);
        l.serve_shares(&[("alpha".to_owned(), caps(2, 10))]);
        let held = l.take_all_of("alpha");
        assert_eq!(held.len(), 2);
        l.serve_shares(&[]);
        l.watch_served(Arc::new(|name: &str| name == "alpha" || name == "beta"));
        assert!(
            matches!(
                l.take_share("/t/alpha/token", true, false),
                ShareTake::Refused(_, false)
            ),
            "served again: held to the share it kept"
        );
        drop(held);
        assert_eq!(
            l.take_all_of("alpha").len(),
            2,
            "the same share, with its size"
        );
        l.set_default_share(3);
        assert_eq!(
            l.take_all_of("beta").len(),
            3,
            "the default the platform set"
        );
    }

    /// How many revokes of a tenant may wait for its state follows the tenants' total: a quarter
    /// of it, at least 1 and at most 8, which the default is, whether the tenant's share was set
    /// or made late.
    #[test]
    fn the_revokes_that_may_wait_follow_the_tenants_total() {
        let usual = LimitsSection::default().max_in_flight;
        for (max_in_flight, total, want) in [
            (usual, 896, 8),
            (
                0,
                to_usize(crate::config::tenants_total(
                    crate::config::MAX_LIMITS_COUNT,
                )),
                8,
            ),
            (64, 56, 8),
            (36, 32, 8),
            (35, 31, 7),
            (16, 14, 3),
            (9, 8, 2),
            (5, 4, 1),
            (4, 3, 1),
            (1, 1, 1),
        ] {
            let (l, _) = limits(|l| l.max_in_flight = max_in_flight);
            assert_eq!(l.tenants_in_flight_total(), total);
            l.serve_shares(&[("alpha".to_owned(), caps(3, 10))]);
            l.watch_served(Arc::new(|name: &str| name == "late"));
            for name in ["alpha", "late"] {
                let waits: Vec<_> = (0..20)
                    .map_while(|_| l.revoke_waits(name).ok())
                    .map(Option::unwrap)
                    .collect();
                assert_eq!(waits.len(), want, "{name}, max_in_flight = {max_in_flight}");
            }
        }
    }

    /// A tenant removed while a revoke waits for its state keeps its share, so that served again
    /// it has no second count beside the place still held.
    #[test]
    fn a_tenants_share_is_kept_while_a_revoke_waits_for_its_state() {
        let (l, _) = limits(|l| l.max_in_flight = 16);
        let alpha = [("alpha".to_owned(), caps(3, 10))];
        l.serve_shares(&alpha);
        let one = l.revoke_waits("alpha").unwrap().unwrap();
        l.serve_shares(&[]);
        assert!(l.revoke_waits("alpha").unwrap().is_none(), "not served");
        l.serve_shares(&alpha);
        assert_eq!(l.revokes_waiting_of("alpha"), Some(1), "a second count");
        l.serve_shares(&[]);
        drop(one);
        l.serve_shares(&[]);
        assert!(l.shares.lock().unwrap().is_empty());
    }

    /// A smaller share takes effect without letting old and new add up: the permits held
    /// stay held, and no new one is given until fewer than the new number are held; a larger
    /// one frees the difference at once.
    #[test]
    fn a_changed_share_never_lets_old_and_new_add_up() {
        let p = Arc::new(Permits::new(4));
        let mut held: Vec<_> = (0..4).map(|_| p.try_take().unwrap()).collect();
        p.resize(2);
        assert_eq!(p.in_use(), 4);
        assert!(p.try_take().is_none());
        held.pop();
        held.pop();
        assert_eq!(p.in_use(), 2);
        assert!(p.try_take().is_none(), "two held, the number is two");
        held.pop();
        let again = p.try_take().expect("one held, the number is two");
        assert!(p.try_take().is_none());
        p.resize(5);
        let more: Vec<_> = (0..3).map(|_| p.try_take().unwrap()).collect();
        assert!(p.try_take().is_none());
        drop((held, again, more));
        assert_eq!(p.in_use(), 0);
        assert_eq!(p.semaphore.available_permits(), 5);
        // A tenants change that lowers a served tenant's cap resizes its share, not a new one
        // beside the permits its requests hold.
        let l = Limits::new(&LimitsSection::default(), Metrics::new());
        l.serve_shares(&[("alpha".to_owned(), caps(4, 10))]);
        let share = l.share_of("alpha").unwrap();
        let held: Vec<_> = (0..4)
            .map(|_| share.in_flight.try_take().unwrap())
            .collect();
        l.serve_shares(&[("alpha".to_owned(), caps(2, 10))]);
        let now = l.share_of("alpha").unwrap();
        assert!(Arc::ptr_eq(&share, &now));
        assert!(
            now.in_flight.try_take().is_none(),
            "four held, the number is two"
        );
        drop(held);
        let two: Vec<_> = (0..2).map(|_| now.in_flight.try_take().unwrap()).collect();
        assert!(now.in_flight.try_take().is_none());
        drop(two);
    }

    /// A tenant's rate tables track the keys of its own `rate_limit_max_keys`, also when the
    /// caps change while it is served.
    #[test]
    fn a_tenants_rate_tables_track_its_own_number_of_keys() {
        let section = LimitsSection {
            rate_limit_max_keys: 100,
            mcp_requests_per_minute: 5,
            ..LimitsSection::default()
        };
        let l = Limits::new(&section, Metrics::new());
        l.serve_shares(&[("alpha".to_owned(), caps(2, 2))]);
        let alpha = attenuo_core::TenantId::parse("alpha").unwrap();
        let beta = attenuo_core::TenantId::parse("beta").unwrap();
        let a = l.tables_of(&alpha).unwrap();
        l.admit_mcp(&a, "r1").unwrap();
        l.admit_mcp(&a, "r2").unwrap();
        assert!(l.admit_mcp(&a, "r3").is_err());
        // A tenant with no share of its own gets the platform's size.
        let b = l.tables_of(&beta).unwrap();
        for i in 0..100 {
            l.admit_mcp(&b, &format!("r{i}")).unwrap();
        }
        assert!(l.admit_mcp(&b, "r100").is_err());
        // A larger number for alpha applies to its tables in place.
        l.serve_shares(&[("alpha".to_owned(), caps(2, 3))]);
        assert!(Arc::ptr_eq(&a, &l.tables_of(&alpha).unwrap()));
        l.admit_mcp(&a, "r3").unwrap();
        assert!(l.admit_mcp(&a, "r4").is_err());
        // Once only alpha is served, a tenant no longer served gets no tables, also when
        // it still had a share: its size never makes tables for it.
        l.watch_served(Arc::new(|name: &str| name == "alpha"));
        l.retain_tenants(&|name| name == "alpha");
        l.serve_shares(&[
            ("alpha".to_owned(), caps(2, 3)),
            ("gamma".to_owned(), caps(2, 5)),
        ]);
        l.serve_shares(&[("alpha".to_owned(), caps(2, 3))]);
        let gamma = attenuo_core::TenantId::parse("gamma").unwrap();
        assert!(l.tables_of(&gamma).is_none());
        assert!(l.tables_of(&beta).is_none());
        assert_eq!(l.tenants_with_tables(), ["alpha"]);
        assert_eq!(l.tenants_with_shares(), ["alpha"]);
    }

    /// `max_in_flight = 0` is no cap at all.
    #[tokio::test]
    async fn zero_turns_the_cap_off() {
        let (limits, _) = limits(|l| l.max_in_flight = 0);
        assert!(limits.in_flight.is_none());
        let app = app(
            &limits,
            Arc::new(tokio::sync::Notify::new()),
            Duration::ZERO,
        );
        let all =
            futures_util::future::join_all((0..50).map(|_| send(&app, "GET", "/token"))).await;
        assert!(all.iter().all(|r| r.status() == StatusCode::OK));
    }

    /// A REST route past `request_timeout_seconds` is answered `503` `request_timeout`; the
    /// proxy and admin routes are not cut by it.
    #[tokio::test(start_paused = true)]
    async fn the_handler_deadline_spares_the_proxy_and_admin_routes() {
        let (limits, metrics) = limits(|l| l.request_timeout_seconds = 1);
        let app = app(
            &limits,
            Arc::new(tokio::sync::Notify::new()),
            Duration::from_secs(5),
        );
        let resp = send(&app, "GET", "/token").await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(resp.headers()[header::RETRY_AFTER], "1");
        assert_eq!(json_of(resp).await["error_description"], REQUEST_TIMEOUT);
        assert!(metrics
            .render()
            .contains("attenuo_request_timeouts_total{kind=\"handler\"} 1\n"));
        for path in ["/mcp/github", "/admin/audit/verify"] {
            let resp = send(&app, "GET", path).await;
            assert_eq!(resp.status(), StatusCode::OK, "{path}");
        }
    }

    /// A body that does not arrive within `request_body_timeout_seconds` is `408`; one that
    /// does is read.
    #[tokio::test]
    async fn a_slow_body_is_refused_with_408() {
        use tower::ServiceExt as _;
        let (limits, _) = limits(|l| l.request_body_timeout_seconds = 1);
        let app = app(
            &limits,
            Arc::new(tokio::sync::Notify::new()),
            Duration::ZERO,
        );
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(1);
        tx.send(Ok(Bytes::from_static(b"abc"))).await.unwrap();
        let req = Request::builder()
            .method("POST")
            .uri("/body")
            .body(Body::from_stream(tokio_stream_from(rx)))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::REQUEST_TIMEOUT);
        assert_eq!(json_of(resp).await["error"], REQUEST_TIMEOUT);
        drop(tx);
        let req = Request::builder()
            .method("POST")
            .uri("/body")
            .body(Body::from("abcd"))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    /// Two copies of a chain, six of the tenants' together, eight on the server; a place given
    /// back is there again, and a refusal takes none.
    #[test]
    fn opened_copies_are_bounded_by_chain_by_tenants_and_in_all() {
        use attenuo_core::TenantId;

        let (l, _) = limits(|s| s.max_in_flight = 0);
        let tenant = |name: &str| Some(TenantId::parse(name).unwrap());
        let [a, b, c, d] = ["a", "b", "c", "d"].map(tenant);
        let (default, platform) = (Some(TenantId::default_tenant()), None);
        let take = |t: &Option<TenantId>| l.start_opened_copy(t.as_ref());
        let refused = |t: &Option<TenantId>| {
            let e = take(t)
                .err()
                .unwrap_or_else(|| panic!("{t:?} is let through"));
            assert_eq!(e.status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(e.stable_code(), OVERLOADED);
        };
        let mut held: Vec<_> = [&a, &a, &b, &b, &c].map(|t| take(t).unwrap()).into();
        refused(&a);
        held.push(take(&d).unwrap());
        // The tenants have their six, so a tenant with a place left gets none.
        refused(&c);
        // The rest is the default tenant's and the platform's.
        held.push(take(&default).unwrap());
        held.push(take(&platform).unwrap());
        assert_eq!(l.opened_copies(), OPENED_COPIES);
        refused(&platform);
        // One of `a`'s comes back: `a` or another tenant may have it.
        drop(held.remove(0));
        held.push(take(&c).unwrap());
        refused(&a);
        drop(held);
        assert_eq!(l.opened_copies(), 0);
        assert!(l.opened_copies.held.lock().unwrap().is_empty());
        let twice = [take(&default).unwrap(), take(&default).unwrap()];
        refused(&default);
        drop(twice);
    }

    /// Every tenant, the default one too, has ten key bundles a minute of its own, with every
    /// limit of the config off. Those past them are refused until the minute ends, and take no
    /// place.
    #[test]
    fn a_tenant_has_so_many_key_bundles_a_minute() {
        let (l, _) = limits(|s| {
            s.max_in_flight = 0;
            s.tenant_reloads_per_minute = 0;
        });
        let start = Instant::now();
        let [alpha, beta] = ["alpha", "beta"].map(|t| attenuo_core::TenantId::parse(t).unwrap());
        let tenants = [attenuo_core::TenantId::default_tenant(), alpha, beta];
        for t in &tenants {
            for n in 0..10_u64 {
                drop(
                    l.start_key_bundle(t, start + Duration::from_secs(n))
                        .unwrap(),
                );
            }
            for second in [10_u32, 30, 59] {
                let now = start + Duration::from_secs(second.into());
                let e = l.start_key_bundle(t, now).err().expect("let through");
                assert_eq!(e.status, StatusCode::TOO_MANY_REQUESTS);
                assert_eq!(e.stable_code(), RATE_LIMITED);
                assert_eq!(e.retry_after, Some(60 - second));
                assert_eq!(l.key_bundles(), 0);
            }
        }
        for t in &tenants {
            for _ in 0..10 {
                drop(l.start_key_bundle(t, start + RATE_WINDOW).unwrap());
            }
            assert!(l.start_key_bundle(t, start + RATE_WINDOW).is_err());
        }
    }

    /// One key bundle of a tenant, two of the tenants' together, three on the server. A call that
    /// finds no place does not count, so a tenant that others keep waiting still has its minute;
    /// one over its minute is told so whether there is a place or not.
    #[test]
    fn key_bundles_are_bounded_by_tenant_by_tenants_and_in_all() {
        let (l, _) = limits(|s| s.max_in_flight = 0);
        let now = Instant::now();
        let default = attenuo_core::TenantId::default_tenant();
        let [a, b, c] = ["a", "b", "c"].map(|t| attenuo_core::TenantId::parse(t).unwrap());
        let take = |t| l.start_key_bundle(t, now);
        let refused = |t| {
            let e = take(t).err().expect("let through");
            assert_eq!(e.status, StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(e.stable_code(), OVERLOADED);
            assert_eq!(e.retry_after, Some(1));
        };
        let of_a = take(&a).unwrap();
        refused(&a);
        let of_b = take(&b).unwrap();
        // The tenants have their two, and the default tenant still has its one.
        for _ in 0..20 {
            refused(&c);
        }
        let of_default = take(&default).unwrap();
        refused(&default);
        assert_eq!(l.key_bundles(), KEY_BUNDLES);
        // Nor would the platform's chain get one, which has no route for it.
        assert!(l.key_bundles.take(None).is_none());
        // `a`'s comes back, and any tenant may have it. The opened copies have places of their
        // own.
        assert_eq!(l.opened_copies(), 0);
        drop(of_a);
        let of_c = take(&c).unwrap();
        refused(&a);
        drop((of_b, of_c, of_default));
        assert!(l.key_bundles.held.lock().unwrap().is_empty());

        // `c` was refused twenty times and had one.
        for _ in 0..9 {
            drop(take(&c).unwrap());
        }
        let held = [take(&a).unwrap(), take(&b).unwrap()];
        let e = take(&c).err().expect("let through");
        assert_eq!(e.status, StatusCode::TOO_MANY_REQUESTS);
        drop(held);
    }

    #[test]
    fn retry_after_rounds_up_to_whole_seconds() {
        assert_eq!(retry_seconds(Duration::ZERO), 1);
        assert_eq!(retry_seconds(Duration::from_millis(1)), 1);
        assert_eq!(retry_seconds(Duration::from_millis(1_001)), 2);
        assert_eq!(retry_seconds(Duration::from_secs(60)), 60);
    }

    #[test]
    fn peer_keys_group_ipv6_by_64() {
        let a: SocketAddr = "[2001:db8:1:2:aaaa::1]:5000".parse().unwrap();
        let b: SocketAddr = "[2001:db8:1:2:bbbb::9]:6000".parse().unwrap();
        let c: SocketAddr = "[2001:db8:1:3::1]:6000".parse().unwrap();
        assert_eq!(peer_key(Some(a)), peer_key(Some(b)));
        assert_ne!(peer_key(Some(a)), peer_key(Some(c)));
        assert_eq!(peer_key(Some(a)), "2001:db8:1:2::/64");
        let v4: SocketAddr = "192.0.2.7:1".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:192.0.2.7]:1".parse().unwrap();
        assert_eq!(peer_key(Some(v4)), "192.0.2.7");
        assert_eq!(peer_key(Some(mapped)), "192.0.2.7");
        assert_eq!(peer_key(None), "unknown");
    }

    /// A body error from the deadline is recognised through the wrappers axum puts round it.
    #[tokio::test]
    async fn a_body_timeout_is_recognised_through_the_extractor() {
        use axum::extract::FromRequest;
        let metrics = Metrics::new();
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(1);
        tx.send(Ok(Bytes::from_static(b"{"))).await.unwrap();
        let slow = Body::from_stream(tokio_stream_from(rx));
        let time = Duration::from_millis(50);
        let body = Body::new(Deadlined::new(slow, time, metrics.clone()));
        let req = Request::builder().body(body).unwrap();
        let err = Bytes::from_request(req, &()).await.unwrap_err();
        assert!(is_body_timeout(&err));
        let api = crate::routes::extract::body_rejection(err);
        assert_eq!(api.status, StatusCode::REQUEST_TIMEOUT);
        assert!(metrics
            .render()
            .contains("attenuo_request_timeouts_total{kind=\"body\"} 1\n"));
        drop(tx);
    }

    /// A stream over an mpsc receiver, without a dependency on `tokio-stream`.
    fn tokio_stream_from(
        mut rx: tokio::sync::mpsc::Receiver<Result<Bytes, std::io::Error>>,
    ) -> impl futures_util::Stream<Item = Result<Bytes, std::io::Error>> {
        futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx))
    }

    /// `admin_failed_auth_per_minute`, with an injected clock: a peer gets N failed sign-ins
    /// a minute; a request with no bearer does not count; past N every request from the peer
    /// is refused up front (`429` `admin_auth_rate_limited`, `Retry-After` until its minute
    /// ends), whatever it sends; another peer is not touched; the minute ends and the peer gets
    /// N again.
    #[test]
    fn failed_admin_sign_ins_are_limited_per_peer() {
        use crate::metrics::AdminAuthFailure::{Expired, Invalid, Missing};
        let section = LimitsSection {
            admin_failed_auth_per_minute: 2,
            ..LimitsSection::default()
        };
        let metrics = Metrics::new();
        let l = Limits::new(&section, metrics.clone());
        let t0 = Instant::now();
        let s = Duration::from_secs(1);
        let fail = |peer: &str, why, at| {
            let gate = l.admin_gate(peer, at)?;
            match l.admin_failed(&gate, why, peer, at) {
                Some(refusal) => Err(refusal),
                None => Ok(()),
            }
        };
        assert!(fail("192.0.2.1", Missing, t0).is_ok());
        assert!(fail("192.0.2.1", Missing, t0).is_ok());
        assert!(fail("192.0.2.1", Invalid, t0 + s).is_ok());
        assert!(fail("192.0.2.1", Expired, t0 + 2 * s).is_ok());
        let refused = l.admin_gate("192.0.2.1", t0 + 10 * s).unwrap_err();
        assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(refused.stable_code(), "admin_auth_rate_limited");
        assert_eq!(refused.code, "rate_limited");
        assert_eq!(refused.retry_after, Some(51));
        assert!(l.admin_gate("192.0.2.2", t0 + 10 * s).is_ok());
        // The window of the peer ends 60 s after its first counted failure.
        assert!(l.admin_gate("192.0.2.1", t0 + 60 * s).is_err());
        assert!(l.admin_gate("192.0.2.1", t0 + 61 * s).is_ok());
        assert!(fail("192.0.2.1", Invalid, t0 + 61 * s).is_ok());
        let text = metrics.render();
        assert!(text.contains(
            "attenuo_requests_rate_limited_total{limit=\"admin_failed_auth\",cause=\"limit\"} 2\n"
        ));
        assert!(text.contains("attenuo_admin_auth_failures_total{reason=\"missing\"} 2\n"));
        assert!(text.contains("attenuo_admin_auth_failures_total{reason=\"invalid\"} 2\n"));
        // Off: nothing is refused, the failures are still counted.
        let off = Limits::new(
            &LimitsSection {
                admin_failed_auth_per_minute: 0,
                ..LimitsSection::default()
            },
            Metrics::new(),
        );
        for _ in 0..100 {
            let gate = off.admin_gate("192.0.2.1", t0).unwrap();
            assert!(off.admin_failed(&gate, Invalid, "192.0.2.1", t0).is_none());
        }
    }

    /// A full table of peers inside their minute: a new peer is not refused up front (a
    /// request that signs in never enters the table), but refused with the same `429` if its
    /// sign-in fails, counted as `table_full`; a peer in the table keeps its count.
    #[test]
    fn a_full_admin_table_refuses_only_failing_new_peers() {
        use crate::metrics::AdminAuthFailure::{Invalid, Missing};
        let section = LimitsSection {
            admin_failed_auth_per_minute: 1,
            rate_limit_max_keys: 100,
            ..LimitsSection::default()
        };
        let metrics = Metrics::new();
        let l = Limits::new(&section, metrics.clone());
        let t0 = Instant::now();
        for i in 0..100 {
            let peer = format!("10.0.0.{i}");
            let gate = l.admin_gate(&peer, t0).unwrap();
            assert!(l.admin_failed(&gate, Invalid, &peer, t0).is_none());
        }
        let gate = l.admin_gate("192.0.2.9", t0).unwrap();
        assert!(gate.0.is_some(), "a new peer on a full table goes on");
        // No bearer: answered as usual.
        assert!(l.admin_failed(&gate, Missing, "192.0.2.9", t0).is_none());
        let refused = l.admin_failed(&gate, Invalid, "192.0.2.9", t0).unwrap();
        assert_eq!(refused.stable_code(), "admin_auth_rate_limited");
        assert_eq!(refused.retry_after, Some(60));
        assert!(metrics.render().contains(
            "attenuo_requests_rate_limited_total{limit=\"admin_failed_auth\",cause=\"table_full\"} 1\n"
        ));
        // Once the minute of the others ends, the new peer is counted as usual.
        let later = t0 + Duration::from_secs(60);
        let gate = l.admin_gate("192.0.2.9", later).unwrap();
        assert!(gate.0.is_none());
        assert!(l.admin_failed(&gate, Invalid, "192.0.2.9", later).is_none());
        assert!(l.admin_gate("192.0.2.9", later).is_err());
    }
}

//! The room that long request bodies share (`[limits] max_body_values`, ADR-0014).
//!
//! Every route reads its body with [`attenuo_proxy::request_body::read`], which counts what the
//! body costs, in units of about 1 KiB, before it is parsed. A body of at most
//! [`FREE_UNITS`](attenuo_proxy::request_body::FREE_UNITS) is free. A longer one takes its units
//! here first, and holds them for as long as its request holds its place ([`crate::place`]), so
//! until the work it handed to the blocking pool is over too. Without room it gets `503`
//! `overloaded`; it never waits.
//!
//! There are two rooms, so that callers nobody knows cannot take the room of those who are known:
//!
//! - of **known** callers: a run at the proxy, the gateway route and the AuthZEN routes (its root
//!   lease), and an operator at the admin routes;
//! - of callers **not known yet**, whose credentials are in the body or are checked after it
//!   (`POST /token`, `POST /approvals/{id}`, an AuthZEN request with an unsigned chain), by their
//!   peer address.
//!
//! Each is measured in the largest body that the limits allow, L, and has places of two sizes,
//! so that nobody who sends very long bodies is in the way of those that are only long: a
//! **medium** place is a tenth of L, for bodies of at most that, and a **large** one is L. The
//! tables are [`KNOWN`] and [`UNKNOWN`]: what the server has, and of it all tenants other than
//! the default together, one of these and one caller. The runs of one agent have three quarters
//! of what its tenant may hold, and always enough for one L. A caller with nothing in progress
//! always fits its own part, and bodies share a place: what is counted is units. An address is a
//! caller of its own at each tenant, and the one large place of callers not known yet is for the
//! default tenant too.
//!
//! Two keys move the rooms: `max_body_values`, with `[proxy] max_request_body_bytes`, is the size
//! of L, and `long_body_rooms` the number of places.
//!
//! A body takes the units of its declared length before any of it is read, and those of its
//! values as they arrive. One that turns out to be larger than a medium place holds takes its
//! large units and gives the medium ones back, in one step. So does one that finds no more
//! medium room: how large a table becomes shows only while it arrives. It is counted in the large
//! places until it ends.
//!
//! The listener of the identity provider has readers and bounds of its own
//! ([`crate::scim::body`]).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use attenuo_proxy::request_body::{
    self, BodyCaller, BodyLimits, BodyRefused, BodyRoom, BodyUnits, Taken,
};
use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, StatusCode};

use crate::error::ApiError;
use crate::limits::{OVERLOADED, OVERLOADED_BODY_DETAIL};
use crate::metrics::Metrics;

/// Most bytes of a body on every route but the proxy's (whose own limit is `[proxy]
/// max_request_body_bytes`).
pub(crate) const REST_BODY_LIMIT: usize = 2 * 1024 * 1024;

/// What a room has of one size, in places.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Places {
    /// In the whole server.
    pub(crate) server: u64,
    /// Of it, for all tenants other than the default together.
    pub(crate) tenants: u64,
    /// For one of these.
    pub(crate) tenant: u64,
    /// For one caller.
    pub(crate) caller: u64,
}

/// What a room has with `[limits] long_body_rooms` 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Table {
    pub(crate) medium: Places,
    pub(crate) large: Places,
}

/// The medium places in a largest body.
pub(crate) const MEDIUM_IN_LARGE: u64 = 10;

/// The room of known callers.
pub(crate) const KNOWN: Table = Table {
    medium: Places {
        server: 20,
        tenants: 16,
        tenant: 2,
        caller: 1,
    },
    large: Places {
        server: 3,
        tenants: 2,
        tenant: 1,
        caller: 1,
    },
};

/// The room of callers not known yet.
pub(crate) const UNKNOWN: Table = Table {
    medium: Places {
        server: 10,
        tenants: 8,
        tenant: 1,
        caller: 1,
    },
    large: Places {
        server: 1,
        tenants: 1,
        tenant: 1,
        caller: 1,
    },
};

/// The rooms of one server.
pub(crate) struct BodyRooms {
    max_values: usize,
    known: Arc<Room>,
    unknown: Arc<Room>,
}

/// Whose body it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Caller {
    /// A run (its root lease), with the agent that acts in it, or an operator (its name).
    Known {
        /// The run or the operator.
        run: String,
        /// The agent of the run.
        agent: Option<String>,
    },
    /// The address the request came from ([`crate::limits::peer_key`]).
    Unknown(String),
}

impl BodyRooms {
    /// The rooms for bodies of at most `max_values` values, and of `proxy_bytes` bytes at the
    /// proxy, with `rooms` times the places of the tables (`[limits] long_body_rooms`).
    pub(crate) fn new(
        max_values: usize,
        proxy_bytes: usize,
        rooms: u64,
        metrics: &Arc<Metrics>,
    ) -> Self {
        let largest = BodyLimits {
            bytes: proxy_bytes.max(REST_BODY_LIMIT),
            values: max_values,
        }
        .largest();
        let room = |table| Arc::new(Room::new(table, largest, rooms, Arc::clone(metrics)));
        Self {
            max_values,
            known: room(KNOWN),
            unknown: room(UNKNOWN),
        }
    }

    /// `[limits] max_body_values`.
    pub(crate) fn max_values(&self) -> usize {
        self.max_values
    }

    /// The room of the known callers of `tenant` (`None`: the default tenant), for its proxy.
    pub(crate) fn known_of(&self, tenant: Option<&str>) -> Arc<dyn BodyRoom> {
        Arc::new(Self::of(&self.known, tenant))
    }

    fn of(room: &Arc<Room>, tenant: Option<&str>) -> RoomOf {
        RoomOf {
            room: Arc::clone(room),
            tenant: tenant.map(str::to_owned),
        }
    }

    /// Read the body of a request of `caller` to a route other than the proxy's, under `tenant`
    /// (`None`: the default tenant). What it takes is held with the request's place.
    ///
    /// # Errors
    ///
    /// 413 `request_too_large` past a limit, 503 `overloaded` without room, 408 for a body that
    /// does not arrive in time and 400 for one that breaks off.
    pub(crate) async fn read(
        &self,
        headers: &HeaderMap,
        body: Body,
        tenant: Option<&str>,
        caller: &Caller,
    ) -> Result<Bytes, ApiError> {
        let (room, caller) = self.part_of(caller);
        let limits = BodyLimits {
            bytes: REST_BODY_LIMIT,
            values: self.max_values,
        };
        let room = Self::of(room, tenant);
        let read = request_body::read(headers, body, limits, Some(&room), caller)
            .await
            .map_err(|refused| self.refusal(&refused))?;
        // The units are with the place already; without one the bytes hold them.
        Ok(match read.taken {
            None => read.bytes,
            Some(taken) => Bytes::from_owner(Holding {
                bytes: read.bytes,
                _taken: taken,
            }),
        })
    }

    /// The room that `caller` has a part of, and whose part it is.
    fn part_of<'a>(&'a self, caller: &'a Caller) -> (&'a Arc<Room>, BodyCaller<'a>) {
        match caller {
            Caller::Known { run, agent } => {
                let agent = agent.as_deref();
                (&self.known, BodyCaller { run, agent })
            }
            Caller::Unknown(peer) => {
                let (run, agent) = (peer.as_str(), None);
                (&self.unknown, BodyCaller { run, agent })
            }
        }
    }

    fn refusal(&self, refused: &BodyRefused) -> ApiError {
        use crate::routes::extract::body_refused;
        match refused {
            BodyRefused::TooManyBytes => body_refused(false, true),
            BodyRefused::TooManyValues => ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                crate::routes::extract::REQUEST_TOO_LARGE,
                format!(
                    "the request body has more than {} JSON values ([limits] max_body_values)",
                    self.max_values
                ),
            ),
            BodyRefused::NoRoom => ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                OVERLOADED_BODY_DETAIL,
            )
            .with_description(OVERLOADED)
            .with_retry_after(1),
            BodyRefused::Broken(e) => {
                tracing::debug!(error = %e, "request body could not be read");
                body_refused(crate::limits::is_body_timeout(e), false)
            }
        }
    }

    /// Tests: the units held in the room of known callers, and in the other.
    #[cfg(test)]
    pub(crate) fn held(&self) -> (u64, u64) {
        (self.known.held(), self.unknown.held())
    }

    /// Tests: take `units` for `caller` of the default tenant.
    #[cfg(test)]
    pub(crate) fn take(&self, caller: &Caller, units: u64) -> Option<Taken> {
        let (room, caller) = self.part_of(caller);
        Self::of(room, None).take(caller, units)
    }
}

/// Bytes, and the room they hold.
struct Holding {
    bytes: Bytes,
    _taken: Taken,
}

impl AsRef<[u8]> for Holding {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// One room.
struct Room {
    /// The most units of a body that is no large one.
    medium: u64,
    /// The most units in the medium places, and in the large ones.
    most: [Most; 2],
    held: Mutex<[Held; 2]>,
    metrics: Arc<Metrics>,
}

/// The most units in the places of one size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Most {
    server: u64,
    tenants: u64,
    tenant: u64,
    /// For the runs of one agent of the default tenant, and of another one.
    agent: [u64; 2],
    caller: u64,
}

/// The units held in the places of one size. An entry without any is gone, so there are never
/// more than bodies.
#[derive(Default)]
struct Held {
    server: u64,
    tenants: u64,
    tenant: HashMap<String, u64>,
    /// By tenant and agent.
    agent: HashMap<(Option<String>, String), u64>,
    /// By tenant and caller.
    caller: HashMap<(Option<String>, String), u64>,
}

/// Whose units they are.
struct Who {
    /// `None` for the default tenant.
    tenant: Option<String>,
    agent: Option<(Option<String>, String)>,
    caller: (Option<String>, String),
}

impl Room {
    fn new(table: Table, largest: u64, rooms: u64, metrics: Arc<Metrics>) -> Self {
        let medium = largest / MEDIUM_IN_LARGE;
        let most = |places: Places, place: u64, of_tenant: u64| {
            let units = |n: u64, times: u64| n.saturating_mul(times).saturating_mul(place);
            let (server, tenant) = (units(places.server, rooms), units(places.tenant, of_tenant));
            // One body always fits.
            let agent = |whole: u64| (whole - whole / 4).max(place);
            Most {
                server,
                tenants: units(places.tenants, rooms),
                tenant,
                agent: [agent(server), agent(tenant)],
                caller: units(places.caller, 1),
            }
        };
        Self {
            medium,
            most: [
                most(table.medium, medium, rooms),
                most(table.large, largest, 1),
            ],
            held: Mutex::default(),
            metrics,
        }
    }

    fn lock(&self) -> MutexGuard<'_, [Held; 2]> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The units held in the places of both sizes.
    #[cfg(test)]
    fn held(&self) -> u64 {
        self.lock().iter().map(|h| h.server).sum()
    }

    /// The size of a body of `units`: an index of [`Room::most`].
    fn size(&self, units: u64) -> usize {
        usize::from(units > self.medium)
    }

    /// A body of `who` that has `now` needs `units`, which are more: what it has then, or `None`
    /// when they are not free, and it keeps what it has. One that finds no medium place goes to
    /// the large ones: how large it becomes is known only when all of it was read.
    fn grow(&self, who: &Who, now: InPlace, units: u64) -> Option<InPlace> {
        let mut held = self.lock();
        for size in self.size(units).max(now.size)..self.most.len() {
            let here = size == now.size;
            let more = if here { units - now.units } else { units };
            if held[size].take(&self.most[size], who, more) {
                if !here {
                    held[now.size].give(who, now.units);
                }
                return Some(InPlace { size, units });
            }
        }
        None
    }
}

impl Held {
    /// Take `units` more of `who`, or nothing.
    fn take(&mut self, most: &Most, who: &Who, units: u64) -> bool {
        let fits = |now: u64, most: u64| now.checked_add(units).is_some_and(|n| n <= most);
        let now = |n: Option<&u64>| n.copied().unwrap_or(0);
        let of_agent = most.agent[usize::from(who.tenant.is_some())];
        let free = fits(self.server, most.server)
            && fits(now(self.caller.get(&who.caller)), most.caller)
            && (who.agent.as_ref()).is_none_or(|a| fits(now(self.agent.get(a)), of_agent))
            && who.tenant.as_ref().is_none_or(|t| {
                fits(self.tenants, most.tenants) && fits(now(self.tenant.get(t)), most.tenant)
            });
        if free {
            self.server += units;
            *self.caller.entry(who.caller.clone()).or_default() += units;
            if let Some(agent) = &who.agent {
                *self.agent.entry(agent.clone()).or_default() += units;
            }
            if let Some(tenant) = &who.tenant {
                self.tenants += units;
                *self.tenant.entry(tenant.clone()).or_default() += units;
            }
        }
        free
    }

    fn give(&mut self, who: &Who, units: u64) {
        fn from<K: std::hash::Hash + Eq>(held: &mut HashMap<K, u64>, key: &K, units: u64) {
            if let Some(n) = held.get_mut(key) {
                *n -= units;
                if *n == 0 {
                    held.remove(key);
                }
            }
        }
        self.server -= units;
        from(&mut self.caller, &who.caller, units);
        if let Some(agent) = &who.agent {
            from(&mut self.agent, agent, units);
        }
        if let Some(tenant) = &who.tenant {
            self.tenants -= units;
            from(&mut self.tenant, tenant, units);
        }
    }
}

/// A [`Room`] as the callers of one tenant have it.
struct RoomOf {
    room: Arc<Room>,
    /// `None` for the default tenant.
    tenant: Option<String>,
}

impl BodyRoom for RoomOf {
    fn take(&self, caller: BodyCaller<'_>, units: u64) -> Option<Taken> {
        let of = |name: &str| (self.tenant.clone(), name.to_owned());
        let body = Units {
            room: Arc::clone(&self.room),
            who: Who {
                tenant: self.tenant.clone(),
                agent: caller.agent.map(of),
                caller: of(caller.run),
            },
            has: Mutex::default(),
        };
        if !body.grow(units) {
            return None;
        }
        let body = Arc::new(body);
        // With the request's place, so that its work on the blocking pool holds it as well.
        // Outside a request the one who asked holds it alone.
        let _ = crate::place::keep(Arc::clone(&body));
        Some(Box::new(OfBody(body)))
    }
}

/// The units a body has, and in the places of which size: an index of [`Room::most`].
#[derive(Debug, Clone, Copy, Default)]
struct InPlace {
    size: usize,
    units: u64,
}

/// The units of one body, given back when dropped.
struct Units {
    room: Arc<Room>,
    who: Who,
    has: Mutex<InPlace>,
}

impl Units {
    fn has(&self) -> MutexGuard<'_, InPlace> {
        self.has.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// See [`BodyUnits::grow`].
    fn grow(&self, units: u64) -> bool {
        let mut has = self.has();
        if units <= has.units {
            return true;
        }
        let grown = self.room.grow(&self.who, *has, units);
        if let Some(grown) = grown {
            *has = grown;
        } else {
            self.give_back(&mut has);
            self.room.metrics.request_shed();
        }
        grown.is_some()
    }

    fn give_back(&self, has: &mut InPlace) {
        let InPlace { size, units } = std::mem::take(has);
        if units > 0 {
            self.room.lock()[size].give(&self.who, units);
        }
    }
}

impl Drop for Units {
    fn drop(&mut self) {
        self.give_back(&mut self.has());
    }
}

/// [`Units`] that the request's place holds too.
struct OfBody(Arc<Units>);

impl BodyUnits for OfBody {
    fn grow(&mut self, units: u64) -> bool {
        self.0.grow(units)
    }
}

#[cfg(test)]
#[path = "body_rooms_tests.rs"]
mod tests;

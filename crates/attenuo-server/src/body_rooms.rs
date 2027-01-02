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
//! Each is measured in the largest body that the limits allow, L: the server has [`KNOWN`] or
//! [`UNKNOWN`] of them, and one caller, one tenant other than the default and all of these
//! together have the parts given there. So one key, `max_body_values`, moves all of them, and a
//! caller with nothing in progress always fits its own part.
//!
//! The listener of the identity provider has readers and bounds of its own
//! ([`crate::scim::body`]).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use attenuo_proxy::request_body::{self, BodyLimits, BodyRefused, BodyRoom, Taken};
use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, StatusCode};

use crate::error::ApiError;
use crate::limits::{OVERLOADED, OVERLOADED_BODY_DETAIL};
use crate::metrics::Metrics;

/// Most bytes of a body on every route but the proxy's (whose own limit is `[proxy]
/// max_request_body_bytes`).
pub(crate) const REST_BODY_LIMIT: usize = 2 * 1024 * 1024;

/// What a room has, in largest bodies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Parts {
    /// In the whole server.
    pub(crate) server: u64,
    /// Of it, for all tenants other than the default together.
    pub(crate) tenants: u64,
    /// For one of these.
    pub(crate) tenant: u64,
    /// For one caller.
    pub(crate) caller: u64,
}

/// The room of known callers.
pub(crate) const KNOWN: Parts = Parts {
    server: 4,
    tenants: 3,
    tenant: 2,
    caller: 1,
};

/// The room of callers not known yet.
pub(crate) const UNKNOWN: Parts = Parts {
    server: 3,
    tenants: 2,
    tenant: 1,
    caller: 1,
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
    /// A run (its root lease) or an operator (its name).
    Known(String),
    /// The address the request came from ([`crate::limits::peer_key`]).
    Unknown(String),
}

impl BodyRooms {
    /// The rooms for bodies of at most `max_values` values, and of `proxy_bytes` bytes at the
    /// proxy.
    pub(crate) fn new(max_values: usize, proxy_bytes: usize, metrics: &Arc<Metrics>) -> Self {
        let largest = BodyLimits {
            bytes: proxy_bytes.max(REST_BODY_LIMIT),
            values: max_values,
        }
        .largest();
        let room = |parts| Arc::new(Room::new(parts, largest, Arc::clone(metrics)));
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
        let (room, caller) = match caller {
            Caller::Known(caller) => (&self.known, caller),
            Caller::Unknown(caller) => (&self.unknown, caller),
        };
        let limits = BodyLimits {
            bytes: REST_BODY_LIMIT,
            values: self.max_values,
        };
        let room = Self::of(room, tenant);
        let read = request_body::read(headers, body, limits, Some(&room), caller)
            .await
            .map_err(|refused| self.refusal(&refused))?;
        // Each part is with the place already; without one the bytes hold them.
        Ok(match read.taken.is_empty() {
            true => read.bytes,
            false => Bytes::from_owner(Holding {
                bytes: read.bytes,
                _taken: read.taken,
            }),
        })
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
        (self.known.lock().server, self.unknown.lock().server)
    }

    /// Tests: take `units` for `caller` of the default tenant.
    #[cfg(test)]
    pub(crate) fn take(&self, caller: &Caller, units: u64) -> Option<Taken> {
        let (room, caller) = match caller {
            Caller::Known(caller) => (&self.known, caller),
            Caller::Unknown(caller) => (&self.unknown, caller),
        };
        Self::of(room, None).take(caller, units)
    }
}

/// Bytes, and the room they hold.
struct Holding {
    bytes: Bytes,
    _taken: Vec<Taken>,
}

impl AsRef<[u8]> for Holding {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// One room.
struct Room {
    /// The most units: [`Parts`] times the largest body.
    most: Parts,
    held: Mutex<Held>,
    metrics: Arc<Metrics>,
}

/// The units held. An entry without any is gone, so there are never more than bodies.
#[derive(Default)]
struct Held {
    server: u64,
    tenants: u64,
    tenant: HashMap<String, u64>,
    /// By tenant and caller.
    caller: HashMap<(Option<String>, String), u64>,
}

impl Room {
    fn new(parts: Parts, largest: u64, metrics: Arc<Metrics>) -> Self {
        let of = |n: u64| n.saturating_mul(largest);
        Self {
            most: Parts {
                server: of(parts.server),
                tenants: of(parts.tenants),
                tenant: of(parts.tenant),
                caller: of(parts.caller),
            },
            held: Mutex::default(),
            metrics,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A [`Room`] as the callers of one tenant have it.
struct RoomOf {
    room: Arc<Room>,
    /// `None` for the default tenant.
    tenant: Option<String>,
}

impl BodyRoom for RoomOf {
    fn take(&self, caller: &str, units: u64) -> Option<Taken> {
        let most = self.room.most;
        let caller = (self.tenant.clone(), caller.to_owned());
        {
            let mut held = self.room.lock();
            let fits = |now: u64, most: u64| now.checked_add(units).is_some_and(|n| n <= most);
            let now = |n: Option<&u64>| n.copied().unwrap_or(0);
            let free = fits(held.server, most.server)
                && fits(now(held.caller.get(&caller)), most.caller)
                && self.tenant.as_ref().is_none_or(|t| {
                    fits(held.tenants, most.tenants) && fits(now(held.tenant.get(t)), most.tenant)
                });
            if !free {
                drop(held);
                self.room.metrics.request_shed();
                return None;
            }
            held.server += units;
            if let Some(tenant) = &self.tenant {
                held.tenants += units;
                *held.tenant.entry(tenant.clone()).or_default() += units;
            }
            *held.caller.entry(caller.clone()).or_default() += units;
        }
        let taken = Arc::new(Units {
            room: Arc::clone(&self.room),
            caller,
            units,
        });
        // With the request's place, so that its work on the blocking pool holds it as well.
        // Outside a request the one who asked holds it alone.
        let _ = crate::place::keep(Arc::clone(&taken));
        Some(Box::new(taken))
    }
}

/// Units taken, given back when dropped.
struct Units {
    room: Arc<Room>,
    caller: (Option<String>, String),
    units: u64,
}

impl Drop for Units {
    fn drop(&mut self) {
        fn give<K: std::hash::Hash + Eq>(held: &mut HashMap<K, u64>, key: &K, units: u64) {
            if let Some(n) = held.get_mut(key) {
                *n -= units;
                if *n == 0 {
                    held.remove(key);
                }
            }
        }
        let mut held = self.room.lock();
        held.server -= self.units;
        if let Some(tenant) = &self.caller.0 {
            held.tenants -= self.units;
            give(&mut held.tenant, tenant, self.units);
        }
        give(&mut held.caller, &self.caller, self.units);
    }
}

#[cfg(test)]
#[path = "body_rooms_tests.rs"]
mod tests;

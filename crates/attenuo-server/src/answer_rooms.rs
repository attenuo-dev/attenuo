//! The rooms of the upstreams' answers ([`attenuo_proxy::answer_room`]): how many long messages
//! are in memory at once, and how many streams are open.
//!
//! The proxy of the default tenant, which is the only one with tenancy off, has the places of
//! [`WHOLE`], and the proxy of each other tenant those of [`TENANT`]: a tenant waits for its own
//! long messages only. The streams of all of them count in `[proxy] max_streams`, and each
//! tenant other than the default has a share of these, as of the sessions
//! ([`crate::session_shares`]).
//!
//! A tenant's room is kept by name, so the proxy of a state that was built again counts in the
//! same room as the one it replaces, whose streams are open until their next re-check.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use attenuo_proxy::answer_room::{AnswerRoom, NoStream, Places, TENANT, WHOLE};
use attenuo_proxy::SessionPool;

use crate::config::ProxySection;
use crate::metrics::Metrics;
use crate::session_shares::SessionShares;

/// The rooms of one server.
pub(crate) struct AnswerRooms {
    /// Each tenant's share of `[proxy] max_streams`.
    pub(crate) streams: SessionShares,
    /// `[proxy] max_streams_per_principal`.
    each: usize,
    default: Arc<AnswerRoom>,
    /// Of each other tenant, for as long as a proxy or an answer holds it.
    tenants: Mutex<BTreeMap<String, Weak<AnswerRoom>>>,
    metrics: Arc<Metrics>,
}

impl AnswerRooms {
    /// The rooms of a server with the `[proxy]` section `proxy`.
    pub(crate) fn new(proxy: &ProxySection, metrics: &Arc<Metrics>) -> Self {
        let streams = SessionShares::new(proxy.max_streams);
        let each = proxy.max_streams_per_principal;
        metrics.watch_streams(streams.whole());
        Self {
            default: room(WHOLE, streams.whole(), each, metrics),
            streams,
            each,
            tenants: Mutex::default(),
            metrics: Arc::clone(metrics),
        }
    }

    /// The room of the default tenant.
    pub(crate) fn of_default(&self) -> Arc<AnswerRoom> {
        Arc::clone(&self.default)
    }

    /// The room of the tenant `name`, never the default one, whose cap on streams is `cap`.
    pub(crate) fn room_of(&self, name: &str, cap: u64) -> Arc<AnswerRoom> {
        let mut tenants = self.tenants.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(room) = tenants.get(name).and_then(Weak::upgrade) {
            return room;
        }
        tenants.retain(|_, room| room.strong_count() > 0);
        let share = self.streams.share_of(name, cap);
        let room = room(TENANT, share, self.each, &self.metrics);
        tenants.insert(name.to_owned(), Arc::downgrade(&room));
        room
    }
}

fn room(
    places: Places,
    streams: Arc<SessionPool>,
    each: usize,
    metrics: &Arc<Metrics>,
) -> Arc<AnswerRoom> {
    let metrics = Arc::clone(metrics);
    AnswerRoom::counting(places, streams, each, move |full| {
        // The other refusal, of the principal's own number, says nothing of the server's load.
        if matches!(full, NoStream::Room(_)) {
            metrics.request_shed();
        }
    })
}

#[cfg(test)]
#[path = "answer_memory_tests.rs"]
mod memory_tests;

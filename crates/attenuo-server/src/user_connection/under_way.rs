//! The refreshes and the repeated marks that run now, of the whole server, by tenant and
//! connection id. There is one [`UnderWay`], and each [`super::memory::Connections`] is made with
//! it.
//!
//! The places of [`super::memory`] keep the changes of one connection in turn, but only among
//! those with the same `Connections`. A tenant that is served again has new ones, while a refresh
//! of the old ones may still hold a new refresh token that the store has not taken. So:
//!
//! - **One refresh for a connection.** A refresh has to be here before it sends anything
//!   ([`UnderWay::begin`]). A second one waits for the first and then reads the row, so it does
//!   not send the token that the first one used.
//! - **One mark for a connection.** While a mark is tried again, the login is known to be
//!   refused: no refresh of it begins ([`Begun::Marked`]).
//! - **An orderly stop** can wait for all of them ([`UnderWay::stop`]). A refresh that has sent
//!   nothing by then sends nothing any more ([`UnderWay::is_stopping`]).
//!
//! # The memory it takes
//!
//! An entry is a tenant's name, an id and a channel. Only a task that holds the place of the
//! connection makes one, after it read a row with a login, and the entry goes with the task. So
//! there is one at most for each refresh or mark that runs, and none for a connection that is
//! at rest. Each `Connections` has 64 places at a tool, and other ones after the address of the
//! tool changed. So the refreshes of a tenant that is served again are at the tool beside those
//! of before. Each has 5 seconds to get a place and 60 for the store after the tool answered.
//!
//! Nothing is awaited and nothing is logged under the lock.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use attenuo_core::TenantId;
use tokio::sync::watch;

use super::memory::No;

type Key = (TenantId, String);

/// What a refresh leaves to one that waited for it: how long nothing is to be sent for the
/// connection, and what the calls get until then. `None` when the row is enough.
pub(super) type Rest = Option<(No, Duration)>;

/// The refreshes and the marks of the server that run now.
pub(crate) struct UnderWay {
    state: Mutex<State>,
    /// How many entries there are.
    left: watch::Sender<usize>,
}

#[derive(Default)]
struct State {
    works: HashMap<Key, Work>,
    /// How many refreshes have ended.
    ended: u64,
    stopping: bool,
}

/// What runs for one connection. One of the two at least.
#[derive(Default)]
struct Work {
    refresh: Option<watch::Receiver<Rest>>,
    mark: bool,
}

/// What [`UnderWay::begin`] says.
pub(super) enum Begun {
    /// The refresh is under way. When another one has ended since the row was read, it may have
    /// been of this connection, and the row has to be read again.
    Now {
        refreshing: Refreshing,
        read_again: bool,
    },
    /// Another refresh of the connection runs. What it leaves is there once the channel closes.
    Another(watch::Receiver<Rest>),
    /// The tool refused the login, and its mark is being tried again.
    Marked,
    /// The server stops, and nothing begins any more.
    Stopping,
}

impl UnderWay {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::default(),
            left: watch::Sender::new(0),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Change the entries and say how many there are.
    fn with<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        let mut state = self.lock();
        let result = f(&mut state);
        self.left.send_replace(state.works.len());
        result
    }

    /// How many refreshes have ended, for [`begin`](Self::begin). To be asked before the row is
    /// read.
    pub(super) fn ended(&self) -> u64 {
        self.lock().ended
    }

    /// A refresh of the connection `id` is about to begin. Its row was read after
    /// [`ended`](Self::ended) was `ended`.
    pub(super) fn begin(self: &Arc<Self>, tenant: &TenantId, id: &str, ended: u64) -> Begun {
        self.with(|state| {
            if state.stopping {
                return Begun::Stopping;
            }
            let key = (tenant.clone(), id.to_owned());
            if let Some(work) = state.works.get(&key) {
                if work.mark {
                    return Begun::Marked;
                }
                if let Some(other) = &work.refresh {
                    return Begun::Another(other.clone());
                }
            }
            let (to, rest) = watch::channel(None);
            state.works.entry(key.clone()).or_default().refresh = Some(rest);
            Begun::Now {
                refreshing: Refreshing {
                    under_way: self.clone(),
                    key,
                    to,
                },
                read_again: state.ended != ended,
            }
        })
    }

    /// Is a mark of the connection `id` being tried again?
    pub(super) fn is_marked(&self, tenant: &TenantId, id: &str) -> bool {
        let key = (tenant.clone(), id.to_owned());
        self.lock().works.get(&key).is_some_and(|work| work.mark)
    }

    /// Does the server stop? To be asked right before a refresh sends its first request.
    pub(super) fn is_stopping(&self) -> bool {
        self.lock().stopping
    }

    /// The server stops in order: from now on no refresh begins, one that has sent nothing sends
    /// nothing, and this waits up to `within` for the refreshes and the marks that run. How many
    /// of them are left then.
    pub(crate) async fn stop(&self, within: Duration) -> usize {
        self.lock().stopping = true;
        let mut left = self.left.subscribe();
        // It cannot close: this has the sender.
        let _ = tokio::time::timeout(within, left.wait_for(|left| *left == 0)).await;
        let left = *left.borrow();
        left
    }

    /// `f` changes what runs for `key`. An entry with nothing left goes.
    fn change(&self, key: &Key, f: impl FnOnce(&mut Work)) {
        self.with(|state| {
            let Some(work) = state.works.get_mut(key) else {
                return;
            };
            f(work);
            if work.refresh.is_none() && !work.mark {
                state.works.remove(key);
            }
        });
    }
}

/// A refresh that is under way, for as long as this lives.
pub(super) struct Refreshing {
    under_way: Arc<UnderWay>,
    key: Key,
    to: watch::Sender<Rest>,
}

impl Refreshing {
    /// The id of the connection.
    pub(super) fn id(&self) -> &str {
        &self.key.1
    }

    /// What a refresh that waits for this one does with the row.
    pub(super) fn leaves(&self, rest: Rest) {
        self.to.send_replace(rest);
    }

    /// The mark of this connection is tried again from now on. There is one at most, since
    /// no refresh begins while it is tried.
    pub(super) fn mark(&self) -> Marked {
        self.under_way.change(&self.key, |work| work.mark = true);
        Marked {
            under_way: self.under_way.clone(),
            key: self.key.clone(),
        }
    }
}

impl Drop for Refreshing {
    fn drop(&mut self) {
        self.under_way.with(|state| state.ended += 1);
        self.under_way.change(&self.key, |work| work.refresh = None);
    }
}

/// A mark that is tried again, for as long as this lives.
pub(super) struct Marked {
    under_way: Arc<UnderWay>,
    key: Key,
}

impl Drop for Marked {
    fn drop(&mut self) {
        self.under_way.change(&self.key, |work| work.mark = false);
    }
}

//! What happens to the built state of a tenant other than the default once it is no longer the
//! one its tenant is served from.
//!
//! The registry keeps the state built for each tenant ([`crate::tenant::TenantRegistry`]). After
//! every change of what is in force, [`crate::tenancy::drop_out_of_force`] takes out each one
//! that no request is served from any more: its tenant was disabled, removed, held or retired,
//! its files or its keys entry changed, or it was built with another guard, or with other
//! notifiers or export sinks, than those in force. A build that ends later is kept only when its
//! state is still in force ([`crate::tenant::TenantRegistry::keep_built`]). A state that is taken
//! out never goes back.
//!
//! **The drop.** A state can be large (its policies, its sessions), and the change that takes it
//! out holds locks that other changes wait for. So it is dropped on a thread of the blocking
//! pool, which holds none of them ([`TakenOut::let_go`]).
//!
//! **Who still holds it, or its secrets, then, and until when.**
//!
//! | Holder | What it holds | Until |
//! |---|---|---|
//! | a request in progress | the state | it ends. Its body, its handler and its requests to an upstream, a broker or the store each have a time limit; the last one to end drops the state. The download of an audit export has a limit for idle time only |
//! | an open stream of the tenant's proxy | the proxy: its upstream credentials, the tenant's keys and its policies; not the state | its next re-check (`[proxy] stream_recheck_seconds`), which ends it with `tenant_changed`. One that nobody reads has no re-check: it is closed [`UNREAD_MARGIN`] after that ([`bound`]) |
//! | the proxy's answer to a request of an upstream | the upstream's credential | the time limit of its request |
//! | a fetch of the keys of an IdP, of a SPIFFE bundle, or of a user's token at a broker | what it asks with | the time limit of its requests |
//! | the notifiers and export sinks | their own secrets | they are stopped at the same change ([`crate::tenancy::workers`]). A request in flight ends by its time limit |
//!
//! The proxy and the checks of a state hold the state itself weakly, so none of them keeps it.
//!
//! **What is kept by the tenant's name and not with its state.**
//!
//! | What | Until |
//! |---|---|
//! | its held leases and approvals (`crate::authz::quarantine`) | the process ends |
//! | the tokens of its users for its upstreams ([`crate::tenancy::user_tokens`]) | they expire, or the tenant has no routes any more: it is disabled, removed, retired, or held with no keys. A state that is built again has them as before |
//! | the sessions of the connect pages ([`crate::connect`]) | they expire, their sign-in entry changes, or the tenant has no routes any more. A state that is built again has them as before |

use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use attenuo_core::TenantId;
use axum::body::{Body, BodyDataStream, Bytes, HttpBody as _};
use axum::response::Response;
use futures_util::Stream;
use tokio::sync::watch;

use crate::tenant::{BuiltTenant, TenantRegistry};

/// How long after the re-check that ends it a stream of a state that is out of force is closed,
/// when nobody read it so far that the re-check could.
pub(crate) const UNREAD_MARGIN: Duration = Duration::from_secs(5);

/// The entries taken out of the registry's built states.
#[must_use = "a state is dropped with no lock held: `let_go`"]
#[derive(Default)]
pub(crate) struct TakenOut(Vec<BuiltTenant>);

impl TakenOut {
    pub(crate) fn push(&mut self, entry: BuiltTenant) {
        self.0.push(entry);
    }

    /// End the streams of each state (see the module) and drop the entries on a thread of the
    /// blocking pool, so the caller may hold any lock and may be on an async thread.
    pub(crate) fn let_go(self, registry: &TenantRegistry) {
        if self.0.is_empty() {
            return;
        }
        for state in self.0.iter().filter_map(BuiltTenant::state) {
            state.taken_out();
        }
        #[cfg(test)]
        let hook = registry.taken_out_hook();
        #[cfg(not(test))]
        let _ = registry;
        drop_apart(move || {
            #[cfg(test)]
            if let Some(hook) = hook {
                hook("drop");
            }
            drop(self);
        });
    }
}

/// Run `f`, which drops something that may take a while, on the blocking pool, or on a thread of
/// its own where there is no runtime (the thread that keeps the leader lease). Nobody waits for
/// it. If the thread cannot be made, it is dropped here.
fn drop_apart(f: impl FnOnce() + Send + 'static) {
    match tokio::runtime::Handle::try_current() {
        Ok(runtime) => drop(runtime.spawn_blocking(f)),
        Err(_) => drop(
            std::thread::Builder::new()
                .name("attenuo-tenant-drop".into())
                .spawn(f),
        ),
    }
}

/// `answer`, one of the proxy of a tenant's state, closed `after` the state was taken out
/// (`out`, [`crate::tenant::TenantState::when_taken_out`]) if it is still open then. A stream is
/// re-checked only while its client reads it, and holds what the proxy holds until it ends: this
/// is what ends one whose client keeps the connection and reads nothing. The client that reads on
/// gets an error, so that it does not take what it got for the whole. An answer that is whole in
/// memory holds nothing of the state, and is left as it is. `tenant` is for the log line.
pub(crate) fn bound(
    tenant: &TenantId,
    out: watch::Receiver<bool>,
    after: Duration,
    answer: Response,
) -> Response {
    if answer.body().size_hint().exact().is_some() {
        return answer;
    }
    let tenant = tenant.clone();
    answer.map(|body| {
        let open = Arc::new(Mutex::new(Open {
            body: Some(body.into_data_stream()),
            cut: false,
            reader: None,
        }));
        let watched = Arc::downgrade(&open);
        let mut out = out;
        let watcher = tokio::spawn(async move {
            // An error says that the state itself is gone, which it is only once it was taken
            // out.
            let _ = out.wait_for(|taken_out| *taken_out).await;
            tokio::time::sleep(after).await;
            let Some(open) = watched.upgrade() else {
                return;
            };
            let (body, reader) = {
                let mut open = lock(&open);
                open.cut = open.body.is_some();
                (open.body.take(), open.reader.take())
            };
            if body.is_some() {
                tracing::info!(
                    tenant = %tenant,
                    "a stream of a tenant's state that is no longer in force was not read to its \
                     end: closed"
                );
            }
            drop_apart(move || attenuo_proxy::guard::closing_unread(|| drop(body)));
            if let Some(reader) = reader {
                reader.wake();
            }
        });
        Body::from_stream(Bounded {
            open,
            _watcher: AbortOnDrop(watcher.abort_handle()),
        })
    })
}

/// The body of an answer that [`bound`] may close.
struct Open {
    /// `None` once it ended or was closed.
    body: Option<BodyDataStream>,
    /// Closed, and the client was not told yet.
    cut: bool,
    /// Who waits for its next part.
    reader: Option<Waker>,
}

fn lock(open: &Mutex<Open>) -> MutexGuard<'_, Open> {
    open.lock().unwrap_or_else(PoisonError::into_inner)
}

/// See [`bound`].
struct Bounded {
    open: Arc<Mutex<Open>>,
    _watcher: AbortOnDrop,
}

struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Stream for Bounded {
    type Item = Result<Bytes, axum::Error>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let mut open = lock(&self.open);
        if std::mem::take(&mut open.cut) {
            return Poll::Ready(Some(Err(axum::Error::new(std::io::Error::other(
                "attenuo: stream ended: tenant_changed",
            )))));
        }
        let Some(body) = open.body.as_mut() else {
            return Poll::Ready(None);
        };
        let next = Pin::new(body).poll_next(cx);
        match &next {
            Poll::Pending => open.reader = Some(cx.waker().clone()),
            Poll::Ready(None) => open.body = None,
            Poll::Ready(Some(_)) => {}
        }
        next
    }
}

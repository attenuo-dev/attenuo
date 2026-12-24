//! `GET /admin/encryption/keys`: the key bundle of the chain's tenant (ADR-0040 section 8, plan
//! PR 8), and its twin `GET /t/{tenant}/admin/encryption/keys`.
//!
//! The bundle holds the tenant's key rows, each key wrapped under the tenant's KEK as the store
//! holds it. To make it nothing is unwrapped and the key service is not asked.
//!
//! **Role `viewer`**, as `GET /admin/audit/export`: a bundle is made to be kept beside the
//! exports, and it opens nothing without the use of the KEK, which this server never gives
//! away. A stricter role would only make an operator who may export the log ask for `admin`
//! rights to get the second file of the pair.
//!
//! **An audit record before the answer** (`admin.encryption.keys.export`, ADR-0040 section 7). The
//! exports of the log write none, since what they give stays in the log. A bundle is a copy of
//! rows that a shred of the tenant deletes, and it works for as long as the KEK does, so the log
//! says who took one and when: an allowed `admin` record in the chain of the bundle's tenant,
//! whose arguments are the count of keys (`{"keys": n}`, kept as their digest) and whose `at` is
//! the bundle's `exported_at`. Every call writes its own. When the record cannot be written, or
//! the store cannot say whether it was, the answer is `admin_action_not_audited` and holds no key.
//! The other way round a record can stand for a bundle nobody received: the caller went away, or
//! the record was written after all.
//!
//! The record is on disk before the answer, whatever `[audit] durability` says
//! (`audit_admin_synced`): a bundle that has left works on, so a power loss must not take the
//! record of it. A failover of Postgres with `replication = "async_accepted"` still can: it may
//! lose the newest commits, and this record with them.
//!
//! In a chain that is sealed the record is too, so there the route needs the tenant's keys as
//! every other append does.
//!
//! **Leader only**, as every read of the audit log: a standby has not put its operators files
//! into force, and a platform admin's access to a tenant lives on the leader.
//!
//! **Bounded** (`limits::Limits::start_key_bundle`). A call makes the log longer and
//! holds a whole bundle in memory, and the role is `viewer`. So a tenant has so many calls a
//! minute, and few bundles are there at once. The call is counted and gets its place before a row
//! is read, and a refused one leaves no record. The place goes along to the thread that makes the
//! bundle, which goes on when the client went away, and then with the text (`BundleBody`).
//!
//! Not on the console listener: the console has no use for it.

use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use attenuo_audit::KeyBundle;
use attenuo_core::Decision;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::response::{IntoResponse, Response};
use axum::Extension;
use http_body::{Frame, SizeHint};
use serde_json::json;
use tokio::task::JoinSet;
use tracing::Instrument as _;

use super::{audit_admin_synced, unrecorded, REASON_ADMIN_ACTION};
use crate::error::ApiError;
use crate::limits::ChainPlace;
use crate::operators::AdminIdentity;
use crate::state::AppState;
use crate::tenant::TenantCtx;

/// The tool of the audit record of a bundle given out.
pub(crate) const TOOL: &str = "admin.encryption.keys.export";

/// How long a client may take to receive a bundle, counted from when it was made. The longest
/// one needs about 220 KB a second then.
pub(crate) const MOST_SENDING: Duration = Duration::from_secs(300);

/// The most bytes of a bundle handed to the connection at once.
const PART_BYTES: usize = 64 * 1024;

/// `GET /admin/encryption/keys`: the bundle, format `attenuo-key-bundle-v1`, once the record of
/// it is durable in the tenant's chain.
///
/// # Errors
///
/// 429 `rate_limited` and 503 `overloaded` when the tenant had its bundles of the minute, or as many
/// are being given out as may be at once: no row was read, and nothing is recorded.
/// 404 `not_found`, code `no_encryption_keys`, for a tenant with no key rows, and 500 for a store
/// fault or a store whose rows are over the bounds of a bundle: nothing is recorded then.
/// `503 not_leader` from a node that no longer leads. `admin_action_not_audited`, 503 or 500 as
/// the audit log's own answer has it, when the record could not be written.
pub async fn export_keys(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    Extension(who): Extension<AdminIdentity>,
) -> Result<Response, ApiError> {
    let place = state.limits.start_key_bundle(tenant.id(), Instant::now())?;
    let now = state.now();
    let (text, place) = tenant
        .blocking(&state, move |state, tenant| {
            let leases = &tenant.stores.leases;
            let rows = leases.key_rows()?;
            if rows.is_empty() {
                return Err(ApiError::not_found(
                    "this tenant has no encryption keys: its log and its values are in the clear",
                )
                .with_code("no_encryption_keys"));
            }
            let keys = rows.len();
            // The whole answer is made before its record: a bundle that cannot be is not
            // recorded as given.
            let body = KeyBundle::new(leases.tenant().clone(), now, rows)
                .and_then(|bundle| bundle.to_json())
                .map_err(ApiError::internal)?;
            let audit_id = audit_admin_synced(
                state,
                tenant,
                &who,
                TOOL,
                Decision::Allow,
                REASON_ADMIN_ACTION,
                Vec::new(),
                json!({ "keys": keys }),
                now,
            )
            .map_err(|e| not_given(tenant.name(), &who, e))?;
            tracing::info!(
                tenant = tenant.name(),
                operator = %who.name,
                operator_subject = %who.subject(),
                keys,
                %audit_id,
                "the tenant's wrapped encryption keys were given out as a bundle"
            );
            Ok((body, place))
        })
        .await?;
    let body = Body::new(BundleBody::new(text, place, MOST_SENDING));
    Ok(([(CONTENT_TYPE, "application/json")], body).into_response())
}

/// What is still to be sent of a bundle, with its place.
struct Rest {
    text: Bytes,
    _place: ChainPlace,
}

/// The body of a bundle. The place is given back with the memory: once the last part was handed to
/// the connection, when the body is dropped, or when the time for it is over, whoever still holds
/// the body then. The connection gets copies of small parts, since a part of the text itself would
/// keep all of it in memory for as long as a client leaves that part unread.
struct BundleBody {
    /// The only owner of the rest, so that it goes with the body at once.
    rest: Arc<Mutex<Option<Rest>>>,
    /// The bytes still to come.
    left: usize,
    /// Lets go of the rest when the time is over. Ends with the body.
    _clock: JoinSet<()>,
}

fn lock(rest: &Mutex<Option<Rest>>) -> MutexGuard<'_, Option<Rest>> {
    rest.lock().unwrap_or_else(PoisonError::into_inner)
}

impl BundleBody {
    /// `text`, to be taken within `time` from now.
    fn new(text: String, place: ChainPlace, time: Duration) -> Self {
        let left = text.len();
        let rest = Arc::new(Mutex::new(Some(Rest {
            text: Bytes::from(text),
            _place: place,
        })));
        let held = Arc::downgrade(&rest);
        let clock = async move {
            tokio::time::sleep(time).await;
            let late = held.upgrade().and_then(|rest| lock(&rest).take());
            if late.is_some() {
                tracing::warn!("a key bundle was cut short: its client did not take it in time");
            }
        };
        let mut clocks = JoinSet::new();
        clocks.spawn(clock.instrument(tracing::Span::current()));
        Self {
            rest,
            left,
            _clock: clocks,
        }
    }
}

impl http_body::Body for BundleBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
        if self.left == 0 {
            return Poll::Ready(None);
        }
        let mut rest = lock(&self.rest);
        let Some(Rest { text, .. }) = rest.as_mut() else {
            drop(rest);
            self.left = 0;
            let late = std::io::Error::other("the key bundle was not taken in time");
            return Poll::Ready(Some(Err(late)));
        };
        let part = text.split_to(text.len().min(PART_BYTES));
        let part = Bytes::copy_from_slice(&part);
        if text.is_empty() {
            *rest = None;
        }
        drop(rest);
        self.left -= part.len();
        Poll::Ready(Some(Ok(Frame::data(part))))
    }

    fn is_end_stream(&self) -> bool {
        self.left == 0
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.left as u64)
    }
}

/// The answer in place of a bundle whose record was not written, for the cause `audit`. A node
/// that no longer leads answers as such: the leader is the one to ask.
fn not_given(tenant: &str, who: &AdminIdentity, audit: ApiError) -> ApiError {
    tracing::error!(
        tool = TOOL,
        tenant,
        operator = %who.name,
        code = audit.stable_code(),
        error = ?audit.detail,
        "a key bundle was not given out: its audit record could not be written"
    );
    if audit.stable_code() == crate::cluster::NOT_LEADER {
        return audit;
    }
    unrecorded(
        &audit,
        "the audit record of this export could not be written, so no key bundle is given",
        "the audit store could not say whether the record of this export was written, so no key \
         bundle is given; the log may hold a record of it (see the server log)",
    )
}

#[cfg(test)]
mod tests {
    use http_body::Body as _;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;
    use crate::limits::Limits;

    fn limits() -> Limits {
        Limits::new(&Default::default(), crate::metrics::Metrics::new())
    }

    /// A body of `text` with a place of `limits`.
    fn body(limits: &Limits, text: String, time: Duration) -> BundleBody {
        let tenant = attenuo_core::TenantId::default_tenant();
        let place = limits.start_key_bundle(&tenant, Instant::now()).unwrap();
        BundleBody::new(text, place, time)
    }

    fn next(body: &mut BundleBody) -> Option<Result<Bytes, std::io::Error>> {
        let mut cx = Context::from_waker(std::task::Waker::noop());
        match Pin::new(body).poll_frame(&mut cx) {
            Poll::Ready(part) => part.map(|part| part.map(|f| f.into_data().unwrap())),
            Poll::Pending => panic!("a bundle waits for nothing"),
        }
    }

    /// The text comes whole, in parts, each a copy, with its length said before. The place is held
    /// until the last part was taken, and no longer: the next call of the same client finds it.
    #[tokio::test]
    async fn a_bundle_keeps_its_place_until_its_last_part() {
        let limits = limits();
        let text: String = ('a'..='z').cycle().take(2 * PART_BYTES + 7).collect();
        let at = text.as_ptr() as usize;
        let within = at..at + text.len();
        let whole = text.clone();
        let mut body = body(&limits, text, MOST_SENDING);
        let mut got = Vec::new();
        for left in [2 * PART_BYTES + 7, PART_BYTES + 7, 7] {
            assert_eq!(body.size_hint().exact(), Some(left as u64));
            assert!(!body.is_end_stream());
            assert_eq!(limits.key_bundles(), 1);
            let part = next(&mut body).unwrap().unwrap();
            assert_eq!(part.len(), left.min(PART_BYTES));
            assert!(!within.contains(&(part.as_ptr() as usize)));
            got.extend_from_slice(&part);
        }
        assert_eq!(limits.key_bundles(), 0);
        assert!(body.is_end_stream());
        assert!(next(&mut body).is_none());
        assert_eq!(got, whole.into_bytes());
    }

    /// A body dropped before its end gives the place back, whether it was begun or not.
    #[tokio::test]
    async fn a_dropped_bundle_gives_its_place_back() {
        let limits = limits();
        for parts in 0..2 {
            let mut body = body(&limits, "k".repeat(2 * PART_BYTES), MOST_SENDING);
            for _ in 0..parts {
                next(&mut body).unwrap().unwrap();
            }
            assert_eq!(limits.key_bundles(), 1);
            drop(body);
            assert_eq!(limits.key_bundles(), 0);
        }
    }

    /// The time is for the whole bundle: a client that takes a part now and then gets no more of
    /// it. What it reads later is an error, once.
    #[tokio::test(start_paused = true)]
    async fn a_bundle_not_taken_in_time_is_cut_short() {
        let limits = limits();
        let mut body = body(&limits, "k".repeat(9 * PART_BYTES), MOST_SENDING);
        let second = Duration::from_secs(1);
        for _ in 0..4 {
            tokio::time::sleep((MOST_SENDING - second) / 4).await;
            next(&mut body).unwrap().unwrap();
        }
        assert_eq!(limits.key_bundles(), 1);
        tokio::time::sleep(second * 2).await;
        assert_eq!(limits.key_bundles(), 0);
        assert!(!body.is_end_stream());
        assert!(next(&mut body).unwrap().is_err());
        assert!(next(&mut body).is_none());
    }

    /// The same through the server's own listener: a connection that is kept and not read gives the
    /// place back all the same, and ends short of the length it was told.
    #[tokio::test]
    async fn a_connection_that_reads_nothing_loses_its_bundle() {
        const LENGTH: usize = 32 * 1024 * 1024;
        let limits = Arc::new(limits());
        let app =
            axum::Router::new().route(
                "/",
                axum::routing::get({
                    let limits = Arc::clone(&limits);
                    || async move {
                        Body::new(body(&limits, "k".repeat(LENGTH), Duration::from_secs(1)))
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serving = tokio::spawn(crate::listen::serve(
            listener,
            app,
            crate::listen::Transport::Plain,
            Duration::from_secs(30),
            std::future::pending(),
        ));
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let request = b"GET / HTTP/1.1\r\nhost: x\r\n\r\n";
        client.write_all(request).await.unwrap();
        let mut head = vec![0; 1 << 10];
        let n = client.read(&mut head).await.unwrap();
        let head = String::from_utf8_lossy(&head[..n]).to_lowercase();
        assert!(head.starts_with("http/1.1 200"), "{head}");
        assert!(head.contains(&format!("content-length: {LENGTH}\r\n")));
        assert_eq!(limits.key_bundles(), 1);
        for _ in 0..1000 {
            if limits.key_bundles() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(limits.key_bundles(), 0);
        // What the connection and the network held comes, and then the end.
        let (mut got, mut part) = (0, vec![0; 1 << 16]);
        while let Ok(n) = client.read(&mut part).await {
            if n == 0 {
                break;
            }
            got += n;
        }
        assert!(got < LENGTH / 2, "{got}");
        serving.abort();
    }
}

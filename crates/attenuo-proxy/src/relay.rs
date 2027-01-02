//! Handing the answers of the upstreams to their clients: in pieces, and closed from outside
//! when nobody takes them.
//!
//! An answer in memory, or a stream, lives as long as its body. A client that keeps its
//! connection and reads nothing would keep it for as long as it likes, and nothing in the body
//! can run while nobody reads it. So a task watches each body that holds something
//! ([`watched`]):
//!
//! - a **message** that needed a place ([`crate::answer_room`]) and is not whole, or not taken,
//!   `upstream_response_timeout` later ends its answer;
//! - a **stream** whose re-check ([`crate::guard`]) could not run, since nobody read it, is
//!   checked by the task, and closed when the check fails.
//!
//! The client that reads on gets an error, so that it does not take what it got for the whole.
//!
//! A long message goes out in pieces of [`PIECE`], each a copy: what waits in the connection's
//! own buffer then does not keep the whole message in memory.

use std::borrow::Cow;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, TryLockError, Weak};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use axum::body::{Body, Bytes, HttpBody};
use futures_util::Stream;
use http_body::{Frame, SizeHint};
use tokio::time::Instant;

use crate::answer_room::{Held, StreamPlace};
use crate::guard::{StreamEndCause, StreamGuard};

/// The longest part of a message that is handed over at once.
pub(crate) const PIECE: usize = 64 * 1024;

/// What is left of a body.
struct Open {
    /// `None` once it ended or was closed.
    body: Option<Body>,
    /// The rest of the long part that is being handed over.
    rest: Bytes,
    /// Given back with the last piece of a message, or, with `whole`, of the body.
    held: Option<Held>,
    /// All of the body is in memory until its end, whatever part of it was handed over.
    whole: bool,
    /// A stream's place among those open.
    _stream: Option<StreamPlace>,
    /// Closed, for this reason, and the client was not told yet.
    cut: Option<Cow<'static, str>>,
    /// Who waits for the next part of `body`: `None` when that is not asked for now.
    reader: Option<Waker>,
    /// When `body` was last asked for a part.
    asked: Instant,
}

/// Closes the body it was made for from outside ([`watched`]).
pub struct Closer(Weak<Mutex<Open>>);

impl Closer {
    /// Look at what is left of the body, if it is not over and not being read right now.
    fn look<T>(&self, f: impl FnOnce(&mut Open) -> T) -> Look<T> {
        let Some(open) = self.0.upgrade() else {
            return Look::Over;
        };
        let mut open = match open.try_lock() {
            Ok(open) => open,
            Err(TryLockError::Poisoned(e)) => e.into_inner(),
            Err(TryLockError::WouldBlock) => return Look::Busy,
        };
        match open.body {
            Some(_) => Look::At(f(&mut open)),
            None => Look::Over,
        }
    }

    /// Close the body, unless it is over, or, with `since`, was read after that time. A client
    /// that reads on gets an error that says `why`. What the body held is dropped on a thread of
    /// the blocking pool; a guarded stream in it ends for `cause`. Whether it was closed.
    async fn close_unless_read(
        &self,
        why: Cow<'static, str>,
        cause: StreamEndCause,
        since: Option<Instant>,
    ) -> bool {
        loop {
            let closed = self.look(|open| {
                if since.is_some_and(|since| open.asked > since) {
                    return None;
                }
                open.cut = Some(why.clone());
                let kept = (
                    open.body.take(),
                    std::mem::take(&mut open.rest),
                    open.held.take(),
                    open._stream.take(),
                );
                Some((kept, open.reader.take()))
            });
            match closed {
                Look::Over | Look::At(None) => return false,
                Look::At(Some((kept, reader))) => {
                    tokio::task::spawn_blocking(move || {
                        let (body, rest, held, stream) = kept;
                        crate::guard::closing(cause, || drop((body, rest)));
                        if let Some(held) = held {
                            held.give_back();
                        }
                        drop(stream);
                    });
                    if let Some(reader) = reader {
                        reader.wake();
                    }
                    return true;
                }
                // It is being read: a long message is worked on, say.
                Look::Busy => tokio::time::sleep(Duration::from_millis(5)).await,
            }
        }
    }

    /// Close the body if it is not over, as one that was not read: whether it was closed. A
    /// client that reads on gets an error that says `why`.
    pub async fn close(&self, why: &'static str) -> bool {
        let unread = StreamEndCause::RecheckUnavailable;
        self.close_unless_read(why.into(), unread, None).await
    }
}

/// What [`Closer::look`] found.
enum Look<T> {
    Over,
    Busy,
    At(T),
}

/// The body made by [`watched`].
struct Watched {
    open: Arc<Mutex<Open>>,
    size: Option<u64>,
    _watcher: AbortOnDrop,
}

struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// `body`, with `watch` running beside it until it is dropped: the task gets what closes the
/// body.
pub fn watched<F>(body: Body, watch: impl FnOnce(Closer) -> F) -> Body
where
    F: Future<Output = ()> + Send + 'static,
{
    watching(body, None, false, None, watch)
}

fn watching<F>(
    body: Body,
    held: Option<Held>,
    whole: bool,
    stream: Option<StreamPlace>,
    watch: impl FnOnce(Closer) -> F,
) -> Body
where
    F: Future<Output = ()> + Send + 'static,
{
    let size = body.size_hint().exact();
    let open = Arc::new(Mutex::new(Open {
        body: Some(body),
        rest: Bytes::new(),
        held,
        whole,
        _stream: stream,
        cut: None,
        reader: None,
        asked: Instant::now(),
    }));
    let watcher = tokio::spawn(watch(Closer(Arc::downgrade(&open))));
    Body::new(Watched {
        open,
        size,
        _watcher: AbortOnDrop(watcher.abort_handle()),
    })
}

impl Open {
    /// The next piece of the long part, which is gone from memory with its last one.
    fn piece(&mut self) -> Bytes {
        let piece = self.rest.split_to(self.rest.len().min(PIECE));
        let piece = Bytes::copy_from_slice(&piece);
        if self.rest.is_empty() {
            self.rest = Bytes::new();
            self.part_taken();
        }
        piece
    }

    /// The last part of the body is out of memory.
    fn part_taken(&self) {
        if let Some(held) = self.held.as_ref().filter(|_| !self.whole) {
            held.give_back();
        }
    }
}

impl HttpBody for Watched {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let next = {
            let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
            let open = &mut *open;
            if let Some(why) = open.cut.take() {
                return Poll::Ready(Some(Err(axum::Error::new(std::io::Error::other(
                    why.into_owned(),
                )))));
            }
            let Some(body) = open.body.as_mut() else {
                return Poll::Ready(None);
            };
            if !open.rest.is_empty() {
                Poll::Ready(Some(Ok(Frame::data(open.piece()))))
            } else {
                open.asked = Instant::now();
                open.reader = None;
                let next = Pin::new(body).poll_frame(cx);
                match next {
                    Poll::Pending => {
                        open.reader = Some(cx.waker().clone());
                        Poll::Pending
                    }
                    Poll::Ready(None) => {
                        open.body = None;
                        if let Some(held) = open.held.take() {
                            held.give_back();
                        }
                        Poll::Ready(None)
                    }
                    Poll::Ready(Some(Ok(frame))) => Poll::Ready(Some(Ok(frame.map_data(|data| {
                        if data.len() <= PIECE {
                            open.part_taken();
                            return data;
                        }
                        open.rest = data;
                        open.piece()
                    })))),
                    failed @ Poll::Ready(Some(Err(_))) => failed,
                }
            }
        };
        if let (Some(left), Poll::Ready(Some(Ok(frame)))) = (self.size.as_mut(), &next) {
            *left -= frame.data_ref().map_or(0, |d| d.len() as u64).min(*left);
        }
        next
    }

    fn size_hint(&self) -> SizeHint {
        self.size
            .map_or_else(SizeHint::default, SizeHint::with_exact)
    }
}

/// The body of a plain answer that is whole in memory and may hold places: they are given back
/// with its last piece, or after `time`, when the client has not taken it by then.
pub(crate) fn whole(bytes: Vec<u8>, held: Held, time: Duration) -> Body {
    held.only(bytes.len());
    held.goes_on();
    in_time(Body::from(bytes), held, false, time)
}

/// As [`whole`], for a body that gives what is in memory in parts, all of which stays there until
/// the last one.
pub(crate) fn parts(body: Body, held: Held, time: Duration) -> Body {
    held.goes_on();
    in_time(body, held, true, time)
}

fn in_time(body: Body, held: Held, whole: bool, time: Duration) -> Body {
    let Some(since) = held.since() else {
        return body;
    };
    watching(body, Some(held), whole, None, |closer| async move {
        tokio::time::sleep_until(since + time).await;
        if closer.close(NOT_TAKEN).await {
            tracing::info!("answer not taken by its client in time: closed");
        }
    })
}

/// What a client that reads on gets told of an answer that was closed.
const NOT_TAKEN: &str = "attenuo: answer ended: a message was not complete, or not taken, in time";

/// The body of a stream: `events`, guarded ([`crate::guard::guard_stream`]) by `guard`, whose
/// messages hold `held` and may take `time` each. `place` is its own among the streams open.
pub(crate) fn stream<S>(
    events: S,
    guard: StreamGuard,
    held: Held,
    place: StreamPlace,
    time: Duration,
) -> Body
where
    S: Stream<Item = Result<Bytes, std::io::Error>> + Send + 'static,
{
    let guard = Arc::new(guard);
    let ended = Arc::new(AtomicBool::new(false));
    let body = Body::from_stream(crate::guard::guard_stream_shared(
        events,
        guard.clone(),
        ended.clone(),
        true,
    ));
    watching(body, Some(held.clone()), false, Some(place), |closer| {
        watch_stream(closer, guard, ended, held, time)
    })
}

/// Close the stream once a message in it has had its `time`, and once its re-check fails while
/// nobody asks it for more: its client does not read, or is slow to take a long message. While
/// the client waits for the next event, and until it is half an interval late to ask for it, the
/// stream checks itself.
async fn watch_stream(
    closer: Closer,
    guard: Arc<StreamGuard>,
    ended: Arc<AtomicBool>,
    held: Held,
    time: Duration,
) {
    let often = (guard.interval / 2)
        .min(time / 4)
        .max(Duration::from_millis(1));
    let late = guard.interval + guard.interval / 2;
    let mut checked = Instant::now();
    loop {
        tokio::time::sleep(often).await;
        if held.since().is_some_and(|since| since.elapsed() >= time) {
            if closer.close(NOT_TAKEN).await {
                tracing::info!(
                    "response stream closed: a message was not complete, or not taken, in time"
                );
            }
            return;
        }
        let asked = match closer.look(|open| open.reader.is_none().then_some(open.asked)) {
            Look::Over => return,
            Look::Busy | Look::At(None) => continue,
            Look::At(Some(asked)) => asked,
        };
        if asked.elapsed() < late || checked.elapsed() < guard.interval {
            continue;
        }
        let Some(cause) = guard.ends_unread().await else {
            checked = Instant::now();
            continue;
        };
        // One that reads again by now checks itself at once, and gets the last event.
        if closer
            .close_unless_read(cause.told().into(), cause.cause(), Some(asked))
            .await
        {
            // One whose client did not take the last event of its own re-check has its record.
            if !ended.load(Ordering::SeqCst) {
                guard.record_unread(cause).await;
            }
            return;
        }
        checked = Instant::now();
    }
}

#[cfg(test)]
#[path = "relay_tests.rs"]
mod tests;

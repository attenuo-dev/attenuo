use std::sync::atomic::{AtomicBool, Ordering};

use attenuo_core::Capability;
use futures_util::StreamExt;

use super::*;
use crate::answer_room::{AnswerRoom, Meter, WHOLE};
use crate::guard::STREAM_END_TOOL;
use crate::records::RecordWindow;
use crate::request_body::Values;
use crate::session::SessionPool;
use crate::testing::{test_chain, StaticAuthorizer};

const LONG: usize = 300_000;
const TIME: Duration = Duration::from_millis(400);

fn room() -> Arc<AnswerRoom> {
    AnswerRoom::new(WHOLE, SessionPool::named("whole", None, 8), 8)
}

/// What an answer holds that has `bytes` bytes in memory.
async fn held(room: &Arc<AnswerRoom>, bytes: &[u8]) -> Held {
    let mut meter = Meter::new(room.of("a"), Values::default(), 16 << 20);
    meter.read(bytes).await.unwrap();
    meter.held()
}

fn free(room: &Arc<AnswerRoom>) -> bool {
    let (medium, large, streams, _) = room.now();
    (medium, large, streams) == (WHOLE.medium, WHOLE.large, 0)
}

async fn until(what: &str, mut is: impl FnMut() -> bool) {
    for _ in 0..1_000 {
        if is() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("never: {what}");
}

/// A long answer goes out whole, in pieces, with its length known from the start, and its place
/// is free once its last piece was taken.
#[tokio::test]
async fn a_long_answer_goes_out_in_pieces() {
    let room = room();
    let text: Vec<u8> = (0..LONG)
        .map(|i| b"abcdefghijklmnopqrstuvw"[i % 23])
        .collect();
    let body = whole(text.clone(), held(&room, &text).await, TIME);
    assert_eq!(body.size_hint().exact(), Some(LONG as u64));
    let mut body = body.into_data_stream();
    let mut got = Vec::new();
    while let Some(piece) = body.next().await {
        let piece = piece.unwrap();
        assert!(piece.len() <= PIECE);
        got.extend_from_slice(&piece);
        assert_eq!(free(&room), got.len() == LONG);
    }
    assert!(got == text);
    assert!(free(&room));
}

/// A short answer needs no place, and nothing watches it.
#[tokio::test]
async fn a_short_answer_goes_out_as_it_is() {
    let room = room();
    let body = whole(b"short".to_vec(), held(&room, b"short").await, TIME);
    let mut body = body.into_data_stream();
    tokio::time::sleep(TIME * 2).await;
    assert_eq!(body.next().await.unwrap().unwrap(), "short");
    assert!(body.next().await.is_none());
}

/// An answer that was large while it was parsed keeps what its bytes need once it was written.
#[tokio::test]
async fn a_written_answer_keeps_the_places_of_its_bytes() {
    let room = room();
    let held = held(&room, &b"[".repeat(60_000)).await;
    assert_eq!(room.now().1, WHOLE.large - 1);
    let body = whole(vec![b'x'; LONG], held, TIME);
    assert_eq!(
        (room.now().0, room.now().1),
        (WHOLE.medium - 1, WHOLE.large)
    );
    drop(body);
    assert!(free(&room));
}

/// A body is closed as one that nobody reads only when it was not read since it was looked at.
#[tokio::test]
async fn a_body_that_is_read_again_is_not_closed() {
    let (give, closer) = tokio::sync::oneshot::channel();
    let body = watched(Body::from("text"), |closer| async move {
        let _ = give.send(closer);
    });
    let closer = closer.await.ok().unwrap();
    let mut body = body.into_data_stream();
    let unread = StreamEndCause::RecheckUnavailable;
    let before = Instant::now();
    tokio::time::sleep(Duration::from_millis(5)).await;
    assert_eq!(body.next().await.unwrap().unwrap(), "text");
    let close = |since| closer.close_unless_read("why".into(), unread, Some(since));
    assert!(!close(before).await);
    assert!(close(Instant::now()).await);
    assert!(body.next().await.unwrap().is_err());
}

/// An answer that its client does not take in time is closed: its memory and its place are free,
/// and the client that reads on gets an error.
#[tokio::test]
async fn an_answer_that_is_not_taken_is_closed_in_time() {
    let room = room();
    let text = vec![b'x'; LONG];
    let since = Instant::now();
    let body = whole(text.clone(), held(&room, &text).await, TIME);
    let mut body = body.into_data_stream();
    assert_eq!(body.next().await.unwrap().unwrap().len(), PIECE);
    until("the place is free", || free(&room)).await;
    assert!(since.elapsed() >= TIME);
    let cut = body.next().await.unwrap().unwrap_err().to_string();
    assert!(cut.contains("not taken, in time"), "{cut}");
    assert!(body.next().await.is_none());
    // One whose client goes away gives its place back at once.
    let body = whole(text.clone(), held(&room, &text).await, TIME);
    assert!(!free(&room));
    drop(body);
    assert!(free(&room));
}

/// Says whether it was dropped.
struct Dropped(Arc<AtomicBool>);

impl Drop for Dropped {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

fn recorded(auth: &StaticAuthorizer) -> usize {
    let decisions = auth.decisions();
    decisions
        .iter()
        .filter(|d| d.tool == STREAM_END_TOOL)
        .count()
}

struct OpenStream {
    auth: Arc<StaticAuthorizer>,
    room: Arc<AnswerRoom>,
    gone: Arc<AtomicBool>,
    body: axum::body::BodyDataStream,
}

/// A stream that gives `first` and then nothing, checked every 50 ms.
async fn open(first: Vec<u8>, time: Duration) -> OpenStream {
    let read = first.clone();
    open_with(Some(first), &read, time, true).await
}

/// As [`open`], where `read` is what was read of its message, and the stream is a `listen`
/// stream or the answer to a `POST`.
async fn open_with(
    first: Option<Vec<u8>>,
    read: &[u8],
    time: Duration,
    listen: bool,
) -> OpenStream {
    let chain = test_chain("user:a", "agent:a", [Capability::new("s", "*")]);
    let auth = Arc::new(StaticAuthorizer::new().with_chain("a", chain.clone()));
    let mut guard = StreamGuard::new(auth.clone(), chain, Duration::from_millis(50))
        .recording("s", None, false);
    if listen {
        guard = guard.listen(Arc::new(RecordWindow::new(Duration::from_secs(60))));
    }
    let room = room();
    let gone = Arc::new(AtomicBool::new(false));
    let dropped = Dropped(gone.clone());
    let held = held(&room, read).await;
    let place = room.of("a").stream(false).ok().unwrap();
    let events = futures_util::stream::iter(first.map(|first| Ok(Bytes::from(first))))
        .chain(futures_util::stream::pending())
        .map(move |event| {
            let _ = &dropped;
            event
        });
    let body = stream(events, guard, held, place, time).into_data_stream();
    OpenStream {
        auth,
        room,
        gone,
        body,
    }
}

const SHORT: &[u8] = b"data: 1\n\n";

/// A stream that nobody reads is checked all the same: it stays while its lease lives, and is
/// closed, recorded and out of memory once it does not.
#[tokio::test]
async fn a_stream_that_nobody_reads_ends_with_its_lease() {
    let mut s = open(SHORT.to_vec(), TIME).await;
    tokio::time::sleep(TIME).await;
    assert!(!s.gone.load(Ordering::SeqCst));
    assert_eq!(s.room.now().2, 1);
    s.auth.revoke("a");
    until("the stream is gone", || s.gone.load(Ordering::SeqCst)).await;
    until("its place is free", || free(&s.room)).await;
    until("its end is recorded", || recorded(&s.auth) == 1).await;
    let cut = s.body.next().await.unwrap().unwrap_err().to_string();
    assert!(cut.contains("stream ended"), "{cut}");
    assert!(s.body.next().await.is_none());
}

/// A stream that is read gets its last event from its own re-check, and one record.
#[tokio::test]
async fn a_stream_that_is_read_ends_itself() {
    let mut s = open(SHORT.to_vec(), TIME).await;
    assert_eq!(s.body.next().await.unwrap().unwrap(), SHORT);
    s.auth.revoke("a");
    let last = s.body.next().await.unwrap().unwrap();
    assert!(
        String::from_utf8_lossy(&last).contains("event:"),
        "{last:?}"
    );
    assert!(s.body.next().await.is_none());
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(recorded(&s.auth), 1);
    drop(s.body);
    assert!(free(&s.room));
}

/// A long message that its client does not take in time ends its stream. A short one may wait
/// for as long as the stream lives.
#[tokio::test]
async fn a_long_message_that_is_not_taken_ends_its_stream() {
    let mut long = b"data: ".to_vec();
    long.resize(LONG, b'1');
    long.extend_from_slice(b"\n\n");
    let mut s = open(long, TIME).await;
    let short = open(SHORT.to_vec(), TIME).await;
    until("the stream is gone", || s.gone.load(Ordering::SeqCst)).await;
    until("its places are free", || free(&s.room)).await;
    let cut = s.body.next().await.unwrap().unwrap_err().to_string();
    assert!(cut.contains("not taken, in time"), "{cut}");
    assert!(!short.gone.load(Ordering::SeqCst));
}

/// A client that waits for a long message which does not come to its end is told in time.
#[tokio::test]
async fn a_client_that_waits_is_told_that_its_stream_ended() {
    let mut s = open_with(None, &vec![b'1'; LONG], TIME, true).await;
    let next = tokio::time::timeout(Duration::from_secs(10), s.body.next()).await;
    let cut = next.expect("an answer in time").unwrap().unwrap_err();
    assert!(cut.to_string().contains("not complete"), "{cut}");
    until("its places are free", || free(&s.room)).await;
}

/// Closing a body wakes the client that waits for its next part.
#[tokio::test]
async fn closing_a_body_wakes_its_reader() {
    let (give, closer) = tokio::sync::oneshot::channel();
    let nothing = futures_util::stream::pending::<Result<Bytes, std::io::Error>>();
    let body = watched(Body::from_stream(nothing), |closer| async move {
        let _ = give.send(closer);
    });
    let closer = closer.await.ok().unwrap();
    let mut body = body.into_data_stream();
    let reads = tokio::spawn(async move { body.next().await.unwrap().is_err() });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(closer.close("why").await);
    let woken = tokio::time::timeout(Duration::from_secs(10), reads).await;
    assert!(woken.expect("the reader wakes").unwrap());
}

/// A body that is whole in memory and goes out in parts keeps its places until the last one.
#[tokio::test]
async fn a_body_in_parts_keeps_its_places_until_its_end() {
    let room = room();
    let held = held(&room, &vec![b'1'; LONG]).await;
    let events = [SHORT, SHORT].map(|e| Ok::<_, std::io::Error>(Bytes::from_static(e)));
    let body = Body::from_stream(futures_util::stream::iter(events));
    let mut body = parts(body, held, Duration::from_secs(60)).into_data_stream();
    for _ in 0..2 {
        assert_eq!(body.next().await.unwrap().unwrap(), SHORT);
        assert!(!free(&room));
    }
    assert!(body.next().await.is_none());
    assert!(free(&room));
}

/// The client has its own time to take such a body, whatever it took to arrive.
#[tokio::test]
async fn a_body_in_parts_has_its_time_to_be_taken() {
    let room = room();
    let held = held(&room, &vec![b'1'; LONG]).await;
    tokio::time::sleep(TIME * 3 / 4).await;
    let events = futures_util::stream::iter([Ok::<_, std::io::Error>(Bytes::from_static(SHORT))]);
    let mut body = parts(Body::from_stream(events), held, TIME).into_data_stream();
    tokio::time::sleep(TIME / 2).await;
    assert_eq!(body.next().await.unwrap().unwrap(), SHORT);
}

/// A stream whose client takes a long message piece by piece is checked meanwhile.
#[tokio::test]
async fn a_client_that_is_slow_to_take_a_message_is_checked() {
    let mut s = open(vec![b'1'; 200 * PIECE], Duration::from_secs(60)).await;
    assert_eq!(s.body.next().await.unwrap().unwrap().len(), PIECE);
    s.auth.revoke("a");
    let mut taken = 1;
    let cut = loop {
        tokio::time::sleep(Duration::from_millis(20)).await;
        match s.body.next().await.unwrap() {
            Ok(_) => taken += 1,
            Err(cut) => break cut.to_string(),
        }
    };
    assert!(cut.contains("stream ended"), "{cut}");
    assert!(taken < 200, "{taken}");
    until("its end is recorded", || recorded(&s.auth) == 1).await;
}

/// A stream whose client waits is not closed from outside while its own re-check is slow: the
/// client gets the last event, and there is one record, also when the client takes nothing more.
/// (The answer to a `POST`: no window holds a second record of it back.)
#[tokio::test]
async fn a_slow_record_of_an_end_is_written_once() {
    let mut s = open_with(Some(SHORT.to_vec()), SHORT, TIME, false).await;
    assert_eq!(s.body.next().await.unwrap().unwrap(), SHORT);
    s.auth.slow_rejections(Duration::from_millis(400));
    s.auth.revoke("a");
    let last = s.body.next().await.unwrap().unwrap();
    assert!(last.starts_with(b"event: message"), "{last:?}");
    until("the stream is closed", || s.gone.load(Ordering::SeqCst)).await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(s.auth.rejection_attempts(), 1);
    assert_eq!(recorded(&s.auth), 1);
}

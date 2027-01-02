use std::time::Duration;

use serde_json::{json, Value};

use super::*;
use crate::request_body::tests::{made_before_a_fault, Gen};

/// A message never costs less than what the parser makes of it, as a body and as an event of a
/// stream: behind lines that open a string, in whatever pieces it comes, and when it is no JSON,
/// up to its fault.
#[test]
fn the_count_is_never_below_what_the_parser_makes() {
    let mut g = Gen(0x51_7cc1_b727_220a);
    let mut whole = 0;
    for _ in 0..20_000 {
        let mut text = g.json(4);
        if g.below(3) == 0 {
            let at = g.below(text.len() + 1);
            if text.is_char_boundary(at) {
                text.insert_str(at, ["\"", "\\", "\n", "[", "{"][g.below(5)]);
            }
        }
        let before = ["", ": a \" comment\n", "event: \"\n", "id: \\\"\r\n"][g.below(4)];
        let event = format!("{before}data: {}\n\n", text.replace('\n', "\ndata: "));
        let value = serde_json::from_str::<Value>(&text).ok();
        assert_eq!(crate::sse::event_json(event.as_bytes()), value, "{event}");
        whole += usize::from(value.is_some());
        let made = made_before_a_fault(&text);
        let piece = 1 + g.below(9);
        for (mut values, text) in [(Values::default(), &text), (Values::of_events(), &event)] {
            text.as_bytes().chunks(piece).for_each(|c| values.read(c));
            assert!(values.count() >= made, "{text}");
        }
    }
    assert!((10_000..19_000).contains(&whole), "{whole}");
}

const BODY: usize = 4 * 1024 * 1024;

fn room(places: Places, streams: usize, each: usize) -> Arc<AnswerRoom> {
    AnswerRoom::new(places, SessionPool::named("whole", None, streams), each)
}

fn meter(room: &Arc<AnswerRoom>, principal: &str) -> Meter {
    Meter::new(room.of(principal), Values::default(), BODY)
}

/// Whether `work` is still waiting after all others had a turn.
async fn waits(work: impl std::future::Future) -> bool {
    tokio::time::timeout(Duration::from_millis(20), work)
        .await
        .is_err()
}

fn bytes_that_cost(cost: u64) -> Vec<u8> {
    let each = super::cost(&Values::default(), 1_000_000) - super::cost(&Values::default(), 0);
    vec![b'x'; usize::try_from(cost * 1_000_000 / each).unwrap()]
}

/// A small message takes no place, a medium one a medium one, and a large one both. The next
/// message starts without any, and the end of the answer, however it comes, gives all back.
#[tokio::test]
async fn a_message_takes_the_places_of_its_size() {
    let room = room(WHOLE, 8, 8);
    let mut m = meter(&room, "a");
    m.read(&bytes_that_cost(SMALL - 10_000)).await.unwrap();
    assert_eq!(room.now(), (64, 8, 0, 1));
    assert_eq!(m.held().since(), None);
    m.read(&bytes_that_cost(20_000)).await.unwrap();
    assert_eq!(room.now(), (63, 8, 0, 1));
    assert!(m.held().since().is_some());
    m.next(b"");
    assert_eq!(room.now(), (64, 8, 0, 1));
    m.read(&vec![b'x'; BODY / 2]).await.unwrap();
    assert_eq!(room.now(), (63, 7, 0, 1));
    // One text of the largest body never costs too much, and more than it may cost is refused.
    let mut largest_text = meter(&room, "b");
    largest_text.read(&vec![b'x'; BODY]).await.unwrap();
    let dear = b"[".repeat(BODY);
    assert_eq!(largest_text.read(&dear).await, Err(TooDear));
    drop(largest_text);
    // What is left of it in memory decides what it keeps.
    let held = m.held();
    drop(m);
    held.only(BODY);
    assert_eq!(room.now(), (63, 8, 0, 1));
    held.only(1_000);
    assert_eq!(room.now(), (64, 8, 0, 1));
    drop(held);
    assert_eq!(room.now(), (64, 8, 0, 0));
}

/// Values are counted beside the bytes: a short message of many lists needs a place.
#[tokio::test]
async fn a_short_message_of_many_values_is_no_small_one() {
    let room = room(WHOLE, 8, 8);
    let mut m = meter(&room, "a");
    m.read(&b"[".repeat(1_000)).await.unwrap();
    assert_eq!(room.now().0, 63);
}

/// What was read of the next message together with the end of one is counted for the next.
#[tokio::test]
async fn the_start_of_the_next_message_is_counted() {
    let room = room(WHOLE, 8, 8);
    let mut m = meter(&room, "a");
    m.next(&b"[".repeat(1_000));
    m.read(b"x").await.unwrap();
    assert_eq!(room.now().0, 63);
    m.next(&bytes_that_cost(SMALL - 1_000));
    assert_eq!(room.now().0, 64);
    m.read(&bytes_that_cost(2_000)).await.unwrap();
    assert_eq!(room.now().0, 63);
}

/// One principal has its part of the places and leaves the rest to others. A message that
/// finds none waits until one is given back, and one that stops waiting has taken none.
#[tokio::test]
async fn a_principal_waits_for_its_own_messages_first() {
    let room = room(TENANT, 8, 8);
    let medium = bytes_that_cost(SMALL + 10_000);
    let mut of_a = Vec::new();
    for _ in 0..TENANT.medium_each {
        let mut m = meter(&room, "a");
        m.read(&medium).await.unwrap();
        of_a.push(m);
    }
    let mut next = meter(&room, "a");
    assert!(waits(next.read(&medium)).await);
    let mut of_b = Vec::new();
    for _ in 0..TENANT.medium_each {
        let mut m = meter(&room, "b");
        m.read(&medium).await.unwrap();
        of_b.push(m);
    }
    assert_eq!(room.now(), (0, 2, 0, 2));
    let mut of_c = meter(&room, "c");
    assert!(waits(of_c.read(&medium)).await);
    assert_eq!(room.now().0, 0);
    drop(of_a.pop());
    assert_eq!(room.now().0, 1);
    of_c.read(b"x").await.unwrap();
    drop(of_b);
    next.read(b"x").await.unwrap();
    // The same for the large places.
    let mut large = meter(&room, "d");
    large.expect(BODY / 2).await.unwrap();
    assert_eq!(room.now().1, 1);
    let mut second = meter(&room, "d");
    assert!(waits(second.expect(BODY / 2)).await);
    assert_eq!(room.now().1, 1, "another principal finds one");
}

/// The time of a message starts with its place, and again when it goes on to the client.
#[tokio::test(start_paused = true)]
async fn the_time_of_a_message_starts_again_when_it_goes_on() {
    let room = room(WHOLE, 8, 8);
    let mut m = meter(&room, "a");
    let held = m.held();
    held.goes_on();
    assert_eq!(held.since(), None);
    m.read(&bytes_that_cost(SMALL + 10_000)).await.unwrap();
    let first = held.since().unwrap();
    tokio::time::advance(Duration::from_secs(5)).await;
    m.read(b"x").await.unwrap();
    assert_eq!(held.since(), Some(first));
    held.goes_on();
    assert_eq!(held.since(), Some(first + Duration::from_secs(5)));
}

/// The time of a message does not run while it waits for a large place.
#[tokio::test(start_paused = true)]
async fn the_time_of_a_message_stands_still_while_it_waits() {
    let room = room(TENANT, 8, 8);
    let mut first = meter(&room, "a");
    first.expect(BODY / 2).await.unwrap();
    let mut m = meter(&room, "a");
    let held = m.held();
    m.expect(BODY / 8).await.unwrap();
    assert_eq!(held.since(), Some(Instant::now()));
    let waiting = tokio::spawn(async move {
        m.expect(BODY / 2).await.unwrap();
        m
    });
    tokio::time::sleep(Duration::from_secs(500)).await;
    assert_eq!(held.since(), None);
    drop(first);
    let _m = waiting.await.unwrap();
    assert_eq!(held.since(), Some(Instant::now()));
}

/// A task that still reads a message keeps its places when the answer gives them back.
#[tokio::test]
async fn a_record_keeps_the_places_of_its_message() {
    let room = room(WHOLE, 8, 8);
    let mut m = meter(&room, "a");
    assert!(m.held().kept().is_none());
    m.expect(BODY / 2).await.unwrap();
    let kept = m.held().kept().unwrap();
    m.next(b"");
    assert_eq!(room.now(), (63, 7, 0, 1));
    drop(m);
    assert_eq!(room.now(), (63, 7, 0, 1));
    drop(kept);
    assert_eq!(room.now(), (64, 8, 0, 0));
}

/// The streams of a principal, and of the room, are bounded: each refusal says which of the
/// two it is, and is told once. A place that is dropped is free again.
#[tokio::test]
async fn the_streams_open_are_bounded() {
    let told = Arc::new(Mutex::new(Vec::new()));
    let tell = Arc::clone(&told);
    let pool = SessionPool::named("whole", None, 3);
    let room = AnswerRoom::counting(WHOLE, pool, 2, move |why| tell.lock().unwrap().push(why));
    let (a, b) = (room.of("a"), room.of("b"));
    let mut of_a = vec![a.stream(false).ok().unwrap(), a.stream(false).ok().unwrap()];
    assert_eq!(a.stream(false).err(), Some(NoStream::Principal));
    let _of_b = b.stream(false).ok().unwrap();
    assert_eq!(b.stream(false).err(), Some(NoStream::Room("whole")));
    assert_eq!(room.now().2, 3);
    // Asked for an answer that is left out without a stream: nothing is refused.
    assert_eq!(a.stream_if_free().err(), Some(NoStream::Principal));
    of_a.pop();
    assert!(b.stream(false).is_ok());
    assert_eq!(
        *told.lock().unwrap(),
        [NoStream::Principal, NoStream::Room("whole")]
    );
    // The principal is one for as long as anything of it is open.
    drop(a);
    assert_eq!(room.of("a").stream(false).ok().map(|_| ()), Some(()));
    let _second = room.of("a").stream(false).ok().unwrap();
    assert_eq!(room.of("a").stream(false).err(), Some(NoStream::Principal));
    drop((of_a, _second));
    assert_eq!(room.now(), (64, 8, 1, 1));
}

/// Listen streams have at most three quarters of each bound, and calls can have all of it: also
/// when other calls are open, and again once a listen stream has ended. What a listen stream is
/// refused counts nowhere.
#[test]
fn listen_streams_leave_places_for_calls() {
    let pool = SessionPool::named("whole", None, 8);
    let room = AnswerRoom::new(WHOLE, pool, 4);
    let (a, b, c) = (room.of("a"), room.of("b"), room.of("c"));
    let listen = |of: &Arc<Principal>| of.stream(true);
    let mut of_a: Vec<_> = (0..3).map(|_| listen(&a).ok().unwrap()).collect();
    assert_eq!(listen(&a).err(), Some(NoStream::Principal));
    let mut others: Vec<_> = (0..3).map(|_| listen(&b).ok().unwrap()).collect();
    assert_eq!(listen(&c).err(), Some(NoStream::Room("whole")));
    assert_eq!(room.now().2, 6);
    others.push(a.stream(false).ok().unwrap());
    assert_eq!(a.stream(false).err(), Some(NoStream::Principal));
    others.push(c.stream(false).ok().unwrap());
    assert_eq!(c.stream(false).err(), Some(NoStream::Room("whole")));
    // A place that a call gives back is not one for a listen stream, and the other way round.
    others.pop();
    assert_eq!(listen(&c).err(), Some(NoStream::Room("whole")));
    of_a.pop();
    assert!(listen(&c).is_ok());
    assert!(listen(&a).is_ok());
    drop((of_a, others));
    assert_eq!(room.now().2, 0);
    // A refusal by the whole left nothing counted for `c`.
    for of in [&a, &c] {
        let all: Result<Vec<_>, _> = (0..3).map(|_| listen(of)).collect();
        assert!(all.is_ok(), "{:?}", all.err());
    }
}

/// The listen streams of a pool: three quarters of it, and at least one place is left for
/// calls in the smallest.
#[test]
fn the_most_listen_streams_of_a_pool() {
    let at = [0, 1, 2, 3, 4, 5, 8, 35, 128, 512, 4_096].map(listen_most);
    assert_eq!(at, [0, 0, 1, 2, 3, 3, 6, 26, 96, 384, 3_072]);
}

/// A tenant's places are fewer than the whole, and one principal never has all of them.
#[test]
fn a_principal_never_has_all_places() {
    for p in [WHOLE, TENANT] {
        assert!(p.medium_each < p.medium && p.large_each < p.large);
        assert!(p.medium_each >= 1 && p.large_each >= 1);
    }
    const { assert!(TENANT.medium < WHOLE.medium && TENANT.large < WHOLE.large) };
}

/// Usual answers are small.
#[test]
fn usual_answers_are_small() {
    let text = json!({"jsonrpc": "2.0", "id": 1, "result": {"content": [
        {"type": "text", "text": "x".repeat(16_000)},
    ]}});
    let row = json!({"id": 17, "name": "a name", "labels": ["one", "two"], "open": true});
    let rows = json!({"jsonrpc": "2.0", "id": 1, "result": {"structuredContent": {
        "rows": vec![row; 50],
    }}});
    for message in [text, rows] {
        let message = message.to_string();
        let mut values = Values::default();
        values.read(message.as_bytes());
        let cost = cost(&values, message.len());
        assert!(cost <= SMALL, "{cost}");
    }
}

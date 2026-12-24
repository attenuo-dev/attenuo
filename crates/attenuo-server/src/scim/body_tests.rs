use std::convert::Infallible;
use std::time::Instant;

use axum::body::{Body, Bytes};
use axum::http::HeaderValue;
use futures_util::stream;

use super::super::limits::group_body_limit;
use super::*;

const LIMIT: usize = BODY_LIMIT * 4;
const MOST_IDS: usize = 1000;
const WAIT: Duration = Duration::from_millis(50);

/// The parts of a request whose body says that it has `size` bytes, or says nothing.
fn parts(size: Option<usize>) -> request::Parts {
    let mut parts = axum::extract::Request::new(()).into_parts().0;
    if let Some(size) = size {
        let size = HeaderValue::from(size);
        parts.headers.insert(header::CONTENT_LENGTH, size);
    }
    parts
}

/// A body of `size` bytes in frames, and its request: with a length, or without one.
fn body(size: usize, with_length: bool) -> (request::Parts, Body) {
    let frame = 16 * 1024;
    let frames = (0..size.div_ceil(frame))
        .map(move |i| Bytes::from(vec![b'x'; frame.min(size - i * frame)]))
        .map(Ok::<_, Infallible>);
    let parts = parts(with_length.then_some(size));
    (parts, Body::from_stream(stream::iter(frames)))
}

async fn read(long: &LongBodies, size: usize, with_length: bool) -> Result<ReadBody, u16> {
    let (parts, body) = body(size, with_length);
    long.read(&parts, body, WAIT)
        .await
        .map_err(|e| e.status().as_u16())
}

#[tokio::test]
async fn a_body_takes_its_part_of_the_bound_and_gives_it_back() {
    let long = LongBodies::new(LIMIT, MOST_IDS);
    let all = 2 * long.memory(LIMIT);
    assert_eq!(long.free(), all);
    for (size, with_length, taken) in [
        (0, true, 0),
        (BODY_LIMIT, true, 0),
        (BODY_LIMIT, false, 0),
        (BODY_LIMIT + 1, true, BODY_LIMIT + 1),
        // Without a length nobody knows how long it gets.
        (BODY_LIMIT + 1, false, LIMIT),
        (LIMIT, true, LIMIT),
        (LIMIT, false, LIMIT),
    ] {
        let read = read(&long, size, with_length).await.unwrap();
        assert_eq!(read.bytes().len(), size);
        assert_eq!(
            long.free(),
            all - long.memory(taken),
            "{size} {with_length}"
        );
        // The bytes go, and what was read of them is in memory still.
        let held = read.into_held();
        assert_eq!(
            long.free(),
            all - long.memory(taken),
            "{size} {with_length}"
        );
        drop(held);
        assert_eq!(long.free(), all);
    }
    for with_length in [true, false] {
        assert_eq!(
            read(&long, LIMIT + 1, with_length).await.err(),
            Some(413),
            "{with_length}"
        );
        assert_eq!(long.free(), all);
    }
}

/// No byte of a body that says that it is too long is read.
#[tokio::test]
async fn a_body_that_says_that_it_is_too_long_is_not_read() {
    let never = Body::from_stream(stream::pending::<Result<Bytes, Infallible>>());
    let long = LongBodies::new(LIMIT, MOST_IDS);
    let parts = parts(Some(LIMIT + 1));
    let refused = long.read(&parts, never, Duration::from_secs(3600)).await;
    assert_eq!(refused.err().unwrap().status(), 413);
}

/// Two full bodies fit. A third one waits, and goes on when one of them ends. A short one never
/// waits.
#[tokio::test]
async fn a_long_body_waits_for_room_and_a_short_one_does_not() {
    let long = Arc::new(LongBodies::new(LIMIT, MOST_IDS));
    let all = long.free();
    let one = read(&long, LIMIT, true).await.unwrap();
    let two = read(&long, LIMIT, false).await.unwrap();
    assert_eq!(long.free(), 0);
    for with_length in [true, false] {
        read(&long, BODY_LIMIT, with_length).await.unwrap();
        let begin = Instant::now();
        assert_eq!(
            read(&long, BODY_LIMIT + 1, with_length).await.err(),
            Some(503)
        );
        assert!(begin.elapsed() >= WAIT);
    }
    let waits = tokio::spawn({
        let long = long.clone();
        async move {
            let (parts, body) = body(LIMIT, true);
            let read = long.read(&parts, body, Duration::from_secs(60)).await;
            read.map(|b| b.bytes().len()).map_err(|e| e.status())
        }
    });
    tokio::time::sleep(WAIT).await;
    assert!(!waits.is_finished());
    drop(one);
    assert_eq!(waits.await.unwrap(), Ok(LIMIT));
    drop(two);
    assert_eq!(long.free(), all);
}

/// The answer of a call that finds no room says when to come back.
#[tokio::test]
async fn no_room_is_a_503_with_a_time_to_wait() {
    let long = LongBodies::new(LIMIT, MOST_IDS);
    let _all = [
        long.take(LIMIT, WAIT).await.unwrap(),
        long.take(LIMIT, WAIT).await.unwrap(),
    ];
    let refused = long.take(1, WAIT).await.unwrap_err();
    let answer = axum::response::IntoResponse::into_response(refused);
    assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(answer.headers()[header::RETRY_AFTER], "1");
}

/// What a body takes is memory: three times its text, or what the store needs for the ids that can be
/// in it, and never more than for the most ids of one call.
#[test]
fn a_body_is_counted_by_the_memory_that_it_can_take() {
    // The caps as they are without a setting, and the largest ones.
    for (members, accounts, full) in [(20_000, 5_000, 30_916_608), (200_000, 100_000, 307_396_608)]
    {
        let limit = group_body_limit(members);
        let long = LongBodies::new(limit, members + accounts);
        assert_eq!(long.memory(limit), full);
        assert_eq!(long.free(), 2 * full);
        // Whatever a call is, it takes this much with its text, and this much in the store.
        let mut last = 0;
        for text in (BODY_LIMIT..=limit).step_by(limit / 100) {
            let memory = long.memory(text);
            assert!(memory >= text * 3 && memory >= last);
            let ids = text / 39;
            let in_the_store = (ids.min(accounts) * 770).max(ids.min(members + accounts) * 435);
            assert!(memory >= in_the_store, "{text}: {memory} < {in_the_store}");
            last = memory;
        }
    }
    let few = LongBodies::new(LIMIT, 10);
    assert_eq!(few.memory(390), 10 * 450);
    assert_eq!(few.memory(3900), 3 * 3900);
}

/// A list of as many members as each setting allows, with a `$ref`, a `type` and a `display` of 200
/// bytes for each, is not longer than the limit.
#[test]
fn a_full_list_fits_into_the_limit() {
    for max_members in [1, 7, 1_000, 200_000] {
        let id = "2819c223-7f76-453a-919d-413861904646";
        let member = serde_json::json!({
            "value": id,
            "$ref": format!("https://scim.console.attenuo.internal.example.com/scim/v2/Users/{id}"),
            "type": "User",
            "display": "x".repeat(200),
        });
        // As text with spaces and lines, as some clients send it.
        let member = serde_json::to_string_pretty(&member).unwrap();
        let around = r#"{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"members":[]}"#;
        let list = around.len() + max_members * (member.len() + ",\n".len());
        let limit = group_body_limit(max_members);
        assert!(list <= limit, "{max_members}: {list} > {limit}");
        assert_eq!(limit, 64 * 1024 + 512 * max_members);
    }
}

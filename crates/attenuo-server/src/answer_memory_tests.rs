//! What a message of an upstream's answer holds in memory while it is relayed, for the cost it is
//! counted at ([`attenuo_proxy::answer_room::cost`]): the numbers the config reference gives for
//! the long messages rest on it.

use std::sync::Arc;

use attenuo_core::fingerprint::fingerprints;
use attenuo_proxy::answer_room::{cost, AnswerRoom, SMALL, TENANT, WHOLE};
use attenuo_proxy::request_body::Values;
use attenuo_proxy::sse::SseRewriter;
use serde_json::{json, Value};

use crate::authz::{result_digest, SHORT_TEXTS};
use crate::test_memory::measure;

/// How the bytes of an answer arrive.
const CHUNK: usize = 16 * 1024;

fn list(of: &str, n: usize) -> String {
    format!("[{}]", vec![of; n].join(","))
}

/// The most bytes that the fingerprints of one message hold while they are taken, whatever the
/// message costs: as many messages as the machine has cores have theirs taken at once.
const FINGERPRINTS: u64 = 70 * 1024 * 1024;

/// What is worked out of a message before it is relayed, but for its fingerprints
/// ([`the_fingerprints_of_a_message_are_taken_in_bounded_memory`]).
fn recorded(message: &Value) {
    drop(result_digest(message));
}

/// `message` as a plain answer: its cost, and the most bytes it holds.
fn plain(message: &str) -> (u64, u64) {
    let mut values = Values::default();
    let ((), peak, _) = measure(|| {
        let mut bytes = Vec::new();
        for chunk in message.as_bytes().chunks(CHUNK) {
            values.read(chunk);
            bytes.extend_from_slice(chunk);
        }
        let parsed: Value = serde_json::from_slice(&bytes).unwrap();
        drop(bytes);
        recorded(&parsed);
        drop(serde_json::to_vec(&parsed).unwrap());
    });
    (cost(&values, message.len()), peak)
}

/// `message` as the one event of a stream: its cost, and the most bytes it holds.
fn event(message: &str) -> (u64, u64) {
    let event = format!("event: message\ndata: {message}\n\n");
    let mut values = Values::of_events();
    let ((), peak, _) = measure(|| {
        let mut rewriter = SseRewriter::with_limit(event.len());
        for chunk in event.as_bytes().chunks(CHUNK) {
            values.read(chunk);
            drop(rewriter.push(chunk, &mut |m| recorded(m)).unwrap());
        }
    });
    (cost(&values, event.len()), peak)
}

/// The dearest shapes that were found, each in a few sizes: what doubles as it grows is at its
/// worst just past a power of two.
#[test]
fn a_message_holds_no_more_than_its_cost() {
    let nested = |open: &str, end: &str| {
        let deep = 100;
        format!("{}0{}", open.repeat(deep), end.repeat(deep))
    };
    let shapes: [(&str, String); 16] = [
        ("number", "0".into()),
        ("fraction", "0.5".into()),
        ("list of none", "[]".into()),
        ("list of one", "[0]".into()),
        ("lists in each other", nested("[", "]")),
        ("object of none", "{}".into()),
        ("object of one", "{\"a\":0}".into()),
        ("object of one, no integer", "{\"a\":0.5}".into()),
        ("objects in each other", nested("{\"a\":", "}")),
        ("object of a list", "{\"a\":[0]}".into()),
        (
            "object of five",
            "{\"a\":0,\"b\":0,\"c\":0,\"d\":0,\"e\":0}".into(),
        ),
        ("text of none", "\"\"".into()),
        ("short text", "\"a\"".into()),
        ("words", format!("\"{}\"", "ab cd ".repeat(300))),
        ("escapes", format!("\"{}\"", "\\u0001".repeat(300))),
        ("lists in a text", "\"[[0],[0],[0],[0]]\"".into()),
    ];
    let mut dear = Vec::new();
    for (name, one) in shapes {
        for size in [400_000, 1_050_000, 2_100_000] {
            let message = list(&one, size / (one.len() + 1));
            for (how, (cost, held)) in [("plain", plain(&message)), ("event", event(&message))] {
                let part = held * 100 / cost;
                println!("{name}, {size} bytes, {how}: {held} of {cost}, {part} %");
                if held > cost {
                    dear.push((name, size, how, part));
                }
            }
        }
    }
    assert!(dear.is_empty(), "{dear:?}");
}

/// One long text, which is nearly all that a long answer of a real tool is.
#[test]
fn a_long_text_holds_no_more_than_its_cost() {
    for one in ["ab cd ", "a", "\u{fdfa}", "\\u0001", "\\\"", "[0],"] {
        for size in [300_000_usize, 1_050_000, 4_200_000] {
            let message = format!("\"{}\"", one.repeat(size / one.len()));
            for (how, (cost, held)) in [("plain", plain(&message)), ("event", event(&message))] {
                println!("{one:?}, {size} bytes, {how}: {} %", held * 100 / cost);
                assert!(
                    held <= cost,
                    "{one:?}, {size} bytes, {how}: {held} of {cost}"
                );
            }
        }
    }
}

/// The fingerprints of a message need a part of it only, and a turn when they need much. Those
/// of a short one fit in what a small message may hold.
#[test]
fn the_fingerprints_of_a_message_are_taken_in_bounded_memory() {
    let text = |of: &str, bytes: usize| json!(of.repeat(bytes / of.len()));
    let texts = |of: &str, bytes: usize| json!(vec![of; bytes / of.len()]);
    for bytes in [SHORT_TEXTS, 4_000_000] {
        for (name, message) in [
            ("one text", text("ab cd ", bytes)),
            ("one text that grows", text("\u{fdfa}", bytes)),
            ("read in two ways", text("\u{fdfa}\u{200b}", bytes)),
            ("lists in a text", text("[0],", bytes)),
            ("texts", texts("a b", bytes)),
            ("texts that grow", texts("\u{fdfa}", bytes)),
        ] {
            let (_, peak, _) = measure(|| fingerprints(&message));
            println!("{name}, {bytes} bytes: {} KiB", peak >> 10);
            let most = if bytes > SHORT_TEXTS {
                FINGERPRINTS
            } else {
                4 * SMALL
            };
            assert!(peak <= most, "{name}, {bytes} bytes: {peak}");
        }
    }
}

/// A small message takes no place, so what it holds is what each open stream may hold.
#[test]
fn a_small_message_holds_no_more_than_the_bound_of_the_small_ones() {
    for one in ["[0]", "{\"a\":0}", "[[[[0]]]]", "\"a\"", "0"] {
        let mut n = 1;
        while plain(&list(one, n + 1)).0 <= SMALL {
            n += 1;
        }
        let (cost, held) = plain(&list(one, n));
        println!("{one}: {held} of {cost}");
        assert!(held <= SMALL, "{one}: {held}");
    }
}

/// The proxy reads the answers of the upstreams in three ways: a plain one as far as it has
/// places for it, a stream event by event in the same way, and one that it does not relay without
/// keeping anything of it. A new way to one fails this test until it is counted too, or says here
/// why it need not.
#[test]
fn every_answer_is_read_with_its_places() {
    // (a way to the bytes of an answer, or to what reads them, and how often it is there)
    const WAYS: &[(&str, usize)] = &[
        // `read_upstream_body`, `upstream_body_is_empty` and the two streams below.
        (".bytes_stream()", 4),
        ("read_upstream_body(", 3),
        (
            "read_upstream_body(resp,state.max_upstream_body,deadline,&mutmeter)",
            2,
        ),
        ("sse_events(resp.bytes_stream(),", 2),
        ("sse_events(resp.bytes_stream(),limit,Some(meter),", 1),
        (
            "sse_events(resp.bytes_stream(),state.max_upstream_body,Some(meter),",
            1,
        ),
        // Of an answer that is whole in memory, with its places.
        ("sse_events(futures_util::stream::iter(", 1),
        (".bytes().await", 0),
        (".text().await", 0),
        (".json().await", 0),
        (".json::<", 0),
        (".chunk().await", 0),
    ];
    let sources = crate::cluster::proxy_sources(true);
    let all: String = sources.iter().map(|(_, code)| code.as_str()).collect();
    for (way, times) in WAYS {
        assert_eq!(all.matches(way).count(), *times, "`{way}`");
    }
}

/// The numbers under "Long answers" in the config reference are those of the code.
#[test]
fn the_config_reference_states_the_long_answers() {
    use attenuo_proxy::answer_room::{largest, Places, MEDIUM};
    use attenuo_proxy::request_body::Values;

    let page = include_str!("../../../docs/reference/config.md");
    let text = &page[page.find("### Long answers").unwrap()..];
    let text = &text[..text.find("\n## ").unwrap()];

    let cells: Vec<usize> = text
        .lines()
        .filter(|l| l.starts_with("| "))
        .flat_map(|l| l.split('|').map(str::trim).filter_map(|n| n.parse().ok()))
        .collect();
    let of = |p: Places| [p.medium, p.large, p.medium_each, p.large_each];
    assert_eq!(cells, [of(WHOLE), of(TENANT)].concat());

    let max_body = crate::config::ProxySection::default().max_upstream_body_bytes;
    let most = largest(max_body);
    assert_eq!((SMALL >> 10, MEDIUM >> 20, most >> 20), (256, 16, 256));
    assert_eq!(most, 16 * max_body as u64);

    let cost_of = |text: &str| {
        let mut values = Values::default();
        values.read(text.as_bytes());
        cost(&values, text.len())
    };
    let words = |n: usize| format!("\"{}\"", "a".repeat(n));
    let numbers = |n: usize| format!("[{}0]", "0,".repeat(n - 1));
    assert!(text.contains("9 bytes of memory for each byte, and 350 more for each JSON value"));
    assert_eq!(cost_of("[0,0]"), 5 * 9 + 3 * 350);
    assert!(text.contains("| 29 KB of text, 50 small rows |"));
    assert!(cost_of(&words(29_000)) <= SMALL && cost_of(&words(30_000)) > SMALL);
    assert!(text.contains("| 1.8 MB of text |"));
    assert!(cost_of(&words(1_800_000)) <= MEDIUM && cost_of(&words(1_900_000)) > MEDIUM);
    assert!(text.contains("| 750,000 numbers |"));
    assert!(cost_of(&numbers(750_000)) > most && cost_of(&numbers(700_000)) <= most);
    assert!(cost_of(&words(max_body - 2)) <= most);

    // A large message has a medium place too.
    let all = |p: Places| ((p.medium - p.large) as u64 * MEDIUM + p.large as u64 * most) >> 20;
    assert!(text.contains("at most about 3 GiB at the default limits"));
    assert!(text.contains("those of one tenant about 610 MiB"));
    assert_eq!((all(WHOLE), all(TENANT)), (2_944, 608));
    assert!(text.contains("about 60 KiB"));

    // One stream that nobody reads: 1 MiB, measured.
    let server = attenuo_proxy::answer_room::DEFAULT_MAX_STREAMS as u64;
    let tenant = crate::config::DEFAULT_TENANT_STREAMS;
    let principal = attenuo_proxy::answer_room::DEFAULT_MAX_STREAMS_PER_PRINCIPAL as u64;
    assert_eq!((server, tenant, principal), (4_096, 512, 128));
    assert!(text.contains("1 MiB times their number: 4 GiB for the 4,096 of a server"));
    assert!(text.contains("512 MiB for the 512 of a tenant, and 128 MiB for the 128 of one"));
    assert!(text.contains("1 GiB if all 4,096 do so at once, and 128 MiB for the 512 of a tenant"));
    assert_eq!(((server * SMALL) >> 30, (tenant * SMALL) >> 20), (1, 128));

    // The three sums as they stand in the page: 4 and 3 and 3.2.
    assert!(text.contains("add up to about 10.2 GiB: 4 GiB for the open streams"));
    assert!(text.contains("3 GiB for the long answers (calculated; 2.2 GiB measured) and 3.2 GiB"));
    assert!(page.contains("the requests whose handlers run take at most about 3.2 GiB"));
    assert!(text.contains("each 1,024 fewer are 1 GiB less"));
    assert!(text.contains("can take about 610 MiB more: 6 GiB for ten tenants"));

    assert!(
        text.contains("four principals of the default tenant whose clients do not read, or two")
    );
    let to_hold = |p: Places| p.large / p.large_each;
    assert_eq!((to_hold(WHOLE), to_hold(TENANT)), (4, 2));
}

/// The numbers under "Open streams" in the config reference, and those of a tenant's share at
/// many tenants there and in the upgrade notes, are those of the code.
#[test]
fn the_config_reference_states_the_open_streams() {
    use attenuo_proxy::answer_room::listen_most;

    let page = include_str!("../../../docs/reference/config.md");
    let text = &page[page.find("### Open streams").unwrap()..];
    let text = &text[..text.find("\n### ").unwrap()];

    let whole = attenuo_proxy::answer_room::DEFAULT_MAX_STREAMS;
    let each = attenuo_proxy::answer_room::DEFAULT_MAX_STREAMS_PER_PRINCIPAL;
    let tenant = usize::try_from(crate::config::DEFAULT_TENANT_STREAMS).unwrap();
    let tenants = usize::try_from(crate::config::tenants_total(whole as u64)).unwrap();
    assert_eq!((listen_most(each), listen_most(whole)), (96, 3_072));
    assert!(text.contains("at most 96 listen streams at the default limits, and a server 3,072"));
    assert_eq!(listen_most(1), 0);
    assert!(text.contains("Where there is one place only, no listen stream opens"));
    assert_eq!((tenant, tenants, whole), (512, 3_584, 4_096));
    for (row, runs) in [
        ("A tenant at the largest default share, 512", tenant / each),
        ("All tenants together, 3,584", tenants / each),
        (
            "A server, or the default tenant with every other tenant, 4,096",
            whole / each,
        ),
    ] {
        assert!(text.contains(&format!("| {row} | {runs} |\n")), "{row}");
    }

    let share = |served: usize| tenant.min(tenants / served);
    assert_eq!(
        (share(9), share(100), listen_most(share(100))),
        (398, 35, 26)
    );
    assert!(page.contains("398 with nine, 35 with 100"));
    assert!(page.contains("26 sessions side by side take all the listen streams of a share of 35"));
    let upgrading = include_str!("../../../docs/guides/upgrading.md");
    assert!(upgrading.contains("three quarters: 96 and 3,072"));
    assert!(upgrading.contains("about 35 with 100 tenants, and 26 of those for listen streams"));
}

/// The sums of "Long answers" in the config reference hold while the program speaks HTTP/1 only.
/// A crate that takes `reqwest` or `hyper` with their `http2` feature turns it on for all of
/// them. Before that is let in: measure what a stream that nobody reads holds then, with an
/// upstream and with a client that speak HTTP/2; set the windows of a stream and of a connection
/// (`http2_initial_stream_window_size` and `http2_initial_connection_window_size` of the client
/// in `attenuo-tls`, 2 MiB and 5 MiB by default, and those of the listeners); and write the sums
/// in `docs/reference/config.md` again.
#[test]
fn the_program_speaks_no_http2() {
    let lock = include_str!("../../../Cargo.lock");
    assert!(lock.contains("name = \"hyper\""));
    assert!(!lock.contains("name = \"h2\""), "HTTP/2 is compiled in");
}

/// The default tenant has the places of a whole server, and each other tenant its own, which are
/// fewer: one room for as long as anything holds it, with a share of the streams that is no
/// larger than its cap.
#[test]
fn each_tenant_has_a_room_of_its_own() {
    let metrics = Arc::new(crate::metrics::Metrics::default());
    let rooms = super::AnswerRooms::new(&crate::config::ProxySection::default(), &metrics);
    rooms.streams.set_default_share(4);
    let places = |room: &AnswerRoom| (room.now().0, room.now().1);
    assert_eq!(places(&rooms.of_default()), (WHOLE.medium, WHOLE.large));
    let alpha = rooms.room_of("alpha", 3);
    assert_eq!(places(&alpha), (TENANT.medium, TENANT.large));
    assert!(Arc::ptr_eq(&alpha, &rooms.room_of("alpha", 3)));
    assert!(!Arc::ptr_eq(&alpha, &rooms.room_of("beta", 9)));
    assert_eq!(rooms.streams.share_size("alpha"), Some((3, 0)));
    assert_eq!(rooms.streams.share_size("beta"), Some((4, 0)));
}

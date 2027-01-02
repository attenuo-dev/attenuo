use std::sync::{Arc, Mutex};

use serde_json::Value;

use super::*;

/// A small generator of numbers, the same on every run.
pub(crate) struct Gen(pub(crate) u64);

impl Gen {
    pub(crate) fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % n as u64).unwrap()
    }

    fn space(&mut self) -> &'static str {
        ["", "", "", " ", "\n\t"][self.below(5)]
    }

    fn string(&mut self) -> String {
        const PARTS: [&str; 12] = [
            "a", "{", "}", "[", ",", ":", r#"\""#, r"\\", r"\u005b", "é", "%5B", "&",
        ];
        let n = self.below(5);
        let inner: String = (0..n).map(|_| PARTS[self.below(PARTS.len())]).collect();
        format!("\"{inner}\"")
    }

    pub(crate) fn json(&mut self, depth: usize) -> String {
        let n = if depth == 0 { 4 } else { 6 };
        let (a, b) = (self.space(), self.space());
        let text = match self.below(n) {
            0 => self.string(),
            1 => "-1.5e3".to_owned(),
            2 => "null".to_owned(),
            3 => "true".to_owned(),
            4 => {
                let n = self.below(5);
                let items: Vec<_> = (0..n).map(|_| self.json(depth - 1)).collect();
                format!("[{a}{}]", items.join(","))
            }
            _ => {
                let n = self.below(5);
                let members: Vec<_> = (0..n)
                    .map(|_| format!("{a}{}{b}:{}", self.string(), self.json(depth - 1)))
                    .collect();
                format!("{{{a}{}}}", members.join(","))
            }
        };
        format!("{a}{text}{b}")
    }
}

/// The values and keys a parser made.
fn parsed(v: &Value) -> usize {
    1 + match v {
        Value::Array(items) => items.iter().map(parsed).sum(),
        Value::Object(members) => members.values().map(|v| 1 + parsed(v)).sum(),
        _ => 0,
    }
}

fn count(text: &str, form: bool, piece: usize) -> usize {
    let mut values = Values::new(form);
    text.as_bytes().chunks(piece).for_each(|c| values.read(c));
    values.count()
}

/// What a parser makes of a text before it meets a fault, or its end: each value, and each key.
pub(crate) fn made_before_a_fault(text: &str) -> usize {
    use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
    struct Made<'a>(&'a mut usize);
    impl<'de> DeserializeSeed<'de> for Made<'_> {
        type Value = ();
        fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
            d.deserialize_any(self)
        }
    }
    macro_rules! one {
        ($($f:ident: $t:ty),*) => {$(
            fn $f<E>(self, _: $t) -> Result<(), E> { *self.0 += 1; Ok(()) }
        )*};
    }
    impl<'de> Visitor<'de> for Made<'_> {
        type Value = ();
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("JSON")
        }
        one!(visit_bool: bool, visit_i64: i64, visit_u64: u64, visit_f64: f64, visit_str: &str);
        fn visit_unit<E>(self) -> Result<(), E> {
            *self.0 += 1;
            Ok(())
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<(), A::Error> {
            *self.0 += 1;
            while a.next_element_seed(Made(self.0))?.is_some() {}
            Ok(())
        }
        fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<(), A::Error> {
            *self.0 += 1;
            while a.next_key_seed(Made(self.0))?.is_some() {
                a.next_value_seed(Made(self.0))?;
            }
            Ok(())
        }
    }
    let mut made = 0;
    let _ = Made(&mut made).deserialize(&mut serde_json::Deserializer::from_str(text));
    made
}

/// The objects of a text that is JSON.
fn objects(text: &str) -> usize {
    let mut open = 0;
    let mut quoted = false;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => drop(chars.next()),
            '"' => quoted = !quoted,
            '{' if !quoted => open += 1,
            _ => {}
        }
    }
    open
}

/// The count is never below what the parser makes: for texts that are JSON, for the same texts
/// with a byte changed, added or taken away, and however the text is cut into pieces. For JSON
/// it is at most twice too high (each empty list or object counts for two).
#[test]
fn the_count_is_never_below_what_a_parser_makes() {
    let mut g = Gen(0x9e37_79b9_7f4a_7c15);
    let (mut whole, mut broken) = (0, 0);
    for _ in 0..20_000 {
        let text = g.json(4);
        let value: Value = serde_json::from_str(&text).unwrap();
        // A key written twice is made twice, and kept once.
        let made = made_before_a_fault(&text);
        assert!(made >= parsed(&value));
        let mut values = Values::new(false);
        values.read(text.as_bytes());
        assert_eq!(values.objects, objects(&text), "{text}");
        let piece = 1 + g.below(9);
        let counted = count(&text, false, piece);
        assert!(
            (made..=2 * made).contains(&counted),
            "{counted} of {made}: {text}"
        );
        assert!(count(&text, true, piece) >= counted, "{text}");
        whole += 1;

        const NEW: [char; 10] = ['"', '\\', '[', '{', '}', ']', ',', ':', '1', 'x'];
        let mut chars: Vec<char> = text.chars().collect();
        let at = g.below(chars.len());
        match g.below(3) {
            0 => chars[at] = NEW[g.below(NEW.len())],
            1 => chars.insert(at, NEW[g.below(NEW.len())]),
            _ => drop(chars.remove(at)),
        }
        let text: String = chars.into_iter().collect();
        broken += usize::from(serde_json::from_str::<Value>(&text).is_err());
        let made = made_before_a_fault(&text);
        let counted = count(&text, false, piece);
        assert!(counted >= made, "{counted} of {made}: {text}");
    }
    assert!(whole == 20_000 && broken > 5_000, "{broken}");
}

/// Text is skipped in blocks. The count is the one of byte after byte all the same, wherever in a
/// block a string, an escape or a line ends, for JSON and for the lines of an event stream.
#[test]
fn a_text_read_in_blocks_counts_as_byte_after_byte() {
    const BYTES: &[u8] = b"\"\\\n\r[{,:";
    let mut g = Gen(0x2545_f491_4f6c_dd1d);
    for round in 0..4_000 {
        let text: Vec<u8> = (0..g.below(400))
            .map(|_| *BYTES.get(g.below(100)).unwrap_or(&b'x'))
            .collect();
        let empty = || match round % 2 {
            0 => Values::new(false),
            _ => Values::of_events(),
        };
        let (mut whole, mut apart) = (empty(), empty());
        let cut = g.below(text.len() + 1);
        whole.read(&text[..cut]);
        whole.read(&text[cut..]);
        text.iter().for_each(|b| apart.json_byte(*b));
        let state = |v: &Values| (v.count, v.objects, v.in_string, v.escaped);
        assert_eq!(state(&whole), state(&apart), "{text:?}");
    }
}

/// A form counts its names and values, and the JSON in its fields however it is encoded.
#[test]
fn a_form_counts_its_fields_and_the_json_in_them() {
    for piece in [1, 2, 3, 100] {
        assert_eq!(count("", true, piece), 5);
        assert_eq!(count("a=1&b=2&c", true, piece), 9);
        assert_eq!(count("a=%5B%7b%2C%2c%3A%3a%7B", true, piece), 5 + 7);
        assert_eq!(count("a=[{,:", true, piece), 5 + 4);
        // A `%` that starts nothing hides no mark after it.
        assert_eq!(count("a=%%5B%5%5B%[", true, piece), 5 + 3);
        assert_eq!(count("a=%41%2f%5d%2B", true, piece), 5);
        // A field can be a list of words.
        assert_eq!(count("a=b+c%20d e%0Af%09", true, piece), 5 + 5);
        for white in (char::MIN..=char::MAX).filter(|c| c.is_whitespace()) {
            let white = white.to_string();
            let sent: String = white.bytes().map(|b| format!("%{b:02X}")).collect();
            for white in [white, sent] {
                let words = format!("a=b{white}c");
                assert!(count(&words, true, piece) > 5, "{words:?}");
            }
        }
    }
    let form = |v: &'static str| {
        let mut h = HeaderMap::new();
        h.insert(header::CONTENT_TYPE, v.parse().unwrap());
        is_form(&h)
    };
    assert!(form("application/x-www-form-urlencoded"));
    assert!(form("Application/X-WWW-Form-Urlencoded ; charset=utf-8"));
    assert!(!form("application/json"));
    assert!(!is_form(&HeaderMap::new()));

    // The content type says how a body is counted, and braces are objects in both.
    for (of, name, want) in [
        ("application/x-www-form-urlencoded", "a={%7B", 5 + 2 + 2 * 2),
        ("application/json", "[{},{}]", 5 + 2 * 2),
        ("application/json", r#""a&b&c""#, 1),
    ] {
        let mut h = HeaderMap::new();
        h.insert(header::CONTENT_TYPE, of.parse().unwrap());
        let mut values = Values::of(&h);
        values.read(name.as_bytes());
        assert_eq!(values.units(0), want, "{name}");
    }
}

/// A room of `most` units, with what it was asked for.
struct Room {
    most: u64,
    held: Arc<Mutex<u64>>,
    asked: Arc<Mutex<Vec<(String, u64)>>>,
}

impl Room {
    fn new(most: u64) -> Self {
        Self {
            most,
            held: Arc::default(),
            asked: Arc::default(),
        }
    }

    fn held(&self) -> u64 {
        *self.held.lock().unwrap()
    }
}

/// The units of one body, the most of its room, and what the room holds.
struct Part(u64, u64, Arc<Mutex<u64>>);

impl BodyUnits for Part {
    fn grow(&mut self, units: u64) -> bool {
        let mut held = self.2.lock().unwrap();
        *held -= self.0;
        let free = *held + units <= self.1;
        self.0 = if free { units } else { 0 };
        *held += self.0;
        free
    }
}

impl Drop for Part {
    fn drop(&mut self) {
        *self.2.lock().unwrap() -= self.0;
    }
}

impl BodyRoom for Room {
    fn take(&self, caller: BodyCaller<'_>, units: u64) -> Option<Taken> {
        let BodyCaller { run, agent } = caller;
        let who = format!("{run} {}", agent.unwrap_or("-"));
        self.asked.lock().unwrap().push((who, units));
        let mut part = Part(0, self.most, Arc::clone(&self.held));
        part.grow(units).then(|| Box::new(part) as Taken)
    }
}

const RUN: BodyCaller<'static> = BodyCaller {
    run: "run",
    agent: Some("agent"),
};

const LIMITS: BodyLimits = BodyLimits {
    bytes: 1 << 20,
    values: 5_000,
};

fn json_headers(len: Option<usize>) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    if let Some(len) = len {
        h.insert(header::CONTENT_LENGTH, len.into());
    }
    h
}

/// `text` as a body that arrives in pieces of `piece` bytes.
fn pieces(text: &str, piece: usize) -> Body {
    let pieces: Vec<_> = text
        .as_bytes()
        .chunks(piece)
        .map(|c| Ok::<_, std::io::Error>(Bytes::copy_from_slice(c)))
        .collect();
    Body::from_stream(futures_util::stream::iter(pieces))
}

async fn read_text(text: &str, room: &Room, declared: bool) -> Result<ReadBody, BodyRefused> {
    let headers = json_headers(declared.then_some(text.len()));
    read(&headers, pieces(text, 700), LIMITS, Some(room), RUN).await
}

fn list_of(n: usize) -> String {
    // n values: the list, and n - 1 zeros.
    format!("[{}]", vec!["0"; n - 1].join(","))
}

/// A short body asks for nothing. A longer one holds all it costs, the free part included, until
/// it is dropped, with its length declared or not.
#[tokio::test]
async fn a_short_body_is_free_and_a_longer_one_holds_what_it_costs() {
    let room = Room::new(1 << 20);
    for declared in [true, false] {
        for text in [
            String::new(),
            "{}".to_owned(),
            list_of(900),
            format!("\"{}\"", "a".repeat(120_000)),
        ] {
            let read = read_text(&text, &room, declared).await.unwrap();
            assert_eq!(read.bytes, text.as_bytes());
            assert!(read.taken.is_none());
        }
        assert!(room.asked.lock().unwrap().is_empty());

        // By its values, and by its bytes alone (600,000 bytes are 4,688 units).
        for (text, units) in [
            // 7,000 bytes are 55 units.
            (list_of(3_500), 3_500 + 55),
            // 500 objects: 1,501 values, and two units more for each. 4,001 bytes are 32.
            (
                format!("[{}]", vec![r#"{"a":0}"#; 500].join(",")),
                2_501 + 32,
            ),
            (format!("\"{}\"", "a".repeat(600_000)), 1 + 4_688),
        ] {
            let read = read_text(&text, &room, declared).await.unwrap();
            assert_eq!(read.bytes, text.as_bytes());
            assert_eq!(room.held(), units, "declared: {declared}");
            drop(read);
            assert_eq!(room.held(), 0);
        }
        let asked = std::mem::take(&mut *room.asked.lock().unwrap());
        assert!(asked.iter().all(|(caller, _)| caller == "run agent"));
    }
}

/// A body never asks for more than the largest one the limits allow costs.
#[tokio::test]
async fn the_largest_body_fits_a_room_of_its_size() {
    // As many objects as JSON can have, and a text of nothing but their beginnings.
    let full = format!("[{}]", vec!["{}"; 2_499].join(","));
    let none = "{".repeat(4_999);
    assert_eq!(LIMITS.largest(), 5_000 + 2 * 2_500 + 8_192);
    let room = Room::new(LIMITS.largest());
    // 4,999 values, 2,499 of them objects; the other is cut to the largest.
    for (mut text, units) in [(full, 4_999 + 2 * 2_499 + 8_192), (none, LIMITS.largest())] {
        text.push_str(&" ".repeat((1 << 20) - text.len()));
        for declared in [true, false] {
            let read = read_text(&text, &room, declared).await.unwrap();
            assert_eq!(room.held(), units);
            drop(read);
        }
    }
}

/// Past a limit, or without room, a body is refused, nothing stays held, and what follows is not
/// read.
#[tokio::test]
async fn a_body_past_a_limit_or_without_room_is_refused_and_holds_nothing() {
    let room = Room::new(1 << 20);
    for declared in [true, false] {
        let e = read_text(&list_of(5_001), &room, declared).await;
        assert!(matches!(e, Err(BodyRefused::TooManyValues)));
        let e = read_text(&" ".repeat((1 << 20) + 1), &room, declared).await;
        assert!(matches!(e, Err(BodyRefused::TooManyBytes)));
        assert_eq!(room.held(), 0);

        let small = Room::new(3_999);
        assert!(read_text(&list_of(2_900), &small, declared).await.is_ok());
        // 3,950 values and 7,900 bytes.
        let e = read_text(&list_of(3_950), &small, declared).await;
        assert!(matches!(e, Err(BodyRefused::NoRoom)));
        assert_eq!(small.held(), 0);
    }

    // One that says it is too long is refused before any of it is read.
    let unread =
        Body::from_stream(futures_util::stream::pending::<Result<Bytes, std::io::Error>>());
    let headers = json_headers(Some((1 << 20) + 1));
    let e = read(&headers, unread, LIMITS, Some(&room), RUN);
    let e = futures_util::FutureExt::now_or_never(e).expect("refused at once");
    assert!(matches!(e, Err(BodyRefused::TooManyBytes)));

    // One that says more than any machine has is an answer too, whatever the limit.
    let headers = json_headers(Some(1 << 62));
    let limits = BodyLimits {
        bytes: usize::MAX,
        ..LIMITS
    };
    let e = read(&headers, Body::empty(), limits, None, RUN).await;
    assert!(matches!(e, Err(BodyRefused::NoRoom)));

    // A body that never ends is given up at the first piece past the limit.
    let endless = futures_util::stream::iter(0..).map(|i| {
        assert!(i < 3, "read past the limit");
        Ok::<_, std::io::Error>(Bytes::from(vec![b','; 2_000]))
    });
    let e = read(
        &json_headers(None),
        Body::from_stream(endless),
        LIMITS,
        Some(&room),
        RUN,
    )
    .await;
    assert!(matches!(e, Err(BodyRefused::TooManyValues)));
    assert_eq!(room.held(), 0);
}

/// A long body takes the room for its declared bytes before the first of them is read, and gives
/// it back when its request is dropped or the body breaks off.
#[tokio::test]
async fn room_is_taken_before_the_bytes_and_comes_back_on_every_way_out() {
    let room = Room::new(5_000);
    let headers = json_headers(Some(600_000));
    let waits = Body::from_stream(futures_util::stream::pending::<Result<Bytes, std::io::Error>>());
    let mut reading = Box::pin(read(&headers, waits, LIMITS, Some(&room), RUN));
    assert!(futures_util::FutureExt::now_or_never(&mut reading).is_none());
    assert_eq!(room.held(), 4_688);
    // Without room, not even a piece is read.
    let unread = Body::from_stream(futures_util::stream::once(async {
        panic!("read without room");
        #[allow(unreachable_code)]
        Ok::<_, std::io::Error>(Bytes::new())
    }));
    let e = read(&headers, unread, LIMITS, Some(&room), RUN).await;
    assert!(matches!(e, Err(BodyRefused::NoRoom)));
    drop(reading);
    assert_eq!(room.held(), 0);

    let breaks = Body::from_stream(futures_util::stream::iter([
        Ok(Bytes::from_static(b"[")),
        Err(std::io::Error::other("gone")),
    ]));
    let e = read(&headers, breaks, LIMITS, Some(&room), RUN).await;
    assert!(matches!(e, Err(BodyRefused::Broken(_))));
    assert_eq!(room.held(), 0);
}

/// Without a room only the limits bind.
#[tokio::test]
async fn without_a_room_the_limits_alone_bind() {
    let headers = json_headers(None);
    let ok = read(&headers, pieces(&list_of(5_000), 99), LIMITS, None, RUN).await;
    assert!(ok.unwrap().taken.is_none());
    let e = read(&headers, pieces(&list_of(5_001), 99), LIMITS, None, RUN).await;
    assert!(matches!(e, Err(BodyRefused::TooManyValues)));
}

/// A body that finds no more room while it arrives gives back all it had at once. What is still
/// on its way is then read off and kept by nobody, for a second and up to the limit on bytes at
/// most, so that its client gets to read the answer.
#[tokio::test(start_paused = true)]
async fn a_body_refused_halfway_gives_its_units_back_and_is_read_off() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    const PIECE: usize = 1_000;
    // (pieces that come, whether the client then goes quiet, pieces read)
    for (sent, quiet, want) in [
        (200, false, 200),
        // 1,048 pieces are within the limit on bytes, and the next one passes it.
        (5_000, false, 1_049),
        (200, true, 200),
    ] {
        let room = Room::new(3_000);
        let held = Arc::clone(&room.held);
        let count = Arc::new(AtomicUsize::new(0));
        let polls = Arc::clone(&count);
        let body = Body::from_stream(futures_util::stream::poll_fn(move |_| {
            let n = polls.load(Ordering::SeqCst);
            // Each of the first has 500 values and some. With the seventh there is no room.
            if n >= 7 {
                assert_eq!(*held.lock().unwrap(), 0, "at once");
            }
            if n == sent {
                return match quiet {
                    true => std::task::Poll::Pending,
                    false => std::task::Poll::Ready(None),
                };
            }
            polls.fetch_add(1, Ordering::SeqCst);
            let piece = if n < 7 {
                "0,".repeat(PIECE / 2)
            } else {
                " ".repeat(PIECE)
            };
            std::task::Poll::Ready(Some(Ok::<_, std::io::Error>(Bytes::from(piece))))
        }));
        let begun = tokio::time::Instant::now();
        let e = read(&json_headers(None), body, LIMITS, Some(&room), RUN).await;
        assert!(matches!(e, Err(BodyRefused::NoRoom)));
        assert_eq!(count.load(Ordering::SeqCst), want);
        let waited = if quiet { REST_WAIT } else { Duration::ZERO };
        assert!(begun.elapsed().abs_diff(waited) < Duration::from_millis(50));
        assert_eq!(room.held(), 0);
    }
}

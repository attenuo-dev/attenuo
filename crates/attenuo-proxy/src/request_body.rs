//! Reading a client's request body, with what it will cost in memory counted before it is
//! parsed.
//!
//! A JSON text takes far more memory once it is parsed than it has bytes, and how much more
//! depends on what is in it: a list of a few bytes takes as much as a long text. So a body is
//! measured in **units** of about 1 KiB. That is what a call was measured to hold for each list of
//! one number it carries, its decision and its audit record included; lists in each other, the
//! dearest that was found, hold a quarter more:
//!
//! > units = values + 2 for each object + bytes / [`BYTES_PER_UNIT`]
//!
//! where a value is a JSON value of any kind or the key of an object member ([`Values`]). An
//! object is kept in a tree of its own, which has room for eleven members from the first one on.
//! [`read`] counts while the body arrives:
//!
//! - a body of at most [`FREE_UNITS`] is read and not counted against anything;
//! - a longer one takes its units from a [`BodyRoom`] first, the bytes before they are read and
//!   the values before they are parsed. Without room it is refused ([`BodyRefused::NoRoom`]);
//! - one of more than [`BodyLimits::values`] values, or of more than [`BodyLimits::bytes`]
//!   bytes, is refused where the count passes the limit, and the rest is not read.
//!
//! The server reads the bodies of its other routes with the same function, so this is the one
//! place where a request body is read.

use std::time::Duration;

use axum::body::{Body, BodyDataStream, Bytes};
use axum::http::{header, HeaderMap};
use futures_util::StreamExt;

/// The bytes of text that count as one unit. Text is copied a few times on its way (the body,
/// its parsed value, the request to the upstream, the decision), which makes about 1 KiB of 128
/// bytes.
pub const BYTES_PER_UNIT: usize = 128;

/// The most units of a body that is free: some 900 numbers or short texts, 190 small objects, or
/// 120 KiB of text.
pub const FREE_UNITS: u64 = 1_000;

/// How long the rest of a body that lost its room halfway is read and thrown away.
const REST_WAIT: Duration = Duration::from_secs(1);

/// Default for the most values in one body ([`BodyLimits::values`]).
pub const DEFAULT_MAX_BODY_VALUES: usize = 100_000;

/// The most that one body may have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyLimits {
    /// Bytes.
    pub bytes: usize,
    /// JSON values, keys of object members included.
    pub values: usize,
}

impl BodyLimits {
    /// The units of the largest body these limits allow: one of objects in each other, where
    /// every other value is a key.
    pub fn largest(&self) -> u64 {
        units(self.values, self.values / 2, self.bytes)
    }
}

/// The units of a body of `bytes` bytes with `values` values, `objects` of them objects.
fn units(values: usize, objects: usize, bytes: usize) -> u64 {
    let units = values
        .saturating_add(objects.saturating_mul(2))
        .saturating_add(bytes.div_ceil(BYTES_PER_UNIT));
    u64::try_from(units).unwrap_or(u64::MAX)
}

/// Whose body it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BodyCaller<'a> {
    /// The run (its root lease), or whoever else has a part of the room of its own.
    pub run: &'a str,
    /// The agent that acts in it, if it is one.
    pub agent: Option<&'a str>,
}

/// The units that one body has taken from a [`BodyRoom`], given back when dropped.
pub trait BodyUnits: Send + Sync {
    /// The body needs `units` in all, more than it has: take what is missing. When that is not
    /// free, it has none any more, and the answer is `false`.
    #[must_use]
    fn grow(&mut self, units: u64) -> bool;
}

/// See [`BodyUnits`].
pub type Taken = Box<dyn BodyUnits>;

/// The room that the long bodies of several callers share.
pub trait BodyRoom: Send + Sync {
    /// Take `units` for a body of `caller`, or nothing: `None` when they are not free.
    fn take(&self, caller: BodyCaller<'_>, units: u64) -> Option<Taken>;
}

/// Why [`read`] did not give a body.
#[derive(Debug)]
pub enum BodyRefused {
    /// It has more than [`BodyLimits::bytes`] bytes.
    TooManyBytes,
    /// It has more than [`BodyLimits::values`] values.
    TooManyValues,
    /// There is no room for a body as long as this one now.
    NoRoom,
    /// It broke off, or did not arrive in time.
    Broken(axum::Error),
}

/// A body that was read, and the units it holds.
#[derive(Default)]
pub struct ReadBody {
    /// The bytes.
    pub bytes: Bytes,
    /// What it took from the room: nothing for a short one. To be held for as long as the values
    /// of the body, or anything made of them, are in memory.
    pub taken: Option<Taken>,
}

/// Read `body`, the body of a request of `caller` with `headers`, within `limits`, and take
/// what it costs from `room` before it is in memory (`None`: without a room, by the limits
/// alone).
///
/// # Errors
///
/// [`BodyRefused`]; what was taken for the body is given back.
pub async fn read(
    headers: &HeaderMap,
    body: Body,
    limits: BodyLimits,
    room: Option<&dyn BodyRoom>,
    caller: BodyCaller<'_>,
) -> Result<ReadBody, BodyRefused> {
    let declared = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok());
    if declared.is_some_and(|n| n > limits.bytes as u64) {
        return Err(BodyRefused::TooManyBytes);
    }
    let mut held = Holding {
        room,
        caller,
        most: limits.largest(),
        units: FREE_UNITS,
        taken: None,
    };
    // At most `limits.bytes`, which is a `usize`.
    let declared = declared.and_then(|n| usize::try_from(n).ok()).unwrap_or(0);
    held.reach(units(0, 0, declared))?;
    let mut bytes = Vec::new();
    if bytes.try_reserve_exact(declared).is_err() {
        return Err(BodyRefused::NoRoom);
    }
    let mut values = Values::of(headers);
    let mut frames = body.into_data_stream();
    while let Some(frame) = frames.next().await {
        let frame = frame.map_err(BodyRefused::Broken)?;
        let len = bytes.len() + frame.len();
        if len > limits.bytes {
            return Err(BodyRefused::TooManyBytes);
        }
        values.read(&frame);
        if values.count() > limits.values {
            return Err(BodyRefused::TooManyValues);
        }
        if let Err(refused) = held.reach(values.units(len.max(declared))) {
            // The room has its units back, and now the bytes go.
            drop((bytes, frame));
            throw_away(frames, limits.bytes - len).await;
            return Err(refused);
        }
        bytes.extend_from_slice(&frame);
    }
    Ok(ReadBody {
        bytes: Bytes::from(bytes),
        taken: held.taken,
    })
}

/// Read on in the body of a request that is refused already, and keep nothing: a client that is
/// still sending then reads the answer, and does not find its connection closed. At most `most`
/// bytes, and no longer than [`REST_WAIT`].
async fn throw_away(mut frames: BodyDataStream, most: usize) {
    let rest = async {
        let mut left = most;
        while let Some(Ok(frame)) = frames.next().await {
            let Some(less) = left.checked_sub(frame.len()) else {
                return;
            };
            left = less;
        }
    };
    let _ = tokio::time::timeout(REST_WAIT, rest).await;
}

/// What a body that is being read has taken.
struct Holding<'a> {
    room: Option<&'a dyn BodyRoom>,
    caller: BodyCaller<'a>,
    /// The units of the largest body.
    most: u64,
    /// The units it may have now, the free ones included.
    units: u64,
    taken: Option<Taken>,
}

impl Holding<'_> {
    /// Take what is missing for a body of `units`. The first time, the free units are taken too:
    /// a body that is not free holds all it costs.
    fn reach(&mut self, units: u64) -> Result<(), BodyRefused> {
        // Only a text that is no JSON has more objects than that.
        let units = units.min(self.most);
        let Some(room) = self.room.filter(|_| units > self.units) else {
            return Ok(());
        };
        let free = match &mut self.taken {
            Some(taken) => taken.grow(units),
            none => {
                *none = room.take(self.caller, units);
                none.is_some()
            }
        };
        if !free {
            return Err(BodyRefused::NoRoom);
        }
        self.units = units;
        Ok(())
    }
}

/// How many values a body has, counted from its bytes as they arrive, without a parse. Never
/// fewer than a parser makes of it:
///
/// - **JSON**: every value, and every key, stands at the start of the text or after one of
///   `[ { , :` outside a string, so one more than these marks is enough. A text that is no JSON is
///   read by the parser up to its first fault only, and up to there this reads it the same way.
/// - **A form** (`application/x-www-form-urlencoded`, a token request): a name and a value for
///   each `&`, and, since a field can hold JSON or a list of words, the marks above and white
///   space too, percent-encoded or not and inside a string or not. A word of `scope`, which
///   becomes an object with two members, is counted as two values and costs no more than two
///   units.
#[derive(Debug, Clone)]
pub struct Values {
    count: usize,
    /// How many of them are objects.
    objects: usize,
    form: bool,
    /// An event stream: a string ends with its line at the latest.
    lines: bool,
    /// JSON: inside a string, and after a `\` in it.
    in_string: bool,
    escaped: bool,
    /// Form: how many characters of a `%XX` were read, and the first of its two digits.
    percent: Option<Option<u8>>,
}

impl Default for Values {
    /// The count for a JSON body.
    fn default() -> Self {
        Self::new(false)
    }
}

/// Can this byte end a string, or the line it is in, or make the next one mean something else?
fn special(b: u8) -> bool {
    (b == b'"') | (b == b'\\') | (b == b'\n') | (b == b'\r')
}

impl Values {
    /// The count for a body whose content type is the one in `headers`.
    pub fn of(headers: &HeaderMap) -> Self {
        Self::new(is_form(headers))
    }

    /// The count for an event stream (SSE), whose events carry JSON. Everything in it is
    /// counted as JSON, the names of its fields and its comments too, so it can only be too
    /// high. A comment may open a string and leave it open, and a string of JSON holds no line
    /// end: so each line starts outside one.
    pub fn of_events() -> Self {
        Self {
            lines: true,
            ..Self::new(false)
        }
    }

    fn new(form: bool) -> Self {
        Self {
            // A form becomes one object, and two of its fields lists.
            count: if form { 5 } else { 1 },
            objects: 0,
            form,
            lines: false,
            in_string: false,
            escaped: false,
            percent: None,
        }
    }

    /// The values read so far.
    pub fn count(&self) -> usize {
        self.count
    }

    /// The units of a body with the values read so far and `bytes` bytes.
    pub fn units(&self, bytes: usize) -> u64 {
        units(self.count, self.objects, bytes)
    }

    /// Read on with `bytes`.
    pub fn read(&mut self, bytes: &[u8]) {
        if self.form {
            bytes.iter().for_each(|b| self.form_byte(*b));
            return;
        }
        // Most of a long body is text, in which nothing counts until the string ends.
        for block in bytes.chunks(64) {
            let any = |any, b: &u8| any | u8::from(special(*b));
            if !self.in_string || self.escaped || block.iter().fold(0, any) != 0 {
                block.iter().for_each(|b| self.json_byte(*b));
            }
        }
    }

    fn json_byte(&mut self, b: u8) {
        if self.in_string {
            match b {
                b'\n' | b'\r' if self.lines => {
                    self.in_string = false;
                    self.escaped = false;
                }
                _ if self.escaped => self.escaped = false,
                b'\\' => self.escaped = true,
                b'"' => self.in_string = false,
                _ => {}
            }
        } else {
            self.objects += usize::from(b == b'{');
            match b {
                b'"' => self.in_string = true,
                b'[' | b'{' | b',' | b':' => self.count += 1,
                _ => {}
            }
        }
    }

    fn form_byte(&mut self, b: u8) {
        self.count += if b == b'&' { 2 } else { 0 };
        let as_sent = Some(if b == b'+' { b' ' } else { b });
        let (percent, byte) = match (self.percent, b) {
            (_, b'%') => (Some(None), None),
            (Some(None), _) => (Some(Some(b)), as_sent),
            (Some(Some(first)), _) => (None, hex(first, b).or(as_sent)),
            (None, _) => (None, as_sent),
        };
        self.percent = percent;
        self.count += match byte {
            Some(b'[' | b'{' | b',' | b':') => 1,
            // Some fields are lists of words. A word ends at white space: of ASCII, or a character
            // that begins with one of these bytes, as all others of it do in UTF-8.
            Some(b' ' | b'\t'..=b'\r' | 0xc2 | 0xe1..=0xe3) => 1,
            _ => 0,
        };
        self.objects += usize::from(byte == Some(b'{'));
    }
}

/// The byte that two hexadecimal digits stand for.
fn hex(first: u8, second: u8) -> Option<u8> {
    let digit = |b: u8| char::from(b).to_digit(16);
    u8::try_from(digit(first)? * 16 + digit(second)?).ok()
}

/// Whether `headers` say that the body is a form (`application/x-www-form-urlencoded`).
pub fn is_form(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| {
            v.trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        })
}

#[cfg(test)]
#[path = "request_body_tests.rs"]
pub(crate) mod tests;

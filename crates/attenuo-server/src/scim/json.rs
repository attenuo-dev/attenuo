//! JSON as [`super::read`] needs it: with every member of an object, and with what is not read
//! skipped. Pure. [`super::fold`] reads the body of a group with the same [`Rest`].
//!
//! A map of `serde_json` keeps one of two members with one name and drops the other in silence. And
//! its reader refuses a whole body for a number that no type holds, a text that is cut inside a
//! surrogate pair, or too many levels, also in a field that nobody reads. Both would lose what a
//! call says about access, so [`Place`] says for each value what of it is read.
//!
//! `serde_json` checks that a body is JSON. Then [`Rest`] finds the values in it, and each text is
//! read by itself, so that one that cannot be read under `active` is skipped and loses nothing
//! beside it. The `RawValue` of `serde_json` would find them too, but its feature `raw_value`
//! changes how every other part of the server reads a [`serde_json::Value`]: an object with one
//! special name in it becomes the JSON that is written in a text behind that name.

use std::cell::Cell;
use std::fmt;

use serde::de::{Deserializer as _, Error, IgnoredAny, Visitor};

use super::names::{named, Kept, Named};

/// A JSON value with every member of an object, in order, also a name that is there twice.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Json {
    Null,
    Bool(bool),
    /// Any number. No attribute that is read here is one.
    Number,
    Text(String),
    List(Vec<Json>),
    Object(Vec<(String, Json)>),
    /// A value that is not looked at, of any type and any depth.
    Skipped,
}

/// How many lists and objects inside each other are read outside a value of `active`.
/// `serde_json` has the same bound for what it reads into a type. The body of a user with more is
/// not read. In the body of a group, what is deeper is skipped ([`super::fold`]).
pub(super) const LEVELS: u8 = 127;

/// `body` as the value of `place`; `None` when it is not one JSON value, or holds a text that has
/// to be readable and is not: a name, or one in [`Place::Plain`].
pub(crate) fn json(place: Place<'_>, body: &[u8]) -> Option<Json> {
    Rest::of(body)?.value(place, LEVELS)
}

/// How the `value` of each operation of a `PATCH` is read, in the order of the body.
pub(crate) struct Values {
    places: Vec<Place<'static>>,
    next: Cell<usize>,
}

impl Values {
    pub(crate) fn new(places: Vec<Place<'static>>) -> Self {
        Self {
            places,
            next: Cell::new(0),
        }
    }

    /// The place of the value of the next operation.
    fn next(&self) -> Place<'static> {
        let at = self.next.replace(self.next.get() + 1);
        self.places.get(at).copied().unwrap_or(Place::Users)
    }
}

/// How many lists and objects inside each other are kept of a value of `active`. No provider is
/// known to send one, so this is only a bound: what is deeper is skipped, and refuses nothing
/// beside it.
pub(crate) const ACTIVE_LEVELS: u8 = 8;

/// Where a value stands in a body: what of it is read, and what is skipped.
#[derive(Clone, Copy)]
pub(crate) enum Place<'v> {
    /// An object with attributes of the user: the body of a `POST` or a `PUT`.
    User,
    /// The same, or a list of such objects.
    Users,
    /// The body of a `PATCH`, with the values of its operations or without them.
    Patch(Option<&'v Values>),
    /// The list of the operations, or one operation.
    Operations(Option<&'v Values>),
    /// One operation.
    Operation(Option<&'v Values>),
    /// A value of `active`: as [`Plain`](Self::Plain), and so many lists and objects around it,
    /// for a `false` in a form that is refused. Of an object only `value`, `active` and the user
    /// are kept, because no other member says that the person may not sign in. A text in it that
    /// cannot be read is [`Json::Skipped`], and a member whose name cannot be read is left out.
    Active(u8),
    /// One that is a text, a boolean, a number or `null` when it is read.
    Plain,
    /// The same, or a list of them.
    Plains,
    /// One that is not looked at.
    Skipped,
}

impl Place<'_> {
    /// A user in a form or a place that is refused. It is read only for a `false`, so as
    /// [`Active`](Self::Active): nothing else in it can make the body one that is not read. The
    /// two levels more are for a list of users and for the user.
    pub(crate) const REFUSED_USER: Self = Self::Active(ACTIVE_LEVELS + 2);

    /// The place of the items of a list here; `None` when a list is not read here.
    fn item(self) -> Option<Self> {
        match self {
            Self::Users => Some(Self::User),
            Self::Operations(values) => Some(Self::Operation(values)),
            Self::Active(levels) => levels.checked_sub(1).map(Self::Active),
            Self::Plains => Some(Self::Plain),
            Self::User | Self::Patch(_) | Self::Operation(_) | Self::Plain | Self::Skipped => None,
        }
    }

    /// Whether the members of an object here are read.
    fn has_members(self) -> bool {
        !matches!(
            self,
            Self::Plain | Self::Plains | Self::Active(0) | Self::Skipped
        )
    }

    /// The place of the member `name` of an object here. `value` is where the `value` of an
    /// operation stands.
    fn member(self, name: &str, value: Self) -> Self {
        match self {
            Self::Patch(values) if name.eq_ignore_ascii_case("operations") => {
                Self::Operations(values)
            }
            Self::User | Self::Users | Self::Patch(_) => match named::<Kept>(name) {
                Named::Kept(Kept::Active) | Named::Unread(Kept::Active) => {
                    Self::Active(ACTIVE_LEVELS)
                }
                Named::Kept(_) => Self::Plain,
                Named::Whole => Self::Users,
                Named::UnreadWhole => Self::REFUSED_USER,
                Named::Schemas => Self::Plains,
                Named::Unread(_) | Named::ReadOnly | Named::Other => Self::Skipped,
            },
            Self::Operations(_) | Self::Operation(_) => {
                if name.eq_ignore_ascii_case("op") {
                    Self::Plain
                } else if name.eq_ignore_ascii_case("path") {
                    Self::Plains
                } else if name.eq_ignore_ascii_case("value") {
                    value
                } else {
                    // Attributes of the user beside the `value` are refused, and read only for a
                    // `false`.
                    match named::<Kept>(name) {
                        Named::Kept(Kept::Active) | Named::Unread(Kept::Active) => {
                            Self::Active(ACTIVE_LEVELS)
                        }
                        Named::Whole | Named::UnreadWhole => Self::REFUSED_USER,
                        _ => Self::Skipped,
                    }
                }
            }
            Self::Active(levels) => {
                let levels = levels.saturating_sub(1);
                match named::<Kept>(name) {
                    Named::Whole | Named::UnreadWhole => Self::Active(levels),
                    Named::Kept(Kept::Active) | Named::Unread(Kept::Active) => {
                        Self::Active(levels.min(ACTIVE_LEVELS))
                    }
                    _ if name.eq_ignore_ascii_case("value") => Self::Active(levels),
                    _ => Self::Skipped,
                }
            }
            Self::Plain | Self::Plains | Self::Skipped => Self::Skipped,
        }
    }
}

/// What is not read yet of a text that is JSON. A value that nobody looks at is only skipped, so
/// nothing in it can make the body one that is not read. Copying it is cheap: the copy reads the same
/// text again.
#[derive(Clone, Copy)]
pub(super) struct Rest<'b>(&'b [u8]);

impl<'b> Rest<'b> {
    /// All of `body`; `None` when it is not one JSON value.
    pub(super) fn of(body: &'b [u8]) -> Option<Self> {
        // Some clients write a byte order mark. RFC 8259 section 8.1 lets a reader ignore it.
        let body = body.strip_prefix(b"\xef\xbb\xbf").unwrap_or(body);
        // This checks neither the range of a number nor that a text can be read. It keeps what is
        // open in a list of its own, not on the stack.
        serde_json::from_slice::<IgnoredAny>(body).ok()?;
        Some(Self(body))
    }

    /// The next byte that is no space. It is not taken.
    pub(super) fn peek(&mut self) -> Option<u8> {
        self.0 = self.0.trim_ascii_start();
        self.0.first().copied()
    }

    /// Takes `byte` when it is the next one that is no space.
    pub(super) fn take(&mut self, byte: u8) -> bool {
        let next = self.peek() == Some(byte);
        if next {
            self.0 = &self.0[1..];
        }
        next
    }

    /// Takes the next value or name whole, of any depth, without recursion.
    pub(super) fn raw(&mut self) -> Option<&'b [u8]> {
        let len = match self.peek()? {
            b'"' => text_len(self.0),
            b'[' | b'{' => {
                let (mut at, mut open) = (0, 0_usize);
                while let Some(byte) = self.0.get(at) {
                    match byte {
                        b'"' => {
                            at += text_len(&self.0[at..]);
                            continue;
                        }
                        b'[' | b'{' => open += 1,
                        b']' | b'}' => open -= 1,
                        _ => {}
                    }
                    at += 1;
                    if open == 0 {
                        break;
                    }
                }
                at
            }
            _ => self
                .0
                .iter()
                .position(|b| matches!(b, b',' | b']' | b'}') || b.is_ascii_whitespace())
                .unwrap_or(self.0.len()),
        };
        let (raw, rest) = self.0.split_at(len);
        self.0 = rest;
        (!raw.is_empty()).then_some(raw)
    }

    /// Takes the next value and reads what `place` reads of it, with at most `levels` lists and
    /// objects inside each other. `None` when there are more, or for a text that must be readable
    /// and is not.
    fn value(&mut self, place: Place<'_>, levels: u8) -> Option<Json> {
        let in_active = matches!(place, Place::Active(_));
        Some(match self.peek()? {
            b'[' => {
                let Some(item) = place.item() else {
                    return self.raw().map(|_| Json::Skipped);
                };
                let levels = if in_active {
                    levels
                } else {
                    levels.checked_sub(1)?
                };
                self.take(b'[');
                let mut out = Vec::new();
                while !self.take(b']') {
                    out.push(self.value(item, levels)?);
                    self.take(b',');
                }
                Json::List(out)
            }
            b'{' if place.has_members() => {
                let levels = if in_active {
                    levels
                } else {
                    levels.checked_sub(1)?
                };
                let value = match place {
                    Place::Operations(Some(values)) | Place::Operation(Some(values)) => {
                        values.next()
                    }
                    _ => Place::Skipped,
                };
                self.take(b'{');
                let mut out = Vec::new();
                while !self.take(b'}') {
                    let name = text(self.raw()?);
                    self.take(b':');
                    if let Some(name) = name {
                        let place = place.member(&name, value);
                        out.push((name, self.value(place, levels)?));
                    } else if in_active {
                        self.raw()?;
                    } else {
                        return None;
                    }
                    self.take(b',');
                }
                Json::Object(out)
            }
            first => {
                let raw = self.raw()?;
                match first {
                    _ if matches!(place, Place::Skipped) => Json::Skipped,
                    b'{' => Json::Skipped,
                    b'"' => match text(raw) {
                        Some(text) => Json::Text(text),
                        None if matches!(place, Place::Plain | Place::Plains) => return None,
                        // Under `active`, or where only an object is read.
                        None => Json::Skipped,
                    },
                    b't' => Json::Bool(true),
                    b'f' => Json::Bool(false),
                    b'n' => Json::Null,
                    _ => Json::Number,
                }
            }
        })
    }
}

/// How long the text at the start of `json` is, with its quotes.
fn text_len(json: &[u8]) -> usize {
    let mut escaped = false;
    json.iter()
        .skip(1)
        .position(|b| {
            let ends = *b == b'"' && !escaped;
            escaped = *b == b'\\' && !escaped;
            ends
        })
        .map_or(json.len(), |at| at + 2)
}

/// What `read` makes of a text of JSON, which is not copied for it; `None` when the text cannot be read:
/// half of a surrogate pair, or no UTF-8.
pub(super) fn with_text<R>(raw: &[u8], read: impl FnOnce(&str) -> R) -> Option<R> {
    struct Text<F>(F);
    impl<R, F: FnOnce(&str) -> R> Visitor<'_> for Text<F> {
        type Value = R;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a text")
        }

        fn visit_str<E: Error>(self, text: &str) -> Result<R, E> {
            Ok((self.0)(text))
        }
    }
    let mut d = serde_json::Deserializer::from_slice(raw);
    d.deserialize_str(Text(read)).ok()
}

/// A text of JSON as a value of its own.
fn text(raw: &[u8]) -> Option<String> {
    with_text(raw, str::to_owned)
}

/// Every value of the member `name` (in lower case), in any case.
pub(crate) fn all<'a>(
    members: &'a [(String, Json)],
    name: &'a str,
) -> impl Iterator<Item = &'a Json> {
    members
        .iter()
        .filter(move |(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value)
}

//! JSON that is used up while it is read, value by value. Pure. [`super::group_json`] reads the bodies
//! of groups with it, which can be long.
//!
//! It reads the same [`Rest`] as [`super::json`] does for a user. **What cannot be read makes no body
//! one that is not read:** half of a surrogate pair, a text that is no UTF-8, a number that no type
//! holds, or more levels than are read. It is [`Scalar::Other`] or [`Key::Unread`] in its place, so
//! whoever reads that place refuses it, and everything around it still counts.

use super::json::{with_text, Rest, LEVELS};
use super::names::short;

/// A value that is no list and no object.
#[derive(Clone, Copy)]
pub(crate) enum Scalar<'a> {
    Null,
    Text(&'a str),
    /// A boolean, a number, or a value of any type that cannot be read.
    Other,
}

/// What reads one JSON value, by its type.
pub(crate) trait Fold: Sized {
    fn scalar(self, value: Scalar<'_>);

    /// A list. What is left of it is skipped, so one that is not wanted is a value like a number.
    fn list(self, _: &mut Items<'_, '_>) {
        self.scalar(Scalar::Other);
    }

    /// The same for an object.
    fn object(self, _: &mut Keys<'_, '_>) {
        self.scalar(Scalar::Other);
    }
}

/// Read the whole body with `fold`, when it is an object; whether it is one.
pub(crate) fn fold_object(mut body: Rest<'_>, fold: impl Fold) -> bool {
    let is_object = body.peek() == Some(b'{');
    if is_object {
        read(&mut body, fold, LEVELS);
    }
    is_object
}

/// Read all of a body with `fold`, whatever it is, and say whether nothing of it is left.
#[cfg(any(test, feature = "fuzzing"))]
pub(crate) fn fold_whole(mut body: Rest<'_>, fold: impl Fold) -> bool {
    read(&mut body, fold, LEVELS);
    body.peek().is_none()
}

/// Read the next value of `rest` with `fold`, with at most `levels` lists and objects inside each
/// other.
fn read(rest: &mut Rest<'_>, fold: impl Fold, levels: u8) {
    match (rest.peek(), levels.checked_sub(1)) {
        (Some(b'['), Some(levels)) => {
            rest.take(b'[');
            let mut items = Items { rest, levels };
            fold.list(&mut items);
            while items.skip() {}
            rest.take(b']');
        }
        (Some(b'{'), Some(levels)) => {
            rest.take(b'{');
            let mut keys = Keys {
                rest,
                levels,
                has_value: false,
            };
            fold.object(&mut keys);
            while keys.next_key().is_some() {}
            rest.take(b'}');
        }
        (Some(first), _) => {
            let raw = rest.raw().unwrap_or_default();
            let mut fold = Some(fold);
            if first == b'"' {
                with_text(raw, |text| {
                    if let Some(fold) = fold.take() {
                        fold.scalar(Scalar::Text(text));
                    }
                });
            }
            if let Some(fold) = fold {
                fold.scalar(if first == b'n' {
                    Scalar::Null
                } else {
                    Scalar::Other
                });
            }
        }
        (None, _) => {}
    }
}

/// The items of a list that are not read yet.
pub(crate) struct Items<'r, 'b> {
    rest: &'r mut Rest<'b>,
    levels: u8,
}

impl Items<'_, '_> {
    /// Read the next item with `fold`. `false` at the end of the list, and then `fold` read nothing.
    pub(crate) fn next(&mut self, fold: impl Fold) -> bool {
        let is_there = !matches!(self.rest.peek(), None | Some(b']'));
        if is_there {
            read(self.rest, fold, self.levels);
            self.rest.take(b',');
        }
        is_there
    }

    /// Skip the next item, whatever it holds. `false` at the end of the list.
    fn skip(&mut self) -> bool {
        let is_there = !matches!(self.rest.peek(), None | Some(b']'));
        if is_there {
            self.rest.raw();
            self.rest.take(b',');
        }
        is_there
    }
}

/// The name of a member of an object.
pub(crate) enum Key {
    /// [`short`] when it is long.
    Name(String),
    /// It cannot be read, so it may be any name.
    Unread,
}

/// The members of an object that are not read yet.
pub(crate) struct Keys<'r, 'b> {
    rest: &'r mut Rest<'b>,
    levels: u8,
    /// The value of the last name was not read.
    has_value: bool,
}

impl Keys<'_, '_> {
    /// The name of the next member; `None` at the end of the object. The value of the one before is
    /// skipped when [`value`](Self::value) did not read it.
    pub(crate) fn next_key(&mut self) -> Option<Key> {
        if std::mem::take(&mut self.has_value) {
            self.rest.raw();
            self.rest.take(b',');
        }
        if matches!(self.rest.peek(), None | Some(b'}')) {
            return None;
        }
        let raw = self.rest.raw()?;
        self.rest.take(b':');
        self.has_value = true;
        let name = with_text(raw, |name| short(name).into_owned());
        Some(name.map_or(Key::Unread, Key::Name))
    }

    /// Read the value of the last name with `fold`.
    pub(crate) fn value(&mut self, fold: impl Fold) {
        if std::mem::take(&mut self.has_value) {
            read(self.rest, fold, self.levels);
            self.rest.take(b',');
        }
    }
}

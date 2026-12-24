//! The members of a group as a body names them (ADR-0045 sections 5 and 7). Pure.
//! [`super::group_json`] reads the rest of a body, and [`super::group_read`] says what it means.
//!
//! **What is kept.** Only what can be an id of ours, in the 16 bytes that it is. Any other text can
//! name nobody here, so it is counted and dropped. An id has 38 bytes or more in the text of a body,
//! so what is kept of it takes less memory than the text, whatever it holds.
//!
//! **Nothing here looks through what is kept**, so a list and an item of it are read in the time
//! that their length takes.

use std::collections::HashSet;

use uuid::Uuid;

use super::fold::{Fold, Scalar};

/// The id in `text`, when it has the form in which the store writes one: a UUID in lower case with
/// hyphens. Whatever has another form names no account.
pub(crate) fn id_of(text: &str) -> Option<Uuid> {
    if text.len() != 36 {
        return None;
    }
    let id = Uuid::try_parse(text).ok()?;
    (*id.hyphenated().encode_lower(&mut Uuid::encode_buffer()) == *text).then_some(id)
}

/// Ids of members, in the order of the body.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Ids {
    /// Those that can be ours.
    pub(crate) ours: Vec<Uuid>,
    /// How many more there are. None of them can name an account.
    pub(crate) not_ours: usize,
}

impl Ids {
    pub(crate) fn push(&mut self, text: &str) {
        match id_of(text) {
            Some(id) => self.ours.push(id),
            None => self.not_ours += 1,
        }
    }

    pub(crate) fn append(&mut self, mut next: Self) {
        self.ours.append(&mut next.ours);
        self.not_ours += next.not_ours;
    }
}

/// Of what form a value of `members` is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Form {
    /// The key is not there.
    #[default]
    Absent,
    Null,
    List,
    /// One object, as an item of the list is one.
    Object,
    /// A text, a number or a boolean.
    Other,
    /// The key is there more than once.
    Twice,
}

/// The value of `members`, or all of them when the key is there more than once.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Members {
    pub(crate) form: Form,
    /// The ids that every value names, in the order of the first one.
    pub(crate) ids: Ids,
    /// The ids that are good for a removal and for nothing else: those that only a part of the
    /// values names, and those in a form that is not read. That is an item with two ids, an id
    /// that is no object, and a `$ref` without an id beside it.
    pub(crate) others: Ids,
    /// The ids of the items that are groups.
    pub(crate) groups: Ids,
    /// An item is not an object with one id. Each item is in one of the three lists or is told
    /// here, so none is dropped in silence.
    pub(crate) unread: bool,
    /// One of the values names nobody: it is `null`, an empty list, or no list and without an id
    /// of ours.
    pub(crate) names_nobody: bool,
}

impl Members {
    pub(super) fn of(form: Form) -> Self {
        Self {
            form,
            names_nobody: matches!(form, Form::Null | Form::Other),
            ..Self::default()
        }
    }

    /// A value that is no list and no object.
    pub(super) fn of_scalar(value: Scalar<'_>) -> Self {
        let mut members = Self::of(match value {
            Scalar::Null => Form::Null,
            Scalar::Text(_) | Scalar::Other => Form::Other,
        });
        if let Scalar::Text(text) = value {
            if let Some(id) = id_of(text) {
                members.names_nobody = false;
                members.others.ours.push(id);
            }
        }
        members
    }

    /// One object in the place of a list.
    pub(super) fn of_object(item: Item) -> Self {
        let mut members = Self::of(Form::Object);
        members.push(item);
        members.names_nobody = members.named() == 0;
        members
    }

    /// How many ids of ours it names in any way.
    pub(crate) fn named(&self) -> usize {
        self.ids.ours.len() + self.others.ours.len() + self.groups.ours.len()
    }

    /// An item of the list that is no object. An id is good for a removal all the same.
    pub(super) fn push_scalar(&mut self, value: Scalar<'_>) {
        self.unread = true;
        if let Scalar::Text(text) = value {
            self.others.push(text);
        }
    }

    pub(super) fn push(&mut self, item: Item) {
        let Item {
            first,
            more,
            not_ours,
            references,
            unread,
            group,
        } = item;
        if first.is_none() {
            // The item names its account only there.
            self.others.ours.extend(references);
        }
        let ids = usize::from(first.is_some()) + more.len() + not_ours;
        let into = if group {
            // Nobody can say which group it is. It is refused like one with an id.
            self.unread |= unread || ids == 0;
            &mut self.groups
        } else if unread || ids != 1 {
            self.unread = true;
            &mut self.others
        } else {
            &mut self.ids
        };
        into.ours.extend(first);
        into.ours.extend(more);
        into.not_ours += not_ours;
    }

    /// One more value under the same key. Only who is named by all of them stays named.
    pub(super) fn and(&mut self, mut next: Self) {
        if self.form == Form::Absent {
            *self = next;
            return;
        }
        let (both, only_first) = {
            let named: HashSet<&Uuid> = next.ids.ours.iter().collect();
            std::mem::take(&mut self.ids.ours)
                .into_iter()
                .partition::<Vec<_>, _>(|id| named.contains(id))
        };
        {
            let named: HashSet<&Uuid> = both.iter().collect();
            next.ids.ours.retain(|id| !named.contains(id));
        }
        self.form = Form::Twice;
        self.others.ours.extend(only_first);
        // Whether two of these are the same is not known. They name nobody in either case.
        self.others.not_ours += std::mem::take(&mut self.ids.not_ours);
        self.ids.ours = both;
        self.others.append(next.ids);
        self.others.append(next.others);
        self.groups.append(next.groups);
        self.unread |= next.unread;
        self.names_nobody |= next.names_nobody;
    }
}

/// One item of a list of members, while it is read. Of its keys, `value`, `type` and `$ref` are
/// looked at.
#[derive(Default)]
pub(super) struct Item {
    /// The first `value` that can be an id of ours.
    first: Option<Uuid>,
    /// Every later one that differs from it.
    more: Vec<Uuid>,
    /// How many of its values are another text.
    not_ours: usize,
    /// The ids of accounts in `$ref`.
    references: Vec<Uuid>,
    /// A `value` that is no text or cannot be read, or a name that cannot be read.
    pub(super) unread: bool,
    /// It is a group.
    group: bool,
}

impl Item {
    fn value(&mut self, text: &str) {
        match (id_of(text), self.first) {
            (None, _) => self.not_ours += 1,
            (Some(id), None) => self.first = Some(id),
            // Only the first one is looked at. An item with two ids is refused, however often each
            // of them is there.
            (Some(id), Some(first)) if same(id, first) => {}
            (Some(id), Some(_)) => self.more.push(id),
        }
    }

    fn reference(&mut self, uri: &str) {
        match resource_in(uri) {
            Some((kind, _)) if kind.eq_ignore_ascii_case("groups") => self.group = true,
            Some((kind, id)) if kind.eq_ignore_ascii_case("users") => {
                self.references.extend(id_of(id));
            }
            _ => {}
        }
    }
}

/// Whether two ids are one. Tests count how often that is asked.
fn same(a: Uuid, b: Uuid) -> bool {
    #[cfg(test)]
    COMPARED.with(|n| n.set(n.get() + 1));
    a == b
}

#[cfg(test)]
thread_local! {
    /// Tests: how often two ids of an item were compared on this thread.
    pub(crate) static COMPARED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// What a key of an [`Item`] is.
#[derive(Clone, Copy)]
pub(super) enum Part {
    Value,
    Type,
    Ref,
}

impl Part {
    pub(super) fn of(name: &str) -> Option<Self> {
        [
            ("value", Self::Value),
            ("type", Self::Type),
            ("$ref", Self::Ref),
        ]
        .into_iter()
        .find_map(|(key, part)| name.eq_ignore_ascii_case(key).then_some(part))
    }
}

/// The value of one key of an [`Item`].
pub(super) struct ItemPart<'a>(pub(super) Part, pub(super) &'a mut Item);

impl Fold for ItemPart<'_> {
    fn scalar(self, value: Scalar<'_>) {
        let Self(part, item) = self;
        match (part, value) {
            (Part::Value, Scalar::Text(id)) => item.value(id),
            (Part::Value, _) => item.unread = true,
            (Part::Type, Scalar::Text(kind)) => {
                item.group |= kind.trim().eq_ignore_ascii_case("group");
            }
            (Part::Ref, Scalar::Text(uri)) => item.reference(uri),
            (Part::Type | Part::Ref, _) => {}
        }
    }
}

/// The last two parts of the path of `uri`, relative or absolute: `Users` or `Groups`, and an id.
fn resource_in(uri: &str) -> Option<(&str, &str)> {
    let path = uri.split(['?', '#']).next()?.trim();
    let mut parts = path.trim_end_matches('/').rsplit('/');
    let id = parts.next().filter(|id| !id.is_empty())?;
    Some((parts.next()?, id))
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "2819c223-7f76-453a-919d-413861904646";

    /// What the store writes is an id, and no other text is one.
    #[test]
    fn an_id_has_one_form() {
        let made = Uuid::new_v4();
        assert_eq!(id_of(&made.to_string()), Some(made));
        for text in [
            "",
            "bjensen",
            "2819C223-7F76-453A-919D-413861904646",
            "2819c2237f76453a919d413861904646",
            "{2819c223-7f76-453a-919d-41386190464}",
            "2819c223-7f76-453a-919d-413861904646 ",
            "2819c223-7f76-453a-919d-41386190464x",
            "2819c2237-f76-453a-919d-413861904646",
        ] {
            assert_eq!(id_of(text), None, "{text:?}");
        }
    }

    /// The work for an item, counted: one comparison for each value after the first.
    #[test]
    fn an_item_is_read_in_the_time_that_its_length_takes() {
        const VALUES: usize = 5_000;
        let before = COMPARED.get();
        let mut item = Item::default();
        for _ in 0..VALUES {
            item.value(&Uuid::new_v4().to_string());
            item.value("no id of ours");
            item.value(A);
        }
        assert!(COMPARED.get() - before <= 2 * VALUES);
        let mut members = Members::of(Form::List);
        members.push(item);
        assert!(members.unread && members.ids == Ids::default());
        // Each of them is taken out by a removal, and a text that is no id is only counted.
        assert_eq!(members.others.ours.len(), 2 * VALUES);
        assert_eq!(members.others.not_ours, VALUES);
    }
}

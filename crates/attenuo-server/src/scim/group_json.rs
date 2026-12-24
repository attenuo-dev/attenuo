//! The JSON of a group body, folded while it is read (ADR-0045 section 7). Pure.
//! [`super::group_read`] says what the parts mean.
//!
//! A list of members can be long: the cap on members is a setting, and so the body limit is too. A
//! tree of such a body, as [`super::json`] builds it for a user, takes many times the memory of the
//! text. So nothing here keeps a value that is not used: a list of members becomes their ids at once
//! ([`super::group_members`]), one operation of a `PATCH` is handed on before the next one is read, a
//! key that is there twice is joined with the first one when it comes, and of a name or a text that is
//! too long to be stored only a part is kept.
//!
//! As for a user, a value that is not looked at is skipped, whatever it holds. And what cannot be read
//! in one that is looked at is refused in its place, and takes nothing away from what is around it: a
//! text is then like one of a wrong type, and a name like one that may be any name.

use attenuo_audit::MAX_ACCOUNT_TEXT_BYTES;

use super::fold::{Fold, Items, Key, Keys, Scalar};
use super::group_members::{Form, Ids, Item, ItemPart, Members, Part};
use super::names::{
    is_attribute_itself, is_path, named, short, without_urn, KeptOfGroup, Named, GROUP_URN,
};

/// An attribute with one text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) enum One {
    /// The key is not there.
    #[default]
    Absent,
    Null,
    Text(String),
    /// A value of another type, or two that differ.
    Unread,
}

impl One {
    /// One more value under the same key.
    fn and(&mut self, next: Self) {
        if *self == Self::Absent {
            *self = next;
        } else if *self != next {
            *self = Self::Unread;
        }
    }
}

impl Fold for &mut One {
    fn scalar(self, value: Scalar<'_>) {
        self.and(match value {
            Scalar::Null => One::Null,
            Scalar::Text(text) => One::Text(storable_part(text).to_owned()),
            Scalar::Other => One::Unread,
        });
    }
}

/// `text`, or so much of one that is too long to be stored that it still is.
fn storable_part(text: &str) -> &str {
    let mut end = MAX_ACCOUNT_TEXT_BYTES + 1;
    while !text.is_char_boundary(end.min(text.len())) {
        end += 1;
    }
    text.get(..end).unwrap_or(text)
}

/// The attributes that attenuo keeps of a group, as one object holds them.
#[derive(Debug, Default)]
pub(crate) struct Attributes {
    pub(crate) schemas: Schemas,
    pub(crate) display_name: One,
    pub(crate) external_id: One,
    pub(crate) members: Members,
    /// `displayName`, `externalId` and `members` are there in a form that is not read.
    pub(crate) unread_display_name: bool,
    pub(crate) unread_external_id: bool,
    pub(crate) unread_members: bool,
    /// The value of `members` under a name that is refused and can only mean `members`, such as
    /// `Group.members`. It is read for what it takes away: [`join_members`](Self::join_members).
    pub(crate) misnamed_members: Members,
    /// The value of a part of `members`, such as `members.value`. It is good for a removal only.
    pub(crate) in_unread: Members,
    /// The attributes, or a part of them, stand in a place that is not read: a list of objects, an
    /// object under a form of the schema's URN that is not read, or under a name that cannot be
    /// read. They are folded all the same, for what they take away, but for the last.
    pub(crate) unread_place: bool,
    /// The same, because the value of an operation is not an object.
    pub(crate) no_object: bool,
}

impl Attributes {
    /// Whether nothing here is about an attribute that attenuo keeps.
    pub(crate) fn is_empty(&self) -> bool {
        self.display_name == One::Absent
            && self.external_id == One::Absent
            && self.members.form == Form::Absent
            && !self.unread_display_name
            && !self.unread_external_id
            && !self.unread_members
            && !self.unread_place
    }

    /// How many ids of members it has.
    pub(crate) fn named(&self) -> usize {
        self.members.named() + self.misnamed_members.named() + self.in_unread.named()
    }

    /// Whether it names members, or may do so.
    pub(crate) fn names_members(&self) -> bool {
        self.members.form != Form::Absent || self.unread_members || self.unread_place
    }

    /// Count the members under another name as members too, as when the key is there twice.
    pub(crate) fn join_members(&mut self) {
        let misnamed = std::mem::take(&mut self.misnamed_members);
        if misnamed.form != Form::Absent {
            self.members.and(misnamed);
        }
    }

    /// The value of the last name of `keys`, which is `name`.
    fn key(&mut self, name: &str, keys: &mut Keys<'_, '_>) {
        match named::<KeptOfGroup>(name) {
            Named::Kept(KeptOfGroup::DisplayName) => keys.value(&mut self.display_name),
            Named::Kept(KeptOfGroup::ExternalId) => keys.value(&mut self.external_id),
            Named::Kept(KeptOfGroup::Members) => keys.value(Look {
                members: Some(&mut self.members),
                ..Look::default()
            }),
            Named::Schemas => keys.value(&mut self.schemas),
            // The attributes under the URN of their schema, as those of an extension are written.
            // They are attributes of the same group.
            whole @ (Named::Whole | Named::UnreadWhole) => {
                self.unread_place |= whole == Named::UnreadWhole;
                keys.value(Look {
                    group: Some(self),
                    ..Look::default()
                });
            }
            Named::Unread(KeptOfGroup::DisplayName) => self.unread_display_name = true,
            Named::Unread(KeptOfGroup::ExternalId) => self.unread_external_id = true,
            Named::Unread(KeptOfGroup::Members) => {
                self.unread_members = true;
                let itself = is_attribute_itself::<KeptOfGroup>(name);
                keys.value(Look {
                    members: Some(if itself {
                        &mut self.misnamed_members
                    } else {
                        &mut self.in_unread
                    }),
                    ..Look::default()
                });
            }
            Named::ReadOnly | Named::Other => {}
        }
    }
}

/// `schemas`: whether it is there once, as a list, and which of the names that matter it holds.
#[derive(Debug, Default)]
pub(crate) struct Schemas {
    times: usize,
    is_list: bool,
    pub(crate) group: bool,
    pub(crate) patch: bool,
}

impl Schemas {
    /// Whether `schemas` can be read. What it names is in the fields.
    pub(crate) fn is_read(&self) -> bool {
        self.times == 1 && self.is_list
    }

    /// Whether `schemas` is not there at all.
    pub(crate) fn is_missing(&self) -> bool {
        self.times == 0
    }
}

impl Fold for &mut Schemas {
    fn scalar(self, _: Scalar<'_>) {
        self.times += 1;
    }

    fn list(self, items: &mut Items<'_, '_>) {
        struct Schema<'a>(&'a mut Schemas);
        impl Fold for Schema<'_> {
            fn scalar(self, value: Scalar<'_>) {
                if let Scalar::Text(urn) = value {
                    self.0.group |= urn.eq_ignore_ascii_case(GROUP_URN);
                    self.0.patch |= urn.eq_ignore_ascii_case(super::names::PATCH_URN);
                }
            }
        }
        self.times += 1;
        self.is_list = true;
        while items.next(Schema(&mut *self)) {}
    }
}

/// A value that is looked at in one or more ways at once: as a text, as members, and as an object
/// with attributes of a group. More than one way is needed only for an operation of which nobody can
/// say what it is about.
#[derive(Default)]
pub(crate) struct Look<'a> {
    text: Option<&'a mut One>,
    members: Option<&'a mut Members>,
    group: Option<&'a mut Attributes>,
    /// It is the value of an operation, and not of a key inside it.
    is_value: bool,
}

impl<'a> Look<'a> {
    /// A look at an object with attributes of a group: the body of a `POST` or a `PUT`.
    pub(crate) fn at_group(group: &'a mut Attributes) -> Self {
        Self {
            group: Some(group),
            ..Self::default()
        }
    }
}

impl Fold for Look<'_> {
    fn scalar(self, value: Scalar<'_>) {
        if let Some(text) = self.text {
            text.scalar(value);
        }
        if let Some(members) = self.members {
            members.and(Members::of_scalar(value));
        }
        if let Some(group) = self.group {
            group.unread_place = true;
            group.no_object |= self.is_value;
        }
    }

    fn list(self, items: &mut Items<'_, '_>) {
        let Self {
            text,
            members,
            mut group,
            is_value,
        } = self;
        if let Some(text) = text {
            text.and(One::Unread);
        }
        if let Some(group) = &mut group {
            group.unread_place = true;
            group.no_object |= is_value;
        }
        let mut list = members.as_ref().map(|_| Members::of(Form::List));
        let mut is_empty = true;
        while items.next(ListItem {
            members: list.as_mut(),
            group: group.as_deref_mut(),
        }) {
            is_empty = false;
        }
        if let (Some(members), Some(mut list)) = (members, list) {
            list.names_nobody = is_empty;
            members.and(list);
        }
    }

    fn object(self, keys: &mut Keys<'_, '_>) {
        if let Some(text) = self.text {
            text.and(One::Unread);
        }
        let mut item = self.members.as_ref().map(|_| Item::default());
        read_keys(keys, item.as_mut(), self.group);
        if let (Some(members), Some(item)) = (self.members, item) {
            members.and(Members::of_object(item));
        }
    }
}

/// The keys of one object, each for the part of `item` or the attribute of `group` that it is.
fn read_keys(
    keys: &mut Keys<'_, '_>,
    mut item: Option<&mut Item>,
    mut group: Option<&mut Attributes>,
) {
    while let Some(key) = keys.next_key() {
        let Key::Name(name) = key else {
            if let Some(item) = &mut item {
                item.unread = true;
            }
            if let Some(group) = &mut group {
                group.unread_place = true;
            }
            continue;
        };
        // No attribute of a group has the name of a part of a member.
        if let (Some(item), Some(part)) = (&mut item, Part::of(&name)) {
            keys.value(ItemPart(part, item));
        } else if let Some(group) = &mut group {
            group.key(&name, keys);
        }
    }
}

/// One item of a list in a [`Look`].
struct ListItem<'a> {
    members: Option<&'a mut Members>,
    group: Option<&'a mut Attributes>,
}

impl Fold for ListItem<'_> {
    fn scalar(self, value: Scalar<'_>) {
        if let Some(members) = self.members {
            members.push_scalar(value);
        }
    }

    fn object(self, keys: &mut Keys<'_, '_>) {
        let mut item = self.members.as_ref().map(|_| Item::default());
        read_keys(keys, item.as_mut(), self.group);
        if let (Some(members), Some(item)) = (self.members, item) {
            members.push(item);
        }
    }
}

/// What the `value` of an operation is looked at as. Nothing, when the operation is about an
/// attribute that attenuo does not keep.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Looks {
    text: bool,
    members: bool,
    group: bool,
}

/// The `value` of an operation, or all of them when the key is there more than once.
#[derive(Debug, Default)]
pub(crate) struct Value {
    pub(crate) times: usize,
    pub(crate) text: One,
    pub(crate) members: Members,
    pub(crate) group: Attributes,
}

impl Value {
    /// One more value of the operation, the last one of `keys`.
    fn read(&mut self, looks: Looks, keys: &mut Keys<'_, '_>) {
        self.times += 1;
        if looks == Looks::default() {
            return;
        }
        keys.value(Look {
            text: looks.text.then_some(&mut self.text),
            members: looks.members.then_some(&mut self.members),
            group: looks.group.then_some(&mut self.group),
            is_value: true,
        });
    }
}

/// Every `op` of an operation.
#[derive(Debug, Default)]
pub(crate) struct Ops {
    pub(crate) times: usize,
    pub(crate) add: bool,
    pub(crate) replace: bool,
    pub(crate) remove: bool,
}

impl Ops {
    /// Whether it is one `op` that is known.
    pub(crate) fn is_read(&self) -> bool {
        self.times == 1 && (self.add || self.replace || self.remove)
    }

    /// Whether it can only be a removal.
    pub(crate) fn only_removes(&self) -> bool {
        self.times == 1 && self.remove
    }
}

impl Fold for &mut Ops {
    /// Read in any case: one large identity provider sends `Replace`.
    fn scalar(self, value: Scalar<'_>) {
        self.times += 1;
        if let Scalar::Text(op) = value {
            self.add |= op.eq_ignore_ascii_case("add");
            self.replace |= op.eq_ignore_ascii_case("replace");
            self.remove |= op.eq_ignore_ascii_case("remove");
        }
    }
}

/// What the `path` of an operation names, or all of them when the key is there more than once.
#[derive(Debug, Default)]
#[allow(clippy::struct_excessive_bools)] // One for each thing that a path can name.
pub(crate) struct Paths {
    /// How often the key is there.
    pub(crate) times: usize,
    /// It is `null`, which is the same as no path.
    null: bool,
    /// It has no form of the RFC.
    pub(crate) wrong: bool,
    /// The group itself, by its URN.
    pub(crate) urn: bool,
    /// Something that nobody can read, so that it can be the group itself.
    pub(crate) anything: bool,
    pub(crate) display_name: bool,
    pub(crate) external_id: bool,
    pub(crate) members: bool,
    /// The resource itself in a form that is not read, such as `Group`.
    pub(crate) unread_whole: bool,
    /// The member with this id: `members[value eq "…"]`. More than one when the key is there twice.
    pub(crate) one_member: Ids,
    /// The ids in a path that is not read, such as `members[value eq "…"].display`.
    pub(crate) in_unread: Ids,
    /// One of the three in another form.
    pub(crate) unread_display_name: bool,
    pub(crate) unread_external_id: bool,
    pub(crate) unread_members: bool,
    /// The form of `members` that is not read can only mean `members`, such as `Group.members`. So
    /// what the operation takes away is taken away.
    pub(crate) misnamed_members: bool,
    /// `id` or a part of `meta`.
    pub(crate) read_only: bool,
}

impl Paths {
    /// Whether the operation is, or can be, about the group itself: its value holds attributes.
    pub(crate) fn group(&self) -> bool {
        self.times == 0 || self.null || self.urn || self.anything
    }

    fn text(&mut self, path: &str) {
        if path.trim().is_empty() {
            self.wrong = true;
            self.anything = true;
            return;
        }
        let name = &*short(path);
        match named::<KeptOfGroup>(name) {
            Named::Kept(KeptOfGroup::DisplayName) => self.display_name = true,
            Named::Kept(KeptOfGroup::ExternalId) => self.external_id = true,
            Named::Kept(KeptOfGroup::Members) => self.members = true,
            Named::Unread(KeptOfGroup::DisplayName) => self.unread_display_name = true,
            Named::Unread(KeptOfGroup::ExternalId) => self.unread_external_id = true,
            Named::Unread(KeptOfGroup::Members) => match member_of(path) {
                Some((id, true)) => self.one_member.push(&id),
                in_unread => {
                    self.unread_members = true;
                    self.misnamed_members |= is_attribute_itself::<KeptOfGroup>(name);
                    if let Some((id, _)) = in_unread {
                        self.in_unread.push(&id);
                    }
                }
            },
            Named::Whole => self.urn = true,
            Named::UnreadWhole => {
                self.unread_whole = true;
                self.wrong = true;
                self.anything = true;
            }
            Named::ReadOnly => self.read_only = true,
            Named::Schemas | Named::Other => self.wrong |= !is_path(path),
        }
    }

    /// What the value of an operation with this path and these `ops` is looked at as.
    fn looks(&self, ops: &Ops) -> Looks {
        Looks {
            // A removal of a name says nothing in its value.
            text: (self.display_name || self.external_id) && !ops.only_removes(),
            // A removal of something that is not read says in its value whom it is about.
            members: self.members
                || self.misnamed_members
                || self.names_one()
                || (ops.remove && (self.unread_members || self.group())),
            group: self.group(),
        }
    }

    /// Whether a path names one member.
    pub(crate) fn names_one(&self) -> bool {
        self.one_member != Ids::default()
    }
}

/// The id in the path `members[value eq "…"]` (RFC 7644 section 3.5.2.2), in any case, with or
/// without the URN of the schema, and whether that is all of the path. An example of that section has
/// no space in front of the text, so that is read too. It is not all of it with a sub-attribute
/// behind it, or with `members` under another name in front.
fn member_of(path: &str) -> Option<(String, bool)> {
    /// The longest text of an id in JSON: each of its characters as an escape.
    const LONGEST_ID: usize = 36 * 6 + 2;
    let (name, rest) = path.split_once('[')?;
    let (filter, behind) = rest.rsplit_once(']')?;
    let filter = filter.trim();
    let (before, id) = filter.split_at(filter.find('"')?);
    let mut words = before.split_ascii_whitespace();
    let is_value = words
        .next()
        .is_some_and(|w| w.eq_ignore_ascii_case("value"))
        && words.next().is_some_and(|w| w.eq_ignore_ascii_case("eq"))
        && words.next().is_none();
    let is_members = without_urn(GROUP_URN, name).eq_ignore_ascii_case("members");
    if !is_value || !(is_members || is_attribute_itself::<KeptOfGroup>(&short(name))) {
        return None;
    }
    let is_all = is_members && behind.is_empty();
    if id.len() > LONGEST_ID {
        // A text, if it is one, that is too long to be an id. The path is of the form that is read.
        return is_all.then(|| (String::new(), true));
    }
    // One JSON string up to the end: nothing may follow it, such as an `or`.
    Some((serde_json::from_str(id).ok()?, is_all))
}

impl Fold for &mut Paths {
    fn scalar(self, value: Scalar<'_>) {
        self.times += 1;
        match value {
            Scalar::Null => self.null = true,
            Scalar::Text(path) => self.text(path),
            Scalar::Other => {
                self.wrong = true;
                self.anything = true;
            }
        }
    }

    fn list(self, items: &mut Items<'_, '_>) {
        struct PathInList<'a>(&'a mut Paths);
        impl Fold for PathInList<'_> {
            fn scalar(self, value: Scalar<'_>) {
                if let Scalar::Text(path) = value {
                    self.0.text(path);
                }
            }
        }
        self.scalar(Scalar::Other);
        while items.next(PathInList(&mut *self)) {}
    }
}

/// One operation of a `PATCH`.
#[derive(Debug, Default)]
pub(crate) struct Operation {
    pub(crate) ops: Ops,
    pub(crate) paths: Paths,
    pub(crate) value: Value,
    /// Attributes of a group beside `op`, `path` and `value`, where nothing reads them.
    pub(crate) beside: Attributes,
}

impl Operation {
    /// At most so many ids of members are kept of it. Each reading of an operation with more than one
    /// `op` keeps a list of its own.
    pub(crate) fn kept(&self) -> usize {
        let Ops {
            add,
            replace,
            remove,
            ..
        } = self.ops;
        let readings = usize::from(add) + usize::from(replace) + usize::from(remove);
        let named = self.value.members.named()
            + self.value.group.named()
            + self.beside.named()
            + self.paths.one_member.ours.len()
            + self.paths.in_unread.ours.len();
        named.saturating_mul(readings.max(1))
    }

    pub(crate) fn looks(&self) -> Looks {
        self.paths.looks(&self.ops)
    }
}

struct OperationFold<'a>(Looks, &'a mut Option<Operation>);

impl Fold for OperationFold<'_> {
    fn scalar(self, _: Scalar<'_>) {}

    fn object(self, keys: &mut Keys<'_, '_>) {
        let mut operation = Operation::default();
        while let Some(key) = keys.next_key() {
            let Key::Name(name) = key else {
                // It may be any attribute, or a second `op`, `path` or `value`.
                operation.beside.unread_place = true;
                continue;
            };
            if name.eq_ignore_ascii_case("op") {
                keys.value(&mut operation.ops);
            } else if name.eq_ignore_ascii_case("path") {
                keys.value(&mut operation.paths);
            } else if name.eq_ignore_ascii_case("value") {
                operation.value.read(self.0, keys);
            } else {
                operation.beside.key(&name, keys);
            }
        }
        *self.1 = Some(operation);
    }
}

/// Who takes the operations of a `PATCH`, one at a time.
pub(crate) trait Operations {
    /// What the value of the operation that [`operation`](Self::operation) gets next is looked at
    /// as. It is also asked at the end of a list, where no operation follows.
    fn looks(&self) -> Looks;
    /// The next operation; `None` when it is not an object.
    fn operation(&mut self, operation: Option<Operation>);
}

/// The body of a `PATCH`.
#[derive(Debug, Default)]
pub(crate) struct Patch {
    /// `Operations` is there as one list with at least one item.
    pub(crate) is_read: bool,
    /// How often `Operations` is there.
    times: usize,
    /// `Operations` is no list and no object, but not `null`.
    pub(crate) unread: bool,
    /// Attributes of a group in the place of a list of operations, as SCIM 1.1 had them.
    pub(crate) group: Attributes,
}

/// A reader of the body of a `PATCH`.
pub(crate) struct PatchFold<'a, O>(pub(crate) &'a mut Patch, pub(crate) &'a mut O);

impl<O: Operations> Fold for PatchFold<'_, O> {
    fn scalar(self, _: Scalar<'_>) {}

    fn object(self, keys: &mut Keys<'_, '_>) {
        let Self(patch, operations) = self;
        while let Some(key) = keys.next_key() {
            let Key::Name(name) = key else {
                patch.group.unread_place = true;
                continue;
            };
            if name.eq_ignore_ascii_case("operations") {
                patch.times += 1;
                keys.value(OperationsFold(patch, operations));
                patch.is_read &= patch.times == 1;
            } else {
                patch.group.key(&name, keys);
            }
        }
    }
}

struct OperationsFold<'a, O>(&'a mut Patch, &'a mut O);

impl<O: Operations> Fold for OperationsFold<'_, O> {
    fn scalar(self, value: Scalar<'_>) {
        self.0.unread |= !matches!(value, Scalar::Null);
    }

    fn list(self, items: &mut Items<'_, '_>) {
        loop {
            let mut operation = None;
            if !items.next(OperationFold(self.1.looks(), &mut operation)) {
                return;
            }
            self.0.is_read = true;
            self.1.operation(operation);
        }
    }

    /// One operation that is not in a list.
    fn object(self, keys: &mut Keys<'_, '_>) {
        let mut operation = None;
        OperationFold(self.1.looks(), &mut operation).object(keys);
        self.1.operation(operation);
    }
}

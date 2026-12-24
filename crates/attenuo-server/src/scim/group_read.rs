//! The bodies of `POST`, `PUT` and `PATCH` for a group, read strictly (ADR-0045 sections 5 and 7).
//! Pure: no store, no HTTP. The fuzz target `scim_body` calls it.
//!
//! **What must never go wrong here.** Whoever leaves a group is signed out. So a call that takes
//! someone out must not be read as one that says nothing, and a list of which a part is not read
//! must not be taken for the whole one. So:
//!
//! - every key counts, also one that is there twice. Of two lists of members only those on both
//!   stay, and whoever one of them takes out is signed out;
//! - what cannot be read is a [`Problem`], and the call is refused. What the rest of it takes out is
//!   in the [`GroupCall`] all the same, and the store signs those people out before it refuses;
//! - a part that may name someone to add or to keep, and that is not read, sets
//!   [`unread_members`](GroupCall::unread_members). Then no list of the call is `whole`, so none
//!   clears the mark `incomplete` of the group;
//! - `members` under a name that can mean nothing else, such as `Group.members`, is refused, and what
//!   its value takes out is taken out;
//! - a removal in a form that is not read is refused, and every account whose id can be read in it is
//!   taken out: `["<id>"]`, a text or one object in the place of the list, a `$ref` without a
//!   `value`, a list without a path. Without such an id it takes nobody out, and
//!   [`names_nobody`](GroupCall::names_nobody) tells the log;
//! - a name of the group that cannot be read is an empty text. No group can have it, so the store
//!   refuses it as a rename, and signs out every member as at a rename that it takes.
//!
//! Every other field is dropped here, and its value is not looked at ([`super::group_json`]). A text
//! that cannot be read, such as half of a surrogate pair, is refused where it stands like a value of a
//! wrong type, and an attribute whose name cannot be read may be any one. Only a body that is no JSON
//! object says nothing at all.
//!
//! **The first `POST` and a repeated one.** Only the store knows whether the group is there. Its
//! rule for a create takes one list for both, so a create without `members` gives an empty one: a
//! new group has no member and no mark, and one that is there signs out its stored members, whom
//! the call does not name.

use attenuo_audit::{GroupChange, MemberOp, NewGroup};
use uuid::Uuid;

use super::fold::fold_object;
use super::group_json::{
    Attributes, Look, Looks, One, Operation, Operations, Ops, Patch, PatchFold, Paths,
};
use super::group_members::{Form, Ids, Members};
use super::json::Rest;
use super::read::Kind;

/// One change to the members, as a [`MemberOp`]. An id stays in its 16 bytes until the store gets it:
/// a call can wait for its place there, and a long list is then in memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Op {
    Set { ids: Vec<Uuid>, whole: bool },
    Add(Vec<Uuid>),
    Remove(Vec<Uuid>),
}

impl Op {
    fn into_member_op(self) -> MemberOp {
        match self {
            Self::Set { ids, whole } => MemberOp::Set {
                ids: texts(&ids),
                whole,
            },
            Self::Add(ids) => MemberOp::Add { ids: texts(&ids) },
            Self::Remove(ids) => MemberOp::Remove { ids: texts(&ids) },
        }
    }
}

fn texts(ids: &[Uuid]) -> Vec<String> {
    ids.iter().map(Uuid::to_string).collect()
}

/// Most ids of a removal that goes before the other changes of groups.
const SHORT_LIST: usize = 100;

/// What a call says about a group. It maps one to one to a [`NewGroup`] or a [`GroupChange`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct GroupCall {
    /// `displayName`; empty when the call names the group in a way that is not read, or takes the
    /// name away.
    pub(crate) display_name: Option<String>,
    /// `externalId`, in the same way.
    pub(crate) external_id: Option<String>,
    /// The changes to the members, in the order of the call.
    pub(crate) ops: Vec<Op>,
    /// A part that is not read may name someone to add or to keep.
    pub(crate) unread_members: bool,
    /// The ids of the members that are groups. Nothing stores them.
    pub(crate) groups: Vec<Uuid>,
    /// How many texts in the place of an id cannot be one of ours: of members to add or to keep, and
    /// of members to take out.
    pub(crate) not_ours: (usize, usize),
    /// An operation is there to take members out, and no id of ours can be read in it.
    pub(crate) names_nobody: bool,
    /// What is wrong with the call. Empty when all of it can be applied.
    pub(crate) problems: Vec<Problem>,
}

impl GroupCall {
    /// Whether the call can take someone out of the group: everything but a call that only adds
    /// members, and all of which is read.
    pub(crate) fn takes_away(&self) -> bool {
        self.display_name.is_some()
            || self.external_id.is_some()
            || !self.problems.is_empty()
            || self.ops.iter().any(|op| !matches!(op, Op::Add(_)))
    }

    /// Whether the call only takes people out, whom it names, and at most [`SHORT_LIST`] of them.
    /// Whoever is named is signed out whether they are stored as members or not, so such a call may
    /// be made before another one that came earlier. One that takes everyone out may not: it signs
    /// out only those who are stored by then.
    pub(crate) fn is_short_removal(&self) -> bool {
        let named = self.ops.iter().map(|op| match op {
            Op::Remove(ids) => Some(ids.len()),
            Op::Set { .. } | Op::Add(_) => None,
        });
        self.display_name.is_none()
            && self.external_id.is_none()
            && !self.unread_members
            && named
                .sum::<Option<usize>>()
                .is_some_and(|n| n <= SHORT_LIST)
    }

    /// The call as a create.
    pub(crate) fn into_new(self) -> NewGroup {
        NewGroup {
            display_name: self.display_name.unwrap_or_default(),
            external_id: self.external_id,
            members: match self.ops.into_iter().next() {
                Some(Op::Set { ids, .. }) => texts(&ids),
                _ => Vec::new(),
            },
            refused: !self.problems.is_empty(),
            unread_members: self.unread_members,
        }
    }

    /// The call as a change: `atomic` for a `PATCH`.
    pub(crate) fn into_change(self, atomic: bool) -> GroupChange {
        GroupChange {
            display_name: self.display_name,
            external_id: self.external_id,
            ops: self.ops.into_iter().map(Op::into_member_op).collect(),
            refused: !self.problems.is_empty(),
            unread_members: self.unread_members,
            atomic,
        }
    }

    fn problem(&mut self, problem: Problem) {
        if !self.problems.contains(&problem) {
            self.problems.push(problem);
        }
    }

    /// A part that may name someone to add or to keep is not read.
    fn unread(&mut self, problem: Problem) {
        self.problem(problem);
        self.unread_members = true;
    }

    /// The members are now those of `list`. Nobody, when it is not there or `null`, and then it is
    /// not a whole list.
    fn set(&mut self, list: Members) {
        let whole = list.form == Form::List;
        self.problems_of(&list, false);
        self.ops.push(Op::Set {
            ids: list.ids.ours,
            whole,
        });
        self.groups.extend(list.groups.ours);
    }

    /// Nobody is a member any more: everyone is signed out.
    fn empty(&mut self, whole: bool) {
        self.ops.push(Op::Set {
            ids: Vec::new(),
            whole,
        });
    }

    /// Those of `list` are members too. Nobody, for an empty list and for `null`.
    fn add(&mut self, list: Members) {
        // One object in the place of a list is one member: vendors send it.
        self.problems_of(&list, true);
        self.groups.extend(list.groups.ours);
        let new = list.ids.ours;
        if new.is_empty() {
            return;
        }
        if let Some(Op::Add(ids)) = self.ops.last_mut() {
            ids.extend(new);
        } else {
            self.ops.push(Op::Add(new));
        }
    }

    /// What of a list of members to add or to keep is not read, or is not there. `object`: one
    /// object in its place is read.
    fn problems_of(&mut self, list: &Members, object: bool) {
        if list.unread
            || matches!(list.form, Form::Other | Form::Twice)
            || (list.form == Form::Object && !object)
        {
            self.unread(Problem::MembersUnread);
        }
        if list.groups != Ids::default() {
            self.unread(Problem::GroupAsMember);
        }
        if list.ids.not_ours > 0 {
            self.unread(Problem::UnknownMember);
        }
        self.not_ours.0 += list.ids.not_ours + list.groups.not_ours;
    }

    /// A `remove` of `members` with `value`. The RFC gives it none, and all members leave. With a
    /// list of members only those leave: that is what one large identity provider sends.
    fn remove(&mut self, times: usize, list: Members) {
        let everyone =
            times == 0 || list.form == Form::Null || (list.form == Form::List && list.names_nobody);
        if everyone {
            return self.empty(true);
        }
        if list.unread || list.form != Form::List {
            self.problem(Problem::MembersUnread);
        }
        // Two values, one of which takes everyone out. Or something else than a list, without an id
        // of ours: the path alone means all of them, and nobody can say whether that value has a
        // meaning.
        if list.names_nobody {
            self.empty(false);
        }
        self.remove_these(list);
    }

    /// Everyone whom `list` names in any way leaves.
    fn remove_these(&mut self, list: Members) {
        if list.groups != Ids::default() {
            self.problem(Problem::GroupAsMember);
        }
        self.groups.extend_from_slice(&list.groups.ours);
        let mut leave = list.ids;
        leave.append(list.others);
        leave.append(list.groups);
        self.remove_ids(leave);
    }

    fn remove_ids(&mut self, leave: Ids) {
        if leave.not_ours > 0 {
            self.problem(Problem::UnknownMember);
            self.not_ours.1 += leave.not_ours;
        }
        let leave = leave.ours;
        if leave.is_empty() {
            return;
        }
        if let Some(Op::Remove(ids)) = self.ops.last_mut() {
            ids.extend(leave);
        } else {
            self.ops.push(Op::Remove(leave));
        }
    }

    /// How much the call takes out so far: a number that grows with each id and each list.
    fn taken_out(&self) -> (usize, usize) {
        let last = match self.ops.last() {
            Some(Op::Remove(ids)) => ids.len(),
            _ => 0,
        };
        (self.ops.len(), last)
    }

    /// The call names more members than there can be. Nothing of it is applied, and nobody can say
    /// whom it takes out: everyone. `keeps`: it can also name someone to add or to keep.
    fn too_many(&mut self, keeps: bool) {
        self.ops.clear();
        self.empty(false);
        self.problem(Problem::TooManyMembers);
        self.unread_members |= keeps;
    }

    /// A name of the group in an operation: `field` is what the call holds of it so far.
    ///
    /// A `PATCH` with two names that differ is refused. The store gets one name, and could not see
    /// a rename that a later operation takes back.
    fn rename(&mut self, name: Name, value: One) {
        let new = match value {
            One::Absent => return,
            One::Text(text) => {
                if self.field(name).as_ref().is_some_and(|old| *old != text) {
                    self.problem(name.unread());
                    String::new()
                } else {
                    text
                }
            }
            One::Null => {
                self.problem(name.removed());
                String::new()
            }
            One::Unread => {
                self.problem(name.unread());
                String::new()
            }
        };
        *self.field(name) = Some(new);
    }

    fn field(&mut self, name: Name) -> &mut Option<String> {
        match name {
            Name::Display => &mut self.display_name,
            Name::External => &mut self.external_id,
        }
    }
}

/// One of the two names of a group.
#[derive(Clone, Copy)]
enum Name {
    Display,
    External,
}

impl Name {
    fn unread(self) -> Problem {
        match self {
            Self::Display => Problem::DisplayNameUnread,
            Self::External => Problem::ExternalIdUnread,
        }
    }

    fn removed(self) -> Problem {
        match self {
            Self::Display => Problem::DisplayNameRemoved,
            Self::External => Problem::ExternalIdRemoved,
        }
    }
}

/// What is wrong with a body. No variant holds a value of the call, so no answer and no log line
/// can.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Problem {
    /// It is not JSON, or not a JSON object.
    NotAnObject,
    /// The same, in a `PATCH`, for which the RFC has no `scimType`.
    PatchNotAnObject,
    /// `schemas` does not name the group schema.
    Schemas,
    /// `schemas` of a `PATCH` is there and does not name the message `PatchOp`.
    PatchSchemas,
    /// `Operations` is not a list with at least one operation.
    Operations,
    /// An operation is not an object, or its `op` is not `add`, `replace` or `remove`.
    Operation,
    /// A path has no form that the RFC gives.
    Path,
    /// A `remove` without a path.
    NoTarget,
    /// The value of an operation without a path is not an object.
    Value,
    /// An attribute of the group stands beside `op`, `path` and `value`.
    Beside,
    /// A path is `id` or a part of `meta`.
    ReadOnly,
    /// The URN of the group schema has something else than one object behind it, or is written in a
    /// form that is not read. Or the name of an attribute cannot be read.
    GroupUnread,
    /// `members`, or one of them, has a value, or is in a place, that is not read, or is there
    /// twice.
    MembersUnread,
    /// A member is a group.
    GroupAsMember,
    /// The id of a member cannot be one of ours.
    UnknownMember,
    /// It names more members than the tables can hold.
    TooManyMembers,
    /// There is no `displayName`.
    DisplayNameMissing,
    /// `displayName` has a value, or is in a place, that is not read, or two values.
    DisplayNameUnread,
    /// `displayName` is to be removed.
    DisplayNameRemoved,
    /// `externalId` has a value, or is in a place, that is not read, or two values.
    ExternalIdUnread,
    /// `externalId` is to be removed.
    ExternalIdRemoved,
}

impl Problem {
    /// The `scimType` of the answer (RFC 7644 section 3.12, table 9).
    pub(crate) fn scim_type(self) -> Option<&'static str> {
        match self {
            Self::PatchNotAnObject => None,
            Self::NotAnObject | Self::Schemas => Some("invalidSyntax"),
            Self::Path => Some("invalidPath"),
            Self::NoTarget => Some("noTarget"),
            Self::ReadOnly | Self::DisplayNameRemoved | Self::ExternalIdRemoved => {
                Some("mutability")
            }
            Self::PatchSchemas
            | Self::Operations
            | Self::Operation
            | Self::Value
            | Self::Beside
            | Self::GroupUnread
            | Self::MembersUnread
            | Self::GroupAsMember
            | Self::UnknownMember
            | Self::TooManyMembers
            | Self::DisplayNameMissing
            | Self::DisplayNameUnread
            | Self::ExternalIdUnread => Some("invalidValue"),
        }
    }

    /// What the answer says.
    pub(crate) fn detail(self) -> &'static str {
        match self {
            Self::NotAnObject | Self::PatchNotAnObject => "the body is not a JSON object",
            Self::Schemas => "schemas must hold urn:ietf:params:scim:schemas:core:2.0:Group",
            Self::PatchSchemas => "schemas must hold urn:ietf:params:scim:api:messages:2.0:PatchOp",
            Self::Operations => "Operations must be a list with at least one operation",
            Self::Operation => {
                "every operation must be an object with one op: add, replace or remove"
            }
            Self::Path => "a path is not one that RFC 7644 section 3.5.2 allows",
            Self::NoTarget => "a remove needs a path",
            Self::Value => "the value of an operation without a path must be an object",
            Self::Beside => {
                "the attributes that an operation changes must be in its value, not beside it"
            }
            Self::ReadOnly => "id and meta are written by the server only",
            Self::GroupUnread => {
                "the attributes of the group must be its fields, under names that can be read, or \
                 fields of one object under urn:ietf:params:scim:schemas:core:2.0:Group"
            }
            Self::MembersUnread => {
                "members must be one list, under its own name, of objects with one id as their \
                 value; a path can name one of them as members[value eq \"...\"], to remove it"
            }
            Self::GroupAsMember => "a group cannot be a member of a group here",
            Self::UnknownMember => "a member must be the id of a user that is there",
            Self::TooManyMembers => {
                "the call names more members than [admin_ui.scim] max_accounts and max_members \
                 together"
            }
            Self::DisplayNameMissing => "displayName is required",
            Self::DisplayNameUnread => "displayName must be one string, under its own name",
            Self::DisplayNameRemoved => "displayName is required and cannot be removed",
            Self::ExternalIdUnread => "externalId must be one string, under its own name",
            Self::ExternalIdRemoved => {
                "externalId names the group at the identity provider and cannot be removed"
            }
        }
    }
}

/// `body` as a call of this `kind`. It is refused when it has more than `most` ids and operations,
/// so that this and not the length of the body says how much the store is asked at once.
pub(crate) fn read(kind: Kind, body: &[u8], most: usize) -> GroupCall {
    let mut call = GroupCall::default();
    let is_object = Rest::of(body).is_some_and(|body| match kind {
        Kind::Create | Kind::Replace => {
            let mut group = Attributes::default();
            let is_object = fold_object(body, Look::at_group(&mut group));
            if is_object {
                read_group(kind, group, most, &mut call);
            }
            is_object
        }
        Kind::Patch => read_patch(body, most, &mut call),
    });
    if !is_object {
        // Nobody can say what it is about. It may name someone to add or to keep, and nothing in it
        // is known to take anyone out.
        call = GroupCall::default();
        call.unread(match kind {
            Kind::Create | Kind::Replace => Problem::NotAnObject,
            Kind::Patch => Problem::PatchNotAnObject,
        });
    }
    if call.unread_members || call.problems.contains(&Problem::MembersUnread) {
        for op in &mut call.ops {
            if let Op::Set { whole, .. } = op {
                *whole = false;
            }
        }
    }
    call
}

/// The body of a `POST` or a `PUT`: the whole group.
fn read_group(kind: Kind, mut group: Attributes, most: usize, call: &mut GroupCall) {
    let too_many = group.named() > most;
    if too_many {
        group.members = Members::default();
        group.misnamed_members = Members::default();
    }
    if !(group.schemas.is_read() && group.schemas.group) {
        call.problem(Problem::Schemas);
    }
    // `null` and a key that is left out are the same (RFC 7643 section 2.5).
    if matches!(group.display_name, One::Absent | One::Null) {
        if !group.unread_display_name {
            call.problem(Problem::DisplayNameMissing);
        }
        call.display_name = Some(String::new());
    } else {
        call.rename(Name::Display, std::mem::take(&mut group.display_name));
    }
    if group.external_id != One::Null {
        call.rename(Name::External, std::mem::take(&mut group.external_id));
    }
    // Beside a list, one under another name counts like a second one. Without a list the group has
    // none, and everyone leaves.
    if group.members.form != Form::Absent {
        group.join_members();
    }
    let list = match (kind, group.members.form) {
        // A create without a list is one with an empty list.
        (Kind::Create, Form::Absent | Form::Null) => Members {
            form: Form::List,
            ..Members::default()
        },
        _ => group.members,
    };
    call.set(list);
    unread_forms(
        group.unread_display_name,
        group.unread_external_id,
        group.unread_members,
        call,
    );
    if group.unread_place {
        call.unread(Problem::GroupUnread);
    }
    if too_many {
        call.too_many(true);
    }
}

/// The three attributes in a form that is not read. What a name says is not known, so it counts as
/// another name.
fn unread_forms(display_name: bool, external_id: bool, members: bool, call: &mut GroupCall) {
    if display_name {
        call.rename(Name::Display, One::Unread);
    }
    if external_id {
        call.rename(Name::External, One::Unread);
    }
    if members {
        call.unread(Problem::MembersUnread);
    }
}

/// The body of a `PATCH`; whether it is an object. The `path` of an operation says whether its
/// `value` is looked at, and it can stand behind the value. So the body is read twice: first
/// without the values, then with those that are looked at.
fn read_patch(body: Rest<'_>, most: usize, call: &mut GroupCall) -> bool {
    /// What the value of each operation is looked at as, in the order of the body.
    struct First {
        looks: Vec<Looks>,
        most: usize,
    }
    impl Operations for First {
        fn looks(&self) -> Looks {
            Looks::default()
        }
        fn operation(&mut self, operation: Option<Operation>) {
            // The call is refused with one more.
            if self.looks.len() <= self.most {
                self.looks
                    .push(operation.map(|o| o.looks()).unwrap_or_default());
            }
        }
    }
    struct Second<'a> {
        looks: Vec<Looks>,
        next: usize,
        call: &'a mut GroupCall,
        /// The ids and the operations that may still come.
        room: Option<usize>,
        /// An operation can name someone to add or to keep.
        keeps: bool,
    }
    impl Operations for Second<'_> {
        fn looks(&self) -> Looks {
            self.looks.get(self.next).copied().unwrap_or_default()
        }
        fn operation(&mut self, operation: Option<Operation>) {
            self.next += 1;
            let named = operation.as_ref().map_or(0, Operation::kept);
            self.keeps |= operation.as_ref().is_none_or(|o| !o.ops.only_removes());
            self.room = self.room.and_then(|room| room.checked_sub(named + 1));
            match operation {
                // Nothing is kept of what comes after too many.
                _ if self.room.is_none() => {}
                Some(operation) => read_operation(operation, self.call),
                None => self.call.unread(Problem::Operation),
            }
        }
    }

    let mut first = First {
        looks: Vec::new(),
        most,
    };
    if !fold_object(body, PatchFold(&mut Patch::default(), &mut first)) {
        return false;
    }
    let mut patch = Patch::default();
    let mut found = GroupCall::default();
    let mut second = Second {
        looks: first.looks,
        next: 0,
        call: &mut found,
        room: Some(most),
        keeps: false,
    };
    if !fold_object(body, PatchFold(&mut patch, &mut second)) {
        return false;
    }

    let group = patch.group;
    let room = second.room.and_then(|room| room.checked_sub(group.named()));
    if room.is_none() {
        call.too_many(second.keeps || !group.is_empty());
        return true;
    }
    // The method says what the body is. authentik leaves `schemas` out when it renames a group.
    if !(group.schemas.is_missing() || group.schemas.is_read() && group.schemas.patch) {
        call.problem(Problem::PatchSchemas);
    }
    // Two lists: nobody can say which one is meant. Both are read for what they take away.
    if patch.unread {
        call.unread(Problem::Operations);
    } else if !patch.is_read {
        call.problem(Problem::Operations);
    }
    let problems = std::mem::take(&mut found.problems);
    call.display_name = found.display_name;
    call.external_id = found.external_id;
    call.ops = found.ops;
    call.unread_members |= found.unread_members;
    call.groups = found.groups;
    call.not_ours = found.not_ours;
    call.names_nobody = found.names_nobody;
    for problem in problems {
        call.problem(problem);
    }
    // A group, or a part of one, in the place of a list of operations: SCIM 1.1 did it so. It is
    // not applied, but whom it takes out as a whole group is signed out.
    if !group.is_empty() {
        call.unread(Problem::Operations);
        set_attributes(true, group, call);
    }
    true
}

/// One operation of a `PATCH`. One that is not applied, because its `op` is not known or a key is
/// there twice, still takes away what it takes away in one of its readings.
fn read_operation(operation: Operation, call: &mut GroupCall) {
    let Operation {
        ops,
        paths,
        value,
        beside,
    } = operation;
    let before = call.taken_out();
    // It is about members, or can be: a value without a path may be a list of them.
    let on_members = paths.members
        || paths.unread_members
        || paths.names_one()
        || beside.names_members()
        || value.group.names_members();
    let one_reading = ops.is_read() && paths.times <= 1 && value.times <= 1;
    let sets = !ops.only_removes();
    let group = paths.group();
    if !beside.is_empty() {
        read_beside(&ops, beside, call);
    }
    if !one_reading {
        call.problem(Problem::Operation);
        call.unread_members |= sets
            && ((paths.members && value.times > 0)
                || paths.names_one()
                || value.group.names_members());
    }
    if paths.wrong {
        call.problem(Problem::Path);
        call.unread_members |= sets && paths.anything && value.group.names_members();
    }
    if paths.read_only {
        call.problem(Problem::ReadOnly);
    }

    // The two names. Whatever the `op` is, it changes them.
    for (named, form_unread, name) in [
        (paths.display_name, paths.unread_display_name, Name::Display),
        (paths.external_id, paths.unread_external_id, Name::External),
    ] {
        if form_unread {
            call.rename(name, One::Unread);
        }
        if named && ops.remove {
            call.rename(name, One::Null);
        }
        if named && sets {
            call.rename(
                name,
                match &value.text {
                    One::Absent => One::Unread,
                    text => text.clone(),
                },
            );
        }
    }
    if paths.unread_members {
        if sets {
            call.unread(Problem::MembersUnread);
        } else {
            call.problem(Problem::MembersUnread);
        }
    }
    read_members(&ops, &paths, value.times, value.members, call);
    if group {
        read_whole(&ops, &paths, value.times, value.group, call);
    }
    call.names_nobody |= ops.remove && on_members && call.taken_out() == before;
}

/// An operation on `members`, or on one of them, and a removal of what is not read.
fn read_members(ops: &Ops, paths: &Paths, times: usize, mut list: Members, call: &mut GroupCall) {
    if ops.remove {
        // Such a path is not read, and says who leaves all the same.
        call.remove_ids(paths.in_unread.clone());
    }
    if paths.names_one() {
        if ops.add || ops.replace {
            call.unread(Problem::MembersUnread);
        }
        if ops.remove {
            // The path says who leaves. A value can only say the same, and an empty list is like none
            // (RFC 7643 section 2.5).
            let agrees = times == 0
                || list.form == Form::Null
                || (list.form == Form::List
                    && !list.unread
                    && list.groups == Ids::default()
                    && list.ids.not_ours == 0
                    && list
                        .ids
                        .ours
                        .iter()
                        .all(|id| Some(id) == paths.one_member.ours.first()));
            if !agrees {
                call.problem(Problem::MembersUnread);
                call.remove_these(list.clone());
            }
            call.remove_ids(paths.one_member.clone());
        }
    }
    if !paths.members && !paths.misnamed_members {
        if ops.remove && !paths.names_one() && (paths.unread_members || paths.group()) {
            // The path is not read, or there is none, and so the operation is refused. Whoever can
            // be read in its value leaves.
            call.remove_these(list);
        }
        return;
    }
    if ops.add {
        if times == 0 {
            // It names someone under another key than `value`, or nobody.
            call.unread(Problem::MembersUnread);
        } else {
            call.add(copy_when(ops.replace || ops.remove, &mut list));
        }
    }
    if ops.replace {
        if times == 0 {
            call.unread(Problem::MembersUnread);
        }
        call.set(copy_when(ops.remove, &mut list));
    }
    if ops.remove {
        call.remove(times, list);
    }
}

/// `list`, which stays there only when it is `needed` once more. It can be long.
fn copy_when(needed: bool, list: &mut Members) -> Members {
    if needed {
        list.clone()
    } else {
        std::mem::take(list)
    }
}

/// The attributes beside `op`, `path` and `value`. The operation is refused, and what they take
/// away is taken away. They may name someone to add or to keep.
fn read_beside(ops: &Ops, mut group: Attributes, call: &mut GroupCall) {
    call.problem(Problem::Beside);
    if ops.remove {
        remove_attributes(ops, &mut group, call);
    }
    if !ops.only_removes() {
        call.unread_members |= group.names_members();
        set_attributes(ops.replace, group, call);
    }
}

/// An operation on the group itself: the value holds its attributes.
fn read_whole(ops: &Ops, paths: &Paths, times: usize, mut group: Attributes, call: &mut GroupCall) {
    if ops.remove {
        // `DELETE` is the call for the whole group. What the value names is taken away.
        call.problem(Problem::NoTarget);
        if paths.urn || paths.unread_whole {
            call.empty(false);
        }
        remove_attributes(ops, &mut group, call);
    }
    if ops.only_removes() {
        return;
    }
    if times == 0 {
        return call.problem(Problem::Value);
    }
    if group.no_object {
        call.unread(Problem::Value);
    } else if group.unread_place {
        call.unread(Problem::GroupUnread);
    }
    set_attributes(ops.replace, group, call);
}

/// The attributes of a `remove` without a path. They stay in `group` when `ops` has another reading.
fn remove_attributes(ops: &Ops, group: &mut Attributes, call: &mut GroupCall) {
    group.join_members();
    if group.display_name != One::Absent || group.unread_display_name {
        call.rename(Name::Display, One::Null);
    }
    if group.external_id != One::Absent || group.unread_external_id {
        call.rename(Name::External, One::Null);
    }
    if group.members.form != Form::Absent {
        call.remove(1, copy_when(!ops.only_removes(), &mut group.members));
    }
    if group.unread_members {
        call.problem(Problem::MembersUnread);
        call.remove_these(std::mem::take(&mut group.in_unread));
    }
}

/// The attributes of an `add` or a `replace` without a path.
fn set_attributes(replace: bool, mut group: Attributes, call: &mut GroupCall) {
    group.join_members();
    call.rename(Name::Display, group.display_name);
    call.rename(Name::External, group.external_id);
    unread_forms(
        group.unread_display_name,
        group.unread_external_id,
        group.unread_members,
        call,
    );
    if group.members.form != Form::Absent {
        if replace {
            call.set(group.members);
        } else {
            call.add(group.members);
        }
    }
}

#[cfg(test)]
#[path = "group_read_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "group_read_prop_tests.rs"]
mod prop_tests;

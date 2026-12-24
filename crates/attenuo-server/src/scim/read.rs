//! The bodies of `POST`, `PUT` and `PATCH` for a user, read strictly (ADR-0045 section 7). Pure:
//! no store, no HTTP. The fuzz target `scim_body` calls it.
//!
//! **What must never go wrong here.** A call that says that a person may not sign in must not be
//! read as one that says they may, or as one that says nothing. So:
//!
//! - every member of an object is kept, also one that is there twice. A map keeps one of the two
//!   and drops the other in silence;
//! - `active` is `true` or `false`, or one of those words as a string in any case. Any other value
//!   is a [`Problem`], never `true`;
//! - a name close to `active` that is not read here is a [`Problem`]
//!   ([`Named::Unread`]), not a field that is ignored;
//! - a `false` that can be read is kept whatever else is wrong with the call. The store blocks the
//!   person with it and refuses the rest. That is so too when the `false` is inside an object or a
//!   list ([`holds_false`]), when `active` is written in a form that is not read, and when it stands
//!   beside the `value` of an operation ([`read_beside`]).
//!
//! Every other field (`roles`, `groups`, `entitlements`, `password`, names, addresses) is dropped
//! here. It is in no struct that leaves this module, so nothing can store it or log it.
//!
//! **A field that is dropped is not looked at.** Its value is skipped ([`super::json`]), so a
//! number that no type holds, a text that is cut inside an emoji (`"\ud83d"` alone) or a list of
//! any depth in such a field does not lose an `active: false` beside it. Nor does one under
//! `active`, but that call is refused. Any other text that is read must be one that can be read:
//! such a cut text as a name, a path, `userName` or `externalId` makes the whole body one that is
//! not JSON.
//!
//! **Bounds.** The caller bounds the size of the body. A value is skipped without recursion, and
//! a body with more than 127 lists and objects inside each other in what is read is refused.

use attenuo_audit::{AccountUpdate, NewAccount};

use super::json::{all, json, Json, Place, Values, ACTIVE_LEVELS};
use super::names::{is_path, named, Kept, Named, PATCH_URN, USER_URN};

/// What a call says about a user. It maps one to one to a [`NewAccount`] or an
/// [`AccountUpdate`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct UserCall {
    /// `externalId`, when the call has one that can be read.
    pub(crate) external_id: Option<String>,
    /// `userName`, when the call has one that can be read.
    pub(crate) user_name: Option<String>,
    /// Every value of `active` that can be read, in the order of the call.
    pub(crate) active: Vec<bool>,
    /// What is wrong with the call. Empty when all of it can be applied.
    pub(crate) problems: Vec<Problem>,
}

impl UserCall {
    /// Whether the call says, anywhere, that the person may not sign in.
    pub(crate) fn takes_away(&self) -> bool {
        self.active.contains(&false)
    }

    /// The call as a create.
    pub(crate) fn to_new(&self) -> NewAccount {
        NewAccount {
            external_id: self.external_id.clone().unwrap_or_default(),
            user_name: self.user_name.clone(),
            active: !self.takes_away(),
            refused: !self.problems.is_empty(),
            seen_last_change: None,
        }
    }

    /// The call as an update: `atomic` for a `PATCH`.
    pub(crate) fn to_update(&self, atomic: bool) -> AccountUpdate {
        AccountUpdate {
            external_id: self.external_id.clone(),
            user_name: self.user_name.clone(),
            active: self.active.clone(),
            refused: !self.problems.is_empty(),
            atomic,
            seen_last_change: None,
        }
    }

    fn problem(&mut self, problem: Problem) {
        if !self.problems.contains(&problem) {
            self.problems.push(problem);
        }
    }
}

/// Which call a body belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// `POST /Users`.
    Create,
    /// `PUT /Users/{id}`.
    Replace,
    /// `PATCH /Users/{id}`.
    Patch,
}

/// What is wrong with a body. No variant holds a value of the call, so no answer and no log line
/// can.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Problem {
    /// It is not JSON, or not a JSON object.
    NotAnObject,
    /// The same, in a `PATCH`, for which the RFC has no `scimType`.
    PatchNotAnObject,
    /// `schemas` does not name the user schema.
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
    /// An attribute of the user stands beside `op`, `path` and `value`.
    Beside,
    /// A path is `id` or a part of `meta`.
    ReadOnly,
    /// The URN of the user schema has something else than one object behind it, or is written in a
    /// form that is not read.
    UserUnread,
    /// `active` has a value, or is in a place, that is not read.
    ActiveUnread,
    /// `active` is to be removed.
    ActiveRemoved,
    /// There is no `userName`.
    UserNameMissing,
    /// `userName` has a value, or is in a place, that is not read, or two values.
    UserNameUnread,
    /// `userName` is to be removed.
    UserNameRemoved,
    /// There is no `externalId`.
    ExternalIdMissing,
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
            Self::ReadOnly
            | Self::ActiveRemoved
            | Self::UserNameRemoved
            | Self::ExternalIdRemoved => Some("mutability"),
            Self::PatchSchemas
            | Self::Operations
            | Self::Operation
            | Self::Value
            | Self::Beside
            | Self::UserUnread
            | Self::ActiveUnread
            | Self::UserNameMissing
            | Self::UserNameUnread
            | Self::ExternalIdMissing
            | Self::ExternalIdUnread => Some("invalidValue"),
        }
    }

    /// What the answer says.
    pub(crate) fn detail(self) -> &'static str {
        match self {
            Self::NotAnObject | Self::PatchNotAnObject => "the body is not a JSON object",
            Self::Schemas => "schemas must hold urn:ietf:params:scim:schemas:core:2.0:User",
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
            Self::UserUnread => {
                "the attributes of the user must be its fields, or fields of one object under \
                 urn:ietf:params:scim:schemas:core:2.0:User"
            }
            Self::ActiveUnread => {
                "active must be true or false, as a boolean or as a string, under its own name"
            }
            Self::ActiveRemoved => "active cannot be removed; set it to true or false",
            Self::UserNameMissing => "userName is required",
            Self::UserNameUnread => "userName must be one string, under its own name",
            Self::UserNameRemoved => "userName is required and cannot be removed",
            Self::ExternalIdMissing => {
                "externalId is required: it names the person at the identity provider"
            }
            Self::ExternalIdUnread => "externalId must be one string, under its own name",
            Self::ExternalIdRemoved => "externalId names the person and cannot be removed",
        }
    }
}

/// `body` as a call of this `kind`.
pub(crate) fn read(kind: Kind, body: &[u8]) -> UserCall {
    let mut call = UserCall::default();
    let json = match kind {
        Kind::Create | Kind::Replace => json(Place::User, body),
        Kind::Patch => patch_json(body),
    };
    let Some(Json::Object(members)) = json else {
        call.problem(match kind {
            Kind::Create | Kind::Replace => Problem::NotAnObject,
            Kind::Patch => Problem::PatchNotAnObject,
        });
        return call;
    };
    match kind {
        Kind::Create | Kind::Replace => read_user(kind, &members, &mut call),
        Kind::Patch => read_patch(&members, &mut call),
    }
    call
}

/// The body of a `PATCH`. The `path` of an operation says whether its `value` is looked at, and it
/// can stand behind the value. So the body is read twice: first without the values, then with
/// those that are looked at.
fn patch_json(body: &[u8]) -> Option<Json> {
    let paths = json(Place::Patch(None), body)?;
    let Json::Object(members) = &paths else {
        return Some(paths);
    };
    let places = all(members, "operations")
        .flat_map(|list| match list {
            Json::List(operations) => &operations[..],
            one => std::slice::from_ref(one),
        })
        .filter_map(|operation| match operation {
            Json::Object(members) => Some(place_of_value(members)),
            _ => None,
        })
        .collect();
    let values = Values::new(places);
    json(Place::Patch(Some(&values)), body)
}

/// The body of a `POST` or a `PUT`: the whole user.
fn read_user(kind: Kind, members: &[(String, Json)], call: &mut UserCall) {
    if !holds_schema(members, USER_URN) {
        call.problem(Problem::Schemas);
    }
    let found = Members::of(members);
    found.active(call);
    // `null` and a member that is left out are the same (RFC 7643 section 2.5).
    call.user_name = text(&found.user_name, Problem::UserNameUnread, call);
    if call.user_name.is_none() && !call.problems.contains(&Problem::UserNameUnread) {
        call.problem(Problem::UserNameMissing);
    }
    call.external_id = text(&found.external_id, Problem::ExternalIdUnread, call);
    if kind == Kind::Create
        && call.external_id.is_none()
        && !call.problems.contains(&Problem::ExternalIdUnread)
    {
        call.problem(Problem::ExternalIdMissing);
    }
    found.problems(call);
}

/// The body of a `PATCH`: a list of operations, applied in their order.
fn read_patch(members: &[(String, Json)], call: &mut UserCall) {
    // The method says what the body is. authentik leaves `schemas` out when it renames a
    // group, and one rule holds for both kinds of resource. Here a name that is only near `schemas`
    // counts as not there; the operations are read the same way.
    if all(members, "schemas").next().is_some() && !holds_schema(members, PATCH_URN) {
        call.problem(Problem::PatchSchemas);
    }
    let lists: Vec<&Json> = all(members, "operations").collect();
    // Two lists: nobody can say which one is meant. Both are read for what they take away.
    if !matches!(lists[..], [Json::List(_)]) {
        call.problem(Problem::Operations);
    }
    for list in lists {
        match list {
            Json::List(operations) => {
                if operations.is_empty() {
                    call.problem(Problem::Operations);
                }
                for operation in operations {
                    read_operation(operation, call);
                }
            }
            // One operation that is not in a list.
            Json::Object(_) => read_operation(list, call),
            _ => {}
        }
    }
    // A user, or a part of one, in the place of a list of operations: SCIM 1.1 did it so. It is
    // not applied, but what it takes away is taken away.
    let found = Members::of(members);
    if !found.is_empty() {
        call.problem(Problem::Operations);
        if found.says_false() {
            call.active.push(false);
        }
    }
}

/// One operation of a `PATCH`.
fn read_operation(operation: &Json, call: &mut UserCall) {
    let Json::Object(members) = operation else {
        call.problem(Problem::Operation);
        return;
    };
    let ops: Vec<Op> = all(members, "op").map(Op::of).collect();
    let paths: Vec<&Json> = all(members, "path").collect();
    let values: Vec<&Json> = all(members, "value").collect();
    read_beside(&Members::of(members), call);
    match (&ops[..], &paths[..], &values[..]) {
        ([Op::Set], [] | [Json::Null], [value]) => set_whole(value, call),
        ([Op::Set], [] | [Json::Null], []) => call.problem(Problem::Value),
        ([Op::Set], [Json::Text(path)], [] | [_]) if !path.trim().is_empty() => {
            set_path(path, values.first().copied(), call);
        }
        ([Op::Remove], [] | [Json::Null], _) => call.problem(Problem::NoTarget),
        ([Op::Remove], [Json::Text(path)], _) => remove_path(path, call),
        ([Op::Remove], [_], _) => call.problem(Problem::Path),
        // A path that is empty or no text.
        ([Op::Set], [_], [] | [_]) => {
            call.problem(Problem::Path);
            unread_operation(&paths, &values, call);
        }
        // No `op` that is known, or a member twice.
        _ => {
            call.problem(Problem::Operation);
            if !matches!(ops[..], [Op::Remove]) {
                unread_operation(&paths, &values, call);
            }
        }
    }
}

/// The attributes of the user beside `op`, `path` and `value`, where nothing reads them. The
/// operation is refused, whatever its `op` is. A `false` for `active` there is taken all the same,
/// and a `true` never.
fn read_beside(found: &Members<'_>, call: &mut UserCall) {
    if found.is_empty() {
        return;
    }
    call.problem(Problem::Beside);
    if found.says_false() {
        call.active.push(false);
    }
}

/// An operation that is not applied. When it says in one of its readings that the person may not
/// sign in, that holds.
fn unread_operation(paths: &[&Json], values: &[&Json], call: &mut UserCall) {
    let on_user = paths.is_empty() || paths.iter().any(|p| may_name_user(p));
    let on_active = paths.iter().any(|p| names_active(p));
    for value in values {
        if (on_user && says_false(value)) || (on_active && holds_false(value)) {
            call.active.push(false);
        }
    }
}

/// Whether a path stands for the user itself, or can stand for it: `null`, the URN of the user
/// schema in any form, an empty text, and what is no text at all.
fn may_name_user(path: &Json) -> bool {
    match path {
        Json::Text(path) => {
            path.trim().is_empty()
                || matches!(named::<Kept>(path), Named::Whole | Named::UnreadWhole)
        }
        _ => true,
    }
}

/// Whether a path is `active`, also in a form that is not read, or a list that holds it.
fn names_active(path: &Json) -> bool {
    match path {
        Json::Text(path) => matches!(
            named(path),
            Named::Kept(Kept::Active) | Named::Unread(Kept::Active)
        ),
        Json::List(items) => items
            .iter()
            .any(|p| matches!(p, Json::Text(_)) && names_active(p)),
        _ => false,
    }
}

/// What [`read_operation`] looks at in the `value` of this operation: nothing for an attribute
/// that attenuo does not keep, and for a `remove`.
fn place_of_value(operation: &[(String, Json)]) -> Place<'static> {
    let ops: Vec<Op> = all(operation, "op").map(Op::of).collect();
    let paths: Vec<&Json> = all(operation, "path").collect();
    let is_kept =
        |p: &Json| matches!(p, Json::Text(p) if matches!(named::<Kept>(p), Named::Kept(_)));
    let is_unread_user =
        |p: &Json| matches!(p, Json::Text(p) if named::<Kept>(p) == Named::UnreadWhole);
    if matches!(ops[..], [Op::Remove]) {
        Place::Skipped
    } else if paths.iter().any(|p| is_unread_user(p)) {
        Place::REFUSED_USER
    } else if paths.iter().any(|p| names_active(p)) {
        // This place keeps a `false` of a user too, for a path that can stand for both.
        Place::Active(ACTIVE_LEVELS)
    } else if paths.is_empty() || paths.iter().any(|p| may_name_user(p)) {
        Place::Users
    } else if paths.iter().any(|p| is_kept(p)) {
        Place::Plain
    } else {
        Place::Skipped
    }
}

/// Only a `false` of an object that is not applied, or of the objects of such a list: a `true`
/// there lifts nothing.
fn only_what_takes_away(value: &Json, call: &mut UserCall) {
    if says_false(value) {
        call.active.push(false);
    }
}

/// Whether an object with attributes of the user, or one of a list of such objects, has a `false`
/// for `active` that can be read.
fn says_false(value: &Json) -> bool {
    match value {
        Json::Object(members) => Members::of(members).says_false(),
        Json::List(items) => items
            .iter()
            .any(|i| matches!(i, Json::Object(_)) && says_false(i)),
        _ => false,
    }
}

/// An `add` or a `replace` without a path: the value holds attributes of the user.
fn set_whole(value: &Json, call: &mut UserCall) {
    let Json::Object(members) = value else {
        call.problem(Problem::Value);
        // A list of such objects is not applied, but what it takes away is taken away.
        only_what_takes_away(value, call);
        return;
    };
    let found = Members::of(members);
    found.active(call);
    if !found.user_name.is_empty() {
        set_user_name(&found.user_name, call);
    }
    if !found.external_id.is_empty() {
        set_external_id(&found.external_id, call);
    }
    found.problems(call);
}

/// An `add` or a `replace` with a path. For an attribute with one value they are the same
/// (RFC 7644 sections 3.5.2.1 and 3.5.2.3).
fn set_path(path: &str, value: Option<&Json>, call: &mut UserCall) {
    let values: Vec<&Json> = value.into_iter().collect();
    match named(path) {
        Named::Kept(Kept::Active) => match value.and_then(flag) {
            Some(active) => call.active.push(active),
            None => active_unread(value, call),
        },
        Named::Kept(Kept::UserName) => set_user_name(&values, call),
        Named::Kept(Kept::ExternalId) => set_external_id(&values, call),
        Named::Unread(Kept::Active) => active_unread(value, call),
        Named::Unread(kept) => call.problem(unread(kept)),
        Named::Whole => match value {
            Some(value) => set_whole(value, call),
            None => call.problem(Problem::Value),
        },
        Named::UnreadWhole => {
            call.problem(Problem::Path);
            if let Some(value) = value {
                only_what_takes_away(value, call);
            }
        }
        Named::ReadOnly => call.problem(Problem::ReadOnly),
        Named::Schemas | Named::Other => {
            if !is_path(path) {
                call.problem(Problem::Path);
            }
        }
    }
}

/// An operation on `active` with a value, or in a form, that is not read. It is refused, and a
/// `false` in it is taken all the same.
fn active_unread(value: Option<&Json>, call: &mut UserCall) {
    call.problem(Problem::ActiveUnread);
    if value.is_some_and(holds_false) {
        call.active.push(false);
    }
}

/// A `remove`.
fn remove_path(path: &str, call: &mut UserCall) {
    match named(path) {
        Named::Kept(Kept::Active) => call.problem(Problem::ActiveRemoved),
        Named::Kept(Kept::UserName) => call.problem(Problem::UserNameRemoved),
        Named::Kept(Kept::ExternalId) => call.problem(Problem::ExternalIdRemoved),
        Named::Unread(kept) => call.problem(unread(kept)),
        // The whole user: `DELETE` is the call for that.
        Named::Whole => call.problem(Problem::NoTarget),
        Named::UnreadWhole => call.problem(Problem::Path),
        Named::ReadOnly => call.problem(Problem::ReadOnly),
        Named::Schemas | Named::Other => {
            if !is_path(path) {
                call.problem(Problem::Path);
            }
        }
    }
}

/// `userName` in an operation. A later operation counts, as the RFC says.
fn set_user_name(values: &[&Json], call: &mut UserCall) {
    match values {
        // `null` takes the value away (RFC 7643 section 2.5).
        [Json::Null] => call.problem(Problem::UserNameRemoved),
        [] => call.problem(Problem::UserNameUnread),
        _ => {
            if let Some(name) = text(values, Problem::UserNameUnread, call) {
                call.user_name = Some(name);
            }
        }
    }
}

/// `externalId` in an operation. It can only be the stored one, so two operations with different
/// values cannot both be right, whichever is last.
fn set_external_id(values: &[&Json], call: &mut UserCall) {
    match values {
        [Json::Null] => call.problem(Problem::ExternalIdRemoved),
        [] => call.problem(Problem::ExternalIdUnread),
        _ => {
            let Some(id) = text(values, Problem::ExternalIdUnread, call) else {
                return;
            };
            if call.external_id.as_ref().is_some_and(|other| *other != id) {
                call.problem(Problem::ExternalIdUnread);
            }
            call.external_id = Some(id);
        }
    }
}

/// The one text that `values` hold; `null` holds none. Anything else that is not a string, and two
/// strings that differ, are `problem`.
fn text(values: &[&Json], problem: Problem, call: &mut UserCall) -> Option<String> {
    let mut found: Option<&String> = None;
    let mut nulls = false;
    for value in values {
        match value {
            Json::Null => nulls = true,
            Json::Text(text) if found.is_none_or(|other| other == text) => found = Some(text),
            _ => {
                call.problem(problem);
                return None;
            }
        }
    }
    if nulls && found.is_some() {
        call.problem(problem);
        return None;
    }
    found.cloned()
}

/// The problem of a name that attenuo keeps in a form that is not read.
fn unread(kept: Kept) -> Problem {
    match kept {
        Kept::Active => Problem::ActiveUnread,
        Kept::UserName => Problem::UserNameUnread,
        Kept::ExternalId => Problem::ExternalIdUnread,
    }
}

/// A value of `active`: a boolean, or one of its two words as a string in any case. One large
/// identity provider sends strings. `None` for every other value, `null` too.
fn flag(value: &Json) -> Option<bool> {
    match value {
        Json::Bool(active) => Some(*active),
        Json::Text(word) if word.eq_ignore_ascii_case("true") => Some(true),
        Json::Text(word) if word.eq_ignore_ascii_case("false") => Some(false),
        _ => None,
    }
}

/// Whether a value of `active` is a `false`, or a list or an object with one: as an item of the
/// list, or in the object under `value` or under a name of `active`. Such a value is never a
/// success, and what it takes away is taken away. A `false` under any other name (`primary`, for
/// example) says something else.
fn holds_false(value: &Json) -> bool {
    match value {
        Json::List(items) => items.iter().any(holds_false),
        Json::Object(members) => {
            says_false(value)
                || members
                    .iter()
                    .any(|(name, v)| name.eq_ignore_ascii_case("value") && holds_false(v))
        }
        _ => flag(value) == Some(false),
    }
}

/// The attributes that attenuo keeps, as one object holds them: every value of each.
#[derive(Default)]
struct Members<'a> {
    active: Vec<&'a Json>,
    user_name: Vec<&'a Json>,
    external_id: Vec<&'a Json>,
    unread: Vec<Kept>,
    /// Attributes of the user are in a place that is not read ([`Problem::UserUnread`]).
    unread_user: bool,
    /// `active` is a `false` there, or under a name that is not read.
    unread_false: bool,
}

impl<'a> Members<'a> {
    fn of(members: &'a [(String, Json)]) -> Self {
        let mut found = Self::default();
        found.add(members);
        found
    }

    fn add(&mut self, members: &'a [(String, Json)]) {
        for (name, value) in members {
            match named(name) {
                Named::Kept(Kept::Active) => self.active.push(value),
                Named::Kept(Kept::UserName) => self.user_name.push(value),
                Named::Kept(Kept::ExternalId) => self.external_id.push(value),
                Named::Unread(kept) => {
                    self.unread.push(kept);
                    self.unread_false |= kept == Kept::Active && holds_false(value);
                }
                // The attributes under the URN of their schema, as those of an extension are
                // written. They are attributes of the same user.
                Named::Whole => match value {
                    Json::Object(members) => self.add(members),
                    _ => self.unread_user(value),
                },
                Named::UnreadWhole => self.unread_user(value),
                Named::Schemas | Named::ReadOnly | Named::Other => {}
            }
        }
    }

    fn unread_user(&mut self, value: &Json) {
        self.unread_user = true;
        self.unread_false |= says_false(value);
    }

    fn is_empty(&self) -> bool {
        self.active.is_empty()
            && self.user_name.is_empty()
            && self.external_id.is_empty()
            && self.unread.is_empty()
            && !self.unread_user
    }

    /// What of these is in a form or a place that is not read.
    fn problems(&self, call: &mut UserCall) {
        for kept in &self.unread {
            call.problem(unread(*kept));
        }
        if self.unread_user {
            call.problem(Problem::UserUnread);
        }
    }

    /// `active` of one object: at most one value for the call. Two different ones are one
    /// `false`: nobody can say which one is meant, and the one that takes away is the safe one.
    fn active(&self, call: &mut UserCall) {
        let mut values = Vec::new();
        for value in &self.active {
            match flag(value) {
                Some(active) => values.push(active),
                None => {
                    call.problem(Problem::ActiveUnread);
                    if holds_false(value) {
                        values.push(false);
                    }
                }
            }
        }
        if self.unread_false {
            values.push(false);
        }
        if let Some(first) = values.first() {
            call.active.push(*first && !values.contains(&false));
        }
    }

    /// Whether one of them is a `false` for `active` that can be read.
    fn says_false(&self) -> bool {
        self.unread_false || self.active.iter().any(|v| holds_false(v))
    }
}

/// What `op` of an operation asks for.
#[derive(Clone, Copy)]
enum Op {
    /// `add` or `replace`.
    Set,
    Remove,
    Unknown,
}

impl Op {
    /// Read in any case: one large identity provider sends `Replace`.
    fn of(value: &Json) -> Self {
        match value {
            Json::Text(op) if op.eq_ignore_ascii_case("add") => Self::Set,
            Json::Text(op) if op.eq_ignore_ascii_case("replace") => Self::Set,
            Json::Text(op) if op.eq_ignore_ascii_case("remove") => Self::Remove,
            _ => Self::Unknown,
        }
    }
}

/// Whether `schemas` is there once, as a list that holds `urn`.
fn holds_schema(members: &[(String, Json)], urn: &str) -> bool {
    let mut lists = all(members, "schemas");
    match (lists.next(), lists.next()) {
        (Some(Json::List(schemas)), None) => schemas
            .iter()
            .any(|s| matches!(s, Json::Text(s) if s.eq_ignore_ascii_case(urn))),
        _ => false,
    }
}

#[cfg(test)]
#[path = "read_tests.rs"]
mod tests;

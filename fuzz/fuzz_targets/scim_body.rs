//! The bodies and filters that the console's identity provider sends (`scim::read`,
//! `scim::group_read` and `scim::filter`, ADR-0045), through the `fuzzing` feature of attenuo-server, which wraps the
//! server's own functions. It runs on the raw input, and on bodies built from it: members with
//! names close to the ones that attenuo keeps, some of them twice, around a call that says that a
//! person may not sign in, or around one that takes a person out of a group.
//!
//! Properties beyond "no panic":
//!
//! 1. A `true` comes only from a `true` in the body, and a `false` only from a `false`. What the
//!    store gets is what was read: a create makes an active account only when no `false` was
//!    read, and an update has every value, in order.
//! 2. An `active: false` that can be read is read whatever stands before, behind and beside it,
//!    in each of the three calls, in each case of its name and with the URN of the schema. That is
//!    so too when it is inside lists and objects, under a name of `active` or of the user that is
//!    not read (`User.active`, `User`), beside a value of `active` that no JSON library keeps, or
//!    beside the `value` of an operation. Such a call is always refused.
//! 3. A member that attenuo does not keep (`roles`, `groups`, `entitlements`, `password` and
//!    others) changes nothing, whatever its value is: also one that no JSON library keeps, such as
//!    a number that is too large, half of a surrogate pair, or very deep nesting ([`hard`]).
//! 4. A filter that is built from a value gives this value back. A filter that is accepted is one
//!    of the two that are served, and with more text behind it, it is refused.
//!
//! For both:
//!
//! 9. The reader of these bodies and `serde_json` read each body alike: both take it and see the same
//!    values and the same members in order, or both refuse it. A body that `serde_json` cannot keep
//!    is read to its end.
//!
//! For a group:
//!
//! 5. A call with a part that is not read is refused, and no list of it is a whole one.
//! 6. A removal that can be read takes the person out whatever operations stand around it, and
//!    whoever is not on the list of a `PUT` is out whatever else the body holds, also names and
//!    values that no JSON library keeps, among the members and beside them. That is so too
//!    under a name that is refused and can only mean `members` (`Group.members`), and for a removal
//!    in a form that is refused, when an id of ours can be read in it. Such a call is counted as one
//!    that takes access away.
//! 7. A member that attenuo does not keep changes nothing, as 3.
//! 8. Each item of a list of members is an id that the store gets, or the call is refused; and
//!    where it could name someone to add or to keep, the call marks the group.
#![no_main]

use arbitrary::{Arbitrary, Result, Unstructured};
use attenuo_audit::{GroupChange, MemberOp};
use attenuo_server::fuzzing::{
    scim_body, scim_filter, scim_group_body, scim_group_filter, scim_json_is_read_alike, ScimBody,
    ScimCall,
};
use libfuzzer_sys::fuzz_target;
use serde_json::{json, Value};

const CALLS: [ScimCall; 3] = [ScimCall::Create, ScimCall::Replace, ScimCall::Patch];
const USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const PATCH: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

/// Names that the reader knows, and some that are close to them.
const NAMES: [&str; 20] = [
    "active",
    "Active",
    "ACTIVE",
    "User.active",
    "User",
    "active ",
    "active.value",
    "active[value eq true]",
    "userName",
    "username",
    "externalId",
    "id",
    "meta",
    "schemas",
    "Operations",
    "op",
    "path",
    "value",
    USER,
    "urn:ietf:params:scim:schemas:core:2.0:User:active",
];

/// Names of `active` that are read.
const ACTIVE: [&str; 4] = [
    "active",
    "Active",
    "ACTIVE",
    "urn:ietf:params:scim:schemas:core:2.0:User:active",
];

/// Names of `active` in a form that is refused.
const UNREAD: [&str; 6] = [
    "User.active",
    "user:Active",
    "active.value",
    "active[value eq true]",
    " active",
    "urn:scim:schemas:core:1.0:active",
];

/// What can stand around a `false` in a value of `active`. A call with one of these is refused.
const AROUND: [(&str, &str); 7] = [
    ("[", "]"),
    ("[true,", ",null]"),
    (r#"{"value":"#, "}"),
    (r#"{"type":"x","Active":"#, r#","primary":true}"#),
    (r#"{"value":true,"Value":"#, "}"),
    (r#"["\ud83d",-1e999,"#, r#",{"\udc00":[]}]"#),
    (r#"{"\ud83d":1e999,"active":"\udc00","value":"#, "}"),
];

/// Names of the user in a form that is refused.
const UNREAD_USER: [&str; 4] = [
    "User",
    "user:",
    "urn:scim:schemas:core:1.0",
    "urn:ietf:params:scim:schemas:core:2.0:User:",
];

/// Attributes that are not kept.
const DROPPED: [&str; 8] = [
    "roles",
    "groups",
    "entitlements",
    "password",
    "name",
    "emails",
    "displayName",
    "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User",
];

/// A name for [`object`] that is written so that no reader keeps it: with half of a surrogate pair.
const CUT: &str = "(cut)";

/// Names for a group: those that the reader knows, some that are close to them, and [`CUT`].
const GROUP_NAMES: [&str; 24] = [
    CUT,
    "members",
    "Members",
    "MEMBERS",
    "members ",
    "Group.members",
    "group:Members",
    "urn:scim:schemas:core:1.0:Group.members",
    "Group.displayName",
    "members.value",
    "members[value eq \"a\"]",
    "members[value eq \"b\"]",
    "members[display eq \"a\"]",
    "Group",
    "displayName",
    "displayname",
    "externalId",
    "id",
    "schemas",
    "Operations",
    "path",
    "value",
    GROUP,
    "urn:ietf:params:scim:schemas:core:2.0:Group:members",
];

/// Attributes of a group that are not kept.
const GROUP_DROPPED: [&str; 5] = [
    "description",
    "owners",
    "roles",
    "groupType",
    "urn:ietf:params:scim:schemas:extension:x:2.0:Group",
];

/// The ids of two accounts. In the parts below they are `a` and `b`, which [`with_ids`] replaces: a
/// text that is no UUID names nobody.
const IDS: [(&str, &str); 2] = [
    ("a", "2819c223-7f76-453a-919d-413861904646"),
    ("b", "902c246b-6245-4190-8e05-00816be7344a"),
];

/// `text` with the ids in the place of `a` and `b`, as a text of their own, in a text of JSON or at
/// the end of a URI.
fn with_ids(text: &str) -> String {
    let mut text = text.to_owned();
    for (short, id) in IDS {
        for (before, behind) in [("\"", "\""), ("\"", "\\\""), ("/Users/", "\"")] {
            let from = format!("{before}{short}{behind}");
            text = text.replace(&from, &format!("{before}{id}{behind}"));
        }
    }
    text
}

/// Operations that take `a` out of a group, as JSON text.
const LEAVES: [&str; 21] = [
    r#"{"op":"remove","path":"members"}"#,
    r#"{"op":"remove","path":"members","value":[]}"#,
    r#"{"op":"Remove","path":"members","value":[{"$ref":null,"value":"a"}]}"#,
    r#"{"op":"remove","path":"members","value":[1,{"value":"a","type":"Group"}]}"#,
    r#"{"path":"Members[Value EQ \"a\"]","op":"remove"}"#,
    r#"{"op":"replace","path":"members","value":[{"value":"b"}]}"#,
    r#"{"value":{"MEMBERS":[{"value":"b"}]},"op":"replace"}"#,
    r#"{"op":"replace","path":"members","value":null}"#,
    r#"{"op":"remove","path":"Group.members","value":[{"value":"a"}]}"#,
    r#"{"op":"replace","value":{"group:Members":[{"value":"b"}]}}"#,
    r#"{"op":"add","path":"displayName","value":"x"}"#,
    r#"{"op":"remove","path":"externalId"}"#,
    r#"{"op":"remove","path":"members","value":"a"}"#,
    r#"{"op":"remove","path":"members","value":[{"value":"x"},"a"]}"#,
    r#"{"op":"remove","path":"members","value":[{"$ref":"../v2/Users/a","value":null}]}"#,
    r#"{"op":"remove","path":"members[value eq \"a\"].display"}"#,
    r#"{"op":"remove","path":"members.value","value":[{"value":"a"}]}"#,
    r#"{"value":[{"value":"a"}],"op":"remove"}"#,
    r#"{"op":"remove","value":"a"}"#,
    r#"{"op":"remove","path":"Group"}"#,
    r#"{"op":"replace","path":"group:","value":{"members":[{"value":"b"}]}}"#,
];

/// A member of an object: a name, and its value as JSON text, because a [`Value`] cannot hold every
/// value that a body can. In a list, so that a name can be there twice.
type Member = (String, String);

#[derive(Debug)]
struct Input {
    /// All of the input, as it is.
    raw: Vec<u8>,
    before: Vec<Member>,
    behind: Vec<Member>,
    /// Operations of a `PATCH` around the one that blocks.
    operations: Vec<String>,
    at: u8,
    name: &'static str,
    /// `false`, or the word in some case.
    off: String,
    /// The same in a form that is refused: its name, its value or both.
    hidden: (&'static str, String),
    dropped: (&'static str, String),
    /// An operation, with the `op` it is written with, for what stands beside its value.
    beside: (&'static str, &'static str, String),
    /// A name of the user that is refused.
    user: &'static str,
    /// A value that no JSON library keeps.
    hard: String,
    text: String,
    group: GroupInput,
}

/// The parts of the bodies for a group.
#[derive(Debug)]
struct GroupInput {
    before: Vec<Member>,
    behind: Vec<Member>,
    operations: Vec<String>,
    leaves: String,
    /// The list of a `PUT`, as JSON text.
    members: String,
    dropped: (&'static str, String),
}

/// A value of `members`: often a list of objects with a `value`.
fn member_list(u: &mut Unstructured<'_>) -> Result<String> {
    if u.ratio(1u8, 4u8)? {
        return value(u);
    }
    let items = (0..u.int_in_range(0..=4u8)?)
        .map(|_| {
            Ok(match u.int_in_range(0..=9u8)? {
                0 => value(u)?,
                8 => hard(u)?,
                9 => object([
                    (*u.choose(&["value", CUT, "$ref", "type"])?, hard(u)?.as_str()),
                    ("value", r#""a""#),
                ]),
                1 => json!({"value": "g", "type": "Group"}).to_string(),
                2 => json!({"value": u.choose(&["a", "b"])?, "$ref": "x/Groups/g"}).to_string(),
                // A group whose id cannot be read, or that has none.
                3 => object([
                    *u.choose(&[("type", r#""Group""#), ("$ref", r#""../Groups/g""#)])?,
                    *u.choose(&[("value", "null"), ("Value", "7"), ("display", r#""x""#)])?,
                ]),
                // An id that is not under `value`.
                4 => u
                    .choose(&[r#""a""#, r#"{"$ref":"x/Users/a"}"#])?
                    .to_string(),
                _ => json!({"value": u.choose(&["a", "b", "c", ""])?}).to_string(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(format!("[{}]", items.join(",")))
}

/// Names with values for the body of a group.
fn group_members(u: &mut Unstructured<'_>) -> Result<Vec<Member>> {
    (0..u.int_in_range(0..=3u8)?)
        .map(|_| {
            let name = *u.choose(&GROUP_NAMES)?;
            let value = match u.int_in_range(0..=4u8)? {
                0 => hard(u)?,
                1 | 2 => member_list(u)?,
                _ => value(u)?,
            };
            Ok((with_ids(name), with_ids(&value)))
        })
        .collect()
}

impl<'a> Arbitrary<'a> for GroupInput {
    fn arbitrary(u: &mut Unstructured<'a>) -> Result<Self> {
        let operations = (0..u.int_in_range(0..=3u8)?)
            .map(|_| {
                if u.ratio(1u8, 4u8)? {
                    return Ok((*u.choose(&LEAVES)?).to_owned());
                }
                let op = *u.choose(&["add", "Add", "replace", "remove", "move"])?;
                let path = *u.choose(&GROUP_NAMES)?;
                Ok(if u.arbitrary()? {
                    operation(op, Some(path), &member_list(u)?)
                } else {
                    let value = member_list(u)?;
                    operation(op, None, &object([(path, value.as_str())]))
                })
            })
            .map(|operation| operation.map(|text| with_ids(&text)))
            .collect::<Result<_>>()?;
        let name = *u.choose(&GROUP_DROPPED)?;
        Ok(Self {
            before: group_members(u)?,
            behind: group_members(u)?,
            operations,
            leaves: with_ids(u.choose(&LEAVES)?),
            members: with_ids(&member_list(u)?),
            dropped: (name, if u.arbitrary()? { hard(u)? } else { value(u)? }),
        })
    }
}

fn value(u: &mut Unstructured<'_>) -> Result<String> {
    Ok(match u.int_in_range(0..=5u8)? {
        0 => json!(true),
        1 => json!(false),
        2 => json!(u.choose(&["true", "True", "false", "False", "no", "0", ""])?),
        _ => attenuo_fuzz::json_value(u, 3)?,
    }
    .to_string())
}

/// JSON that a reader which keeps every value refuses. In a group it can stand anywhere. For a user it
/// stands where attenuo keeps nothing, and under `active`: as the value of another of its own names a
/// text that cannot be read makes the whole body one that is not read.
fn hard(u: &mut Unstructured<'_>) -> Result<String> {
    Ok(match u.int_in_range(0..=4u8)? {
        0 => "1e999".to_owned(),
        1 => "[-1e999, 0.1e-9999]".to_owned(),
        2 => r#""cut \ud83d""#.to_owned(),
        3 => r#"{"\udc00": "\ud83d\ud83d", "active": true}"#.to_owned(),
        _ => {
            let levels = u.int_in_range(128..=20_000usize)?;
            format!("{}{}", "[".repeat(levels), "]".repeat(levels))
        }
    })
}

/// `off` in a form that is refused: under another name of `active`, or inside at most 8 lists and
/// objects, which is what the server keeps.
fn hidden(u: &mut Unstructured<'_>, off: &str) -> Result<(&'static str, String)> {
    let unread = u.arbitrary()?;
    let name = *u.choose(if unread { &UNREAD[..] } else { &ACTIVE[..] })?;
    let mut value = off.to_owned();
    for _ in 0..u.int_in_range(u8::from(!unread)..=8)? {
        let (open, close) = u.choose(&AROUND)?;
        value = format!("{open}{value}{close}");
    }
    Ok((name, value))
}

/// A member that attenuo does not keep.
fn dropped(u: &mut Unstructured<'_>) -> Result<(&'static str, String)> {
    let name = *u.choose(&DROPPED)?;
    Ok((name, if u.arbitrary()? { hard(u)? } else { value(u)? }))
}

fn members(u: &mut Unstructured<'_>) -> Result<Vec<Member>> {
    (0..u.int_in_range(0..=4u8)?)
        .map(|_| {
            if u.ratio(1u8, 5u8)? {
                let (name, value) = dropped(u)?;
                return Ok((name.to_owned(), value));
            }
            let name = if u.ratio(3u8, 4u8)? {
                (*u.choose(&NAMES)?).to_owned()
            } else {
                attenuo_fuzz::edge_string(u)?
            };
            Ok((name, value(u)?))
        })
        .collect()
}

impl<'a> Arbitrary<'a> for Input {
    fn arbitrary(u: &mut Unstructured<'a>) -> Result<Self> {
        let raw = u.peek_bytes(u.len()).unwrap_or_default().to_vec();
        let operations = (0..u.int_in_range(0..=3u8)?)
            .map(|_| {
                let op = *u.choose(&["add", "Replace", "remove", "move"])?;
                let (path, value) = if u.ratio(1u8, 5u8)? {
                    dropped(u)?
                } else {
                    (*u.choose(&NAMES)?, value(u)?)
                };
                Ok(operation(op, Some(path), &value))
            })
            .collect::<Result<_>>()?;
        let off = *u.choose(&["false", r#""False""#, r#""false""#, r#""FALSE""#])?;
        Ok(Self {
            before: members(u)?,
            behind: members(u)?,
            operations,
            at: u.arbitrary()?,
            name: u.choose(&ACTIVE)?,
            off: off.to_owned(),
            hidden: hidden(u, off)?,
            dropped: dropped(u)?,
            beside: (
                u.choose(&["add", "Replace", "remove", "move"])?,
                u.choose(&NAMES)?,
                value(u)?,
            ),
            user: u.choose(&UNREAD_USER)?,
            hard: hard(u)?,
            text: attenuo_fuzz::edge_string(u)?,
            group: u.arbitrary()?,
            raw,
        })
    }
}

/// An object with these members, in this order, also when a name is there twice.
fn object<'m>(members: impl IntoIterator<Item = (&'m str, &'m str)>) -> String {
    let members: Vec<String> = members
        .into_iter()
        .map(|(name, value)| match name {
            CUT => format!(r#""members\ud83d":{value}"#),
            _ => format!("{}:{value}", Value::from(name)),
        })
        .collect();
    format!("{{{}}}", members.join(","))
}

fn refs(members: &[Member]) -> impl Iterator<Item = (&str, &str)> {
    members
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
}

/// An operation of a `PATCH`, with its `path` before or behind its `value` by the length of both.
fn operation(op: &str, path: Option<&str>, value: &str) -> String {
    let (op, path) = (Value::from(op).to_string(), path.map(Value::from));
    let path = path.map(|p| p.to_string());
    let mut members = vec![("op", op.as_str()), ("value", value)];
    if let Some(path) = &path {
        members.insert((path.len() + value.len()) % 3, ("path", path));
    }
    object(members)
}

/// Property 1.
fn check(call: ScimCall, body: &[u8]) -> ScimBody {
    scim_json_is_read_alike(body);
    let read = scim_body(call, body);
    if let Ok(text) = std::str::from_utf8(body) {
        // An escape can write a letter in another way.
        if !text.contains('\\') {
            let text = text.to_ascii_lowercase();
            for word in [true, false] {
                if read.active.contains(&word) {
                    assert!(text.contains(&word.to_string()), "{read:?}");
                }
            }
        }
    }
    assert_eq!(read.new_active, !read.active.contains(&false));
    assert_eq!(read.update_active, read.active);
    read
}

/// Whether `who`, a member before the call, is signed out by it. A small copy of the store's rule.
fn is_out(change: &GroupChange, who: &str) -> bool {
    if change.display_name.is_some() || change.external_id.is_some() {
        return true;
    }
    let mut member = true;
    let mut out = false;
    for op in &change.ops {
        match op {
            MemberOp::Set { ids, .. } => {
                let stays = ids.iter().any(|id| id == who);
                out |= member && !stays;
                member = stays;
            }
            MemberOp::Add { ids } => member |= ids.iter().any(|id| id == who),
            MemberOp::Remove { ids } => out |= ids.iter().any(|id| id == who),
        }
    }
    out
}

/// Property 5, and what holds for the count of the call.
fn check_group(call: ScimCall, body: &[u8]) -> GroupChange {
    scim_json_is_read_alike(body);
    let (change, takes_away) = scim_group_body(call, body);
    let whole = |op: &MemberOp| matches!(op, MemberOp::Set { whole: true, .. });
    if change.unread_members {
        assert!(change.refused, "{change:?}");
        assert!(!change.ops.iter().any(whole), "{change:?}");
    }
    if change.refused || is_out(&change, "nobody") {
        assert!(takes_away, "{change:?}");
    }
    assert_eq!(change.atomic, call == ScimCall::Patch);
    change
}

/// The members of two objects as one object, with `inner` between them.
fn around(before: &[Member], inner: &str, behind: &[Member]) -> String {
    let list = [object(refs(before)), object(refs(behind))];
    let [before, behind] = list.each_ref().map(|o| &o[1..o.len() - 1]);
    let parts: Vec<&str> = [before, inner, behind]
        .into_iter()
        .filter(|p| !p.is_empty())
        .collect();
    format!("{{{}}}", parts.join(","))
}

/// Whether `item` is a member that the store gets with `change`: an object with an id, which is no
/// group.
fn is_taken(change: &GroupChange, item: &Value) -> bool {
    let Value::Object(item) = item else {
        return false;
    };
    let mut has_id = false;
    for (key, value) in item {
        let text = value.as_str();
        if key.eq_ignore_ascii_case("value") {
            has_id = change.ops.iter().any(|op| match op {
                MemberOp::Set { ids, .. } | MemberOp::Add { ids } | MemberOp::Remove { ids } => {
                    ids.iter().any(|id| Some(id.as_str()) == text)
                }
            });
            if !has_id {
                return false;
            }
        }
        if (key.eq_ignore_ascii_case("type") && text == Some("Group"))
            || (key.eq_ignore_ascii_case("$ref") && text.is_some_and(|t| t.ends_with("/Groups/g")))
        {
            return false;
        }
    }
    has_id
}

/// Property 8.
fn check_items(list: &str) {
    let Ok(Value::Array(items)) = serde_json::from_str(list) else {
        return;
    };
    let members = [("members", list)];
    let schemas = json!([GROUP]).to_string();
    let whole = object([
        ("schemas", schemas.as_str()),
        ("displayName", r#""Staff""#),
        members[0],
    ]);
    let mut calls = vec![
        (true, check_group(ScimCall::Create, whole.as_bytes())),
        (true, check_group(ScimCall::Replace, whole.as_bytes())),
    ];
    let schemas = json!([PATCH]).to_string();
    for op in ["add", "replace", "remove"] {
        let quoted = format!("{op:?}");
        for operation in [
            operation(op, Some("members"), list),
            operation(op, None, &object(members)),
            // Beside the `value`. This one is always refused.
            object([("op", quoted.as_str()), members[0]]),
        ] {
            let operations = format!("[{operation}]");
            let body = object([("schemas", schemas.as_str()), ("Operations", &operations)]);
            let change = check_group(ScimCall::Patch, body.as_bytes());
            calls.push((op != "remove", change));
        }
    }
    for (keeps, change) in calls {
        let taken = items.iter().all(|item| is_taken(&change, item));
        assert!(taken || change.refused, "{list}: {change:?}");
        assert!(
            taken || !keeps || change.unread_members,
            "{list}: {change:?}"
        );
    }
}

fn check_groups(input: &Input) {
    let group = &input.group;
    check_items(&group.members);
    // 6. A PATCH.
    let mut operations = group.operations.clone();
    operations.insert(
        usize::from(input.at) % (operations.len() + 1),
        group.leaves.clone(),
    );
    let inner = format!(r#""Operations":[{}]"#, operations.join(","));
    let body = around(&group.before, &inner, &group.behind);
    let change = check_group(ScimCall::Patch, body.as_bytes());
    assert!(is_out(&change, IDS[0].1), "{body}: {change:?}");
    // A PUT.
    let inner = format!(r#""members":{}"#, group.members);
    let body = around(&group.before, &inner, &group.behind);
    let change = check_group(ScimCall::Replace, body.as_bytes());
    assert!(is_out(&change, "nobody"), "{body}: {change:?}");
    check_group(ScimCall::Create, body.as_bytes());

    // 7.
    let (name, dropped) = &group.dropped;
    let schemas = json!([GROUP]).to_string();
    let list = json!([{"value": IDS[0].1}]).to_string();
    let whole = [
        ("schemas", schemas.as_str()),
        ("displayName", r#""Staff""#),
        ("members", list.as_str()),
    ];
    let without = check_group(ScimCall::Replace, object(whole).as_bytes());
    assert!(!without.refused, "{without:?}");
    for at in [0, whole.len()] {
        let mut with = whole.to_vec();
        with.insert(at, (name, dropped));
        let with = check_group(ScimCall::Replace, object(with).as_bytes());
        assert_eq!(with, without, "{name}");
    }
    let schemas = json!([PATCH]).to_string();
    let list = format!("[{}]", operation("replace", Some(name), dropped));
    let body = object([("schemas", schemas.as_str()), ("Operations", &list)]);
    let nothing = GroupChange {
        atomic: true,
        ..GroupChange::default()
    };
    assert_eq!(check_group(ScimCall::Patch, body.as_bytes()), nothing);
}

fuzz_target!(|input: Input| {
    for call in CALLS {
        check(call, &input.raw);
        check_group(call, &input.raw);
    }
    check_groups(&input);

    // 2. The whole user, with anything around it.
    let around = |inner: &str| around(&input.before, inner, &input.behind);
    let (hidden, value) = &input.hidden;
    let unread_user = object([(*hidden, value.as_str())]);
    // One name as it is read, and the other forms, which are all refused.
    for (name, off, refused, more) in [
        (input.name, input.off.as_str(), false, None),
        (*hidden, value.as_str(), true, None),
        (input.user, unread_user.as_str(), true, None),
        (
            input.name,
            input.off.as_str(),
            true,
            Some((*hidden, &input.hard)),
        ),
        (
            *hidden,
            value.as_str(),
            true,
            Some((input.user, &input.hard)),
        ),
    ] {
        let more = more.map(|(name, hard)| (name, hard.as_str()));
        let user = object([(name, off)].into_iter().chain(more));
        let body = around(&user[1..user.len() - 1]);
        for call in CALLS {
            // A `PATCH` with a user in the place of its operations takes access away too.
            let read = check(call, body.as_bytes());
            assert!(read.active.contains(&false), "{call:?} {body}");
            assert!(!read.new_active && (read.refused || !refused), "{body}");
        }
        // The same as one operation among others, with a path and without one.
        for (operation, refused) in [
            (
                operation("replace", Some(name), off),
                refused && more.is_none(),
            ),
            (operation("Add", None, &user), refused),
        ] {
            let mut operations = input.operations.clone();
            operations.insert(usize::from(input.at) % (operations.len() + 1), operation);
            let operations = format!("[{}]", operations.join(","));
            let inner = object([("Operations", operations.as_str())]);
            let body = around(&inner[1..inner.len() - 1]);
            let read = check(ScimCall::Patch, body.as_bytes());
            assert!(read.active.contains(&false), "{body}");
            assert!(read.refused || !refused, "{body}");
        }
        // Beside the `value`, whatever the operation is.
        let (op, path, value) = &input.beside;
        let [op, path] = [op, path].map(|text| Value::from(*text).to_string());
        let mut members = vec![("op", op.as_str()), ("path", &path), ("value", value)];
        members.truncate(1 + usize::from(input.at) % 3);
        members.insert(usize::from(input.at) % (members.len() + 1), (name, off));
        let schemas = json!([PATCH]).to_string();
        let list = format!("[{}]", object(members));
        let body = object([("schemas", schemas.as_str()), ("Operations", &list)]);
        let read = check(ScimCall::Patch, body.as_bytes());
        assert!(read.refused && read.active.contains(&false), "{body}");
    }

    // 3.
    let (name, dropped) = &input.dropped;
    let schemas = json!([USER]).to_string();
    let user = [
        ("schemas", schemas.as_str()),
        ("userName", r#""bjensen""#),
        ("externalId", r#""bjensen""#),
        (input.name, input.off.as_str()),
    ];
    for call in [ScimCall::Create, ScimCall::Replace] {
        let without = check(call, object(user).as_bytes());
        assert!(!without.refused && without.active == [false], "{without:?}");
        for at in [0, user.len()] {
            let mut with = user.to_vec();
            with.insert(at, (name, dropped));
            assert_eq!(check(call, object(with).as_bytes()), without, "{name}");
        }
    }
    for operation in [
        operation("replace", Some(name), dropped),
        operation("replace", None, &object([(*name, dropped.as_str())])),
    ] {
        let schemas = json!([PATCH]).to_string();
        let list = format!("[{operation}]");
        let body = object([("schemas", schemas.as_str()), ("Operations", &list)]);
        let read = check(ScimCall::Patch, body.as_bytes());
        let nothing = ScimBody {
            external_id: None,
            user_name: None,
            active: vec![],
            refused: false,
            new_active: true,
            update_active: vec![],
        };
        assert_eq!(read, nothing, "{name}");
    }

    // 4.
    let quoted = Value::from(input.text.as_str()).to_string();
    for attribute in ["userName", "externalId"] {
        let filter = format!("{attribute} eq {quoted}");
        assert_eq!(
            scim_filter(&filter),
            Some((attribute, input.text.clone())),
            "{filter}"
        );
        assert_eq!(scim_filter(&format!("{filter} or active eq true")), None);
    }
    for attribute in ["displayName", "externalId"] {
        let filter = format!("{attribute} eq {quoted}");
        let read = Some((attribute, input.text.clone()));
        assert_eq!(scim_group_filter(&filter), read, "{filter}");
        assert_eq!(scim_group_filter(&format!("{filter} and id pr")), None);
    }
    for text in [&input.text, &*String::from_utf8_lossy(&input.raw)] {
        if let Some((attribute, value)) = scim_filter(text) {
            assert!(["userName", "externalId"].contains(&attribute));
            assert!(text.contains('"') && text.len() > attribute.len() + value.len() / 6);
            assert_eq!(scim_filter(&format!("{text} and {text}")), None);
        }
    }
});

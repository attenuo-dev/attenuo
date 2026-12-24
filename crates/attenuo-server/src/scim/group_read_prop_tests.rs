//! What [`read`] promises for any body.

use std::collections::BTreeSet;

use proptest::prelude::*;
use serde_json::{json, Value};

use super::tests::{operation, put, whole, A, B};
use super::*;
use crate::scim::names::{GROUP_URN, PATCH_URN};

/// An account that is in no call.
const OTHER: &str = "f8a4b7a2-5a0e-4c8a-9a35-1f2a3b4c5d6e";

/// The effect of the ops on a group with every one of `stored`: whom they sign out. A small copy of
/// the store's rule, to say what a call means.
fn signed_out(call: &GroupCall, stored: &[&str]) -> BTreeSet<Uuid> {
    let all: BTreeSet<Uuid> = stored.iter().map(|id| id.parse().unwrap()).collect();
    if call.display_name.is_some() || call.external_id.is_some() {
        return all;
    }
    let mut members = all.clone();
    let mut out = BTreeSet::new();
    for op in &call.ops {
        match op {
            Op::Set { ids, .. } => {
                let ids: BTreeSet<Uuid> = ids.iter().copied().collect();
                out.extend(members.difference(&ids).copied());
                members = ids;
            }
            Op::Add(ids) => members.extend(ids),
            Op::Remove(ids) => {
                out.extend(ids);
                members.retain(|id| !ids.contains(id));
            }
        }
    }
    out
}

/// Half of a surrogate pair, as a text of JSON.
const CUT: &str = r#""\ud83d""#;

/// A name in JSON. Some cannot be read.
fn any_name() -> impl Strategy<Value = String> {
    prop_oneof![9 => word().prop_map(|w| json!(w).to_string()), 1 => Just(CUT.to_owned())]
}

/// Any JSON, with the names and the words that matter here among its parts.
fn any_json() -> impl Strategy<Value = String> {
    let leaf = prop_oneof![
        Just("null".to_owned()),
        Just("true".to_owned()),
        Just("1".to_owned()),
        // One that no type holds, and a text that cannot be read.
        Just("1e999".to_owned()),
        Just(CUT.to_owned()),
        word().prop_map(|w| json!(w).to_string()),
    ];
    leaf.prop_recursive(5, 40, 5, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(|v| format!("[{}]", v.join(","))),
            prop::collection::vec((any_name(), inner), 0..5).prop_map(|v| {
                let keys: Vec<String> = v.into_iter().map(|(k, v)| format!("{k}:{v}")).collect();
                format!("{{{}}}", keys.join(","))
            }),
        ]
    })
}

/// Whether the call signs the member `who` out, when `A` and `B` are in the group.
fn is_out(call: &GroupCall, who: &str) -> bool {
    signed_out(call, &[A, B]).contains(&who.parse().unwrap())
}

fn word() -> impl Strategy<Value = String> {
    let one = |id: &str, more: &str| format!("members[value eq \"{id}\"]{more}");
    let mut words: Vec<String> = [
        "schemas",
        "Operations",
        "op",
        "path",
        "value",
        "add",
        "Replace",
        "remove",
        "members",
        "Members",
        "displayName",
        "externalId",
        "type",
        "Group",
        "$ref",
        "x/Groups/1",
        "nickName",
        "members.value",
        "Group.members",
        "Group.displayName",
        "Group",
        "urn:scim:schemas:core:1.0",
        GROUP_URN,
        PATCH_URN,
        "a",
        A,
        B,
    ]
    .map(str::to_owned)
    .into();
    words.extend([
        one(A, ""),
        one(A, ".x"),
        one("a", ""),
        format!("x/Users/{A}"),
    ]);
    prop::sample::select(words)
}

fn any_kind() -> impl Strategy<Value = Kind> {
    prop::sample::select(vec![Kind::Create, Kind::Replace, Kind::Patch])
}

/// One operation that takes `A` out, in every form that is read.
fn a_leaves() -> impl Strategy<Value = Value> {
    prop::sample::select(vec![
        json!({"op": "remove", "path": "members"}),
        json!({"op": "remove", "path": "members", "value": []}),
        json!({"op": "Remove", "path": "members", "value": [{"value": A}]}),
        json!({"op": "Remove", "path": "members", "value": [1, {"value": A}, {"value": B}]}),
        json!({"op": "remove", "path": format!("members[value eq \"{A}\"]")}),
        json!({"op": "Remove", "path": "Group.members", "value": [{"value": A}]}),
        json!({"op": "replace", "value": {"Group.members": [{"value": B}]}}),
        json!({"op": "replace", "path": "members", "value": []}),
        json!({"op": "replace", "path": "members", "value": [{"value": B}]}),
        json!({"op": "replace", "path": "Members", "value": [{"value": B}, A]}),
        json!({"op": "replace", "path": "members", "value": null}),
        json!({"op": "replace", "value": {"members": [{"value": B}]}}),
        json!({"op": "add", "value": {"displayName": "x"}}),
        json!({"op": "replace", "path": "displayName", "value": 1}),
        json!({"op": "remove", "path": "externalId"}),
        json!({"op": "remove", "path": "members", "value": A}),
        json!({"op": "remove", "path": "members", "value": [7, A]}),
        json!({"op": "remove", "path": "members", "value": [{"$ref": format!("../Users/{A}")}]}),
        json!({"op": "remove", "path": "members.value", "value": [{"value": A}]}),
        json!({"op": "remove", "path": format!("members[value eq \"{A}\"].x")}),
        json!({"op": "remove", "value": [{"value": A}]}),
        json!({"op": "remove", "path": "Group"}),
        json!({"op": "replace", "path": "Group", "value": {"members": [{"value": B}]}}),
    ])
}

/// One item of a list of members: any JSON, or an object with some of the keys that are looked at,
/// each with a value of any kind, also one key twice.
fn an_item() -> impl Strategy<Value = String> {
    let value = prop::sample::select(vec![
        format!("{A:?}"),
        format!("{B:?}"),
        r#""""#.to_owned(),
        r#""a""#.to_owned(),
        "null".to_owned(),
        "7".to_owned(),
        format!("[{A:?}]"),
        format!(r#"{{"value":{A:?}}}"#),
    ]);
    let kind = prop::sample::select(vec![
        r#""User""#.to_owned(),
        r#""Group""#.to_owned(),
        r#"" group ""#.to_owned(),
        r#""../Groups/g""#.to_owned(),
        format!(r#""https://idp.example/v2/Users/{A}""#),
        "null".to_owned(),
        "7".to_owned(),
    ]);
    let key = prop_oneof![
        (prop::sample::select(vec!["value", "Value"]), value),
        (
            prop::sample::select(vec!["type", "$ref", "$REF", "display"]),
            kind
        ),
    ];
    let object = prop::collection::vec(key, 0..4).prop_map(|keys| {
        let keys: Vec<String> = keys.iter().map(|(k, v)| format!("{k:?}:{v}")).collect();
        format!("{{{}}}", keys.join(","))
    });
    prop_oneof![1 => any_json(), 4 => object]
}

/// Whether `item` is a member that the store got from `call`: an object with one id, which is no
/// group, and an operation has the id.
fn is_taken(call: &GroupCall, item: &str) -> bool {
    let readable = item.replace(CUT, r#""cut""#).replace("1e999", "999");
    let Ok(Value::Object(item)) = serde_json::from_str(&readable) else {
        return false;
    };
    let is_group = |(key, value): (&String, &Value)| {
        let value = value.as_str().unwrap_or_default();
        (key.eq_ignore_ascii_case("type") && value.trim().eq_ignore_ascii_case("group"))
            || (key.eq_ignore_ascii_case("$ref") && value.contains("/Groups/"))
    };
    let mut ids = item
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("value"))
        .map(|(_, value)| value.as_str())
        .peekable();
    ids.peek().is_some()
        && !item.iter().any(is_group)
        && ids.all(|id| {
            let id = id.and_then(|id| id.parse::<Uuid>().ok());
            id.is_some_and(|id| {
                call.ops.iter().any(|op| match op {
                    Op::Set { ids, .. } | Op::Add(ids) | Op::Remove(ids) => ids.contains(&id),
                })
            })
        })
}

/// Everything that [`read`] promises for any call.
fn holds_what_it_promises(call: &GroupCall) {
    if call.unread_members {
        assert!(!call.problems.is_empty(), "{call:?}");
        for op in &call.ops {
            assert!(!matches!(op, Op::Set { whole: true, .. }), "{call:?}");
        }
    }
    assert!(call.groups.is_empty() || !call.problems.is_empty());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    #[test]
    fn any_bytes_are_read_without_a_panic(kind in any_kind(), bytes in prop::collection::vec(any::<u8>(), 0..200)) {
        holds_what_it_promises(&read(kind, &bytes, 1000));
    }

    #[test]
    fn any_json_is_read_with_what_is_promised(kind in any_kind(), text in any_json()) {
        holds_what_it_promises(&read(kind, text.as_bytes(), 1000));
    }

    /// Whatever other operations stand around it, a removal takes `A` out.
    #[test]
    fn a_removal_is_never_lost(
        before in prop::collection::vec(any_json(), 0..3),
        leaves in a_leaves(),
        after in prop::collection::vec(any_json(), 0..3),
    ) {
        let mut all = before;
        // Those before may have taken `A` out already, and then it is in the call as well.
        all.push(leaves.to_string());
        all.extend(after);
        let call = operation(&all.join(","));
        holds_what_it_promises(&call);
        prop_assert!(is_out(&call, A), "{:?}", call);
    }

    /// Whatever else a `PUT` holds, whoever is on none of its lists is taken out, and so is whoever
    /// is only on one of two.
    #[test]
    fn a_put_takes_out_whoever_is_not_on_its_list(
        keys in prop::collection::vec((any_name(), any_json()), 0..4),
        items in prop::collection::vec(any_json(), 0..3),
    ) {
        let mut keys: Vec<String> = keys.into_iter().map(|(k, v)| format!("{k}:{v}")).collect();
        keys.push(format!(r#""members":[{}]"#, items.join(",")));
        let call = put(&keys.join(","));
        holds_what_it_promises(&call);
        prop_assert!(signed_out(&call, &[OTHER]).contains(&OTHER.parse().unwrap()));
        let Op::Set { ids, .. } = &call.ops[0] else { panic!("{call:?}") };
        let list = whole(Kind::Replace, &format!(r#""members":[{}]"#, items.join(",")));
        let Op::Set { ids: on_list, .. } = &list.ops[0] else { panic!("{list:?}") };
        prop_assert!(ids.iter().all(|id| on_list.contains(id)));
    }

    /// A kept attribute beside the `value` of an operation is never dropped in silence.
    #[test]
    fn an_attribute_beside_the_value_is_refused(
        op in word(),
        path in word(),
        name in prop::sample::select(vec![
            "members", "Members", "Group.members", "members.value", "displayName", "externalId",
        ]),
        value in any_json(),
        beside in any_json(),
    ) {
        let call = operation(&format!(
            r#"{{"op":{},"path":{},"value":{value},{}:{beside}}}"#,
            json!(op), json!(path), json!(name)
        ));
        holds_what_it_promises(&call);
        prop_assert!(!call.problems.is_empty(), "{:?}", call);
        let is_removal = op == "remove";
        prop_assert!(!name.contains("embers") || is_removal || call.unread_members, "{:?}", call);
    }

    /// Each item of each list of members is in what the store gets, or the call is refused. Where the
    /// item could name someone to add or to keep, the group is marked too.
    #[test]
    fn every_item_of_a_list_is_taken_or_refused(items in prop::collection::vec(an_item(), 1..4)) {
        let list = format!("[{}]", items.join(","));
        let members = format!(r#""members":{list}"#);
        let mut calls = vec![
            (true, whole(Kind::Create, &members)),
            (true, put(&members)),
        ];
        for op in ["add", "replace", "remove"] {
            for text in [
                format!(r#"{{"op":"{op}","path":"members","value":{list}}}"#),
                format!(r#"{{"op":"{op}","value":{{{members}}}}}"#),
            ] {
                calls.push((op != "remove", operation(&text)));
            }
        }
        calls.push((false, operation(&format!(
            r#"{{"op":"remove","path":"members[value eq \"{A}\"]","value":{list}}}"#
        ))));
        for (keeps, call) in calls {
            holds_what_it_promises(&call);
            let taken = items.iter().all(|item| is_taken(&call, item));
            prop_assert!(taken || !call.problems.is_empty(), "{} {:?}", list, call);
            prop_assert!(taken || !keeps || call.unread_members, "{} {:?}", list, call);
        }
    }

    /// An operation that names a kept attribute is applied, or the call is refused.
    #[test]
    fn a_part_that_names_a_kept_attribute_is_applied_or_refused(
        op in word(),
        path in prop::sample::select(vec![
            "members", "displayName", "externalId", "members.value", "displayName.x",
            "members[value eq \"a\"]", "Group", " externalId", "urn:scim:schemas:core:1.0:members",
            "Group.members", "group:Members", "Group.displayName", "Group:externalId",
            "urn:scim:schemas:core:1.0:Group.members",
        ]),
        value in any_json(),
    ) {
        let call = operation(&format!(
            r#"{{"op":{},"path":{},"value":{value}}}"#,
            json!(op), json!(path)
        ));
        let applied = !call.ops.is_empty()
            || call.display_name.is_some()
            || call.external_id.is_some()
            // An empty list adds nobody.
            || (op == "add" && matches!(value.as_str(), "[]" | "null"));
        prop_assert!(applied || !call.problems.is_empty(), "{:?}", call);
    }
}

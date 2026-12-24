use std::collections::BTreeSet;

use serde_json::{json, Value};

use super::super::group_members::id_of;
use super::*;
use crate::scim::names::{GROUP_URN, PATCH_URN};

pub(super) const A: &str = "2819c223-7f76-453a-919d-413861904646";
pub(super) const B: &str = "902c246b-6245-4190-8e05-00816be7344a";
const C: &str = "08e1d05d-121c-4561-8b96-473d93df9210";

fn body(value: &Value) -> Vec<u8> {
    value.to_string().into_bytes()
}

/// More than any call here has.
const MOST: usize = 1000;

fn read(kind: Kind, body: &[u8]) -> GroupCall {
    super::read(kind, body, MOST)
}

/// The call without what only the answer and the log say: [`super::GroupCall::not_ours`] and
/// [`super::GroupCall::names_nobody`]. They have a test of their own.
fn told(call: GroupCall) -> GroupCall {
    GroupCall {
        not_ours: (0, 0),
        names_nobody: false,
        ..call
    }
}

fn ids(ids: &[&str]) -> Vec<Uuid> {
    ids.iter().map(|id| id_of(id).expect("an id")).collect()
}

fn set(of: &[&str], whole: bool) -> Op {
    Op::Set {
        ids: ids(of),
        whole,
    }
}

fn add(of: &[&str]) -> Op {
    Op::Add(ids(of))
}

fn remove(of: &[&str]) -> Op {
    Op::Remove(ids(of))
}

pub(super) fn patch(operations: &Value) -> GroupCall {
    let call = json!({"schemas": [PATCH_URN], "Operations": operations});
    told(read(Kind::Patch, &body(&call)))
}

/// A `PATCH` with these operations, with everything that is read of it.
fn read_operations(text: &str) -> GroupCall {
    let call = format!(r#"{{"schemas":["{PATCH_URN}"],"Operations":[{text}]}}"#);
    read(Kind::Patch, call.as_bytes())
}

/// A `PATCH` with one operation, as JSON text, so that a key can be there twice.
pub(super) fn operation(text: &str) -> GroupCall {
    told(read_operations(text))
}

/// A `PUT` with these keys beside `schemas` and `displayName`, as JSON text.
pub(super) fn put(keys: &str) -> GroupCall {
    whole(Kind::Replace, keys)
}

pub(super) fn whole(kind: Kind, keys: &str) -> GroupCall {
    let keys = format!(r#"{{"schemas":["{GROUP_URN}"],"displayName":"Tour Guides",{keys}}}"#);
    told(read(kind, keys.as_bytes()))
}

/// The call of [`whole`] with this one list.
fn guides(op: Op, problems: &[Problem]) -> GroupCall {
    GroupCall {
        display_name: Some("Tour Guides".into()),
        ..patched(&[op], problems)
    }
}

fn patched(ops: &[Op], problems: &[Problem]) -> GroupCall {
    GroupCall {
        ops: ops.to_vec(),
        problems: problems.to_vec(),
        ..GroupCall::default()
    }
}

fn unread(call: GroupCall) -> GroupCall {
    GroupCall {
        unread_members: true,
        ..call
    }
}

#[test]
fn the_group_of_the_rfc_is_read_and_every_other_field_is_dropped() {
    // RFC 7643 section 8.4.
    let group = json!({
        "schemas": [GROUP_URN],
        "id": "e9e30dba-f08f-4109-8486-d5c6a331660a",
        "displayName": "Tour Guides",
        "members": [
            {
                "value": A,
                "$ref": format!("https://example.com/v2/Users/{A}"),
                "display": "Babs Jensen",
            },
            {
                "value": B,
                "$ref": format!("https://example.com/v2/Users/{B}"),
                "display": "Mandy Pepperidge",
            },
        ],
        "roles": [{"value": "admin"}],
        "meta": {"resourceType": "Group", "version": "W/\"3694e05e9dff592\""},
    });
    for kind in [Kind::Create, Kind::Replace] {
        assert_eq!(read(kind, &body(&group)), guides(set(&[A, B], true), &[]));
    }
}

/// The create of a large provider: a second schema, no `members`, and a `meta`.
#[test]
fn a_create_without_members_is_one_with_an_empty_list() {
    let group = json!({
        "schemas": [GROUP_URN, "http://schemas.microsoft.com/2006/11/ResourceManagement/ADSCIM/2.0/Group"],
        "externalId": "8aa1a0c0-c4c3-4bc0-b4a5-2ef676900159",
        "displayName": "displayName",
        "meta": {"resourceType": "Group"},
    });
    let call = read(Kind::Create, &body(&group));
    let new = NewGroup {
        display_name: "displayName".into(),
        external_id: Some("8aa1a0c0-c4c3-4bc0-b4a5-2ef676900159".into()),
        members: vec![],
        refused: false,
        unread_members: false,
    };
    assert_eq!(call.into_new(), new);
    for members in ["null", "[]"] {
        assert_eq!(
            whole(Kind::Create, &format!(r#""members":{members}"#)),
            guides(set(&[], true), &[]),
            "{members}"
        );
    }
}

#[test]
fn a_put_without_a_list_empties_the_group_and_is_no_whole_list() {
    assert_eq!(put(r#""x":1"#), guides(set(&[], false), &[]));
    assert_eq!(put(r#""members":null"#), guides(set(&[], false), &[]));
    assert_eq!(put(r#""members":[]"#), guides(set(&[], true), &[]));
}

#[test]
fn the_struct_maps_one_to_one_to_the_calls_of_the_store() {
    let read = GroupCall {
        display_name: Some("n".into()),
        external_id: Some("e".into()),
        ops: vec![set(&[A], false), add(&[B]), remove(&[C])],
        unread_members: true,
        groups: ids(&[C]),
        problems: vec![Problem::Path],
        ..GroupCall::default()
    };
    for atomic in [false, true] {
        assert_eq!(
            read.clone().into_change(atomic),
            GroupChange {
                display_name: Some("n".into()),
                external_id: Some("e".into()),
                ops: vec![
                    MemberOp::Set {
                        ids: vec![A.into()],
                        whole: false,
                    },
                    MemberOp::Add {
                        ids: vec![B.into()],
                    },
                    MemberOp::Remove {
                        ids: vec![C.into()],
                    },
                ],
                refused: true,
                unread_members: true,
                atomic,
            }
        );
    }
    assert_eq!(
        read.into_new(),
        NewGroup {
            display_name: "n".into(),
            external_id: Some("e".into()),
            members: vec![A.into()],
            refused: true,
            unread_members: true,
        }
    );
    assert_eq!(
        GroupCall::default().into_change(true),
        GroupChange {
            atomic: true,
            ..GroupChange::default()
        }
    );
}

#[test]
fn members_and_their_keys_are_read_in_any_case_and_with_the_urn() {
    for key in ["members", "Members", &format!("{GROUP_URN}:members")] {
        assert_eq!(
            put(&format!(
                r#""{key}":[{{"Value":"{A}","$REF":"../Users/{A}","TYPE":"User","x":[1]}}]"#
            )),
            guides(set(&[A], true), &[]),
            "{key}"
        );
        assert_eq!(
            patch(&json!([{"OP": "ReMoVe", "Path": key, "vAlue": [{"value": A}]}])),
            patched(&[remove(&[A])], &[]),
            "{key}"
        );
    }
    let nested = json!({
        "schemas": [GROUP_URN.to_uppercase()],
        GROUP_URN: {"DisplayName": "Tour Guides", "members": [{"value": A}]},
    });
    assert_eq!(
        read(Kind::Replace, &body(&nested)),
        guides(set(&[A], true), &[])
    );
}

#[test]
fn an_item_that_is_not_an_object_with_one_id_is_not_read() {
    for item in [
        r#""902c246b-6245-4190-8e05-00816be7344a""#,
        "null",
        "1",
        "[]",
        &format!(r#"[{{"value":"{B}"}}]"#),
        "{}",
        r#"{"display":"Babs"}"#,
        r#"{"value":null}"#,
        r#"{"value":1}"#,
        &format!(r#"{{"value":["{B}"]}}"#),
        &format!(r#"{{"value":{{"value":"{B}"}}}}"#),
        &format!(r#"{{"value":"{B}","Value":"{C}"}}"#),
        &format!(r#"{{"value":"{B}","Value":null}}"#),
        &format!(r#"{{" value":"{B}"}}"#),
    ] {
        assert_eq!(
            put(&format!(r#""members":[{{"value":"{A}"}},{item}]"#)),
            unread(guides(set(&[A], false), &[Problem::MembersUnread])),
            "{item}"
        );
        let call = operation(&format!(
            r#"{{"op":"add","path":"members","value":[{{"value":"{A}"}},{item}]}}"#
        ));
        assert_eq!(
            call,
            unread(patched(&[add(&[A])], &[Problem::MembersUnread])),
            "{item}"
        );
        // In a pure removal it only refuses.
        let call = operation(&format!(
            r#"{{"op":"remove","path":"members","value":[{{"value":"{A}"}},{item}]}}"#
        ));
        assert_eq!(call.problems, [Problem::MembersUnread], "{item}");
        assert!(!call.unread_members, "{item}");
        assert!(
            matches!(&call.ops[..], [Op::Remove(leave)] if leave[0] == ids(&[A])[0]),
            "{item}"
        );
    }
    // The same id twice is one id.
    assert_eq!(
        put(&format!(
            r#""members":[{{"value":"{A}","Value":"{A}"}},{{"value":"{A}"}}]"#
        )),
        guides(set(&[A, A], true), &[])
    );
    // In a removal both ids of an item are taken out.
    let call = operation(&format!(
        r#"{{"op":"remove","path":"members","value":[{{"value":"{A}","value":"{B}"}}]}}"#
    ));
    assert_eq!(call, patched(&[remove(&[A, B])], &[Problem::MembersUnread]));
}

#[test]
fn a_group_is_no_member() {
    for item in [
        json!({"value": B, "type": "Group"}),
        json!({"value": B, "type": "GROUP"}),
        json!({"value": B, "$ref": format!("https://example.com/v2/Groups/{B}")}),
        json!({"value": B, "$ref": format!("../groups/{B}/?x=/Users/1#y")}),
        json!({"value": B, "type": "User", "$ref": format!("/scim/v2/Groups/{B}")}),
    ] {
        let expected = |call: GroupCall| GroupCall {
            groups: ids(&[B]),
            ..call
        };
        assert_eq!(
            put(&format!(r#""members":[{{"value":"{A}"}},{item}]"#)),
            expected(unread(guides(set(&[A], false), &[Problem::GroupAsMember]))),
            "{item}"
        );
        assert_eq!(
            patch(&json!([{"op": "add", "path": "members", "value": [item]}])),
            expected(unread(patched(&[], &[Problem::GroupAsMember]))),
            "{item}"
        );
        // Whoever has that id is taken out all the same.
        assert_eq!(
            patch(&json!([{"op": "remove", "path": "members", "value": [item]}])),
            expected(patched(&[remove(&[B])], &[Problem::GroupAsMember])),
            "{item}"
        );
    }
    for reference in [
        json!(null),
        json!(1),
        json!("https://example.com/v2/Users/Groups"),
        json!("https://example.com/v2/Groups"),
        json!("https://example.com/Groups/v2/Users/1"),
        json!(""),
    ] {
        let item = json!({"value": A, "$ref": reference, "type": null});
        assert_eq!(
            put(&format!(r#""members":[{item}]"#)),
            guides(set(&[A], true), &[]),
            "{item}"
        );
    }
}

/// A group without an id that can be read. It could be dropped in silence, because no id is left
/// of it.
#[test]
fn a_group_without_an_id_is_never_dropped() {
    let no_id = [
        json!({"$ref": "https://idp.example/v2/Groups/g1"}),
        json!({"type": "Group"}),
        json!({"type": "Group", "value": null}),
        json!({"type": "Group", "value": 7}),
        json!({"type": "Group", "value": {"value": B}}),
        json!({"type": "Group", "display": "Staff"}),
    ];
    for item in no_id {
        for kind in [Kind::Create, Kind::Replace] {
            assert_eq!(
                whole(kind, &format!(r#""members":[{{"value":"{A}"}},{item}]"#)),
                unread(guides(set(&[A], false), &[Problem::MembersUnread])),
                "{item}"
            );
        }
        let list = json!([{"value": A}, item]);
        for (op, ops) in [
            ("add", add(&[A])),
            ("replace", set(&[A], false)),
            ("remove", remove(&[A])),
        ] {
            let expected = GroupCall {
                unread_members: op != "remove",
                ..patched(&[ops], &[Problem::MembersUnread])
            };
            let path = patch(&json!([{"op": op, "path": "members", "value": list}]));
            assert_eq!(path, expected, "{op} {item}");
            if op != "remove" {
                let value = patch(&json!([{"op": op, "value": {"members": list}}]));
                assert_eq!(value, expected, "{op} {item}");
            }
        }
        for value in [json!([item]), item.clone()] {
            let call = patch(&json!([{"op": "add", "path": "members", "value": value}]));
            assert_eq!(call, unread(patched(&[], &[Problem::MembersUnread])));
        }
        let call = patch(&json!([
            {"op": "remove", "path": format!("members[value eq \"{A}\"]"), "value": [item]},
        ]));
        assert_eq!(call, patched(&[remove(&[A])], &[Problem::MembersUnread]));
    }
    // One id that is read, and a second that is not: the group is named, and refused.
    let call = put(&format!(
        r#""members":[{{"type":"Group","value":"{B}","value":7}}]"#
    ));
    assert_eq!(call.groups, ids(&[B]));
    assert_eq!(
        call.problems,
        [Problem::MembersUnread, Problem::GroupAsMember]
    );
    assert!(call.unread_members);
}

/// The value of `members` that is no list. A `PUT` and a `replace` empty the group with it.
#[test]
fn a_value_that_is_no_list_is_never_a_whole_list() {
    for value in ["\"x\"", "1", "true", "false"] {
        assert_eq!(
            put(&format!(r#""members":{value}"#)),
            unread(guides(set(&[], false), &[Problem::MembersUnread])),
            "{value}"
        );
        for (op, ops) in [
            ("add", vec![]),
            ("replace", vec![set(&[], false)]),
            ("remove", vec![set(&[], false)]),
        ] {
            let call = operation(&format!(
                r#"{{"op":"{op}","path":"members","value":{value}}}"#
            ));
            let expected = GroupCall {
                unread_members: op != "remove",
                ..patched(&ops, &[Problem::MembersUnread])
            };
            assert_eq!(call, expected, "{op} {value}");
        }
    }
    let one = format!(r#"{{"value":"{A}"}}"#);
    assert_eq!(
        put(&format!(r#""members":{one}"#)),
        unread(guides(set(&[A], false), &[Problem::MembersUnread]))
    );
    // Vendors send one object to add one member.
    let one = |op: &str| {
        operation(&format!(
            r#"{{"op":"{op}","path":"members","value":{one}}}"#
        ))
    };
    assert_eq!(one("add"), patched(&[add(&[A])], &[]));
    assert_eq!(
        one("replace"),
        unread(patched(&[set(&[A], false)], &[Problem::MembersUnread]))
    );
    assert_eq!(
        one("remove"),
        patched(&[remove(&[A])], &[Problem::MembersUnread])
    );
}

/// A removal in a form that is not read is refused, and every account whose id can be read in it
/// leaves. Without an id nobody does. It never sets the mark.
#[test]
fn a_removal_in_another_form_takes_out_whom_it_names() {
    let user = format!("https://example.com/v2/Users/{A}");
    let filter = |more: &str| format!("members[value eq \"{A}\"{more}");
    let (members, unread) = (Problem::MembersUnread, Problem::Path);
    let (no_path, unknown) = (Problem::NoTarget, Problem::UnknownMember);
    for (operation, out, problems) in [
        // In the list.
        (
            json!({"path": "members", "value": [A]}),
            &[A][..],
            vec![members],
        ),
        (
            json!({"path": "members", "value": [B, {"value": A}]}),
            &[A, B],
            vec![members],
        ),
        (
            json!({"path": "members", "value": [{"$ref": user}]}),
            &[A],
            vec![members],
        ),
        (
            json!({"path": "members", "value": [{"$REF": format!("../users/{A}/?x#y"), "value": 1}]}),
            &[A],
            vec![members],
        ),
        (
            json!({"path": "members", "value": [{"$ref": user, "value": "x"}]}),
            &[A],
            vec![unknown],
        ),
        // The `value` says who it is, and not what stands beside it.
        (
            json!({"path": "members", "value": [{"$ref": user, "value": B}, A]}),
            &[B, A],
            vec![members],
        ),
        (
            json!({"path": "members", "value": [{"$ref": user, "type": "Group"}]}),
            &[A],
            vec![members],
        ),
        // In its place.
        (json!({"path": "members", "value": A}), &[A], vec![members]),
        (
            json!({"path": "Group.members", "value": A}),
            &[A],
            vec![members],
        ),
        (
            json!({"path": "members", "value": {"$ref": user}}),
            &[A],
            vec![members],
        ),
        // Without a path.
        (json!({"value": [{"value": A}]}), &[A], vec![no_path]),
        (json!({"value": [A]}), &[A], vec![no_path]),
        (json!({"value": A}), &[A], vec![no_path]),
        (json!({"value": {"value": A}}), &[A], vec![no_path]),
        (
            json!({"value": {"members": A}}),
            &[A],
            vec![no_path, members],
        ),
        (
            json!({"value": {"members.value": A}}),
            &[A],
            vec![no_path, members],
        ),
        (
            json!({"path": " ", "value": [{"value": A}]}),
            &[A],
            vec![unread, no_path],
        ),
        // With a path that is not read.
        (
            json!({"path": "members.value", "value": A}),
            &[A],
            vec![members],
        ),
        (
            json!({"path": "members.value", "value": [{"value": A}, B]}),
            &[B, A],
            vec![members],
        ),
        (json!({"path": filter("].display")}), &[A], vec![members]),
        (json!({"path": filter("] ")}), &[A], vec![members]),
        (
            json!({"path": format!("Group.{}", filter("]"))}),
            &[A],
            vec![members],
        ),
        (
            json!({"path": "members[value eq 1]", "value": [{"value": A}]}),
            &[A],
            vec![members],
        ),
        (
            json!({"path": ["members[value eq \"x\"].y", filter("].y")]}),
            &[A],
            vec![unread, members],
        ),
        // Nobody can be read.
        (
            json!({"path": filter(" and type eq \"User\"]")}),
            &[],
            vec![members],
        ),
        (
            json!({"path": filter(" or value eq \"x\"]")}),
            &[],
            vec![members],
        ),
        (json!({"path": "members[value eq 1]"}), &[], vec![members]),
        (json!({"path": "members.value"}), &[], vec![members]),
        (
            json!({"path": "members.value", "value": 7}),
            &[],
            vec![members],
        ),
        (json!({"path": "members", "value": [7]}), &[], vec![members]),
        (
            json!({"path": "members", "value": ["x"]}),
            &[],
            vec![members, unknown],
        ),
        (
            json!({"path": "members", "value": [{"value": "x"}]}),
            &[],
            vec![unknown],
        ),
        (
            json!({"path": "members", "value": [{"$ref": format!("/Users/x{A}")}]}),
            &[],
            vec![members],
        ),
        (
            json!({"path": "members[value eq \"x\"]"}),
            &[],
            vec![unknown],
        ),
        (json!({"value": [7]}), &[], vec![no_path]),
    ] {
        let mut operation = operation;
        operation["op"] = "remove".into();
        let call = read_operations(&operation.to_string());
        let names: BTreeSet<Uuid> = ids(out).into_iter().collect();
        assert_eq!(taken_out(&call), names, "{operation}");
        assert_eq!(call.ops.len(), usize::from(!out.is_empty()), "{operation}");
        for problem in problems {
            assert!(call.problems.contains(&problem), "{operation} {call:?}");
        }
        assert!(!call.unread_members, "{operation}");
        assert_eq!(call.names_nobody, out.is_empty(), "{operation}");
    }
    // In a member that is read, the `value` says who leaves, and the `$ref` says nothing.
    let read = json!([{"op": "remove", "path": "members", "value": [{"$ref": user, "value": B}]}]);
    assert_eq!(patch(&read), patched(&[remove(&[B])], &[]));
    // The path alone means all of them, and nobody can say that a value has a meaning.
    for value in [
        json!(7),
        json!(true),
        json!("x"),
        json!({}),
        json!({"value": "x"}),
    ] {
        let call = json!({"op": "remove", "path": "members", "value": value});
        let call = read_operations(&call.to_string());
        assert_eq!(call.ops, [set(&[], false)], "{value}");
        assert_eq!(call.problems[0], members, "{value}");
        assert!(!call.unread_members && !call.names_nobody, "{value}");
    }
    // No removal of members, and one that is read.
    for text in [
        r#"{"op":"remove","path":"nickName"}"#,
        r#"{"op":"remove","path":"displayName"}"#,
        r#"{"op":"remove"}"#,
        r#"{"op":"remove","path":"members"}"#,
        r#"{"op":"add","path":"members","value":["x"]}"#,
        &format!(r#"{{"op":"remove","path":"members[value eq \"{A}\"]"}}"#),
    ] {
        assert!(!read_operations(text).names_nobody, "{text}");
    }
}

/// The members of an operation that is not a `remove`, under another key than `value`: someone may be
/// missing afterwards.
#[test]
fn an_operation_on_members_without_a_value_sets_the_mark() {
    let list = json!([{"value": A}]);
    for (op, ops) in [("add", vec![]), ("replace", vec![set(&[], false)])] {
        for key in ["values", "x"] {
            let call = patch(&json!([{"op": op, "path": "members", key: list}]));
            let expected = unread(patched(&ops, &[Problem::MembersUnread]));
            assert_eq!(call, expected, "{op} {key}");
        }
    }
}

/// What can be no id of ours is not kept. It is counted, apart for those to add or to keep and
/// those to take out, and the call is refused.
#[test]
fn a_text_that_is_no_id_is_counted_and_not_kept() {
    let list =
        json!([{"value": "x"}, {"value": A}, {"value": "x"}, {"value": "y", "type": "Group"}]);
    let unknown = [Problem::GroupAsMember, Problem::UnknownMember];
    for (op, ops) in [("add", add(&[A])), ("replace", set(&[A], false))] {
        let call = json!({"op": op, "path": "members", "value": list}).to_string();
        let expected = GroupCall {
            not_ours: (3, 0),
            ..unread(patched(&[ops], &unknown))
        };
        assert_eq!(read_operations(&call), expected, "{op}");
    }
    let call = json!({"op": "remove", "path": "members", "value": list}).to_string();
    let expected = GroupCall {
        not_ours: (0, 3),
        ..patched(&[remove(&[A])], &unknown)
    };
    assert_eq!(read_operations(&call), expected);
    for kind in [Kind::Create, Kind::Replace] {
        let keys = format!(
            r#"{{"schemas":["{GROUP_URN}"],"displayName":"Tour Guides","members":{list}}}"#
        );
        let expected = GroupCall {
            not_ours: (3, 0),
            ..unread(guides(set(&[A], false), &unknown))
        };
        assert_eq!(read(kind, keys.as_bytes()), expected);
    }
}

/// A call with more ids and operations than the caps allow is refused, and everyone leaves, because
/// nobody looks at the rest of it.
#[test]
fn a_call_with_too_many_members_is_refused_and_takes_everyone_out() {
    let list = |n: usize| format!("[{}]", vec![format!(r#"{{"value":"{A}"}}"#); n].join(","));
    let read = |kind, body: &str| super::read(kind, body.as_bytes(), 4);
    let group = |n: usize| {
        format!(
            r#"{{"schemas":["{GROUP_URN}"],"displayName":"Tour Guides","members":{}}}"#,
            list(n)
        )
    };
    for kind in [Kind::Create, Kind::Replace] {
        assert_eq!(read(kind, &group(4)), guides(set(&[A; 4], true), &[]));
        assert_eq!(
            read(kind, &group(5)),
            unread(guides(set(&[], false), &[Problem::TooManyMembers]))
        );
    }
    let patch = |operations: &[String]| {
        let all = operations.join(",");
        read(
            Kind::Patch,
            &format!(r#"{{"schemas":["{PATCH_URN}"],"Operations":[{all}]}}"#),
        )
    };
    let on =
        |op: &str, n: usize| format!(r#"{{"op":"{op}","path":"members","value":{}}}"#, list(n));
    assert_eq!(patch(&[on("add", 3)]), patched(&[add(&[A; 3])], &[]));
    let all_out = patched(&[set(&[], false)], &[Problem::TooManyMembers]);
    for (operations, keeps) in [
        (vec![on("add", 4)], true),
        (vec![on("remove", 4)], false),
        (
            vec![on("remove", 1), on("remove", 1), on("remove", 0)],
            false,
        ),
        (vec![on("remove", 4), on("add", 0)], true),
        (vec![on("add", 1), on("remove", 4)], true),
    ] {
        let call = patch(&operations);
        let expected = GroupCall {
            unread_members: keeps,
            ..all_out.clone()
        };
        assert_eq!(call, expected, "{operations:?}");
    }
    // An operation with more than one `op` is read in each way, so its list counts once for each.
    let ways = |ops: &str, n: usize| {
        let ops: Vec<String> = ops.split(' ').map(|op| format!(r#""op":"{op}""#)).collect();
        let ops = ops.join(",");
        patch(&[format!(r#"{{{ops},"path":"members","value":{}}}"#, list(n))])
    };
    for (ops, n, too_many) in [
        ("add replace remove", 1, false),
        ("add replace remove", 2, true),
        ("add remove", 1, false),
        ("replace remove", 2, true),
        ("add add", 3, false),
        ("add move", 3, false),
    ] {
        let call = ways(ops, n);
        let is = call.problems.contains(&Problem::TooManyMembers);
        assert_eq!(is, too_many, "{ops} {n}");
        let kept = call.ops.iter().map(|op| match op {
            Op::Set { ids, .. } | Op::Add(ids) | Op::Remove(ids) => ids.len(),
        });
        assert!(kept.sum::<usize>() <= 4, "{ops} {n}: {call:?}");
    }
}

/// Of a text that is too long to be stored so much is kept that it still is.
#[test]
fn a_text_that_cannot_be_stored_is_cut() {
    let most = attenuo_audit::MAX_ACCOUNT_TEXT_BYTES;
    for (text, kept) in [
        ("x".repeat(most), most),
        ("x".repeat(most * 5), most + 1),
        ("é".repeat(most), most + 2),
        (format!("x{}", "é".repeat(most)), most + 1),
    ] {
        let call = patch(&json!([{"op": "replace", "path": "displayName", "value": text}]));
        let name = call.display_name.unwrap();
        assert!(
            text.starts_with(&name) && name.len() == kept,
            "{}",
            name.len()
        );
    }
}

#[test]
fn a_patch_in_the_forms_of_the_rfc() {
    let named = |id: &str, display: &str| {
        json!({
            "display": display,
            "$ref": format!("https://example.com/v2/Users/{id}"),
            "value": id,
        })
    };
    let one = |id: &str| format!("members[value eq \"{id}\"]");
    // Section 3.5.2, figure 6, and the examples of 3.5.2.1 to 3.5.2.3.
    for (operations, ops) in [
        (
            json!([{"op": "add", "path": "members", "value": [named(A, "Babs Jensen")]}]),
            vec![add(&[A])],
        ),
        (
            json!([{"op": "remove", "path": one(A)}]),
            vec![remove(&[A])],
        ),
        (
            json!([{"op": "remove", "path": "members"}]),
            vec![set(&[], true)],
        ),
        (
            json!([
                {"op": "remove", "path": format!("members[value eq\"{A}\"]")},
                {"op": "add", "path": "members", "value": [named(C, "James Smith")]},
            ]),
            vec![remove(&[A]), add(&[C])],
        ),
        (
            json!([
                {"op": "remove", "path": "members"},
                {
                    "op": "add",
                    "path": "members",
                    "value": [named(A, "Babs Jensen"), named(C, "James Smith")],
                },
            ]),
            vec![set(&[], true), add(&[A, C])],
        ),
        (
            json!([{
                "op": "replace",
                "path": "members",
                "value": [named(A, "Babs Jensen"), named(C, "James Smith")],
            }]),
            vec![set(&[A, C], true)],
        ),
    ] {
        assert_eq!(patch(&operations), patched(&ops, &[]), "{operations}");
    }
}

/// The bodies of Microsoft's page, with its `null` in `$ref` and its capital letters.
#[test]
fn a_patch_in_the_forms_of_a_large_provider() {
    let value = json!([{"$ref": null, "value": A}]);
    for (operations, call) in [
        (
            json!([{"op": "Add", "path": "members", "value": value}]),
            patched(&[add(&[A])], &[]),
        ),
        (
            json!([{"op": "Remove", "path": "members", "value": value}]),
            patched(&[remove(&[A])], &[]),
        ),
        (
            json!([{"op": "Replace", "path": "displayName", "value": "updated"}]),
            GroupCall {
                display_name: Some("updated".into()),
                ..GroupCall::default()
            },
        ),
    ] {
        assert_eq!(patch(&operations), call, "{operations}");
    }
}

/// How authentik 2026.11.1 renames a group: no `schemas` beside `Operations`, and those of the group
/// in the value. Its calls for members have `schemas`.
#[test]
fn a_patch_in_the_form_of_authentik() {
    let rename = json!({"Operations": [{"op": "replace", "value": {
        "displayName": "console-owners",
        "schemas": [GROUP_URN],
        "externalId": "2fbfb2c3-6e86-42b2-a5af-1d677dafe0bf",
    }}]});
    assert_eq!(
        read(Kind::Patch, &body(&rename)),
        GroupCall {
            display_name: Some("console-owners".into()),
            external_id: Some("2fbfb2c3-6e86-42b2-a5af-1d677dafe0bf".into()),
            ..GroupCall::default()
        }
    );
    // What takes somebody out is read as in any other call.
    let out = json!({"Operations": [{"op": "remove", "path": "members", "value": [{"value": A}]}]});
    assert_eq!(
        read(Kind::Patch, &body(&out)),
        patched(&[remove(&[A])], &[])
    );
}

/// Shapes that Okta is said to send. They were not checked against its own page.
#[test]
fn a_patch_in_forms_that_were_not_checked() {
    let call = patch(&json!([{
        "op": "replace",
        "value": {"id": "abf4dd94-a4c0-4f67-89c9-76b03340cb9b", "displayName": "Test SCIMv2"},
    }]));
    assert_eq!(
        call,
        GroupCall {
            display_name: Some("Test SCIMv2".into()),
            ..GroupCall::default()
        }
    );
    let call = patch(&json!([
        {"op": "remove", "path": format!("members[value eq \"{A}\"]")},
        {"op": "add", "path": "members", "value": [{"value": B, "display": "test.user@example.com"}]},
    ]));
    assert_eq!(call, patched(&[remove(&[A]), add(&[B])], &[]));
}

#[test]
fn a_removal_of_all_members_has_no_value_or_an_empty_one() {
    for value in ["", r#","value":null"#, r#","value":[]"#] {
        for path in ["members", "MEMBERS", &format!("{GROUP_URN}:members")] {
            let call = operation(&format!(r#"{{"op":"remove","path":"{path}"{value}}}"#));
            assert_eq!(call, patched(&[set(&[], true)], &[]), "{path} {value}");
        }
    }
}

#[test]
fn one_member_in_a_path_can_only_be_removed() {
    for path in [
        format!(r#"members[value eq "{A}"]"#),
        format!(r#"Members[ VALUE  EQ "{A}" ]"#),
        format!(r#"{GROUP_URN}:members[value eq "{A}"]"#),
    ] {
        for value in [json!(null), json!([]), json!([{"value": A}])] {
            assert_eq!(
                patch(&json!([{"op": "remove", "path": path, "value": value}])),
                patched(&[remove(&[A])], &[]),
                "{path} {value}"
            );
        }
        assert_eq!(
            patch(&json!([{"op": "remove", "path": path}])),
            patched(&[remove(&[A])], &[]),
            "{path}"
        );
        // A value that says something else than the path.
        for value in [
            json!([{"value": B}]),
            json!([{"value": A}, 1]),
            json!({"value": A}),
            json!("x"),
        ] {
            let call = patch(&json!([{"op": "remove", "path": path, "value": value}]));
            assert_eq!(call.problems, [Problem::MembersUnread], "{path} {value}");
            assert!(!call.unread_members);
            assert!(taken_out(&call).contains(&ids(&[A])[0]), "{path} {value}");
        }
        for op in ["add", "replace", "x"] {
            let call = patch(&json!([{"op": op, "path": path, "value": [{"value": A}]}]));
            assert!(call.unread_members, "{op} {path}");
            assert!(call.ops.is_empty() && !call.problems.is_empty(), "{op}");
        }
    }
}

#[test]
fn a_path_that_names_members_in_another_form_is_refused() {
    for path in [
        "members.value",
        "members.display",
        "members[value eq \"x\"].display",
        "members[value ne \"x\"]",
        "members[value eq \"x\" or value eq \"y\"]",
        "members[value eq 1]",
        "members[value eq \"x]",
        "members[display eq \"x\"]",
        "members[type eq \"User\"]",
        "members[value pr]",
        "members[\"x\"]",
        "members[]",
        "members:x",
        "Group.members.value",
        "Group.members[value eq \"x\"]",
    ] {
        for op in ["add", "replace", "x"] {
            let call = patch(&json!([{"op": op, "path": path, "value": [{"value": A}]}]));
            assert!(
                call.problems.contains(&Problem::MembersUnread) && call.unread_members,
                "{op} {path} {call:?}"
            );
        }
        let call = patch(&json!([{"op": "remove", "path": path}]));
        assert_eq!(call.problems[0], Problem::MembersUnread, "{path}");
        assert!(call.ops.is_empty() && !call.unread_members, "{path}");
    }
}

/// `Group.members` and its like can mean nothing but `members`. They are refused, and whom their
/// value takes out is taken out, as an `active: false` under such a name blocks.
#[test]
fn members_under_another_name_are_refused_and_take_away() {
    let list = |ids: &[&str]| {
        json!(ids
            .iter()
            .map(|id| json!({"value": id}))
            .collect::<Vec<_>>())
    };
    let refused = |op: &str, ops: &[Op]| GroupCall {
        unread_members: op != "remove",
        ..patched(ops, &[Problem::MembersUnread])
    };
    for name in [
        "Group.members",
        "group:Members",
        "GROUP.MEMBERS",
        " members",
        "members:",
        "urn:scim:schemas:core:1.0:members",
        "urn:scim:schemas:core:1.0:Group.members",
        "urn:ietf:params:scim:schemas:core:1.0:Group:members",
        &format!("{GROUP_URN}.members"),
        &format!("{GROUP_URN}:Group.members"),
        "urn:ietf:params:scim:schemas:core:2.0:User.members",
    ] {
        for (op, value, ops) in [
            ("remove", list(&[A]), remove(&[A])),
            ("remove", json!([]), set(&[], false)),
            ("remove", json!(null), set(&[], false)),
            ("replace", list(&[B]), set(&[B], false)),
            ("replace", json!([]), set(&[], false)),
            ("add", list(&[A]), add(&[A])),
        ] {
            let call = patch(&json!([{"op": op, "path": name, "value": value}]));
            assert_eq!(
                call,
                refused(op, std::slice::from_ref(&ops)),
                "{op} {name:?}"
            );
            // The same as a key of the value.
            let mut call = patch(&json!([{"op": op, "value": {name: value}}]));
            call.problems.retain(|p| *p != Problem::NoTarget);
            assert_eq!(call, refused(op, &[ops]), "{op} {name:?}");
        }
        assert_eq!(
            patch(&json!([{"op": "remove", "path": name}])),
            refused("remove", &[set(&[], false)]),
            "{name:?}"
        );
        // In a whole group, everyone leaves without a list under the right name. Beside one it
        // counts like a second one.
        let one = format!(r#"{}:[{{"value":"{B}"}}]"#, json!(name));
        let two = format!(r#"{one},"members":[{{"value":"{A}"}},{{"value":"{B}"}}]"#);
        for (keys, left) in [(one, set(&[], false)), (two, set(&[B], false))] {
            for kind in [Kind::Create, Kind::Replace] {
                assert_eq!(
                    whole(kind, &keys),
                    unread(guides(left.clone(), &[Problem::MembersUnread])),
                    "{keys}"
                );
            }
        }
    }
    for (name, problem) in [
        ("Group.displayName", Problem::DisplayNameUnread),
        ("group:DisplayName", Problem::DisplayNameUnread),
        ("Group.externalId", Problem::ExternalIdUnread),
        (
            "urn:scim:schemas:core:1.0:Group.externalId",
            Problem::ExternalIdUnread,
        ),
    ] {
        for op in ["add", "replace", "remove"] {
            let call = patch(&json!([{"op": op, "path": name, "value": "x"}]));
            assert_eq!(call.problems, [problem], "{op} {name}");
            // A name that no group can have: everyone is signed out.
            let new = [call.display_name, call.external_id];
            assert!(new.contains(&Some(String::new())), "{op} {name}");
        }
        let call = put(&format!(r#""members":[],"{name}":"x""#));
        assert_eq!(call.problems, [problem], "{name}");
    }
}

#[test]
fn operations_keep_their_order_and_neighbours_of_one_kind_are_one() {
    let list = |ids: &[&str]| {
        json!(ids
            .iter()
            .map(|id| json!({"value": id}))
            .collect::<Vec<_>>())
    };
    let call = patch(&json!([
        {"op": "add", "path": "members", "value": list(&[A])},
        {"op": "add", "value": {"members": list(&[B])}},
        {"op": "add", "path": "members", "value": []},
        {"op": "add", "path": "nickName", "value": "x"},
        {"op": "remove", "path": "members", "value": list(&[A])},
        {"op": "remove", "path": format!("members[value eq \"{C}\"]")},
        {"op": "add", "path": "members", "value": list(&[A])},
        {"op": "replace", "value": {"members": list(&[B])}},
        {"op": "remove", "path": "members"},
    ]));
    assert_eq!(
        call,
        patched(
            &[
                add(&[A, B]),
                remove(&[A, C]),
                add(&[A]),
                set(&[B], true),
                set(&[], true),
            ],
            &[]
        )
    );
}

#[test]
fn members_twice_keep_only_those_on_every_list() {
    let twice = format!(
        r#""members":[{{"value":"{A}"}},{{"value":"{B}"}}],"Members":[{{"value":"{C}"}},{{"value":"{A}"}}]"#
    );
    for kind in [Kind::Create, Kind::Replace] {
        assert_eq!(
            whole(kind, &twice),
            unread(guides(set(&[A], false), &[Problem::MembersUnread]))
        );
    }
    for op in ["add", "replace", "remove"] {
        let call = operation(&format!(r#"{{"op":"{op}","value":{{{twice}}}}}"#));
        assert!(!call.problems.is_empty(), "{op}");
        match op {
            "add" => assert_eq!(call.ops, [add(&[A])]),
            "replace" => assert_eq!(call.ops, [set(&[A], false)]),
            _ => assert_eq!(call.ops, [remove(&[A, B, C])]),
        }
        assert_eq!(call.unread_members, op != "remove", "{op}");
    }
    // Two values of one operation, and one of them takes everyone out.
    let call = operation(&format!(
        r#"{{"op":"remove","path":"members","value":[{{"value":"{A}"}}],"value":null}}"#
    ));
    assert_eq!(
        call.ops,
        [set(&[], false), remove(&[A])],
        "everyone, and the one who is named"
    );
    assert_eq!(call.problems, [Problem::Operation, Problem::MembersUnread]);
    // The same list twice is no list that can be read either.
    let same = format!(r#""members":[{{"value":"{A}"}}],"members":[{{"value":"{A}"}}]"#);
    assert_eq!(
        put(&same),
        unread(guides(set(&[A], false), &[Problem::MembersUnread]))
    );
}

/// `op`, `path` or `value` twice, or an `op` that nobody knows: refused, and everyone whom one of
/// the readings takes out is in the call.
#[test]
fn an_operation_with_more_than_one_reading() {
    let list = |id: &str| format!(r#"[{{"value":"{id}"}}]"#);
    for (text, out, unread) in [
        (
            format!(
                r#"{{"op":"add","op":"remove","path":"members","value":{}}}"#,
                list(A)
            ),
            Some(vec![A]),
            true,
        ),
        (
            format!(
                r#"{{"op":"remove","path":"members","path":"nickName","value":{}}}"#,
                list(A)
            ),
            Some(vec![A]),
            false,
        ),
        (
            format!(
                r#"{{"op":"remove","path":"members[value eq \"{A}\"]","path":"members[value eq \"{B}\"]"}}"#
            ),
            Some(vec![A, B]),
            false,
        ),
        (
            format!(
                r#"{{"op":"remove","path":["members","x"],"value":{}}}"#,
                list(A)
            ),
            Some(vec![A]),
            false,
        ),
        (
            r#"{"op":"remove","path":"members","path":"displayName"}"#.to_owned(),
            None,
            false,
        ),
        (
            format!(r#"{{"op":"delete","path":"members","value":{}}}"#, list(A)),
            Some(vec![]),
            true,
        ),
        (
            format!(r#"{{"path":"members","value":{}}}"#, list(A)),
            Some(vec![]),
            true,
        ),
        (
            format!(r#"{{"op":"delete","value":{{"members":{}}}}}"#, list(A)),
            Some(vec![]),
            true,
        ),
        (
            r#"{"op":"delete","path":"displayName"}"#.to_owned(),
            None,
            false,
        ),
        (
            r#"{"op":"delete","path":"nickName","value":[]}"#.to_owned(),
            Some(vec![]),
            false,
        ),
    ] {
        let call = operation(&text);
        assert!(!call.problems.is_empty(), "{text}");
        assert_eq!(call.unread_members, unread, "{text}");
        match out {
            // Everyone.
            None => assert_eq!(call.display_name.as_deref(), Some(""), "{text}"),
            Some(out) => {
                assert_eq!(taken_out(&call), ids(&out).into_iter().collect(), "{text}");
                assert_eq!(call.display_name, None, "{text}");
            }
        }
    }
}

/// Attributes beside `op`, `path` and `value`: nothing reads an operation so, and it can stand
/// beside one that is right.
#[test]
fn attributes_beside_the_value_are_refused_and_take_away() {
    let list = json!([{"value": A}]);
    let call = patch(&json!([{"op": "add", "members": list}]));
    assert_eq!(
        call,
        unread(patched(&[add(&[A])], &[Problem::Beside, Problem::Value]))
    );
    let call = patch(&json!([{"op": "replace", "Members": list}]));
    assert_eq!(
        call,
        unread(patched(
            &[set(&[A], false)],
            &[Problem::Beside, Problem::Value]
        ))
    );
    let call = patch(&json!([{"op": "remove", "members": list}]));
    assert_eq!(
        call,
        patched(&[remove(&[A])], &[Problem::Beside, Problem::NoTarget])
    );
    // The rest of the operation is right, and the call is no success.
    let call = patch(&json!([
        {"op": "add", "path": "members", "value": [{"value": B}], "members": list},
    ]));
    assert_eq!(call, unread(patched(&[add(&[A, B])], &[Problem::Beside])));
    let call = patch(&json!([
        {"op": "replace", "path": "nickName", "value": "x", "Group.members": list},
    ]));
    assert_eq!(
        call,
        unread(patched(
            &[set(&[A], false)],
            &[Problem::Beside, Problem::MembersUnread]
        ))
    );
    let call = patch(&json!([
        {"op": "add", "path": "nickName", "value": "x", "members.value": A},
    ]));
    assert_eq!(
        call,
        unread(patched(&[], &[Problem::Beside, Problem::MembersUnread]))
    );
    let call = patch(&json!([
        {"op": "remove", "path": format!("members[value eq \"{B}\"]"), "members": list},
    ]));
    assert_eq!(call, patched(&[remove(&[A, B])], &[Problem::Beside]));
    // An `op` that nobody knows takes nobody out.
    let call = patch(&json!([{"op": "copy", "path": "nickName", "members": list}]));
    assert!(call.unread_members && taken_out(&call).is_empty());
    assert_eq!(call.problems, [Problem::Beside, Problem::Operation]);
    // A name is a refused rename.
    for name in ["displayName", "externalId"] {
        let call = patch(&json!([{"op": "add", "path": "nickName", "value": "x", name: "New"}]));
        let new = [&call.display_name, &call.external_id];
        assert!(new.contains(&&Some("New".to_owned())), "{name}");
        assert_eq!(call.problems, [Problem::Beside], "{name}");
        assert!(!call.unread_members, "{name}");
    }
    // Any other key is dropped, whatever it holds.
    let call = operation(&format!(
        r#"{{"op":"add","path":"members","value":{list},"id":1e999,"x":{{"members":[]}}}}"#
    ));
    assert_eq!(call, patched(&[add(&[A])], &[]));
}

#[test]
fn a_remove_without_a_path_is_refused_and_takes_out_whom_its_value_names() {
    let list = json!([{"value": A}]);
    for path in ["", r#""path":null,"#] {
        let call = operation(&format!(
            r#"{{"op":"remove",{path}"value":{{"members":{list}}}}}"#
        ));
        assert_eq!(call, patched(&[remove(&[A])], &[Problem::NoTarget]));
        let call = operation(&format!(
            r#"{{"op":"remove",{path}"value":{{"externalId":"x"}}}}"#
        ));
        assert_eq!(call.external_id.as_deref(), Some(""));
        assert_eq!(call.problems[0], Problem::NoTarget);
    }
    // The whole group. `DELETE` is the call for that.
    let call = patch(&json!([{"op": "remove", "path": GROUP_URN}]));
    assert_eq!(call, patched(&[set(&[], false)], &[Problem::NoTarget]));
    for path in [
        "Group",
        "urn:scim:schemas:core:1.0",
        &format!("{GROUP_URN}:"),
    ] {
        let call = patch(&json!([{"op": "remove", "path": path}]));
        let problems = [Problem::Path, Problem::NoTarget];
        assert_eq!(call, patched(&[set(&[], false)], &problems), "{path}");
    }
}

#[test]
fn names_that_can_be_read_are_kept() {
    let call = put(r#""externalId":"g1","members":[]"#);
    assert_eq!(call.external_id.as_deref(), Some("g1"));
    assert_eq!(put(r#""externalId":null,"members":[]"#).external_id, None);
    for op in ["add", "replace"] {
        let call = patch(&json!([
            {"op": op, "path": "externalId", "value": "g2"},
            {"op": op, "value": {"id": "x", "displayName": "New"}},
            {"op": op, "path": GROUP_URN, "value": {"displayName": "New"}},
        ]));
        assert_eq!(
            call,
            GroupCall {
                display_name: Some("New".into()),
                external_id: Some("g2".into()),
                ..GroupCall::default()
            }
        );
    }
}

/// A name that is not read is an empty text, which no group can have: the store refuses it, and
/// signs out every member.
#[test]
fn a_name_that_is_not_read_is_a_refused_rename() {
    for (keys, problem) in [
        ("", Problem::DisplayNameMissing),
        (r#""displayName":null,"#, Problem::DisplayNameMissing),
        (r#""displayName":1,"#, Problem::DisplayNameUnread),
        (r#""displayName":["x"],"#, Problem::DisplayNameUnread),
        (
            r#""displayName":{"value":"x"},"#,
            Problem::DisplayNameUnread,
        ),
        (
            r#""displayName":"x","displayname":"y","#,
            Problem::DisplayNameUnread,
        ),
        (
            r#""displayName":"x","displayName":null,"#,
            Problem::DisplayNameUnread,
        ),
        (r#""displayName ":"x","#, Problem::DisplayNameUnread),
        (
            r#""displayName":"x","displayName.y":"x","#,
            Problem::DisplayNameUnread,
        ),
    ] {
        for kind in [Kind::Create, Kind::Replace] {
            let text = format!(r#"{{"schemas":["{GROUP_URN}"],{keys}"members":[]}}"#);
            let call = read(kind, text.as_bytes());
            let expected = GroupCall {
                display_name: Some(String::new()),
                ..patched(&[set(&[], true)], &[problem])
            };
            assert_eq!(call, expected, "{keys}");
        }
    }
    let call = put(r#""externalId":1,"members":[]"#);
    assert_eq!(call.external_id.as_deref(), Some(""));
    assert_eq!(call.problems, [Problem::ExternalIdUnread]);

    for (name, removed, other) in [
        (
            "displayName",
            Problem::DisplayNameRemoved,
            Problem::DisplayNameUnread,
        ),
        (
            "externalId",
            Problem::ExternalIdRemoved,
            Problem::ExternalIdUnread,
        ),
    ] {
        for (text, problem) in [
            (format!(r#"{{"op":"remove","path":"{name}"}}"#), removed),
            (
                format!(r#"{{"op":"replace","path":"{name}","value":null}}"#),
                removed,
            ),
            (format!(r#"{{"op":"replace","path":"{name}"}}"#), other),
            (
                format!(r#"{{"op":"add","path":"{name}","value":1}}"#),
                other,
            ),
            (
                format!(r#"{{"op":"add","path":"{name}.x","value":"y"}}"#),
                other,
            ),
            (
                format!(r#"{{"op":"remove","path":"{name}[x eq 1]"}}"#),
                other,
            ),
            (
                format!(r#"{{"op":"add","value":{{"{name}":"x","{name}":"y"}}}}"#),
                other,
            ),
            (
                format!(
                    r#"{{"op":"add","path":"{name}","value":"x"}},{{"op":"add","path":"{name}","value":"y"}}"#
                ),
                other,
            ),
        ] {
            let call = operation(&text);
            let new = [&call.display_name, &call.external_id];
            assert!(
                new.contains(&&Some(String::new())) && new.contains(&&None),
                "{text}"
            );
            assert_eq!(call.problems, [problem], "{text}");
            assert!(call.ops.is_empty() && !call.unread_members, "{text}");
        }
    }
}

#[test]
fn a_body_that_is_not_a_json_object_may_name_anyone() {
    for text in [
        "",
        " ",
        "{",
        "[]",
        "null",
        "\"x\"",
        "1",
        "{} {}",
        r#"{"members":[{"value":"x"}}"#,
        "{\"displayName\":\"\u{0}\"}",
    ] {
        for (kind, problem) in [
            (Kind::Create, Problem::NotAnObject),
            (Kind::Replace, Problem::NotAnObject),
            (Kind::Patch, Problem::PatchNotAnObject),
        ] {
            assert_eq!(
                read(kind, text.as_bytes()),
                unread(patched(&[], &[problem])),
                "{kind:?} {text}"
            );
        }
    }
}

/// What is not looked at does not lose the call, whatever it holds.
#[test]
fn a_value_that_is_not_read_does_not_lose_the_call() {
    let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
    for junk in ["1e999", r#""\ud83d""#, deep.as_str()] {
        let call = operation(&format!(
            r#"{{"op":"add","path":"nickName","value":{junk}}},{{"value":{junk},"path":"displayName","op":"remove"}},{{"op":"remove","path":"members","value":[{{"value":"{A}","display":{junk}}}],"x":{junk}}}"#
        ));
        assert_eq!(call.ops, [remove(&[A])]);
        assert_eq!(call.problems, [Problem::DisplayNameRemoved]);
        let call = put(&format!(
            r#""x":{junk},"members":[{{"value":"{A}","display":{junk}}}]"#
        ));
        assert_eq!(call, guides(set(&[A], true), &[]));
    }
}

/// Values that no reader of JSON keeps: a number that is too large, half of a surrogate pair, a text
/// that is no UTF-8, and more levels than are read.
fn unreadable() -> Vec<Vec<u8>> {
    let deep = |levels| [vec![b'['; levels], vec![b']'; levels]].concat();
    vec![
        b"1e999".to_vec(),
        br#""\ud83d""#.to_vec(),
        b"\"a\xff\"".to_vec(),
        deep(200),
        deep(100_000),
        [b"{\"\\udc00\":".repeat(200), b"1".to_vec(), vec![b'}'; 200]].concat(),
    ]
}

/// `text` with `value` in the place of each `~`.
fn with(text: &str, value: &[u8]) -> Vec<u8> {
    text.split('~')
        .map(str::as_bytes)
        .collect::<Vec<_>>()
        .join(value)
}

/// What cannot be read where a value is looked at is refused there. Whom the rest of the call takes
/// out is out, and whoever it may have named to stay is told by the mark.
#[test]
fn a_value_that_cannot_be_read_loses_nobody_who_is_taken_out() {
    use Problem::{
        DisplayNameUnread, ExternalIdUnread, GroupUnread, MembersUnread, NoTarget, Operation,
        Operations, PatchSchemas, Path, Schemas, Value,
    };
    let (one, two) = (
        format!(r#"{{"value":"{A}"}}"#),
        format!(r#"{{"value":"{B}"}}"#),
    );
    let cases = [
        // In a removal: nobody can be named to stay.
        (
            format!(r#"{{"op":"remove","path":"members","value":[~,{{"value":~}},{one}]}}"#),
            patched(&[remove(&[A])], &[MembersUnread]),
        ),
        (
            format!(r#"{{"op":"remove","path":"members","value":[{{"value":~,"value":"{A}"}}]}}"#),
            patched(&[remove(&[A])], &[MembersUnread]),
        ),
        (
            format!(
                r#"{{"op":"remove","path":"members","value":[{{"value":"{A}","type":~,"$ref":~}}]}}"#
            ),
            patched(&[remove(&[A])], &[]),
        ),
        (
            format!(r#"{{"op":"remove","path":~,"value":[{one}]}}"#),
            patched(&[remove(&[A])], &[Path, NoTarget]),
        ),
        // An operation that is not known, beside one that is.
        (
            format!(
                r#"{{"op":~,"path":"members","value":[{two}]}},{{"op":"remove","path":"members","value":[{one}]}}"#
            ),
            unread(patched(&[remove(&[A])], &[Operation])),
        ),
        // One that adds or keeps.
        (
            format!(r#"{{"op":"replace","path":"members","value":[{one},~]}}"#),
            unread(patched(&[set(&[A], false)], &[MembersUnread])),
        ),
        (
            format!(r#"{{"op":"add","path":"members","value":[{one},{{"value":~}}]}}"#),
            unread(patched(&[add(&[A])], &[MembersUnread])),
        ),
        (
            r#"{"op":"replace","path":"displayName","value":~}"#.into(),
            GroupCall {
                display_name: Some(String::new()),
                ..patched(&[], &[DisplayNameUnread])
            },
        ),
    ];
    // In the place of all members, of an operation, or of a group.
    let plain = [
        (
            format!(
                r#"{{"op":"remove","path":"members","value":~}},{{"op":"add","path":"members","value":[{two}]}}"#
            ),
            patched(&[set(&[], false), add(&[B])], &[MembersUnread]),
        ),
        (
            r#"{"op":"remove","path":"members"},~"#.into(),
            unread(patched(&[set(&[], false)], &[Operation])),
        ),
        (
            format!(
                r#"{{"op":"replace","value":~}},{{"op":"remove","path":"members","value":[{one}]}}"#
            ),
            unread(patched(&[remove(&[A])], &[Value])),
        ),
    ];
    for value in unreadable() {
        let shown = String::from_utf8_lossy(&value[..value.len().min(20)]).into_owned();
        // A list and an object have a meaning of their own there.
        let is_nested = matches!(value[0], b'[' | b'{');
        for (text, call) in cases.iter().chain(plain.iter().filter(|_| !is_nested)) {
            let text = with(text, &value);
            let body = [
                format!(r#"{{"schemas":["{PATCH_URN}"],"Operations":["#).as_bytes(),
                &text,
                b"]}",
            ]
            .concat();
            let read = told(read(Kind::Patch, &body));
            assert_eq!(&read, call, "{shown} {}", String::from_utf8_lossy(&text));
        }
        // Beside the list of a whole group. A name that cannot be read is a refused rename.
        let call = |keys: &str| {
            let text = with(&format!(r#"{{{keys},"members":[{one}]}}"#), &value);
            told(read(Kind::Replace, &text))
        };
        let schemas = format!(r#""schemas":["{GROUP_URN}",~]"#);
        assert_eq!(
            call(&format!(r#"{schemas},"displayName":"Tour Guides""#)),
            guides(set(&[A], true), &[])
        );
        assert_eq!(
            call(&format!(r#"{schemas},"displayName":~"#)),
            GroupCall {
                display_name: Some(String::new()),
                ..patched(&[set(&[A], true)], &[DisplayNameUnread])
            }
        );
        assert_eq!(
            call(&format!(
                r#"{schemas},"displayName":"Tour Guides","externalId":~"#
            )),
            GroupCall {
                external_id: Some(String::new()),
                ..guides(set(&[A], true), &[ExternalIdUnread])
            }
        );
        assert_eq!(
            call(r#""schemas":~,"displayName":"Tour Guides""#),
            guides(set(&[A], true), &[Schemas])
        );
        let read = read(
            Kind::Patch,
            &with(r#"{"schemas":~,"Operations":~}"#, &value),
        );
        assert_eq!(read.problems[0], PatchSchemas);
        assert!(
            [Operations, Operation].contains(&read.problems[1]),
            "{shown}"
        );
    }
    // More levels than are read, one group in the other: those above count, and so does what is
    // beside them.
    let deep = |levels: usize| {
        let group = format!(r#"{{"{GROUP_URN}":"#).repeat(levels);
        let end = "}".repeat(levels);
        put(&format!(
            r#""members":[{one}],"{GROUP_URN}":{group}{{"members":[{two}]}}{end}"#
        ))
    };
    let both = |ops| GroupCall {
        ops,
        ..unread(guides(set(&[], false), &[MembersUnread]))
    };
    assert_eq!(deep(100), both(vec![set(&[], false)]));
    assert_eq!(deep(200), unread(guides(set(&[A], false), &[GroupUnread])));
}

/// The name of an attribute that cannot be read may be any one, so the call is refused. What it
/// takes away under names that can be read is taken away.
#[test]
fn a_name_that_cannot_be_read_loses_nobody_who_is_taken_out() {
    use Problem::{Beside, GroupUnread, MembersUnread, Operations};
    let one = format!(r#"{{"value":"{A}"}}"#);
    for name in [&br#""members\ud83d""#[..], br#""\udc00""#, b"\"op\xff\""] {
        let operation = |text: &str| {
            let text = with(text, name);
            let head = format!(r#"{{"schemas":["{PATCH_URN}"],"Operations":["#);
            let body = [head.as_bytes(), &text, b"]}"].concat();
            told(read(Kind::Patch, &body))
        };
        // In a member.
        assert_eq!(
            operation(&format!(
                r#"{{"op":"remove","path":"members","value":[{{~:1,"value":"{A}"}}]}}"#
            )),
            patched(&[remove(&[A])], &[MembersUnread])
        );
        assert_eq!(
            operation(&format!(
                r#"{{"op":"add","path":"members","value":[{{"value":"{A}",~:1}}]}}"#
            )),
            unread(patched(&[], &[MembersUnread]))
        );
        // In an operation: it may be a second path, or members beside the value.
        assert_eq!(
            operation(&format!(
                r#"{{~:[],"op":"remove","path":"members","value":[{one}]}}"#
            )),
            patched(&[remove(&[A])], &[Beside])
        );
        assert_eq!(
            operation(&format!(
                r#"{{"op":"add","path":"members","value":[{one}],~:"x"}}"#
            )),
            unread(patched(&[add(&[A])], &[Beside]))
        );
        // In the value of one without a path.
        assert_eq!(
            operation(&format!(
                r#"{{"op":"replace","value":{{~:[],"members":[{one}]}}}}"#
            )),
            unread(patched(&[set(&[A], false)], &[GroupUnread]))
        );
        // In the whole group, and in the message.
        let text = format!(
            r#"{{"schemas":["{GROUP_URN}"],"displayName":"Tour Guides",~:[],"members":[{one}]}}"#
        );
        assert_eq!(
            told(read(Kind::Replace, &with(&text, name))),
            unread(guides(set(&[A], false), &[GroupUnread]))
        );
        let text = format!(
            r#"{{~:1,"schemas":["{PATCH_URN}"],"Operations":[{{"op":"remove","path":"members","value":[{one}]}}]}}"#
        );
        assert_eq!(
            told(read(Kind::Patch, &with(&text, name))),
            unread(patched(&[remove(&[A])], &[Operations]))
        );
    }
}

/// As for a user: one in front is skipped, and what follows is read.
#[test]
fn one_byte_order_mark_in_front_of_a_group_is_skipped() {
    let bom = "\u{feff}";
    let group =
        format!(r#"{{"schemas":["{GROUP_URN}"],"displayName":"Tour Guides","members":[]}}"#);
    let remove_all = json!({
        "schemas": [PATCH_URN],
        "Operations": [{"op": "remove", "path": "members"}],
    });
    for (kind, text) in [
        (Kind::Create, group.clone()),
        (Kind::Replace, group),
        (Kind::Patch, remove_all.to_string()),
    ] {
        let without = read(kind, text.as_bytes());
        assert!(without.problems.is_empty());
        assert_eq!(read(kind, format!("{bom}{text}").as_bytes()), without);
        for text in [format!("{bom}{bom}{text}"), format!(" {bom}{text}")] {
            assert!(read(kind, text.as_bytes()).ops.is_empty(), "{text}");
        }
    }
}

#[test]
fn the_message_of_a_patch_must_be_one() {
    let remove_all = json!({"op": "remove", "path": "members"});
    let all_out = |problems: &[Problem]| patched(&[set(&[], true)], problems);
    for schemas in [
        json!(null),
        json!([]),
        json!({}),
        json!(PATCH_URN),
        json!([GROUP_URN]),
        json!([1]),
    ] {
        let call = json!({"schemas": schemas, "Operations": [remove_all]});
        assert_eq!(
            read(Kind::Patch, &body(&call)),
            all_out(&[Problem::PatchSchemas]),
            "{schemas}"
        );
        let group = json!({
            "schemas": if schemas == json!([GROUP_URN]) { json!([PATCH_URN]) } else { schemas },
            "displayName": "Tour Guides",
            "members": [],
        });
        assert_eq!(
            read(Kind::Replace, &body(&group)),
            guides(set(&[], true), &[Problem::Schemas]),
            "{group}"
        );
    }
    let twice =
        r#"{"schemas":["S"],"schemas":["S"],"Operations":[{"op":"remove","path":"members"}]}"#
            .replace('S', PATCH_URN);
    assert_eq!(
        read(Kind::Patch, twice.as_bytes()),
        all_out(&[Problem::PatchSchemas])
    );
    assert_eq!(patch(&json!([])), patched(&[], &[Problem::Operations]));
    assert_eq!(patch(&json!(null)), patched(&[], &[Problem::Operations]));
    assert_eq!(patch(&remove_all), all_out(&[Problem::Operations]));
    assert_eq!(
        patch(&json!("x")),
        unread(patched(&[], &[Problem::Operations]))
    );
    assert_eq!(
        patch(&json!(["x", remove_all])),
        unread(GroupCall {
            ops: vec![set(&[], false)],
            ..patched(&[], &[Problem::Operation])
        })
    );
    // Two lists. The values of the second one are looked at like those of the first.
    let twice = format!(
        r#"{{"schemas":["{PATCH_URN}"],"Operations":[{{"op":"add","path":"nickName","value":"\ud83d"}}],"operations":[{{"op":"remove","path":"members","value":[{{"value":"{A}"}}]}}]}}"#
    );
    assert_eq!(
        read(Kind::Patch, twice.as_bytes()),
        patched(&[remove(&[A])], &[Problem::Operations])
    );
}

/// A whole group in the body of a `PATCH`, as SCIM 1.1 has it, and values without a path that are
/// no object.
#[test]
fn attributes_in_a_place_that_is_not_read() {
    let old = json!({
        "schemas": [PATCH_URN],
        "displayName": "New",
        "members": [{"value": A}],
    });
    let call = read(Kind::Patch, &body(&old));
    assert_eq!(
        call,
        unread(GroupCall {
            display_name: Some("New".into()),
            ..patched(&[set(&[A], false)], &[Problem::Operations])
        })
    );
    for value in ["null", "1", "\"x\"", "[]"] {
        for op in ["add", "replace"] {
            assert_eq!(
                operation(&format!(r#"{{"op":"{op}","value":{value}}}"#)),
                unread(patched(&[], &[Problem::Value])),
                "{op} {value}"
            );
        }
    }
    assert_eq!(
        operation(r#"{"op":"replace"}"#),
        patched(&[], &[Problem::Value])
    );
    let call = patch(&json!([{"op": "replace", "value": [{"members": []}, {"displayName": "x"}]}]));
    assert_eq!(
        call,
        unread(GroupCall {
            display_name: Some("x".into()),
            ..patched(&[set(&[], false)], &[Problem::Value])
        })
    );
    for name in ["urn:scim:schemas:core:1.0", "Group", "group:"] {
        attributes_under_another_name_of_the_group(name);
    }
}

fn attributes_under_another_name_of_the_group(old_urn: &str) {
    let keys = format!(r#""{old_urn}":{{"members":[]}}"#);
    assert_eq!(
        put(&keys),
        unread(guides(set(&[], false), &[Problem::GroupUnread]))
    );
    let call = operation(&format!(r#"{{"op":"replace","value":{{{keys}}}}}"#));
    assert_eq!(
        call,
        unread(patched(&[set(&[], false)], &[Problem::GroupUnread]))
    );
    let call = operation(&format!(
        r#"{{"op":"replace","path":"{old_urn}","value":{{"members":[]}}}}"#
    ));
    assert_eq!(call, unread(patched(&[set(&[], false)], &[Problem::Path])));
}

#[test]
fn a_call_that_only_adds_takes_nobody_out() {
    let list = json!([{"value": A}]);
    for (operations, takes) in [
        (
            json!([{"op": "add", "path": "members", "value": list}]),
            false,
        ),
        (json!([{"op": "add", "value": {"members": list}}]), false),
        (json!([{"op": "add", "path": "x", "value": list}]), false),
        (json!([{"op": "add", "path": "members", "value": 1}]), true),
        (
            json!([{"op": "replace", "path": "members", "value": list}]),
            true,
        ),
        (
            json!([{"op": "remove", "path": "members", "value": list}]),
            true,
        ),
        (json!([{"op": "remove", "path": "members"}]), true),
        (json!([{"op": "add", "value": {"displayName": "x"}}]), true),
        (
            json!([{"op": "replace", "path": "externalId", "value": "x"}]),
            true,
        ),
        (json!([]), true),
    ] {
        assert_eq!(patch(&operations).takes_away(), takes, "{operations}");
    }
}

/// A removal is short when it names a few people, and does nothing else.
#[test]
fn a_short_removal_names_a_few_people() {
    let list = |n: usize| -> Vec<Value> {
        let id = |i| Uuid::from_u128(i as u128).to_string();
        (1..=n).map(|i| json!({"value": id(i)})).collect()
    };
    let removal = |n: usize| json!({"op": "remove", "path": "members", "value": list(n)});
    let add = |n: usize| json!({"op": "add", "path": "members", "value": list(n)});
    for (operations, short) in [
        (json!([removal(1)]), true),
        (json!([removal(100)]), true),
        (json!([removal(101)]), false),
        (json!([removal(60), removal(40)]), true),
        (json!([removal(60), removal(41)]), false),
        // Whoever is added may be on an earlier list that is still to be made.
        (json!([removal(1), add(1)]), false),
        (json!([add(1)]), false),
        (
            json!([{"op": "remove", "path": format!("members[value eq \"{A}\"]")}]),
            true,
        ),
        (json!([{"op": "remove", "path": "members"}]), false),
        (
            json!([{"op": "replace", "path": "members", "value": list(1)}]),
            false,
        ),
        (
            json!([removal(1), {"op": "replace", "path": "displayName", "value": "x"}]),
            false,
        ),
        (
            json!([removal(1), {"op": "replace", "path": "externalId", "value": "x"}]),
            false,
        ),
        (json!([removal(1), {"op": "add", "path": "members"}]), false),
        (
            json!([removal(1), {"op": "add", "path": "nickName", "value": "x"}]),
            true,
        ),
    ] {
        assert_eq!(patch(&operations).is_short_removal(), short, "{operations}");
    }
}

/// The status and the text of an answer never hold a value of the call.
#[test]
fn every_problem_has_an_answer() {
    for problem in [
        Problem::NotAnObject,
        Problem::PatchNotAnObject,
        Problem::Schemas,
        Problem::PatchSchemas,
        Problem::Operations,
        Problem::Operation,
        Problem::Path,
        Problem::NoTarget,
        Problem::Value,
        Problem::Beside,
        Problem::ReadOnly,
        Problem::GroupUnread,
        Problem::MembersUnread,
        Problem::GroupAsMember,
        Problem::UnknownMember,
        Problem::TooManyMembers,
        Problem::DisplayNameMissing,
        Problem::DisplayNameUnread,
        Problem::DisplayNameRemoved,
        Problem::ExternalIdUnread,
        Problem::ExternalIdRemoved,
    ] {
        assert!(!problem.detail().is_empty());
        assert_eq!(
            problem.scim_type().is_none(),
            problem == Problem::PatchNotAnObject,
            "{problem:?}"
        );
    }
}

/// The ids that the operations of `call` take out by name.
fn taken_out(call: &GroupCall) -> BTreeSet<Uuid> {
    call.ops
        .iter()
        .filter_map(|op| match op {
            Op::Remove(ids) => Some(ids),
            _ => None,
        })
        .flatten()
        .copied()
        .collect()
}

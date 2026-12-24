use proptest::prelude::*;
use serde_json::{json, Value};

use super::*;

const USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const ENTERPRISE: &str = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";

fn body(value: &Value) -> Vec<u8> {
    value.to_string().into_bytes()
}

fn patch(operations: &Value) -> UserCall {
    read(
        Kind::Patch,
        &body(&json!({"schemas": [PATCH_URN], "Operations": operations})),
    )
}

/// A `PUT` with these members beside `schemas`, `userName` and `externalId`, as JSON text, so that
/// a name can be there twice.
fn put(members: &str) -> UserCall {
    read(
        Kind::Replace,
        format!(r#"{{"schemas":["{USER}"],"userName":"bjensen","externalId":"701984",{members}}}"#)
            .as_bytes(),
    )
}

fn call(active: &[bool], problems: &[Problem]) -> UserCall {
    UserCall {
        external_id: Some("701984".into()),
        user_name: Some("bjensen".into()),
        active: active.to_vec(),
        problems: problems.to_vec(),
    }
}

fn patched(active: &[bool], problems: &[Problem]) -> UserCall {
    UserCall {
        active: active.to_vec(),
        problems: problems.to_vec(),
        ..UserCall::default()
    }
}

#[test]
fn the_user_of_the_rfc_is_read_and_every_other_field_is_dropped() {
    // RFC 7643 section 8.2, with roles and the like as in section 4.1.2.
    let user = json!({
        "schemas": [USER, ENTERPRISE],
        "id": "2819c223-7f76-453a-919d-413861904646",
        "externalId": "701984",
        "userName": "bjensen@example.com",
        "name": {"formatted": "Ms. Barbara J Jensen, III", "familyName": "Jensen"},
        "emails": [{"value": "bjensen@example.com", "type": "work", "primary": true}],
        "active": true,
        "password": "x",
        "groups": [{"value": "e9e30dba-f08f-4109-8486-d5c6a331660a", "display": "Tour Guides"}],
        "roles": [{"value": "admin", "active": false}],
        "entitlements": [{"value": "everything"}],
        "x509Certificates": [{"value": "x"}],
        ENTERPRISE: {"employeeNumber": "701984", "active": false},
        "meta": {"resourceType": "User", "version": "x"},
    });
    for kind in [Kind::Create, Kind::Replace] {
        assert_eq!(
            read(kind, &body(&user)),
            UserCall {
                external_id: Some("701984".into()),
                user_name: Some("bjensen@example.com".into()),
                active: vec![true],
                problems: vec![],
            }
        );
    }
}

#[test]
fn the_struct_maps_one_to_one_to_the_calls_of_the_store() {
    let read = UserCall {
        external_id: Some("e".into()),
        user_name: Some("u".into()),
        active: vec![false, true],
        problems: vec![Problem::Path],
    };
    assert_eq!(
        read.to_new(),
        NewAccount {
            external_id: "e".into(),
            user_name: Some("u".into()),
            active: false,
            refused: true,
            seen_last_change: None,
        }
    );
    for atomic in [false, true] {
        assert_eq!(
            read.to_update(atomic),
            AccountUpdate {
                external_id: Some("e".into()),
                user_name: Some("u".into()),
                active: vec![false, true],
                refused: true,
                atomic,
                seen_last_change: None,
            }
        );
    }
    assert_eq!(
        UserCall::default().to_new(),
        NewAccount {
            external_id: String::new(),
            user_name: None,
            active: true,
            refused: false,
            seen_last_change: None,
        }
    );
}

#[test]
fn active_is_a_boolean_or_its_word_and_nothing_else() {
    for (value, active) in [
        ("true", true),
        ("false", false),
        (r#""true""#, true),
        (r#""True""#, true),
        (r#""TRUE""#, true),
        (r#""false""#, false),
        (r#""False""#, false),
        (r#""FALSE""#, false),
    ] {
        assert_eq!(
            put(&format!(r#""active":{value}"#)),
            call(&[active], &[]),
            "{value}"
        );
        let op = format!(
            r#"{{"schemas":["{PATCH_URN}"],"Operations":[{{"op":"replace","path":"active","value":{value}}}]}}"#
        );
        assert_eq!(
            read(Kind::Patch, op.as_bytes()),
            patched(&[active], &[]),
            "{value}"
        );
    }
    for value in [
        "null",
        "0",
        "1",
        r#""no""#,
        r#""yes""#,
        r#""""#,
        r#"" false""#,
        r#""0""#,
        "[]",
        "{}",
        "1.5",
        "[true]",
        r#"{"value":true}"#,
        r#"{"active":"True"}"#,
        // A `false` that says something else.
        r#"{"primary":false}"#,
        r#"[{"type":"False","display":"false"}]"#,
    ] {
        assert_eq!(
            put(&format!(r#""active":{value}"#)),
            call(&[], &[Problem::ActiveUnread]),
            "{value}"
        );
        let op = format!(
            r#"{{"schemas":["{PATCH_URN}"],"Operations":[{{"op":"replace","path":"active","value":{value}}}]}}"#
        );
        assert_eq!(
            read(Kind::Patch, op.as_bytes()),
            patched(&[], &[Problem::ActiveUnread]),
            "{value}"
        );
    }
    assert_eq!(put(r#""title":"x""#), call(&[], &[]));
}

#[test]
fn a_name_is_read_in_any_case_and_with_the_urn_as_a_field_and_as_a_path() {
    for name in [
        "active",
        "Active",
        "ACTIVE",
        "urn:ietf:params:scim:schemas:core:2.0:User:active",
        "URN:IETF:PARAMS:SCIM:SCHEMAS:CORE:2.0:USER:ACTIVE",
    ] {
        assert_eq!(
            put(&format!(r#""{name}":false"#)),
            call(&[false], &[]),
            "{name}"
        );
        for op in [
            json!({"op": "replace", "path": name, "value": false}),
            json!({"op": "Replace", "path": name, "value": "False"}),
            json!({"op": "add", "path": name, "value": false}),
            json!({"OP": "ADD", "PATH": name, "VALUE": false}),
            json!({"op": "replace", "value": {name: false}}),
            json!({"op": "replace", "path": null, "value": {name: "false"}}),
            json!({"op": "add", "value": {name: false, "title": "x"}}),
            json!({"op": "replace", "path": USER, "value": {name: false}}),
        ] {
            assert_eq!(patch(&json!([op])), patched(&[false], &[]), "{op}");
        }
    }
    assert_eq!(
        put(&format!(r#""{USER}":{{"active":false}}"#)),
        call(&[false], &[])
    );
}

#[test]
fn active_twice_in_one_object() {
    for (members, active, problems) in [
        (r#""active":true,"active":true"#, true, &[][..]),
        (r#""active":true,"active":false"#, false, &[]),
        (r#""active":false,"active":true"#, false, &[]),
        (r#""active":true,"Active":"False""#, false, &[]),
        (
            r#""active":"no","active":false"#,
            false,
            &[Problem::ActiveUnread],
        ),
        (
            r#""active":false,"active":null"#,
            false,
            &[Problem::ActiveUnread],
        ),
        (
            r#""active":true,"active":0"#,
            true,
            &[Problem::ActiveUnread],
        ),
        (
            r#""active":false,"active.value":true"#,
            false,
            &[Problem::ActiveUnread],
        ),
    ] {
        assert_eq!(put(members), call(&[active], problems), "{members}");
        let op = format!(
            r#"{{"schemas":["{PATCH_URN}"],"Operations":[{{"op":"replace","value":{{{members}}}}}]}}"#
        );
        assert_eq!(
            read(Kind::Patch, op.as_bytes()),
            patched(&[active], problems),
            "{members}"
        );
    }
}

#[test]
fn the_operations_of_a_patch_keep_their_order() {
    assert_eq!(
        patch(&json!([
            {"op": "replace", "path": "active", "value": false},
            {"op": "replace", "value": {"active": true}},
        ])),
        patched(&[false, true], &[])
    );
    assert_eq!(
        patch(&json!([
            {"op": "replace", "path": "userName", "value": "a"},
            {"op": "add", "path": "externalId", "value": "e"},
            {"op": "replace", "path": "active", "value": true},
            {"op": "replace", "path": "userName", "value": "b"},
            {"op": "replace", "path": "active", "value": "False"},
        ])),
        UserCall {
            external_id: Some("e".into()),
            user_name: Some("b".into()),
            active: vec![true, false],
            problems: vec![],
        }
    );
}

#[test]
fn what_attenuo_does_not_keep_is_ignored_in_a_patch() {
    for op in [
        json!({"op": "replace", "path": "title", "value": "x"}),
        json!({"op": "replace", "path": "name.familyName", "value": "x"}),
        json!({"op": "add", "path": "roles", "value": [{"value": "admin"}]}),
        json!({"op": "remove", "path": "roles[value eq \"admin\"]"}),
        json!({"op": "remove", "path": "groups"}),
        json!({"op": "replace", "path": "password", "value": "x"}),
        json!({"op": "replace", "path": "emails[type eq \"work\"].value", "value": "x"}),
        json!({"op": "replace", "path": format!("{ENTERPRISE}:department"), "value": "x"}),
        json!({"op": "replace", "path": "title", "value": {"active": false}}),
        json!({"op": "replace", "value": {"id": "x", "roles": [], "meta": {}, "schemas": [USER]}}),
    ] {
        assert_eq!(patch(&json!([op])), patched(&[], &[]), "{op}");
    }
}

#[test]
fn a_patch_that_cannot_be_read_as_a_whole_is_refused() {
    for (op, problem) in [
        (
            json!({"op": "remove", "path": "active"}),
            Problem::ActiveRemoved,
        ),
        (
            json!({"op": "remove", "path": "ACTIVE", "value": false}),
            Problem::ActiveRemoved,
        ),
        (
            json!({"op": "remove", "path": "active[value eq \"x\"]"}),
            Problem::ActiveUnread,
        ),
        (
            json!({"op": "replace", "path": "active[value eq \"x\"]", "value": true}),
            Problem::ActiveUnread,
        ),
        (
            json!({"op": "replace", "path": "active.value", "value": true}),
            Problem::ActiveUnread,
        ),
        (
            json!({"op": "remove", "path": "User.active", "value": false}),
            Problem::ActiveUnread,
        ),
        (
            json!({"op": "replace", "value": {"active.value": true}}),
            Problem::ActiveUnread,
        ),
        (
            json!({"op": "replace", "path": "User.userName", "value": "x"}),
            Problem::UserNameUnread,
        ),
        (
            json!({"op": "replace", "value": {"user:externalId": "x"}}),
            Problem::ExternalIdUnread,
        ),
        (
            json!({"op": "replace", "path": "active"}),
            Problem::ActiveUnread,
        ),
        (json!({"op": "remove"}), Problem::NoTarget),
        (json!({"op": "remove", "path": null}), Problem::NoTarget),
        (json!({"op": "remove", "path": USER}), Problem::NoTarget),
        (
            json!({"op": "remove", "path": "userName"}),
            Problem::UserNameRemoved,
        ),
        (
            json!({"op": "replace", "path": "userName", "value": null}),
            Problem::UserNameRemoved,
        ),
        (
            json!({"op": "replace", "path": "userName", "value": 1}),
            Problem::UserNameUnread,
        ),
        (
            json!({"op": "replace", "path": "userName"}),
            Problem::UserNameUnread,
        ),
        (
            json!({"op": "replace", "path": "userName.x", "value": "a"}),
            Problem::UserNameUnread,
        ),
        (
            json!({"op": "remove", "path": "externalId"}),
            Problem::ExternalIdRemoved,
        ),
        (
            json!({"op": "replace", "value": {"externalId": null}}),
            Problem::ExternalIdRemoved,
        ),
        (
            json!({"op": "replace", "path": "externalId", "value": ["e"]}),
            Problem::ExternalIdUnread,
        ),
        (
            json!({"op": "replace", "path": "id", "value": "x"}),
            Problem::ReadOnly,
        ),
        (
            json!({"op": "replace", "path": "meta.created", "value": "x"}),
            Problem::ReadOnly,
        ),
        (json!({"op": "remove", "path": "id"}), Problem::ReadOnly),
        (
            json!({"op": "replace", "path": "", "value": "x"}),
            Problem::Path,
        ),
        (
            json!({"op": "replace", "path": "a b", "value": "x"}),
            Problem::Path,
        ),
        (
            json!({"op": "replace", "path": 1, "value": "x"}),
            Problem::Path,
        ),
        (json!({"op": "remove", "path": "emails["}), Problem::Path),
        (json!({"op": "replace"}), Problem::Value),
        (json!({"op": "replace", "value": "x"}), Problem::Value),
        (json!({"op": "replace", "path": USER}), Problem::Value),
        (
            json!({"op": "replace", "path": "User", "value": {"active": true}}),
            Problem::Path,
        ),
        (
            json!({"op": "remove", "path": "User", "value": {"active": false}}),
            Problem::Path,
        ),
        (
            json!({"op": "set", "path": "title", "value": "x"}),
            Problem::Operation,
        ),
        (json!({"path": "title", "value": "x"}), Problem::Operation),
        (json!({}), Problem::Operation),
        (json!("replace"), Problem::Operation),
    ] {
        assert_eq!(patch(&json!([op])), patched(&[], &[problem]), "{op}");
    }
    assert_eq!(patch(&json!([])), patched(&[], &[Problem::Operations]));
    assert_eq!(patch(&json!("x")), patched(&[], &[Problem::Operations]));
    assert_eq!(patch(&json!(null)), patched(&[], &[Problem::Operations]));
    assert_eq!(
        patch(&json!([
            {"op": "replace", "path": "externalId", "value": "a"},
            {"op": "replace", "path": "externalId", "value": "b"},
        ]))
        .problems,
        [Problem::ExternalIdUnread]
    );
}

/// The body of a `PATCH` with one operation, as JSON text.
fn one(operation: &str) -> UserCall {
    let text = format!(r#"{{"schemas":["{PATCH_URN}"],"Operations":[{operation}]}}"#);
    read(Kind::Patch, text.as_bytes())
}

/// A `false` inside a list or an object under `active`: a problem, and the `false` is kept. The
/// same in every place where `active` can stand.
#[test]
fn a_false_inside_the_value_of_active_is_kept_and_refused() {
    let wrap =
        |open: &str, n: usize, close: &str| format!("{}false{}", open.repeat(n), close.repeat(n));
    let levels = usize::from(ACTIVE_LEVELS);
    let urn = format!(r#"{{"{USER}":{{"active":false}}}}"#);
    for (value, off) in [
        ("[false]", true),
        (r#"["FALSE"]"#, true),
        ("[true,false]", true),
        (r#"{"active":false}"#, true),
        (r#"{"ACTIVE":"False"}"#, true),
        (r#"{"User.active":false}"#, true),
        (r#"{"value":false}"#, true),
        (r#"{"Value":"false","primary":true}"#, true),
        (r#"{"value":true,"value":false}"#, true),
        (r#"[{"value":"False"}]"#, true),
        (r#"[{"value":[{"active":["False"]}]}]"#, true),
        (&urn, true),
        // What is beside it is skipped, whatever it is.
        (r#"[{"value":"False","x":1e999,"y":"\ud83d"}]"#, true),
        // Also when it is a value of `active` itself, or the name of a member.
        (r#"["\ud83d",false]"#, true),
        (r#"[1e999,"False",{"\udc00":1e999}]"#, true),
        (
            r#"{"\ud83d":["\ud83d"],"value":false,"active":"\ude00"}"#,
            true,
        ),
        (r#"{"active":[{"\ud83d":0,"value":"false"},-1e999]}"#, true),
        (r#"["\ud83d"]"#, false),
        (r#"{"\ud83d":false,"value":1e999}"#, false),
        (&wrap("[", levels, "]"), true),
        (&wrap(r#"{"value":"#, levels, "}"), true),
        // Too deep to be looked at, and still never a success.
        (&wrap("[", levels + 1, "]"), false),
        (&wrap("[", 300, "]"), false),
        (&wrap(r#"{"active":"#, 300, "}"), false),
    ] {
        let alone: &[bool] = if off { &[false] } else { &[] };
        for name in ["active", "Active", "active.value", "User.active"] {
            let member = format!(r#""{name}":{value}"#);
            let unread = [Problem::ActiveUnread];
            assert_eq!(put(&member), call(alone, &unread), "{member}");
            // Beside a value that can be read: a `true` does not win, a `false` is not lost.
            for on in [true, false] {
                assert_eq!(
                    put(&format!(r#""active":{on},{member}"#)),
                    call(&[on && !off], &unread),
                    "{member}"
                );
            }
            for (operation, problem) in [
                (
                    format!(r#"{{"op":"replace","path":"{name}","value":{value}}}"#),
                    Problem::ActiveUnread,
                ),
                (
                    format!(r#"{{"value":{value},"path":"{name}","op":"Add"}}"#),
                    Problem::ActiveUnread,
                ),
                (
                    format!(r#"{{"op":"add","value":{{{member}}}}}"#),
                    Problem::ActiveUnread,
                ),
                (
                    format!(r#"{{"op":"add","value":[{{{member}}}]}}"#),
                    Problem::Value,
                ),
                (
                    format!(r#"{{"op":"set","path":"{name}","value":{value}}}"#),
                    Problem::Operation,
                ),
                (
                    format!(r#"{{"op":"add","path":["{name}"],"value":{value}}}"#),
                    Problem::Path,
                ),
            ] {
                assert_eq!(one(&operation), patched(alone, &[problem]), "{operation}");
            }
            let remove = one(&format!(
                r#"{{"op":"remove","path":"{name}","value":{value}}}"#
            ));
            assert!(remove.active.is_empty() && remove.problems.len() == 1);
            // The same under the URN of another version, and as SCIM 1.1 sent a change.
            let old = format!(r#""urn:scim:schemas:core:1.0":{{{member}}}"#);
            assert_eq!(put(&old), call(alone, &[Problem::UserUnread]), "{old}");
            let old = format!(r#"{{"schemas":["{PATCH_URN}"],{member}}}"#);
            assert_eq!(
                read(Kind::Patch, old.as_bytes()),
                patched(alone, &[Problem::Operations]),
                "{old}"
            );
        }
    }
}

/// What cannot be read under `active` is a problem, and loses no `false` beside it, wherever that
/// stands. No provider is known to send this.
#[test]
fn an_active_that_cannot_be_read_loses_no_false_beside_it() {
    let hard = hard_values();
    let unread = [Problem::ActiveUnread];
    for value in &hard {
        let shown = String::from_utf8_lossy(&value[..value.len().min(40)]).into_owned();
        for name in ["active", "active.value", "User.active"] {
            let bad = [format!(r#""{name}":"#).as_bytes(), value].concat();
            for (other, off) in [
                (&b"\"active\":false"[..], &[false][..]),
                (b"\"User.active\":[\"False\"]", &[false]),
                (b"\"active\":true", &[true]),
                (b"\"title\":\"x\"", &[]),
            ] {
                for (a, b) in [(&bad[..], other), (other, &bad[..])] {
                    let head = format!(
                        r#"{{"schemas":["{USER}"],"userName":"bjensen","externalId":"701984","#
                    );
                    let whole = [head.as_bytes(), a, b",", b, b"}"].concat();
                    for kind in [Kind::Create, Kind::Replace] {
                        assert_eq!(read(kind, &whole), call(off, &unread), "{name} {shown}");
                    }
                    let head = format!(
                        r#"{{"schemas":["{PATCH_URN}"],"Operations":[{{"op":"add","value":{{"#
                    );
                    let body = [head.as_bytes(), a, b",", b, b"}}]}"].concat();
                    assert_eq!(read(Kind::Patch, &body), patched(off, &unread), "{shown}");
                }
            }
            // As an operation beside one that blocks, and with a value that is a list of both.
            let off = r#"{"op":"replace","path":"active","value":false}"#;
            let path = format!(r#"","path":"{name}"}}"#);
            for list in [
                [
                    off.as_bytes(),
                    br#",{"value":"#,
                    value,
                    br#","op":"add"#,
                    path.as_bytes(),
                ]
                .concat(),
                [
                    br#"{"value":[false,"#,
                    &value[..],
                    br#"],"op":"add"#,
                    path.as_bytes(),
                ]
                .concat(),
            ] {
                let head = format!(r#"{{"schemas":["{PATCH_URN}"],"Operations":["#);
                let body = [head.as_bytes(), &list, b"]}"].concat();
                assert_eq!(
                    read(Kind::Patch, &body),
                    patched(&[false], &unread),
                    "{shown}"
                );
            }
        }
    }
}

/// Attributes of the user beside `op`, `path` and `value`: nothing reads an operation so, and it
/// can stand beside one that is right.
#[test]
fn attributes_beside_the_value_are_refused_and_their_false_is_kept() {
    let old = "urn:scim:schemas:core:1.0";
    // The operation without them, and what else is wrong with it.
    let operations = [
        (r#""op":"replace","path":"title","value":"x""#, None),
        (r#""value":"x","op":"add","path":"name.givenName""#, None),
        (r#""op":"replace","value":{"title":"x"}"#, None),
        (r#""op":"remove","path":"title""#, None),
        (r#""op":"replace""#, Some(Problem::Value)),
        (r#""op":"remove""#, Some(Problem::NoTarget)),
        (
            r#""op":"set","path":"title","value":"x""#,
            Some(Problem::Operation),
        ),
        (r#""op":"add","path":"","value":"x""#, Some(Problem::Path)),
    ];
    for (beside, off) in [
        (r#""active":false"#.to_owned(), true),
        (r#""ACTIVE":"False""#.to_owned(), true),
        (r#""active":[1e999,{"value":false}]"#.to_owned(), true),
        (r#""User.active":false"#.to_owned(), true),
        (r#""User":{"active":false}"#.to_owned(), true),
        (format!(r#""{USER}":{{"active":"false"}}"#), true),
        (format!(r#""{USER}:active":false"#), true),
        (
            format!(r#""{old}":[{{"active":false,"userName":"\ud83d"}}]"#),
            true,
        ),
        (r#""active":true,"active":false"#.to_owned(), true),
        // A `true` there gives nothing.
        (r#""active":true"#.to_owned(), false),
        (format!(r#""{USER}":{{"active":true}}"#), false),
        // The other attributes that are kept. They need not be readable.
        (r#""userName":"x""#.to_owned(), false),
        (r#""userName":"\ud83d""#.to_owned(), false),
        (r#""externalId":1e999"#.to_owned(), false),
    ] {
        let active: &[bool] = if off { &[false] } else { &[] };
        for (operation, other) in operations {
            let problems: Vec<Problem> = [Problem::Beside].into_iter().chain(other).collect();
            for text in [
                format!("{{{operation},{beside}}}"),
                format!("{{{beside},{operation}}}"),
            ] {
                assert_eq!(one(&text), patched(active, &problems), "{text}");
            }
        }
    }
    // What the operation itself says is read as before, and the call is refused.
    for (operation, active) in [
        (
            r#""op":"add","path":"active","value":true,"active":false"#,
            &[false, true][..],
        ),
        (
            r#""op":"add","path":"active","value":false,"active":true"#,
            &[false],
        ),
        (
            r#""op":"add","path":"active","value":false,"userName":"\ud83d""#,
            &[false],
        ),
    ] {
        let read = one(&format!("{{{operation}}}"));
        assert_eq!(read, patched(active, &[Problem::Beside]), "{operation}");
        assert!(read.takes_away());
    }
    // Any other member is dropped, whatever it holds.
    let operation = r#"{"op":"add","path":"active","value":true,"id":1e999,"x":{"active":false}}"#;
    assert_eq!(one(operation), patched(&[true], &[]));
}

/// A text that cannot be read where an object with attributes is read is a wrong value, and one
/// under a path of a kept text refuses the whole body, as it does in a field.
#[test]
fn a_text_that_cannot_be_read_as_the_value_of_an_operation() {
    let off = r#"{"op":"replace","path":"active","value":false}"#;
    for (value, active) in [
        (r#""\ud83d""#, &[false][..]),
        (r#"["\ud83d",1e999]"#, &[false]),
        (r#"["\ud83d",{"active":false}]"#, &[false, false]),
    ] {
        for path in ["null".to_owned(), format!("{USER:?}")] {
            let set = format!(r#"{off},{{"op":"add","path":{path},"value":{value}}}"#);
            assert_eq!(one(&set), patched(active, &[Problem::Value]), "{set}");
        }
    }
    let name = |value: &str| {
        one(&format!(
            r#"{off},{{"op":"add","path":"userName","value":{value}}}"#
        ))
    };
    let refused = patched(&[], &[Problem::PatchNotAnObject]);
    assert_eq!(name(r#""\ud83d""#), refused);
    let unread = patched(&[false], &[Problem::UserNameUnread]);
    assert_eq!(name(r#"["\ud83d"]"#), unread);
    assert_eq!(name("1e999"), unread);
}

/// `active` under a name in a form that is not read, `User.active` for example: a problem, and a
/// `false` is kept.
#[test]
fn a_false_under_a_name_of_active_that_is_not_read_is_kept_and_refused() {
    for name in [
        "User.active",
        "user.ACTIVE",
        "USER:active",
        "/User/active",
        "active.value",
        "active[value eq true]",
        " active",
        "active:",
        "urn:scim:schemas:core:1.0:active",
    ] {
        for (value, off) in [("false", true), (r#""False""#, true), ("true", false)] {
            let active: &[bool] = if off { &[false] } else { &[] };
            let member = format!(r#""{name}":{value}"#);
            assert_eq!(
                put(&member),
                call(active, &[Problem::ActiveUnread]),
                "{member}"
            );
            for operation in [
                format!(r#"{{"op":"replace","path":"{name}","value":{value}}}"#),
                format!(r#"{{"op":"replace","value":{{{member}}}}}"#),
            ] {
                assert_eq!(
                    one(&operation),
                    patched(active, &[Problem::ActiveUnread]),
                    "{operation}"
                );
            }
        }
    }
}

/// A `false` that can be read is kept, whatever is wrong around it.
#[test]
fn a_false_beside_a_mistake_is_kept() {
    let off = json!({"op": "replace", "path": "active", "value": false});
    for (operations, problem) in [
        (json!([off, {"op": "remove"}]), Problem::NoTarget),
        (
            json!([{"op": "remove", "path": "active"}, off]),
            Problem::ActiveRemoved,
        ),
        (json!([1, off]), Problem::Operation),
        // One operation in the place of a list.
        (off.clone(), Problem::Operations),
        // An operation without an `op`, or with one that is not known.
        (
            json!([{"path": "active", "value": false}]),
            Problem::Operation,
        ),
        (
            json!([{"op": "set", "path": "active", "value": "False"}]),
            Problem::Operation,
        ),
        (
            json!([{"op": "set", "value": {"active": false}}]),
            Problem::Operation,
        ),
        // A list in the place of an object.
        (
            json!([{"op": "replace", "value": [{"title": "x"}, {"active": false}]}]),
            Problem::Value,
        ),
    ] {
        assert_eq!(
            patch(&operations),
            patched(&[false], &[problem]),
            "{operations}"
        );
    }
    // A `true` in such a place lifts nothing.
    for operations in [
        json!([{"path": "active", "value": true}]),
        json!([{"op": "set", "value": {"active": true}}]),
        json!([{"op": "replace", "value": [{"active": true}]}]),
    ] {
        assert!(patch(&operations).active.is_empty(), "{operations}");
    }
    let raw = |text: &str| read(Kind::Patch, text.as_bytes());
    // A member of an operation twice, `Operations` twice, the form of SCIM 1.1.
    for (text, problem) in [
        (
            r#"{"schemas":["S"],"Operations":[{"op":"replace","path":"active","value":true,"value":false}]}"#,
            Problem::Operation,
        ),
        (
            r#"{"schemas":["S"],"Operations":[{"op":"replace","path":"title","path":"active","value":false}]}"#,
            Problem::Operation,
        ),
        (
            r#"{"schemas":["S"],"Operations":[{"op":"replace","op":"remove","path":"active","value":false}]}"#,
            Problem::Operation,
        ),
        (
            r#"{"schemas":["S"],"Operations":[{"op":"replace","path":"active","value":false}],"operations":[]}"#,
            Problem::Operations,
        ),
        (r#"{"schemas":["S"],"active":false}"#, Problem::Operations),
    ] {
        let text = text.replace("\"S\"", &format!("\"{PATCH_URN}\""));
        assert_eq!(raw(&text), patched(&[false], &[problem]), "{text}");
    }
}

/// authentik 2026.11.1 leaves `schemas` out of the `PATCH` that renames a group, and one rule holds
/// for people and groups. The method says what the body is. One that is there and names something
/// else is refused, and what it takes away still counts.
#[test]
fn a_patch_may_leave_out_its_schemas() {
    let off = json!([{"op": "replace", "path": "active", "value": false}]);
    let read = |value: Value| read(Kind::Patch, &body(&value));
    assert_eq!(
        read(json!({"Operations": off.clone()})),
        patched(&[false], &[])
    );
    for schemas in [json!(null), json!([]), json!(PATCH_URN), json!([USER])] {
        assert_eq!(
            read(json!({"schemas": schemas, "Operations": off.clone()})),
            patched(&[false], &[Problem::PatchSchemas]),
            "{schemas}"
        );
    }
    let twice = r#"{"schemas":["S"],"schemas":["S"],"Operations":[]}"#.replace('S', PATCH_URN);
    let twice = super::read(Kind::Patch, twice.as_bytes());
    assert!(twice.problems.contains(&Problem::PatchSchemas), "{twice:?}");
}

#[test]
fn what_a_whole_user_must_hold() {
    let read = |kind, value: Value| read(kind, &body(&value)).problems;
    let both = [Kind::Create, Kind::Replace];
    for kind in both {
        assert_eq!(
            read(kind, json!({"schemas": [USER], "externalId": "e"})),
            [Problem::UserNameMissing]
        );
        assert_eq!(
            read(
                kind,
                json!({"schemas": [USER], "externalId": "e", "userName": null})
            ),
            [Problem::UserNameMissing]
        );
        assert_eq!(
            read(
                kind,
                json!({"schemas": [USER], "externalId": "e", "userName": 7})
            ),
            [Problem::UserNameUnread]
        );
        assert_eq!(
            read(
                kind,
                json!({"schemas": [USER], "externalId": 7, "userName": "u"})
            ),
            [Problem::ExternalIdUnread]
        );
        for schemas in [json!(null), json!([]), json!(USER), json!([ENTERPRISE])] {
            assert_eq!(
                read(
                    kind,
                    json!({"schemas": schemas, "externalId": "e", "userName": "u"})
                ),
                [Problem::Schemas]
            );
        }
        assert_eq!(
            read(kind, json!({"externalId": "e", "userName": "u"})),
            [Problem::Schemas]
        );
        assert_eq!(
            read(
                kind,
                json!({"schemas": [USER.to_uppercase()], "externalId": "e", "userName": "u"})
            ),
            []
        );
    }
    let bare = json!({"schemas": [USER], "userName": "u"});
    assert_eq!(
        read(Kind::Create, bare.clone()),
        [Problem::ExternalIdMissing]
    );
    // A replace names the person by the id in its path.
    assert_eq!(read(Kind::Replace, bare), []);
}

#[test]
fn two_names_or_two_ids_in_one_object_are_refused_and_the_same_one_twice_is_not() {
    for (members, problems) in [
        (r#""userName":"bjensen""#, &[][..]),
        (r#""USERNAME":"other""#, &[Problem::UserNameUnread]),
        (r#""userName":null"#, &[Problem::UserNameUnread]),
        (r#""externalId":"701984""#, &[]),
        (r#""externalid":"other""#, &[Problem::ExternalIdUnread]),
    ] {
        let read = put(&format!(r#"{members},"active":false"#));
        assert_eq!(read.problems, problems, "{members}");
        assert_eq!(read.active, [false], "{members}");
    }
}

#[test]
fn a_body_that_is_no_object_is_refused() {
    for text in [
        "",
        " ",
        "{",
        "[]",
        "null",
        "false",
        r#"{"active":false"#,
        r#"{"active":false}x"#,
        r#"{"active":false,}"#,
        r#"{"active":false,"x":1e}"#,
        r#"{"active":false,"x":[}"#,
        // Two byte order marks, or one that is not in front.
        "\u{feff}\u{feff}{}",
        "{\u{feff}}",
    ] {
        for (kind, problem) in [
            (Kind::Create, Problem::NotAnObject),
            (Kind::Replace, Problem::NotAnObject),
            (Kind::Patch, Problem::PatchNotAnObject),
        ] {
            assert_eq!(
                read(kind, text.as_bytes()),
                patched(&[], &[problem]),
                "{text}"
            );
        }
    }
    assert_eq!(
        read(Kind::Replace, b"{\"userName\":\"\xff\"}").problems,
        [Problem::NotAnObject]
    );
}

/// Values that `serde_json` does not read into a type, as text.
fn hard_values() -> Vec<Vec<u8>> {
    let deep = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n)).into_bytes();
    vec![
        b"1e999".to_vec(),
        b"-1e999".to_vec(),
        "9".repeat(5_000).into_bytes(),
        // A text cut inside an emoji, and the second half alone.
        br#""Jo \ud83d""#.to_vec(),
        br#""\ude00 Jo""#.to_vec(),
        br#"{"\ud83d":[1e999]}"#.to_vec(),
        // A text in another encoding.
        b"\"J\xf6rg\"".to_vec(),
        deep(126),
        deep(127),
        deep(128),
        deep(30_000),
        format!("{}1{}", r#"{"active":"#.repeat(5_000), "}".repeat(5_000)).into_bytes(),
    ]
}

/// A field that attenuo does not keep changes nothing, whatever its value is: what is beside it is
/// read, a `false` and a `true` alike.
#[test]
fn a_value_that_is_not_kept_is_skipped_whatever_it_is() {
    let joined = |parts: &[&[u8]]| parts.concat();
    for value in hard_values() {
        let shown = String::from_utf8_lossy(&value[..value.len().min(40)]).into_owned();
        for active in [false, true] {
            let on = format!(r#""active":{active}"#);
            // In front of `active` and behind it, as a field of the user and of an extension, and
            // for a field that only the server writes.
            for name in ["displayName", ENTERPRISE, "meta", "active2"] {
                let field = joined(&[format!(r#""{name}":"#).as_bytes(), &value]);
                for (a, b) in [(on.as_bytes(), &field[..]), (&field[..], on.as_bytes())] {
                    let head = format!(
                        r#"{{"schemas":["{USER}"],"userName":"bjensen","externalId":"701984","#
                    );
                    let body = joined(&[head.as_bytes(), a, b",", b, b"}"]);
                    for kind in [Kind::Create, Kind::Replace] {
                        assert_eq!(read(kind, &body), call(&[active], &[]), "{name} {shown}");
                    }
                    let head = format!(
                        r#"{{"schemas":["{PATCH_URN}"],"Operations":[{{"op":"add","value":{{"#
                    );
                    let body = joined(&[head.as_bytes(), a, b",", b, b"}}]}"]);
                    assert_eq!(
                        read(Kind::Patch, &body),
                        patched(&[active], &[]),
                        "{name} {shown}"
                    );
                }
            }
            // Operations of their own, with the path in front of the value and behind it.
            let on = format!(r#"{{"op":"replace","path":"active","value":{active}}}"#);
            for (before, behind) in [
                (r#"{"op":"replace","path":"displayName","value":"#, "}"),
                (r#"{"value":"#, r#","path":"name.givenName","op":"add"}"#),
                (r#"{"op":"remove","path":"emails","value":"#, "}"),
                (r#"{"op":"add","path":"nickName","value":1,"x":"#, "}"),
            ] {
                let other = joined(&[before.as_bytes(), &value, behind.as_bytes()]);
                for (a, b) in [(on.as_bytes(), &other[..]), (&other[..], on.as_bytes())] {
                    let head = format!(r#"{{"schemas":["{PATCH_URN}"],"Operations":["#);
                    let body = joined(&[head.as_bytes(), a, b",", b, b"]}"]);
                    assert_eq!(
                        read(Kind::Patch, &body),
                        patched(&[active], &[]),
                        "{before} {shown}"
                    );
                }
            }
        }
    }
}

/// What is read must be readable. A name, a path or a kept text that is not makes the body one that
/// is not JSON, and then nobody is blocked: the reference says so.
#[test]
fn a_kept_text_that_cannot_be_read_refuses_the_whole_body() {
    for member in [
        r#""userName":"Jo \ud83d""#,
        r#""externalId":"\ude00""#,
        r#""display\ud83d":"x""#,
        r#""active\ud83d":false"#,
        r#""urn:ietf:params:scim:schemas:core:2.0:User":{"userName":"\ud83d"}"#,
    ] {
        let body = format!(r#"{{"schemas":["{USER}"],{member},"active":false}}"#);
        for kind in [Kind::Create, Kind::Replace] {
            assert_eq!(
                read(kind, body.as_bytes()),
                patched(&[], &[Problem::NotAnObject]),
                "{member}"
            );
        }
    }
    let path = r#"{"op":"add","path":"a[b eq \"\ud83d\"]","value":1}"#;
    let body = format!(
        r#"{{"schemas":["{PATCH_URN}"],"Operations":[{path},{{"op":"replace","path":"active","value":false}}]}}"#
    );
    assert_eq!(
        read(Kind::Patch, body.as_bytes()),
        patched(&[], &[Problem::PatchNotAnObject])
    );
}

/// The deepest bodies of the size that the listener takes end in an answer, wherever they are deep:
/// what is skipped takes no stack, and what is read has a bound.
#[test]
fn the_deepest_bodies_do_not_use_up_the_stack() {
    let size = crate::scim::BODY_LIMIT;
    let user = format!(r#"{{"{USER}":"#);
    for (open, close) in [("[", "]"), (r#"{"a":"#, "}"), (user.as_str(), "}")] {
        for (before, behind) in [
            (String::new(), ""),
            (r#"{"active":"#.into(), "}"),
            (r#"{"x":"#.into(), "}"),
            (r#"{"schemas":"#.into(), "}"),
            (format!(r#"{{"{USER}":"#), "}"),
            (r#"{"Operations":"#.into(), "}"),
            (r#"{"Operations":["#.into(), "]}"),
            (r#"{"Operations":[{"op":"add","value":"#.into(), "}]}"),
            (
                r#"{"Operations":[{"op":"add","path":"active","value":"#.into(),
                "}]}",
            ),
            (r#"{"Operations":[{"op":"#.into(), "}]}"),
            (r#"{"Operations":[{"path":"#.into(), "}]}"),
        ] {
            let room = size - before.len() - behind.len();
            for closed in [true, false] {
                let n = room / (open.len() + if closed { close.len() } else { 0 });
                let mut body = format!("{before}{}", open.repeat(n));
                if closed {
                    body.push_str(&format!("{}{behind}", close.repeat(n)));
                }
                assert!(body.len() <= size);
                for kind in [Kind::Create, Kind::Replace, Kind::Patch] {
                    let read = read(kind, body.as_bytes());
                    assert!(
                        !read.problems.is_empty() && read.active.is_empty(),
                        "{before}"
                    );
                }
            }
        }
    }
    // The attributes of the user can be inside each other only so deep. A value of `active` has its
    // own bound, so it is read there as anywhere else.
    let nested = |n: usize, active: &str| {
        let body = format!(
            r#"{}{{"active":{active}}}{}"#,
            user.repeat(n),
            "}".repeat(n)
        );
        read(Kind::Replace, body.as_bytes())
    };
    for n in [100, 126] {
        assert_eq!(nested(n, "false").active, [false]);
        let read = nested(n, r#"[[[{"value":"False"}]]]"#);
        assert_eq!(read.active, [false]);
        assert!(read.problems.contains(&Problem::ActiveUnread));
    }
    for n in [127, 200] {
        assert_eq!(nested(n, "false").problems, [Problem::NotAnObject]);
    }
}

#[test]
fn one_byte_order_mark_in_front_is_skipped() {
    for (kind, body, read_as) in [
        (
            Kind::Replace,
            format!(
                "\u{feff}{{\"schemas\":[\"{USER}\"],\"userName\":\"bjensen\",\
                 \"externalId\":\"701984\",\"active\":false}}"
            ),
            call(&[false], &[]),
        ),
        (
            Kind::Patch,
            format!(
                "\u{feff}{{\"schemas\":[\"{PATCH_URN}\"],\"Operations\":\
                 [{{\"op\":\"replace\",\"path\":\"active\",\"value\":false}}]}}"
            ),
            patched(&[false], &[]),
        ),
    ] {
        assert_eq!(read(kind, body.as_bytes()), read_as);
    }
}

/// Attributes of the user behind its URN, in a form or a place that is not read: a problem, never
/// dropped in silence, and a `false` among them is kept.
#[test]
fn the_user_in_a_form_that_is_not_read_is_refused_and_its_false_is_kept() {
    let old = "urn:ietf:params:scim:schemas:core:1.0:User";
    let colon = format!("{USER}:");
    let space = format!("{USER} ");
    for (name, value, off) in [
        (USER, r#"[{"active":false}]"#, true),
        (USER, r#"[{"title":"x"},{"Active":"False"}]"#, true),
        (USER, r#"[{"active":true}]"#, false),
        (USER, "[]", false),
        (USER, "null", false),
        (USER, r#""x""#, false),
        (USER, "false", false),
        (&colon, r#"{"active":false}"#, true),
        (&space, r#"{"active":"false"}"#, true),
        (old, r#"{"active":false}"#, true),
        (old, r#"[{"active":false}]"#, true),
        ("urn:scim:schemas:core:1.0", r#"{"active":false}"#, true),
        (old, r#"{"active":true}"#, false),
        (old, r#"{"title":"x"}"#, false),
        ("User", r#"{"active":false}"#, true),
        ("user", r#"[{"active":"False"}]"#, true),
        ("User:", r#"{"User.active":false}"#, true),
        ("User", r#"{"active":true}"#, false),
        ("User", r#"{"title":"x"}"#, false),
        ("User", r#""x""#, false),
        // It is refused whatever is in it, so nothing in it has to be readable.
        (
            "User",
            r#"{"userName":"\ud83d","\ud83d":1,"active":false}"#,
            true,
        ),
        (old, r#"[1e999,"\ud83d",{"active":["\ud83d",false]}]"#, true),
    ] {
        let member = format!(r#""{name}":{value}"#);
        let alone: &[bool] = if off { &[false] } else { &[] };
        assert_eq!(
            put(&member),
            call(alone, &[Problem::UserUnread]),
            "{member}"
        );
        // Beside an `active: true` of the user, which must not win.
        let beside = put(&format!(r#""active":true,{member}"#));
        assert_eq!(beside, call(&[!off], &[Problem::UserUnread]), "{member}");
        // In an operation without a path, and inside the object of the right name.
        for text in [
            format!(r#"{{"op":"add","value":{{{member}}}}}"#),
            format!(r#"{{"op":"add","value":{{"{USER}":{{{member}}}}}}}"#),
            format!(r#"{{"op":"add","path":"{USER}","value":{{{member}}}}}"#),
        ] {
            let body = format!(r#"{{"schemas":["{PATCH_URN}"],"Operations":[{text}]}}"#);
            assert_eq!(
                read(Kind::Patch, body.as_bytes()),
                patched(alone, &[Problem::UserUnread]),
                "{text}"
            );
        }
        // As the path of an operation, the other forms are paths that are not read.
        if name != USER {
            let set = format!(r#"{{"op":"replace","path":"{name}","value":{value}}}"#);
            let remove = format!(r#"{{"op":"remove","path":"{name}","value":{value}}}"#);
            for (text, active) in [(set, alone), (remove, &[][..])] {
                let body = format!(r#"{{"schemas":["{PATCH_URN}"],"Operations":[{text}]}}"#);
                assert_eq!(
                    read(Kind::Patch, body.as_bytes()),
                    patched(active, &[Problem::Path]),
                    "{text}"
                );
            }
        }
    }
}

/// A path that is empty or no text names nothing, so the operation is refused. What it takes away
/// in one of its readings is taken away, as for an operation without a known `op`.
#[test]
fn a_path_that_cannot_be_read_keeps_the_false() {
    let user = json!({"active": false});
    for (path, value, off) in [
        (json!(""), user.clone(), true),
        (json!("  "), user.clone(), true),
        (json!(1), user.clone(), true),
        (json!(false), user.clone(), true),
        (json!({}), user.clone(), true),
        (json!([]), user.clone(), true),
        (json!(""), json!([user]), true),
        (json!(["active"]), json!(false), true),
        (json!(["ACTIVE"]), json!("False"), true),
        (json!(["title", "active"]), json!(false), true),
        (json!(["active"]), json!(true), false),
        (json!(""), json!({"active": true}), false),
        // Nothing says that this `false` is about access.
        (json!(""), json!(false), false),
        (json!(["title"]), json!(false), false),
    ] {
        let set = json!({"op": "replace", "path": path, "value": value});
        let active: &[bool] = if off { &[false] } else { &[] };
        assert_eq!(
            patch(&json!([set])),
            patched(active, &[Problem::Path]),
            "{set}"
        );
        let unknown = json!({"op": "set", "path": path, "value": value});
        assert_eq!(
            patch(&json!([unknown])),
            patched(active, &[Problem::Operation]),
            "{unknown}"
        );
        let remove = json!({"op": "remove", "path": path, "value": value});
        assert_eq!(
            patch(&json!([remove])),
            patched(&[], &[Problem::Path]),
            "{remove}"
        );
    }
}

#[test]
fn a_problem_has_the_scim_type_of_the_table() {
    for (problem, scim_type) in [
        (Problem::NotAnObject, Some("invalidSyntax")),
        (Problem::PatchNotAnObject, None),
        (Problem::Schemas, Some("invalidSyntax")),
        (Problem::PatchSchemas, Some("invalidValue")),
        (Problem::Path, Some("invalidPath")),
        (Problem::NoTarget, Some("noTarget")),
        (Problem::Beside, Some("invalidValue")),
        (Problem::ActiveUnread, Some("invalidValue")),
        (Problem::UserUnread, Some("invalidValue")),
        (Problem::ActiveRemoved, Some("mutability")),
        (Problem::UserNameRemoved, Some("mutability")),
        (Problem::ReadOnly, Some("mutability")),
    ] {
        assert_eq!(problem.scim_type(), scim_type, "{problem:?}");
        assert!(!problem.detail().is_empty());
    }
}

/// Any JSON value, as text, with names that matter among those of its objects.
fn any_json() -> impl Strategy<Value = String> {
    let leaf = prop_oneof![
        Just("null".to_owned()),
        Just("true".to_owned()),
        Just("false".to_owned()),
        Just(r#""False""#.to_owned()),
        Just(r#""no""#.to_owned()),
        any::<i32>().prop_map(|n| n.to_string()),
        "[a-z\\.\\[\\]:]{0,8}".prop_map(|s| Value::from(s).to_string()),
    ];
    leaf.prop_recursive(3, 24, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(|v| format!("[{}]", v.join(","))),
            members(inner).prop_map(|m| format!("{{{}}}", m.join(","))),
        ]
    })
}

/// A name, among them those that the reader looks for.
fn any_name() -> impl Strategy<Value = String> {
    prop_oneof![
        prop::sample::select(vec![
            "active",
            "Active",
            "active.value",
            "userName",
            "externalId",
            "schemas",
            "Operations",
            "op",
            "path",
            "value",
            "id",
            "meta",
            "roles",
            USER,
            ENTERPRISE,
        ])
        .prop_map(str::to_owned),
        "[a-zA-Z\\.]{0,8}",
    ]
}

fn members(value: impl Strategy<Value = String>) -> impl Strategy<Value = Vec<String>> {
    prop::collection::vec(
        (any_name(), value).prop_map(|(k, v)| format!("{}:{v}", Value::from(k))),
        0..5,
    )
}

/// A `false` that can be read as a value of `active`: alone, or inside lists and objects.
fn false_of_active() -> impl Strategy<Value = String> {
    let word = prop::sample::select(vec!["false", r#""false""#, r#""False""#, r#""FALSE""#]);
    let around = prop::sample::select(vec![
        ("[", "]"),
        ("[true,", ",null]"),
        (r#"["\ud83d",-1e999,"#, "]"),
        (r#"{"\ud83d":[],"active":"\udc00","value":"#, "}"),
        (r#"{"value":"#, "}"),
        (r#"{"type":"x","active":"#, r#","primary":true}"#),
    ]);
    let around = prop::collection::vec(around, 0..=usize::from(ACTIVE_LEVELS));
    (word, around).prop_map(|(word, around)| {
        around.iter().fold(word.to_owned(), |inner, (open, close)| {
            format!("{open}{inner}{close}")
        })
    })
}

/// `active` with a `false` that can be read.
fn readable_false() -> impl Strategy<Value = String> {
    (
        prop::sample::select(vec![
            "active",
            "Active",
            "ACTIVE",
            "urn:ietf:params:scim:schemas:core:2.0:User:active",
            "User.active",
            "active.value",
        ]),
        prop::option::of(prop::sample::select(vec![
            "User",
            "user:",
            "urn:scim:schemas:core:1.0",
        ])),
        false_of_active(),
    )
        .prop_map(|(name, user, value)| {
            let member = format!("{}:{value}", Value::from(name));
            match user {
                Some(user) => format!("{}:{{{member}}}", Value::from(user)),
                None => member,
            }
        })
}

/// A member that attenuo does not keep, with a value that `serde_json` does not read into a type.
/// Under a name of `active` it is refused, and loses nothing either.
fn hard_member() -> impl Strategy<Value = String> {
    (
        prop::sample::select(vec![
            "displayName",
            "roles",
            "meta",
            ENTERPRISE,
            "x",
            "active",
            "active.value",
            "User",
        ]),
        prop::sample::select(vec![
            "1e999".to_owned(),
            r#""\ud83d""#.to_owned(),
            r#"[{"a":"\udfff"}]"#.to_owned(),
            format!("{}{}", "[".repeat(300), "]".repeat(300)),
        ]),
    )
        .prop_map(|(name, value)| format!("{}:{value}", Value::from(name)))
}

/// `item` somewhere among `others`.
fn among(mut others: Vec<String>, item: String, at: prop::sample::Index) -> String {
    others.insert(at.index(others.len() + 1), item);
    others.join(",")
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Whatever else a body holds, a `false` for `active` that can be read is in the call that
    /// the store gets.
    #[test]
    fn a_readable_false_is_never_lost(
        mut others in members(any_json()),
        hard in prop::option::of(hard_member()),
        off in readable_false(),
        at in any::<prop::sample::Index>(),
        create in any::<bool>(),
    ) {
        others.extend(hard);
        let text = format!("{{{}}}", among(others, off, at));
        let kind = if create { Kind::Create } else { Kind::Replace };
        let read = read(kind, text.as_bytes());
        prop_assert!(read.to_update(false).active.contains(&false), "{text}");
        prop_assert!(!read.to_new().active, "{text}");
    }

    /// The same for one operation of a `PATCH`, among any others and any other members.
    #[test]
    fn a_readable_false_of_an_operation_is_never_lost(
        others in prop::collection::vec(any_json(), 0..4),
        beside in members(any_json()),
        mut in_value in members(any_json()),
        hard in prop::option::of(hard_member()),
        off in readable_false(),
        value in false_of_active(),
        op in prop::sample::select(vec!["add", "Replace", "remove", "x"]),
        path in any_name(),
        any in any_json(),
        form in 0..4_u8,
        at in any::<prop::sample::Index>(),
    ) {
        in_value.extend(hard);
        let operation = match form {
            0 => format!(r#"{{"op":"replace","path":"active","value":{value}}}"#),
            1 => format!(
                r#"{{"op":"Add","value":{value},"path":"urn:ietf:params:scim:schemas:core:2.0:User:Active"}}"#
            ),
            2 => format!(r#"{{"op":"replace","value":{{{}}}}}"#, among(in_value, off, at)),
            // Beside the `value`.
            _ => format!(
                r#"{{"op":"{op}","path":{},"value":{},{off}}}"#,
                Value::from(path),
                any
            ),
        };
        let operations = format!(r#""Operations":[{}]"#, among(others, operation, at));
        let text = format!("{{{}}}", among(beside, operations, at));
        let read = read(Kind::Patch, text.as_bytes());
        prop_assert!(read.to_update(true).active.contains(&false), "{text}");
    }

    /// A call that names `active` in a way that is not read, or gives it a value that is not, is
    /// never a success, and never says `true`. It can say `false`.
    #[test]
    fn an_active_that_is_not_read_is_never_a_success(
        name in prop::sample::select(vec!["active", "ACTIVE", "active.value", " active", "active[a eq 1]", "User.active"]),
        value in any_json(),
    ) {
        let plain = json(Place::Plain, value.as_bytes()).unwrap();
        prop_assume!(!["active", "ACTIVE"].contains(&name) || flag(&plain).is_none());
        let object = format!("{}:{value}", Value::from(name));
        let whole = format!(r#"{{"schemas":["{USER}"],"userName":"u","externalId":"e",{object}}}"#);
        let read_whole = read(Kind::Replace, whole.as_bytes());
        prop_assert!(!read_whole.active.contains(&true) && !read_whole.problems.is_empty(), "{whole}");
        for operation in [
            format!(r#"{{"op":"replace","value":{{{object}}}}}"#),
            format!(r#"{{"op":"replace","path":{},"value":{value}}}"#, Value::from(name)),
            format!(r#"{{"op":"remove","path":{}}}"#, Value::from(name)),
        ] {
            let text = format!(r#"{{"schemas":["{PATCH_URN}"],"Operations":[{operation}]}}"#);
            let read = read(Kind::Patch, text.as_bytes());
            prop_assert!(!read.active.contains(&true) && !read.problems.is_empty(), "{text}");
        }
    }

    /// Any JSON is taken apart as `serde_json` does it, with spaces and escapes in it.
    #[test]
    fn a_value_ends_where_it_ends(
        parts in prop::collection::vec(any_json(), 0..5),
        texts in prop::collection::vec(any::<String>(), 5),
        space in prop::sample::select(vec!["", " ", "\r\n\t"]),
    ) {
        // The texts are the names, and the values under `path`, where each one is kept.
        let members: Vec<String> = parts
            .iter()
            .zip(&texts)
            .map(|(value, name)| {
                let name = Value::from(format!("x{name}"));
                format!("{space}{name}{space}:{space}{value}{space}")
            })
            .collect();
        let list = texts.iter().map(|t| Value::from(t.as_str()).to_string()).collect::<Vec<_>>();
        let list = list.join(&format!("{space},{space}"));
        let text = format!(
            r#"{space}{{"Operations":[{{{}}},{{"path":[{list}],"op":"add"}}]}}{space}"#,
            members.join(",")
        );
        let Some(Json::Object(read)) = json(Place::Patch(None), text.as_bytes()) else {
            panic!("{text}");
        };
        let kept = |t: &String| Json::Text(t.clone());
        let last = Json::Object(vec![
            ("path".into(), Json::List(texts.iter().map(kept).collect())),
            ("op".into(), Json::Text("add".into())),
        ]);
        let names = texts.iter().take(parts.len());
        let first = names.map(|t| (format!("x{t}"), Json::Skipped)).collect();
        prop_assert_eq!(
            read,
            vec![("Operations".to_owned(), Json::List(vec![Json::Object(first), last]))]
        );
    }

    /// No bytes make the reader panic, and what is not a JSON object is a refused call.
    #[test]
    fn any_bytes_are_read(bytes in prop::collection::vec(any::<u8>(), 0..200), json in any_json()) {
        for kind in [Kind::Create, Kind::Replace, Kind::Patch] {
            let has_object = bytes.contains(&b'{');
            prop_assert!(has_object || !read(kind, &bytes).problems.is_empty());
            let _ = read(kind, json.as_bytes());
        }
    }
}

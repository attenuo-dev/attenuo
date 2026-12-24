//! The calls for groups, on both stores: what each answers, whom it signs out, what is stored of it,
//! and its records. `group_shape_tests` has the answers themselves.

use std::collections::BTreeSet;

use super::*;

pub(in super::super) const GROUP_CREATE: &str = "admin.console.groups.create";
pub(in super::super) const GROUP_CHANGE: &str = "admin.console.groups.change";
pub(in super::super) const GROUP_DELETE: &str = "admin.console.groups.delete";

// ---------------------------------------------------------------------------------------------
// The provider's side.
// ---------------------------------------------------------------------------------------------

/// A list of members in the form of the RFC's examples, with the parts that attenuo ignores.
pub(in super::super) fn list(ids: &[&str]) -> Value {
    ids.iter()
        .map(|id| json!({"value": id, "$ref": format!("../Users/{id}"), "display": "Someone"}))
        .collect()
}

/// The body of a create or a `PUT`.
pub(in super::super) fn group(name: &str, external_id: Option<&str>, members: &[&str]) -> Value {
    let mut body = json!({ "schemas": [GROUP_URN], "displayName": name, "members": list(members) });
    if let Some(external_id) = external_id {
        body["externalId"] = external_id.into();
    }
    body
}

/// The body of a `PATCH`.
pub(in super::super) fn patch(operations: &Value) -> Value {
    json!({ "schemas": [PATCH_URN], "Operations": operations })
}

impl Provider {
    pub(in super::super) async fn post_group(&self, body: &Value) -> Answer {
        self.text("POST", GROUPS, &body.to_string()).await
    }

    pub(in super::super) async fn put_group(&self, id: &str, body: &Value) -> Answer {
        self.text("PUT", &format!("{GROUPS}/{id}"), &body.to_string())
            .await
    }

    pub(in super::super) async fn patch_group(&self, id: &str, operations: &Value) -> Answer {
        let body = patch(operations).to_string();
        self.text("PATCH", &format!("{GROUPS}/{id}"), &body).await
    }

    pub(in super::super) async fn delete_group(&self, id: &str) -> Answer {
        self.text("DELETE", &format!("{GROUPS}/{id}"), "").await
    }

    pub(in super::super) async fn show_group(&self, id: &str) -> Answer {
        self.get(&format!("{GROUPS}/{id}")).await
    }

    /// `GET /Groups` with these query parameters.
    pub(in super::super) async fn list_groups(&self, query: &[(&str, &str)]) -> Answer {
        let mut url = reqwest::Url::parse("http://localhost").unwrap();
        url.query_pairs_mut().extend_pairs(query);
        self.get(&format!("{GROUPS}?{}", url.query().unwrap()))
            .await
    }

    /// A new group; its id.
    pub(in super::super) async fn made_group(
        &self,
        name: &str,
        external_id: Option<&str>,
        members: &[&str],
    ) -> String {
        let a = self.post_group(&group(name, external_id, members)).await;
        assert_eq!(a.status, 201, "{a:?}");
        a.id()
    }

    /// The ids of the members that the group shows.
    pub(in super::super) async fn members_of(&self, id: &str) -> BTreeSet<String> {
        members_in(&self.show_group(id).await)
    }
}

/// The ids of the members in an answer with a group.
pub(in super::super) fn members_in(a: &Answer) -> BTreeSet<String> {
    assert_eq!(a.status, 200, "{a:?}");
    let Some(members) = a.body.get("members") else {
        return BTreeSet::new();
    };
    let members = members.as_array().unwrap();
    assert!(!members.is_empty(), "no list instead of an empty one");
    members
        .iter()
        .map(|m| m["value"].as_str().unwrap().to_owned())
        .collect()
}

/// A group as an admin sees it.
pub(in super::super) async fn group_seen(h: &H, id: &str) -> Value {
    let all = admin_get(h, "/admin/console/groups?limit=1000").await;
    let groups = all["groups"].as_array().unwrap();
    let found = groups.iter().find(|g| g["id"] == id);
    found.unwrap_or_else(|| panic!("no group {id}")).clone()
}

pub(in super::super) fn group_digest(h: &H, id: &str) -> String {
    crate::scim::group_calls::records_digest(&h.idp.issuer, id)
}

/// The records of a group.
pub(in super::super) async fn group_trail(h: &H, id: &str) -> Vec<(String, String, String)> {
    records_by(h, &group_digest(h, id)).await
}

// ---------------------------------------------------------------------------------------------
// The people.
// ---------------------------------------------------------------------------------------------

/// People with an account and a session, each with a letter. `x` is blocked and has none.
pub(in super::super) struct Team {
    /// The letter, the `externalId`, the id of the account, and the session.
    people: Vec<(char, String, String, Option<String>)>,
}

impl Team {
    /// `letters` are the people, and `prefix` makes them other people than those of other tests
    /// on the server.
    pub(in super::super) async fn of(h: &H, p: &Provider, prefix: &str, letters: &str) -> Self {
        let mut people = Vec::new();
        for letter in letters.chars() {
            let external_id = format!("{prefix}-{letter}");
            let id = p.made(&external_id).await;
            if letter == 'x' {
                assert_eq!(p.set(&id, false).await.status, 200);
            }
            people.push((letter, external_id, id, None));
        }
        let mut team = Self { people };
        team.sign_in(h).await;
        team
    }

    pub(in super::super) fn id(&self, letter: char) -> &str {
        let found = self.people.iter().find(|p| p.0 == letter);
        &found
            .unwrap_or_else(|| panic!("nobody has the letter {letter}"))
            .2
    }

    pub(in super::super) fn ids(&self, letters: &str) -> Vec<&str> {
        letters.chars().map(|l| self.id(l)).collect()
    }

    pub(in super::super) fn set(&self, letters: &str) -> BTreeSet<String> {
        letters.chars().map(|l| self.id(l).to_owned()).collect()
    }

    /// Sign in everyone who has no session and may have one.
    pub(in super::super) async fn sign_in(&mut self, h: &H) {
        for (letter, external_id, _, session) in &mut self.people {
            if *letter != 'x' && session.is_none() {
                idp_names(&h.idp, json!(external_id));
                *session = Some(h.sign_in().await);
            }
        }
        idp_names(&h.idp, json!(ALICE));
    }

    /// The letters of those whose session has ended since the last look. Every other session is as
    /// it was, with the same role; and the call has changed no account.
    pub(in super::super) async fn signed_out(&mut self, h: &H) -> String {
        let mut out = String::new();
        for (letter, _, _, session) in &mut self.people {
            let Some(cookie) = session else { continue };
            let (status, who) = h.whoami(cookie).await;
            if status == StatusCode::UNAUTHORIZED {
                out.push(*letter);
                *session = None;
            } else {
                assert_eq!(status, StatusCode::OK, "{who}");
                assert_eq!(who["role"], "admin", "{who}");
            }
        }
        for (letter, external_id, id, _) in &self.people {
            let state = state_of(h, external_id).await;
            let as_before = is(if *letter == 'x' { "inactive" } else { "active" }, false);
            assert_eq!(state, as_before, "{letter}");
            assert_eq!(seen(h, external_id).await["id"], id.as_str(), "{letter}");
        }
        out
    }
}

pub(in super::super) async fn on_sqlite() -> (H, Provider) {
    let h = start(UnknownAccountsRule::Refuse).await;
    let p = Provider::of(&h).await;
    (h, p)
}

// ---------------------------------------------------------------------------------------------
// Every way to change the members.
// ---------------------------------------------------------------------------------------------

/// One call for a group with the members `a`, `b`, `c` and the blocked `x`, and what it does. `d`
/// has an account and is no member.
struct Case {
    what: &'static str,
    /// The method, and a query if the call has one.
    call: &'static str,
    /// The body: `@a` is the id of `a`, `@u` one that no account has, `@g` the id of the group,
    /// `@name` and `@ext` what it is called, and `@taken` the `externalId` of another group.
    body: String,
    answer: (u16, Option<&'static str>),
    /// Whose sessions end.
    out: &'static str,
    /// The members afterwards.
    left: &'static str,
    /// The mark that a member may be missing.
    incomplete: bool,
}

const UNKNOWN: &str = "2819c223-7f76-453a-919d-413861904646";
const OK: (u16, Option<&str>) = (200, None);
const NO_CONTENT: (u16, Option<&str>) = (204, None);
const VALUE: (u16, Option<&str>) = (400, Some("invalidValue"));
const TAKEN: (u16, Option<&str>) = (409, Some("uniqueness"));

/// A member in the body of a case.
fn m(letter: char) -> String {
    format!(r#"{{"value": "@{letter}"}}"#)
}

/// A list of members in the body of a case.
fn ms(letters: &str) -> String {
    let list: Vec<String> = letters.chars().map(m).collect();
    format!("[{}]", list.join(", "))
}

/// A whole group whose members are given by `more`, a part of a JSON object.
fn whole(more: &str) -> String {
    let more = if more.is_empty() {
        String::new()
    } else {
        format!(", {more}")
    };
    format!(r#"{{"schemas": ["{GROUP_URN}"], "displayName": "@name", "externalId": "@ext"{more}}}"#)
}

fn operations(list: &str) -> String {
    format!(r#"{{"schemas": ["{PATCH_URN}"], "Operations": [{list}]}}"#)
}

fn case(
    what: &'static str,
    call: &'static str,
    body: String,
    answer: (u16, Option<&'static str>),
    (out, left, incomplete): (&'static str, &'static str, bool),
) -> Case {
    Case {
        what,
        call,
        body,
        answer,
        out,
        left,
        incomplete,
    }
}

/// The bodies of a `PUT`.
fn puts() -> Vec<Case> {
    let members = |list: String| whole(&format!(r#""members": {list}"#));
    let put = |what, body, answer, does| case(what, "PUT", body, answer, does);
    vec![
        put(
            "the same list",
            members(ms("abcx")),
            OK,
            ("", "abcx", false),
        ),
        put(
            "the same list, one twice",
            members(ms("aabcx")),
            OK,
            ("", "abcx", false),
        ),
        put("one more", members(ms("abcxd")), OK, ("", "abcxd", false)),
        put("one fewer", members(ms("acx")), OK, ("b", "acx", false)),
        put(
            "a blocked person fewer",
            members(ms("abc")),
            OK,
            ("", "abc", false),
        ),
        put("no list", whole(""), OK, ("abc", "", true)),
        put("null", whole(r#""members": null"#), OK, ("abc", "", true)),
        put(
            "an empty list",
            whole(r#""members": []"#),
            OK,
            ("abc", "", false),
        ),
        put(
            "`Members`",
            whole(&format!(r#""Members": {}"#, ms("acx"))),
            OK,
            ("b", "acx", false),
        ),
        put(
            "`members` with the URN",
            whole(&format!(r#""{GROUP_URN}:MEMBERS": {}"#, ms("acx"))),
            OK,
            ("b", "acx", false),
        ),
        put(
            "`members` under the URN",
            whole(&format!(r#""{GROUP_URN}": {{"members": {}}}"#, ms("acx"))),
            OK,
            ("b", "acx", false),
        ),
        put(
            "an unknown member",
            members(ms("acxu")),
            VALUE,
            ("b", "acx", true),
        ),
        put(
            "a group as a member, by its type",
            members(format!(
                r#"[{}, {}, {}, {{"value": "@g", "type": "group"}}]"#,
                m('a'),
                m('c'),
                m('x')
            )),
            VALUE,
            ("b", "acx", true),
        ),
        put(
            "a group as a member, by its reference",
            members(format!(
                r#"[{}, {}, {}, {{"value": "@g", "$ref": "https://x.example/v2/Groups/@g"}}]"#,
                m('a'),
                m('c'),
                m('x')
            )),
            VALUE,
            ("b", "acx", true),
        ),
        put(
            "a group as a member, without an id",
            members(format!(
                r#"[{}, {}, {}, {{"$ref": "https://x.example/v2/Groups/@g"}}]"#,
                m('a'),
                m('c'),
                m('x')
            )),
            VALUE,
            ("b", "acx", true),
        ),
        put(
            "a member that is no object",
            members(format!(r#"[{}, "@a"]"#, m('b'))),
            VALUE,
            ("ac", "b", true),
        ),
        put(
            "`members` twice",
            whole(&format!(
                r#""members": {}, "members": {}"#,
                ms("abx"),
                ms("bcx")
            )),
            VALUE,
            ("ac", "bx", true),
        ),
        put(
            "`Group.members` beside `members`",
            whole(&format!(
                r#""members": {}, "Group.members": {}"#,
                ms("abcx"),
                ms("acx")
            )),
            VALUE,
            ("b", "acx", true),
        ),
        put(
            "a new name",
            members(ms("abcx")).replace("@name", "Another name"),
            OK,
            ("abc", "abcx", false),
        ),
        put(
            "the name in another case",
            members(ms("abcx")).replace("@name", "@NAME"),
            OK,
            ("abc", "abcx", false),
        ),
        put(
            "a name that is not taken, and one fewer",
            members(ms("acx")).replace("\"@name\"", "7"),
            VALUE,
            ("abc", "acx", false),
        ),
        put(
            "no name, and one fewer",
            members(ms("acx")).replace("\"displayName\": \"@name\", ", ""),
            VALUE,
            ("abc", "acx", false),
        ),
        put(
            "a name with a NUL",
            members(ms("abcx")).replace("@name", "a\\u0000b"),
            VALUE,
            ("abc", "abcx", false),
        ),
        put(
            "another externalId",
            members(ms("abcx")).replace("@ext", "@ext-2"),
            OK,
            ("abc", "abcx", false),
        ),
        put(
            "no externalId",
            members(ms("abcx")).replace(r#", "externalId": "@ext""#, ""),
            OK,
            ("", "abcx", false),
        ),
        put(
            "an externalId in use",
            members(ms("abcx")).replace("@ext", "@taken"),
            TAKEN,
            ("abc", "abcx", false),
        ),
        put(
            "an externalId in use, and one more",
            members(ms("abcxd")).replace("@ext", "@taken"),
            TAKEN,
            ("abcd", "abcxd", false),
        ),
        put(
            "another schema, and one fewer",
            members(ms("acx")).replace(GROUP_URN, USER_URN),
            (400, Some("invalidSyntax")),
            ("b", "acx", false),
        ),
        case(
            "a query that is not read, and one fewer",
            "PUT ?attributes=id&excludedAttributes=id",
            members(ms("acx")),
            VALUE,
            ("b", "acx", false),
        ),
        put(
            "a body that was cut",
            members(ms("acx")).trim_end_matches('}').to_owned(),
            (400, Some("invalidSyntax")),
            ("", "abcx", true),
        ),
    ]
}

/// The operations of a `PATCH` that is accepted.
fn patches() -> Vec<Case> {
    let op = |what, list: String, does| case(what, "PATCH", operations(&list), NO_CONTENT, does);
    vec![
        op(
            "a member in the path",
            r#"{"op": "remove", "path": "members[value eq \"@b\"]"}"#.into(),
            ("b", "acx", false),
        ),
        op(
            "a member in the path, as the RFC's example writes it",
            r#"{"op": "remove", "path": "members[value eq\"@b\"]"}"#.into(),
            ("b", "acx", false),
        ),
        op(
            "a member in the path, with the URN and in another case",
            format!(r#"{{"op": "Remove", "path": "{GROUP_URN}:Members[VALUE EQ \"@b\"]"}}"#),
            ("b", "acx", false),
        ),
        op(
            "a remove with a list takes out that list only",
            format!(
                r#"{{"op": "remove", "path": "members", "value": {}}}"#,
                ms("bx")
            ),
            ("b", "ac", false),
        ),
        op(
            "all members removed",
            r#"{"op": "remove", "path": "members"}"#.into(),
            ("abc", "", false),
        ),
        op(
            "an empty list removed, which is all of them",
            r#"{"op": "remove", "path": "members", "value": []}"#.into(),
            ("abc", "", false),
        ),
        op(
            "the list replaced",
            format!(
                r#"{{"op": "replace", "path": "members", "value": {}}}"#,
                ms("acx")
            ),
            ("b", "acx", false),
        ),
        op(
            "the list replaced, without a path",
            format!(
                r#"{{"op": "replace", "value": {{"id": "@g", "members": {}}}}}"#,
                ms("acx")
            ),
            ("b", "acx", false),
        ),
        op(
            "the list replaced by an empty one",
            r#"{"op": "replace", "path": "members", "value": []}"#.into(),
            ("abc", "", false),
        ),
        op(
            "a person added",
            format!(
                r#"{{"op": "Add", "path": "members", "value": {}}}"#,
                ms("d")
            ),
            ("", "abcxd", false),
        ),
        op(
            "a person added, as one object",
            format!(r#"{{"op": "add", "path": "members", "value": {}}}"#, m('d')),
            ("", "abcxd", false),
        ),
        op(
            "members added who are there",
            format!(r#"{{"op": "add", "value": {{"members": {}}}}}"#, ms("ab")),
            ("", "abcx", false),
        ),
        op(
            "a person added and taken out",
            format!(
                r#"{{"op": "add", "path": "members", "value": {}}},
                   {{"op": "remove", "path": "members[value eq \"@d\"]"}}"#,
                ms("d")
            ),
            ("d", "abcx", false),
        ),
        op(
            "a member taken out and added",
            format!(
                r#"{{"op": "remove", "path": "members[value eq \"@b\"]"}},
                   {{"op": "add", "path": "members", "value": {}}}"#,
                ms("b")
            ),
            ("b", "abcx", false),
        ),
        op(
            "a person taken out who is no member",
            r#"{"op": "remove", "path": "members[value eq \"@d\"]"}"#.into(),
            ("d", "abcx", false),
        ),
        op(
            "a new name",
            r#"{"op": "replace", "path": "displayName", "value": "Another name"}"#.into(),
            ("abc", "abcx", false),
        ),
        op(
            "a new name, without a path",
            r#"{"op": "replace", "value": {"id": "@g", "displayName": "Another name"}}"#.into(),
            ("abc", "abcx", false),
        ),
        op(
            "another externalId",
            r#"{"op": "add", "path": "externalId", "value": "@ext-2"}"#.into(),
            ("abc", "abcx", false),
        ),
        op(
            "the names it has",
            r#"{"op": "replace", "value": {"displayName": "@name", "externalId": "@ext"}}"#.into(),
            ("", "abcx", false),
        ),
        op(
            "a field that is not kept",
            r#"{"op": "replace", "path": "description", "value": "x"}"#.into(),
            ("", "abcx", false),
        ),
    ]
}

/// The operations of a `PATCH` that is refused.
fn refused_patches() -> Vec<Case> {
    const REMOVE_B: &str = r#"{"op": "remove", "path": "members[value eq \"@b\"]"}"#;
    let op =
        |what, list: String, answer, does| case(what, "PATCH", operations(&list), answer, does);
    let path = |op: &str, path: &str, value: &str| {
        format!(r#"{{"op": "{op}", "path": "{path}", "value": {value}}}"#)
    };
    vec![
        op(
            "a removal and an operation that is not read",
            format!(r#"{REMOVE_B}, {{"op": "copy", "path": "description", "value": "x"}}"#),
            VALUE,
            ("b", "abcx", false),
        ),
        op(
            "a removal and an operation that is not read, on members",
            format!("{REMOVE_B}, {}", path("move", "members", &ms("d"))),
            VALUE,
            ("b", "abcx", true),
        ),
        op(
            "a removal and an unknown person's",
            format!(r#"{REMOVE_B}, {{"op": "remove", "path": "members[value eq \"@u\"]"}}"#),
            VALUE,
            ("b", "abcx", false),
        ),
        op(
            "a removal of an unknown person",
            r#"{"op": "remove", "path": "members[value eq \"@u\"]"}"#.into(),
            VALUE,
            ("", "abcx", false),
        ),
        op(
            "an unknown person added, with a known one",
            path("add", "members", &ms("du")),
            VALUE,
            ("", "abcx", true),
        ),
        op(
            "a group added",
            path("add", "members", r#"[{"value": "@g", "type": "Group"}]"#),
            VALUE,
            ("", "abcx", true),
        ),
        op(
            "a group added that has no id",
            path("add", "members", r#"[{"type": "Group", "value": null}]"#),
            VALUE,
            ("", "abcx", true),
        ),
        op(
            "a removal, and that of a group that has no id",
            path(
                "remove",
                "members",
                &format!(r#"[{}, {{"type": "Group"}}]"#, m('b')),
            ),
            VALUE,
            ("b", "abcx", false),
        ),
        op(
            "a list with a group in it",
            path(
                "replace",
                "members",
                &format!(
                    r#"[{}, {}, {}, {{"value": "@g", "type": "Group"}}]"#,
                    m('a'),
                    m('c'),
                    m('x')
                ),
            ),
            VALUE,
            ("b", "abcx", true),
        ),
        op(
            "a list, and an operation that is not read",
            format!(
                r#"{}, {{"op": "remove"}}"#,
                path("replace", "members", &ms("acx"))
            ),
            (400, Some("noTarget")),
            ("b", "abcx", false),
        ),
        op(
            "a remove without a path",
            format!(r#"{{"op": "remove", "value": {{"members": {}}}}}"#, ms("b")),
            (400, Some("noTarget")),
            ("b", "abcx", false),
        ),
        op(
            "a part of the members added",
            path("add", "members.value", "\"@d\""),
            VALUE,
            ("", "abcx", true),
        ),
        op(
            "a part of one member replaced",
            path("replace", r#"members[value eq \"@d\"].value"#, "\"@d\""),
            VALUE,
            ("", "abcx", true),
        ),
        op(
            "a removal from `Group.members`",
            path("remove", "Group.members", &ms("b")),
            VALUE,
            ("b", "abcx", false),
        ),
        op(
            "a list for `Group:members` with the URN of version 1",
            path(
                "replace",
                "urn:scim:schemas:core:1.0:Group:members",
                &ms("acx"),
            ),
            VALUE,
            ("b", "abcx", true),
        ),
        op(
            "an add to `Group.members`",
            path("add", "Group.members", &ms("d")),
            VALUE,
            ("", "abcx", true),
        ),
        op(
            "a removal of an id that is no object",
            path("remove", "members", r#"["@b"]"#),
            VALUE,
            ("b", "abcx", false),
        ),
        op(
            "a removal of an id in the place of a list",
            path("remove", "members", "\"@b\""),
            VALUE,
            ("b", "abcx", false),
        ),
        op(
            "a removal of one object in the place of a list",
            path("remove", "members", &m('b')),
            VALUE,
            ("b", "abcx", false),
        ),
        op(
            "a removal of a `$ref` alone",
            path(
                "remove",
                "members",
                r#"[{"$ref": "https://example.com/scim/v2/Users/@b"}]"#,
            ),
            VALUE,
            ("b", "abcx", false),
        ),
        op(
            "a removal of a list without a path",
            format!(r#"{{"op": "remove", "value": {}}}"#, ms("b")),
            (400, Some("noTarget")),
            ("b", "abcx", false),
        ),
        op(
            "a removal of a part of one member",
            r#"{"op": "remove", "path": "members[value eq \"@b\"].display"}"#.into(),
            VALUE,
            ("b", "abcx", false),
        ),
        op(
            "a removal with two filters",
            r#"{"op": "remove", "path": "members[value eq \"@b\" and type eq \"User\"]"}"#.into(),
            VALUE,
            ("", "abcx", false),
        ),
        op(
            "a removal of a number in a list",
            path("remove", "members", "[7]"),
            VALUE,
            ("", "abcx", false),
        ),
        op(
            "a removal with a value that may be a mistake for all of them",
            path("remove", "members", "7"),
            VALUE,
            ("abc", "abcx", false),
        ),
        op(
            "a list under another key than `value`, to add",
            format!(
                r#"{{"op": "add", "path": "members", "values": {}}}"#,
                ms("d")
            ),
            VALUE,
            ("", "abcx", true),
        ),
        op(
            "a list for the group under the name `Group`",
            path(
                "replace",
                "Group",
                &format!(r#"{{"members": {}}}"#, ms("ac")),
            ),
            (400, Some("invalidPath")),
            ("b", "abcx", true),
        ),
        op(
            "a new `Group.displayName`",
            path("replace", "Group.displayName", "\"Another name\""),
            VALUE,
            ("abc", "abcx", false),
        ),
        op(
            "a new `Group.externalId`",
            path("add", "Group.externalId", "\"@ext-2\""),
            VALUE,
            ("abc", "abcx", false),
        ),
        op(
            "another filter",
            r#"{"op": "remove", "path": "members[display eq \"Someone\"]"}"#.into(),
            VALUE,
            ("", "abcx", false),
        ),
        op(
            "members beside the value, added",
            format!(r#"{{"op": "add", "members": {}}}"#, ms("d")),
            VALUE,
            ("", "abcx", true),
        ),
        op(
            "members beside a value that is right",
            format!(
                r#"{{"op": "add", "path": "members", "value": {}, "members": {}}}"#,
                ms("d"),
                ms("a")
            ),
            VALUE,
            ("", "abcx", true),
        ),
        op(
            "members beside the value, removed",
            format!(r#"{{"op": "remove", "members": {}}}"#, ms("b")),
            VALUE,
            ("b", "abcx", false),
        ),
        op(
            "`members` twice in one operation",
            format!(
                r#"{{"op": "replace", "value": {{"members": {}, "Members": {}}}}}"#,
                ms("abx"),
                ms("bcx")
            ),
            VALUE,
            ("ac", "abcx", true),
        ),
        op(
            "the name removed",
            r#"{"op": "remove", "path": "displayName"}"#.into(),
            (400, Some("mutability")),
            ("abc", "abcx", false),
        ),
        op(
            "a name that is no text",
            path("replace", "displayName", "[1]"),
            VALUE,
            ("abc", "abcx", false),
        ),
        op(
            "a new name, and an unknown person",
            format!(
                "{}, {}",
                path("replace", "displayName", "\"Another name\""),
                path("add", "members", &ms("u"))
            ),
            VALUE,
            ("abc", "abcx", true),
        ),
        op(
            "an externalId in use",
            path("replace", "externalId", "\"@taken\""),
            TAKEN,
            ("abc", "abcx", false),
        ),
        op(
            "the externalId removed",
            r#"{"op": "remove", "path": "externalId"}"#.into(),
            (400, Some("mutability")),
            ("abc", "abcx", false),
        ),
        op(
            "a path that is none",
            format!("{REMOVE_B}, {}", path("replace", "description[", "[]")),
            (400, Some("invalidPath")),
            ("b", "abcx", false),
        ),
        op(
            "a path that is none and names members",
            format!("{REMOVE_B}, {}", path("replace", "members[", "[]")),
            VALUE,
            ("b", "abcx", true),
        ),
        case(
            "no operations",
            "PATCH",
            operations(""),
            VALUE,
            ("", "abcx", false),
        ),
        case(
            "a body that is no object",
            "PATCH",
            "[]".into(),
            (400, None),
            ("", "abcx", true),
        ),
    ]
}

/// The creates of a group that is there.
fn creates() -> Vec<Case> {
    let post = |what, body, does| case(what, "POST", body, TAKEN, does);
    let members = |list: String| whole(&format!(r#""members": {list}"#));
    vec![
        post("the same create", members(ms("abcx")), ("", "abcx", false)),
        post("one more", members(ms("abcxd")), ("", "abcx", true)),
        post("one fewer", members(ms("acx")), ("b", "abcx", false)),
        post("no list", whole(""), ("abc", "abcx", false)),
        post(
            "a list that is not read",
            whole(r#""members": "all""#),
            ("abc", "abcx", true),
        ),
        post(
            "an unknown member",
            members(ms("abcxu")),
            ("", "abcx", true),
        ),
        post(
            "a group that has no id",
            members(ms("abcx").replace(']', r#", {"type": "Group"}]"#)),
            ("", "abcx", true),
        ),
        post(
            "`members` twice",
            whole(&format!(
                r#""members": {}, "members": {}"#,
                ms("abx"),
                ms("bcx")
            )),
            ("ac", "abcx", true),
        ),
        post(
            "another name",
            members(ms("abcx")).replace("@name", "Another name"),
            ("abc", "abcx", false),
        ),
    ]
}

#[tokio::test]
async fn a_put_signs_out_whoever_is_not_on_its_list() {
    let (h, p) = on_sqlite().await;
    all_puts(&h, &p).await;
}

pub(in super::super) async fn all_puts(h: &H, p: &Provider) {
    each(h, p, "put", &puts()).await;
}

#[tokio::test]
async fn a_patch_signs_out_whomever_it_takes_out() {
    let (h, p) = on_sqlite().await;
    all_patches(&h, &p).await;
}

pub(in super::super) async fn all_patches(h: &H, p: &Provider) {
    each(h, p, "patch", &patches()).await;
}

#[tokio::test]
async fn a_refused_patch_leaves_the_group_and_signs_people_out() {
    let (h, p) = on_sqlite().await;
    all_refused_patches(&h, &p).await;
}

pub(in super::super) async fn all_refused_patches(h: &H, p: &Provider) {
    each(h, p, "refused", &refused_patches()).await;
}

#[tokio::test]
async fn a_repeated_create_is_no_success_and_signs_people_out() {
    let (h, p) = on_sqlite().await;
    all_repeated_creates(&h, &p).await;
}

pub(in super::super) async fn all_repeated_creates(h: &H, p: &Provider) {
    each(h, p, "create", &creates()).await;
}

/// Make each call of `cases` on a new group, and look at everything that it may and may not do.
async fn each(h: &H, p: &Provider, prefix: &str, cases: &[Case]) {
    let mut team = Team::of(h, p, prefix, "abcdx").await;
    let taken = format!("{prefix}-taken");
    p.made_group("Taken", Some(&taken), &[]).await;
    for (n, case) in cases.iter().enumerate() {
        let what = case.what;
        let (name, external_id) = (format!("{prefix} Team {n}"), format!("{prefix}-{n}"));
        let id = p
            .made_group(&name, Some(&external_id), &team.ids("abcx"))
            .await;
        assert_eq!(team.signed_out(h).await, "", "{what}: nobody by a create");
        let before = p.show_group(&id).await.body;
        let ended = sample(h, "attenuo_scim_sessions_ended_total");
        h.clock.advance(Duration::from_secs(1));

        let mut body = case.body.clone();
        for letter in "abcdx".chars() {
            body = body.replace(
                &format!("\"@{letter}\""),
                &format!("\"{}\"", team.id(letter)),
            );
            let end = format!("/Users/{}\"", team.id(letter));
            body = body.replace(&format!("/Users/@{letter}\""), &end);
            body = body.replace(
                &format!("\\\"@{letter}\\\""),
                &format!("\\\"{}\\\"", team.id(letter)),
            );
        }
        for (place, text) in [
            ("@name", name.as_str()),
            ("@NAME", &name.to_uppercase()),
            ("@ext", &external_id),
            ("@taken", &taken),
            ("@u", UNKNOWN),
            ("@g", &id),
        ] {
            body = body.replace(place, text);
        }
        assert!(!body.contains('@'), "{what}: {body}");
        let (method, query) = case.call.split_once(' ').unwrap_or((case.call, ""));
        let path = if method == "POST" {
            GROUPS.to_owned()
        } else {
            format!("{GROUPS}/{id}{query}")
        };
        let a = p.text(method, &path, &body).await;
        assert_eq!(a.refusal(), case.answer, "{what}: {a:?}");

        assert_eq!(team.signed_out(h).await, case.out, "{what}");
        let after = p.show_group(&id).await;
        assert_eq!(members_in(&after), team.set(case.left), "{what}");
        let seen = group_seen(h, &id).await;
        assert_eq!(seen["incomplete"], case.incomplete, "{what}");
        assert_eq!(seen["members"], case.left.len(), "{what}");
        let refused = case.answer.0 >= 300;
        if a.status == 200 {
            assert_eq!(a.body, after.body, "{what}");
        }
        if (refused && method != "PUT") || (case.out.is_empty() && case.left == "abcx") {
            assert_eq!(after.body, before, "{what}: the group as it was");
        }
        let now = sample(h, "attenuo_scim_sessions_ended_total") - ended;
        assert!(
            (now - f64::from(u32::try_from(case.out.len()).unwrap())).abs() < 0.5,
            "{what}: {now}"
        );

        // A record for who was signed out, for a name, and for the mark; none for anything else.
        let mut story = vec![(GROUP_CREATE, "allow", DONE)];
        if !case.out.is_empty() || case.incomplete {
            let reason = if refused { BY_REFUSED } else { DONE };
            story.push((GROUP_CHANGE, "allow", reason));
        }
        assert_eq!(group_trail(h, &id).await, told(&story), "{what}");
        assert_eq!(p.delete_group(&id).await.status, 204, "{what}");
        team.signed_out(h).await;
        team.sign_in(h).await;
    }
}

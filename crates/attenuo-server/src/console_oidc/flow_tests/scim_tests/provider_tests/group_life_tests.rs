//! The calls for groups, on both stores: a group from its create to its delete, what the answers
//! show, the marks, the names, and a sign-in that a call overtakes. `group_tests` has a table of
//! every way to change the members.

use super::access_tests::held_callback;
use super::group_tests::{
    group, group_seen, group_trail, list, members_in, on_sqlite, Team, GROUP_CHANGE, GROUP_CREATE,
    GROUP_DELETE,
};
use super::*;

const UNKNOWN: &str = "2819c223-7f76-453a-919d-413861904646";
const TAKEN: (u16, Option<&str>) = (409, Some("uniqueness"));

/// Every group with this name, as the provider sees them, without their members.
async fn found(p: &Provider, name: &str) -> Vec<String> {
    let filter = format!("displayName eq \"{name}\"");
    let a = p
        .list_groups(&[("excludedAttributes", "members"), ("filter", &filter)])
        .await;
    assert_eq!(a.status, 200, "{a:?}");
    let groups = a.body["Resources"].as_array().unwrap();
    assert_eq!(a.body["totalResults"], groups.len());
    groups
        .iter()
        .map(|g| {
            assert!(g.get("members").is_none(), "{g}");
            g["id"].as_str().unwrap().to_owned()
        })
        .collect()
}

#[tokio::test]
async fn a_group_from_its_create_to_its_delete() {
    let (h, p) = on_sqlite().await;
    life(&h, &p).await;
}

/// Every call of one group, with its answers and its records.
pub(in super::super) async fn life(h: &H, p: &Provider) {
    let mut team = Team::of(h, p, "life", "abc").await;
    let made = p
        .post_group(&with(
            group("Life", Some("life"), &team.ids("ab")),
            "description",
            json!("not kept"),
        ))
        .await;
    assert_eq!(made.status, 201, "{made:?}");
    let id = made.id();
    let at = format!("{GROUPS}/{id}");
    assert_eq!(made.headers["location"], at.as_str());
    let created = made.body["meta"]["created"].clone();
    let member = |letter: char| {
        let id = team.id(letter);
        json!({"value": id, "$ref": format!("{USERS}/{id}"), "type": "User"})
    };
    let mut members = vec![member('a'), member('b')];
    members.sort_by_key(|m| m["value"].to_string());
    let without_members = json!({
        "schemas": [GROUP_URN],
        "id": id,
        "externalId": "life",
        "displayName": "Life",
        "meta": {
            "resourceType": "Group",
            "created": created,
            "lastModified": created,
            "location": at,
        },
    });
    let mut shown = made.body.clone();
    shown["members"]
        .as_array_mut()
        .unwrap()
        .sort_by_key(|m| m["value"].to_string());
    assert_eq!(
        shown,
        with(without_members.clone(), "members", json!(members))
    );
    assert!(created.as_str().unwrap().ends_with('Z'), "{created}");
    let a = p.show_group(&id).await;
    assert_eq!((a.status, &a.body), (200, &made.body));
    for filter in [
        "displayName eq \"Life\"",
        "DISPLAYNAME EQ \"LIFE\"",
        "externalId eq \"life\"",
        &format!("{GROUP_URN}:displayName eq \"life\""),
    ] {
        for (more, resource) in [
            (("x", "y"), &made.body),
            (("excludedAttributes", "members"), &without_members),
        ] {
            let a = p.list_groups(&[("filter", filter), more]).await;
            assert_eq!(
                (a.status, &a.body),
                (
                    200,
                    &json!({
                        "schemas": [LIST_URN],
                        "totalResults": 1,
                        "startIndex": 1,
                        "itemsPerPage": 1,
                        "Resources": [resource],
                    })
                ),
                "{filter}"
            );
        }
    }
    // An `externalId` is compared exactly.
    let none = p.list_groups(&[("filter", "externalId eq \"LIFE\"")]).await;
    assert_eq!(none.body["totalResults"], 0);
    assert_eq!(team.signed_out(h).await, "");
    assert_eq!(
        group_trail(h, &id).await,
        told(&[(GROUP_CREATE, "allow", DONE)])
    );

    // A PATCH answers with nothing, or with what the call asks for.
    h.clock.advance(Duration::from_secs(10));
    let add_c = json!([{"op": "add", "path": "members", "value": list(&team.ids("c"))}]);
    let a = p.patch_group(&id, &add_c).await;
    assert_eq!(a.status, 204, "{a:?}");
    let body = super::group_tests::patch(&add_c).to_string();
    for (query, keys) in [
        (
            "excludedAttributes=members",
            &["schemas", "id", "externalId", "displayName", "meta"][..],
        ),
        ("attributes=displayName", &["schemas", "id", "displayName"]),
        ("attributes=members", &["schemas", "id", "members"]),
    ] {
        let a = p.text("PATCH", &format!("{at}?{query}"), &body).await;
        assert_eq!(a.status, 200, "{query}: {a:?}");
        let shown: Vec<&String> = a.body.as_object().unwrap().keys().collect();
        assert_eq!(shown, keys, "{query}");
    }
    let a = p.show_group(&id).await;
    assert_eq!(members_in(&a), team.set("abc"));
    assert_eq!(a.body["meta"]["created"], created);
    assert_ne!(a.body["meta"]["lastModified"], created);
    // A PUT of what is there changes nothing, and answers with the group.
    h.clock.advance(Duration::from_secs(10));
    let same = group("Life", Some("life"), &team.ids("abc"));
    let put = p.put_group(&id, &same).await;
    assert_eq!((put.status, &put.body), (200, &a.body));
    assert_eq!(team.signed_out(h).await, "");
    assert_eq!(group_trail(h, &id).await.len(), 1);

    // Members leave, the group gets a name, and goes.
    let remove_c = format!("members[value eq \"{}\"]", team.id('c'));
    let a = p
        .patch_group(&id, &json!([{"op": "remove", "path": remove_c}]))
        .await;
    assert_eq!(a.status, 204, "{a:?}");
    assert_eq!(team.signed_out(h).await, "c");
    team.sign_in(h).await;
    let rename = json!([{"op": "replace", "path": "displayName", "value": "Life 2"}]);
    assert_eq!(p.patch_group(&id, &rename).await.status, 204);
    assert_eq!(team.signed_out(h).await, "ab");
    team.sign_in(h).await;
    assert_eq!(p.patch_group(&id, &rename).await.status, 204);
    assert_eq!(team.signed_out(h).await, "");
    assert_eq!(p.delete_group(&id).await.status, 204);
    assert_eq!(team.signed_out(h).await, "ab");
    let story = [
        (GROUP_CREATE, "allow", DONE),
        (GROUP_CHANGE, "allow", DONE),
        (GROUP_CHANGE, "allow", DONE),
        (GROUP_DELETE, "allow", DONE),
    ];
    assert_eq!(group_trail(h, &id).await, told(&story));

    // The id is nobody's, for every call, and none of them signs anyone out.
    team.sign_in(h).await;
    assert_eq!(p.delete_group(&id).await.status, 404);
    assert_eq!(p.show_group(&id).await.status, 404);
    assert_eq!(p.patch_group(&id, &rename).await.status, 404);
    assert_eq!(p.put_group(&id, &same).await.status, 404);
    assert_eq!(found(p, "Life 2").await, Vec::<String>::new());
    assert_eq!(team.signed_out(h).await, "");
    assert_eq!(group_trail(h, &id).await, told(&story));

    // Created again, it is another group.
    let again = p.made_group("Life", Some("life"), &team.ids("a")).await;
    assert_ne!(again, id);
    assert_eq!(p.show_group(&id).await.status, 404);
}

/// The members are read from the store only for an answer that shows them.
#[tokio::test]
async fn an_answer_without_members_reads_no_member() {
    let (h, p) = on_sqlite().await;
    let a = p.made(ALICE).await;
    let id = p.made_group("Team", Some("team"), &[&a]).await;
    let at = format!("{GROUPS}/{id}");
    fault_tests::sql(
        &h,
        "ALTER TABLE console_group_members RENAME TO console_group_members_away",
    );
    for query in [
        "excludedAttributes=members",
        "attributes=displayName",
        "attributes=id,externalId,meta.created",
        "excludedAttributes=members.value,members.type,members.$ref",
        "excludedAttributes=members&filter=displayName%20eq%20%22team%22",
        "excludedAttributes=members&filter=externalId%20eq%20%22team%22",
    ] {
        let a = p.get(&format!("{GROUPS}?{query}")).await;
        assert_eq!(a.status, 200, "{query}: {a:?}");
        assert_eq!(a.body["Resources"][0]["id"], id.as_str(), "{query}");
        assert!(a.body["Resources"][0].get("members").is_none(), "{query}");
        if !query.contains("filter") {
            assert_eq!(p.get(&format!("{at}?{query}")).await.status, 200, "{query}");
        }
    }
    // With them it needs the table.
    for query in ["", "attributes=members", "attributes=members.value"] {
        assert_eq!(p.get(&format!("{GROUPS}?{query}")).await.status, 500);
        assert_eq!(p.get(&format!("{at}?{query}")).await.status, 500);
    }
    fault_tests::sql(
        &h,
        "ALTER TABLE console_group_members_away RENAME TO console_group_members",
    );
    // The parts of a member.
    for (query, member) in [
        ("attributes=members.value", json!({"value": a})),
        (
            "excludedAttributes=members.$ref,members.display",
            json!({"value": a, "type": "User"}),
        ),
    ] {
        let shown = p.get(&format!("{at}?{query}")).await;
        assert_eq!(shown.body["members"], json!([member]), "{query}");
    }
}

#[tokio::test]
async fn the_groups_are_paged_with_and_without_a_filter() {
    let (h, p) = on_sqlite().await;
    pages(&h, &p).await;
}

/// `GET /Groups`. Other groups may be there: the numbers are relative.
pub(in super::super) async fn pages(h: &H, p: &Provider) {
    let person = p.made("group-pages").await;
    for n in 0..3 {
        h.clock.advance(Duration::from_secs(1));
        let external_id = format!("page-{n}");
        // One name for all: only groups without an `externalId` are found by it.
        p.made_group("Page", Some(&external_id), &[&person]).await;
    }
    let all = p.get(GROUPS).await;
    assert_eq!(all.status, 200);
    let total = all.body["totalResults"].as_u64().unwrap();
    let ids = |a: &Answer| -> Vec<String> {
        let groups = a.body["Resources"].as_array().unwrap();
        groups
            .iter()
            .map(|g| g["externalId"].as_str().unwrap_or_default().to_owned())
            .collect()
    };
    let names = ids(&all);
    assert_eq!(u64::try_from(names.len()).unwrap(), total);
    assert_eq!(names[names.len() - 3..], ["page-0", "page-1", "page-2"]);
    let last = total.to_string();
    let past = (total + 1).to_string();
    for (query, start, given) in [
        (vec![("startIndex", "1"), ("count", "2")], 1, &names[..2]),
        (vec![("startIndex", "2"), ("count", "2")], 2, &names[1..3]),
        (
            vec![("startIndex", last.as_str())],
            total,
            &names[names.len() - 1..],
        ),
        (vec![("startIndex", past.as_str())], total + 1, &[][..]),
        (vec![("count", "0")], 1, &[]),
    ] {
        let a = p.list_groups(&query).await;
        assert_eq!(a.status, 200, "{query:?}");
        assert_eq!(ids(&a), given, "{query:?}");
        assert_eq!(a.body["totalResults"], total, "{query:?}");
        assert_eq!(a.body["startIndex"], start, "{query:?}");
        assert_eq!(a.body["itemsPerPage"], given.len(), "{query:?}");
        for shown in a.body["Resources"].as_array().unwrap() {
            assert_eq!(shown["schemas"], json!([GROUP_URN]));
        }
    }
    let name = ("filter", "displayName eq \"PAGE\"");
    for (more, given) in [
        (("x", "y"), &["page-0", "page-1", "page-2"][..]),
        (("startIndex", "2"), &["page-1", "page-2"]),
        (("count", "1"), &["page-0"]),
    ] {
        let a = p.list_groups(&[name, more]).await;
        assert_eq!(a.body["totalResults"], 3, "{more:?}");
        assert_eq!(ids(&a), given, "{more:?}");
    }
    let filter = (400, Some("invalidFilter"));
    let value = (400, Some("invalidValue"));
    for (query, answer) in [
        (vec![name, name], value),
        (vec![("count", "many")], value),
        (
            vec![("attributes", "id"), ("excludedAttributes", "id")],
            value,
        ),
        (vec![("filter", "")], filter),
        (vec![("filter", "displayName co \"a\"")], filter),
        (vec![("filter", "userName eq \"a\"")], filter),
        (vec![("filter", "id eq \"a\"")], filter),
        (vec![("filter", "members[value eq \"a\"]")], filter),
        (
            vec![("filter", "displayName eq \"a\" and externalId eq \"b\"")],
            filter,
        ),
    ] {
        assert_eq!(p.list_groups(&query).await.refusal(), answer, "{query:?}");
    }
}

#[tokio::test]
async fn a_name_and_an_external_id_are_in_use_once() {
    let (h, p) = on_sqlite().await;
    names(&h, &p).await;
}

/// A group without an `externalId` is known by its name. A name in use refuses a create and a
/// rename, and both still sign people out.
pub(in super::super) async fn names(h: &H, p: &Provider) {
    let mut team = Team::of(h, p, "names", "abc").await;
    let solo = group("Solo", None, &team.ids("ab"));
    let id = p.post_group(&solo).await.id();
    assert!(p.show_group(&id).await.body.get("externalId").is_none());
    // The same create: one group, and nobody is signed out. Without `b` that person is.
    let a = p.post_group(&solo).await;
    assert_eq!(a.refusal(), TAKEN, "{a:?}");
    assert_eq!(found(p, "solo").await, std::slice::from_ref(&id));
    assert_eq!(team.signed_out(h).await, "");
    let a = p.post_group(&group("Solo", None, &team.ids("a"))).await;
    assert_eq!(a.refusal(), TAKEN);
    assert_eq!(team.signed_out(h).await, "b");
    team.sign_in(h).await;
    assert_eq!(p.members_of(&id).await, team.set("ab"));
    // A name in another case names the same group, by another name.
    let a = p.post_group(&group("SOLO", None, &team.ids("ab"))).await;
    assert_eq!(a.refusal(), TAKEN);
    assert_eq!(team.signed_out(h).await, "ab");
    team.sign_in(h).await;

    // A group with an `externalId` may have the name as well.
    h.clock.advance(Duration::from_secs(1));
    let with_id = p.made_group("Solo", Some("solo"), &team.ids("c")).await;
    assert_eq!(found(p, "Solo").await, [id.clone(), with_id.clone()]);

    // A rename to a name in use, by a PUT and by a PATCH, with the same members.
    let other = p.made_group("Other", None, &[]).await;
    let a = p
        .put_group(&id, &group("OTHER", None, &team.ids("ab")))
        .await;
    assert_eq!(a.refusal(), TAKEN);
    assert_eq!(team.signed_out(h).await, "ab");
    team.sign_in(h).await;
    let rename = json!([{"op": "replace", "path": "displayName", "value": "Other"}]);
    let a = p.patch_group(&id, &rename).await;
    assert_eq!(a.refusal(), TAKEN);
    assert_eq!(team.signed_out(h).await, "ab");
    team.sign_in(h).await;
    assert_eq!(p.show_group(&id).await.body["displayName"], "Solo");
    assert_eq!(p.members_of(&id).await, team.set("ab"));

    // The same for an `externalId`. The PUT stores the member that it adds all the same.
    let body = group("Solo", Some("solo"), &team.ids("abc"));
    let a = p.put_group(&id, &body).await;
    assert_eq!(a.refusal(), TAKEN);
    assert_eq!(team.signed_out(h).await, "abc");
    team.sign_in(h).await;
    assert_eq!(p.members_of(&id).await, team.set("abc"));
    let change = json!([{"op": "add", "path": "externalId", "value": "solo"}]);
    let a = p.patch_group(&id, &change).await;
    assert_eq!(a.refusal(), TAKEN);
    assert_eq!(team.signed_out(h).await, "abc");
    team.sign_in(h).await;
    assert!(p.show_group(&id).await.body.get("externalId").is_none());

    // The name is free again when its group has an `externalId` or is gone.
    assert_eq!(p.delete_group(&other).await.status, 204);
    assert_eq!(p.patch_group(&id, &rename).await.status, 204);
    assert_eq!(found(p, "other").await, std::slice::from_ref(&id));
    let changes = [(GROUP_CHANGE, "allow", BY_REFUSED); 6];
    let mut story = vec![(GROUP_CREATE, "allow", DONE)];
    story.extend(changes);
    story.push((GROUP_CHANGE, "allow", DONE));
    assert_eq!(group_trail(h, &id).await, told(&story));
}

#[tokio::test]
async fn after_a_list_that_is_not_complete_the_next_whole_one_signs_out_all_others() {
    let (h, p) = on_sqlite().await;
    marks(&h, &p).await;
}

/// The mark that a member may be missing.
pub(in super::super) async fn marks(h: &H, p: &Provider) {
    let mut team = Team::of(h, p, "marks", "abcd").await;
    let name = "Marks";
    let put = |ids: Vec<&str>| group(name, Some("marks"), &ids);
    let id = p.made_group(name, Some("marks"), &team.ids("ab")).await;
    let marked = |id: String| async move { group_seen(h, &id).await["incomplete"].clone() };

    // A PUT without a list may only have left it out. Whoever is not on the next one has left.
    let mut without = put(vec![]);
    without.as_object_mut().unwrap().remove("members");
    assert_eq!(p.put_group(&id, &without).await.status, 200);
    assert_eq!(team.signed_out(h).await, "ab");
    assert_eq!(marked(id.clone()).await, true);
    team.sign_in(h).await;
    // One person more is no whole list.
    let add = json!([{"op": "add", "path": "members", "value": list(&team.ids("c"))}]);
    assert_eq!(p.patch_group(&id, &add).await.status, 204);
    assert_eq!(team.signed_out(h).await, "");
    // Neither is a list with a group in it, also when nobody can say which group that is.
    let mut nested = put(team.ids("bc"));
    let members = nested["members"].as_array_mut().unwrap();
    members.push(json!({"type": "Group"}));
    let a = p.put_group(&id, &nested).await;
    assert_eq!(a.refusal(), (400, Some("invalidValue")));
    assert_eq!(team.signed_out(h).await, "");
    assert_eq!(marked(id.clone()).await, true);
    assert_eq!(p.put_group(&id, &put(team.ids("bc"))).await.status, 200);
    assert_eq!(team.signed_out(h).await, "ad");
    assert_eq!(marked(id.clone()).await, false);
    team.sign_in(h).await;
    // The mark is gone, so the next one signs out the members that are not on it, and no others.
    assert_eq!(p.put_group(&id, &put(team.ids("c"))).await.status, 200);
    assert_eq!(team.signed_out(h).await, "b");
    team.sign_in(h).await;

    // An unknown member in the first create: the group is there with the others.
    let second = "Marks 2";
    let mut ids = team.ids("ab");
    ids.push(UNKNOWN);
    let a = p.post_group(&group(second, None, &ids)).await;
    assert_eq!(a.refusal(), (400, Some("invalidValue")));
    let detail = a.body["detail"].as_str().unwrap();
    assert!(
        detail.contains(&format!("not taken as members: {UNKNOWN}")),
        "{detail}"
    );
    assert_eq!(team.signed_out(h).await, "");
    let [id] = &found(p, second).await[..] else {
        panic!("one group")
    };
    assert_eq!(p.members_of(id).await, team.set("ab"));
    assert_eq!(marked(id.clone()).await, true);
    assert_eq!(
        group_trail(h, id).await,
        told(&[(GROUP_CREATE, "allow", BY_REFUSED)])
    );
    // While someone may be missing, a new name and a delete sign out everyone with an account.
    let rename = json!([{"op": "replace", "path": "displayName", "value": "Marks 3"}]);
    assert_eq!(p.patch_group(id, &rename).await.status, 204);
    assert_eq!(team.signed_out(h).await, "abcd");
    team.sign_in(h).await;
    assert_eq!(p.delete_group(id).await.status, 204);
    assert_eq!(team.signed_out(h).await, "abcd");
}

#[tokio::test]
async fn a_deleted_account_keeps_its_groups_and_is_not_shown() {
    let (h, p) = on_sqlite().await;
    deleted(&h, &p).await;
}

/// The memberships of an account that is deleted, and created again.
pub(in super::super) async fn deleted(h: &H, p: &Provider) {
    let (gone, stays) = (p.made("gone").await, p.made("stays").await);
    let name = "Deleted";
    let id = p.made_group(name, Some("deleted"), &[&gone, &stays]).await;
    let both = group(name, Some("deleted"), &[&gone, &stays]);
    assert_eq!(p.delete(&gone).await.status, 204);
    let only = [stays.clone()].into();
    assert_eq!(p.members_of(&id).await, only);
    assert_eq!(seen(h, "gone").await["groups"], json!([]));
    // A list that names its present id is no error, and so is a call that takes it out.
    let a = p.put_group(&id, &both).await;
    assert_eq!((a.status, members_in(&a)), (200, only.clone()));
    assert_eq!(group_seen(h, &id).await["incomplete"], false);
    let remove = json!([{"op": "remove", "path": format!("members[value eq \"{gone}\"]")}]);
    assert_eq!(p.patch_group(&id, &remove).await.status, 204);
    assert_eq!(p.patch_group(&id, &remove).await.status, 204);
    // It is no member any more, so it cannot be added.
    let a = p.put_group(&id, &both).await;
    assert_eq!(a.refusal(), (400, Some("invalidValue")));

    // Created again, the person has the groups of before under the new id, and the old id is
    // unknown.
    let id = p.made_group("Again", Some("again"), &[&stays]).await;
    let person = p.made("back").await;
    let add = |id: &str| json!([{"op": "add", "path": "members", "value": list(&[id])}]);
    assert_eq!(p.patch_group(&id, &add(&person)).await.status, 204);
    assert_eq!(p.delete(&person).await.status, 204);
    let back = p.made("back").await;
    assert_ne!(back, person);
    let now = [back.clone(), stays.clone()].into();
    assert_eq!(p.members_of(&id).await, now);
    assert_eq!(
        seen(h, "back").await["groups"],
        json!([{"id": id, "display_name": "Again"}])
    );
    assert_eq!(p.patch_group(&id, &add(&person)).await.status, 400);
    idp_names(&h.idp, json!("back"));
    let session = h.sign_in().await;
    let without = group("Again", Some("again"), &[&stays]);
    assert_eq!(p.put_group(&id, &without).await.status, 200);
    assert_eq!(h.whoami(&session).await.0, StatusCode::UNAUTHORIZED);
    idp_names(&h.idp, json!(ALICE));
}

/// The calls in the shapes of Microsoft's page for whoever writes a SCIM endpoint, in the order in
/// which it describes them. No provider was asked.
#[tokio::test]
async fn the_calls_of_a_large_provider_in_their_order() {
    let (h, p) = on_sqlite().await;
    provider_shapes(&h, &p).await;
}

pub(in super::super) async fn provider_shapes(h: &H, p: &Provider) {
    let mut team = Team::of(h, p, "shapes", "ab").await;
    let name = "shapes-displayName";
    let lookup = [
        ("excludedAttributes", "members"),
        ("filter", &format!("displayName eq \"{name}\"")),
    ];
    let a = p.list_groups(&lookup).await;
    assert_eq!((a.status, &a.body["totalResults"]), (200, &json!(0)));
    let body = json!({
        "schemas": [
            GROUP_URN,
            "http://schemas.microsoft.com/2006/11/ResourceManagement/ADSCIM/2.0/Group",
        ],
        "externalId": "8aa1a0c0-c4c3-4bc0-b4a5-2ef676900159",
        "displayName": name,
        "meta": {"resourceType": "Group"},
    });
    let made = p.post_group(&body).await;
    assert_eq!(made.status, 201, "{made:?}");
    assert_eq!(made.body["externalId"], body["externalId"]);
    let id = made.id();
    assert_eq!(group_seen(h, &id).await["incomplete"], false);
    assert_eq!(p.post_group(&body).await.refusal(), TAKEN);
    let a = p.list_groups(&lookup).await;
    assert_eq!(a.body["Resources"][0]["id"], id.as_str());

    let one = |op: &str, letter: char| {
        let value = json!([{"$ref": null, "value": team.id(letter)}]);
        json!([{"op": op, "path": "members", "value": value}])
    };
    let (add_a, add_b, remove_a) = (one("Add", 'a'), one("Add", 'b'), one("Remove", 'a'));
    for operations in [&add_a, &add_b] {
        assert_eq!(p.patch_group(&id, operations).await.status, 204);
    }
    assert_eq!(p.members_of(&id).await, team.set("ab"));
    assert_eq!(team.signed_out(h).await, "");
    assert_eq!(p.patch_group(&id, &remove_a).await.status, 204);
    assert_eq!(p.members_of(&id).await, team.set("b"));
    assert_eq!(team.signed_out(h).await, "a");
    team.sign_in(h).await;
    let rename = json!([{
        "op": "Replace", "path": "displayName", "value": format!("{name}-updated"),
    }]);
    assert_eq!(p.patch_group(&id, &rename).await.status, 204);
    assert_eq!(team.signed_out(h).await, "b");
    let a = p
        .get(&format!("{GROUPS}/{id}?excludedAttributes=members"))
        .await;
    assert_eq!(a.body["displayName"], format!("{name}-updated"));
    assert!(a.body.get("members").is_none());
    assert_eq!(p.delete_group(&id).await.status, 204);
}

#[tokio::test]
async fn group_calls_at_one_moment_are_one_after_the_other() {
    let (h, p) = on_sqlite().await;
    at_once(&h, &p).await;
}

/// The same create eight times at one moment is one group, and eight people who are added at one
/// moment are all there.
pub(in super::super) async fn at_once(h: &H, p: &Provider) {
    use futures_util::future::join_all;
    let mut people = Vec::new();
    for n in 0..8 {
        people.push(p.made(&format!("group-at-once-{n}")).await);
    }
    let body = group("At once", None, &[]);
    let all = join_all((0..8).map(|_| p.post_group(&body))).await;
    let count = |status: u16| all.iter().filter(|a| a.status == status).count();
    assert_eq!((count(201), count(409)), (1, 7), "{all:?}");
    let id = all.iter().find(|a| a.status == 201).unwrap().id();
    assert_eq!(found(p, "At once").await, std::slice::from_ref(&id));
    let adds: Vec<Value> = people
        .iter()
        .map(|person| json!([{"op": "add", "path": "members", "value": list(&[person])}]))
        .collect();
    for a in join_all(adds.iter().map(|ops| p.patch_group(&id, ops))).await {
        assert_eq!(a.status, 204, "{a:?}");
    }
    assert_eq!(p.members_of(&id).await, people.into_iter().collect());
    let story = [(GROUP_CREATE, "allow", DONE)];
    assert_eq!(group_trail(h, &id).await, told(&story));
}

/// Point 3 of ADR section 9: a sign-in that waits at the provider while the person is taken out of a
/// group makes no session. The next one has the role of the new claims.
#[tokio::test]
async fn a_sign_in_that_a_removal_overtakes_makes_no_session() {
    let (h, p) = on_sqlite().await;
    overtaken(&h, &p).await;
}

pub(in super::super) async fn overtaken(h: &H, p: &Provider) {
    let alice = p.made(ALICE).await;
    let groups_are = |groups: Value| {
        h.idp.claims(move |c| {
            c.insert(CLAIM.into(), json!(ALICE));
            c.insert("groups".into(), groups.clone());
        });
    };
    for how in [
        "patch",
        "put",
        "refused patch",
        "refused create",
        "new name",
        "delete",
    ] {
        groups_are(json!([ADMINS]));
        let id = p.made_group("Admins", Some("admins"), &[&alice]).await;
        let session = h.sign_in().await;
        assert_eq!(h.whoami(&session).await.1["role"], "admin");
        let empty = group("Admins", Some("admins"), &[]);
        let remove = json!({"op": "remove", "path": format!("members[value eq \"{alice}\"]")});
        let answer = held_callback(h, async {
            let (a, status) = match how {
                "patch" => (p.patch_group(&id, &json!([remove])).await, 204),
                "put" => (p.put_group(&id, &empty).await, 200),
                "refused patch" => {
                    let ops = json!([remove, {"op": "copy", "path": "displayName"}]);
                    (p.patch_group(&id, &ops).await, 400)
                }
                "refused create" => (p.post_group(&empty).await, 409),
                "new name" => {
                    let body = group("Staff", Some("admins"), &[&alice]);
                    (p.put_group(&id, &body).await, 200)
                }
                _ => (p.delete_group(&id).await, 204),
            };
            assert_eq!(a.status, status, "{how}: {a:?}");
            groups_are(json!([VIEWERS]));
        })
        .await;
        assert_eq!(answer, AGAIN.1, "{how}");
        assert_eq!(h.whoami(&session).await.0, StatusCode::UNAUTHORIZED);
        // The account is as it was, and the role is the one of the claims.
        assert_eq!(state_of(h, ALICE).await, is("active", false), "{how}");
        let session = h.sign_in().await;
        assert_eq!(h.whoami(&session).await.1["role"], "viewer", "{how}");
        // No group gives one, whatever it is called.
        if how != "delete" {
            assert_eq!(p.delete_group(&id).await.status, 204);
        }
    }

    // Whoever is only added is let in, and has the role of the claims: a group gives none.
    let id = p.made_group(ADMINS, Some(ADMINS), &[]).await;
    let session = h.sign_in().await;
    let s = h.start_login().await;
    let code = h.idp.authorize(&s.location);
    let add = json!([{"op": "add", "path": "members", "value": list(&[&alice])}]);
    assert_eq!(p.patch_group(&id, &add).await.status, 204);
    let query = [("code", code.as_str()), ("state", s.state.as_str())];
    let r = h.callback(&query, Some(&s.login_cookie)).await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    let new = cookie_value(
        &set_cookies(r.headers()),
        super::super::super::super::SESSION_COOKIE,
    )
    .unwrap();
    for session in [session, new] {
        let (status, who) = h.whoami(&session).await;
        assert_eq!((status, &who["role"]), (StatusCode::OK, &json!("viewer")));
    }
}

/// No call for a group changes a credential of an admin, the console's roles or the provider's
/// tokens.
#[tokio::test]
async fn the_admins_credentials_are_the_same_after_every_group_call() {
    let (h, p) = on_sqlite().await;
    let in_force = || serde_json::to_value(crate::cluster_status::in_memory(&h.state)).unwrap();
    let before = in_force();
    let alice = p.made(ALICE).await;
    let body = group(ADMINS, Some(ADMINS), &[&alice]);
    let id = p.post_group(&body).await.id();
    let rename = json!([{"op": "replace", "path": "displayName", "value": VIEWERS}]);
    let calls = [
        p.get(GROUPS).await,
        p.show_group(&id).await,
        p.post_group(&body).await,
        p.patch_group(&id, &rename).await,
        p.put_group(&id, &body).await,
        p.patch_group(&id, &json!([])).await,
        p.delete_group(&id).await,
    ];
    let answers: Vec<u16> = calls.iter().map(|a| a.status).collect();
    assert_eq!(answers, [200, 200, 409, 204, 200, 400, 204]);
    assert_eq!(in_force(), before);
}

#[tokio::test]
async fn a_group_of_another_issuer_is_not_there() {
    let (h, p) = on_sqlite().await;
    let now = now(&h);
    let made = make_foreign(&h, now);
    other_issuer(&h, &p, &made).await;
    let theirs = h
        .state
        .unscoped_leases()
        .console_group("https://other.example", &made.1)
        .unwrap()
        .unwrap();
    assert_eq!(
        (theirs.group.display_name.as_str(), theirs.members.len()),
        ("Foreign", 1)
    );
}

/// A person and a group of another issuer, as the store has them; the ids.
pub(in super::super) fn make_foreign(h: &H, now: i64) -> (String, String) {
    let store = h.state.unscoped_leases();
    let person = NewAccount {
        external_id: "foreign-member".into(),
        user_name: Some("foreign-member".into()),
        active: true,
        refused: false,
        seen_last_change: None,
    };
    let issuer = "https://other.example";
    let made = store.console_create_account(issuer, &person, &bounds(h), now);
    let AccountCreate::Created { account, .. } = made.unwrap() else {
        panic!("the account is there")
    };
    let new = NewGroup {
        display_name: "Foreign".into(),
        external_id: Some("foreign".into()),
        members: vec![account.id.clone()],
        refused: false,
        unread_members: false,
    };
    let made = store.console_create_group(issuer, &new, &bounds(h), now);
    let GroupCreate::Created { group, .. } = made.unwrap() else {
        panic!("the group is there")
    };
    (account.id, group.id)
}

/// No call reads or changes a group of another issuer, or takes a person of one as a member.
pub(in super::super) async fn other_issuer(h: &H, p: &Provider, made: &(String, String)) {
    let (person, id) = made;
    let body = group("Foreign", Some("foreign"), &[]);
    let rename = json!([{"op": "replace", "path": "displayName", "value": "x"}]);
    assert_eq!(p.show_group(id).await.status, 404);
    assert_eq!(p.put_group(id, &body).await.status, 404);
    assert_eq!(p.patch_group(id, &rename).await.status, 404);
    assert_eq!(p.delete_group(id).await.status, 404);
    assert_eq!(found(p, "Foreign").await, Vec::<String>::new());
    // Its names are free here, and its person is unknown.
    let a = p
        .post_group(&group("Foreign", Some("foreign"), &[person]))
        .await;
    assert_eq!(a.refusal(), (400, Some("invalidValue")));
    let [ours] = &found(p, "Foreign").await[..] else {
        panic!("one group")
    };
    assert_ne!(ours, id);
    assert!(p.members_of(ours).await.is_empty());
    let remove = json!([{"op": "remove", "path": format!("members[value eq \"{person}\"]")}]);
    assert_eq!(p.patch_group(ours, &remove).await.status, 400);
    let all = admin_get(h, "/admin/console/groups?limit=1000").await;
    let groups = all["groups"].as_array().unwrap();
    assert!(groups.iter().all(|g| g["id"] != id.as_str()));
}

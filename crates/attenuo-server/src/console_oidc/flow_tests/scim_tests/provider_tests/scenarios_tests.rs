//! What the calls do, on both stores.

use super::*;

/// A call that is refused: what is wrong with it, its body, and the status and `scimType` of the
/// answer.
type Refused = (&'static str, Value, (u16, Option<&'static str>));

async fn on_sqlite() -> (H, Provider) {
    let h = start(UnknownAccountsRule::Refuse).await;
    let p = Provider::of(&h).await;
    (h, p)
}

#[tokio::test]
async fn an_account_from_its_create_to_its_delete() {
    let (h, p) = on_sqlite().await;
    life(&h, &p).await;
}

/// Every call of one account, with its answers and its records.
pub(in crate::console_oidc::flow_tests::scim_tests) async fn life(h: &H, p: &Provider) {
    let made = p
        .post(&with(
            user("life", "Life@example.com"),
            "active",
            json!(true),
        ))
        .await;
    assert_eq!(made.status, 201, "{made:?}");
    let id = made.id();
    let at = format!("{USERS}/{id}");
    assert_eq!(made.headers["location"], at.as_str());
    let created = made.body["meta"]["created"].clone();
    assert_eq!(
        made.body,
        json!({
            "schemas": [USER_URN],
            "id": id,
            "externalId": "life",
            "userName": "Life@example.com",
            "active": true,
            "meta": {
                "resourceType": "User",
                "created": created,
                "lastModified": created,
                "location": at,
            },
        })
    );
    assert!(created.as_str().unwrap().ends_with('Z'), "{created}");
    let shown = p.get(&at).await;
    assert_eq!((shown.status, &shown.body), (200, &made.body));
    for filter in [
        "userName eq \"Life@example.com\"",
        "USERNAME EQ \"life@EXAMPLE.com\"",
        "externalId eq \"life\"",
        &format!("{USER_URN}:userName eq \"life@example.com\""),
    ] {
        let found = p.list(&[("filter", filter)]).await;
        assert_eq!(found.status, 200, "{found:?}");
        assert_eq!(
            found.body,
            json!({
                "schemas": [LIST_URN],
                "totalResults": 1,
                "startIndex": 1,
                "itemsPerPage": 1,
                "Resources": [made.body],
            }),
            "{filter}"
        );
    }
    // The id of the person is compared exactly.
    let none = p.list(&[("filter", "externalId eq \"LIFE\"")]).await;
    assert_eq!(
        (
            none.status,
            &none.body["totalResults"],
            &none.body["Resources"]
        ),
        (200, &json!(0), &json!([]))
    );

    // A new name, by a PUT and by a PATCH. A record is for who may sign in, not for a name.
    h.clock.advance(Duration::from_secs(10));
    let renamed = p.put(&id, &user("life", "life.new@example.com")).await;
    assert_eq!(renamed.status, 200, "{renamed:?}");
    assert_eq!(renamed.body["userName"], "life.new@example.com");
    assert_eq!(renamed.body["active"], true);
    assert_eq!(renamed.body["meta"]["created"], created);
    assert_ne!(renamed.body["meta"]["lastModified"], created);
    let renamed = p
        .patch(
            &id,
            json!([{"op": "add", "path": "userName", "value": "life@example.com"}]),
        )
        .await;
    assert_eq!(
        (renamed.status, &renamed.body["userName"]),
        (200, &json!("life@example.com"))
    );
    assert_eq!(trail(h, "life").await, told(&[(CREATE, "allow", DONE)]));

    // Off, on, and gone.
    let off = p.set(&id, false).await;
    assert_eq!((off.status, &off.body["active"]), (200, &json!(false)));
    assert_eq!(state_of(h, "life").await, is("inactive", false));
    let on = p
        .put(
            &id,
            &with(user("life", "life@example.com"), "active", json!(true)),
        )
        .await;
    assert_eq!((on.status, &on.body["active"]), (200, &json!(true)));
    assert_eq!(state_of(h, "life").await, is("active", false));
    assert_eq!(p.delete(&id).await.status, 204);
    assert_eq!(state_of(h, "life").await, is("deleted", false));
    let the_story = [
        (CREATE, "allow", DONE),
        (DEACTIVATE, "allow", DONE),
        (ACTIVATE, "allow", DONE),
        (DELETE, "allow", DONE),
    ];
    assert_eq!(trail(h, "life").await, told(&the_story));

    // The old id is nobody's, for every call, and the person is not found.
    assert_eq!(p.delete(&id).await.status, 404);
    assert_eq!(p.get(&at).await.status, 404);
    assert_eq!(p.set(&id, true).await.status, 404);
    assert_eq!(p.set(&id, false).await.status, 404);
    assert_eq!(
        p.put(&id, &user("life", "life@example.com")).await.status,
        404
    );
    let none = p.list(&[("filter", "externalId eq \"life\"")]).await;
    assert_eq!(none.body["totalResults"], 0);
    assert_eq!(trail(h, "life").await, told(&the_story));

    // Created again: another id, and the old one stays nobody's.
    let again = p.made("life").await;
    assert_ne!(again, id);
    assert_eq!(p.get(&at).await.status, 404);
    assert_eq!(p.get(&format!("{USERS}/{again}")).await.status, 200);
    assert_eq!(state_of(h, "life").await, is("active", false));
}

#[tokio::test]
async fn a_repeated_call_changes_nothing_and_writes_no_record() {
    let (h, p) = on_sqlite().await;
    repeated(&h, &p).await;
}

/// A call that changes nothing leaves `meta.lastModified` and the sessions, and writes no record.
pub(in crate::console_oidc::flow_tests::scim_tests) async fn repeated(h: &H, p: &Provider) {
    let id = p.made("again").await;
    let name = name_of("again");
    let whole = user("again", &name);
    let same = [
        with(whole.clone(), "active", json!(true)),
        with(whole.clone(), "active", json!("True")),
        whole.clone(),
    ];
    let before = p.get(&format!("{USERS}/{id}")).await.body;
    let records = log_length(h).await;
    h.clock.advance(Duration::from_secs(100));
    for body in &same {
        let a = p.put(&id, body).await;
        assert_eq!((a.status, &a.body), (200, &before), "{body}");
    }
    for ops in [
        json!([{"op": "replace", "path": "active", "value": true}]),
        json!([{"op": "replace", "value": {"userName": name}}]),
        json!([{"op": "add", "path": "externalId", "value": "again"}]),
        json!([{"op": "replace", "path": "displayName", "value": "Someone"}]),
        json!([{"op": "remove", "path": "nickName"}]),
    ] {
        let a = p.patch(&id, ops.clone()).await;
        assert_eq!((a.status, &a.body), (200, &before), "{ops}");
    }
    // A create of the person who is there.
    let a = p.post(&whole).await;
    assert_eq!(a.refusal(), (409, Some("uniqueness")));
    assert_eq!(log_length(h).await, records);

    // The same for an account that is blocked.
    assert_eq!(p.set(&id, false).await.status, 200);
    let before = p.get(&format!("{USERS}/{id}")).await.body;
    assert_eq!(before["active"], false);
    let records = log_length(h).await;
    h.clock.advance(Duration::from_secs(100));
    let a = p
        .put(&id, &with(whole.clone(), "active", json!(false)))
        .await;
    assert_eq!((a.status, &a.body), (200, &before));
    let a = p.set(&id, false).await;
    assert_eq!((a.status, &a.body), (200, &before));
    // Without `active` a blocked account stays blocked.
    let a = p.put(&id, &whole).await;
    assert_eq!((a.status, &a.body), (200, &before));
    let a = p
        .patch(
            &id,
            json!([{"op": "replace", "path": "title", "value": "x"}]),
        )
        .await;
    assert_eq!((a.status, &a.body), (200, &before));
    // And a create does not lift the block, whatever it says. One with `false` sets the mark
    // beside it, once.
    let a = p.post(&with(whole.clone(), "active", json!(true))).await;
    assert_eq!(a.refusal(), (409, Some("uniqueness")));
    assert_eq!(state_of(h, "again").await, is("inactive", false));
    assert_eq!(log_length(h).await, records);
    for _ in 0..2 {
        let a = p.post(&with(whole.clone(), "active", json!(false))).await;
        assert_eq!(a.refusal(), (409, Some("uniqueness")));
        assert_eq!(state_of(h, "again").await, is("inactive", true));
        assert_eq!(log_length(h).await, records + 1);
    }
}

#[tokio::test]
async fn a_refused_call_blocks_when_it_says_so_and_lifts_nothing() {
    let (h, p) = on_sqlite().await;
    refused(&h, &p).await;
}

/// Each refused change: its answer, and what is left of the account. A `false` that can be read
/// blocks in every one, a `PUT` with the state and a `PATCH` with the mark, after which the account
/// reads as before the call.
pub(in crate::console_oidc::flow_tests::scim_tests) async fn refused(h: &H, p: &Provider) {
    p.made("taken").await;
    let whole = |person: &str| user(person, &name_of(person));
    let mutability = (400, Some("mutability"));
    let value = (400, Some("invalidValue"));
    let taken = (409, Some("uniqueness"));

    // A PUT.
    let puts: Vec<Refused> = vec![
        (
            "another person",
            json!({"externalId": "someone-else"}),
            mutability,
        ),
        (
            "a name in use",
            json!({"userName": name_of("taken")}),
            taken,
        ),
        ("no name", json!({"userName": null}), value),
        ("a name that is no text", json!({"userName": 7}), value),
        (
            "another schema",
            json!({"schemas": ["urn:x"]}),
            (400, Some("invalidSyntax")),
        ),
        (
            "a second `active` that is not read",
            json!({"ACTIVE": "no"}),
            value,
        ),
    ];
    for (n, (what, change, answer)) in puts.iter().enumerate() {
        for active in [Some(false), Some(true), None] {
            let person = format!("put-{n}-{active:?}");
            let id = p.made(&person).await;
            let before = p.get(&format!("{USERS}/{id}")).await.body;
            h.clock.advance(Duration::from_secs(1));
            let mut body = whole(&person);
            for (k, v) in change.as_object().unwrap() {
                body[k] = v.clone();
            }
            if let Some(active) = active {
                body["active"] = active.into();
            }
            let a = p.put(&id, &body).await;
            assert_eq!(a.refusal(), *answer, "{what}, {active:?}: {a:?}");
            let blocked = active == Some(false);
            let after = p.get(&format!("{USERS}/{id}")).await.body;
            assert_eq!(after["userName"], before["userName"], "{what}");
            assert_eq!(after["externalId"], before["externalId"], "{what}");
            assert_eq!(after["active"], !blocked, "{what}, {active:?}");
            if blocked {
                assert_eq!(state_of(h, &person).await, is("inactive", false), "{what}");
                assert_eq!(
                    trail(h, &person).await,
                    told(&[(CREATE, "allow", DONE), (DEACTIVATE, "allow", BY_REFUSED)]),
                    "{what}"
                );
            } else {
                assert_eq!(after, before, "{what}");
                assert_eq!(state_of(h, &person).await, is("active", false), "{what}");
                assert_eq!(trail(h, &person).await, told(&[(CREATE, "allow", DONE)]));
            }
        }
    }

    // A PATCH.
    let op = |path: &str, value: Value| json!({"op": "replace", "path": path, "value": value});
    let patches: Vec<Refused> = vec![
        (
            "another person",
            op("externalId", json!("someone-else")),
            mutability,
        ),
        (
            "a name in use",
            op("userName", json!(name_of("taken"))),
            taken,
        ),
        (
            "an `active` that is not read",
            op("active", json!("no")),
            value,
        ),
        ("an `active` that is null", op("active", json!(null)), value),
        (
            "a filter behind `active`",
            op("active[value eq \"x\"]", json!("x")),
            value,
        ),
        ("a part of `active`", op("active.value", json!("x")), value),
        ("the id", op("id", json!("x")), mutability),
        (
            "no active",
            json!({"op": "remove", "path": "active"}),
            mutability,
        ),
        (
            "no target",
            json!({"op": "remove"}),
            (400, Some("noTarget")),
        ),
        ("no such op", json!({"op": "move", "path": "title"}), value),
        ("no path", op("a b", json!(1)), (400, Some("invalidPath"))),
    ];
    for (n, (what, bad, answer)) in patches.iter().enumerate() {
        for active in [Some(false), Some(true), None] {
            let person = format!("patch-{n}-{active:?}");
            let id = p.made(&person).await;
            let before = p.get(&format!("{USERS}/{id}")).await.body;
            h.clock.advance(Duration::from_secs(1));
            let mut ops: Vec<Value> = active.map(|a| op("active", json!(a))).into_iter().collect();
            ops.push(bad.clone());
            let a = p.patch(&id, json!(ops)).await;
            assert_eq!(a.refusal(), *answer, "{what}, {active:?}: {a:?}");
            // Nothing of the call is stored, not the time either.
            assert_eq!(p.get(&format!("{USERS}/{id}")).await.body, before, "{what}");
            let held = active == Some(false);
            assert_eq!(state_of(h, &person).await, is("active", held), "{what}");
            let mut records = vec![(CREATE, "allow", DONE)];
            if held {
                records.push((DEACTIVATE, "allow", BY_REFUSED));
            }
            assert_eq!(trail(h, &person).await, told(&records), "{what}");
        }
    }

    // Bodies that are no JSON object change nothing, and only a PATCH has no `scimType` for them.
    let id = p.made("broken").await;
    let records = log_length(h).await;
    for body in ["{", "[]", "\"active\"", "{\"active\": false", "null"] {
        let at = format!("{USERS}/{id}");
        let a = p.text("PUT", &at, body).await;
        assert_eq!(a.refusal(), (400, Some("invalidSyntax")), "{body}");
        let a = p.text("POST", USERS, body).await;
        assert_eq!(a.refusal(), (400, Some("invalidSyntax")), "{body}");
        let a = p.text("PATCH", &at, body).await;
        assert_eq!(a.refusal(), (400, None), "{body}");
    }
    assert_eq!(state_of(h, "broken").await, is("active", false));
    assert_eq!(log_length(h).await, records);
}

#[tokio::test]
async fn the_mark_of_a_refused_call_goes_with_the_next_word_of_the_provider() {
    let (h, p) = on_sqlite().await;
    held(&h, &p).await;
}

/// A held account reads as before, a create of it does not lift the mark, and the next accepted
/// `active` of either value does, with its record.
pub(in crate::console_oidc::flow_tests::scim_tests) async fn held(h: &H, p: &Provider) {
    for (person, then, state) in [
        ("held-on", true, is("active", false)),
        ("held-off", false, is("inactive", false)),
    ] {
        let id = p.made(person).await;
        let bad = json!([
            {"op": "replace", "path": "active", "value": false},
            {"op": "replace", "path": "externalId", "value": "someone-else"},
        ]);
        assert_eq!(p.patch(&id, bad.clone()).await.status, 400);
        assert_eq!(state_of(h, person).await, is("active", true));
        // The same again: nothing changes, so no record.
        let records = trail(h, person).await;
        assert_eq!(p.patch(&id, bad).await.status, 400);
        // Nor does a create, or a refused `active: true`, or a call without `active`.
        let whole = user(person, &name_of(person));
        assert_eq!(
            p.post(&with(whole.clone(), "active", json!(true)))
                .await
                .status,
            409
        );
        let lift = with(
            user("someone-else", &name_of(person)),
            "active",
            json!(true),
        );
        assert_eq!(p.put(&id, &lift).await.status, 400);
        assert_eq!(p.put(&id, &whole).await.status, 200);
        assert_eq!(state_of(h, person).await, is("active", true));
        assert_eq!(trail(h, person).await, records);

        let a = p.set(&id, then).await;
        assert_eq!((a.status, &a.body["active"]), (200, &json!(then)));
        assert_eq!(state_of(h, person).await, state);
        let tool = if then { ACTIVATE } else { DEACTIVATE };
        assert_eq!(
            trail(h, person).await,
            told(&[
                (CREATE, "allow", DONE),
                (DEACTIVATE, "allow", BY_REFUSED),
                (tool, "allow", DONE),
            ])
        );
    }
}

#[tokio::test]
async fn a_create_that_makes_no_account_still_blocks() {
    let (h, p) = on_sqlite().await;
    creates(&h, &p).await;
}

/// Every end of a create.
pub(in crate::console_oidc::flow_tests::scim_tests) async fn creates(h: &H, p: &Provider) {
    // `active: false` makes an account that is blocked, and the last record says so.
    let a = p
        .post(&with(user("new-off", "new-off"), "active", json!(false)))
        .await;
    assert_eq!((a.status, &a.body["active"]), (201, &json!(false)), "{a:?}");
    assert_eq!(
        trail(h, "new-off").await,
        told(&[(CREATE, "allow", DONE), (DEACTIVATE, "allow", DONE)])
    );
    // Two different values are a `false`.
    let twice = format!(
        "{{\"schemas\": [{USER_URN:?}], \"externalId\": \"new-both\", \"userName\": \"new-both\", \
         \"active\": true, \"Active\": \"False\"}}"
    );
    let a = p.text("POST", USERS, &twice).await;
    assert_eq!((a.status, &a.body["active"]), (201, &json!(false)), "{a:?}");
    assert_eq!(state_of(h, "new-both").await, is("inactive", false));

    // For a person who is there it sets the mark, beside another mistake too.
    p.made("there").await;
    let off = with(user("there", &name_of("there")), "active", json!(false));
    assert_eq!(p.post(&off).await.refusal(), (409, Some("uniqueness")));
    assert_eq!(state_of(h, "there").await, is("active", true));
    let expected = told(&[(CREATE, "allow", DONE), (DEACTIVATE, "allow", BY_REFUSED)]);
    assert_eq!(trail(h, "there").await, expected);
    assert_eq!(p.post(&off).await.status, 409);
    assert_eq!(trail(h, "there").await, expected);

    // The account that only has the name is another person's.
    p.made("name-holder").await;
    let a = p
        .post(&with(
            user("new-name", &name_of("name-holder")),
            "active",
            json!(false),
        ))
        .await;
    assert_eq!(a.refusal(), (409, Some("uniqueness")));
    assert_eq!(state_of(h, "name-holder").await, is("active", false));

    // What a create cannot be without, and a name of more bytes than are kept.
    let value = (400, Some("invalidValue"));
    let long = "x".repeat(1025);
    for (change, answer) in [
        (json!({"externalId": null}), value),
        (json!({"externalId": ""}), value),
        (json!({"externalId": long}), value),
        (json!({"externalId": 5}), value),
        (json!({"userName": null}), value),
        (json!({"userName": ""}), value),
        (json!({"userName": long}), value),
        (json!({"active": "no"}), value),
        (json!({"active": 0}), value),
        (json!({"active": null}), value),
        (json!({"schemas": []}), (400, Some("invalidSyntax"))),
    ] {
        let mut body = user("no-one", "no-one");
        for (k, v) in change.as_object().unwrap() {
            body[k] = v.clone();
        }
        let a = p.post(&body).await;
        assert_eq!(a.refusal(), answer, "{a:?}");
        assert!(!a.body.to_string().contains(&long), "{a:?}");
    }
    let none = p.list(&[("filter", "userName eq \"no-one\"")]).await;
    assert_eq!(none.body["totalResults"], 0);
    let all = accounts(h).await;
    assert!(all.iter().all(|a| a["external_id"] != "no-one"
        && a["external_id"] != "new-name"
        && a["external_id"] != "someone-else"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_many_creates_at_once_one_makes_the_account() {
    let (h, p) = on_sqlite().await;
    at_once(&h, &p).await;
}

/// Creates of one person at the same time: one answers 201 and the others 409. A create that was
/// recorded and then found the account there has its second record.
pub(in crate::console_oidc::flow_tests::scim_tests) async fn at_once(h: &H, p: &Provider) {
    let body = user("at-once", "at-once");
    let all = futures_util::future::join_all((0..8).map(|_| p.post(&body))).await;
    let count = |status: u16| all.iter().filter(|a| a.status == status).count();
    assert_eq!((count(201), count(409)), (1, 7), "{all:?}");
    assert_eq!(state_of(h, "at-once").await, is("active", false));
    let trail = trail(h, "at-once").await;
    let of = |decision: &str| trail.iter().filter(|r| r.1 == decision).count();
    assert_eq!(of("allow"), of("deny") + 1, "{trail:?}");
}

#[tokio::test]
async fn active_is_read_in_every_form_the_providers_send() {
    let (h, p) = on_sqlite().await;
    forms(&h, &p).await;
}

/// `active` in any case, with and without the URN, as a field, in an object, and as a path, and as
/// a boolean or a word.
pub(in crate::console_oidc::flow_tests::scim_tests) async fn forms(h: &H, p: &Provider) {
    let id = p.made("forms").await;
    let urn = format!("{USER_URN}:active");
    for name in ["active", "Active", "ACTIVE", &urn] {
        for no in [json!(false), json!("False"), json!("false"), json!("FALSE")] {
            for how in ["field", "path", "object"] {
                let a = match how {
                    "field" => {
                        p.put(
                            &id,
                            &with(user("forms", &name_of("forms")), name, no.clone()),
                        )
                        .await
                    }
                    "path" => {
                        p.patch(&id, json!([{"op": "Replace", "path": name, "value": no}]))
                            .await
                    }
                    _ => {
                        p.patch(&id, json!([{"op": "replace", "value": {name: no}}]))
                            .await
                    }
                };
                assert_eq!(
                    (a.status, &a.body["active"]),
                    (200, &json!(false)),
                    "{name} {no} {how}"
                );
                assert_eq!(state_of(h, "forms").await, is("inactive", false));
                assert_eq!(p.set(&id, true).await.status, 200);
            }
        }
    }
    // Twice in one object with two values: blocked, and the answer is a success.
    let twice = format!(
        "{{\"schemas\": [{USER_URN:?}], \"userName\": \"{}\", \"active\": false, \"active\": true}}",
        name_of("forms")
    );
    let a = p.text("PUT", &format!("{USERS}/{id}"), &twice).await;
    assert_eq!((a.status, &a.body["active"]), (200, &json!(false)), "{a:?}");
    assert_eq!(p.set(&id, true).await.status, 200);

    // In a form that is not read: never a success, and the person is blocked all the same.
    let unread = (400, Some("invalidValue"));
    for (n, (name, no)) in [
        ("active", json!({"active": false})),
        ("active", json!([false])),
        ("active", json!([{"value": "False"}])),
        ("active", json!({"value": false})),
        ("active.value", json!(false)),
        ("User.active", json!(false)),
        ("user:Active", json!("False")),
        ("User", json!({"active": false})),
    ]
    .into_iter()
    .enumerate()
    {
        let what = format!("{name} {no}");
        let whole = with(user("forms", &name_of("forms")), name, no.clone());
        // A `PATCH` leaves the account as it was, and so does a create for a person who has one.
        let a = p
            .patch(&id, json!([{"op": "Replace", "path": name, "value": no}]))
            .await;
        let of_path = if name == "User" {
            (400, Some("invalidPath"))
        } else {
            unread
        };
        assert_eq!(a.refusal(), of_path, "{what}");
        assert_eq!(state_of(h, "forms").await, is("active", true), "{what}");
        assert_eq!(p.set(&id, true).await.status, 200);
        let a = p.post(&whole).await;
        assert_eq!(a.refusal(), (409, Some("uniqueness")), "{what}");
        assert_eq!(state_of(h, "forms").await, is("active", true), "{what}");
        assert_eq!(p.set(&id, true).await.status, 200);
        let a = p.put(&id, &whole).await;
        assert_eq!(a.refusal(), unread, "{what}");
        assert_eq!(state_of(h, "forms").await, is("inactive", false), "{what}");
        assert_eq!(p.set(&id, true).await.status, 200);
        // A create for a new person makes no account.
        let person = format!("forms-{n}");
        let a = p
            .post(&with(user(&person, &name_of(&person)), name, no))
            .await;
        assert_eq!(a.refusal(), unread, "{what}");
        assert!(
            accounts(h).await.iter().all(|a| a["external_id"] != person),
            "{what}"
        );
    }

    // Under `active` with what cannot be read, and beside the value of an operation.
    let name = name_of("forms");
    for operation in [
        r#"{"op": "replace", "path": "active", "value": ["\ud83d", 1e999, false]}"#,
        r#"{"op": "replace", "value": {"active": false, "active.value": "\ud83d"}}"#,
        r#"{"op": "replace", "path": "userName", "value": "NAME", "active": false}"#,
        r#"{"op": "replace", "path": "active", "value": true, "active": "False"}"#,
        r#"{"op": "replace", "active": false}"#,
    ] {
        let operation = operation.replace("NAME", &name);
        let text = format!("{{\"schemas\": [{PATCH_URN:?}], \"Operations\": [{operation}]}}");
        let a = p.text("PATCH", &format!("{USERS}/{id}"), &text).await;
        assert_eq!(a.refusal(), unread, "{operation}");
        assert_eq!(state_of(h, "forms").await, is("active", true));
        assert_eq!(p.set(&id, true).await.status, 200);
    }
    // A `true` beside the value is refused, and lifts no block.
    assert_eq!(p.set(&id, false).await.status, 200);
    let operation = json!({"op": "add", "path": "userName", "value": name, "active": true});
    let a = p.patch(&id, json!([operation])).await;
    assert_eq!(a.refusal(), unread);
    assert_eq!(state_of(h, "forms").await, is("inactive", false));
    assert_eq!(p.set(&id, true).await.status, 200);
}

#[tokio::test]
async fn the_list_is_paged_with_and_without_a_filter() {
    let (h, p) = on_sqlite().await;
    pages(&h, &p).await;
}

/// `GET /Users`. Other accounts may be there: the numbers are relative.
pub(in crate::console_oidc::flow_tests::scim_tests) async fn pages(h: &H, p: &Provider) {
    for n in 0..3 {
        h.clock.advance(Duration::from_secs(1));
        p.made(&format!("page-{n}")).await;
    }
    let gone = p.made("page-gone").await;
    assert_eq!(p.delete(&gone).await.status, 204);
    let all = p.get(USERS).await;
    assert_eq!(all.status, 200);
    let total = all.body["totalResults"].as_u64().unwrap();
    let ids = |a: &Answer| -> Vec<String> {
        a.body["Resources"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["externalId"].as_str().unwrap().to_owned())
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
        (vec![("startIndex", "0"), ("count", "1")], 1, &names[..1]),
        (vec![("startIndex", "-3"), ("count", "-1")], 1, &[][..]),
        (
            vec![("startIndex", &last)],
            total,
            &names[names.len() - 1..],
        ),
        (vec![("startIndex", &past)], total + 1, &[]),
        (vec![("count", "0")], 1, &[]),
        (
            vec![("sortBy", "id"), ("sortBy", "x"), ("cursor", "")],
            1,
            &names,
        ),
    ] {
        let a = p.list(&query).await;
        assert_eq!(a.status, 200, "{query:?}");
        assert_eq!(ids(&a), given, "{query:?}");
        assert_eq!(a.body["totalResults"], total, "{query:?}");
        assert_eq!(a.body["startIndex"], start, "{query:?}");
        assert_eq!(a.body["itemsPerPage"], given.len(), "{query:?}");
    }
    let one = ("filter", "externalId eq \"page-1\"");
    for (more, given) in [
        (("startIndex", "1"), 1),
        (("startIndex", "2"), 0),
        (("count", "0"), 0),
    ] {
        let a = p.list(&[one, more]).await;
        assert_eq!(a.body["totalResults"], 1, "{more:?}");
        assert_eq!(a.body["itemsPerPage"], given, "{more:?}");
        assert_eq!(ids(&a).len(), given, "{more:?}");
    }
    for (query, answer) in [
        (vec![one, one], (400, Some("invalidValue"))),
        (vec![("count", "many")], (400, Some("invalidValue"))),
        (
            vec![("filter", "active eq true")],
            (400, Some("invalidFilter")),
        ),
        (
            vec![("filter", "userName co \"a\"")],
            (400, Some("invalidFilter")),
        ),
        (
            vec![("filter", "userName eq \"a\" or externalId eq \"b\"")],
            (400, Some("invalidFilter")),
        ),
        (vec![("filter", "")], (400, Some("invalidFilter"))),
    ] {
        assert_eq!(p.list(&query).await.refusal(), answer, "{query:?}");
    }
}

#[tokio::test]
async fn an_account_of_another_issuer_is_not_there() {
    let (h, p) = on_sqlite().await;
    let now = now(&h);
    other_issuer(&h, &p, |issuer| {
        let new = NewAccount {
            external_id: "foreign".into(),
            user_name: Some("foreign".into()),
            active: true,
            refused: false,
            seen_last_change: None,
        };
        let made = h
            .state
            .unscoped_leases()
            .console_create_account(issuer, &new, &bounds(&h), now)
            .unwrap();
        match made {
            AccountCreate::Created { account, .. } => account.id,
            other => panic!("{other:?}"),
        }
    })
    .await;
    let row = h
        .state
        .unscoped_leases()
        .console_account_by_external_id("https://other.example", "foreign")
        .unwrap()
        .unwrap();
    assert!(row.usable(), "{row:?}");
}

/// No call reads or changes a row of another issuer, and its id and names are free here.
pub(in crate::console_oidc::flow_tests::scim_tests) async fn other_issuer(
    h: &H,
    p: &Provider,
    make: impl FnOnce(&str) -> String,
) {
    let id = make("https://other.example");
    let at = format!("{USERS}/{id}");
    assert_eq!(p.get(&at).await.status, 404);
    assert_eq!(p.set(&id, false).await.status, 404);
    assert_eq!(p.set(&id, true).await.status, 404);
    let off = with(user("foreign", "foreign"), "active", json!(false));
    assert_eq!(p.put(&id, &off).await.status, 404);
    assert_eq!(p.delete(&id).await.status, 404);
    for filter in ["userName eq \"foreign\"", "externalId eq \"foreign\""] {
        let found = p.list(&[("filter", filter)]).await;
        assert_eq!(
            (found.status, &found.body["totalResults"]),
            (200, &json!(0))
        );
    }
    let seen = accounts(h).await;
    assert!(seen.iter().all(|a| a["external_id"] != "foreign"));
    assert_eq!(p.post(&user("foreign", "foreign")).await.status, 201);
}

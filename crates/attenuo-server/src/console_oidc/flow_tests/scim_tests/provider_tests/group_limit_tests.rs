//! The bounds of the calls for groups: the tables, the calls of a minute, the size of a body and the
//! memory of all long ones, and what an answer and the log may say.

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::group_tests::{
    group, group_seen, group_trail, list, on_sqlite, Team, GROUP_CHANGE, GROUP_CREATE,
};
use super::limit_tests::start_with;
use super::*;
use crate::scim::limits::group_body_limit;

fn section(c: &mut Config) -> &mut ConsoleScimSection {
    c.admin_ui.scim.as_mut().unwrap()
}

/// The numbers of groups and members, and their bounds, in the metrics.
fn samples(h: &H) -> [String; 4] {
    ["groups", "groups_max", "group_members", "group_members_max"]
        .map(|name| sample(h, &format!("attenuo_scim_{name}")).to_string())
}

/// A full table refuses a new group or a new member and names its setting. It never refuses a
/// removal, and a higher number opens it.
#[tokio::test]
async fn a_full_table_of_groups_or_members_names_its_setting() {
    let (h, p) = start_with(|c| {
        section(c).max_groups = 2;
        section(c).max_members = 3;
    })
    .await;
    assert_eq!(samples(&h), ["0", "2", "0", "3"]);
    let mut team = Team::of(&h, &p, "full", "abcd").await;
    let one = p.made_group("One", Some("one"), &team.ids("ab")).await;
    let two = p.made_group("Two", Some("two"), &[]).await;
    assert_eq!(samples(&h), ["2", "2", "2", "3"]);
    let full = |a: &Answer, setting: &str| {
        assert_eq!(a.refusal(), (507, None), "{a:?}");
        let detail = a.body["detail"].as_str().unwrap().to_owned();
        assert!(
            detail.contains(&format!("[admin_ui.scim] {setting} = ")),
            "{detail}"
        );
        detail
    };
    full(
        &p.post_group(&group("Three", Some("three"), &[])).await,
        "max_groups",
    );
    // A group that is there is a repeated create, full or not.
    let again = p
        .post_group(&group("One", Some("one"), &team.ids("ab")))
        .await;
    assert_eq!(again.status, 409);

    // A PATCH stores nobody, a PUT those for whom there is room. Both mark the group.
    let add = json!([{"op": "add", "path": "members", "value": list(&team.ids("cd"))}]);
    let detail = full(&p.patch_group(&two, &add).await, "max_members");
    assert!(detail.contains("not taken as members: "), "{detail}");
    assert!(p.members_of(&two).await.is_empty());
    assert_eq!(group_seen(&h, &two).await["incomplete"], true);
    let body = group("Two", Some("two"), &team.ids("cd"));
    let detail = full(&p.put_group(&two, &body).await, "max_members");
    assert!(
        detail.ends_with(&format!("not taken as members: {}", team.id('d'))),
        "{detail}"
    );
    assert_eq!(p.members_of(&two).await, team.set("c"));
    assert_eq!(samples(&h), ["2", "2", "3", "3"]);
    assert_eq!(team.signed_out(&h).await, "");
    // Setting the mark has a record, once.
    assert_eq!(
        group_trail(&h, &two).await,
        told(&[
            (GROUP_CREATE, "allow", DONE),
            (GROUP_CHANGE, "allow", BY_REFUSED)
        ])
    );

    // Whoever leaves makes room.
    let remove =
        json!([{"op": "remove", "path": format!("members[value eq \"{}\"]", team.id('a'))}]);
    assert_eq!(p.patch_group(&one, &remove).await.status, 204);
    assert_eq!(team.signed_out(&h).await, "a");
    assert_eq!(p.put_group(&two, &body).await.status, 200);
    // That was the whole list, so whoever is not on it is signed out: someone was missing.
    assert_eq!(team.signed_out(&h).await, "b");
    assert_eq!(p.delete_group(&one).await.status, 204);
    assert_eq!(samples(&h), ["1", "2", "2", "3"]);
    p.made_group("Three", Some("three"), &[]).await;

    // The next start counts at once, and a higher number opens the tables.
    drop(p);
    let h = restart(h, |c| {
        section(c).max_groups = 3;
        section(c).max_members = 4;
    })
    .await;
    assert_eq!(samples(&h), ["2", "3", "2", "4"]);
    let p = Provider::of(&h).await;
    p.made_group("Four", None, &team.ids("ab")).await;
    assert_eq!(samples(&h), ["3", "3", "4", "4"]);
}

/// From 80 of 100 on, each table has one line in the log.
#[tokio::test]
async fn the_log_warns_before_a_table_of_groups_is_full() {
    let (_h, p) = start_with(|c| {
        section(c).max_groups = 5;
        section(c).max_members = 10;
    })
    .await;
    let mut people = Vec::new();
    for person in ["a", "b", "c", "d"] {
        people.push(p.made(person).await);
    }
    let people: Vec<&str> = people.iter().map(String::as_str).collect();
    let (_guard, log) = crate::scim::listener_tests::debug_lines();
    let warned = |setting: &str| {
        log()
            .lines()
            .filter(|l| l.contains("is nearly full") && l.contains(setting))
            .count()
    };
    p.made_group("marker-1", None, &people).await;
    p.made_group("marker-2", None, &people[..3]).await;
    assert_eq!((warned("max_groups"), warned("max_members")), (0, 0));
    p.made_group("marker-3", None, &people[..1]).await;
    assert_eq!((warned("max_groups"), warned("max_members")), (0, 1));
    p.made_group("marker-4", None, &[]).await;
    p.made_group("marker-5", None, &[]).await;
    assert_eq!((warned("max_groups"), warned("max_members")), (1, 1));
    assert!(!log().contains("marker-"));
}

/// Group removals get through while the lookups, the creates and the calls that only add are at
/// their limit.
#[tokio::test]
async fn group_removals_get_through_while_lookups_are_at_their_limit() {
    let (h, p) = start_with(|c| section(c).requests_per_minute = 8).await;
    let mut team = Team::of(&h, &p, "limit", "abcd").await;
    let one = p.made_group("One", Some("one"), &team.ids("abcd")).await;
    let two = p.made_group("Two", Some("two"), &team.ids("d")).await;
    assert_eq!(p.get(GROUPS).await.status, 200);
    assert_eq!(p.show_group(&one).await.status, 200);
    let add = json!([{"op": "add", "path": "members", "value": list(&team.ids("a"))}]);
    let title = json!([{"op": "replace", "path": "description", "value": "x"}]);
    for refused in [
        p.get(GROUPS).await,
        p.show_group(&one).await,
        p.post_group(&group("New", None, &[])).await,
        p.post_group(&group("One", Some("one"), &[])).await,
        p.patch_group(&two, &add).await,
        p.patch_group(&two, &title).await,
    ] {
        assert_eq!(refused.status, 429, "{refused:?}");
        assert!(refused.headers.contains_key("retry-after"));
    }
    assert_eq!(team.signed_out(&h).await, "");
    // Each call that can take someone out, those that are refused too.
    let remove = |letter: char| {
        let path = format!("members[value eq \"{}\"]", team.id(letter));
        json!([{"op": "remove", "path": path}])
    };
    let (remove_a, remove_b) = (remove('a'), remove('b'));
    assert_eq!(p.patch_group(&one, &remove_a).await.status, 204);
    let bad = json!([remove_b[0], {"op": "copy"}]);
    assert_eq!(p.patch_group(&one, &bad).await.status, 400);
    let body = group("One", Some("one"), &team.ids("bd"));
    assert_eq!(p.put_group(&one, &body).await.status, 200);
    assert_eq!(team.signed_out(&h).await, "abc");
    let rename = json!([{"op": "replace", "path": "displayName", "value": "Two 2"}]);
    assert_eq!(p.patch_group(&two, &rename).await.status, 204);
    assert_eq!(team.signed_out(&h).await, "d");
    assert_eq!(p.delete_group(&two).await.status, 204);
    // Their own count has an end too.
    for _ in 0..3 {
        assert_eq!(p.delete_group(&two).await.status, 404);
    }
    assert_eq!(p.delete_group(&one).await.status, 429);
}

/// A list of as many members as `max_members` allows fits, with a `$ref` and a long `display` for
/// each. A longer body is refused before it is read, and does nothing.
#[tokio::test]
async fn a_list_at_the_member_cap_fits_the_body_limit() {
    const MEMBERS: usize = 300;
    let (h, p) = start_with(|c| section(c).max_members = MEMBERS).await;
    let limit = group_body_limit(MEMBERS);
    let alice = p.made(ALICE).await;
    let session = h.sign_in().await;
    let mut ids = vec![alice];
    ids.extend(many_accounts(&h, MEMBERS - 1));
    let display = "d".repeat(200);
    let members: Vec<Value> = ids
        .iter()
        .map(|id| {
            let at = format!("https://attenuo.example/scim/v2/Users/{id}");
            json!({"value": id, "$ref": at, "type": "User", "display": display})
        })
        .collect();
    let full = with(group("Full", None, &[]), "members", json!(members));
    let text = full.to_string();
    assert!(text.len() > crate::scim::BODY_LIMIT, "it is a long body");
    let made = p.text("POST", GROUPS, &text).await;
    assert_eq!(made.status, 201, "{:?}", made.body.get("detail"));
    assert_eq!(made.body["members"].as_array().unwrap().len(), MEMBERS);
    let id = made.id();
    let at = format!("{GROUPS}/{id}");

    let empty = group("Full", None, &[]).to_string();
    let filled = |size: usize| format!("{empty}{}", " ".repeat(size - empty.len()));
    for method in ["PUT", "PATCH"] {
        let a = p.text(method, &at, &filled(limit + 1)).await;
        assert_eq!(a.status, 413, "{method}: {a:?}");
    }
    let a = p.text("POST", GROUPS, &filled(limit + 1)).await;
    assert_eq!(a.status, 413);
    assert_eq!(p.members_of(&id).await.len(), MEMBERS);
    assert_eq!(group_seen(&h, &id).await["incomplete"], false);
    assert_eq!(h.whoami(&session).await.0, StatusCode::OK);
    // One of exactly that size is read.
    assert_eq!(p.text("PUT", &at, &filled(limit)).await.status, 200);
    assert!(p.members_of(&id).await.is_empty());
    assert_eq!(h.whoami(&session).await.0, StatusCode::UNAUTHORIZED);
    // The body of a call for a user stays short.
    let a = p.text("POST", USERS, &filled(limit)).await;
    assert_eq!(a.status, 413);
}

/// `n` accounts, written to the store; their ids.
fn many_accounts(h: &H, n: usize) -> Vec<String> {
    let bounds = AccountBounds {
        max_accounts: n + 1,
        ..bounds(h)
    };
    let store = h.state.unscoped_leases();
    (0..n)
        .map(|i| {
            let new = NewAccount {
                external_id: format!("many-{i}"),
                user_name: Some(format!("many-{i}")),
                active: true,
                refused: false,
                seen_last_change: None,
            };
            let made = store
                .console_create_account(&h.idp.issuer, &new, &bounds, now(h))
                .unwrap();
            match made {
                AccountCreate::Created { account, .. } => account.id,
                other => panic!("{other:?}"),
            }
        })
        .collect()
}

/// All long bodies share a bound of two full ones. While they come, a short call is served, and a
/// third long one waits and is told to come again. A wrong token takes nothing from it.
#[tokio::test]
async fn long_bodies_share_a_bound_and_hold_no_short_call_up() {
    let (h, p) = start_with(|c| c.limits.request_body_timeout_seconds = 2).await;
    let limits = h.state.scim_limits.as_ref().unwrap();
    let limit = group_body_limit(section(&mut h.cfg.clone()).max_members);
    let (_, full) = limits.long_bodies_free(limit);
    let alice = p.made(ALICE).await;
    let id = p.made_group("Bound", None, &[&alice]).await;
    let session = h.sign_in().await;
    let addr = p.listener.addr;
    let open = |token: &str| {
        let head = format!(
            "PUT {GROUPS}/{id} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {token}\r\n\
             content-type: application/scim+json\r\ncontent-length: {limit}\r\n\r\n{{"
        );
        async move {
            let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
            c.write_all(head.as_bytes()).await.unwrap();
            c
        }
    };
    let status = |mut c: tokio::net::TcpStream| async move {
        let mut seen = vec![0; 4096];
        let n = tokio::time::timeout(Duration::from_secs(20), c.read(&mut seen)).await;
        String::from_utf8_lossy(&seen[9..n.expect("an answer").unwrap()])[..3].to_owned()
    };
    let refused = open("scim-two").await;
    assert_eq!(status(refused).await, "401");
    assert_eq!(limits.long_bodies_free(limit), (2 * full, full));
    let (one, two) = (open(TOKEN).await, open(TOKEN).await);
    let begun = std::time::Instant::now();
    while limits.long_bodies_free(limit).0 > 0 {
        assert!(begun.elapsed() < Duration::from_secs(2), "both are held");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let third = open(TOKEN).await;
    let remove = json!([{"op": "remove", "path": format!("members[value eq \"{alice}\"]")}]);
    assert_eq!(p.patch_group(&id, &remove).await.status, 204);
    assert!(begun.elapsed() < Duration::from_secs(2), "it did not wait");
    assert_eq!(h.whoami(&session).await.0, StatusCode::UNAUTHORIZED);
    // The bodies do not come: a 408 each. The third found no room in the same time, or found it
    // and then had no body.
    assert_eq!(status(one).await, "408");
    assert_eq!(status(two).await, "408");
    let third = status(third).await;
    assert!(["503", "408"].contains(&third.as_str()), "{third}");
    assert_eq!(limits.long_bodies_free(limit), (2 * full, full));
    assert_eq!(p.delete_group(&id).await.status, 204);
}

/// The time that a long body waits for room is not taken from the time that it has to arrive.
#[tokio::test]
async fn a_body_that_waited_for_room_has_its_whole_time() {
    let (h, p) = start_with(|c| {
        c.limits.request_body_timeout_seconds = 2;
        section(c).max_members = 100;
    })
    .await;
    let limits = h.state.scim_limits.as_ref().unwrap();
    let limit = group_body_limit(100);
    let alice = p.made(ALICE).await;
    let id = p.made_group("Bound", None, &[&alice]).await;
    let list = group("Bound", None, &[]).to_string();
    let body = format!("{list}{}", " ".repeat(limit - list.len()));
    for with_length in [true, false] {
        let begin = |more: &'static str| {
            let length = if with_length {
                format!("content-length: {limit}")
            } else {
                "transfer-encoding: chunked".to_owned()
            };
            let head = format!(
                "PUT {GROUPS}/{id} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {TOKEN}\r\n\
                 content-type: application/scim+json\r\nconnection: close\r\n{length}\r\n\r\n{more}"
            );
            let addr = p.listener.addr;
            async move {
                let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
                c.write_all(head.as_bytes()).await.unwrap();
                c
            }
        };
        let all_free = limits.long_bodies_free(limit).0;
        // Two that never come take all the room.
        let room = [
            limits.long_bodies.take(limit, Duration::ZERO).await,
            limits.long_bodies.take(limit, Duration::ZERO).await,
        ];
        let begun = std::time::Instant::now();
        let mut c = begin("").await;
        let (first, last) = body.split_at(limit - 10);
        let part = |text: &str| {
            if with_length {
                text.to_owned()
            } else {
                format!("{:x}\r\n{text}\r\n", text.len())
            }
        };
        let (first, mut last) = (part(first), part(last));
        if !with_length {
            last += "0\r\n\r\n";
        }
        let sent = async {
            c.write_all(first.as_bytes()).await.unwrap();
            c
        };
        let wait = async {
            tokio::time::sleep(Duration::from_millis(1200)).await;
            assert_eq!(limits.long_bodies_free(limit).0, 0);
            drop(room);
        };
        let (mut c, ()) = tokio::join!(sent, wait);
        // Later than its time from the first byte on.
        tokio::time::sleep(Duration::from_millis(1300)).await;
        assert!(begun.elapsed() > Duration::from_secs(2));
        c.write_all(last.as_bytes()).await.unwrap();
        let mut answer = String::new();
        c.read_to_string(&mut answer).await.unwrap();
        assert!(
            answer.starts_with("HTTP/1.1 200 "),
            "{with_length}: {answer}"
        );
        assert_eq!(limits.long_bodies_free(limit).0, all_free);
    }
}

/// An answer names at most ten members, and only by what has the form of an id of ours. No line of
/// the log, at any level that a server is run with, holds a name, an id of the provider or a query.
#[tokio::test]
async fn an_answer_and_the_log_hold_no_value_of_a_group_call() {
    let (_h, p) = on_sqlite().await;
    let (_guard, log) = crate::scim::listener_tests::debug_lines();
    let person = p.made("marker-person").await;
    let id = p
        .made_group("marker-group", Some("marker-external"), &[&person])
        .await;
    let ids: Vec<String> = (0..12)
        .map(|i| format!("2819c223-7f76-453a-919d-4138619046{i:02}"))
        .collect();
    let mut members: Vec<&str> = ids.iter().map(String::as_str).collect();
    let detail = |a: &Answer| a.body["detail"].as_str().unwrap().to_owned();
    let a = p
        .put_group(&id, &group("marker-new", Some("marker-other"), &members))
        .await;
    assert_eq!(a.status, 400);
    assert!(
        detail(&a).ends_with(&format!("{} and 2 more", ids[..10].join(", "))),
        "{a:?}"
    );
    // A removal says so, for the same ids.
    for (path, value, end) in [
        (
            "members".to_owned(),
            list(&members),
            format!("{} and 2 more", ids[..10].join(", ")),
        ),
        (
            format!("members[value eq \"{}\"]", ids[0]),
            json!(null),
            ids[0].clone(),
        ),
    ] {
        let remove = json!([{"op": "remove", "path": path, "value": value}]);
        let a = p.patch_group(&id, &remove).await;
        assert_eq!(a.status, 400);
        assert!(
            detail(&a).ends_with(&format!("; not taken out: {end}")),
            "{a:?}"
        );
    }
    members.truncate(1);
    members.push("marker-member");
    for a in [
        p.put_group(&id, &group("marker-new", None, &members)).await,
        p.post_group(&group("marker-second", None, &members)).await,
    ] {
        assert_eq!(a.status, 400);
        assert!(
            detail(&a).ends_with(&format!("{} and 1 more", ids[0])),
            "{a:?}"
        );
    }
    for answer in [
        p.text("PUT", &format!("{GROUPS}/{id}"), "{\"marker-cut")
            .await,
        p.patch_group(&id, &json!([{"op": "marker-op", "path": "members"}]))
            .await,
        p.patch_group(&id, &json!([{"op": "add", "path": "marker["}]))
            .await,
        p.list_groups(&[("filter", "marker eq \"x\"")]).await,
        p.list_groups(&[("count", "marker")]).await,
    ] {
        assert_eq!(answer.status, 400);
        assert!(!answer.body.to_string().contains("marker"), "{answer:?}");
    }
    let found = p
        .list_groups(&[("filter", "displayName eq \"marker-new\"")])
        .await;
    assert_eq!(found.status, 200);
    assert_eq!(p.delete_group(&id).await.status, 204);
    let lines = log();
    for part in ["DEBUG", "changed a group of console accounts"] {
        assert!(lines.contains(part), "{part}: {lines}");
    }
    let bad: Vec<&str> = lines
        .lines()
        .filter(|l| l.contains("marker") || l.contains(TOKEN))
        .collect();
    assert_eq!(bad, Vec::<&str>::new());
}

/// A removal in which nobody can be read signs nobody out, and the log says so once a minute. It
/// names the group and nothing of the call.
#[tokio::test]
async fn a_removal_that_names_nobody_has_one_line_in_the_log() {
    let (h, p) = on_sqlite().await;
    let (_guard, log) = crate::scim::listener_tests::debug_lines();
    let alice = p.made(ALICE).await;
    let id = p.made_group("Staff", None, &[&alice]).await;
    let session = h.sign_in().await;
    let lines = || {
        let all = log();
        let of = |l: &&str| l.contains("in which no account can be read");
        all.lines()
            .filter(of)
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    // Whoever can be read is signed out, and that is no line.
    let read = json!([{"op": "remove", "path": "members[value eq \"marker\"]", "value": [&alice]}]);
    assert_eq!(p.patch_group(&id, &read).await.status, 400);
    assert_eq!(h.whoami(&session).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(lines(), Vec::<String>::new());
    let session = h.sign_in().await;
    for path in ["members[value eq 7]", "members[type eq \"marker\"]"] {
        let a = p
            .patch_group(&id, &json!([{"op": "remove", "path": path}]))
            .await;
        assert_eq!(a.refusal(), (400, Some("invalidValue")), "{path}");
        assert_eq!(h.whoami(&session).await.0, StatusCode::OK, "{path}");
        let lines = lines();
        assert_eq!(lines.len(), 1, "{path}");
        assert!(lines[0].contains(&id) && !lines[0].contains("marker"));
    }
    // A group that is not there has none.
    let gone = json!([{"op": "remove", "path": "members[value eq 7]"}]);
    assert_eq!(p.patch_group("marker", &gone).await.status, 404);
    assert!(!log().contains("marker"));
}

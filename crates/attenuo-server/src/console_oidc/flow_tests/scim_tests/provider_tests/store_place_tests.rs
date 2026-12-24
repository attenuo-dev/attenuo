//! How many calls of the provider are inside the store at once (ADR-0045 section 8). A call is held
//! there by the hook of a [`Step`], so that nothing here depends on how fast a store is.

use std::collections::BTreeSet;
use std::sync::mpsc;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::fault_tests::{digest, NOT_DONE};
use super::group_tests::{group, group_seen, group_trail, patch, Team};
use super::limit_tests::start_with;
use super::*;
use crate::scim::limits::Step;

/// The next call that comes to a step stops there, until this is dropped.
pub(in super::super) struct HeldAt {
    is_there: mpsc::Receiver<()>,
    _go: mpsc::Sender<()>,
}

impl HeldAt {
    pub(in super::super) fn new(h: &H, step: Step) -> Self {
        let (there, is_there) = mpsc::channel();
        let (go, wait) = mpsc::channel::<()>();
        let hook = move || {
            there.send(()).unwrap();
            // It ends with an error, when `go` is dropped.
            assert!(wait.recv().is_err());
        };
        let limits = h.state.scim_limits.as_ref().unwrap();
        limits.hooks.lock().unwrap().push((step, Box::new(hook)));
        Self { is_there, _go: go }
    }

    pub(in super::super) async fn is_there(&self) -> bool {
        until("the call is held", || self.is_there.try_recv().is_ok()).await;
        true
    }
}

/// Look until `so` holds.
pub(in super::super) async fn until(what: &str, mut so: impl FnMut() -> bool) {
    let begun = std::time::Instant::now();
    while !so() {
        assert!(begun.elapsed() < Duration::from_secs(20), "never: {what}");
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

/// Wait until so many calls are inside the store and so many wait to be. Fails as soon as more are
/// inside, unless it waits for all to be over.
pub(in super::super) async fn at_the_store(h: &H, inside: usize, waiting: usize) {
    let limits = h.state.scim_limits.as_ref().unwrap();
    until(&format!("{inside} inside, {waiting} wait"), || {
        let now = limits.at_the_store();
        let over = (inside, waiting) == (0, 0);
        assert!(over || now.0 <= inside, "{now:?}, not {inside}");
        now == (inside, waiting)
    })
    .await;
}

/// What the gateway does all day: it says that it is ready, it issues a token, and it looks a lease
/// up.
pub(in super::super) async fn the_gateway_answers(h: &H) {
    let r = client().get(h.main.url("/readyz")).send().await.unwrap();
    // A server that has just started is not ready for its DPoP fence, which is not looked at here.
    let v: Value = r.json().await.unwrap();
    for check in ["audit", "audit_append", "leases"] {
        assert_eq!(v["checks"][check], "ok", "{v}");
    }
    let lease = h.mint_lease().await;
    assert!(h.lease_active(&lease).await);
}

/// The calls that `calls` makes, at one moment, in the background.
pub(in super::super) fn at_one_moment<F>(
    n: usize,
    mut call: impl FnMut(usize) -> F,
) -> tokio::task::JoinSet<Answer>
where
    F: std::future::Future<Output = Answer> + Send + 'static,
{
    let mut calls = tokio::task::JoinSet::new();
    for i in 0..n {
        calls.spawn(call(i));
    }
    calls
}

/// On SQLite one call is inside the store, however many there are, and it is the gateway's turn
/// after that one.
#[tokio::test]
async fn one_call_at_a_time_is_inside_the_store() {
    let (h, p) = start_with(|_| {}).await;
    let p = Arc::new(p);
    let alice = p.made(ALICE).await;
    let id = p.made_group("Held", None, &[&alice]).await;

    let held = HeldAt::new(&h, Step::Write);
    let puts = at_one_moment(20, |_| {
        let (p, id, alice) = (p.clone(), id.clone(), alice.clone());
        async move { p.put_group(&id, &group("Held", None, &[&alice])).await }
    });
    assert!(held.is_there().await);
    at_the_store(&h, 1, 19).await;
    the_gateway_answers(&h).await;
    let creates = at_one_moment(5, |i| {
        let p = p.clone();
        let new = user(&format!("new-{i}"), &format!("new-{i}"));
        async move { p.post(&new).await }
    });
    at_the_store(&h, 1, 24).await;
    the_gateway_answers(&h).await;
    drop(held);
    for a in puts.join_all().await {
        assert_eq!(a.status, 200, "{a:?}");
    }
    for a in creates.join_all().await {
        assert_eq!(a.status, 201, "{a:?}");
    }
    at_the_store(&h, 0, 0).await;
}

/// A delete is made before the lookups that waited when it came: not one of them finds the person.
#[tokio::test]
async fn a_delete_overtakes_the_lookups_that_wait() {
    let (h, p) = start_with(|_| {}).await;
    let p = Arc::new(p);
    let alice = p.made(ALICE).await;
    let bob = p.made("bob").await;

    let held = HeldAt::new(&h, Step::Write);
    let first = at_one_moment(1, |_| {
        let (p, bob) = (p.clone(), bob.clone());
        async move { p.put(&bob, &user("bob", "bob")).await }
    });
    assert!(held.is_there().await);
    let lookups = at_one_moment(10, |_| {
        let (p, alice) = (p.clone(), alice.clone());
        async move { p.get(&format!("{USERS}/{alice}")).await }
    });
    at_the_store(&h, 1, 10).await;
    let delete = at_one_moment(1, |_| {
        let (p, alice) = (p.clone(), alice.clone());
        async move { p.delete(&alice).await }
    });
    at_the_store(&h, 1, 11).await;
    drop(held);
    assert_eq!(first.join_all().await[0].status, 200);
    assert_eq!(delete.join_all().await[0].status, 204);
    for a in lookups.join_all().await {
        assert_eq!(a.status, 404, "{a:?}");
    }
}

/// A call that takes access away from a few people is made before the changes of groups that waited
/// when it came. Any other change of a group waits for them: one with a long list, a rename, a delete,
/// one that adds someone, a create, and one that is to show the members. (A list with ids that no
/// account has is answered with a 400, and it is made for the person in it.)
#[tokio::test]
async fn a_short_call_that_takes_access_away_overtakes_the_changes_of_groups() {
    let (h, p) = start_with(|_| {}).await;
    let p = Arc::new(p);
    let bob = p.made("bob").await;
    let load = p.made_group("Load", None, &[&bob]).await;
    let nobody = || uuid::Uuid::new_v4().to_string();
    for (i, (what, overtakes)) in [
        ("delete", true),
        ("deactivate", true),
        ("remove one", true),
        ("remove one of a list", true),
        ("remove one of a long list", false),
        ("remove one and show the members", false),
        ("remove one and add one", false),
        ("add one", false),
        ("create", false),
        ("rename", false),
        ("delete the group", false),
    ]
    .into_iter()
    .enumerate()
    {
        let person = p.made(&format!("person-{i}")).await;
        let team = p
            .made_group(&format!("Team {i}"), None, &[&person, &bob])
            .await;
        let removal = |n: usize| {
            let ids = std::iter::repeat_with(nobody).take(n - 1);
            let ids: Vec<Value> = ids
                .chain([person.clone()])
                .map(|id| json!({ "value": id }))
                .collect();
            json!([{ "op": "remove", "path": "members", "value": ids }])
        };
        let one = json!([{ "op": "remove", "path": format!("members[value eq \"{person}\"]") }]);
        let (user, group_path) = (format!("{USERS}/{person}"), format!("{GROUPS}/{team}"));
        let add = json!({ "op": "add", "path": "members", "value": [{ "value": bob }] });
        let (path, operations) = match what {
            "delete" => (user, None),
            "deactivate" => {
                let off = json!([{ "op": "replace", "path": "active", "value": false }]);
                (user, Some(off))
            }
            "remove one" => (group_path, Some(one)),
            "remove one of a list" => (group_path, Some(removal(100))),
            "remove one of a long list" => (group_path, Some(removal(101))),
            "remove one and show the members" => (group_path + "?attributes=members", Some(one)),
            "remove one and add one" => (group_path, Some(json!([one[0], add]))),
            "add one" => (group_path, Some(json!([add]))),
            "create" => (GROUPS.to_owned(), None),
            "rename" => {
                let other = json!([{ "op": "replace", "path": "displayName", "value": "Other" }]);
                (group_path, Some(other))
            }
            _ => (group_path, None),
        };
        let (method, body) = match operations {
            Some(operations) => ("PATCH", patch(&operations).to_string()),
            // One that is there. Whoever is not on its list is signed out.
            None if what == "create" => {
                ("POST", group(&format!("Team {i}"), None, &[]).to_string())
            }
            None => ("DELETE", String::new()),
        };
        let records = group_trail(&h, &team).await;
        let session = sign_in_as(&h, &format!("person-{i}")).await;

        let before = group_seen(&h, &team).await;
        let first = HeldAt::new(&h, Step::Write);
        let puts = at_one_moment(5, |_| {
            let (p, load, bob) = (p.clone(), load.clone(), bob.clone());
            async move { p.put_group(&load, &group("Load", None, &[&bob])).await }
        });
        assert!(first.is_there().await);
        at_the_store(&h, 1, 4).await;
        let mut call = at_one_moment(1, |_| {
            let (p, path, body) = (p.clone(), path.clone(), body.clone());
            async move { p.text(method, &path, &body).await }
        });
        at_the_store(&h, 1, 5).await;
        let (second, third) = (HeldAt::new(&h, Step::Write), HeldAt::new(&h, Step::Write));
        drop(first);
        assert!(second.is_there().await);
        drop(second);
        // The one after it is held, and four wait.
        assert!(third.is_there().await);
        at_the_store(&h, 1, 3).await;
        if overtakes {
            let done = tokio::time::timeout(Duration::from_secs(20), call.join_next()).await;
            let done = done.unwrap_or_else(|_| panic!("{what} is not made yet"));
            let a = done.unwrap().unwrap();
            assert!(a.status < 500, "{what}: {a:?}");
        } else {
            assert_eq!(group_seen(&h, &team).await, before, "{what}");
            assert_eq!(group_trail(&h, &team).await, records, "{what}");
            assert_eq!(h.whoami(&session).await.0, StatusCode::OK, "{what}");
        }
        drop(third);
        for a in puts.join_all().await {
            assert_eq!(a.status, 200, "{a:?}");
        }
        for a in call.join_all().await {
            assert!(a.status < 500, "{what}: {a:?}");
        }
        at_the_store(&h, 0, 0).await;
    }
}

/// A browser session of the person.
async fn sign_in_as(h: &H, person: &str) -> String {
    idp_names(&h.idp, json!(person));
    h.sign_in().await
}

/// The first call is held inside the one place of the store, and `calls` come in this order and wait.
/// Then all are made. The answers, each at the place of its call.
async fn all_wait(h: &H, p: &Arc<Provider>, calls: &[(&str, String, String)]) -> Vec<Answer> {
    let held = HeldAt::new(h, Step::Write);
    let first = at_one_moment(1, |_| {
        let p = p.clone();
        async move { p.delete("nobody").await }
    });
    assert!(held.is_there().await);
    let mut all = Vec::new();
    for (n, (method, path, body)) in calls.iter().enumerate() {
        let (p, method, path, body) = (p.clone(), (*method).to_owned(), path.clone(), body.clone());
        all.push(tokio::spawn(
            async move { p.text(&method, &path, &body).await },
        ));
        at_the_store(h, 1, n + 1).await;
    }
    drop(held);
    assert_eq!(first.join_all().await[0].status, 404);
    let mut answers = Vec::new();
    for call in all {
        answers.push(call.await.unwrap());
    }
    at_the_store(h, 0, 0).await;
    answers
}

/// The body of a `PATCH` of `active` alone.
fn turn(active: bool) -> String {
    let set = json!([{ "op": "replace", "path": "active", "value": active }]);
    json!({ "schemas": [PATCH_URN], "Operations": set }).to_string()
}

/// A call that gives access waits for the store, and one that comes later and takes access away from
/// the same person goes ahead of it. The first one does not undo that. It changes nothing, and says
/// that it can be sent again. What is sent after that counts.
///
/// The store of `h` has one place.
pub(in super::super) async fn no_call_undoes_a_later_block(h: &H, p: Provider) {
    let p = Arc::new(p);
    let overtaken = |a: &Answer, what: &str| {
        assert_eq!(a.refusal(), (409, None), "{what}: {a:?}");
        let detail = a.body["detail"].as_str().unwrap();
        assert!(detail.contains("send the call again"), "{what}: {detail}");
    };
    // The three ways to say it for an account that is there, whatever it was before.
    let refused = json!({ "schemas": [PATCH_URN], "Operations": [
        { "op": "replace", "path": "active", "value": false }, { "op": "remove" } ] });
    for (n, (before, (method, block), by_patch)) in ["active", "inactive", "held"]
        .into_iter()
        .flat_map(|before| {
            [("PATCH", turn(false)), ("PATCH", refused.to_string())].map(|block| (before, block))
        })
        .flat_map(|(before, block)| [true, false].map(|p| (before, block.clone(), p)))
        .enumerate()
    {
        let what = format!(
            "{before}, {block}, by {}",
            if by_patch { "PATCH" } else { "PUT" }
        );
        let person = format!("later-{n}");
        let id = p.made(&person).await;
        let path = format!("{USERS}/{id}");
        match before {
            "inactive" => assert_eq!(p.set(&id, false).await.status, 200),
            "held" => assert_eq!(
                p.text("PATCH", &path, &refused.to_string()).await.status,
                400
            ),
            _ => {}
        }
        let records = trail(h, &person).await;
        let whole = with(user(&person, &format!("other-{n}")), "active", json!(true)).to_string();
        let gives = if by_patch {
            ("PATCH", path.clone(), turn(true))
        } else {
            ("PUT", path.clone(), whole.clone())
        };
        let answers = all_wait(h, &p, &[gives, (method, path.clone(), block.clone())]).await;
        overtaken(&answers[0], &what);
        let now = seen(h, &person).await;
        assert_eq!(now["may_sign_in"], false, "{what}");
        assert_eq!(now["user_name"], name_of(&person), "{what}");
        // It was refused before its record.
        let new = trail(h, &person).await[records.len()..].to_vec();
        assert!(new.iter().all(|(tool, ..)| tool == DEACTIVATE), "{new:?}");
        assert_eq!(p.text("PUT", &path, &whole).await.status, 200, "{what}");
        assert_eq!(state_of(h, &person).await, is("active", false), "{what}");
    }

    // The other way round nothing is refused: the block comes first and the other call after it.
    let id = p.made("in-order").await;
    let path = format!("{USERS}/{id}");
    let answers = all_wait(
        h,
        &p,
        &[
            ("PATCH", path.clone(), turn(false)),
            ("PATCH", path, turn(true)),
        ],
    )
    .await;
    assert_eq!([answers[0].status, answers[1].status], [200, 200]);
    assert_eq!(state_of(h, "in-order").await, is("active", false));

    // A create, and a delete or a create that is `active: false` after it. Each blocks another way:
    // by the id, by the `externalId`, and by the `userName` alone.
    let new = |person: &str, name: &str| ("POST", USERS.to_owned(), user(person, name).to_string());
    let off = |person: &str, name: &str| {
        let body = with(user(person, name), "active", json!(false)).to_string();
        ("POST", USERS.to_owned(), body)
    };
    p.made("in-use").await;
    let deleted = p.made("was-deleted").await;
    assert_eq!(p.delete(&deleted).await.status, 204);
    let there = p.made("is-there").await;
    let named = p.made("same-name").await;
    let delete = |id: &str| ("DELETE", format!("{USERS}/{id}"), String::new());
    for (what, person, name, later, status) in [
        (
            "deleted",
            "was-deleted",
            "x-1",
            off("was-deleted", "x-2"),
            201,
        ),
        ("there", "is-there", "x-3", delete(&there), 204),
        // The later one makes no account, so nothing in the store tells of it.
        (
            "no row",
            "nobody",
            "x-4",
            off("nobody", &name_of("in-use")),
            409,
        ),
        (
            "name",
            "somebody",
            "NAME.of.same-name@example.com",
            delete(&named),
            204,
        ),
    ] {
        let answers = all_wait(h, &p, &[new(person, name), later]).await;
        assert_eq!(answers[1].status, status, "{what}: {:?}", answers[1]);
        overtaken(&answers[0], what);
        let is_there = accounts(h)
            .await
            .into_iter()
            .find(|a| a["external_id"] == person);
        assert!(is_there.is_none_or(|a| a["may_sign_in"] == false), "{what}");
    }

    // The same while the first one writes its record, with nothing in the store to tell of it.
    let recording = HeldAt::new(h, Step::FirstRecord);
    let create = at_one_moment(1, |_| {
        let p = p.clone();
        async move { p.post(&user("nobody", "x-5")).await }
    });
    assert!(recording.is_there().await);
    let (_, _, body) = off("nobody", &name_of("in-use"));
    assert_eq!(p.text("POST", USERS, &body).await.status, 409);
    drop(recording);
    overtaken(&create.join_all().await[0], "in its record");
    assert!(accounts(h)
        .await
        .iter()
        .all(|a| a["external_id"] != "nobody"));
    assert_eq!(
        records_by(h, &digest(h, "nobody")).await,
        told(&[(CREATE, "allow", DONE), (CREATE, "deny", NOT_DONE)])
    );
    assert_eq!(p.post(&user("nobody", "x-5")).await.status, 201);
    let limits = h.state.scim_limits.as_ref().unwrap();
    assert_eq!(limits.names_kept(), 0);
}

#[tokio::test]
async fn a_call_that_waits_does_not_undo_a_later_block() {
    let (h, p) = start_with(|_| {}).await;
    no_call_undoes_a_later_block(&h, p).await;
}

/// A call arrives with its first byte. A block that is made while the body still comes is later.
#[tokio::test]
async fn a_block_while_the_body_comes_is_the_later_one() {
    let (h, p) = start_with(|_| {}).await;
    let id = p.made(ALICE).await;
    let body = turn(true);
    let head = format!(
        "PATCH {USERS}/{id} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {TOKEN}\r\n\
         content-type: application/scim+json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    let mut c = tokio::net::TcpStream::connect(p.listener.addr)
        .await
        .unwrap();
    c.write_all(head.as_bytes()).await.unwrap();
    let limits = h.state.scim_limits.as_ref().unwrap();
    let free = crate::scim::limits::IN_FLIGHT;
    until("the call is there", || limits.places_left().0 < free).await;
    // It has its place, and may be one step before its number.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(p.set(&id, false).await.status, 200);
    c.write_all(body.as_bytes()).await.unwrap();
    let mut answer = String::new();
    c.read_to_string(&mut answer).await.unwrap();
    assert!(answer.starts_with("HTTP/1.1 409 "), "{answer}");
    assert_eq!(state_of(&h, ALICE).await, is("inactive", false));
}

/// The changes of a group are made in the order in which they came. So whoever is added and then left
/// out is signed out, and whoever is added last is a member.
#[tokio::test]
async fn the_changes_of_a_group_keep_their_order() {
    let (h, p) = start_with(|_| {}).await;
    let p = Arc::new(p);
    let mut team = Team::of(&h, &p, "order", "abcd").await;
    let add_a = json!([{ "op": "add", "path": "members", "value": [{ "value": team.id('a') }] }]);
    let op = |op: &str, letter: char| json!({ "op": op, "path": "members", "value": [{ "value": team.id(letter) }] });
    let calls = |id: &str| {
        let path = format!("{GROUPS}/{id}");
        let put = |ids: &[&str]| group("Order", Some("order"), ids).to_string();
        let patch = |ops: Value| ("PATCH", path.clone(), patch(&ops).to_string());
        vec![
            // An add, and a list that knows nothing of it.
            patch(json!([op("add", 'c')])),
            ("PUT", path.clone(), put(&team.ids("ab"))),
            // A list, and then another member in the place of one of its own.
            patch(json!([op("remove", 'a'), op("add", 'd')])),
        ]
    };
    let id = p.made_group("Order", Some("order"), &team.ids("a")).await;
    let calls = calls(&id);
    let answers = all_wait(&h, &p, &calls).await;
    let answers: Vec<u16> = answers.iter().map(|a| a.status).collect();
    assert_eq!(answers, [204, 200, 204]);
    assert_eq!(team.signed_out(&h).await, "ac");
    assert_eq!(p.members_of(&id).await, team.set("bd"));
    assert_eq!(group_seen(&h, &id).await["incomplete"], false);

    team.sign_in(&h).await;
    // A removal alone goes ahead of the add of the same person: signed out, and stored as a member.
    // The next list says it once more.
    let path = format!("{GROUPS}/{id}");
    let one = |what: &str| {
        let op = json!([{ "op": what, "path": "members", "value": [{ "value": team.id('c') }] }]);
        ("PATCH", path.clone(), patch(&op).to_string())
    };
    let (add, remove) = (one("add"), one("remove"));
    let answers = all_wait(&h, &p, &[add, remove]).await;
    assert_eq!([answers[0].status, answers[1].status], [204, 204]);
    assert_eq!(team.signed_out(&h).await, "c");
    assert_eq!(p.members_of(&id).await, team.set("bcd"));
    team.sign_in(&h).await;
    let list = group("Order", Some("order"), &team.ids("bd"));
    assert_eq!(p.put_group(&id, &list).await.status, 200);
    assert_eq!(team.signed_out(&h).await, "c");

    // The create of a group that is there signs out whoever is not on its list, and nobody who is
    // added after it.
    team.sign_in(&h).await;
    let again = group("Order", Some("order"), &team.ids("bd")).to_string();
    let add = ("PATCH", format!("{GROUPS}/{id}"), patch(&add_a).to_string());
    let answers = all_wait(&h, &p, &[("POST", GROUPS.to_owned(), again), add]).await;
    assert_eq!([answers[0].status, answers[1].status], [409, 204]);
    assert_eq!(team.signed_out(&h).await, "");
    assert_eq!(p.members_of(&id).await, team.set("abd"));
}

/// The metrics say how many calls are inside the store and how many wait to be.
#[tokio::test]
async fn the_metrics_show_the_line_at_the_store() {
    let (h, p) = start_with(|_| {}).await;
    let p = Arc::new(p);
    let shown = || {
        ["inside", "waiting"]
            .map(|state| {
                sample(
                    &h,
                    &format!("attenuo_scim_store_calls{{state=\"{state}\"}}"),
                )
            })
            .map(|n| n.to_string())
    };
    assert_eq!(shown(), ["0", "0"]);
    let held = HeldAt::new(&h, Step::Write);
    let calls = at_one_moment(4, |_| {
        let p = p.clone();
        async move { p.delete("nobody").await }
    });
    assert!(held.is_there().await);
    at_the_store(&h, 1, 3).await;
    assert_eq!(shown(), ["1", "3"]);
    drop(held);
    calls.join_all().await;
    assert_eq!(shown(), ["0", "0"]);
}

/// A panic after the change and before its record: the record is written all the same, or the log and
/// the count have it. The place is free again.
#[tokio::test]
async fn a_panic_after_a_change_does_not_lose_its_record() {
    let (h, p) = start_with(|_| {}).await;
    let limits = h.state.scim_limits.as_ref().unwrap();
    let panics_at = |step: Step| {
        let hook = move || panic!("a test panics at {step:?}");
        limits.hooks.lock().unwrap().push((step, Box::new(hook)));
    };
    let unaudited = || {
        sample(
            &h,
            &format!("attenuo_admin_actions_unaudited_total{{tool=\"{DELETE}\"}}"),
        )
    };
    let bearer = format!("Bearer {TOKEN}");
    for (person, steps, recorded) in [
        ("one", &[Step::Changed][..], true),
        ("two", &[Step::Changed, Step::LateRecord], false),
    ] {
        let id = p.made(person).await;
        for step in steps {
            panics_at(*step);
        }
        if recorded {
            // A slow signer would hold no other call up.
            let state = h.state.clone();
            let hook = move || {
                let limits = state.scim_limits.as_ref().unwrap();
                assert_eq!(limits.at_the_store(), (0, 0));
            };
            let hook = (Step::LateRecord, Box::new(hook) as _);
            limits.hooks.lock().unwrap().push(hook);
        }
        let request = client()
            .delete(p.listener.url(&format!("{USERS}/{id}")))
            .header("authorization", &bearer);
        assert!(request.send().await.is_err(), "{person}");
        at_the_store(&h, 0, 0).await;
        assert!(limits.hooks.lock().unwrap().is_empty(), "{person}");
        assert_eq!(state_of(&h, person).await, is("deleted", false));
        let last = trail(&h, person).await.pop().unwrap();
        let has = last == told(&[(DELETE, "allow", DONE)])[0];
        assert_eq!(has, recorded, "{person}: {last:?}");
        assert_eq!(unaudited() > 0.5, !recorded, "{person}");
    }
}

/// A call that runs out of time while it waits has changed nothing, also later.
#[tokio::test]
async fn a_call_that_runs_out_of_time_while_it_waits_changes_nothing() {
    let (h, p) = start_with(|c| {
        c.limits.request_timeout_seconds = 2;
        c.limits.request_body_timeout_seconds = 1;
    })
    .await;
    let alice = p.made(ALICE).await;
    let bob = p.made("bob").await;
    let id = p.made_group("Staff", None, &[&alice]).await;
    let records = log_length(&h).await;

    let held = HeldAt::new(&h, Step::Write);
    let (rename, new) = (user("bob", "another-name"), user("new", "new"));
    let first = p.put(&bob, &rename);
    let waiting = async {
        assert!(held.is_there().await);
        tokio::join!(
            p.set(&alice, false),
            p.delete(&alice),
            p.delete_group(&id),
            p.post(&new),
        )
    };
    let (first, waited) = tokio::join!(first, waiting);
    for a in [&first, &waited.0, &waited.1, &waited.2, &waited.3] {
        assert_eq!(a.status, 503, "{a:?}");
        let detail = a.body["detail"].as_str().unwrap();
        assert!(detail.starts_with("request_timeout: "), "{detail}");
    }
    // Those that waited are gone from the line. The first is still inside, and its change is made.
    at_the_store(&h, 1, 0).await;
    drop(held);
    at_the_store(&h, 0, 0).await;
    assert_eq!(state_of(&h, ALICE).await, is("active", false));
    assert_eq!(accounts(&h).await.len(), 2);
    assert_eq!(p.members_of(&id).await, BTreeSet::from([alice]));
    assert_eq!(seen(&h, "bob").await["user_name"], "another-name");
    assert_eq!(log_length(&h).await, records);
}

/// The records are written outside of the store's places, the one before a change and the one after
/// it. So a signer that takes its time holds no delete up.
#[tokio::test]
async fn a_record_that_takes_its_time_holds_no_other_call_up() {
    let (h, p) = start_with(|_| {}).await;
    let p = Arc::new(p);
    let alice = p.made(ALICE).await;
    let held = HeldAt::new(&h, Step::FirstRecord);
    let create = at_one_moment(1, |_| {
        let p = p.clone();
        async move { p.post(&user("new", "new")).await }
    });
    assert!(held.is_there().await);
    at_the_store(&h, 0, 0).await;
    assert_eq!(p.delete(&alice).await.status, 204);
    assert_eq!(state_of(&h, ALICE).await, is("deleted", false));
    drop(held);
    assert_eq!(create.join_all().await[0].status, 201);
    assert_eq!(state_of(&h, "new").await, is("active", false));

    let new = seen(&h, "new").await["id"].as_str().unwrap().to_owned();
    let held = HeldAt::new(&h, Step::LateRecords);
    let deactivate = at_one_moment(1, |_| {
        let (p, new) = (p.clone(), new.clone());
        async move { p.set(&new, false).await }
    });
    assert!(held.is_there().await);
    at_the_store(&h, 0, 0).await;
    assert_eq!(state_of(&h, "new").await, is("inactive", false));
    assert_eq!(p.delete(&new).await.status, 204);
    drop(held);
    assert_eq!(deactivate.join_all().await[0].status, 200);
}

/// A create that has its record and finds no place again in time makes no account, and a second
/// record says so.
#[tokio::test]
async fn a_create_that_finds_no_place_again_makes_no_account() {
    let (h, p) = start_with(|c| {
        c.limits.request_timeout_seconds = 2;
        c.limits.request_body_timeout_seconds = 1;
    })
    .await;
    let bob = p.made("bob").await;
    let recording = HeldAt::new(&h, Step::FirstRecord);
    let inside = HeldAt::new(&h, Step::Write);
    let rename = user("bob", "another-name");
    let new = user("new", "new");
    let create = p.post(&new);
    let other = async {
        assert!(recording.is_there().await);
        tokio::join!(p.put(&bob, &rename), async {
            assert!(inside.is_there().await);
            drop(recording);
            at_the_store(&h, 1, 1).await;
        })
    };
    let (create, (other, ())) = tokio::join!(create, other);
    assert_eq!((create.status, other.status), (503, 503));
    // It waited as long as a request may take, and then it left the line.
    at_the_store(&h, 1, 0).await;
    let said = told(&[(CREATE, "allow", DONE), (CREATE, "deny", NOT_DONE)]);
    let begun = std::time::Instant::now();
    while records_by(&h, &digest(&h, "new")).await != said {
        assert!(begun.elapsed() < Duration::from_secs(20), "a second record");
    }
    drop(inside);
    at_the_store(&h, 0, 0).await;
    assert_eq!(accounts(&h).await.len(), 1);
}

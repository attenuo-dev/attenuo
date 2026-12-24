//! The calls for groups on a node of a cluster on Postgres that leads: all that `group_tests` and
//! `group_life_tests` look at on SQLite, and the faults at a commit.

use attenuo_audit::postgres::CommitFault;

use super::cluster_tests::{leader, Faults, NO_RECORD};
use super::provider_tests::group_tests::{
    self as calls, group, group_trail, Team, GROUP_CHANGE, GROUP_CREATE, GROUP_DELETE,
};
use super::provider_tests::{
    group_life_tests as scenarios, told, Provider, BY_REFUSED, DONE, GROUPS,
};
use super::*;
use crate::scim::limits::Step;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_group_calls_work_on_the_leader_of_a_cluster() {
    let test = "the_group_calls_work_on_the_leader_of_a_cluster";
    let Some((db, node, h)) = leader(test).await else {
        return;
    };
    let p = Provider::of(&h).await;
    scenarios::life(&h, &p).await;
    scenarios::pages(&h, &p).await;
    scenarios::names(&h, &p).await;
    scenarios::marks(&h, &p).await;
    scenarios::deleted(&h, &p).await;
    scenarios::provider_shapes(&h, &p).await;
    scenarios::at_once(&h, &p).await;
    let now = now(&h);
    let made = node
        .as_leader(async { scenarios::make_foreign(&h, now) })
        .await;
    scenarios::other_issuer(&h, &p, &made).await;
    db.assert(
        "(SELECT count(*) FROM console_group_members m JOIN console_groups g ON g.id = m.group_id \
         WHERE g.issuer = 'https://other.example' AND g.display_name = 'Foreign') = 1",
    );
    scenarios::overtaken(&h, &p).await;
}

/// Every way to change the members. They make many groups, so they have a test of their own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_group_change_works_on_the_leader_of_a_cluster() {
    let test = "every_group_change_works_on_the_leader_of_a_cluster";
    let Some((_db, _node, h)) = leader(test).await else {
        return;
    };
    let p = Provider::of(&h).await;
    calls::all_puts(&h, &p).await;
    calls::all_patches(&h, &p).await;
    calls::all_refused_patches(&h, &p).await;
    calls::all_repeated_creates(&h, &p).await;
}

/// The store made the change of a group and its answer was lost, or it cannot be told whether it
/// did. What can be seen in the group has its record. Whether someone was signed out cannot be
/// seen, so the log has a line. Nothing of it is a success, and a change that the database took
/// back has neither.
#[tokio::test]
async fn a_group_change_whose_answer_was_lost_has_a_record_or_a_line() {
    let test = "a_group_change_whose_answer_was_lost_has_a_record_or_a_line";
    let Some((db, _node, h)) = leader(test).await else {
        return;
    };
    let db = Arc::new(db);
    let f = Faults {
        h: &h,
        p: Provider::of(&h).await,
    };
    let mut team = Team::of(&h, &f.p, "lost", "ab").await;
    let (_guard, log) = crate::scim::listener_tests::debug_lines();
    let lines = || log().matches(NO_RECORD).count();
    let id_of = |name: &'static str| {
        let f = &f;
        async move {
            let a =
                f.p.list_groups(&[("filter", &format!("displayName eq \"{name}\""))])
                    .await;
            a.body["Resources"][0]["id"].as_str().map(str::to_owned)
        }
    };
    let remove = json!([{"op": "remove", "path": "members"}]);
    let rename = json!([{"op": "replace", "path": "displayName", "value": "Lost 2"}]);
    let unread = json!([{"op": "copy", "path": "members", "value": "x"}]);

    // Taken back for certain.
    f.next(CommitFault::ServerRefused);
    let lost = group("Lost", None, &team.ids("ab"));
    assert_eq!(f.p.post_group(&lost).await.status, 500);
    assert_eq!(id_of("Lost").await, None);
    let id = f.p.made_group("Lost", None, &team.ids("ab")).await;
    for ops in [&remove, &rename, &unread] {
        f.next(CommitFault::ServerRefused);
        assert_eq!(f.p.patch_group(&id, ops).await.status, 500);
    }
    f.next(CommitFault::ServerRefused);
    let fewer = group("Lost", None, &[]);
    assert_eq!(f.p.post_group(&fewer).await.status, 500);
    f.next(CommitFault::ServerRefused);
    assert_eq!(f.p.delete_group(&id).await.status, 500);
    assert!(f.all_ran());
    assert_eq!(team.signed_out(&h).await, "");
    assert_eq!(f.p.members_of(&id).await, team.set("ab"));
    let mut story = vec![(GROUP_CREATE, "allow", DONE)];
    assert_eq!((lines(), group_trail(&h, &id).await), (0, told(&story)));

    // Made, and seen in the group.
    f.next(CommitFault::ErrorAfterCommit);
    let other = group("Other", None, &[]);
    assert_eq!(f.p.post_group(&other).await.status, 500);
    let made = id_of("Other").await.expect("the group was made");
    assert_eq!(group_trail(&h, &made).await, told(&story));
    f.next(CommitFault::ErrorAfterCommit);
    assert_eq!(f.p.patch_group(&id, &rename).await.status, 500);
    assert_eq!(team.signed_out(&h).await, "ab");
    team.sign_in(&h).await;
    f.next(CommitFault::ErrorAfterCommit);
    assert_eq!(f.p.patch_group(&id, &unread).await.status, 500);
    story.extend([
        (GROUP_CHANGE, "allow", DONE),
        (GROUP_CHANGE, "allow", BY_REFUSED),
    ]);
    assert_eq!((lines(), group_trail(&h, &id).await), (0, told(&story)));

    // Made, and not seen: members who left, a repeated create, and a group that cannot be looked at.
    f.next(CommitFault::ErrorAfterCommit);
    let fewer = group("Lost 2", None, &team.ids("b"));
    assert_eq!(f.p.post_group(&fewer).await.status, 500);
    assert_eq!((team.signed_out(&h).await.as_str(), lines()), ("a", 1));
    team.sign_in(&h).await;
    f.next(CommitFault::ErrorAfterCommit);
    assert_eq!(f.p.patch_group(&id, &remove).await.status, 500);
    // The mark was set, so everyone is signed out.
    assert_eq!((team.signed_out(&h).await.as_str(), lines()), ("ab", 2));
    team.sign_in(&h).await;
    assert!(f.p.members_of(&id).await.is_empty());
    f.next(CommitFault::ErrorAfterCommit);
    let away = db.clone();
    f.at(Step::SecondLook, move || {
        away.run("ALTER TABLE console_groups RENAME TO away");
    });
    assert_eq!(f.p.delete_group(&id).await.status, 500);
    db.run("ALTER TABLE away RENAME TO console_groups");
    assert_eq!(lines(), 3);
    assert_eq!(f.p.show_group(&id).await.status, 404);
    assert_eq!(group_trail(&h, &id).await, told(&story));
    // The provider sends it again.
    assert_eq!(f.p.delete_group(&id).await.status, 404);

    // A delete that can be seen.
    f.next(CommitFault::ErrorAfterCommit);
    assert_eq!(f.p.delete_group(&made).await.status, 500);
    assert!(f.all_ran());
    assert_eq!(
        group_trail(&h, &made).await,
        told(&[(GROUP_CREATE, "allow", DONE), (GROUP_DELETE, "allow", DONE)])
    );
    assert_eq!(f.p.get(GROUPS).await.body["totalResults"], 0);
    assert!(!log().contains("Lost") && !log().contains("Other"));
}

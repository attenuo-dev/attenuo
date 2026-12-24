//! What happens to a call for a group when the store or the audit log fails (ADR-0045 section 8).
//! `cluster_tests` has the faults at a commit, on Postgres.

use super::fault_tests::{assert_fault, at_the_bound, sql, UNAUDITED};
use super::group_tests::{
    group, group_trail, list, on_sqlite, Team, GROUP_CHANGE, GROUP_CREATE, GROUP_DELETE,
};
use super::*;

/// With the store away every call answers 500, and nothing changed. The same when the sessions
/// cannot be deleted: then the members are as before too.
#[tokio::test]
async fn a_store_that_fails_changes_no_group() {
    let (h, p) = on_sqlite().await;
    let mut team = Team::of(&h, &p, "fault", "ab").await;
    let id = p.made_group("Fault", None, &team.ids("ab")).await;
    let records = log_length(&h).await;
    let before = p.show_group(&id).await.body;
    let remove = json!([{"op": "remove", "path": "members"}]);
    let bad = json!([{"op": "remove", "path": "members"}, {"op": "copy"}]);
    let name = "ALTER TABLE console_groups RENAME TO away";
    let back = "ALTER TABLE away RENAME TO console_groups";
    let trigger = "CREATE TRIGGER no_delete BEFORE DELETE ON console_sessions \
                   BEGIN SELECT RAISE(ABORT, 'a test fault'); END";
    for (fault, repair) in [(name, back), (trigger, "DROP TRIGGER no_delete")] {
        sql(&h, fault);
        assert_fault(&p.put_group(&id, &group("Fault", None, &[])).await, "put");
        assert_fault(&p.patch_group(&id, &remove).await, "patch");
        assert_fault(&p.patch_group(&id, &bad).await, "a refused patch");
        assert_fault(&p.delete_group(&id).await, "delete");
        let again = p.post_group(&group("Fault", None, &[])).await;
        assert_fault(&again, "a repeated create");
        if fault == name {
            assert_fault(&p.show_group(&id).await, "show");
            assert_fault(&p.get(GROUPS).await, "list");
            assert_fault(&p.post_group(&group("New", None, &[])).await, "create");
        }
        sql(&h, repair);
        assert_eq!(team.signed_out(&h).await, "");
        assert_eq!(p.show_group(&id).await.body, before);
    }
    assert_eq!(log_length(&h).await, records);
}

/// With an audit log that takes no record every change of a group stands, is counted, and has a
/// line at error level that holds what the record would have.
#[tokio::test]
async fn a_group_change_stands_without_its_record() {
    let (h, p) = on_sqlite().await;
    let mut team = Team::of(&h, &p, "record", "abc").await;
    let id = p.made_group("Record", None, &team.ids("abc")).await;
    let records = log_length(&h).await;
    sql(
        &h,
        "CREATE TRIGGER no_record BEFORE INSERT ON audit \
         WHEN NEW.tool LIKE 'admin.console.groups.%' \
         BEGIN SELECT RAISE(ABORT, 'a test fault'); END;",
    );
    let (guard, log) = crate::scim::listener_tests::debug_lines();
    let remove = json!([{"op": "remove", "path": "members", "value": list(&team.ids("a"))}]);
    assert_eq!(p.patch_group(&id, &remove).await.status, 204);
    assert_eq!(team.signed_out(&h).await, "a");
    let body = group("Record", None, &team.ids("c"));
    assert_eq!(p.post_group(&body).await.status, 409);
    assert_eq!(team.signed_out(&h).await, "b");
    let other = p.made_group("Other", None, &[]).await;
    assert_eq!(p.delete_group(&id).await.status, 204);
    assert_eq!(team.signed_out(&h).await, "c");
    assert_eq!(p.show_group(&other).await.status, 200);
    let lines = log();
    drop(guard);
    let count = |tool: &str| sample(&h, &format!("{UNAUDITED}{{tool=\"{tool}\"}}"));
    for (tool, n) in [
        (GROUP_CHANGE, 2.0),
        (GROUP_CREATE, 1.0),
        (GROUP_DELETE, 1.0),
    ] {
        assert!((count(tool) - n).abs() < 0.5, "{tool}");
        let errors = lines
            .lines()
            .filter(|l| l.contains("ERROR") && l.contains(tool))
            .count();
        assert!((f64::from(u32::try_from(errors).unwrap()) - n).abs() < 0.5);
    }
    assert!(lines.contains(&id) && !lines.contains("Record"), "{lines}");
    assert_eq!(log_length(&h).await, records);
}

/// At the bound of the audit log the record of a call that ended a session uses the slack. Nothing
/// else for a group does, so the provider cannot use it up with calls that sign nobody out.
#[tokio::test]
async fn only_a_group_change_that_ends_a_session_uses_the_slack() {
    const EVERY: u64 = 6;
    let h = start(UnknownAccountsRule::Refuse).await;
    let h = restart(h, |c| c.audit.checkpoint_every = EVERY).await;
    let p = Provider::of(&h).await;
    let mut team = Team::of(&h, &p, "slack", "abc").await;
    let id = p.made_group("Slack", None, &team.ids("abc")).await;
    let empty = p.made_group("Empty", None, &[]).await;
    at_the_bound(&h, &p, EVERY).await;
    let at_the_bound = log_length(&h).await;

    // Twice the slack of names, marks, creates and deletes.
    for n in 0..EVERY {
        let body = group(&format!("Empty {n}"), None, &[]);
        assert_eq!(p.put_group(&empty, &body).await.status, 200);
        let made = p.made_group("Short", None, &[]).await;
        assert_eq!(p.delete_group(&made).await.status, 204);
    }
    assert_eq!(log_length(&h).await, at_the_bound);

    let remove = json!([{"op": "remove", "path": "members", "value": list(&team.ids("a"))}]);
    assert_eq!(p.patch_group(&id, &remove).await.status, 204);
    let bad = json!([
        {"op": "remove", "path": "members", "value": list(&team.ids("b"))},
        {"op": "copy"},
    ]);
    assert_eq!(p.patch_group(&id, &bad).await.status, 400);
    assert_eq!(team.signed_out(&h).await, "ab");
    assert_eq!(p.delete_group(&id).await.status, 204);
    assert_eq!(team.signed_out(&h).await, "c");
    assert_eq!(log_length(&h).await, at_the_bound + 3);
    assert_eq!(
        group_trail(&h, &id).await,
        told(&[
            (GROUP_CREATE, "allow", DONE),
            (GROUP_CHANGE, "allow", DONE),
            (GROUP_CHANGE, "allow", BY_REFUSED),
            (GROUP_DELETE, "allow", DONE),
        ])
    );
}

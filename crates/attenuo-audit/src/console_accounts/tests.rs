//! The rules alone: who is taken out of a group, and what an update makes of an account. The
//! same rules through every store are in `tests/conformance/cases/console_accounts.rs`.

use super::*;

const ISSUER: &str = "https://idp.example";

fn set(ids: &[&str]) -> BTreeSet<String> {
    ids.iter().map(|s| (*s).to_owned()).collect()
}

fn ids(ids: &[&str]) -> Vec<String> {
    ids.iter().map(|s| (*s).to_owned()).collect()
}

fn account(id: &str, state: AccountState) -> ConsoleAccount {
    ConsoleAccount {
        id: id.into(),
        issuer: ISSUER.into(),
        external_id: format!("ext-{id}"),
        user_name: format!("{id}@corp.example"),
        state,
        held: false,
        last_change: 0,
        created_at: 1,
        updated_at: 1,
    }
}

/// A group with the members `ann` and `bob`, among the accounts `ann`, `bob`, `cat`, `dan`, and
/// `eve`, who is deleted. Room for 10 members.
struct World {
    group: ConsoleGroup,
    members: BTreeSet<String>,
    accounts: BTreeMap<String, ConsoleAccount>,
    max_members: usize,
    display_name_taken: bool,
    external_id_taken: bool,
}

fn world() -> World {
    let mut accounts: BTreeMap<String, ConsoleAccount> = ["ann", "bob", "cat", "dan"]
        .iter()
        .map(|id| ((*id).to_owned(), account(id, AccountState::Active)))
        .collect();
    accounts.insert("eve".into(), account("eve", AccountState::Deleted));
    World {
        group: ConsoleGroup {
            id: "g".into(),
            issuer: ISSUER.into(),
            display_name: "Admins".into(),
            external_id: Some("ext-g".into()),
            incomplete: false,
            created_at: 1,
            updated_at: 1,
        },
        members: set(&["ann", "bob"]),
        accounts,
        max_members: 10,
        display_name_taken: false,
        external_id_taken: false,
    }
}

impl World {
    fn marked(mut self) -> Self {
        self.group.incomplete = true;
        self
    }

    fn plan(&self, change: &GroupChange) -> GroupPlan {
        plan_group_change(
            &GroupFacts {
                group: &self.group,
                members: &self.members,
                accounts: &self.accounts,
                max_members: self.max_members,
                display_name_taken: self.display_name_taken,
                external_id_taken: self.external_id_taken,
            },
            change,
        )
    }

    fn ops(&self, ops: Vec<MemberOp>) -> GroupPlan {
        self.plan(&GroupChange {
            ops,
            ..GroupChange::default()
        })
    }
}

fn whole(list: &[&str]) -> MemberOp {
    MemberOp::Set {
        ids: ids(list),
        whole: true,
    }
}

fn add(list: &[&str]) -> MemberOp {
    MemberOp::Add { ids: ids(list) }
}

fn remove(list: &[&str]) -> MemberOp {
    MemberOp::Remove { ids: ids(list) }
}

#[test]
fn an_empty_change_changes_nothing() {
    for w in [world(), world().marked()] {
        let p = w.ops(Vec::new());
        assert_eq!(p.group, w.group);
        assert_eq!(p.members, w.members);
        assert!(p.signed_out.is_empty());
        assert_eq!(p.everyone_but, None);
        assert!(p.problems.is_empty());
    }
}

#[test]
fn an_add_signs_nobody_out() {
    let p = world().ops(vec![add(&["cat", "ann"])]);
    assert_eq!(p.members, set(&["ann", "bob", "cat"]));
    assert!(p.signed_out.is_empty());
    assert!(p.problems.is_empty());
    assert!(!p.group.incomplete);
}

#[test]
fn whoever_an_operation_takes_out_is_signed_out() {
    let w = world();
    let p = w.ops(vec![whole(&["bob", "cat"])]);
    assert_eq!(p.members, set(&["bob", "cat"]));
    assert_eq!(p.signed_out, set(&["ann"]));
    assert_eq!(p.everyone_but, None);
    let p = w.ops(vec![remove(&["ann"])]);
    assert_eq!(p.members, set(&["bob"]));
    assert_eq!(p.signed_out, set(&["ann"]));
    // Added and taken out in one call, and taken out and added again.
    let p = w.ops(vec![add(&["cat"]), whole(&["ann", "bob"])]);
    assert_eq!(p.members, set(&["ann", "bob"]));
    assert_eq!(p.signed_out, set(&["cat"]));
    let p = w.ops(vec![remove(&["ann"]), add(&["ann"])]);
    assert_eq!(p.members, set(&["ann", "bob"]));
    assert_eq!(p.signed_out, set(&["ann"]));
}

#[test]
fn a_known_account_to_take_out_is_signed_out_without_being_a_member() {
    let p = world().ops(vec![remove(&["dan", "eve", "ann"])]);
    assert!(p.problems.is_empty(), "{:?}", p.problems);
    assert_eq!(p.signed_out, set(&["ann", "dan", "eve"]));
    assert_eq!(p.members, set(&["bob"]));
}

#[test]
fn an_unknown_id_is_a_problem_and_the_others_count() {
    let w = world();
    let p = w.ops(vec![remove(&["zoe", "ann"])]);
    assert_eq!(p.problems, [GroupProblem::UnknownMembers(ids(&["zoe"]))]);
    assert_eq!(p.signed_out, set(&["ann"]));
    assert_eq!(p.members, set(&["bob"]));
    assert!(!p.group.incomplete, "no member is missing");
    for op in [add(&["zoe", "cat"]), whole(&["zoe", "cat", "ann", "bob"])] {
        let p = w.ops(vec![op]);
        assert_eq!(p.problems, [GroupProblem::UnknownMembers(ids(&["zoe"]))]);
        assert_eq!(p.members, set(&["ann", "bob", "cat"]));
        assert!(p.group.incomplete);
    }
}

#[test]
fn a_deleted_account_is_a_member_only_while_it_is_stored_as_one() {
    let mut w = world();
    let p = w.ops(vec![add(&["eve"])]);
    assert_eq!(p.problems, [GroupProblem::UnknownMembers(ids(&["eve"]))]);
    w.members.insert("eve".into());
    let p = w.ops(vec![whole(&["ann", "bob", "eve"])]);
    assert!(p.problems.is_empty());
    assert!(p.signed_out.is_empty());
    assert_eq!(p.members, set(&["ann", "bob", "eve"]));
    let p = w.ops(vec![whole(&["ann", "bob"])]);
    assert_eq!(p.signed_out, set(&["eve"]));
}

#[test]
fn a_whole_list_on_a_marked_group_leaves_only_the_list_signed_in() {
    let w = world().marked();
    let p = w.ops(vec![whole(&["ann", "cat"])]);
    assert_eq!(p.everyone_but, Some(set(&["ann", "cat"])));
    assert!(!p.group.incomplete);
    // Someone the same call adds later was not on the list.
    let p = w.ops(vec![whole(&["ann"]), add(&["cat"])]);
    assert_eq!(p.everyone_but, Some(set(&["ann"])));
    assert_eq!(p.members, set(&["ann", "cat"]));
    // Not whole, not known, not fitting: the mark stays, and only the members are taken out.
    let part = MemberOp::Set {
        ids: ids(&["ann"]),
        whole: false,
    };
    for op in [part, whole(&["ann", "zoe"])] {
        let p = w.ops(vec![op]);
        assert_eq!(p.everyone_but, None);
        assert_eq!(p.signed_out, set(&["bob"]));
        assert!(p.group.incomplete);
    }
    let mut w = world().marked();
    w.max_members = 2;
    let p = w.ops(vec![whole(&["ann", "bob", "cat"])]);
    assert_eq!(p.everyone_but, None);
    assert!(p.group.incomplete);
}

#[test]
fn a_list_that_is_not_known_to_be_whole_marks_the_group() {
    let p = world().ops(vec![MemberOp::Set {
        ids: ids(&["ann", "bob"]),
        whole: false,
    }]);
    assert!(p.group.incomplete);
    assert!(p.problems.is_empty());
    assert!(p.signed_out.is_empty());
}

#[test]
fn members_that_do_not_fit_are_left_out_and_stored_ones_stay() {
    let mut w = world();
    w.max_members = 3;
    let p = w.ops(vec![add(&["dan", "cat", "dan"])]);
    assert_eq!(p.members, set(&["ann", "bob", "dan"]));
    assert_eq!(p.problems, [GroupProblem::MembersFull(ids(&["cat"]))]);
    assert!(p.group.incomplete);
    // The room that a removal makes is used.
    let p = w.ops(vec![remove(&["ann"]), add(&["dan", "cat"])]);
    assert_eq!(p.members, set(&["bob", "cat", "dan"]));
    assert!(p.problems.is_empty());
    // A cap below what is stored takes nobody out.
    w.max_members = 0;
    let p = w.ops(vec![add(&["ann", "bob", "cat"])]);
    assert_eq!(p.members, set(&["ann", "bob"]));
    assert_eq!(p.problems, [GroupProblem::MembersFull(ids(&["cat"]))]);
    assert!(p.signed_out.is_empty());
}

#[test]
fn a_new_name_signs_out_every_member_before_and_after() {
    let w = world();
    let rename = |name: &str, external_id: Option<&str>| GroupChange {
        display_name: Some(name.into()),
        external_id: external_id.map(str::to_owned),
        ops: vec![remove(&["ann"]), add(&["cat"])],
        ..GroupChange::default()
    };
    for change in [
        rename("Operators", None),
        // Another case is another name for a role mapping.
        rename("ADMINS", None),
        rename("Admins", Some("ext-h")),
    ] {
        let p = w.plan(&change);
        assert_eq!(p.signed_out, set(&["ann", "bob", "cat"]));
        assert_eq!(p.everyone_but, None);
        assert_eq!(Some(&p.group.display_name), change.display_name.as_ref());
        assert!(p.problems.is_empty());
        let p = world().marked().plan(&change);
        assert_eq!(
            p.everyone_but,
            Some(set(&[])),
            "everyone, on a marked group"
        );
        assert!(p.group.incomplete, "it stays marked");
    }
    let p = w.plan(&rename("Admins", Some("ext-g")));
    assert_eq!(p.signed_out, set(&["ann"]), "the same names");
    // A whole list in the same call clears the mark, and everyone is signed out all the same.
    let p = world().marked().plan(&GroupChange {
        display_name: Some("Operators".into()),
        ops: vec![whole(&["ann"])],
        ..GroupChange::default()
    });
    assert_eq!(p.everyone_but, Some(set(&[])));
    assert!(!p.group.incomplete);
}

#[test]
fn a_name_in_use_is_not_stored_and_the_members_are_signed_out() {
    let mut w = world();
    w.external_id_taken = true;
    let p = w.plan(&GroupChange {
        external_id: Some("ext-h".into()),
        ..GroupChange::default()
    });
    assert_eq!(p.problems, [GroupProblem::ExternalIdTaken]);
    assert_eq!(p.group.external_id.as_deref(), Some("ext-g"));
    assert_eq!(p.signed_out, set(&["ann", "bob"]));
    let rename = GroupChange {
        display_name: Some("Operators".into()),
        ..GroupChange::default()
    };
    let mut w = world();
    w.display_name_taken = true;
    assert!(w.plan(&rename).problems.is_empty(), "it has an externalId");
    w.group.external_id = None;
    let p = w.plan(&rename);
    assert_eq!(p.problems, [GroupProblem::DisplayNameTaken]);
    assert_eq!(p.group.display_name, "Admins");
    assert_eq!(p.signed_out, set(&["ann", "bob"]));
    // With an `external_id` of its own from this call, the name may be shared.
    let p = w.plan(&GroupChange {
        external_id: Some("ext-h".into()),
        ..rename
    });
    assert!(p.problems.is_empty());
    assert_eq!(p.group.display_name, "Operators");
}

#[test]
fn a_refused_change_as_a_whole_stores_nothing_signs_out_and_marks() {
    let change = |atomic: bool| GroupChange {
        display_name: Some("Operators".into()),
        external_id: None,
        ops: vec![remove(&["ann"]), add(&["cat", "zoe"])],
        refused: false,
        atomic,
    };
    let w = world();
    let p = w.plan(&change(true));
    assert_eq!(p.members, w.members);
    assert_eq!(p.group.display_name, "Admins");
    assert!(p.group.incomplete);
    assert_eq!(p.signed_out, set(&["ann", "bob", "cat"]));
    assert_eq!(p.problems, [GroupProblem::UnknownMembers(ids(&["zoe"]))]);
    let q = w.plan(&change(false));
    assert_eq!(q.members, set(&["bob", "cat"]));
    assert_eq!(q.group.display_name, "Operators");
    assert_eq!(q.signed_out, p.signed_out);
    // Refused for another part of the call.
    let refused = GroupChange {
        ops: vec![whole(&["ann"])],
        refused: true,
        atomic: true,
        ..GroupChange::default()
    };
    let p = w.plan(&refused);
    assert_eq!(p.problems, [GroupProblem::Refused]);
    assert_eq!(p.members, w.members);
    assert_eq!(p.signed_out, set(&["bob"]));
    assert!(p.group.incomplete);
    // On a marked group the whole list still signs out everyone else, and the mark stays.
    let p = world().marked().plan(&refused);
    assert_eq!(p.everyone_but, Some(set(&["ann"])));
    assert!(p.group.incomplete);
}

#[test]
fn an_update_of_an_account() {
    let before = account("ann", AccountState::Active);
    let update = |active: Option<bool>, refused: bool, atomic: bool| AccountUpdate {
        user_name: Some("new@corp.example".into()),
        active,
        refused,
        atomic,
        ..AccountUpdate::default()
    };
    // Applied.
    let p = plan_account_update(&before, &update(None, false, true), false);
    assert_eq!(p.after.user_name, "new@corp.example");
    assert!(!p.sign_out);
    let p = plan_account_update(&before, &update(Some(false), false, true), false);
    assert_eq!((p.after.state, p.sign_out), (AccountState::Inactive, true));
    // Refused: `active: false` counts, and nothing else does.
    let p = plan_account_update(&before, &update(Some(false), true, true), false);
    assert_eq!(p.after.state, AccountState::Active);
    assert!(p.after.held && p.sign_out && !p.after.usable());
    assert_eq!(p.after.user_name, before.user_name);
    let p = plan_account_update(&before, &update(Some(false), true, false), false);
    assert_eq!(p.after.state, AccountState::Inactive);
    assert!(!p.after.held && p.sign_out);
    assert_eq!(p.after.user_name, before.user_name);
    for active in [None, Some(true)] {
        let p = plan_account_update(&before, &update(active, false, true), true);
        assert_eq!(p.problems, [AccountProblem::UserNameTaken]);
        assert_eq!(p.after, before);
        assert!(!p.sign_out);
    }
    // Held: only a given `active` of an accepted call clears it.
    let held = ConsoleAccount {
        held: true,
        ..before.clone()
    };
    let p = plan_account_update(&held, &update(None, false, false), false);
    assert!(p.after.held && p.sign_out);
    assert!(
        plan_account_update(&held, &update(Some(true), true, true), false)
            .after
            .held
    );
    let p = plan_account_update(&held, &update(Some(true), false, true), false);
    assert!(p.after.usable() && !p.sign_out);
    let p = plan_account_update(&held, &update(Some(false), false, true), false);
    assert_eq!(
        (p.after.state, p.after.held),
        (AccountState::Inactive, false)
    );
    // Another `external_id`, by its case alone.
    let p = plan_account_update(
        &before,
        &AccountUpdate {
            external_id: Some("EXT-ann".into()),
            ..AccountUpdate::default()
        },
        false,
    );
    assert_eq!(p.problems, [AccountProblem::ExternalIdChanged]);
}

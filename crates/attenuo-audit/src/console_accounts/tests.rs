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

/// A `PATCH` with a part the caller refused.
fn refused_patch(ops: Vec<MemberOp>) -> GroupChange {
    GroupChange {
        ops,
        refused: true,
        atomic: true,
        ..GroupChange::default()
    }
}

fn part(list: &[&str]) -> MemberOp {
    MemberOp::Set {
        ids: ids(list),
        whole: false,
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

/// One text for each reason not to store it.
fn not_storable() -> [String; 4] {
    [
        String::new(),
        "a\0".into(),
        "x".repeat(MAX_ACCOUNT_TEXT_BYTES + 1),
        // Two bytes each, three in lower case.
        "\u{130}".repeat(MAX_ACCOUNT_TEXT_BYTES / 2),
    ]
}

#[test]
fn a_text_is_checked_as_given_and_in_lower_case() {
    for bad in not_storable() {
        assert_eq!(Text::of(&bad), None, "{} bytes", bad.len());
    }
    let longest = "X".repeat(MAX_ACCOUNT_TEXT_BYTES);
    for good in ["x", " ", "\u{130}", longest.as_str()] {
        let t = Text::of(good).unwrap();
        assert_eq!((t.text(), t.key()), (good, name_key(good).as_str()));
    }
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
    // Two lists: whoever is not on both of them goes.
    let p = w.ops(vec![whole(&["ann", "cat"]), whole(&["cat", "dan"])]);
    assert_eq!(p.everyone_but, Some(set(&["ann", "cat"])));
    assert_eq!(p.signed_out, set(&["ann", "bob"]));
    // Not whole, not known, not fitting: the mark stays, and only the members are taken out.
    for op in [part(&["ann"]), whole(&["ann", "zoe"])] {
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
    let w = world();
    let p = w.ops(vec![part(&["ann", "bob"])]);
    assert!(p.group.incomplete);
    assert!(p.problems.is_empty());
    assert!(p.signed_out.is_empty());
    // Refused for another part: a PUT marks as well. A PATCH stored nothing of the list, and
    // everyone on it is a stored member, so nobody is missing.
    let mut change = refused_patch(vec![part(&["ann"])]);
    let p = w.plan(&change);
    assert_eq!((p.group.incomplete, &p.members), (false, &w.members));
    assert_eq!(p.signed_out, set(&["bob"]));
    change.atomic = false;
    let p = w.plan(&change);
    assert_eq!((p.group.incomplete, p.members), (true, set(&["ann"])));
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
fn a_name_that_cannot_be_stored_is_a_refused_rename() {
    for bad in not_storable() {
        for atomic in [true, false] {
            for (change, problem) in [
                (
                    GroupChange {
                        display_name: Some(bad.clone()),
                        atomic,
                        ..GroupChange::default()
                    },
                    GroupProblem::DisplayNameNotStorable,
                ),
                (
                    GroupChange {
                        external_id: Some(bad.clone()),
                        atomic,
                        ..GroupChange::default()
                    },
                    GroupProblem::ExternalIdNotStorable,
                ),
            ] {
                let w = world();
                let p = w.plan(&change);
                assert_eq!(p.problems, std::slice::from_ref(&problem));
                assert_eq!((&p.group, &p.members), (&w.group, &w.members));
                assert_eq!(p.signed_out, set(&["ann", "bob"]));
                assert_eq!(p.everyone_but, None);
                let w = world().marked();
                let p = w.plan(&change);
                assert_eq!(p.group, w.group);
                assert_eq!(p.everyone_but, Some(set(&[])), "everyone");
            }
        }
    }
}

#[test]
fn a_refused_change_as_a_whole_stores_nothing_signs_out_and_marks() {
    let change = |atomic: bool| GroupChange {
        display_name: Some("Operators".into()),
        ops: vec![remove(&["ann"]), add(&["cat", "zoe"])],
        atomic,
        ..GroupChange::default()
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
    // On a marked group the new name signs out everyone.
    let p = world().marked().plan(&change(true));
    assert_eq!(p.everyone_but, Some(set(&[])));
}

#[test]
fn a_whole_list_of_a_refused_patch_signs_out_the_members_not_on_it_and_leaves_the_mark() {
    let change = refused_patch(vec![whole(&["ann"])]);
    for w in [world(), world().marked()] {
        let p = w.plan(&change);
        assert_eq!(p.problems, [GroupProblem::Refused]);
        assert_eq!(p.group, w.group, "the mark is as it was");
        assert_eq!(p.members, w.members);
        assert_eq!(p.signed_out, set(&["bob"]));
        assert_eq!(p.everyone_but, None);
    }
    // The same call as a PUT is stored in full: everyone else goes, and the mark is cleared.
    let put = GroupChange {
        atomic: false,
        ..change
    };
    let p = world().marked().plan(&put);
    assert_eq!(p.problems, [GroupProblem::Refused]);
    assert_eq!(p.everyone_but, Some(set(&["ann"])));
    assert!(!p.group.incomplete);
    // A part that cannot be read may name one more: everyone else goes all the same.
    let p = world().marked().plan(&GroupChange {
        unread_members: true,
        ..put
    });
    assert_eq!(p.everyone_but, Some(set(&["ann"])));
    assert!(p.group.incomplete);
}

/// Which refused calls mark a group: those that name someone to add or to keep who is no stored
/// member afterwards. For someone named twice the last operation counts.
#[test]
fn only_someone_wanted_and_not_stored_marks_the_group() {
    // The operations, whether a refused PATCH marks, whether a refused PUT does, and whether
    // the PUT clears a mark that is there: it does with a whole list that is stored in full.
    let cases: &[(Vec<MemberOp>, bool, bool, bool)] = &[
        (vec![], false, false, false),
        (vec![remove(&["ann", "dan"])], false, false, false),
        (vec![remove(&["ann", "zoe"])], false, false, false),
        (vec![remove(&["zoe"]), add(&["bob"])], false, false, false),
        (vec![remove(&["ann"]), add(&["ann"])], false, false, false),
        (vec![add(&["cat"])], true, false, false),
        (vec![add(&["zoe"])], true, true, false),
        (vec![add(&["eve"])], true, true, false),
        (vec![add(&["cat"]), remove(&["cat"])], false, false, false),
        (vec![add(&["zoe"]), remove(&["zoe"])], false, false, false),
        (vec![remove(&["zoe"]), add(&["zoe"])], true, true, false),
        (vec![add(&["zoe"]), whole(&["ann"])], false, false, true),
        (
            vec![whole(&["ann", "zoe"]), remove(&["zoe"])],
            false,
            false,
            false,
        ),
        (vec![whole(&["ann"]), add(&["zoe"])], true, true, false),
        (vec![whole(&["bob", "ann"])], false, false, true),
        (vec![whole(&["bob", "cat"])], true, false, true),
        (vec![whole(&["bob", "zoe"])], true, true, false),
        (vec![whole(&[])], false, false, true),
    ];
    let w = world();
    for (ops, patch, put, put_clears) in cases {
        for (atomic, marks, clears) in [(true, patch, &false), (false, put, put_clears)] {
            let mut change = refused_patch(ops.clone());
            change.atomic = atomic;
            let p = w.plan(&change);
            assert_eq!(p.group.incomplete, *marks, "atomic {atomic}: {ops:?}");
            let p = world().marked().plan(&change);
            assert_eq!(!p.group.incomplete, *clears, "atomic {atomic}: {ops:?}");
            // The caller cannot read a part that may name a member.
            change.unread_members = true;
            assert!(w.plan(&change).group.incomplete, "{ops:?}");
            assert!(world().marked().plan(&change).group.incomplete, "{ops:?}");
        }
    }
    // Known and wanted, with no room.
    let mut full = world();
    full.max_members = 2;
    for atomic in [true, false] {
        let mut change = refused_patch(vec![add(&["cat"])]);
        change.atomic = atomic;
        assert!(full.plan(&change).group.incomplete, "atomic {atomic}");
        change.ops.push(remove(&["cat"]));
        assert!(!full.plan(&change).group.incomplete, "atomic {atomic}");
    }
}

#[test]
fn a_part_that_cannot_be_read_and_may_name_a_member_refuses_the_change() {
    let change = GroupChange {
        ops: vec![add(&["cat"])],
        unread_members: true,
        ..GroupChange::default()
    };
    let p = world().plan(&change);
    assert_eq!(p.problems, [GroupProblem::Refused]);
    assert_eq!(p.members, set(&["ann", "bob", "cat"]), "a PUT stores it");
    assert!(p.group.incomplete);
    let p = world().plan(&GroupChange {
        atomic: true,
        ..change
    });
    assert_eq!(p.members, set(&["ann", "bob"]), "a PATCH does not");
    assert!(p.group.incomplete);
}

#[test]
fn a_repeated_create_stores_nothing() {
    let new = |name: &str, members: &[&str]| NewGroup {
        display_name: name.into(),
        external_id: Some("ext-g".into()),
        members: ids(members),
        refused: false,
        unread_members: false,
    };
    // The list, the name, whom it signs out, whether it marks.
    let cases: &[(&str, &[&str], &[&str], bool)] = &[
        ("Admins", &["bob", "ann"], &[], false),
        ("Admins", &["ann"], &["bob"], false),
        ("Admins", &[], &["ann", "bob"], false),
        ("Admins", &["ann", "bob", "cat"], &[], true),
        ("Admins", &["ann", "zoe"], &["bob"], true),
        ("admins", &["ann", "bob"], &["ann", "bob"], false),
    ];
    for (name, members, out, marks) in cases {
        let w = world();
        let p = w.plan(&repeated_create(&new(name, members)));
        assert_eq!(p.members, w.members, "{name} {members:?}");
        assert_eq!(p.group.display_name, "Admins");
        assert_eq!(p.signed_out, set(out), "{name} {members:?}");
        assert_eq!(p.group.incomplete, *marks, "{name} {members:?}");
        assert_eq!(p.everyone_but, None, "{name} {members:?}");
        let p = world().marked().plan(&repeated_create(&new(name, members)));
        assert!(p.group.incomplete);
        let everyone = (*name != "Admins").then(BTreeSet::new);
        assert_eq!(p.everyone_but, everyone, "{name} {members:?}");
    }
    let p = world().plan(&repeated_create(&NewGroup {
        unread_members: true,
        ..new("Admins", &[])
    }));
    assert!(p.group.incomplete, "a list that cannot be read");
    assert_eq!(p.signed_out, set(&["ann", "bob"]));
}

/// An update that also gives a new user name.
fn update(active: &[bool], refused: bool, atomic: bool) -> AccountUpdate {
    AccountUpdate {
        user_name: Some("new@corp.example".into()),
        active: active.to_vec(),
        refused,
        atomic,
        ..AccountUpdate::default()
    }
}

#[test]
fn an_accepted_update_of_an_account() {
    let before = account("ann", AccountState::Active);
    let p = plan_account_update(&before, &update(&[], false, true), false);
    assert_eq!(p.after.user_name, "new@corp.example");
    assert!(!p.sign_out);
    // The last value is stored, and any `false` signs out.
    for (active, state, out) in [
        (&[true][..], AccountState::Active, false),
        (&[false], AccountState::Inactive, true),
        (&[false, true], AccountState::Active, true),
        (&[true, false], AccountState::Inactive, true),
        (&[false, true, true], AccountState::Active, true),
    ] {
        for held in [false, true] {
            for atomic in [false, true] {
                let before = ConsoleAccount {
                    held,
                    ..before.clone()
                };
                let p = plan_account_update(&before, &update(active, false, atomic), false);
                assert!(p.problems.is_empty());
                assert_eq!((p.after.state, p.sign_out), (state, out), "{active:?}");
                assert!(!p.after.held, "{active:?}: an accepted value clears it");
            }
        }
    }
    // Without a value the mark stays, and an account that is not usable is signed out.
    let held = ConsoleAccount {
        held: true,
        ..before
    };
    let p = plan_account_update(&held, &update(&[], false, false), false);
    assert!(p.after.held && p.sign_out);
}

#[test]
fn a_refused_update_of_an_account() {
    let before = account("ann", AccountState::Active);
    for active in [&[false][..], &[false, true], &[true, false]] {
        let p = plan_account_update(&before, &update(active, true, true), false);
        assert_eq!(p.after.state, AccountState::Active, "{active:?}");
        assert!(p.after.held && p.sign_out && !p.after.usable());
        assert_eq!(p.after.user_name, before.user_name);
        let p = plan_account_update(&before, &update(active, true, false), false);
        assert_eq!(p.after.state, AccountState::Inactive, "{active:?}");
        assert!(!p.after.held && p.sign_out);
        assert_eq!(p.after.user_name, before.user_name);
    }
    let held = ConsoleAccount {
        held: true,
        ..before.clone()
    };
    for active in [&[][..], &[true]] {
        for before in [&before, &held] {
            let p = plan_account_update(before, &update(active, false, true), true);
            assert_eq!(p.problems, [AccountProblem::UserNameTaken]);
            assert_eq!(p.after, *before, "nothing changes, the mark included");
            assert!(!p.sign_out);
        }
    }
    // A mark that is there stays through every kind of refused call.
    for atomic in [true, false] {
        let p = plan_account_update(&held, &update(&[false], true, atomic), false);
        assert!(p.after.held && p.sign_out, "atomic {atomic}");
    }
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

#[test]
fn a_text_that_cannot_be_stored_blocks_like_any_refused_part() {
    let before = account("ann", AccountState::Active);
    for bad in not_storable() {
        for atomic in [true, false] {
            let with = |active: &[bool]| AccountUpdate {
                external_id: Some(bad.clone()),
                user_name: Some(bad.clone()),
                ..update(active, false, atomic)
            };
            let p = plan_account_update(&before, &with(&[false]), false);
            assert_eq!(
                p.problems,
                [
                    AccountProblem::ExternalIdNotStorable,
                    AccountProblem::UserNameNotStorable
                ]
            );
            assert!(p.sign_out && !p.after.usable());
            assert_eq!(p.after.held, atomic);
            assert_eq!(p.after.user_name, before.user_name);
            let p = plan_account_update(&before, &with(&[true]), false);
            assert!(!p.sign_out && p.after == before && p.problems.len() == 2);
        }
    }
}

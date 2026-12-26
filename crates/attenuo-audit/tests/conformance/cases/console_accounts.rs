//! The accounts and groups of console operators (`ConsoleAccountStore`, schema 22, ADR-0045),
//! and what they do to sessions and sign-ins.
//!
//! What every store must do: a write that blocks a person ends every session of that person and
//! no other, in the write itself; a person taken out of a group, by any call, signs in again; a
//! group with a missing member ends everyone's sessions where it cannot name who is out; a
//! refused call takes away and gives nothing, and a mark it sets is no change of the resource; a
//! group is marked when someone wanted as a member is not stored; a name is compared without regard to case and an
//! `externalId` is not; and a sign-in that started before a change makes no session after it,
//! whatever the clocks say. The rules alone are tested in `src/console_accounts/tests.rs`.
//!
//! These are platform rows: every case calls the unscoped store (`db.raw`), the same on the
//! second run for another tenant. The concurrent cases start their threads on a barrier.

use std::collections::BTreeMap;
use std::sync::Barrier;

use attenuo_audit::{
    is_storable_account_text, AccountBounds, AccountCounts, AccountCreate, AccountProblem,
    AccountRule, AccountState, AccountUpdate, AccountUpdated, ConsoleAccount, ConsoleAccountStore,
    ConsoleGroup, ConsoleLimits, ConsoleLogin, ConsoleRevoke, ConsoleSession, ConsoleSessionStore,
    GroupChange, GroupChanged, GroupCounts, GroupCreate, GroupProblem, JoinSettings, MemberOp,
    NewAccount, NewGroup, SessionPut, StepUp, StepUpRequest, UnknownAccounts,
    MAX_ACCOUNT_TEXT_BYTES,
};
use serde_json::Map;

use crate::factory::{Db, Factory};
use crate::harness::other_handle;

const NOW: i64 = 1_800_000_000;
const ISSUER: &str = "https://idp.example";
const OTHER_ISSUER: &str = "https://other.example";

const LIMITS: ConsoleLimits = ConsoleLimits {
    idle_seconds: 900,
    touch_every_seconds: 60,
    clock_step_seconds: 60,
    max_sessions: 50,
    max_sessions_per_subject: 5,
    max_pending_logins: 50,
    max_pending_logins_per_client: 50,
};

const BOUNDS: AccountBounds = AccountBounds {
    sessions: LIMITS,
    max_accounts: 20,
    max_groups: 5,
    max_members: 20,
};

fn key(tag: u8, n: u32) -> [u8; 32] {
    let mut k = [tag; 32];
    k[..4].copy_from_slice(&n.to_be_bytes());
    k
}

fn sessions(db: &Db) -> &dyn ConsoleSessionStore {
    &*db.raw
}

fn accounts(db: &Db) -> &dyn ConsoleAccountStore {
    &*db.raw
}

/// The `externalId` of the person `who`.
fn ext(who: &str) -> String {
    format!("ext-{who}")
}

/// The session `n` of the person `who`. Each person has one `sub` at each issuer.
fn session(n: u32, issuer: &str, who: &str, at: i64) -> ConsoleSession {
    ConsoleSession {
        id_sha256: key(0x5e, n),
        issuer: issuer.into(),
        subject: format!("sub-{who}"),
        display: who.into(),
        claims: Map::new(),
        role: "admin".into(),
        csrf_sha256: key(0xc5, n),
        auth_time: Some(at),
        acr: None,
        created_at: at,
        last_seen: at,
        expires_at: at + 8 * 3600,
        external_id: None,
        client_id: Some("attenuo-console".into()),
    }
}

/// Start the sign-in `n` and take it, as a callback does; its `state`.
fn start(db: &Db, n: u32, at: i64) -> [u8; 32] {
    let login = ConsoleLogin {
        state_sha256: key(0x51, n),
        binding_sha256: key(0xb1, n),
        client: "192.0.2.1".into(),
        created_at: at,
        expires_at: at + 600,
    };
    sessions(db).console_put_login(&login, &LIMITS, at).unwrap();
    assert!(sessions(db)
        .console_take_login(&login.state_sha256, &login.binding_sha256, &LIMITS, at)
        .unwrap()
        .is_some());
    login.state_sha256
}

fn rule(external_id: &str, unknown: UnknownAccounts) -> AccountRule<'_> {
    AccountRule {
        external_id,
        unknown,
    }
}

/// Finish the sign-in `state` of `who` as the session `n`.
fn finish(
    db: &Db,
    state: &[u8; 32],
    n: u32,
    who: &str,
    unknown: UnknownAccounts,
    at: i64,
) -> SessionPut {
    let external_id = ext(who);
    sessions(db)
        .console_finish_sign_in(
            state,
            &session(n, ISSUER, who, at),
            Some(&rule(&external_id, unknown)),
            &LIMITS,
            at,
        )
        .unwrap()
}

const CREATED: SessionPut = SessionPut::Created { ended: 0 };

/// Sign `who` in as the session `n`, with an account or, under `Allow`, without one.
fn sign_in(db: &Db, n: u32, who: &str) {
    let state = start(db, n, NOW);
    assert_eq!(
        finish(db, &state, n, who, UnknownAccounts::Allow, NOW),
        CREATED,
        "{who} signs in"
    );
}

/// Which of the sessions 1 to `max` are live.
fn live(db: &Db, max: u32) -> Vec<u32> {
    (1..=max)
        .filter(|n| {
            sessions(db)
                .console_peek_session(&key(0x5e, *n), &LIMITS, NOW)
                .unwrap()
                .is_some()
        })
        .collect()
}

fn new_account(who: &str, active: bool) -> NewAccount {
    NewAccount {
        external_id: ext(who),
        user_name: Some(format!("{who}@corp.example")),
        active,
        refused: false,
        seen_last_change: None,
    }
}

fn create(db: &Db, new: &NewAccount) -> AccountCreate {
    accounts(db)
        .console_create_account(ISSUER, new, &BOUNDS, NOW)
        .unwrap()
}

/// A new active account of `who`.
fn person(db: &Db, who: &str) -> ConsoleAccount {
    match create(db, &new_account(who, true)) {
        AccountCreate::Created { account, .. } => account,
        other => panic!("{who} was not created: {other:?}"),
    }
}

/// A new active account for each name, signed in as the sessions 1, 2 and so on.
fn people(db: &Db, names: &[&str]) -> Vec<ConsoleAccount> {
    (1..)
        .zip(names)
        .map(|(n, who)| {
            let a = person(db, who);
            sign_in(db, n, who);
            a
        })
        .collect()
}

fn update(db: &Db, id: &str, update: &AccountUpdate) -> AccountUpdated {
    accounts(db)
        .console_update_account(ISSUER, id, update, &BOUNDS, NOW)
        .unwrap()
        .expect("the account is there")
}

fn active(on: bool) -> AccountUpdate {
    actives(&[on])
}

/// An update that gives these values of `active`, in this order.
fn actives(values: &[bool]) -> AccountUpdate {
    AccountUpdate {
        active: values.to_vec(),
        ..AccountUpdate::default()
    }
}

/// Block an account and let it in again.
fn off_and_on(db: &Db, id: &str) {
    assert!(!update(db, id, &active(false)).after.usable());
    assert!(update(db, id, &active(true)).after.usable());
}

fn ids(of: &[&ConsoleAccount]) -> Vec<String> {
    of.iter().map(|a| a.id.clone()).collect()
}

fn new_group(name: &str, members: &[&ConsoleAccount]) -> NewGroup {
    NewGroup {
        display_name: name.into(),
        external_id: Some(format!("ext-{name}")),
        members: ids(members),
        refused: false,
        unread_members: false,
    }
}

fn create_group(db: &Db, new: &NewGroup, bounds: &AccountBounds) -> GroupCreate {
    accounts(db)
        .console_create_group(ISSUER, new, bounds, NOW)
        .unwrap()
}

/// A new group with these members, stored in full.
fn group(db: &Db, name: &str, members: &[&ConsoleAccount]) -> ConsoleGroup {
    match create_group(db, &new_group(name, members), &BOUNDS) {
        GroupCreate::Created { group, problems } if problems.is_empty() => {
            assert!(!group.incomplete);
            group
        }
        other => panic!("{name} was not created in full: {other:?}"),
    }
}

/// A new group marked `incomplete` with these members: one more was named, and is not known.
fn marked_group(db: &Db, name: &str, members: &[&ConsoleAccount]) -> ConsoleGroup {
    let mut new = new_group(name, members);
    new.members.push("nobody".into());
    match create_group(db, &new, &BOUNDS) {
        GroupCreate::Created { group, problems } => {
            assert_eq!(
                problems,
                [GroupProblem::UnknownMembers(vec!["nobody".into()])]
            );
            assert!(group.incomplete);
            group
        }
        other => panic!("{name} was not created: {other:?}"),
    }
}

fn change(db: &Db, id: &str, change: &GroupChange) -> GroupChanged {
    accounts(db)
        .console_change_group(ISSUER, id, change, &BOUNDS, NOW)
        .unwrap()
        .expect("the group is there")
}

fn ops(ops: Vec<MemberOp>) -> GroupChange {
    GroupChange {
        ops,
        ..GroupChange::default()
    }
}

fn set(ids: Vec<String>) -> MemberOp {
    MemberOp::Set { ids, whole: true }
}

fn rename(name: &str) -> GroupChange {
    GroupChange {
        display_name: Some(name.into()),
        ..GroupChange::default()
    }
}

/// The names of the members the group shows, in order.
fn members(db: &Db, id: &str) -> Vec<String> {
    let shown = accounts(db).console_group(ISSUER, id).unwrap().unwrap();
    let mut names: Vec<String> = shown
        .members
        .iter()
        .map(|a| a.external_id["ext-".len()..].to_owned())
        .collect();
    names.sort_unstable();
    names
}

fn stored(db: &Db, id: &str) -> ConsoleAccount {
    accounts(db).console_account(ISSUER, id).unwrap().unwrap()
}

/// The account of `who` in any state, from the list with the deleted ones.
fn any_state(db: &Db, who: &str) -> ConsoleAccount {
    accounts(db)
        .console_list_accounts(ISSUER, true, 0, 100)
        .unwrap()
        .rows
        .into_iter()
        .find(|a| a.external_id == ext(who))
        .unwrap()
}

pub fn a_block_ends_every_session_of_the_account_and_no_other(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let ann = &people(&db, &["ann", "bob"])[0];
    // The same `externalId` at another issuer is another person.
    let away = accounts(&db)
        .console_create_account(OTHER_ISSUER, &new_account("ann", true), &BOUNDS, NOW)
        .unwrap();
    let AccountCreate::Created { account: away, .. } = away else {
        panic!("{name}: {away:?}");
    };
    sign_in(&db, 3, "ann");
    // A session of hers that ended by idle time: deleted with the others, and not counted.
    let old = ConsoleSession {
        external_id: Some(ext("ann")),
        ..session(4, ISSUER, "ann", NOW - 2_000)
    };
    sessions(&db)
        .console_create_session(&old, &LIMITS, NOW)
        .unwrap();
    let done = update(&db, &ann.id, &active(false));
    assert_eq!(done.sessions, 2, "{name}: the live ones");
    assert_eq!(done.after.state, AccountState::Inactive, "{name}");
    assert!(done.problems.is_empty(), "{name}");
    assert_eq!(live(&db, 4), [2], "{name}: bob stays");
    assert!(
        !sessions(&db).console_delete_session(&key(0x5e, 4)).unwrap(),
        "{name}: the ended one is gone too"
    );
    assert_eq!(stored(&db, &ann.id), done.after, "{name}: as answered");
    assert!(done.after.last_change > ann.last_change, "{name}");
    assert_eq!(
        accounts(&db)
            .console_account(OTHER_ISSUER, &away.id)
            .unwrap()
            .as_ref(),
        Some(&away),
        "{name}: another issuer's row is not touched"
    );
    // A row of another issuer cannot be reached by its id.
    for (issuer, id) in [(OTHER_ISSUER, &ann.id), (ISSUER, &away.id)] {
        assert_eq!(accounts(&db).console_account(issuer, id).unwrap(), None);
        assert_eq!(
            accounts(&db)
                .console_update_account(issuer, id, &active(false), &BOUNDS, NOW)
                .unwrap(),
            None,
            "{name}"
        );
        assert_eq!(
            accounts(&db)
                .console_delete_account(issuer, id, &BOUNDS, NOW)
                .unwrap(),
            None,
            "{name}"
        );
    }
    // A block of someone without a session is written down too, and never goes back.
    let again = update(&db, &ann.id, &active(false));
    assert_eq!(again.sessions, 0, "{name}");
    assert!(again.after.last_change > done.after.last_change, "{name}");
}

pub fn an_account_of_another_issuer_keeps_its_sessions(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let ann = person(&db, "ann");
    sign_in(&db, 1, "ann");
    let theirs = ConsoleSession {
        external_id: Some(ext("ann")),
        ..session(2, OTHER_ISSUER, "ann", NOW)
    };
    sessions(&db)
        .console_create_session(&theirs, &LIMITS, NOW)
        .unwrap();
    assert_eq!(update(&db, &ann.id, &active(false)).sessions, 1, "{name}");
    assert_eq!(live(&db, 2), [2], "{name}: a block");
    // Nor does a sign-out of everyone reach another issuer.
    let g = marked_group(&db, "g", &[]);
    change(&db, &g.id, &rename("h"));
    assert_eq!(live(&db, 2), [2], "{name}: everyone");
}

/// Two issuers with the same names: a search, the cap of the members and a sign-out of everyone
/// each stay with the issuer of the call.
pub fn a_name_the_cap_and_a_sign_out_stay_with_one_issuer(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let all = people(&db, &["ann", "bob"]);
    let there = accounts(&db)
        .console_create_account(OTHER_ISSUER, &new_account("ann", true), &BOUNDS, NOW)
        .unwrap();
    let AccountCreate::Created { account: away, .. } = there else {
        panic!("{name}: {there:?}");
    };
    // Each issuer has room for two members, and the other one has used its own.
    let two = AccountBounds {
        max_members: 2,
        ..BOUNDS
    };
    let theirs = ["admins", "operators"].map(|n| {
        let made = accounts(&db)
            .console_create_group(OTHER_ISSUER, &new_group(n, &[&away]), &two, NOW)
            .unwrap();
        let GroupCreate::Created { group, problems } = made else {
            panic!("{name}: {made:?}");
        };
        assert!(problems.is_empty(), "{name}: {problems:?}");
        group
    });
    let made = create_group(&db, &new_group("admins", &[&all[0], &all[1]]), &two);
    let GroupCreate::Created { group: ours, .. } = made else {
        panic!("{name}: {made:?}");
    };
    assert_eq!(members(&db, &ours.id), ["ann", "bob"], "{name}: they fit");
    assert!(!ours.incomplete, "{name}");
    for (issuer, group) in [(ISSUER, &ours), (OTHER_ISSUER, &theirs[0])] {
        let found = accounts(&db)
            .console_groups_by_display_name(issuer, "Admins")
            .unwrap();
        assert_eq!(found, std::slice::from_ref(group), "{name}: {issuer}");
    }
    // Everyone of this issuer is signed out, by a rename of a marked group and by a list that
    // completes one. A sign-in in progress at the other issuer goes on.
    let marked = marked_group(&db, "marked", &[]);
    let state = start(&db, 3, NOW);
    let before = any_state(&db, "ann").last_change;
    change(&db, &marked.id, &rename("other"));
    let done = change(&db, &marked.id, &ops(vec![set(ids(&[&all[1]]))]));
    assert!(!done.after.incomplete, "{name}");
    assert!(any_state(&db, "ann").last_change > before, "{name}");
    let now = accounts(&db)
        .console_account(OTHER_ISSUER, &away.id)
        .unwrap();
    assert_eq!(now, Some(away), "{name}: not touched");
    let external_id = ext("ann");
    let put = sessions(&db)
        .console_finish_sign_in(
            &state,
            &session(3, OTHER_ISSUER, "ann", NOW),
            Some(&rule(&external_id, UnknownAccounts::Refuse)),
            &LIMITS,
            NOW,
        )
        .unwrap();
    assert_eq!(put, CREATED, "{name}: at the other issuer");
}

pub fn a_deleted_account_stays_blocked_until_it_is_created_again(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let all = people(&db, &["ann", "bob"]);
    let (ann, bob) = (&all[0], &all[1]);
    let g = group(&db, "admins", &[ann, bob]);
    let deleted = accounts(&db)
        .console_delete_account(ISSUER, &ann.id, &BOUNDS, NOW)
        .unwrap()
        .unwrap();
    assert_eq!((deleted.sessions, &deleted.before), (1, ann), "{name}");
    assert_eq!(live(&db, 2), [2], "{name}");
    // The row stays and blocks, and only the admin's list shows it.
    let state = start(&db, 10, NOW);
    assert_eq!(
        finish(&db, &state, 10, "ann", UnknownAccounts::Allow, NOW),
        SessionPut::AccountInactive,
        "{name}"
    );
    let row = any_state(&db, "ann");
    assert_eq!(row.state, AccountState::Deleted, "{name}");
    assert_eq!(
        accounts(&db).console_account(ISSUER, &ann.id).unwrap(),
        None
    );
    for found in [
        accounts(&db).console_account_by_user_name(ISSUER, &ann.user_name),
        accounts(&db).console_account_by_external_id(ISSUER, &ann.external_id),
    ] {
        assert_eq!(found.unwrap(), None, "{name}");
    }
    assert_eq!(members(&db, &g.id), ["bob"], "{name}: not shown");
    assert_eq!(
        accounts(&db)
            .console_groups_of_accounts(ISSUER, std::slice::from_ref(&ann.id))
            .unwrap(),
        BTreeMap::new(),
        "{name}"
    );
    assert_eq!(
        accounts(&db)
            .console_delete_account(ISSUER, &ann.id, &BOUNDS, NOW)
            .unwrap(),
        None,
        "{name}: deleted twice"
    );
    // Only a create may bring her back: her id is unknown to a change, whatever it says.
    for u in [active(true), active(false), AccountUpdate::default()] {
        let done = accounts(&db)
            .console_update_account(ISSUER, &ann.id, &u, &BOUNDS, NOW)
            .unwrap();
        assert_eq!(done, None, "{name}: {u:?}");
        assert_eq!(any_state(&db, "ann"), row, "{name}: {u:?}");
    }
    // Her user name is free, and while another has it she cannot come back with it.
    let cat = NewAccount {
        user_name: Some(ann.user_name.clone()),
        ..new_account("cat", true)
    };
    assert!(matches!(create(&db, &cat), AccountCreate::Created { .. }));
    assert_eq!(
        create(&db, &new_account("ann", true)),
        AccountCreate::UserNameTaken { sessions: 0 },
        "{name}"
    );
    assert_eq!(any_state(&db, "ann"), row, "{name}: nothing changed");
    // One that says she may not sign in is a sign-out of hers, though she has no session.
    assert_eq!(
        create(&db, &new_account("ann", false)),
        AccountCreate::UserNameTaken { sessions: 0 },
        "{name}"
    );
    let signed_out = any_state(&db, "ann");
    assert!(signed_out.last_change > row.last_change, "{name}");
    let row = ConsoleAccount {
        last_change: signed_out.last_change,
        ..row
    };
    assert_eq!(signed_out, row, "{name}: and nothing else");
    // Created again, also at the cap: a new id, her memberships and her `last_change`.
    let full = AccountBounds {
        max_accounts: 0,
        ..BOUNDS
    };
    let back = NewAccount {
        user_name: Some("ann.new@corp.example".into()),
        ..new_account("ann", true)
    };
    let made = accounts(&db)
        .console_create_account(ISSUER, &back, &full, NOW + 5)
        .unwrap();
    let AccountCreate::Created {
        account,
        again: true,
        sessions: 0,
    } = made
    else {
        panic!("{name}: {made:?}");
    };
    assert_ne!(account.id, ann.id, "{name}: a new id");
    assert!(account.usable(), "{name}");
    assert_eq!(account.last_change, row.last_change, "{name}: kept");
    assert_eq!(account.created_at, NOW + 5, "{name}");
    assert_eq!(members(&db, &g.id), ["ann", "bob"], "{name}: moved");
    assert_eq!(stored(&db, &account.id), account, "{name}");
    // Taken out of the group later, she is signed out: the membership was hers.
    sign_in(&db, 1, "ann");
    let done = change(
        &db,
        &g.id,
        &ops(vec![MemberOp::Remove {
            ids: vec![account.id],
        }]),
    );
    assert_eq!((done.sessions, live(&db, 2)), (1, vec![2]), "{name}");
}

pub fn an_account_is_created_once_and_a_create_can_block(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let ann = person(&db, "ann");
    sign_in(&db, 1, "ann");
    // Sent again with another user name: it is there, and nothing changes.
    let other = NewAccount {
        user_name: Some("other@corp.example".into()),
        ..new_account("ann", true)
    };
    assert_eq!(
        create(&db, &other),
        AccountCreate::Exists {
            before: ann.clone(),
            after: ann.clone(),
            sessions: 0
        },
        "{name}"
    );
    assert_eq!(live(&db, 1), [1], "{name}");
    // Sent again with `active: false`: she is held, and nothing of the call is stored.
    let AccountCreate::Exists {
        before,
        after,
        sessions: 1,
    } = create(
        &db,
        &NewAccount {
            active: false,
            ..other
        },
    )
    else {
        panic!("{name}: not there");
    };
    assert_eq!(before, ann, "{name}");
    let held = ConsoleAccount {
        held: true,
        last_change: after.last_change,
        ..ann.clone()
    };
    assert_eq!(after, held, "{name}: the state, the name and the time stay");
    assert!(after.last_change > ann.last_change, "{name}");
    assert_eq!(stored(&db, &ann.id), after, "{name}");
    assert_eq!(live(&db, 1), [] as [u32; 0], "{name}");
    // One that is there and held is not let in by a create.
    assert!(matches!(
        create(&db, &new_account("ann", true)),
        AccountCreate::Exists { after: a, .. } if a == after
    ));
    // An inactive one stays inactive, and is held as well.
    assert!(!update(&db, &ann.id, &active(false)).after.held);
    let AccountCreate::Exists { after, .. } = create(&db, &new_account("ann", false)) else {
        panic!("{name}");
    };
    assert_eq!(after.state, AccountState::Inactive, "{name}");
    assert!(after.held, "{name}");
    assert!(update(&db, &ann.id, &active(true)).after.usable());
    // A new account that is inactive from the start ends what the person had without a row.
    sign_in(&db, 2, "bob");
    let pending = start(&db, 3, NOW);
    let made = create(&db, &new_account("bob", false));
    assert!(
        matches!(&made, AccountCreate::Created { sessions: 1, account, .. } if !account.usable()),
        "{name}: {made:?}"
    );
    assert_eq!(live(&db, 2), [] as [u32; 0], "{name}");
    assert_eq!(
        finish(&db, &pending, 3, "bob", UnknownAccounts::Allow, NOW),
        SessionPut::AccountInactive,
        "{name}"
    );
}

pub fn the_account_cap_refuses_a_create_and_never_a_block(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let all = people(&db, &["ann", "bob"]);
    accounts(&db)
        .console_delete_account(ISSUER, &all[1].id, &BOUNDS, NOW)
        .unwrap()
        .unwrap();
    let full = AccountBounds {
        max_accounts: 2,
        ..BOUNDS
    };
    let make = |issuer: &str, who: &str| {
        accounts(&db)
            .console_create_account(issuer, &new_account(who, true), &full, NOW)
            .unwrap()
    };
    assert_eq!(
        make(ISSUER, "cat"),
        AccountCreate::Full { sessions: 0 },
        "{name}: a deleted row counts"
    );
    assert!(
        matches!(make(OTHER_ISSUER, "cat"), AccountCreate::Created { .. }),
        "{name}: another issuer's rows do not"
    );
    let done = accounts(&db)
        .console_update_account(ISSUER, &all[0].id, &active(false), &full, NOW)
        .unwrap()
        .unwrap();
    assert_eq!(done.sessions, 1, "{name}");
    let listed = accounts(&db)
        .console_list_accounts(ISSUER, true, 0, 10)
        .unwrap();
    assert_eq!(listed.total, 2, "{name}: a refused create stores nothing");
}

/// A create that says a person may not sign in, for someone without an account, when the table
/// is full or the user name is in use: there is no row to block, and the access ends all the
/// same. Nobody else's does.
pub fn a_create_that_is_not_stored_still_ends_the_access(f: &dyn Factory) {
    let name = f.name();
    let full = AccountBounds {
        max_accounts: 1,
        ..BOUNDS
    };
    for taken in [false, true] {
        let db = f.open();
        let ann = person(&db, "ann");
        sign_in(&db, 1, "ann");
        sign_in(&db, 2, "nora");
        sign_in(&db, 3, "nora");
        sign_in(&db, 4, "olga");
        let old = start(&db, 5, NOW);
        let make = |active: bool| {
            let mut new = new_account("nora", active);
            if taken {
                new.user_name = Some(ann.user_name.clone());
            }
            accounts(&db)
                .console_create_account(ISSUER, &new, &full, NOW)
                .unwrap()
        };
        let answer = |sessions: usize| {
            if taken {
                AccountCreate::UserNameTaken { sessions }
            } else {
                AccountCreate::Full { sessions }
            }
        };
        // A person who may sign in keeps what she has.
        assert_eq!(make(true), answer(0), "{name}");
        assert_eq!(live(&db, 4), [1, 2, 3, 4], "{name}");
        assert_eq!(make(false), answer(2), "{name}: hers, counted");
        assert_eq!(live(&db, 4), [1, 4], "{name}: hers and no other's");
        assert_eq!(stored(&db, &ann.id), ann, "{name}: not touched");
        let listed = accounts(&db)
            .console_list_accounts(ISSUER, true, 0, 10)
            .unwrap();
        assert_eq!(listed.total, 1, "{name}: nothing is stored");
        // Her sign-in in progress does not get past it, not even with a row made after it.
        assert_eq!(
            finish(&db, &old, 5, "nora", UnknownAccounts::Allow, NOW),
            SessionPut::SignInAgain,
            "{name}"
        );
        let old = start(&db, 6, NOW);
        assert_eq!(make(false), answer(0), "{name}");
        person(&db, "nora");
        assert_eq!(
            finish(&db, &old, 6, "nora", UnknownAccounts::Refuse, NOW),
            SessionPut::SignInAgain,
            "{name}"
        );
        sign_in(&db, 7, "nora");
    }
}

/// A create with a part that is refused, or without a user name that can be read: no account is
/// made, and one that says a person may not sign in ends the access all the same.
pub fn a_refused_create_stores_nothing_and_still_ends_the_access(f: &dyn Factory) {
    let name = f.name();
    let refused = |who: &str, active: bool, named: bool| {
        let new = new_account(who, active);
        if named {
            NewAccount {
                refused: true,
                ..new
            }
        } else {
            NewAccount {
                user_name: None,
                ..new
            }
        }
    };
    let answer = |sessions: usize| AccountCreate::Refused {
        problems: vec![AccountProblem::Refused],
        sessions,
    };
    for named in [true, false] {
        let db = f.open();
        let ann = person(&db, "ann");
        sign_in(&db, 1, "ann");
        sign_in(&db, 2, "nora");
        sign_in(&db, 3, "nora");
        // An account that is there: as at every create of it, held when the call blocks.
        let again = create(&db, &refused("ann", true, named));
        assert_eq!(
            again,
            AccountCreate::Exists {
                before: ann.clone(),
                after: ann.clone(),
                sessions: 0
            },
            "{name}: named {named}"
        );
        let again = create(&db, &refused("ann", false, named));
        assert!(
            matches!(&again, AccountCreate::Exists { after, sessions: 1, .. }
                if after.held && after.state == AccountState::Active),
            "{name}: named {named}: {again:?}"
        );
        assert_eq!(live(&db, 3), [2, 3], "{name}");
        assert!(stored(&db, &ann.id).held, "{name}");
        // A person without a row.
        let old = start(&db, 4, NOW);
        assert_eq!(create(&db, &refused("nora", true, named)), answer(0));
        assert_eq!(live(&db, 3), [2, 3], "{name}: she may sign in");
        assert_eq!(create(&db, &refused("nora", false, named)), answer(2));
        assert_eq!(live(&db, 3), [] as [u32; 0], "{name}: named {named}");
        let listed = accounts(&db)
            .console_list_accounts(ISSUER, true, 0, 10)
            .unwrap();
        assert_eq!(listed.total, 1, "{name}: nothing is stored");
        assert_eq!(
            finish(&db, &old, 4, "nora", UnknownAccounts::Allow, NOW),
            SessionPut::SignInAgain,
            "{name}: started before it"
        );
        // A deleted account stays deleted, and is signed out.
        accounts(&db)
            .console_delete_account(ISSUER, &ann.id, &BOUNDS, NOW)
            .unwrap()
            .unwrap();
        let row = any_state(&db, "ann");
        assert_eq!(create(&db, &refused("ann", true, named)), answer(0));
        assert_eq!(any_state(&db, "ann"), row, "{name}: named {named}");
        assert_eq!(create(&db, &refused("ann", false, named)), answer(0));
        let now = any_state(&db, "ann");
        assert!(now.last_change > row.last_change, "{name}: named {named}");
        let want = ConsoleAccount {
            last_change: now.last_change,
            ..row
        };
        assert_eq!(now, want, "{name}: named {named}: and nothing else");
    }
    // The refusal is the answer, also for a name in use and in a full table.
    let db = f.open();
    person(&db, "ann");
    let full = AccountBounds {
        max_accounts: 1,
        ..BOUNDS
    };
    let new = NewAccount {
        external_id: ext("nora"),
        ..refused("ann", true, true)
    };
    let done = accounts(&db)
        .console_create_account(ISSUER, &new, &full, NOW)
        .unwrap();
    assert_eq!(done, answer(0), "{name}");
}

/// `len` letters and digits that do not compress, so that an index holds all of them. Another
/// `seed` gives another text.
fn noise(seed: u64, len: usize) -> String {
    const LETTERS: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            char::from(LETTERS[usize::try_from(x >> 59).unwrap()])
        })
        .collect()
}

/// Texts that no store keeps: what each is, and the text.
fn not_storable() -> Vec<(&'static str, String)> {
    let max = MAX_ACCOUNT_TEXT_BYTES;
    // Two bytes, and three in lower case.
    let grows = "\u{130}".repeat(max / 2);
    assert_eq!(grows.len(), max);
    assert!(grows.to_lowercase().len() > max);
    // Three bytes, and two in lower case.
    let shrinks = "\u{1e9e}".repeat(max / 3 + 1);
    assert!(shrinks.len() > max && shrinks.to_lowercase().len() <= max);
    vec![
        ("empty", String::new()),
        ("a NUL alone", "\0".into()),
        ("a NUL in it", "ann\0@corp.example".into()),
        ("one byte too long", noise(1, max + 1)),
        ("too long for an index of Postgres", noise(2, 6_000)),
        ("too long in lower case", grows),
        ("too long as given", shrinks),
    ]
}

/// A user name or an `externalId` that the database cannot keep is a refused part of the call.
/// It never undoes the block in the same call.
pub fn a_text_that_cannot_be_stored_does_not_undo_a_block(f: &dyn Factory) {
    let name = f.name();
    let names = |bad: &str| {
        [
            (
                AccountUpdate {
                    user_name: Some(bad.into()),
                    ..AccountUpdate::default()
                },
                AccountProblem::UserNameNotStorable,
            ),
            (
                AccountUpdate {
                    external_id: Some(bad.into()),
                    ..AccountUpdate::default()
                },
                AccountProblem::ExternalIdNotStorable,
            ),
        ]
    };
    let db = f.open();
    let ann = person(&db, "ann");
    for (what, bad) in &not_storable() {
        let what = format!("{name}: {what}");
        for (u, problem) in names(bad) {
            for atomic in [true, false] {
                sign_in(&db, 1, "ann");
                let u = |values: &[bool]| AccountUpdate {
                    active: values.to_vec(),
                    atomic,
                    ..u.clone()
                };
                // Without a block it changes nothing.
                for values in [&[][..], &[true]] {
                    let done = update(&db, &ann.id, &u(values));
                    assert_eq!(done.problems, [problem], "{what}");
                    assert_eq!((&done.after, done.sessions), (&done.before, 0), "{what}");
                }
                assert_eq!(live(&db, 1), [1], "{what}");
                let done = update(&db, &ann.id, &u(&[false]));
                assert_eq!(done.problems, [problem], "{what}");
                assert_eq!((done.sessions, live(&db, 1)), (1, vec![]), "{what}");
                assert_eq!(done.after.held, atomic, "{what}");
                assert!(!stored(&db, &ann.id).usable(), "{what}");
                assert_eq!(stored(&db, &ann.id).user_name, ann.user_name, "{what}");
                assert!(update(&db, &ann.id, &active(true)).after.usable());
            }
        }
        // A create: of an account that is there, and of a person without one.
        let with_name = |who: &str, active: bool| NewAccount {
            user_name: Some(bad.clone()),
            ..new_account(who, active)
        };
        let refused = |sessions: usize| AccountCreate::Refused {
            problems: vec![AccountProblem::UserNameNotStorable],
            sessions,
        };
        sign_in(&db, 1, "ann");
        sign_in(&db, 2, "nora");
        assert_eq!(create(&db, &with_name("nora", true)), refused(0), "{what}");
        assert_eq!(live(&db, 2), [1, 2], "{what}");
        assert_eq!(create(&db, &with_name("nora", false)), refused(1), "{what}");
        assert_eq!(live(&db, 2), [1], "{what}");
        let again = create(&db, &with_name("ann", false));
        assert!(
            matches!(&again, AccountCreate::Exists { after, sessions: 1, .. } if after.held),
            "{what}: {again:?}"
        );
        assert_eq!(live(&db, 2), [] as [u32; 0], "{what}");
        // Nobody can have such an `externalId`, so no account and no session is meant.
        for on in [true, false] {
            let new = NewAccount {
                external_id: bad.clone(),
                ..new_account("cat", on)
            };
            assert_eq!(
                create(&db, &new),
                AccountCreate::Refused {
                    problems: vec![AccountProblem::ExternalIdNotStorable],
                    sessions: 0
                },
                "{what}"
            );
        }
        let listed = accounts(&db)
            .console_list_accounts(ISSUER, true, 0, 10)
            .unwrap();
        assert_eq!(listed.total, 1, "{what}: nothing is stored");
        assert!(update(&db, &ann.id, &active(true)).after.usable());
    }
}

/// A name, an `externalId` or a member id that the database cannot keep never undoes a removal
/// from a group. The name counts as a refused new one, and the id names nobody.
pub fn a_text_that_cannot_be_stored_does_not_undo_a_removal(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    // The sessions: ann 1 and bob 2 are members in each case, cat 3 is not.
    let all = people(&db, &["ann", "bob", "cat"]);
    let sign_in_all = || {
        for (n, who) in [(1, "ann"), (2, "bob"), (3, "cat")] {
            if !live(&db, 3).contains(&n) {
                sign_in(&db, n, who);
            }
        }
    };
    let delete = |g: &ConsoleGroup| {
        accounts(&db)
            .console_delete_group(ISSUER, &g.id, &BOUNDS, NOW)
            .unwrap()
            .unwrap();
        sign_in_all();
    };
    let plain = NewGroup {
        external_id: None,
        ..new_group("plain", &[])
    };
    assert!(matches!(
        create_group(&db, &plain, &BOUNDS),
        GroupCreate::Created { .. }
    ));
    for (what, bad) in &not_storable() {
        let what = format!("{name}: {what}");
        let unknown = [GroupProblem::UnknownMembers(vec![bad.clone()])];
        for atomic in [true, false] {
            // A member id.
            let (a, b) = (&all[0], &all[1]);
            let taken_out = [
                (
                    "removed, and the id added",
                    vec![
                        MemberOp::Remove { ids: ids(&[a]) },
                        MemberOp::Add {
                            ids: vec![bad.clone()],
                        },
                    ],
                    true,
                ),
                (
                    "removed beside the id",
                    vec![MemberOp::Remove {
                        ids: vec![bad.clone(), a.id.clone()],
                    }],
                    false,
                ),
                (
                    "not on a list with the id",
                    vec![set(vec![b.id.clone(), bad.clone()])],
                    true,
                ),
            ];
            for (how, ops_, marks) in taken_out {
                let g = group(&db, "admins", &[a, b]);
                let done = change(
                    &db,
                    &g.id,
                    &GroupChange {
                        atomic,
                        ..ops(ops_)
                    },
                );
                assert_eq!(done.problems, unknown, "{what}: {how}");
                assert_eq!((done.sessions, live(&db, 3)), (1, vec![2, 3]), "{what}");
                assert_eq!(done.after.incomplete, marks, "{what}: {how}");
                let left = if atomic {
                    vec!["ann", "bob"]
                } else {
                    vec!["bob"]
                };
                assert_eq!(members(&db, &g.id), left, "{what}: {how}");
                delete(&g);
            }
            // A new name or `externalId`, alone and with an empty list.
            for (changed, problem) in [
                (rename(bad), GroupProblem::DisplayNameNotStorable),
                (
                    GroupChange {
                        external_id: Some(bad.clone()),
                        ..GroupChange::default()
                    },
                    GroupProblem::ExternalIdNotStorable,
                ),
            ] {
                for (list, marked) in [(false, false), (true, false), (false, true)] {
                    let g = if marked {
                        marked_group(&db, "admins", &[&all[0], &all[1]])
                    } else {
                        group(&db, "admins", &[&all[0], &all[1]])
                    };
                    let change_ = GroupChange {
                        atomic,
                        ops: list.then(|| set(Vec::new())).into_iter().collect(),
                        ..changed.clone()
                    };
                    let done = change(&db, &g.id, &change_);
                    assert_eq!(done.problems, std::slice::from_ref(&problem), "{what}");
                    let left: &[u32] = if marked { &[] } else { &[3] };
                    assert_eq!(live(&db, 3), left, "{what}: list {list}, marked {marked}");
                    assert_eq!(
                        (&done.after.display_name, &done.after.external_id),
                        (&g.display_name, &g.external_id),
                        "{what}"
                    );
                    assert_eq!(done.after.incomplete, marked, "{what}");
                    let empty = list && !atomic;
                    assert_eq!(members(&db, &g.id).is_empty(), empty, "{what}");
                    delete(&g);
                }
            }
        }
        // A repeated create with such a name is one with another name.
        let g = group(&db, "admins", &[&all[0], &all[1]]);
        let again = NewGroup {
            display_name: bad.clone(),
            ..new_group("admins", &[&all[0], &all[1]])
        };
        assert_eq!(
            create_group(&db, &again, &BOUNDS),
            GroupCreate::Exists {
                before: g.clone(),
                after: g.clone(),
                sessions: 2
            },
            "{what}"
        );
        assert_eq!(live(&db, 3), [3], "{what}");
        // A first create has nothing to keep its members in. Without an `externalId`, and with
        // one that cannot be stored, it is not the group that has the name.
        for (new, problems) in [
            (
                NewGroup {
                    display_name: bad.clone(),
                    ..new_group("others", &[&all[2]])
                },
                vec![GroupProblem::DisplayNameNotStorable],
            ),
            (
                NewGroup {
                    display_name: bad.clone(),
                    external_id: None,
                    refused: true,
                    ..new_group("others", &[&all[2]])
                },
                vec![GroupProblem::Refused, GroupProblem::DisplayNameNotStorable],
            ),
            (
                NewGroup {
                    external_id: Some(bad.clone()),
                    ..new_group("plain", &[&all[2]])
                },
                vec![GroupProblem::ExternalIdNotStorable],
            ),
        ] {
            assert_eq!(
                create_group(&db, &new, &BOUNDS),
                GroupCreate::Refused { problems },
                "{what}"
            );
        }
        assert_eq!(live(&db, 3), [3], "{what}");
        let listed = accounts(&db).console_list_groups(ISSUER, 0, 10).unwrap();
        assert_eq!(listed.total, 2, "{what}: nothing is stored");
        delete(&g);
    }
}

/// A search, a read, a change or a delete by a text that no row can have finds nothing, and is no
/// fault of the store.
pub fn a_text_that_cannot_be_stored_finds_nothing(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let ann = person(&db, "ann");
    group(&db, "admins", &[&ann]);
    let db = accounts(&db);
    for (what, bad) in &not_storable() {
        let what = format!("{name}: {what}");
        assert_eq!(db.console_account(ISSUER, bad).unwrap(), None, "{what}");
        assert_eq!(
            db.console_account_by_user_name(ISSUER, bad).unwrap(),
            None,
            "{what}"
        );
        assert_eq!(
            db.console_account_by_external_id(ISSUER, bad).unwrap(),
            None,
            "{what}"
        );
        assert_eq!(db.console_group(ISSUER, bad).unwrap(), None, "{what}");
        assert_eq!(
            db.console_groups_by_display_name(ISSUER, bad).unwrap(),
            [],
            "{what}"
        );
        assert_eq!(
            db.console_group_by_external_id(ISSUER, bad).unwrap(),
            None,
            "{what}"
        );
        assert_eq!(
            db.console_groups_of_accounts(ISSUER, &[bad.into()])
                .unwrap(),
            BTreeMap::new(),
            "{what}"
        );
        assert_eq!(
            db.console_group_sizes(ISSUER, &[bad.into()]).unwrap(),
            BTreeMap::new(),
            "{what}"
        );
        assert_eq!(db.console_group_row(ISSUER, bad).unwrap(), None, "{what}");
        assert_eq!(
            db.console_update_account(ISSUER, bad, &active(false), &BOUNDS, NOW)
                .unwrap(),
            None,
            "{what}"
        );
        assert_eq!(
            db.console_delete_account(ISSUER, bad, &BOUNDS, NOW)
                .unwrap(),
            None,
            "{what}"
        );
        assert_eq!(
            db.console_change_group(ISSUER, bad, &rename("x"), &BOUNDS, NOW)
                .unwrap(),
            None,
            "{what}"
        );
        assert_eq!(
            db.console_delete_group(ISSUER, bad, &BOUNDS, NOW).unwrap(),
            None,
            "{what}"
        );
    }
}

/// The longest texts that are allowed are stored, found and compared, also beside a long issuer:
/// Postgres has both in one index row.
pub fn the_longest_texts_are_stored_and_found(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let issuer = format!("https://{}", noise(3, 1_592));
    let text = |seed: u64| noise(seed, MAX_ACCOUNT_TEXT_BYTES);
    let new = NewAccount {
        external_id: text(4),
        user_name: Some(text(5)),
        active: true,
        refused: false,
        seen_last_change: None,
    };
    let made = accounts(&db)
        .console_create_account(&issuer, &new, &BOUNDS, NOW)
        .unwrap();
    let AccountCreate::Created { account: ann, .. } = made else {
        panic!("{name}: {made:?}");
    };
    let done = accounts(&db)
        .console_update_account(
            &issuer,
            &ann.id,
            &AccountUpdate {
                user_name: Some(text(6)),
                external_id: Some(text(4)),
                ..AccountUpdate::default()
            },
            &BOUNDS,
            NOW,
        )
        .unwrap()
        .unwrap();
    assert!(done.problems.is_empty(), "{name}: {:?}", done.problems);
    let found = accounts(&db)
        .console_account_by_user_name(&issuer, &text(6).to_uppercase())
        .unwrap();
    assert_eq!(found.as_ref(), Some(&done.after), "{name}");
    let found = accounts(&db)
        .console_account_by_external_id(&issuer, &text(4))
        .unwrap();
    assert_eq!(found, Some(done.after), "{name}");
    // A sign-in stores the `externalId` with the session.
    let state = start(&db, 1, NOW);
    let put = sessions(&db)
        .console_finish_sign_in(
            &state,
            &session(1, &issuer, "ann", NOW),
            Some(&rule(&text(4), UnknownAccounts::Refuse)),
            &LIMITS,
            NOW,
        )
        .unwrap();
    assert_eq!(put, CREATED, "{name}");
    for (seed, external_id) in [(7, None), (8, Some(text(9)))] {
        let new = NewGroup {
            display_name: text(seed),
            external_id,
            ..new_group("g", &[&ann])
        };
        let made = accounts(&db)
            .console_create_group(&issuer, &new, &BOUNDS, NOW)
            .unwrap();
        let GroupCreate::Created { group, problems } = made else {
            panic!("{name}: {made:?}");
        };
        assert!(problems.is_empty(), "{name}: {problems:?}");
        let found = accounts(&db)
            .console_groups_by_display_name(&issuer, &text(seed))
            .unwrap();
        assert_eq!(found, [group], "{name}");
    }
    assert!(
        accounts(&db)
            .console_group_by_external_id(&issuer, &text(9))
            .unwrap()
            .is_some(),
        "{name}"
    );
    let done = accounts(&db)
        .console_update_account(&issuer, &ann.id, &active(false), &BOUNDS, NOW)
        .unwrap()
        .unwrap();
    assert_eq!((done.sessions, live(&db, 1)), (1, vec![]), "{name}");
}

/// An ID token whose value no account can have: no later call could end the session, so it is
/// refused as an unknown account, also when unknown ones are let in.
pub fn an_external_id_that_cannot_be_stored_gets_no_session(f: &dyn Factory) {
    let name = f.name();
    let claims = Map::new();
    let db = f.open();
    for (what, bad) in &not_storable() {
        let what = format!("{name}: {what}");
        for unknown in [UnknownAccounts::Refuse, UnknownAccounts::Allow] {
            let r = rule(bad, unknown);
            let state = start(&db, 1, NOW);
            let finish_ = || {
                sessions(&db)
                    .console_finish_sign_in(
                        &state,
                        &session(1, ISSUER, "ann", NOW),
                        Some(&r),
                        &LIMITS,
                        NOW,
                    )
                    .unwrap()
            };
            assert_eq!(finish_(), SessionPut::AccountUnknown, "{what}");
            assert_eq!(finish_(), SessionPut::SignInGone, "{what}: used up");
            // A step-up of a session of the person ends it. One of another person does not.
            sign_in(&db, 2, "ann");
            let up = |subject: &str| {
                let state = start(&db, 3, NOW);
                sessions(&db)
                    .console_step_up_session(
                        &key(0x5e, 2),
                        &state,
                        &StepUpRequest {
                            issuer: ISSUER,
                            subject,
                            auth_time: NOW + 1,
                            acr: None,
                            grant: Some((&claims, "admin")),
                        },
                        Some(&r),
                        &LIMITS,
                        NOW,
                    )
                    .unwrap()
            };
            assert_eq!(up("sub-bob"), StepUp::OtherAccount, "{what}");
            assert_eq!(live(&db, 2), [2], "{what}");
            assert_eq!(up("sub-ann"), StepUp::AccountUnknown, "{what}");
            assert_eq!(live(&db, 2), [] as [u32; 0], "{what}");
        }
    }
}

/// `active` as often as a call gives it: the last value is stored, and one `false` is enough to
/// end the sessions, or to block when the call is refused.
pub fn a_false_ends_the_sessions_whatever_comes_after_it(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let all = people(&db, &["ann", "bob", "cat"]);
    let (ann, bob, cat) = (&all[0], &all[1], &all[2]);
    let old = start(&db, 10, NOW);
    let done = update(&db, &ann.id, &actives(&[false, true]));
    assert!(done.problems.is_empty(), "{name}");
    assert_eq!((done.sessions, live(&db, 3)), (1, vec![2, 3]), "{name}");
    assert!(done.after.usable(), "{name}: the last value");
    assert!(done.after.last_change > ann.last_change, "{name}");
    assert_eq!(stored(&db, &ann.id), done.after, "{name}");
    assert_eq!(
        finish(&db, &old, 10, "ann", UnknownAccounts::Refuse, NOW),
        SessionPut::SignInAgain,
        "{name}: started before it"
    );
    sign_in(&db, 1, "ann");
    let done = update(&db, &ann.id, &actives(&[true, false]));
    assert_eq!(done.after.state, AccountState::Inactive, "{name}");
    assert_eq!(live(&db, 3), [2, 3], "{name}");
    // Refused: a `true` after it does not lift the block.
    for (who, atomic) in [(bob, true), (cat, false)] {
        let done = update(
            &db,
            &who.id,
            &AccountUpdate {
                refused: true,
                atomic,
                ..actives(&[false, true])
            },
        );
        assert_eq!(done.sessions, 1, "{name}: atomic {atomic}");
        assert_eq!(done.after.held, atomic, "{name}");
        let state = if atomic {
            AccountState::Active
        } else {
            AccountState::Inactive
        };
        assert_eq!(done.after.state, state, "{name}: atomic {atomic}");
        assert_eq!(stored(&db, &who.id), done.after, "{name}");
    }
    assert_eq!(live(&db, 3), [] as [u32; 0], "{name}");
}

/// `held`, set by a refused call: no sign-in and no step-up, and only an accepted `active`, a
/// delete, or a create after it takes the mark away.
pub fn a_held_account_is_blocked_until_an_accepted_call_says_otherwise(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let ann = &people(&db, &["ann"])[0];
    let refused = |values: &[bool], atomic: bool| AccountUpdate {
        refused: true,
        atomic,
        ..actives(values)
    };
    let hold = || {
        let done = update(&db, &ann.id, &refused(&[false], true));
        assert!(done.after.held && !done.after.usable(), "{name}");
        assert_eq!(done.after.state, done.before.state, "{name}");
    };
    hold();
    assert_eq!(live(&db, 1), [] as [u32; 0], "{name}");
    let external_id = ext("ann");
    let r = rule(&external_id, UnknownAccounts::Allow);
    let state = start(&db, 2, NOW);
    assert_eq!(
        finish(&db, &state, 2, "ann", UnknownAccounts::Allow, NOW),
        SessionPut::AccountInactive,
        "{name}: a sign-in"
    );
    // A session put there without the check, as an older build would have, is not raised.
    let left = ConsoleSession {
        external_id: Some(external_id.clone()),
        ..session(3, ISSUER, "ann", NOW)
    };
    sessions(&db)
        .console_create_session(&left, &LIMITS, NOW)
        .unwrap();
    let state = start(&db, 4, NOW);
    let claims = Map::new();
    assert_eq!(
        sessions(&db)
            .console_step_up_session(
                &key(0x5e, 3),
                &state,
                &StepUpRequest {
                    issuer: ISSUER,
                    subject: "sub-ann",
                    auth_time: NOW + 1,
                    acr: None,
                    grant: Some((&claims, "admin")),
                },
                Some(&r),
                &LIMITS,
                NOW,
            )
            .unwrap(),
        StepUp::AccountInactive,
        "{name}: a step-up"
    );
    assert_eq!(live(&db, 3), [] as [u32; 0], "{name}");
    // Refused calls and calls without `active` leave the mark.
    for u in [
        refused(&[true], true),
        refused(&[true], false),
        refused(&[], true),
        refused(&[false], true),
        AccountUpdate {
            user_name: Some("ann.b@corp.example".into()),
            ..AccountUpdate::default()
        },
        AccountUpdate {
            external_id: Some("ext-other".into()),
            atomic: true,
            ..actives(&[true])
        },
    ] {
        assert!(update(&db, &ann.id, &u).after.held, "{name}: {u:?}");
        assert!(stored(&db, &ann.id).held, "{name}: {u:?}");
    }
    // An accepted value clears it, and says whether she may sign in.
    let done = update(&db, &ann.id, &active(false));
    assert_eq!(
        (done.after.state, done.after.held),
        (AccountState::Inactive, false),
        "{name}"
    );
    assert!(update(&db, &ann.id, &active(true)).after.usable(), "{name}");
    sign_in(&db, 5, "ann");
    hold();
    assert!(update(&db, &ann.id, &active(true)).after.usable(), "{name}");
    hold();
    accounts(&db)
        .console_delete_account(ISSUER, &ann.id, &BOUNDS, NOW)
        .unwrap()
        .unwrap();
    let gone = any_state(&db, "ann");
    assert_eq!(
        (gone.state, gone.held),
        (AccountState::Deleted, false),
        "{name}: a delete"
    );
    assert!(person(&db, "ann").usable(), "{name}: created after it");
    sign_in(&db, 6, "ann");
}

/// A mark (`held`, `incomplete`), set or cleared, is not a change of the account or the group:
/// `updated_at` stays. A change of what the provider sees moves it.
pub fn a_mark_alone_does_not_change_the_time_of_the_last_change(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let all = people(&db, &["ann", "bob"]);
    let (ann, bob) = (&all[0], &all[1]);
    let at = std::cell::Cell::new(NOW);
    let tick = || {
        at.set(at.get() + 1);
        at.get()
    };
    let account = |u: &AccountUpdate| {
        accounts(&db)
            .console_update_account(ISSUER, &ann.id, u, &BOUNDS, tick())
            .unwrap()
            .unwrap();
        stored(&db, &ann.id)
    };
    let patch = |values: &[bool]| AccountUpdate {
        refused: true,
        atomic: true,
        ..actives(values)
    };
    let a = account(&patch(&[false]));
    assert_eq!((a.held, a.updated_at), (true, NOW), "{name}: held");
    let a = account(&active(true));
    assert_eq!((a.held, a.updated_at), (false, NOW), "{name}: let in");
    accounts(&db)
        .console_create_account(ISSUER, &new_account("ann", false), &BOUNDS, tick())
        .unwrap();
    let a = stored(&db, &ann.id);
    assert_eq!((a.held, a.updated_at), (true, NOW), "{name}: a create");
    let a = account(&actives(&[false, true]));
    assert_eq!((a.usable(), a.updated_at), (true, NOW), "{name}: as it was");
    let a = account(&active(false));
    assert_eq!(a.updated_at, at.get(), "{name}: the state");
    let before = a.updated_at;
    assert_eq!(account(&active(false)).updated_at, before, "{name}: again");
    let a = account(&AccountUpdate {
        user_name: Some("Ann@corp.example".into()),
        ..AccountUpdate::default()
    });
    assert_eq!(a.updated_at, at.get(), "{name}: the name");

    let g = group(&db, "admins", &[ann]);
    let now = || {
        accounts(&db)
            .console_group(ISSUER, &g.id)
            .unwrap()
            .unwrap()
            .group
    };
    let do_ = |c: &GroupChange| {
        accounts(&db)
            .console_change_group(ISSUER, &g.id, c, &BOUNDS, tick())
            .unwrap()
            .unwrap();
        now()
    };
    let refused = GroupChange {
        atomic: true,
        ..ops(vec![MemberOp::Add {
            ids: vec!["nobody".into()],
        }])
    };
    let n = do_(&refused);
    assert_eq!((n.incomplete, n.updated_at), (true, NOW), "{name}: marked");
    let n = do_(&ops(vec![set(ids(&[ann]))]));
    assert_eq!(
        (n.incomplete, n.updated_at),
        (false, NOW),
        "{name}: cleared"
    );
    let mut again = new_group("admins", &[ann]);
    again.members.push("nobody".into());
    accounts(&db)
        .console_create_group(ISSUER, &again, &BOUNDS, tick())
        .unwrap();
    let n = now();
    assert_eq!(
        (n.incomplete, n.updated_at),
        (true, NOW),
        "{name}: a create"
    );
    do_(&ops(vec![set(ids(&[ann]))]));
    sessions(&db).console_revoke_all(&LIMITS, tick()).unwrap();
    let n = now();
    assert_eq!((n.incomplete, n.updated_at), (true, NOW), "{name}: revoke");
    let n = do_(&ops(vec![set(ids(&[ann, bob]))]));
    assert_eq!(n.updated_at, at.get(), "{name}: the members");
    let n = do_(&rename("Admins"));
    assert_eq!(n.updated_at, at.get(), "{name}: the name");
    let n = do_(&GroupChange {
        external_id: Some("ext-new".into()),
        ..GroupChange::default()
    });
    assert_eq!(n.updated_at, at.get(), "{name}: the externalId");
}

pub fn a_refused_update_blocks_and_gives_nothing(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let all = people(&db, &["ann", "bob", "cat"]);
    let (ann, bob, cat) = (&all[0], &all[1], &all[2]);
    let refused = |on: bool, atomic: bool| AccountUpdate {
        user_name: Some("new@corp.example".into()),
        refused: true,
        atomic,
        ..active(on)
    };
    // A PATCH: refused as a whole, so the row is as it was, and the person is held.
    let done = update(&db, &ann.id, &refused(false, true));
    assert_eq!(done.problems, [AccountProblem::Refused], "{name}");
    assert_eq!(done.sessions, 1, "{name}");
    assert_eq!(done.after.state, AccountState::Active, "{name}");
    assert_eq!(done.after.user_name, ann.user_name, "{name}");
    assert!(done.after.held, "{name}");
    assert_eq!(stored(&db, &ann.id), done.after, "{name}");
    assert_eq!(live(&db, 3), [2, 3], "{name}");
    let state = start(&db, 10, NOW);
    assert_eq!(
        finish(&db, &state, 10, "ann", UnknownAccounts::Allow, NOW),
        SessionPut::AccountInactive,
        "{name}: a held account cannot sign in"
    );
    // Neither a refused `active: true` nor a call without `active` lets her in.
    assert!(update(&db, &ann.id, &refused(true, true)).after.held);
    let done = update(
        &db,
        &ann.id,
        &AccountUpdate {
            user_name: Some("ann.b@corp.example".into()),
            ..AccountUpdate::default()
        },
    );
    assert!(done.problems.is_empty() && done.after.held, "{name}");
    let done = update(&db, &ann.id, &active(true));
    assert!(done.after.usable(), "{name}");
    let state = start(&db, 11, NOW);
    assert_eq!(
        finish(&db, &state, 11, "ann", UnknownAccounts::Refuse, NOW),
        CREATED,
        "{name}"
    );
    // A PUT: made inactive, and nothing else is stored.
    let done = update(&db, &bob.id, &refused(false, false));
    assert_eq!(done.after.state, AccountState::Inactive, "{name}");
    assert_eq!(done.after.user_name, bob.user_name, "{name}");
    assert!(!done.after.held, "{name}");
    assert_eq!(live(&db, 3), [3], "{name}");
    // Every reason to refuse is one.
    for (update_, problem) in [
        (
            AccountUpdate {
                external_id: Some("EXT-cat".into()),
                ..active(true)
            },
            AccountProblem::ExternalIdChanged,
        ),
        (
            AccountUpdate {
                user_name: Some(bob.user_name.to_uppercase()),
                ..AccountUpdate::default()
            },
            AccountProblem::UserNameTaken,
        ),
    ] {
        let done = update(&db, &cat.id, &update_);
        assert_eq!(done.problems, [problem], "{name}");
        assert_eq!((&done.after, done.sessions), (&done.before, 0), "{name}");
        assert_eq!(live(&db, 3), [3], "{name}");
        let done = update(
            &db,
            &cat.id,
            &AccountUpdate {
                active: vec![false],
                atomic: true,
                ..update_
            },
        );
        assert!(done.after.held, "{name}");
        update(&db, &cat.id, &active(true));
        sign_in(&db, 3, "cat");
    }
}

pub fn names_are_compared_without_case_and_external_ids_are_not(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let accounts = accounts(&db);
    let make = |external_id: &str, user_name: &str| {
        create(
            &db,
            &NewAccount {
                external_id: external_id.into(),
                user_name: Some(user_name.into()),
                active: true,
                refused: false,
                seen_last_change: None,
            },
        )
    };
    // Letters outside ASCII too, which SQLite's own `lower()` leaves alone.
    let AccountCreate::Created {
        account: elodie, ..
    } = make("E-1", "Élodie@Corp.Example")
    else {
        panic!("{name}");
    };
    assert_eq!(
        make("E-2", "éLODIE@corp.example"),
        AccountCreate::UserNameTaken { sessions: 0 },
        "{name}"
    );
    let found = accounts
        .console_account_by_user_name(ISSUER, "ÉLODIE@CORP.EXAMPLE")
        .unwrap();
    assert_eq!(found.as_ref(), Some(&elodie), "{name}: shown as given");
    // The same letter as `e` and an accent: one name, and the same search finds it.
    let apart = "E\u{301}lodie@corp.example";
    assert_eq!(
        make("E-2", apart),
        AccountCreate::UserNameTaken { sessions: 0 },
        "{name}"
    );
    let found = accounts
        .console_account_by_user_name(ISSUER, apart)
        .unwrap();
    assert_eq!(found.as_ref(), Some(&elodie), "{name}: shown as given");
    // An `externalId` written in the other way is another person: it is compared exactly.
    for (external_id, user_name) in [("\u{e9}", "x1"), ("e\u{301}", "x2")] {
        assert!(
            matches!(make(external_id, user_name), AccountCreate::Created { .. }),
            "{name}: {user_name}"
        );
    }
    // An `externalId` in another case is another person.
    assert!(matches!(
        make("e-1", "other@corp.example"),
        AccountCreate::Created { .. }
    ));
    let by = |e: &str| {
        accounts
            .console_account_by_external_id(ISSUER, e)
            .unwrap()
            .map(|a| a.user_name)
    };
    assert_eq!(by("E-1").as_deref(), Some("Élodie@Corp.Example"), "{name}");
    assert_eq!(by("e-1").as_deref(), Some("other@corp.example"), "{name}");
    assert_eq!(by("E-9"), None, "{name}");
    // Her own user name in another case is hers, and changes nobody's sign-in.
    let done = update(
        &db,
        &elodie.id,
        &AccountUpdate {
            user_name: Some("élodie@corp.example".into()),
            ..AccountUpdate::default()
        },
    );
    assert!(done.problems.is_empty(), "{name}: {:?}", done.problems);
    assert_eq!(done.after.user_name, "élodie@corp.example", "{name}");

    // Groups: without an `externalId`, the name says which group it is.
    let plain = |name: &str| NewGroup {
        external_id: None,
        ..new_group(name, &[])
    };
    let GroupCreate::Created { group: first, .. } = create_group(&db, &plain("Équipe"), &BOUNDS)
    else {
        panic!("{name}");
    };
    assert!(
        matches!(create_group(&db, &plain("éQUIPE"), &BOUNDS),
            GroupCreate::Exists { before, .. } if before == first),
        "{name}"
    );
    // With one, groups may share a name; a search by the name finds each.
    let named = |external_id: &str| NewGroup {
        external_id: Some(external_id.into()),
        ..new_group("ÉQUIPE", &[])
    };
    for e in ["G-1", "g-1"] {
        assert!(
            matches!(
                create_group(&db, &named(e), &BOUNDS),
                GroupCreate::Created { .. }
            ),
            "{name}: {e}"
        );
    }
    let found = accounts
        .console_groups_by_display_name(ISSUER, "équipe")
        .unwrap();
    assert_eq!(found.len(), 3, "{name}");
    let by = |e: &str| {
        accounts
            .console_group_by_external_id(ISSUER, e)
            .unwrap()
            .and_then(|g| g.external_id)
    };
    assert_eq!(by("g-1").as_deref(), Some("g-1"), "{name}");
    assert_eq!(by("G-2"), None, "{name}");
}

pub fn a_change_of_a_group_ends_the_sessions_of_whoever_is_taken_out(f: &dyn Factory) {
    let name = f.name();
    let run = |what: &str, change_: &dyn Fn(&[ConsoleAccount]) -> GroupChange, left: &[u32]| {
        let db = f.open();
        // The sessions: ann 1, bob 2 and cat 3 are members, dan 4 and eve 5 (no account) not.
        let mut all = people(&db, &["ann", "bob", "cat"]);
        all.push(person(&db, "dan"));
        sign_in(&db, 4, "dan");
        sign_in(&db, 5, "eve");
        let g = group(&db, "admins", &[&all[0], &all[1], &all[2]]);
        let done = change(&db, &g.id, &change_(&all));
        assert!(done.problems.is_empty(), "{name}: {what}");
        assert_eq!(live(&db, 5), left, "{name}: {what}");
        assert_eq!(done.sessions, 5 - left.len(), "{name}: {what}");
        assert!(!done.after.incomplete, "{name}: {what}");
        (db, g, all)
    };
    let one = |a: &ConsoleAccount| vec![a.id.clone()];
    let (db, g, _) = run(
        "one member removed",
        &|p| ops(vec![MemberOp::Remove { ids: one(&p[1]) }]),
        &[1, 3, 4, 5],
    );
    assert_eq!(members(&db, &g.id), ["ann", "cat"], "{name}");
    let (db, g, all) = run(
        "one member added",
        &|p| ops(vec![MemberOp::Add { ids: one(&p[3]) }]),
        &[1, 2, 3, 4, 5],
    );
    assert_eq!(members(&db, &g.id), ["ann", "bob", "cat", "dan"], "{name}");
    assert_eq!(
        accounts(&db)
            .console_groups_of_accounts(ISSUER, &[all[3].id.clone()])
            .unwrap()[&all[3].id]
            .len(),
        1,
        "{name}"
    );
    let (db, g, _) = run(
        "a list without one member",
        &|p| ops(vec![set(ids(&[&p[0], &p[2], &p[3]]))]),
        &[1, 3, 4, 5],
    );
    assert_eq!(members(&db, &g.id), ["ann", "cat", "dan"], "{name}");
    run("an empty list", &|_| ops(vec![set(Vec::new())]), &[4, 5]);
    run(
        "removed and added again",
        &|p| {
            ops(vec![
                MemberOp::Remove { ids: one(&p[0]) },
                MemberOp::Add { ids: one(&p[0]) },
            ])
        },
        &[2, 3, 4, 5],
    );
    let (db, g, _) = run(
        "a known account that is no member",
        &|p| ops(vec![MemberOp::Remove { ids: one(&p[3]) }]),
        &[1, 2, 3, 5],
    );
    assert_eq!(members(&db, &g.id), ["ann", "bob", "cat"], "{name}");
    let (db, g, _) = run("a new name", &|_| rename("operators"), &[4, 5]);
    let now = accounts(&db).console_group(ISSUER, &g.id).unwrap().unwrap();
    assert_eq!(now.group.display_name, "operators", "{name}");
    run("the name in another case", &|_| rename("Admins"), &[4, 5]);
    run("the same name", &|_| rename("admins"), &[1, 2, 3, 4, 5]);
    run(
        "a new externalId",
        &|_| GroupChange {
            external_id: Some("ext-new".into()),
            ..GroupChange::default()
        },
        &[4, 5],
    );
    // A new name also signs out whoever the same call adds.
    run(
        "a new name and a new member",
        &|p| GroupChange {
            display_name: Some("operators".into()),
            ..ops(vec![MemberOp::Add { ids: one(&p[3]) }])
        },
        &[5],
    );
    // A delete.
    let db = f.open();
    let all = people(&db, &["ann", "bob"]);
    let g = group(&db, "admins", &[&all[0]]);
    for issuer in [OTHER_ISSUER, ISSUER, ISSUER] {
        let done = accounts(&db)
            .console_delete_group(issuer, &g.id, &BOUNDS, NOW)
            .unwrap();
        if let Some(done) = done {
            assert_eq!(issuer, ISSUER, "{name}");
            assert_eq!((done.sessions, done.before), (1, g.clone()), "{name}");
            assert_eq!(live(&db, 2), [2], "{name}");
        }
    }
    assert_eq!(accounts(&db).console_group(ISSUER, &g.id).unwrap(), None);
    assert_eq!(
        accounts(&db)
            .console_groups_of_accounts(ISSUER, &[all[0].id.clone()])
            .unwrap(),
        BTreeMap::new(),
        "{name}"
    );
    assert_eq!(
        accounts(&db)
            .console_change_group(ISSUER, &g.id, &rename("x"), &BOUNDS, NOW)
            .unwrap(),
        None,
        "{name}"
    );
}

pub fn unknown_members_do_not_hide_the_known_ones(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let all = people(&db, &["ann", "bob", "cat"]);
    let (ann, bob, cat) = (&all[0], &all[1], &all[2]);
    let g = group(&db, "admins", &[ann, bob]);
    // One taken out, a known one added, an unknown one added.
    let done = change(
        &db,
        &g.id,
        &ops(vec![
            MemberOp::Remove { ids: ids(&[ann]) },
            MemberOp::Add {
                ids: vec![cat.id.clone(), "nobody".into()],
            },
        ]),
    );
    let unknown = [GroupProblem::UnknownMembers(vec!["nobody".into()])];
    assert_eq!(done.problems, unknown, "{name}");
    assert!(done.after.incomplete && done.members_changed, "{name}");
    assert_eq!(members(&db, &g.id), ["bob", "cat"], "{name}");
    assert_eq!(live(&db, 3), [2, 3], "{name}");
    // The next whole list without the known one ends that person's sessions.
    let done = change(&db, &g.id, &ops(vec![set(ids(&[bob]))]));
    assert!(!done.after.incomplete, "{name}: stored in full");
    assert_eq!(live(&db, 3), [2], "{name}");
    // An unknown id to take out is a problem, and the known one is taken out.
    sign_in(&db, 1, "ann");
    let done = change(
        &db,
        &g.id,
        &ops(vec![MemberOp::Remove {
            ids: vec!["nobody".into(), bob.id.clone()],
        }]),
    );
    assert_eq!(done.problems, unknown, "{name}");
    assert_eq!(live(&db, 3), [1], "{name}");
    assert_eq!(members(&db, &g.id), [] as [&str; 0], "{name}");
    // An account of another issuer is not known here.
    let away = accounts(&db)
        .console_create_account(OTHER_ISSUER, &new_account("zoe", true), &BOUNDS, NOW)
        .unwrap();
    let AccountCreate::Created { account: away, .. } = away else {
        panic!("{name}");
    };
    let done = change(&db, &g.id, &ops(vec![MemberOp::Add { ids: ids(&[&away]) }]));
    assert_eq!(
        done.problems,
        [GroupProblem::UnknownMembers(ids(&[&away]))],
        "{name}"
    );
    // A whole list with an unknown id stores the known ones and marks the group.
    let done = change(&db, &g.id, &ops(vec![set(ids(&[bob, cat]))]));
    assert!(!done.after.incomplete, "{name}");
    let done = change(
        &db,
        &g.id,
        &ops(vec![set(vec![bob.id.clone(), "nobody".into()])]),
    );
    assert_eq!(done.problems, unknown, "{name}");
    assert_eq!(members(&db, &g.id), ["bob"], "{name}");
    let stored = accounts(&db).console_group(ISSUER, &g.id).unwrap().unwrap();
    assert!(stored.group.incomplete, "{name}: one member is missing");
}

pub fn a_member_that_did_not_fit_is_signed_out_by_the_next_whole_list(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let all = people(&db, &["ann", "bob", "cat"]);
    let (ann, bob, cat) = (&all[0], &all[1], &all[2]);
    // The other group's membership counts toward the cap.
    group(&db, "others", &[ann]);
    let g = group(&db, "admins", &[ann]);
    let full = AccountBounds {
        max_members: 3,
        ..BOUNDS
    };
    let put = |list: &[&ConsoleAccount], bounds: &AccountBounds| {
        accounts(&db)
            .console_change_group(ISSUER, &g.id, &ops(vec![set(ids(list))]), bounds, NOW)
            .unwrap()
            .unwrap()
    };
    let done = put(&[ann, bob, cat], &full);
    assert_eq!(
        done.problems,
        [GroupProblem::MembersFull(ids(&[cat]))],
        "{name}"
    );
    assert!(done.after.incomplete, "{name}");
    assert_eq!(members(&db, &g.id), ["ann", "bob"], "{name}");
    assert_eq!(live(&db, 3), [1, 2, 3], "{name}: nobody was taken out");
    // cat leaves the group at the provider. She was never stored, so the store cannot name her:
    // the whole list ends everyone who is not on it, and clears the mark.
    let done = put(&[ann, bob], &full);
    assert!(!done.after.incomplete && done.problems.is_empty(), "{name}");
    assert_eq!(live(&db, 3), [1, 2], "{name}");
    assert_eq!(done.sessions, 1, "{name}");
    let done = put(&[ann, bob], &full);
    assert_eq!(done.sessions, 0, "{name}: once");
}

pub fn a_group_created_again_signs_out_who_is_not_on_its_list(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let all = people(&db, &["ann", "bob", "cat"]);
    let (ann, bob) = (&all[0], &all[1]);
    let none: [u32; 0] = [];
    // The first create stored one known member and was refused for another one.
    let g = marked_group(&db, "admins", &[ann]);
    // Sent again without that member: she has left.
    let GroupCreate::Exists {
        before,
        after,
        sessions: 1,
    } = create_group(&db, &new_group("admins", &[bob]), &BOUNDS)
    else {
        panic!("{name}");
    };
    assert_eq!((&before, &after), (&g, &g), "{name}: nothing is stored");
    assert_eq!(live(&db, 3), [2, 3], "{name}");
    assert_eq!(members(&db, &g.id), ["ann"], "{name}: nothing is stored");
    // Sent again as it is stored: it ends nothing and leaves the mark, set or not.
    sign_in(&db, 1, "ann");
    let other = group(&db, "others", &[ann, bob]);
    for (g, list) in [(&g, vec![ann]), (&other, vec![bob, ann])] {
        let again = create_group(&db, &new_group(&g.display_name, &list), &BOUNDS);
        assert_eq!(
            again,
            GroupCreate::Exists {
                before: g.clone(),
                after: g.clone(),
                sessions: 0
            },
            "{name}"
        );
        assert_eq!(live(&db, 3), [1, 2, 3], "{name}");
    }
    // No list, on a group that is not marked: the members go, and the mark stays away.
    let again = create_group(&db, &new_group("others", &[]), &BOUNDS);
    assert!(
        matches!(&again, GroupCreate::Exists { after, sessions: 2, .. } if *after == other),
        "{name}: {again:?}"
    );
    assert_eq!(live(&db, 3), [3], "{name}");
    // Someone on the list who is not stored marks it: known, unknown, or not to be read.
    let marks = |what: &str, new: &NewGroup| {
        let again = create_group(&db, new, &BOUNDS);
        assert!(
            matches!(&again, GroupCreate::Exists { before, after, .. }
                if !before.incomplete && after.incomplete),
            "{name}: {what}: {again:?}"
        );
        assert_eq!(members(&db, &other.id), ["ann", "bob"], "{name}: {what}");
        assert!(
            !change(&db, &other.id, &ops(vec![set(ids(&[ann, bob]))]))
                .after
                .incomplete
        );
    };
    marks("a known one", &new_group("others", &[ann, bob, &all[2]]));
    let mut unknown = new_group("others", &[ann, bob]);
    unknown.members.push("nobody".into());
    marks("an unknown one", &unknown);
    marks(
        "a list that cannot be read",
        &NewGroup {
            unread_members: true,
            ..new_group("others", &[])
        },
    );
    // Another name, by its case alone: every member goes, and everyone when it is marked.
    sign_in(&db, 1, "ann");
    sign_in(&db, 2, "bob");
    sign_in(&db, 3, "cat");
    let renamed = |g: &ConsoleGroup, list: &[&ConsoleAccount]| {
        let new = NewGroup {
            display_name: g.display_name.to_uppercase(),
            ..new_group(&g.display_name, list)
        };
        match create_group(&db, &new, &BOUNDS) {
            GroupCreate::Exists { before, after, .. } => assert_eq!(before, after, "{name}"),
            other => panic!("{name}: {other:?}"),
        }
    };
    renamed(&other, &[ann, bob]);
    assert_eq!(live(&db, 3), [3], "{name}: its members");
    renamed(&g, &[ann]);
    assert_eq!(live(&db, 3), none, "{name}: everyone");
    // Without an `externalId` it is found by the name, in any case.
    sign_in(&db, 1, "ann");
    let plain = NewGroup {
        external_id: None,
        ..new_group("Plain", &[ann])
    };
    let GroupCreate::Created { group: p, .. } = create_group(&db, &plain, &BOUNDS) else {
        panic!("{name}");
    };
    let again = create_group(&db, &plain, &BOUNDS);
    assert!(
        matches!(&again, GroupCreate::Exists { after, sessions: 0, .. } if *after == p),
        "{name}: {again:?}"
    );
    renamed_plain(&db, name, &plain, &p);
    assert_eq!(live(&db, 3), none, "{name}");
}

/// Send `plain` again with its name in lower case: it is `p`, and nothing is stored.
fn renamed_plain(db: &Db, name: &str, plain: &NewGroup, p: &ConsoleGroup) {
    let lower = NewGroup {
        display_name: plain.display_name.to_lowercase(),
        ..plain.clone()
    };
    let again = create_group(db, &lower, &BOUNDS);
    assert!(
        matches!(&again, GroupCreate::Exists { after, sessions: 1, .. } if after == p),
        "{name}: {again:?}"
    );
}

/// When a call that is refused marks the group: when it names someone to add or to keep who is
/// not a stored member afterwards. An id that is only taken out never does.
pub fn a_refused_call_marks_a_group_only_for_a_missing_member(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let all = people(&db, &["ann", "bob", "cat"]);
    let (ann, bob, cat) = (&all[0], &all[1], &all[2]);
    let g = group(&db, "admins", &[ann, bob]);
    let out = |list: Vec<String>| MemberOp::Remove { ids: list };
    let add = |list: Vec<String>| MemberOp::Add { ids: list };
    let nobody = || vec!["nobody".to_owned()];
    let with_nobody = |a: &ConsoleAccount| vec![a.id.clone(), "nobody".into()];
    // The operations, the sessions that are left, whether the PATCH marks.
    let cases = [
        (vec![out(with_nobody(ann))], vec![2, 3], false),
        (
            vec![out(with_nobody(ann)), add(ids(&[bob]))],
            vec![2, 3],
            false,
        ),
        (vec![out(nobody()), out(ids(&[cat]))], vec![1, 2], false),
        (vec![add(nobody()), out(nobody())], vec![1, 2, 3], false),
        (
            vec![add(ids(&[cat])), out(with_nobody(cat))],
            vec![1, 2],
            false,
        ),
        (vec![out(nobody()), add(nobody())], vec![1, 2, 3], true),
        (vec![add(ids(&[cat])), out(ids(&[ann]))], vec![2, 3], true),
        (vec![set(with_nobody(ann))], vec![1, 3], true),
        (vec![set(ids(&[ann]))], vec![1, 3], false),
    ];
    for (ops_, left, marks) in cases {
        let patch = GroupChange {
            refused: true,
            atomic: true,
            ..ops(ops_)
        };
        let done = change(&db, &g.id, &patch);
        assert!(!done.problems.is_empty(), "{name}: {patch:?}");
        let want = ConsoleGroup {
            incomplete: marks,
            ..g.clone()
        };
        assert_eq!(
            (&done.before, &done.after),
            (&g, &want),
            "{name}: {patch:?}"
        );
        assert_eq!(members(&db, &g.id), ["ann", "bob"], "{name}: {patch:?}");
        assert_eq!(live(&db, 3), left, "{name}: {patch:?}");
        // The caller cannot read a part of it that may name a member.
        let unread = GroupChange {
            unread_members: true,
            ..patch
        };
        assert!(change(&db, &g.id, &unread).after.incomplete, "{name}");
        // As it was, for the next one.
        let done = change(&db, &g.id, &ops(vec![set(ids(&[ann, bob]))]));
        assert!(!done.after.incomplete, "{name}");
        for (n, who) in [(1, "ann"), (2, "bob"), (3, "cat")] {
            if live(&db, 3).contains(&n) {
                continue;
            }
            sign_in(&db, n, who);
        }
    }
    // A PUT stores the known ones, so only the unknown one is missing.
    let put = |list: Vec<String>| GroupChange {
        refused: true,
        ..ops(vec![set(list)])
    };
    let done = change(&db, &g.id, &put(ids(&[ann, bob, cat])));
    assert_eq!(done.problems, [GroupProblem::Refused], "{name}");
    assert!(!done.after.incomplete, "{name}: everyone is stored");
    assert_eq!(members(&db, &g.id), ["ann", "bob", "cat"], "{name}");
    assert!(change(&db, &g.id, &put(with_nobody(ann))).after.incomplete);
    // One without a list, which nothing else is wrong with: everyone is out, and the group is
    // marked, as the provider may only have left the list out.
    change(&db, &g.id, &ops(vec![set(ids(&[ann, bob]))]));
    for (n, who) in [(1, "ann"), (2, "bob"), (3, "cat")] {
        if !live(&db, 3).contains(&n) {
            sign_in(&db, n, who);
        }
    }
    let no_list = MemberOp::Set {
        ids: Vec::new(),
        whole: false,
    };
    let done = change(&db, &g.id, &ops(vec![no_list]));
    assert!(done.problems.is_empty() && done.after.incomplete, "{name}");
    assert_eq!(members(&db, &g.id), [] as [&str; 0], "{name}");
    assert_eq!(live(&db, 3), [3], "{name}");
    // The first create: refused for another part, with every member stored.
    let first = NewGroup {
        refused: true,
        ..new_group("others", &[ann])
    };
    let made = create_group(&db, &first, &BOUNDS);
    assert!(
        matches!(&made, GroupCreate::Created { group, problems }
            if !group.incomplete && *problems == [GroupProblem::Refused]),
        "{name}: {made:?}"
    );
    let unread = NewGroup {
        unread_members: true,
        ..new_group("third", &[ann])
    };
    let made = create_group(&db, &unread, &BOUNDS);
    assert!(
        matches!(&made, GroupCreate::Created { group, problems }
            if group.incomplete && *problems == [GroupProblem::Refused]),
        "{name}: {made:?}"
    );
}

/// A whole list in a refused call, on a group that is marked: a PUT stores it in full, so
/// everyone else goes and the mark with them. A PATCH stores nothing, so only the stored
/// members who are not on it go, and the mark stays.
pub fn a_whole_list_in_a_refused_call_counts_for_what_it_stores(f: &dyn Factory) {
    let name = f.name();
    for atomic in [true, false] {
        let db = f.open();
        let all = people(&db, &["ann", "bob", "cat"]);
        sign_in(&db, 4, "nora");
        let g = marked_group(&db, "admins", &[&all[0], &all[1]]);
        let done = change(
            &db,
            &g.id,
            &GroupChange {
                refused: true,
                atomic,
                ..ops(vec![set(ids(&[&all[0]]))])
            },
        );
        assert_eq!(done.problems, [GroupProblem::Refused], "{name}");
        let left = if atomic { vec![1, 3, 4] } else { vec![1] };
        assert_eq!(live(&db, 4), left, "{name}: atomic {atomic}");
        assert_eq!(done.after.incomplete, atomic, "{name}: atomic {atomic}");
        assert_eq!(done.members_changed, !atomic, "{name}: atomic {atomic}");
        if atomic {
            // bob is still stored, so the list ends his sessions each time it comes.
            sign_in(&db, 2, "bob");
            let done = change(&db, &g.id, &ops(vec![set(ids(&[&all[0]]))]));
            assert!(!done.after.incomplete, "{name}");
            assert_eq!(live(&db, 4), [1], "{name}: accepted, it settles it");
        }
    }
}

pub fn an_incomplete_group_signs_everyone_out_when_it_cannot_say_who_left(f: &dyn Factory) {
    let name = f.name();
    let setup = || {
        let db = f.open();
        let mut all = people(&db, &["ann", "bob"]);
        sign_in(&db, 3, "nora");
        // A session from before accounts were used.
        sessions(&db)
            .console_create_session(&session(4, ISSUER, "old", NOW), &LIMITS, NOW)
            .unwrap();
        // Blocked and deleted accounts are signed out as well: `last_change` goes up.
        all.push(person(&db, "cat"));
        update(&db, &all[2].id, &active(false));
        let g = marked_group(&db, "admins", &[&all[0]]);
        assert_eq!(live(&db, 4), [1, 2, 3, 4], "{name}");
        (db, g, all)
    };
    let (db, g, all) = setup();
    let before = any_state(&db, "cat").last_change;
    let done = change(&db, &g.id, &rename("operators"));
    assert_eq!((done.sessions, live(&db, 4)), (4, vec![]), "{name}: rename");
    assert!(done.after.incomplete, "{name}: it stays marked");
    assert!(any_state(&db, "cat").last_change > before, "{name}");
    for who in ["ann", "bob"] {
        assert_eq!(
            any_state(&db, who).last_change,
            any_state(&db, "cat").last_change,
            "{name}: one step of the counter for one call"
        );
    }
    sign_in(&db, 1, "ann");
    sign_in(&db, 2, "bob");
    let done = accounts(&db)
        .console_delete_group(ISSUER, &g.id, &BOUNDS, NOW)
        .unwrap()
        .unwrap();
    assert_eq!((done.sessions, live(&db, 4)), (2, vec![]), "{name}: delete");
    drop(all);
    // The two forms a PATCH empties or replaces a group with are whole lists: everyone who is
    // not on them goes, and the mark is cleared.
    for keep in [0, 1] {
        let (db, g, all) = setup();
        let list: Vec<&ConsoleAccount> = all.iter().take(keep).collect();
        let done = change(
            &db,
            &g.id,
            &GroupChange {
                atomic: true,
                ..ops(vec![set(ids(&list))])
            },
        );
        assert!(done.problems.is_empty() && !done.after.incomplete, "{name}");
        assert_eq!(live(&db, 4), [1][..keep], "{name}: whole list of {keep}");
    }
    // Someone on that list whom the same call then takes out goes with everyone else.
    let (db, g, all) = setup();
    let done = change(
        &db,
        &g.id,
        &ops(vec![
            set(ids(&[&all[0], &all[1]])),
            MemberOp::Remove {
                ids: ids(&[&all[0]]),
            },
        ]),
    );
    assert!(done.problems.is_empty() && !done.after.incomplete, "{name}");
    assert_eq!(members(&db, &g.id), ["bob"], "{name}");
    assert_eq!((done.sessions, live(&db, 4)), (3, vec![2]), "{name}");
}

pub fn a_refused_patch_of_a_group_stores_nothing_and_signs_out(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let all = people(&db, &["ann", "bob", "cat", "dan"]);
    let g = group(&db, "admins", &[&all[0], &all[1]]);
    let patch = GroupChange {
        ops: vec![
            MemberOp::Remove {
                ids: ids(&[&all[0], &all[2]]),
            },
            MemberOp::Add {
                ids: vec![all[3].id.clone(), "nobody".into()],
            },
        ],
        atomic: true,
        ..GroupChange::default()
    };
    let done = change(&db, &g.id, &patch);
    assert_eq!(
        done.problems,
        [GroupProblem::UnknownMembers(vec!["nobody".into()])],
        "{name}"
    );
    assert!(!done.members_changed && done.after.incomplete, "{name}");
    assert_eq!(members(&db, &g.id), ["ann", "bob"], "{name}: as it was");
    assert_eq!(live(&db, 4), [2, 4], "{name}: ann and cat are signed out");
    assert!(
        accounts(&db)
            .console_group(ISSUER, &g.id)
            .unwrap()
            .unwrap()
            .group
            .incomplete,
        "{name}"
    );
    // The next whole list settles it: dan was named and is not on it.
    let done = change(&db, &g.id, &ops(vec![set(ids(&[&all[1]]))]));
    assert!(!done.after.incomplete, "{name}");
    assert_eq!(live(&db, 4), [2], "{name}");
    // A refused new name is not stored, and signs the members out.
    let done = change(
        &db,
        &g.id,
        &GroupChange {
            refused: true,
            atomic: true,
            ..rename("operators")
        },
    );
    assert_eq!(done.after.display_name, "admins", "{name}");
    assert_eq!((done.sessions, live(&db, 4)), (1, vec![]), "{name}");
    assert!(!done.after.incomplete, "{name}: no member is missing");
    // On a marked group it signs out everyone.
    let g = marked_group(&db, "others", &[&all[0]]);
    for (n, who) in [(1, "ann"), (2, "bob"), (3, "cat")] {
        sign_in(&db, n, who);
    }
    let done = change(
        &db,
        &g.id,
        &GroupChange {
            external_id: Some("ext-new".into()),
            refused: true,
            atomic: true,
            ..GroupChange::default()
        },
    );
    assert_eq!(done.after, g, "{name}: as it was");
    assert_eq!((done.sessions, live(&db, 3)), (3, vec![]), "{name}");
}

pub fn a_group_name_or_external_id_in_use_is_refused(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let all = people(&db, &["ann", "bob"]);
    group(&db, "first", &[&all[0]]);
    let second = group(&db, "second", &[&all[1]]);
    let done = change(
        &db,
        &second.id,
        &GroupChange {
            external_id: Some("ext-first".into()),
            ..GroupChange::default()
        },
    );
    assert_eq!(done.problems, [GroupProblem::ExternalIdTaken], "{name}");
    assert_eq!(done.after.external_id.as_deref(), Some("ext-second"));
    assert_eq!(live(&db, 2), [1], "{name}: its members sign in again");
    // On a group that is marked, everyone does.
    change(&db, &second.id, &ops(vec![set(ids(&[&all[1]]))]));
    let marked = marked_group(&db, "marked", &[]);
    sign_in(&db, 2, "bob");
    let done = change(
        &db,
        &marked.id,
        &GroupChange {
            external_id: Some("ext-first".into()),
            ..GroupChange::default()
        },
    );
    assert_eq!((done.sessions, live(&db, 2)), (2, vec![]), "{name}");
    // The same id at another issuer is free.
    let away = accounts(&db)
        .console_create_group(OTHER_ISSUER, &new_group("first", &[]), &BOUNDS, NOW)
        .unwrap();
    assert!(matches!(away, GroupCreate::Created { .. }), "{name}");
    // Without an `externalId`, the name is used once.
    let plain = |n: &str| NewGroup {
        external_id: None,
        ..new_group(n, &[])
    };
    assert!(matches!(
        create_group(&db, &plain("Third"), &BOUNDS),
        GroupCreate::Created { .. }
    ));
    let GroupCreate::Created { group: fourth, .. } = create_group(&db, &plain("fourth"), &BOUNDS)
    else {
        panic!("{name}");
    };
    let done = change(&db, &fourth.id, &rename("THIRD"));
    assert_eq!(done.problems, [GroupProblem::DisplayNameTaken], "{name}");
    assert_eq!(done.after.display_name, "fourth", "{name}");
    let done = change(&db, &fourth.id, &rename("Fourth"));
    assert!(done.problems.is_empty(), "{name}: its own name");
    // The cap of groups.
    let full = AccountBounds {
        max_groups: 5,
        ..BOUNDS
    };
    assert_eq!(
        create_group(&db, &new_group("fifth", &[]), &full),
        GroupCreate::Full,
        "{name}"
    );
    assert!(
        matches!(
            create_group(&db, &new_group("first", &[]), &full),
            GroupCreate::Exists { .. }
        ),
        "{name}"
    );
}

/// Each change, and whom it signs out. A sign-in that started before the change makes no
/// session after it, one that starts after does. The clock is set back in between, so by the
/// clock the first one is the newest of all: a store that compares times lets it through.
pub fn a_sign_in_started_before_a_change_makes_no_session(f: &dyn Factory) {
    let name = f.name();
    type Act = fn(&Db, &[ConsoleAccount]);
    let people_ = ["ann", "bob", "cat"];
    // What, who signs in, whether the person has an account, the preparation, the change.
    let none: Act = |_, _| {};
    let cases: &[(&str, &str, Act, Act)] = &[
        ("off and on", "ann", none, |db, p| off_and_on(db, &p[0].id)),
        ("held and let in", "ann", none, |db, p| {
            let refused = AccountUpdate {
                refused: true,
                atomic: true,
                ..active(false)
            };
            assert!(update(db, &p[0].id, &refused).after.held);
            assert!(update(db, &p[0].id, &active(true)).after.usable());
        }),
        ("off and on in one call", "ann", none, |db, p| {
            assert!(update(db, &p[0].id, &actives(&[false, true]))
                .after
                .usable());
        }),
        ("deleted and created again", "ann", none, |db, p| {
            accounts(db)
                .console_delete_account(ISSUER, &p[0].id, &BOUNDS, NOW)
                .unwrap()
                .unwrap();
            person(db, "ann");
        }),
        (
            "a member taken out",
            "ann",
            |db, p| {
                group(db, "g", &[&p[0]]);
            },
            |db, p| {
                let g = accounts(db)
                    .console_group_by_external_id(ISSUER, "ext-g")
                    .unwrap()
                    .unwrap();
                change(
                    db,
                    &g.id,
                    &ops(vec![MemberOp::Remove { ids: ids(&[&p[0]]) }]),
                );
            },
        ),
        (
            "a known account that is no member taken out",
            "bob",
            |db, p| {
                group(db, "g", &[&p[0]]);
            },
            |db, p| {
                let g = accounts(db)
                    .console_group_by_external_id(ISSUER, "ext-g")
                    .unwrap()
                    .unwrap();
                change(
                    db,
                    &g.id,
                    &ops(vec![MemberOp::Remove { ids: ids(&[&p[1]]) }]),
                );
            },
        ),
        (
            "not on the list that completes a group",
            "bob",
            |db, p| {
                marked_group(db, "g", &[&p[0]]);
            },
            |db, p| {
                let g = accounts(db)
                    .console_group_by_external_id(ISSUER, "ext-g")
                    .unwrap()
                    .unwrap();
                change(db, &g.id, &ops(vec![set(ids(&[&p[0]]))]));
            },
        ),
        (
            "an incomplete group renamed",
            "bob",
            |db, _| {
                marked_group(db, "g", &[]);
            },
            |db, _| {
                let g = accounts(db)
                    .console_group_by_external_id(ISSUER, "ext-g")
                    .unwrap()
                    .unwrap();
                change(db, &g.id, &rename("h"));
            },
        ),
        (
            "an incomplete group deleted",
            "bob",
            |db, _| {
                marked_group(db, "g", &[]);
            },
            |db, _| {
                let g = accounts(db)
                    .console_group_by_external_id(ISSUER, "ext-g")
                    .unwrap()
                    .unwrap();
                accounts(db)
                    .console_delete_group(ISSUER, &g.id, &BOUNDS, NOW)
                    .unwrap()
                    .unwrap();
            },
        ),
        (
            "an incomplete group renamed, for a person without an account",
            "nora",
            |db, _| {
                marked_group(db, "g", &[]);
            },
            |db, _| {
                let g = accounts(db)
                    .console_group_by_external_id(ISSUER, "ext-g")
                    .unwrap()
                    .unwrap();
                change(db, &g.id, &rename("h"));
            },
        ),
        (
            "an incomplete group renamed, and an account made for the person after it",
            "nora",
            |db, _| {
                marked_group(db, "g", &[]);
            },
            |db, _| {
                let g = accounts(db)
                    .console_group_by_external_id(ISSUER, "ext-g")
                    .unwrap()
                    .unwrap();
                change(db, &g.id, &rename("h"));
                person(db, "nora");
            },
        ),
    ];
    for (what, who, before, change_) in cases {
        let db = f.open();
        let all: Vec<ConsoleAccount> = people_.iter().map(|w| person(&db, w)).collect();
        before(&db, &all);
        let old = start(&db, 1, NOW + 30);
        change_(&db, &all);
        let later = start(&db, 2, NOW);
        assert_eq!(
            finish(&db, &old, 1, who, UnknownAccounts::Allow, NOW),
            SessionPut::SignInAgain,
            "{name}: {what}"
        );
        assert_eq!(
            finish(&db, &old, 1, who, UnknownAccounts::Allow, NOW),
            SessionPut::SignInGone,
            "{name}: {what}: a refused sign-in is used up"
        );
        assert_eq!(
            finish(&db, &later, 2, who, UnknownAccounts::Allow, NOW),
            CREATED,
            "{name}: {what}: started after the change"
        );
        assert_eq!(
            sessions(&db).console_live_sessions(&LIMITS, NOW).unwrap(),
            1,
            "{name}: {what}"
        );
    }
    // Someone whom no change took out goes on with the sign-in that was started.
    let db = f.open();
    let all: Vec<ConsoleAccount> = people_.iter().map(|w| person(&db, w)).collect();
    let g = marked_group(&db, "g", &[&all[0]]);
    let state = start(&db, 1, NOW);
    change(&db, &g.id, &ops(vec![set(ids(&[&all[0]]))]));
    assert_eq!(
        finish(&db, &state, 1, "ann", UnknownAccounts::Refuse, NOW),
        CREATED,
        "{name}: on the list"
    );
}

pub fn a_sign_in_and_a_step_up_check_the_account(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let ann = person(&db, "ann");
    // A person without an account.
    let state = start(&db, 1, NOW);
    assert_eq!(
        finish(&db, &state, 1, "nora", UnknownAccounts::Refuse, NOW),
        SessionPut::AccountUnknown,
        "{name}"
    );
    assert_eq!(
        finish(&db, &state, 1, "nora", UnknownAccounts::Allow, NOW),
        SessionPut::SignInGone,
        "{name}: used up"
    );
    assert_eq!(live(&db, 1), [] as [u32; 0], "{name}");
    sign_in(&db, 1, "nora");
    // The account's row, and the session with the account's `external_id`.
    let state = start(&db, 2, NOW);
    assert_eq!(
        finish(&db, &state, 2, "ann", UnknownAccounts::Refuse, NOW),
        CREATED,
        "{name}"
    );
    let kept = sessions(&db)
        .console_peek_session(&key(0x5e, 2), &LIMITS, NOW)
        .unwrap()
        .unwrap();
    assert_eq!(kept.external_id, Some(ext("ann")), "{name}");
    assert_eq!(kept.client_id.as_deref(), Some("attenuo-console"), "{name}");
    // The `externalId` is exact, and an account of another issuer is not this one.
    let state = start(&db, 3, NOW);
    let upper = ext("ann").to_uppercase();
    assert_eq!(
        sessions(&db)
            .console_finish_sign_in(
                &state,
                &session(3, ISSUER, "ann", NOW),
                Some(&rule(&upper, UnknownAccounts::Refuse)),
                &LIMITS,
                NOW
            )
            .unwrap(),
        SessionPut::AccountUnknown,
        "{name}"
    );
    let state = start(&db, 3, NOW);
    let external_id = ext("ann");
    assert_eq!(
        sessions(&db)
            .console_finish_sign_in(
                &state,
                &session(3, OTHER_ISSUER, "ann", NOW),
                Some(&rule(&external_id, UnknownAccounts::Refuse)),
                &LIMITS,
                NOW
            )
            .unwrap(),
        SessionPut::AccountUnknown,
        "{name}"
    );
    // A full table refuses with nothing changed, the sign-in included.
    let state = start(&db, 3, NOW);
    let full = ConsoleLimits {
        max_sessions: 2,
        ..LIMITS
    };
    assert_eq!(
        sessions(&db)
            .console_finish_sign_in(
                &state,
                &session(3, ISSUER, "ann", NOW),
                Some(&rule(&external_id, UnknownAccounts::Refuse)),
                &full,
                NOW
            )
            .unwrap(),
        SessionPut::Full,
        "{name}"
    );
    assert_eq!(
        finish(&db, &state, 3, "ann", UnknownAccounts::Refuse, NOW),
        CREATED,
        "{name}"
    );

    // Step-ups.
    let claims = Map::new();
    let up = |n: u32, who: &str, external_id: &str, unknown, grant: bool| {
        let subject = format!("sub-{who}");
        let state = start(&db, 100 + n, NOW);
        let r = rule(external_id, unknown);
        sessions(&db)
            .console_step_up_session(
                &key(0x5e, n),
                &state,
                &StepUpRequest {
                    issuer: ISSUER,
                    subject: &subject,
                    auth_time: NOW + 1,
                    acr: None,
                    grant: grant.then_some((&claims, "admin")),
                },
                Some(&r),
                &LIMITS,
                NOW,
            )
            .unwrap()
    };
    use UnknownAccounts::{Allow, Refuse};
    assert!(matches!(
        up(2, "ann", &ext("ann"), Refuse, true),
        StepUp::Raised { .. }
    ));
    // The same `sub` with another `externalId` is another account: nothing changes.
    assert_eq!(
        up(2, "ann", &ext("nora"), Allow, true),
        StepUp::OtherAccount,
        "{name}"
    );
    assert_eq!(live(&db, 3), [1, 2, 3], "{name}");
    assert!(matches!(
        up(1, "nora", &ext("nora"), Allow, true),
        StepUp::Raised { .. }
    ));
    assert_eq!(
        up(1, "nora", &ext("nora"), Refuse, true),
        StepUp::AccountUnknown,
        "{name}"
    );
    assert_eq!(live(&db, 3), [2, 3], "{name}: the session is deleted");
    // A blocked account has no session to raise. One put there without the check, as an older
    // build would have, is deleted at the step-up, whatever the new claims say.
    update(&db, &ann.id, &active(false));
    assert_eq!(live(&db, 3), [] as [u32; 0], "{name}");
    for grant in [true, false] {
        let left = ConsoleSession {
            external_id: Some(ext("ann")),
            ..session(2, ISSUER, "ann", NOW)
        };
        sessions(&db)
            .console_create_session(&left, &LIMITS, NOW)
            .unwrap();
        assert_eq!(
            up(2, "ann", &ext("ann"), Allow, grant),
            StepUp::AccountInactive,
            "{name}"
        );
        assert_eq!(live(&db, 3), [] as [u32; 0], "{name}");
    }
}

pub fn new_join_settings_end_every_session_and_mark_every_group(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let settings = JoinSettings {
        issuer: ISSUER.into(),
        client_id: "attenuo-console".into(),
        join_claim: "oid".into(),
        unknown_accounts: UnknownAccounts::Refuse,
    };
    let apply = |s: Option<&JoinSettings>| {
        sessions(&db)
            .console_apply_join_settings(s, &LIMITS, NOW)
            .unwrap()
    };
    let ann = person(&db, "ann");
    let g = group(&db, "admins", &[&ann]);
    sign_in(&db, 1, "ann");
    assert_eq!(apply(None), None, "{name}: off and still off");
    assert_eq!(live(&db, 1), [1], "{name}");
    let marked = || {
        accounts(&db)
            .console_group(ISSUER, &g.id)
            .unwrap()
            .unwrap()
            .group
            .incomplete
    };
    assert!(!marked(), "{name}");
    assert!(sessions(&db).console_delete_session(&key(0x5e, 1)).unwrap());
    // Each setting counts, and so do on and off.
    let changes = [
        Some(settings.clone()),
        Some(JoinSettings {
            issuer: OTHER_ISSUER.into(),
            ..settings.clone()
        }),
        Some(JoinSettings {
            client_id: "other".into(),
            ..settings.clone()
        }),
        Some(JoinSettings {
            join_claim: "sub".into(),
            ..settings.clone()
        }),
        Some(JoinSettings {
            unknown_accounts: UnknownAccounts::Allow,
            ..settings
        }),
        None,
    ];
    for s in &changes {
        change(&db, &g.id, &ops(vec![set(ids(&[&ann]))]));
        assert!(!marked(), "{name}");
        sign_in(&db, 1, "ann");
        let state = start(&db, 2, NOW);
        assert_eq!(
            apply(s.as_ref()),
            Some(ConsoleRevoke {
                sessions: 1,
                sign_ins: 1
            }),
            "{name}: {s:?}"
        );
        assert!(marked(), "{name}: {s:?}");
        assert_eq!(live(&db, 1), [] as [u32; 0], "{name}: {s:?}");
        assert_eq!(
            finish(&db, &state, 2, "ann", UnknownAccounts::Allow, NOW),
            SessionPut::SignInGone,
            "{name}: {s:?}"
        );
        sign_in(&db, 1, "ann");
        assert_eq!(apply(s.as_ref()), None, "{name}: the same: {s:?}");
        assert_eq!(live(&db, 1), [1], "{name}: {s:?}");
        assert!(sessions(&db).console_delete_session(&key(0x5e, 1)).unwrap());
    }
    assert_eq!(members(&db, &g.id), ["ann"], "{name}: the rows stay");
    // The counter is not lost with the settings: a block after them still counts.
    let state = start(&db, 3, NOW);
    off_and_on(&db, &ann.id);
    assert_eq!(
        finish(&db, &state, 3, "ann", UnknownAccounts::Allow, NOW),
        SessionPut::SignInAgain,
        "{name}"
    );
}

pub fn revoking_everyone_ends_everything_and_marks_every_group(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let all = people(&db, &["ann", "bob"]);
    let g = group(&db, "admins", &[&all[0]]);
    sessions(&db)
        .console_create_session(&session(3, OTHER_ISSUER, "zoe", NOW), &LIMITS, NOW)
        .unwrap();
    let state = start(&db, 4, NOW);
    let revoke = || sessions(&db).console_revoke_all(&LIMITS, NOW + 1).unwrap();
    assert_eq!(
        revoke(),
        ConsoleRevoke {
            sessions: 3,
            sign_ins: 1
        },
        "{name}"
    );
    assert_eq!(live(&db, 3), [] as [u32; 0], "{name}");
    assert_eq!(
        finish(&db, &state, 4, "ann", UnknownAccounts::Allow, NOW),
        SessionPut::SignInGone,
        "{name}"
    );
    let now = accounts(&db).console_group(ISSUER, &g.id).unwrap().unwrap();
    assert!(now.group.incomplete, "{name}");
    assert_eq!(now.group.updated_at, NOW, "{name}: a mark is no change");
    assert_eq!(now.members, [stored(&db, &all[0].id)], "{name}");
    assert_eq!(stored(&db, &all[0].id), all[0], "{name}: the accounts stay");
    assert_eq!(revoke(), ConsoleRevoke::default(), "{name}: nothing left");
    sign_in(&db, 1, "ann");
}

/// A call that gives access and names the `last_change` that its caller saw. When the person was
/// signed out after that look, it gives none; what takes access away has no condition.
pub fn a_change_after_the_look_gives_no_access(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let refused = |values: &[bool]| AccountUpdate {
        refused: true,
        atomic: true,
        ..actives(values)
    };
    for (who, at_the_look) in [
        ("inactive", vec![active(false)]),
        ("held", vec![refused(&[false])]),
        ("usable", vec![]),
        ("blocked-twice", vec![active(false), refused(&[false])]),
    ] {
        let id = person(&db, who).id;
        for u in &at_the_look {
            update(&db, &id, u);
        }
        let looked = stored(&db, &id);
        // Another call says that the person may not sign in, whether it is accepted or not.
        for other in [active(false), refused(&[false])] {
            update(&db, &id, &other);
            let before = stored(&db, &id);
            assert!(before.last_change > looked.last_change, "{name}: {who}");
            for atomic in [false, true] {
                let late = AccountUpdate {
                    user_name: Some(format!("{who}.new@corp.example")),
                    atomic,
                    seen_last_change: Some(looked.last_change),
                    ..active(true)
                };
                let done = update(&db, &id, &late);
                assert_eq!(done.problems, [AccountProblem::ChangedMeanwhile], "{name}");
                assert_eq!((&done.after, done.sessions), (&before, 0), "{name}: {who}");
                assert_eq!(stored(&db, &id), before, "{name}: {who}");
                // Every other problem is named before it.
                let done = update(
                    &db,
                    &id,
                    &AccountUpdate {
                        external_id: Some("someone-else".into()),
                        ..late
                    },
                );
                assert_eq!(
                    done.problems,
                    [
                        AccountProblem::ExternalIdChanged,
                        AccountProblem::ChangedMeanwhile
                    ],
                    "{name}"
                );
            }
        }
        // The `false` in such a call counts, and so does one alone.
        let seen = |u: AccountUpdate| AccountUpdate {
            seen_last_change: Some(looked.last_change),
            ..u
        };
        assert!(update(&db, &id, &active(true)).after.usable(), "{name}");
        let done = update(&db, &id, &seen(actives(&[false, true])));
        assert_eq!(done.problems, [AccountProblem::ChangedMeanwhile], "{name}");
        assert_eq!(done.after.state, AccountState::Inactive, "{name}: {who}");
        assert!(update(&db, &id, &active(true)).after.usable(), "{name}");
        let done = update(&db, &id, &seen(active(false)));
        assert!(
            done.problems.is_empty() && !done.after.usable(),
            "{name}: {who}: a block has no condition"
        );
        // Nor has a call that gives no access, and the value that is there lets one through.
        let rename = seen(AccountUpdate {
            user_name: Some(format!("{who}.b@corp.example")),
            ..AccountUpdate::default()
        });
        assert_eq!(update(&db, &id, &rename).problems, [], "{name}: {who}");
        let now = stored(&db, &id);
        let done = update(
            &db,
            &id,
            &AccountUpdate {
                seen_last_change: Some(now.last_change),
                ..active(true)
            },
        );
        assert!(
            done.problems.is_empty() && done.after.usable(),
            "{name}: {who}"
        );
    }

    // A deleted account that is created again.
    let ann = person(&db, "ann");
    sign_in(&db, 1, "ann");
    let new = |on: bool, seen: i64| NewAccount {
        seen_last_change: Some(seen),
        ..new_account("ann", on)
    };
    // No row was there at the look: a deleted one that is there now was made and deleted since.
    let late = AccountCreate::Refused {
        problems: vec![AccountProblem::ChangedMeanwhile],
        sessions: 0,
    };
    accounts(&db)
        .console_delete_account(ISSUER, &ann.id, &BOUNDS, NOW)
        .unwrap()
        .unwrap();
    let looked = any_state(&db, "ann");
    assert!(looked.last_change > 0, "{name}");
    assert_eq!(create(&db, &new(true, 0)), late, "{name}");
    // A refused create that says that she may not sign in, after the look.
    let no = NewAccount {
        refused: true,
        ..new_account("ann", false)
    };
    assert!(matches!(create(&db, &no), AccountCreate::Refused { .. }));
    let row = any_state(&db, "ann");
    assert!(row.last_change > looked.last_change, "{name}");
    assert_eq!(create(&db, &new(true, looked.last_change)), late, "{name}");
    assert_eq!(any_state(&db, "ann"), row, "{name}: nothing was stored");
    // One that lets nobody in has no condition, and an account that is there is there.
    let made = create(&db, &new(false, looked.last_change));
    let AccountCreate::Created { account, .. } = made else {
        panic!("{name}: {made:?}");
    };
    assert_eq!(account.state, AccountState::Inactive, "{name}");
    let there = create(&db, &new(true, looked.last_change));
    assert!(matches!(there, AccountCreate::Exists { .. }), "{name}");
    accounts(&db)
        .console_delete_account(ISSUER, &account.id, &BOUNDS, NOW)
        .unwrap()
        .unwrap();
    let seen = any_state(&db, "ann").last_change;
    let made = create(&db, &new(true, seen));
    assert!(
        matches!(&made, AccountCreate::Created { account, again: true, .. } if account.usable()),
        "{name}: {made:?}"
    );
    // Someone who has no row still has no value to compare, also when a refused call signed them out.
    let nora = NewAccount {
        refused: true,
        ..new_account("nora", false)
    };
    create(&db, &nora);
    let made = create(
        &db,
        &NewAccount {
            seen_last_change: Some(0),
            ..new_account("nora", true)
        },
    );
    assert!(
        matches!(&made, AccountCreate::Created { again: false, .. }),
        "{name}: {made:?}"
    );
}

pub fn a_row_is_found_whatever_its_state(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let accounts = accounts(&db);
    let row = |external_id: &str| {
        accounts
            .console_account_row(ISSUER, external_id)
            .unwrap()
            .map(|a| (a.id, a.state))
    };
    let ann = person(&db, "ann");
    let id = ann.external_id.as_str();
    assert_eq!(row(id), Some((ann.id.clone(), AccountState::Active)));
    update(&db, &ann.id, &active(false));
    assert_eq!(row(id), Some((ann.id.clone(), AccountState::Inactive)));
    accounts
        .console_delete_account(ISSUER, &ann.id, &BOUNDS, NOW)
        .unwrap()
        .unwrap();
    assert_eq!(
        row(id),
        Some((ann.id.clone(), AccountState::Deleted)),
        "{name}: a deleted one too"
    );
    assert_eq!(
        accounts.console_account_by_external_id(ISSUER, id).unwrap(),
        None,
        "{name}"
    );
    // Compared exactly, for its own issuer, and nothing for a text that no row can have.
    assert_eq!(row(&id.to_uppercase()), None, "{name}");
    for text in not_storable() {
        assert_eq!(row(&text.1), None, "{name}: {}", text.0);
        assert!(!is_storable_account_text(&text.1), "{}", text.0);
    }
    assert!(is_storable_account_text(id));
    assert_eq!(
        accounts.console_account_row(OTHER_ISSUER, id).unwrap(),
        None,
        "{name}"
    );
}

pub fn accounts_are_counted_by_what_they_may_do(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let accounts = accounts(&db);
    let count = || accounts.console_count_accounts(ISSUER).unwrap();
    assert_eq!(count(), AccountCounts::default(), "{name}");
    let made = people(&db, &["ann", "bob", "cat", "dan", "eve"]);
    // Held: a refused atomic update that says `false`. `bob` stays `active` in his row.
    let held = |id: &str| {
        let done = update(
            &db,
            id,
            &AccountUpdate {
                active: vec![false],
                refused: true,
                atomic: true,
                ..AccountUpdate::default()
            },
        );
        assert!(done.after.held, "{name}");
    };
    held(&made[1].id);
    update(&db, &made[2].id, &active(false));
    // Inactive and held at once counts as inactive.
    update(&db, &made[3].id, &active(false));
    held(&made[3].id);
    accounts
        .console_delete_account(ISSUER, &made[4].id, &BOUNDS, NOW)
        .unwrap()
        .unwrap();
    let want = AccountCounts {
        active: 1,
        held: 1,
        inactive: 2,
        deleted: 1,
    };
    assert_eq!(count(), want, "{name}");
    assert_eq!((want.total(), want.blocked()), (5, 4));
    let all = accounts.console_list_accounts(ISSUER, true, 0, 0).unwrap();
    assert_eq!(all.total, want.total(), "{name}");
    assert_eq!(
        accounts.console_count_accounts(OTHER_ISSUER).unwrap(),
        AccountCounts::default(),
        "{name}: only the issuer's own"
    );
}

pub fn lists_are_paged_in_one_order(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let accounts = accounts(&db);
    let empty = accounts.console_list_accounts(ISSUER, true, 0, 10).unwrap();
    assert_eq!((empty.rows.len(), empty.total), (0, 0), "{name}");
    // Two of the five share a second: the id decides between them.
    let mut made = Vec::new();
    for (n, at) in [(1, 30), (2, 10), (3, 20), (4, 20), (5, 40)] {
        let who = format!("p{n}");
        let new = new_account(&who, true);
        let a = accounts
            .console_create_account(ISSUER, &new, &BOUNDS, NOW + at)
            .unwrap();
        let AccountCreate::Created { account, .. } = a else {
            panic!("{name}: {a:?}");
        };
        made.push(account);
    }
    made.sort_by(|a, b| (a.created_at, &a.id).cmp(&(b.created_at, &b.id)));
    let page = |with_deleted, offset, limit| {
        accounts
            .console_list_accounts(ISSUER, with_deleted, offset, limit)
            .unwrap()
    };
    assert_eq!(page(false, 0, 10).rows, made, "{name}");
    for offset in 0..6 {
        let p = page(false, offset, 2);
        let end = (offset + 2).min(5);
        assert_eq!(p.rows, made[offset.min(5)..end], "{name}: from {offset}");
        assert_eq!(p.total, 5, "{name}");
    }
    assert_eq!(page(false, 0, 0).total, 5, "{name}: a count alone");
    accounts
        .console_delete_account(ISSUER, &made[1].id, &BOUNDS, NOW)
        .unwrap()
        .unwrap();
    assert_eq!(page(false, 0, 10).total, 4, "{name}");
    assert_eq!(page(true, 0, 10).total, 5, "{name}");
    assert_eq!(page(true, 1, 1).rows[0].state, AccountState::Deleted);
    assert_eq!(
        accounts
            .console_list_accounts(OTHER_ISSUER, true, 0, 10)
            .unwrap()
            .total,
        0,
        "{name}"
    );
    let groups: Vec<ConsoleGroup> = ["a", "b", "c"]
        .iter()
        .map(|n| group(&db, n, &[&made[0]]))
        .collect();
    let mut want = groups.clone();
    want.sort_by(|a, b| a.id.cmp(&b.id));
    let p = accounts.console_list_groups(ISSUER, 1, 5).unwrap();
    assert_eq!((p.rows, p.total), (want[1..].to_vec(), 3), "{name}");
    let p = accounts.console_list_groups(OTHER_ISSUER, 0, 5).unwrap();
    assert_eq!((p.rows.len(), p.total), (0, 0), "{name}");
    let of = [made[0].id.clone()];
    assert_eq!(
        accounts.console_groups_of_accounts(ISSUER, &of).unwrap(),
        BTreeMap::from([(made[0].id.clone(), want)]),
        "{name}"
    );
    assert_eq!(
        accounts
            .console_groups_of_accounts(OTHER_ISSUER, &of)
            .unwrap(),
        BTreeMap::new(),
        "{name}"
    );
}

/// What a list for an admin needs beside the rows: the groups of several accounts, how many
/// members each group shows, and how full the tables are. A deleted account keeps its memberships.
/// They count for the cap, and are not shown.
pub fn groups_and_members_are_counted_and_listed_for_many(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let store = accounts(&db);
    let counted = |groups, members| GroupCounts { groups, members };
    assert_eq!(
        store.console_count_groups(ISSUER).unwrap(),
        counted(0, 0),
        "{name}"
    );
    let all = people(&db, &["ann", "bob", "cat"]);
    let (ann, bob, cat) = (&all[0], &all[1], &all[2]);
    let one = group(&db, "one", &[ann, bob]);
    let two = group(&db, "two", &[ann]);
    let none = group(&db, "none", &[]);
    let account_ids = ids(&[ann, bob, cat]);
    let group_ids = [one.id.clone(), two.id.clone(), none.id.clone()];
    let names = |of: &str| {
        let found = store
            .console_groups_of_accounts(ISSUER, &account_ids)
            .unwrap();
        let mut names: Vec<String> = found
            .get(of)
            .into_iter()
            .flatten()
            .map(|g| g.display_name.clone())
            .collect();
        names.sort();
        names
    };
    assert_eq!(names(&ann.id), ["one", "two"], "{name}");
    assert_eq!(names(&bob.id), ["one"], "{name}");
    let found = store
        .console_groups_of_accounts(ISSUER, &account_ids)
        .unwrap();
    assert!(!found.contains_key(&cat.id), "{name}: in no group");
    assert_eq!(
        store.console_group_sizes(ISSUER, &group_ids).unwrap(),
        BTreeMap::from([(one.id.clone(), 2), (two.id.clone(), 1)]),
        "{name}"
    );
    assert_eq!(
        store.console_group_sizes(ISSUER, &group_ids[1..]).unwrap(),
        BTreeMap::from([(two.id.clone(), 1)]),
        "{name}: only those asked for"
    );
    assert_eq!(
        store.console_count_groups(ISSUER).unwrap(),
        counted(3, 3),
        "{name}"
    );
    // Without its members, and as `console_group` has it.
    assert_eq!(
        store.console_group_row(ISSUER, &one.id).unwrap(),
        store
            .console_group(ISSUER, &one.id)
            .unwrap()
            .map(|g| g.group),
        "{name}"
    );
    assert_eq!(store.console_group_row(ISSUER, &ann.id).unwrap(), None);

    // Deleted: not shown, and kept.
    store
        .console_delete_account(ISSUER, &ann.id, &BOUNDS, NOW)
        .unwrap()
        .unwrap();
    assert_eq!(names(&ann.id), [""; 0], "{name}");
    assert_eq!(names(&bob.id), ["one"], "{name}");
    assert_eq!(
        store.console_group_sizes(ISSUER, &group_ids).unwrap(),
        BTreeMap::from([(one.id.clone(), 1)]),
        "{name}"
    );
    assert_eq!(
        store.console_count_groups(ISSUER).unwrap(),
        counted(3, 3),
        "{name}"
    );

    // Another issuer has none of it.
    assert_eq!(
        store.console_count_groups(OTHER_ISSUER).unwrap(),
        counted(0, 0),
        "{name}"
    );
    assert_eq!(
        store.console_group_sizes(OTHER_ISSUER, &group_ids).unwrap(),
        BTreeMap::new(),
        "{name}"
    );
    assert_eq!(
        store
            .console_groups_of_accounts(OTHER_ISSUER, &account_ids)
            .unwrap(),
        BTreeMap::new(),
        "{name}"
    );
    assert_eq!(
        store.console_group_row(OTHER_ISSUER, &one.id).unwrap(),
        None,
        "{name}"
    );
    assert_eq!(
        store.console_group_sizes(ISSUER, &[]).unwrap(),
        BTreeMap::new(),
        "{name}"
    );
}

/// How a race takes a person's access away.
#[derive(Debug, Clone, Copy)]
enum Cut {
    Block,
    TakeOut,
}

/// Run `cut` on ann against `other`, on two handles, twenty times each way: whatever goes
/// first, no session of hers is left.
fn race(
    f: &dyn Factory,
    prepare: impl Fn(&Db, u32) -> [u8; 32],
    other: impl Fn(&Db, &[u8; 32], u32) + Sync,
) {
    for cut in [Cut::Block, Cut::TakeOut] {
        let a = f.open();
        let b = other_handle(f, &a);
        let ann = person(&a, "ann");
        let g = group(&a, "admins", &[&ann]);
        for round in 1..=20u32 {
            update(&a, &ann.id, &active(true));
            change(&a, &g.id, &ops(vec![set(ids(&[&ann]))]));
            let state = prepare(&a, round);
            let barrier = Barrier::new(2);
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    barrier.wait();
                    other(&b, &state, round);
                });
                barrier.wait();
                match cut {
                    Cut::Block => {
                        update(&a, &ann.id, &active(false));
                    }
                    Cut::TakeOut => {
                        change(&a, &g.id, &ops(vec![set(Vec::new())]));
                    }
                }
            });
            assert_eq!(
                live(&a, round),
                [] as [u32; 0],
                "{} {cut:?} round {round}: a session outlived the change",
                f.name()
            );
        }
    }
}

pub fn a_callback_racing_a_change_leaves_no_session(f: &dyn Factory) {
    race(
        f,
        |db, round| start(db, round, NOW),
        |db, state, round| {
            let made = finish(db, state, round, "ann", UnknownAccounts::Refuse, NOW);
            assert!(
                matches!(
                    made,
                    SessionPut::Created { .. }
                        | SessionPut::AccountInactive
                        | SessionPut::SignInAgain
                ),
                "{made:?}"
            );
        },
    );
}

pub fn a_step_up_racing_a_change_leaves_no_session(f: &dyn Factory) {
    race(
        f,
        |db, round| {
            sign_in(db, round, "ann");
            start(db, 100 + round, NOW)
        },
        |db, state, round| {
            let claims = Map::new();
            let external_id = ext("ann");
            let up = sessions(db)
                .console_step_up_session(
                    &key(0x5e, round),
                    state,
                    &StepUpRequest {
                        issuer: ISSUER,
                        subject: "sub-ann",
                        auth_time: NOW,
                        acr: None,
                        grant: Some((&claims, "admin")),
                    },
                    Some(&rule(&external_id, UnknownAccounts::Refuse)),
                    &LIMITS,
                    NOW,
                )
                .unwrap();
            assert!(matches!(up, StepUp::Raised { .. } | StepUp::Gone), "{up:?}");
        },
    );
}

pub fn a_revocation_racing_a_change_leaves_no_session(f: &dyn Factory) {
    race(
        f,
        |db, round| {
            for n in 0..4 {
                sign_in(db, round * 4 - n, "ann");
            }
            [0; 32]
        },
        |db, _, _| {
            sessions(db)
                .console_revoke_subject(ISSUER, "sub-ann", &LIMITS, NOW)
                .unwrap();
        },
    );
}

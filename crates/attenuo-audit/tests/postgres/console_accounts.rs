//! The accounts and groups of console operators on Postgres (schema 22, ADR-0045): the locks,
//! each shown by one fixed interleaving, and migration 22.
//!
//! **A change against a callback.** Two transactions overlap only between a statement of one and
//! its commit, so one of them is stopped right before its commit: a deferred constraint trigger
//! of the test waits there for an advisory lock that the test holds. The other one starts
//! meanwhile. It must wait for the first one (the lock `console_sessions`, or the taken
//! sign-in), and no session is left, whichever was first.
//!
//! **Two writes that end several sessions of one account.** The test holds the first session in
//! key order, and the session with the last key was stored first. A write that takes the rows in
//! stored order holds the last one while it waits for the first, and the other write then meets
//! it the other way round: a deadlock. No attempt is run twice here, so there was none.

use std::sync::atomic::{AtomicBool, Ordering};

use attenuo_audit::postgres::{lead_for_tests, CommitFault, POSTGRES_SCHEMA_VERSION};
use attenuo_audit::value_seal::testing::TestSealing;
use attenuo_audit::{
    AccountBounds, AccountCreate, AccountRule, AccountUpdate, AuditError, ConsoleAccount,
    ConsoleAccountStore, ConsoleLimits, ConsoleLogin, ConsoleRevoke, ConsoleSession,
    ConsoleSessionStore, Fence, FenceScope, GroupChange, GroupCreate, JoinSettings, MemberOp,
    NewAccount, NewGroup, PostgresLeaseStore, SessionPut, StepUp, StepUpRequest, UnknownAccounts,
};

use crate::{base, drop_schema, fresh, hold, sqlstate, wait_blocked, Schema};

const NOW: i64 = 1_800_000_000;
const ISSUER: &str = "https://idp.example";
const ANN: &str = "ext-ann";

const LIMITS: ConsoleLimits = ConsoleLimits {
    idle_seconds: 900,
    touch_every_seconds: 60,
    clock_step_seconds: 60,
    max_sessions: 20,
    max_sessions_per_subject: 10,
    max_pending_logins: 20,
    max_pending_logins_per_client: 20,
};

const BOUNDS: AccountBounds = AccountBounds {
    sessions: LIMITS,
    max_accounts: 10,
    max_groups: 10,
    max_members: 10,
};

const RULE: AccountRule<'_> = AccountRule {
    external_id: ANN,
    unknown: UnknownAccounts::Refuse,
};

fn session(id: u8) -> ConsoleSession {
    ConsoleSession {
        id_sha256: [id; 32],
        issuer: ISSUER.into(),
        subject: "sub-ann".into(),
        display: "Ann".into(),
        claims: serde_json::Map::new(),
        role: "admin".into(),
        csrf_sha256: [9; 32],
        auth_time: Some(NOW),
        acr: None,
        created_at: NOW,
        last_seen: NOW,
        expires_at: NOW + 8 * 3600,
        external_id: Some(ANN.into()),
        client_id: Some("attenuo-console".into()),
    }
}

/// Start a sign-in and take it; its `state`.
fn taken(store: &PostgresLeaseStore, n: u8) -> [u8; 32] {
    let login = ConsoleLogin {
        state_sha256: [n; 32],
        binding_sha256: [n; 32],
        client: "192.0.2.1".into(),
        created_at: NOW,
        expires_at: NOW + 600,
    };
    store.console_put_login(&login, &LIMITS, NOW).unwrap();
    store
        .console_take_login(&login.state_sha256, &login.binding_sha256, &LIMITS, NOW)
        .unwrap()
        .unwrap();
    login.state_sha256
}

fn callback(store: &PostgresLeaseStore, state: &[u8; 32], id: u8) -> SessionPut {
    store
        .console_finish_sign_in(state, &session(id), Some(&RULE), &LIMITS, NOW)
        .unwrap()
}

/// Ann, in the one group of the test.
fn ann(store: &PostgresLeaseStore) -> (ConsoleAccount, String) {
    let new = NewAccount {
        external_id: ANN.into(),
        user_name: Some("ann@corp.example".into()),
        active: true,
        refused: false,
        seen_last_change: None,
    };
    let made = store
        .console_create_account(ISSUER, &new, &BOUNDS, NOW)
        .unwrap();
    let AccountCreate::Created { account, .. } = made else {
        panic!("{made:?}");
    };
    let new = NewGroup {
        display_name: "admins".into(),
        external_id: None,
        members: vec![account.id.clone()],
        refused: false,
        unread_members: false,
    };
    let made = store
        .console_create_group(ISSUER, &new, &BOUNDS, NOW)
        .unwrap();
    let GroupCreate::Created { group, .. } = made else {
        panic!("{made:?}");
    };
    (account, group.id)
}

/// The ways a change takes Ann's access away.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Cut {
    Block,
    TakeOut,
    RevokeAll,
    JoinSettings,
}

const CUTS: [Cut; 4] = [Cut::Block, Cut::TakeOut, Cut::RevokeAll, Cut::JoinSettings];

/// Run `cut`; the live sessions it ended.
fn run(cut: Cut, store: &PostgresLeaseStore, account: &str, group: &str) -> usize {
    match cut {
        Cut::Block => {
            let off = AccountUpdate {
                active: vec![false],
                ..AccountUpdate::default()
            };
            store
                .console_update_account(ISSUER, account, &off, &BOUNDS, NOW)
                .unwrap()
                .unwrap()
                .sessions
        }
        Cut::TakeOut => {
            let out = GroupChange {
                ops: vec![MemberOp::Remove {
                    ids: vec![account.to_owned()],
                }],
                ..GroupChange::default()
            };
            store
                .console_change_group(ISSUER, group, &out, &BOUNDS, NOW)
                .unwrap()
                .unwrap()
                .sessions
        }
        Cut::RevokeAll => store.console_revoke_all(&LIMITS, NOW).unwrap().sessions,
        Cut::JoinSettings => {
            let settings = JoinSettings {
                issuer: ISSUER.into(),
                client_id: "attenuo-console".into(),
                join_claim: "oid".into(),
                unknown_accounts: UnknownAccounts::Refuse,
            };
            store
                .console_apply_join_settings(Some(&settings), &LIMITS, NOW)
                .unwrap()
                .expect("they are new")
                .sessions
        }
    }
}

/// The advisory lock that stops a transaction of the test right before its commit. Its key is
/// the schema's own: these locks are the whole database's, and tests that shared one would wait
/// for each other.
fn gate_lock(schema: &Schema) -> String {
    format!(
        "pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('{}', 0))",
        schema.config.schema
    )
}

/// Stop a transaction that wrote a row of `table` in the way `event` says right before its
/// commit, while the gate is held.
fn stop_before_commit(schema: &Schema, table: &str, event: &str) {
    schema
        .admin
        .execute_batch(&format!(
            "CREATE FUNCTION test_gate() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
             PERFORM {}; RETURN NULL; END $$; \
             CREATE CONSTRAINT TRIGGER test_gate AFTER {event} ON {table} \
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION test_gate();",
            gate_lock(schema)
        ))
        .unwrap();
}

/// Run `second` while `first` is stopped before its commit, which it is by the row it writes
/// (`event` on `table`); both results, and whether `second` waited for `first`.
fn overlap<A: Send, B: Send>(
    schema: &Schema,
    (table, event): (&str, &str),
    first: impl FnOnce(&PostgresLeaseStore) -> A + Send,
    second: impl FnOnce(&PostgresLeaseStore) -> B + Send,
) -> (A, B, bool) {
    let gate = schema.open(|_| {});
    let (a, b) = (schema.open(|_| {}), schema.open(|_| {}));
    // After the handles are open: a store refuses to open on a trigger it did not make.
    stop_before_commit(schema, table, event);
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let held = hold(scope, &gate, format!("SELECT {}", gate_lock(schema)), true);
        let x = scope.spawn(|| first(&a));
        assert!(
            wait_blocked(&schema.admin, held.pid, 1, || x.is_finished()),
            "the first transaction was not stopped before its commit"
        );
        let y = scope.spawn(|| {
            let out = second(&b);
            done.store(true, Ordering::SeqCst);
            out
        });
        let waited = wait_blocked(&schema.admin, held.pid, 2, || done.load(Ordering::SeqCst));
        held.finish();
        (x.join().unwrap(), y.join().unwrap(), waited)
    })
}

/// A change that ended Ann's sessions and has not committed: her callback waits for it, and
/// makes no session.
#[test]
fn a_callback_waits_for_a_change_and_makes_no_session() {
    let Some(base) = base("a_callback_waits_for_a_change_and_makes_no_session") else {
        return;
    };
    for (cut, table, event, answer) in [
        (
            Cut::Block,
            "console_accounts",
            "UPDATE",
            SessionPut::AccountInactive,
        ),
        (
            Cut::TakeOut,
            "console_accounts",
            "UPDATE",
            SessionPut::SignInAgain,
        ),
        (
            Cut::RevokeAll,
            "console_groups",
            "UPDATE",
            SessionPut::SignInGone,
        ),
        (
            Cut::JoinSettings,
            "console_groups",
            "UPDATE",
            SessionPut::SignInGone,
        ),
    ] {
        let schema = Schema::new(base.clone());
        let store = &schema.admin;
        let (account, group) = ann(store);
        let old = taken(store, 1);
        assert!(matches!(
            callback(store, &old, 1),
            SessionPut::Created { .. }
        ));
        let state = taken(store, 2);
        let (ended, made, waited) = overlap(
            &schema,
            (table, event),
            |s| run(cut, s, &account.id, &group),
            |s| callback(s, &state, 2),
        );
        assert!(waited, "{cut:?}: the callback did not wait");
        assert_eq!((ended, made), (1, answer), "{cut:?}");
        assert_eq!(store.console_live_sessions(&LIMITS, NOW).unwrap(), 0);
    }
}

/// A callback that made Ann's session and has not committed: the change waits for it, and ends
/// that session too.
#[test]
fn a_change_waits_for_a_callback_and_ends_its_session() {
    let Some(base) = base("a_change_waits_for_a_callback_and_ends_its_session") else {
        return;
    };
    for cut in CUTS {
        let schema = Schema::new(base.clone());
        let store = &schema.admin;
        let (account, group) = ann(store);
        let state = taken(store, 1);
        let (made, ended, waited) = overlap(
            &schema,
            ("console_sessions", "INSERT"),
            |s| callback(s, &state, 1),
            |s| run(cut, s, &account.id, &group),
        );
        assert!(waited, "{cut:?}: the change did not wait");
        assert_eq!(made, SessionPut::Created { ended: 0 }, "{cut:?}");
        assert_eq!(ended, 1, "{cut:?}: the new session is ended");
        assert_eq!(store.console_live_sessions(&LIMITS, NOW).unwrap(), 0);
    }
}

/// A step-up and a change, each stopped before its commit while the other starts: the raised
/// session is ended, or the step-up finds none.
#[test]
fn a_step_up_and_a_change_leave_no_session() {
    let Some(base) = base("a_step_up_and_a_change_leave_no_session") else {
        return;
    };
    let claims = serde_json::Map::new();
    let step_up = |s: &PostgresLeaseStore, state: &[u8; 32]| {
        let up = StepUpRequest {
            issuer: ISSUER,
            subject: "sub-ann",
            auth_time: NOW,
            acr: None,
            grant: Some((&claims, "admin")),
        };
        s.console_step_up_session(&[1; 32], state, &up, Some(&RULE), &LIMITS, NOW)
            .unwrap()
    };
    for cut in [Cut::Block, Cut::TakeOut] {
        for change_first in [true, false] {
            let schema = Schema::new(base.clone());
            let store = &schema.admin;
            let (account, group) = ann(store);
            let state = taken(store, 1);
            assert!(matches!(
                callback(store, &state, 1),
                SessionPut::Created { .. }
            ));
            let state = taken(store, 2);
            let (up, ended, waited) = if change_first {
                let (ended, up, waited) = overlap(
                    &schema,
                    ("console_accounts", "UPDATE"),
                    |s| run(cut, s, &account.id, &group),
                    |s| step_up(s, &state),
                );
                (up, ended, waited)
            } else {
                overlap(
                    &schema,
                    ("console_sessions", "UPDATE"),
                    |s| step_up(s, &state),
                    |s| run(cut, s, &account.id, &group),
                )
            };
            assert!(waited, "{cut:?}, change first: {change_first}");
            assert_eq!(ended, 1, "{cut:?}, change first: {change_first}");
            assert_eq!(
                matches!(up, StepUp::Raised { .. }),
                !change_first,
                "{cut:?}: {up:?}"
            );
            assert_eq!(store.console_live_sessions(&LIMITS, NOW).unwrap(), 0);
        }
    }
}

/// Two writes that each end every session of Ann take the rows in one order, whatever order
/// they were stored in: neither is run twice for a deadlock, and no session is left.
#[test]
fn two_writes_that_end_the_same_sessions_do_not_deadlock() {
    let Some(base) = base("two_writes_that_end_the_same_sessions_do_not_deadlock") else {
        return;
    };
    let revoke = |s: &PostgresLeaseStore| {
        s.console_revoke_subject(ISSUER, "sub-ann", &LIMITS, NOW)
            .unwrap()
            .sessions
    };
    for cut in CUTS {
        for cut_first in [true, false] {
            let schema = Schema::new(base.clone());
            let store = &schema.admin;
            let (account, group) = ann(store);
            for id in [9, 5, 1] {
                store
                    .console_create_session(&session(id), &LIMITS, NOW)
                    .unwrap();
            }
            let gate = schema.open(|_| {});
            let (a, b) = (schema.open(|_| {}), schema.open(|_| {}));
            let ended = std::thread::scope(|scope| {
                let first = "SELECT 1 FROM console_sessions \
                             WHERE id_sha256 = decode(repeat('01', 32), 'hex') FOR UPDATE";
                let held = hold(scope, &gate, first.into(), true);
                let cut_ = || run(cut, &a, &account.id, &group);
                let revoke_ = || revoke(&b);
                let (x, y) = if cut_first {
                    let x = scope.spawn(cut_);
                    assert!(wait_blocked(store, held.pid, 1, || x.is_finished()));
                    let y = scope.spawn(revoke_);
                    assert!(wait_blocked(store, held.pid, 2, || y.is_finished()));
                    (x, y)
                } else {
                    let y = scope.spawn(revoke_);
                    assert!(wait_blocked(store, held.pid, 1, || y.is_finished()));
                    let x = scope.spawn(cut_);
                    assert!(wait_blocked(store, held.pid, 2, || x.is_finished()));
                    (x, y)
                };
                held.finish();
                x.join().unwrap() + y.join().unwrap()
            });
            assert_eq!(ended, 3, "{cut:?}, first: {cut_first}");
            assert_eq!(a.write_counters(), (1, 1), "{cut:?}, first: {cut_first}");
            assert_eq!(b.write_counters(), (1, 1), "{cut:?}, first: {cut_first}");
            assert_eq!(store.console_live_sessions(&LIMITS, NOW).unwrap(), 0);
        }
    }
}

/// A revocation of everyone that has marked the group and has not committed: a rename of the
/// group waits for it, and keeps the mark. The two share no advisory lock, so this is the lock on
/// the row of the group. Without it, the rename writes back the mark it read before.
#[test]
fn a_rename_waits_for_a_revocation_of_everyone_and_keeps_the_mark() {
    let Some(base) = base("a_rename_waits_for_a_revocation_of_everyone_and_keeps_the_mark") else {
        return;
    };
    let schema = Schema::new(base);
    let store = &schema.admin;
    let (_, group) = ann(store);
    let ((), renamed, waited) = overlap(
        &schema,
        ("console_groups", "UPDATE"),
        |s| {
            s.console_revoke_all(&LIMITS, NOW).unwrap();
        },
        |s| {
            let name = GroupChange {
                display_name: Some("operators".into()),
                ..GroupChange::default()
            };
            s.console_change_group(ISSUER, &group, &name, &BOUNDS, NOW)
                .unwrap()
                .unwrap()
        },
    );
    assert!(waited, "the rename did not wait");
    assert!(renamed.before.incomplete, "it read the mark");
    let now = store.console_group(ISSUER, &group).unwrap().unwrap().group;
    assert_eq!(now.display_name, "operators");
    assert!(now.incomplete, "the mark is lost");
}

/// Every call for accounts and groups is planned for the values it is made with. A plan that
/// Postgres keeps for all values compares every row with every item of a list, which takes seconds
/// for a list as long as the largest table of accounts. The rows check the setting themselves: a
/// trigger looks at the writes, and a view in the place of the memberships at the reads.
#[test]
fn a_call_with_a_list_is_planned_for_that_list() {
    let Some(base) = base("a_call_with_a_list_is_planned_for_that_list") else {
        return;
    };
    let schema = Schema::new(base);
    let store = &schema.admin;
    let (_, group) = ann(store);
    store
        .execute_batch(
            "CREATE FUNCTION test_planned() RETURNS boolean LANGUAGE plpgsql VOLATILE AS $$ BEGIN \
             IF pg_catalog.current_setting('plan_cache_mode') <> 'force_custom_plan' THEN \
             RAISE EXCEPTION 'a kept plan may be used'; END IF; RETURN true; END $$; \
             CREATE FUNCTION test_plan() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN \
             PERFORM test_planned(); RETURN NULL; END $$; \
             CREATE TRIGGER test_plan AFTER UPDATE ON console_accounts \
             FOR EACH STATEMENT EXECUTE FUNCTION test_plan(); \
             CREATE TRIGGER test_plan AFTER DELETE ON console_group_members \
             FOR EACH STATEMENT EXECUTE FUNCTION test_plan();",
        )
        .unwrap();
    let nobody = GroupChange {
        ops: vec![MemberOp::Set {
            ids: Vec::new(),
            whole: true,
        }],
        ..GroupChange::default()
    };
    let done = store
        .console_change_group(ISSUER, &group, &nobody, &BOUNDS, NOW)
        .unwrap()
        .unwrap();
    assert!(done.members_changed);
    store
        .execute_batch(
            "ALTER TABLE console_group_members RENAME TO away; \
             CREATE VIEW console_group_members AS SELECT * FROM away WHERE test_planned(); \
             INSERT INTO away SELECT g.id, a.id FROM console_groups g, console_accounts a;",
        )
        .unwrap();
    let read = store.console_group(ISSUER, &group).unwrap().unwrap();
    assert_eq!(read.members.len(), 1);
}

/// Migration 22 from version 21: the sign-ins and sessions stay, the new columns say nothing
/// about them, the new tables are empty, no table is rewritten, and the store works.
#[test]
fn migration_22_adds_the_accounts_and_groups() {
    let Some(base) = base("migration_22_adds_the_accounts_and_groups") else {
        return;
    };
    let mut admin_config = base.clone();
    admin_config.schema = fresh("pgadmin");
    PostgresLeaseStore::migrate(&admin_config).unwrap();
    let admin = PostgresLeaseStore::open(&admin_config, &Fence::new()).unwrap();
    let mut config = base;
    config.schema = fresh("pgv21");
    let at = PostgresLeaseStore::migrate_to_for_tests(&config, 21).unwrap();
    assert_eq!(at.version, 21);
    let s = config.schema.clone();
    admin
        .execute_batch(&format!(
            "INSERT INTO {s}.console_logins (state_sha256, binding_sha256, client, created_at, \
             expires_at) VALUES (decode(repeat('01', 32), 'hex'), \
             decode(repeat('01', 32), 'hex'), '192.0.2.1', {NOW}, {NOW} + 600); \
             INSERT INTO {s}.console_sessions (id_sha256, issuer, subject, display, claims, \
             role, csrf_sha256, auth_time, acr, created_at, last_seen, expires_at) VALUES \
             (decode(repeat('03', 32), 'hex'), '{ISSUER}', 'sub-ann', 'Ann', '{{}}', 'admin', \
             decode(repeat('09', 32), 'hex'), {NOW}, NULL, {NOW}, {NOW}, {NOW} + 28800)"
        ))
        .unwrap();
    let err = admin
        .execute_batch(&format!("SELECT 1 FROM {s}.console_accounts"))
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42P01"), "{err}");
    let int = |sql: &str| admin.with_raw_tx(|tx| tx.value_i64(sql)).unwrap();
    let files = || {
        ["console_logins", "console_sessions"]
            .map(|t| int(&format!("SELECT pg_relation_filenode('{s}.{t}')::bigint")))
    };
    let before = files();
    let done = PostgresLeaseStore::migrate(&config).unwrap();
    assert_eq!(
        (done.version, done.migrated_from),
        (POSTGRES_SCHEMA_VERSION, Some(21))
    );
    // Through all the steps, one after the other.
    let steps = admin
        .with_raw_tx(|tx| {
            tx.value_text(&format!(
                "SELECT string_agg(version::text, ' ' ORDER BY version) \
                 FROM {s}.schema_migrations WHERE version > 21"
            ))
        })
        .unwrap();
    assert_eq!(steps, "22 23 24 25 26 27 28");
    assert_eq!(files(), before, "a table was rewritten");
    for t in [
        "console_accounts",
        "console_groups",
        "console_group_members",
        "console_scim_state",
        "delegated_keys",
    ] {
        assert_eq!(int(&format!("SELECT count(*) FROM {s}.{t}")), 0, "{t}");
    }
    let fence = lead_for_tests(&config).unwrap();
    let store = PostgresLeaseStore::open(&config, &fence).unwrap();
    let kept = store
        .console_peek_session(&[3; 32], &LIMITS, NOW)
        .unwrap()
        .unwrap();
    assert_eq!((kept.external_id, kept.client_id), (None, None));
    // The sign-in from before the migration is older than any change after it.
    store
        .console_take_login(&[1; 32], &[1; 32], &LIMITS, NOW)
        .unwrap()
        .unwrap();
    let (account, group) = ann(&store);
    assert_eq!(run(Cut::TakeOut, &store, &account.id, &group), 0);
    assert_eq!(callback(&store, &[1; 32], 4), SessionPut::SignInAgain);
    assert_eq!(
        store.console_revoke_all(&LIMITS, NOW).unwrap(),
        ConsoleRevoke {
            sessions: 1,
            sign_ins: 0
        }
    );
    drop_schema(&store, &config);
    drop_schema(&admin, &admin_config);
}

/// The commit of the first transaction that ends an account's sessions fails, and nobody knows
/// whether it was made. On an encrypted platform the error says that sessions may have been ended;
/// one that was fenced before its commit ended none, and says that. A platform that is not
/// encrypted gives the plain error, as ever.
#[test]
fn an_end_of_sessions_whose_commit_is_not_known_is_an_end_in_part() {
    let Some(schema) = base("an_end_of_sessions_whose_commit_is_not_known").map(Schema::new) else {
        return;
    };
    let sealed = schema
        .open(|_| {})
        .with_value_sealing(std::sync::Arc::new(TestSealing::default()));
    let end = |s: &PostgresLeaseStore| s.console_revoke_subject(ISSUER, "sub-ann", &LIMITS, NOW);
    let sign_in = |s: &PostgresLeaseStore| {
        let put = s.console_create_session(&session(1), &LIMITS, NOW);
        assert_eq!(put.unwrap(), SessionPut::Created { ended: 0 });
    };
    for fault in [CommitFault::ErrorAfterCommit, CommitFault::NotReplicated] {
        sign_in(&sealed);
        sealed.fail_next_write_commit(fault);
        match end(&sealed) {
            Err(AuditError::SessionsEndedInPart { ended, .. }) => {
                assert_eq!(ended, ConsoleRevoke::default());
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(sealed.console_live_sessions(&LIMITS, NOW).unwrap(), 0);
        assert_eq!(end(&sealed).unwrap().sessions, 0);
    }
    sign_in(&sealed);
    let fence = schema.fence.clone();
    let epoch = fence.held_epoch().unwrap();
    fence.require_admission();
    assert!(fence.begin_takeover(epoch, 1, 1) && fence.admit(epoch, 1, 1));
    let term = FenceScope::Term { term: 1, epoch };
    let withdraw = fence.clone();
    sealed.before_next_write_commit(move || withdraw.withdraw());
    let got = term.run(|| end(&sealed));
    assert!(
        matches!(got, Err(AuditError::LeaderFenced { .. })),
        "{got:?}"
    );
    assert!(fence.begin_takeover(epoch, 1, 2) && fence.admit(epoch, 1, 2));
    let left = term.run(|| end(&sealed));
    assert_eq!(left.unwrap().sessions, 1);

    let Some(schema) = base("an_end_of_clear_sessions_whose_commit_fails").map(Schema::new) else {
        return;
    };
    let clear = schema.open(|_| {});
    sign_in(&clear);
    clear.fail_next_write_commit(CommitFault::ErrorAfterCommit);
    let got = end(&clear);
    assert!(
        matches!(&got, Err(e) if !matches!(e, AuditError::SessionsEndedInPart { .. })),
        "{got:?}"
    );
}

/// The look-up of a session takes no lock on its row or its table while there is nothing to
/// write: an id that no session has, and a session whose last use is recent. The test holds a
/// lock that every writer and every `SELECT .. FOR UPDATE` waits for, and a plain read does not.
#[test]
fn a_look_up_that_has_nothing_to_write_does_not_wait_for_a_writer() {
    let Some(base) = base("a_look_up_that_has_nothing_to_write_does_not_wait_for_a_writer") else {
        return;
    };
    let schema = Schema::new(base);
    let store = &schema.admin;
    ann(store);
    let state = taken(store, 1);
    assert_eq!(callback(store, &state, 1), SessionPut::Created { ended: 0 });
    let touch = |id: u8, now| store.console_touch_session(&[id; 32], &LIMITS, now);
    let holder = schema.open(|_| {});
    std::thread::scope(|scope| {
        let lock = "LOCK TABLE console_sessions IN EXCLUSIVE MODE";
        let held = hold(scope, &holder, lock.into(), true);
        assert_eq!(touch(7, NOW).unwrap(), None, "no such session");
        assert_eq!(touch(1, NOW + 59).unwrap(), Some(session(1)));
        let due = scope.spawn(|| touch(1, NOW + 60).unwrap());
        assert!(
            wait_blocked(store, held.pid, 1, || due.is_finished()),
            "writing the last use waits"
        );
        held.finish();
        assert_eq!(due.join().unwrap().unwrap().last_seen, NOW + 60);
    });
    assert_eq!(touch(1, NOW + 960).unwrap(), None, "idle");
    assert!(!store.console_delete_session(&[1; 32]).unwrap(), "deleted");
}

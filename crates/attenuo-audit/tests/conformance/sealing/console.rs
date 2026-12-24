//! The console's sessions on an encrypted platform: what a session, a step-up and its undo do
//! when a key cannot be had or another process changes the row, and how the sessions of an
//! account are found and ended under every index key.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use attenuo_audit::seal::{Cell, KeyPart, SEALED_VALUE_V1, TAG_PREFIX};
use attenuo_audit::value_seal::testing::{unavailable, Call};
use attenuo_audit::value_seal::ValueSealing;
use attenuo_audit::{
    AccountBounds, AccountCreate, AccountRule, AccountUpdate, AuditError, ConsoleAccountStore,
    ConsoleRevoke, ConsoleSession, ConsoleSessionStore, GroupChange, GroupCreate, JoinSettings,
    MemberOp, NewAccount, NewGroup, SealingFault, SessionPut, StepUp, StepUpRequest, StepUpUndo,
    UnknownAccounts,
};
use attenuo_core::tenant::{DEFAULT_TENANT, PLATFORM};
use attenuo_core::TenantId;
use serde_json::{json, Map, Value};

use super::outage::go_down;
use super::{
    elsewhere, is_refused, is_unavailable, sessions, taken_sign_in, Bed, Mark, LIMITS, NOW,
};
use crate::factory::{Db, Factory};
use crate::logs::logged;

const A: Mark = Mark("a");
const B: Mark = Mark("b");

type Claims = Map<String, Value>;

/// Claims that hold `what` of the mark, and give a role.
fn claims(m: Mark, what: &str) -> Claims {
    Map::from_iter([("groups".to_owned(), json!([m.of(what)]))])
}

/// The identity of a step-up of the mark's session at [`NOW`]: its issuer and subject.
struct Raise {
    of: ConsoleSession,
    claims: Claims,
}

impl Raise {
    fn new(m: Mark, claims: Claims) -> Self {
        Self {
            of: m.session(),
            claims,
        }
    }

    fn request(&self) -> StepUpRequest<'_> {
        StepUpRequest {
            issuer: &self.of.issuer,
            subject: &self.of.subject,
            auth_time: NOW,
            acr: Some("urn:test:raised"),
            grant: Some((&self.claims, "operator")),
        }
    }

    /// The step-up, by the callback of a sign-in of its own (`n`).
    fn raise(&self, s: &dyn ConsoleSessionStore, n: u8) -> Result<StepUp, AuditError> {
        let state = taken_sign_in(s, n);
        s.console_step_up_session(
            &self.of.id_sha256,
            &state,
            &self.request(),
            None,
            &LIMITS,
            NOW,
        )
    }

    fn undo(&self, s: &dyn ConsoleSessionStore, undo: &StepUpUndo) -> Result<bool, AuditError> {
        s.console_undo_step_up(&self.of.id_sha256, &self.request(), undo)
    }
}

fn raised(got: Result<StepUp, AuditError>) -> StepUpUndo {
    match got {
        Ok(StepUp::Raised { undo }) => undo,
        other => panic!("not raised: {other:?}"),
    }
}

/// The mark's session as the store answers it, if it is live.
fn live(s: &dyn ConsoleSessionStore, m: Mark) -> Option<ConsoleSession> {
    s.console_peek_session(&m.session().id_sha256, &LIMITS, NOW)
        .unwrap()
}

/// A second session of the mark's account, or a third: its key is `n`.
fn another(m: Mark, n: u8) -> ConsoleSession {
    ConsoleSession {
        id_sha256: [n; 32],
        ..m.session()
    }
}

fn revoke(s: &dyn ConsoleSessionStore, m: Mark) -> Result<ConsoleRevoke, AuditError> {
    let of = m.session();
    s.console_revoke_subject(&of.issuer, &of.subject, &LIMITS, NOW)
}

/// What the end of an account's sessions ended before it failed, and why it failed.
fn ended_in_part(
    got: Result<ConsoleRevoke, AuditError>,
) -> (ConsoleRevoke, Result<(), AuditError>) {
    match got {
        Err(AuditError::SessionsEndedInPart { ended, error }) => (ended, Err(*error)),
        other => panic!("not an end in part: {other:?}"),
    }
}

/// Every cell and clear column of the mark's session that a step-up or a touch writes.
fn row(bed: &Bed<'_>, m: Mark) -> String {
    let issuer = m.session().issuer;
    let one = |column: &str| {
        bed.text(&format!(
            "SELECT CAST({column} AS TEXT) FROM console_sessions WHERE issuer = '{issuer}'"
        ))
    };
    [
        "subject",
        "display",
        "claims",
        "role",
        "auth_time",
        "acr",
        "last_seen",
    ]
    .map(one)
    .join("|")
}

/// Each write of the console that seals: a sign-in, a step-up and its undo. The mark's session
/// is left as [`Mark::session`] says.
pub fn write_all(db: &Db, m: Mark) {
    let s = sessions(db);
    m.sign_in(db);
    let up = Raise::new(m, claims(m, "raised"));
    let undo = raised(up.raise(s, 200));
    assert_eq!(live(s, m).unwrap().claims, up.claims);
    assert!(up.undo(s, &undo).unwrap());
    assert_eq!(live(s, m).unwrap().claims, m.claims());
}

/// Each use of the mark's session, its account's sessions ended at last.
pub fn use_and_end(db: &Db, m: Mark) {
    let s = sessions(db);
    let id = m.session().id_sha256;
    let later = NOW + LIMITS.touch_every_seconds;
    assert!(live(s, m).is_some());
    let touched = s.console_touch_session(&id, &LIMITS, later).unwrap();
    assert_eq!(touched.unwrap().last_seen, later);
    let up = Raise::new(m, claims(m, "raised"));
    let undo = raised(up.raise(s, 201));
    assert!(up.undo(s, &undo).unwrap());
    let put = s.console_create_session(&another(m, 202), &LIMITS, NOW);
    assert_eq!(put.unwrap(), SessionPut::Created { ended: 0 });
    assert_eq!(revoke(s, m).unwrap().sessions, 2);
    assert!(live(s, m).is_none());
}

on_both!(
    a_sign_in_or_a_step_up_with_no_key_stores_nothing,
    a_session_that_does_not_open_is_refused_and_stays_as_it_was,
    an_ended_session_is_found_and_deleted_with_no_key,
    ending_the_sessions_of_an_account_fails_when_they_cannot_all_be_found,
    index_keys_that_keep_changing_fail_the_end_of_the_sessions,
    one_index_key_that_cannot_be_used_does_not_stop_the_end_of_the_sessions,
    a_session_whose_own_cell_is_refused_is_ended_with_an_account,
    a_session_whose_data_key_is_refused_is_ended_with_an_account,
    a_session_whose_data_key_cannot_be_had_stays_and_is_no_success,
    a_session_that_changed_after_it_was_opened_is_looked_at_again,
    a_session_is_deleted_by_its_id_with_no_key,
    the_sessions_of_an_account_are_found_under_every_index_key,
    the_cap_of_an_account_holds_when_a_key_is_made_beside_a_sign_in,
    the_cap_checked_again_never_ends_the_new_session,
    a_sign_in_stands_when_the_cap_cannot_be_checked_again,
    a_session_made_while_its_account_is_ended_does_not_survive,
    a_step_up_raced_by_another_change_starts_from_that_change,
    a_touch_raced_by_a_step_up_answers_the_step_up,
    an_undo_puts_back_only_what_the_step_up_wrote,
    an_undo_raced_by_a_step_up_leaves_it,
    an_undo_that_cannot_tell_whether_the_step_up_stands_is_an_error,
    a_step_up_of_another_account_gets_no_key_ready,
    a_dropped_key_of_the_platform_is_got_ready_again_once,
    an_identity_that_looks_sealed_is_not_stored_without_keys,
    the_console_uses_the_platforms_keys_only,
    a_block_and_a_removal_need_no_key,
);

/// With the keys unreachable a sign-in and a step-up fail and store nothing, also not the end
/// of the sign-in they belong to: the same callback works once the keys answer.
fn a_sign_in_or_a_step_up_with_no_key_stores_nothing(f: &dyn Factory) {
    let bed = Bed::new(f);
    let s = sessions(&bed.db);
    let state = taken_sign_in(s, 1);
    go_down(&bed);
    let finish = || s.console_finish_sign_in(&state, &A.session(), None, &LIMITS, NOW);
    let got = finish();
    assert!(is_unavailable(&got), "{got:?}");
    let got = s.console_create_session(&B.session(), &LIMITS, NOW);
    assert!(is_unavailable(&got), "{got:?}");
    assert_eq!(bed.count("console_sessions"), "0");
    assert_eq!(bed.count("console_logins"), "1");
    bed.keys.no_hook();
    assert_eq!(finish().unwrap(), SessionPut::Created { ended: 0 });

    let before = row(&bed, A);
    let up = Raise::new(A, claims(A, "raised"));
    let state = taken_sign_in(s, 2);
    let id = A.session().id_sha256;
    let step_up = || s.console_step_up_session(&id, &state, &up.request(), None, &LIMITS, NOW);
    // Its session opens, but there is no key to seal with.
    bed.keys.on_call(|_, call| match call {
        Call::Prepare => Err(unavailable("no answer")),
        _ => Ok(()),
    });
    assert!(is_unavailable(&step_up()));
    go_down(&bed);
    assert!(is_unavailable(&step_up()));
    assert_eq!(row(&bed, A), before);
    assert_eq!(bed.count("console_logins"), "1");
    bed.keys.no_hook();
    let undo = raised(step_up());
    let before = row(&bed, A);
    go_down(&bed);
    assert!(is_unavailable(&up.undo(s, &undo)));
    assert_eq!(row(&bed, A), before);
    bed.keys.no_hook();
    assert!(up.undo(s, &undo).unwrap());
}

/// A session whose key cannot be had, or whose stored text or tag was changed, is refused by
/// every use, and nothing of it is written, though its last use is due to be moved. It is not
/// deleted: once it opens it is used again. It can still be deleted by its id.
fn a_session_that_does_not_open_is_refused_and_stays_as_it_was(f: &dyn Factory) {
    let bed = Bed::new(f);
    let s = sessions(&bed.db);
    A.sign_in(&bed.db);
    B.sign_in(&bed.db);
    let up = Raise::new(A, claims(A, "raised"));
    let undo = raised(up.raise(s, 9));
    let id = A.session().id_sha256;
    let later = NOW + LIMITS.touch_every_seconds + 1;
    let state = taken_sign_in(s, 3);
    let refused = |what: &str, unanswered: bool| {
        let before = row(&bed, A);
        let results = [
            ("peek", s.console_peek_session(&id, &LIMITS, NOW).err()),
            ("touch", s.console_touch_session(&id, &LIMITS, NOW).err()),
            (
                "a due touch",
                s.console_touch_session(&id, &LIMITS, later).err(),
            ),
            (
                "step-up",
                s.console_step_up_session(&id, &state, &up.request(), None, &LIMITS, NOW)
                    .err(),
            ),
            ("undo", up.undo(s, &undo).err()),
        ];
        for (call, e) in results {
            let e = e.unwrap_or_else(|| panic!("{call} worked with {what}"));
            let text = e.to_string();
            assert!(!text.contains("MARK-"), "{text}");
            let r = Err::<(), _>(e);
            assert_eq!(is_unavailable(&r), unanswered, "{call}, {what}: {r:?}");
            assert_eq!(is_refused(&r), !unanswered, "{call}, {what}: {r:?}");
        }
        assert_eq!(row(&bed, A), before, "{what}");
    };
    go_down(&bed);
    refused("no key", true);
    bed.keys.no_hook();
    for column in ["subject", "display", "claims"] {
        let of = |m: Mark| {
            bed.text(&format!(
                "SELECT {column} FROM console_sessions WHERE issuer = '{}'",
                m.session().issuer
            ))
        };
        let put = |text: &str| {
            bed.f.exec(
                &bed.db,
                &format!(
                    "UPDATE console_sessions SET {column} = '{text}' WHERE issuer = '{}'",
                    A.session().issuer
                ),
            );
        };
        let own = of(A);
        put(&of(B));
        refused(column, false);
        put(&own);
    }
    assert!(live(s, A).is_some());
    go_down(&bed);
    assert!(s.console_delete_session(&id).unwrap());
    assert_eq!(bed.count("console_sessions"), "1");
}

/// Whether a session ended is read from the clear times, so one that ended needs no key: it is
/// not answered, and it is deleted by its next use, by a step-up and by the maintenance pass.
/// How many are live is counted with no key too.
fn an_ended_session_is_found_and_deleted_with_no_key(f: &dyn Factory) {
    let bed = Bed::new(f);
    let s = sessions(&bed.db);
    let id = A.session().id_sha256;
    let ended = NOW + LIMITS.idle_seconds + 1;
    let up = Raise::new(A, claims(A, "raised"));
    type Use<'a> = Box<dyn Fn() + 'a>;
    let uses: [Use<'_>; 3] = [
        Box::new(|| {
            let got = s.console_touch_session(&id, &LIMITS, ended);
            assert_eq!(got.unwrap(), None);
        }),
        Box::new(|| {
            let state = taken_sign_in(s, 4);
            let got = s.console_step_up_session(&id, &state, &up.request(), None, &LIMITS, ended);
            // The sign-in ended too, or the session is gone.
            assert!(matches!(got, Ok(StepUp::Gone)), "{got:?}");
        }),
        Box::new(|| {
            assert_eq!(s.console_prune(&LIMITS, ended, 10).unwrap().sessions, 1);
        }),
    ];
    for used in uses {
        bed.keys.no_hook();
        A.sign_in(&bed.db);
        go_down(&bed);
        let calls = bed.keys.calls();
        assert_eq!(s.console_live_sessions(&LIMITS, NOW).unwrap(), 1);
        let peeked = s.console_peek_session(&id, &LIMITS, ended);
        assert_eq!(peeked.unwrap(), None);
        assert_eq!(bed.count("console_sessions"), "1");
        used();
        assert_eq!(bed.count("console_sessions"), "0");
        assert_eq!(bed.keys.calls(), calls, "a key was used");
    }
}

/// Ending the sessions of an account changes nothing when the first read of the keys fails.
/// When a later one fails, what was ended stays ended and the answer is an error, never a
/// count that could pass for all of them. The log says how many, and names nobody.
fn ending_the_sessions_of_an_account_fails_when_they_cannot_all_be_found(f: &dyn Factory) {
    let bed = Bed::new(f);
    let s = sessions(&bed.db);
    A.sign_in(&bed.db);
    B.sign_in(&bed.db);
    taken_sign_in(s, 5);
    go_down(&bed);
    assert!(is_unavailable(&revoke(s, A)));
    assert_eq!(bed.count("console_sessions"), "2");
    assert_eq!(bed.count("console_logins"), "1");

    let reads = AtomicUsize::new(0);
    bed.keys.on_call(move |_, call| match call {
        Call::Lookup { fresh: true } if reads.fetch_add(1, Ordering::SeqCst) > 0 => {
            Err(unavailable("the key service went away"))
        }
        _ => Ok(()),
    });
    let tag = bed.text(&format!(
        "SELECT subject FROM console_sessions WHERE issuer = '{}'",
        A.session().issuer
    ));
    let (got, log) = logged(|| revoke(s, A));
    let (ended, got) = ended_in_part(got);
    assert!(is_unavailable(&got), "{got:?}");
    assert_eq!((ended.sessions, ended.sign_ins), (1, 1));
    assert_eq!(bed.count("console_sessions"), "1");
    assert_eq!(bed.count("console_logins"), "0");
    let line = log.lines().find(|l| l.contains("did not finish"));
    let line = line.unwrap_or_else(|| panic!("nothing is logged: {log}"));
    assert!(line.contains("ERROR") && line.contains("ended=1"), "{line}");
    assert!(!log.contains("MARK-") && !log.contains(&tag), "{log}");
    bed.keys.no_hook();
    assert_eq!(revoke(s, A).unwrap(), ConsoleRevoke::default());
    assert!(live(s, B).is_some(), "another account's");
}

/// It gives up, with an error, when a new index key is there at every read.
fn index_keys_that_keep_changing_fail_the_end_of_the_sessions(f: &dyn Factory) {
    let bed = Bed::new(f);
    A.sign_in(&bed.db);
    let sealer = bed.keys.sealer(PLATFORM);
    bed.keys.on_call(move |_, call| {
        if matches!(call, Call::Lookup { .. }) {
            sealer.rotate_index();
        }
        Ok(())
    });
    let (ended, got) = ended_in_part(revoke(sessions(&bed.db), A));
    assert!(is_unavailable(&got), "{got:?}");
    assert_eq!(ended.sessions, 1);
    assert_eq!(bed.count("console_sessions"), "0");
}

/// The mark's session with the id `n`, at the issuer of `A`. Its role names it in the rows.
fn numbered(m: Mark, n: u8) -> ConsoleSession {
    ConsoleSession {
        issuer: A.session().issuer,
        role: format!("s-{n}"),
        ..another(m, n)
    }
}

/// Which of the [`numbered`] sessions are stored.
fn stored_numbers(bed: &Bed<'_>) -> Vec<u8> {
    let stored = |n: &u8| {
        let of = format!("SELECT role FROM console_sessions WHERE role = 's-{n}'");
        !bed.text(&of).is_empty()
    };
    (0..30).filter(stored).collect()
}

fn put_new(s: &dyn ConsoleSessionStore, session: &ConsoleSession) {
    let got = s.console_create_session(session, &LIMITS, NOW);
    assert_eq!(got.unwrap(), SessionPut::Created { ended: 0 });
}

/// The sessions 1 to 3 of `A`, 11 and 12 of another account of its issuer, and 21 of the subject
/// of `A` at another issuer. 3 and 12 are under the platform's second index key, the others
/// under its first.
fn under_two_keys(bed: &Bed<'_>) {
    let s = sessions(&bed.db);
    for session in [numbered(A, 1), numbered(A, 2), numbered(B, 11)] {
        put_new(s, &session);
    }
    let elsewhere = ConsoleSession {
        issuer: B.session().issuer,
        ..numbered(A, 21)
    };
    put_new(s, &elsewhere);
    bed.keys.sealer(PLATFORM).rotate_index();
    put_new(s, &numbered(A, 3));
    put_new(s, &numbered(B, 12));
}

/// The platform's first index key cannot be used, for `fault`, or can again.
fn first_key(bed: &Bed<'_>, fault: Option<SealingFault>) {
    bed.keys.sealer(PLATFORM).break_index("ix-1", fault);
}

/// With one of the platform's index keys out of use, for now or for good, the sessions of an
/// account are all ended, those under that key too, and no other session is. So it is while
/// clear rows are read and after.
fn one_index_key_that_cannot_be_used_does_not_stop_the_end_of_the_sessions(f: &dyn Factory) {
    for (fault, all_sealed) in [
        (SealingFault::Unavailable, false),
        (SealingFault::Withdrawn, true),
        (SealingFault::Refused, true),
    ] {
        let bed = Bed::new(f);
        if all_sealed {
            bed.all_sealed();
        }
        let s = sessions(&bed.db);
        under_two_keys(&bed);
        let state = taken_sign_in(s, 5);
        first_key(&bed, Some(fault));
        let (done, log) = logged(|| revoke(s, A).unwrap());
        assert_eq!((done.sessions, done.sign_ins), (3, 1), "{fault:?}");
        assert_eq!(stored_numbers(&bed), [11, 12, 21], "{fault:?}");
        assert!(log.contains("cannot be used"), "{log}");
        assert!(!log.contains("MARK-"), "{log}");
        first_key(&bed, None);
        let late = s.console_finish_sign_in(&state, &numbered(A, 4), None, &LIMITS, NOW);
        assert_eq!(late.unwrap(), SessionPut::SignInGone, "{fault:?}");
        for n in [11, 12, 21] {
            let left = s.console_peek_session(&[n; 32], &LIMITS, NOW);
            assert!(left.unwrap().is_some(), "{fault:?}, {n}");
        }
    }
}

/// While an index key cannot be used, a session of the issuer whose own cell is refused cannot
/// be told from one of the account, and nobody can use it: it is ended too, and the log says so
/// and names no account. One of another issuer is left, and so is one whose cell is in order.
fn a_session_whose_own_cell_is_refused_is_ended_with_an_account(f: &dyn Factory) {
    let bed = Bed::new(f);
    let s = sessions(&bed.db);
    under_two_keys(&bed);
    let own = bed.text("SELECT display FROM console_sessions WHERE role = 's-12'");
    // The cell of another row, and one that is clear beside a tag.
    for (n, text) in [(11, own.as_str()), (21, own.as_str()), (12, "a name")] {
        let set = "UPDATE console_sessions SET display = ";
        let sql = format!("{set}'{text}' WHERE role = 's-{n}'");
        bed.f.exec(&bed.db, &sql);
    }
    put_new(s, &numbered(B, 13));
    first_key(&bed, Some(SealingFault::Unavailable));
    let (done, log) = logged(|| revoke(s, A).unwrap());
    assert_eq!(done.sessions, 5);
    assert_eq!(stored_numbers(&bed), [13, 21]);
    let line = log.lines().find(|l| l.contains("are refused"));
    let line = line.unwrap_or_else(|| panic!("nothing is logged: {log}"));
    assert!(line.contains("ended=2"), "{line}");
    assert!(line.contains(&"0b".repeat(32)), "{line}");
    assert!(!log.contains("MARK-"), "{log}");
}

/// A key service that refuses the data key of one session refuses it for everyone, so that
/// session is ended too, as one whose own cell is refused.
fn a_session_whose_data_key_is_refused_is_ended_with_an_account(f: &dyn Factory) {
    let bed = Bed::new(f);
    let s = sessions(&bed.db);
    under_two_keys(&bed);
    first_key(&bed, Some(SealingFault::Unavailable));
    let opens = AtomicUsize::new(0);
    bed.keys.on_call(move |_, call| match call {
        Call::Open(..) if opens.fetch_add(1, Ordering::SeqCst) == 0 => Err(AuditError::Sealing {
            kind: SealingFault::KeyRefused,
            detail: "the wrapped key does not open".into(),
        }),
        _ => Ok(()),
    });
    assert_eq!(revoke(s, A).unwrap().sessions, 3);
    assert_eq!(stored_numbers(&bed), [11, 12, 21]);
}

/// A session whose own cell cannot be opened for now may be one of the account. It stays, every
/// other one is ended, and the answer is an error that says how many: the call is to be made
/// again. A session that has ended needs no key: it is deleted, and is not counted.
fn a_session_whose_data_key_cannot_be_had_stays_and_is_no_success(f: &dyn Factory) {
    let bed = Bed::new(f);
    let s = sessions(&bed.db);
    under_two_keys(&bed);
    let over = ConsoleSession {
        expires_at: NOW + 1,
        ..numbered(B, 0)
    };
    put_new(s, &over);
    let of = A.session();
    let revoke = || s.console_revoke_subject(&of.issuer, &of.subject, &LIMITS, NOW + 1);
    first_key(&bed, Some(SealingFault::Unavailable));
    // The first session that is opened, in the order of the ids: 1.
    let opens = AtomicUsize::new(0);
    bed.keys.on_call(move |_, call| match call {
        Call::Open(..) if opens.fetch_add(1, Ordering::SeqCst) == 0 => {
            Err(unavailable("no answer"))
        }
        _ => Ok(()),
    });
    let (got, log) = logged(revoke);
    let (ended, got) = ended_in_part(got);
    assert!(is_unavailable(&got), "{got:?}");
    assert_eq!(ended.sessions, 2);
    assert_eq!(stored_numbers(&bed), [1, 11, 12, 21]);
    let line = log.lines().find(|l| l.contains("did not finish"));
    assert!(line.is_some_and(|l| l.contains("ended=2")), "{log}");
    bed.keys.no_hook();
    assert_eq!(revoke().unwrap().sessions, 1);
    assert_eq!(stored_numbers(&bed), [11, 12, 21]);
}

/// Another process changes a session of the account after it was opened and before it is
/// deleted, which it can do since no lock is held while a session is opened. One that was stepped
/// up is ended all the same. One that was made anew is opened again, and ended when it is still
/// the account's; a session of another account is left. When it is another one each time, it is
/// not known whose it is, and that is an error.
fn a_session_that_changed_after_it_was_opened_is_looked_at_again(f: &dyn Factory) {
    type Change = fn(&dyn ConsoleSessionStore);
    // The first index key cannot be used, but by the other process. How often it does `change`.
    let race = |times: usize, change: Change| {
        let bed = Bed::new(f);
        A.sign_in(&bed.db);
        first_key(&bed, Some(SealingFault::Refused));
        let sealer = bed.keys.sealer(PLATFORM);
        beside(&bed, opens_display, times, move |s, _| {
            sealer.break_index("ix-1", None);
            change(s);
            sealer.break_index("ix-1", Some(SealingFault::Refused));
        });
        let got = revoke(sessions(&bed.db), A);
        bed.keys.no_hook();
        (bed, got)
    };
    fn end(s: &dyn ConsoleSessionStore) {
        assert!(s.console_delete_session(&A.session().id_sha256).unwrap());
    }
    fn renew(s: &dyn ConsoleSessionStore, m: Mark) {
        end(s);
        let of = A.session();
        let new = ConsoleSession {
            id_sha256: of.id_sha256,
            issuer: of.issuer,
            ..m.session()
        };
        put_new(s, &new);
    }
    let stepped_up: Change = |s| {
        raised(Raise::new(A, claims(A, "theirs")).raise(s, 40));
    };
    for change in [stepped_up, |s| renew(s, A)] {
        let (bed, got) = race(1, change);
        assert_eq!(got.unwrap().sessions, 1);
        assert_eq!(bed.count("console_sessions"), "0");
    }

    let (bed, got) = race(1, end);
    assert_eq!(got.unwrap().sessions, 0);
    assert_eq!(bed.count("console_sessions"), "0");

    let (bed, got) = race(1, |s| renew(s, B));
    assert_eq!(got.unwrap().sessions, 0);
    first_key(&bed, None);
    let left = live(sessions(&bed.db), A).expect("another's");
    assert_eq!(left.subject, B.session().subject);

    let (bed, got) = race(usize::MAX, |s| renew(s, A));
    let (ended, got) = ended_in_part(got);
    assert!(matches!(got, Err(AuditError::Storage(_))), "{got:?}");
    assert_eq!(ended.sessions, 0);
    assert_eq!(bed.count("console_sessions"), "1");
    assert_eq!(revoke(sessions(&bed.db), A).unwrap().sessions, 1);
}

/// Each delete of a session by its id, as a logout makes it, uses no key: also when none can be
/// had, and whatever is stored of the session.
fn a_session_is_deleted_by_its_id_with_no_key(f: &dyn Factory) {
    let bed = Bed::new(f);
    let s = sessions(&bed.db);
    A.sign_in(&bed.db);
    B.sign_in(&bed.db);
    let broken = "UPDATE console_sessions SET display = 'x', claims = 'x', subject = 'x'";
    bed.f.exec(&bed.db, broken);
    go_down(&bed);
    let calls = bed.keys.calls();
    let id = A.session().id_sha256;
    assert!(s.console_delete_session(&id).unwrap());
    assert!(!s.console_delete_session(&id).unwrap());
    assert_eq!(bed.count("console_sessions"), "1");
    assert_eq!(bed.keys.calls(), calls, "a key was asked for");
}

/// The sessions of one account under several index keys, and one stored before the platform
/// was encrypted, count for its cap, the least recently used ended first, and are all ended
/// together, also by a process that knows only the oldest key. The same subject of another
/// issuer is another account.
fn the_sessions_of_an_account_are_found_under_every_index_key(f: &dyn Factory) {
    let bed = Bed::new(f);
    let s = sessions(&bed.db);
    let sealer = bed.keys.sealer(PLATFORM);
    let at = |n: u8, seen: i64| ConsoleSession {
        last_seen: NOW - seen,
        created_at: NOW - seen,
        ..another(A, n)
    };
    let live = |n: u8| {
        let got = s.console_peek_session(&[n; 32], &LIMITS, NOW);
        got.unwrap().is_some()
    };
    let put = |session: &ConsoleSession, ended: usize| {
        let got = s.console_create_session(session, &LIMITS, NOW).unwrap();
        assert_eq!(got, SessionPut::Created { ended });
    };
    let elsewhere = ConsoleSession {
        issuer: B.session().issuer,
        ..another(A, 99)
    };
    put(&elsewhere, 0);
    let clear = f.open_unsealed(&bed.db);
    let first = sessions(&clear).console_create_session(&at(1, 50), &LIMITS, NOW);
    assert_eq!(first.unwrap(), SessionPut::Created { ended: 0 });
    put(&at(2, 40), 0);
    sealer.rotate_index();
    put(&at(3, 30), 0);
    sealer.rotate_index();
    bed.keys.remember(1);
    // The clear one, then the one under the first key, are the least recently used.
    put(&at(4, 20), 1);
    assert!(!live(1) && live(2) && live(3));
    put(&at(5, 10), 1);
    assert!(!live(2) && live(3) && live(4) && live(5));
    let kinds = bed.text("SELECT CAST(count(DISTINCT subject) AS TEXT) FROM console_sessions");
    assert_eq!(
        kinds, "3",
        "two of the account's keys, and the other issuer's"
    );
    let first = sessions(&clear).console_create_session(&at(6, 5), &LIMITS, NOW);
    assert_eq!(first.unwrap(), SessionPut::Created { ended: 0 });
    assert_eq!(revoke(s, A).unwrap().sessions, 4);
    assert_eq!(bed.count("console_sessions"), "1");
    assert!(live(99));
}

/// Two sign-ins of an account at its cap, the other one under an index key made after this one
/// read the keys: neither transaction counts the other's session, and the account still keeps
/// no more than its cap, this new one among them.
fn the_cap_of_an_account_holds_when_a_key_is_made_beside_a_sign_in(f: &dyn Factory) {
    let bed = Bed::new(f);
    let s = sessions(&bed.db);
    for n in [1, 2] {
        let old = ConsoleSession {
            last_seen: NOW - 10,
            ..another(A, n)
        };
        s.console_create_session(&old, &LIMITS, NOW).unwrap();
    }
    let other = f.open_second(&bed.db);
    let sealer = bed.keys.sealer(PLATFORM);
    bed.keys.after_next_lookup(move || {
        sealer.rotate_index();
        elsewhere(move || {
            sessions(&other)
                .console_create_session(&another(A, 3), &LIMITS, NOW)
                .map(|_| ())
        })
        .expect("the other sign-in");
    });
    let put = s.console_create_session(&another(A, 4), &LIMITS, NOW);
    assert_eq!(put.unwrap(), SessionPut::Created { ended: 1 });
    assert_eq!(bed.count("console_sessions"), "3");
    for n in [3, 4] {
        let got = s.console_peek_session(&[n; 32], &LIMITS, NOW);
        assert!(got.unwrap().is_some(), "{n}");
    }
}

/// The session just made is not one of those the second transaction may end, also when it was
/// last used before every other one of its account (a node whose clock is behind made it).
fn the_cap_checked_again_never_ends_the_new_session(f: &dyn Factory) {
    let bed = Bed::new(f);
    let s = sessions(&bed.db);
    for n in [1, 2] {
        s.console_create_session(&another(A, n), &LIMITS, NOW)
            .unwrap();
    }
    let other = f.open_second(&bed.db);
    let sealer = bed.keys.sealer(PLATFORM);
    bed.keys.after_next_lookup(move || {
        sealer.rotate_index();
        elsewhere(move || {
            let last = ConsoleSession {
                last_seen: NOW + 1,
                ..another(A, 3)
            };
            sessions(&other)
                .console_create_session(&last, &LIMITS, NOW)
                .map(|_| ())
        })
        .expect("the other sign-in");
    });
    let new = ConsoleSession {
        last_seen: NOW - 30,
        ..another(A, 4)
    };
    let put = s.console_create_session(&new, &LIMITS, NOW);
    assert_eq!(put.unwrap(), SessionPut::Created { ended: 1 });
    let live = |n: u8| {
        let got = s.console_peek_session(&[n; 32], &LIMITS, NOW);
        got.unwrap().is_some()
    };
    assert!(live(4), "the new session was ended");
    assert_eq!([live(1), live(2), live(3)], [false, true, true]);
}

/// The session is stored before the keys are read again for the cap: a failure there is
/// logged, without a name, and does not turn the sign-in into an error.
fn a_sign_in_stands_when_the_cap_cannot_be_checked_again(f: &dyn Factory) {
    let bed = Bed::new(f);
    let reads = AtomicUsize::new(0);
    bed.keys.on_call(move |_, call| match call {
        Call::Lookup { .. } if reads.fetch_add(1, Ordering::SeqCst) > 0 => {
            Err(unavailable("the key service went away"))
        }
        _ => Ok(()),
    });
    let s = sessions(&bed.db);
    let (put, log) = logged(|| s.console_create_session(&A.session(), &LIMITS, NOW));
    assert_eq!(put.unwrap(), SessionPut::Created { ended: 0 });
    assert!(log.contains("could not be checked again"), "{log}");
    assert!(!log.contains("MARK-"), "{log}");
    bed.keys.no_hook();
    assert!(live(s, A).is_some());
}

/// A callback of another process stores a session under an index key that is newer than the
/// ones the end of the account's sessions read. Committed before that transaction, it is found
/// by the read that follows; not committed by then, its sign-in is gone.
fn a_session_made_while_its_account_is_ended_does_not_survive(f: &dyn Factory) {
    let late = another(A, 77);
    let bed = Bed::new(f);
    let s = sessions(&bed.db);
    A.sign_in(&bed.db);
    let state = taken_sign_in(s, 6);
    let sealer = bed.keys.sealer(PLATFORM);
    let other = f.open_second(&bed.db);
    bed.keys.remember(1);
    {
        let late = late.clone();
        bed.keys.after_next_lookup(move || {
            sealer.rotate_index();
            elsewhere(move || {
                let put =
                    sessions(&other).console_finish_sign_in(&state, &late, None, &LIMITS, NOW)?;
                assert_eq!(put, SessionPut::Created { ended: 0 });
                Ok(())
            })
            .expect("the callback");
        });
    }
    assert_eq!(revoke(s, A).unwrap().sessions, 2);
    assert_eq!(bed.count("console_sessions"), "0");

    A.sign_in(&bed.db);
    let state = taken_sign_in(s, 7);
    let sealer = bed.keys.sealer(PLATFORM);
    let other = Arc::new(Mutex::new(Some(f.open_second(&bed.db))));
    let reads = AtomicUsize::new(0);
    bed.keys.on_call(move |_, call| {
        // The read after the first transaction.
        if *call == (Call::Lookup { fresh: true }) && reads.fetch_add(1, Ordering::SeqCst) == 1 {
            sealer.rotate_index();
            let (other, late) = (other.lock().unwrap().take().unwrap(), late.clone());
            elsewhere(move || {
                let put =
                    sessions(&other).console_finish_sign_in(&state, &late, None, &LIMITS, NOW)?;
                assert_eq!(put, SessionPut::SignInGone);
                Ok(())
            })
            .expect("the callback");
        }
        Ok(())
    });
    assert_eq!(revoke(s, A).unwrap().sessions, 1);
    assert_eq!(bed.count("console_sessions"), "0");
}

/// Run `f` on a second handle of the store each time a call `at` is made, at most `times`
/// times, and not for the calls `f` makes itself.
fn beside(
    bed: &Bed<'_>,
    at: impl Fn(&Call) -> bool + Send + Sync + 'static,
    times: usize,
    f: impl Fn(&dyn ConsoleSessionStore, usize) + Send + Sync + 'static,
) {
    let other = Arc::new(bed.f.open_second(&bed.db));
    let f = Arc::new(f);
    let (n, inside) = (AtomicUsize::new(0), AtomicBool::new(false));
    bed.keys.on_call(move |_, call| {
        if !at(call) || inside.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let i = n.fetch_add(1, Ordering::SeqCst);
        if i < times {
            let (other, f) = (other.clone(), f.clone());
            elsewhere(move || {
                f(sessions(&other), i);
                Ok(())
            })
            .expect("the other process");
        }
        inside.store(false, Ordering::SeqCst);
        Ok(())
    });
}

fn opens_display(call: &Call) -> bool {
    matches!(call, Call::Open(_, column) if column == "display")
}

/// Between the time a step-up opened its session and its transaction, another one changed it.
/// It then looks again and replaces what that one wrote, once; a session that changes each
/// time is an error with nothing of it written. One that was ended meanwhile is gone.
fn a_step_up_raced_by_another_change_starts_from_that_change(f: &dyn Factory) {
    let bed = Bed::new(f);
    let s = sessions(&bed.db);
    A.sign_in(&bed.db);
    beside(&bed, opens_display, 1, |s, _| {
        raised(Raise::new(A, claims(A, "theirs")).raise(s, 20));
    });
    let ours = Raise::new(A, claims(A, "ours"));
    let undo = raised(ours.raise(s, 21));
    assert_eq!(undo.claims, claims(A, "theirs"));
    bed.keys.no_hook();
    assert_eq!(live(s, A).unwrap().claims, ours.claims);

    beside(&bed, opens_display, usize::MAX, |s, i| {
        let n = u8::try_from(i).unwrap();
        raised(Raise::new(A, claims(A, &format!("theirs-{i}"))).raise(s, 30 + n));
    });
    let got = ours.raise(s, 22);
    assert!(matches!(got, Err(AuditError::Storage(_))), "{got:?}");
    bed.keys.no_hook();
    assert_eq!(live(s, A).unwrap().claims, claims(A, "theirs-1"));

    beside(&bed, opens_display, 1, |s, _| {
        assert!(s.console_delete_session(&A.session().id_sha256).unwrap());
    });
    let got = ours.raise(s, 23);
    assert!(matches!(got, Ok(StepUp::Gone)), "{got:?}");
    assert_eq!(bed.count("console_sessions"), "0");
}

/// A use of a session answers what the session says when its last use is written, also when a
/// step-up changed it after it was opened.
fn a_touch_raced_by_a_step_up_answers_the_step_up(f: &dyn Factory) {
    let bed = Bed::new(f);
    let s = sessions(&bed.db);
    let old = ConsoleSession {
        last_seen: NOW - LIMITS.touch_every_seconds,
        ..A.session()
    };
    s.console_create_session(&old, &LIMITS, NOW).unwrap();
    beside(&bed, opens_display, 1, |s, _| {
        raised(Raise::new(A, claims(A, "theirs")).raise(s, 20));
    });
    let got = s.console_touch_session(&old.id_sha256, &LIMITS, NOW);
    let got = got.unwrap().expect("the session");
    assert_eq!(got.claims, claims(A, "theirs"));
    assert_eq!((got.role.as_str(), got.last_seen), ("operator", NOW));
}

/// Two step-ups with the same time, `acr` and role, but other claims: the undo of the first
/// leaves the second alone, and that of the second puts back what it replaced.
fn an_undo_puts_back_only_what_the_step_up_wrote(f: &dyn Factory) {
    let bed = Bed::new(f);
    let s = sessions(&bed.db);
    A.sign_in(&bed.db);
    let (one, two) = (
        Raise::new(A, claims(A, "one")),
        Raise::new(A, claims(A, "two")),
    );
    let undo_one = raised(one.raise(s, 20));
    let undo_two = raised(two.raise(s, 21));
    let before = row(&bed, A);
    assert!(!one.undo(s, &undo_one).unwrap());
    assert_eq!(row(&bed, A), before, "nothing is written");
    assert!(two.undo(s, &undo_two).unwrap());
    assert_eq!(live(s, A).unwrap().claims, one.claims);
    assert!(one.undo(s, &undo_one).unwrap());
    assert_eq!(live(s, A).unwrap(), A.session());
    assert!(!one.undo(s, &undo_one).unwrap(), "it is undone");
}

/// A step-up of another process after the undo compared the claims is left as it is. One that
/// wrote the same claims again, which are another stored text, does not stop the undo.
fn an_undo_raced_by_a_step_up_leaves_it(f: &dyn Factory) {
    for (theirs, undone) in [("theirs", false), ("ours", true)] {
        let bed = Bed::new(f);
        let s = sessions(&bed.db);
        A.sign_in(&bed.db);
        let ours = Raise::new(A, claims(A, "ours"));
        let undo = raised(ours.raise(s, 20));
        beside(
            &bed,
            |call| *call == Call::Prepare,
            1,
            move |s, _| {
                raised(Raise::new(A, claims(A, theirs)).raise(s, 21));
            },
        );
        assert_eq!(ours.undo(s, &undo).unwrap(), undone, "{theirs}");
        bed.keys.no_hook();
        let want = if undone {
            A.claims()
        } else {
            claims(A, theirs)
        };
        assert_eq!(live(s, A).unwrap().claims, want, "{theirs}");
    }
}

/// When the same claims are written again after each look, the undo has put nothing back and the
/// raised claims stand. It says so with an error: `false` would say that they do not.
fn an_undo_that_cannot_tell_whether_the_step_up_stands_is_an_error(f: &dyn Factory) {
    let bed = Bed::new(f);
    let s = sessions(&bed.db);
    A.sign_in(&bed.db);
    let ours = Raise::new(A, claims(A, "ours"));
    let undo = raised(ours.raise(s, 20));
    let looks = Arc::new(AtomicUsize::new(0));
    {
        let looks = looks.clone();
        beside(
            &bed,
            |call| *call == Call::Prepare,
            usize::MAX,
            move |s, i| {
                looks.fetch_add(1, Ordering::SeqCst);
                let n = 30 + u8::try_from(i).unwrap();
                raised(Raise::new(A, claims(A, "ours")).raise(s, n));
            },
        );
    }
    let got = ours.undo(s, &undo);
    assert!(matches!(got, Err(AuditError::Storage(_))), "{got:?}");
    assert_eq!(looks.load(Ordering::SeqCst), 2, "it looks once more, once");
    bed.keys.no_hook();
    assert_eq!(live(s, A).unwrap().claims, ours.claims);
    assert!(ours.undo(s, &undo).unwrap(), "a later try undoes it");
    assert_eq!(live(s, A).unwrap(), A.session());
}

/// A step-up signed in as another account, by its subject or by its issuer, writes no claims:
/// it is refused as that also when no key can be got ready, and asks for none.
fn a_step_up_of_another_account_gets_no_key_ready(f: &dyn Factory) {
    let bed = Bed::new(f);
    let s = sessions(&bed.db);
    A.sign_in(&bed.db);
    let before = row(&bed, A);
    let asked = Arc::new(AtomicUsize::new(0));
    {
        let asked = asked.clone();
        bed.keys.on_call(move |_, call| match call {
            Call::Prepare => {
                asked.fetch_add(1, Ordering::SeqCst);
                Err(unavailable("no answer"))
            }
            _ => Ok(()),
        });
    }
    let other = B.session();
    for (n, (issuer, subject)) in [
        (A.session().issuer, other.subject),
        (other.issuer, A.session().subject),
    ]
    .into_iter()
    .enumerate()
    {
        let mut up = Raise::new(A, claims(A, "raised"));
        (up.of.issuer, up.of.subject) = (issuer, subject);
        let got = up.raise(s, 40 + u8::try_from(n).unwrap());
        assert!(matches!(got, Ok(StepUp::OtherAccount)), "{got:?}");
    }
    assert_eq!(asked.load(Ordering::SeqCst), 0);
    assert_eq!(row(&bed, A), before);
}

/// A key dropped after it was got ready is got ready again, once.
fn a_dropped_key_of_the_platform_is_got_ready_again_once(f: &dyn Factory) {
    let bed = Bed::new(f);
    let s = sessions(&bed.db);
    bed.keys.drop_ready(1);
    A.sign_in(&bed.db);
    let up = Raise::new(A, claims(A, "raised"));
    bed.keys.drop_ready(1);
    let undo = raised(up.raise(s, 20));
    bed.keys.drop_ready(1);
    assert!(up.undo(s, &undo).unwrap());
    assert_eq!(live(s, A).unwrap(), A.session());

    let before = row(&bed, A);
    bed.keys.drop_ready(1000);
    let got = s.console_create_session(&another(A, 9), &LIMITS, NOW);
    assert!(is_unavailable(&got), "{got:?}");
    assert!(is_unavailable(&up.raise(s, 21)));
    bed.keys.drop_ready(0);
    assert_eq!(row(&bed, A), before);
    assert_eq!(bed.count("console_sessions"), "1");
}

/// Without encryption a sign-in is refused, and stores nothing, when its name shown or its
/// subject has the form of a sealed value, its subject that of a tag, or its claims have a
/// member `sealed` that starts as a sealed form does; and a step-up with such claims leaves the
/// session as it was. Such a text elsewhere in the claims is content like any other.
fn an_identity_that_looks_sealed_is_not_stored_without_keys(f: &dyn Factory) {
    let db = f.open();
    let s = sessions(&db);
    let looks = json!({ "sealed": SEALED_VALUE_V1, "x": 1 }).to_string();
    let tag = format!("{TAG_PREFIX}{}", "0a".repeat(16));
    let with = |change: &dyn Fn(&mut ConsoleSession)| {
        let mut session = A.session();
        change(&mut session);
        s.console_create_session(&session, &LIMITS, NOW)
    };
    let sealed_claims = Map::from_iter([("sealed".to_owned(), json!("attenuo-sealed-x"))]);
    for (what, got) in [
        ("a name", with(&|c| c.display.clone_from(&looks))),
        ("a subject", with(&|c| c.subject.clone_from(&looks))),
        ("a tag as subject", with(&|c| c.subject.clone_from(&tag))),
        ("claims", with(&|c| c.claims.clone_from(&sealed_claims))),
    ] {
        assert!(is_refused(&got), "{what}: {got:?}");
        assert_eq!(s.console_live_sessions(&LIMITS, NOW).unwrap(), 0, "{what}");
    }
    let content = Map::from_iter([
        ("groups".to_owned(), json!([looks, SEALED_VALUE_V1])),
        ("sealed".to_owned(), json!(["attenuo-sealed-x"])),
    ]);
    let got = with(&|c| {
        c.display.clone_from(&tag);
        c.claims.clone_from(&content);
    });
    assert_eq!(got.unwrap(), SessionPut::Created { ended: 0 });
    let before = live(s, A).unwrap();
    assert_eq!((&before.display, &before.claims), (&tag, &content));

    let got = Raise::new(A, sealed_claims).raise(s, 50);
    assert!(is_refused(&got), "{got:?}");
    assert_eq!(live(s, A).unwrap(), before);
}

/// The console's sessions are the platform's: its keys seal, tag and open them, whichever
/// tenant the store is for, and the default tenant's do not open them.
fn the_console_uses_the_platforms_keys_only(f: &dyn Factory) {
    let bed = Bed::new(f);
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    {
        let seen = seen.clone();
        bed.keys.on_call(move |tenant, _| {
            seen.lock().unwrap().push(tenant.to_owned());
            Ok(())
        });
    }
    for (db, m) in [
        (bed.db.in_default(), A),
        (bed.db.in_tenant(crate::factory::OTHER_TENANT), B),
    ] {
        write_all(&db, m);
        use_and_end(&db, m);
    }
    let used: Vec<String> = seen.lock().unwrap().drain(..).collect();
    assert!(!used.is_empty() && used.iter().all(|t| t == PLATFORM));

    A.sign_in(&bed.db);
    let text = bed.text("SELECT claims FROM console_sessions");
    let id: String = A
        .session()
        .id_sha256
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let key = [KeyPart::Text(&id)];
    let cell = |tenant| Cell {
        tenant,
        table: "console_sessions",
        column: "claims",
        row_key: &key,
    };
    let platform = bed.keys.platform().unwrap();
    assert!(platform.open(&cell(PLATFORM), &text).is_ok());
    let default = bed.keys.tenant(&TenantId::default_tenant()).unwrap();
    assert!(is_refused(&default.open(&cell(DEFAULT_TENANT), &text)));
}

/// The provider's account of a person is in clear columns, so a block, a removal from a group, a
/// delete, other join settings and the end of every session work while no key can be had.
fn a_block_and_a_removal_need_no_key(f: &dyn Factory) {
    let bed = Bed::new(f);
    let s = sessions(&bed.db);
    let accounts: &dyn ConsoleAccountStore = &*bed.db.raw;
    let bounds = AccountBounds {
        sessions: LIMITS,
        max_accounts: 10,
        max_groups: 10,
        max_members: 10,
    };
    let issuer = A.session().issuer;
    let person = |m: Mark, n: u8, external_id: &str| {
        let state = taken_sign_in(s, n);
        let mut session = m.session();
        session.issuer.clone_from(&issuer);
        let rule = AccountRule {
            external_id,
            unknown: UnknownAccounts::Refuse,
        };
        let put = s.console_finish_sign_in(&state, &session, Some(&rule), &LIMITS, NOW);
        assert_eq!(put.unwrap(), SessionPut::Created { ended: 0 });
    };
    let account = |external_id: &str| {
        let new = NewAccount {
            external_id: external_id.into(),
            user_name: Some(format!("{external_id}@example.com")),
            active: true,
            refused: false,
            seen_last_change: None,
        };
        match accounts.console_create_account(&issuer, &new, &bounds, NOW) {
            Ok(AccountCreate::Created { account, .. }) => account.id,
            other => panic!("{other:?}"),
        }
    };
    let (a, b) = (account("ext-a"), account("ext-b"));
    let group = NewGroup {
        display_name: "Admins".into(),
        external_id: None,
        members: vec![a.clone(), b.clone()],
        refused: false,
        unread_members: false,
    };
    let group = match accounts.console_create_group(&issuer, &group, &bounds, NOW) {
        Ok(GroupCreate::Created { group, .. }) => group.id,
        other => panic!("{other:?}"),
    };
    person(A, 1, "ext-a");
    person(B, 2, "ext-b");
    assert_eq!(bed.count("console_sessions"), "2");

    go_down(&bed);
    let calls = bed.keys.calls();
    let block = AccountUpdate {
        active: vec![false],
        ..AccountUpdate::default()
    };
    accounts
        .console_update_account(&issuer, &a, &block, &bounds, NOW)
        .unwrap();
    assert_eq!(bed.count("console_sessions"), "1");
    let out = GroupChange {
        ops: vec![MemberOp::Remove {
            ids: vec![b.clone()],
        }],
        ..GroupChange::default()
    };
    accounts
        .console_change_group(&issuer, &group, &out, &bounds, NOW)
        .unwrap();
    assert_eq!(bed.count("console_sessions"), "0");
    assert_eq!(bed.keys.calls(), calls, "a key was asked for");

    let settings = JoinSettings {
        issuer: issuer.clone(),
        client_id: "console".into(),
        join_claim: "oid".into(),
        unknown_accounts: UnknownAccounts::Refuse,
    };
    let ends: [(&str, &dyn Fn()); 3] = [
        ("the end of every session", &|| {
            assert_eq!(s.console_revoke_all(&LIMITS, NOW).unwrap().sessions, 1);
        }),
        ("other join settings", &|| {
            let done = s.console_apply_join_settings(Some(&settings), &LIMITS, NOW);
            assert_eq!(done.unwrap().expect("they changed").sessions, 1);
        }),
        ("the delete of the account", &|| {
            accounts
                .console_delete_account(&issuer, &b, &bounds, NOW)
                .unwrap();
        }),
    ];
    for (n, (what, end)) in (3..).zip(ends) {
        bed.keys.no_hook();
        person(B, n, "ext-b");
        assert_eq!(bed.count("console_sessions"), "1", "{what}");
        go_down(&bed);
        let calls = bed.keys.calls();
        end();
        assert_eq!(bed.count("console_sessions"), "0", "{what}");
        assert_eq!(bed.keys.calls(), calls, "{what} asked for a key");
    }
}

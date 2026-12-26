//! The console's sessions and what ends a sign-in in progress (`ConsoleSessionStore`, schema 12
//! and ADR-0050): a session ends by idle time, by its absolute end and when the clock went back;
//! the per-account cap ends the least recently used session and the total cap refuses with
//! nothing changed; a delete, the live count and the bounded prune. The concurrent cases start
//! their threads on a barrier: two callbacks of one sign-in (exactly one makes a session),
//! creates of one account at once (never more than its cap, never past the total), a touch
//! racing a delete (gone once both returned).
//!
//! Step-up (plan PR 15): a step-up uses up its sign-in, raises `auth_time` (never lowers it) and
//! sets `acr`, the claims and the role only on a live session of the same issuer and subject;
//! claims that map to no role delete the session; another account's session, an unknown one and
//! an ended one are left as they were (an ended one deleted); with a sign-in that was used or
//! cancelled it changes nothing. A callback makes its session once. A revocation, and a change
//! of the join settings, cancel every sign-in in progress; a revocation ends every session of
//! one account, ended ones too, counts the live ones, and leaves every other account's sessions
//! (the same subject at another issuer included); a step-up or a callback racing a revocation
//! leaves no session.
//!
//! These are platform rows: every case calls the unscoped store (`db.raw`), the same on the
//! second run for another tenant.

use std::sync::Barrier;

use attenuo_audit::{
    ConsoleLimits, ConsolePrune, ConsoleRevoke, ConsoleSession, ConsoleSessionStore, ConsoleSignIn,
    JoinSettings, SessionPut, SignInCounters, StepUp, StepUpRequest, StepUpUndo, UnknownAccounts,
    USED_SIGN_IN_SECONDS,
};
use serde_json::{json, Map, Value};

use crate::factory::{Db, Factory};
use crate::harness::other_handle;

const NOW: i64 = 1_800_000_000;

const LIMITS: ConsoleLimits = ConsoleLimits {
    idle_seconds: 900,
    touch_every_seconds: 60,
    clock_step_seconds: 60,
    max_sessions: 6,
    max_sessions_per_subject: 3,
};

fn key(tag: u8, n: u32) -> [u8; 32] {
    let mut k = [tag; 32];
    k[..4].copy_from_slice(&n.to_be_bytes());
    k
}

fn session(n: u32, subject: &str, at: i64) -> ConsoleSession {
    let mut claims = Map::new();
    claims.insert("groups".into(), json!(["staff", "attenuo-admins"]));
    ConsoleSession {
        id_sha256: key(0x5e, n),
        issuer: "https://idp.example".into(),
        subject: subject.into(),
        display: format!("{subject} example"),
        claims,
        role: "admin".into(),
        csrf_sha256: key(0xc5, n),
        auth_time: Some(at - 5),
        acr: Some("urn:test:mfa".into()),
        created_at: at,
        last_seen: at,
        expires_at: at + 8 * 3600,
        external_id: Some(format!("ext-{subject}")),
        client_id: Some("attenuo-console".into()),
    }
}

fn s(db: &Db) -> &dyn ConsoleSessionStore {
    &*db.raw
}

pub fn sessions_end_by_idle_absolute_and_a_clock_step(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let id = key(0x5e, 1);
    assert_eq!(
        s(&db)
            .console_create_session(&session(1, "alice", NOW), &LIMITS, NOW)
            .unwrap(),
        SessionPut::Created { ended: 0 },
        "{name}"
    );
    let got = s(&db).console_touch_session(&id, &LIMITS, NOW).unwrap();
    assert_eq!(
        got,
        Some(session(1, "alice", NOW)),
        "{name}: every field read back"
    );
    // Within the minute, last_seen is not written; at it, it is.
    let got = s(&db)
        .console_touch_session(&id, &LIMITS, NOW + 59)
        .unwrap();
    assert_eq!(got.unwrap().last_seen, NOW, "{name}");
    let got = s(&db)
        .console_touch_session(&id, &LIMITS, NOW + 60)
        .unwrap();
    assert_eq!(got.unwrap().last_seen, NOW + 60, "{name}");
    // Idle: 900 s after the last written last_seen.
    assert!(s(&db)
        .console_touch_session(&id, &LIMITS, NOW + 959)
        .unwrap()
        .is_some());
    assert!(
        s(&db)
            .console_touch_session(&id, &LIMITS, NOW + 959 + 900)
            .unwrap()
            .is_none(),
        "{name}: idle"
    );
    assert!(
        s(&db)
            .console_touch_session(&id, &LIMITS, NOW)
            .unwrap()
            .is_none(),
        "{name}: an ended session was deleted"
    );
    // Absolute: at expires_at, however recently used.
    let id2 = key(0x5e, 2);
    s(&db)
        .console_create_session(&session(2, "alice", NOW), &LIMITS, NOW)
        .unwrap();
    let end = NOW + 8 * 3600;
    let mut t = NOW;
    while t < end {
        assert!(
            s(&db)
                .console_touch_session(&id2, &LIMITS, t)
                .unwrap()
                .is_some(),
            "{name}: {t}"
        );
        t += 600;
    }
    assert!(
        s(&db)
            .console_touch_session(&id2, &LIMITS, end)
            .unwrap()
            .is_none(),
        "{name}: absolute end"
    );
    // The clock goes back more than the step: the session ends, it does not live longer.
    let id3 = key(0x5e, 3);
    s(&db)
        .console_create_session(&session(3, "alice", NOW), &LIMITS, NOW)
        .unwrap();
    assert!(s(&db)
        .console_touch_session(&id3, &LIMITS, NOW - 60)
        .unwrap()
        .is_some());
    assert!(
        s(&db)
            .console_touch_session(&id3, &LIMITS, NOW - 61)
            .unwrap()
            .is_none(),
        "{name}: the clock went back"
    );
    assert!(s(&db)
        .console_touch_session(&id3, &LIMITS, NOW)
        .unwrap()
        .is_none());
}

/// A peek reads a live session and writes nothing: `last_seen` stays, and a session that
/// ended is `None` but still there (a touch then ends it).
pub fn a_peek_writes_nothing(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let id = key(0x5e, 7);
    assert!(
        s(&db)
            .console_peek_session(&id, &LIMITS, NOW)
            .unwrap()
            .is_none(),
        "{name}: no such session"
    );
    s(&db)
        .console_create_session(&session(7, "alice", NOW), &LIMITS, NOW)
        .unwrap();
    // A minute on, a touch would move last_seen; a peek does not.
    let got = s(&db).console_peek_session(&id, &LIMITS, NOW + 60).unwrap();
    assert_eq!(got, Some(session(7, "alice", NOW)), "{name}");
    let got = s(&db)
        .console_touch_session(&id, &LIMITS, NOW + 61)
        .unwrap();
    assert_eq!(
        got.unwrap().last_seen,
        NOW + 61,
        "{name}: the peek moved nothing"
    );
    // Ended (idle): `None`, and the row is still there for the live count to skip.
    let idle = NOW + 61 + 900;
    assert!(
        s(&db)
            .console_peek_session(&id, &LIMITS, idle)
            .unwrap()
            .is_none(),
        "{name}: ended"
    );
    assert!(
        s(&db)
            .console_peek_session(&id, &LIMITS, NOW + 62)
            .unwrap()
            .is_some(),
        "{name}: a peek of an ended session deleted it"
    );
}

pub fn the_account_cap_ends_the_least_recently_used_and_the_total_cap_refuses(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    for n in 1..=3 {
        let t = NOW + i64::from(n) * 100;
        s(&db)
            .console_create_session(&session(n, "alice", t), &LIMITS, t)
            .unwrap();
    }
    // Session 1 is used again, so 2 is the least recently used.
    let t = NOW + 400;
    s(&db)
        .console_touch_session(&key(0x5e, 1), &LIMITS, t)
        .unwrap();
    let t = NOW + 500;
    assert_eq!(
        s(&db)
            .console_create_session(&session(4, "alice", t), &LIMITS, t)
            .unwrap(),
        SessionPut::Created { ended: 1 },
        "{name}"
    );
    let alive = |n: u32, t: i64| {
        s(&db)
            .console_touch_session(&key(0x5e, n), &LIMITS, t)
            .unwrap()
            .is_some()
    };
    assert!(!alive(2, t), "{name}: the least recently used ended");
    for n in [1, 3, 4] {
        assert!(alive(n, t), "{name}: {n}");
    }
    // Another account is not touched by alice's cap.
    for n in 10..=12 {
        s(&db)
            .console_create_session(&session(n, "bob", t), &LIMITS, t)
            .unwrap();
    }
    assert_eq!(s(&db).console_live_sessions(&LIMITS, t).unwrap(), 6);
    // The total cap: a seventh account is refused and nothing changes.
    assert_eq!(
        s(&db)
            .console_create_session(&session(20, "carol", t), &LIMITS, t)
            .unwrap(),
        SessionPut::Full,
        "{name}"
    );
    assert!(!alive(20, t), "{name}");
    assert_eq!(s(&db).console_live_sessions(&LIMITS, t).unwrap(), 6);
    // An account at its own cap still signs in: its least recently used gives way.
    assert_eq!(
        s(&db)
            .console_create_session(&session(13, "bob", t + 1), &LIMITS, t + 1)
            .unwrap(),
        SessionPut::Created { ended: 1 },
        "{name}"
    );
    // A session that ended frees its place.
    assert!(s(&db).console_delete_session(&key(0x5e, 13)).unwrap());
    assert!(
        !s(&db).console_delete_session(&key(0x5e, 13)).unwrap(),
        "{name}"
    );
    s(&db)
        .console_create_session(&session(20, "carol", t + 2), &LIMITS, t + 2)
        .unwrap();
    assert!(alive(20, t + 2), "{name}");
    // Ended sessions are left out of the count and do not hold places.
    let later = t + 2 + 900;
    assert_eq!(s(&db).console_live_sessions(&LIMITS, later).unwrap(), 0);
    s(&db)
        .console_create_session(&session(30, "dave", later), &LIMITS, later)
        .unwrap();
    assert_eq!(s(&db).console_live_sessions(&LIMITS, later).unwrap(), 1);
}

pub fn the_prune_is_bounded(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let big = ConsoleLimits {
        max_sessions: 100,
        max_sessions_per_subject: 100,
        ..LIMITS
    };
    let sign_in = |n: u32, at: i64| {
        let put = s(&db)
            .console_finish_sign_in(
                &pending(&db, n, at),
                &session(n, "alice", at),
                None,
                &big,
                at,
            )
            .unwrap();
        assert_eq!(put, SessionPut::Created { ended: 0 }, "{name}: {n}");
    };
    for n in 1..=5 {
        sign_in(n, NOW);
    }
    // Nothing ended yet.
    assert_eq!(
        s(&db).console_prune(&big, NOW, 2).unwrap(),
        ConsolePrune::default(),
        "{name}"
    );
    // The sessions end by idling, the marks 20 minutes after the start of their sign-ins.
    let pruned = |now: i64, max: usize| {
        let done = s(&db).console_prune(&big, now, max).unwrap();
        (done.used_sign_ins, done.sessions)
    };
    assert_eq!(pruned(NOW + 900, 2), (0, 2), "{name}");
    assert_eq!(USED_SIGN_IN_SECONDS, 1200);
    assert_eq!(pruned(NOW + 1199, 10), (0, 3), "{name}");
    let again = s(&db)
        .console_finish_sign_in(
            &pending(&db, 1, NOW),
            &session(6, "alice", NOW + 1199),
            None,
            &big,
            NOW + 1199,
        )
        .unwrap();
    assert_eq!(again, SessionPut::SignInUsed, "{name}: marked to the end");
    assert_eq!(pruned(NOW + 1200, 2), (2, 0), "{name}");
    assert_eq!(pruned(NOW + 1200, 10), (3, 0), "{name}");
    assert_eq!(pruned(NOW + 1200, 10), (0, 0), "{name}");
    // A live session and a mark that is needed are never pruned.
    let later = NOW + 1200;
    sign_in(9, later);
    assert_eq!(pruned(later, 10), (0, 0), "{name}");
    assert!(read(&db, 9, later).is_some(), "{name}");
}

/// Run `side` on `a` and `b` at once, released by a barrier.
fn race<A: Send>(a: &Db, b: &Db, side: impl Fn(&Db) -> A + Sync) -> (A, A) {
    let barrier = Barrier::new(2);
    std::thread::scope(|scope| {
        let x = scope.spawn(|| {
            barrier.wait();
            side(a)
        });
        let y = scope.spawn(|| {
            barrier.wait();
            side(b)
        });
        (x.join().unwrap(), y.join().unwrap())
    })
}

pub fn two_callbacks_with_one_state_have_one_winner(f: &dyn Factory) {
    let a = f.open();
    let b = other_handle(f, &a);
    for round in 0..20u32 {
        let sign_in = pending(&a, round, NOW);
        // Each callback made its own session id, so only the mark tells them apart.
        let ids = std::sync::atomic::AtomicU32::new(0);
        let (x, y) = race(&a, &b, |db| {
            let n = 1000 + 2 * round + ids.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            s(db)
                .console_finish_sign_in(&sign_in, &session(n, "alice", NOW), None, &LIMITS, NOW)
                .unwrap()
        });
        let (made, refused) = if x == SessionPut::SignInUsed {
            (y, x)
        } else {
            (x, y)
        };
        assert!(
            matches!(made, SessionPut::Created { .. }),
            "{} round {round}: {x:?} {y:?}",
            f.name()
        );
        assert_eq!(
            refused,
            SessionPut::SignInUsed,
            "{} round {round}",
            f.name()
        );
        assert_eq!(
            s(&a).console_live_sessions(&LIMITS, NOW).unwrap(),
            1,
            "{} round {round}",
            f.name()
        );
        s(&a)
            .console_revoke_subject(ISSUER, "alice", &LIMITS, NOW)
            .unwrap();
    }
}

pub fn parallel_creates_keep_the_account_cap(f: &dyn Factory) {
    let a = f.open();
    let b = other_handle(f, &a);
    for round in 0..10u32 {
        let subject = format!("user-{round}");
        // Two sessions already: room for one more under the cap of three.
        for n in 0..2 {
            s(&a)
                .console_create_session(&session(round * 10 + n, &subject, NOW), &LIMITS, NOW)
                .unwrap();
        }
        let next = std::sync::atomic::AtomicU32::new(round * 10 + 2);
        let (x, y) = race(&a, &b, |db| {
            let n = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            s(db)
                .console_create_session(&session(n, &subject, NOW + 1), &LIMITS, NOW + 1)
                .unwrap()
        });
        // One of the two found room, the other ended one session; or each ended one.
        let ended = |p: SessionPut| match p {
            SessionPut::Created { ended } => ended,
            p => panic!("round {round}: {p:?}"),
        };
        assert!(ended(x) + ended(y) >= 1, "{} round {round}", f.name());
        let mine = (0..4)
            .filter(|n| {
                s(&a)
                    .console_touch_session(&key(0x5e, round * 10 + n), &LIMITS, NOW + 1)
                    .unwrap()
                    .is_some()
            })
            .count();
        assert_eq!(mine, 3, "{} round {round}: never over the cap", f.name());
        // Clean up for the total cap of six.
        for n in 0..4 {
            s(&a)
                .console_delete_session(&key(0x5e, round * 10 + n))
                .unwrap();
        }
    }
    // The total cap under parallel creates of different accounts: never past it.
    for n in 0..5u32 {
        s(&a)
            .console_create_session(&session(500 + n, &format!("t{n}"), NOW), &LIMITS, NOW)
            .unwrap();
    }
    let next = std::sync::atomic::AtomicU32::new(600);
    let (x, y) = race(&a, &b, |db| {
        let n = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        s(db)
            .console_create_session(&session(n, &format!("u{n}"), NOW), &LIMITS, NOW)
            .unwrap()
    });
    let created = [x, y]
        .iter()
        .filter(|p| matches!(p, SessionPut::Created { .. }))
        .count();
    assert_eq!(created, 1, "{}: {x:?} {y:?}", f.name());
    assert_eq!(s(&a).console_live_sessions(&LIMITS, NOW).unwrap(), 6);
}

pub fn a_touch_racing_a_delete_leaves_no_session(f: &dyn Factory) {
    let a = f.open();
    let b = other_handle(f, &a);
    for round in 0..20u32 {
        let id = key(0x5e, round);
        s(&a)
            .console_create_session(&session(round, "alice", NOW), &LIMITS, NOW)
            .unwrap();
        let barrier = Barrier::new(2);
        let (touched, deleted) = std::thread::scope(|scope| {
            let x = scope.spawn(|| {
                barrier.wait();
                s(&a)
                    .console_touch_session(&id, &LIMITS, NOW + 120)
                    .unwrap()
            });
            let y = scope.spawn(|| {
                barrier.wait();
                s(&b).console_delete_session(&id).unwrap()
            });
            (x.join().unwrap(), y.join().unwrap())
        });
        assert!(
            deleted,
            "{} round {round}: the delete found the session",
            f.name()
        );
        if let Some(t) = touched {
            assert_eq!(t.last_seen, NOW + 120);
        }
        assert!(
            s(&a)
                .console_touch_session(&id, &LIMITS, NOW + 121)
                .unwrap()
                .is_none(),
            "{} round {round}: gone once both returned",
            f.name()
        );
        assert!(!s(&b).console_delete_session(&id).unwrap());
    }
}

const ISSUER: &str = "https://idp.example";

/// The session `n` as the store has it now (touching it at `now`).
fn read(db: &Db, n: u32, now: i64) -> Option<ConsoleSession> {
    s(db)
        .console_touch_session(&key(0x5e, n), &LIMITS, now)
        .unwrap()
}

/// A sign-in that starts at `now`, as its callback brings it back.
fn pending(db: &Db, n: u32, now: i64) -> ConsoleSignIn {
    ConsoleSignIn {
        state_sha256: key(0x51, n),
        started_at: now,
        counters: s(db).console_sign_in_counters().unwrap(),
    }
}

/// The claims of an operator, and of an account in no group.
fn claims_of(groups: &[&str]) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("groups".into(), json!(groups));
    m
}

/// [`StepUp::Raised`] with what it replaced left out, for comparing outcomes.
fn raised() -> StepUp {
    StepUp::Raised {
        undo: StepUpUndo {
            auth_time: None,
            acr: None,
            claims: Map::new(),
            role: String::new(),
            raised_auth_time: 0,
        },
    }
}

/// `up` with what a raise replaced left out ([`raised`]).
fn bare(up: StepUp) -> StepUp {
    match up {
        StepUp::Raised { .. } => raised(),
        other => other,
    }
}

/// A step-up of the session `n` by `issuer`/`subject`, at `auth_time` with `acr`, granting
/// `grant` (`None`: no role), with a sign-in taken just before (number `login_n`), with what a
/// raise replaced left out ([`bare`]).
#[allow(clippy::too_many_arguments)]
fn up_with(
    db: &Db,
    n: u32,
    login_n: u32,
    issuer: &str,
    subject: &str,
    auth_time: i64,
    acr: Option<&str>,
    grant: Option<(&Map<String, Value>, &str)>,
    now: i64,
) -> StepUp {
    bare(up_raw(
        db, n, login_n, issuer, subject, auth_time, acr, grant, now,
    ))
}

/// [`up_with`], with what a raise replaced.
#[allow(clippy::too_many_arguments)]
fn up_raw(
    db: &Db,
    n: u32,
    login_n: u32,
    issuer: &str,
    subject: &str,
    auth_time: i64,
    acr: Option<&str>,
    grant: Option<(&Map<String, Value>, &str)>,
    now: i64,
) -> StepUp {
    let state = pending(db, login_n, now);
    s(db)
        .console_step_up_session(
            &key(0x5e, n),
            &state,
            &StepUpRequest {
                issuer,
                subject,
                auth_time,
                acr,
                grant,
            },
            None,
            &LIMITS,
            now,
        )
        .unwrap()
}

pub fn a_step_up_raises_only_its_own_accounts_session(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let admins = session(1, "alice", NOW).claims;
    let logins = std::sync::atomic::AtomicU32::new(1000);
    let up = |n: u32, issuer: &str, subject: &str, at: i64, acr: Option<&str>, now: i64| {
        let l = logins.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        up_with(
            &db,
            n,
            l,
            issuer,
            subject,
            at,
            acr,
            Some((&admins, "admin")),
            now,
        )
    };
    s(&db)
        .console_create_session(&session(1, "alice", NOW), &LIMITS, NOW)
        .unwrap();
    s(&db)
        .console_create_session(&session(2, "bob", NOW), &LIMITS, NOW)
        .unwrap();
    // Another account, by subject or by issuer: nothing changes.
    assert_eq!(
        up(
            1,
            ISSUER,
            "bob",
            NOW + 100,
            Some("urn:test:other"),
            NOW + 100
        ),
        StepUp::OtherAccount,
        "{name}"
    );
    assert_eq!(
        up(
            1,
            "https://other.example",
            "alice",
            NOW + 100,
            None,
            NOW + 100
        ),
        StepUp::OtherAccount,
        "{name}"
    );
    let a = read(&db, 1, NOW + 30).unwrap();
    assert_eq!(
        a.auth_time,
        Some(NOW - 5),
        "{name}: another account raised it"
    );
    assert_eq!(a.acr.as_deref(), Some("urn:test:mfa"), "{name}");
    assert_eq!(a.last_seen, NOW, "{name}: touched by another account");
    // Its own account: raised, `acr` set, touched; bob's session is untouched.
    assert_eq!(
        up(
            1,
            ISSUER,
            "alice",
            NOW + 100,
            Some("urn:test:phr"),
            NOW + 120
        ),
        raised(),
        "{name}"
    );
    let a = read(&db, 1, NOW + 121).unwrap();
    assert_eq!(a.auth_time, Some(NOW + 100), "{name}");
    assert_eq!(a.acr.as_deref(), Some("urn:test:phr"), "{name}");
    assert_eq!(a.last_seen, NOW + 120, "{name}");
    let b = read(&db, 2, NOW + 121).unwrap();
    assert_eq!(b.auth_time, Some(NOW - 5), "{name}: bob's session changed");
    // Never lowered; `acr` follows the latest step-up (here none), also when `auth_time` is
    // not raised.
    assert_eq!(
        up(1, ISSUER, "alice", NOW + 50, None, NOW + 130),
        raised(),
        "{name}"
    );
    let a = read(&db, 1, NOW + 131).unwrap();
    assert_eq!(a.auth_time, Some(NOW + 100), "{name}: lowered");
    assert_eq!(
        a.acr, None,
        "{name}: acr kept when auth_time was not raised"
    );
    // A session with no `auth_time` gets one.
    let mut c = session(3, "carol", NOW);
    c.auth_time = None;
    c.acr = None;
    s(&db).console_create_session(&c, &LIMITS, NOW).unwrap();
    assert_eq!(
        up(3, ISSUER, "carol", NOW + 10, None, NOW + 10),
        raised(),
        "{name}"
    );
    assert_eq!(read(&db, 3, NOW + 11).unwrap().auth_time, Some(NOW + 10));
    // Unknown, and ended (idle): gone, and the ended one deleted.
    assert_eq!(
        up(99, ISSUER, "alice", NOW, None, NOW),
        StepUp::Gone,
        "{name}"
    );
    let idle = NOW + 131 + LIMITS.idle_seconds;
    assert_eq!(
        up(1, ISSUER, "alice", idle, None, idle),
        StepUp::Gone,
        "{name}: an ended session was raised"
    );
    assert!(
        !s(&db).console_delete_session(&key(0x5e, 1)).unwrap(),
        "{name}: the ended session is still stored"
    );
}

pub fn a_step_up_takes_the_new_claims_and_no_role_ends_the_session(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    for (n, who) in [(1, "alice"), (2, "bob"), (3, "carol")] {
        s(&db)
            .console_create_session(&session(n, who, NOW), &LIMITS, NOW)
            .unwrap();
    }
    // Demoted at the provider: the session keeps the step-up's claims and role.
    let operators = claims_of(&["staff", "attenuo-operators"]);
    assert_eq!(
        up_with(
            &db,
            1,
            10,
            ISSUER,
            "alice",
            NOW + 60,
            None,
            Some((&operators, "operator")),
            NOW + 60
        ),
        raised(),
        "{name}"
    );
    let a = read(&db, 1, NOW + 61).unwrap();
    assert_eq!(a.claims, operators, "{name}: the old claims were kept");
    assert_eq!(a.role, "operator", "{name}");
    // Removed from every group: the session is deleted.
    assert_eq!(
        up_with(&db, 2, 11, ISSUER, "bob", NOW + 60, None, None, NOW + 60),
        StepUp::NoRole,
        "{name}"
    );
    assert!(
        read(&db, 2, NOW + 61).is_none(),
        "{name}: the session stayed"
    );
    // No role, but another account's session: left as it was.
    assert_eq!(
        up_with(
            &db,
            3,
            12,
            ISSUER,
            "mallory",
            NOW + 60,
            None,
            None,
            NOW + 60
        ),
        StepUp::OtherAccount,
        "{name}"
    );
    let c = read(&db, 3, NOW + 61).unwrap();
    assert_eq!(c.role, "admin", "{name}: another account changed the role");
    assert_eq!(c.claims, session(3, "carol", NOW).claims, "{name}");
    // With a sign-in that was used, or that a revocation cancelled, a step-up changes nothing.
    let admins = session(1, "alice", NOW).claims;
    let req = StepUpRequest {
        issuer: ISSUER,
        subject: "carol",
        auth_time: NOW + 70,
        acr: None,
        grant: Some((&admins, "admin")),
    };
    let up = |sign_in: &ConsoleSignIn| {
        s(&db)
            .console_step_up_session(&key(0x5e, 3), sign_in, &req, None, &LIMITS, NOW + 70)
            .unwrap()
    };
    assert_eq!(up(&pending(&db, 10, NOW)), StepUp::SignInUsed, "{name}");
    let started = pending(&db, 20, NOW + 70);
    s(&db)
        .console_revoke_subject(ISSUER, "nobody", &LIMITS, NOW + 70)
        .unwrap();
    assert_eq!(up(&started), StepUp::SignInCancelled, "{name}");
    let c = read(&db, 3, NOW + 71).unwrap();
    assert_eq!(
        c.auth_time,
        Some(NOW - 5),
        "{name}: raised without its sign-in"
    );
    // Neither refusal marked anything: the same `state` started after the revocation goes through.
    assert_eq!(
        bare(up(&pending(&db, 20, NOW + 70))),
        raised(),
        "{name}: the refused sign-in was marked"
    );
}

pub fn a_callback_finishes_a_sign_in_once(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let finish = |sign_in: &ConsoleSignIn, n: u32, who: &str| {
        s(&db)
            .console_finish_sign_in(sign_in, &session(n, who, NOW), None, &LIMITS, NOW)
            .unwrap()
    };
    let sign_in = pending(&db, 1, NOW);
    let made = SessionPut::Created { ended: 0 };
    assert_eq!(finish(&sign_in, 1, "alice"), made, "{name}");
    assert_eq!(read(&db, 1, NOW), Some(session(1, "alice", NOW)), "{name}");
    // Used once, whoever comes back with it.
    for who in ["alice", "bob"] {
        assert_eq!(
            finish(&sign_in, 3, who),
            SessionPut::SignInUsed,
            "{name}: {who}"
        );
    }
    assert!(read(&db, 3, NOW).is_none(), "{name}");
    // At the total cap nothing changes, the mark included: it finishes once there is room.
    for n in 10..15 {
        s(&db)
            .console_create_session(&session(n, &format!("u{n}"), NOW), &LIMITS, NOW)
            .unwrap();
    }
    let sign_in = pending(&db, 4, NOW);
    assert_eq!(finish(&sign_in, 4, "bob"), SessionPut::Full, "{name}");
    assert!(read(&db, 4, NOW).is_none(), "{name}");
    assert!(s(&db).console_delete_session(&key(0x5e, 10)).unwrap());
    assert_eq!(
        finish(&sign_in, 4, "bob"),
        made,
        "{name}: the refusal used up the sign-in"
    );
}

/// What moves the counters, and which sign-ins started before that still finish.
pub fn what_cancels_the_sign_ins_in_progress(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let now_at = || s(&db).console_sign_in_counters().unwrap();
    assert_eq!(now_at(), SignInCounters::default(), "{name}: no row yet");
    let settings = |claim: &str| JoinSettings {
        issuer: ISSUER.into(),
        client_id: "attenuo-console".into(),
        join_claim: claim.into(),
        unknown_accounts: UnknownAccounts::Allow,
    };
    let apply = |join: Option<&JoinSettings>| {
        s(&db)
            .console_apply_join_settings(join, &LIMITS, NOW)
            .unwrap()
            .is_some()
    };
    let steps: [(&str, &dyn Fn(), i64); 7] = [
        (
            "one account revoked",
            &|| {
                let done = s(&db).console_revoke_subject(ISSUER, "nobody", &LIMITS, NOW);
                assert_eq!(done.unwrap(), ConsoleRevoke::default());
            },
            1,
        ),
        (
            "everyone revoked",
            &|| {
                s(&db).console_revoke_all(&LIMITS, NOW).unwrap();
            },
            1,
        ),
        (
            "settings set",
            &|| assert!(apply(Some(&settings("sub")))),
            1,
        ),
        (
            "the same settings",
            &|| assert!(!apply(Some(&settings("sub")))),
            0,
        ),
        (
            "other settings",
            &|| assert!(apply(Some(&settings("oid")))),
            1,
        ),
        ("settings gone", &|| assert!(apply(None)), 1),
        (
            "a session revoked by its id, a prune",
            &|| {
                s(&db).console_delete_session(&key(0x5e, 99)).unwrap();
                s(&db).console_prune(&LIMITS, NOW, 10).unwrap();
            },
            0,
        ),
    ];
    for (n, (what, step, moved)) in (0u32..).zip(steps) {
        let started = pending(&db, n, NOW);
        step();
        let mut at = started.counters;
        at.cancelled += moved;
        assert_eq!(now_at(), at, "{name}: {what}");
        let put = s(&db)
            .console_finish_sign_in(&started, &session(n, "alice", NOW), None, &LIMITS, NOW)
            .unwrap();
        let cancelled = put == SessionPut::SignInCancelled;
        assert_eq!(cancelled, moved == 1, "{name}: {what}: {put:?}");
        assert_eq!(read(&db, n, NOW).is_some(), !cancelled, "{name}: {what}");
    }
    // Counters that this store never had: from one that was put back to an older state.
    let here = now_at();
    for counters in [
        SignInCounters {
            cancelled: here.cancelled + 1,
            ..here
        },
        SignInCounters {
            changes: here.changes + 1,
            ..here
        },
    ] {
        let sign_in = ConsoleSignIn {
            counters,
            ..pending(&db, 50, NOW)
        };
        assert_eq!(
            s(&db)
                .console_finish_sign_in(&sign_in, &session(50, "alice", NOW), None, &LIMITS, NOW)
                .unwrap(),
            SessionPut::SignInCancelled,
            "{name}: {counters:?}"
        );
    }
}

pub fn revoking_an_account_ends_all_its_sessions_and_only_them(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    for n in 1..=3 {
        s(&db)
            .console_create_session(&session(n, "alice", NOW + i64::from(n)), &LIMITS, NOW + 3)
            .unwrap();
    }
    s(&db)
        .console_create_session(&session(4, "bob", NOW), &LIMITS, NOW + 3)
        .unwrap();
    // The same subject at another issuer is another account.
    let mut other = session(5, "alice", NOW);
    other.issuer = "https://other.example".into();
    s(&db)
        .console_create_session(&other, &LIMITS, NOW + 3)
        .unwrap();
    // Every session but alice's first is used later, so that one has ended (idle) when the
    // revocation comes, but is still stored.
    for n in [2, 3, 4, 5] {
        assert!(read(&db, n, NOW + 100).is_some(), "{name}: {n}");
    }
    let later = NOW + LIMITS.idle_seconds + 50;
    // A sign-in in progress, whoever started it.
    let held = pending(&db, 9, later);
    assert_eq!(
        s(&db)
            .console_revoke_subject(ISSUER, "alice", &LIMITS, later)
            .unwrap(),
        ConsoleRevoke { sessions: 2 },
        "{name}: the live sessions ended"
    );
    for n in 1..=3 {
        assert!(
            !s(&db).console_delete_session(&key(0x5e, n)).unwrap(),
            "{name}: alice's session {n} is still stored"
        );
    }
    assert_eq!(
        s(&db)
            .console_finish_sign_in(&held, &session(6, "carol", later), None, &LIMITS, later)
            .unwrap(),
        SessionPut::SignInCancelled,
        "{name}: a sign-in in progress survived"
    );
    assert!(
        read(&db, 4, later + 1).is_some(),
        "{name}: bob's session ended"
    );
    assert!(
        read(&db, 5, later + 1).is_some(),
        "{name}: the other issuer's alice ended"
    );
    assert_eq!(
        s(&db)
            .console_revoke_subject(ISSUER, "alice", &LIMITS, later)
            .unwrap(),
        ConsoleRevoke::default(),
        "{name}: nothing left"
    );
    assert_eq!(
        s(&db).console_live_sessions(&LIMITS, later + 1).unwrap(),
        2,
        "{name}"
    );
}

pub fn a_step_up_racing_a_revocation_leaves_no_session(f: &dyn Factory) {
    let a = f.open();
    let b = other_handle(f, &a);
    let admins = session(0, "alice", NOW).claims;
    for round in 0..20u32 {
        let id = key(0x5e, round);
        s(&a)
            .console_create_session(&session(round, "alice", NOW), &LIMITS, NOW)
            .unwrap();
        let state = pending(&a, 100 + round, NOW + 60);
        let barrier = Barrier::new(2);
        std::thread::scope(|scope| {
            let x = scope.spawn(|| {
                barrier.wait();
                s(&a)
                    .console_step_up_session(
                        &id,
                        &state,
                        &StepUpRequest {
                            issuer: ISSUER,
                            subject: "alice",
                            auth_time: NOW + 60,
                            acr: None,
                            grant: Some((&admins, "admin")),
                        },
                        None,
                        &LIMITS,
                        NOW + 60,
                    )
                    .unwrap()
            });
            let y = scope.spawn(|| {
                barrier.wait();
                s(&b)
                    .console_revoke_subject(ISSUER, "alice", &LIMITS, NOW + 60)
                    .unwrap()
            });
            let (up, revoked) = (x.join().unwrap(), y.join().unwrap());
            assert_eq!(revoked.sessions, 1, "{} round {round}", f.name());
            // First, the step-up raised it; second, it found its sign-in
            // cancelled.
            assert!(
                matches!(up, StepUp::Raised { .. } | StepUp::SignInCancelled),
                "{} round {round}: {up:?}",
                f.name()
            );
        });
        assert!(
            read(&a, round, NOW + 61).is_none(),
            "{} round {round}: a session outlived its revocation",
            f.name()
        );
    }
}

pub fn a_callback_racing_a_revocation_leaves_no_session(f: &dyn Factory) {
    let a = f.open();
    let b = other_handle(f, &a);
    let (mut first, mut second) = (0, 0);
    for round in 0..20u32 {
        // The sign-in started before the race; the revocation comes while its callback finishes.
        let state = pending(&a, 200 + round, NOW);
        let barrier = Barrier::new(2);
        let (made, revoked) = std::thread::scope(|scope| {
            let x = scope.spawn(|| {
                barrier.wait();
                s(&a)
                    .console_finish_sign_in(
                        &state,
                        &session(round, "alice", NOW),
                        None,
                        &LIMITS,
                        NOW,
                    )
                    .unwrap()
            });
            let y = scope.spawn(|| {
                barrier.wait();
                s(&b)
                    .console_revoke_subject(ISSUER, "alice", &LIMITS, NOW)
                    .unwrap()
            });
            (x.join().unwrap(), y.join().unwrap())
        });
        match made {
            // The callback went first: the revocation found and deleted its session.
            SessionPut::Created { .. } => {
                first += 1;
                assert_eq!(
                    revoked,
                    ConsoleRevoke { sessions: 1 },
                    "{} round {round}",
                    f.name()
                );
            }
            // The revocation went first: it cancelled the sign-in, and the callback made nothing.
            SessionPut::SignInCancelled => {
                second += 1;
                assert_eq!(
                    revoked,
                    ConsoleRevoke { sessions: 0 },
                    "{} round {round}",
                    f.name()
                );
            }
            other => panic!("{} round {round}: {other:?}", f.name()),
        }
        assert!(
            read(&a, round, NOW + 1).is_none(),
            "{} round {round}: a session outlived its revocation",
            f.name()
        );
    }
    assert_eq!(first + second, 20);
}

/// Review round 2, item 6: a step-up writes its own `auth_time` over a stored one that is
/// ahead of `now` (it came from a clock ahead), and keeps a later stored one that is not.
pub fn a_step_up_replaces_an_auth_time_ahead_of_the_clock(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let mut a = session(1, "alice", NOW);
    a.auth_time = Some(NOW + 3600);
    s(&db).console_create_session(&a, &LIMITS, NOW).unwrap();
    let admins = a.claims.clone();
    let StepUp::Raised { undo } = up_raw(
        &db,
        1,
        1,
        ISSUER,
        "alice",
        NOW + 10,
        None,
        Some((&admins, "admin")),
        NOW + 10,
    ) else {
        panic!("{name}: not raised");
    };
    assert_eq!(undo.auth_time, Some(NOW + 3600), "{name}");
    assert_eq!(undo.raised_auth_time, NOW + 10, "{name}");
    assert_eq!(
        read(&db, 1, NOW + 11).unwrap().auth_time,
        Some(NOW + 10),
        "{name}: the auth_time ahead of the clock was kept"
    );
    // A later one within the clock is kept.
    assert_eq!(
        bare(up_raw(
            &db,
            1,
            2,
            ISSUER,
            "alice",
            NOW + 5,
            None,
            Some((&admins, "admin")),
            NOW + 20
        )),
        raised(),
        "{name}"
    );
    assert_eq!(
        read(&db, 1, NOW + 21).unwrap().auth_time,
        Some(NOW + 10),
        "{name}: lowered"
    );
}

/// Review round 2, item 3: a raise is undone (its `auth_time`, `acr`, claims and role put
/// back, `last_seen` left) only while the session holds what that step-up wrote: not after a
/// later step-up, not twice, not on a session that is gone.
pub fn a_step_up_is_undone_only_while_the_session_holds_it(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let before = session(1, "alice", NOW);
    s(&db)
        .console_create_session(&before, &LIMITS, NOW)
        .unwrap();
    let operators = claims_of(&["staff", "attenuo-operators"]);
    let req = |at: i64, acr: Option<&'static str>, grant| StepUpRequest {
        issuer: ISSUER,
        subject: "alice",
        auth_time: at,
        acr,
        grant,
    };
    let step = |n: u32, r: &StepUpRequest<'_>, now: i64| {
        let state = pending(&db, n, now);
        s(&db)
            .console_step_up_session(&key(0x5e, 1), &state, r, None, &LIMITS, now)
            .unwrap()
    };
    let first = req(
        NOW + 60,
        Some("urn:test:phr"),
        Some((&operators, "operator")),
    );
    let StepUp::Raised { undo } = step(10, &first, NOW + 60) else {
        panic!("{name}: not raised");
    };
    assert_eq!(
        undo,
        StepUpUndo {
            auth_time: before.auth_time,
            acr: before.acr.clone(),
            claims: before.claims.clone(),
            role: before.role.clone(),
            raised_auth_time: NOW + 60,
        },
        "{name}"
    );
    assert!(
        s(&db)
            .console_undo_step_up(&key(0x5e, 1), &first, &undo)
            .unwrap(),
        "{name}"
    );
    let back = read(&db, 1, NOW + 61).unwrap();
    assert_eq!(
        (
            back.auth_time,
            back.acr.clone(),
            back.claims.clone(),
            back.role.clone()
        ),
        (
            before.auth_time,
            before.acr.clone(),
            before.claims.clone(),
            before.role.clone()
        ),
        "{name}: not put back"
    );
    assert_eq!(back.last_seen, NOW + 60, "{name}: last_seen was undone");
    assert!(
        !s(&db)
            .console_undo_step_up(&key(0x5e, 1), &first, &undo)
            .unwrap(),
        "{name}: undone twice"
    );

    // A later step-up since: the first is not undone, the later one stands.
    let StepUp::Raised { undo } = step(11, &first, NOW + 70) else {
        panic!("{name}: not raised");
    };
    let later = req(NOW + 80, None, Some((&operators, "operator")));
    assert!(matches!(step(12, &later, NOW + 80), StepUp::Raised { .. }));
    assert!(
        !s(&db)
            .console_undo_step_up(&key(0x5e, 1), &first, &undo)
            .unwrap(),
        "{name}: a later step-up was undone"
    );
    let now = read(&db, 1, NOW + 81).unwrap();
    assert_eq!((now.auth_time, now.acr), (Some(NOW + 80), None), "{name}");

    // A session that is gone, and a request with no grant: nothing.
    assert!(s(&db).console_delete_session(&key(0x5e, 1)).unwrap());
    assert!(
        !s(&db)
            .console_undo_step_up(&key(0x5e, 1), &later, &undo)
            .unwrap(),
        "{name}"
    );
    assert!(read(&db, 1, NOW + 90).is_none(), "{name}: brought back");
    assert!(
        !s(&db)
            .console_undo_step_up(&key(0x5e, 1), &req(NOW + 80, None, None), &undo)
            .unwrap(),
        "{name}"
    );
}

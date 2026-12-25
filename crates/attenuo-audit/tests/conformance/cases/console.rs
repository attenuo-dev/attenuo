//! The console's sign-ins in progress and sessions (`ConsoleSessionStore`, schema 12): a
//! sign-in is taken once and not after it ends; one client address keeps at most its share and
//! a full table makes room from the address that holds the most; a session ends by idle time,
//! by its absolute end and when the clock went back; the per-account cap ends the least
//! recently used session and the total cap refuses with nothing changed; a delete, the live
//! count and the bounded prune. The concurrent cases start their threads on a barrier: two
//! callbacks with one `state` (exactly one has it), creates of one account at once (never more
//! than its cap, never past the total), a touch racing a delete (gone once both returned).
//!
//! Step-up (plan PR 15): a step-up uses up its taken sign-in, raises `auth_time` (never lowers
//! it) and sets `acr`, the claims and the role only on a live session of the same issuer and
//! subject; claims that map to no role delete the session; another account's session, an
//! unknown one and an ended one are left as they were (an ended one deleted); without its
//! taken sign-in it changes nothing. A callback makes its session only with its taken sign-in,
//! once. Revocation deletes every sign-in in progress and every session of one account, ended
//! ones too, counts the live ones, and leaves every other account's sessions (the same subject
//! at another issuer included); a step-up or a callback racing a revocation leaves no
//! session.
//!
//! These are platform rows: every case calls the unscoped store (`db.raw`), the same on the
//! second run for another tenant.

use std::sync::Barrier;

use attenuo_audit::{
    ConsoleLimits, ConsoleLogin, ConsolePrune, ConsoleRevoke, ConsoleSession, ConsoleSessionStore,
    LoginPut, SessionPut, StepUp, StepUpRequest, StepUpUndo, TAKEN_CLIENT,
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
    max_pending_logins: 8,
    max_pending_logins_per_client: 3,
};

fn key(tag: u8, n: u32) -> [u8; 32] {
    let mut k = [tag; 32];
    k[..4].copy_from_slice(&n.to_be_bytes());
    k
}

fn login(n: u32, client: &str, at: i64) -> ConsoleLogin {
    ConsoleLogin {
        state_sha256: key(0x51, n),
        binding_sha256: key(0xb1, n),
        client: client.into(),
        created_at: at,
        expires_at: at + 600,
    }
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

/// A put that kept its sign-in, `displaced` others giving way.
fn kept(displaced: usize) -> LoginPut {
    LoginPut::Kept { displaced }
}

/// Whether the sign-in `n` is still there: taking it says so (and uses it up).
fn taken(db: &Db, n: u32, now: i64) -> bool {
    s(db)
        .console_take_login(&key(0x51, n), &key(0xb1, n), &LIMITS, now)
        .unwrap()
        .is_some()
}

pub fn logins_are_taken_once(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let l = login(1, "192.0.2.1", NOW);
    assert_eq!(s(&db).console_put_login(&l, &LIMITS, NOW).unwrap(), kept(0));
    // The same state twice is a fault, never a second sign-in.
    assert!(
        s(&db).console_put_login(&l, &LIMITS, NOW).is_err(),
        "{name}"
    );
    let got = s(&db)
        .console_take_login(&l.state_sha256, &l.binding_sha256, &LIMITS, NOW + 10)
        .unwrap();
    assert_eq!(got.as_ref(), Some(&l), "{name}: every field read back");
    assert!(!taken(&db, 1, NOW + 10), "{name}: used once");
    assert!(!taken(&db, 99, NOW), "{name}: unknown");
    // At its end it cannot be completed, and the take removes it all the same.
    s(&db)
        .console_put_login(&login(2, "192.0.2.1", NOW), &LIMITS, NOW)
        .unwrap();
    assert!(!taken(&db, 2, NOW + 600), "{name}: ended");
    s(&db)
        .console_put_login(&login(2, "192.0.2.1", NOW + 600), &LIMITS, NOW + 600)
        .unwrap();
    assert!(
        taken(&db, 2, NOW + 1199),
        "{name}: the take removed the ended row"
    );
    // Made more than the clock step after now (the clock went back): refused.
    s(&db)
        .console_put_login(&login(3, "192.0.2.1", NOW), &LIMITS, NOW)
        .unwrap();
    assert!(
        !taken(&db, 3, NOW - 61),
        "{name}: the clock went back a minute"
    );
    s(&db)
        .console_put_login(&login(4, "192.0.2.1", NOW), &LIMITS, NOW)
        .unwrap();
    assert!(taken(&db, 4, NOW - 60), "{name}: within the step");
}

pub fn one_client_keeps_its_share_and_a_full_table_makes_room(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let a = "198.51.100.7";
    // One client: its fourth sign-in makes its oldest give way, and only its own.
    s(&db)
        .console_put_login(&login(100, "203.0.113.9", NOW), &LIMITS, NOW)
        .unwrap();
    for n in 1..=3 {
        let t = NOW + i64::from(n);
        assert_eq!(
            s(&db)
                .console_put_login(&login(n, a, t), &LIMITS, t)
                .unwrap(),
            kept(0),
            "{name}"
        );
    }
    assert_eq!(
        s(&db)
            .console_put_login(&login(4, a, NOW + 4), &LIMITS, NOW + 4)
            .unwrap(),
        kept(1),
        "{name}"
    );
    assert!(
        !taken(&db, 1, NOW + 5),
        "{name}: the client's oldest gave way"
    );
    for n in [2, 3, 4, 100] {
        assert!(taken(&db, n, NOW + 5), "{name}: {n} kept");
    }

    // A full table: eight sign-ins from three clients (3, 3, 2).
    let db = f.open();
    let clients = ["192.0.2.10", "192.0.2.11", "192.0.2.12"];
    let mut n = 0;
    for (c, count) in clients.iter().zip([3, 3, 2]) {
        for _ in 0..count {
            n += 1;
            let t = NOW + i64::from(n);
            s(&db)
                .console_put_login(&login(n, c, t), &LIMITS, t)
                .unwrap();
        }
    }
    // A new client is let in: the oldest sign-in of a client holding the most (the first,
    // whose oldest is oldest) gives way.
    let t = NOW + 20;
    assert_eq!(
        s(&db)
            .console_put_login(&login(50, "192.0.2.99", t), &LIMITS, t)
            .unwrap(),
        kept(1),
        "{name}"
    );
    assert!(
        !taken(&db, 1, t),
        "{name}: the heaviest client's oldest gave way"
    );
    // Next: the second client now holds the most.
    let t = NOW + 21;
    s(&db)
        .console_put_login(&login(51, "192.0.2.98", t), &LIMITS, t)
        .unwrap();
    assert!(!taken(&db, 4, t), "{name}");
    for kept in [2, 3, 5, 6, 7, 8, 50, 51] {
        assert!(taken(&db, kept, t), "{name}: {kept} kept");
    }

    // Ended sign-ins are dropped before anything live gives way.
    let db = f.open();
    for n in 1..=8 {
        let c = format!("192.0.2.{n}");
        s(&db)
            .console_put_login(&login(n, &c, NOW), &LIMITS, NOW)
            .unwrap();
    }
    let later = NOW + 600;
    assert_eq!(
        s(&db)
            .console_put_login(&login(9, "192.0.2.1", later), &LIMITS, later)
            .unwrap(),
        kept(0),
        "{name}: every old one ended, nothing live gave way"
    );
    assert!(taken(&db, 9, later), "{name}");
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
        max_pending_logins: 100,
        max_pending_logins_per_client: 100,
        ..LIMITS
    };
    for n in 1..=5 {
        s(&db)
            .console_put_login(&login(n, "192.0.2.1", NOW), &big, NOW)
            .unwrap();
        s(&db)
            .console_create_session(&session(n, "alice", NOW), &big, NOW)
            .unwrap();
    }
    // Nothing ended yet.
    assert_eq!(
        s(&db).console_prune(&big, NOW, 2).unwrap(),
        ConsolePrune::default(),
        "{name}"
    );
    let later = NOW + 900;
    assert_eq!(
        s(&db).console_prune(&big, later, 2).unwrap(),
        ConsolePrune {
            logins: 2,
            sessions: 2
        },
        "{name}"
    );
    assert_eq!(
        s(&db).console_prune(&big, later, 10).unwrap(),
        ConsolePrune {
            logins: 3,
            sessions: 3
        },
        "{name}"
    );
    assert_eq!(
        s(&db).console_prune(&big, later, 10).unwrap(),
        ConsolePrune::default(),
        "{name}"
    );
    // A live session and sign-in are never pruned.
    s(&db)
        .console_put_login(&login(9, "192.0.2.1", later), &big, later)
        .unwrap();
    s(&db)
        .console_create_session(&session(9, "alice", later), &big, later)
        .unwrap();
    assert_eq!(
        s(&db).console_prune(&big, later, 10).unwrap(),
        ConsolePrune::default()
    );
    assert!(taken(&db, 9, later), "{name}");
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
    for round in 0..20 {
        // Each round after the last one's sign-in ended: a taken sign-in that no callback
        // finishes stays until its end, and never gives way to a new one.
        let t = NOW + i64::from(round) * 600;
        assert_eq!(
            s(&a)
                .console_put_login(&login(round, "192.0.2.1", t), &LIMITS, t)
                .unwrap(),
            kept(0)
        );
        let (x, y) = race(&a, &b, |db| {
            s(db)
                .console_take_login(&key(0x51, round), &key(0xb1, round), &LIMITS, t + 1)
                .unwrap()
        });
        assert_eq!(
            usize::from(x.is_some()) + usize::from(y.is_some()),
            1,
            "{} round {round}: {x:?} {y:?}",
            f.name()
        );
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

/// A sign-in that a callback took (`n`, from its own client address): its `state_sha256`.
fn pending(db: &Db, n: u32, now: i64) -> [u8; 32] {
    let l = login(n, &format!("198.18.{}.{}", n / 250, n % 250), now);
    s(db).console_put_login(&l, &LIMITS, now).unwrap();
    assert!(s(db)
        .console_take_login(&l.state_sha256, &l.binding_sha256, &LIMITS, now)
        .unwrap()
        .is_some());
    l.state_sha256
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
    // Without its taken sign-in a step-up changes nothing: not a pending one, not one taken
    // and already used, not an unknown one.
    let admins = session(1, "alice", NOW).claims;
    let req = StepUpRequest {
        issuer: ISSUER,
        subject: "carol",
        auth_time: NOW + 70,
        acr: None,
        grant: Some((&admins, "admin")),
    };
    let l = login(20, "198.51.100.20", NOW + 70);
    s(&db).console_put_login(&l, &LIMITS, NOW + 70).unwrap();
    for state in [l.state_sha256, key(0x51, 10), key(0x51, 99)] {
        assert_eq!(
            s(&db)
                .console_step_up_session(&key(0x5e, 3), &state, &req, None, &LIMITS, NOW + 70)
                .unwrap(),
            StepUp::SignInGone,
            "{name}"
        );
    }
    let c = read(&db, 3, NOW + 71).unwrap();
    assert_eq!(
        c.auth_time,
        Some(NOW - 5),
        "{name}: raised without its sign-in"
    );
    assert!(
        s(&db)
            .console_take_login(&l.state_sha256, &l.binding_sha256, &LIMITS, NOW + 70)
            .unwrap()
            .is_some(),
        "{name}: the pending sign-in was used up"
    );
}

pub fn a_callback_finishes_only_with_its_taken_sign_in(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let state = pending(&db, 1, NOW);
    // A pending sign-in (not taken) does not finish one, nor does an unknown one.
    let l = login(2, "198.51.100.2", NOW);
    s(&db).console_put_login(&l, &LIMITS, NOW).unwrap();
    for other in [l.state_sha256, key(0x51, 99)] {
        assert_eq!(
            s(&db)
                .console_finish_sign_in(&other, &session(9, "alice", NOW), None, &LIMITS, NOW)
                .unwrap(),
            SessionPut::SignInGone,
            "{name}"
        );
    }
    assert!(read(&db, 9, NOW).is_none(), "{name}");
    assert_eq!(
        s(&db)
            .console_finish_sign_in(&state, &session(1, "alice", NOW), None, &LIMITS, NOW)
            .unwrap(),
        SessionPut::Created { ended: 0 },
        "{name}"
    );
    assert_eq!(read(&db, 1, NOW), Some(session(1, "alice", NOW)), "{name}");
    // Used once.
    assert_eq!(
        s(&db)
            .console_finish_sign_in(&state, &session(3, "alice", NOW), None, &LIMITS, NOW)
            .unwrap(),
        SessionPut::SignInGone,
        "{name}"
    );
    assert!(read(&db, 3, NOW).is_none(), "{name}");
    // At the total cap nothing changes, the taken sign-in included: it finishes once there is
    // room.
    for n in 10..15 {
        s(&db)
            .console_create_session(&session(n, &format!("u{n}"), NOW), &LIMITS, NOW)
            .unwrap();
    }
    let state = pending(&db, 4, NOW);
    assert_eq!(
        s(&db)
            .console_finish_sign_in(&state, &session(4, "bob", NOW), None, &LIMITS, NOW)
            .unwrap(),
        SessionPut::Full,
        "{name}"
    );
    assert!(read(&db, 4, NOW).is_none(), "{name}");
    assert!(s(&db).console_delete_session(&key(0x5e, 10)).unwrap());
    assert_eq!(
        s(&db)
            .console_finish_sign_in(&state, &session(4, "bob", NOW), None, &LIMITS, NOW)
            .unwrap(),
        SessionPut::Created { ended: 0 },
        "{name}: the refusal used up the taken sign-in"
    );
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
    // Sign-ins in progress, whoever started them: two pending, one taken by its callback.
    for n in [7, 8] {
        s(&db)
            .console_put_login(&login(n, "192.0.2.7", later), &LIMITS, later)
            .unwrap();
    }
    let held = pending(&db, 9, later);
    assert_eq!(
        s(&db)
            .console_revoke_subject(ISSUER, "alice", &LIMITS, later)
            .unwrap(),
        ConsoleRevoke {
            sessions: 2,
            sign_ins: 3
        },
        "{name}: the live sessions and every sign-in in progress ended"
    );
    for n in 1..=3 {
        assert!(
            !s(&db).console_delete_session(&key(0x5e, n)).unwrap(),
            "{name}: alice's session {n} is still stored"
        );
    }
    for n in [7, 8] {
        assert!(!taken(&db, n, later), "{name}: sign-in {n} survived");
    }
    assert_eq!(
        s(&db)
            .console_finish_sign_in(&held, &session(6, "carol", later), None, &LIMITS, later)
            .unwrap(),
        SessionPut::SignInGone,
        "{name}: a taken sign-in survived"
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
            // First, the step-up raised it; second, it found its sign-in gone.
            assert!(
                matches!(up, StepUp::Raised { .. } | StepUp::SignInGone),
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
        // The callback took its sign-in before the race (as it does before it asks the
        // provider for the ID token); the revocation comes while it finishes.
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
            // The callback went first: the revocation found and deleted its session, and no
            // sign-in was left.
            SessionPut::Created { .. } => {
                first += 1;
                assert_eq!(
                    revoked,
                    ConsoleRevoke {
                        sessions: 1,
                        sign_ins: 0
                    },
                    "{} round {round}",
                    f.name()
                );
            }
            // The revocation went first: it deleted the taken sign-in, and the callback made
            // nothing.
            SessionPut::SignInGone => {
                second += 1;
                assert_eq!(
                    revoked,
                    ConsoleRevoke {
                        sessions: 0,
                        sign_ins: 1
                    },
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

/// A take without the digest of the sign-in's login cookie changes nothing: the browser that
/// started it still completes it, whatever else came with its `state` before.
pub fn a_take_needs_the_login_cookie(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let l = login(1, "192.0.2.1", NOW);
    s(&db).console_put_login(&l, &LIMITS, NOW).unwrap();
    for other in [key(0xb1, 2), l.state_sha256, [0; 32]] {
        assert_eq!(
            s(&db)
                .console_take_login(&l.state_sha256, &other, &LIMITS, NOW + 1)
                .unwrap(),
            None,
            "{name}"
        );
    }
    // Not even one that ended is touched.
    assert_eq!(
        s(&db)
            .console_take_login(&l.state_sha256, &key(0xb1, 2), &LIMITS, NOW + 600)
            .unwrap(),
        None,
        "{name}"
    );
    assert!(
        !still_taken(&db, &l.state_sha256, 1, NOW + 1),
        "{name}: a refused take left a taken sign-in"
    );
    assert_eq!(
        s(&db)
            .console_take_login(&l.state_sha256, &l.binding_sha256, &LIMITS, NOW + 2)
            .unwrap(),
        Some(l),
        "{name}"
    );
}

/// The taken sign-in of a callback that ends without a session is deleted by the `state` it was
/// taken from: its place is free, and nothing can finish with it. One not yet taken stays.
pub fn a_taken_sign_in_can_be_dropped(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let a = "192.0.2.1";
    for n in 1..=3 {
        s(&db)
            .console_put_login(&login(n, a, NOW), &LIMITS, NOW)
            .unwrap();
    }
    let first = key(0x51, 1);
    assert!(
        !s(&db).console_drop_taken_login(&first).unwrap(),
        "{name}: not taken yet"
    );
    assert!(taken(&db, 1, NOW), "{name}: the drop deleted it");
    assert!(taken(&db, 2, NOW), "{name}");
    assert!(s(&db).console_drop_taken_login(&first).unwrap(), "{name}");
    assert!(!s(&db).console_drop_taken_login(&first).unwrap(), "{name}");
    assert!(!still_taken(&db, &first, 1, NOW), "{name}: dropped");
    // The address has room for one more, and what was not dropped is as it was.
    assert_eq!(
        s(&db)
            .console_put_login(&login(4, a, NOW), &LIMITS, NOW)
            .unwrap(),
        kept(0),
        "{name}"
    );
    assert!(still_taken(&db, &key(0x51, 2), 2, NOW), "{name}");
    assert!(taken(&db, 3, NOW), "{name}");
}

/// A client address holds at most its share of the sign-ins in progress, whether their callbacks
/// took them or not, so one address leaves the room of the others alone.
pub fn one_address_never_holds_more_than_its_share(f: &dyn Factory) {
    let name = f.name();
    let db = f.open();
    let a = "198.51.100.7";
    // Each sign-in is taken at once and never finished.
    for n in 1..=20 {
        let put = s(&db)
            .console_put_login(&login(n, a, NOW), &LIMITS, NOW)
            .unwrap();
        if n <= 3 {
            assert_eq!(put, kept(0), "{name}: sign-in {n}");
            assert!(taken(&db, n, NOW), "{name}: sign-in {n}");
        } else {
            assert_eq!(put, LoginPut::Full, "{name}: sign-in {n}");
            assert!(!taken(&db, n, NOW), "{name}: {n} was refused and kept");
        }
    }
    // The others have the rest of the room, with nothing giving way.
    for n in 31..=35 {
        assert_eq!(
            s(&db)
                .console_put_login(&login(n, &format!("192.0.2.{n}"), NOW), &LIMITS, NOW)
                .unwrap(),
            kept(0),
            "{name}: sign-in {n}"
        );
    }
    // One of its callbacks ended: the address has one place again, and only one.
    assert!(
        s(&db).console_drop_taken_login(&key(0x51, 1)).unwrap(),
        "{name}"
    );
    let mut lone = LIMITS;
    lone.max_pending_logins = 100;
    assert_eq!(
        s(&db)
            .console_put_login(&login(41, a, NOW), &lone, NOW)
            .unwrap(),
        kept(0),
        "{name}"
    );
    assert_eq!(
        s(&db)
            .console_put_login(&login(42, a, NOW + 1), &lone, NOW + 1)
            .unwrap(),
        kept(1),
        "{name}: its own sign-in not yet taken gives way"
    );
    assert!(!taken(&db, 41, NOW + 1), "{name}");
    assert!(taken(&db, 42, NOW + 1), "{name}");

    // A full table: the address with the most gives way, its taken ones counted. `a` has two
    // taken and one that is not, made last; the others have two that are not.
    let db = f.open();
    for (n, c) in [
        (1, "192.0.2.1"),
        (2, "192.0.2.1"),
        (3, "192.0.2.2"),
        (4, "192.0.2.2"),
        (5, a),
        (6, a),
        (7, a),
        (8, "192.0.2.3"),
    ] {
        let t = NOW + i64::from(n);
        assert_eq!(
            s(&db)
                .console_put_login(&login(n, c, t), &LIMITS, t)
                .unwrap(),
            kept(0),
            "{name}: sign-in {n}"
        );
    }
    assert!(taken(&db, 5, NOW + 9) && taken(&db, 6, NOW + 9), "{name}");
    assert_eq!(
        s(&db)
            .console_put_login(&login(9, "192.0.2.4", NOW + 9), &LIMITS, NOW + 9)
            .unwrap(),
        kept(1),
        "{name}"
    );
    assert!(!taken(&db, 7, NOW + 9), "{name}: 7 should have given way");
    assert!(taken(&db, 1, NOW + 9), "{name}: 1 gave way");
}

/// Whether the sign-in taken from `state` is still kept: a callback finishing with it says so
/// (and uses it up, making the session `n`, which is then deleted to leave room).
fn still_taken(db: &Db, state: &[u8; 32], n: u32, now: i64) -> bool {
    match s(db)
        .console_finish_sign_in(
            state,
            &session(n, &format!("t{n}"), now),
            None,
            &LIMITS,
            now,
        )
        .unwrap()
    {
        SessionPut::Created { .. } => {
            assert!(s(db).console_delete_session(&key(0x5e, n)).unwrap());
            true
        }
        SessionPut::SignInGone => false,
        other => panic!("the total cap of sessions: {other:?}"),
    }
}

/// Review round 2, item 5: a flood of new sign-ins displaces only sign-ins not yet taken. A
/// taken one (a callback redeeming its code) is never the client's oldest nor the heaviest
/// client's; it still counts toward the total cap and still ends; when only taken ones are left
/// at the cap, a new sign-in is refused and nothing changes. The taken address key cannot be
/// put.
/// A put and a take of one address at once: whichever comes first, the address holds its share
/// and no more, a taken sign-in stays, and the put is refused only when every other is taken.
pub fn a_put_racing_a_take_keeps_the_share(f: &dyn Factory) {
    let name = f.name();
    let a = f.open();
    let b = other_handle(f, &a);
    let c = "198.51.100.7";
    // The first `already` of the three are taken before the race, and the next one in it.
    for (round, already) in (0..20u32).map(|r| (r, 2 * (r % 2))) {
        // After every sign-in of the round before ended.
        let t = NOW + i64::from(round) * 1_000;
        let n = |i: u32| round * 10 + i;
        for i in 1..=3 {
            let at = t + i64::from(i);
            assert_eq!(
                s(&a)
                    .console_put_login(&login(n(i), c, at), &LIMITS, at)
                    .unwrap(),
                kept(0),
                "{name}"
            );
        }
        let now = t + 10;
        for i in 1..=already {
            assert!(taken(&a, n(i), now), "{name}");
        }
        let raced = n(already + 1);
        let barrier = Barrier::new(2);
        let (took, put) = std::thread::scope(|scope| {
            let took = scope.spawn(|| {
                barrier.wait();
                taken(&a, raced, now)
            });
            let put = scope.spawn(|| {
                barrier.wait();
                s(&b)
                    .console_put_login(&login(n(4), c, now), &LIMITS, now)
                    .unwrap()
            });
            (took.join().unwrap(), put.join().unwrap())
        });
        let what = format!("{name}, round {round}: took {took}, {put:?}");
        let want = if already == 2 && took {
            LoginPut::Full
        } else {
            kept(1)
        };
        assert_eq!(put, want, "{what}");
        let mut held = 0;
        for i in 1..=already + 1 {
            let state = key(0x51, n(i));
            let there = s(&a).console_drop_taken_login(&state).unwrap();
            assert_eq!(there, i <= already || took, "{what}: {i}");
            held += u32::from(there);
        }
        for i in already + 1..=4 {
            held += u32::from(taken(&a, n(i), now));
        }
        assert_eq!(held, 3, "{what}");
    }
}

pub fn a_login_flood_never_displaces_a_taken_sign_in(f: &dyn Factory) {
    let name = f.name();
    // One client at its share, its oldest taken: the taken one counts and stays, so the next one
    // of that client displaces its oldest not taken, and the callback still finishes.
    let db = f.open();
    let a = "198.51.100.7";
    for n in 1..=3 {
        let t = NOW + i64::from(n);
        s(&db)
            .console_put_login(&login(n, a, t), &LIMITS, t)
            .unwrap();
    }
    let first = key(0x51, 1);
    assert!(s(&db)
        .console_take_login(&first, &key(0xb1, 1), &LIMITS, NOW + 4)
        .unwrap()
        .is_some());
    assert_eq!(
        s(&db)
            .console_put_login(&login(4, a, NOW + 5), &LIMITS, NOW + 5)
            .unwrap(),
        kept(1),
        "{name}: the client's taken sign-in did not count toward its share"
    );
    // A fifth: its oldest not taken (3) gives way, never the taken one.
    assert_eq!(
        s(&db)
            .console_put_login(&login(5, a, NOW + 6), &LIMITS, NOW + 6)
            .unwrap(),
        kept(1),
        "{name}"
    );
    assert!(!taken(&db, 2, NOW + 7), "{name}: 2 should have given way");
    assert!(!taken(&db, 3, NOW + 7), "{name}: 3 should have given way");
    assert!(
        still_taken(&db, &first, 1, NOW + 7),
        "{name}: the client's own put displaced its taken sign-in"
    );

    // A full table with taken sign-ins: a flood from new clients displaces the others only.
    let db = f.open();
    let mut held = Vec::new();
    for n in 1..=8u32 {
        let t = NOW + i64::from(n);
        let c = format!("192.0.2.{}", n % 3);
        s(&db)
            .console_put_login(&login(n, &c, t), &LIMITS, t)
            .unwrap();
        if n <= 3 {
            assert!(s(&db)
                .console_take_login(&key(0x51, n), &key(0xb1, n), &LIMITS, t)
                .unwrap()
                .is_some());
            held.push(key(0x51, n));
        }
    }
    for n in 20..40u32 {
        let t = NOW + i64::from(n);
        assert_eq!(
            s(&db)
                .console_put_login(&login(n, &format!("203.0.113.{n}"), t), &LIMITS, t)
                .unwrap(),
            kept(1),
            "{name}: sign-in {n}"
        );
    }
    for (i, state) in held.iter().enumerate() {
        let n = 50 + u32::try_from(i).unwrap();
        assert!(
            still_taken(&db, state, n, NOW + 41),
            "{name}: a flood displaced a taken sign-in"
        );
    }

    // Only taken sign-ins left at the cap: the new one is refused, nothing changes.
    let db = f.open();
    let mut held = Vec::new();
    for n in 1..=8u32 {
        let t = NOW + i64::from(n);
        s(&db)
            .console_put_login(&login(n, &format!("192.0.2.{n}"), t), &LIMITS, t)
            .unwrap();
        assert!(s(&db)
            .console_take_login(&key(0x51, n), &key(0xb1, n), &LIMITS, t)
            .unwrap()
            .is_some());
        held.push(key(0x51, n));
    }
    assert_eq!(
        s(&db)
            .console_put_login(&login(9, "203.0.113.9", NOW + 9), &LIMITS, NOW + 9)
            .unwrap(),
        LoginPut::Full,
        "{name}"
    );
    assert!(
        !taken(&db, 9, NOW + 10),
        "{name}: the refused sign-in was kept"
    );
    // They still end: past their end they are dropped, and a new sign-in is kept.
    let later = NOW + 1 + 600;
    assert_eq!(
        s(&db)
            .console_put_login(&login(10, "203.0.113.10", later), &LIMITS, later)
            .unwrap(),
        kept(0),
        "{name}: the first taken sign-in ended and made room"
    );
    for (i, state) in held.iter().enumerate().skip(1) {
        let n = 60 + u32::try_from(i).unwrap();
        assert!(
            still_taken(&db, state, n, later),
            "{name}: taken sign-in {i}"
        );
    }

    // The address key of a taken sign-in is not an address.
    for client in [
        TAKEN_CLIENT.to_owned(),
        attenuo_audit::taken_client("192.0.2.1"),
    ] {
        assert!(
            s(&db)
                .console_put_login(&login(11, &client, NOW), &LIMITS, NOW)
                .is_err(),
            "{name}: {client}"
        );
    }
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

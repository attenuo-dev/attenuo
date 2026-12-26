//! What the look-up of a console session costs a SQLite file: an id that no session has, and a
//! session whose last use is recent, take one read and no lock for writing. Another connection
//! holds that lock meanwhile, and the look-up answers all the same.

mod common;

use std::time::Duration;

use attenuo_audit::{
    ConsoleLimits, ConsoleLogin, ConsoleSession, ConsoleSessionStore, SessionPut, SqliteLeaseStore,
};

const NOW: i64 = 1_800_000_000;

const LIMITS: ConsoleLimits = ConsoleLimits {
    idle_seconds: 900,
    touch_every_seconds: 60,
    clock_step_seconds: 60,
    max_sessions: 20,
    max_sessions_per_subject: 10,
    max_pending_logins: 20,
    max_pending_logins_per_client: 20,
};

fn session(id: u8) -> ConsoleSession {
    ConsoleSession {
        id_sha256: [id; 32],
        issuer: "https://idp.example".into(),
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
        external_id: None,
        client_id: Some("attenuo-console".into()),
    }
}

fn sign_in(store: &SqliteLeaseStore, id: u8) {
    let login = ConsoleLogin {
        state_sha256: [id; 32],
        binding_sha256: [id; 32],
        client: "192.0.2.1".into(),
        created_at: NOW,
        expires_at: NOW + 600,
    };
    store.console_put_login(&login, &LIMITS, NOW).unwrap();
    store
        .console_take_login(&login.state_sha256, &login.binding_sha256, &LIMITS, NOW)
        .unwrap()
        .unwrap();
    let put = store
        .console_finish_sign_in(&login.state_sha256, &session(id), None, &LIMITS, NOW)
        .unwrap();
    assert_eq!(put, SessionPut::Created { ended: 0 });
}

#[test]
fn a_look_up_that_has_nothing_to_write_does_not_wait_for_a_writer() {
    common::hang_watchdog::hang_watchdog();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("attenuo.sqlite");
    let store = SqliteLeaseStore::open(&path).unwrap();
    sign_in(&store, 1);
    sign_in(&store, 2);
    let touch = |id: u8, now| store.console_touch_session(&[id; 32], &LIMITS, now);

    let writer = rusqlite::Connection::open(&path).unwrap();
    writer.busy_timeout(Duration::from_secs(5)).unwrap();
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert_eq!(touch(7, NOW).unwrap(), None, "no such session");
    assert_eq!(touch(1, NOW + 59).unwrap(), Some(session(1)));
    assert_eq!(
        store.console_peek_session(&[7; 32], &LIMITS, NOW).unwrap(),
        None
    );

    // The last use of a session is written once a minute, and an ended session is deleted:
    // both need the lock, and are done once it is free.
    std::thread::scope(|scope| {
        let due = scope.spawn(|| touch(1, NOW + 60).unwrap());
        let ended = scope.spawn(|| touch(2, NOW + 900).unwrap());
        std::thread::sleep(Duration::from_millis(300));
        assert!(!due.is_finished() && !ended.is_finished());
        writer.execute_batch("COMMIT").unwrap();
        assert_eq!(due.join().unwrap().unwrap().last_seen, NOW + 60);
        assert_eq!(ended.join().unwrap(), None);
    });
    assert!(
        !store.console_delete_session(&[2; 32]).unwrap(),
        "the ended session was deleted"
    );
    // Within the next minute there is nothing to write again.
    writer.execute_batch("BEGIN IMMEDIATE").unwrap();
    assert_eq!(touch(1, NOW + 119).unwrap().unwrap().last_seen, NOW + 60);
    writer.execute_batch("COMMIT").unwrap();
}

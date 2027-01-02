//! The place the sign-ins were written in ([`PostgresLeaseStore::end_restored_sign_ins`]),
//! against a real server and as the runtime login, whom row-level security holds: each way the
//! place can differ ends the sign-ins of every tenant, once, and the same place ends none.
//!
//! A new timeline is played here: the lease is told that its last connection was on another one.
//! `postgres_standby.rs` promotes a real standby.

use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::{Duration, Instant};

use attenuo_audit::postgres::{lead_for_tests, SignInsAtTakeover};
use attenuo_audit::{
    AuditError, Fence, LeaderConfig, LeaderLease, PostgresConfig, PostgresLeaseStore,
    ReplicationMode, SignInsEndedFor, SIGN_INS_PLACE_KEY,
};

use crate::audit::now;
use crate::common::connections::insert_sql;
use crate::privileges::TestLogin;
use crate::tenant_chain::ready;
use crate::user_connections::with_database;
use crate::{fresh, sqlstate, Schema};

const WITHIN: Duration = Duration::from_secs(30);

/// Run `sql` as the owner of the schema, whoever leads.
fn sql(schema: &Schema, sql: &str) -> Result<(), AuditError> {
    schema.dropper.execute_batch(sql)
}

fn text(schema: &Schema, query: &str) -> String {
    schema.admin.with_raw_tx(|tx| tx.value_text(query)).unwrap()
}

fn rows(schema: &Schema) -> String {
    text(schema, "SELECT count(*)::text FROM user_connections")
}

/// The mark as it is stored, or nothing.
fn mark(schema: &Schema) -> String {
    text(
        schema,
        &format!(
            "SELECT coalesce((SELECT value FROM audit_meta WHERE key = '{SIGN_INS_PLACE_KEY}'), '')"
        ),
    )
}

/// Three sign-ins of three tenants, one of whom needs a new one. None of these tenants has keys
/// or a directory.
fn sign_in(schema: &Schema) {
    for (tenant, id) in [("'acme'", 1), ("'default'", 2), ("'zeta'", 3)] {
        let id = format!("'{id:032}'");
        sql(schema, &insert_sql(&[("tenant", tenant), ("id", &id)])).unwrap();
    }
    sql(
        schema,
        "UPDATE user_connections SET credential = NULL, state = 'sign_in_needed', \
         version = version + 1 WHERE tenant = 'zeta'",
    )
    .unwrap();
}

/// Change the mark by `set`, a `jsonb` expression of the mark `v`.
fn change(schema: &Schema, set: &str) {
    sql(
        schema,
        &format!(
            "UPDATE audit_meta SET value = (SELECT ({set})::text FROM (SELECT value::jsonb) m(v)) \
             WHERE key = '{SIGN_INS_PLACE_KEY}'"
        ),
    )
    .unwrap();
}

/// The store of the runtime login, with the replication mode `mode`, or with none set.
fn open(
    login: &TestLogin<'_>,
    fence: &Fence,
    mode: impl Into<Option<ReplicationMode>>,
) -> PostgresLeaseStore {
    let mut config = login.config.clone();
    config.replication = mode.into();
    PostgresLeaseStore::open(&config, fence).unwrap()
}

fn take_over(store: &PostgresLeaseStore) -> SignInsAtTakeover {
    store.end_restored_sign_ins(now(), true, WITHIN).unwrap()
}

/// The first takeover of a store writes the mark and has nothing to say. In the same place
/// nothing ends, whoever asks. Every other place ends the sign-ins of every tenant, says so until
/// the record is written, and is the same place from then on.
#[test]
fn another_place_ends_the_sign_ins_of_every_tenant_once() {
    let Some(schema) = ready("another_place_ends_the_sign_ins_of_every_tenant_once") else {
        return;
    };
    let login = TestLogin::new(&schema, "IN ROLE attenuo_runtime", &[]);
    let store = open(&login, &schema.fence, ReplicationMode::Storage);
    let first = take_over(&store);
    assert_eq!((first.ended, first.ended_now), (None, false));
    assert!(first.mark_kept && first.timeline_known);
    let here = mark(&schema);
    assert!(here.starts_with(r#"{"cluster":""#), "{here}");
    assert!(!here.contains("ended"), "{here}");

    sign_in(&schema);
    assert_eq!(take_over(&store).ended, None);
    assert_eq!((rows(&schema), mark(&schema)), ("3".into(), here.clone()));

    use SignInsEndedFor::{Cluster, Database, NoMark, Table, Timeline};
    for (set, why) in [
        (r#"v || '{"cluster":"1"}'"#, Cluster),
        (r#"v || '{"database":1}'"#, Database),
        (r#"v || '{"table":1}'"#, Table),
        (r#"v || '{"timeline":4000000}'"#, Timeline),
        (r#"v || '{"timeline":null}'"#, Timeline),
        (r#"v - 'cluster'"#, NoMark),
        (r#"'"x"'::jsonb"#, NoMark),
    ] {
        sql(&schema, "DELETE FROM user_connections").unwrap();
        sign_in(&schema);
        change(&schema, set);
        let got = take_over(&store);
        let ended = got.ended.clone().unwrap();
        assert!(got.ended_now, "{set}");
        assert_eq!((ended.user_connections, ended.why), (3, why), "{set}");
        assert_eq!(rows(&schema), "0", "{set}");
        // Until the record is written the next node is told of it, and ends nothing.
        sign_in(&schema);
        let again = take_over(&store);
        assert_eq!((again.ended, again.ended_now), (Some(ended), false));
        store.forget_ended_sign_ins().unwrap();
        assert_eq!(take_over(&store).ended, None, "{set}");
        assert_eq!((rows(&schema), mark(&schema)), ("3".into(), here.clone()));
    }

    // No mark at all, as in a dump from a build that wrote none.
    sql(
        &schema,
        &format!(
            "ALTER TABLE audit_meta DISABLE TRIGGER USER; \
             DELETE FROM audit_meta WHERE key = '{SIGN_INS_PLACE_KEY}'; \
             ALTER TABLE audit_meta ENABLE TRIGGER USER"
        ),
    )
    .unwrap();
    let ended = take_over(&store).ended.unwrap();
    assert_eq!((ended.user_connections, ended.why), (3, NoMark));
    assert_eq!(rows(&schema), "0");

    // Another place with no sign-in: the mark moves and there is nothing to record.
    store.forget_ended_sign_ins().unwrap();
    change(&schema, r#"v || '{"table":1}'"#);
    let got = take_over(&store);
    assert_eq!((got.ended, got.ended_now), (None, false));
    assert_eq!(mark(&schema), here);
}

/// A real copy of a database next to the first, by `CREATE DATABASE ... TEMPLATE`: the same
/// server and the same object ids, and another database.
#[test]
fn a_copy_of_the_database_has_no_sign_in_after_its_first_takeover() {
    let Some(schema) = ready("a_copy_of_the_database_has_no_sign_in_after_its_first_takeover")
    else {
        return;
    };
    let (first, copy) = (fresh("pgplace"), fresh("pgplace"));
    let batch = |sql: &str| schema.dropper.execute_batch(sql);
    batch(&format!("CREATE DATABASE {first} TEMPLATE template0")).unwrap();
    let at = |name: &str| {
        let mut config = schema.config.clone();
        config.url = with_database(&config.url, name);
        config.replication = Some(ReplicationMode::Storage);
        config
    };
    let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        {
            PostgresLeaseStore::migrate(&at(&first)).unwrap();
            let fence = lead_for_tests(&at(&first)).unwrap();
            let store = PostgresLeaseStore::open(&at(&first), &fence).unwrap();
            take_over(&store);
            let row = insert_sql(&[]);
            store.with_write_tx(|_, tx| tx.batch(&row)).unwrap();
            store
                .execute_batch("UPDATE cluster_lease SET lease_until = '-infinity'")
                .unwrap();
        }
        // The connections of the handles end a moment after the handles do.
        let deadline = Instant::now() + WITHIN;
        while let Err(e) = batch(&format!("CREATE DATABASE {copy} TEMPLATE {first}")) {
            assert_eq!(sqlstate(&e).as_deref(), Some("55006"), "{e}");
            assert!(Instant::now() < deadline, "{e}");
        }
        for (name, want) in [
            (&first, None),
            (&copy, Some((1, SignInsEndedFor::Database))),
        ] {
            let fence = lead_for_tests(&at(name)).unwrap();
            let store = PostgresLeaseStore::open(&at(name), &fence).unwrap();
            let ended = take_over(&store).ended;
            assert_eq!(ended.map(|e| (e.user_connections, e.why)), want, "{name}");
        }
    }));
    for name in [&copy, &first] {
        batch(&format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)")).unwrap();
    }
    if let Err(e) = ran {
        std::panic::resume_unwind(e);
    }
}

/// What an earlier call ended and nobody recorded is in the record of the next one too.
#[test]
fn two_ends_with_one_record_are_counted_together() {
    let Some(schema) = ready("two_ends_with_one_record_are_counted_together") else {
        return;
    };
    sign_in(&schema);
    assert!(take_over(&schema.admin).ended_now);
    sign_in(&schema);
    change(&schema, r#"v || '{"database":1}'"#);
    let ended = take_over(&schema.admin).ended.unwrap();
    assert_eq!(
        (ended.user_connections, ended.why),
        (6, SignInsEndedFor::Database)
    );
}

/// The rows and the mark go in one transaction: when the rows of the last tenant cannot be
/// deleted, those of the others are there as before, and so is the old mark. The same when the
/// time is over, or the node does not lead any more.
#[test]
fn an_end_that_fails_changes_nothing() {
    let Some(schema) = ready("an_end_that_fails_changes_nothing") else {
        return;
    };
    let login = TestLogin::new(&schema, "IN ROLE attenuo_runtime", &[]);
    // Longer than the store's own statement timeout, which is not the one that counts here.
    let store = open(&login, &schema.fence, ReplicationMode::Storage);
    let idle = open(&login, &Fence::new(), ReplicationMode::Storage);
    // Opened now, as a handle is refused on a schema that has the trigger below.
    let other = open(&login, &schema.fence, ReplicationMode::Storage);
    take_over(&store);
    sign_in(&schema);
    change(&schema, r#"v || '{"table":1}'"#);
    let before = mark(&schema);
    sql(
        &schema,
        "CREATE FUNCTION stop() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
             IF OLD.tenant = 'zeta' THEN RAISE EXCEPTION 'not this one'; END IF;
             RETURN OLD; END $$;
         CREATE TRIGGER stop BEFORE DELETE ON user_connections FOR EACH ROW \
             EXECUTE FUNCTION stop()",
    )
    .unwrap();
    let err = store
        .end_restored_sign_ins(now(), true, WITHIN)
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("P0001"), "{err}");
    assert_eq!((rows(&schema), mark(&schema)), ("3".into(), before.clone()));

    sql(
        &schema,
        "CREATE OR REPLACE FUNCTION stop() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
             PERFORM pg_sleep(0.3); RETURN OLD; END $$",
    )
    .unwrap();
    store.set_transaction_timeouts(Some((Duration::from_secs(5), Duration::from_millis(100))));
    let short = Duration::from_millis(500);
    store.end_restored_sign_ins(now(), true, short).unwrap_err();
    assert_eq!((rows(&schema), mark(&schema)), ("3".into(), before));
    other.set_transaction_timeouts(Some((Duration::from_secs(5), Duration::from_millis(100))));
    assert!(take_over(&other).ended_now);
    assert_eq!(rows(&schema), "0");

    let err = idle.end_restored_sign_ins(now(), true, WITHIN).unwrap_err();
    assert!(matches!(err, AuditError::LeaderFenced { .. }), "{err}");
}

/// A login that may not read the system identifier: an error that names the grant where sign-ins
/// are in use, and else the sign-ins end at each takeover and no mark is written. One that may
/// not read the timeline has a mark without it.
#[test]
fn a_login_that_may_not_read_the_place() {
    let Some(schema) = ready("a_login_that_may_not_read_the_place") else {
        return;
    };
    let login = TestLogin::new(&schema, "IN ROLE attenuo_runtime", &[]);
    let store = open(&login, &schema.fence, ReplicationMode::Storage);
    store.withhold_from_place_for_tests(true, false);
    sign_in(&schema);
    let err = store
        .end_restored_sign_ins(now(), true, WITHIN)
        .unwrap_err();
    assert!(err.to_string().contains("GRANT EXECUTE"), "{err}");
    assert_eq!(rows(&schema), "3");
    for _ in 0..2 {
        let got = store.end_restored_sign_ins(now(), false, WITHIN).unwrap();
        let ended = got.ended.unwrap();
        assert_eq!(
            (ended.user_connections, ended.why, got.mark_kept),
            (3, SignInsEndedFor::Unreadable, false)
        );
        assert_eq!((rows(&schema), mark(&schema)), ("0".into(), String::new()));
        sign_in(&schema);
    }
    store.withhold_from_place_for_tests(false, true);
    let got = take_over(&store);
    assert!(got.ended_now && !got.timeline_known && got.mark_kept);
    assert!(mark(&schema).contains(r#""timeline":null"#));
    store.forget_ended_sign_ins().unwrap();
    sign_in(&schema);
    assert_eq!(take_over(&store).ended, None);
    assert_eq!(rows(&schema), "3");
}

/// A lease of a node on `config`, which took the lead.
fn lease(config: &PostgresConfig) -> LeaderLease {
    let mut lease = LeaderLease::new(config, LeaderConfig::new("a")).unwrap();
    lease.set_reconnect_check(Box::new(|| Ok(())));
    lease
}

/// On a new timeline the sign-ins stay for a node that saw the one of the mark and whose check
/// passed on the new one, with a mode that loses no commit. A node that did not see it ends them,
/// and so does `async_accepted`, or no mode at all. So does an earlier timeline, which no failover
/// gives: the database is an older one.
#[test]
fn a_new_timeline_keeps_the_sign_ins_for_a_node_that_saw_the_old_one() {
    let Some(schema) = ready("a_new_timeline_keeps_the_sign_ins_for_a_node_that_saw_the_old_one")
    else {
        return;
    };
    let login = TestLogin::new(&schema, "IN ROLE attenuo_runtime", &[]);
    use ReplicationMode::{AsyncAccepted, Storage};
    for (mode, was, saw, stay) in [
        (Some(Storage), 0, true, true),
        (Some(Storage), 0, false, false),
        (Some(AsyncAccepted), 0, true, false),
        (None, 0, true, false),
        (Some(Storage), 4_000_000, true, false),
    ] {
        let case = format!("{mode:?} {was} {saw}");
        sql(
            &schema,
            "DELETE FROM user_connections; \
             UPDATE cluster_lease SET lease_until = '-infinity'",
        )
        .unwrap();
        let mut lease = lease(&login.config);
        lease.tick().unwrap();
        let store = open(&login, &lease.fence(), mode);
        take_over(&store);
        store.forget_ended_sign_ins().unwrap();
        let here = mark(&schema);
        sign_in(&schema);
        change(&schema, &format!(r#"v || '{{"timeline":{was}}}'"#));
        if saw {
            lease.reconnect_from_timeline_for_tests(Some(was));
            lease.tick().unwrap();
        }
        let got = take_over(&store);
        assert_eq!(got.ended_now, !stay, "{case}");
        assert_eq!(rows(&schema), if stay { "3" } else { "0" }, "{case}");
        store.forget_ended_sign_ins().unwrap();
        assert_eq!(mark(&schema), here, "{case}");
    }
}

/// A write of an earlier term that is at its commit when the next leader looks: the end waits for
/// it, and takes its row too.
#[test]
fn a_write_at_its_commit_is_ended_too() {
    let Some(schema) = ready("a_write_at_its_commit_is_ended_too") else {
        return;
    };
    let login = TestLogin::new(&schema, "IN ROLE attenuo_runtime", &[]);
    let store = open(&login, &schema.fence, ReplicationMode::Storage);
    take_over(&store);
    sign_in(&schema);
    change(&schema, r#"v || '{"table":1}'"#);
    let late = PostgresLeaseStore::open(&schema.config, &schema.fence).unwrap();
    let row = insert_sql(&[("tenant", "'beta'"), ("id", "repeat('b', 32)")]);
    let (at_commit, reached) = std::sync::mpsc::channel();
    let looked = AtomicBool::new(false);
    std::thread::scope(|s| {
        let (schema, looked) = (&schema, &looked);
        s.spawn(move || {
            // Commits once the end waits for it, or once the end is over and did not wait.
            let waits = "SELECT count(*)::text FROM pg_locks WHERE NOT granted \
                         AND relation = 'user_connections'::regclass";
            let (waiting, row) = (|| text(schema, waits) != "0", row);
            late.with_write_tx(|_, tx| {
                tx.batch(&row)?;
                at_commit.send(()).unwrap();
                let deadline = Instant::now() + WITHIN;
                while !waiting() && !looked.load(SeqCst) {
                    assert!(
                        Instant::now() < deadline,
                        "the end neither waits nor is over"
                    );
                }
                Ok(())
            })
            .unwrap();
        });
        reached.recv_timeout(WITHIN).unwrap();
        let ended = store.end_restored_sign_ins(now(), true, WITHIN);
        looked.store(true, SeqCst);
        assert_eq!(ended.unwrap().ended.unwrap().user_connections, 4);
    });
    assert_eq!(rows(&schema), "0");
}

/// Only an answer that the server does not give the system identifier to this login is one. With
/// any other error nothing is known of the place, so nothing ends and the error is told.
#[test]
fn only_a_refusal_of_the_server_makes_the_place_unreadable() {
    let Some(schema) = ready("only_a_refusal_of_the_server_makes_the_place_unreadable") else {
        return;
    };
    let login = TestLogin::new(&schema, "IN ROLE attenuo_runtime", &[]);
    let store = open(&login, &schema.fence, ReplicationMode::Storage);
    sql(
        &schema,
        "CREATE FUNCTION fault(code TEXT) RETURNS TEXT LANGUAGE plpgsql AS $$ BEGIN \
             RAISE EXCEPTION 'test' USING ERRCODE = code; END $$; \
         GRANT EXECUTE ON FUNCTION fault(TEXT) TO PUBLIC",
    )
    .unwrap();
    sign_in(&schema);
    for (ask, code) in [
        ("SELECT fault('53100')", "53100"),
        ("SELECT fault('57014')", "57014"),
        ("SELECT fault('58030')", "58030"),
    ] {
        store.ask_system_identifier_for_tests(ask);
        let err = store
            .end_restored_sign_ins(now(), false, WITHIN)
            .unwrap_err();
        assert_eq!(sqlstate(&err).as_deref(), Some(code), "{err}");
        assert_eq!((rows(&schema), mark(&schema)), ("3".into(), String::new()));
    }
    for ask in ["SELECT fault('42501')", "SELECT fault('0A000')"] {
        store.ask_system_identifier_for_tests(ask);
        let got = store.end_restored_sign_ins(now(), false, WITHIN).unwrap();
        assert_eq!(got.ended.unwrap().why, SignInsEndedFor::Unreadable, "{ask}");
        sign_in(&schema);
    }
}

/// A mark whose number of earlier ends cannot be counted up any more, which no server writes: the
/// sign-ins end all the same.
#[test]
fn a_number_that_is_full_stops_no_end() {
    let Some(schema) = ready("a_number_that_is_full_stops_no_end") else {
        return;
    };
    take_over(&schema.admin);
    sign_in(&schema);
    change(
        &schema,
        r#"v || '{"table":1,"ended":{"at":"x","user_connections":18446744073709551615,"why":"table"}}'"#,
    );
    let ended = take_over(&schema.admin).ended.unwrap();
    assert_eq!(ended.user_connections, u64::MAX);
    assert_eq!(rows(&schema), "0");
}

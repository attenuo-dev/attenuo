//! What a takeover on Postgres does with the users' sign-ins at tools that were written in another
//! database: they go before the node serves, and one record says so. The comparison itself is
//! tested in `attenuo-audit` (`tests/postgres/restored.rs`), with a real standby too.
//!
//! The database comes from `ATTENUO_TEST_POSTGRES_URL`, as for `tenancy/cluster_tests.rs`.
#![cfg(feature = "postgres")]

use std::sync::Arc;
use std::time::Duration;

use attenuo_audit::{EndedSignIns, FenceScope, LeaderConfig, SignInsEndedFor, SIGN_INS_PLACE_KEY};
use attenuo_core::ToolCall;
use serde_json::json;

use super::{end_sign_ins_within, write_owed_record};
use super::{sign_ins_not_ended, sign_ins_record, tell_ended_sign_ins};
use super::{RESTORE_SUBJECT, RESTORE_TOOL, SIGN_INS_ENDED};
use crate::cluster::Role;
use crate::config::Config;
use crate::tenancy::cluster_tests::{refuse, unrefuse, Db, Node};
use crate::tenancy::platform::platform_tests::logged;
use crate::AppState;

/// A node with tenancy off, that may have users' sign-ins (`connect`) or not. With `withheld` its
/// login may not read the system identifier.
async fn node(db: &Db, connect: bool, withheld: bool) -> Node {
    let mut cfg = Config::load(&db.dir.path().join("attenuo.toml")).unwrap();
    if connect {
        cfg = cfg.accepting_user_connections_for_tests();
    }
    let mut leader = LeaderConfig::new("a");
    leader.ttl = std::time::Duration::from_secs(30);
    let pg = db.runtime_config();
    let clock = attenuo_core::clock::system_clock();
    let state = tokio::task::spawn_blocking(move || {
        AppState::from_config_on_postgres(&cfg, clock, &pg, leader).map(Arc::new)
    });
    let state = state.await.unwrap().expect("a node on Postgres");
    let cluster = state.leadership.cluster_store().unwrap();
    cluster.withhold_from_place_for_tests(withheld, false);
    crate::takeover::install(&state);
    Node { state: Some(state) }
}

/// The node takes the lead and serves.
async fn leads(node: &Node) {
    assert!(matches!(node.tick().await, Role::Leader { .. }));
    assert!(node.ready().await.is_some(), "{:?}", failures(node));
}

/// A node starts, leads and serves, and stops again.
async fn one_leader(db: &Db) {
    leads(&node(db, true, false).await).await;
}

fn failures(node: &Node) -> Vec<String> {
    node.state().leadership.takeover_failures()
}

fn sql(db: &Db, sql: &str) {
    db.admin.execute_batch(sql).unwrap();
}

fn count(db: &Db, from: &str) -> i64 {
    let count = format!("SELECT count(*) FROM {from}");
    db.admin.with_raw_tx(|tx| tx.value_i64(&count)).unwrap()
}

/// One sign-in of each of two tenants.
fn sign_in(db: &Db) {
    for (tenant, n) in [("default", 1), ("acme", 2)] {
        sql(
            db,
            &format!(
                "INSERT INTO user_connections (tenant, id, provider, user_tag, user_info, \
                 credential, state, version, created_at, updated_at) VALUES ('{tenant}', \
                 '{n:032}', 'github', 't1:{n:032}', '{{\"ct\":\"AA\"}}', '{{\"ct\":\"AB\"}}', \
                 'connected', 1, '2026-12-10T00:00:00Z', '2026-12-10T00:00:00Z')"
            ),
        );
    }
}

/// From now on the store says that the sign-ins were written in another database.
fn elsewhere(db: &Db) {
    sql(
        db,
        &format!(
            "UPDATE audit_meta SET value = (value::jsonb || '{{\"database\":1}}')::text \
             WHERE key = '{SIGN_INS_PLACE_KEY}'"
        ),
    );
}

/// The records of a restore in the chain of `table`.
fn records(db: &Db, table: &str) -> i64 {
    count(
        db,
        &format!(
            "{table} WHERE tool = '{RESTORE_TOOL}' AND reason = '{SIGN_INS_ENDED}' AND \
             originating_subject = '{RESTORE_SUBJECT}'"
        ),
    )
}

/// Each leader in the same database keeps the sign-ins and says nothing. In another one the first
/// takeover deletes those of every tenant and writes one record. A record that cannot be written
/// stops no node, and the next takeover writes it and deletes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_in_another_database_ends_the_sign_ins_with_one_record() {
    let Some(db) = Db::new("a_takeover_in_another_database_ends_the_sign_ins").await else {
        return;
    };
    one_leader(&db).await;
    sign_in(&db);
    one_leader(&db).await;
    assert_eq!(
        (count(&db, "user_connections"), records(&db, "audit")),
        (2, 0)
    );

    elsewhere(&db);
    one_leader(&db).await;
    assert_eq!(
        (count(&db, "user_connections"), records(&db, "audit")),
        (0, 1)
    );
    let owed = format!("audit_meta WHERE key = '{SIGN_INS_PLACE_KEY}' AND value LIKE '%ended%'");
    assert_eq!(count(&db, &owed), 0);
    sign_in(&db);
    one_leader(&db).await;
    assert_eq!(
        (count(&db, "user_connections"), records(&db, "audit")),
        (2, 1)
    );

    elsewhere(&db);
    // The trigger comes after the node started, as a start is refused on a schema that has it.
    let a = node(&db, true, false).await;
    refuse(&db, "audit", &format!("NEW.tool = '{RESTORE_TOOL}'"));
    leads(&a).await;
    drop(a);
    assert_eq!(
        (count(&db, "user_connections"), records(&db, "audit")),
        (0, 1)
    );
    assert_eq!(count(&db, &owed), 1);
    unrefuse(&db, "audit");
    sign_in(&db);
    one_leader(&db).await;
    assert_eq!(
        (count(&db, "user_connections"), records(&db, "audit")),
        (2, 2)
    );
    assert_eq!(count(&db, &owed), 0);
}

/// With tenancy on the record is the platform's, also when the tenant of a sign-in is not there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_tenancy_on_the_record_is_in_the_platform_chain() {
    let Some(db) = Db::new("with_tenancy_on_the_record_is_in_the_platform_chain").await else {
        return;
    };
    leads(&db.node_with_key_files("a").await).await;
    sign_in(&db);
    elsewhere(&db);
    leads(&db.node_with_key_files("b").await).await;
    assert_eq!(count(&db, "user_connections"), 0);
    assert_eq!(records(&db, "tenant_audit"), 1);
    assert_eq!(
        count(
            &db,
            &format!("tenant_audit WHERE tool = '{RESTORE_TOOL}' AND tenant = 'platform'")
        ),
        1
    );
    assert_eq!(records(&db, "audit"), 0);
}

/// A server with users' sign-ins whose login may not read the system identifier does not lead,
/// and says which grant it needs. One without them leads, and no sign-in is left.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_login_that_may_not_read_the_place_leads_only_without_sign_ins() {
    let Some(db) = Db::new("a_login_that_may_not_read_the_place").await else {
        return;
    };
    sign_in(&db);
    let a = node(&db, true, true).await;
    assert!(matches!(a.tick().await, Role::Leader { .. }));
    assert_eq!(a.ready().await, None);
    a.refused_to_lead_for("GRANT EXECUTE ON FUNCTION pg_catalog.pg_control_system()");
    assert_eq!(
        (count(&db, "user_connections"), records(&db, "audit")),
        (2, 0)
    );
    drop(a);

    leads(&node(&db, false, true).await).await;
    assert_eq!(
        (count(&db, "user_connections"), records(&db, "audit")),
        (0, 1)
    );
}

/// Run `f` as work of the term that the node serves, and catch what it logs.
fn in_term<T>(node: &Node, f: impl FnOnce(&AppState) -> T) -> (T, String) {
    let state = node.state();
    let fence = state.leadership.fence().unwrap();
    let (epoch, term) = fence.admitted().expect("the node serves");
    tokio::task::block_in_place(|| {
        crate::state::on_blocking_thread(|| {
            FenceScope::Term { term, epoch }.run(|| logged(|| f(state)))
        })
    })
}

const ENOUGH: Duration = Duration::from_secs(30);

fn withhold(node: &Node, cluster: bool, timeline: bool) {
    let store = node.state().leadership.cluster_store().unwrap();
    store.withhold_from_place_for_tests(cluster, timeline);
}

/// A login that may not read the timeline leads, and the log names the grants: with users'
/// sign-ins only, as a server without them needs none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_timeline_that_cannot_be_read_is_told_where_sign_ins_are_used() {
    let Some(db) = Db::new("a_timeline_that_cannot_be_read_is_told").await else {
        return;
    };
    for connect in [true, false] {
        let a = node(&db, connect, false).await;
        leads(&a).await;
        for withheld in [false, true] {
            withhold(&a, false, withheld);
            let (found, lines) = in_term(&a, |s| end_sign_ins_within(s, ENOUGH));
            assert!(found.unwrap().is_none());
            let told = lines.contains("pg_catalog.pg_walfile_name(pg_lsn)");
            assert_eq!(told, connect && withheld, "{connect} {withheld}: {lines}");
        }
    }
}

/// Rows that do not go in the time there is: nothing is deleted, and the error names what the
/// operator does. Another fault has no such advice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sign_ins_that_do_not_go_in_time_need_the_operator() {
    let Some(db) = Db::new("sign_ins_that_do_not_go_in_time").await else {
        return;
    };
    let a = node(&db, true, false).await;
    leads(&a).await;
    sign_in(&db);
    elsewhere(&db);
    let on_delete = |does: &str| {
        sql(
            &db,
            &format!(
                "CREATE OR REPLACE FUNCTION on_delete() RETURNS trigger LANGUAGE plpgsql AS $$ \
                 BEGIN {does}; RETURN OLD; END $$; \
                 CREATE OR REPLACE TRIGGER on_delete BEFORE DELETE ON user_connections \
                 FOR EACH ROW EXECUTE FUNCTION on_delete()"
            ),
        );
    };
    on_delete("PERFORM pg_sleep(20)");
    let (late, _) = in_term(&a, |s| end_sign_ins_within(s, Duration::from_millis(500)));
    let late = late.unwrap_err();
    assert!(late.contains("`TRUNCATE user_connections`"), "{late}");
    on_delete("RAISE EXCEPTION 'test: not this one'");
    let (other, _) = in_term(&a, |s| end_sign_ins_within(s, ENOUGH));
    let other = other.unwrap_err();
    assert!(!other.contains("TRUNCATE"), "{other}");
    assert_eq!(count(&db, "user_connections"), 2);
}

/// A record that cannot be written is promised for the next takeover only where the database keeps
/// that it is owed. Where the system identifier cannot be read, the log says that it is lost, with
/// what it would have held.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_that_nothing_remembers_is_not_promised() {
    let Some(db) = Db::new("a_record_that_nothing_remembers").await else {
        return;
    };
    let a = node(&db, false, false).await;
    leads(&a).await;
    refuse(&db, "audit", &format!("NEW.tool = '{RESTORE_TOOL}'"));
    for remembered in [false, true] {
        withhold(&a, !remembered, false);
        sign_in(&db);
        elsewhere(&db);
        let ((), lines) = in_term(&a, |s| {
            let owed = end_sign_ins_within(s, ENOUGH).unwrap().expect("ended");
            write_owed_record(s, &owed);
        });
        let error: Vec<&str> = lines.lines().filter(|l| l.contains("ERROR")).collect();
        assert_eq!(error.len(), 1, "{lines}");
        assert_eq!(
            error[0].contains("the next takeover writes it"),
            remembered,
            "{lines}"
        );
        let lost = error[0].contains("LOST") && error[0].contains("user_connections=2");
        assert_eq!(lost, !remembered, "{lines}");
        assert_eq!(records(&db, "audit"), 0);
    }
}

/// The operator reads what ended, why, and that no lease did; the digest of the record is that of
/// the same numbers. Out of time, the error says what to do.
#[test]
fn the_warning_and_the_record_say_what_ended() {
    let ended = EndedSignIns {
        at: "2027-01-02T12:00:00Z".into(),
        user_connections: 7,
        why: SignInsEndedFor::Timeline,
    };
    for now in [true, false] {
        let ((), lines) = logged(|| tell_ended_sign_ins(&ended, now));
        assert_eq!(lines.lines().count(), 1, "{lines}");
        for part in ["WARN", "user_connections=7", "why=\"timeline\""] {
            assert!(lines.contains(part), "{part}: {lines}");
        }
        assert!(
            lines.to_lowercase().contains("no lease was revoked"),
            "{lines}"
        );
        // The cause is not known: a failover gives the same as a recovery.
        assert!(lines.contains("in another place than the one"), "{lines}");
        assert_eq!(lines.contains("or a failover"), now, "{lines}");
    }
    let at = time::macros::datetime!(2027-01-02 12:00 UTC);
    let record = sign_ins_record(&ended, at);
    let details = json!({
        "ended": {"at": "2027-01-02T12:00:00Z", "user_connections": 7, "why": "timeline"}
    });
    let call = ToolCall::new(record.server.clone(), RESTORE_TOOL, details);
    assert_eq!(record.arguments_digest, call.arguments_digest());

    let error = attenuo_audit::AuditError::Storage("canceled".into());
    for (late, said) in [(true, true), (false, false)] {
        let (text, lines) = logged(|| sign_ins_not_ended(&error, late));
        assert_eq!(text.contains("TRUNCATE user_connections"), said, "{text}");
        assert!(
            text.contains("canceled") && lines.contains("canceled"),
            "{text}"
        );
    }
}

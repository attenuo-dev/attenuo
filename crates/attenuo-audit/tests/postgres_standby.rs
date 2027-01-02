//! Plan PR 8 against a real streaming standby: a standby is never used, several hosts reach
//! the primary with read-write targeting, `[store] replication = "synchronous"` is judged
//! from what the primary really reports, and a commit whose wait for a synchronous standby
//! was cut short (Postgres's own not-replicated warning) is outcome-unknown.
//!
//! These change settings of the whole cluster (`ALTER SYSTEM SET synchronous_standby_names`),
//! so they run only on a cluster made for them, one at a time, in a binary of their own:
//! `ATTENUO_TEST_POSTGRES_URL` is the primary (`postgres://user@host:port/db`, a superuser,
//! the password in `PGPASSWORD`), `ATTENUO_TEST_POSTGRES_STANDBY_URL` a streaming standby of
//! it, and `ATTENUO_TEST_POSTGRES_STANDBY_NAME` its `application_name` (default `s1`).
//! Without the standby URL they print why and pass.
#![cfg(feature = "postgres")]

#[path = "common/mod.rs"]
mod common;

use std::sync::Mutex;
use std::time::{Duration, Instant};

use attenuo_audit::{
    AuditError, AuditLog, AuditSink, Fence, LeaderConfig, LeaderLease, LeaderRole, PasswordSource,
    PostgresAudit, PostgresConfig, PostgresLeaseStore, ReplicationMode,
};

const URL_ENV: &str = "ATTENUO_TEST_POSTGRES_URL";
const STANDBY_ENV: &str = "ATTENUO_TEST_POSTGRES_STANDBY_URL";
const NAME_ENV: &str = "ATTENUO_TEST_POSTGRES_STANDBY_NAME";

/// One test at a time: they change the cluster's settings.
static SERIAL: Mutex<()> = Mutex::new(());

struct Cluster {
    primary: String,
    standby: String,
    name: String,
}

fn cluster(test: &str) -> Option<Cluster> {
    let (Ok(primary), Ok(standby)) = (std::env::var(URL_ENV), std::env::var(STANDBY_ENV)) else {
        eprintln!("{test}: skipped, {URL_ENV} and {STANDBY_ENV} are not both set");
        return None;
    };
    Some(Cluster {
        primary,
        standby,
        name: std::env::var(NAME_ENV).unwrap_or_else(|_| "s1".into()),
    })
}

fn config(url: &str) -> PostgresConfig {
    let mut c = PostgresConfig::new(url);
    if std::env::var_os("PGPASSWORD").is_some() {
        c.password = PasswordSource::Env("PGPASSWORD".into());
    }
    c
}

/// `(user, host, port, db)` of a `postgres://user@host:port/db` URL.
fn parts(url: &str) -> (String, String, String, String) {
    let rest = url.strip_prefix("postgres://").expect("a postgres:// URL");
    let (user, rest) = rest.split_once('@').expect("a user");
    let (hostport, db) = rest.split_once('/').expect("a database");
    let (host, port) = hostport.split_once(':').expect("a port");
    (user.into(), host.into(), port.into(), db.into())
}

/// Run `sql` on `url` as its own statements, outside a transaction (`ALTER SYSTEM` needs it).
fn superuser(url: &str, sql: &str) {
    let (user, host, port, db) = parts(url);
    let password = std::env::var("PGPASSWORD").unwrap_or_default();
    let conn = format!("host={host} port={port} user={user} dbname={db} password={password}");
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let (client, connection) = tokio_postgres::connect(&conn, tokio_postgres::NoTls)
                .await
                .expect("connect as the superuser");
            let task = tokio::spawn(connection);
            // One statement at a time: several in one message are a transaction block.
            for statement in sql.split("; ") {
                client.batch_execute(statement).await.expect("run the SQL");
            }
            drop(client);
            let _ = task.await;
        });
}

/// One text value of `sql` on `url`.
fn value(url: &str, sql: &str) -> Option<String> {
    let (user, host, port, db) = parts(url);
    let password = std::env::var("PGPASSWORD").unwrap_or_default();
    let conn = format!("host={host} port={port} user={user} dbname={db} password={password}");
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let (client, connection) = tokio_postgres::connect(&conn, tokio_postgres::NoTls)
                .await
                .expect("connect as the superuser");
            let task = tokio::spawn(connection);
            let rows = client.query(sql, &[]).await.expect("run the query");
            let v = rows.first().and_then(|r| r.get::<_, Option<String>>(0));
            drop(client);
            let _ = task.await;
            v
        })
}

/// Set `synchronous_standby_names` of the primary and wait until the server uses it.
fn standby_names(url: &str, names: &str) {
    superuser(
        url,
        &format!("ALTER SYSTEM SET synchronous_standby_names = '{names}'; SELECT pg_reload_conf()"),
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    while value(url, "SELECT current_setting('synchronous_standby_names')").as_deref()
        != Some(names)
    {
        assert!(Instant::now() < deadline, "the reload did not take");
        std::thread::yield_now();
    }
}

/// Puts `synchronous_standby_names` back to empty at the end of a test, whatever happened.
struct Reset<'a>(&'a str);

impl Drop for Reset<'_> {
    fn drop(&mut self) {
        superuser(
            self.0,
            "ALTER SYSTEM RESET synchronous_standby_names; SELECT pg_reload_conf()",
        );
    }
}

/// A fresh schema on the primary, and a handle that drops it at the end.
struct Schema {
    config: PostgresConfig,
    admin: PostgresLeaseStore,
}

impl Schema {
    fn new(url: &str, mode: ReplicationMode) -> Self {
        let mut config = config(url);
        config.schema = format!("pgstandby_{}", uuid::Uuid::new_v4().simple());
        config.replication = Some(mode);
        PostgresLeaseStore::migrate(&config).expect("migrate a fresh schema");
        let admin = PostgresLeaseStore::open(&config, &Fence::new()).expect("open it");
        Self { config, admin }
    }

    fn lease(&self) -> LeaderLease {
        let mut c = LeaderConfig::new("a");
        c.ttl = Duration::from_secs(30);
        c.renew_every = Duration::from_secs(1);
        c.margin = Duration::from_secs(1);
        LeaderLease::new(&self.config, c).expect("a lease holder")
    }
}

impl Drop for Schema {
    fn drop(&mut self) {
        let _ = self.admin.execute_batch(&format!(
            "DROP SCHEMA IF EXISTS {} CASCADE",
            self.config.schema
        ));
    }
}

/// A standby is never used: opening a store on it is refused, so is a host list whose first
/// host is the standby. (`target_session_attrs=read-write`, which skips the standby, needs
/// TLS, which this cluster does not have: it is not run here.)
#[test]
fn a_standby_is_never_used() {
    let Some(c) = cluster("a_standby_is_never_used") else {
        return;
    };
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let schema = Schema::new(&c.primary, ReplicationMode::Storage);
    let mut on_standby = config(&c.standby);
    on_standby.schema = schema.config.schema.clone();
    let err =
        PostgresLeaseStore::open(&on_standby, &Fence::new()).expect_err("a store on the standby");
    assert!(err.to_string().contains("standby"), "{err}");
    let (user, phost, pport, db) = parts(&c.primary);
    let (_, shost, sport, _) = parts(&c.standby);
    let hosts = format!("host={shost},{phost} port={sport},{pport} user={user} dbname={db}");
    let mut first_standby = config(&hosts);
    first_standby.schema = schema.config.schema.clone();
    let err = PostgresLeaseStore::open(&first_standby, &Fence::new())
        .expect_err("the standby is the first host");
    assert!(err.to_string().contains("standby"), "{err}");
}

/// `synchronous`: with the standby named and in sync, the lease leads and reports it; when
/// the primary stops naming it, the leader steps down at its next tick.
#[test]
fn the_leader_follows_the_real_synchronous_settings() {
    let Some(c) = cluster("the_leader_follows_the_real_synchronous_settings") else {
        return;
    };
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let schema = Schema::new(&c.primary, ReplicationMode::Synchronous);
    // Dropped before the schema.
    let _reset = Reset(&c.primary);
    let mut lease = schema.lease();
    standby_names(&c.primary, "");
    assert!(matches!(
        lease.tick(),
        Err(AuditError::ReplicationRefused(_))
    ));
    assert!(lease.fence().epoch().is_none());
    standby_names(&c.primary, &c.name);
    let deadline = Instant::now() + Duration::from_secs(30);
    while value(
        &c.primary,
        &format!(
            "SELECT sync_state::text FROM pg_stat_replication WHERE application_name = '{}'",
            c.name
        ),
    )
    .as_deref()
        != Some("sync")
    {
        assert!(Instant::now() < deadline, "the standby never got in sync");
        std::thread::yield_now();
    }
    assert!(matches!(lease.tick(), Ok(LeaderRole::Leader { .. })));
    // A superuser may read the timeline; a promoted standby would be on another one.
    assert!(lease.timeline().is_some_and(|t| t >= 1));
    let report = lease.replication_report().expect("a report").clone();
    assert_eq!(report.synchronous_standby_names, c.name);
    assert!(report.refusal.is_none(), "{report:?}");
    assert!(report.warning.is_none(), "{report:?}");
    assert!(
        report
            .standbys
            .iter()
            .any(|s| s.name == c.name && s.sync_state.as_deref() == Some("sync")),
        "{report:?}"
    );
    standby_names(&c.primary, "");
    assert!(matches!(
        lease.tick(),
        Err(AuditError::ReplicationRefused(_))
    ));
    assert!(
        lease.fence().epoch().is_none(),
        "the leader did not step down"
    );
}

/// A commit that waits for a synchronous standby that never confirms it. Cut short by a
/// cancel (an operator's `pg_cancel_backend`), it comes back with Postgres's own warning
/// ("committed locally, but might not have been replicated"): the log answers
/// outcome-unknown, and the record is in the primary. Cut short by the client's deadline
/// instead (no warning reaches the client), it is outcome-unknown too: the record is not
/// visible yet, and shows up once the wait ends. (`statement_timeout` does not end the wait:
/// Postgres turns it off before the commit.)
#[test]
fn a_commit_the_standby_never_confirmed_is_outcome_unknown() {
    let Some(c) = cluster("a_commit_the_standby_never_confirmed_is_outcome_unknown") else {
        return;
    };
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    standby_names(&c.primary, "");
    let schema = Schema::new(&c.primary, ReplicationMode::Storage);
    // Dropped before the schema: the drop must not wait for a standby.
    let _reset = Reset(&c.primary);
    let mut lease = schema.lease();
    assert!(matches!(lease.tick(), Ok(LeaderRole::Leader { .. })));
    let mut cfg = schema.config.clone();
    cfg.io_timeout = Duration::from_secs(3);
    let log = PostgresAudit::open(&cfg, &lease.fence()).expect("open the log");
    log.append(common::record(0)).expect("a first record");
    let count = || {
        value(
            &c.primary,
            &format!("SELECT count(*)::text FROM {}.audit", schema.config.schema),
        )
    };
    // No standby has this name: each commit waits for it.
    standby_names(&c.primary, "nobody_has_this_name");
    let primary = c.primary.clone();
    let canceller = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let pid = value(
                &primary,
                "SELECT pid::text FROM pg_stat_activity WHERE wait_event = 'SyncRep' LIMIT 1",
            );
            if let Some(pid) = pid {
                superuser(&primary, &format!("SELECT pg_cancel_backend({pid})"));
                return true;
            }
            if Instant::now() > deadline {
                return false;
            }
            std::thread::yield_now();
        }
    });
    match log.append(common::record(1)) {
        Err(AuditError::OutcomeUnknown { found }) => {
            assert!(found, "the record is in the log ({:?} rows)", count());
        }
        other => panic!("a commit not replicated must be outcome-unknown: {other:?}"),
    }
    assert!(
        canceller.join().unwrap(),
        "no commit waited for the standby"
    );
    assert_eq!(count().as_deref(), Some("2"));
    // The client's deadline ends the wait instead: no warning, the outcome is open.
    match log.append(common::record(2)) {
        Err(AuditError::OutcomeUnknown { found }) => assert!(!found, "visible while it waits"),
        other => panic!("a commit cut off by the deadline must be outcome-unknown: {other:?}"),
    }
    assert_eq!(count().as_deref(), Some("2"));
    // The wait ends when the primary stops waiting: the record was committed after all.
    standby_names(&c.primary, "");
    let deadline = Instant::now() + Duration::from_secs(30);
    while count().as_deref() != Some("3") {
        assert!(Instant::now() < deadline, "the waiting commit never ended");
        std::thread::yield_now();
    }
}

// ---------------------------------------------------------------------------------------
// Real failovers (plan PR 10): the primary is killed and the standby promoted with
// `pg_ctl promote`, so the node meets a new timeline, a host that was a standby and is now
// the primary, and, when the standby missed the last commits, a database rolled back. These
// need `ATTENUO_TEST_POSTGRES_CTL`, the control script `scripts/pg-test-cluster.sh` makes
// (stop, kill, start and promote a server, and make the pair again); without it they print
// why and pass. Each test that promotes makes the pair again at its end.
// ---------------------------------------------------------------------------------------

const CTL_ENV: &str = "ATTENUO_TEST_POSTGRES_CTL";

/// The control script, or `None` after saying why the test does not run.
fn ctl_script(test: &str) -> Option<String> {
    let ctl = std::env::var(CTL_ENV).ok();
    if ctl.is_none() {
        eprintln!("{test}: skipped, {CTL_ENV} is not set (scripts/pg-test-cluster.sh)");
    }
    ctl
}

/// Run the control script: `kill primary`, `promote standby`, `rebuild`, ...
fn ctl(script: &str, args: &[&str]) {
    let out = std::process::Command::new(script)
        .args(args)
        .output()
        .expect("run the control script");
    assert!(
        out.status.success(),
        "{script} {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Makes the primary and standby again when dropped (after a promotion left the old primary
/// behind), whatever the test did. Declared first in a test, so it drops last.
struct Rebuild(String);

impl Drop for Rebuild {
    fn drop(&mut self) {
        ctl(&self.0, &["rebuild"]);
    }
}

/// A config with both hosts, the standby first or last, as an HA manager's service list
/// gives them.
fn both_hosts(c: &Cluster, standby_first: bool, extra: &str) -> PostgresConfig {
    let (user, phost, pport, db) = parts(&c.primary);
    let (_, shost, sport, _) = parts(&c.standby);
    let (h, p) = if standby_first {
        (format!("{shost},{phost}"), format!("{sport},{pport}"))
    } else {
        (format!("{phost},{shost}"), format!("{pport},{sport}"))
    };
    config(&format!("host={h} port={p} user={user} dbname={db}{extra}"))
}

/// Wait until the standby has replayed everything the primary wrote so far.
fn caught_up(c: &Cluster) {
    let lsn = value(&c.primary, "SELECT pg_current_wal_lsn()::text").unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let done = value(
            &c.standby,
            &format!("SELECT (pg_last_wal_replay_lsn() >= '{lsn}'::pg_lsn)::text"),
        );
        if done.as_deref() == Some("true") {
            return;
        }
        assert!(Instant::now() < deadline, "the standby did not catch up");
        std::thread::yield_now();
    }
}

/// Stop the standby's stream: it keeps what it has and receives nothing more, as a standby
/// cut off from the primary does.
fn stop_streaming(c: &Cluster) {
    superuser(
        &c.standby,
        "ALTER SYSTEM SET primary_conninfo = ''; SELECT pg_reload_conf()",
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    while value(
        &c.standby,
        "SELECT count(*)::text FROM pg_stat_wal_receiver",
    )
    .as_deref()
        != Some("0")
    {
        assert!(Instant::now() < deadline, "the standby kept streaming");
        std::thread::yield_now();
    }
}

/// Kill the primary (no shutdown, as a crashed machine) and promote the standby.
fn fail_over(script: &str) {
    ctl(script, &["kill", "primary"]);
    ctl(script, &["promote", "standby"]);
}

/// A lease of node `name` on `config`, its reconnect check counting its runs and passing.
fn lease_on(
    config: &PostgresConfig,
    name: &str,
) -> (LeaderLease, std::sync::Arc<std::sync::atomic::AtomicU64>) {
    let mut c = LeaderConfig::new(name);
    c.ttl = Duration::from_secs(30);
    c.renew_every = Duration::from_secs(1);
    c.margin = Duration::from_secs(1);
    let mut lease = LeaderLease::new(config, c).expect("a lease holder");
    let checks = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let counted = std::sync::Arc::clone(&checks);
    lease.set_reconnect_check(Box::new(move || {
        counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }));
    (lease, checks)
}

/// Tick `lease` until `done` holds for the answer, at most 60 s (a tick whose connection
/// broke under it answers an error and opens a new one at the next).
fn tick_until(
    lease: &mut LeaderLease,
    done: impl Fn(&Result<LeaderRole, AuditError>) -> bool,
) -> Result<LeaderRole, AuditError> {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let r = lease.tick();
        if done(&r) {
            return r;
        }
        assert!(
            Instant::now() < deadline,
            "the tick never answered as wanted: {r:?}"
        );
        std::thread::yield_now();
    }
}

fn verified(log: &PostgresAudit) -> attenuo_audit::VerifyReport {
    log.verify_chain().expect("verify the chain")
}

/// A standby promoted with every commit: the node's connections move to it (the standby is
/// listed first, skipped by `target_session_attrs=read-write` while it is one, over TLS with
/// the chain and name verified), the lease sees the new timeline and runs the reconnect
/// check before it uses the new connection, and goes on leading at its epoch; the chain
/// verifies and takes the next entry.
#[test]
fn a_standby_promoted_with_every_commit_takes_over_the_writes() {
    const TEST: &str = "a_standby_promoted_with_every_commit_takes_over_the_writes";
    let (Some(c), Some(script)) = (cluster(TEST), ctl_script(TEST)) else {
        return;
    };
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let _rebuild = Rebuild(script.clone());
    let schema = Schema::new(&c.primary, ReplicationMode::Storage);
    let mut cfg = both_hosts(&c, true, " target_session_attrs=read-write");
    let Ok(ca) = std::env::var("ATTENUO_TEST_POSTGRES_TLS_CA") else {
        eprintln!("{TEST}: skipped, ATTENUO_TEST_POSTGRES_TLS_CA is not set");
        return;
    };
    cfg.tls = attenuo_audit::TlsSetting::VerifyFull {
        ca_file: ca.into(),
        client: None,
    };
    cfg.schema = schema.config.schema.clone();
    cfg.replication = Some(ReplicationMode::Storage);
    let (mut lease, checks) = lease_on(&cfg, "a");
    assert_eq!(lease.tick().unwrap(), LeaderRole::Leader { epoch: 1 });
    let before = lease.timeline().expect("the timeline");
    let log = PostgresAudit::open(&cfg, &lease.fence()).expect("open the log on the primary");
    for i in 0..5 {
        log.append(common::record(i)).unwrap();
    }
    assert_eq!(lease.tick().unwrap(), LeaderRole::Leader { epoch: 1 });
    caught_up(&c);
    fail_over(&script);
    let role = tick_until(&mut lease, |r| r.is_ok()).unwrap();
    assert_eq!(
        role,
        LeaderRole::Leader { epoch: 1 },
        "the node still leads"
    );
    assert!(
        lease.timeline().is_some_and(|t| t > before),
        "the lease did not see the new timeline: {:?}",
        lease.timeline()
    );
    assert!(
        checks.load(std::sync::atomic::Ordering::SeqCst) >= 1,
        "the reconnect check did not run"
    );
    // The pool reaches the promoted standby too: the log takes the next entry there.
    let deadline = Instant::now() + Duration::from_secs(30);
    while log.append(common::record(5)).is_err() {
        assert!(
            Instant::now() < deadline,
            "the log never reached the new primary"
        );
    }
    let report = verified(&log);
    assert!(report.ok, "{report:?}");
    assert!(report.entries >= 6, "{report:?}");
}

/// One sign-in, written by a node that leads, and then the promotion of a standby that has it.
/// The node's own lease (`live`), or that of a new process, leads there and looks at the place
/// of the sign-ins. The number that is left, and what the look found.
fn sign_ins_after_a_failover(
    test: &str,
    mode: ReplicationMode,
    live: bool,
) -> Option<(String, attenuo_audit::SignInsAtTakeover)> {
    let (c, script) = (cluster(test)?, ctl_script(test)?);
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let _rebuild = Rebuild(script.clone());
    let schema = Schema::new(&c.primary, mode);
    let mut cfg = both_hosts(&c, false, "");
    cfg.schema = schema.config.schema.clone();
    cfg.replication = Some(mode);
    let within = Duration::from_secs(30);
    let look = |store: &PostgresLeaseStore| {
        let deadline = Instant::now() + within;
        loop {
            // A pooled connection that the failover broke, or a timeline not checked yet.
            match store.end_restored_sign_ins(common::t0(), true, within) {
                Ok(found) => return found,
                Err(e) => assert!(Instant::now() < deadline, "{e}"),
            }
        }
    };
    let (mut lease, _) = lease_on(&cfg, "a");
    let fence = lease.fence();
    assert_eq!(lease.tick().unwrap(), LeaderRole::Leader { epoch: 1 });
    let store = PostgresLeaseStore::open(&cfg, &fence).expect("open the store");
    assert_eq!(look(&store).ended, None);
    let row = common::connections::insert_sql(&[]);
    store.with_write_tx(|_, tx| tx.batch(&row)).unwrap();
    assert!(fence.begin_takeover(1, 1, 1) && fence.admit(1, 1, 1));
    assert!(!fence.take_lapse());
    caught_up(&c);
    fail_over(&script);
    let found = if live {
        let role = tick_until(&mut lease, |r| r.is_ok()).unwrap();
        assert_eq!(role, LeaderRole::Leader { epoch: 1 }, "it leads on");
        // Well inside the 30 s of its lease: the epoch is the same, and it is a new term.
        assert_eq!(fence.admitted(), None, "the term before still acts");
        assert!(fence.take_lapse(), "no new term");
        look(&store)
    } else {
        drop((store, lease));
        superuser(
            &c.standby,
            &format!(
                "UPDATE {}.cluster_lease SET lease_until = '-infinity'",
                cfg.schema
            ),
        );
        let (mut lease, _) = lease_on(&cfg, "b");
        let role = tick_until(&mut lease, |r| r.is_ok()).unwrap();
        assert_eq!(role, LeaderRole::Leader { epoch: 2 });
        let store = PostgresLeaseStore::open(&cfg, &lease.fence()).expect("open the store");
        look(&store)
    };
    let left = format!("SELECT count(*)::text FROM {}.user_connections", cfg.schema);
    Some((value(&c.standby, &left).expect("a count"), found))
}

/// The node that led before the failover leads after it, and no commit may be lost: the sign-ins
/// stay. It takes its epoch up as a new term, also when the failover is over before its lease is.
#[test]
fn a_node_that_lives_through_a_failover_keeps_the_sign_ins() {
    const TEST: &str = "a_node_that_lives_through_a_failover_keeps_the_sign_ins";
    let Some((left, found)) = sign_ins_after_a_failover(TEST, ReplicationMode::Storage, true)
    else {
        return;
    };
    assert_eq!((left.as_str(), found.ended), ("1", None));
}

/// A process that did not see the timeline before cannot tell a failover from a recovery to an
/// earlier time: the sign-ins end.
#[test]
fn a_new_node_after_a_failover_ends_the_sign_ins() {
    const TEST: &str = "a_new_node_after_a_failover_ends_the_sign_ins";
    let Some((left, found)) = sign_ins_after_a_failover(TEST, ReplicationMode::Storage, false)
    else {
        return;
    };
    let ended = found.ended.expect("ended");
    assert_eq!(
        (left.as_str(), ended.user_connections, ended.why),
        ("0", 1, attenuo_audit::SignInsEndedFor::Timeline)
    );
}

/// With `async_accepted` a failover may lose the newest commits, and the lost one may be the end
/// of a sign-in: the sign-ins end, also for the node that led before.
#[test]
fn with_async_accepted_a_failover_ends_the_sign_ins() {
    const TEST: &str = "with_async_accepted_a_failover_ends_the_sign_ins";
    let Some((left, found)) = sign_ins_after_a_failover(TEST, ReplicationMode::AsyncAccepted, true)
    else {
        return;
    };
    let ended = found.ended.expect("ended");
    assert_eq!(
        (left.as_str(), ended.user_connections, ended.why),
        ("0", 1, attenuo_audit::SignInsEndedFor::Timeline)
    );
}

/// A standby promoted without the last commits (its stream was stopped, as a standby cut
/// off from the primary, with asynchronous replication): the node that saw the newer head
/// finds the rollback with its cheap check and stops leading for good; a node that never saw
/// it finds it only against a reference kept outside the database (the sink's newest
/// checkpoint): the database alone looks whole (ADR-0037 section 7, rule 6).
#[test]
fn a_standby_promoted_without_the_last_commits_is_found_rolled_back() {
    const TEST: &str = "a_standby_promoted_without_the_last_commits_is_found_rolled_back";
    let (Some(c), Some(script)) = (cluster(TEST), ctl_script(TEST)) else {
        return;
    };
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let _rebuild = Rebuild(script.clone());
    let schema = Schema::new(&c.primary, ReplicationMode::AsyncAccepted);
    let mut cfg = both_hosts(&c, false, "");
    cfg.schema = schema.config.schema.clone();
    cfg.replication = Some(ReplicationMode::AsyncAccepted);
    let (mut lease, _) = lease_on(&cfg, "a");
    assert_eq!(lease.tick().unwrap(), LeaderRole::Leader { epoch: 1 });
    let issuer = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: time::Duration::minutes(5),
    });
    let log = PostgresAudit::open(&cfg, &lease.fence())
        .expect("open the log")
        .with_checkpointing(issuer.detached_signer(), 1_000);
    for i in 0..3 {
        log.append(common::record(i)).unwrap();
    }
    caught_up(&c);
    stop_streaming(&c);
    for i in 3..6 {
        log.append(common::record(i)).unwrap();
    }
    // The sink's reference: the newest checkpoint, shipped out of the database.
    let cp = log
        .checkpoint_if_new(time::OffsetDateTime::now_utc())
        .unwrap()
        .expect("a checkpoint of the head");
    assert_eq!(cp.seq, 6);
    let reference = attenuo_audit::postgres::Reference {
        seq: cp.seq,
        head_hash: cp.head_hash.clone(),
        signature: cp.signature.clone(),
    };
    // The lease sees the head at 6 (its cheap check keeps it).
    assert_eq!(lease.tick().unwrap(), LeaderRole::Leader { epoch: 1 });
    assert_eq!(lease.head_seen().map(|h| h.0), Some(6));
    fail_over(&script);
    let r = tick_until(&mut lease, |r| {
        matches!(r, Err(AuditError::RollbackDetected(_)))
    });
    assert!(matches!(r, Err(AuditError::RollbackDetected(_))), "{r:?}");
    assert!(lease.rollback().is_some());
    assert!(lease.fence().epoch().is_none(), "the node still leads");
    // For good: it never leads again, and its writes are refused before the database.
    assert!(matches!(lease.tick(), Err(AuditError::RollbackDetected(_))));
    assert!(log.append(common::record(9)).is_err());
    // A node that never saw seq 6: the database alone holds no sign of the loss ...
    let mut other = both_hosts(&c, false, "");
    other.schema = schema.config.schema.clone();
    let reader = PostgresAudit::open(&other, &Fence::new()).expect("open the promoted log");
    let view = reader.rollback_view(Some(reference.seq)).unwrap();
    assert_eq!(view.head_seq, 3, "the promoted standby has the first three");
    assert!(attenuo_audit::postgres::judge_within(&view).is_ok());
    // ... the reference from outside shows it.
    assert!(matches!(
        attenuo_audit::postgres::judge_reference(&view, Ok(Some(&reference)), true),
        Err(attenuo_audit::postgres::RollbackVerdict::Rollback(_))
    ));
}

/// `synchronous` replication with the standby in sync: every commit the node was told of is
/// on the standby, so a failover right after the last one (no wait for replay) loses
/// nothing; the node's cheap check passes and it goes on leading.
#[test]
fn with_synchronous_replication_a_confirmed_commit_survives_the_failover() {
    const TEST: &str = "with_synchronous_replication_a_confirmed_commit_survives_the_failover";
    let (Some(c), Some(script)) = (cluster(TEST), ctl_script(TEST)) else {
        return;
    };
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let _rebuild = Rebuild(script.clone());
    let schema = Schema::new(&c.primary, ReplicationMode::Synchronous);
    standby_names(&c.primary, &c.name);
    let deadline = Instant::now() + Duration::from_secs(30);
    while value(
        &c.primary,
        "SELECT count(*)::text FROM pg_stat_replication WHERE sync_state = 'sync'",
    )
    .as_deref()
        != Some("1")
    {
        assert!(Instant::now() < deadline, "the standby never got in sync");
        std::thread::yield_now();
    }
    let mut cfg = both_hosts(&c, false, "");
    cfg.schema = schema.config.schema.clone();
    cfg.replication = Some(ReplicationMode::Synchronous);
    let (mut lease, _) = lease_on(&cfg, "a");
    assert_eq!(lease.tick().unwrap(), LeaderRole::Leader { epoch: 1 });
    let log = PostgresAudit::open(&cfg, &lease.fence()).expect("open the log");
    for i in 0..20 {
        log.append(common::record(i)).unwrap();
    }
    assert_eq!(lease.tick().unwrap(), LeaderRole::Leader { epoch: 1 });
    // No wait for replay: the failover follows the last confirmed commit at once.
    fail_over(&script);
    // The promoted standby names no synchronous standby of its own: the node is told to
    // stop (`synchronous` refused), which is the point of the mode. What it holds is whole.
    let r = tick_until(&mut lease, |r| {
        !matches!(r, Err(AuditError::Storage(_) | AuditError::Database(_)))
    });
    assert!(
        matches!(r, Err(AuditError::ReplicationRefused(_))),
        "a promoted standby with no standby of its own: {r:?}"
    );
    assert!(lease.rollback().is_none(), "nothing was lost");
    let mut other = both_hosts(&c, false, "");
    other.schema = schema.config.schema.clone();
    let reader = PostgresAudit::open(&other, &Fence::new()).expect("open the promoted log");
    let view = reader.rollback_view(None).unwrap();
    assert_eq!(view.head_seq, 20, "a confirmed commit was lost");
    assert_eq!(
        value(
            &c.standby,
            &format!("SELECT count(*)::text FROM {}.audit", schema.config.schema)
        )
        .as_deref(),
        Some("20")
    );
}

/// A commit whose wait for the standby was cancelled (the standby cut off): the caller is
/// told the outcome is unknown, and the record is on the primary only. The primary is then
/// lost and the standby promoted: the record is gone, and the node that saw it in the head
/// finds the rollback.
#[test]
fn a_commit_cancelled_in_its_wait_and_then_lost_is_found() {
    const TEST: &str = "a_commit_cancelled_in_its_wait_and_then_lost_is_found";
    let (Some(c), Some(script)) = (cluster(TEST), ctl_script(TEST)) else {
        return;
    };
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let _rebuild = Rebuild(script.clone());
    let schema = Schema::new(&c.primary, ReplicationMode::Storage);
    let mut cfg = both_hosts(&c, false, "");
    cfg.schema = schema.config.schema.clone();
    cfg.replication = Some(ReplicationMode::Storage);
    let (mut lease, _) = lease_on(&cfg, "a");
    assert_eq!(lease.tick().unwrap(), LeaderRole::Leader { epoch: 1 });
    let log = PostgresAudit::open(&cfg, &lease.fence()).expect("open the log");
    log.append(common::record(0)).unwrap();
    caught_up(&c);
    stop_streaming(&c);
    standby_names(&c.primary, &c.name);
    let primary = c.primary.clone();
    let canceller = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(pid) = value(
                &primary,
                "SELECT pid::text FROM pg_stat_activity WHERE wait_event = 'SyncRep' LIMIT 1",
            ) {
                superuser(&primary, &format!("SELECT pg_cancel_backend({pid})"));
                return true;
            }
            if Instant::now() > deadline {
                return false;
            }
            std::thread::yield_now();
        }
    });
    let record = common::record(1);
    let id = record.id.to_string();
    match log.append(record) {
        Err(AuditError::OutcomeUnknown { found }) => assert!(found, "on the primary"),
        other => panic!("a cancelled wait must be outcome-unknown: {other:?}"),
    }
    assert!(canceller.join().unwrap());
    standby_names(&c.primary, "");
    assert_eq!(lease.tick().unwrap(), LeaderRole::Leader { epoch: 1 });
    assert_eq!(lease.head_seen().map(|h| h.0), Some(2));
    fail_over(&script);
    let r = tick_until(&mut lease, |r| {
        matches!(r, Err(AuditError::RollbackDetected(_)))
    });
    assert!(matches!(r, Err(AuditError::RollbackDetected(_))), "{r:?}");
    assert_eq!(
        value(
            &c.standby,
            &format!(
                "SELECT count(*)::text FROM {}.audit WHERE record_id = '{id}'",
                schema.config.schema
            )
        )
        .as_deref(),
        Some("0"),
        "the record reached the standby after all"
    );
}

/// The database restarts while a change unit holds its transaction: the unit fails and
/// leaves neither its change nor its record, the lease opens a new connection and runs the
/// reconnect check before it renews, and the node writes again. No promotion: the pair is
/// kept.
#[test]
fn a_database_restart_inside_a_change_leaves_neither() {
    use attenuo_audit::{ChainOptions, LeaseRegistry, LeaseTree, RecordedChanges};
    const TEST: &str = "a_database_restart_inside_a_change_leaves_neither";
    let (Some(c), Some(script)) = (cluster(TEST), ctl_script(TEST)) else {
        return;
    };
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let schema = Schema::new(&c.primary, ReplicationMode::Storage);
    let (mut lease, checks) = lease_on(&schema.config, "a");
    assert_eq!(lease.tick().unwrap(), LeaderRole::Leader { epoch: 1 });
    let log = PostgresAudit::open(&schema.config, &lease.fence()).expect("open the log");
    let store = PostgresLeaseStore::open(&schema.config, &lease.fence()).unwrap();
    let l = attenuo_core::LeaseId::new("l1");
    store
        .register(&l, None, common::t0() + time::Duration::hours(1))
        .unwrap();
    log.append(common::record(0)).unwrap();
    let before = format!("{:?}", LeaseTree::get(&store, &l).unwrap());
    let restart = script.clone();
    log.before_next_unit_chain(move || {
        ctl(&restart, &["stop", "primary"]);
        ctl(&restart, &["start", "primary"]);
    });
    let unit = log.begin_change();
    unit.revoke(&l, "test", common::t0()).unwrap();
    let rec = common::record(1);
    let id = rec.id.to_string();
    let chained = unit.chain(vec![rec], ChainOptions::default());
    let failed = match chained {
        Ok(_) => unit
            .commit()
            .expect_err("the restart ended the transaction"),
        Err(e) => unit.abandon(e),
    };
    assert!(!failed.applied, "{}", failed.error);
    let r = tick_until(&mut lease, |r| r.is_ok());
    assert_eq!(r.unwrap(), LeaderRole::Leader { epoch: 1 });
    assert!(checks.load(std::sync::atomic::Ordering::SeqCst) >= 1);
    let deadline = Instant::now() + Duration::from_secs(30);
    while log.append(common::record(2)).is_err() {
        assert!(Instant::now() < deadline, "the log never wrote again");
    }
    assert_eq!(format!("{:?}", LeaseTree::get(&store, &l).unwrap()), before);
    assert_eq!(
        value(
            &c.primary,
            &format!(
                "SELECT count(*)::text FROM {}.audit WHERE record_id = '{id}'",
                schema.config.schema
            )
        )
        .as_deref(),
        Some("0")
    );
    assert!(verified(&log).ok);
}

/// An import whose copy commits while a synchronous standby does not confirm it: the wait is
/// cancelled, Postgres commits the copy on the primary with its warning, and the import says
/// the copy is in but not confirmed (exit 4 of `attenuo store import`), not that it did not
/// finish. Against a real primary and standby.
#[test]
fn an_import_whose_commit_the_standby_did_not_confirm_says_the_copy_is_in() {
    use attenuo_audit::postgres::{import_sqlite, ImportError, ImportOptions};
    use attenuo_audit::SqliteAudit;
    const TEST: &str = "an_import_whose_commit_the_standby_did_not_confirm_says_the_copy_is_in";
    let Some(c) = cluster(TEST) else {
        return;
    };
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    standby_names(&c.primary, "");
    let schema = Schema::new(&c.primary, ReplicationMode::Storage);
    let _reset = Reset(&c.primary);
    let issuer = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: time::Duration::minutes(5),
    });
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("attenuo.db");
    {
        let log = SqliteAudit::open(&path)
            .unwrap()
            .with_checkpointing(issuer.detached_signer(), 10);
        for i in 0..25 {
            log.append(common::record(i)).unwrap();
        }
    }
    let keys = {
        use base64::Engine as _;
        let keys: Vec<serde_json::Value> = issuer
            .trusted_public_keys()
            .into_iter()
            .map(|(kid, pem)| {
                let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
                let der = base64::engine::general_purpose::STANDARD
                    .decode(b64)
                    .unwrap();
                serde_json::json!({"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA",
                    "kid": kid,
                    "x": base64::engine::general_purpose::URL_SAFE_NO_PAD
                        .encode(&der[der.len() - 32..])})
            })
            .collect();
        attenuo_audit::CheckpointKeys::from_jwks(&serde_json::json!({ "keys": keys })).unwrap()
    };
    // The marker's commit, cut short the same way: the import did not finish (exit 3), and
    // the target holds the `pending` marker at most.
    let canceller = |primary: String| {
        std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(60);
            loop {
                if let Some(pid) = value(
                    &primary,
                    "SELECT pid::text FROM pg_stat_activity WHERE wait_event = 'SyncRep' \
                     LIMIT 1",
                ) {
                    superuser(&primary, &format!("SELECT pg_cancel_backend({pid})"));
                    return true;
                }
                if Instant::now() > deadline {
                    return false;
                }
                std::thread::yield_now();
            }
        })
    };
    standby_names(&c.primary, "nobody_has_this_name");
    let cancelled = canceller(c.primary.clone());
    let err = import_sqlite(&path, &schema.config, &keys, ImportOptions::default())
        .expect_err("the marker's commit was not confirmed");
    assert!(
        cancelled.join().unwrap(),
        "no commit waited for the standby"
    );
    assert!(matches!(err, ImportError::Unfinished(_)), "{err:?}");
    // No standby has this name once the marker is in: the copy's commit waits until the
    // canceller ends the wait.
    standby_names(&c.primary, "");
    let names_url = c.primary.clone();
    let options = ImportOptions::default().on_step(move |step, _| {
        if step == attenuo_audit::postgres::ImportStep::Marked {
            standby_names(&names_url, "nobody_has_this_name");
        }
        Ok(())
    });
    let primary = c.primary.clone();
    let canceller = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(pid) = value(
                &primary,
                "SELECT pid::text FROM pg_stat_activity WHERE wait_event = 'SyncRep' LIMIT 1",
            ) {
                superuser(&primary, &format!("SELECT pg_cancel_backend({pid})"));
                return true;
            }
            if Instant::now() > deadline {
                return false;
            }
            std::thread::yield_now();
        }
    });
    let err = import_sqlite(&path, &schema.config, &keys, options)
        .expect_err("the commit was not confirmed");
    assert!(
        canceller.join().unwrap(),
        "no commit waited for the standby"
    );
    assert!(
        matches!(
            err,
            ImportError::NotConfirmed {
                committed: Some(true),
                ..
            }
        ),
        "{err:?}"
    );
    standby_names(&c.primary, "");
    assert_eq!(
        value(
            &c.primary,
            &format!(
                "SELECT value::json ->> 'state' FROM {}.audit_meta WHERE key = 'import_from_sqlite'",
                schema.config.schema
            )
        )
        .as_deref(),
        Some("done")
    );
}

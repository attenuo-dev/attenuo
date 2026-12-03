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
    AuditError, AuditSink, Fence, LeaderConfig, LeaderLease, LeaderRole, PasswordSource,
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
    let err = PostgresLeaseStore::open(&on_standby, &Fence::new())
        .err()
        .expect("a store on the standby");
    assert!(err.to_string().contains("standby"), "{err}");
    let (user, phost, pport, db) = parts(&c.primary);
    let (_, shost, sport, _) = parts(&c.standby);
    let hosts = format!("host={shost},{phost} port={sport},{pport} user={user} dbname={db}");
    let mut first_standby = config(&hosts);
    first_standby.schema = schema.config.schema.clone();
    let err = PostgresLeaseStore::open(&first_standby, &Fence::new())
        .err()
        .expect("the standby is the first host");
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

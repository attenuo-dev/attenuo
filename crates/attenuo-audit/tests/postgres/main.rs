//! The Postgres store's own tests (the `postgres` feature), beside the conformance suite
//! (`tests/conformance`), which runs every store case on it: the pool, the client deadline,
//! the retries of section 2 of the plan, TLS verification, the role script, the migration gate,
//! and that no password reaches an error (here); the locks of section 2, each shown by a
//! deterministic interleaving (`locks.rs`); and the connection rules: no TLS only to a socket
//! or loopback address and only with SCRAM, the session timeouts, the pool's handling of
//! broken connections (`connection.rs`); and the audit log: its triggers, the runtime role,
//! outcome-unknown commits, pending records and the races of the chain (`audit.rs`); and the
//! leader fence: the lease, takeovers, and every write and fenced read refused on a node that
//! does not lead (`cluster.rs`); the cluster tables of plan PR 7b-2a and the clock check
//! (`cluster_tables.rs`); and change units, each store change committed with its records or
//! not at all (`recorded.rs`); and that migration 11 rewrites no table (`migrate_tenant.rs`);
//! and row-level security on the tenant tables (`row_security.rs`); and the audit chains of
//! the tenants other than the default, their triggers and their checkpoints (`tenant_chain.rs`);
//! and each tenant's quotas: their counts' own tenant filters, and migration 16 (`quotas.rs`);
//! and sealed records, as every kind of write makes them (`sealed_writer.rs`);
//! and `attenuo store enable-tenancy`, its checks and who may write the marker (`enable.rs`);
//! and the locks of the accounts of console operators (`console_accounts.rs`);
//! and the import of a store with customer-held encryption keys (`import_keys.rs`).
//!
//! The database comes from `ATTENUO_TEST_POSTGRES_URL` (no password in it; `PGPASSWORD` gives
//! one), as for the conformance suite; without it these tests print why and pass, unless
//! `ATTENUO_REQUIRE_POSTGRES=1`. The TLS and SCRAM tests need no database: they talk to a fake
//! server made here. The role script test changes roles of the whole cluster, so it runs only
//! with `ATTENUO_TEST_POSTGRES_THROWAWAY=1` (a cluster made for the tests).
#![cfg(feature = "postgres")]

#[path = "../common/mod.rs"]
mod common;
#[path = "../logs/mod.rs"]
mod logs;

mod audit;
mod audit_age;
mod audit_bound;
mod audit_forged;
mod audit_trust;
mod chain_ceilings;
mod cluster;
mod cluster_lease;
mod cluster_rules;
mod cluster_tables;
mod connection;
mod console_accounts;
mod customer_keys;
mod delegated_keys;
mod dropped_keys;
mod enable;
mod enable_encryption;
mod enable_encryption_step;
mod fault_matrix;
mod import;
mod import_chains;
mod import_keys;
mod lock_facts;
mod locks;
mod many_chains;
mod migrate_tenant;
mod names;
mod notify_tenant;
mod owed_to_sink;
mod privileges;
mod proxy_faults;
mod quotas;
mod recorded;
mod replication;
mod row_security;
mod sealed_opening;
mod sealed_writer;
mod tenant_chain;
mod tenant_import;
mod tenant_keep;
mod tenant_reads;
mod tenant_ship;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use attenuo_audit::postgres::{
    lead_for_tests, DeadlineMissed, PoolExhausted, ServerError, ROLES_SQL,
};
use attenuo_audit::{
    AuditError, Fence, IssuedLease, LeaseRegistry, LeaseSelector, PasswordSource, PostgresConfig,
    PostgresLeaseStore, TlsSetting,
};
use attenuo_core::LeaseId;
use time::OffsetDateTime;

const URL_ENV: &str = "ATTENUO_TEST_POSTGRES_URL";
const REQUIRE_ENV: &str = "ATTENUO_REQUIRE_POSTGRES";

/// The test database's config with the password from `PGPASSWORD`, or `None` after saying
/// why the test does not run.
pub(crate) fn base(test: &str) -> Option<PostgresConfig> {
    hang_watchdog();
    let Ok(url) = std::env::var(URL_ENV) else {
        let required = std::env::var(REQUIRE_ENV).is_ok_and(|v| v == "1");
        assert!(!required, "{REQUIRE_ENV}=1 but {URL_ENV} is not set");
        eprintln!("{test}: skipped, {URL_ENV} is not set");
        return None;
    };
    let mut config = PostgresConfig::new(url);
    if std::env::var_os("PGPASSWORD").is_some() {
        config.password = PasswordSource::Env("PGPASSWORD".into());
    }
    Some(config)
}

/// A random lower-case name for a schema or a role.
pub(crate) fn fresh(prefix: &str) -> String {
    format!("{prefix}_{}", uuid::Uuid::new_v4().simple())
}

/// A schema of its own, migrated, dropped at the end of the test.
pub(crate) struct Schema {
    pub(crate) config: PostgresConfig,
    pub(crate) admin: PostgresLeaseStore,
    /// The leader fence of the test's node: the schema's lease is taken at once and the
    /// fence pinned (`lead_for_tests`), so every handle of the test leads.
    pub(crate) fence: Fence,
    /// A handle outside the fence, opened before the test runs, that drops the schema.
    dropper: PostgresLeaseStore,
}

impl Schema {
    pub(crate) fn new(mut config: PostgresConfig) -> Self {
        config.schema = fresh("pgtest");
        PostgresLeaseStore::migrate(&config).expect("migrate a fresh schema");
        let fence = lead_for_tests(&config).expect("lead the fresh schema");
        let admin = PostgresLeaseStore::open(&config, &fence).expect("open it");
        let dropper = PostgresLeaseStore::open(&config, &Fence::new()).expect("open it");
        Self {
            config,
            admin,
            fence,
            dropper,
        }
    }

    pub(crate) fn open(&self, edit: impl FnOnce(&mut PostgresConfig)) -> PostgresLeaseStore {
        let mut config = self.config.clone();
        edit(&mut config);
        PostgresLeaseStore::open(&config, &self.fence).expect("open the store")
    }
}

impl Drop for Schema {
    fn drop(&mut self) {
        drop_schema(&self.dropper, &self.config);
    }
}

/// Drop the schema of `config` with `admin`, a handle opened outside any fence when the schema
/// was made (a test may have deposed the fence its other handles act on, and a fenced
/// statement is then refused; it may have broken the schema, and a new handle is then
/// refused). A failure (a lock a node's connection still holds, a connection a test killed)
/// is tried again for up to 30 s, on a new handle too; a schema left over is named on
/// stderr, never silently.
pub(crate) fn drop_schema(admin: &PostgresLeaseStore, config: &PostgresConfig) {
    let sql = format!("DROP SCHEMA IF EXISTS {} CASCADE", config.schema);
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let result = admin.execute_batch(&sql).or_else(|_| {
            PostgresLeaseStore::open(config, &Fence::new()).and_then(|a| a.execute_batch(&sql))
        });
        match result {
            Ok(()) => return,
            Err(e) if Instant::now() >= deadline => {
                eprintln!("could not drop the test schema {}: {e}", config.schema);
                return;
            }
            Err(_) => std::thread::sleep(Duration::from_millis(200)),
        }
    }
}

pub(crate) fn t0() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
}

/// The SQLSTATE of a store error, if Postgres reported one.
pub(crate) fn sqlstate(e: &AuditError) -> Option<String> {
    let AuditError::Database(db) = e else {
        return None;
    };
    db.downcast_ref::<ServerError>()
        .map(|e| e.code().to_owned())
}

/// Write `text` to `path`, readable by its owner only, as the store wants a password file.
pub(crate) fn write_secret(path: &std::path::Path, text: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// Poll `ready` until it holds, at most 30 s; false when it never did.
pub(crate) fn eventually(mut ready: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if ready() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    false
}

/// Wait until at least `n` backends wait, directly or through others, for a lock backend `pid`
/// holds, or `done` says the waiter finished first. True when they wait.
pub(crate) fn wait_blocked(
    watcher: &PostgresLeaseStore,
    pid: i32,
    n: i64,
    done: impl Fn() -> bool,
) -> bool {
    let mut blocked = false;
    eventually(|| {
        blocked = watcher.blocked_by(pid).unwrap() >= n;
        blocked || done()
    });
    blocked
}

/// A transaction held open on `store`: it ran `sql`, and commits (or rolls back) when
/// released. Dropping it without [`Held::finish`] releases it too, so a failed test never
/// leaves a thread waiting.
pub(crate) struct Held<'s> {
    pub(crate) pid: i32,
    release: Option<mpsc::Sender<()>>,
    thread: Option<std::thread::ScopedJoinHandle<'s, Result<(), AuditError>>>,
}

pub(crate) fn hold<'s>(
    scope: &'s std::thread::Scope<'s, '_>,
    store: &'s PostgresLeaseStore,
    sql: String,
    commit: bool,
) -> Held<'s> {
    let (ready, ready_rx) = mpsc::channel::<i32>();
    let (release, release_rx) = mpsc::channel::<()>();
    let thread = scope.spawn(move || {
        store.with_write_tx(|_, tx| {
            tx.batch(&sql)?;
            ready.send(tx.backend_pid()?).unwrap();
            let _ = release_rx.recv();
            if commit {
                Ok(())
            } else {
                Err(AuditError::Storage("held: rolled back".into()))
            }
        })
    });
    let pid = ready_rx.recv().expect("the held transaction started");
    Held {
        pid,
        release: Some(release),
        thread: Some(thread),
    }
}

impl Held<'_> {
    /// Release the transaction and wait for it to end.
    pub(crate) fn finish(mut self) {
        self.release.take();
        let out = self.thread.take().unwrap().join().unwrap();
        if let Err(e) = out {
            assert!(e.to_string().contains("held: rolled back"), "{e}");
        }
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        self.release.take();
    }
}

/// A full pool fails a call once the checkout timeout passes, with `PoolExhausted`, and the
/// connection given back serves the next call.
#[test]
fn pool_exhaustion_fails_within_the_checkout_timeout() {
    let Some(base) = base("pool_exhaustion_fails_within_the_checkout_timeout") else {
        return;
    };
    let schema = Schema::new(base);
    let timeout = Duration::from_millis(300);
    let store = schema.open(|c| {
        c.pool_size = 1;
        c.checkout_timeout = timeout;
    });
    let lease = LeaseId::new("l");
    store.register(&lease, None, t0()).unwrap();
    let (waited, err) = store
        .with_write_tx(|_, _| {
            // The only connection is this transaction's.
            let start = Instant::now();
            let err = store.is_active(&lease, t0()).unwrap_err();
            Ok((start.elapsed(), err))
        })
        .unwrap();
    let AuditError::Database(db) = &err else {
        panic!("{err:?}")
    };
    let full = db.downcast_ref::<PoolExhausted>().expect("PoolExhausted");
    assert_eq!(full.size, 1);
    assert!(
        attenuo_audit::is_load(&err),
        "a busy store, not a broken one"
    );
    assert!(waited >= timeout, "{waited:?}");
    assert!(waited < timeout + Duration::from_secs(10), "{waited:?}");
    assert!(store
        .is_active(&lease, t0() - Duration::from_secs(1))
        .unwrap());
}

/// A call still waiting at the method's deadline is abandoned with `DeadlineMissed`, its
/// connection dropped; the next call opens a new one.
#[test]
fn a_call_past_the_deadline_is_abandoned() {
    let Some(base) = base("a_call_past_the_deadline_is_abandoned") else {
        return;
    };
    let schema = Schema::new(base);
    let store = schema.open(|c| {
        c.pool_size = 1;
        // Opening the store runs under this deadline too, so it leaves room for a loaded machine.
        c.io_timeout = Duration::from_secs(2);
        c.statement_timeout = Duration::from_secs(20);
    });
    let start = Instant::now();
    let err = store
        .with_write_tx(|_, tx| tx.batch("SELECT pg_sleep(30)"))
        .unwrap_err();
    assert!(start.elapsed() < Duration::from_secs(10));
    let AuditError::Database(db) = &err else {
        panic!("{err:?}")
    };
    assert!(db.downcast_ref::<DeadlineMissed>().is_some(), "{err:?}");
    let lease = LeaseId::new("after");
    store.register(&lease, None, t0()).unwrap();
}

/// A deadlock (`40P01`) between two handles: the transaction Postgres aborts is run again and
/// both writes commit.
#[test]
fn a_deadlock_is_retried() {
    let Some(base) = base("a_deadlock_is_retried") else {
        return;
    };
    let schema = Schema::new(base);
    let a = schema.open(|_| {});
    let b = schema.open(|_| {});
    let watcher = schema.open(|_| {});
    let (a_holds, a_holds_rx) = mpsc::channel::<i32>();
    let (b_holds, b_holds_rx) = mpsc::channel::<()>();
    let (go, go_rx) = mpsc::channel::<()>();
    std::thread::scope(|s| {
        let (a, b) = (&a, &b);
        let ta = s.spawn(move || {
            a.with_write_tx(|attempt, tx| {
                tx.batch("SELECT pg_advisory_xact_lock(424201)")?;
                if attempt == 1 {
                    a_holds.send(tx.backend_pid()?).unwrap();
                    b_holds_rx.recv().unwrap();
                }
                tx.batch("SELECT pg_advisory_xact_lock(424202)")
            })
        });
        let tb = s.spawn(move || {
            b.with_write_tx(|attempt, tx| {
                tx.batch("SELECT pg_advisory_xact_lock(424202)")?;
                if attempt == 1 {
                    b_holds.send(()).unwrap();
                    go_rx.recv().unwrap();
                }
                tx.batch("SELECT pg_advisory_xact_lock(424201)")
            })
        });
        // B goes on only once A waits for B's lock, so the two wait on each other.
        let pid_a = a_holds_rx.recv().unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        while watcher.lock_waits(pid_a).unwrap() == 0 {
            assert!(Instant::now() < deadline, "A never waited");
            std::thread::yield_now();
        }
        go.send(()).unwrap();
        ta.join().unwrap().unwrap();
        tb.join().unwrap().unwrap();
    });
    let attempts = a.write_counters().1 + b.write_counters().1;
    assert_eq!(attempts, 3, "one of the two ran again");
}

/// An issue of a run's root and a revocation by user both wait for the subject lock, so a
/// revocation by user cannot miss a root lease committing beside it; an issue under a known
/// parent does not take it (its root row orders it).
#[test]
fn root_issue_and_revocation_by_user_take_the_subject_lock() {
    let Some(base) = base("root_issue_and_revocation_by_user_take_the_subject_lock") else {
        return;
    };
    let schema = Schema::new(base);
    let holder = schema.open(|_| {});
    let other = schema.open(|_| {});
    let watcher = schema.open(|_| {});
    let issue = |lease: &str, parent: Option<&str>| {
        IssuedLease::new(
            LeaseId::new(lease),
            parent.map(LeaseId::new),
            t0() + Duration::from_secs(3600),
            "binding",
            "https://idp.example",
            "alice",
        )
    };
    other.register_issued(&issue("parent", None)).unwrap();
    type Write<'a> = Box<dyn Fn() -> Result<(), AuditError> + Send + Sync + 'a>;
    let writes: [(&str, bool, Write); 3] = [
        (
            "root issue",
            true,
            Box::new(|| other.register_issued(&issue("root", None))),
        ),
        (
            "child issue",
            false,
            Box::new(|| other.register_issued(&issue("child", Some("root")))),
        ),
        (
            "revocation by user",
            true,
            Box::new(|| {
                other
                    .revoke_selected(&LeaseSelector::Subject("alice".into()), "test", t0())
                    .map(|_| ())
            }),
        ),
    ];
    for (what, waits, write) in writes {
        let (locked, locked_rx) = mpsc::channel::<()>();
        let (release, release_rx) = mpsc::channel::<()>();
        std::thread::scope(|s| {
            let holder = &holder;
            let h = s.spawn(move || {
                holder.with_write_tx(|_, tx| {
                    tx.lock_subject("alice")?;
                    locked.send(()).unwrap();
                    release_rx.recv().unwrap();
                    Ok(())
                })
            });
            locked_rx.recv().unwrap();
            let w = s.spawn(&write);
            // Wait (bounded) for the write to queue on the lock, or to finish without it; the
            // lock is released whatever happened, so a failure never leaves a thread waiting.
            let deadline = Instant::now() + Duration::from_secs(30);
            let queued = loop {
                if watcher.subject_lock_waiters("alice").unwrap() > 0 {
                    break true;
                }
                if (!waits && w.is_finished()) || Instant::now() >= deadline {
                    break false;
                }
                std::thread::yield_now();
            };
            let done_before_release = w.is_finished();
            release.send(()).unwrap();
            let result = w.join().unwrap();
            h.join().unwrap().unwrap();
            result.unwrap();
            if waits {
                assert!(queued, "{what} never waited for the subject lock");
                assert!(
                    !done_before_release,
                    "{what} finished while the lock was held"
                );
            } else {
                assert!(!queued, "{what} waited for the subject lock");
                assert!(
                    done_before_release,
                    "{what} did not finish while the lock was held"
                );
            }
        });
    }
}

/// A serialization failure (`40001`) raised by a statement is retried; one that keeps coming
/// is retried `MAX_RETRIES` times and then returned.
#[test]
fn a_serialization_failure_is_retried_then_given_up() {
    let Some(base) = base("a_serialization_failure_is_retried_then_given_up") else {
        return;
    };
    let schema = Schema::new(base);
    let raise = "DO $$ BEGIN RAISE EXCEPTION 'conflict' USING ERRCODE = '40001'; END $$";
    let store = schema.open(|_| {});
    let attempts = store
        .with_write_tx(|attempt, tx| {
            if attempt == 1 {
                tx.batch(raise)?;
            }
            Ok(attempt)
        })
        .unwrap();
    assert_eq!(attempts, 2);
    assert_eq!(store.write_counters(), (2, 2));

    let store = schema.open(|_| {});
    let err = store.with_write_tx(|_, tx| tx.batch(raise)).unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("40001"), "{err:?}");
    let max = attenuo_audit::postgres::MAX_RETRIES;
    assert_eq!(
        store.write_counters(),
        (u64::from(max) + 1, u64::from(max) + 1)
    );
}

/// A `COMMIT` that fails with `40001` (a deferred check) is not run again: its outcome is the
/// error, once.
#[test]
fn a_failed_commit_is_not_retried() {
    let Some(base) = base("a_failed_commit_is_not_retried") else {
        return;
    };
    let schema = Schema::new(base);
    schema
        .admin
        .execute_batch(
            "CREATE FUNCTION fail_at_commit() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN RAISE EXCEPTION 'conflict at commit' USING ERRCODE = '40001'; END $$; \
             CREATE TABLE commit_fail (x int); \
             CREATE CONSTRAINT TRIGGER commit_fail_t AFTER INSERT ON commit_fail \
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fail_at_commit();",
        )
        .unwrap();
    let store = schema.open(|c| c.pool_size = 1);
    let before = store.backend_pid().unwrap();
    let err = store
        .with_write_tx(|_, tx| tx.batch("INSERT INTO commit_fail VALUES (1)"))
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("40001"), "{err:?}");
    assert_eq!(store.write_counters(), (1, 1), "run once");
    // A connection whose `COMMIT` failed is not used again.
    assert_ne!(store.backend_pid().unwrap(), before);
}

/// The schema gate: a schema not migrated, an older one, and a newer one this build cannot run
/// on are refused; a newer one still compatible opens. Migrating again changes nothing.
#[test]
fn the_migration_gate() {
    let Some(base) = base("the_migration_gate") else {
        return;
    };
    let schema = Schema::new(base);
    let again = PostgresLeaseStore::migrate(&schema.config).unwrap();
    assert_eq!(
        again.version,
        attenuo_audit::postgres::POSTGRES_SCHEMA_VERSION
    );
    assert_eq!(again.migrated_from, None);

    let mut bare = schema.config.clone();
    bare.schema = fresh("pgbare");
    let err = PostgresLeaseStore::open(&bare, &schema.fence).unwrap_err();
    assert!(err.to_string().contains("not migrated"), "{err}");

    let a = &schema.admin;
    let v = attenuo_audit::postgres::POSTGRES_SCHEMA_VERSION;
    a.execute_batch(&format!(
        "INSERT INTO schema_migrations (version, compatible_from, description) \
         VALUES ({}, {v}, 'a later step this build can run on')",
        v + 1
    ))
    .unwrap();
    PostgresLeaseStore::open(&schema.config, &schema.fence).expect("compatible");
    a.execute_batch(&format!(
        "INSERT INTO schema_migrations (version, compatible_from, description) \
         VALUES ({n}, {n}, 'a later step this build cannot run on')",
        n = v + 2
    ))
    .unwrap();
    let err = PostgresLeaseStore::open(&schema.config, &schema.fence).unwrap_err();
    assert!(
        matches!(err, AuditError::SchemaTooNew { found, .. } if found == v + 2),
        "{err:?}"
    );
    let err = PostgresLeaseStore::migrate(&schema.config).unwrap_err();
    assert!(matches!(err, AuditError::SchemaTooNew { .. }), "{err:?}");
    a.execute_batch(&format!(
        "DELETE FROM schema_migrations WHERE version >= {v}"
    ))
    .unwrap();
    let err = PostgresLeaseStore::open(&schema.config, &schema.fence).unwrap_err();
    assert!(
        err.to_string().contains(&format!("version {}", v - 1)),
        "{err}"
    );
}

/// A wrong password is refused without the password in the error, its `Debug` output, or the
/// config's; a password file is read for each connection. A cluster that checks no password
/// (peer or trust login) accepts the wrong one: the test then drops the schema it made and
/// says it was skipped, unless the run requires Postgres and gives a password
/// (`ATTENUO_REQUIRE_POSTGRES=1` and `PGPASSWORD`), where it fails.
#[test]
fn a_wrong_password_is_never_shown() {
    const TEST: &str = "a_wrong_password_is_never_shown";
    let Some(base) = base(TEST) else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("pw");
    let secret = fresh("wrong");
    write_secret(&file, &format!("{secret}\n"));
    let mut config = base;
    config.schema = fresh("pgpw");
    config.password = PasswordSource::File(file);
    let debug = format!("{config:?}");
    assert!(!debug.contains(&secret), "{debug}");
    let err = match PostgresLeaseStore::migrate(&config) {
        Err(err) => err,
        Ok(_) => {
            // Logged in with the wrong password: this cluster checks none. A run that
            // requires Postgres and gives a password expects a cluster that checks it.
            let required = std::env::var("ATTENUO_REQUIRE_POSTGRES").is_ok_and(|v| v == "1")
                && std::env::var_os("PGPASSWORD").is_some();
            let store = PostgresLeaseStore::open(&config, &Fence::new()).expect("open it");
            store
                .execute_batch(&format!("DROP SCHEMA {} CASCADE", config.schema))
                .expect("drop the schema this test made");
            assert!(
                !required,
                "a wrong password was accepted, with ATTENUO_REQUIRE_POSTGRES=1 and PGPASSWORD set"
            );
            eprintln!("{TEST}: skipped, the cluster accepts any password (peer or trust login)");
            return;
        }
    };
    let text = format!("{err} {err:?} {config:?}");
    assert!(!text.contains(&secret), "{text}");
    assert_eq!(sqlstate(&err).as_deref(), Some("28P01"), "{text}");
}

/// Migration 12 on a schema at version 11 with leases in it: the two console tables are
/// added, empty, and the rows there before are untouched; the store takes sign-ins at once.
#[test]
fn migration_12_adds_the_console_tables() {
    use attenuo_audit::{ConsoleLimits, ConsoleLogin, ConsoleSessionStore};
    let Some(base) = base("migration_12_adds_the_console_tables") else {
        return;
    };
    // A schema at the current version, only for a connection that reads the other one.
    let mut admin_config = base.clone();
    admin_config.schema = fresh("pgadmin");
    PostgresLeaseStore::migrate(&admin_config).unwrap();
    let admin = PostgresLeaseStore::open(&admin_config, &Fence::new()).unwrap();
    let mut config = base;
    config.schema = fresh("pgv11");
    let at = PostgresLeaseStore::migrate_to_for_tests(&config, 11).unwrap();
    assert_eq!(at.version, 11);
    let s = config.schema.clone();
    admin
        .execute_batch(&format!(
            "INSERT INTO {s}.leases (id, parent, expires_at) \
             VALUES ('l1', NULL, '2030-01-01T00:00:00Z')"
        ))
        .unwrap();
    let err = admin
        .execute_batch(&format!("SELECT 1 FROM {s}.console_sessions"))
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42P01"), "{err}");
    let done = PostgresLeaseStore::migrate(&config).unwrap();
    assert_eq!(
        done.version,
        attenuo_audit::postgres::POSTGRES_SCHEMA_VERSION
    );
    assert_eq!(done.migrated_from, Some(11));
    let int = |sql: &str| admin.with_raw_tx(|tx| tx.value_i64(sql)).unwrap();
    assert_eq!(int(&format!("SELECT count(*) FROM {s}.leases")), 1);
    for t in ["console_logins", "console_sessions"] {
        assert_eq!(int(&format!("SELECT count(*) FROM {s}.{t}")), 0, "{t}");
    }
    let fence = lead_for_tests(&config).unwrap();
    let store = PostgresLeaseStore::open(&config, &fence).unwrap();
    let limits = ConsoleLimits {
        idle_seconds: 900,
        touch_every_seconds: 60,
        clock_step_seconds: 60,
        max_sessions: 4,
        max_sessions_per_subject: 2,
        max_pending_logins: 4,
        max_pending_logins_per_client: 2,
    };
    assert_eq!(store.console_live_sessions(&limits, 1_000).unwrap(), 0);
    let login = ConsoleLogin {
        state_sha256: [1; 32],
        binding_sha256: [2; 32],
        client: "192.0.2.1".into(),
        created_at: 1_000,
        expires_at: 1_600,
    };
    assert_eq!(
        store.console_put_login(&login, &limits, 1_000).unwrap(),
        attenuo_audit::LoginPut::Kept { displaced: 0 }
    );
    assert_eq!(
        store.console_take_login(&[1; 32], &limits, 1_001).unwrap(),
        Some(login)
    );
    drop_schema(&store, &config);
    drop_schema(&admin, &admin_config);
}

/// The role script runs twice without error; the runtime login can use the lease store and
/// can create, drop or alter nothing, nor make temporary tables, nor update `run_spans`. A
/// schema owned by another role is refused. Needs a superuser, and changes the passwords of
/// the `attenuo_*` roles of the cluster: runs only with `ATTENUO_TEST_POSTGRES_THROWAWAY=1`.
#[test]
fn the_role_script_limits_the_runtime_role() {
    let Some(base) = base("the_role_script_limits_the_runtime_role") else {
        return;
    };
    if std::env::var("ATTENUO_TEST_POSTGRES_THROWAWAY").as_deref() != Ok("1") {
        eprintln!(
            "the_role_script_limits_the_runtime_role: skipped, it changes cluster roles; set \
             ATTENUO_TEST_POSTGRES_THROWAWAY=1 on a cluster made for the tests"
        );
        return;
    }
    let schema = Schema::new(base.clone());
    let a = &schema.admin;
    let superuser = a.execute_batch(
        "DO $$ BEGIN IF NOT (SELECT rolsuper FROM pg_roles WHERE rolname = current_user) \
         THEN RAISE EXCEPTION 'not a superuser'; END IF; END $$",
    );
    if superuser.is_err() {
        eprintln!(
            "the_role_script_limits_the_runtime_role: skipped, the test role is no superuser"
        );
        return;
    }
    audit::run_role_script(a, ROLES_SQL).unwrap();
    audit::run_role_script(a, ROLES_SQL).unwrap();
    // Passwords made here, for this run only.
    let dir = tempfile::tempdir().unwrap();
    let login = |role: &str| {
        let pw = fresh("pw");
        a.execute_batch(&format!("ALTER ROLE {role} PASSWORD '{pw}'"))
            .unwrap();
        let file = dir.path().join(role);
        write_secret(&file, &pw);
        let url = base.url.clone();
        let mut config = PostgresConfig::new(replace_user(&url, role));
        config.password = PasswordSource::File(file);
        config.schema = "attenuo".into();
        config
    };
    let migrate = login("attenuo_migrate");
    PostgresLeaseStore::migrate(&migrate).unwrap();
    let runtime = login("attenuo_runtime_a");
    // This schema outlives the run, and so does the leader lease an earlier run took (its
    // node never stepped down; it holds for the lease's TTL): let it go, as a node that steps
    // down does, so that a run right after another one can lead (a schema no node led yet has
    // no node in the row, and nothing to let go).
    a.execute_batch(
        "UPDATE attenuo.cluster_lease SET lease_until = '-infinity' \
         WHERE id = 1 AND node_id IS NOT NULL",
    )
    .unwrap();
    // The runtime login takes the lease itself: it needs nothing more than its grants.
    let fence = lead_for_tests(&runtime).unwrap();
    let store = PostgresLeaseStore::open(&runtime, &fence).unwrap();
    let lease = LeaseId::new(fresh("lease"));
    store.register(&lease, None, t0()).unwrap();
    store.revoke(&lease, "test", t0()).unwrap();
    // Every console sign-in call works with the runtime grants alone. This schema outlives
    // the run, so the states and the session are new each run, and a revocation clears what
    // an earlier run that failed half way left.
    {
        use attenuo_audit::{
            ConsoleLimits, ConsoleLogin, ConsoleRevoke, ConsoleSession, ConsoleSessionStore,
            SessionPut, StepUp, StepUpRequest,
        };
        use sha2::{Digest, Sha256};
        let key = |label: &str| -> [u8; 32] { Sha256::digest(fresh(label)).into() };
        let limits = ConsoleLimits {
            idle_seconds: 900,
            touch_every_seconds: 60,
            clock_step_seconds: 60,
            max_sessions: 4,
            max_sessions_per_subject: 2,
            max_pending_logins: 4,
            max_pending_logins_per_client: 2,
        };
        let (issuer, subject) = ("https://idp.example", "s");
        store
            .console_revoke_subject(issuer, subject, &limits, 1_000)
            .unwrap();
        let sign_in = |state: [u8; 32]| {
            let login = ConsoleLogin {
                state_sha256: state,
                binding_sha256: key("binding"),
                client: "192.0.2.1".into(),
                created_at: 1_000,
                expires_at: 1_600,
            };
            store.console_put_login(&login, &limits, 1_000).unwrap();
            assert!(store
                .console_take_login(&state, &limits, 1_000)
                .unwrap()
                .is_some());
        };
        let first = key("state");
        sign_in(first);
        let id = key("session");
        let session = ConsoleSession {
            id_sha256: id,
            issuer: issuer.into(),
            subject: subject.into(),
            display: "S".into(),
            claims: serde_json::Map::new(),
            role: "viewer".into(),
            csrf_sha256: key("csrf"),
            auth_time: Some(1_000),
            acr: None,
            created_at: 1_000,
            last_seen: 1_000,
            expires_at: 9_000,
            external_id: None,
            client_id: None,
        };
        assert!(matches!(
            store
                .console_finish_sign_in(&first, &session, None, &limits, 1_000)
                .unwrap(),
            SessionPut::Created { .. }
        ));
        assert!(store
            .console_touch_session(&id, &limits, 1_100)
            .unwrap()
            .is_some());
        assert_eq!(store.console_live_sessions(&limits, 1_100).unwrap(), 1);
        let second = key("state");
        sign_in(second);
        let claims = serde_json::Map::new();
        let up = StepUpRequest {
            issuer,
            subject,
            auth_time: 1_100,
            acr: None,
            grant: Some((&claims, "viewer")),
        };
        let StepUp::Raised { undo } = store
            .console_step_up_session(&id, &second, &up, None, &limits, 1_100)
            .unwrap()
        else {
            panic!("the step-up did not raise the session");
        };
        assert!(store.console_undo_step_up(&id, &up, &undo).unwrap());
        store.console_prune(&limits, 1_100, 10).unwrap();
        assert!(store.console_delete_session(&id).unwrap());
        sign_in(key("state"));
        assert_eq!(
            store
                .console_revoke_subject(issuer, subject, &limits, 1_100)
                .unwrap(),
            ConsoleRevoke {
                sessions: 0,
                sign_ins: 1
            }
        );
    }
    // And of the accounts and groups of the operators.
    {
        use attenuo_audit::{
            AccountBounds, AccountCreate, AccountUpdate, ConsoleAccountStore, ConsoleLimits,
            ConsoleSessionStore, GroupChange, GroupCreate, JoinSettings, MemberOp, NewAccount,
            NewGroup, UnknownAccounts,
        };
        let limits = ConsoleLimits {
            idle_seconds: 900,
            touch_every_seconds: 60,
            clock_step_seconds: 60,
            max_sessions: 4,
            max_sessions_per_subject: 2,
            max_pending_logins: 4,
            max_pending_logins_per_client: 2,
        };
        let bounds = AccountBounds {
            sessions: limits,
            max_accounts: 100,
            max_groups: 100,
            max_members: 100,
        };
        let issuer = &fresh("https://idp.example/");
        let settings = JoinSettings {
            issuer: issuer.clone(),
            client_id: "attenuo-console".into(),
            join_claim: "oid".into(),
            unknown_accounts: UnknownAccounts::Refuse,
        };
        for s in [Some(&settings), None] {
            assert!(store
                .console_apply_join_settings(s, &limits, 1_000)
                .unwrap()
                .is_some());
        }
        let new = NewAccount {
            external_id: "e".into(),
            user_name: Some("ann".into()),
            active: true,
            refused: false,
            seen_last_change: None,
        };
        let create = || {
            store
                .console_create_account(issuer, &new, &bounds, 1_000)
                .unwrap()
        };
        let AccountCreate::Created { account, .. } = create() else {
            panic!("the account was not created");
        };
        let new_group = NewGroup {
            display_name: "admins".into(),
            external_id: None,
            members: vec![account.id.clone()],
            refused: false,
            unread_members: false,
        };
        let made = store
            .console_create_group(issuer, &new_group, &bounds, 1_000)
            .unwrap();
        let GroupCreate::Created { group, .. } = made else {
            panic!("{made:?}");
        };
        let update = AccountUpdate {
            active: vec![false],
            ..AccountUpdate::default()
        };
        store
            .console_update_account(issuer, &account.id, &update, &bounds, 1_000)
            .unwrap()
            .unwrap();
        store
            .console_delete_account(issuer, &account.id, &bounds, 1_000)
            .unwrap()
            .unwrap();
        // A new id for the row and for its membership.
        assert!(matches!(
            create(),
            AccountCreate::Created { again: true, .. }
        ));
        let change = GroupChange {
            ops: vec![MemberOp::Set {
                ids: Vec::new(),
                whole: true,
            }],
            ..GroupChange::default()
        };
        store
            .console_change_group(issuer, &group.id, &change, &bounds, 1_000)
            .unwrap()
            .unwrap();
        store
            .console_delete_group(issuer, &group.id, &bounds, 1_000)
            .unwrap()
            .unwrap();
        store.console_revoke_all(&limits, 1_000).unwrap();
        assert_eq!(
            store
                .console_list_accounts(issuer, true, 0, 10)
                .unwrap()
                .total,
            1
        );
    }
    for ddl in [
        "CREATE TABLE attenuo.x (a int)",
        "CREATE TABLE public.x (a int)",
        "CREATE TEMPORARY TABLE x (a int)",
        "DROP TABLE attenuo.leases",
        "ALTER TABLE attenuo.leases ADD COLUMN y int",
        "TRUNCATE attenuo.leases",
        "CREATE SCHEMA y",
    ] {
        let err = store.execute_batch(ddl).unwrap_err();
        assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{ddl}: {err}");
    }
    let err = PostgresLeaseStore::migrate(&runtime).unwrap_err();
    assert!(sqlstate(&err).is_some(), "{err}");
    // `run_spans` rows are never updated: the runtime role may not, and the trigger's
    // function has its `search_path` fixed (ADR-0037 section 8).
    let err = store
        .execute_batch("UPDATE attenuo.run_spans SET seq = seq")
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("42501"), "{err}");
    a.execute_batch(
        "DO $$ BEGIN IF (SELECT proconfig FROM pg_proc WHERE proname = 'run_spans_no_update' \
         AND pronamespace = 'attenuo'::regnamespace) \
         IS DISTINCT FROM ARRAY['search_path=pg_catalog, attenuo, pg_temp'] \
         THEN RAISE EXCEPTION 'search_path'; END IF; END $$",
    )
    .unwrap();
    // A schema of that name owned by another role is refused, not taken over.
    let taken = fresh("pgroles");
    a.execute_batch(&format!("CREATE SCHEMA {taken}")).unwrap();
    let err = audit::run_role_script(a, &attenuo_audit::postgres::roles_sql(&taken).unwrap())
        .unwrap_err();
    a.execute_batch(&format!("DROP SCHEMA {taken}")).unwrap();
    assert!(err.to_string().contains("not attenuo_migrate"), "{err}");
    // An existing attenuo role with more power than the script gives is refused, not kept. The
    // change and the script are one batch, so one transaction: the refusal undoes the change,
    // and no other test of this binary sees the role with it.
    let refused = audit::run_role_script(
        a,
        &format!("ALTER ROLE attenuo_prune CREATEDB; {ROLES_SQL}"),
    );
    // Had the script kept the role, the change would be committed: put the role back before
    // any assert, so a failure leaves the cluster as it was.
    a.execute_batch("ALTER ROLE attenuo_prune NOCREATEDB")
        .unwrap();
    let err = refused.expect_err("a role with CREATEDB was kept");
    assert!(err.to_string().contains("attenuo_prune"), "{err}");
    audit::run_role_script(a, ROLES_SQL).unwrap();
}

/// `url` with its user replaced by `user` (a `postgres://` URL or a `key=value` string).
fn replace_user(url: &str, user: &str) -> String {
    if let Some(rest) = url.strip_prefix("postgres://") {
        let host = rest.split_once('@').map_or(rest, |(_, h)| h);
        format!("postgres://{user}@{host}")
    } else {
        let kept: Vec<&str> = url
            .split_whitespace()
            .filter(|kv| !kv.starts_with("user="))
            .collect();
        format!("{} user={user}", kept.join(" "))
    }
}

// TLS, against a fake server: it answers the client's `SSLRequest` with `S`, runs the TLS
// handshake with the certificate it is given, and, once the handshake is through, answers the
// startup message with an error that says so.

/// A CA, and a server certificate for `name` signed by it, with its key: (CA PEM, chain, key).
fn server_cert(
    name: &str,
) -> (
    String,
    Vec<rustls::pki_types::CertificateDer<'static>>,
    rustls::pki_types::PrivateKeyDer<'static>,
) {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    // A name of its own, so that another CA of this file is another issuer.
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, fresh("test-ca"));
    let ca = rcgen::CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec![name.to_owned()])
        .unwrap()
        .signed_by(&key, &ca)
        .unwrap();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
    (ca.pem(), vec![cert.der().clone()], key)
}

const HANDSHAKE_OK: &str = "fake server: the TLS handshake went through";

/// Serve one connection on a new port; the thread answers what the server saw.
fn fake_server(
    chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
) -> (u16, std::thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut request = [0u8; 8];
        sock.read_exact(&mut request).unwrap();
        assert_eq!(request, [0, 0, 0, 8, 4, 210, 22, 47], "an SSLRequest");
        sock.write_all(b"S").unwrap();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(ring_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap();
        let mut conn = rustls::ServerConnection::new(Arc::new(config)).unwrap();
        let mut tls = rustls::Stream::new(&mut conn, &mut sock);
        let mut len = [0u8; 4];
        if let Err(e) = tls.read_exact(&mut len) {
            return format!("refused: {e}");
        }
        let mut startup = vec![0u8; u32::from_be_bytes(len) as usize - 4];
        tls.read_exact(&mut startup).unwrap();
        let mut fields = Vec::new();
        for (tag, value) in [
            (b'S', "FATAL"),
            (b'V', "FATAL"),
            (b'C', "28000"),
            (b'M', HANDSHAKE_OK),
        ] {
            fields.push(tag);
            fields.extend_from_slice(value.as_bytes());
            fields.push(0);
        }
        fields.push(0);
        let mut msg = vec![b'E'];
        msg.extend_from_slice(&(fields.len() as u32 + 4).to_be_bytes());
        msg.extend_from_slice(&fields);
        tls.write_all(&msg).unwrap();
        tls.flush().unwrap();
        "verified".into()
    });
    (port, handle)
}

/// Open a store on the fake server at `port` as `localhost`, trusting the CA in `ca_pem`.
fn tls_open(port: u16, ca_pem: &str) -> AuditError {
    tls_open_as(port, ca_pem, "localhost")
}

/// Open a store on the fake server at `port` as `host`, trusting the CA in `ca_pem`.
fn tls_open_as(port: u16, ca_pem: &str, host: &str) -> AuditError {
    let dir = tempfile::tempdir().unwrap();
    let ca_file = dir.path().join("ca.pem");
    std::fs::write(&ca_file, ca_pem).unwrap();
    let mut config = PostgresConfig::new(format!(
        "host={host} hostaddr=127.0.0.1 port={port} user=u dbname=d"
    ));
    config.tls = TlsSetting::VerifyFull {
        ca_file,
        client: None,
    };
    config.io_timeout = Duration::from_secs(10);
    match PostgresLeaseStore::open(&config, &Fence::new()) {
        Err(e) => e,
        Ok(_) => panic!("the fake server cannot open a store"),
    }
}

/// The positive control: the right CA and name get through the handshake (the fake server's
/// error after it is what comes back).
#[test]
fn tls_with_the_right_ca_and_name_gets_through() {
    let (ca, chain, key) = server_cert("localhost");
    let (port, server) = fake_server(chain, key);
    let err = tls_open(port, &ca);
    assert_eq!(server.join().unwrap(), "verified");
    assert!(format!("{err:?}").contains(HANDSHAKE_OK), "{err:?}");
}

/// A server whose certificate another CA signed is refused in the handshake.
#[test]
fn tls_with_a_wrong_ca_is_refused() {
    let (_, chain, key) = server_cert("localhost");
    let (other_ca, _, _) = server_cert("localhost");
    let (port, server) = fake_server(chain, key);
    let err = tls_open(port, &other_ca);
    let seen = server.join().unwrap();
    assert!(seen.starts_with("refused"), "{seen}");
    let text = format!("{err} {err:?}");
    assert!(!text.contains(HANDSHAKE_OK), "{text}");
    assert!(text.contains("UnknownIssuer"), "{text}");
}

/// A server whose certificate names another host is refused in the handshake.
#[test]
fn tls_with_a_wrong_host_is_refused() {
    let (ca, chain, key) = server_cert("db.example");
    let (port, server) = fake_server(chain, key);
    let err = tls_open(port, &ca);
    let seen = server.join().unwrap();
    assert!(seen.starts_with("refused"), "{seen}");
    let text = format!("{err} {err:?}");
    assert!(!text.contains(HANDSHAKE_OK), "{text}");
    assert!(text.contains("NotValidForName"), "{text}");
}

/// The name checked is the host the URL dials, whatever it is: a certificate for `db.test`
/// passes when dialing `db.test`, and one for `localhost` does not.
#[test]
fn tls_checks_the_name_dialed() {
    let (ca, chain, key) = server_cert("db.test");
    let (port, server) = fake_server(chain, key);
    let err = tls_open_as(port, &ca, "db.test");
    assert_eq!(server.join().unwrap(), "verified");
    assert!(format!("{err:?}").contains(HANDSHAKE_OK), "{err:?}");

    let (ca, chain, key) = server_cert("localhost");
    let (port, server) = fake_server(chain, key);
    let err = tls_open_as(port, &ca, "db.test");
    assert!(server.join().unwrap().starts_with("refused"));
    assert!(format!("{err:?}").contains("NotValidForName"), "{err:?}");
}

/// A server that answers the `SSLRequest` with `N` (no TLS) is refused: the client sends
/// nothing more, no startup message in the clear.
#[test]
fn a_server_without_tls_is_refused() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut request = [0u8; 8];
        sock.read_exact(&mut request).unwrap();
        assert_eq!(request, [0, 0, 0, 8, 4, 210, 22, 47], "an SSLRequest");
        sock.write_all(b"N").unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let mut rest = Vec::new();
        let _ = sock.read_to_end(&mut rest);
        rest
    });
    let (ca, _, _) = server_cert("localhost");
    let err = tls_open(port, &ca);
    let sent = server.join().unwrap();
    assert!(sent.is_empty(), "the client went on in the clear: {sent:?}");
    assert!(!format!("{err:?}").contains(HANDSHAKE_OK), "{err:?}");
}

/// No run of this test binary hangs forever: the first test that starts a node (or a
/// schema) starts a thread that aborts the process past 15 minutes, a deadlock in the
/// code under test included (a lock that never comes back cannot be timed out from inside
/// the test). A run on a loaded machine takes about a minute.
fn hang_watchdog() {
    static STARTED: std::sync::Once = std::sync::Once::new();
    STARTED.call_once(|| {
        let _ = std::thread::Builder::new()
            .name("hang-watchdog".into())
            .spawn(|| {
                let (_never, wait) = std::sync::mpsc::channel::<()>();
                let _ = wait.recv_timeout(std::time::Duration::from_secs(15 * 60));
                eprintln!(
                    "{}: still running after 15 minutes: aborting",
                    module_path!()
                );
                std::process::abort();
            });
    });
}

/// The *ring* crypto provider, as the server builds its TLS with. rustls deprecates the
/// constructor (no post-quantum key exchange); attenuo builds rustls with `ring` only.
#[allow(deprecated)]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

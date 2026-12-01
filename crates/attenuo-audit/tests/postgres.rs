//! The Postgres store's own tests (the `postgres` feature), beside the conformance suite
//! (`tests/conformance`), which runs every store case on it: the pool, the client deadline,
//! the retries of section 2 of the plan, TLS verification, the role script, the migration gate,
//! and that no password reaches an error.
//!
//! The database comes from `ATTENUO_TEST_POSTGRES_URL` (no password in it; `PGPASSWORD` gives
//! one), as for the conformance suite; without it these tests print why and pass, unless
//! `ATTENUO_REQUIRE_POSTGRES=1`. The TLS tests need no database: they talk to a fake server
//! made here.
#![cfg(feature = "postgres")]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use attenuo_audit::postgres::{DeadlineMissed, PoolExhausted, ROLES_SQL};
use attenuo_audit::{
    AuditError, IssuedLease, LeaseRegistry, LeaseSelector, PasswordSource, PostgresConfig,
    PostgresLeaseStore, TlsSetting,
};
use attenuo_core::LeaseId;
use time::OffsetDateTime;

const URL_ENV: &str = "ATTENUO_TEST_POSTGRES_URL";
const REQUIRE_ENV: &str = "ATTENUO_REQUIRE_POSTGRES";

/// The test database's config with the password from `PGPASSWORD`, or `None` after saying
/// why the test does not run.
fn base(test: &str) -> Option<PostgresConfig> {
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
fn fresh(prefix: &str) -> String {
    format!("{prefix}_{}", uuid::Uuid::new_v4().simple())
}

/// A schema of its own, migrated, dropped at the end of the test.
struct Schema {
    config: PostgresConfig,
    admin: PostgresLeaseStore,
}

impl Schema {
    fn new(mut config: PostgresConfig) -> Self {
        config.schema = fresh("pgtest");
        PostgresLeaseStore::migrate(&config).expect("migrate a fresh schema");
        let admin = PostgresLeaseStore::open(&config).expect("open it");
        Self { config, admin }
    }

    fn open(&self, edit: impl FnOnce(&mut PostgresConfig)) -> PostgresLeaseStore {
        let mut config = self.config.clone();
        edit(&mut config);
        PostgresLeaseStore::open(&config).expect("open the store")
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

fn t0() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
}

/// The SQLSTATE of a store error, if Postgres reported one.
fn sqlstate(e: &AuditError) -> Option<String> {
    let AuditError::Database(db) = e else {
        return None;
    };
    db.downcast_ref::<tokio_postgres::Error>()
        .and_then(tokio_postgres::Error::code)
        .map(|c| c.code().to_owned())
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
        c.io_timeout = Duration::from_millis(500);
        c.statement_timeout = Duration::from_secs(3);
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
    let store = schema.open(|_| {});
    let err = store
        .with_write_tx(|_, tx| tx.batch("INSERT INTO commit_fail VALUES (1)"))
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("40001"), "{err:?}");
    assert_eq!(store.write_counters(), (1, 1), "run once");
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
    let err = PostgresLeaseStore::open(&bare).unwrap_err();
    assert!(err.to_string().contains("not migrated"), "{err}");

    let a = &schema.admin;
    a.execute_batch(
        "INSERT INTO schema_migrations (version, compatible_from, description) \
         VALUES (11, 10, 'a later step this build can run on')",
    )
    .unwrap();
    PostgresLeaseStore::open(&schema.config).expect("compatible");
    a.execute_batch(
        "INSERT INTO schema_migrations (version, compatible_from, description) \
         VALUES (12, 12, 'a later step this build cannot run on')",
    )
    .unwrap();
    let err = PostgresLeaseStore::open(&schema.config).unwrap_err();
    assert!(
        matches!(err, AuditError::SchemaTooNew { found: 12, .. }),
        "{err:?}"
    );
    let err = PostgresLeaseStore::migrate(&schema.config).unwrap_err();
    assert!(matches!(err, AuditError::SchemaTooNew { .. }), "{err:?}");
    a.execute_batch("DELETE FROM schema_migrations WHERE version >= 10")
        .unwrap();
    let err = PostgresLeaseStore::open(&schema.config).unwrap_err();
    assert!(err.to_string().contains("version 9"), "{err}");
}

/// A wrong password is refused without the password in the error, its `Debug` output, or the
/// config's; a password file is read for each connection.
#[test]
fn a_wrong_password_is_never_shown() {
    let Some(base) = base("a_wrong_password_is_never_shown") else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("pw");
    let secret = fresh("wrong");
    std::fs::write(&file, format!("{secret}\n")).unwrap();
    let mut config = base;
    config.schema = fresh("pgpw");
    config.password = PasswordSource::File(file);
    let err = PostgresLeaseStore::migrate(&config).unwrap_err();
    let text = format!("{err} {err:?} {config:?}");
    assert!(!text.contains(&secret), "{text}");
    assert_eq!(sqlstate(&err).as_deref(), Some("28P01"), "{text}");
}

/// The role script runs twice without error; the runtime login can use the lease store and
/// can create, drop or alter nothing, nor make temporary tables. Needs a superuser.
#[test]
fn the_role_script_limits_the_runtime_role() {
    let Some(base) = base("the_role_script_limits_the_runtime_role") else {
        return;
    };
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
    a.execute_batch(ROLES_SQL).unwrap();
    a.execute_batch(ROLES_SQL).unwrap();
    // Passwords made here, for this run only.
    let dir = tempfile::tempdir().unwrap();
    let login = |role: &str| {
        let pw = fresh("pw");
        a.execute_batch(&format!("ALTER ROLE {role} PASSWORD '{pw}'"))
            .unwrap();
        let file = dir.path().join(role);
        std::fs::write(&file, &pw).unwrap();
        let url = base.url.clone();
        let mut config = PostgresConfig::new(replace_user(&url, role));
        config.password = PasswordSource::File(file);
        config.schema = "attenuo".into();
        config
    };
    let migrate = login("attenuo_migrate");
    PostgresLeaseStore::migrate(&migrate).unwrap();
    let runtime = login("attenuo_runtime_a");
    let store = PostgresLeaseStore::open(&runtime).unwrap();
    let lease = LeaseId::new(fresh("lease"));
    store.register(&lease, None, t0()).unwrap();
    store.revoke(&lease, "test", t0()).unwrap();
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
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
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
    let dir = tempfile::tempdir().unwrap();
    let ca_file = dir.path().join("ca.pem");
    std::fs::write(&ca_file, ca_pem).unwrap();
    let mut config = PostgresConfig::new(format!(
        "host=localhost hostaddr=127.0.0.1 port={port} user=u dbname=d"
    ));
    config.tls = TlsSetting::VerifyFull {
        ca_file,
        client: None,
    };
    config.io_timeout = Duration::from_secs(10);
    match PostgresLeaseStore::open(&config) {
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

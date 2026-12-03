//! How the store connects and keeps connections: without TLS only to a socket or a loopback
//! address and only with SCRAM (against fake servers), the session timeouts, calls from async
//! code, and the pool dropping a connection that may not be used again.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::{Duration, Instant};

use attenuo_audit::postgres::{DeadlineMissed, MIN_SCRAM_ITERATIONS, NOT_SCRAM, WEAK_SCRAM};
use attenuo_audit::{
    AuditError, LeaseRegistry, PasswordSource, PostgresConfig, PostgresLeaseStore,
};
use attenuo_core::LeaseId;

use crate::{base, eventually, fresh, hold, sqlstate, t0, wait_blocked, write_secret, Schema};

const REACHED: &str = "fake server: reached without TLS";

/// Read a startup message (no type byte: a length, then the body).
fn read_startup(sock: &mut impl Read) {
    let mut len = [0u8; 4];
    sock.read_exact(&mut len).unwrap();
    let mut body = vec![0u8; u32::from_be_bytes(len) as usize - 4];
    sock.read_exact(&mut body).unwrap();
    assert_eq!(&body[..4], &[0, 3, 0, 0], "a startup message, protocol 3.0");
}

/// A message: its type, its length, its body.
fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend_from_slice(&(u32::try_from(body.len()).unwrap() + 4).to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// An `ErrorResponse` with `text` as its message.
fn error_message(text: &str) -> Vec<u8> {
    let mut fields = Vec::new();
    for (tag, value) in [
        (b'S', "FATAL"),
        (b'V', "FATAL"),
        (b'C', "28000"),
        (b'M', text),
    ] {
        fields.push(tag);
        fields.extend_from_slice(value.as_bytes());
        fields.push(0);
    }
    fields.push(0);
    message(b'E', &fields)
}

/// An authentication request: its code, then `rest`.
fn auth_request(code: u32, rest: &[u8]) -> Vec<u8> {
    let mut body = code.to_be_bytes().to_vec();
    body.extend_from_slice(rest);
    message(b'R', &body)
}

/// Serve one client on `sock`: read its startup message, then send `reply` and answer what
/// the client sent after it (until it closes, at most 20 s).
fn serve(mut sock: impl Read + Write, reply: &[u8]) -> Vec<u8> {
    read_startup(&mut sock);
    sock.write_all(reply).unwrap();
    sock.flush().unwrap();
    let mut rest = Vec::new();
    let _ = sock.read_to_end(&mut rest);
    rest
}

/// The first client of a non-blocking listener, or `None` when none came within 30 s, so a
/// test whose client never connects fails instead of hanging.
fn accept<S>(mut try_accept: impl FnMut() -> std::io::Result<S>) -> Option<S> {
    let mut sock = None;
    eventually(|| {
        sock = try_accept().ok();
        sock.is_some()
    });
    sock
}

/// A fake server on `127.0.0.1` that sends `reply` to the first client; the thread answers
/// what the client sent after it.
fn tcp_fake(reply: Vec<u8>) -> (u16, std::thread::JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let handle = std::thread::spawn(move || {
        let Some(sock) = accept(|| listener.accept().map(|(s, _)| s)) else {
            return b"no client came".to_vec();
        };
        sock.set_nonblocking(false).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        serve(sock, &reply)
    });
    (port, handle)
}

/// The same on a Unix socket in `dir`, for port 5999.
fn unix_fake(dir: &std::path::Path, reply: Vec<u8>) -> std::thread::JoinHandle<Vec<u8>> {
    let listener = std::os::unix::net::UnixListener::bind(dir.join(".s.PGSQL.5999")).unwrap();
    listener.set_nonblocking(true).unwrap();
    std::thread::spawn(move || {
        let Some(sock) = accept(|| listener.accept().map(|(s, _)| s)) else {
            return b"no client came".to_vec();
        };
        sock.set_nonblocking(false).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        serve(sock, &reply)
    })
}

/// A config for `url` with a password from a private file in `dir`.
fn with_password(url: String, dir: &std::path::Path) -> PostgresConfig {
    let file = dir.join("pw");
    write_secret(&file, &fresh("pw"));
    let mut config = PostgresConfig::new(url);
    config.password = PasswordSource::File(file);
    config.io_timeout = Duration::from_secs(10);
    config
}

fn open_err(config: &PostgresConfig) -> AuditError {
    match PostgresLeaseStore::open(config, &attenuo_audit::Fence::new()) {
        Err(e) => e,
        Ok(_) => panic!("a fake server cannot open a store"),
    }
}

/// A Unix socket is reached (it used to fail before connecting, on an empty TLS name).
#[test]
fn a_unix_socket_is_reached() {
    let dir = tempfile::tempdir().unwrap();
    let server = unix_fake(dir.path(), error_message(REACHED));
    let config = with_password(
        format!("host={} port=5999 user=u dbname=d", dir.path().display()),
        dir.path(),
    );
    let err = open_err(&config);
    server.join().unwrap();
    assert!(format!("{err:?}").contains(REACHED), "{err:?}");
}

/// The store opens over the real server's Unix socket, when the tests are given one
/// (`ATTENUO_TEST_POSTGRES_SOCKET_URL`, password from `PGPASSWORD`).
#[test]
fn a_store_opens_over_a_unix_socket() {
    let Ok(url) = std::env::var("ATTENUO_TEST_POSTGRES_SOCKET_URL") else {
        eprintln!("a_store_opens_over_a_unix_socket: skipped, no socket URL given");
        return;
    };
    let mut config = PostgresConfig::new(url);
    if std::env::var_os("PGPASSWORD").is_some() {
        config.password = PasswordSource::Env("PGPASSWORD".into());
    }
    let schema = Schema::new(config);
    let store = schema.open(|_| {});
    store.register(&LeaseId::new("l"), None, t0()).unwrap();
}

/// A server that asks for a cleartext or MD5 password over TCP or a Unix socket without TLS
/// gets no password: the client closes without sending one.
#[test]
fn cleartext_and_md5_requests_get_no_password() {
    for (what, request) in [
        ("cleartext", auth_request(3, &[])),
        ("md5", auth_request(5, &[1, 2, 3, 4])),
    ] {
        let dir = tempfile::tempdir().unwrap();
        // `localhost` is taken as 127.0.0.1 (then ::1), never looked up.
        let (port, server) = tcp_fake(request.clone());
        let config = with_password(
            format!("host=localhost port={port} user=u dbname=d"),
            dir.path(),
        );
        let err = open_err(&config);
        let sent = server.join().unwrap();
        assert!(sent.is_empty(), "{what} over TCP: the client sent {sent:?}");
        assert!(format!("{err:?}").contains(NOT_SCRAM), "{what}: {err:?}");

        let server = unix_fake(dir.path(), request);
        let config = with_password(
            format!("host={} port=5999 user=u dbname=d", dir.path().display()),
            dir.path(),
        );
        let err = open_err(&config);
        let sent = server.join().unwrap();
        assert!(
            sent.is_empty(),
            "{what} over a socket: the client sent {sent:?}"
        );
        assert!(format!("{err:?}").contains(NOT_SCRAM), "{what}: {err:?}");
    }
}

/// The positive control: a server that asks for SCRAM gets the client's first SCRAM message
/// (which carries no password).
#[test]
fn a_scram_request_is_answered() {
    let dir = tempfile::tempdir().unwrap();
    let (port, server) = tcp_fake(auth_request(10, b"SCRAM-SHA-256\0\0"));
    let config = with_password(
        format!("host=127.0.0.1 port={port} user=u dbname=d"),
        dir.path(),
    );
    let _ = open_err(&config);
    let sent = server.join().unwrap();
    assert_eq!(sent.first(), Some(&b'p'), "{sent:?}");
    assert!(sent.windows(13).any(|w| w == b"SCRAM-SHA-256"), "{sent:?}");
}

/// A fake SCRAM server on `127.0.0.1`: it asks for SCRAM, answers the client's first message
/// with a challenge of `iterations`, and returns what the client sent after that challenge.
fn scram_fake(iterations: u32) -> (u16, std::thread::JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let handle = std::thread::spawn(move || {
        let Some(mut sock) = accept(|| listener.accept().map(|(s, _)| s)) else {
            return b"no client came".to_vec();
        };
        sock.set_nonblocking(false).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        read_startup(&mut sock);
        sock.write_all(&auth_request(10, b"SCRAM-SHA-256\0\0"))
            .unwrap();
        // The client's first message: `p`, a length, the mechanism, then `n,,n=,r=<nonce>`.
        let mut head = [0u8; 5];
        sock.read_exact(&mut head).unwrap();
        assert_eq!(head[0], b'p');
        let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
        let mut body = vec![0u8; len - 4];
        sock.read_exact(&mut body).unwrap();
        let text = String::from_utf8_lossy(&body).into_owned();
        // The nonce follows the first `,r=`: it is printable text without a comma, and may
        // itself hold `r=`, so the last `r=` is not where it starts.
        let nonce = text.split_once(",r=").unwrap().1.to_owned();
        let challenge = format!("r={nonce}srv,s=c2FsdHNhbHRzYWx0,i={iterations}");
        sock.write_all(&auth_request(11, challenge.as_bytes()))
            .unwrap();
        sock.flush().unwrap();
        // The client's next message, if any (the client closes instead when it refuses).
        let mut head = [0u8; 5];
        if sock.read_exact(&mut head).is_err() {
            return Vec::new();
        }
        let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
        let mut rest = head.to_vec();
        rest.resize(len + 1, 0);
        sock.read_exact(&mut rest[5..]).unwrap();
        let _ = sock.write_all(&error_message(REACHED));
        rest
    });
    (port, handle)
}

/// A server that asks for SCRAM with a cheap iteration count (1) gets no client proof; one
/// that asks for 4096, the Postgres default, gets it.
#[test]
fn a_cheap_scram_challenge_gets_no_proof() {
    let dir = tempfile::tempdir().unwrap();
    let (port, server) = scram_fake(1);
    let config = with_password(
        format!("host=127.0.0.1 port={port} user=u dbname=d"),
        dir.path(),
    );
    let err = open_err(&config);
    let sent = server.join().unwrap();
    assert!(sent.is_empty(), "the client sent {sent:?}");
    assert!(format!("{err:?}").contains(WEAK_SCRAM), "{err:?}");

    let (port, server) = scram_fake(MIN_SCRAM_ITERATIONS);
    let config = with_password(
        format!("host=127.0.0.1 port={port} user=u dbname=d"),
        dir.path(),
    );
    let err = open_err(&config);
    let sent = server.join().unwrap();
    assert_eq!(sent.first(), Some(&b'p'), "{sent:?} ({err:?})");
    assert!(sent.windows(2).any(|w| w == b"p="), "a proof: {sent:?}");
}

/// A read outside a transaction that waits for a lock is cancelled by the server
/// (`lock_timeout` of the session), long before the method's deadline: the backend does not
/// keep waiting after the call is given up.
#[test]
fn a_blocked_read_is_cancelled_by_the_server() {
    let Some(base) = base("a_blocked_read_is_cancelled_by_the_server") else {
        return;
    };
    let schema = Schema::new(base);
    let gate = schema.open(|_| {});
    let store = schema.open(|c| {
        c.lock_timeout = Duration::from_millis(200);
        c.io_timeout = Duration::from_secs(30);
    });
    let lease = LeaseId::new("l");
    store.register(&lease, None, t0()).unwrap();
    std::thread::scope(|scope| {
        let locked = hold(
            scope,
            &gate,
            "LOCK TABLE lease_bindings IN ACCESS EXCLUSIVE MODE".into(),
            true,
        );
        let start = Instant::now();
        let err = store.binding(&lease).unwrap_err();
        locked.finish();
        assert_eq!(sqlstate(&err).as_deref(), Some("55P03"), "{err:?}");
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "{:?}",
            start.elapsed()
        );
    });
}

/// The store works when called on a thread that runs a Tokio runtime (an async task, a
/// `spawn_blocking` thread), where blocking on its own runtime would panic.
#[test]
fn the_store_can_be_called_from_async_code() {
    let Some(base) = base("the_store_can_be_called_from_async_code") else {
        return;
    };
    let schema = Schema::new(base);
    let store = std::sync::Arc::new(schema.open(|c| c.pool_size = 2));
    let current = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    current.block_on(async {
        store.register(&LeaseId::new("a"), None, t0()).unwrap();
    });
    let multi = tokio::runtime::Runtime::new().unwrap();
    let s = store.clone();
    multi
        .block_on(async move {
            let s2 = s.clone();
            tokio::spawn(async move { s2.register(&LeaseId::new("b"), None, t0()) })
                .await
                .unwrap()
                .unwrap();
            tokio::task::spawn_blocking(move || s.register(&LeaseId::new("c"), None, t0()))
                .await
                .unwrap()
        })
        .unwrap();
    for l in ["a", "b", "c"] {
        assert!(store
            .is_active(&LeaseId::new(l), t0() - Duration::from_secs(1))
            .unwrap());
    }
}

/// A read past the method's deadline drops its connection: the next call gets a new one.
#[test]
fn a_read_past_its_deadline_drops_the_connection() {
    let Some(base) = base("a_read_past_its_deadline_drops_the_connection") else {
        return;
    };
    let schema = Schema::new(base);
    let store = schema.open(|c| {
        c.pool_size = 1;
        // Opening the store runs under this deadline too, so it leaves room for a loaded machine.
        c.io_timeout = Duration::from_secs(2);
        c.statement_timeout = Duration::from_secs(30);
    });
    let before = store.backend_pid().unwrap();
    let err = store.execute_batch("SELECT pg_sleep(10)").unwrap_err();
    let AuditError::Database(db) = &err else {
        panic!("{err:?}")
    };
    assert!(db.downcast_ref::<DeadlineMissed>().is_some(), "{err:?}");
    assert_ne!(store.backend_pid().unwrap(), before);
}

/// A connection whose backend ends (terminated by an administrator) is not used again.
#[test]
fn a_terminated_backend_is_replaced() {
    let Some(base) = base("a_terminated_backend_is_replaced") else {
        return;
    };
    let schema = Schema::new(base);
    let store = schema.open(|c| {
        c.pool_size = 1;
        c.statement_timeout = Duration::from_secs(60);
        c.io_timeout = Duration::from_secs(60);
    });
    let before = store.backend_pid().unwrap();
    std::thread::scope(|scope| {
        let sleeping = scope.spawn(|| store.execute_batch("SELECT pg_sleep(20)"));
        assert!(eventually(|| {
            schema
                .admin
                .execute_batch(&format!(
                    "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_stat_activity \
                     WHERE pid = {before} AND query LIKE 'SELECT pg_sleep%') \
                     THEN RAISE EXCEPTION 'not yet'; END IF; END $$"
                ))
                .is_ok()
        }));
        schema
            .admin
            .execute_batch(&format!("SELECT pg_terminate_backend({before})"))
            .unwrap();
        assert!(sleeping.join().unwrap().is_err());
    });
    let after = store.backend_pid().unwrap();
    assert_ne!(after, before);
}

/// An idle connection whose backend ended while it sat in the pool (a database restart, a
/// failover, an administrator's `pg_terminate_backend`) is not handed out: the next call
/// gets a new connection and succeeds, instead of failing once per pooled connection.
#[test]
fn an_idle_connection_whose_backend_ended_is_not_handed_out() {
    let Some(base) = base("an_idle_connection_whose_backend_ended_is_not_handed_out") else {
        return;
    };
    let schema = Schema::new(base);
    let store = schema.open(|c| c.pool_size = 1);
    let before = store.backend_pid().unwrap();
    schema
        .admin
        .execute_batch(&format!("SELECT pg_terminate_backend({before})"))
        .unwrap();
    // The backend is gone once the server no longer lists it.
    assert!(eventually(|| {
        schema
            .admin
            .execute_batch(&format!(
                "DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid = {before}) \
                 THEN RAISE EXCEPTION 'not yet'; END IF; END $$"
            ))
            .is_ok()
    }));
    let after = store
        .backend_pid()
        .expect("a call after the idle backend ended");
    assert_ne!(after, before);
}

/// A connection older than its lifetime is closed instead of reused.
#[test]
fn a_connection_past_its_lifetime_is_replaced() {
    let Some(base) = base("a_connection_past_its_lifetime_is_replaced") else {
        return;
    };
    let schema = Schema::new(base);
    let kept = schema.open(|c| c.pool_size = 1);
    assert_eq!(kept.backend_pid().unwrap(), kept.backend_pid().unwrap());
    let short = schema.open(|c| {
        c.pool_size = 1;
        c.max_connection_lifetime = Duration::from_nanos(1);
    });
    assert_ne!(short.backend_pid().unwrap(), short.backend_pid().unwrap());
}

/// The password file is read again for each new connection: a wrong password there fails the
/// next connection, and the right one back lets the one after in.
#[test]
fn the_password_file_is_read_for_each_connection() {
    let Some(base) = base("the_password_file_is_read_for_each_connection") else {
        return;
    };
    let Ok(password) = std::env::var("PGPASSWORD") else {
        eprintln!("the_password_file_is_read_for_each_connection: skipped, no PGPASSWORD");
        return;
    };
    let schema = Schema::new(base);
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("pw");
    write_secret(&file, &password);
    let store = schema.open(|c| {
        c.pool_size = 1;
        c.max_connection_lifetime = Duration::from_nanos(1);
        c.password = PasswordSource::File(file.clone());
    });
    store.backend_pid().unwrap();
    write_secret(&file, &fresh("wrong"));
    let err = store.backend_pid().unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("28P01"), "{err:?}");
    write_secret(&file, &password);
    store.backend_pid().unwrap();
}

/// A migration waits for the migration lock, so two never run at once.
#[test]
fn a_migration_takes_the_migration_lock() {
    let Some(base) = base("a_migration_takes_the_migration_lock") else {
        return;
    };
    let schema = Schema::new(base.clone());
    let holder = schema.open(|_| {});
    let mut target = base;
    target.schema = fresh("pgmig");
    let lock = PostgresLeaseStore::lock_key(&target.schema, "migrate", &[]);
    std::thread::scope(|scope| {
        let held = hold(
            scope,
            &holder,
            format!("SELECT pg_advisory_xact_lock({lock})"),
            true,
        );
        let target = &target;
        let migration = scope.spawn(move || PostgresLeaseStore::migrate(target));
        let waited = wait_blocked(&schema.admin, held.pid, 1, || migration.is_finished());
        held.finish();
        migration.join().unwrap().unwrap();
        assert!(waited, "the migration did not wait for the lock");
    });
    schema
        .admin
        .execute_batch(&format!("DROP SCHEMA {} CASCADE", target.schema))
        .unwrap();
}

/// A server's error keeps its code and message only: the `DETAIL` of a check violation
/// (`Failing row contains (...)`) reaches neither the error's text nor its `Debug` output.
#[test]
fn a_server_error_never_carries_row_values() {
    let Some(base) = base("a_server_error_never_carries_row_values") else {
        return;
    };
    let schema = Schema::new(base);
    let store = schema.open(|_| {});
    let value = fresh("rowvalue");
    let err = store
        .with_write_tx(|_, tx| {
            tx.batch(&format!(
                "INSERT INTO run_span_counts (chain_id, spans) VALUES ('{value}', 0)"
            ))
        })
        .unwrap_err();
    assert_eq!(sqlstate(&err).as_deref(), Some("23514"), "{err:?}");
    let text = format!("{err} {err:?}");
    assert!(!text.contains(&value), "{text}");
    assert!(text.contains("run_span_counts"), "{text}");
}

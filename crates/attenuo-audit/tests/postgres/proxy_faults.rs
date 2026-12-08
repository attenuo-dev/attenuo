//! Network faults between a node and Postgres (plan PR 10, scope 1), through a TCP proxy in
//! the test: the node's connections go through it, the test's own and the other node's do
//! not. The proxy passes bytes, holds them (a peer that stops answering: what the node sees
//! when the network drops its packets), or cuts every connection.
//!
//! What is checked here is the fact the fence rests on when a leader is cut off while it
//! holds a write transaction: the takeover waits for the transaction's share lock on the
//! epoch row, and the database ends that transaction at `idle_in_transaction_timeout`, so the
//! wait is bounded and the cut-off write commits nothing.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use attenuo_audit::{
    AuditError, AuditSink, Fence, FenceScope, LeaderRole, PostgresAudit, PostgresConfig,
};

use crate::audit::issuer;
use crate::cluster::Bare;
use crate::common::record;

/// How the proxy treats the bytes of every connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Pass,
    /// Bytes are read and held, never passed on.
    Hold,
}

struct Shared {
    mode: Mutex<Mode>,
    changed: Condvar,
    conns: Mutex<Vec<TcpStream>>,
    stop: AtomicBool,
}

/// A TCP proxy on 127.0.0.1 in front of the test's database.
struct Proxy {
    port: u16,
    shared: Arc<Shared>,
}

impl Proxy {
    /// A proxy to the host and port of `config`'s URL.
    fn new(config: &PostgresConfig) -> Self {
        let target = target_of(&config.url);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let shared = Arc::new(Shared {
            mode: Mutex::new(Mode::Pass),
            changed: Condvar::new(),
            conns: Mutex::new(Vec::new()),
            stop: AtomicBool::new(false),
        });
        let s = Arc::clone(&shared);
        std::thread::spawn(move || {
            for client in listener.incoming() {
                if s.stop.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(client) = client else { continue };
                let Ok(server) = TcpStream::connect(&target[..]) else {
                    continue;
                };
                {
                    let mut conns = s.conns.lock().unwrap();
                    conns.push(client.try_clone().unwrap());
                    conns.push(server.try_clone().unwrap());
                }
                pump(
                    Arc::clone(&s),
                    client.try_clone().unwrap(),
                    server.try_clone().unwrap(),
                );
                pump(Arc::clone(&s), server, client);
            }
        });
        Self { port, shared }
    }

    /// `config` with its URL's host and port replaced by the proxy's.
    fn route(&self, config: &PostgresConfig) -> PostgresConfig {
        let mut c = config.clone();
        let (host, port) = host_port(&config.url);
        c.url = config.url.replacen(
            &format!("@{host}:{port}/"),
            &format!("@127.0.0.1:{}/", self.port),
            1,
        );
        assert_ne!(
            c.url, config.url,
            "the URL was not routed through the proxy"
        );
        c
    }

    fn set(&self, mode: Mode) {
        *self.shared.mode.lock().unwrap() = mode;
        self.shared.changed.notify_all();
    }

    /// Cut every connection open now; new ones pass.
    fn cut(&self) {
        for c in self.shared.conns.lock().unwrap().drain(..) {
            let _ = c.shutdown(Shutdown::Both);
        }
        self.set(Mode::Pass);
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        self.cut();
        let _ = TcpStream::connect(("127.0.0.1", self.port));
    }
}

/// Copy `from` to `to` while the mode is `Pass`; in `Hold`, keep what was read until the
/// mode changes or the connection is cut.
fn pump(shared: Arc<Shared>, mut from: TcpStream, mut to: TcpStream) {
    std::thread::spawn(move || {
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = match from.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let mut mode = shared.mode.lock().unwrap();
            while *mode == Mode::Hold && !shared.stop.load(Ordering::SeqCst) {
                mode = shared.changed.wait(mode).unwrap();
            }
            drop(mode);
            if to.write_all(&buf[..n]).is_err() {
                break;
            }
        }
        let _ = to.shutdown(Shutdown::Both);
        let _ = from.shutdown(Shutdown::Both);
    });
}

/// The host and port of a `postgres://user@host:port/db` URL.
fn host_port(url: &str) -> (String, String) {
    let rest = url.split_once('@').expect("a URL with a user").1;
    let hostport = rest.split('/').next().unwrap();
    let (host, port) = hostport.rsplit_once(':').unwrap_or((hostport, "5432"));
    (host.to_owned(), port.to_owned())
}

fn target_of(url: &str) -> Vec<std::net::SocketAddr> {
    let (host, port) = host_port(url);
    format!("{host}:{port}")
        .to_socket_addrs()
        .expect("resolve the database's host")
        .collect()
}

/// A leader cut off from the database while its append holds the epoch row's share lock
/// (plan PR 10, fault 1.6): the takeover of another node waits for that lock, the database
/// ends the cut-off transaction at its `idle_in_transaction_timeout`, and the takeover goes
/// through. The append commits nothing, its caller is not told it succeeded, and once the
/// network is back the deposed node's next append is refused.
#[test]
fn a_cut_off_leader_holding_the_share_lock_delays_the_takeover_only_until_the_database_ends_it() {
    let Some(db) = Bare::new("a_cut_off_leader_holding_the_share_lock") else {
        return;
    };
    let proxy = Proxy::new(&db.config);
    let mut via = proxy.route(&db.config);
    // Long enough for the test to see the takeover blocked before the database ends the
    // cut-off transaction: everything between the hold and that look runs inside it.
    via.idle_in_transaction_timeout = Duration::from_secs(3);
    via.io_timeout = Duration::from_secs(8);
    // So that only `idle_in_transaction_timeout` ends the cut-off transaction (Postgres 17).
    via.transaction_timeout = Duration::from_secs(60);
    let mut lease = {
        let mut c = attenuo_audit::LeaderConfig::new("a");
        c.ttl = Duration::from_secs(30);
        c.renew_every = Duration::from_secs(1);
        c.margin = Duration::from_secs(1);
        attenuo_audit::LeaderLease::new(&via, c).unwrap()
    };
    assert_eq!(lease.tick().unwrap(), LeaderRole::Leader { epoch: 1 });
    let fence: Fence = lease.fence();
    fence.require_admission();
    assert!(fence.begin_takeover(1, 1, 1));
    assert!(fence.open_background(1, 1, 1));
    assert!(fence.admit(1, 1, 1));
    let log = Arc::new(
        PostgresAudit::open(&via, &fence)
            .unwrap()
            .with_drain_interval(Duration::from_secs(3600))
            .with_checkpointing(issuer().detached_signer(), 1_000),
    );
    let scope = FenceScope::Term { term: 1, epoch: 1 };
    scope.run(|| log.append(record(1))).unwrap();

    // Opened before the hold, so that connecting takes no part of the cut-off transaction's
    // idle time.
    let watcher = db.store(&Fence::new());

    // The second append is cut off after its rows, holding the share lock.
    let (held_tx, held) = mpsc::channel();
    let shared = Arc::clone(&proxy.shared);
    log.before_next_append_commit(move || {
        *shared.mode.lock().unwrap() = Mode::Hold;
        shared.changed.notify_all();
        held_tx.send(()).unwrap();
    });
    let rec = record(2);
    let rid = rec.id.to_string();
    let writer = {
        let log = Arc::clone(&log);
        std::thread::spawn(move || scope.run(|| log.append(rec)))
    };
    held.recv().unwrap();
    // Every backend of the cut-off node that holds the epoch's lock: besides the append,
    // another of its connections may be in a transaction when the proxy holds, and a takeover
    // waits for each share holder of the epoch row in turn, so it may be seen waiting on
    // either.
    let holders = pids_of(
        &db.admin,
        &format!(
            "SELECT DISTINCT pid FROM pg_locks \
             WHERE relation = '{}.cluster_epoch'::regclass AND granted \
             AND pid <> pg_backend_pid()",
            db.config.schema
        ),
    );
    assert!(
        !holders.is_empty(),
        "the cut-off append holds no lock on the epoch row"
    );

    // Node `b` (not behind the proxy) takes over: it waits for the cut-off transaction. Its
    // connection is the one backend made after this list (node `a`'s, behind the held proxy,
    // run nothing), so a backend of `a` waiting on the append is never taken for it.
    let before = pids_of(&watcher, "SELECT pid FROM pg_stat_activity");
    db.run_out();
    let started = Instant::now();
    let other = std::thread::spawn({
        let mut b = db.lease("b", 30_000, 1_000, 1_000);
        move || {
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                match b.tick() {
                    Ok(LeaderRole::Leader { epoch }) => return (b, epoch),
                    _ if Instant::now() < deadline => {}
                    other => panic!("b did not take over: {other:?}"),
                }
            }
        }
    });
    assert!(
        wait_blocked_by_any(&watcher, &holders, &before, || other.is_finished()),
        "the takeover did not wait for the cut-off transaction"
    );
    let (_b, epoch) = other.join().unwrap();
    assert_eq!(epoch, 2);
    let waited = started.elapsed();
    assert!(
        waited < Duration::from_secs(10),
        "the takeover waited {waited:?} for a cut-off transaction"
    );

    // The cut-off append: no success, nothing committed.
    let answer = writer.join().unwrap();
    assert!(answer.is_err(), "the cut-off append answered {answer:?}");
    assert_eq!(
        db.value(&format!(
            "SELECT count(*) FROM audit WHERE record_id = '{rid}'"
        )),
        0,
        "the cut-off append committed"
    );
    // The network is back: the deposed node's next append is refused, by the database or
    // by its own fence, and writes nothing.
    proxy.cut();
    let late = record(3);
    let late_id = late.id.to_string();
    let refused = scope.run(|| log.append(late));
    assert!(
        matches!(
            refused,
            Err(AuditError::LeaderFenced { .. } | AuditError::NotLeader { .. })
        ),
        "the deposed node's append answered {refused:?}"
    );
    assert_eq!(
        db.value(&format!(
            "SELECT count(*) FROM audit WHERE record_id = '{late_id}'"
        )),
        0
    );
    assert_eq!(db.value("SELECT count(*) FROM audit WHERE epoch = 2"), 0);
    assert_eq!(
        db.value("SELECT max(seq) FROM audit"),
        db.value("SELECT seq FROM audit_head")
    );
}

/// The pids `sql` lists (one `pid` column), read on `store`.
fn pids_of(store: &attenuo_audit::PostgresLeaseStore, sql: &str) -> Vec<i32> {
    store
        .with_raw_tx(|tx| {
            tx.value_text(&format!(
                "SELECT coalesce(string_agg(pid::text, ','), '') FROM ({sql}) p"
            ))
        })
        .unwrap()
        .split(',')
        .filter(|p| !p.is_empty())
        .map(|p| p.parse().unwrap())
        .collect()
}

/// [`crate::wait_blocked`] for a backend not in `before` (made since) that waits, directly or
/// through other waiters, for a lock one of `holders` holds; or `done` says the waiter finished
/// first. True when it waits.
fn wait_blocked_by_any(
    watcher: &attenuo_audit::PostgresLeaseStore,
    holders: &[i32],
    before: &[i32],
    done: impl Fn() -> bool,
) -> bool {
    let list = |pids: &[i32]| {
        pids.iter()
            .map(i32::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    let sql = format!(
        "WITH RECURSIVE w (pid) AS ( \
             SELECT a.pid FROM pg_stat_activity a \
             WHERE pg_blocking_pids(a.pid) && '{{{}}}'::int[] \
           UNION \
             SELECT a.pid FROM pg_stat_activity a JOIN w ON w.pid = ANY (pg_blocking_pids(a.pid)) \
         ) SELECT count(*) FROM w WHERE NOT (pid = ANY ('{{{}}}'::int[]))",
        list(holders),
        list(before)
    );
    let mut blocked = false;
    crate::eventually(|| {
        blocked = watcher.with_raw_tx(|tx| tx.value_i64(&sql)).unwrap() >= 1;
        blocked || done()
    });
    blocked
}

//! A bounded pool of connections with a checkout timeout, and one connection's synchronous
//! face over `tokio-postgres`.
//!
//! **Pool.** At most `size` connections are open at once. A caller takes an idle one, opens a
//! new one while the pool is below its size, or waits for one to come back, at most
//! `checkout_timeout`; past it the call fails with [`PoolExhausted`] instead of queueing
//! without bound. A connection goes back to the pool only when it is still usable (no I/O
//! error, no deadline missed, no transaction left open, younger than its lifetime); any other
//! is dropped, which closes its socket.
//!
//! **Connection.** Each connection owns a private current-thread Tokio runtime that drives its
//! socket only while a call waits on it (the shape of the synchronous `postgres` crate), so the
//! store traits stay synchronous. Every call runs under the deadline of the store method that
//! makes it: a call still waiting when the deadline passes is abandoned and the connection is
//! dropped (`DeadlineMissed`), so a hung network or server never holds a caller longer than
//! the method's I/O budget. Statements are prepared once per connection and kept.
//!
//! **Called from async code.** A thread that runs a Tokio runtime cannot block on another
//! (`block_on` panics there). On such a thread, which includes a `spawn_blocking` thread, each
//! call is run on a short-lived helper thread instead, so the store never panics. It still
//! blocks the calling thread for the call: the server must call the store from blocking
//! threads (`spawn_blocking`), never directly from an async task. A `spawn_blocking` thread
//! looks like an async one from inside (`Handle::try_current` succeeds on both), so a caller
//! that knows it runs on one says so with [`on_blocking_thread`], and its calls skip the
//! helper thread.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use tokio_postgres::types::ToSql;
use tokio_postgres::{Row, Statement};

use crate::error::{AuditError, DatabaseError};

std::thread_local! {
    /// How deep this thread is inside [`on_blocking_thread`].
    static BLOCKING_DEPTH: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Calls run on a helper thread, counted for the tests.
static HELPER_RUNS: AtomicU64 = AtomicU64::new(0);

/// How many store calls ran on a helper thread since the process started (for the tests).
#[cfg(any(test, feature = "testing"))]
pub fn helper_thread_runs() -> u64 {
    HELPER_RUNS.load(Ordering::Relaxed)
}

/// Run `f`, telling the store that this thread may block on a call directly: the store's
/// calls inside `f` skip the helper thread a thread inside a Tokio runtime otherwise needs.
///
/// Only for a thread where a runtime's `block_on` works: a plain thread or a closure that
/// `tokio::task::spawn_blocking` runs. Never call it from an async task or inside another
/// `block_on`, where a store call inside `f` would panic. The mark ends with `f`, also on a
/// panic, so a pool thread that later runs async work does not keep it.
pub fn on_blocking_thread<R>(f: impl FnOnce() -> R) -> R {
    struct Mark;
    impl Drop for Mark {
        fn drop(&mut self) {
            BLOCKING_DEPTH.with(|d| d.set(d.get() - 1));
        }
    }
    BLOCKING_DEPTH.with(|d| d.set(d.get() + 1));
    let _mark = Mark;
    f()
}

/// Run `fut` to completion on `rt`. On a thread inside a Tokio runtime, where `block_on` would
/// panic, it runs on a helper thread (see the module docs), unless [`on_blocking_thread`]
/// marks the thread.
fn run<F>(rt: &tokio::runtime::Runtime, fut: F) -> F::Output
where
    F: std::future::Future + Send,
    F::Output: Send,
{
    if BLOCKING_DEPTH.with(std::cell::Cell::get) > 0
        || tokio::runtime::Handle::try_current().is_err()
    {
        return rt.block_on(fut);
    }
    HELPER_RUNS.fetch_add(1, Ordering::Relaxed);
    std::thread::scope(|s| match s.spawn(|| rt.block_on(fut)).join() {
        Ok(out) => out,
        Err(panic) => std::panic::resume_unwind(panic),
    })
}

/// What a pool opens and checks connections with.
pub(crate) trait Manage: Send + Sync {
    /// One open connection.
    type Conn: Send;
    /// Open a new connection.
    fn connect(&self) -> Result<Self::Conn, AuditError>;
    /// Whether `conn` may be used again.
    fn usable(&self, conn: &Self::Conn) -> bool;
}

/// No connection came free within the pool's checkout timeout. The pool is full and every
/// connection is in use: the call failed instead of waiting without bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolExhausted {
    /// The pool's size.
    pub size: usize,
    /// How long the call waited.
    pub waited: Duration,
}

impl std::fmt::Display for PoolExhausted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "no Postgres connection came free within {} ms: all {} are in use",
            self.waited.as_millis(),
            self.size
        )
    }
}

impl std::error::Error for PoolExhausted {}

/// A call to Postgres did not finish within the deadline of the store method that made it.
/// The connection was dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeadlineMissed {
    /// The method's I/O budget.
    pub budget: Duration,
}

impl std::fmt::Display for DeadlineMissed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "a Postgres call did not finish within the {} ms deadline; the connection was \
             dropped",
            self.budget.as_millis()
        )
    }
}

impl std::error::Error for DeadlineMissed {}

/// `e` as a store error of the Postgres backend.
pub(crate) fn db_error(
    e: impl Into<Box<dyn std::error::Error + Send + Sync + 'static>>,
) -> AuditError {
    AuditError::Database(DatabaseError::new("postgres", e))
}

/// An error the Postgres server reported: its severity, SQLSTATE code and message only. The
/// `DETAIL`, `HINT`, `WHERE` and the other fields are dropped, since they can quote row values
/// ("Failing row contains ..."), so they never reach a log line or a caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerError {
    severity: String,
    code: String,
    message: String,
}

impl ServerError {
    /// The SQLSTATE code, such as `40001`.
    pub fn code(&self) -> &str {
        &self.code
    }

    /// The severity, such as `ERROR` or `FATAL`.
    pub fn severity(&self) -> &str {
        &self.severity
    }

    /// The primary message.
    pub fn message(&self) -> &str {
        &self.message
    }
}

#[cfg(test)]
impl ServerError {
    pub(crate) fn for_tests(severity: &str, code: &str, message: &str) -> Self {
        Self {
            severity: severity.into(),
            code: code.into(),
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ServerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}: {}", self.severity, self.code, self.message)
    }
}

impl std::error::Error for ServerError {}

/// A `tokio-postgres` error as a store error: a server's error as a [`ServerError`], anything
/// else as it is.
pub(crate) fn pg_error(e: tokio_postgres::Error) -> AuditError {
    match e.as_db_error() {
        Some(db) => db_error(ServerError {
            // The severity's English name (`V`), not its translation (`S`), which a server
            // with another `lc_messages` sends.
            severity: db
                .parsed_severity()
                .map_or_else(|| db.severity().to_owned(), |s| s.to_string()),
            code: db.code().code().to_owned(),
            message: db.message().to_owned(),
        }),
        None => db_error(e),
    }
}

/// Whether `e` leaves the connection unusable: anything but a server error (I/O, a closed
/// socket, a protocol error), and a server error that ends the session (`FATAL`, `PANIC`).
pub(crate) fn breaks(e: &tokio_postgres::Error) -> bool {
    use tokio_postgres::error::Severity;
    e.as_db_error().is_none_or(|db| {
        matches!(
            db.parsed_severity(),
            Some(Severity::Fatal | Severity::Panic)
        )
    })
}

struct State<C> {
    idle: Vec<C>,
    open: usize,
}

/// A bounded pool (see the module docs).
pub(crate) struct Pool<M: Manage> {
    manager: M,
    size: usize,
    checkout_timeout: Duration,
    state: Mutex<State<M::Conn>>,
    freed: Condvar,
}

impl<M: Manage> std::fmt::Debug for Pool<M> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pool")
            .field("size", &self.size)
            .field("checkout_timeout", &self.checkout_timeout)
            .finish_non_exhaustive()
    }
}

impl<M: Manage> Pool<M> {
    /// A pool of at most `size` connections (at least 1) opened by `manager`.
    pub(crate) fn new(manager: M, size: usize, checkout_timeout: Duration) -> Self {
        Self {
            manager,
            size: size.max(1),
            checkout_timeout,
            state: Mutex::new(State {
                idle: Vec::new(),
                open: 0,
            }),
            freed: Condvar::new(),
        }
    }

    /// The manager.
    pub(crate) fn manager(&self) -> &M {
        &self.manager
    }

    /// A connection: an idle one, a new one, or one given back within the checkout timeout.
    ///
    /// # Errors
    ///
    /// [`AuditError::Database`] with [`PoolExhausted`] when none came free in time, what
    /// [`Manage::connect`] returns when a new one cannot be opened, and
    /// [`AuditError::Poisoned`] when a thread panicked holding the pool's lock.
    pub(crate) fn get(&self) -> Result<Pooled<'_, M>, AuditError> {
        let start = Instant::now();
        let deadline = start + self.checkout_timeout;
        // Idle connections that may not be used again. They are dropped once the lock is
        // released: dropping one waits for its connection task, which must not hold up the
        // other callers.
        let mut stale = Vec::new();
        let mut state = self.state.lock()?;
        loop {
            while let Some(conn) = state.idle.pop() {
                if self.manager.usable(&conn) {
                    drop(state);
                    drop(stale);
                    return Ok(Pooled {
                        pool: self,
                        conn: Some(conn),
                    });
                }
                state.open -= 1;
                stale.push(conn);
            }
            if !stale.is_empty() {
                drop(state);
                stale.clear();
                state = self.state.lock()?;
                continue;
            }
            if state.open < self.size {
                state.open += 1;
                drop(state);
                // The slot is given back if `connect` fails or panics.
                let slot = Slot { pool: self };
                let conn = self.manager.connect()?;
                std::mem::forget(slot);
                return Ok(Pooled {
                    pool: self,
                    conn: Some(conn),
                });
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(db_error(PoolExhausted {
                    size: self.size,
                    waited: now - start,
                }));
            }
            state = self.freed.wait_timeout(state, deadline - now)?.0;
        }
    }

    fn give_back(&self, conn: M::Conn) {
        let keep = self.manager.usable(&conn);
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        if keep {
            state.idle.push(conn);
        } else {
            state.open -= 1;
            drop(state);
            drop(conn);
        }
        self.freed.notify_one();
    }
}

/// A slot of the pool taken for a connection being opened: freed when dropped, which happens
/// only when the open failed or panicked.
struct Slot<'a, M: Manage> {
    pool: &'a Pool<M>,
}

impl<M: Manage> Drop for Slot<'_, M> {
    fn drop(&mut self) {
        // A poisoned lock still holds the count: free the slot all the same.
        let mut state = match self.pool.state.lock() {
            Ok(s) => s,
            Err(p) => p.into_inner(),
        };
        state.open -= 1;
        drop(state);
        self.pool.freed.notify_one();
    }
}

/// A connection taken from a [`Pool`], given back when dropped.
pub(crate) struct Pooled<'a, M: Manage> {
    pool: &'a Pool<M>,
    conn: Option<M::Conn>,
}

impl<M: Manage> std::ops::Deref for Pooled<'_, M> {
    type Target = M::Conn;

    fn deref(&self) -> &M::Conn {
        self.conn
            .as_ref()
            .expect("a pooled connection until dropped")
    }
}

impl<M: Manage> std::ops::DerefMut for Pooled<'_, M> {
    fn deref_mut(&mut self) -> &mut M::Conn {
        self.conn
            .as_mut()
            .expect("a pooled connection until dropped")
    }
}

impl<M: Manage> Drop for Pooled<'_, M> {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            self.pool.give_back(conn);
        }
    }
}

/// One Postgres connection with its private runtime (see the module docs).
pub(crate) struct PgConn {
    /// `None` only while dropped.
    rt: Option<tokio::runtime::Runtime>,
    /// `None` only while dropped.
    client: Option<tokio_postgres::Client>,
    /// The task that drives the socket.
    task: Option<tokio::task::JoinHandle<()>>,
    statements: HashMap<&'static str, Statement>,
    born: Instant,
    /// An I/O error, a missed deadline or a transaction left open: never used again.
    broken: bool,
    /// `server_version_num`.
    pub(crate) server_version: u32,
    /// `WARNING` notices the server sent, counted by the connection task.
    warnings: Arc<AtomicU64>,
}

impl std::fmt::Debug for PgConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgConn")
            .field("broken", &self.broken)
            .field("server_version", &self.server_version)
            .finish_non_exhaustive()
    }
}

/// What [`PgConn::open`] connects with: a future that opens the connection and answers its
/// client and the task that drives its socket.
pub(crate) type Opened<S, T> =
    Result<(tokio_postgres::Client, tokio_postgres::Connection<S, T>), AuditError>;

impl PgConn {
    fn client(&self) -> &tokio_postgres::Client {
        self.client.as_ref().expect("a client until dropped")
    }

    /// The runtime, the client and the broken flag, borrowed apart.
    fn parts(&mut self) -> (&tokio::runtime::Runtime, &tokio_postgres::Client, &mut bool) {
        (
            self.rt.as_ref().expect("a runtime until dropped"),
            self.client.as_ref().expect("a client until dropped"),
            &mut self.broken,
        )
    }

    /// Whether the connection may be used again: not broken, not closed, younger than
    /// `lifetime`.
    pub(crate) fn usable(&self, lifetime: Duration) -> bool {
        if self.broken || self.born.elapsed() >= lifetime {
            return false;
        }
        // The connection task runs only while a call waits on this connection's runtime, so
        // a backend that ended while the connection sat idle (a database restart, a
        // failover, `pg_terminate_backend`: the server sends `FATAL` and closes the socket)
        // is not seen until the next call fails on it. Let the task read what came first:
        // each `yield_now` lets the runtime poll its I/O driver, without a round trip.
        if let Some(rt) = self.rt.as_ref() {
            run(rt, async {
                tokio::task::yield_now().await;
                tokio::task::yield_now().await;
            });
        }
        !self.client().is_closed()
    }

    /// Mark the connection as not to be used again.
    pub(crate) fn poison(&mut self) {
        self.broken = true;
    }

    /// Run `fut` (a call on this connection's client) on `rt` until `deadline`.
    fn wait<T: Send>(
        rt: &tokio::runtime::Runtime,
        broken: &mut bool,
        deadline: Deadline,
        fut: impl std::future::Future<Output = Result<T, tokio_postgres::Error>> + Send,
    ) -> Result<T, AuditError> {
        let left = deadline.at.saturating_duration_since(Instant::now());
        match run(rt, async { tokio::time::timeout(left, fut).await }) {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => {
                // A server's error leaves the connection usable (in a failed transaction the
                // caller rolls back), unless it ends the session; anything else (I/O, a closed
                // socket, a protocol error) does not.
                if breaks(&e) {
                    *broken = true;
                }
                Err(pg_error(e))
            }
            Err(_) => {
                *broken = true;
                Err(db_error(DeadlineMissed {
                    budget: deadline.budget,
                }))
            }
        }
    }

    /// The prepared statement of `sql`, prepared on first use.
    fn statement(
        &mut self,
        sql: &'static str,
        deadline: Deadline,
    ) -> Result<Statement, AuditError> {
        if let Some(s) = self.statements.get(sql) {
            return Ok(s.clone());
        }
        let (rt, client, broken) = self.parts();
        let stmt = Self::wait(rt, broken, deadline, client.prepare(sql))?;
        self.statements.insert(sql, stmt.clone());
        Ok(stmt)
    }

    /// Run `sql` (one or more statements, no parameters) with the simple protocol.
    pub(crate) fn batch(&mut self, sql: &str, deadline: Deadline) -> Result<(), AuditError> {
        let (rt, client, broken) = self.parts();
        Self::wait(rt, broken, deadline, client.batch_execute(sql))
    }

    /// The rows of `sql`.
    pub(crate) fn query(
        &mut self,
        sql: &'static str,
        params: &[&(dyn ToSql + Sync)],
        deadline: Deadline,
    ) -> Result<Vec<Row>, AuditError> {
        let stmt = self.statement(sql, deadline)?;
        let (rt, client, broken) = self.parts();
        Self::wait(rt, broken, deadline, client.query(&stmt, params))
    }

    /// How many rows `sql` changed.
    pub(crate) fn execute(
        &mut self,
        sql: &'static str,
        params: &[&(dyn ToSql + Sync)],
        deadline: Deadline,
    ) -> Result<u64, AuditError> {
        let stmt = self.statement(sql, deadline)?;
        let (rt, client, broken) = self.parts();
        Self::wait(rt, broken, deadline, client.execute(&stmt, params))
    }

    /// Open a connection on a new runtime of its own: `connect` runs there, within `budget`,
    /// and answers the client and the connection that drives the socket, which is spawned
    /// there as a task. The task counts the `WARNING` notices the server sends
    /// ([`warnings`](Self::warnings)), in the order of the socket: a notice sent before a
    /// statement's answer is counted before the caller sees the answer. On a failure the
    /// runtime is shut down without waiting, so a host name lookup still running on its
    /// blocking pool does not hold the caller past `budget`.
    pub(crate) fn open<F, S, T>(connect: F, budget: Duration) -> Result<PgConn, AuditError>
    where
        F: std::future::Future<Output = Opened<S, T>> + Send,
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(db_error)?;
        let out = run(&rt, async { tokio::time::timeout(budget, connect).await });
        let (client, mut connection) = match out {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => {
                rt.shutdown_background();
                return Err(e);
            }
            Err(_) => {
                rt.shutdown_background();
                return Err(db_error(DeadlineMissed { budget }));
            }
        };
        let warnings = Arc::new(AtomicU64::new(0));
        let seen = Arc::clone(&warnings);
        let task = rt.spawn(async move {
            // The connection task ends when the client is dropped or the socket fails; the
            // client's next call then reports the failure.
            while let Some(Ok(message)) =
                std::future::poll_fn(|cx| connection.poll_message(cx)).await
            {
                if let tokio_postgres::AsyncMessage::Notice(notice) = message {
                    if notice.parsed_severity() == Some(tokio_postgres::error::Severity::Warning)
                        || notice.severity() == "WARNING"
                    {
                        seen.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
        });
        Ok(PgConn {
            rt: Some(rt),
            client: Some(client),
            task: Some(task),
            statements: HashMap::new(),
            born: Instant::now(),
            broken: false,
            server_version: 0,
            warnings,
        })
    }

    /// How many `WARNING` notices the server has sent on this connection so far. The
    /// leader's renewal counts one sent during it as "not renewed": Postgres sends one when
    /// a commit's wait for a synchronous standby was cancelled ("committed locally, but might
    /// not have been replicated").
    pub(crate) fn warnings(&self) -> u64 {
        self.warnings.load(Ordering::SeqCst)
    }
}

impl Drop for PgConn {
    /// Close the connection: the client goes first, so the socket task sends `Terminate` and
    /// ends (given at most 100 ms), then the runtime is shut down without waiting for anything
    /// left on it.
    fn drop(&mut self) {
        drop(self.client.take());
        let (Some(rt), task) = (self.rt.take(), self.task.take()) else {
            return;
        };
        if let Some(task) = task {
            let _ = run(&rt, async {
                tokio::time::timeout(Duration::from_millis(100), task).await
            });
        }
        rt.shutdown_background();
    }
}

/// When the calls of one store method must have finished, and the budget it came from.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Deadline {
    pub(crate) at: Instant,
    pub(crate) budget: Duration,
}

impl Deadline {
    /// `budget` from now.
    pub(crate) fn after(budget: Duration) -> Self {
        Self {
            at: Instant::now() + budget,
            budget,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use super::*;

    /// Connections that are numbers; `fail` makes `connect` fail.
    #[derive(Default)]
    struct Numbers {
        opened: AtomicUsize,
        fail: std::sync::atomic::AtomicBool,
        panic: std::sync::atomic::AtomicBool,
    }

    impl Manage for Arc<Numbers> {
        type Conn = (usize, bool);

        fn connect(&self) -> Result<(usize, bool), AuditError> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(AuditError::Storage("refused".into()));
            }
            assert!(!self.panic.load(Ordering::SeqCst), "connect panicked");
            Ok((self.opened.fetch_add(1, Ordering::SeqCst), true))
        }

        fn usable(&self, conn: &(usize, bool)) -> bool {
            conn.1
        }
    }

    /// A full pool fails a checkout once the timeout passes, naming the pool, and a
    /// connection given back serves the next checkout without a new connect.
    #[test]
    fn exhaustion_fails_within_the_timeout_and_a_returned_connection_is_reused() {
        let m = Arc::new(Numbers::default());
        let pool = Pool::new(m.clone(), 1, Duration::from_millis(50));
        let held = pool.get().unwrap();
        let err = pool.get().err().expect("the pool is full");
        let AuditError::Database(db) = &err else {
            panic!("{err:?}")
        };
        let full = db.downcast_ref::<PoolExhausted>().expect("PoolExhausted");
        assert_eq!(full.size, 1);
        assert!(full.waited >= Duration::from_millis(50), "{full:?}");
        drop(held);
        let again = pool.get().unwrap();
        assert_eq!(again.0, 0, "the same connection");
        assert_eq!(m.opened.load(Ordering::SeqCst), 1);
    }

    /// A waiting checkout is served by a connection given back while it waits.
    #[test]
    fn a_waiting_checkout_gets_the_connection_given_back() {
        let m = Arc::new(Numbers::default());
        let pool = Pool::new(m.clone(), 1, Duration::from_secs(30));
        let held = pool.get().unwrap();
        std::thread::scope(|s| {
            let (tx, rx) = std::sync::mpsc::channel();
            let pool = &pool;
            let waiter = s.spawn(move || {
                tx.send(()).unwrap();
                pool.get().map(|c| c.0)
            });
            rx.recv().unwrap();
            drop(held);
            assert_eq!(waiter.join().unwrap().unwrap(), 0);
        });
    }

    /// A broken connection is not given back: its slot is freed and the next checkout opens
    /// a new one. A failed connect frees its slot too.
    #[test]
    fn broken_connections_and_failed_connects_free_their_slot() {
        let m = Arc::new(Numbers::default());
        let pool = Pool::new(m.clone(), 1, Duration::from_millis(10));
        {
            let mut c = pool.get().unwrap();
            c.1 = false;
        }
        assert_eq!(pool.get().unwrap().0, 1, "a new connection");
        m.fail.store(true, Ordering::SeqCst);
        {
            let mut c = pool.get().unwrap();
            c.1 = false;
        }
        assert!(matches!(pool.get(), Err(AuditError::Storage(_))));
        m.fail.store(false, Ordering::SeqCst);
        assert_eq!(pool.get().unwrap().0, 2, "the slot was freed");
    }

    /// A `connect` that panics gives its slot back: a pool of one still opens a connection
    /// afterwards instead of waiting for a slot that never frees.
    #[test]
    fn a_panic_in_connect_frees_its_slot() {
        let m = Arc::new(Numbers::default());
        let pool = Pool::new(m.clone(), 1, Duration::from_millis(10));
        m.panic.store(true, Ordering::SeqCst);
        let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| pool.get().map(|_| ())));
        assert!(out.is_err(), "connect panicked");
        m.panic.store(false, Ordering::SeqCst);
        assert_eq!(pool.get().unwrap().0, 0, "the slot was freed");
    }

    /// Shared between a test and its connections: whether the next drop waits, and what it saw.
    #[derive(Default)]
    struct Gate {
        armed: std::sync::atomic::AtomicBool,
        in_drop: std::sync::atomic::AtomicBool,
        given_back: std::sync::atomic::AtomicBool,
        seen: std::sync::atomic::AtomicBool,
    }

    /// A connection whose usability the test sets, and whose drop, when the gate is armed,
    /// waits (at most 10 s) for another thread to give a connection back to the pool.
    struct Gated {
        usable: Arc<std::sync::atomic::AtomicBool>,
        gate: Arc<Gate>,
    }

    impl Drop for Gated {
        fn drop(&mut self) {
            if self.gate.armed.swap(false, Ordering::SeqCst) {
                self.gate.in_drop.store(true, Ordering::SeqCst);
                let until = Instant::now() + Duration::from_secs(10);
                while !self.gate.given_back.load(Ordering::SeqCst) && Instant::now() < until {
                    std::thread::yield_now();
                }
                let seen = self.gate.given_back.load(Ordering::SeqCst);
                self.gate.seen.store(seen, Ordering::SeqCst);
            }
        }
    }

    impl Manage for Arc<Gate> {
        type Conn = Gated;

        fn connect(&self) -> Result<Gated, AuditError> {
            Ok(Gated {
                usable: Arc::new(std::sync::atomic::AtomicBool::new(true)),
                gate: self.clone(),
            })
        }

        fn usable(&self, conn: &Gated) -> bool {
            conn.usable.load(Ordering::SeqCst)
        }
    }

    /// An idle connection found unusable is dropped after the pool's lock is released: while
    /// its drop runs, another thread can still give a connection back.
    #[test]
    fn an_unusable_idle_connection_is_dropped_outside_the_lock() {
        let gate = Arc::new(Gate::default());
        let pool = Pool::new(gate.clone(), 2, Duration::from_secs(30));
        let held = pool.get().unwrap();
        let idle = pool.get().unwrap();
        let usable = idle.usable.clone();
        drop(idle);
        usable.store(false, Ordering::SeqCst);
        gate.armed.store(true, Ordering::SeqCst);
        std::thread::scope(|s| {
            let gate = &gate;
            s.spawn(move || {
                let until = Instant::now() + Duration::from_secs(10);
                while !gate.in_drop.load(Ordering::SeqCst) && Instant::now() < until {
                    std::thread::yield_now();
                }
                drop(held);
                gate.given_back.store(true, Ordering::SeqCst);
            });
            let _conn = pool.get().unwrap();
        });
        assert!(
            gate.in_drop.load(Ordering::SeqCst),
            "the unusable connection was dropped"
        );
        assert!(
            gate.seen.load(Ordering::SeqCst),
            "a connection could not be given back while the drop ran"
        );
    }

    /// On a `spawn_blocking` thread marked by `on_blocking_thread` a call runs on the caller's
    /// thread; unmarked, and on an async task, it runs on a helper thread and never panics.
    #[test]
    fn a_marked_blocking_thread_skips_the_helper_thread() {
        let conn_rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let conn_rt = std::sync::Arc::new(conn_rt);
        let server = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let here = || async { std::thread::current().id() };
        let (marked, unmarked) = server.block_on({
            let conn_rt = std::sync::Arc::clone(&conn_rt);
            async move {
                tokio::task::spawn_blocking(move || {
                    let me = std::thread::current().id();
                    let marked = on_blocking_thread(|| run(&conn_rt, here())) == me;
                    let unmarked = run(&conn_rt, here()) == me;
                    // The mark ends with the closure.
                    assert_eq!(BLOCKING_DEPTH.with(std::cell::Cell::get), 0);
                    (marked, unmarked)
                })
                .await
                .unwrap()
            }
        });
        assert!(marked, "a marked thread ran its call on a helper thread");
        assert!(
            !unmarked,
            "an unmarked thread in a runtime blocked on its own"
        );
        // From an async task: a helper thread, no panic.
        // The task holds a clone: the last one is dropped here, outside the runtime.
        let task_rt = std::sync::Arc::clone(&conn_rt);
        let on_task = server.block_on(async move {
            tokio::spawn(async move {
                let me = std::thread::current().id();
                run(&task_rt, here()) != me
            })
            .await
            .unwrap()
        });
        assert!(on_task);
    }
}

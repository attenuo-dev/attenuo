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

use std::collections::HashMap;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use tokio_postgres::types::ToSql;
use tokio_postgres::{Row, Statement};

use crate::error::{AuditError, DatabaseError};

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
        let mut state = self.state.lock()?;
        loop {
            while let Some(conn) = state.idle.pop() {
                if self.manager.usable(&conn) {
                    return Ok(Pooled {
                        pool: self,
                        conn: Some(conn),
                    });
                }
                state.open -= 1;
            }
            if state.open < self.size {
                state.open += 1;
                drop(state);
                return match self.manager.connect() {
                    Ok(conn) => Ok(Pooled {
                        pool: self,
                        conn: Some(conn),
                    }),
                    Err(e) => {
                        let mut state = self.state.lock()?;
                        state.open -= 1;
                        drop(state);
                        self.freed.notify_one();
                        Err(e)
                    }
                };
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
    rt: tokio::runtime::Runtime,
    client: tokio_postgres::Client,
    statements: HashMap<&'static str, Statement>,
    born: Instant,
    /// An I/O error, a missed deadline or a transaction left open: never used again.
    broken: bool,
    /// `server_version_num`.
    pub(crate) server_version: u32,
}

impl std::fmt::Debug for PgConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgConn")
            .field("broken", &self.broken)
            .field("server_version", &self.server_version)
            .finish_non_exhaustive()
    }
}

impl PgConn {
    /// Wrap a connected client whose connection task runs on `rt`.
    pub(crate) fn new(rt: tokio::runtime::Runtime, client: tokio_postgres::Client) -> Self {
        Self {
            rt,
            client,
            statements: HashMap::new(),
            born: Instant::now(),
            broken: false,
            server_version: 0,
        }
    }

    /// Whether the connection may be used again: not broken, not closed, younger than
    /// `lifetime`.
    pub(crate) fn usable(&self, lifetime: Duration) -> bool {
        !self.broken && !self.client.is_closed() && self.born.elapsed() < lifetime
    }

    /// Mark the connection as not to be used again.
    pub(crate) fn poison(&mut self) {
        self.broken = true;
    }

    /// Run `fut` (a call on this connection's client) until `deadline`.
    fn wait<T>(
        rt: &tokio::runtime::Runtime,
        broken: &mut bool,
        deadline: Deadline,
        fut: impl std::future::Future<Output = Result<T, tokio_postgres::Error>>,
    ) -> Result<T, AuditError> {
        let left = deadline.at.saturating_duration_since(Instant::now());
        match rt.block_on(async { tokio::time::timeout(left, fut).await }) {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => {
                // A database error leaves the connection usable (in a failed transaction the
                // caller rolls back); anything else (I/O, a closed socket, a protocol error)
                // does not.
                if e.as_db_error().is_none() {
                    *broken = true;
                }
                Err(db_error(e))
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
        let stmt = Self::wait(
            &self.rt,
            &mut self.broken,
            deadline,
            self.client.prepare(sql),
        )?;
        self.statements.insert(sql, stmt.clone());
        Ok(stmt)
    }

    /// Run `sql` (one or more statements, no parameters) with the simple protocol.
    pub(crate) fn batch(&mut self, sql: &str, deadline: Deadline) -> Result<(), AuditError> {
        Self::wait(
            &self.rt,
            &mut self.broken,
            deadline,
            self.client.batch_execute(sql),
        )
    }

    /// The rows of `sql`.
    pub(crate) fn query(
        &mut self,
        sql: &'static str,
        params: &[&(dyn ToSql + Sync)],
        deadline: Deadline,
    ) -> Result<Vec<Row>, AuditError> {
        let stmt = self.statement(sql, deadline)?;
        Self::wait(
            &self.rt,
            &mut self.broken,
            deadline,
            self.client.query(&stmt, params),
        )
    }

    /// How many rows `sql` changed.
    pub(crate) fn execute(
        &mut self,
        sql: &'static str,
        params: &[&(dyn ToSql + Sync)],
        deadline: Deadline,
    ) -> Result<u64, AuditError> {
        let stmt = self.statement(sql, deadline)?;
        Self::wait(
            &self.rt,
            &mut self.broken,
            deadline,
            self.client.execute(&stmt, params),
        )
    }

    /// Open the connection: `connect` runs on the new connection's runtime and returns the
    /// client and the connection task, which is spawned there.
    pub(crate) fn open<F, C>(
        connect: F,
        budget: Duration,
    ) -> Result<(tokio::runtime::Runtime, tokio_postgres::Client), AuditError>
    where
        F: std::future::Future<Output = Result<(tokio_postgres::Client, C), tokio_postgres::Error>>,
        C: std::future::Future<Output = Result<(), tokio_postgres::Error>> + Send + 'static,
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(db_error)?;
        let out = rt.block_on(async { tokio::time::timeout(budget, connect).await });
        let (client, connection) = match out {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => return Err(db_error(e)),
            Err(_) => return Err(db_error(DeadlineMissed { budget })),
        };
        rt.spawn(async move {
            // The connection task ends when the client is dropped or the socket fails; the
            // client's next call then reports the failure.
            let _ = connection.await;
        });
        Ok((rt, client))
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
    }

    impl Manage for Arc<Numbers> {
        type Conn = (usize, bool);

        fn connect(&self) -> Result<(usize, bool), AuditError> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(AuditError::Storage("refused".into()));
            }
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
}

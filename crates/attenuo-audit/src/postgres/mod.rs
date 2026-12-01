//! The Postgres lease store (ADR-0037; PR 5 of `docs/design/postgres-ha-plan.md`), behind the
//! cargo feature `postgres`. Experimental: nothing in the server's config reaches it yet.
//!
//! [`PostgresLeaseStore`] implements every lease-store trait ([`LeaseStore`](crate::LeaseStore),
//! [`ReplayStore`](crate::ReplayStore), [`LeaseTree`](crate::LeaseTree) and
//! [`NoticeOutbox`](crate::NoticeOutbox)) on one Postgres schema, with the locks of the plan's
//! section 2. The audit log, pending records and the node marker come with PR 6, the leader
//! fence with PR 7.
//!
//! **Client.** `tokio-postgres` on a private current-thread runtime per connection, in a
//! bounded pool (`pool.rs`), so the store traits stay synchronous and every call carries a
//! deadline ([`PostgresConfig::io_timeout`]). The synchronous `postgres` crate would hide that
//! deadline: it has none per call.
//!
//! **Isolation.** `READ COMMITTED` everywhere. Every read-then-write takes an explicit lock
//! first, in one order: the subject lock (an issue of a run's root and a revocation by user),
//! then the root lease rows of the runs touched (in id order), then the rows they cover. A
//! method whose transaction fails with a deadlock (`40P01`) or a serialization failure
//! (`40001`) raised by one of its statements is run again from the start, at most
//! [`MAX_RETRIES`] times, after a short random wait; a failure of the `COMMIT` itself is never
//! retried, since its outcome may be unknown.
//!
//! **Credentials and TLS.** A password in the URL is refused; it comes from a file or an
//! environment variable, read for each new connection ([`PasswordSource`]). TLS verifies the
//! server's chain and name ([`TlsSetting::VerifyFull`]); plain TCP is accepted only to a Unix
//! socket or a loopback address. No password reaches an error, a log line or `Debug` output.
//!
//! **Schema.** Every table lives in one schema ([`PostgresConfig::schema`]), set as the
//! connection's `search_path`. [`PostgresLeaseStore::migrate`] creates and upgrades it
//! (`schema_migrations`); [`PostgresLeaseStore::open`] only checks that it is current, so the
//! server never migrates a Postgres database. `roles.sql` creates the roles (ADR-0037
//! section 8).

mod approvals;
mod budgets;
mod leases;
mod migrations;
mod outbox;
pub(crate) mod pool;
mod replay;
mod tls;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tokio_postgres::error::SqlState;
use tokio_postgres::types::ToSql;
use tokio_postgres::Row;

use crate::budget::ValueKey;
use crate::error::AuditError;
use crate::spans::SpanKey;
use crate::window::UserKey;
pub use migrations::{SchemaVersion, POSTGRES_SCHEMA_VERSION};
use pool::{db_error, Deadline, Manage, PgConn, Pool};
pub use pool::{DeadlineMissed, PoolExhausted};

/// The role script of ADR-0037 section 8: the group roles, the migration role and the two
/// runtime login roles, the schema they share, and what `PUBLIC` loses. Run once by a
/// superuser (`psql -f`); passwords are set afterwards, outside the script.
pub const ROLES_SQL: &str = include_str!("roles.sql");

/// How many times a method is run again after a deadlock or a serialization failure.
pub const MAX_RETRIES: u32 = 3;

/// The epoch every write is fenced with until the leader fence exists (PR 7).
pub(crate) const FIXED_EPOCH: i64 = 1;

/// Where the password of each new connection comes from. Never the URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasswordSource {
    /// No password (a Unix socket with peer authentication, or a client certificate).
    None,
    /// The file's contents, without one trailing newline, read for each new connection, so a
    /// rotated password is used by the next connection opened.
    File(PathBuf),
    /// The value of this environment variable, read for each new connection.
    Env(String),
}

/// How the connection to Postgres is protected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsSetting {
    /// TLS required, the server's chain verified against `ca_file` and its name against the
    /// host of the URL. With `client`, that certificate chain and key (PEM files) are
    /// presented.
    VerifyFull {
        /// PEM file of the CA certificates to trust; nothing else is trusted.
        ca_file: PathBuf,
        /// PEM files of a client certificate chain and its key.
        client: Option<(PathBuf, PathBuf)>,
    },
    /// No TLS. Accepted only when every host of the URL is a Unix socket or a loopback
    /// address.
    Disable,
}

/// How to reach the database, and the limits every connection runs with. Defaults are those
/// of ADR-0037 sections 2 and 9.
#[derive(Clone)]
pub struct PostgresConfig {
    /// A `postgres://` URL or `key=value` string, without a password and without `sslmode`.
    pub url: String,
    /// Where the password comes from.
    pub password: PasswordSource,
    /// TLS.
    pub tls: TlsSetting,
    /// The schema every table lives in: lower-case letters, digits and `_`, not starting with
    /// a digit. Default `attenuo`.
    pub schema: String,
    /// Connections at most. Default 16.
    pub pool_size: usize,
    /// How long a call waits for a free connection. Default 5 s.
    pub checkout_timeout: Duration,
    /// The client-side deadline of one store method's calls, opening a connection included.
    /// Default 10 s.
    pub io_timeout: Duration,
    /// `lock_timeout` of every transaction. Default 5 s.
    pub lock_timeout: Duration,
    /// `statement_timeout` of every transaction. Default 5 s.
    pub statement_timeout: Duration,
    /// `idle_in_transaction_session_timeout` of every transaction. Default 5 s.
    pub idle_in_transaction_timeout: Duration,
    /// `transaction_timeout` of every transaction, on Postgres 17 and later. Default 10 s.
    pub transaction_timeout: Duration,
    /// TCP keepalive: idle time before the first probe. Default 2 s.
    pub keepalive_idle: Duration,
    /// TCP keepalive: time between probes. Default 1 s.
    pub keepalive_interval: Duration,
    /// TCP keepalive: probes before the connection is dropped. Default 3.
    pub keepalive_retries: u32,
    /// `TCP_USER_TIMEOUT`: how long sent data may stay unacknowledged. Default 5 s.
    pub tcp_user_timeout: Duration,
    /// A connection older than this is closed instead of reused, so a rotated password
    /// reaches every connection. Default 1800 s.
    pub max_connection_lifetime: Duration,
}

impl PostgresConfig {
    /// `url` with the defaults: no password, TLS required with `ca_file` given later
    /// ([`TlsSetting::Disable`] here, which only a socket or loopback host passes).
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            password: PasswordSource::None,
            tls: TlsSetting::Disable,
            schema: "attenuo".into(),
            pool_size: 16,
            checkout_timeout: Duration::from_secs(5),
            io_timeout: Duration::from_secs(10),
            lock_timeout: Duration::from_secs(5),
            statement_timeout: Duration::from_secs(5),
            idle_in_transaction_timeout: Duration::from_secs(5),
            transaction_timeout: Duration::from_secs(10),
            keepalive_idle: Duration::from_secs(2),
            keepalive_interval: Duration::from_secs(1),
            keepalive_retries: 3,
            tcp_user_timeout: Duration::from_secs(5),
            max_connection_lifetime: Duration::from_secs(1800),
        }
    }
}

impl std::fmt::Debug for PostgresConfig {
    /// The URL is shown only when it parses and holds no password, so a URL given with one
    /// (which is refused) is never printed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let url = match self.url.parse::<tokio_postgres::Config>() {
            Ok(c) if c.get_password().is_none() => self.url.as_str(),
            Ok(_) => "<a URL with a password, refused>",
            Err(_) => "<a URL that does not parse>",
        };
        f.debug_struct("PostgresConfig")
            .field("url", &url)
            .field("password", &self.password)
            .field("tls", &self.tls)
            .field("schema", &self.schema)
            .field("pool_size", &self.pool_size)
            .field("checkout_timeout", &self.checkout_timeout)
            .field("io_timeout", &self.io_timeout)
            .finish_non_exhaustive()
    }
}

/// Whether `host` is a loopback address or `localhost`.
fn loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Whether `schema` is a name this crate accepts: lower-case ASCII letters, digits and `_`,
/// not starting with a digit, at most 63 bytes. It goes into SQL as an identifier, so nothing
/// else is let through.
pub(crate) fn valid_schema(schema: &str) -> bool {
    !schema.is_empty()
        && schema.len() <= 63
        && !schema.starts_with(|c: char| c.is_ascii_digit())
        && schema
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// A checked [`PostgresConfig`]: the client configuration without a password, and the TLS
/// connector.
#[derive(Clone)]
struct Connector {
    config: PostgresConfig,
    pg: tokio_postgres::Config,
    tls: tls::MakeRustls,
}

impl Connector {
    /// Check `config` and build what each new connection needs.
    fn new(config: &PostgresConfig) -> Result<Self, AuditError> {
        let refuse = |why: &str| Err(AuditError::Storage(format!("Postgres config: {why}")));
        if !valid_schema(&config.schema) {
            return refuse(
                "the schema must be lower-case letters, digits and `_`, not starting with a \
                 digit, at most 63 bytes",
            );
        }
        // Never echo the URL in these errors: it may hold a password.
        let Ok(mut pg) = config.url.parse::<tokio_postgres::Config>() else {
            return refuse(
                "the URL does not parse (it is not shown here, in case it holds a secret)",
            );
        };
        if pg.get_password().is_some() {
            return refuse(
                "a password in the URL is refused: give it with a password file or an \
                 environment variable",
            );
        }
        if config.url.to_ascii_lowercase().contains("sslmode") {
            return refuse("`sslmode` in the URL is refused: TLS is set by the `tls` setting");
        }
        let hosts = pg.get_hosts();
        if hosts.is_empty() && pg.get_hostaddrs().is_empty() {
            return refuse("the URL names no host");
        }
        let tls = match &config.tls {
            TlsSetting::VerifyFull { ca_file, client } => {
                pg.ssl_mode(tokio_postgres::config::SslMode::Require);
                let client = client.as_ref().map(|(c, k)| (c.as_path(), k.as_path()));
                tls::MakeRustls::new(tls::client_config(ca_file, client)?)
            }
            TlsSetting::Disable => {
                let local = hosts.iter().all(|h| match h {
                    tokio_postgres::config::Host::Tcp(name) => loopback(name),
                    #[cfg(unix)]
                    tokio_postgres::config::Host::Unix(_) => true,
                }) && pg.get_hostaddrs().iter().all(|a| a.is_loopback());
                if !local {
                    return refuse(
                        "TLS is required to a host that is not a Unix socket or a loopback \
                         address",
                    );
                }
                pg.ssl_mode(tokio_postgres::config::SslMode::Disable);
                // Never used with `SslMode::Disable`; `connect` needs a connector type.
                let empty = rustls::ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::ring::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .map_err(|e| AuditError::Storage(format!("Postgres TLS: {e}")))?
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth();
                tls::MakeRustls::new(Arc::new(empty))
            }
        };
        pg.application_name("attenuo")
            .connect_timeout(config.io_timeout)
            .keepalives(true)
            .keepalives_idle(config.keepalive_idle)
            .keepalives_interval(config.keepalive_interval)
            .keepalives_retries(config.keepalive_retries)
            .tcp_user_timeout(config.tcp_user_timeout)
            .options(format!("-c search_path={}", config.schema));
        Ok(Self {
            config: config.clone(),
            pg,
            tls,
        })
    }

    /// The password of the next connection, read now.
    fn password(&self) -> Result<Option<String>, AuditError> {
        match &self.config.password {
            PasswordSource::None => Ok(None),
            PasswordSource::File(path) => {
                let mut text = std::fs::read_to_string(path).map_err(|e| {
                    AuditError::Storage(format!(
                        "Postgres password file {}: {}",
                        path.display(),
                        e.kind()
                    ))
                })?;
                if text.ends_with('\n') {
                    text.pop();
                    if text.ends_with('\r') {
                        text.pop();
                    }
                }
                Ok(Some(text))
            }
            PasswordSource::Env(var) => std::env::var(var).map(Some).map_err(|_| {
                AuditError::Storage(format!(
                    "Postgres password: the environment variable {var} is not set or not UTF-8"
                ))
            }),
        }
    }

    /// Open one connection and read the server's version on it.
    fn connect(&self) -> Result<PgConn, AuditError> {
        let mut pg = self.pg.clone();
        if let Some(pw) = self.password()? {
            pg.password(pw);
        }
        let (rt, client) = PgConn::open(pg.connect(self.tls.clone()), self.config.io_timeout)?;
        drop(pg);
        let mut conn = PgConn::new(rt, client);
        let deadline = Deadline::after(self.config.io_timeout);
        let rows = conn.query(
            "SELECT current_setting('server_version_num')",
            &[],
            deadline,
        )?;
        let version: String = rows
            .first()
            .ok_or_else(|| AuditError::Storage("Postgres: no server version".into()))?
            .try_get(0)
            .map_err(db_error)?;
        conn.server_version = version.parse().unwrap_or(0);
        Ok(conn)
    }
}

impl Manage for Connector {
    type Conn = PgConn;

    fn connect(&self) -> Result<PgConn, AuditError> {
        Connector::connect(self)
    }

    fn usable(&self, conn: &PgConn) -> bool {
        conn.usable(self.config.max_connection_lifetime)
    }
}

/// One transaction (or, for [`PostgresLeaseStore::read`], a read without one) on a pooled
/// connection, every call under the method's deadline.
pub(crate) struct Tx<'c> {
    conn: &'c mut PgConn,
    deadline: Deadline,
    /// The schema, for lock keys.
    schema: &'c str,
    /// A transaction is open on `conn`.
    open: bool,
}

impl Tx<'_> {
    /// The rows of `sql`.
    pub(crate) fn query(
        &mut self,
        sql: &'static str,
        params: &[&(dyn ToSql + Sync)],
    ) -> Result<Vec<Row>, AuditError> {
        self.conn.query(sql, params, self.deadline)
    }

    /// The one row of `sql`, or `None`.
    pub(crate) fn query_opt(
        &mut self,
        sql: &'static str,
        params: &[&(dyn ToSql + Sync)],
    ) -> Result<Option<Row>, AuditError> {
        let mut rows = self.query(sql, params)?;
        if rows.len() > 1 {
            return Err(AuditError::Storage(format!(
                "Postgres: one row expected, {} returned",
                rows.len()
            )));
        }
        Ok(rows.pop())
    }

    /// The one row of `sql`.
    pub(crate) fn query_one(
        &mut self,
        sql: &'static str,
        params: &[&(dyn ToSql + Sync)],
    ) -> Result<Row, AuditError> {
        self.query_opt(sql, params)?
            .ok_or_else(|| AuditError::Storage("Postgres: one row expected, none returned".into()))
    }

    /// How many rows `sql` changed.
    pub(crate) fn execute(
        &mut self,
        sql: &'static str,
        params: &[&(dyn ToSql + Sync)],
    ) -> Result<u64, AuditError> {
        self.conn.execute(sql, params, self.deadline)
    }

    /// Simple-protocol statements without parameters (DDL).
    pub(crate) fn batch(&mut self, sql: &str) -> Result<(), AuditError> {
        self.conn.batch(sql, self.deadline)
    }

    /// Take transaction-scoped advisory locks on `keys` (each a kind and its parts), in one
    /// statement, in the order of their 64-bit digests, so two transactions that take
    /// overlapping sets never wait on each other in a cycle. The digest covers the schema, so
    /// two stores on one database do not share locks.
    pub(crate) fn lock_keys<'k>(
        &mut self,
        keys: impl IntoIterator<Item = (&'static str, Vec<&'k str>)>,
    ) -> Result<(), AuditError> {
        let mut ids: Vec<i64> = keys
            .into_iter()
            .map(|(kind, parts)| lock_id(self.schema, kind, &parts))
            .collect();
        ids.sort_unstable();
        ids.dedup();
        if ids.is_empty() {
            return Ok(());
        }
        self.query(
            "SELECT count(pg_advisory_xact_lock(k)) FROM unnest($1::bigint[]) AS k",
            &[&ids],
        )?;
        Ok(())
    }
}

impl Drop for Tx<'_> {
    fn drop(&mut self) {
        // A transaction neither committed nor rolled back (a panic): the connection is not
        // given back with it open.
        if self.open {
            self.conn.poison();
        }
    }
}

/// The advisory lock id of a key: the first 8 bytes of SHA-256 over the schema, the kind and
/// the parts, each length-prefixed.
pub(crate) fn lock_id(schema: &str, kind: &str, parts: &[&str]) -> i64 {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for p in std::iter::once(schema)
        .chain([kind])
        .chain(parts.iter().copied())
    {
        h.update((p.len() as u64).to_be_bytes());
        h.update(p.as_bytes());
    }
    let d = h.finalize();
    let mut b = [0u8; 8];
    b.copy_from_slice(&d[..8]);
    i64::from_be_bytes(b)
}

/// Whether `e` is a deadlock or a serialization failure reported by the server.
pub(crate) fn retryable(e: &AuditError) -> bool {
    let AuditError::Database(db) = e else {
        return false;
    };
    db.downcast_ref::<tokio_postgres::Error>()
        .and_then(tokio_postgres::Error::code)
        .is_some_and(|c| {
            *c == SqlState::T_R_DEADLOCK_DETECTED || *c == SqlState::T_R_SERIALIZATION_FAILURE
        })
}

/// A short random wait before attempt `attempt` (1-based) is run again: 5 to 25 ms times the
/// attempt.
fn jitter(attempt: u32) -> Duration {
    use ring::rand::SecureRandom;
    let mut b = [0u8; 1];
    let _ = ring::rand::SystemRandom::new().fill(&mut b);
    Duration::from_millis((5 + u64::from(b[0]) * 20 / 255) * u64::from(attempt))
}

/// How a write method's transaction ends.
pub(crate) enum End<R> {
    /// Commit, and answer `R`.
    Commit(R),
    /// Roll back, and answer `R` (a refusal the method answers with `Ok`).
    Rollback(R),
}

/// The lease store on Postgres (see the module docs).
pub struct PostgresLeaseStore {
    pool: Pool<Connector>,
    schema: String,
    value_key: ValueKey,
    span_key: SpanKey,
    user_key: UserKey,
    /// Where the next `prune_sessions` pass starts (`lease_sessions.pos`). Per handle, as
    /// the plan's inventory says: it starts over at a takeover.
    session_cursor: Mutex<i64>,
    /// Where the next `prune_run_state` pass starts: the table and the position in it.
    run_state_cursor: Mutex<(u8, i64)>,
    /// Tests: how many write transactions passed the fence, and how many attempts ran.
    #[cfg(any(test, feature = "testing"))]
    counters: TestCounters,
}

#[cfg(any(test, feature = "testing"))]
#[derive(Debug, Default)]
struct TestCounters {
    fenced: std::sync::atomic::AtomicU64,
    attempts: std::sync::atomic::AtomicU64,
}

impl std::fmt::Debug for PostgresLeaseStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostgresLeaseStore")
            .field("schema", &self.schema)
            .field("pool", &self.pool)
            .finish_non_exhaustive()
    }
}

impl PostgresLeaseStore {
    /// Bring the schema of `config` to [`POSTGRES_SCHEMA_VERSION`], creating it if needed,
    /// and grant the lease-store tables to `attenuo_runtime` when that role exists. For
    /// `attenuo store migrate` (PR 9) and tests; the server never migrates Postgres.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] for a config this crate refuses; [`AuditError::SchemaTooNew`]
    /// when a newer attenuo migrated the schema; [`AuditError::Database`] when a statement
    /// fails.
    pub fn migrate(config: &PostgresConfig) -> Result<SchemaVersion, AuditError> {
        let connector = Connector::new(config)?;
        let mut conn = connector.connect()?;
        migrations::migrate(
            &mut conn,
            &config.schema,
            config.io_timeout.max(Duration::from_secs(60)),
        )
    }

    /// Open the store on a schema [`migrate`](Self::migrate) brought to
    /// [`POSTGRES_SCHEMA_VERSION`] (or to a later version that is still compatible with it).
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] for a config this crate refuses, a schema not migrated yet or
    /// older than this build, a stored key that is not hex, a connection that does not keep
    /// its backend across transactions (a pooler in transaction mode), or a server on which
    /// the transaction timeouts do not take effect; [`AuditError::SchemaTooNew`]
    /// for a schema this build cannot run on; [`AuditError::Database`] when the database
    /// cannot be reached.
    pub fn open(config: &PostgresConfig) -> Result<Self, AuditError> {
        let connector = Connector::new(config)?;
        let pool = Pool::new(connector, config.pool_size, config.checkout_timeout);
        let keys = {
            let mut conn = pool.get()?;
            let deadline = Deadline::after(config.io_timeout);
            migrations::check(&mut conn, deadline)?;
            let rows = conn.query(
                "SELECT key, value FROM budget_meta WHERE key IN ('value_key', 'span_key', 'user_key')",
                &[],
                deadline,
            )?;
            let mut keys = std::collections::BTreeMap::new();
            for r in rows {
                let k: String = r.try_get(0).map_err(db_error)?;
                let v: String = r.try_get(1).map_err(db_error)?;
                keys.insert(k, v);
            }
            keys
        };
        let key = |name: &str| -> Result<Vec<u8>, AuditError> {
            let v = keys
                .get(name)
                .ok_or_else(|| AuditError::Storage(format!("budget_meta has no {name}")))?;
            hex::decode(v).map_err(|e| AuditError::Storage(format!("{name} is not hex: {e}")))
        };
        let store = Self {
            value_key: ValueKey::new(&key("value_key")?),
            span_key: SpanKey::new(&key("span_key")?),
            user_key: UserKey::new(&key("user_key")?),
            schema: config.schema.clone(),
            pool,
            session_cursor: Mutex::new(0),
            run_state_cursor: Mutex::new((0, 0)),
            #[cfg(any(test, feature = "testing"))]
            counters: TestCounters::default(),
        };
        store.check_session()?;
        Ok(store)
    }

    fn io_timeout(&self) -> Duration {
        self.pool.manager().config.io_timeout
    }

    /// `BEGIN` with the transaction's timeouts, in one round trip.
    fn begin<'c>(
        &'c self,
        conn: &'c mut PgConn,
        deadline: Deadline,
        mode: &str,
    ) -> Result<Tx<'c>, AuditError> {
        let c = &self.pool.manager().config;
        let ms = |d: Duration| d.as_millis().min(i32::MAX as u128);
        let mut sql = format!(
            "BEGIN {mode}; SET LOCAL lock_timeout = {}; SET LOCAL statement_timeout = {}; \
             SET LOCAL idle_in_transaction_session_timeout = {};",
            ms(c.lock_timeout),
            ms(c.statement_timeout),
            ms(c.idle_in_transaction_timeout)
        );
        if conn.server_version >= 170_000 {
            sql.push_str(&format!(
                " SET LOCAL transaction_timeout = {};",
                ms(c.transaction_timeout)
            ));
        }
        let mut tx = Tx {
            conn,
            deadline,
            schema: &self.schema,
            open: false,
        };
        tx.open = true;
        if let Err(e) = tx.batch(&sql) {
            tx.conn.poison();
            return Err(e);
        }
        Ok(tx)
    }

    fn finish(tx: &mut Tx<'_>, sql: &str) -> Result<(), AuditError> {
        let out = tx.batch(sql);
        tx.open = false;
        if out.is_err() {
            tx.conn.poison();
        }
        out
    }

    /// The fence: the first statement of every write transaction (ADR-0037 section 2, rule
    /// 3), and of the fenced read of [`check_all`](crate::LeaseRegistry::check_all) (`write`
    /// false). Until the leader fence exists (PR 7) every write runs at [`FIXED_EPOCH`] and
    /// the fence checks nothing in the database; it is called here so that PR 7 changes one
    /// function.
    fn fence(&self, _tx: &mut Tx<'_>, write: bool) -> Result<(), AuditError> {
        let _ = FIXED_EPOCH;
        #[cfg(any(test, feature = "testing"))]
        if write {
            self.counters
                .fenced
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        #[cfg(not(any(test, feature = "testing")))]
        let _ = write;
        Ok(())
    }

    /// Run `f` in one `READ COMMITTED` write transaction: the fence first, then `f`, then
    /// `COMMIT` (or `ROLLBACK`, as `f` says, or on an error). Run again from the start, at
    /// most [`MAX_RETRIES`] times, when a statement of `f` fails with `40P01` or `40001`.
    pub(crate) fn write_with<R>(
        &self,
        mut f: impl FnMut(&mut Tx<'_>) -> Result<End<R>, AuditError>,
    ) -> Result<R, AuditError> {
        let mut attempt = 0;
        loop {
            attempt += 1;
            #[cfg(any(test, feature = "testing"))]
            self.counters
                .attempts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut conn = self.pool.get()?;
            let deadline = Deadline::after(self.io_timeout());
            let mut tx = self.begin(&mut conn, deadline, "ISOLATION LEVEL READ COMMITTED")?;
            let out = self.fence(&mut tx, true).and_then(|()| f(&mut tx));
            match out {
                Ok(End::Commit(r)) => {
                    // A failed COMMIT is not retried: it may have committed.
                    Self::finish(&mut tx, "COMMIT")?;
                    return Ok(r);
                }
                Ok(End::Rollback(r)) => {
                    Self::finish(&mut tx, "ROLLBACK")?;
                    return Ok(r);
                }
                Err(e) => {
                    // The rollback's own failure only drops the connection: the method's
                    // error is the answer.
                    let _ = Self::finish(&mut tx, "ROLLBACK");
                    drop(tx);
                    drop(conn);
                    if retryable(&e) && attempt <= MAX_RETRIES {
                        std::thread::sleep(jitter(attempt));
                        continue;
                    }
                    return Err(e);
                }
            }
        }
    }

    /// [`write_with`](Self::write_with) for a method that commits whenever `f` succeeds.
    pub(crate) fn write<R>(
        &self,
        mut f: impl FnMut(&mut Tx<'_>) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        self.write_with(|tx| f(tx).map(End::Commit))
    }

    /// Run `f` in one `REPEATABLE READ` read-only transaction, so every statement of it reads
    /// the same snapshot.
    pub(crate) fn snapshot<R>(
        &self,
        f: impl FnOnce(&mut Tx<'_>) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        let mut conn = self.pool.get()?;
        let deadline = Deadline::after(self.io_timeout());
        let mut tx = self.begin(
            &mut conn,
            deadline,
            "ISOLATION LEVEL REPEATABLE READ READ ONLY",
        )?;
        match f(&mut tx) {
            Ok(r) => {
                Self::finish(&mut tx, "COMMIT")?;
                Ok(r)
            }
            Err(e) => {
                let _ = Self::finish(&mut tx, "ROLLBACK");
                Err(e)
            }
        }
    }

    /// [`snapshot`](Self::snapshot) behind the fence: a read whose answer a node that is no
    /// longer the leader must not give (the lease check of ADR-0037 section 11).
    pub(crate) fn fenced_snapshot<R>(
        &self,
        f: impl FnOnce(&mut Tx<'_>) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        self.snapshot(|tx| {
            self.fence(tx, false)?;
            f(tx)
        })
    }

    /// Refuse a connection that does not keep one backend across transactions (a pooler in
    /// transaction mode, ADR-0037 section 9), and check that the `SET LOCAL` timeouts of a
    /// transaction take effect.
    fn check_session(&self) -> Result<(), AuditError> {
        let pids = self.read(|tx| {
            let a: i32 = get(&tx.query_one("SELECT pg_backend_pid()", &[])?, 0)?;
            let b: i32 = get(&tx.query_one("SELECT pg_backend_pid()", &[])?, 0)?;
            Ok((a, b))
        })?;
        if pids.0 != pids.1 {
            return Err(AuditError::Storage(
                "Postgres: two transactions on one connection reached two backends; a pooler \
                 in transaction mode is refused, use direct connections or session mode"
                    .into(),
            ));
        }
        let c = &self.pool.manager().config;
        let mut want = vec![
            ("lock_timeout", c.lock_timeout),
            ("statement_timeout", c.statement_timeout),
            (
                "idle_in_transaction_session_timeout",
                c.idle_in_transaction_timeout,
            ),
        ];
        let names: Vec<&str> = want.iter().map(|(n, _)| *n).collect();
        let found = self.snapshot(|tx| {
            let mut v = names.clone();
            v.push("transaction_timeout");
            tx.query(
                "SELECT name, setting FROM pg_settings WHERE name = ANY($1)",
                &[&v],
            )
        })?;
        if found
            .iter()
            .any(|r| get::<String>(r, 0).is_ok_and(|n| n == "transaction_timeout"))
        {
            want.push(("transaction_timeout", c.transaction_timeout));
        }
        for (name, d) in want {
            let ms = d.as_millis().min(i32::MAX as u128).to_string();
            let got = found
                .iter()
                .find(|r| get::<String>(r, 0).is_ok_and(|n| n == name))
                .map(|r| get::<String>(r, 1))
                .transpose()?;
            if got.as_deref() != Some(ms.as_str()) {
                return Err(AuditError::Storage(format!(
                    "Postgres: `{name}` is {got:?} in a transaction, not {ms} ms as set"
                )));
            }
        }
        Ok(())
    }

    /// Run `f`, whose statements need no common snapshot, outside a transaction.
    pub(crate) fn read<R>(
        &self,
        f: impl FnOnce(&mut Tx<'_>) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        let mut conn = self.pool.get()?;
        let deadline = Deadline::after(self.io_timeout());
        let mut tx = Tx {
            conn: &mut conn,
            deadline,
            schema: &self.schema,
            open: false,
        };
        f(&mut tx)
    }
}

#[cfg(any(test, feature = "testing"))]
impl PostgresLeaseStore {
    /// Tests: run `f` as a write method's transaction, with its fence and its retries. `f`
    /// gets the attempt number (from 1) and a [`TestTx`].
    #[doc(hidden)]
    pub fn with_write_tx<R>(
        &self,
        mut f: impl FnMut(u32, &mut TestTx<'_, '_>) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        let mut attempt = 0;
        self.write(|tx| {
            attempt += 1;
            f(attempt, &mut TestTx(tx))
        })
    }

    /// Tests: how many write transactions have passed the fence on this handle, and how many
    /// write attempts ran (retries included).
    #[doc(hidden)]
    pub fn write_counters(&self) -> (u64, u64) {
        use std::sync::atomic::Ordering::SeqCst;
        (
            self.counters.fenced.load(SeqCst),
            self.counters.attempts.load(SeqCst),
        )
    }

    /// Tests: run `sql` (simple protocol, no parameters) on a pooled connection, outside any
    /// transaction.
    #[doc(hidden)]
    pub fn execute_batch(&self, sql: &str) -> Result<(), AuditError> {
        self.read(|tx| tx.batch(sql))
    }

    /// Tests: how many transactions wait for the subject lock of `subject` (the lock an issue
    /// of a run's root and a revocation by user take).
    #[doc(hidden)]
    pub fn subject_lock_waiters(&self, subject: &str) -> Result<i64, AuditError> {
        // A `bigint` advisory lock shows in `pg_locks` as its high and low halves.
        let id = lock_id(&self.schema, "subject", &[subject]).cast_unsigned();
        let half = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
        let (high, low) = (half(id >> 32), half(id & 0xffff_ffff));
        self.read(|tx| {
            get(
                &tx.query_one(
                    "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' \
                     AND classid::bigint = $1 AND objid::bigint = $2 AND objsubid = 1 \
                     AND NOT granted",
                    &[&high, &low],
                )?,
                0,
            )
        })
    }

    /// Tests: how many locks the backend `pid` is waiting for.
    #[doc(hidden)]
    pub fn lock_waits(&self, pid: i32) -> Result<i64, AuditError> {
        self.read(|tx| {
            get(
                &tx.query_one(
                    "SELECT count(*) FROM pg_locks WHERE pid = $1 AND NOT granted",
                    &[&pid],
                )?,
                0,
            )
        })
    }
}

/// Tests: the transaction [`PostgresLeaseStore::with_write_tx`] runs.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub struct TestTx<'a, 'c>(&'a mut Tx<'c>);

#[cfg(any(test, feature = "testing"))]
impl TestTx<'_, '_> {
    /// Run `sql` (simple protocol) in the transaction.
    ///
    /// # Errors
    ///
    /// What the statement fails with.
    pub fn batch(&mut self, sql: &str) -> Result<(), AuditError> {
        self.0.batch(sql)
    }

    /// Take the subject lock of `subject` in the transaction, as an issue of a run's root
    /// and a revocation by user do.
    ///
    /// # Errors
    ///
    /// What the statement fails with.
    pub fn lock_subject(&mut self, subject: &str) -> Result<(), AuditError> {
        self.0.lock_keys([("subject", vec![subject])])
    }

    /// The backend process id of the transaction's connection.
    ///
    /// # Errors
    ///
    /// What the query fails with.
    pub fn backend_pid(&mut self) -> Result<i32, AuditError> {
        self.0
            .query_one("SELECT pg_backend_pid()", &[])?
            .try_get(0)
            .map_err(db_error)
    }
}

/// `t` as stored: RFC 3339 text, as the SQLite store writes it, so an import copies it as is.
pub(crate) fn fmt_time(t: OffsetDateTime) -> Result<String, AuditError> {
    Ok(t.format(&Rfc3339)?)
}

/// A stored time.
pub(crate) fn parse_time(s: &str) -> Result<OffsetDateTime, AuditError> {
    Ok(OffsetDateTime::parse(s, &Rfc3339)?)
}

/// Column `i` of `row`.
pub(crate) fn get<'a, T: tokio_postgres::types::FromSql<'a>>(
    row: &'a Row,
    i: usize,
) -> Result<T, AuditError> {
    row.try_get(i).map_err(db_error)
}

/// `n` as a Postgres `bigint`.
pub(crate) fn big(n: u64, what: &str) -> Result<i64, AuditError> {
    i64::try_from(n).map_err(|_| AuditError::Storage(format!("{what} {n} out of range")))
}

/// A count or limit as a Postgres `bigint`, capped.
pub(crate) fn limit(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_names_are_plain_identifiers() {
        for ok in ["attenuo", "a", "t_1", "_x"] {
            assert!(valid_schema(ok), "{ok}");
        }
        for bad in [
            "",
            "1a",
            "A",
            "a-b",
            "a;drop",
            "a b",
            "\"a\"",
            &"a".repeat(64),
        ] {
            assert!(!valid_schema(bad), "{bad}");
        }
    }

    #[test]
    fn loopback_hosts() {
        for ok in ["localhost", "127.0.0.1", "127.9.9.9", "::1", "[::1]"] {
            assert!(loopback(ok), "{ok}");
        }
        for bad in ["db.example", "10.0.0.1", "0.0.0.0", "localhost.example"] {
            assert!(!loopback(bad), "{bad}");
        }
    }

    #[test]
    fn lock_ids_differ_by_schema_kind_and_parts() {
        let a = lock_id("s", "subject", &["alice"]);
        assert_eq!(a, lock_id("s", "subject", &["alice"]));
        assert_ne!(a, lock_id("t", "subject", &["alice"]));
        assert_ne!(a, lock_id("s", "decision", &["alice"]));
        assert_ne!(a, lock_id("s", "subject", &["alic", "e"]));
    }

    /// A password in the URL is refused, and neither the refusal nor the config's `Debug`
    /// output shows it; nor do the refusals of a URL that does not parse.
    #[test]
    fn a_password_never_reaches_an_error_or_debug_output() {
        let secret: String = ["s3", "cr3t", "-", "pw"].concat();
        for url in [
            format!("postgres://u:{secret}@127.0.0.1/db"),
            format!("host=127.0.0.1 user=u password={secret} dbname=db"),
            format!("postgres://u:{secret}@127.0.0.1:notaport/db"),
            format!("postgres://u:{secret}@127.0.0.1/db?sslmode=disable"),
        ] {
            let config = PostgresConfig::new(url.clone());
            let debug = format!("{config:?}");
            assert!(!debug.contains(&secret), "{debug}");
            let err = match PostgresLeaseStore::open(&config) {
                Err(e) => e,
                Ok(_) => panic!("a URL with a password must be refused"),
            };
            for text in [err.to_string(), format!("{err:?}")] {
                assert!(!text.contains(&secret), "{text}");
            }
            let err = PostgresLeaseStore::migrate(&config).unwrap_err();
            assert!(!format!("{err} {err:?}").contains(&secret));
        }
        let refusal = PostgresLeaseStore::open(&PostgresConfig::new(format!(
            "postgres://u:{secret}@127.0.0.1/db"
        )))
        .unwrap_err()
        .to_string();
        assert!(
            refusal.contains("password in the URL is refused"),
            "{refusal}"
        );
        // A password from a file or the environment is named by where it comes from only.
        let mut config = PostgresConfig::new("postgres://u@127.0.0.1/db");
        config.password = PasswordSource::Env("SOME_VAR".into());
        assert!(!format!("{config:?}").contains(&secret));
    }

    #[test]
    fn plain_tcp_only_to_a_socket_or_loopback() {
        let refused = |url: &str| {
            let e = Connector::new(&PostgresConfig::new(url)).err().unwrap();
            assert!(e.to_string().contains("TLS is required"), "{url}: {e}");
        };
        refused("postgres://u@db.example/x");
        refused("host=10.1.2.3 user=u");
        refused("host=127.0.0.1,db.example user=u");
        for ok in [
            "postgres://u@localhost/x",
            "host=127.0.0.1 user=u",
            "host=/var/run/postgresql user=u",
        ] {
            assert!(Connector::new(&PostgresConfig::new(ok)).is_ok(), "{ok}");
        }
        let e = Connector::new(&PostgresConfig::new(
            "postgres://u@localhost/x?sslmode=disable",
        ))
        .err()
        .unwrap();
        assert!(e.to_string().contains("sslmode"), "{e}");
        let mut bad = PostgresConfig::new("postgres://u@localhost/x");
        bad.schema = "x; drop".into();
        assert!(Connector::new(&bad).is_err());
    }

    /// Every connection carries the keepalive, `TCP_USER_TIMEOUT`, connect timeout and
    /// `search_path` of the config.
    #[test]
    fn connections_carry_the_socket_limits_and_the_schema() {
        let mut config = PostgresConfig::new("postgres://u@localhost/x");
        config.schema = "s1".into();
        let c = Connector::new(&config).unwrap();
        assert!(c.pg.get_keepalives());
        assert_eq!(c.pg.get_keepalives_idle(), Duration::from_secs(2));
        assert_eq!(c.pg.get_keepalives_interval(), Some(Duration::from_secs(1)));
        assert_eq!(c.pg.get_keepalives_retries(), Some(3));
        assert_eq!(c.pg.get_tcp_user_timeout(), Some(&Duration::from_secs(5)));
        assert_eq!(c.pg.get_connect_timeout(), Some(&Duration::from_secs(10)));
        assert_eq!(c.pg.get_options(), Some("-c search_path=s1"));
        assert_eq!(c.pg.get_application_name(), Some("attenuo"));
    }

    #[test]
    fn retryable_codes_are_deadlock_and_serialization_only() {
        assert!(!retryable(&AuditError::Storage("x".into())));
        assert!(!retryable(&db_error(DeadlineMissed {
            budget: Duration::from_secs(1)
        })));
    }
}

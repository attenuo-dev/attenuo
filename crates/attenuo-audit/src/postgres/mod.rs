//! The Postgres lease store (ADR-0037; PR 5 of `docs/design/postgres-ha-plan.md`), behind the
//! cargo feature `postgres`. Experimental: nothing in the server's config reaches it yet.
//!
//! [`PostgresLeaseStore`] implements every lease-store trait ([`LeaseStore`](crate::LeaseStore),
//! [`ReplayStore`](crate::ReplayStore), [`LeaseTree`](crate::LeaseTree) and
//! [`NoticeOutbox`](crate::NoticeOutbox)) on one Postgres schema, with the locks of the plan's
//! section 2. The audit log, pending records and the node marker came with PR 6, the leader
//! fence with PR 7 (`cluster.rs`): every store is opened with the [`Fence`] of the node's
//! [`LeaderLease`], and every write and fenced read checks the database's epoch against it.
//!
//! **Client.** `tokio-postgres` on a private current-thread runtime per connection, in a
//! bounded pool (`pool.rs`), so the store traits stay synchronous and every call carries a
//! deadline ([`PostgresConfig::io_timeout`]). The synchronous `postgres` crate would hide that
//! deadline: it has none per call. Called on a thread that runs a Tokio runtime, a call runs
//! on a helper thread instead of panicking, but still blocks its caller: the server must call
//! the store from blocking threads (`spawn_blocking`).
//!
//! **Isolation.** `READ COMMITTED` everywhere. Every read-then-write takes an explicit lock
//! first, in one order: the subject lock (an issue of a run's root and a revocation by user),
//! then the advisory locks of the lease ids a register writes (its own and its parent's), then
//! the root lease rows of the runs touched (in id order), then the rows they cover. The order
//! does not rule out every cycle: a row can be locked as an old root by one statement and as a
//! covered row by another, and a prune's delete can meet a lock statement. Postgres's
//! deadlock detection ends such a cycle, and the retry below runs the aborted method again. A
//! method whose transaction fails with a deadlock (`40P01`) or a serialization failure
//! (`40001`) raised by one of its statements is run again from the start, at most
//! [`MAX_RETRIES`] times, after a short random wait; a failure of the `COMMIT` itself is never
//! retried, since its outcome may be unknown.
//!
//! **Credentials and TLS.** A password in the URL is refused; it comes from a file (readable
//! by its owner only) or an environment variable, read for each new connection
//! ([`PasswordSource`]). TLS verifies the server's chain and name ([`TlsSetting::VerifyFull`]).
//! Without TLS the store connects only to a Unix socket or a loopback address, never looks a
//! name up, and refuses a server that asks for a cleartext or MD5 password (`plain.rs`). No
//! password reaches an error, a log line or `Debug` output, and a server's error keeps only
//! its code and message ([`ServerError`]).
//!
//! **Schema.** Every table lives in one schema ([`PostgresConfig::schema`]), set as the
//! connection's `search_path`. [`PostgresLeaseStore::migrate`] creates and upgrades it
//! (`schema_migrations`); [`PostgresLeaseStore::open`] only checks that it is current, so the
//! server never migrates a Postgres database. `roles.sql` creates the roles (ADR-0037
//! section 8).
//!
//! **Row-level security** (ADR-0039 section 7, R2; schema 13). Every table with a `tenant`
//! column (`TENANT_TABLES`) has row-level security enabled and forced, with two policies: a
//! row is seen and written only when its `tenant` is the transaction's `attenuo.tenant`
//! setting, and is seen (never written) by every transaction whose `attenuo.scope` setting
//! is `platform`. The store sets both, transaction-local (`SET LOCAL`), in the same round trip
//! as `BEGIN`, from the `Scope` of the call: the [`TenantId`] of a tenant method, nothing for
//! the audit, cluster and console tables, `platform` for the audit retention floor and the
//! reads of `attenuo store import` only. A setting that is missing or empty matches no row,
//! so a transaction that did not set it reads nothing and writes nothing on those tables.
//! This is a second line behind the `tenant = $n` filter every statement keeps, inside one
//! database.

/// Calls the macro `$then` with the name of every table with a `tenant` column, so that the
/// one list makes both [`TENANT_TABLES`] and the statements of migration 13.
macro_rules! tenant_tables {
    ($then:ident) => {
        $then!(
            "leases",
            "lease_bindings",
            "lease_subjects",
            "lease_resources",
            "lease_cnf",
            "hop_limits",
            "run_labels",
            "run_spans",
            "run_span_counts",
            "approvals",
            "budget_counters",
            "budget_charges",
            "user_windows",
            "user_window_charges",
            "lease_sessions",
            "lease_prune_state",
            "lease_prune_runs",
        )
    };
}

/// Calls the macro `$then` with the name of every table of the tenants' audit chains (schema
/// 14, ADR-0039 section 6), so that the one list makes both [`CHAIN_TENANT_TABLES`] and the
/// row-level security statements of migration 14. Each has a `tenant` column.
macro_rules! chain_tenant_tables {
    ($then:ident) => {
        $then!(
            "chain_meta",
            "tenant_audit_heads",
            "tenant_audit",
            "tenant_checkpoints",
            "tenant_audit_anchors",
        )
    };
}

/// Calls the macro `$then` with the name of every audit table that got a `tenant` column in
/// schema 15 (plan PR 5, part 5c), so that the one list makes both [`PENDING_TENANT_TABLES`]
/// and the row-level security statements of migration 15.
macro_rules! pending_tenant_tables {
    ($then:ident) => {
        $then!("audit_pending")
    };
}

/// Calls the macro `$then` with the name of every table that got a `tenant` column in schema
/// 17 (plan PR 12), so that the one list makes both [`NOTIFY_TENANT_TABLES`] and the
/// row-level security statements of migration 17.
macro_rules! notify_tenant_tables {
    ($then:ident) => {
        $then!("notice_outbox", "tenant_export_cursors")
    };
}

/// Calls the macro `$then` with the name of every table of customer-held encryption keys
/// (schema 21, ADR-0040 section 8), so that the one list makes both
/// [`ENCRYPTION_TENANT_TABLES`] and the row-level security statements of migration 21. Each
/// has a `tenant` column.
macro_rules! encryption_tenant_tables {
    ($then:ident) => {
        $then!("encryption_keys", "encryption_state", "encryption_forget")
    };
}

/// Calls the macro `$then` with the name of the table of replaced keys, so that the one list
/// makes both [`REPLACED_TENANT_TABLES`] and the row-level security statements of its migration.
macro_rules! replaced_tenant_tables {
    ($then:ident) => {
        $then!("encryption_replaced")
    };
}

/// Calls the macro `$then` with the name of the table of delegated token keys (ADR-0041
/// section 2), so that the one list makes both [`DELEGATION_TENANT_TABLES`] and the row-level
/// security statements of its migration.
macro_rules! delegation_tenant_tables {
    ($then:ident) => {
        $then!("delegated_keys")
    };
}

/// Calls the macro `$then` with the name of the table of the key history
/// ([`crate::key_history`]), so that the one list makes both [`HISTORY_TENANT_TABLES`] and the
/// row-level security statements of its migration.
macro_rules! history_tenant_tables {
    ($then:ident) => {
        $then!("key_history")
    };
}

/// Calls the macro `$then` with the name of the table of the connections of users (ADR-0046
/// section 8), so that the one list makes both [`CONNECTION_TENANT_TABLES`] and the row-level
/// security statements of its migration.
macro_rules! connection_tenant_tables {
    ($then:ident) => {
        $then!("user_connections")
    };
}

/// The names given, as a slice.
macro_rules! table_names {
    ($($table:literal),* $(,)?) => {
        &[$($table),*]
    };
}

mod approvals;
mod budgets;
mod chain_key_reads;
mod cluster;
mod console;
mod console_accounts;
mod delegated_keys;
mod deliveries;
mod enable;
mod enable_encryption;
mod encryption_rows;
mod export_cursor;
pub(crate) mod import;
mod key_history;
mod key_records;
mod key_rows;
mod leases;
mod liveness;
mod log;
mod migrations;
mod named_database;
mod names;
mod nodes;
mod opening;
mod outbox;
mod pending;
mod plain;
pub(crate) mod pool;
pub mod privileges;
mod recorded;
mod replaced_keys;
mod replay;
mod replication;
mod restored;
mod retention;
mod signer;
mod tenant_chain;
mod tenant_export_cursor;
mod tenant_import;
pub(crate) use tenant_import::tenant_import_into;
#[cfg(any(test, feature = "testing"))]
pub use tenant_import::{tenant_import_between_for_tests, tenant_import_within_for_tests};
mod tenant_retention;
mod tls;
mod trust;
mod user_connections;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tokio_postgres::error::SqlState;
use tokio_postgres::types::ToSql;
use tokio_postgres::Row;

use attenuo_core::TenantId;

use crate::budget::ValueKey;
use crate::chain_share::BackgroundJob;
use crate::error::AuditError;
use crate::hmac_keys::{
    self, HmacKeys, HmacSlot, RunLimitKeysIn, SealedKeys, StoredForm, HMAC_KEYS,
};
use crate::sealed_rows::{with_ready, Ready, StoreSealing, TenantValues, Wanted};
use crate::spans::SpanKey;
pub use crate::store_copy::digest::TableDigest;
use crate::value_seal::ValueWriter;
use crate::window::UserKey;
#[cfg(any(test, feature = "testing"))]
pub use cluster::lead_for_tests;
pub use cluster::{
    ClockSkew, Fence, FenceScope, LeaderConfig, LeaderLease, LeaderRole, ReconnectCheck,
    DEFAULT_MAX_CLOCK_SKEW, MAX_LEADER_TTL,
};
pub use deliveries::{
    Delivery, DeliveryKind, RollbackReads, CHAINS_PER_READ, DELIVERY_CONTEXT, DELIVERY_SCAN_MAX,
};
pub use enable::enable_tenancy;
#[cfg(any(test, feature = "testing"))]
pub use enable::{enable_tenancy_between_for_tests, migrate_lock_id_for_tests};
pub use enable_encryption::PostgresEncryptionStep;
pub use import::{
    import_sqlite, ChainKeys, ChainReport, ImportError, ImportOptions, ImportReport, ImportStep,
    LeaseLapse, DEFAULT_BATCH_ROWS, IMPORT_MARKER_KEY,
};
#[cfg(any(test, feature = "testing"))]
pub use log::CommitFault;
pub use log::{PostgresAudit, DEFAULT_DRAIN_INTERVAL, READER_VERSION};
#[cfg(any(test, feature = "testing"))]
pub use migrations::undo_key_ceilings_per_chain_sql;
pub use migrations::{FormatActivation, SchemaVersion, POSTGRES_SCHEMA_VERSION};
pub use nodes::{
    CeilingWrite, ClusterStore, InForceDigests, InForceRecord, KeyCeiling, LeaseView, NodeRow,
    IN_FORCE_CONTEXT, IN_FORCE_DIGESTS_MAX, IN_FORCE_ENTRIES_MAX, KEY_CEILING_CONTEXT,
    KEY_CEILING_V2_CONTEXT,
};
pub use plain::{MIN_SCRAM_ITERATIONS, NOT_SCRAM, WEAK_SCRAM};
#[cfg(any(test, feature = "testing"))]
pub use pool::helper_thread_runs;
use pool::{db_error, Deadline, Manage, PgConn, Pool};
pub use pool::{on_blocking_thread, DeadlineMissed, PoolExhausted, ServerError};
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub use pool::{statements_of_schema, statements_of_this_thread};
pub use recorded::ClusterChange;
pub use replaced_keys::PostgresReplacedKeys;
pub use replication::{
    judge as judge_replication, judge_head, judge_reference, judge_within, Head, Reference,
    ReplicationMode, ReplicationReport, RollbackReference, RollbackVerdict, RollbackView,
    StandbyState,
};

pub use restored::{EndedSignIns, Place, SignInsAtTakeover, SignInsEndedFor, SIGN_INS_PLACE_KEY};

/// The role script of ADR-0037 section 8, for the schema `attenuo`: the group roles, the
/// migration role and the two runtime login roles, the schema they share, and what `PUBLIC`
/// loses. Run once by a superuser (`psql -f`), on a database dedicated to attenuo, before the
/// first migration; passwords are set afterwards, outside the script. [`roles_sql`] gives it
/// for another schema.
pub const ROLES_SQL: &str = include_str!("roles.sql");

/// Tests: run `sql` (simple protocol, no parameters) on a connection of its own to the database
/// of `config`, whose schema need not exist: for the role script, which runs before the first
/// migration.
///
/// # Errors
///
/// [`AuditError::Storage`] for a config this crate refuses; the database's error.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub fn run_sql_for_tests(config: &PostgresConfig, sql: &str) -> Result<(), AuditError> {
    let mut conn = Connector::new(config)?.connect()?;
    conn.batch(sql, Deadline::after(config.io_timeout))
}

/// The line of [`ROLES_SQL`] that names the schema.
const ROLES_SCHEMA_LINE: &str = "schema_name text := 'attenuo';";

/// [`ROLES_SQL`] for the schema `schema` (the store's [`PostgresConfig::schema`]).
///
/// # Errors
///
/// [`AuditError::Storage`] for a schema name the store refuses.
pub fn roles_sql(schema: &str) -> Result<String, AuditError> {
    if !valid_schema(schema) {
        return Err(AuditError::Storage(
            "the schema must be lower-case letters, digits and `_`, not starting with a digit, \
             at most 63 bytes"
                .into(),
        ));
    }
    debug_assert_eq!(ROLES_SQL.matches(ROLES_SCHEMA_LINE).count(), 1);
    Ok(ROLES_SQL.replace(
        ROLES_SCHEMA_LINE,
        &format!("schema_name text := '{schema}';"),
    ))
}

/// The error of a `COMMIT` that came with a `WARNING`: Postgres sends one when it stopped
/// waiting for a synchronous standby ("committed locally, but might not have been
/// replicated"). Such a commit is in the primary and may be lost at a failover, so it is not
/// taken as a success (ADR-0037 sections 7 and 10).
/// A connection whose `session_replication_role` is not `origin`: its ordinary triggers,
/// the audit triggers among them, do not fire.
pub(crate) fn replication_role_refused(found: &str) -> AuditError {
    AuditError::Storage(format!(
        "Postgres: session_replication_role is {found:?} for the store's login, not \"origin\": \
         the audit triggers would not fire; remove the setting (ALTER ROLE or ALTER DATABASE \
         ... RESET session_replication_role, or postgresql.conf) (ADR-0037 section 8)"
    ))
}

impl RunLimitKeysIn for PostgresLeaseStore {
    fn sealed_run_limit_keys(&self) -> Result<Option<[String; 3]>, AuditError> {
        hmac_keys::sealed_texts(&self.snapshot(Self::budget_keys_now)?)
    }

    /// The runtime role may only read `budget_meta`: the schema's function
    /// `encryption_replace_run_limit_keys` writes the rows.
    fn replace_run_limit_keys(
        &self,
        before: &[String; 3],
        now: &[String; 3],
    ) -> Result<bool, AuditError> {
        hmac_keys::check_envelopes(now)?;
        let (old, new) = (before.as_slice(), now.as_slice());
        let replaced = self.tenant_write(&TenantId::default_tenant(), |tx| {
            tx.batch("SET LOCAL synchronous_commit = on")?;
            let r = tx.query_one(
                "SELECT encryption_replace_run_limit_keys($1, $2)",
                &[&old, &new],
            )?;
            get(&r, 0)
        })?;
        if replaced {
            self.hmac.resealed(before, now)?;
        }
        Ok(replaced)
    }
}

/// The keys of `budget_meta` that a handle charges with, as a takeover compares them.
#[derive(Clone)]
pub(crate) struct BudgetKeys {
    /// As the handle read them at open ([`budget_keys_text`]).
    read: String,
    /// The handle's own, which takes up the texts of the same keys sealed again.
    hmac: Arc<HmacSlot>,
}

/// The budget keys as one text, to compare (`key=value` lines, in key order).
fn budget_keys_text(keys: &std::collections::BTreeMap<String, String>) -> String {
    keys.iter().map(|(k, v)| format!("{k}={v}\n")).collect()
}

/// The text of [`not_replicated`].
const NOT_REPLICATED: &str = "the commit came with a warning from Postgres (a commit not \
     replicated to a synchronous standby gets one): it is in the primary, but may be lost at a \
     failover, so its outcome is not known";

pub(crate) fn not_replicated() -> AuditError {
    AuditError::Storage(NOT_REPLICATED.into())
}

/// Whether `e` is [`not_replicated`].
pub(crate) fn is_not_replicated(e: &AuditError) -> bool {
    matches!(e, AuditError::Storage(why) if why == NOT_REPLICATED)
}

/// How many times a method is run again after a deadlock or a serialization failure.
pub const MAX_RETRIES: u32 = 3;

/// Where the password of each new connection comes from. Never the URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasswordSource {
    /// No password (a Unix socket with peer authentication, or a client certificate).
    None,
    /// The file's contents, without one trailing newline, read for each new connection, so a
    /// rotated password is used by the next connection opened. On Unix the file must not be
    /// readable by others, nor writable by anyone but its owner; it may be readable by its
    /// group only when root owns it (as libpq's rule for key files; a Kubernetes secret
    /// mounted with `defaultMode: 0400`, or `0440` with an `fsGroup`, passes).
    File(PathBuf),
    /// The value of this environment variable, read for each new connection.
    Env(String),
}

/// How the connection to Postgres is protected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsSetting {
    /// TLS required, the server's chain verified against `ca_file` and its name against the
    /// host of the URL. With `client`, that certificate chain and key (PEM files) are
    /// presented; the key file must be private as a password file
    /// ([`PasswordSource::File`]).
    VerifyFull {
        /// PEM file of the CA certificates to trust; nothing else is trusted.
        ca_file: PathBuf,
        /// PEM files of a client certificate chain and its key.
        client: Option<(PathBuf, PathBuf)>,
    },
    /// No TLS. Accepted only when every host of the URL is a Unix socket or a loopback
    /// address (`localhost` is taken as `127.0.0.1` and `::1`, never looked up), and only a
    /// SCRAM password exchange (or none) is accepted from the server.
    Disable,
}

/// The `-c role=...` of a test's [`PostgresConfig::session_role`], and the `-c name=value` of
/// its [`PostgresConfig::session_settings`], or nothing.
#[cfg(any(test, feature = "testing"))]
fn session_role(config: &PostgresConfig) -> Result<String, AuditError> {
    let mut out = match &config.session_role {
        None => String::new(),
        Some(r) if valid_schema(r) => format!(" -c role={r}"),
        Some(_) => return Err(AuditError::Storage("a session role is a plain name".into())),
    };
    for (name, value) in &config.session_settings {
        if !valid_schema(name) || !valid_schema(value) {
            return Err(AuditError::Storage(
                "a session setting is a plain name".into(),
            ));
        }
        out.push_str(&format!(" -c {name}={value}"));
    }
    Ok(out)
}

#[cfg(not(any(test, feature = "testing")))]
#[allow(clippy::unnecessary_wraps)]
fn session_role(_config: &PostgresConfig) -> Result<String, AuditError> {
    Ok(String::new())
}

/// How to reach the database, and the limits every connection runs with. Defaults are those
/// of ADR-0037 sections 2 and 9.
#[derive(Clone)]
pub struct PostgresConfig {
    /// A `postgres://` URL or `key=value` string, with a `user`, without a password, without
    /// `sslmode` and without `sslnegotiation=direct`.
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
    /// `lock_timeout` of every transaction, and of the session (so a read outside a
    /// transaction has it too). Default 5 s. At least 1 ms: Postgres reads 0 as no timeout.
    pub lock_timeout: Duration,
    /// `statement_timeout` of every transaction, and of the session. Default 5 s. At least
    /// 1 ms.
    pub statement_timeout: Duration,
    /// `idle_in_transaction_session_timeout` of every transaction. Default 5 s. At least
    /// 1 ms.
    pub idle_in_transaction_timeout: Duration,
    /// `transaction_timeout` of every transaction, on Postgres 17 and later. Default 10 s. At
    /// least 1 ms.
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
    /// How a commit survives the loss of the primary, as the operator attests it
    /// (`[store] replication`, ADR-0037 section 7). The leader lease checks the settings that
    /// decide it at every tick ([`ReplicationMode`]); `None` checks nothing, and the server
    /// refuses to start without one. Default `None`.
    pub replication: Option<ReplicationMode>,
    /// Whether the server needs a rollback reference outside the database
    /// (`[store] rollback_reference`). Default [`RollbackReference::Required`].
    pub rollback_reference: RollbackReference,
    /// Tests: every connection runs as this group role (`-c role=...` at connect), so a test
    /// can open a store as `attenuo_runtime` or `attenuo_prune` through a login that is a
    /// member. Letters, digits and `_` only.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub session_role: Option<String>,
    /// Tests: settings every connection starts with (`-c name=value` at connect), as a role
    /// or database setting would give them. Letters, digits and `_` only.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub session_settings: Vec<(String, String)>,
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
            replication: None,
            rollback_reference: RollbackReference::Required,
            #[cfg(any(test, feature = "testing"))]
            session_role: None,
            #[cfg(any(test, feature = "testing"))]
            session_settings: Vec::new(),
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

/// The contents of a file holding a secret (a password file, a client key), refused when
/// others may read it: on Unix, any permission for others, write or execute for the group, or
/// read for the group unless root owns the file (libpq's rule for key files).
///
/// The file is opened once; the permissions checked are those of the open handle, and the
/// contents are read from that same handle, so a file swapped in between cannot be read.
pub(crate) fn read_private(path: &std::path::Path, what: &str) -> Result<Vec<u8>, AuditError> {
    use std::io::Read;
    let fail = |e: std::io::Error| {
        AuditError::Storage(format!("Postgres {what} {}: {}", path.display(), e.kind()))
    };
    let mut file = std::fs::File::open(path).map_err(fail)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = file.metadata().map_err(fail)?;
        let mode = meta.permissions().mode();
        let group_read_ok = meta.uid() == 0;
        if mode & 0o037 != 0 || (mode & 0o040 != 0 && !group_read_ok) {
            return Err(AuditError::Storage(format!(
                "Postgres {what} {} may be read by others (mode {:o}): make it readable by \
                 its owner only (`chmod 600`; in Kubernetes, `defaultMode: 0400`)",
                path.display(),
                mode & 0o777
            )));
        }
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(fail)?;
    Ok(bytes)
}

/// How many times the pooler check sets a fresh marker.
const PROBE_ROUNDS: usize = 3;

/// How many times the pooler check reads its marker back in each round.
const PROBE_READS: usize = 3;

/// Whether every read of the pooler check (`seen`) found its marker `nonce`: the
/// connection's statements stayed on one backend.
fn backend_kept(nonce: &str, seen: &[Option<String>]) -> bool {
    !seen.is_empty() && seen.iter().all(|s| s.as_deref() == Some(nonce))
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

/// How a [`Connector`] reaches the server.
#[derive(Clone)]
enum Route {
    /// TLS, by `tokio-postgres`'s own connect.
    Tls(tls::MakeRustls),
    /// No TLS: these targets, by `plain.rs`.
    Plain(Vec<plain::Target>, plain::SocketLimits),
}

/// A checked [`PostgresConfig`]: the client configuration without a password, and the route.
#[derive(Clone)]
struct Connector {
    config: PostgresConfig,
    pg: tokio_postgres::Config,
    route: Route,
}

impl Connector {
    /// Check `config` and build what each new connection needs.
    fn new(config: &PostgresConfig) -> Result<Self, AuditError> {
        use tokio_postgres::config::{LoadBalanceHosts, SslNegotiation, TargetSessionAttrs};
        let refuse = |why: &str| Err(AuditError::Storage(format!("Postgres config: {why}")));
        if !valid_schema(&config.schema) {
            return refuse(
                "the schema must be lower-case letters, digits and `_`, not starting with a \
                 digit, at most 63 bytes",
            );
        }
        for (name, d) in [
            ("lock_timeout", config.lock_timeout),
            ("statement_timeout", config.statement_timeout),
            (
                "idle_in_transaction_timeout",
                config.idle_in_transaction_timeout,
            ),
            ("transaction_timeout", config.transaction_timeout),
        ] {
            if d < Duration::from_millis(1) {
                return refuse(&format!(
                    "`{name}` must be at least 1 ms (Postgres reads 0 as no timeout)"
                ));
            }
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
        // `tokio_postgres::Config` cannot tell `sslmode=prefer` from no `sslmode`, so the
        // text is checked.
        if config.url.to_ascii_lowercase().contains("sslmode") {
            return refuse("`sslmode` in the URL is refused: TLS is set by the `tls` setting");
        }
        if pg.get_ssl_negotiation() == SslNegotiation::Direct {
            return refuse("`sslnegotiation=direct` is refused: TLS is set by the `tls` setting");
        }
        if pg.get_user().is_none() {
            return refuse(
                "the URL must name a `user` (the operating system user is never assumed)",
            );
        }
        if pg.get_hosts().is_empty() && pg.get_hostaddrs().is_empty() {
            return refuse("the URL names no host");
        }
        // Several hosts over TLS (an HA pair behind no proxy): only with read-write
        // targeting, so a connection never lands on a standby (ADR-0037 section 7). Each
        // connection checks it again (`connect`). Plain TCP takes no targeting at all.
        if matches!(config.tls, TlsSetting::VerifyFull { .. })
            && pg.get_hosts().len().max(pg.get_hostaddrs().len()) > 1
            && pg.get_target_session_attrs() != TargetSessionAttrs::ReadWrite
        {
            return refuse(
                "a URL with several hosts must say target_session_attrs=read-write, so that \
                 attenuo never connects to a standby",
            );
        }
        let route = match &config.tls {
            TlsSetting::VerifyFull { ca_file, client } => {
                pg.ssl_mode(tokio_postgres::config::SslMode::Require);
                let client = client.as_ref().map(|(c, k)| (c.as_path(), k.as_path()));
                Route::Tls(tls::MakeRustls::new(tls::client_config(ca_file, client)?))
            }
            TlsSetting::Disable => {
                let targets = match plain::targets(&pg) {
                    Ok(t) => t,
                    Err(why) => return refuse(&why),
                };
                if pg.get_target_session_attrs() != TargetSessionAttrs::Any
                    || pg.get_load_balance_hosts() != LoadBalanceHosts::Disable
                {
                    return refuse(
                        "`target_session_attrs` and `load_balance_hosts` are not supported \
                         without TLS",
                    );
                }
                pg.ssl_mode(tokio_postgres::config::SslMode::Disable);
                Route::Plain(
                    targets,
                    plain::SocketLimits {
                        keepalive_idle: config.keepalive_idle,
                        keepalive_interval: config.keepalive_interval,
                        keepalive_retries: config.keepalive_retries,
                        tcp_user_timeout: config.tcp_user_timeout,
                    },
                )
            }
        };
        let ms = |d: Duration| d.as_millis().min(i32::MAX as u128);
        pg.application_name("attenuo")
            .connect_timeout(config.io_timeout)
            .keepalives(true)
            .keepalives_idle(config.keepalive_idle)
            .keepalives_interval(config.keepalive_interval)
            .keepalives_retries(config.keepalive_retries)
            .tcp_user_timeout(config.tcp_user_timeout)
            // The session's own timeouts, for reads outside a transaction; every transaction
            // sets its own again (`begin`).
            .options(format!(
                "-c search_path={} -c statement_timeout={} -c lock_timeout={}{}",
                config.schema,
                ms(config.statement_timeout),
                ms(config.lock_timeout),
                session_role(config)?
            ));
        Ok(Self {
            config: config.clone(),
            pg,
            route,
        })
    }

    /// The password of the next connection, read now.
    fn password(&self) -> Result<Option<String>, AuditError> {
        match &self.config.password {
            PasswordSource::None => Ok(None),
            PasswordSource::File(path) => {
                let bytes = read_private(path, "password file")?;
                let mut text = String::from_utf8(bytes).map_err(|_| {
                    AuditError::Storage(format!(
                        "Postgres password file {}: not UTF-8",
                        path.display()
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
        let budget = self.config.io_timeout;
        let conn = match &self.route {
            Route::Tls(tls) => {
                let tls = tls.clone();
                PgConn::open(
                    async { pg.connect(tls).await.map_err(pool::pg_error) },
                    budget,
                )
            }
            Route::Plain(targets, limits) => {
                PgConn::open(plain::connect(&pg, targets, *limits), budget)
            }
        };
        drop(pg);
        let mut conn = conn?;
        #[cfg(any(test, feature = "testing"))]
        {
            conn.sent = pool::sent_to(&self.config.schema);
        }
        let deadline = Deadline::after(budget);
        // The same session settings as the startup options above, set again by statement: a
        // pooler in session mode drops the startup options (PgBouncer accepts them only when
        // told to ignore them) but keeps what a statement sets for the client's session.
        let ms = |d: Duration| d.as_millis().min(i32::MAX as u128);
        conn.batch(
            &format!(
                "SET search_path TO {}; SET statement_timeout = {}; SET lock_timeout = {}",
                self.config.schema,
                ms(self.config.statement_timeout),
                ms(self.config.lock_timeout),
            ),
            deadline,
        )?;
        let rows = conn.query(
            "SELECT current_setting('server_version_num'), pg_is_in_recovery(), \
             current_setting('session_replication_role')",
            &[],
            deadline,
        )?;
        let row = rows
            .first()
            .ok_or_else(|| AuditError::Storage("Postgres: no server version".into()))?;
        let version: String = row.try_get(0).map_err(db_error)?;
        let standby: bool = row.try_get(1).map_err(db_error)?;
        let replication_role: String = row.try_get(2).map_err(db_error)?;
        // `replica` (or `local`) turns every ordinary trigger off, the audit triggers among
        // them. A role, database or server default can set it without the login having the
        // right to `SET` it.
        if replication_role != "origin" {
            return Err(replication_role_refused(&replication_role));
        }
        // A Postgres standby is never read (ADR-0037 section 7): it may be behind the primary,
        // and a fenced read there could answer from before a revocation.
        if standby {
            return Err(AuditError::Storage(
                "the Postgres server reached is a standby (in recovery): attenuo connects only \
                 to the primary; list the hosts with target_session_attrs=read-write"
                    .into(),
            ));
        }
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

/// The lease-store tables with a `tenant` column (schema 13).
pub(crate) const LEASE_TENANT_TABLES: &[&str] = tenant_tables!(table_names);

/// The tables of the tenants' audit chains, each with a `tenant` column (schema 14).
pub(crate) const CHAIN_TENANT_TABLES: &[&str] = chain_tenant_tables!(table_names);

/// `a` then `b`, as one array of `N` names (`N` the sum of their lengths, checked when it is
/// built).
const fn joined<const N: usize>(a: &[&'static str], b: &[&'static str]) -> [&'static str; N] {
    assert!(a.len() + b.len() == N, "N is the length of both lists");
    let mut out = [""; N];
    let mut i = 0;
    while i < a.len() {
        out[i] = a[i];
        i += 1;
    }
    let mut j = 0;
    while j < b.len() {
        out[a.len() + j] = b[j];
        j += 1;
    }
    out
}

/// The audit tables that got a `tenant` column in schema 15: the pending records.
pub(crate) const PENDING_TENANT_TABLES: &[&str] = pending_tenant_tables!(table_names);

const LEASE_AND_CHAIN_TABLES: [&str; LEASE_TENANT_TABLES.len() + CHAIN_TENANT_TABLES.len()] =
    joined(LEASE_TENANT_TABLES, CHAIN_TENANT_TABLES);

/// The tenant tables of schema 14: the lease-store tables and the tenants' chains.
pub(crate) const TENANT_TABLES_14: &[&str] = &LEASE_AND_CHAIN_TABLES;

const TABLES_15: [&str; TENANT_TABLES_14.len() + PENDING_TENANT_TABLES.len()] =
    joined(TENANT_TABLES_14, PENDING_TENANT_TABLES);

/// The tenant tables of schemas 15 and 16: those of schema 14 and the pending records.
pub(crate) const TENANT_TABLES_15: &[&str] = &TABLES_15;

/// The tables that got a `tenant` column in schema 17: the notices and the tenants' export
/// cursors.
pub(crate) const NOTIFY_TENANT_TABLES: &[&str] = notify_tenant_tables!(table_names);

const TABLES_17: [&str; TENANT_TABLES_15.len() + NOTIFY_TENANT_TABLES.len()] =
    joined(TENANT_TABLES_15, NOTIFY_TENANT_TABLES);

/// The tenant tables of schemas 17 to 20: those of schema 15, the notices and the tenants'
/// export cursors.
pub(crate) const TENANT_TABLES_17: &[&str] = &TABLES_17;

/// The tables of customer-held encryption keys, each with a `tenant` column (schema 21): the
/// wrapped keys, the state of each tenant's values and the forget markers.
pub(crate) const ENCRYPTION_TENANT_TABLES: &[&str] = encryption_tenant_tables!(table_names);

const TABLES_21: [&str; TENANT_TABLES_17.len() + ENCRYPTION_TENANT_TABLES.len()] =
    joined(TENANT_TABLES_17, ENCRYPTION_TENANT_TABLES);

/// The tenant tables of schema 21: those of schemas 17 to 20 and the tables of encryption keys.
pub(crate) const TENANT_TABLES_21: &[&str] = &TABLES_21;

/// The table of delegated token keys, with a `tenant` column.
pub(crate) const DELEGATION_TENANT_TABLES: &[&str] = delegation_tenant_tables!(table_names);

const TABLES_23: [&str; TENANT_TABLES_21.len() + DELEGATION_TENANT_TABLES.len()] =
    joined(TENANT_TABLES_21, DELEGATION_TENANT_TABLES);

/// The tenant tables from the schema that adds the delegated token keys to the one before the
/// replaced keys.
pub(crate) const TENANT_TABLES_23: &[&str] = &TABLES_23;

/// The table of what a rewrap replaced, with a `tenant` column.
pub(crate) const REPLACED_TENANT_TABLES: &[&str] = replaced_tenant_tables!(table_names);

const TABLES_28: [&str; TENANT_TABLES_23.len() + REPLACED_TENANT_TABLES.len()] =
    joined(TENANT_TABLES_23, REPLACED_TENANT_TABLES);

/// [`TENANT_TABLES`] as the migration of the replaced keys leaves them.
pub(crate) const TENANT_TABLES_28: &[&str] = &TABLES_28;

/// The table of the key history (`history_tenant_tables`).
pub(crate) const HISTORY_TENANT_TABLES: &[&str] = history_tenant_tables!(table_names);

const TABLES_31: [&str; TENANT_TABLES_28.len() + HISTORY_TENANT_TABLES.len()] =
    joined(TENANT_TABLES_28, HISTORY_TENANT_TABLES);

/// [`TENANT_TABLES`] as the migration of the key history leaves them.
pub(crate) const TENANT_TABLES_31: &[&str] = &TABLES_31;

/// The table of the connections of users, with a `tenant` column.
pub(crate) const CONNECTION_TENANT_TABLES: &[&str] = connection_tenant_tables!(table_names);

const ALL_TENANT_TABLES: [&str; TENANT_TABLES_31.len() + CONNECTION_TENANT_TABLES.len()] =
    joined(TENANT_TABLES_31, CONNECTION_TENANT_TABLES);

/// The tables with a `tenant` column: row-level security is enabled and forced on each, with
/// the policies of [`ROW_POLICIES`] (the lease-store tables from schema 13, the tables of the
/// tenants' audit chains from schema 14, the pending records from schema 15, the notices and
/// the tenants' export cursors from schema 17, the tables of encryption keys from schema 21,
/// then the delegated token keys, the replaced keys, the key history and the connections of users).
/// The start-up check refuses a schema where one of them differs.
pub(crate) const TENANT_TABLES: &[&str] = &ALL_TENANT_TABLES;

/// The transaction setting that names the tenant whose rows a transaction may reach.
pub(crate) const TENANT_SETTING: &str = "attenuo.tenant";

/// The transaction setting that, set to `platform`, lets a transaction read every tenant's
/// rows (never write them).
pub(crate) const SCOPE_SETTING: &str = "attenuo.scope";

/// The policies of every tenant table: `(name, command, USING, WITH CHECK)`, the expressions
/// as Postgres prints them back (`pg_get_expr`), so the start-up check compares them as
/// text. Both are permissive and for every role (`PUBLIC`). `NULLIF` makes an empty setting
/// (what a transaction-local setting reads as once its transaction ended) match nothing, as a
/// missing one does: no row has a NULL tenant.
pub(crate) const ROW_POLICIES: &[(&str, char, &str, Option<&str>)] = &[
    (
        "tenant_rows",
        '*',
        "(tenant = NULLIF(current_setting('attenuo.tenant'::text, true), ''::text))",
        Some("(tenant = NULLIF(current_setting('attenuo.tenant'::text, true), ''::text))"),
    ),
    (
        "platform_read",
        'r',
        "(current_setting('attenuo.scope'::text, true) = 'platform'::text)",
        None,
    ),
];

/// Which rows of the tenant tables ([`TENANT_TABLES`]) a transaction may reach under
/// row-level security: what the store sets in it, transaction-local, with `BEGIN`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scope<'a> {
    /// None: the transaction works on the audit, cluster or console tables only. Both
    /// settings are set empty, so a value a session or a role default gave them is not used.
    None,
    /// The rows of one tenant, to read and write.
    Tenant(&'a TenantId),
    /// Every tenant's rows, to read only (the policies of the tenant tables let no write
    /// through): the audit retention floor, which counts the leases of every tenant, since
    /// the audit chain is shared. `attenuo store import` sets it in its own transactions
    /// (`import.rs`). It is also the only scope in which the platform table `tenant_names`
    /// is read or written, by any role: its row-level security is forced, so the schema's
    /// owner too must set it, or the owner's update of a name (serving a retired name again,
    /// repairing a row) changes 0 rows with no error. Those two changes are the owner's alone
    /// (`tenant_names_guard`); the runtime role only inserts a served name and retires one.
    Platform,
}

impl Scope<'_> {
    /// The `SET LOCAL` statements of the scope. A tenant name is put in the statement as a
    /// literal, so it is checked again here to hold only `a-z`, `0-9` and `-`, which
    /// [`TenantId`] guarantees: the check never fails for a name the store was given.
    pub(crate) fn settings_sql(self) -> Result<String, AuditError> {
        let (tenant, scope) = match self {
            Self::None => ("", ""),
            Self::Tenant(t) => (t.as_str(), ""),
            Self::Platform => ("", "platform"),
        };
        if !tenant
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(AuditError::Storage(
                "a tenant name holds only a-z, 0-9 and '-'".into(),
            ));
        }
        Ok(format!(
            " SET LOCAL {TENANT_SETTING} = '{tenant}'; SET LOCAL {SCOPE_SETTING} = '{scope}';"
        ))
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
    /// The leader epoch the transaction's fence checked, once it did
    /// ([`PostgresLeaseStore::fence`]): the epoch its audit rows are written with.
    pub(crate) epoch: Option<i64>,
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

    /// An upsert on a tenant table, as two statements so that no statement meets another
    /// tenant's row through row-level security: `insert` ends `ON CONFLICT ... DO NOTHING`,
    /// which checks the new row only; when it inserted nothing, `update` names the key and
    /// the tenant in its `WHERE`, and a row this transaction cannot see is not updated (no
    /// error). An `ON CONFLICT ... DO UPDATE` instead checks the existing row against the
    /// policy, and on some Postgres versions before its own `WHERE`, so another tenant's row
    /// raised `42501` there rather than changing nothing.
    ///
    /// [`Upsert::NotMine`] when neither changed a row: the key is taken by a row this tenant
    /// does not hold (ids are unique in the whole store, so another tenant's), or `update`'s
    /// own condition did not hold. A row deleted by another transaction between the two
    /// statements is not mistaken for one: the insert is tried once more.
    pub(crate) fn upsert(
        &mut self,
        insert: &'static str,
        update: &'static str,
        params: &[&(dyn ToSql + Sync)],
    ) -> Result<Upsert, AuditError> {
        for _ in 0..2 {
            if self.execute(insert, params)? > 0 {
                return Ok(Upsert::Inserted);
            }
            if self.execute(update, params)? > 0 {
                return Ok(Upsert::Updated);
            }
        }
        Ok(Upsert::NotMine)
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
    db.downcast_ref::<ServerError>().is_some_and(|e| {
        e.code() == SqlState::T_R_DEADLOCK_DETECTED.code()
            || e.code() == SqlState::T_R_SERIALIZATION_FAILURE.code()
    })
}

/// Whether `e` says that the database holds what the store cannot have written
/// ([`AuditError::is_damage`]): the server calls a table or an index corrupt, or a value that was
/// read has another type than the store's column, or is null.
pub(crate) fn says_damage(e: &crate::error::DatabaseError) -> bool {
    if let Some(s) = e.downcast_ref::<ServerError>() {
        return s.code() == SqlState::DATA_CORRUPTED.code()
            || s.code() == SqlState::INDEX_CORRUPTED.code();
    }
    use std::error::Error as _;
    use tokio_postgres::types::{WasNull, WrongType};
    let read = e.downcast_ref::<tokio_postgres::Error>();
    read.and_then(|e| e.source())
        .is_some_and(|why| why.is::<WasNull>() || why.is::<WrongType>())
}

/// Whether the server's error `e` means that it took the transaction back: an `ERROR` with one of
/// the codes of [`log::rolled_back`].
pub(crate) fn rolled_back(e: &crate::error::DatabaseError) -> bool {
    e.downcast_ref::<ServerError>()
        .is_some_and(|s| s.severity() == "ERROR" && log::rolled_back(s.code()))
}

/// `e`, or [`AuditError::Overloaded`] ([`crate::chain_share::CHAIN_BUSY`]) when it is a lock
/// that was not granted within `lock_timeout` (`55P03`): a busy row, not a fault of the store.
pub(crate) fn busy_if_lock_timeout(e: AuditError) -> AuditError {
    busy_as(e, crate::chain_share::CHAIN_BUSY)
}

/// `e`, or [`AuditError::Overloaded`] with `why` when it is a lock that was not granted within
/// `lock_timeout` (`55P03`).
pub(crate) fn busy_as(e: AuditError, why: &'static str) -> AuditError {
    let AuditError::Database(db) = &e else {
        return e;
    };
    if db
        .downcast_ref::<ServerError>()
        .is_some_and(|s| s.code() == SqlState::LOCK_NOT_AVAILABLE.code())
    {
        return AuditError::Overloaded(why);
    }
    e
}

/// Whether `e` ended a statement that does nothing but wait for one lock because the lock was
/// not granted in time: within `lock_timeout` (`55P03`), or the statement's `statement_timeout`
/// (`57014`) reached first. The two are 5 s each by default, and the statement's timer starts
/// first, so with the defaults a wait usually ends as `57014`. Only for such a statement:
/// elsewhere `57014` is a slow statement, a fault.
pub(crate) fn waited_out(e: &AuditError) -> bool {
    has_code(e, &SqlState::LOCK_NOT_AVAILABLE) || has_code(e, &SqlState::QUERY_CANCELED)
}

/// Whether `e` says that a lock was not granted within `lock_timeout` (`55P03`), whatever else
/// the statement does.
pub(crate) fn lock_not_granted(e: &AuditError) -> bool {
    has_code(e, &SqlState::LOCK_NOT_AVAILABLE)
}

/// Whether `e` is the server's error `code`.
fn has_code(e: &AuditError, code: &SqlState) -> bool {
    let AuditError::Database(db) = e else {
        return false;
    };
    db.downcast_ref::<ServerError>()
        .is_some_and(|s| s.code() == code.code())
}

/// `e`, or [`AuditError::Overloaded`] with `why` when a statement waited for its lock in vain
/// ([`waited_out`]).
pub(crate) fn busy_on_wait(e: AuditError, why: &'static str) -> AuditError {
    if waited_out(&e) {
        AuditError::Overloaded(why)
    } else {
        e
    }
}

/// A short random wait before attempt `attempt` (1-based) is run again: 5 to 25 ms times the
/// attempt.
fn jitter(attempt: u32) -> Duration {
    use aws_lc_rs::rand::SecureRandom;
    let mut b = [0u8; 1];
    let _ = aws_lc_rs::rand::SystemRandom::new().fill(&mut b);
    Duration::from_millis((5 + u64::from(b[0]) * 20 / 255) * u64::from(attempt))
}

/// What [`Tx::upsert`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Upsert {
    /// The row was new.
    Inserted,
    /// This tenant's row was updated.
    Updated,
    /// No row changed: the key is held by a row this tenant cannot see, or the update's own
    /// condition did not hold.
    NotMine,
}

/// How a write method's transaction ends.
pub(crate) enum End<R> {
    /// Commit, and answer `R`.
    Commit(R),
    /// Roll back, and answer `R` (a refusal the method answers with `Ok`).
    Rollback(R),
}

/// Where a write method of the lease store runs its transaction: a transaction of its own
/// ([`PostgresLeaseStore`]), or a step of a change unit, in the unit's transaction
/// (`recorded.rs`), so that the change and its audit record commit together.
///
/// Every call names the tenant whose rows it reads and writes: the store's own transaction is
/// begun for it (row-level security, [`Scope::Tenant`]); a unit's transaction was begun for
/// its tenant, and a call for another tenant is refused.
pub(crate) trait Writer {
    /// Run `f` as one write of `tenant`'s rows: commit or roll back as it says, run again on a
    /// deadlock or a serialization failure (see [`PostgresLeaseStore::write_with`]).
    fn run_with<R>(
        &self,
        tenant: &TenantId,
        f: impl FnMut(&mut Tx<'_>) -> Result<End<R>, AuditError>,
    ) -> Result<R, AuditError>;

    /// [`run_with`](Self::run_with) for a write that commits whenever `f` succeeds.
    fn run<R>(
        &self,
        tenant: &TenantId,
        mut f: impl FnMut(&mut Tx<'_>) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        self.run_with(tenant, |tx| f(tx).map(End::Commit))
    }

    /// A read of `tenant`'s rows a write method makes before its write, in a fenced snapshot
    /// of its own; a unit runs it in its transaction, which holds the fence already.
    fn read_first<R>(
        &self,
        tenant: &TenantId,
        f: impl FnOnce(&mut Tx<'_>) -> Result<R, AuditError>,
    ) -> Result<R, AuditError>;

    /// The quotas the writes are held to ([`crate::quota`]).
    fn quotas(&self) -> &crate::TenantQuotas;

    /// Whether a write is committed when it returns, so that what follows it may use the key
    /// service. In a unit it is not.
    fn commits(&self) -> bool;

    /// A unit that revoked by user reads the tenant's index keys again once it has committed,
    /// and fails when that finds a lease `wanted` did not name.
    fn reread_at_commit(&self, wanted: &Wanted<'_>);

    /// Whether `tenant` is encrypted.
    fn seals(&self, tenant: &TenantId) -> bool;

    /// How `tenant`'s values are read and looked up; refused while a transaction is open.
    fn values(&self, tenant: &TenantId) -> Result<TenantValues, AuditError>;

    /// The keys a write of `tenant` seals with, got ready with no transaction open: `again`
    /// when those of the last call were dropped. A unit keeps them to its end, for the writes
    /// it makes once its transaction is open.
    fn ready(&self, tenant: &TenantId, again: bool) -> Result<Ready, AuditError>;

    /// The run-limit keys. In a unit whose transaction is open only the ones held already.
    fn hmac_keys(&self) -> Result<&HmacKeys, AuditError>;

    /// Run `op`, one or more [`run`](Self::run) of `tenant`'s rows, with the tenant's keys
    /// ready ([`with_ready`]).
    fn sealing_write<R>(
        &self,
        tenant: &TenantId,
        op: impl FnMut(&ValueWriter<'_>) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        let mut again = false;
        with_ready(
            || self.ready(tenant, std::mem::replace(&mut again, true)),
            op,
        )
    }
}

impl Writer for PostgresLeaseStore {
    fn run_with<R>(
        &self,
        tenant: &TenantId,
        f: impl FnMut(&mut Tx<'_>) -> Result<End<R>, AuditError>,
    ) -> Result<R, AuditError> {
        self.scoped_write_with(Scope::Tenant(tenant), f)
    }

    fn read_first<R>(
        &self,
        tenant: &TenantId,
        f: impl FnOnce(&mut Tx<'_>) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        self.tenant_fenced_snapshot(tenant, f)
    }

    fn quotas(&self) -> &crate::TenantQuotas {
        &self.quotas
    }

    fn commits(&self) -> bool {
        true
    }

    fn reread_at_commit(&self, _: &Wanted<'_>) {}

    fn seals(&self, tenant: &TenantId) -> bool {
        self.sealing.seals(tenant)
    }

    fn values(&self, tenant: &TenantId) -> Result<TenantValues, AuditError> {
        Self::values(self, tenant)
    }

    fn ready(&self, tenant: &TenantId, _again: bool) -> Result<Ready, AuditError> {
        Ready::prepare(tenant, self.sealing.tenant(tenant))
    }

    fn hmac_keys(&self) -> Result<&HmacKeys, AuditError> {
        self.hmac.get(&self.sealing)
    }
}

/// The connections of the pool that the tenants other than the default hold (ADR-0039
/// section 8). Each tenant may hold at most half the pool (at least 1), and all of them
/// together at most the pool less one eighth of it (at least 1), so one tenant's flood leaves
/// connections to the others, and all tenants' floods leave some to the default tenant. A call
/// of the default tenant or of the platform chain has no bound here and is not counted: it
/// takes a connection of the pool and no place, and the default tenant's load can fill what the
/// others leave. The platform's work on a tenant's chain
/// ([`crate::chain_share::platform_work`], among it the key steps of tenants' keys reloads)
/// takes no place either. With tenancy on it has a connection of its own
/// ([`PostgresAudit::with_platform_connection`]), which no other call takes: "the pool" of
/// these bounds is then what is left without it.
///
/// A place is taken before a connection of the pool. A call that finds the bound reached waits
/// for a place a short while ([`TenantConns::wait`]: 250 ms, or the
/// pool's checkout timeout when that is shorter), holding no connection, then is refused
/// ([`crate::chain_share::CONNECTIONS_FULL`]). A place is given back by a guard ([`ConnSlot`])
/// on every path. With a pool of one connection no room is kept.
///
/// Background work on tenant chains ([`BackgroundJob`]: the checkpoint signer with the drain,
/// the record of a delivery, a tenant's notices, a tenant's export) does not take the tenant's places: each kind has one connection
/// of its own, for every tenant in turn, and waits for it up to the checkout timeout. The
/// tenants and the jobs together never hold more than the pool less one connection
/// ([`TenantConns::outside_default`]), so they always leave at least one to the default
/// tenant, also while every kind of job runs during a flood. With a pool of 16 or more,
/// one connection beyond the tenants' total is always left to the jobs; with a smaller pool a
/// job may wait for a tenant's connection to come back, and the reverse: on a pool of 4 the
/// tenants and the jobs together hold at most 3, so while three kinds of job hold their
/// connection every tenant's call waits and may be refused `CONNECTIONS_FULL`. One connection
/// per kind serves every tenant: a tenant's notices and export wait their turn behind the
/// other tenants' (the server's notifiers read and settle again a call refused so).
#[derive(Debug)]
pub(crate) struct TenantConns {
    /// The bound of one tenant.
    each: usize,
    /// The bound of all tenants together.
    together: usize,
    /// The bound of the tenants and the jobs together: the pool less one connection (1 for a
    /// pool of one).
    outside_default: usize,
    /// How long a call waits for a place.
    wait: Duration,
    /// How long a job waits for its connection.
    job_wait: Duration,
    /// What each tenant holds, the sum, and the jobs running.
    held: Mutex<ConnsHeld>,
    /// Signalled when a place is given back.
    freed: std::sync::Condvar,
    /// The waits and refusals of the jobs, read by the platform's metrics.
    jobs: Arc<crate::chain_share::JobConnections>,
}

#[derive(Debug, Default)]
struct ConnsHeld {
    by_tenant: HashMap<String, usize>,
    sum: usize,
    jobs: std::collections::HashSet<BackgroundJob>,
}

impl ConnsHeld {
    /// The connections the tenants and the jobs hold together.
    fn outside_default(&self) -> usize {
        self.sum + self.jobs.len()
    }
}

/// The kind of background work of this thread: the one the caller set
/// ([`BackgroundJob::run`]), or [`BackgroundJob::Signer`] on the store's own threads
/// ([`FenceScope::Background`]: the signer and the drain). A call made on a request's thread
/// has none, whatever store method it calls.
fn current_job() -> Option<BackgroundJob> {
    BackgroundJob::current().or_else(|| {
        (FenceScope::current() == Some(FenceScope::Background)).then_some(BackgroundJob::Signer)
    })
}

impl TenantConns {
    fn for_pool(pool_size: usize, checkout_timeout: Duration) -> Self {
        let pool = pool_size.max(1);
        let together = pool.saturating_sub((pool / 8).max(1)).max(1);
        let each = (pool / 2).max(1).min(together);
        Self {
            each,
            together,
            outside_default: pool.saturating_sub(1).max(1),
            wait: checkout_timeout.min(Duration::from_millis(250)),
            job_wait: checkout_timeout,
            held: Mutex::new(ConnsHeld::default()),
            freed: std::sync::Condvar::new(),
            jobs: Arc::default(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ConnsHeld> {
        self.held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Wait until `free` says a place is free, at most `wait`.
    fn wait_for<'a>(
        &'a self,
        mut held: std::sync::MutexGuard<'a, ConnsHeld>,
        wait: Duration,
        free: impl Fn(&ConnsHeld) -> bool,
    ) -> Option<std::sync::MutexGuard<'a, ConnsHeld>> {
        let until = std::time::Instant::now() + wait;
        loop {
            if free(&held) {
                return Some(held);
            }
            let left = until.checked_duration_since(std::time::Instant::now())?;
            if left.is_zero() {
                return None;
            }
            held = self
                .freed
                .wait_timeout(held, left)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
    }

    fn take(&self, tenant: &TenantId) -> Result<ConnSlot<'_>, AuditError> {
        let (each, together, outside) = (self.each, self.together, self.outside_default);
        let Some(mut held) = self.wait_for(self.lock(), self.wait, |h| {
            h.by_tenant.get(tenant.as_str()).copied().unwrap_or(0) < each
                && h.sum < together
                && h.outside_default() < outside
        }) else {
            return Err(AuditError::Overloaded(crate::chain_share::CONNECTIONS_FULL));
        };
        *held
            .by_tenant
            .entry(tenant.as_str().to_owned())
            .or_insert(0) += 1;
        held.sum += 1;
        Ok(ConnSlot {
            conns: self,
            holder: Holder::Tenant(tenant.as_str().to_owned()),
        })
    }

    fn take_job(&self, job: BackgroundJob) -> Result<ConnSlot<'_>, AuditError> {
        let outside = self.outside_default;
        let free = |h: &ConnsHeld| !h.jobs.contains(&job) && h.outside_default() < outside;
        let held = self.lock();
        if !free(&held) {
            self.jobs.waited(job);
        }
        let Some(mut held) = self.wait_for(held, self.job_wait, free) else {
            self.jobs.refused(job);
            return Err(AuditError::Overloaded(crate::chain_share::CONNECTIONS_FULL));
        };
        held.jobs.insert(job);
        Ok(ConnSlot {
            conns: self,
            holder: Holder::Job(job),
        })
    }
}

#[derive(Debug)]
enum Holder {
    Tenant(String),
    Job(BackgroundJob),
}

/// One place among a tenant's connections, or a job's connection ([`TenantConns`]), given
/// back when dropped.
#[derive(Debug)]
pub(crate) struct ConnSlot<'a> {
    conns: &'a TenantConns,
    holder: Holder,
}

impl ConnSlot<'_> {
    /// Whether a call for `tenant` may use this place: it is `tenant`'s, or a job's (a job
    /// works for one tenant at a time).
    pub(crate) fn covers(&self, tenant: &TenantId) -> bool {
        match &self.holder {
            Holder::Tenant(t) => t == tenant.as_str(),
            Holder::Job(_) => true,
        }
    }
}

impl Drop for ConnSlot<'_> {
    fn drop(&mut self) {
        let mut held = self.conns.lock();
        match &self.holder {
            Holder::Tenant(t) => {
                if let Some(n) = held.by_tenant.get_mut(t) {
                    *n -= 1;
                    if *n == 0 {
                        held.by_tenant.remove(t);
                    }
                    held.sum -= 1;
                }
            }
            Holder::Job(j) => {
                held.jobs.remove(j);
            }
        }
        drop(held);
        self.conns.freed.notify_all();
    }
}

/// Tests: one place of a tenant, held ([`PostgresLeaseStore::hold_tenant_connections`]).
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
#[derive(Debug)]
pub struct TenantConnectionHold<'a> {
    _slot: ConnSlot<'a>,
}

/// Tests: a connection of the pool, held ([`PostgresLeaseStore::hold_shared_connections`]).
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub struct SharedConnectionHold<'a> {
    _conn: pool::Pooled<'a, Connector>,
}

/// Tests: a background job's connection, held ([`PostgresLeaseStore::hold_job_connections`]).
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub struct JobConnectionHold<'a> {
    _conn: pool::Pooled<'a, Connector>,
    _slot: ConnSlot<'a>,
}

/// The lease store on Postgres (see the module docs).
pub struct PostgresLeaseStore {
    pool: Pool<Connector>,
    /// The connections each tenant other than the default holds, bounded so that no tenant,
    /// and not all of them together, can hold the whole pool ([`TenantConns`]).
    tenant_conns: TenantConns,
    schema: String,
    /// The keys run-limit values, span fingerprints and window users are digested under
    /// (`budget_meta`). Asked for with no transaction open.
    hmac: Arc<HmacSlot>,
    /// Where the next `prune_sessions` pass of each tenant starts (`lease_sessions.pos`). Per
    /// handle, as the plan's inventory says: it starts over at a takeover.
    session_cursor: Mutex<HashMap<String, i64>>,
    /// Where the next `prune_run_state` pass of each tenant starts: the table and the
    /// position in it.
    run_state_cursor: Mutex<HashMap<String, (u8, i64)>>,
    /// The tenants whose values are all sealed ([`crate::KeyRowsIn::values_sealed_at`]).
    sealed_since: crate::key_rows::SealedSince,
    /// What seals the values of the encrypted tenants ([`crate::value_seal`]).
    sealing: StoreSealing,
    /// The node's leader fence: the epoch every write and fenced read is checked with.
    fence: Fence,
    /// The budget keys read from `budget_meta` at open, as [`budget_keys_text`] writes them
    /// (`None` for a prune's handle, which does not read them): an import that replaced them
    /// later is found by [`check_budget_keys`](Self::check_budget_keys).
    budget_keys: Option<String>,
    /// The key of the tenants' files, derived from the keys read at open (`None` when they are
    /// sealed, and for a prune's handle, whose keys are random and which no log is opened on).
    tenant_file_key: Option<crate::TenantFileKey>,
    /// Each tenant's quotas ([`crate::quota`]): the lease store's own, and on the audit log's
    /// handle those of the lease store the server gives it
    /// ([`PostgresAudit::with_tenant_quotas`]).
    quotas: crate::TenantQuotas,
    /// Tests: how many write transactions passed the fence, and how many attempts ran.
    #[cfg(any(test, feature = "testing"))]
    counters: TestCounters,
}

/// Tests: a hook run once.
#[cfg(any(test, feature = "testing"))]
type Hook = std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>;

#[cfg(any(test, feature = "testing"))]
#[derive(Default)]
struct TestCounters {
    fenced: std::sync::atomic::AtomicU64,
    attempts: std::sync::atomic::AtomicU64,
    fenced_reads: std::sync::atomic::AtomicU64,
    /// Run once, right after the next fenced read's fence statement passed.
    after_fenced_read: Hook,
    /// The fault the next write transaction's `COMMIT` meets (`fail_next_write_commit`).
    write_commit_fault: std::sync::Mutex<Option<log::CommitFault>>,
    /// [`with_connection_page`](PostgresLeaseStore::with_connection_page).
    connection_page: Option<usize>,
    /// Run once in the next write transaction, after its statements, before its admission
    /// check and its `COMMIT`.
    before_write_commit: Hook,
    /// What the system identifier and the timeline are asked for with
    /// ([`PostgresLeaseStore::withhold_from_place_for_tests`]).
    place_asked: Mutex<restored::Ask>,
    /// The `lock_timeout` and `statement_timeout` of the transactions begun while it is set, in
    /// place of the config's (`set_transaction_timeouts`).
    timeouts: std::sync::Mutex<Option<(Duration, Duration)>>,
}

impl std::fmt::Debug for PostgresLeaseStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostgresLeaseStore")
            .field("schema", &self.schema)
            .field("pool", &self.pool)
            .finish_non_exhaustive()
    }
}

/// How long one step of [`PostgresLeaseStore::migrate`] may run: one hour. A step that builds
/// an index reads its table once and holds its lock until it commits, so a large table takes a
/// while; [`PostgresLeaseStore::migrate_with_step_timeout`] (`attenuo store migrate
/// --step-timeout-seconds`) sets another bound.
pub const MIGRATION_STEP_TIMEOUT: Duration = Duration::from_secs(3600);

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
        Self::migrate_with_step_timeout(config, MIGRATION_STEP_TIMEOUT)
    }

    /// [`migrate`](Self::migrate), each step bounded by `step` instead of
    /// [`MIGRATION_STEP_TIMEOUT`] (at least one second): the step's statements (its
    /// `statement_timeout`, whatever the session's) and the client's deadline alike. A lock
    /// another session holds is waited for only the config's `lock_timeout`.
    ///
    /// # Errors
    ///
    /// As [`migrate`](Self::migrate).
    pub fn migrate_with_step_timeout(
        config: &PostgresConfig,
        step: Duration,
    ) -> Result<SchemaVersion, AuditError> {
        let step = step.max(Duration::from_secs(1));
        // The connection's own `statement_timeout` is the step's bound too: each step sets
        // its bounds in its transaction, but the `BEGIN` and the `SET LOCAL` that set them run
        // under the session's, which is for the server's short statements and may be shorter
        // than they take on a busy server.
        let mut session = config.clone();
        session.statement_timeout = step;
        let connector = Connector::new(&session)?;
        let mut conn = connector.connect()?;
        migrations::migrate(&mut conn, &config.schema, step, config.lock_timeout)
    }

    /// Tests: [`migrate`](Self::migrate), stopping at schema `version`, to check a later step
    /// on a schema of an older version (ADR-0039 fact 2).
    ///
    /// # Errors
    ///
    /// As [`migrate`](Self::migrate); [`AuditError::Storage`] for a `version` above
    /// [`POSTGRES_SCHEMA_VERSION`].
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn migrate_to_for_tests(
        config: &PostgresConfig,
        version: u32,
    ) -> Result<SchemaVersion, AuditError> {
        if version > POSTGRES_SCHEMA_VERSION {
            return Err(AuditError::Storage(format!(
                "schema version {version} is past this build's {POSTGRES_SCHEMA_VERSION}"
            )));
        }
        // As `migrate_with_step_timeout`: the session's own bound is the step's.
        let mut session = config.clone();
        session.statement_timeout = MIGRATION_STEP_TIMEOUT;
        let connector = Connector::new(&session)?;
        let mut conn = connector.connect()?;
        migrations::migrate_to(
            &mut conn,
            &config.schema,
            MIGRATION_STEP_TIMEOUT,
            config.lock_timeout,
            version,
        )
    }

    /// Raise the schema's `min_reader_version` to `version`, for `attenuo store
    /// activate-format`: every node of the cluster must run a build that reads records of
    /// that version first, since a node whose [`READER_VERSION`] is lower refuses the schema
    /// from then on. Run with the schema owner's login.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] for a `version` of 0 or above [`READER_VERSION`], one below the
    /// stored version, 2 on a schema without the tenancy marker (`attenuo store
    /// enable-tenancy` activates that format), a schema this build does not run on or whose
    /// format gates refuse it; [`AuditError::Database`] for a statement that fails, as for a login that does not own
    /// the schema.
    pub fn activate_format(
        config: &PostgresConfig,
        version: u32,
    ) -> Result<FormatActivation, AuditError> {
        let connector = Connector::new(config)?;
        let mut conn = connector.connect()?;
        migrations::activate_format(
            &mut conn,
            &config.schema,
            config.io_timeout.max(Duration::from_secs(60)),
            version,
        )
    }

    /// Open the store on a schema [`migrate`](Self::migrate) brought to
    /// [`POSTGRES_SCHEMA_VERSION`] (or to a later version that is still compatible with it),
    /// fenced by `fence`, the [`Fence`] of this node's [`LeaderLease`]: every write and every
    /// fenced read is refused ([`AuditError::LeaderFenced`], [`AuditError::NotLeader`]) unless
    /// the node leads at the database's epoch.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] for a config this crate refuses, a schema not migrated yet or
    /// older than this build, a stored key that is not hex, a connection that does not keep
    /// its backend across transactions (a pooler in transaction mode), or a server on which
    /// the transaction timeouts do not take effect; [`AuditError::SchemaTooNew`]
    /// for a schema this build cannot run on; [`AuditError::Database`] when the database
    /// cannot be reached; [`AuditError::Sealing`] when the run-limit keys are sealed under a
    /// customer-held key (see [`open_sealed`](Self::open_sealed)).
    pub fn open(config: &PostgresConfig, fence: &Fence) -> Result<Self, AuditError> {
        Self::open_with(config, fence, Some(SealedKeys::Refused))
    }

    /// [`open`](Self::open) for a store with customer-held keys: the values of the tenants
    /// `sealing` has a sealer for are written sealed, and the run-limit keys, when they are
    /// stored sealed, are opened with it at the first operation that needs one. Opening the
    /// store calls no key service.
    ///
    /// # Errors
    ///
    /// As [`open`](Self::open).
    pub fn open_sealed(
        config: &PostgresConfig,
        fence: &Fence,
        sealing: Arc<dyn crate::value_seal::ValueSealing>,
    ) -> Result<Self, AuditError> {
        let mut store = Self::open_for_key_rows(config, fence)?;
        store.sealing = StoreSealing::new(sealing);
        Ok(store)
    }

    /// [`open`](Self::open) for the key rows only ([`KeyRowsIn`](crate::KeyRowsIn)): a sealing
    /// reads its keys through a handle like this one, before any store can be given it. On a
    /// store whose run-limit keys are sealed every operation that needs one fails with
    /// [`AuditError::Sealing`]. The audit log and the cluster's tables, which need none of
    /// their own, open the store so too.
    ///
    /// # Errors
    ///
    /// As [`open`](Self::open).
    pub fn open_for_key_rows(config: &PostgresConfig, fence: &Fence) -> Result<Self, AuditError> {
        Self::open_with(config, fence, Some(SealedKeys::Kept))
    }

    /// Open a store for a prune's deletes only: the budget keys are not read (the prune role
    /// has no grant on `budget_meta`), and the store gets random ones, never used.
    pub(crate) fn open_for_prune(
        config: &PostgresConfig,
        fence: &Fence,
    ) -> Result<Self, AuditError> {
        Self::open_with(config, fence, None)
    }

    /// The run-limit keys as the server that opened the store watches them.
    pub fn run_limit_keys(&self) -> crate::RunLimitKeys {
        crate::RunLimitKeys::of(&self.hmac)
    }

    /// The node's fence this store was opened with.
    pub fn leader_fence(&self) -> &Fence {
        &self.fence
    }

    /// Open the store, its budget keys read as `budget_keys` says; `None` for a prune's handle,
    /// which does not read them.
    fn open_with(
        config: &PostgresConfig,
        fence: &Fence,
        budget_keys: Option<SealedKeys>,
    ) -> Result<Self, AuditError> {
        Self::open_inner(config, fence, budget_keys).map_err(|e| {
            if pooler_sign(&e) {
                AuditError::Storage(format!(
                    "Postgres: a statement on one connection reached another backend ({e}); a \
                     pooler in transaction mode is refused, use direct connections or session \
                     mode"
                ))
            } else {
                e
            }
        })
    }

    fn open_inner(
        config: &PostgresConfig,
        fence: &Fence,
        budget_keys: Option<SealedKeys>,
    ) -> Result<Self, AuditError> {
        let connector = Connector::new(config)?;
        let pool = Pool::new(connector, config.pool_size, config.checkout_timeout);
        let keys = {
            let mut conn = pool.get()?;
            let deadline = Deadline::after(config.io_timeout);
            migrations::check(&mut conn, deadline)?;
            let mut keys = std::collections::BTreeMap::new();
            if budget_keys.is_some() {
                // A schema an import began to fill and did not finish is not opened. (A
                // prune's handle, which cannot read `audit_meta`, is opened only by a log that
                // passed this.)
                let marker = conn.query(
                    "SELECT value FROM audit_meta WHERE key = 'import_from_sqlite'",
                    &[],
                    deadline,
                )?;
                let marker: Option<String> = match marker.first() {
                    Some(r) => Some(r.try_get(0).map_err(db_error)?),
                    None => None,
                };
                log::import_verdict(marker.as_deref())?;
                // A schema that may hold records of a format this build does not read is not
                // opened, by the lease store either.
                let reader = conn.query(
                    "SELECT value FROM audit_meta WHERE key = 'min_reader_version'",
                    &[],
                    deadline,
                )?;
                let reader: Option<String> = match reader.first() {
                    Some(r) => Some(r.try_get(0).map_err(db_error)?),
                    None => None,
                };
                crate::log::check_reader_version(
                    reader.as_deref(),
                    crate::log::reader_for(&config.schema),
                )?;
                let rows = conn.query(
                    "SELECT key, value FROM budget_meta \
                     WHERE key IN ('value_key', 'span_key', 'user_key')",
                    &[],
                    deadline,
                )?;
                for r in rows {
                    let k: String = r.try_get(0).map_err(db_error)?;
                    let v: String = r.try_get(1).map_err(db_error)?;
                    keys.insert(k, v);
                }
            } else {
                for name in HMAC_KEYS {
                    keys.insert(name.to_owned(), migrations::key_hex()?);
                }
            }
            keys
        };
        let read = budget_keys.is_some();
        let sealed = budget_keys.unwrap_or(SealedKeys::Refused);
        let mut store = Self::assemble(config, pool, fence, &keys, sealed)?;
        if read {
            store.budget_keys = Some(budget_keys_text(&keys));
            if let StoredForm::Clear = StoredForm::of(&keys)? {
                store.tenant_file_key = keys
                    .get("value_key")
                    .map(|key| crate::TenantFileKey::of_stored(key))
                    .transpose()?;
            }
        }
        Ok(store)
    }

    /// The budget keys this handle read at open (`None` for a prune's handle).
    pub(crate) fn cached_budget_keys(&self) -> Option<BudgetKeys> {
        self.budget_keys.as_ref().map(|read| BudgetKeys {
            read: read.clone(),
            hmac: self.hmac.clone(),
        })
    }

    /// The three keys of `budget_meta`, name and value as stored.
    fn budget_keys_now(
        tx: &mut Tx<'_>,
    ) -> Result<std::collections::BTreeMap<String, String>, AuditError> {
        let mut keys = std::collections::BTreeMap::new();
        for r in tx.query(
            "SELECT key, value FROM budget_meta \
             WHERE key IN ('value_key', 'span_key', 'user_key')",
            &[],
        )? {
            keys.insert(get(&r, 0)?, get(&r, 1)?);
        }
        Ok(keys)
    }

    /// Read `budget_meta` again and compare it with the keys each of `cached` read at open
    /// ([`cached_budget_keys`](Self::cached_budget_keys) of the handles that charge with
    /// them): an import (`attenuo store import`) replaces them, and a node that opened its
    /// stores before it would charge caps, run limits and windows under the old keys, so every
    /// counter would start again at 0. A plain read, run by a takeover before it leads.
    ///
    /// Sealed keys can also differ since they were sealed again (a rewrap), and no key can be
    /// asked for here to tell which it is. So a handle whose keys are sealed takes the new texts
    /// up, and one that has its keys open gives out none until the new texts were opened and hold
    /// the same ones ([`HmacSlot::take_up`]). Once they were found to be others, this refuses.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] when one of them differs in another way; a store fault.
    pub(crate) fn check_budget_keys(&self, cached: &[BudgetKeys]) -> Result<(), AuditError> {
        if cached.is_empty() {
            return Ok(());
        }
        let reads: Vec<u64> = cached.iter().map(|keys| keys.hmac.ask()).collect();
        let rows = self.snapshot(Self::budget_keys_now)?;
        let now = budget_keys_text(&rows);
        let mut same = true;
        for (keys, read) in cached.iter().zip(reads) {
            same &= if keys.hmac.take_up(read, &rows)? {
                !keys.hmac.has_other_keys()
            } else {
                keys.read == now
            };
        }
        if same {
            return Ok(());
        }
        // `attenuo store enable-encryption` seals them, and nothing turns them back.
        // A clear key is hex, a sealed one an envelope in JSON.
        let sealed = |keys: &str| keys.contains('{');
        if sealed(&now) && !cached.iter().any(|c| sealed(&c.read)) {
            return Err(AuditError::Storage(
                "encryption was turned on for the store (`attenuo store enable-encryption`) since \
                 this node opened it: it does not lead over it; restart the node, with \
                 [encryption]"
                    .into(),
            ));
        }
        Err(crate::hmac_keys::other_keys())
    }

    fn assemble(
        config: &PostgresConfig,
        pool: Pool<Connector>,
        fence: &Fence,
        keys: &std::collections::BTreeMap<String, String>,
        sealed: SealedKeys,
    ) -> Result<Self, AuditError> {
        let hmac = HmacSlot::read(keys, sealed, |keys| {
            let key = |name: &str| -> Result<Vec<u8>, AuditError> {
                let v = keys
                    .get(name)
                    .ok_or_else(|| AuditError::Storage(format!("budget_meta has no {name}")))?;
                hex::decode(v).map_err(|e| AuditError::Storage(format!("{name} is not hex: {e}")))
            };
            Ok(HmacKeys {
                value: ValueKey::new(&key("value_key")?),
                span: SpanKey::new(&key("span_key")?),
                user: UserKey::new(&key("user_key")?),
            })
        })?;
        let store = Self {
            hmac: Arc::new(hmac),
            schema: config.schema.clone(),
            tenant_conns: TenantConns::for_pool(config.pool_size, config.checkout_timeout),
            pool,
            session_cursor: Mutex::default(),
            run_state_cursor: Mutex::default(),
            sealed_since: crate::key_rows::SealedSince::default(),
            sealing: StoreSealing::default(),
            fence: fence.clone(),
            budget_keys: None,
            tenant_file_key: None,
            quotas: crate::TenantQuotas::new(),
            #[cfg(any(test, feature = "testing"))]
            counters: TestCounters::default(),
        };
        store.check_session()?;
        Ok(store)
    }

    /// Seal the values of the tenants `sealing` has a sealer for. Test only until a server can
    /// be configured with customer keys (plan PR 7).
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn with_value_sealing(mut self, sealing: Arc<dyn crate::value_seal::ValueSealing>) -> Self {
        self.sealing = StoreSealing::new(sealing);
        self
    }

    /// Tests: how many connections a deletion of a user's reads at a time when it has to open
    /// them ([`crate::sealed_connections`]).
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn with_connection_page(mut self, rows: usize) -> Self {
        self.counters.connection_page = Some(rows);
        self
    }

    /// How an operation reads the values of `tenant`. It can read the store on a connection
    /// of its own: call it with no transaction open.
    pub(crate) fn values(&self, tenant: &TenantId) -> Result<TenantValues, AuditError> {
        TenantValues::new(tenant, self.sealing.tenant(tenant), || {
            Ok(crate::KeyRowsIn::values_sealed_at(self, tenant)?.is_some())
        })
    }

    fn io_timeout(&self) -> Duration {
        self.pool.manager().config.io_timeout
    }

    /// `lock_timeout` of every transaction.
    pub(crate) fn lock_timeout(&self) -> Duration {
        self.pool.manager().config.lock_timeout
    }

    /// A place among the connections of `scope`'s tenant, taken before a connection of the
    /// pool: `None` for the default tenant and the scopes of no tenant, which the bound does
    /// not limit. On a thread that runs background work ([`BackgroundJob`]), that kind's own
    /// connection instead.
    ///
    /// # Errors
    ///
    /// [`AuditError::Overloaded`] ([`crate::chain_share::CONNECTIONS_FULL`]) when the
    /// tenant, or all tenants together, hold their bound for longer than the short wait of
    /// [`TenantConns`], or a job's connection stays taken past the checkout timeout.
    pub(crate) fn tenant_slot(&self, scope: Scope<'_>) -> Result<Option<ConnSlot<'_>>, AuditError> {
        match scope {
            Scope::Tenant(t) => self.slot_of(t),
            _ => Ok(None),
        }
    }

    /// [`tenant_slot`](Self::tenant_slot) for a call made on behalf of `tenant` whose rows
    /// are not the tenant's own (its replay markers).
    pub(crate) fn slot_of(&self, tenant: &TenantId) -> Result<Option<ConnSlot<'_>>, AuditError> {
        // The platform chain is not a tenant's: it takes no place among the tenants'
        // connections, as the default chain takes none (`ChainShares::hold`).
        if tenant.is_default() || tenant.is_platform() {
            return Ok(None);
        }
        // Nor does the platform's own work on a tenant's chain: the step that gives it its
        // keys must not wait on the tenants' load.
        if crate::chain_share::is_platform_work() {
            return Ok(None);
        }
        match current_job() {
            Some(job) => self.tenant_conns.take_job(job).map(Some),
            None => self.tenant_conns.take(tenant).map(Some),
        }
    }

    /// Keep one connection of the pool for the platform's own work, and count the bounds of the
    /// tenants and the jobs from the others ([`PostgresAudit::with_platform_connection`]).
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] for a pool too small to leave any.
    pub(crate) fn keep_platform_connection(&mut self) -> Result<(), AuditError> {
        let shared = self.pool.keep_platform_connection()?;
        let timeout = self.pool.manager().config.checkout_timeout;
        let jobs = Arc::clone(&self.tenant_conns.jobs);
        self.tenant_conns = TenantConns::for_pool(shared, timeout);
        self.tenant_conns.jobs = jobs;
        Ok(())
    }

    /// Hold the writes to `quotas` ([`crate::quota`]), a handle on another store's: the
    /// audit log's change units write with the lease store's quotas.
    pub(crate) fn share_quotas(&mut self, quotas: crate::TenantQuotas) {
        self.quotas = quotas;
    }

    /// Count the waits and refusals of background work for its connections in `jobs` (the
    /// log's [`ChainShares::job_connections`](crate::ChainShares::job_connections)).
    pub(crate) fn share_job_connections(&mut self, jobs: Arc<crate::chain_share::JobConnections>) {
        self.tenant_conns.jobs = jobs;
    }

    /// Tests: take the connection of each kind of background work that can get one within the
    /// checkout timeout, with a connection of the pool for each, held until dropped.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn hold_job_connections(&self) -> Vec<JobConnectionHold<'_>> {
        BackgroundJob::ALL
            .iter()
            .filter_map(|&job| {
                let slot = self.tenant_conns.take_job(job).ok()?;
                let conn = self.pool.get().ok()?;
                Some(JobConnectionHold {
                    _conn: conn,
                    _slot: slot,
                })
            })
            .collect()
    }

    /// Tests: take every connection of the pool a call of the default tenant can get now, held
    /// until dropped: as many calls of the default tenant that wait on the database.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn hold_shared_connections(&self) -> Vec<SharedConnectionHold<'_>> {
        std::iter::from_fn(|| self.pool.get().ok())
            .map(|conn| SharedConnectionHold { _conn: conn })
            .collect()
    }

    /// Tests: take every place `tenant` can still get among the tenants' connections, held
    /// until dropped: as many calls of that tenant that wait on the database.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn hold_tenant_connections(&self, tenant: &TenantId) -> Vec<TenantConnectionHold<'_>> {
        std::iter::from_fn(|| self.tenant_conns.take(tenant).ok())
            .map(|slot| TenantConnectionHold { _slot: slot })
            .collect()
    }

    /// The bound of connections one tenant other than the default may hold at once, and of
    /// all of them together.
    pub fn tenant_connection_bounds(&self) -> (usize, usize) {
        (self.tenant_conns.each, self.tenant_conns.together)
    }

    /// `BEGIN` with the transaction's timeouts and the row-level security settings of `scope`,
    /// in one round trip. The settings are `SET LOCAL`: they end with the transaction, so a
    /// connection goes back to the pool without them.
    fn begin<'c>(
        &'c self,
        conn: &'c mut PgConn,
        deadline: Deadline,
        mode: &str,
        scope: Scope<'_>,
    ) -> Result<Tx<'c>, AuditError> {
        let c = &self.pool.manager().config;
        let (lock_timeout, statement_timeout) = (c.lock_timeout, c.statement_timeout);
        #[cfg(any(test, feature = "testing"))]
        let (lock_timeout, statement_timeout) = self
            .counters
            .timeouts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .unwrap_or((lock_timeout, statement_timeout));
        let ms = |d: Duration| d.as_millis().min(i32::MAX as u128);
        // `client_min_messages` so that a role or database set to `error` cannot hide the
        // warning of a commit that was not replicated (`finish`). `synchronous_commit = on`
        // so that a role or database default of `local` or `off` (the runtime login may
        // `ALTER ROLE` itself) cannot make a commit return before the synchronous standby
        // has it.
        let mut sql = format!(
            "BEGIN {mode}; SET LOCAL client_min_messages = warning; \
             SET LOCAL synchronous_commit = on; \
             SET LOCAL lock_timeout = {}; SET LOCAL statement_timeout = {}; \
             SET LOCAL idle_in_transaction_session_timeout = {};",
            ms(lock_timeout),
            ms(statement_timeout),
            ms(c.idle_in_transaction_timeout)
        );
        if conn.server_version >= 170_000 {
            sql.push_str(&format!(
                " SET LOCAL transaction_timeout = {};",
                ms(c.transaction_timeout)
            ));
        }
        sql.push_str(&scope.settings_sql()?);
        let mut tx = Tx {
            conn,
            deadline,
            schema: &self.schema,
            open: false,
            epoch: None,
        };
        tx.open = true;
        if let Err(e) = tx.batch(&sql) {
            tx.conn.poison();
            return Err(e);
        }
        Ok(tx)
    }

    fn finish(tx: &mut Tx<'_>, sql: &str) -> Result<(), AuditError> {
        let before = tx.conn.warnings();
        Self::finish_counted(tx, sql, before)
    }

    /// [`finish`](Self::finish), counting the warnings the server sent since `before`.
    fn finish_counted(tx: &mut Tx<'_>, sql: &str, before: u64) -> Result<(), AuditError> {
        let out = tx.batch(sql);
        tx.open = false;
        if out.is_err() {
            tx.conn.poison();
            return out;
        }
        // A `COMMIT` with a warning (the not-replicated one): committed here, maybe lost at a
        // failover. Not a success, and not a failure either: its outcome is not known
        // (ADR-0037 sections 7 and 10), so a caller keeps what the write may have done.
        if sql == "COMMIT" && tx.conn.warnings() > before {
            tx.conn.poison();
            return Err(AuditError::OutcomeUnknown { found: false });
        }
        out
    }

    /// The fence (ADR-0037 section 2): the first statement of every write transaction
    /// (`write`, rule 3), and the first of every fenced read (rule 4), in the read's snapshot.
    /// The node must hold an epoch and be before its self-fence ([`Fence`]), else the call is
    /// refused here; then the database's epoch must be that one. A write locks the epoch row
    /// `FOR SHARE` until its transaction ends, so a takeover waits for it, and a takeover that
    /// committed first makes the statement find no row. Answers the epoch, also kept in `tx`
    /// for the audit rows the transaction writes.
    ///
    /// # Errors
    ///
    /// [`AuditError::LeaderFenced`] (a write) or [`AuditError::NotLeader`] (a read) when the
    /// node does not lead at the database's epoch; the fence then holds no epoch from now
    /// on.
    fn fence(&self, tx: &mut Tx<'_>, write: bool) -> Result<i64, AuditError> {
        let refused = |held: Option<i64>| {
            let epoch = held.and_then(|e| u64::try_from(e).ok());
            if write {
                AuditError::LeaderFenced { epoch }
            } else {
                AuditError::NotLeader { epoch }
            }
        };
        let epoch = self.fence.acting_here().map_err(refused)?;
        // A write locks the epoch row `FOR SHARE` (through `cluster_fence`, which runs as the
        // schema's owner, so the prune login needs no `UPDATE` grant): a takeover waits for
        // it. A read compares the epoch in its snapshot.
        let found: bool = if write {
            get(&tx.query_one("SELECT cluster_fence($1)", &[&epoch])?, 0)?
        } else {
            tx.query_opt(
                "SELECT 1 FROM cluster_epoch WHERE id = 1 AND epoch = $1",
                &[&epoch],
            )?
            .is_some()
        };
        if !found {
            self.fence.deposed(epoch);
            return Err(refused(Some(epoch)));
        }
        tx.epoch = Some(epoch);
        #[cfg(any(test, feature = "testing"))]
        if !write {
            let hook = self
                .counters
                .after_fenced_read
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            if let Some(hook) = hook {
                hook();
            }
        }
        #[cfg(any(test, feature = "testing"))]
        if write {
            self.counters
                .fenced
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        } else {
            self.counters
                .fenced_reads
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        Ok(epoch)
    }

    /// Run `f` in one `READ COMMITTED` write transaction that reaches no tenant's rows
    /// ([`Scope::None`]): the fence first, then `f`, then `COMMIT` (or `ROLLBACK`, as `f`
    /// says, or on an error). Run again from the start, at most [`MAX_RETRIES`] times, when a
    /// statement of `f` fails with `40P01` or `40001`.
    pub(crate) fn write_with<R>(
        &self,
        f: impl FnMut(&mut Tx<'_>) -> Result<End<R>, AuditError>,
    ) -> Result<R, AuditError> {
        self.scoped_write_with(Scope::None, f)
    }

    /// [`write_with`](Self::write_with) for `tenant`'s rows.
    pub(crate) fn tenant_write_with<R>(
        &self,
        tenant: &TenantId,
        f: impl FnMut(&mut Tx<'_>) -> Result<End<R>, AuditError>,
    ) -> Result<R, AuditError> {
        self.scoped_write_with(Scope::Tenant(tenant), f)
    }

    /// [`write_with`](Self::write_with) in a transaction that may read every tenant's rows
    /// and write none of them: the audit prune, whose floor counts every tenant's leases.
    pub(crate) fn platform_write_with<R>(
        &self,
        f: impl FnMut(&mut Tx<'_>) -> Result<End<R>, AuditError>,
    ) -> Result<R, AuditError> {
        self.scoped_write_with(Scope::Platform, f)
    }

    /// [`write_with`](Self::write_with) in `scope`.
    fn scoped_write_with<R>(
        &self,
        scope: Scope<'_>,
        f: impl FnMut(&mut Tx<'_>) -> Result<End<R>, AuditError>,
    ) -> Result<R, AuditError> {
        self.write_by(scope, || Deadline::after(self.io_timeout()), f)
    }

    /// [`platform_write_with`](Self::platform_write_with) for a method that commits whenever `f`
    /// succeeds, with `within` for all its runs together in place of the store's deadline and
    /// statement timeout: for work at a takeover that grows with the number of rows.
    pub(crate) fn platform_write_within<R>(
        &self,
        within: Duration,
        mut f: impl FnMut(&mut Tx<'_>) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        let deadline = Deadline::after(within);
        let ms = within.as_millis().clamp(1, i32::MAX as u128);
        self.write_by(
            Scope::Platform,
            || deadline,
            |tx| {
                let mut bounds = format!("SET LOCAL statement_timeout = {ms}");
                if tx.conn.server_version >= 170_000 {
                    // Off first: a larger value does not raise a timer that runs.
                    bounds.push_str(&format!(
                        "; SET LOCAL transaction_timeout = 0; SET LOCAL transaction_timeout = {ms}"
                    ));
                }
                tx.batch(&bounds)?;
                f(tx).map(End::Commit)
            },
        )
    }

    /// A write in `scope`, each run of it under the deadline that `deadline` gives.
    fn write_by<R>(
        &self,
        scope: Scope<'_>,
        deadline: impl Fn() -> Deadline,
        mut f: impl FnMut(&mut Tx<'_>) -> Result<End<R>, AuditError>,
    ) -> Result<R, AuditError> {
        let _slot = self.tenant_slot(scope)?;
        let mut attempt = 0;
        loop {
            attempt += 1;
            #[cfg(any(test, feature = "testing"))]
            self.counters
                .attempts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut conn = self.pool.get()?;
            let deadline = deadline();
            let mut tx =
                self.begin(&mut conn, deadline, "ISOLATION LEVEL READ COMMITTED", scope)?;
            let out = self.fence(&mut tx, true).and_then(|_| f(&mut tx));
            match out {
                Ok(End::Commit(r)) => {
                    #[cfg(any(test, feature = "testing"))]
                    self.run_before_write_commit();
                    // Work whose admission was withdrawn meanwhile (another term, another
                    // takeover attempt) commits nothing.
                    if !self.fence.admitted_here() {
                        let _ = Self::finish(&mut tx, "ROLLBACK");
                        return Err(AuditError::LeaderFenced {
                            epoch: self.fence.held_epoch(),
                        });
                    }
                    #[cfg(any(test, feature = "testing"))]
                    Self::commit_fault(&mut tx, self.take_write_commit_fault())?;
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

    /// [`write`](Self::write) for `tenant`'s rows.
    pub(crate) fn tenant_write<R>(
        &self,
        tenant: &TenantId,
        mut f: impl FnMut(&mut Tx<'_>) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        self.tenant_write_with(tenant, |tx| f(tx).map(End::Commit))
    }

    /// Run `f` in one `READ COMMITTED` write transaction with no fence: only for the row a
    /// node writes about itself whether or not it leads (`cluster_nodes`, through the
    /// function that guards it, `nodes.rs`). Not retried.
    pub(crate) fn unfenced_write<R>(
        &self,
        f: impl FnOnce(&mut Tx<'_>) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        let mut conn = self.pool.get()?;
        let deadline = Deadline::after(self.io_timeout());
        let mut tx = self.begin(
            &mut conn,
            deadline,
            "ISOLATION LEVEL READ COMMITTED",
            Scope::None,
        )?;
        match f(&mut tx) {
            Ok(r) => {
                #[cfg(any(test, feature = "testing"))]
                {
                    self.run_before_write_commit();
                    Self::commit_fault(&mut tx, self.take_write_commit_fault())?;
                }
                Self::finish(&mut tx, "COMMIT")?;
                Ok(r)
            }
            Err(e) => {
                let _ = Self::finish(&mut tx, "ROLLBACK");
                Err(e)
            }
        }
    }

    /// Run `f` in one `REPEATABLE READ` read-only transaction that reaches no tenant's rows
    /// ([`Scope::None`]), so every statement of it reads the same snapshot.
    pub(crate) fn snapshot<R>(
        &self,
        f: impl FnOnce(&mut Tx<'_>) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        self.scoped_snapshot(Scope::None, f)
    }

    /// [`snapshot`](Self::snapshot) of `tenant`'s rows.
    pub(crate) fn tenant_snapshot<R>(
        &self,
        tenant: &TenantId,
        f: impl FnOnce(&mut Tx<'_>) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        self.scoped_snapshot(Scope::Tenant(tenant), f)
    }

    /// [`snapshot`](Self::snapshot) that may read every tenant's rows, with no fence: the
    /// store's signing kids, which a standby reads at start-up too.
    pub(crate) fn platform_snapshot<R>(
        &self,
        f: impl FnOnce(&mut Tx<'_>) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        self.scoped_snapshot(Scope::Platform, f)
    }

    /// [`snapshot`](Self::snapshot) in `scope`.
    fn scoped_snapshot<R>(
        &self,
        scope: Scope<'_>,
        f: impl FnOnce(&mut Tx<'_>) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        let _slot = self.tenant_slot(scope)?;
        self.snapshot_in(scope, f)
    }

    /// [`tenant_snapshot`](Self::tenant_snapshot) under `held`, a place of `tenant` the caller
    /// already holds and whose connection it dropped (the lookup after a commit whose outcome
    /// is open): no second place is taken, so a tenant at its bound can still settle it.
    pub(crate) fn tenant_snapshot_under<R>(
        &self,
        tenant: &TenantId,
        held: Option<&ConnSlot<'_>>,
        f: impl FnOnce(&mut Tx<'_>) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        match held {
            Some(slot) if slot.covers(tenant) => self.snapshot_in(Scope::Tenant(tenant), f),
            _ => self.scoped_snapshot(Scope::Tenant(tenant), f),
        }
    }

    /// The snapshot of [`scoped_snapshot`](Self::scoped_snapshot), with the place (if any)
    /// held by the caller.
    fn snapshot_in<R>(
        &self,
        scope: Scope<'_>,
        f: impl FnOnce(&mut Tx<'_>) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        let mut conn = self.pool.get()?;
        let deadline = Deadline::after(self.io_timeout());
        let mut tx = self.begin(
            &mut conn,
            deadline,
            "ISOLATION LEVEL REPEATABLE READ READ ONLY",
            scope,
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
    /// longer the leader must not give (the lease checks of ADR-0037 section 11, approval-token
    /// signing, the admin and export reads). The epoch is compared in the read's own snapshot,
    /// so the answer is one the database gave while this node led.
    pub(crate) fn fenced_snapshot<R>(
        &self,
        f: impl FnOnce(&mut Tx<'_>) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        self.scoped_fenced_snapshot(Scope::None, f)
    }

    /// [`fenced_snapshot`](Self::fenced_snapshot) of `tenant`'s rows.
    pub(crate) fn tenant_fenced_snapshot<R>(
        &self,
        tenant: &TenantId,
        f: impl FnOnce(&mut Tx<'_>) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        self.scoped_fenced_snapshot(Scope::Tenant(tenant), f)
    }

    /// [`fenced_snapshot`](Self::fenced_snapshot) that may read every tenant's rows: the
    /// audit prune's plan, whose floor counts every tenant's leases, and the platform's own
    /// `encryption_state` row, for the console's sessions.
    pub(crate) fn platform_fenced_snapshot<R>(
        &self,
        f: impl FnOnce(&mut Tx<'_>) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        self.scoped_fenced_snapshot(Scope::Platform, f)
    }

    fn scoped_fenced_snapshot<R>(
        &self,
        scope: Scope<'_>,
        f: impl FnOnce(&mut Tx<'_>) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        self.scoped_snapshot(scope, |tx| {
            self.fence(tx, false)?;
            f(tx)
        })
    }

    /// Check what `open` must: the session's own timeouts are in effect outside a
    /// transaction, a connection keeps its backend from one statement to the next (no pooler
    /// in transaction mode, ADR-0037 section 9), and the `SET LOCAL` timeouts of a transaction
    /// take effect.
    fn check_session(&self) -> Result<(), AuditError> {
        let c = &self.pool.manager().config;
        let ms = |d: Duration| d.as_millis().min(i32::MAX as u128).to_string();
        let settings =
            |tx: &mut Tx<'_>, names: &[&str]| -> Result<Vec<(String, String)>, AuditError> {
                let names: Vec<&str> = names.to_vec();
                tx.query(
                    "SELECT name, setting FROM pg_settings WHERE name = ANY($1)",
                    &[&names],
                )?
                .iter()
                .map(|r| Ok((get(r, 0)?, get(r, 1)?)))
                .collect()
            };
        let compare = |found: &[(String, String)], want: &[(&str, Duration)], where_: &str| {
            for (name, d) in want {
                let got = found
                    .iter()
                    .find(|(n, _)| n == name)
                    .map(|(_, v)| v.as_str());
                if got != Some(ms(*d).as_str()) {
                    return Err(AuditError::Storage(format!(
                        "Postgres: `{name}` is {got:?} {where_}, not {} ms as set",
                        ms(*d)
                    )));
                }
            }
            Ok(())
        };
        let session = [
            ("lock_timeout", c.lock_timeout),
            ("statement_timeout", c.statement_timeout),
        ];
        let found = self.read(|tx| settings(tx, &["lock_timeout", "statement_timeout"]))?;
        compare(&found, &session, "outside a transaction")?;
        // Row-level security reads two settings, which the store sets in each transaction it
        // begins. A session that starts with one (a role or database setting, or an option
        // of the connection) is refused: nothing of the store's should depend on them
        // outside its transactions.
        let (tenant, scope) = self.session_row_settings()?;
        if tenant.is_some_and(|v| !v.is_empty()) || scope.is_some_and(|v| !v.is_empty()) {
            return Err(AuditError::Storage(format!(
                "Postgres: the store's login starts its sessions with {TENANT_SETTING} or \
                 {SCOPE_SETTING} set; remove the setting (ALTER ROLE or ALTER DATABASE ... \
                 RESET, or the connection's options): the store sets both in every \
                 transaction (ADR-0039 section 7)"
            )));
        }
        self.check_backend_kept()?;
        let mut want = vec![
            ("lock_timeout", c.lock_timeout),
            ("statement_timeout", c.statement_timeout),
            (
                "idle_in_transaction_session_timeout",
                c.idle_in_transaction_timeout,
            ),
        ];
        let found = self.snapshot(|tx| {
            settings(
                tx,
                &[
                    "lock_timeout",
                    "statement_timeout",
                    "idle_in_transaction_session_timeout",
                    "transaction_timeout",
                ],
            )
        })?;
        if found.iter().any(|(n, _)| n == "transaction_timeout") {
            want.push(("transaction_timeout", c.transaction_timeout));
        }
        compare(&found, &want, "in a transaction")
    }

    /// Refuse a connection whose statements may reach different backends (a pooler in
    /// transaction mode). A marker is set in the session of a pooled connection, a
    /// transaction is held open on a second connection, and the marker is read back on the
    /// first, [`PROBE_READS`] times: through such a pooler, a read may go to a backend that is
    /// not the one the marker was set on, and the marker is missing there (or, with one
    /// backend only, the read waits and misses its deadline). A direct connection or a pooler
    /// in session mode keeps its backend and finds it every time. The probe runs
    /// [`PROBE_ROUNDS`] times with a fresh marker, so that a pooler that hands out backends in
    /// turn is more likely caught.
    ///
    /// This is best-effort: a pooler that happens to send every read of the probe to the
    /// backend that holds the marker passes. It is tested against a direct connection only
    /// (no pooler runs in the tests); the session settings compared by `check_session` are a
    /// second net, since a transaction-mode pooler drops startup options.
    fn check_backend_kept(&self) -> Result<(), AuditError> {
        use aws_lc_rs::rand::SecureRandom;
        let random = aws_lc_rs::rand::SystemRandom::new();
        let deadline = Deadline::after(self.io_timeout());
        let mut first = self.pool.get()?;
        // Outside the pool, so that a pool of one connection can run the check.
        let mut second = self.pool.manager().connect()?;
        for _ in 0..PROBE_ROUNDS {
            let mut nonce = [0u8; 16];
            random
                .fill(&mut nonce)
                .map_err(|_| AuditError::Storage("could not generate a probe".into()))?;
            let nonce = hex::encode(nonce);
            first.query(
                "SELECT set_config('attenuo.probe', $1, false)",
                &[&nonce],
                deadline,
            )?;
            second.batch("BEGIN; SELECT 1", deadline)?;
            let mut seen = Vec::with_capacity(PROBE_READS);
            let mut failed = None;
            for _ in 0..PROBE_READS {
                match first.query(
                    "SELECT current_setting('attenuo.probe', true)",
                    &[],
                    deadline,
                ) {
                    Ok(rows) => seen.push(match rows.first() {
                        Some(r) => get(r, 0)?,
                        None => None,
                    }),
                    Err(e) => {
                        failed = Some(e);
                        break;
                    }
                }
            }
            let _ = second.batch("ROLLBACK", deadline);
            if let Some(e) = failed {
                return Err(e);
            }
            if !backend_kept(&nonce, &seen) {
                first.poison();
                return Err(AuditError::Storage(
                    "Postgres: two statements on one connection reached two backends; a \
                     pooler in transaction mode is refused, use direct connections or session \
                     mode"
                        .into(),
                ));
            }
        }
        Ok(())
    }

    /// `attenuo.tenant` and `attenuo.scope` as a pooled connection's session has them outside
    /// a transaction: `None` when never set, empty when set only transaction-local before.
    fn session_row_settings(&self) -> Result<(Option<String>, Option<String>), AuditError> {
        self.read(|tx| {
            let r = tx.query_one(
                "SELECT current_setting('attenuo.tenant', true), \
                 current_setting('attenuo.scope', true)",
                &[],
            )?;
            Ok((get(&r, 0)?, get(&r, 1)?))
        })
    }

    /// Run `f`, whose statements need no common snapshot, outside a transaction. The session's
    /// `statement_timeout` and `lock_timeout` (set at connect) bound each statement on the
    /// server, as the method's deadline bounds it on the client.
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
            epoch: None,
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

    /// Tests: make the `COMMIT` of the next write transaction of this handle (a write method
    /// that is not a change unit or an append: an export cursor, a delivery, a node's report,
    /// a pending record, a lease-store method) meet `fault`, as `PostgresAudit::fail_next_commit`
    /// does for an append.
    #[doc(hidden)]
    pub fn fail_next_write_commit(&self, fault: log::CommitFault) {
        *self
            .counters
            .write_commit_fault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(fault);
    }

    /// Tests: run `f` once in the next write transaction of this handle (as for
    /// [`fail_next_write_commit`](Self::fail_next_write_commit)), after its statements and
    /// before its admission check and its `COMMIT`: it holds the fence's share lock then.
    #[doc(hidden)]
    pub fn before_next_write_commit(&self, f: impl FnOnce() + Send + 'static) {
        *self
            .counters
            .before_write_commit
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(f));
    }

    /// Tests: ask for the system identifier, for the timeline, or for both of the place of the
    /// sign-ins with a function that the server does not have, as where a service withholds them.
    #[doc(hidden)]
    pub fn withhold_from_place_for_tests(&self, cluster: bool, timeline: bool) {
        self.ask_place_for_tests(restored::Ask::withheld(cluster, timeline));
    }

    /// Tests: ask for the system identifier with `sql`.
    #[doc(hidden)]
    pub fn ask_system_identifier_for_tests(&self, sql: &'static str) {
        self.ask_place_for_tests(restored::Ask {
            cluster: sql,
            ..restored::ASK
        });
    }

    fn ask_place_for_tests(&self, ask: restored::Ask) {
        *self
            .counters
            .place_asked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = ask;
    }

    /// Tests: begin every transaction of this handle with these `lock_timeout` and
    /// `statement_timeout`, in that order, or with the config's again (`None`). So a test can
    /// open and fill the store under the config's timeouts, and shorten them for one write.
    #[doc(hidden)]
    pub fn set_transaction_timeouts(&self, timeouts: Option<(Duration, Duration)>) {
        *self
            .counters
            .timeouts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = timeouts;
    }

    fn run_before_write_commit(&self) {
        let hook = self
            .counters
            .before_write_commit
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(hook) = hook {
            hook();
        }
    }

    fn take_write_commit_fault(&self) -> Option<log::CommitFault> {
        self.counters
            .write_commit_fault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// Tests: what `fault` does just before a write transaction's `COMMIT`: an error here
    /// ends the method with it (the `COMMIT` sent or not, as the fault says).
    fn commit_fault(tx: &mut Tx<'_>, fault: Option<log::CommitFault>) -> Result<(), AuditError> {
        let lost = |what: &str| {
            pool::db_error(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                format!("the connection was lost {what} (test hook)"),
            ))
        };
        match fault {
            None => Ok(()),
            // The deferred head trigger refuses the `COMMIT`: the head names a seq no row has.
            Some(log::CommitFault::ServerRefused) => {
                let out = tx.batch("UPDATE audit_head SET seq = seq + 1 WHERE id = 1");
                if out.is_err() {
                    tx.conn.poison();
                }
                out
            }
            Some(log::CommitFault::LostBeforeCommit) => {
                tx.conn.poison();
                tx.open = false;
                Err(lost("before its commit"))
            }
            Some(log::CommitFault::ErrorAfterCommit) => {
                Self::finish(tx, "COMMIT")?;
                tx.conn.poison();
                Err(lost("after its commit"))
            }
            // A warning just before the `COMMIT`, counted with it, as `finish` counts the one
            // that comes with a `COMMIT` whose wait for a standby was cancelled.
            Some(log::CommitFault::NotReplicated) => {
                let before = tx.conn.warnings();
                tx.batch(
                    "DO $w$ BEGIN RAISE WARNING 'attenuo test: committed locally, but might \
                     not have been replicated'; END $w$",
                )?;
                Self::finish_counted(tx, "COMMIT", before)
            }
        }
    }

    /// Tests: run `f` once, right after the fence statement of the next fenced read on this
    /// handle passed (its snapshot has begun), on the thread that reads.
    #[doc(hidden)]
    pub fn after_next_fenced_read(&self, f: impl FnOnce() + Send + 'static) {
        *self
            .counters
            .after_fenced_read
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(f));
    }

    /// Tests: `attenuo.tenant` and `attenuo.scope` as a pooled connection has them outside a
    /// transaction (with a pool of one, the connection the last call used): row-level
    /// security's settings must not outlive the transaction that set them.
    #[doc(hidden)]
    pub fn session_row_settings_for_tests(
        &self,
    ) -> Result<(Option<String>, Option<String>), AuditError> {
        self.session_row_settings()
    }

    /// Tests: run `f` in a read-only snapshot the store begins for `tenant`, as every tenant
    /// method's: `f` sees what row-level security lets that transaction see.
    #[doc(hidden)]
    pub fn with_tenant_tx_for_tests<R>(
        &self,
        tenant: &TenantId,
        f: impl FnOnce(&mut TestTx<'_, '_>) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        self.tenant_snapshot(tenant, |tx| f(&mut TestTx(tx)))
    }

    /// Tests: run `f` in a read-only snapshot in platform scope, as the audit retention
    /// floor's.
    #[doc(hidden)]
    pub fn with_platform_tx_for_tests<R>(
        &self,
        f: impl FnOnce(&mut TestTx<'_, '_>) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        self.scoped_snapshot(Scope::Platform, |tx| f(&mut TestTx(tx)))
    }

    /// Tests: run `f` in one `READ COMMITTED` transaction of its own, with no fence: what a
    /// login that skips the store's code can do. Commits when `f` answers `Ok`, and answers
    /// what the `COMMIT` answered. The transaction reaches no tenant's rows until `f` sets
    /// `attenuo.tenant` or `attenuo.scope` itself.
    #[doc(hidden)]
    pub fn with_raw_tx<R>(
        &self,
        f: impl FnOnce(&mut TestTx<'_, '_>) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        let mut conn = self.pool.get()?;
        let deadline = Deadline::after(self.io_timeout());
        let mut tx = self.begin(
            &mut conn,
            deadline,
            "ISOLATION LEVEL READ COMMITTED",
            Scope::None,
        )?;
        match f(&mut TestTx(&mut tx)) {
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

    /// Tests: how many reads have passed the fence on this handle.
    #[doc(hidden)]
    pub fn fenced_reads(&self) -> u64 {
        self.counters
            .fenced_reads
            .load(std::sync::atomic::Ordering::SeqCst)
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
        self.lock_waiters(lock_id(&self.schema, "subject", &[subject]))
    }

    /// Tests: the advisory lock id the store takes for `kind` and `parts` on `schema`.
    #[doc(hidden)]
    pub fn lock_key(schema: &str, kind: &str, parts: &[&str]) -> i64 {
        lock_id(schema, kind, parts)
    }

    /// Tests: the backend process id of a pooled connection (the one the next call gets).
    #[doc(hidden)]
    pub fn backend_pid(&self) -> Result<i32, AuditError> {
        self.read(|tx| get(&tx.query_one("SELECT pg_backend_pid()", &[])?, 0))
    }

    /// Tests: how many transactions wait for the advisory lock `id`.
    #[doc(hidden)]
    pub fn lock_waiters(&self, id: i64) -> Result<i64, AuditError> {
        // A `bigint` advisory lock shows in `pg_locks` as its high and low halves.
        let id = id.cast_unsigned();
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

    /// Tests: how many backends wait, directly or through others, for a lock the backend
    /// `pid` holds.
    #[doc(hidden)]
    pub fn blocked_by(&self, pid: i32) -> Result<i64, AuditError> {
        self.read(|tx| {
            get(
                &tx.query_one(
                    "WITH RECURSIVE b (pid) AS ( \
                         SELECT a.pid FROM pg_stat_activity a \
                         WHERE $1 = ANY (pg_blocking_pids(a.pid)) \
                       UNION \
                         SELECT a.pid FROM pg_stat_activity a JOIN b \
                         ON b.pid = ANY (pg_blocking_pids(a.pid)) \
                     ) SELECT count(*) FROM b",
                    &[&pid],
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

    /// The one `bigint` value `sql` answers.
    ///
    /// # Errors
    ///
    /// What the statement fails with.
    pub fn value_i64(&mut self, sql: &str) -> Result<i64, AuditError> {
        // Statements on the prepared path must be `'static` (they are cached), so the value
        // goes through a transaction-local setting.
        self.0.batch(&format!(
            "SELECT set_config('attenuo.test_value', ({sql})::bigint::text, true)"
        ))?;
        get(
            &self
                .0
                .query_one("SELECT current_setting('attenuo.test_value')::bigint", &[])?,
            0,
        )
    }

    /// The one `text` value `sql` answers.
    ///
    /// # Errors
    ///
    /// What the statement fails with.
    pub fn value_text(&mut self, sql: &str) -> Result<String, AuditError> {
        self.0.batch(&format!(
            "SELECT set_config('attenuo.test_value', ({sql})::text, true)"
        ))?;
        get(
            &self
                .0
                .query_one("SELECT current_setting('attenuo.test_value')", &[])?,
            0,
        )
    }

    /// The plans of the two counts of a tenant's quotas (its live leases, then its pending
    /// approvals) for `tenant` at `now`, one line per row of `EXPLAIN`, with sequential scans
    /// off for the transaction: so each plan names the index its statement can be read
    /// through, whatever the size of the tables.
    ///
    /// # Errors
    ///
    /// What the statements fail with.
    pub fn quota_count_plans(
        &mut self,
        tenant: &str,
        now: time::OffsetDateTime,
    ) -> Result<Vec<Vec<String>>, AuditError> {
        self.0.batch("SET LOCAL enable_seqscan = off")?;
        let (floor, next) = crate::quota::second_bounds(now);
        let mut out = Vec::new();
        for sql in [leases::LIVE_LEASES, approvals::PENDING_OF_TENANT] {
            // The prepared path caches statements by a `'static` text.
            let explain: &'static str = Box::leak(format!("EXPLAIN {sql}").into_boxed_str());
            let rows = self.0.query(explain, &[&tenant, &floor, &next])?;
            out.push(
                rows.iter()
                    .map(|r| get::<String>(r, 0))
                    .collect::<Result<_, _>>()?,
            );
        }
        Ok(out)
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

    /// Lock the roots of the default tenant's trees of `leases`, as a write to them does.
    ///
    /// # Errors
    ///
    /// What the statements fail with.
    pub fn lock_roots(&mut self, leases: &[&str]) -> Result<(), AuditError> {
        let ids: Vec<attenuo_core::LeaseId> = leases
            .iter()
            .map(|l| attenuo_core::LeaseId::new(*l))
            .collect();
        let refs: Vec<&attenuo_core::LeaseId> = ids.iter().collect();
        leases::lock_roots(self.0, attenuo_core::tenant::DEFAULT_TENANT, &refs).map(|_| ())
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

/// Whether `e` is what a pooler in transaction mode answers when the statements of one
/// connection reach more than one backend: a statement the connection prepared is missing
/// (`26000`, `invalid_sql_statement_name`), or the backend already holds another client's
/// statement of the same name (`42P05`, `duplicate_prepared_statement`). A direct connection
/// or a session-mode pooler answers neither, as each connection has a backend of its own.
pub(crate) fn pooler_sign(e: &AuditError) -> bool {
    matches!(e, AuditError::Database(d)
        if d.downcast_ref::<ServerError>().is_some_and(|s| matches!(s.code(), "26000" | "42P05")))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// With the default pool of 16, one tenant holds at most 8 connections and all tenants
    /// together 14, so two tenants at their bound still leave 2 to the default tenant; a place
    /// refused holds nothing, and every place comes back when its guard goes.
    #[test]
    fn tenants_hold_at_most_their_bound_of_connections() {
        let wait = Duration::from_millis(20);
        let conns = TenantConns::for_pool(16, wait);
        assert_eq!((conns.each, conns.together), (8, 14));
        assert_eq!(
            conns.wait, wait,
            "the shorter of 250 ms and the checkout timeout"
        );
        assert_eq!(
            TenantConns::for_pool(16, Duration::from_secs(5)).wait,
            Duration::from_millis(250)
        );
        let (a, b) = (
            TenantId::parse("alpha").unwrap(),
            TenantId::parse("beta").unwrap(),
        );
        let refused = |r: Result<ConnSlot<'_>, AuditError>| matches!(r, Err(AuditError::Overloaded(why)) if why == crate::chain_share::CONNECTIONS_FULL);
        let mut held: Vec<_> = (0..8).map(|_| conns.take(&a).unwrap()).collect();
        assert!(refused(conns.take(&a)), "one tenant at its bound");
        held.extend((0..6).map(|_| conns.take(&b).unwrap()));
        assert!(
            refused(conns.take(&b)),
            "all tenants at their bound together"
        );
        // Jobs take no tenant's place: one connection per kind. With the tenants at their
        // total (14 of 16) one connection is left to the jobs and one to the default tenant.
        let signer = conns.take_job(BackgroundJob::Signer).unwrap();
        assert!(
            refused(conns.take_job(BackgroundJob::Signer)),
            "one connection per kind"
        );
        assert!(
            refused(conns.take_job(BackgroundJob::Delivery)),
            "the last connection is the default tenant's"
        );
        assert_eq!(conns.jobs.waits(BackgroundJob::Delivery), 1);
        assert_eq!(conns.jobs.refusals(BackgroundJob::Delivery), 1);
        assert_eq!(
            conns.jobs.waits(BackgroundJob::Signer),
            1,
            "the second signer waited"
        );
        held.pop();
        let delivery = conns.take_job(BackgroundJob::Delivery).unwrap();
        assert!(
            refused(conns.take(&b)),
            "the jobs count with the tenants against the default tenant's connection"
        );
        drop((signer, delivery));
        assert!(conns.take(&b).is_ok());
        drop(held);
        let left = conns.lock();
        assert_eq!((left.sum, left.by_tenant.len(), left.jobs.len()), (0, 0, 0));
        drop(left);
        // A pool of one keeps no room; a pool of two lets each tenant hold one.
        let one = TenantConns::for_pool(1, wait);
        assert_eq!((one.each, one.together), (1, 1));
        let two = TenantConns::for_pool(2, wait);
        assert_eq!((two.each, two.together), (1, 1));
    }

    /// For every pool size from 2 to 64, whatever the tenants and every kind of job take,
    /// in any order, at least one connection stays with the default tenant and the platform;
    /// with a pool of 16 or more a job still gets a connection once the tenants hold their
    /// total.
    #[test]
    fn tenants_and_jobs_always_leave_the_default_tenant_a_connection() {
        let wait = Duration::ZERO;
        let tenants: Vec<TenantId> = (0..8)
            .map(|i| TenantId::parse(&format!("t{i}")).unwrap())
            .collect();
        for pool in 2..=64 {
            for jobs_first in [true, false] {
                let conns = TenantConns::for_pool(pool, wait);
                let mut held = Vec::new();
                fn take_jobs<'c>(conns: &'c TenantConns, held: &mut Vec<ConnSlot<'c>>) {
                    for job in BackgroundJob::ALL {
                        held.extend(conns.take_job(job).ok());
                    }
                }
                if jobs_first {
                    take_jobs(&conns, &mut held);
                }
                for t in tenants.iter().cycle().take(pool * 2) {
                    held.extend(conns.take(t).ok());
                }
                if !jobs_first {
                    take_jobs(&conns, &mut held);
                }
                assert!(
                    held.len() < pool,
                    "pool {pool}: {} held, none left to the default tenant",
                    held.len()
                );
                let jobs = conns.lock().jobs.len();
                if pool >= 16 {
                    assert!(jobs >= 1, "pool {pool}: no job got a connection");
                }
            }
        }
    }

    /// A call that finds its tenant at the bound waits for a place given back, holding no
    /// connection, rather than being refused at once.
    #[test]
    fn a_call_at_the_bound_waits_for_a_place() {
        let conns = std::sync::Arc::new(TenantConns::for_pool(2, Duration::from_secs(5)));
        let a = TenantId::parse("alpha").unwrap();
        let first = conns.take(&a).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::scope(|s| {
            let (conns, a) = (&conns, &a);
            s.spawn(move || {
                let got = conns.take(a).map(|_| ());
                tx.send(got).unwrap();
            });
            // Not answered while the place is held (the waiter is inside its wait).
            assert!(rx.recv_timeout(Duration::from_millis(50)).is_err());
            drop(first);
            rx.recv_timeout(Duration::from_secs(5))
                .expect("answered once the place came back")
                .expect("and given the place");
        });
    }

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
            let err = match PostgresLeaseStore::open(&config, &Fence::new()) {
                Err(e) => e,
                Ok(_) => panic!("a URL with a password must be refused"),
            };
            for text in [err.to_string(), format!("{err:?}")] {
                assert!(!text.contains(&secret), "{text}");
            }
            let err = PostgresLeaseStore::migrate(&config).unwrap_err();
            assert!(!format!("{err} {err:?}").contains(&secret));
        }
        let refusal = PostgresLeaseStore::open(
            &PostgresConfig::new(format!("postgres://u:{secret}@127.0.0.1/db")),
            &Fence::new(),
        )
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

    /// Several hosts over TLS only with `target_session_attrs=read-write` (plan PR 8): the
    /// refusal comes before the CA file is read.
    #[test]
    fn several_hosts_need_read_write_targeting() {
        let tls = |url: &str| {
            let mut c = PostgresConfig::new(url);
            c.tls = TlsSetting::VerifyFull {
                ca_file: "/nonexistent/attenuo-test-ca.pem".into(),
                client: None,
            };
            Connector::new(&c).err().unwrap().to_string()
        };
        for url in [
            "postgres://u@db1.example,db2.example/x",
            "host=db1.example,db2.example user=u target_session_attrs=any",
        ] {
            let e = tls(url);
            assert!(e.contains("target_session_attrs=read-write"), "{url}: {e}");
        }
        // With it, the next check (the CA file) is what refuses here.
        let e = tls("host=db1.example,db2.example user=u target_session_attrs=read-write");
        assert!(!e.contains("target_session_attrs"), "{e}");
        let e = tls("host=db1.example user=u");
        assert!(!e.contains("target_session_attrs"), "{e}");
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
        // The address connected to is the `hostaddr`: a loopback name beside another
        // address is refused.
        refused("host=localhost hostaddr=10.0.0.1 user=u");
        refused("host=localhost.example user=u");
        for ok in [
            "postgres://u@localhost/x",
            "host=127.0.0.1 user=u",
            "host=/var/run/postgresql user=u",
            "host=localhost hostaddr=127.0.0.1 user=u",
        ] {
            assert!(Connector::new(&PostgresConfig::new(ok)).is_ok(), "{ok}");
        }
        let refusal = |url: &str| {
            Connector::new(&PostgresConfig::new(url))
                .err()
                .unwrap()
                .to_string()
        };
        for (url, why) in [
            ("postgres://u@localhost/x?sslmode=disable", "sslmode"),
            ("postgres://u@localhost/x?sslmode=prefer", "sslmode"),
            (
                "host=localhost user=u sslnegotiation=direct",
                "sslnegotiation",
            ),
            ("postgres://localhost/x", "must name a `user`"),
            ("host=localhost dbname=x", "must name a `user`"),
            (
                "host=localhost user=u target_session_attrs=read-write",
                "target_session_attrs",
            ),
        ] {
            let e = refusal(url);
            assert!(e.contains(why), "{url}: {e}");
        }
        let mut bad = PostgresConfig::new("postgres://u@localhost/x");
        bad.schema = "x; drop".into();
        assert!(Connector::new(&bad).is_err());
    }

    /// A Postgres timeout of 0 means none there: anything under 1 ms is refused.
    #[test]
    fn timeouts_under_a_millisecond_are_refused() {
        let edits: [fn(&mut PostgresConfig, Duration); 4] = [
            |c, d| c.lock_timeout = d,
            |c, d| c.statement_timeout = d,
            |c, d| c.idle_in_transaction_timeout = d,
            |c, d| c.transaction_timeout = d,
        ];
        for edit in edits {
            for (d, ok) in [
                (Duration::ZERO, false),
                (Duration::from_micros(999), false),
                (Duration::from_millis(1), true),
            ] {
                let mut config = PostgresConfig::new("postgres://u@localhost/x");
                edit(&mut config, d);
                let out = Connector::new(&config);
                assert_eq!(out.is_ok(), ok, "{d:?}");
                if let Err(e) = out {
                    assert!(e.to_string().contains("at least 1 ms"), "{e}");
                }
            }
        }
    }

    /// Every connection carries the keepalive, `TCP_USER_TIMEOUT`, connect timeout,
    /// `search_path` and session timeouts of the config, on either route.
    #[test]
    fn connections_carry_the_socket_limits_and_the_schema() {
        let mut config = PostgresConfig::new("postgres://u@localhost/x");
        config.schema = "s1".into();
        config.statement_timeout = Duration::from_millis(1234);
        config.lock_timeout = Duration::from_millis(567);
        let c = Connector::new(&config).unwrap();
        assert!(c.pg.get_keepalives());
        assert_eq!(c.pg.get_keepalives_idle(), Duration::from_secs(2));
        assert_eq!(c.pg.get_keepalives_interval(), Some(Duration::from_secs(1)));
        assert_eq!(c.pg.get_keepalives_retries(), Some(3));
        assert_eq!(c.pg.get_tcp_user_timeout(), Some(&Duration::from_secs(5)));
        assert_eq!(c.pg.get_connect_timeout(), Some(&Duration::from_secs(10)));
        assert_eq!(
            c.pg.get_options(),
            Some("-c search_path=s1 -c statement_timeout=1234 -c lock_timeout=567")
        );
        assert_eq!(c.pg.get_application_name(), Some("attenuo"));
        let Route::Plain(_, limits) = c.route else {
            panic!("no TLS: the plain route")
        };
        assert_eq!(limits.keepalive_idle, Duration::from_secs(2));
        assert_eq!(limits.keepalive_interval, Duration::from_secs(1));
        assert_eq!(limits.keepalive_retries, 3);
        assert_eq!(limits.tcp_user_timeout, Duration::from_secs(5));
    }

    #[test]
    fn retryable_codes_are_deadlock_and_serialization_only() {
        assert!(!retryable(&AuditError::Storage("x".into())));
        assert!(!retryable(&db_error(DeadlineMissed {
            budget: Duration::from_secs(1)
        })));
        for (code, retry) in [("40001", true), ("40P01", true), ("23505", false)] {
            let e = db_error(ServerError::for_tests("ERROR", code, "m"));
            assert_eq!(retryable(&e), retry, "{code}");
        }
        assert!(pool::breaks(&tokio_postgres::Error::__private_api_timeout()));
    }

    /// A lock not granted within `lock_timeout` is the chain being busy; other errors stay.
    #[test]
    fn a_lock_timeout_is_a_busy_chain() {
        let busy = busy_if_lock_timeout(db_error(ServerError::for_tests("ERROR", "55P03", "m")));
        assert!(matches!(
            busy,
            AuditError::Overloaded(why) if crate::is_tenant_share(why)
        ));
        let other = busy_if_lock_timeout(db_error(ServerError::for_tests("ERROR", "57014", "m")));
        assert!(matches!(other, AuditError::Database(_)));
    }

    /// A password file or client key that others may read is refused; one only its owner
    /// may read passes.
    #[cfg(unix)]
    #[test]
    fn secret_files_must_be_private() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pw");
        std::fs::write(&file, "x").unwrap();
        let root = std::fs::metadata(&file).unwrap().uid() == 0;
        for (mode, ok) in [
            (0o600, true),
            (0o400, true),
            (0o640, root),
            (0o440, root),
            (0o644, false),
            (0o604, false),
            (0o620, false),
            (0o610, false),
        ] {
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
            let out = read_private(&file, "password file");
            assert_eq!(out.is_ok(), ok, "{mode:o}");
        }
        // Through the config: the password is not read from a file others may read.
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let mut config = PostgresConfig::new("postgres://u@localhost/x");
        config.password = PasswordSource::File(file.clone());
        let e = Connector::new(&config).unwrap().password().unwrap_err();
        assert!(e.to_string().contains("may be read by others"), "{e}");
        let key = dir.path().join("key");
        std::fs::write(&key, "x").unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        config.tls = TlsSetting::VerifyFull {
            ca_file: dir.path().join("ca"),
            client: Some((dir.path().join("cert"), key)),
        };
        let e = Connector::new(&config).err().unwrap();
        assert!(e.to_string().contains("client key"), "{e}");
    }

    /// The pooler check passes only when every read found the marker it set.
    #[test]
    fn the_pooler_check_needs_every_read_to_find_its_marker() {
        let n = "abc";
        let hit = || Some(n.to_owned());
        assert!(backend_kept(n, &[hit(), hit(), hit()]));
        assert!(!backend_kept(n, &[]), "no read");
        assert!(
            !backend_kept(n, &[hit(), None, hit()]),
            "a backend without it"
        );
        assert!(
            !backend_kept(n, &[hit(), hit(), Some("abd".into())]),
            "another marker"
        );
        assert!(!backend_kept(n, &[Some(String::new())]), "an empty setting");
        const { assert!(PROBE_ROUNDS > 1 && PROBE_READS > 1) };
    }

    /// The role script names its schema once, and [`roles_sql`] puts another name there.
    #[test]
    fn the_role_script_takes_the_schema_name() {
        assert_eq!(ROLES_SQL.matches(ROLES_SCHEMA_LINE).count(), 1);
        assert_eq!(roles_sql("attenuo").unwrap(), ROLES_SQL);
        let other = roles_sql("store_b").unwrap();
        assert!(other.contains("schema_name text := 'store_b';"));
        assert!(!other.contains(ROLES_SCHEMA_LINE));
        assert!(roles_sql("x'; DROP").is_err());
    }
}

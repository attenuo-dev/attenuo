//! `[store]`: which database holds the leases and the audit log (ADR-0037).
//!
//! `backend = "sqlite"` (the default) keeps the single file of `[audit] sqlite_path`, and every
//! other key of this section must be left out. `backend = "postgres"` selects the
//! experimental Postgres store with one leading node and hot standbys: the keys below say how
//! to reach the database, how its commits survive the loss of the primary, and how the leader
//! lease runs. The checks here are the ones that need no database; the server checks the
//! rest at start (the login's privileges, a pooler, the clock gap, the schema).

use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::AuditSection;

/// The most connections `[store] pool_size` allows.
pub const MAX_POOL_SIZE: usize = 1024;

/// The longest any `[store] *_ms` timeout may be: 10 minutes.
pub const MAX_TIMEOUT_MS: u64 = 600_000;

/// The longest `[store] leader_ttl_seconds` may be (the lease's own cap).
pub const MAX_LEADER_TTL_SECONDS: u64 = 60;

/// How many times `[store] max_clock_skew_ms` the gap between this node's clock and the
/// database's may be at start before the server refuses to start (ADR-0037 section 11).
pub const START_SKEW_FACTOR: u32 = 5;

/// Which database the server uses.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StoreBackend {
    /// One SQLite file (`[audit] sqlite_path`), one server. The default.
    #[default]
    Sqlite,
    /// Postgres, with one leading node and hot standbys. Experimental.
    Postgres,
}

/// How the connection to Postgres is protected.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StoreTls {
    /// TLS, the server's chain checked against `tls_ca_file` and its name against the URL's
    /// host. The default.
    #[default]
    VerifyFull,
    /// No TLS: only to a Unix socket or a loopback address.
    Disable,
}

/// `[store] replication`: how a commit survives the loss of the primary, as the operator
/// attests it (ADR-0037 section 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreReplication {
    /// A synchronous standby: checked at every tick of the leader lease.
    Synchronous,
    /// The storage below Postgres replicates every acknowledged commit (not checkable).
    Storage,
    /// A failover may lose acknowledged commits; a rollback reference is required.
    AsyncAccepted,
}

/// `[store] rollback_reference`: whether a record of the chain kept outside the database is
/// required.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreRollbackReference {
    /// An `[audit.sink]` that can be read back is required. The default.
    #[default]
    Required,
    /// The operator runs without one, on purpose; every promotion record says so.
    NoneAttested,
}

/// `[store]`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreSection {
    /// `"sqlite"` (default) or `"postgres"` (experimental).
    #[serde(default)]
    pub backend: StoreBackend,
    /// Postgres: a `postgres://` URL or `key=value` string with a `user`, without a password,
    /// `sslmode` or `sslnegotiation`. Required with Postgres.
    #[serde(default)]
    pub url: Option<String>,
    /// Postgres: the schema of every table. Default `attenuo`.
    #[serde(default = "default_schema")]
    pub schema: String,
    /// Postgres: a file holding the runtime login's password, read for each new connection.
    #[serde(default)]
    pub password_file: Option<PathBuf>,
    /// Postgres: an environment variable holding the runtime login's password, read for each
    /// new connection.
    #[serde(default)]
    pub password_env: Option<String>,
    /// Postgres: `"verify-full"` (default) or `"disable"` (a Unix socket or loopback only).
    #[serde(default)]
    pub tls: StoreTls,
    /// Postgres: the CA certificates (PEM) the server's certificate must chain to. Required
    /// with `tls = "verify-full"`.
    #[serde(default)]
    pub tls_ca_file: Option<PathBuf>,
    /// Postgres: a client certificate chain (PEM) to present; needs `tls_client_key_file`.
    #[serde(default)]
    pub tls_client_cert_file: Option<PathBuf>,
    /// Postgres: the key (PEM) of `tls_client_cert_file`; private as a password file.
    #[serde(default)]
    pub tls_client_key_file: Option<PathBuf>,
    /// Postgres: connections at most. Default 16.
    #[serde(default = "default_pool_size")]
    pub pool_size: usize,
    /// Postgres: how long a call waits for a free connection. Default 5000.
    #[serde(default = "default_5000")]
    pub checkout_timeout_ms: u64,
    /// Postgres: the client deadline of one store call, a new connection included. Default
    /// 10000.
    #[serde(default = "default_10000")]
    pub io_timeout_ms: u64,
    /// Postgres: `lock_timeout` of every transaction and session. Default 5000.
    #[serde(default = "default_5000")]
    pub lock_timeout_ms: u64,
    /// Postgres: `statement_timeout` of every transaction and session. Default 5000.
    #[serde(default = "default_5000")]
    pub statement_timeout_ms: u64,
    /// Postgres: `idle_in_transaction_session_timeout` of every transaction. Default 5000.
    /// It bounds how long a takeover can wait for a cut-off leader's transaction, so it
    /// should stay below the lease's TTL.
    #[serde(default = "default_5000")]
    pub idle_in_transaction_timeout_ms: u64,
    /// Postgres: `transaction_timeout` of every transaction, on Postgres 17 and later.
    /// Default 10000.
    #[serde(default = "default_10000")]
    pub transaction_timeout_ms: u64,
    /// Postgres: a connection older than this is closed instead of reused, so a rotated
    /// password reaches every connection. Default 1800.
    #[serde(default = "default_connection_lifetime")]
    pub max_connection_lifetime_seconds: u64,
    /// Postgres: `"synchronous"`, `"storage"` or `"async_accepted"`. Required with Postgres.
    #[serde(default)]
    pub replication: Option<StoreReplication>,
    /// Postgres: `"required"` (default) or `"none_attested"`.
    #[serde(default)]
    pub rollback_reference: StoreRollbackReference,
    /// Postgres: this node's name in `GET /admin/cluster` and the lease row (a random suffix
    /// per process is added). Default: the `HOSTNAME` environment variable, else `attenuo`.
    #[serde(default)]
    pub node_name: Option<String>,
    /// Postgres: how long a renewal holds the leader lease, by the database's clock. 1 to 60,
    /// default 5.
    #[serde(default = "default_leader_ttl")]
    pub leader_ttl_seconds: u64,
    /// Postgres: how often the leader renews the lease (and a standby looks at it). Default
    /// 1000; less than the TTL less the margin.
    #[serde(default = "default_1000")]
    pub leader_renew_ms: u64,
    /// Postgres: the self-fence margin: the leader stops serving this long before its lease
    /// runs out by its own clock. Default 1000; less than the TTL.
    #[serde(default = "default_1000")]
    pub leader_margin_ms: u64,
    /// Postgres: the largest gap between this node's clock and the database's at which it
    /// takes the lease over. 1 to 60000, default 2000. At start, a gap of more than five
    /// times this refuses the start.
    #[serde(default = "default_max_clock_skew")]
    pub max_clock_skew_ms: u64,
    /// Postgres: the login that deletes pruned audit rows and marks anchors shipped (a member
    /// of `attenuo_prune` only). Same rules as `url`. Required with `[audit.sink]` or
    /// `[audit.retention] prune = "auto"`.
    #[serde(default)]
    pub prune_url: Option<String>,
    /// Postgres: a file holding the prune login's password.
    #[serde(default)]
    pub prune_password_file: Option<PathBuf>,
    /// Postgres: an environment variable holding the prune login's password.
    #[serde(default)]
    pub prune_password_env: Option<String>,
    /// Postgres on Kubernetes: the leader sets the label `attenuo.dev/role=leader` on its own
    /// pod, and `standby` when it stops leading, so a Service can select the leader. Needs
    /// the `POD_NAME` and `POD_NAMESPACE` environment variables and a service account token
    /// that may patch that pod. Default `false`.
    #[serde(default)]
    pub pod_label: bool,
    /// `--accept-cluster-digests`: the combined digest of files changed on purpose while no
    /// leader ran, accepted for one takeover. Set from the command line only, never from
    /// the file.
    #[serde(skip)]
    pub accept_cluster_digests: Option<String>,
}

impl Default for StoreSection {
    fn default() -> Self {
        Self {
            backend: StoreBackend::default(),
            url: None,
            schema: default_schema(),
            password_file: None,
            password_env: None,
            tls: StoreTls::default(),
            tls_ca_file: None,
            tls_client_cert_file: None,
            tls_client_key_file: None,
            pool_size: default_pool_size(),
            checkout_timeout_ms: default_5000(),
            io_timeout_ms: default_10000(),
            lock_timeout_ms: default_5000(),
            statement_timeout_ms: default_5000(),
            idle_in_transaction_timeout_ms: default_5000(),
            transaction_timeout_ms: default_10000(),
            max_connection_lifetime_seconds: default_connection_lifetime(),
            replication: None,
            rollback_reference: StoreRollbackReference::default(),
            node_name: None,
            leader_ttl_seconds: default_leader_ttl(),
            leader_renew_ms: default_1000(),
            leader_margin_ms: default_1000(),
            max_clock_skew_ms: default_max_clock_skew(),
            prune_url: None,
            prune_password_file: None,
            prune_password_env: None,
            pod_label: false,
            accept_cluster_digests: None,
        }
    }
}

fn default_schema() -> String {
    "attenuo".into()
}
fn default_pool_size() -> usize {
    16
}
fn default_1000() -> u64 {
    1000
}
fn default_5000() -> u64 {
    5000
}
fn default_10000() -> u64 {
    10_000
}
fn default_connection_lifetime() -> u64 {
    1800
}
fn default_leader_ttl() -> u64 {
    5
}
fn default_max_clock_skew() -> u64 {
    2000
}

impl StoreSection {
    /// Whether the Postgres store is selected.
    pub fn is_postgres(&self) -> bool {
        self.backend == StoreBackend::Postgres
    }

    /// The keys of this section that are set to something other than their default, for the
    /// refusal of Postgres keys with SQLite.
    fn postgres_keys_set(&self) -> Vec<&'static str> {
        let d = Self::default();
        let mut set = Vec::new();
        let mut note = |name: &'static str, differs: bool| {
            if differs {
                set.push(name);
            }
        };
        note("url", self.url.is_some());
        note("schema", self.schema != d.schema);
        note("password_file", self.password_file.is_some());
        note("password_env", self.password_env.is_some());
        note("tls", self.tls != d.tls);
        note("tls_ca_file", self.tls_ca_file.is_some());
        note("tls_client_cert_file", self.tls_client_cert_file.is_some());
        note("tls_client_key_file", self.tls_client_key_file.is_some());
        note("pool_size", self.pool_size != d.pool_size);
        note(
            "checkout_timeout_ms",
            self.checkout_timeout_ms != d.checkout_timeout_ms,
        );
        note("io_timeout_ms", self.io_timeout_ms != d.io_timeout_ms);
        note("lock_timeout_ms", self.lock_timeout_ms != d.lock_timeout_ms);
        note(
            "statement_timeout_ms",
            self.statement_timeout_ms != d.statement_timeout_ms,
        );
        note(
            "idle_in_transaction_timeout_ms",
            self.idle_in_transaction_timeout_ms != d.idle_in_transaction_timeout_ms,
        );
        note(
            "transaction_timeout_ms",
            self.transaction_timeout_ms != d.transaction_timeout_ms,
        );
        note(
            "max_connection_lifetime_seconds",
            self.max_connection_lifetime_seconds != d.max_connection_lifetime_seconds,
        );
        note("replication", self.replication.is_some());
        note(
            "rollback_reference",
            self.rollback_reference != d.rollback_reference,
        );
        note("node_name", self.node_name.is_some());
        note(
            "leader_ttl_seconds",
            self.leader_ttl_seconds != d.leader_ttl_seconds,
        );
        note("leader_renew_ms", self.leader_renew_ms != d.leader_renew_ms);
        note(
            "leader_margin_ms",
            self.leader_margin_ms != d.leader_margin_ms,
        );
        note(
            "max_clock_skew_ms",
            self.max_clock_skew_ms != d.max_clock_skew_ms,
        );
        note("prune_url", self.prune_url.is_some());
        note("prune_password_file", self.prune_password_file.is_some());
        note("prune_password_env", self.prune_password_env.is_some());
        note("pod_label", self.pod_label);
        note(
            "--accept-cluster-digests",
            self.accept_cluster_digests.is_some(),
        );
        set
    }

    /// Check the section against `[audit]`, before anything is opened. With SQLite, every
    /// Postgres key must be left out. With Postgres: the keys that need no database (the URL
    /// is checked by the store when it connects), and the SQLite-only keys of `[audit]` and
    /// `[audit.retention] archive_dir` must be left out.
    ///
    /// # Errors
    ///
    /// The first key that is refused, named, never with its value.
    pub fn check(&self, audit: &AuditSection) -> anyhow::Result<()> {
        if !self.is_postgres() {
            let set = self.postgres_keys_set();
            if !set.is_empty() {
                anyhow::bail!(
                    "[store] {} {} only for backend = \"postgres\"; the store is SQLite \
                     (backend = \"sqlite\", the default)",
                    set.join(", "),
                    if set.len() == 1 { "is" } else { "are" }
                );
            }
            return Ok(());
        }
        // SQLite-only keys of `[audit]`: each changes the SQLite file only, so with Postgres
        // a value other than the default would be silently ignored.
        let d = AuditSection::default();
        let mut sqlite_only = Vec::new();
        if audit.sqlite_path != d.sqlite_path {
            sqlite_only.push("sqlite_path");
        }
        if audit.durability != d.durability {
            sqlite_only.push("durability");
        }
        if audit.wal_checkpoint_seconds != d.wal_checkpoint_seconds {
            sqlite_only.push("wal_checkpoint_seconds");
        }
        if audit.allow_network_filesystem {
            sqlite_only.push("allow_network_filesystem");
        }
        if !sqlite_only.is_empty() {
            anyhow::bail!(
                "[audit] {} {} for the SQLite store only; remove {} with [store] backend = \
                 \"postgres\"",
                sqlite_only.join(", "),
                if sqlite_only.len() == 1 { "is" } else { "are" },
                if sqlite_only.len() == 1 { "it" } else { "them" }
            );
        }
        if audit.retention.archive_dir.is_some() {
            anyhow::bail!(
                "[audit.retention] archive_dir is refused with [store] backend = \"postgres\": \
                 the directory is on one node's disk, and the node that prunes next may be \
                 another one"
            );
        }
        let Some(url) = self.url.as_deref() else {
            anyhow::bail!("[store] url is required with backend = \"postgres\"");
        };
        if url.trim().is_empty() {
            anyhow::bail!("[store] url is empty");
        }
        if self.password_file.is_some() && self.password_env.is_some() {
            anyhow::bail!("[store] password_file and password_env cannot both be set");
        }
        if self
            .password_env
            .as_deref()
            .is_some_and(|v| v.trim().is_empty())
        {
            anyhow::bail!("[store] password_env is empty");
        }
        if !valid_schema(&self.schema) {
            anyhow::bail!(
                "[store] schema must be lower-case letters, digits and `_`, not starting with \
                 a digit, at most 63 bytes"
            );
        }
        match self.tls {
            StoreTls::VerifyFull if self.tls_ca_file.is_none() => anyhow::bail!(
                "[store] tls = \"verify-full\" (the default) needs tls_ca_file; tls = \
                 \"disable\" is allowed only to a Unix socket or a loopback address"
            ),
            StoreTls::Disable
                if self.tls_ca_file.is_some()
                    || self.tls_client_cert_file.is_some()
                    || self.tls_client_key_file.is_some() =>
            {
                anyhow::bail!(
                    "[store] tls = \"disable\" with a tls_* file set: remove the files or use \
                     tls = \"verify-full\""
                )
            }
            _ => {}
        }
        if self.tls_client_cert_file.is_some() != self.tls_client_key_file.is_some() {
            anyhow::bail!(
                "[store] tls_client_cert_file and tls_client_key_file go together: set both or \
                 neither"
            );
        }
        if self.pool_size == 0 || self.pool_size > MAX_POOL_SIZE {
            anyhow::bail!("[store] pool_size must be 1 to {MAX_POOL_SIZE}");
        }
        for (name, ms) in [
            ("checkout_timeout_ms", self.checkout_timeout_ms),
            ("io_timeout_ms", self.io_timeout_ms),
            ("lock_timeout_ms", self.lock_timeout_ms),
            ("statement_timeout_ms", self.statement_timeout_ms),
            (
                "idle_in_transaction_timeout_ms",
                self.idle_in_transaction_timeout_ms,
            ),
            ("transaction_timeout_ms", self.transaction_timeout_ms),
        ] {
            if ms == 0 || ms > MAX_TIMEOUT_MS {
                anyhow::bail!("[store] {name} must be 1 to {MAX_TIMEOUT_MS}");
            }
        }
        if self.max_connection_lifetime_seconds == 0 {
            anyhow::bail!("[store] max_connection_lifetime_seconds must be at least 1");
        }
        if self.replication.is_none() {
            anyhow::bail!(
                "[store] replication is required with backend = \"postgres\": \
                 \"synchronous\", \"storage\" or \"async_accepted\" (see the high availability \
                 guide)"
            );
        }
        let name = self.node_name();
        if name.is_empty() || name.len() > 64 || !name.bytes().all(|b| (0x21..0x7f).contains(&b)) {
            anyhow::bail!(
                "[store] node_name must be 1 to 64 printable ASCII bytes without spaces (the \
                 default is the HOSTNAME environment variable)"
            );
        }
        self.check_leader()?;
        if self.prune_url.is_none()
            && (self.prune_password_file.is_some() || self.prune_password_env.is_some())
        {
            anyhow::bail!("[store] prune_password_file or prune_password_env needs prune_url");
        }
        if self.prune_password_file.is_some() && self.prune_password_env.is_some() {
            anyhow::bail!("[store] prune_password_file and prune_password_env cannot both be set");
        }
        if self.prune_url.is_none() {
            let auto = audit.retention.prune == super::PruneMode::Auto;
            if auto || audit.sink.is_some() {
                anyhow::bail!(
                    "[store] prune_url is required with {}: on Postgres only the prune login \
                     (a member of attenuo_prune) may delete pruned rows and mark an anchor as \
                     shipped",
                    if auto {
                        "[audit.retention] prune = \"auto\""
                    } else {
                        "[audit.sink]"
                    }
                );
            }
        }
        if let Some(d) = &self.accept_cluster_digests {
            if let Err(why) = crate::cluster_status::DigestOverride::parse(d) {
                anyhow::bail!("{why}");
            }
        }
        Ok(())
    }

    /// The leader settings: the TTL within the lease's cap, the margin below it, a renewal
    /// before the self-fence, the clock bound.
    fn check_leader(&self) -> anyhow::Result<()> {
        if self.leader_ttl_seconds == 0 || self.leader_ttl_seconds > MAX_LEADER_TTL_SECONDS {
            anyhow::bail!("[store] leader_ttl_seconds must be 1 to {MAX_LEADER_TTL_SECONDS}");
        }
        let ttl_ms = self.leader_ttl_seconds * 1000;
        // The margin covers the clock drift over a TTL and a scheduling stall (finding E4).
        let min_margin = (ttl_ms / 50).max(100);
        if self.leader_margin_ms < min_margin || self.leader_margin_ms >= ttl_ms {
            anyhow::bail!(
                "[store] leader_margin_ms must be at least {min_margin} (100 ms or a fiftieth \
                 of leader_ttl_seconds, the larger) and less than leader_ttl_seconds"
            );
        }
        if self.leader_renew_ms == 0 || self.leader_renew_ms >= ttl_ms - self.leader_margin_ms {
            anyhow::bail!(
                "[store] leader_renew_ms must be at least 1 and less than leader_ttl_seconds \
                 less leader_margin_ms, so a renewal comes before the self-fence"
            );
        }
        if self.max_clock_skew_ms == 0 || self.max_clock_skew_ms > MAX_LEADER_TTL_SECONDS * 1000 {
            anyhow::bail!("[store] max_clock_skew_ms must be 1 to 60000");
        }
        if self.idle_in_transaction_timeout_ms >= ttl_ms {
            tracing::warn!(
                "[store] idle_in_transaction_timeout_ms is not below leader_ttl_seconds: a \
                 takeover can wait that long for a cut-off leader's transaction"
            );
        }
        Ok(())
    }

    /// `node_name`, or the `HOSTNAME` environment variable, or `attenuo`.
    pub fn node_name(&self) -> String {
        self.node_name
            .clone()
            .or_else(|| std::env::var("HOSTNAME").ok().filter(|h| !h.is_empty()))
            .unwrap_or_else(|| "attenuo".into())
    }

    /// The largest clock gap at which the server starts: [`START_SKEW_FACTOR`] times
    /// `max_clock_skew_ms`.
    pub fn start_skew_bound(&self) -> Duration {
        Duration::from_millis(self.max_clock_skew_ms) * START_SKEW_FACTOR
    }
}

/// Whether `s` is a schema name the store takes (as `attenuo_audit`'s rule).
fn valid_schema(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && !s.as_bytes()[0].is_ascii_digit()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// 64 lower-case hex digits.
#[cfg(feature = "postgres")]
mod postgres {
    use super::*;

    impl StoreSection {
        /// The store's connection settings of the runtime login. Call after
        /// [`check`](StoreSection::check).
        ///
        /// # Errors
        ///
        /// Postgres is not selected, or `url` is not set.
        pub fn postgres_config(&self) -> anyhow::Result<attenuo_audit::PostgresConfig> {
            anyhow::ensure!(self.is_postgres(), "[store] backend is not \"postgres\"");
            let url = self
                .url
                .clone()
                .ok_or_else(|| anyhow::anyhow!("[store] url is required"))?;
            let mut c = attenuo_audit::PostgresConfig::new(url);
            c.password = password(self.password_file.as_ref(), self.password_env.as_ref());
            c.tls = match self.tls {
                StoreTls::Disable => attenuo_audit::TlsSetting::Disable,
                StoreTls::VerifyFull => attenuo_audit::TlsSetting::VerifyFull {
                    ca_file: self.tls_ca_file.clone().unwrap_or_default(),
                    client: self
                        .tls_client_cert_file
                        .clone()
                        .zip(self.tls_client_key_file.clone()),
                },
            };
            c.schema.clone_from(&self.schema);
            c.pool_size = self.pool_size;
            let ms = Duration::from_millis;
            c.checkout_timeout = ms(self.checkout_timeout_ms);
            c.io_timeout = ms(self.io_timeout_ms);
            c.lock_timeout = ms(self.lock_timeout_ms);
            c.statement_timeout = ms(self.statement_timeout_ms);
            c.idle_in_transaction_timeout = ms(self.idle_in_transaction_timeout_ms);
            c.transaction_timeout = ms(self.transaction_timeout_ms);
            c.max_connection_lifetime = Duration::from_secs(self.max_connection_lifetime_seconds);
            c.replication = self.replication.map(|r| match r {
                StoreReplication::Synchronous => attenuo_audit::ReplicationMode::Synchronous,
                StoreReplication::Storage => attenuo_audit::ReplicationMode::Storage,
                StoreReplication::AsyncAccepted => attenuo_audit::ReplicationMode::AsyncAccepted,
            });
            c.rollback_reference = match self.rollback_reference {
                StoreRollbackReference::Required => attenuo_audit::RollbackReference::Required,
                StoreRollbackReference::NoneAttested => {
                    attenuo_audit::RollbackReference::NoneAttested
                }
            };
            Ok(c)
        }

        /// The prune login's settings: the runtime login's, with `prune_url` and its
        /// password; `None` without `prune_url`.
        ///
        /// # Errors
        ///
        /// As [`postgres_config`](StoreSection::postgres_config).
        pub fn prune_config(&self) -> anyhow::Result<Option<attenuo_audit::PostgresConfig>> {
            let Some(url) = &self.prune_url else {
                return Ok(None);
            };
            let mut c = self.postgres_config()?;
            c.url.clone_from(url);
            c.password = password(
                self.prune_password_file.as_ref(),
                self.prune_password_env.as_ref(),
            );
            Ok(Some(c))
        }

        /// The leader lease's settings.
        pub fn leader_config(&self) -> attenuo_audit::LeaderConfig {
            let mut l = attenuo_audit::LeaderConfig::new(self.node_name());
            l.ttl = Duration::from_secs(self.leader_ttl_seconds);
            l.renew_every = Duration::from_millis(self.leader_renew_ms);
            l.margin = Duration::from_millis(self.leader_margin_ms);
            l.max_clock_skew = Duration::from_millis(self.max_clock_skew_ms);
            l
        }
    }

    fn password(file: Option<&PathBuf>, env: Option<&String>) -> attenuo_audit::PasswordSource {
        match (file, env) {
            (Some(f), _) => attenuo_audit::PasswordSource::File(f.clone()),
            (None, Some(v)) => attenuo_audit::PasswordSource::Env(v.clone()),
            (None, None) => attenuo_audit::PasswordSource::None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pg() -> StoreSection {
        StoreSection {
            backend: StoreBackend::Postgres,
            url: Some("postgres://attenuo_runtime_a@db.example/attenuo".into()),
            password_file: Some("/run/secrets/pg".into()),
            tls_ca_file: Some("/etc/attenuo/pg-ca.pem".into()),
            replication: Some(StoreReplication::Synchronous),
            node_name: Some("node-a".into()),
            ..StoreSection::default()
        }
    }

    fn refused(s: &StoreSection, audit: &AuditSection, needle: &str) {
        let e = s.check(audit).expect_err("refused").to_string();
        assert!(e.contains(needle), "{e}");
    }

    #[test]
    fn sqlite_is_the_default_and_takes_no_postgres_key() {
        let d = StoreSection::default();
        assert_eq!(d.backend, StoreBackend::Sqlite);
        d.check(&AuditSection::default()).unwrap();
        let mut s = StoreSection {
            url: Some("postgres://x@localhost/db".into()),
            ..StoreSection::default()
        };
        refused(&s, &AuditSection::default(), "[store] url is only for");
        s.url = None;
        s.pod_label = true;
        refused(&s, &AuditSection::default(), "pod_label");
        s.pod_label = false;
        s.accept_cluster_digests = Some("a".repeat(64));
        refused(&s, &AuditSection::default(), "--accept-cluster-digests");
    }

    #[test]
    fn a_complete_postgres_section_passes() {
        pg().check(&AuditSection::default()).unwrap();
    }

    #[test]
    fn postgres_refuses_the_sqlite_only_keys() {
        let s = pg();
        for (what, audit) in [
            (
                "sqlite_path",
                AuditSection {
                    sqlite_path: "/var/lib/attenuo/a.db".into(),
                    ..AuditSection::default()
                },
            ),
            (
                "durability",
                AuditSection {
                    durability: attenuo_audit::Durability::Full,
                    ..AuditSection::default()
                },
            ),
            (
                "wal_checkpoint_seconds",
                AuditSection {
                    wal_checkpoint_seconds: 7,
                    ..AuditSection::default()
                },
            ),
            (
                "allow_network_filesystem",
                AuditSection {
                    allow_network_filesystem: true,
                    ..AuditSection::default()
                },
            ),
        ] {
            refused(&s, &audit, what);
        }
        let mut audit = AuditSection::default();
        audit.retention.archive_dir = Some("/archive".into());
        refused(&s, &audit, "archive_dir");
    }

    #[test]
    fn postgres_needs_its_required_keys() {
        let a = AuditSection::default();
        let mut s = pg();
        s.url = None;
        refused(&s, &a, "[store] url is required");
        let mut s = pg();
        s.replication = None;
        refused(&s, &a, "[store] replication is required");
        let mut s = pg();
        s.tls_ca_file = None;
        refused(&s, &a, "needs tls_ca_file");
        let mut s = pg();
        s.tls = StoreTls::Disable;
        refused(&s, &a, "tls = \"disable\" with a tls_* file");
        let mut s = pg();
        s.password_env = Some("PGPASSWORD".into());
        refused(&s, &a, "cannot both be set");
        let mut s = pg();
        s.tls_client_cert_file = Some("c.pem".into());
        refused(&s, &a, "go together");
        let mut s = pg();
        s.schema = "Attenuo".into();
        refused(&s, &a, "[store] schema");
        let mut s = pg();
        s.node_name = Some("a b".into());
        refused(&s, &a, "node_name");
    }

    #[test]
    fn postgres_checks_its_numbers() {
        let a = AuditSection::default();
        type Case = (fn(&mut StoreSection), &'static str);
        let cases: Vec<Case> = vec![
            (|s| s.url = Some(" ".into()), "[store] url is empty"),
            (
                |s| s.password_env = Some("P".into()),
                "password_file and password_env cannot both be set",
            ),
            (
                |s| {
                    s.password_file = None;
                    s.password_env = Some(" ".into());
                },
                "[store] password_env is empty",
            ),
            (
                |s| {
                    s.prune_url = Some("postgres://attenuo_pruner@db.example/attenuo".into());
                    s.prune_password_file = Some("/run/secrets/prune".into());
                    s.prune_password_env = Some("P".into());
                },
                "prune_password_file and prune_password_env cannot both be set",
            ),
            (|s| s.pool_size = 0, "pool_size"),
            (|s| s.pool_size = MAX_POOL_SIZE + 1, "pool_size"),
            (|s| s.io_timeout_ms = 0, "io_timeout_ms"),
            (
                |s| s.lock_timeout_ms = MAX_TIMEOUT_MS + 1,
                "lock_timeout_ms",
            ),
            (|s| s.checkout_timeout_ms = 0, "checkout_timeout_ms"),
            (|s| s.statement_timeout_ms = 0, "statement_timeout_ms"),
            (
                |s| s.idle_in_transaction_timeout_ms = 0,
                "idle_in_transaction_timeout_ms",
            ),
            (|s| s.transaction_timeout_ms = 0, "transaction_timeout_ms"),
            (
                |s| s.max_connection_lifetime_seconds = 0,
                "max_connection_lifetime_seconds",
            ),
            (|s| s.leader_ttl_seconds = 0, "leader_ttl_seconds"),
            (|s| s.leader_ttl_seconds = 61, "leader_ttl_seconds"),
            (|s| s.leader_margin_ms = 5000, "leader_margin_ms"),
            (|s| s.leader_margin_ms = 0, "leader_margin_ms"),
            (
                |s| {
                    s.leader_ttl_seconds = 1;
                    s.leader_renew_ms = 200;
                    s.leader_margin_ms = 99;
                },
                "at least 100",
            ),
            (
                |s| {
                    s.leader_ttl_seconds = 60;
                    s.leader_margin_ms = 1199;
                },
                "at least 1200",
            ),
            (|s| s.leader_renew_ms = 4000, "leader_renew_ms"),
            (|s| s.leader_renew_ms = 0, "leader_renew_ms"),
            (|s| s.max_clock_skew_ms = 0, "max_clock_skew_ms"),
            (|s| s.max_clock_skew_ms = 60_001, "max_clock_skew_ms"),
        ];
        for (change, needle) in cases {
            let mut s = pg();
            change(&mut s);
            refused(&s, &a, needle);
        }
        let mut s = pg();
        s.leader_margin_ms = 100;
        s.check(&a).unwrap();
        s.leader_ttl_seconds = 60;
        s.leader_margin_ms = 1200;
        s.check(&a).unwrap();
        let mut s = pg();
        s.leader_renew_ms = 3999;
        s.check(&a).unwrap();
        s.max_clock_skew_ms = 60_000;
        s.check(&a).unwrap();
    }

    #[test]
    fn the_prune_login_is_required_where_a_prune_or_a_sink_needs_it() {
        let mut audit = AuditSection::default();
        audit.retention.prune = super::super::PruneMode::Auto;
        refused(&pg(), &audit, "[store] prune_url is required");
        // A sink alone needs it too: only the prune login records an anchor as shipped.
        let sink = AuditSection {
            sink: Some(super::super::SinkSection::new(super::super::SinkKind::File)),
            ..AuditSection::default()
        };
        refused(
            &pg(),
            &sink,
            "[store] prune_url is required with [audit.sink]",
        );
        let mut s = pg();
        s.prune_url = Some("postgres://attenuo_pruner@db.example/attenuo".into());
        s.prune_password_file = Some("/run/secrets/prune".into());
        audit.retention.keep_seconds = Some(86_400);
        s.check(&AuditSection::default()).unwrap();
        let mut s = pg();
        s.prune_password_env = Some("P".into());
        refused(&s, &AuditSection::default(), "needs prune_url");
    }

    #[test]
    fn the_accepted_digest_names_the_record_it_overrides() {
        let a = AuditSection::default();
        let mut s = pg();
        let hex = "0f".repeat(32);
        for bad in [
            "A".repeat(64) + "@1.1",
            "a".repeat(63) + "@1.1",
            hex.clone(),
            hex.clone() + "@1",
            hex.clone() + "@1.",
            hex.clone() + "@.1",
            hex.clone() + "@1.1.1",
            hex.clone() + "@-1.1",
            hex.clone() + "@+1.1",
            hex.clone() + "@1.99999999999999999999",
        ] {
            s.accept_cluster_digests = Some(bad.clone());
            refused(&s, &a, "--accept-cluster-digests");
        }
        s.accept_cluster_digests = Some(hex.clone() + "@3.12");
        s.check(&a).unwrap();
        let o = crate::cluster_status::DigestOverride::parse(&(hex.clone() + "@3.12")).unwrap();
        assert_eq!((o.epoch, o.seq), (3, 12));
        assert_eq!(o.value(), hex.clone() + "@3.12");
        assert!(o.accepts(&hex, 3, 12));
        assert!(!o.accepts(&hex, 3, 13));
        assert!(!o.accepts(&hex, 4, 12));
        assert!(!o.accepts(&"1f".repeat(32), 3, 12));
    }

    #[test]
    fn the_start_bound_is_five_times_the_skew_bound() {
        let s = pg();
        assert_eq!(s.start_skew_bound(), Duration::from_secs(10));
    }
}

//! What one server has of `[encryption]` (ADR-0040): the start rules it holds its store to, the
//! store it asks them again, and with the section its keys and how the stores get them.

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, TryLockError, Weak};
use std::time::{Duration, Instant};

#[cfg(feature = "postgres")]
use anyhow::Context as _;
use attenuo_audit::record_seal::{ChainKeyRecords, HeaderOnlyCounts};
use attenuo_audit::{AuditError, KeyRowsIn, RunLimitKeys};
use attenuo_kms::vault::VaultCheckError;
use attenuo_kms::{Clock, KeyWrapper, SystemClock};

use super::measure::{KeyMetrics, Measured};
use super::service::{Encryption, Epochs};
use super::start::{self, StoreAnswers};
use crate::routes::shown_entry::KeyReaders;
use crate::Config;
use attenuo_encryption::OpeningWrapper;

/// How long the check of the key at Vault may take at a start.
const CHECK_TIMEOUT: Duration = Duration::from_secs(10);

/// How a start takes `[encryption]`. Every path a config reaches is
/// [`EncryptionStart::Shipped`]; the other exists in the tests only.
#[derive(Clone, Default)]
pub enum EncryptionStart {
    /// A server's start: the section is refused until a release accepts it.
    #[default]
    Shipped,
    /// Tests: the section is accepted, as that release will.
    #[cfg(test)]
    Accepted(TestKeys),
}

/// Tests: what a start takes from the test in place of its own. Nothing else differs from a
/// start of a release that accepts the section.
#[cfg(test)]
#[derive(Clone, Default)]
pub struct TestKeys {
    /// The clock of the key cache and the rings, for the system's.
    pub clock: Option<Arc<dyn Clock>>,
    /// The key service, for the one the section names.
    pub wrapper: Option<Arc<dyn KeyWrapper>>,
}

/// The keys of a server with the section.
struct Keys {
    service: Encryption,
    /// The key as the section names it.
    opening: Arc<OpeningWrapper>,
    /// Counts the calls to the key service.
    kms: Arc<Measured>,
    /// The log's counts of records with their header only, once it is open: for the metrics.
    header_only: Arc<OnceLock<HeaderOnlyCounts>>,
}

/// What a store just opened has for the keys of its server ([`OfServer::give_keys`]).
pub struct KeyStore {
    /// The key rows, in a handle of their own: the log and the leases hold the keys.
    pub rows: Arc<dyn KeyRowsIn>,
    /// The log, for the keys' records.
    pub log: Weak<dyn ChainKeyRecords>,
    /// The log's counts of records with their header only.
    pub header_only: HeaderOnlyCounts,
    /// The epochs this node leads at.
    pub epochs: Epochs,
}

/// A server's part in `[encryption]`, made at its start before the stores open and kept as long
/// as it runs. A server without the section has one too: it is held to rules of its own.
pub struct OfServer {
    /// The store's name for the rules ([`start::check_store`]).
    place: String,
    keys: Option<Keys>,
    /// The places of the reads of the log that ask for keys.
    pub(crate) readers: KeyReaders,
    /// The store whose answers are asked again before each term: set on Postgres only.
    asked_again: OnceLock<Arc<dyn StoreAnswers>>,
    /// Held by the one call that wraps the keys again.
    rewrapping: Mutex<()>,
}

/// Another call wraps the keys again now.
#[derive(Debug)]
pub struct Rewrapping;

impl OfServer {
    /// The part of a server with `config` on the store at `place`: a SQLite database's file
    /// (`database`), or a schema on Postgres. With the section the rules about the config are
    /// asked, the process is marked as one that is not dumped, and the key is opened; no key
    /// service is called.
    ///
    /// # Errors
    ///
    /// `how` does not accept the section; a start rule is broken; the key cannot be opened and
    /// will not be until an operator changes something.
    pub fn at_start(
        config: &Config,
        how: &EncryptionStart,
        place: String,
        database: Option<&Path>,
        node: &str,
    ) -> anyhow::Result<Self> {
        let keys = match &config.encryption {
            None => None,
            Some(section) => {
                #[allow(unused_mut)]
                let (mut clock, mut other): (
                    Arc<dyn Clock>,
                    Option<Arc<dyn KeyWrapper>>,
                ) = (Arc::new(SystemClock), None);
                match how {
                    EncryptionStart::Shipped => section.refuse_at_start()?,
                    #[cfg(test)]
                    EncryptionStart::Accepted(keys) => {
                        clock = keys.clock.clone().unwrap_or(clock);
                        other.clone_from(&keys.wrapper);
                    }
                }
                start::check_config(config, section, database)?;
                start::not_dumpable()?;
                let opening = Arc::new(OpeningWrapper::start(section)?);
                let kms = Arc::new(Measured::new(other.unwrap_or_else(|| opening.clone())));
                Some(Keys {
                    service: Encryption::new(section, kms.clone(), clock, node)?,
                    opening,
                    kms,
                    header_only: Arc::default(),
                })
            }
        };
        Ok(Self {
            place,
            keys,
            readers: KeyReaders::of_server(config.tenancy.as_ref().is_some_and(|t| t.enabled)),
            asked_again: OnceLock::new(),
            rewrapping: Mutex::default(),
        })
    }

    /// The turn to wrap the keys again, one at a time on this server. `None` without the section.
    pub fn rewrap_turn(&self) -> Option<Result<MutexGuard<'_, ()>, Rewrapping>> {
        self.keys.as_ref()?;
        Some(match self.rewrapping.try_lock() {
            Ok(turn) => Ok(turn),
            Err(TryLockError::Poisoned(e)) => Ok(e.into_inner()),
            Err(TryLockError::WouldBlock) => Err(Rewrapping),
        })
    }

    /// The server's keys; `None` without the section.
    pub fn keys(&self) -> Option<&Encryption> {
        self.keys.as_ref().map(|k| &k.service)
    }

    /// Show the keys in `metrics`. Nothing without the section.
    pub fn show_in(&self, metrics: &crate::metrics::Metrics) {
        if let Some(keys) = &self.keys {
            metrics.watch_encryption(KeyMetrics {
                kms: keys.kms.clone(),
                keys: keys.service.downgrade(),
                header_only: keys.header_only.clone(),
            });
        }
    }

    /// Whether the server has the section.
    fn encrypted(&self) -> bool {
        self.keys.is_some()
    }

    /// Hold the store just opened to the start rules, before anything signs, prunes or
    /// delivers.
    ///
    /// # Errors
    ///
    /// As [`start::check_store`].
    pub fn check_store(&self, store: &dyn StoreAnswers) -> anyhow::Result<()> {
        start::check_store(self.encrypted(), &self.place, store)
    }

    /// Ask `store` again before each term this node serves ([`OfServer::check_again`]).
    pub fn ask_again(&self, store: Arc<dyn StoreAnswers>) {
        let _ = self.asked_again.set(store);
    }

    /// The rules about the store, asked again when a standby takes over: another node may have
    /// used the store since this one started, and the command may have run. Nothing on SQLite,
    /// whose one server holds the file. With the section the key is held to the store's then, and
    /// the keys of the run limits are opened.
    ///
    /// # Errors
    ///
    /// As [`OfServer::check_store`] and [`Encryption::check_keys`]; a store fault.
    pub fn check_again(&self) -> anyhow::Result<()> {
        let Some(store) = self.asked_again.get() else {
            return Ok(());
        };
        self.check_store(&**store)?;
        let Some(keys) = self.keys() else {
            return Ok(());
        };
        keys.check_keys()?;
        Ok(keys.open_run_limit_keys()?)
    }

    /// Give the server's keys to a store just opened: they are kept in `store`, `seal` gives the
    /// log their record sealing, and the key at the key service is checked. Before anything of
    /// the log is searched, signed, exported or appended. Nothing without the section.
    ///
    /// # Errors
    ///
    /// The store has its keys already; the key at the key service is not one to use.
    pub fn give_keys(
        &self,
        store: KeyStore,
        seal: impl FnOnce(Arc<Encryption>) -> Result<(), AuditError>,
    ) -> anyhow::Result<()> {
        let Some(keys) = &self.keys else {
            return Ok(());
        };
        let _ = keys.header_only.set(store.header_only);
        keys.service
            .keep_keys_in(store.rows, store.log, store.epochs)?;
        seal(Arc::new(keys.service.clone()))?;
        keys.check_service()
    }

    /// Open the keys of the run limits of each store of the server that has some, `keys`, as this
    /// node may, and watch them from then on ([`Encryption::open_run_limit_keys`]). On Postgres
    /// they are opened at each takeover. Nothing without the section.
    ///
    /// # Errors
    ///
    /// A store fault.
    pub fn watch_run_limits(&self, keys: Vec<RunLimitKeys>) -> Result<(), AuditError> {
        let Some(service) = self.keys() else {
            return Ok(());
        };
        service.watch_run_limits(keys);
        match self.asked_again.get() {
            Some(_) => Ok(()),
            None => service.open_run_limit_keys(),
        }
    }

    /// [`OfServer::give_keys`] for a node on Postgres. The key is held to the store's at each
    /// takeover ([`OfServer::check_again`]), which may read the chain.
    ///
    /// # Errors
    ///
    /// The database cannot be opened again; the key is not one to use.
    #[cfg(feature = "postgres")]
    pub fn give_keys_to_postgres(
        &self,
        audit: &Arc<attenuo_audit::PostgresAudit>,
        config: &attenuo_audit::PostgresConfig,
        fence: &attenuo_audit::postgres::Fence,
    ) -> anyhow::Result<()> {
        if !self.encrypted() {
            return Ok(());
        }
        let mut config = config.clone();
        config.pool_size = config.pool_size.min(KEY_ROWS_POOL);
        let rows = attenuo_audit::PostgresLeaseStore::open_for_key_rows(&config, fence)
            .context("opening the store's key rows")?;
        let store = KeyStore {
            rows: Arc::new(rows),
            log: Arc::downgrade(audit) as _,
            header_only: audit.header_only_counts(),
            epochs: Epochs::of(fence),
        };
        self.give_keys(store, |keys| audit.set_record_sealing(keys))
    }
}

/// The most connections of the handle that reads and writes the key rows.
#[cfg(feature = "postgres")]
const KEY_ROWS_POOL: usize = 2;

impl Keys {
    /// Whether the key at the key service is one to use. A service that cannot say leaves the
    /// server to start: its keys come when it answers.
    fn check_service(&self) -> anyhow::Result<()> {
        match self.opening.check(Instant::now() + CHECK_TIMEOUT) {
            Ok(()) => Ok(()),
            Err(VaultCheckError::Failed(e)) => {
                tracing::warn!(
                    error = %e,
                    "the key of [encryption] could not be checked: the server starts without it"
                );
                Ok(())
            }
            Err(e) => Err(anyhow::Error::new(e).context("[encryption] the key cannot be used")),
        }
    }
}

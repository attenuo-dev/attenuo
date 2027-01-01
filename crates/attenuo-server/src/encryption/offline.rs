//! The key of `[encryption]` and a key ring for an offline command (ADR-0040 section 8, plan PR
//! 7 and 10): what `attenuo store enable-encryption` and `attenuo store rewrap-keys` use with every
//! server stopped. `attenuo store import` asks for the key of the target's servers with [`open_key`]
//! too.
//!
//! A server starts without its key and finds it later. A command does not: [`open_key`] needs
//! the key service to wrap a key and give it back now, and an outage is its error. The first
//! keys of the store are then made by the same [`KeyRing`] a server uses, through an
//! [`OfflineRing`], whose data key is retired when it is dropped: a server seals under one of
//! its own.
//!
//! **Not reachable yet**: the commands answer `not_available` before they come here, in every
//! shipped build.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use attenuo_audit::record_seal::ChainKeyRecords;
use attenuo_audit::{KeyRow, KeyRowPurpose, KeyRowsIn, RunLimitKeysIn};
use attenuo_core::tenant::DEFAULT_TENANT;
use attenuo_core::TenantId;
use attenuo_kms::{KeyCache, KeyPurpose, SystemClock, WrapContext, Wrapped, KEY_LEN};
pub use attenuo_kms::{KeyWrapper, WrapError, WrapErrorKind};
use zeroize::Zeroizing;

use super::chain_keys::ChainKeys;
use super::rewrap::{Bounds, RewrapRun, Run};
use super::ring::{KeyRing, MayWrite, NodeClaim, RingConfig, RingParts};
use super::sealer::RingSealer;
use crate::config::EncryptionSection;
use attenuo_encryption::{build_wrapper, OpeningWrapper};

/// How long one call of the key service may take.
pub(super) const CALL: Duration = Duration::from_secs(10);

/// Which command a ring is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    /// `store enable-encryption`: the store may have no key yet.
    EnableEncryption,
    /// `store rewrap-keys`: a store without keys is an error, and never gets its first ones here.
    RewrapKeys,
}

impl Command {
    /// The node name of the command, in its key rows and their records and in the leader lease.
    pub fn node(self) -> &'static str {
        match self {
            Self::EnableEncryption => "store-enable-encryption",
            Self::RewrapKeys => "store-rewrap-keys",
        }
    }
}

/// The key of `section`, opened, and shown to work: a new key is wrapped, unwrapped and
/// compared. With Vault the Transit key and the token's policy are checked too, as a server does
/// at its start.
///
/// # Errors
///
/// Whatever fails, an outage too. The message names the setting, the file or the key, never a
/// key or a token.
pub fn open_key(section: &EncryptionSection) -> anyhow::Result<Arc<dyn KeyWrapper>> {
    let wrapper = build_wrapper(section)?;
    if section.vault.is_some() {
        let vault = OpeningWrapper::start(section)?;
        vault.check(Instant::now() + CALL)?;
    }
    gives_back(&*wrapper).context("[encryption] the key service does not wrap keys")?;
    Ok(wrapper)
}

/// The version of its key that `wrapper` wraps a new key with now, shown as [`open_key`] does.
///
/// # Errors
///
/// As [`open_key`].
pub fn newest_version(wrapper: &dyn KeyWrapper) -> anyhow::Result<u32> {
    gives_back(wrapper).context("[encryption] the key service does not wrap keys")
}

/// Wrap a new key with `wrapper`, unwrap it and compare the two. Answers the version it was
/// wrapped with.
fn gives_back(wrapper: &dyn KeyWrapper) -> anyhow::Result<u32> {
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut *key)
        .map_err(|_| anyhow::anyhow!("the system random source failed"))?;
    let id = format!("probe-{}", uuid::Uuid::new_v4().simple());
    let ctx = WrapContext::new(DEFAULT_TENANT, &id, KeyPurpose::Dek)?;
    let wrapped = wrapper.wrap(&key, &ctx, Instant::now() + CALL)?;
    let back = wrapper.unwrap(&wrapped, &ctx, Instant::now() + CALL)?;
    anyhow::ensure!(*back == *key, "it gave back another key than it wrapped");
    Ok(wrapped.kek_version())
}

/// Why the key rows of a store are not `wrapper`'s.
#[derive(Debug)]
pub enum RowsNotOpened {
    /// The key service refuses the key of this row: another key wrapped it, or the row was
    /// changed.
    Refused {
        /// The row's id.
        id: String,
        /// The KEK the row names.
        kek_ref: String,
    },
    /// The key service could not be used.
    Unavailable(WrapError),
}

/// Whether `wrapper` unwraps every one of `rows`, key rows of the default tenant.
///
/// # Errors
///
/// The first row it does not.
pub fn opens_rows(wrapper: &dyn KeyWrapper, rows: &[KeyRow]) -> Result<(), RowsNotOpened> {
    for row in rows {
        let refused = || RowsNotOpened::Refused {
            id: row.id.clone(),
            kek_ref: row.kek_ref.clone(),
        };
        let purpose = match row.purpose {
            KeyRowPurpose::Dek => KeyPurpose::Dek,
            KeyRowPurpose::Index => KeyPurpose::Index,
        };
        let ctx = WrapContext::new(DEFAULT_TENANT, &row.id, purpose).map_err(|_| refused())?;
        let wrapped = Wrapped::new(row.kek_version, row.wrapped.clone());
        match wrapper.unwrap(&wrapped, &ctx, Instant::now() + CALL) {
            Ok(key) => drop::<Zeroizing<[u8; KEY_LEN]>>(key),
            Err(e) if e.class().withdraws_keys() => return Err(refused()),
            Err(e) => return Err(RowsNotOpened::Unavailable(e)),
        }
    }
    Ok(())
}

/// The key ring of the default tenant for one run of a command.
pub struct OfflineRing {
    ring: Arc<KeyRing>,
    sealer: Arc<RingSealer>,
    /// The ring's records are read and written through it, and the ring does not hold it.
    log: Arc<dyn ChainKeyRecords>,
}

impl fmt::Debug for OfflineRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OfflineRing")
            .field("ring", &self.ring)
            .finish_non_exhaustive()
    }
}

impl OfflineRing {
    /// A ring for `command` over the key rows of `rows` and the key records of `log`, for the KEK
    /// `wrapper` with the limits of `section`. `epoch` is the one the rows name, and `may_write` says
    /// whether they can be written now ([`RingParts::may_write`]).
    ///
    /// # Errors
    ///
    /// Limits the ring does not take.
    pub fn new(
        command: Command,
        section: &EncryptionSection,
        wrapper: Arc<dyn KeyWrapper>,
        log: Arc<dyn ChainKeyRecords>,
        rows: Arc<dyn KeyRowsIn>,
        epoch: u64,
        may_write: MayWrite,
    ) -> anyhow::Result<Self> {
        let clock = Arc::new(SystemClock);
        let keys = Arc::new(ChainKeys::new(Arc::downgrade(&log)));
        let parts = RingParts {
            store: rows,
            wrapper,
            cache: Arc::new(KeyCache::new(section.cache_config()?, clock.clone())),
            clock,
            chain: keys.clone(),
            node: NodeClaim::for_process(command.node(), epoch)?,
            may_write,
            first_keys: command == Command::EnableEncryption,
            config: RingConfig {
                kms_timeout: CALL,
                ..RingConfig::from_section(section)
            },
        };
        let ring = Arc::new(KeyRing::new(TenantId::default_tenant(), parts)?);
        Ok(Self {
            sealer: Arc::new(RingSealer::new(ring.clone(), keys)),
            ring,
            log,
        })
    }

    /// The default tenant's sealer: its first use makes the index key and the data key, with
    /// their records.
    pub fn sealer(&self) -> &Arc<RingSealer> {
        &self.sealer
    }

    /// One run of a rewrap over the keys of the default tenant ([`super::rewrap`]), to its end.
    /// The record names `by`. `run_limits` is the store that keeps the keys of the run limits.
    pub fn rewrap(&self, run_limits: &dyn RunLimitKeysIn, by: &str) -> RewrapRun {
        Run {
            ring: &self.ring,
            sealer: &*self.sealer,
            log: &*self.log,
            run_limits: Some(run_limits),
            by,
        }
        .run(&Bounds::default())
    }
}

impl Drop for OfflineRing {
    /// The keys go, and the row of the data key it made is retired: no other process can seal
    /// under it.
    fn drop(&mut self) {
        self.ring.forget();
    }
}

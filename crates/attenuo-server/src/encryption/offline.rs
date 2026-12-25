//! The key of `[encryption]` and a key ring for an offline command (ADR-0040 section 8, plan PR
//! 7): what `attenuo store enable-encryption` uses with every server stopped. `attenuo store import`
//! asks for the key of the target's servers with [`open_key`] too.
//!
//! A server starts without its key and finds it later. A command does not: [`open_key`] needs
//! the key service to wrap a key and give it back now, and an outage is its error. The first
//! keys of the store are then made by the same [`KeyRing`] a server uses, through an
//! [`OfflineRing`], whose data key is retired when it is dropped: a server seals under one of
//! its own.
//!
//! **Not reachable yet**: both commands answer `not_available` before they come here, in every
//! shipped build.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use attenuo_audit::record_seal::ChainKeyRecords;
use attenuo_audit::{KeyRow, KeyRowPurpose, KeyRowsIn};
use attenuo_core::tenant::DEFAULT_TENANT;
use attenuo_core::TenantId;
use attenuo_kms::{KeyCache, KeyPurpose, SystemClock, WrapContext, Wrapped, KEY_LEN};
pub use attenuo_kms::{KeyWrapper, WrapError, WrapErrorKind};
use zeroize::Zeroizing;

use super::chain_keys::ChainKeys;
use super::ring::{KeyRing, MayWrite, NodeClaim, RingConfig, RingParts};
use super::sealer::RingSealer;
use crate::config::EncryptionSection;
use attenuo_encryption::{build_wrapper, OpeningWrapper};

/// How long one call of the key service may take.
const CALL: Duration = Duration::from_secs(10);

/// The node name of the command, in its key rows and their records.
pub const NODE: &str = "store-enable-encryption";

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

/// Wrap a new key with `wrapper`, unwrap it and compare the two.
fn gives_back(wrapper: &dyn KeyWrapper) -> anyhow::Result<()> {
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut *key)
        .map_err(|_| anyhow::anyhow!("the system random source failed"))?;
    let id = format!("probe-{}", uuid::Uuid::new_v4().simple());
    let ctx = WrapContext::new(DEFAULT_TENANT, &id, KeyPurpose::Dek)?;
    let wrapped = wrapper.wrap(&key, &ctx, Instant::now() + CALL)?;
    let back = wrapper.unwrap(&wrapped, &ctx, Instant::now() + CALL)?;
    anyhow::ensure!(*back == *key, "it gave back another key than it wrapped");
    Ok(())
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
    _log: Arc<dyn ChainKeyRecords>,
}

impl fmt::Debug for OfflineRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OfflineRing")
            .field("ring", &self.ring)
            .finish_non_exhaustive()
    }
}

impl OfflineRing {
    /// A ring over the key rows of `rows` and the key records of `log`, for the KEK `wrapper`
    /// with the limits of `section`. `epoch` is the one the rows name, and `may_write` says
    /// whether they can be written now ([`RingParts::may_write`]).
    ///
    /// # Errors
    ///
    /// Limits the ring does not take.
    pub fn new(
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
            node: NodeClaim::for_process(NODE, epoch)?,
            may_write,
            first_keys: true,
            config: RingConfig {
                kms_timeout: CALL,
                ..RingConfig::from_section(section)
            },
        };
        let ring = Arc::new(KeyRing::new(TenantId::default_tenant(), parts)?);
        Ok(Self {
            sealer: Arc::new(RingSealer::new(ring.clone(), keys)),
            ring,
            _log: log,
        })
    }

    /// The default tenant's sealer: its first use makes the index key and the data key, with
    /// their records.
    pub fn sealer(&self) -> &Arc<RingSealer> {
        &self.sealer
    }
}

impl Drop for OfflineRing {
    /// The keys go, and the data key's row is retired: no other process can seal under it.
    fn drop(&mut self) {
        self.ring.forget();
    }
}

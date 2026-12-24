//! Issuer keys held by an external key service (ADR-0035, ADR-0041): the part that does not
//! depend on the service (`core`), the check of its keys against `expected_kids` (`pins`), the
//! checks of a config section that every service shares (`limits`), the limit on how often it is
//! asked (`limiter`), the secret that DPoP nonces and subject digests are keyed with
//! (`secret`), when a key's self-test runs (`self_test`), and one module per service ([`vault`],
//! [`gcp_kms`]).

mod core;
mod crc32c;
pub(crate) mod gcp_kms;
pub(crate) mod limiter;
mod limits;
#[cfg(test)]
mod moved_key_tests;
mod pins;
pub(crate) mod secret;
mod self_test;
#[cfg(test)]
pub(crate) mod test_vault;
pub(crate) mod vault;

use std::sync::Arc;

use attenuo_token::{Issuer, IssuerConfig};

pub(crate) use self::core::{Backend, Signer};
use self::limiter::Limiter;
pub(crate) use self::self_test::SelfTest;
use crate::config::{GcpKmsSignerSection, IssuerSection, VaultSignerSection};
use crate::metrics::Metrics;

/// The section of `[issuer]` that names an external signer.
pub(crate) enum ExternalKey {
    /// `[issuer.vault]`.
    Vault(Box<VaultSignerSection>),
    /// `[issuer.gcp_kms]`.
    GcpKms(Box<GcpKmsSignerSection>),
}

impl ExternalKey {
    /// The external signer `issuer` names, if any. That it names one alone is
    /// [`crate::state::check_key_source`]'s business.
    pub(crate) fn of(issuer: &IssuerSection) -> Option<Self> {
        match (&issuer.vault, &issuer.gcp_kms) {
            (Some(vault), _) => Some(Self::Vault(Box::new(vault.clone()))),
            (None, Some(kms)) => Some(Self::GcpKms(Box::new(kms.clone()))),
            (None, None) => None,
        }
    }

    /// The section's name, for messages.
    pub(crate) fn section(&self) -> &'static str {
        match self {
            Self::Vault(_) => vault::SECTION,
            Self::GcpKms(_) => gcp_kms::SECTION,
        }
    }

    /// The section's `max_signatures_per_second`: what the server's [`Limiter`] is set to when
    /// this signer comes into force. `None` for no limit.
    pub(crate) fn max_signatures_per_second(&self) -> Option<u32> {
        match self {
            Self::Vault(vault) => vault.max_signatures_per_second,
            Self::GcpKms(kms) => Some(kms.max_signatures_per_second),
        }
    }

    /// Connect to the signer and make the issuer whose key it holds, self-test included. It
    /// signs for `tenant`, with a share of `limiter`. Blocking.
    ///
    /// # Errors
    ///
    /// When the section is refused, the signer cannot be used, or the self-test fails.
    pub(crate) fn issuer(
        &self,
        config: IssuerConfig,
        tenant: &str,
        limiter: &Arc<Limiter>,
        metrics: &Arc<Metrics>,
    ) -> anyhow::Result<Issuer> {
        match self {
            Self::Vault(vault) => {
                crate::state::external_issuer(config, vault, tenant, limiter, metrics, false)
            }
            Self::GcpKms(kms) => gcp_kms::issuer(config, kms, tenant, limiter, metrics),
        }
    }
}

/// The config section of the external signer named `backend`
/// ([`attenuo_token::Issuer::signer_backend`]), for messages; `[issuer]` for a key that no
/// external signer holds.
fn section_of(backend: Option<&str>) -> &'static str {
    match backend {
        Some(vault::BACKEND) => vault::SECTION,
        Some(gcp_kms::BACKEND) => gcp_kms::SECTION,
        _ => "[issuer]",
    }
}

//! Issuer keys held by an external key service (ADR-0035, ADR-0041): the part that does not
//! depend on the service (`core`), the check of its keys against `expected_kids` (`pins`), the
//! checks of a config section that every service shares (`limits`), the limit on how often it is
//! asked (`limiter`), the secret that DPoP nonces and subject digests are keyed with
//! (`secret`), and one module per service ([`vault`], [`pkcs11`]).

mod core;
pub(crate) mod limiter;
mod limits;
mod pins;
pub(crate) mod pkcs11;
pub(crate) mod secret;
pub(crate) mod vault;

use std::sync::Arc;

use attenuo_token::{Issuer, IssuerConfig};

pub(crate) use self::core::{Backend, Signer};
use crate::config::{IssuerSection, Pkcs11SignerSection, VaultSignerSection};
use crate::metrics::Metrics;

/// The section of `[issuer]` that names an external signer.
pub(crate) enum ExternalKey {
    /// `[issuer.vault]`.
    Vault(Box<VaultSignerSection>),
    /// `[issuer.pkcs11]`.
    Pkcs11(Box<Pkcs11SignerSection>),
}

impl ExternalKey {
    /// The external signer `issuer` names, if any. That it names one alone is
    /// [`crate::state::check_key_source`]'s business.
    pub(crate) fn of(issuer: &IssuerSection) -> Option<Self> {
        match (&issuer.vault, &issuer.pkcs11) {
            (Some(vault), _) => Some(Self::Vault(Box::new(vault.clone()))),
            (None, Some(hsm)) => Some(Self::Pkcs11(Box::new(hsm.clone()))),
            (None, None) => None,
        }
    }

    /// The section's name, for messages.
    pub(crate) fn section(&self) -> &'static str {
        match self {
            Self::Vault(_) => vault::SECTION,
            Self::Pkcs11(_) => pkcs11::SECTION,
        }
    }

    /// Connect to the signer and make the issuer whose key it holds, self-test included.
    /// Blocking.
    ///
    /// # Errors
    ///
    /// When the section is refused, the signer cannot be used, or the self-test fails.
    pub(crate) fn issuer(
        &self,
        config: IssuerConfig,
        metrics: &Arc<Metrics>,
    ) -> anyhow::Result<Issuer> {
        match self {
            Self::Vault(vault) => crate::state::external_issuer(config, vault, metrics),
            Self::Pkcs11(hsm) => pkcs11::issuer(config, hsm, metrics),
        }
    }
}

/// The config section of the external signer named `backend`
/// ([`attenuo_token::Issuer::signer_backend`]), for messages; `[issuer]` for a key that no
/// external signer holds.
fn section_of(backend: Option<&str>) -> &'static str {
    match backend {
        Some(vault::BACKEND) => vault::SECTION,
        Some(pkcs11::BACKEND) => pkcs11::SECTION,
        _ => "[issuer]",
    }
}

//! Issuer keys held by an external key service (ADR-0035, ADR-0041): the part that does not
//! depend on the service (`core`), the check of its keys against `expected_kids` (`pins`), the
//! checks of a config section that every service shares (`limits`), the limit on how often it is
//! asked (`limiter`), the secret that DPoP nonces and subject digests are keyed with
//! (`secret`), when a key's self-test runs (`self_test`), and one module per service ([`vault`],
//! [`gcp_kms`], [`pkcs11`]).

mod core;
mod crc32c;
pub(crate) mod gcp_kms;
pub(crate) mod limiter;
mod limits;
#[cfg(test)]
mod moved_key_tests;
mod pins;
pub(crate) mod pkcs11;
pub(crate) mod secret;
mod self_test;
#[cfg(test)]
pub(crate) mod test_vault;
pub(crate) mod vault;

use std::sync::Arc;

use attenuo_token::{Issuer, IssuerConfig, SignerErrorKind, TokenError};

pub(crate) use self::core::{Backend, Signer};
use self::limiter::Limiter;
pub(crate) use self::limits::{check_kids, MAX_KIDS, MAX_KIDS_OF_TENANTS};
pub(crate) use self::self_test::SelfTest;
use crate::config::{GcpKmsSignerSection, IssuerSection, Pkcs11SignerSection, VaultSignerSection};
use crate::metrics::Metrics;

/// The section of `[issuer]` that names an external signer.
pub(crate) enum ExternalKey {
    /// `[issuer.vault]`.
    Vault(Box<VaultSignerSection>),
    /// `[issuer.gcp_kms]`.
    GcpKms(Box<GcpKmsSignerSection>),
    /// `[issuer.pkcs11]`.
    Pkcs11(Box<Pkcs11SignerSection>),
}

impl ExternalKey {
    /// The external signer `issuer` names, if any. That it names one alone is
    /// [`crate::issuer_load::check_key_source`]'s business.
    pub(crate) fn of(issuer: &IssuerSection) -> Option<Self> {
        match (&issuer.vault, &issuer.gcp_kms, &issuer.pkcs11) {
            (Some(vault), _, _) => Some(Self::Vault(Box::new(vault.clone()))),
            (None, Some(kms), _) => Some(Self::GcpKms(Box::new(kms.clone()))),
            (None, None, Some(hsm)) => Some(Self::Pkcs11(Box::new(hsm.clone()))),
            (None, None, None) => None,
        }
    }

    /// The section's name, for messages.
    pub(crate) fn section(&self) -> &'static str {
        match self {
            Self::Vault(_) => vault::SECTION,
            Self::GcpKms(_) => gcp_kms::SECTION,
            Self::Pkcs11(_) => pkcs11::SECTION,
        }
    }

    /// The section's `max_signatures_per_second`: what the server's [`Limiter`] is set to when
    /// this signer comes into force. `None` for no limit.
    pub(crate) fn max_signatures_per_second(&self) -> Option<u32> {
        match self {
            Self::Vault(vault) => vault.max_signatures_per_second,
            Self::GcpKms(kms) => Some(kms.max_signatures_per_second),
            Self::Pkcs11(hsm) => hsm.max_signatures_per_second,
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
                crate::issuer_load::external_issuer(config, vault, tenant, limiter, metrics, false)
            }
            Self::GcpKms(kms) => gcp_kms::issuer(config, kms, tenant, limiter, metrics),
            Self::Pkcs11(hsm) => pkcs11::issuer(config, hsm, tenant, limiter, metrics),
        }
    }
}

/// `[issuer.gcp_kms]` and `[issuer.pkcs11]` are for a server with one tenant.
///
/// # Errors
///
/// When one of them is set and `tenancy` is on.
pub(crate) fn check_tenancy(issuer: &IssuerSection, tenancy: bool) -> anyhow::Result<()> {
    gcp_kms::check_tenancy(issuer, tenancy)?;
    pkcs11::check_tenancy(issuer, tenancy)
}

/// The config section of the external signer named `backend`
/// ([`attenuo_token::Issuer::signer_backend`]), for messages; `[issuer]` for a key that no
/// external signer holds.
fn section_of(backend: Option<&str>) -> &'static str {
    match backend {
        Some(vault::BACKEND) => vault::SECTION,
        Some(gcp_kms::BACKEND) => gcp_kms::SECTION,
        Some(pkcs11::BACKEND) => pkcs11::SECTION,
        _ => "[issuer]",
    }
}

/// The key service's answer to the read of a key's versions was an error of `kind`. Shown as
/// `shown` alone and with no source, so a start that fails with it prints what it always did.
#[derive(Debug)]
pub(crate) struct KeyNotRead {
    pub(crate) kind: SignerErrorKind,
    pub(crate) shown: String,
}

impl std::fmt::Display for KeyNotRead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.shown)
    }
}

impl std::error::Error for KeyNotRead {}

/// Whether `e`, of a key held by a key service, may pass with nothing changed: the service
/// could not be reached or answered that it cannot serve now, did not answer in time, or
/// limits the rate. False for what it refused (the credential, the key's name), for an answer
/// that is not what was asked for, for a pin or a signature that does not match, and for every
/// other fault of the config or of a file.
///
/// A service that cannot be reached counts as one that may answer later, whatever the cause: a
/// wrong `address`, a certificate that the configured CA does not cover and a redirect look
/// from here as an outage or a standby does.
///
/// Vault's `412` (a node that is not up to date yet), `472` and `473` (a standby that does not
/// serve) count as such a service too ([`SignerErrorKind::Unavailable`]).
pub(crate) fn may_pass(e: &anyhow::Error) -> bool {
    let kind = if let Some(read) = e.downcast_ref::<KeyNotRead>() {
        read.kind
    } else if let Some(TokenError::Signer(signed)) = e.downcast_ref::<TokenError>() {
        signed.kind
    } else {
        return false;
    };
    match kind {
        SignerErrorKind::Unavailable | SignerErrorKind::Timeout | SignerErrorKind::Throttled => {
            true
        }
        SignerErrorKind::Denied
        | SignerErrorKind::BadResponse
        | SignerErrorKind::BadSignature
        | SignerErrorKind::MessageTooLarge => false,
    }
}

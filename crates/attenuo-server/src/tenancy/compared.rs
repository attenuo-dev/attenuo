//! The scan of the tenants directory once the tokens of its operators were compared.
//!
//! A tenant's operator may not have the token of a platform credential (ADR-0039 section 4), nor one
//! of the identity provider's (ADR-0045): that token would give a role in the tenant. So
//! [`merge`](super::merge), the one way to put tenants in force with the operators that were read from
//! a directory, takes a [`Compared`], and [`compare_tokens`] is the one way to get one. A place that
//! forgets the comparison does not compile. The policy reload does not come through here: it reads
//! one tenant again, and only with the `tenant.toml` that is in force, whose operators were compared.

use super::{refuse_platform_tokens, Scan};
use crate::console_scim::{refuse_provider_tokens, ConsoleScim};
use crate::operators::AdminCredentials;

/// A [`Scan`] in which each tenant with such a token is refused.
#[derive(Debug)]
pub(crate) struct Compared(Scan);

/// Refuse, in `scan`, each tenant with an operator that has a token of `platform` or of the identity
/// provider `scim`, the ones in force at the swap that follows. `scim` is `None` without
/// `[admin_ui.scim]`.
pub(crate) fn compare_tokens(
    mut scan: Scan,
    platform: &AdminCredentials,
    scim: Option<&ConsoleScim>,
) -> Compared {
    refuse_platform_tokens(&mut scan, platform);
    refuse_provider_tokens(&mut scan, scim);
    Compared(scan)
}

impl Compared {
    /// The scan, to refuse more tenants in it.
    pub(crate) fn scan_mut(&mut self) -> &mut Scan {
        &mut self.0
    }

    pub(super) fn into_scan(self) -> Scan {
        self.0
    }
}

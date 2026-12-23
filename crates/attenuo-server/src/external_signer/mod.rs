//! Issuer keys held by an external key service (ADR-0035, ADR-0041): the part that does not
//! depend on the service (`core`), the check of its keys against `expected_kids` (`pins`), the
//! limit on how often it is asked (`limiter`), the secret that DPoP nonces and subject digests
//! are keyed with (`secret`), and one module per service ([`vault`]).

mod core;
pub(crate) mod limiter;
mod pins;
pub(crate) mod secret;
pub(crate) mod vault;

use attenuo_token::{SignerErrorKind, TokenError};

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
/// fault of the config or of a file.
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

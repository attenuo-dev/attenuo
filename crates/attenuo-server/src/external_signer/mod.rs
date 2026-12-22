//! Issuer keys held by an external key service (ADR-0035, ADR-0041): the part that does not
//! depend on the service (`core`), the limit on how often it is asked (`limiter`), the secret
//! that DPoP nonces and subject digests are keyed with (`secret`), and one module per service
//! ([`vault`]).

mod core;
pub(crate) mod limiter;
pub(crate) mod secret;
pub(crate) mod vault;

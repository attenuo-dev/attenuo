//! Issuer keys held by an external key service (ADR-0035, ADR-0041): the part that does not
//! depend on the service (`core`) and one module per service ([`vault`]).

mod core;
pub(crate) mod vault;

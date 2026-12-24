//! The fake Vault of the server's tests (`crates/attenuo-server/tests/fake_vault`), for the
//! commands that ask a key service. It finds the TLS helpers of those tests in `common`.

#[allow(dead_code)]
#[path = "../../../attenuo-server/tests/common/tls.rs"]
mod tls;

mod common {
    pub(super) use super::tls;
}

#[path = "../../../attenuo-server/tests/fake_vault/mod.rs"]
mod server;

pub use server::{wrap, FakeVault, Mode};

//! HashiCorp Vault's Transit secrets engine: the HTTP client every use of it shares
//! ([`VaultClient`]), and the `vault` key wrapper ([`VaultWrapper`]).

mod client;
mod wrapper;

pub use client::{
    check_address, check_key, check_mount, check_namespace, check_token, strip_one_newline, Answer,
    ClientError, ClientErrorKind, TokenInUse, TokenReader, TokenRefresh, VaultClient,
    VaultClientConfig, VaultConfigError, MAX_TOKEN_BYTES,
};
pub use wrapper::{VaultCheckError, VaultConnection, VaultKeyState, VaultSettings, VaultWrapper};

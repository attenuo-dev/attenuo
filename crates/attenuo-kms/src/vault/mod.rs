//! HashiCorp Vault's Transit secrets engine: the HTTP client every use of it shares.

mod client;

pub use client::{
    check_address, check_key, check_mount, check_namespace, check_token, strip_one_newline, Answer,
    ClientError, ClientErrorKind, TokenReader, TokenRefresh, VaultClient, VaultClientConfig,
    VaultConfigError, MAX_TOKEN_BYTES,
};

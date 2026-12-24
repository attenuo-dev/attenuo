//! What the sections of external signers (`[issuer.gcp_kms]`, `[issuer.pkcs11]`) share
//! (ADR-0041).

use serde::{Deserialize, Serialize};

/// `token_signing` of `[issuer.gcp_kms]` and `[issuer.pkcs11]`: what signs the tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenSigning {
    /// `"direct"`: the key service or the HSM signs every token.
    Direct,
    /// `"delegated"`: the key service or the HSM certifies short-lived keys that sign the
    /// tokens. Refused at start: not built yet.
    Delegated,
}

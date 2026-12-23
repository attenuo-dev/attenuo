//! `[issuer.pkcs11]`: the issuer key in a hardware security module, reached through PKCS#11
//! (ADR-0041, `crate::external_signer::pkcs11`).

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// `[issuer.pkcs11]`: sign with an Ed25519 key that an HSM holds, through the vendor's PKCS#11
/// module. Needs a Linux server built with the `pkcs11` feature; a server built without it
/// refuses the section at start. Holds no secret: the PIN is read from the file `pin_path`
/// names.
///
/// The section is parsed by every build, so that its refusal can say what to do. What the
/// types here do not check is checked at start and at a keys reload.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pkcs11SignerSection {
    /// The vendor's PKCS#11 module, a shared library, as an absolute path. It is code that
    /// runs inside the server.
    pub module_path: PathBuf,
    /// The SHA-256 of the module's file, as 64 lower-case hex digits. A file with another
    /// digest is not loaded.
    pub module_sha256: String,
    /// The label of the token that holds the key (`CKA_LABEL` of `C_InitToken`). Exactly one
    /// token must match; no slot is ever picked by its place in the list.
    pub slot_label: String,
    /// The serial number of that token too, for a site whose tokens share a label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_serial: Option<String>,
    /// The private key's `CKA_LABEL`. Set this, `key_id`, or both; exactly one private key
    /// must match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_label: Option<String>,
    /// The private key's `CKA_ID`, in hex (`01`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    /// The PKCS#11 mechanism that makes a pure Ed25519 signature on this HSM. Required, and
    /// never guessed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mechanism: Option<Pkcs11Mechanism>,
    /// What signs the tokens. Required, so that a default can be chosen later without changing
    /// what an existing file means.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_signing: Option<TokenSigning>,
    /// The file that holds the PIN of the token's user (`CKU_USER`), under the rules of a
    /// private key file. Read at start and at a keys reload, and again when the HSM refuses
    /// the PIN.
    pub pin_path: PathBuf,
    /// The `kid` of the key, and of nothing the operator does not know: the HSM's key must be
    /// listed, or the start and the reload are refused. Required and not empty. The module is
    /// not trusted to say which key is the issuer's.
    pub expected_kids: Vec<String>,
    /// How long one signature may take, in milliseconds (default 1000), the wait for a session
    /// included. Opening a session is not part of it, and has 5 s.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// How many times one signature is asked for when the HSM cannot be reached or does not
    /// answer in time (default 2: one retry). A session that was lost costs an attempt.
    #[serde(default = "default_max_attempts")]
    pub max_attempts: u32,
    /// How many signatures this server asks the HSM for each second, retries included (at
    /// least 5). A fifth of it, at least 2, is kept for the audit log. Unset (the default): no
    /// limit. The test signatures of the server itself are not counted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_signatures_per_second: Option<u32>,
    /// How many sessions sign at the same time (default 4, at most 32). With two or more, tokens
    /// use all but one, which is kept for the audit log. While sessions are replaced the HSM
    /// sees up to two more.
    #[serde(default = "default_max_sessions")]
    pub max_sessions: u32,
    /// The longest message the HSM signs, in bytes, when it has such a limit (at least 1024).
    /// A longer one is refused without asking. Unset (the default): no limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_message_bytes: Option<u64>,
}

impl std::fmt::Debug for Pkcs11SignerSection {
    /// Written out by hand, so that a field added later is shown only when someone decided
    /// that it holds no secret. The PIN is not in the section: only its file's name is.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pkcs11SignerSection")
            .field("module_path", &self.module_path)
            .field("module_sha256", &self.module_sha256)
            .field("slot_label", &self.slot_label)
            .field("slot_serial", &self.slot_serial)
            .field("key_label", &self.key_label)
            .field("key_id", &self.key_id)
            .field("mechanism", &self.mechanism)
            .field("token_signing", &self.token_signing)
            .field("pin_path", &self.pin_path)
            .field("expected_kids", &self.expected_kids)
            .field("timeout_ms", &self.timeout_ms)
            .field("max_attempts", &self.max_attempts)
            .field("max_signatures_per_second", &self.max_signatures_per_second)
            .field("max_sessions", &self.max_sessions)
            .field("max_message_bytes", &self.max_message_bytes)
            .finish()
    }
}

/// `[issuer.pkcs11] mechanism`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Pkcs11Mechanism {
    /// `"eddsa"`: `CKM_EDDSA` of PKCS#11 3.0 without parameters, which is pure Ed25519.
    #[serde(rename = "eddsa")]
    Eddsa,
    /// `"cloudhsm_eddsa"`: AWS CloudHSM's own mechanism. Refused at start: not supported yet.
    #[serde(rename = "cloudhsm_eddsa")]
    CloudHsmEddsa,
}

/// `[issuer.pkcs11] token_signing`: what signs the tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenSigning {
    /// `"direct"`: the HSM signs every token.
    Direct,
    /// `"delegated"`: the HSM certifies short-lived keys that sign the tokens. Refused at
    /// start: not built yet.
    Delegated,
}

fn default_timeout_ms() -> u64 {
    1000
}
fn default_max_attempts() -> u32 {
    2
}
fn default_max_sessions() -> u32 {
    4
}

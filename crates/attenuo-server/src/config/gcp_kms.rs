//! `[issuer.gcp_kms]`: the issuer key in Google Cloud KMS (ADR-0041,
//! `crate::external_signer::gcp_kms`).

use serde::{Deserialize, Serialize};

use super::token_signing::{TokenSigning, TokenSigningKeys};

/// `[issuer.gcp_kms]`: sign with an Ed25519 key version (`EC_SIGN_ED25519`) that Google Cloud
/// KMS holds. Holds no secret: the access token comes from the metadata server.
///
/// What the types here do not check is checked at start and at a keys reload.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GcpKmsSignerSection {
    /// The key: `projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>`.
    pub key: String,
    /// The number of the version that signs. There is no "latest": which version signs is a
    /// choice someone wrote down.
    pub key_version: u64,
    /// Other versions of the key whose signatures stay trusted, or are trusted ahead of their
    /// use: their public keys are read and published, and they never sign. Google gives the
    /// public key of an enabled version only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verify_versions: Vec<u64>,
    /// The `kid` of `key_version` and of each of `verify_versions`. A version whose `kid` is
    /// not here refuses the start and the reload. Required and not empty. Google is not trusted
    /// to say which keys are the issuer's.
    pub expected_kids: Vec<String>,
    /// Who signs the tokens: Google at each token (`"direct"`), or a short-lived key in memory
    /// that the key at Google certifies (`"delegated"`, which no section takes yet). Required,
    /// so that a default can be chosen later without changing what an existing file means.
    pub token_signing: TokenSigning,
    /// With `token_signing = "delegated"`: how long one such key signs (600 to 86,400,
    /// default 3,600).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegated_key_lifetime_seconds: Option<u64>,
    /// With `token_signing = "delegated"`: how long the next key is in the JWKS before it signs
    /// (60 to half of the lifetime, default 300).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_publish_ahead_seconds: Option<u64>,
    /// How many signatures this server asks Google for each second, retries included (at least
    /// 5). A fifth of it, at least 2, is kept for the audit log. Required: the project's quota
    /// is shared with everything else that uses it.
    pub max_signatures_per_second: u32,
    /// Where the access token comes from. Required: nothing is guessed from the environment.
    pub credentials: GcpCredentials,
    /// The protection level the key versions must have. Unset (the default): whatever Google
    /// says is logged and accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protection_level: Option<GcpProtectionLevel>,
    /// The API's base URL (default `https://cloudkms.googleapis.com`): `https://` to a host
    /// under `googleapis.com`, or a loopback address written as an address. The access token is
    /// sent there.
    #[serde(default = "default_endpoint")]
    pub endpoint: String,
    /// How long one request to Google may take, in milliseconds (default 1000).
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// How many times one signature is asked for when Google cannot be reached, times out,
    /// answers `5xx`, or its answer was damaged on its way (default 2: one retry).
    #[serde(default = "default_max_attempts")]
    pub max_attempts: u32,
}

impl std::fmt::Debug for GcpKmsSignerSection {
    /// Written out by hand, so that a field added later is shown only when someone decided
    /// that it holds no secret.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GcpKmsSignerSection")
            .field("key", &self.key)
            .field("key_version", &self.key_version)
            .field("verify_versions", &self.verify_versions)
            .field("expected_kids", &self.expected_kids)
            .field("token_signing", &self.token_signing)
            .field(
                "delegated_key_lifetime_seconds",
                &self.delegated_key_lifetime_seconds,
            )
            .field(
                "jwks_publish_ahead_seconds",
                &self.jwks_publish_ahead_seconds,
            )
            .field("max_signatures_per_second", &self.max_signatures_per_second)
            .field("credentials", &self.credentials)
            .field("protection_level", &self.protection_level)
            .field("endpoint", &self.endpoint)
            .field("timeout_ms", &self.timeout_ms)
            .field("max_attempts", &self.max_attempts)
            .finish()
    }
}

impl GcpKmsSignerSection {
    /// The keys that say who signs the tokens, for the check every key service section has in
    /// common ([`TokenSigningKeys::check`]).
    pub fn token_signing_keys(&self) -> TokenSigningKeys {
        TokenSigningKeys {
            token_signing: Some(self.token_signing),
            delegated_key_lifetime_seconds: self.delegated_key_lifetime_seconds,
            jwks_publish_ahead_seconds: self.jwks_publish_ahead_seconds,
        }
    }
}

/// `[issuer.gcp_kms] credentials`: where the access token comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GcpCredentials {
    /// `"metadata"`: the service account the workload runs as, from the metadata server of a
    /// Compute Engine host, a GKE pod or a Cloud Run instance.
    Metadata,
}

/// `[issuer.gcp_kms] protection_level`, as Google names them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GcpProtectionLevel {
    /// The key is held and used in software. The only level Google has for Ed25519.
    Software,
    /// In a hardware security module.
    Hsm,
    /// In an external key manager.
    External,
    /// In an external key manager reached over a VPC.
    ExternalVpc,
    /// In a hardware security module with one tenant.
    HsmSingleTenant,
}

impl GcpProtectionLevel {
    /// As the config and Google's answers write it (`SOFTWARE`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Software => "SOFTWARE",
            Self::Hsm => "HSM",
            Self::External => "EXTERNAL",
            Self::ExternalVpc => "EXTERNAL_VPC",
            Self::HsmSingleTenant => "HSM_SINGLE_TENANT",
        }
    }
}

fn default_endpoint() -> String {
    "https://cloudkms.googleapis.com".into()
}
fn default_timeout_ms() -> u64 {
    1000
}
fn default_max_attempts() -> u32 {
    2
}

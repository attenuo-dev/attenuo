//! `[encryption]`: stored content sealed under keys the customer holds (ADR-0040, plan PR 4).
//!
//! **Refused at start.** The section is parsed and checked here so that later steps and the
//! tests share one definition, but a server with an `[encryption]` section in its config does
//! not start ([`EncryptionSection::refuse_at_start`]) until plan PR 7 turns it on: nothing half
//! built is reachable from a config. Without the section nothing changes, and the section is
//! never serialized, so the section digests of a config without it are as before.
//! `[tenancy.encryption]` (per-tenant keys, plan PR 11) is not a key yet: `[tenancy]` refuses
//! it as unknown.
//!
//! The keys follow ADR-0040 section 5. The cache times are the bounds of
//! `attenuo_kms::KeyCache` and are checked by it; `dek_max_age_seconds` and
//! `index_key_max_age_seconds` are the key ring's (`crate::encryption::ring`).

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// The fewest `max_cached_keys`: the key ring's own three keys and those of a page that asks for
/// the fewest ([`MAX_UNWRAPS_PER_REQUEST_RANGE`]).
pub const MIN_CACHED_KEYS: usize = OWN_KEYS + MAX_UNWRAPS_PER_REQUEST_RANGE.0;
/// The keys the key ring keeps for itself: the data key it seals with, its spare and the index
/// key.
const OWN_KEYS: usize = crate::encryption::ring::RESERVED_KEYS;
/// The default `dek_max_age_seconds`: one day.
pub const DEFAULT_DEK_MAX_AGE_SECONDS: u64 = 86_400;
/// The shortest and longest `dek_max_age_seconds`: one hour to seven days.
pub const DEK_MAX_AGE_RANGE: (u64, u64) = (3_600, 604_800);
/// The default `index_key_max_age_seconds`: thirty days.
pub const DEFAULT_INDEX_KEY_MAX_AGE_SECONDS: u64 = 2_592_000;
/// The shortest and longest `index_key_max_age_seconds`: one day to one year.
pub const INDEX_KEY_MAX_AGE_RANGE: (u64, u64) = (86_400, 31_536_000);

/// The default `max_unwraps_per_request`.
pub const DEFAULT_MAX_UNWRAPS_PER_REQUEST: usize = 64;
/// The least and the most `max_unwraps_per_request`. One entry can cost five calls: two for its
/// data key and its index key, and three that find out what a refusal of one of them means. No
/// page has more than a thousand entries.
pub const MAX_UNWRAPS_PER_REQUEST_RANGE: (usize, usize) = (5, 1000);

/// Where the key encryption key (KEK) is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EncryptionBackend {
    /// A local key file (`key_path`): 32 random bytes in base64 (ADR-0040 section 5).
    File,
    /// A Vault Transit key (`[encryption.vault]`, plan PR 9).
    Vault,
}

/// `[encryption]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptionSection {
    /// Where the KEK is: `file` or `vault`. Required.
    pub backend: EncryptionBackend,
    /// The key file (`backend = "file"`): owned by the server's account and open to nobody
    /// else (mode `0600` or `0400`), or owned by root and at most readable by its group.
    /// Replace it with a rename, never by writing it in place. Required with `file`, refused
    /// with `vault`.
    #[serde(default)]
    pub key_path: Option<PathBuf>,
    /// How long an unwrapped key is used without asking the KEK again. Default 300; 30 to
    /// 3600.
    #[serde(default = "default_cache_seconds")]
    pub cache_seconds: u64,
    /// How long a key is kept while the KEK cannot be reached or refuses attenuo's own
    /// credential, after the last good call: the longest time from a withdrawal to the last
    /// read. Default 900; 30 to 3600, and at least `cache_seconds`.
    #[serde(default = "default_max_unavailable_seconds")]
    pub max_unavailable_seconds: u64,
    /// The most unwrapped keys kept per tenant. Default 1024; at least [`MIN_CACHED_KEYS`].
    #[serde(default = "default_max_cached_keys")]
    pub max_cached_keys: usize,
    /// How long one data key (DEK) seals before the next one is used. Default 86400; 3600 to
    /// 604800.
    #[serde(default = "default_dek_max_age_seconds")]
    pub dek_max_age_seconds: u64,
    /// How long one index key makes tags before the next one is made. Default 2592000;
    /// 86400 to 31536000.
    #[serde(default = "default_index_key_max_age_seconds")]
    pub index_key_max_age_seconds: u64,
    /// The most calls to the KEK that one page of `GET /admin/audit` makes for the keys of its
    /// sealed entries: the entries under keys it did not ask for are shown as `not_asked`.
    /// Default 64; 5 to 1000, and at most `max_cached_keys` less three: the key ring's own keys
    /// stay in memory while pages are read, and the keys of one page fit beside them.
    #[serde(default = "default_max_unwraps_per_request")]
    pub max_unwraps_per_request: usize,
    /// `[encryption.vault]`: the Transit key (`backend = "vault"`). Required with `vault`,
    /// refused with `file`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<EncryptionVaultSection>,
}

/// `[encryption.vault]`: a Vault Transit key of type `aes256-gcm96` that wraps the keys
/// (plan PR 9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptionVaultSection {
    /// The Vault address (`https://...`).
    pub address: String,
    /// The Transit mount. Default `transit`.
    #[serde(default = "default_mount")]
    pub mount: String,
    /// The Transit key's name.
    pub key: String,
    /// A file that holds the Vault token.
    pub token_path: PathBuf,
    /// The CA certificate (PEM) that Vault's certificate is checked against, when it is not a
    /// public one.
    #[serde(default)]
    pub ca_pem_path: Option<PathBuf>,
}

fn default_cache_seconds() -> u64 {
    300
}

fn default_max_unavailable_seconds() -> u64 {
    900
}

fn default_max_cached_keys() -> usize {
    1024
}

fn default_dek_max_age_seconds() -> u64 {
    DEFAULT_DEK_MAX_AGE_SECONDS
}

fn default_index_key_max_age_seconds() -> u64 {
    DEFAULT_INDEX_KEY_MAX_AGE_SECONDS
}

fn default_max_unwraps_per_request() -> usize {
    DEFAULT_MAX_UNWRAPS_PER_REQUEST
}

fn default_mount() -> String {
    "transit".into()
}

impl EncryptionSection {
    /// The start-up check: the section is refused, whatever it holds, until plan PR 7
    /// accepts it.
    ///
    /// # Errors
    ///
    /// Always.
    pub fn refuse_at_start(&self) -> anyhow::Result<()> {
        anyhow::bail!(
            "[encryption] is not accepted yet: sealing stored data under a key you hold is being \
             built (ADR-0040) and a server cannot run with it until a later release turns it \
             on. Remove the section"
        )
    }

    /// The checks of the section's values, for the test-only use until plan PR 7: the cache
    /// bounds (as `attenuo_kms::CacheConfig` takes them, and `max_cached_keys` at least
    /// [`MIN_CACHED_KEYS`]), the two key ages, `max_unwraps_per_request`, which has to leave room
    /// in the cache for the key ring's own keys, and exactly the backend's own keys (`key_path`
    /// with `file`, `[encryption.vault]` with `vault`).
    ///
    /// # Errors
    ///
    /// The first rule broken; the message names the key.
    pub fn check(&self) -> anyhow::Result<()> {
        if self.max_cached_keys < MIN_CACHED_KEYS {
            anyhow::bail!(
                "[encryption] max_cached_keys must be at least {MIN_CACHED_KEYS}: the key ring \
                 keeps three keys of its own (the data key it seals with, its spare and the \
                 index key) beside those a page of the audit log may ask for \
                 (max_unwraps_per_request, at least 5)"
            );
        }
        self.cache_config()?;
        let (lo, hi) = DEK_MAX_AGE_RANGE;
        if !(lo..=hi).contains(&self.dek_max_age_seconds) {
            anyhow::bail!("[encryption] dek_max_age_seconds must be from {lo} to {hi}");
        }
        let (lo, hi) = INDEX_KEY_MAX_AGE_RANGE;
        if !(lo..=hi).contains(&self.index_key_max_age_seconds) {
            anyhow::bail!("[encryption] index_key_max_age_seconds must be from {lo} to {hi}");
        }
        let (lo, hi) = MAX_UNWRAPS_PER_REQUEST_RANGE;
        if !(lo..=hi).contains(&self.max_unwraps_per_request) {
            anyhow::bail!("[encryption] max_unwraps_per_request must be from {lo} to {hi}");
        }
        let room = self.max_cached_keys - OWN_KEYS;
        if self.max_unwraps_per_request > room {
            anyhow::bail!(
                "[encryption] max_unwraps_per_request must be at most {room} with max_cached_keys \
                 = {}: the three keys the server seals with stay in memory, and those of one page of \
                 the audit log have to fit beside them",
                self.max_cached_keys
            );
        }
        match self.backend {
            EncryptionBackend::File => {
                if self.key_path.is_none() {
                    anyhow::bail!("[encryption] key_path is required with backend = \"file\"");
                }
                if self.vault.is_some() {
                    anyhow::bail!(
                        "[encryption.vault] is for backend = \"vault\"; remove it with \"file\""
                    );
                }
            }
            EncryptionBackend::Vault => {
                if self.key_path.is_some() {
                    anyhow::bail!(
                        "[encryption] key_path is for backend = \"file\"; remove it with \"vault\""
                    );
                }
                let Some(v) = &self.vault else {
                    anyhow::bail!("[encryption.vault] is required with backend = \"vault\"");
                };
                if !v.address.starts_with("https://") {
                    anyhow::bail!("[encryption.vault] address must be an https:// URL");
                }
                let name_ok = |s: &str| {
                    !s.is_empty()
                        && s.len() <= 128
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                };
                if !name_ok(&v.mount) {
                    anyhow::bail!("[encryption.vault] mount is not a Transit mount name");
                }
                if !name_ok(&v.key) {
                    anyhow::bail!("[encryption.vault] key is not a Transit key name");
                }
            }
        }
        Ok(())
    }

    /// The key cache's bounds from `cache_seconds`, `max_unavailable_seconds` and
    /// `max_cached_keys`.
    ///
    /// # Errors
    ///
    /// When `attenuo_kms::CacheConfig` refuses them; the message names the keys.
    pub fn cache_config(&self) -> anyhow::Result<attenuo_kms::CacheConfig> {
        attenuo_kms::CacheConfig::new(
            self.cache_seconds,
            self.max_unavailable_seconds,
            self.max_cached_keys,
        )
        .map_err(|e| anyhow::anyhow!("[encryption] {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file_section() -> EncryptionSection {
        toml::from_str("backend = \"file\"\nkey_path = \"/etc/attenuo/kek/kek.b64\"\n").unwrap()
    }

    #[test]
    fn the_defaults_are_the_adrs() {
        let s = file_section();
        assert_eq!(s.cache_seconds, 300);
        assert_eq!(s.max_unavailable_seconds, 900);
        assert_eq!(s.max_cached_keys, 1024);
        assert_eq!(s.dek_max_age_seconds, 86_400);
        assert_eq!(s.index_key_max_age_seconds, 2_592_000);
        assert_eq!(s.max_unwraps_per_request, 64);
        s.check().unwrap();
    }

    /// Any `[encryption]` section stops a real start, a valid one too.
    #[test]
    fn the_section_is_refused_at_start() {
        let e = file_section().refuse_at_start().unwrap_err().to_string();
        assert!(e.contains("[encryption] is not accepted yet"), "{e}");
    }

    #[test]
    fn each_rule_names_its_key() {
        let cases: Vec<(&str, &str)> = vec![
            ("backend = \"file\"", "key_path is required"),
            (
                "backend = \"file\"\nkey_path = \"/k\"\ncache_seconds = 10",
                "cache_seconds",
            ),
            (
                "backend = \"file\"\nkey_path = \"/k\"\ncache_seconds = 600\n\
                 max_unavailable_seconds = 300",
                "max_unavailable_seconds",
            ),
            (
                "backend = \"file\"\nkey_path = \"/k\"\nmax_cached_keys = 0",
                "max_cached_keys must be at least 8",
            ),
            (
                "backend = \"file\"\nkey_path = \"/k\"\nmax_cached_keys = 7\n\
                 max_unwraps_per_request = 5",
                "max_cached_keys must be at least 8",
            ),
            (
                "backend = \"file\"\nkey_path = \"/k\"\nmax_cached_keys = 66",
                "max_unwraps_per_request must be at most 63 with max_cached_keys = 66",
            ),
            (
                "backend = \"file\"\nkey_path = \"/k\"\ndek_max_age_seconds = 60",
                "dek_max_age_seconds",
            ),
            (
                "backend = \"file\"\nkey_path = \"/k\"\nindex_key_max_age_seconds = 60",
                "index_key_max_age_seconds",
            ),
            (
                "backend = \"file\"\nkey_path = \"/k\"\nmax_unwraps_per_request = 4",
                "max_unwraps_per_request must be from 5 to 1000",
            ),
            (
                "backend = \"file\"\nkey_path = \"/k\"\nmax_unwraps_per_request = 1001",
                "max_unwraps_per_request must be from 5 to 1000",
            ),
            ("backend = \"vault\"", "[encryption.vault] is required"),
            (
                "backend = \"vault\"\nkey_path = \"/k\"",
                "key_path is for backend",
            ),
            (
                "backend = \"vault\"\n[vault]\naddress = \"http://v\"\nkey = \"k\"\n\
                 token_path = \"/t\"",
                "https://",
            ),
            (
                "backend = \"file\"\nkey_path = \"/k\"\n[vault]\naddress = \"https://v\"\n\
                 key = \"k\"\ntoken_path = \"/t\"",
                "[encryption.vault] is for backend",
            ),
        ];
        for (text, want) in cases {
            let s: EncryptionSection = toml::from_str(text).unwrap();
            let e = s.check().unwrap_err().to_string();
            assert!(e.contains(want), "{text}: {e}");
        }
        let vault: EncryptionSection = toml::from_str(
            "backend = \"vault\"\n[vault]\naddress = \"https://vault.internal.example:8200\"\n\
             key = \"attenuo-kek\"\ntoken_path = \"/vault/secrets/token\"",
        )
        .unwrap();
        vault.check().unwrap();
        assert_eq!(vault.vault.unwrap().mount, "transit");
        let at_the_bound: EncryptionSection = toml::from_str(
            "backend = \"file\"\nkey_path = \"/k\"\nmax_cached_keys = 8\n\
             max_unwraps_per_request = 5",
        )
        .unwrap();
        at_the_bound.check().unwrap();
        for bound in [5, 1000] {
            let s: EncryptionSection = toml::from_str(&format!(
                "backend = \"file\"\nkey_path = \"/k\"\nmax_unwraps_per_request = {bound}"
            ))
            .unwrap();
            s.check().unwrap();
        }
        assert_eq!(
            crate::encryption::ring::RingConfig::from_section(&at_the_bound).max_opened_keys,
            5
        );
    }

    #[test]
    fn unknown_keys_and_backends_are_refused() {
        assert!(toml::from_str::<EncryptionSection>("backend = \"aws-kms\"").is_err());
        assert!(toml::from_str::<EncryptionSection>(
            "backend = \"file\"\nkey_path = \"/k\"\nkey = \"x\""
        )
        .is_err());
        assert!(toml::from_str::<EncryptionSection>("key_path = \"/k\"").is_err());
    }
}

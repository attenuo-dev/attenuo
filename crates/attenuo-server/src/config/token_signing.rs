//! `token_signing` and the two keys that go with it, the same in every section that names a
//! key service for the issuer key (ADR-0041 section 2): who signs the tokens, the key service
//! at each token (`"direct"`) or a short-lived key in memory that it certifies
//! (`"delegated"`).
//!
//! The keys are read by each section's own struct, since a section refuses keys it does not
//! know, and checked here for all of them ([`TokenSigningKeys::check`]). **No section takes
//! `"delegated"` yet** ([`ACCEPTED_BY`]). While such keys sign, the public key that verifies the
//! audit log is published nowhere, and PR 4 of the KMS plan (`docs/design/kms-signer-plan.md`)
//! publishes it. The first section to take it is then `[issuer.gcp_kms]`.

use serde::{Deserialize, Serialize};
use time::Duration;

/// The shortest and longest `delegated_key_lifetime_seconds`: ten minutes to a day.
pub const DELEGATED_KEY_LIFETIME_RANGE: (u64, u64) = (600, 86_400);
/// The default `delegated_key_lifetime_seconds`.
pub const DEFAULT_DELEGATED_KEY_LIFETIME: u64 = 3_600;
/// The shortest `jwks_publish_ahead_seconds`. The longest is half of the key's lifetime.
pub const MIN_PUBLISH_AHEAD: u64 = 60;
/// The default `jwks_publish_ahead_seconds`.
pub const DEFAULT_PUBLISH_AHEAD: u64 = 300;

/// The sections that take `token_signing = "delegated"`.
const ACCEPTED_BY: &[&str] = &[];

/// Which key signs the tokens of an issuer whose key a key service holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenSigning {
    /// The issuer key: the key service is asked for a signature at each token.
    #[default]
    Direct,
    /// A key in this server's memory, certified by the issuer key and replaced on a schedule.
    Delegated,
}

/// The lifetime of a delegated key, and how long before its first use it is published.
/// Within their bounds by construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DelegatedKeyTimes {
    lifetime: Duration,
    publish_ahead: Duration,
}

impl DelegatedKeyTimes {
    /// `lifetime` and `publish_ahead`, in seconds, or their defaults.
    ///
    /// # Errors
    ///
    /// The key that is out of its bounds ([`DELEGATED_KEY_LIFETIME_RANGE`],
    /// [`MIN_PUBLISH_AHEAD`] to half of the lifetime).
    pub fn new(lifetime: Option<u64>, publish_ahead: Option<u64>) -> anyhow::Result<Self> {
        let lifetime = lifetime.unwrap_or(DEFAULT_DELEGATED_KEY_LIFETIME);
        let (shortest, longest) = DELEGATED_KEY_LIFETIME_RANGE;
        if !(shortest..=longest).contains(&lifetime) {
            anyhow::bail!(
                "delegated_key_lifetime_seconds is {lifetime}; it must be {shortest} to {longest}"
            );
        }
        let ahead = publish_ahead.unwrap_or(DEFAULT_PUBLISH_AHEAD);
        let most = lifetime / 2;
        if !(MIN_PUBLISH_AHEAD..=most).contains(&ahead) {
            anyhow::bail!(
                "jwks_publish_ahead_seconds is {ahead}; it must be {MIN_PUBLISH_AHEAD} to {most}, \
                 half of delegated_key_lifetime_seconds ({lifetime})"
            );
        }
        // Both are at most a day.
        let seconds = |s: u64| Duration::seconds(i64::try_from(s).unwrap_or(i64::MAX));
        Ok(Self {
            lifetime: seconds(lifetime),
            publish_ahead: seconds(ahead),
        })
    }

    /// How long a key signs, from its `not_before` to its `not_after`.
    pub fn lifetime(&self) -> Duration {
        self.lifetime
    }

    /// How long the next key is in the JWKS before it signs.
    pub fn publish_ahead(&self) -> Duration {
        self.publish_ahead
    }
}

impl Default for DelegatedKeyTimes {
    fn default() -> Self {
        Self::new(None, None).expect("the defaults are within the bounds")
    }
}

/// The three keys, as one section has them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TokenSigningKeys {
    /// `token_signing`.
    pub token_signing: Option<TokenSigning>,
    /// `delegated_key_lifetime_seconds`.
    pub delegated_key_lifetime_seconds: Option<u64>,
    /// `jwks_publish_ahead_seconds`.
    pub jwks_publish_ahead_seconds: Option<u64>,
}

impl TokenSigningKeys {
    /// The times of the delegated keys that the section `at` (`[issuer.vault]`) asks for;
    /// `None` when the issuer key signs the tokens.
    ///
    /// # Errors
    ///
    /// `token_signing = "delegated"` in a section that does not take it, which is every one
    /// for now; with `"direct"`, one of the other two keys, which would do nothing; a value
    /// out of its bounds.
    pub fn check(&self, at: &str) -> anyhow::Result<Option<DelegatedKeyTimes>> {
        self.check_for(at, ACCEPTED_BY)
    }

    fn check_for(
        &self,
        at: &str,
        accepted_by: &[&str],
    ) -> anyhow::Result<Option<DelegatedKeyTimes>> {
        let (lifetime, ahead) = (
            self.delegated_key_lifetime_seconds,
            self.jwks_publish_ahead_seconds,
        );
        if self.token_signing.unwrap_or_default() == TokenSigning::Direct {
            for (key, value) in [
                ("delegated_key_lifetime_seconds", lifetime),
                ("jwks_publish_ahead_seconds", ahead),
            ] {
                if value.is_some() {
                    anyhow::bail!(
                        "{at} {key} is for token_signing = \"delegated\" and does nothing with \
                         \"direct\": leave it out"
                    );
                }
            }
            return Ok(None);
        }
        // Before the bounds: whoever cannot use the setting need not get it right first.
        if !accepted_by.contains(&at) {
            anyhow::bail!(
                "{at} token_signing = \"delegated\" is not accepted yet: it comes once the public \
                 key of the audit log is published beside such keys (PR 4 of the plan in \
                 docs/design/kms-signer-plan.md). Write token_signing = \"direct\", with which \
                 the key service signs every token"
            );
        }
        DelegatedKeyTimes::new(lifetime, ahead)
            .map(Some)
            .map_err(|e| anyhow::anyhow!("{at} {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AT: &str = "[issuer.vault]";

    fn keys(how: Option<TokenSigning>, life: Option<u64>, ahead: Option<u64>) -> TokenSigningKeys {
        TokenSigningKeys {
            token_signing: how,
            delegated_key_lifetime_seconds: life,
            jwks_publish_ahead_seconds: ahead,
        }
    }

    #[test]
    fn direct_is_the_default_and_takes_no_times() {
        for how in [None, Some(TokenSigning::Direct)] {
            assert_eq!(keys(how, None, None).check(AT).unwrap(), None);
            for (life, ahead, named) in [
                (Some(3_600), None, "delegated_key_lifetime_seconds"),
                (None, Some(300), "jwks_publish_ahead_seconds"),
            ] {
                let e = keys(how, life, ahead).check(AT).unwrap_err().to_string();
                assert!(e.starts_with(AT) && e.contains(named), "{e}");
            }
        }
    }

    /// No setting reaches delegated signing: every section refuses it, whatever the times are.
    #[test]
    fn no_section_takes_delegated_yet() {
        assert_eq!(ACCEPTED_BY, &[] as &[&str]);
        for at in [AT, "[issuer.aws_kms]", "[issuer.gcp_kms]"] {
            for life in [None, Some(3_600), Some(1)] {
                let e = keys(Some(TokenSigning::Delegated), life, None)
                    .check(at)
                    .unwrap_err()
                    .to_string();
                assert!(e.starts_with(at), "{e}");
                assert!(e.contains("not accepted yet") && e.contains("PR 4"), "{e}");
            }
        }
    }

    #[test]
    fn a_section_that_takes_delegated_gets_the_times_within_their_bounds() {
        let times = |life, ahead| {
            keys(Some(TokenSigning::Delegated), life, ahead)
                .check_for(AT, &[AT])
                .map(|t| t.expect("delegated"))
                .map(|t| {
                    (
                        t.lifetime().whole_seconds(),
                        t.publish_ahead().whole_seconds(),
                    )
                })
                .map_err(|e| e.to_string())
        };
        assert_eq!(times(None, None), Ok((3_600, 300)));
        assert_eq!(times(Some(600), None), Ok((600, 300)));
        assert_eq!(times(Some(600), Some(60)), Ok((600, 60)));
        assert_eq!(times(Some(86_400), Some(43_200)), Ok((86_400, 43_200)));
        for (life, ahead, named) in [
            (Some(599), None, "delegated_key_lifetime_seconds"),
            (Some(86_401), None, "delegated_key_lifetime_seconds"),
            (None, Some(59), "jwks_publish_ahead_seconds"),
            (Some(600), Some(301), "jwks_publish_ahead_seconds"),
            (Some(601), Some(301), "jwks_publish_ahead_seconds"),
        ] {
            let e = times(life, ahead).unwrap_err();
            assert!(e.starts_with(&format!("{AT} {named}")), "{e}");
        }
        assert_eq!(
            DelegatedKeyTimes::default(),
            DelegatedKeyTimes::new(None, None).unwrap()
        );
    }

    #[test]
    fn the_values_are_direct_and_delegated() {
        #[derive(Debug, Deserialize)]
        struct S {
            token_signing: TokenSigning,
        }
        let read = |v: &str| {
            toml::from_str::<S>(&format!("token_signing = \"{v}\"")).map(|s| s.token_signing)
        };
        assert_eq!(read("direct").unwrap(), TokenSigning::Direct);
        assert_eq!(read("delegated").unwrap(), TokenSigning::Delegated);
        assert!(read("Delegated").is_err() && read("").is_err());
    }
}

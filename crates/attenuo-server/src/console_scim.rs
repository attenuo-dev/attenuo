//! `[admin_ui.scim]` in a running server (ADR-0045): the settings read at start, and the
//! tokens of the identity provider, which `POST /admin/operators/reload` can change.
//!
//! There is no route and no listener here: those are in the `scim` module. The sign-in reads the
//! settings through [`crate::console_oidc`].
//!
//! The tokens are in an [`InForce`] cell, as the operators' credentials are: only a change
//! checked by the node's term may swap them, and a takeover that fails puts them back.

use std::sync::Arc;

use time::OffsetDateTime;

use crate::config::{ConsoleScimSection, ConsoleScimToken};
use crate::in_force::{Changing, InForce};
use crate::operators::{ct_eq32, parse_token_sha256, token_sha256, AdminCredentials};

/// One token the provider may use.
#[derive(Clone, PartialEq, Eq)]
struct Token {
    sha256: [u8; 32],
    expires_at: Option<OffsetDateTime>,
}

/// `[[admin_ui.scim.tokens]]`, one or two entries.
#[derive(Clone)]
pub struct ScimTokens(Vec<Token>);

impl std::fmt::Debug for ScimTokens {
    /// How many there are, never a digest.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScimTokens")
            .field("entries", &self.0.len())
            .finish()
    }
}

/// What [`ScimTokens::check`] says about a bearer token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenCheck {
    /// It is an entry's token, and the entry has not expired.
    Live,
    /// It is an entry's token, and the entry has expired: refused. Told apart for the log only.
    /// The answer to the caller must be the one for [`Unknown`](Self::Unknown).
    Expired,
    /// It is no entry's token: refused.
    Unknown,
}

impl ScimTokens {
    /// The tokens of `entries`, which are checked again
    /// (`crate::config::console_scim::check_scim_tokens`).
    ///
    /// # Errors
    ///
    /// The first rule broken; the message holds no digest.
    pub fn from_entries(entries: &[ConsoleScimToken]) -> anyhow::Result<Self> {
        crate::config::check_scim_tokens(entries)?;
        entries
            .iter()
            .map(|t| {
                Ok(Token {
                    sha256: parse_token_sha256(&t.token_sha256).map_err(anyhow::Error::msg)?,
                    expires_at: t.expires_at,
                })
            })
            .collect::<anyhow::Result<Vec<_>>>()
            .map(Self)
    }

    /// Whether `token` is a live entry's token at `now`. The token is hashed once and its
    /// digest is compared with every entry in constant time, with no early stop. An entry whose
    /// `expires_at` is at or before `now` is refused.
    pub fn check(&self, token: &str, now: OffsetDateTime) -> TokenCheck {
        let presented = token_sha256(token);
        let (mut live, mut expired) = (false, false);
        for entry in &self.0 {
            let hit = ct_eq32(&presented, &entry.sha256);
            let past = entry.expires_at.is_some_and(|at| at <= now);
            live |= hit & !past;
            expired |= hit & past;
        }
        match (live, expired) {
            (true, _) => TokenCheck::Live,
            (false, true) => TokenCheck::Expired,
            (false, false) => TokenCheck::Unknown,
        }
    }

    /// Whether `sha256` is the digest of an entry's token, expired or not. Compared with every
    /// entry in constant time, with no early stop.
    pub(crate) fn holds(&self, sha256: &[u8; 32]) -> bool {
        self.0
            .iter()
            .fold(false, |hit, t| hit | ct_eq32(sha256, &t.sha256))
    }

    /// No entry is the token of a credential in `admin` (`[admin] token` or an
    /// `[[admin.operators]]` entry, expired or not): a token that works for the provider must
    /// give no role, and an operator's token must not switch accounts off.
    ///
    /// # Errors
    ///
    /// The first entry that is; the message names the entry by its number and the operator by
    /// its name, never a digest.
    pub(crate) fn check_apart(&self, admin: &AdminCredentials) -> anyhow::Result<()> {
        for (i, entry) in self.0.iter().enumerate() {
            if let Some((name, _)) = admin.named_digests().find(|(_, d)| *d == entry.sha256) {
                anyhow::bail!(
                    "[[admin_ui.scim.tokens]] entry {} has the token of the operator `{name}` \
                     (`admin` is [admin] token); the provider needs a token of its own",
                    i + 1
                );
            }
        }
        Ok(())
    }

    /// The entries as text, sorted, so that two lists with the same entries in another order
    /// are equal: part of the digest the nodes of a cluster compare. Never shown.
    pub(crate) fn as_set(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .0
            .iter()
            .map(|t| {
                let expires = t
                    .expires_at
                    .map_or_else(String::new, |at| at.unix_timestamp_nanos().to_string());
                format!("{}|{expires}", hex::encode(t.sha256))
            })
            .collect();
        out.sort();
        out
    }

    /// Whether `new` only takes away from these tokens: every entry of it is one of these, and
    /// none works longer than before.
    pub(crate) fn only_narrows(&self, new: &Self) -> bool {
        new.0.iter().all(|n| {
            self.0.iter().any(|old| {
                old.sha256 == n.sha256
                    && match (old.expires_at, n.expires_at) {
                        (None, _) => true,
                        (Some(_), None) => false,
                        (Some(old), Some(new)) => new <= old,
                    }
            })
        })
    }

    /// The tokens as admin credentials, for the one check that compares credentials with the
    /// tenants' operators (`crate::tenancy::tenant_operators_in`). Never used to authenticate.
    pub(crate) fn as_credentials(&self) -> anyhow::Result<AdminCredentials> {
        let operators = (1..)
            .zip(&self.0)
            .map(|(i, t)| crate::config::AdminOperator {
                name: format!("scim-token-{i}"),
                token_sha256: hex::encode(t.sha256),
                role: crate::operators::AdminRole::Viewer,
                expires_at: None,
                scope: None,
                tenant: None,
            })
            .collect();
        AdminCredentials::from_config(&crate::config::AdminSection {
            operators,
            ..Default::default()
        })
    }

    /// Warn for each entry that has expired at `now`; `when` says where it was read.
    pub(crate) fn warn_expired(&self, now: OffsetDateTime, when: &str) {
        for (i, entry) in self.0.iter().enumerate() {
            if entry.expires_at.is_some_and(|at| at <= now) {
                tracing::warn!(
                    entry = i + 1,
                    "[[admin_ui.scim.tokens]] entry has expired ({when}): its token is refused"
                );
            }
        }
    }
}

/// `[admin_ui.scim]` of a running server.
#[derive(Debug)]
pub struct ConsoleScim {
    /// The section as read at start, without its tokens.
    section: ConsoleScimSection,
    tokens: InForce<ScimTokens>,
}

impl ConsoleScim {
    /// The section in force; `None` without one.
    ///
    /// # Errors
    ///
    /// The token entries break a rule.
    pub(crate) fn from_config(config: &crate::config::Config) -> anyhow::Result<Option<Self>> {
        let Some(section) = &config.admin_ui.scim else {
            return Ok(None);
        };
        let tokens = ScimTokens::from_entries(&section.tokens)?;
        let mut section = section.clone();
        section.tokens.clear();
        Ok(Some(Self {
            section,
            tokens: InForce::new(Arc::new(tokens)),
        }))
    }

    /// The settings read at start. `tokens` is empty here: see [`tokens`](Self::tokens).
    pub fn section(&self) -> &ConsoleScimSection {
        &self.section
    }

    /// The provider's tokens in force now.
    pub fn tokens(&self) -> Arc<ScimTokens> {
        self.tokens.snapshot()
    }

    /// Say in the log that the section is experimental.
    pub(crate) fn warn_experimental(&self) {
        tracing::warn!(
            provider = %self.section.name,
            listen = %self.section.listen,
            unknown_accounts = ?self.section.unknown_accounts,
            "[admin_ui.scim] is experimental: the identity provider can end console access with \
             SCIM calls (ADR-0045). It may change in a later release, and it was not tried with \
             any commercial identity provider, only with calls made as RFC 7644 and the pages of \
             two providers show them. Keep a check of your own for people who leave"
        );
    }

    /// Put `tokens` in force and return those they replace.
    pub(crate) fn swap(&self, tokens: Arc<ScimTokens>, changing: &Changing<'_>) -> Arc<ScimTokens> {
        self.tokens.replace(changing, tokens)
    }
}

/// Refuse, in `scan`, each tenant whose `[[operators]]` hold one of the provider's tokens in
/// force in `scim`, expired or not, before `crate::tenancy::merge`, as
/// `crate::tenancy::refuse_platform_tokens` does for a platform credential: a token that works
/// for the provider gives no role in a tenant either. `None`, without `[admin_ui.scim]`, refuses
/// nothing. The reason names the operator, never the token or its digest.
pub(crate) fn refuse_provider_tokens(scan: &mut crate::tenancy::Scan, scim: Option<&ConsoleScim>) {
    let Some(tokens) = scim.map(ConsoleScim::tokens) else {
        return;
    };
    for (name, slot) in &mut scan.tenants {
        let Ok(spec) = slot else { continue };
        let taken = spec
            .operators
            .named_digests()
            .filter(|(_, d)| tokens.holds(d))
            .map(|(op, _)| op)
            .min();
        if let Some(op) = taken {
            *slot = Err(format!(
                "tenant `{name}`: [[operators]] `{op}` has the token of the identity provider \
                 ([[admin_ui.scim.tokens]]); a tenant's operator may not share a token with the \
                 identity provider"
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operators::token_sha256_hex;

    fn at(seconds: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000 + seconds).unwrap()
    }

    fn tokens(entries: &[(&str, Option<i64>)]) -> ScimTokens {
        let entries: Vec<_> = entries
            .iter()
            .map(|(t, e)| ConsoleScimToken {
                token_sha256: token_sha256_hex(t),
                expires_at: e.map(at),
            })
            .collect();
        ScimTokens::from_entries(&entries).unwrap()
    }

    /// A token is live as an entry's only, and until its `expires_at`: that second it is
    /// refused, and told apart from an unknown one.
    #[test]
    fn a_token_is_live_until_it_expires() {
        let t = tokens(&[("one", Some(10)), ("two", None)]);
        for (token, now, want) in [
            ("one", 9, TokenCheck::Live),
            ("one", 10, TokenCheck::Expired),
            ("one", 11, TokenCheck::Expired),
            ("two", 9, TokenCheck::Live),
            ("two", 1_000_000, TokenCheck::Live),
            ("three", 9, TokenCheck::Unknown),
            ("", 9, TokenCheck::Unknown),
        ] {
            assert_eq!(t.check(token, at(now)), want, "{token} at {now}");
        }
        // The digest is not the token.
        assert_eq!(
            t.check(&token_sha256_hex("two"), at(0)),
            TokenCheck::Unknown
        );
        let shown = format!("{t:?}");
        assert!(!shown.contains(&token_sha256_hex("one")), "{shown}");
    }

    /// The entries as a set: their order decides nothing, an `expires_at` does.
    #[test]
    fn the_set_is_of_the_entries_and_their_end() {
        let a = tokens(&[("one", None), ("two", Some(5))]);
        assert_eq!(
            a.as_set(),
            tokens(&[("two", Some(5)), ("one", None)]).as_set()
        );
        for other in [
            tokens(&[("one", None)]),
            tokens(&[("one", None), ("two", None)]),
            tokens(&[("one", None), ("two", Some(6))]),
            tokens(&[("one", None), ("three", Some(5))]),
        ] {
            assert_ne!(a.as_set(), other.as_set());
        }
    }

    /// Only a removal and an earlier end take away; a new token, a later end and an end taken
    /// off do not.
    #[test]
    fn a_change_that_only_takes_away() {
        let a = tokens(&[("one", None), ("two", Some(5))]);
        for (new, narrows) in [
            (tokens(&[("one", None), ("two", Some(5))]), true),
            (tokens(&[("one", None)]), true),
            (tokens(&[("one", Some(9)), ("two", Some(4))]), true),
            (tokens(&[("two", Some(6))]), false),
            (tokens(&[("two", None)]), false),
            (tokens(&[("one", None), ("three", None)]), false),
        ] {
            assert_eq!(a.only_narrows(&new), narrows, "{:?}", new.as_set().len());
        }
    }
}

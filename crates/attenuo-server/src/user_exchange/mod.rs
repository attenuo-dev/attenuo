//! Whom an upstream with `[upstreams.credential] kind = "user_exchange"` is called for
//! (ADR-0046 section 2).
//!
//! A user is the pair of the identity provider that signed the credential the run started
//! with, and a **user key** at that provider: its `sub`, or its `oid` with `[[idps]]
//! user_key_claim = "oid"`. A broker serves the users of one provider. [`UserKeys`] holds which
//! one and which claim, and answers for a run: its user key, or none. The proxy asks before it
//! reads a request's body and refuses a run that has none
//! ([`attenuo_proxy::UserCredentialSource::user_key`]).
//!
//! Both parts come from the verified chain and from nothing else. The proxy puts them in a
//! [`CredentialKey`], in one place. A user's token is stored under that key, and what attenuo
//! signs for the broker to get the token is made from the same key ([`UserKeys::statement`]).
//! So a statement cannot be about another user or other agents than the token is kept for.
//!
//! `UserExchange` (`source.rs`) is the source the proxy asks. It joins the request to the
//! broker (`broker.rs`) and the memory of the tokens (`memory.rs`). Each tenant has one of its
//! own. That of a tenant other than the default is made with each build of the tenant's state,
//! and the tokens are kept from one to the next for as long as the settings that decide them are
//! the same (`settings.rs`).

mod broker;
mod fetch;
mod memory;
mod settings;
mod source;

pub(crate) use memory::{CountOutcomes, Outcome, Tokens};
pub(crate) use settings::Settings;
pub(crate) use source::{give_to_upstreams, UserExchange};

use attenuo_core::{DelegationChain, OriginatingUser};
use attenuo_proxy::CredentialKey;
use attenuo_token::{UserKeyClaim, UserStatement};

use crate::config::{IdpConfig, TokenBroker};

/// Whose users a broker serves, how they are told apart, and the name the broker has in a
/// statement about one of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserKeys {
    idp: String,
    claim: UserKeyClaim,
    audience: String,
}

/// A [`CredentialKey`] for a user of another identity provider than the one whose users the
/// broker serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the user is of another identity provider than the broker's `idp`")]
pub struct AnotherProvider;

/// The user key of `user` among the users of the identity provider `idp`, read from `claim`, or
/// `None` when there is none ([`UserKeys::user_key`] has the rules). The one place that says how
/// users are told apart: for a run, and for who signs in on the connect pages
/// ([`crate::connect`]).
pub(crate) fn user_key_of<'u>(
    user: &'u OriginatingUser,
    idp: &str,
    claim: UserKeyClaim,
) -> Option<&'u str> {
    if user.issuer != idp {
        return None;
    }
    claim
        .of_user(user)
        .filter(|key| attenuo_token::subject::check_subject(key).is_ok())
}

impl UserKeys {
    /// Of `broker`, whose `idp` is the issuer of one of `idps`. `None` when it is not, which
    /// the start checks refuse.
    pub fn of(broker: &TokenBroker, idps: &[IdpConfig]) -> Option<Self> {
        let idp = idps.iter().find(|i| i.issuer == broker.idp)?;
        Some(Self {
            idp: idp.issuer.clone(),
            claim: idp.user_key_claim.unwrap_or_default(),
            audience: broker.assertion_audience.clone(),
        })
    }

    /// The user key of the run with `chain`, or `None` when the broker does not serve its
    /// user: the run was started with a credential of another issuer (compared byte for byte),
    /// or the chain has no user key, or one that breaks the rules of a `sub`: 1 to 255 bytes,
    /// no control or invisible formatting character, no white space at either end.
    ///
    /// The issuer of a workload's run is that of its `[[wag_issuers]]` entry, which the start
    /// checks keep apart from every broker's `idp`.
    pub fn user_key<'c>(&self, chain: &'c DelegationChain) -> Option<&'c str> {
        user_key_of(&chain.originating_user, &self.idp, self.claim)
    }

    /// What attenuo signs for the broker to get the token of `key`
    /// ([`attenuo_token::Issuer::issue_user_statement`]): the user and the agents are those of
    /// `key`.
    ///
    /// This holds what one broker needs, and more than one upstream may use a broker, so it does
    /// not know the upstreams. That the broker is the one of the upstream of `key`
    /// ([`CredentialUser::upstream`](attenuo_proxy::CredentialUser::upstream)) is the caller's
    /// duty: a key of an upstream of another broker with the same `idp` is not refused here, and
    /// gives a statement with this broker's `aud`.
    ///
    /// # Errors
    ///
    /// [`AnotherProvider`] when the issuer of `key` is not the broker's `idp`, byte for byte.
    pub fn statement<'a>(
        &'a self,
        key: &'a CredentialKey,
    ) -> Result<UserStatement<'a>, AnotherProvider> {
        if key.user().issuer() != self.idp {
            return Err(AnotherProvider);
        }
        Ok(UserStatement {
            provider: key.user().issuer(),
            user_key: key.user().user_key(),
            user_key_claim: self.claim,
            agents: key.agents(),
            audience: &self.audience,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use attenuo_core::Capability;
    use serde_json::json;

    const IDP: &str = "https://idp.test";

    /// Of a broker for the users of [`IDP`], whose entry has `claim`. It is the second of
    /// three, and the other two say another claim.
    fn keys(claim: Option<&str>) -> UserKeys {
        let other = match claim {
            Some("oid") => "sub",
            _ => "oid",
        };
        let idps: Vec<IdpConfig> = ["https://first.test", IDP, "https://other.test"]
            .map(|issuer| {
                let mut idp = json!({ "issuer": issuer });
                if let Some(claim) = if issuer == IDP { claim } else { Some(other) } {
                    idp["user_key_claim"] = json!(claim);
                }
                serde_json::from_value(idp).unwrap()
            })
            .to_vec();
        let broker = |idp: &str| -> TokenBroker {
            serde_json::from_value(json!({
                "name": "corp", "token_url": "https://sso.test/token", "grant": "jwt_bearer",
                "assertion_audience": "https://sso.test", "idp": idp, "client_id": "c",
                "client_auth": "client_secret_basic", "client_secret_path": "s",
            }))
            .unwrap()
        };
        assert_eq!(UserKeys::of(&broker("https://idp.test/"), &idps), None);
        UserKeys::of(&broker(IDP), &idps).unwrap()
    }

    fn run(issuer: &str, subject: &str, oid: Option<serde_json::Value>) -> DelegationChain {
        let mut chain = attenuo_proxy::testing::test_chain(
            "someone",
            "planner",
            [Capability::new("jira", "read_*")],
        );
        chain.originating_user.issuer = issuer.to_owned();
        chain.originating_user.subject = subject.to_owned();
        if let Some(oid) = oid {
            chain
                .originating_user
                .attributes
                .insert("oid".to_owned(), oid);
        }
        chain
    }

    /// Only the users of the entry's provider, whatever their name is elsewhere.
    #[test]
    fn a_run_of_another_provider_has_no_user_key() {
        let keys = keys(None);
        assert_eq!(keys.user_key(&run(IDP, "1001", None)), Some("1001"));
        for other in [
            "https://other.test",
            "https://idp.test/",
            "https://IDP.test",
            "",
        ] {
            assert_eq!(keys.user_key(&run(other, "1001", None)), None, "{other}");
        }
    }

    /// With `oid` the key is that attribute and never the `sub`, also when it is missing.
    #[test]
    fn the_oid_is_the_key_when_the_entry_says_so_and_nothing_stands_in_for_it() {
        let oid = keys(Some("oid"));
        let of = |value: Option<serde_json::Value>| {
            oid.user_key(&run(IDP, "1001", value)).map(str::to_owned)
        };
        assert_eq!(of(Some(json!("0b1c"))).as_deref(), Some("0b1c"));
        assert_eq!(of(None), None);
        for bad in [json!(7), json!(["0b1c"]), json!(null), json!({"a": "0b1c"})] {
            assert_eq!(of(Some(bad.clone())), None, "{bad}");
        }
        // With `sub`, set or not, the attribute counts for nothing.
        for claim in [None, Some("sub")] {
            let chain = run(IDP, "1001", Some(json!("0b1c")));
            assert_eq!(keys(claim).user_key(&chain), Some("1001"));
        }
    }

    /// The rules of a `sub` hold for either claim.
    #[test]
    fn a_user_key_that_breaks_the_rules_of_a_sub_is_none() {
        let long = "a".repeat(256);
        for bad in ["", " a", "a ", "a\nb", "a\u{200b}b", "a\u{202e}b", &long] {
            assert_eq!(keys(None).user_key(&run(IDP, bad, None)), None, "{bad:?}");
            let chain = run(IDP, "1001", Some(json!(bad)));
            assert_eq!(keys(Some("oid")).user_key(&chain), None, "{bad:?}");
        }
        let longest = "a".repeat(255);
        assert_eq!(
            keys(None).user_key(&run(IDP, &longest, None)),
            Some(longest.as_str())
        );
    }
}

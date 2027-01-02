//! The [`UserCredentialSource`] of the upstreams with `[upstreams.credential] kind =
//! "user_connection"` of one tenant (ADR-0046 section 8). It turns the key of a request into the
//! [`Who`] of a connection, and what the logins answer into what the proxy tells the agent.
//!
//! The provider is that of the upstream that the key names, by name and URL both. So a token goes
//! to an upstream only when the provider of that upstream gave it, for the user of the request.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use attenuo_core::DelegationChain;
use attenuo_proxy::{
    CredentialKey, CredentialKind, CredentialUser, Obtained, SearchList, SignIn, UserCredential,
    UserCredentialError, UserCredentialSource,
};

use super::memory::{No, Who};
use super::refresh::{Logins, Outcome, Tool};
use super::settings::ProviderSettings;

/// The `Retry-After` when the keys cannot be had, that of every other answer with this reason.
const KEYS_RETRY_AFTER: u64 = 5;

/// The tokens of the users of one tenant, for all of its upstreams with `kind =
/// "user_connection"`.
pub(crate) struct UserConnections<T: Tool> {
    logins: Logins<T>,
    links: Option<Arc<dyn Links>>,
}

/// The pages on which a user signs in at a tool.
pub(crate) trait Links: Send + Sync + 'static {
    /// A link for `who`, and the `elicitationId` in it. `None` when there is no page for the tool,
    /// or this node may not serve now.
    fn link(&self, who: &Who) -> Option<(String, String)>;
}

impl<T: Tool> UserConnections<T> {
    pub(crate) fn new(logins: Logins<T>) -> Self {
        Self {
            logins,
            links: None,
        }
    }

    /// With the pages that the agent is told of.
    #[must_use]
    pub(crate) fn with_links(mut self, links: Arc<dyn Links>) -> Self {
        self.links = Some(links);
        self
    }

    /// The connection that a request of `user` would use, with the settings of its provider.
    /// `None` when no upstream has that name and URL.
    fn of(&self, user: &CredentialUser) -> Option<(Who, &Arc<ProviderSettings>)> {
        let route = self.logins.settings().upstreams.get(user.upstream())?;
        if route.url != user.url() {
            return None;
        }
        let who = Who {
            provider: route.provider.entry.name.clone(),
            issuer: user.issuer().to_owned(),
            user_key: user.user_key().to_owned(),
        };
        Some((who, &route.provider))
    }

    /// What the agent of `user` is told when there is no connection, with a link that is good for
    /// this user alone.
    fn sign_in(&self, user: &CredentialUser, who: &Who) -> Option<SignIn> {
        // The name of a provider is letters, digits, `-` and `_`.
        let text = format!(
            "attenuo: the user has to sign in at `{}` before this server can be used",
            who.provider
        );
        let sign_in = SignIn::new(user, &text).ok()?;
        match self.links.as_ref().and_then(|links| links.link(who)) {
            // The sign-in without a page still says what is missing.
            Some((url, id)) => sign_in.clone().with_page(&url, &id).ok().or(Some(sign_in)),
            None => Some(sign_in),
        }
    }
}

/// `left` in whole seconds, rounded up, and at least 1.
fn seconds(left: Duration) -> u64 {
    let seconds = left.as_millis().div_ceil(1000);
    u64::try_from(seconds).unwrap_or(u64::MAX).max(1)
}

#[async_trait]
impl<T: Tool> UserCredentialSource for UserConnections<T> {
    fn record_value(&self) -> &'static str {
        CredentialKind::UserConnection.as_str()
    }

    fn user_key<'c>(&self, upstream: &str, chain: &'c DelegationChain) -> Option<&'c str> {
        let settings = self.logins.settings();
        settings.upstreams.get(upstream)?;
        settings.user_key(chain)
    }

    fn has_sign_in(&self) -> bool {
        true
    }

    async fn sign_in_needed(&self, key: &CredentialKey) -> Option<SignIn> {
        let (who, settings) = self.of(key.user())?;
        if !self.logins.needs_sign_in(&who, settings).await {
            return None;
        }
        self.sign_in(key.user(), &who)
    }

    async fn credential(&self, key: &CredentialKey) -> Result<Obtained, UserCredentialError> {
        let unusable = UserCredentialError::BrokerUnusable;
        let (who, settings) = self.of(key.user()).ok_or(unusable.clone())?;
        match self.logins.get(&who, key, settings).await {
            Ok((credential, false)) => Ok(Obtained::at_once(credential)),
            Ok((credential, true)) => Ok(Obtained::after_waiting(credential)),
            Err(No::SignIn) => Err(match self.sign_in(key.user(), &who) {
                Some(sign_in) => UserCredentialError::SignInRequired(sign_in),
                None => unusable,
            }),
            Err(No::Unusable) => Err(unusable),
            Err(No::NotNow(left)) => Err(UserCredentialError::Unavailable {
                retry_after_seconds: seconds(left),
            }),
            Err(No::Keys) => Err(UserCredentialError::KeysUnavailable {
                retry_after_seconds: KEYS_RETRY_AFTER,
            }),
        }
    }

    fn newest(&self, key: &CredentialKey) -> Option<UserCredential> {
        let (who, settings) = self.of(key.user())?;
        self.logins.connections().newest(&who, key, settings)
    }

    /// By the provider: the tokens that the user's other upstreams of it were sent are the same.
    fn to_search_for(&self, user: &CredentialUser) -> SearchList {
        match self.of(user) {
            Some((who, _)) => self.logins.connections().to_search_for(&who),
            None => SearchList::default(),
        }
    }

    fn is_still_good(&self, credential: &UserCredential) -> bool {
        let Some((who, _)) = self.of(credential.key().user()) else {
            return false;
        };
        let connections = self.logins.connections();
        connections.is_still_good(&who, credential)
    }

    fn refused(&self, credential: &UserCredential) -> Option<SignIn> {
        let user = credential.key().user();
        let (who, _) = self.of(user)?;
        if !self.logins.connections().refused(&who, credential) {
            return None;
        }
        self.logins.count(&who.provider, Outcome::RefusedByUpstream);
        self.sign_in(user, &who)
    }
}

#[cfg(test)]
#[path = "source_tests.rs"]
mod source_tests;

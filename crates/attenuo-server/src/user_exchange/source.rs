//! The [`UserCredentialSource`] of the upstreams with `[upstreams.credential] kind =
//! "user_exchange"` on a server without tenants: it joins the settings, the statement attenuo
//! signs, the request to the broker ([`super::broker`]) and the memory of the tokens
//! ([`super::memory`]).
//!
//! **Which broker.** [`Routes`] holds, for each such upstream, its URL, its broker and what is
//! asked for there. The broker of a [`CredentialKey`] is that of the upstream the key names, by
//! name and URL both, and there is no other way to one: two brokers may serve the users of one
//! provider, so the user does not tell them apart.
//!
//! **Who signs.** The key that signs attenuo's tokens when the statement is made: the keys in
//! force are read for each one, so a keys reload counts from the next statement on. With an
//! external signer a signature waits for a request to it. So it is made on the blocking pool, as
//! a token and an approval token are, and like them it takes a slot of the token class of
//! `max_signatures_per_second`. Nothing here reads or writes a store.
//!
//! One source serves every such upstream of the server, with one [`TokenMemory`].

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use attenuo_core::log_limit::LogLimit;
use attenuo_core::DelegationChain;
use attenuo_proxy::{
    CredentialKey, CredentialKind, CredentialUser, Obtained, SearchList, UserCredential,
    UserCredentialError, UserCredentialSource,
};
use attenuo_token::{SignerErrorKind, TokenError};
use zeroize::Zeroizing;

use super::broker::{BrokerClient, Target};
use super::fetch::{BrokerIndex, Fetch, FetchError, Fetched};
use super::memory::{CountOutcomes, TokenMemory};
use super::UserKeys;
use crate::config::{BrokerSecrets, Config};
use crate::issuer_keys::SharedKeys;

/// The `Retry-After` of a signer that gave no signature, in seconds. The key rests for longer
/// ([`super::memory`]), and the caller is told that time.
const SIGNER_RETRY_AFTER: u64 = 1;
/// At most one line about a statement that was not signed for each upstream in this time.
const LOG_EVERY: Duration = Duration::from_secs(60);

/// The tokens of the users of a server, for all of its upstreams with `kind = "user_exchange"`.
pub(crate) struct UserExchange {
    routes: Arc<Routes>,
    memory: TokenMemory<Exchange>,
}

/// Where the users' tokens of each upstream come from.
struct Routes {
    /// By the upstream's name.
    upstreams: HashMap<String, Route>,
    /// By [`BrokerIndex`].
    brokers: Vec<Broker>,
}

/// One upstream.
struct Route {
    /// The upstream's URL, byte for byte as the proxy has it.
    url: String,
    broker: BrokerIndex,
    target: Target,
}

/// One `[[token_brokers]]` entry.
struct Broker {
    keys: UserKeys,
    client: BrokerClient,
}

impl Routes {
    /// The upstream `name` at exactly `url`.
    fn find(&self, name: &str, url: &str) -> Option<&Route> {
        self.upstreams.get(name).filter(|route| route.url == url)
    }

    /// The upstream of `key` and its broker.
    fn of(&self, key: &CredentialKey) -> Option<(&Route, &Broker)> {
        let route = self.find(key.user().upstream(), key.user().url())?;
        Some((route, self.brokers.get(route.broker.0)?))
    }
}

impl UserExchange {
    /// The source of the upstreams of `config` with `kind = "user_exchange"`, or `None` when
    /// there is none. `config` has passed [`Config::check_token_brokers`], which gave `secrets`.
    /// `keys` are the issuer's, `clock` is the one tokens are issued by, and `outcomes` is told
    /// what came of each request for a token.
    ///
    /// # Errors
    ///
    /// When the client of a broker cannot be made. The message names the entry and no secret.
    pub(crate) fn from_config(
        config: &Config,
        secrets: BrokerSecrets,
        keys: SharedKeys,
        clock: Arc<dyn attenuo_core::Clock>,
        outcomes: Arc<dyn CountOutcomes>,
    ) -> anyhow::Result<Option<Arc<Self>>> {
        let mut upstreams = HashMap::new();
        for u in &config.upstreams {
            let Some(credential) = u
                .credential
                .as_ref()
                .filter(|c| c.kind == CredentialKind::UserExchange)
            else {
                continue;
            };
            let broker = config
                .token_brokers
                .iter()
                .position(|b| credential.broker.as_deref() == Some(b.name.as_str()))
                .ok_or_else(|| anyhow::anyhow!("[[upstreams]] `{}`: no such broker", u.name))?;
            let route = Route {
                url: u.url.clone(),
                broker: BrokerIndex(broker),
                target: Target::of(&u.name, credential),
            };
            if upstreams.insert(u.name.clone(), route).is_some() {
                anyhow::bail!("[[upstreams]] `{}`: the name is listed twice", u.name);
            }
        }
        if upstreams.is_empty() {
            return Ok(None);
        }
        let secrets = secrets.into_inner();
        anyhow::ensure!(
            secrets.len() == config.token_brokers.len(),
            "[[token_brokers]]: not every entry has a client secret"
        );
        let brokers = config
            .token_brokers
            .iter()
            .zip(secrets)
            .map(|(b, secret)| {
                let keys = UserKeys::of(b, &config.idps)
                    .ok_or_else(|| anyhow::anyhow!("{}: idp is not an [[idps]] entry", b.at()))?;
                let client =
                    BrokerClient::new(b, secret).map_err(|e| anyhow::anyhow!("{}: {e}", b.at()))?;
                Ok(Broker { keys, client })
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        let max_cache = config
            .token_brokers
            .iter()
            .map(|b| Duration::from_secs(b.max_cache_seconds));
        let routes = Arc::new(Routes { upstreams, brokers });
        let exchange = Exchange {
            routes: routes.clone(),
            keys,
            clock,
            log: LogLimit::new(LOG_EVERY),
        };
        Ok(Some(Arc::new(Self {
            routes,
            memory: TokenMemory::new(exchange, max_cache, outcomes),
        })))
    }

    /// Does this source have a broker for the upstream `name` at exactly `url`?
    pub(crate) fn serves(&self, name: &str, url: &str) -> bool {
        self.routes.find(name, url).is_some()
    }
}

#[async_trait]
impl UserCredentialSource for UserExchange {
    fn record_value(&self) -> &'static str {
        CredentialKind::UserExchange.as_str()
    }

    fn user_key<'c>(&self, upstream: &str, chain: &'c DelegationChain) -> Option<&'c str> {
        let route = self.routes.upstreams.get(upstream)?;
        let broker = self.routes.brokers.get(route.broker.0)?;
        broker.keys.user_key(chain)
    }

    async fn credential(&self, key: &CredentialKey) -> Result<Obtained, UserCredentialError> {
        self.memory.credential(key).await
    }

    fn newest(&self, key: &CredentialKey) -> Option<UserCredential> {
        self.memory.newest(key)
    }

    fn to_search_for(&self, user: &CredentialUser) -> SearchList {
        self.memory.to_search_for(user)
    }

    fn refused(&self, credential: &UserCredential) {
        self.memory.refused(credential);
    }
}

/// Gets one token: signs a statement and gives it to the broker.
struct Exchange {
    routes: Arc<Routes>,
    keys: SharedKeys,
    clock: Arc<dyn attenuo_core::Clock>,
    log: LogLimit,
}

#[async_trait]
impl Fetch for Exchange {
    fn broker(&self, key: &CredentialKey) -> Option<BrokerIndex> {
        self.routes.of(key).map(|(route, _)| route.broker)
    }

    async fn fetch(&self, key: &CredentialKey) -> Result<Fetched, FetchError> {
        let (route, broker) = self.routes.of(key).ok_or(FetchError::NotMade)?;
        let statement = self
            .sign(key)
            .await
            .map_err(|e| self.not_signed(&route.target.upstream, &e))?;
        broker.client.fetch(&statement, &route.target).await
    }
}

/// Why there is no statement.
#[derive(Debug, thiserror::Error)]
enum NoStatement {
    #[error("the upstream has no broker for this user")]
    NoBroker,
    #[error(transparent)]
    Token(#[from] TokenError),
    #[error("the signing was stopped")]
    Stopped,
}

impl Exchange {
    /// A new statement about the user and the agents of `key` for the broker of its upstream,
    /// signed on the blocking pool with the key in force now.
    async fn sign(&self, key: &CredentialKey) -> Result<Zeroizing<String>, NoStatement> {
        let (routes, keys, clock) = (self.routes.clone(), self.keys.clone(), self.clock.clone());
        let key = key.clone();
        let carry = crate::telemetry::Carry::capture();
        let signing = tokio::task::spawn_blocking(move || {
            carry.run(|| {
                let (_, broker) = routes.of(&key).ok_or(NoStatement::NoBroker)?;
                let statement = broker
                    .keys
                    .statement(&key)
                    .map_err(|_| NoStatement::NoBroker)?;
                let issuer = &keys.snapshot().issuer;
                Ok(issuer.issue_user_statement(&statement, clock.now_utc())?)
            })
        });
        match signing.await {
            Ok(signed) => signed.map(Zeroizing::new),
            Err(e) => match e.try_into_panic() {
                Ok(panic) => std::panic::resume_unwind(panic),
                Err(_) => Err(NoStatement::Stopped),
            },
        }
    }

    /// What `error` means for the call (ADR-0046 section 5), logged once a minute for each
    /// upstream and kind. The error names no user.
    fn not_signed(&self, upstream: &str, error: &NoStatement) -> FetchError {
        let (signer, throttled) = match error {
            NoStatement::Token(TokenError::Signer(e)) => (
                // Too long is too long the next time too.
                e.kind != SignerErrorKind::MessageTooLarge,
                e.kind == SignerErrorKind::Throttled,
            ),
            _ => (false, false),
        };
        let kind = match (signer, throttled) {
            (_, true) => "throttled",
            (true, false) => "signer",
            (false, false) => "not_made",
        };
        if let Some(left_out) = self.log.allow(&format!("{kind} {upstream}")) {
            match kind {
                "throttled" => tracing::warn!(
                    upstream, %error, left_out,
                    "no token of a user for the upstream: too many signatures are asked for"
                ),
                "signer" => tracing::error!(
                    upstream, %error, left_out,
                    "no token of a user for the upstream: the external signer gave no usable \
                     signature"
                ),
                _ => tracing::error!(
                    upstream, %error, left_out,
                    "no token of a user for the upstream: the statement for the token broker \
                     cannot be made, and trying again does not help. When it is too long for \
                     the signer, shorten assertion_audience or the names of the agents"
                ),
            }
        }
        if signer {
            FetchError::SignerUnavailable {
                retry_after_seconds: SIGNER_RETRY_AFTER,
            }
        } else {
            FetchError::NotMade
        }
    }
}

#[cfg(test)]
#[path = "source_tests.rs"]
mod tests;

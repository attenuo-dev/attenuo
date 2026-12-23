//! What a request to the broker for one user's token asks for and gives (ADR-0046 sections 3
//! and 5). The memory of the tokens ([`super::memory`]) asks through [`Fetch`]; the request
//! itself is in [`super::broker`].

use std::time::Duration;

use async_trait::async_trait;
use attenuo_proxy::CredentialKey;
use zeroize::Zeroizing;

/// Which `[[token_brokers]]` entry: its place in the file. The limits on requests hold per
/// broker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct BrokerIndex(pub(crate) usize);

/// A token from the broker's answer. `Debug` does not show it.
pub(crate) struct Fetched {
    pub(crate) token: Zeroizing<String>,
    /// `expires_in`, counted from when the request was sent. `None` when the answer has none.
    pub(crate) expires_in: Option<Duration>,
}

impl std::fmt::Debug for Fetched {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fetched")
            .field("token", &"[redacted]")
            .field("expires_in", &self.expires_in)
            .finish()
    }
}

/// Why there is no token. It holds no text from outside: what an operator needs is logged
/// where the failure is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FetchError {
    /// The broker answered that it gives this user no token.
    UserRefused,
    /// The broker refused attenuo, or its answer cannot be used.
    Unusable,
    /// The statement cannot be made, for a reason that asking again does not change, so nothing
    /// was sent.
    NotMade,
    /// The broker answered `5xx` or `429`, with its `Retry-After` in seconds when it has one
    /// that can be read.
    Busy { retry_after_seconds: Option<u64> },
    /// No connection to the broker.
    NoConnection,
    /// The request was sent and no answer came in time.
    TimedOut,
    /// The request was sent, or a part of it, and the broker closed the connection without an
    /// answer.
    Closed,
    /// The signer gave no signature for the statement, so nothing was sent.
    SignerUnavailable { retry_after_seconds: u64 },
}

/// Gets the token of one user, for one list of agents and one upstream, from the broker of that
/// upstream.
#[async_trait]
pub(crate) trait Fetch: Send + Sync + 'static {
    /// The broker of the upstream of `key`, found by the upstream's name and URL and by nothing
    /// else. `None` when there is none, and then `key` gets no token.
    fn broker(&self, key: &CredentialKey) -> Option<BrokerIndex>;

    /// Ask that broker once. It ends within 10 seconds after the request was sent.
    async fn fetch(&self, key: &CredentialKey) -> Result<Fetched, FetchError>;
}

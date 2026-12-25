//! The connections attenuo makes itself: which key exchange they accept, set once per process,
//! and a count of the groups they used, by what they went to.

use std::cell::Cell;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};

use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, ProtocolVersion, SupportedProtocolVersion};

use crate::{key_exchange_label, provider, KeyExchange, KEY_EXCHANGE_LABELS};

/// What a connection goes to. The label `to` of [`outgoing_key_exchanges`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Peer {
    /// An MCP server behind the proxy.
    Upstream,
    /// A URL that serves public keys: an identity provider's, a client's `jwks_uri`, a SPIFFE
    /// bundle.
    KeyUrl,
    /// A token endpoint that gives a user's token for an upstream.
    TokenBroker,
    /// A webhook that gets notices (approvals, leases).
    Webhook,
    /// A place audit records or checkpoints are sent to: a webhook, S3, a SIEM.
    AuditSink,
    /// Vault, or a cloud's key service and the login to it.
    KeyService,
    /// The Kubernetes API server.
    Kubernetes,
    /// An OpenTelemetry collector.
    Telemetry,
    /// Postgres.
    Database,
    /// Anything else: what the CLI and the benchmarks connect to.
    Other,
}

impl Peer {
    /// Every peer, in the order of the counts.
    const ALL: [Peer; 10] = [
        Peer::Upstream,
        Peer::KeyUrl,
        Peer::TokenBroker,
        Peer::Webhook,
        Peer::AuditSink,
        Peer::KeyService,
        Peer::Kubernetes,
        Peer::Telemetry,
        Peer::Database,
        Peer::Other,
    ];

    /// The name in a metric.
    pub fn label(self) -> &'static str {
        match self {
            Peer::Upstream => "upstream",
            Peer::KeyUrl => "key_url",
            Peer::TokenBroker => "token_broker",
            Peer::Webhook => "webhook",
            Peer::AuditSink => "audit_sink",
            Peer::KeyService => "key_service",
            Peer::Kubernetes => "kubernetes",
            Peer::Telemetry => "telemetry",
            Peer::Database => "database",
            Peer::Other => "other",
        }
    }
}

/// The key exchange of the connections this process makes, once it is set or first used.
static IN_FORCE: OnceLock<KeyExchange> = OnceLock::new();

/// Why [`set_outgoing`] refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutgoingError {
    /// The process already makes its connections with the other choice.
    AlreadySet(KeyExchange),
    /// The program installed a default provider of its own, with other groups than
    /// `X25519MLKEM768`. `reqwest` reads that one, so the choice would not hold.
    OtherDefaultProvider,
}

impl fmt::Display for OutgoingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OutgoingError::AlreadySet(k) => {
                let name = match k {
                    KeyExchange::PreferPostQuantum => "prefer_post_quantum",
                    KeyExchange::RequirePostQuantum => "require_post_quantum",
                };
                write!(
                    f,
                    "this process already makes its connections with \"{name}\", and it can be \
                     set only once"
                )
            }
            OutgoingError::OtherDefaultProvider => write!(
                f,
                "this program installed a default rustls provider that offers other key \
                 exchanges than X25519MLKEM768"
            ),
        }
    }
}

impl std::error::Error for OutgoingError {}

/// Set the key exchange of every connection this process makes: its HTTP clients
/// ([`crate::http_client_builder`]) and what uses [`outgoing_provider`]. Call it before the first client is
/// made. Setting the same value again does nothing.
///
/// # Errors
///
/// The other value is in force, because it was set or a client was made without a choice (the
/// default, [`KeyExchange::PreferPostQuantum`]). With [`KeyExchange::RequirePostQuantum`], also
/// when the program installed a default `rustls` provider with other groups.
pub fn set_outgoing(key_exchange: KeyExchange) -> Result<(), OutgoingError> {
    let require = key_exchange == KeyExchange::RequirePostQuantum;
    if let Some(in_force) = IN_FORCE.get().filter(|k| **k != key_exchange) {
        return Err(OutgoingError::AlreadySet(*in_force));
    }
    if require && CryptoProvider::get_default().is_some_and(|p| !only_hybrid(p)) {
        return Err(OutgoingError::OtherDefaultProvider);
    }
    let in_force = *IN_FORCE.get_or_init(|| key_exchange);
    if in_force != key_exchange {
        return Err(OutgoingError::AlreadySet(in_force));
    }
    // `rustls` installs a default once and for good, so what is read here stays true. It can be
    // another than ours if the program installed one since the check above.
    if require && !only_hybrid(&install_default()) {
        return Err(OutgoingError::OtherDefaultProvider);
    }
    Ok(())
}

/// The key exchange of the connections this process makes. If none was set, this settles it as
/// the default, as making a client does.
pub fn outgoing() -> KeyExchange {
    *IN_FORCE.get_or_init(KeyExchange::default)
}

fn only_hybrid(provider: &CryptoProvider) -> bool {
    provider
        .kx_groups
        .iter()
        .all(|g| g.name() == NamedGroup::X25519MLKEM768)
}

/// The default provider of the process: [`outgoing_provider`], unless the program has installed
/// one.
pub(crate) fn install_default() -> Arc<CryptoProvider> {
    if let Some(installed) = CryptoProvider::get_default() {
        return installed.clone();
    }
    // An error means that another thread installed one first. It is read below.
    let _ = (*outgoing_provider()).clone().install_default();
    CryptoProvider::get_default()
        .expect("a default provider was just installed")
        .clone()
}

/// [`provider`] for a connection attenuo makes: with the groups of [`outgoing`], each counted
/// when it is used ([`outgoing_key_exchanges`]).
pub fn outgoing_provider() -> Arc<CryptoProvider> {
    static MADE: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    MADE.get_or_init(|| Arc::new(counted(&provider(outgoing()))))
        .clone()
}

/// `provider` with its groups counted. Called once per process: the groups are kept for good.
fn counted(provider: &CryptoProvider) -> CryptoProvider {
    CryptoProvider {
        kx_groups: provider
            .kx_groups
            .iter()
            .map(|g| &*Box::leak(Box::new(Counted(*g))) as &'static dyn SupportedKxGroup)
            .collect(),
        ..provider.clone()
    }
}

/// The key exchanges of this process's own connections: `(to, key_exchange, count)`, for each
/// [`Peer`] and each of [`KEY_EXCHANGE_LABELS`]. One is counted when both sides have agreed on
/// it. The certificate may still be refused after that.
pub fn outgoing_key_exchanges() -> impl Iterator<Item = (&'static str, &'static str, u64)> {
    Peer::ALL.iter().zip(&COUNTS).flat_map(|(peer, counts)| {
        KEY_EXCHANGE_LABELS
            .iter()
            .zip(counts)
            .map(|(group, n)| (peer.label(), *group, n.load(Ordering::Relaxed)))
    })
}

static COUNTS: [[AtomicU64; KEY_EXCHANGE_LABELS.len()]; Peer::ALL.len()] =
    [const { [const { AtomicU64::new(0) }; KEY_EXCHANGE_LABELS.len()] }; Peer::ALL.len()];

thread_local! {
    /// The peer of the connection that is being made on this thread, while it is polled.
    static CONNECTING_TO: Cell<Peer> = const { Cell::new(Peer::Other) };
}

/// Count a key exchange of the connection that this thread is making.
fn count(group: NamedGroup) {
    let peer = CONNECTING_TO.get();
    let label = key_exchange_label(Some(group));
    let row = Peer::ALL.iter().position(|p| *p == peer);
    let column = KEY_EXCHANGE_LABELS.iter().position(|l| *l == label);
    if let (Some(row), Some(column)) = (row, column) {
        COUNTS[row][column].fetch_add(1, Ordering::Relaxed);
    }
}

/// `connect`, with the key exchange it makes counted for `peer`. `connect` has to make the TLS
/// handshake itself, not hand it to another task.
pub fn connecting_to<F: Future>(peer: Peer, connect: F) -> ConnectingTo<F> {
    ConnectingTo {
        peer,
        connect: Box::pin(connect),
    }
}

/// The future of [`connecting_to`].
#[derive(Debug)]
pub struct ConnectingTo<F> {
    peer: Peer,
    connect: Pin<Box<F>>,
}

impl<F: Future> Future for ConnectingTo<F> {
    type Output = F::Output;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        /// Puts the peer of before back, also when the poll panics.
        struct Before(Peer);
        impl Drop for Before {
            fn drop(&mut self) {
                CONNECTING_TO.set(self.0);
            }
        }
        let _before = Before(CONNECTING_TO.replace(self.peer));
        self.connect.as_mut().poll(cx)
    }
}

/// A key exchange group that counts the exchanges a client completes with it.
#[derive(Debug)]
struct Counted(&'static dyn SupportedKxGroup);

impl SupportedKxGroup for Counted {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        Ok(Box::new(CountedExchange(self.0.start()?)))
    }

    /// The side of a server, which is not counted here.
    fn start_and_complete(&self, peer_pub_key: &[u8]) -> Result<CompletedKeyExchange, Error> {
        self.0.start_and_complete(peer_pub_key)
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        self.0.ffdhe_group()
    }

    fn name(&self) -> NamedGroup {
        self.0.name()
    }

    fn fips(&self) -> bool {
        self.0.fips()
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        self.0.usable_for_version(version)
    }
}

/// One key exchange of a [`Counted`] group, started.
struct CountedExchange(Box<dyn ActiveKeyExchange>);

impl ActiveKeyExchange for CountedExchange {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let group = self.0.group();
        let secret = self.0.complete(peer_pub_key)?;
        count(group);
        Ok(secret)
    }

    fn complete_for_tls_version(
        self: Box<Self>,
        peer_pub_key: &[u8],
        tls_version: &SupportedProtocolVersion,
    ) -> Result<SharedSecret, Error> {
        let group = self.0.group();
        let secret = self.0.complete_for_tls_version(peer_pub_key, tls_version)?;
        count(group);
        Ok(secret)
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        self.0.hybrid_component()
    }

    /// The peer took the older half of a hybrid group on its own: that group is counted.
    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, Error> {
        let group = self.0.hybrid_component().map(|(group, _)| group);
        let secret = self.0.complete_hybrid_component(peer_pub_key)?;
        if let Some(group) = group {
            count(group);
        }
        Ok(secret)
    }

    fn pub_key(&self) -> &[u8] {
        self.0.pub_key()
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        self.0.ffdhe_group()
    }

    fn group(&self) -> NamedGroup {
        self.0.group()
    }
}

/// Runs each connect of an HTTP client inside [`connecting_to`].
#[cfg(feature = "http")]
#[derive(Debug, Clone, Copy)]
pub(crate) struct ConnectingToLayer(pub(crate) Peer);

#[cfg(feature = "http")]
impl<S> tower_layer::Layer<S> for ConnectingToLayer {
    type Service = ConnectingToService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        ConnectingToService {
            peer: self.0,
            inner,
        }
    }
}

/// The connector of [`ConnectingToLayer`].
#[cfg(feature = "http")]
#[derive(Debug, Clone)]
pub(crate) struct ConnectingToService<S> {
    peer: Peer,
    inner: S,
}

#[cfg(feature = "http")]
impl<S: tower_service::Service<R>, R> tower_service::Service<R> for ConnectingToService<S> {
    type Response = S::Response;
    type Error = S::Error;
    type Future = ConnectingTo<S::Future>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), S::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, to: R) -> Self::Future {
        connecting_to(self.peer, self.inner.call(to))
    }
}

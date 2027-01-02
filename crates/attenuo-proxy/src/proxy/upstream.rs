//! One mounted upstream, and the only way to a request to it.
//!
//! The fields are private to this module, and the values are made in one order:
//!
//! 1. [`Upstream`]: where the upstream is and which credential it takes (none, a shared one,
//!    or each user's own). It cannot send anything;
//! 2. [`Caller`]: the upstream as used by the chain of one verified token
//!    ([`Upstream::for_caller`]), made by the credential gate. For a user's own credential it
//!    holds the [`CredentialKey`] of that chain;
//! 3. [`Sender`]: the caller with the credential its requests go out with
//!    ([`Caller::sender`]). It builds every request to the upstream ([`Sender::request`]) and
//!    knows what to search the answers for ([`Sender::secrets`]).
//!
//! So a request to an upstream that takes users' credentials cannot be built without one, and
//! a credential made for another user, agent list or URL never becomes a [`Sender`].

use std::future::Future;
use std::sync::Arc;

use attenuo_core::DelegationChain;
use axum::http::{HeaderMap, Method, StatusCode};
use serde_json::Value;
use time::OffsetDateTime;

use super::FORWARD_RESPONSE_HEADERS;
use crate::credential::UpstreamCredential;
use crate::guard::EndsWhen;
use crate::log_window::{bounded_error, LogWindow};
use crate::user_credential::{
    CredentialKey, SearchList, SignIn, UserCredential, UserCredentialError, UserCredentialSource,
};

/// One mounted upstream: where it is, the credential its requests carry, the client that sends
/// them, and the requests of its own it may send to the client.
pub(super) struct Upstream {
    /// [`crate::UpstreamConfig::name`].
    name: String,
    url: String,
    credential: ConfiguredCredential,
    client: reqwest::Client,
    /// [`crate::UpstreamConfig::allow_sampling`].
    pub(super) allow_sampling: bool,
    /// [`crate::UpstreamConfig::allow_elicitation`].
    pub(super) allow_elicitation: bool,
    /// The refusals being sent to this upstream
    /// ([`super::upstream_requests::MAX_ANSWERS_IN_FLIGHT`]).
    pub(super) answers_in_flight: Arc<tokio::sync::Semaphore>,
    /// The bound on the line of a credential made for another key ([`made_for`]).
    logs: Arc<LogWindow>,
}

/// Which credential the requests to an upstream carry. One kind, so there is no falling back
/// from one to another.
pub(super) enum ConfiguredCredential {
    /// None.
    Nothing,
    /// [`crate::ProxyConfig::credentials`] for this upstream: one secret for every user
    /// (ADR-0030).
    Shared(Arc<UpstreamCredential>),
    /// [`crate::ProxyConfig::user_credentials`] for this upstream: each user's own (ADR-0046).
    PerUser(Arc<dyn UserCredentialSource>),
}

impl Upstream {
    /// The upstream `name` at `url`, reached with `client`, whose requests carry `credential`.
    /// It allows no request of its own. `logs` are the router's.
    pub(super) fn new(
        name: String,
        url: String,
        credential: ConfiguredCredential,
        client: reqwest::Client,
        logs: Arc<LogWindow>,
    ) -> Self {
        Self {
            name,
            url,
            credential,
            client,
            allow_sampling: false,
            allow_elicitation: false,
            answers_in_flight: Arc::new(tokio::sync::Semaphore::new(
                super::upstream_requests::MAX_ANSWERS_IN_FLIGHT,
            )),
            logs,
        }
    }

    /// Do its requests carry a credential, of any kind? Its gate and its echo check depend on
    /// it.
    pub(super) fn has_credential(&self) -> bool {
        !matches!(self.credential, ConfiguredCredential::Nothing)
    }

    /// The kind of credential added, for the decision record: `bearer` or `header`, or the
    /// source's [`UserCredentialSource::record_value`].
    pub(super) fn credential_kind(&self) -> Option<&'static str> {
        match &self.credential {
            ConfiguredCredential::Nothing => None,
            ConfiguredCredential::Shared(c) => Some(c.kind().as_str()),
            ConfiguredCredential::PerUser(s) => Some(s.record_value()),
        }
    }

    /// This upstream as used by `chain`, the chain of the verified token of a request. `None`
    /// when it takes users' credentials and its source does not serve the user of `chain`
    /// ([`UserCredentialSource::user_key`]).
    pub(super) fn for_caller(self: &Arc<Self>, chain: &DelegationChain) -> Option<Caller> {
        let access = match &self.credential {
            ConfiguredCredential::Nothing => Access::Nothing,
            ConfiguredCredential::Shared(c) => Access::Shared(c.clone()),
            ConfiguredCredential::PerUser(source) => Access::User {
                source: source.clone(),
                key: CredentialKey::of(source.as_ref(), &self.name, &self.url, chain)?,
            },
        };
        Some(Caller {
            upstream: self.clone(),
            access,
        })
    }
}

/// An upstream as used by one verified chain. See the module's head.
pub(super) struct Caller {
    upstream: Arc<Upstream>,
    access: Access,
}

/// What the upstream's [`ConfiguredCredential`] is for this caller, kind for kind.
enum Access {
    Nothing,
    Shared(Arc<UpstreamCredential>),
    User {
        source: Arc<dyn UserCredentialSource>,
        key: CredentialKey,
    },
}

impl Caller {
    pub(super) fn upstream(&self) -> &Upstream {
        &self.upstream
    }

    /// Can the source of this caller's credentials have its users sign in
    /// ([`UserCredentialSource::has_sign_in`])? `false` without a source.
    pub(super) fn has_sign_in(&self) -> bool {
        matches!(&self.access, Access::User { source, .. } if source.has_sign_in())
    }

    /// The sign-in this caller's user needs before a request can be sent, when the source says
    /// so ([`UserCredentialSource::sign_in_needed`]).
    pub(super) async fn sign_in_needed(&self) -> Option<SignIn> {
        match &self.access {
            Access::User { source, key } if source.has_sign_in() => {
                sign_in_of(key, source.sign_in_needed(key).await?, &self.upstream)
            }
            _ => None,
        }
    }

    /// The sender of this caller's requests, and whether the caller waited for its credential:
    /// always `false` for a shared credential or none, which are at hand. For a user's own the
    /// source is asked, and it counts as a wait when the source says so or did not answer at
    /// once.
    ///
    /// # Errors
    ///
    /// The source's [`UserCredentialError`], and [`UserCredentialError::BrokerUnusable`] when
    /// its answer is a credential for another key or a sign-in of another user: the one is not
    /// sent, and the other not shown.
    pub(super) async fn sender(&self) -> Result<(Sender, bool), UserCredentialError> {
        let (sent, waited) = match &self.access {
            Access::Nothing => (Sent::Nothing, false),
            Access::Shared(c) => (Sent::Shared(c.clone()), false),
            Access::User { source, key } => {
                let (answer, was_pending) = noting_wait(source.credential(key)).await;
                let (credential, said_waited) = match answer {
                    Ok(obtained) => obtained.into_parts(),
                    Err(UserCredentialError::SignInRequired(sign_in)) => {
                        return Err(sign_in_of(key, sign_in, &self.upstream).map_or(
                            UserCredentialError::BrokerUnusable,
                            UserCredentialError::SignInRequired,
                        ))
                    }
                    Err(e) => return Err(e),
                };
                let credential = made_for(key, credential, &self.upstream)
                    .ok_or(UserCredentialError::BrokerUnusable)?;
                let source = source.clone();
                (
                    Sent::User { source, credential },
                    was_pending || said_waited,
                )
            }
        };
        let sender = Sender {
            upstream: self.upstream.clone(),
            sent,
        };
        Ok((sender, waited))
    }
}

/// The output of `future`, and whether it was not ready when first asked.
async fn noting_wait<F: Future>(future: F) -> (F::Output, bool) {
    let mut future = std::pin::pin!(future);
    let mut waited = false;
    let output = std::future::poll_fn(|cx| {
        let polled = future.as_mut().poll(cx);
        waited |= polled.is_pending();
        polled
    })
    .await;
    (output, waited)
}

/// `credential`, when it was made for exactly `key`: this upstream and URL, this user, these
/// agents. Any other is a fault of the source and is not sent. It is logged without naming
/// anyone, at the pace of the requests: one error line per upstream and window.
fn made_for(
    key: &CredentialKey,
    credential: UserCredential,
    upstream: &Upstream,
) -> Option<UserCredential> {
    if credential.key() == key {
        return Some(credential);
    }
    bounded_error!(
        upstream
            .logs
            .admit(&format!("credential_for_another_key\0{}", upstream.name)),
        server = ?upstream.name,
        "the credential source answered with a credential made for another user, agent list or \
         upstream URL; it is not sent"
    );
    None
}

/// `sign_in`, when it was made for exactly the user of `key` at this upstream. Any other is a
/// fault of the source, and its link does not reach the agent. Logged as in [`made_for`].
fn sign_in_of(key: &CredentialKey, sign_in: SignIn, upstream: &Upstream) -> Option<SignIn> {
    if sign_in.user() == key.user() {
        return Some(sign_in);
    }
    bounded_error!(
        upstream
            .logs
            .admit(&format!("sign_in_of_another_user\0{}", upstream.name)),
        server = ?upstream.name,
        "the credential source answered with the sign-in of another user or upstream URL; it is \
         not shown"
    );
    None
}

/// An upstream, and the credential the requests of one caller go out with. Cheap to clone.
#[derive(Clone)]
pub(super) struct Sender {
    upstream: Arc<Upstream>,
    sent: Sent,
}

#[derive(Clone)]
enum Sent {
    /// The upstream takes none.
    Nothing,
    /// The upstream's own.
    Shared(Arc<UpstreamCredential>),
    /// A credential made for the caller's key ([`made_for`]).
    User {
        source: Arc<dyn UserCredentialSource>,
        credential: UserCredential,
    },
}

impl Sender {
    pub(super) fn upstream(&self) -> &Upstream {
        &self.upstream
    }

    /// The credential the requests carry.
    fn credential(&self) -> Option<&UpstreamCredential> {
        match &self.sent {
            Sent::Nothing => None,
            Sent::Shared(c) => Some(c),
            Sent::User { credential, .. } => Some(credential.credential()),
        }
    }

    /// `headers` as they go to the upstream: with the credential set last, so it replaces any
    /// header of the same name already there (ADR-0030). The only path by which a request to
    /// an upstream gets its headers.
    fn headers(&self, mut headers: HeaderMap) -> HeaderMap {
        if let Some(c) = self.credential() {
            headers.insert(c.header().clone(), c.value().clone());
        }
        headers
    }

    /// A `method` request to the upstream with `headers` ([`Sender::headers`]).
    pub(super) fn request(&self, method: Method, headers: HeaderMap) -> reqwest::RequestBuilder {
        self.upstream
            .client
            .request(method, &self.upstream.url)
            .headers(self.headers(headers))
    }

    /// The sender for a request the proxy sends on its own, after one that this sender sent:
    /// with the newest credential in memory for the same user, agents and upstream, else with
    /// this one's. Nothing is fetched.
    pub(super) fn for_own_request(&self) -> Sender {
        let mut own = self.clone();
        if let Sent::User { source, credential } = &mut own.sent {
            let newest = source
                .newest(credential.key())
                .and_then(|c| made_for(credential.key(), c, &self.upstream));
            if let Some(newest) = newest {
                *credential = newest;
            }
        }
        own
    }

    /// The upstream answered a request of this sender with `status`. When it refuses the
    /// credential ([`super::refuses_proxy_auth`]), the source is told which one, and may
    /// answer that the user has to sign in again ([`UserCredentialSource::refused`]).
    pub(super) fn answered(&self, status: StatusCode) -> Option<SignIn> {
        match &self.sent {
            Sent::User { source, credential } if super::refuses_proxy_auth(status) => sign_in_of(
                credential.key(),
                source.refused(credential)?,
                &self.upstream,
            ),
            _ => None,
        }
    }

    /// When a `GET` listen stream opened by this sender must end
    /// ([`UserCredential::stream_end`]).
    pub(super) fn stream_end(&self) -> Option<OffsetDateTime> {
        match &self.sent {
            Sent::User { credential, .. } => credential.stream_end(),
            Sent::Nothing | Sent::Shared(_) => None,
        }
    }

    /// Asks the source whether the credential of a stream opened by this sender was withdrawn
    /// ([`UserCredentialSource::is_still_good`]).
    pub(super) fn stream_ends_when(&self) -> Option<EndsWhen> {
        match &self.sent {
            Sent::User { source, credential } => {
                let (source, credential) = (source.clone(), credential.clone());
                let ended = move || !source.is_still_good(&credential);
                Some(EndsWhen(Arc::new(ended)))
            }
            Sent::Nothing | Sent::Shared(_) => None,
        }
    }

    /// What to search an answer of the upstream for (ADR-0030, ADR-0046 section 6): the
    /// credential this sender sent, and every other one the source lists for the same user at
    /// this upstream now. `None` without a credential. Asked again for each answer and each
    /// event, as the list changes.
    pub(super) fn secrets(&self) -> Option<Secrets<'_>> {
        let sent = self.credential()?;
        let others = match &self.sent {
            Sent::User { source, credential } => {
                Some(source.to_search_for(credential.key().user()))
            }
            Sent::Nothing | Sent::Shared(_) => None,
        };
        Some(Secrets { sent, others })
    }

    /// [`Secrets::in_body`] with the secrets of now. `false` without a credential.
    pub(super) fn echoes_secret(&self, body: &[u8]) -> bool {
        self.secrets().is_some_and(|s| s.in_body(body))
    }

    /// [`Secrets::in_value`] with the secrets of now. `false` without a credential.
    pub(super) fn echoes_secret_in_value(&self, value: &Value) -> bool {
        self.secrets().is_some_and(|s| s.in_value(value))
    }

    /// Does a body read whole hold a secret: its raw bytes, or when it is JSON, its
    /// re-encoding ([`Secrets::in_value`])?
    pub(super) fn echoes_secret_in_whole_body(&self, body: &[u8]) -> bool {
        self.secrets().is_some_and(|s| {
            s.in_body(body) || serde_json::from_slice::<Value>(body).is_ok_and(|v| s.in_value(&v))
        })
    }

    /// Does a response header the proxy forwards ([`FORWARD_RESPONSE_HEADERS`]) hold a secret?
    pub(super) fn echoes_secret_in_headers(&self, headers: &HeaderMap) -> bool {
        self.secrets().is_some_and(|s| {
            FORWARD_RESPONSE_HEADERS.iter().any(|name| {
                headers
                    .get_all(*name)
                    .iter()
                    .any(|v| s.in_body(v.as_bytes()))
            })
        })
    }
}

/// The secrets an answer is searched for, at one moment ([`Sender::secrets`]).
pub(super) struct Secrets<'a> {
    sent: &'a UpstreamCredential,
    others: Option<SearchList>,
}

impl Secrets<'_> {
    /// Does `body` hold one of them as it was sent, byte for byte?
    fn in_body(&self, body: &[u8]) -> bool {
        self.sent.appears_in(body) || self.others.as_ref().is_some_and(|o| o.appears_in(body))
    }

    /// [`Secrets::in_body`] for a parsed JSON answer, re-encoded: a copy the upstream wrote
    /// with JSON escapes (`\/`, `\u0041`) is found here though not in the raw bytes.
    fn in_value(&self, value: &Value) -> bool {
        serde_json::to_vec(value).is_ok_and(|bytes| self.in_body(&bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credential::CredentialKind;
    use crate::testing::test_chain;
    use crate::user_credential::{CredentialUser, Obtained};
    use attenuo_core::{AgentId, Capability};
    use axum::http::{header, HeaderValue};

    const URL: &str = "https://u.example/mcp";

    fn upstream(name: &str, url: &str, credential: ConfiguredCredential) -> Arc<Upstream> {
        let client = attenuo_tls::http_client_builder(attenuo_tls::Peer::Other)
            .build()
            .unwrap();
        let logs = Arc::new(LogWindow::new(attenuo_core::clock::system_clock()));
        let upstream = Upstream::new(name.into(), url.into(), credential, client, logs);
        Arc::new(upstream)
    }

    fn shared(kind: CredentialKind, header: Option<&str>) -> ConfiguredCredential {
        let credential = UpstreamCredential::new(kind, header, "s3cr3t-0123456789", URL);
        ConfiguredCredential::Shared(Arc::new(credential.unwrap()))
    }

    fn alice() -> DelegationChain {
        test_chain("alice", "planner", [Capability::new("*", "*")])
    }

    async fn sender(upstream: &Arc<Upstream>) -> Sender {
        let caller = upstream.for_caller(&alice()).unwrap();
        let (sender, waited) = caller.sender().await.unwrap();
        assert!(!waited, "a credential at hand is no wait");
        sender
    }

    /// Every value of a header is searched, since every one of them reaches the agent.
    #[tokio::test]
    async fn a_secret_in_any_value_of_a_header_is_found() {
        let sender = sender(&upstream("u", URL, shared(CredentialKind::Bearer, None))).await;
        for name in FORWARD_RESPONSE_HEADERS {
            let mut headers = HeaderMap::new();
            for value in ["one", "two", "three"] {
                headers.append(*name, HeaderValue::from_static(value));
            }
            assert!(!sender.echoes_secret_in_headers(&headers));
            headers.append(*name, HeaderValue::from_static("x s3cr3t-0123456789"));
            assert!(sender.echoes_secret_in_headers(&headers), "{name}");
        }
    }

    /// ADR-0030: the credential is inserted last, replacing every value of its header that
    /// is already there, whatever its case; the other headers stay.
    #[tokio::test]
    async fn the_credential_is_set_last_and_replaces_its_header() {
        let mut before = HeaderMap::new();
        before.append(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer agent"),
        );
        before.append(header::AUTHORIZATION, HeaderValue::from_static("Basic x"));
        before.append("X-Api-Key", HeaderValue::from_static("agent-key"));
        before.insert(header::ACCEPT, HeaderValue::from_static("application/json"));

        let bearer = upstream("u", URL, shared(CredentialKind::Bearer, None));
        let out = sender(&bearer).await.headers(before.clone());
        let auth: Vec<&HeaderValue> = out.get_all(header::AUTHORIZATION).iter().collect();
        assert_eq!(
            auth,
            [&HeaderValue::from_static("Bearer s3cr3t-0123456789")]
        );
        assert!(auth[0].is_sensitive());
        assert_eq!(out["x-api-key"], "agent-key");
        assert_eq!(out[header::ACCEPT], "application/json");

        let key = upstream("u", URL, shared(CredentialKind::Header, Some("x-API-key")));
        let out = sender(&key).await.headers(before.clone());
        let keys: Vec<&HeaderValue> = out.get_all("x-api-key").iter().collect();
        assert_eq!(keys, [&HeaderValue::from_static("s3cr3t-0123456789")]);
        assert_eq!(out.get_all(header::AUTHORIZATION).iter().count(), 2);

        let none = upstream("u", URL, ConfiguredCredential::Nothing);
        assert_eq!(sender(&none).await.headers(before.clone()), before);
    }

    /// A source that gives everybody one credential, after `pending` polls, and says that the
    /// caller waited when `says_waited`.
    struct Fixed {
        credential: std::sync::Mutex<Option<UserCredential>>,
        pending: usize,
        says_waited: bool,
        /// What it answers in place of the credential.
        sign_in: std::sync::Mutex<Option<SignIn>>,
    }

    impl Fixed {
        fn new(pending: usize, says_waited: bool) -> Arc<Self> {
            Arc::new(Self {
                credential: std::sync::Mutex::default(),
                pending,
                says_waited,
                sign_in: std::sync::Mutex::default(),
            })
        }

        fn give(&self, chain: &DelegationChain, name: &str, url: &str) -> UserCredential {
            let key = CredentialKey::of(self, name, url, chain).unwrap();
            let token = format!("token-of-{}-0123456789", chain.originating_user.subject);
            let credential = UserCredential::new(&key, &token, None).unwrap();
            *self.credential.lock().unwrap() = Some(credential.clone());
            credential
        }
    }

    #[async_trait::async_trait]
    impl UserCredentialSource for Fixed {
        fn record_value(&self) -> &'static str {
            "fixed"
        }
        fn user_key<'c>(&self, _upstream: &str, chain: &'c DelegationChain) -> Option<&'c str> {
            Some(&chain.originating_user.subject)
        }
        fn has_sign_in(&self) -> bool {
            true
        }
        async fn sign_in_needed(&self, _key: &CredentialKey) -> Option<SignIn> {
            self.sign_in.lock().unwrap().clone()
        }
        async fn credential(&self, key: &CredentialKey) -> Result<Obtained, UserCredentialError> {
            if let Some(sign_in) = self.sign_in.lock().unwrap().clone() {
                return Err(UserCredentialError::SignInRequired(sign_in));
            }
            for _ in 0..self.pending {
                tokio::task::yield_now().await;
            }
            let credential = self.newest(key).unwrap();
            Ok(if self.says_waited {
                Obtained::after_waiting(credential)
            } else {
                Obtained::at_once(credential)
            })
        }
        fn newest(&self, _key: &CredentialKey) -> Option<UserCredential> {
            self.credential.lock().unwrap().clone()
        }
        fn to_search_for(&self, _user: &CredentialUser) -> SearchList {
            SearchList::default()
        }
        fn refused(&self, _credential: &UserCredential) -> Option<SignIn> {
            self.sign_in.lock().unwrap().clone()
        }
    }

    /// Only a credential made for the caller's own key becomes a sender: not one of another
    /// user, issuer, agent list, upstream or URL. The newest one is held to the same.
    #[tokio::test]
    async fn a_credential_made_for_any_other_key_is_not_sent() {
        let source = Fixed::new(0, false);
        let up = upstream("u", URL, ConfiguredCredential::PerUser(source.clone()));
        let caller = up.for_caller(&alice()).unwrap();
        let own = source.give(&alice(), "u", URL);
        let (sender, _) = caller.sender().await.unwrap();
        let sent = |s: &Sender| s.headers(HeaderMap::new())[header::AUTHORIZATION].clone();
        assert_eq!(sent(&sender), own.credential().value());

        let mut other_issuer = alice();
        other_issuer.originating_user.issuer = "https://other-idp.test".into();
        let mut longer = alice();
        let mut hop = longer.hops[0].clone();
        hop.agent = AgentId::new("coder");
        longer.hops.push(hop);
        let caps = || [Capability::new("*", "*")];
        let others = [
            (test_chain("bob", "planner", caps()), "u", URL),
            (test_chain("alice", "coder", caps()), "u", URL),
            (other_issuer, "u", URL),
            (longer, "u", URL),
            (alice(), "v", URL),
            (alice(), "u", "https://elsewhere.example/mcp"),
        ];
        for (chain, name, url) in others {
            let theirs = source.give(&chain, name, url);
            let refused = caller.sender().await.map(|_| ());
            assert_eq!(refused, Err(UserCredentialError::BrokerUnusable));
            assert_eq!(theirs.key().user().url(), url);
            let after = sender.for_own_request();
            assert_eq!(sent(&after), own.credential().value(), "{theirs:?}");
        }
        source.give(&alice(), "u", URL);
        assert!(caller.sender().await.is_ok());
    }

    /// Only a sign-in made for the caller's own user at this upstream is passed on, by each of
    /// the three ways a source can give one. Another agent of the same user gets it too.
    #[tokio::test]
    async fn a_sign_in_made_for_another_user_is_not_shown() {
        let source = Fixed::new(0, false);
        let up = upstream("u", URL, ConfiguredCredential::PerUser(source.clone()));
        let caller = up.for_caller(&alice()).unwrap();
        source.give(&alice(), "u", URL);
        let (sender, _) = caller.sender().await.unwrap();

        let mut other_issuer = alice();
        other_issuer.originating_user.issuer = "https://other-idp.test".into();
        let caps = || [Capability::new("*", "*")];
        for (chain, name, url, shown) in [
            (alice(), "u", URL, true),
            (test_chain("alice", "coder", caps()), "u", URL, true),
            (test_chain("bob", "planner", caps()), "u", URL, false),
            (other_issuer, "u", URL, false),
            (alice(), "v", URL, false),
            (alice(), "u", "https://elsewhere.example/mcp", false),
        ] {
            let key = CredentialKey::of(source.as_ref(), name, url, &chain).unwrap();
            let sign_in = SignIn::new(key.user(), "Sign in.").unwrap();
            *source.sign_in.lock().unwrap() = Some(sign_in.clone());
            let expected = shown.then(|| sign_in.clone());
            assert_eq!(caller.sign_in_needed().await, expected, "{key:?}");
            assert_eq!(sender.answered(StatusCode::UNAUTHORIZED), expected);
            assert_eq!(sender.answered(StatusCode::OK), None);
            let error = caller.sender().await.map(|_| ()).unwrap_err();
            let expected = if shown {
                UserCredentialError::SignInRequired(sign_in)
            } else {
                UserCredentialError::BrokerUnusable
            };
            assert_eq!(error, expected);
        }
    }

    /// The caller waited when the source says so, and also when it did not answer at once
    /// although it says it did.
    #[tokio::test]
    async fn a_wait_counts_whether_the_source_says_so_or_not() {
        for (pending, says_waited, waited) in [
            (0, false, false),
            (0, true, true),
            (1, false, true),
            (3, true, true),
        ] {
            let source = Fixed::new(pending, says_waited);
            source.give(&alice(), "u", URL);
            let up = upstream("u", URL, ConfiguredCredential::PerUser(source));
            let (_, got) = up.for_caller(&alice()).unwrap().sender().await.unwrap();
            assert_eq!(got, waited, "{pending} polls, says {says_waited}");
        }
    }
}

//! A credential of the run's own user for an upstream (ADR-0046): asked for per request from a
//! [`UserCredentialSource`], where [`crate::credential`] holds one secret per upstream that is
//! the same for every user.
//!
//! A source is given through the Rust API
//! ([`crate::ProxyConfig::with_user_credential_source`]). The server gives one to each upstream
//! with `[upstreams.credential] kind = "user_exchange"`.
//!
//! The worst failure here is one user's credential sent for another user. So the types carry
//! who a credential is for, from the verified chain to the request that sends it:
//!
//! - a [`CredentialKey`] names the upstream (its name and its URL), the issuer and key of the
//!   user, and the list of agents. It is made in one place, from the chain of a verified token
//!   ([`CredentialKey::of`]), and compared whole. A source is asked with it and never sees the
//!   request, so nothing an agent sends can name a user;
//! - a [`UserCredential`] is made for one [`CredentialKey`] and keeps it. The proxy sends a
//!   credential only when its key equals the key it asked with. A source whose memory mixes up
//!   two users gets a refusal for that call, and nothing is sent;
//! - inside the proxy a request to an upstream can be built only from a value that holds the
//!   credential it goes out with (`Sender` in `proxy/upstream.rs`), and that value is made only
//!   from the answer of the source for the caller. There is no way from an upstream with a
//!   source to a request without a credential.
//!
//! The router finds the source of an upstream by the name and URL the upstream had when the
//! source was set. The fields of [`crate::ProxyConfig`] are public, so both can change later,
//! and another entry can get the same name. An entry with the name but another URL is not
//! mounted. When no upstream has the name and URL a source was set for, the router mounts no
//! upstream that has no credential of its own, because any of them may be the one the source
//! was set for.
//!
//! When the source is asked, and what happens to its failures, is in `proxy.rs`: for a `POST`
//! after every message was decided and before the last lease check, for a `GET` or `DELETE`
//! before the last lease check. A denied call never reaches the source.
//!
//! A source can also say that the user has to sign in on a page first ([`SignIn`], ADR-0046
//! section 8). It is asked for that before the decision
//! ([`UserCredentialSource::sign_in_needed`]), and can say it in place of a credential, or when
//! the upstream refused one. A [`SignIn`] is made for one [`CredentialUser`] and keeps it, as a
//! credential does: the proxy gives an agent the link of its own user only.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use attenuo_core::{AgentId, DelegationChain};
use time::OffsetDateTime;

use crate::credential::{UpstreamCredential, MIN_SECRET_BYTES};
use crate::token_index::{Token, TokenIndex};

/// The longest user credential accepted, in bytes: a signed access token can be longer than
/// the [`crate::credential::MAX_SECRET_BYTES`] of a shared secret.
pub const MAX_USER_SECRET_BYTES: usize = 16_384;

/// Where the proxy gets the credential of a user for one upstream (ADR-0046), set with
/// [`crate::ProxyConfig::with_user_credential_source`].
///
/// A source serves one proxy. A [`CredentialKey`] does not name a tenant, so the proxies of
/// two tenants must not share a source.
///
/// Every method but [`credential`](Self::credential) and
/// [`sign_in_needed`](Self::sign_in_needed) is called on the request path or for each event of a
/// stream: it answers from memory, without I/O and without blocking.
#[async_trait]
pub trait UserCredentialSource: Send + Sync {
    /// What the audit record of an allowed call to the upstream says in
    /// [`attenuo_core::DecisionRecord::upstream_credential`], such as `user_exchange`. A fixed
    /// name, never a value.
    fn record_value(&self) -> &'static str;

    /// Can this source serve the user of `chain` at `upstream` at all, and under which key does
    /// it know them? `None` when it cannot: another identity provider, or a chain without the
    /// claim the source needs. The request is then refused with `403`
    /// [`crate::REASON_UPSTREAM_USER_NOT_ELIGIBLE`] before its body is read, and
    /// [`credential`](Self::credential) is not called.
    ///
    /// The source must take the answer from `chain`: usually the originating user's `subject`,
    /// or one of the attributes the identity provider vouched for. The lifetime does not enforce
    /// this: a `&'static str` fits it too, and would make every user the same one. A value that
    /// does not come from the chain breaks the rule that a credential belongs to the verified
    /// user, and the proxy cannot see it.
    fn user_key<'c>(&self, upstream: &str, chain: &'c DelegationChain) -> Option<&'c str>;

    /// Can this source have a user sign in? With `false`, the default,
    /// [`sign_in_needed`](Self::sign_in_needed) is never called.
    fn has_sign_in(&self) -> bool {
        false
    }

    /// Does the user of `key` have to sign in before a request of theirs can be sent? Asked for
    /// each request once its body was read, and before anything of it is decided. With an
    /// answer, nothing is decided, charged or sent, and one `deny` record says
    /// [`crate::REASON_UPSTREAM_SIGN_IN_REQUIRED`].
    ///
    /// It may read a store. It never contacts the upstream or whoever gives the credentials,
    /// and the source bounds how long it takes. A source that cannot tell now answers `None`,
    /// and the request goes on to its decision.
    async fn sign_in_needed(&self, key: &CredentialKey) -> Option<SignIn> {
        let _ = key;
        None
    }

    /// The credential to send for `key`, from memory or fetched now. Called only for a request
    /// that has something to forward, after every message of it was decided.
    ///
    /// The source bounds how long this takes. A client that goes away drops the call.
    ///
    /// # Errors
    ///
    /// A [`UserCredentialError`]. Nothing is sent then: there is no fallback to another
    /// credential or to none.
    async fn credential(&self, key: &CredentialKey) -> Result<Obtained, UserCredentialError>;

    /// The newest credential for `key` in memory, if any, for a request the proxy sends on its
    /// own (the `DELETE` of a session it refused, the refusal of an upstream's request). It
    /// must not fetch one.
    fn newest(&self, key: &CredentialKey) -> Option<UserCredential>;

    /// Every credential to search an answer of the upstream to this user for, now: all that the
    /// source got for `user`, through any of the user's agents, and that may still be valid.
    /// Read again for each answer and for each event of a stream. The proxy always searches for
    /// the credential the request itself carried too.
    fn to_search_for(&self, user: &CredentialUser) -> SearchList;

    /// May a stream that was opened with `credential` go on? Asked at each look at the stream
    /// ([`crate::ProxyConfig::stream_recheck`]). With `false` the stream ends as it does when its
    /// credential ends: without an error event and without a record, and the client opens it
    /// again. For a credential that was withdrawn before its time, because the user ended what it
    /// came from. The default is `true`.
    fn is_still_good(&self, credential: &UserCredential) -> bool {
        let _ = credential;
        true
    }

    /// The upstream answered `401` or `407` to a request that carried `credential`. The source
    /// drops that one, and not a newer one it may hold by now. The request is not sent again.
    ///
    /// With `None` the agent gets [`crate::REASON_UPSTREAM_AUTH_REFUSED`]. With a [`SignIn`], for
    /// a credential that only a new sign-in can replace, it is told that.
    fn refused(&self, credential: &UserCredential) -> Option<SignIn>;
}

/// The user a credential belongs to, at one upstream: the upstream's name and URL, the issuer
/// of the user's identity, and the key the source knows the user by
/// ([`UserCredentialSource::user_key`]). `Debug` does not show the user.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct CredentialUser(Arc<UserAtUpstream>);

#[derive(PartialEq, Eq, Hash)]
struct UserAtUpstream {
    upstream: String,
    url: String,
    issuer: String,
    user_key: String,
}

impl CredentialUser {
    /// The upstream's name.
    pub fn upstream(&self) -> &str {
        &self.0.upstream
    }

    /// The upstream's URL, the only one a credential of this user goes to.
    pub fn url(&self) -> &str {
        &self.0.url
    }

    /// The issuer of the identity the user signed in with.
    pub fn issuer(&self) -> &str {
        &self.0.issuer
    }

    /// The key the source knows the user by.
    pub fn user_key(&self) -> &str {
        &self.0.user_key
    }
}

impl std::fmt::Debug for CredentialUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialUser")
            .field("upstream", &self.0.upstream)
            .field("url", &self.0.url)
            .field("issuer", &self.0.issuer)
            .field("user_key", &"[not shown]")
            .finish()
    }
}

/// Whom one credential is for: the user at an upstream ([`CredentialUser`]) and the agents that
/// act for them, in order. Two are equal only when every part is. A source that remembers
/// credentials uses the whole of it as the key of its memory.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CredentialKey {
    user: CredentialUser,
    agents: Arc<[AgentId]>,
}

impl CredentialKey {
    /// The key of the user and agents of `chain` at the upstream `name` with this `url`, or
    /// `None` when `source` does not serve that user or `chain` has no hop. The only way to
    /// make one: the issuer and the agents are always those of the chain.
    pub fn of(
        source: &dyn UserCredentialSource,
        name: &str,
        url: &str,
        chain: &DelegationChain,
    ) -> Option<Self> {
        let user_key = source.user_key(name, chain)?;
        if user_key.is_empty() || chain.hops.is_empty() {
            return None;
        }
        Some(Self {
            user: CredentialUser(Arc::new(UserAtUpstream {
                upstream: name.to_owned(),
                url: url.to_owned(),
                issuer: chain.originating_user.issuer.clone(),
                user_key: user_key.to_owned(),
            })),
            agents: chain.hops.iter().map(|h| h.agent.clone()).collect(),
        })
    }

    /// The user, whatever the agents.
    pub fn user(&self) -> &CredentialUser {
        &self.user
    }

    /// The agents that act for the user, the first one the user started first.
    pub fn agents(&self) -> &[AgentId] {
        &self.agents
    }
}

/// A credential of one user for one upstream, sent as `Authorization: Bearer <token>`. It keeps
/// the [`CredentialKey`] it was made for, and the proxy sends it for that key only. Cheap to
/// clone. `Debug` never shows the token.
#[derive(Clone)]
pub struct UserCredential(Arc<Held>);

struct Held {
    key: CredentialKey,
    credential: UpstreamCredential,
    stream_end: Option<OffsetDateTime>,
}

/// A token that cannot be a user credential. The text says the rule, never the token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "the token is not {MIN_SECRET_BYTES} to {MAX_USER_SECRET_BYTES} characters of a bearer token \
     (letters, digits and -._~+/, with = only at the end)"
)]
pub struct InvalidUserToken;

/// Can `token` be a user credential: [`MIN_SECRET_BYTES`] to [`MAX_USER_SECRET_BYTES`] bytes in
/// the form of a bearer token (`b64token`, RFC 6750 section 2.1)? That is letters, digits and
/// `-._~+/`, and then `=` only at the end. JSON has to escape none of them, so an answer that
/// repeats a token holds it as it is.
pub fn is_bearer_token(token: &str) -> bool {
    let start = token.trim_end_matches('=');
    let allowed = |b: u8| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b);
    (MIN_SECRET_BYTES..=MAX_USER_SECRET_BYTES).contains(&token.len())
        && !start.is_empty()
        && start.bytes().all(allowed)
}

impl UserCredential {
    /// The credential `token` of the user and agents of `key`. `stream_end` is the time at
    /// which a `GET` listen stream opened with it must end, usually when the token expires;
    /// `None`: at no time of its own.
    ///
    /// The header value is marked sensitive, as a shared credential's
    /// ([`UpstreamCredential::new`]), and the copy made to build it is zeroed.
    ///
    /// # Errors
    ///
    /// [`InvalidUserToken`] for a token that [`is_bearer_token`] refuses.
    pub fn new(
        key: &CredentialKey,
        token: &str,
        stream_end: Option<OffsetDateTime>,
    ) -> Result<Self, InvalidUserToken> {
        if !is_bearer_token(token) {
            return Err(InvalidUserToken);
        }
        let credential = UpstreamCredential::bearer(token, key.user().url().to_owned())
            .map_err(|_| InvalidUserToken)?;
        Ok(Self(Arc::new(Held {
            key: key.clone(),
            credential,
            stream_end,
        })))
    }

    /// Whom it is for.
    pub fn key(&self) -> &CredentialKey {
        &self.0.key
    }

    /// When a `GET` listen stream opened with it must end.
    pub fn stream_end(&self) -> Option<OffsetDateTime> {
        self.0.stream_end
    }

    /// Has `other` the same token, whatever user, agents and upstream the two are for? For the
    /// memory of a source, which counts one token once.
    pub fn has_same_token(&self, other: &Self) -> bool {
        self.0.credential.secret() == other.0.credential.secret()
    }

    /// The header and value, for the request to the upstream only.
    pub(crate) fn credential(&self) -> &UpstreamCredential {
        &self.0.credential
    }
}

/// The same token for the same [`CredentialKey`].
impl PartialEq for UserCredential {
    fn eq(&self, other: &Self) -> bool {
        self.0.key == other.0.key && self.0.credential == other.0.credential
    }
}

impl Eq for UserCredential {}

impl std::fmt::Debug for UserCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserCredential")
            .field("key", &self.0.key)
            .field("token", &"[redacted]")
            .field("stream_end", &self.0.stream_end)
            .finish()
    }
}

/// What [`UserCredentialSource::credential`] answers: the credential, and whether the caller
/// waited for it. After a wait the proxy checks the run's leases again before it sends
/// anything, because the run may have been revoked meanwhile. It also does so whenever the
/// source did not answer at once, whatever the source says.
#[derive(Debug, Clone)]
pub struct Obtained {
    credential: UserCredential,
    waited: bool,
}

impl Obtained {
    /// The credential was in memory and the caller did not wait.
    pub fn at_once(credential: UserCredential) -> Self {
        Self {
            credential,
            waited: false,
        }
    }

    /// The caller waited: the credential was fetched for it, or it waited for the fetch of
    /// another caller.
    pub fn after_waiting(credential: UserCredential) -> Self {
        Self {
            credential,
            waited: true,
        }
    }

    pub(crate) fn into_parts(self) -> (UserCredential, bool) {
        (self.credential, self.waited)
    }
}

/// The longest text of a [`SignIn`], in characters.
const MAX_SIGN_IN_TEXT: usize = 500;
/// The longest address of a [`SignIn`]'s page, in bytes.
const MAX_SIGN_IN_URL: usize = 2_048;
/// The longest `elicitationId` of a [`SignIn`], in bytes.
const MAX_ELICITATION_ID: usize = 256;

/// The user has to sign in on a page before their credential can be had (ADR-0046 section 8):
/// what the source says to them, and the page when there is one. It keeps the
/// [`CredentialUser`] it was made for, and the proxy gives it to an agent of that user only.
///
/// The text and the address go to the agent and its client. The source puts no name of a user,
/// no token and no other secret in them. The proxy puts them in the answer alone, and `Debug`
/// shows none of them. Cheap to clone.
#[derive(Clone, PartialEq, Eq)]
pub struct SignIn(Arc<Asked>);

#[derive(Clone, PartialEq, Eq)]
struct Asked {
    user: CredentialUser,
    text: String,
    page: Option<SignInPage>,
}

#[derive(Clone, PartialEq, Eq)]
struct SignInPage {
    url: String,
    elicitation_id: String,
}

/// A text, an address or an id that a [`SignIn`] does not take. It says the rule, never the
/// value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InvalidSignIn {
    /// The text is empty, too long, or has a control character.
    #[error("the text is not 1 to {MAX_SIGN_IN_TEXT} characters without a control character")]
    Text,
    /// The address is not one a user can be sent to.
    #[error(
        "the address is not an https URL, or an http one of a loopback host, of at most \
         {MAX_SIGN_IN_URL} visible ASCII characters and without user information"
    )]
    Url,
    /// The `elicitationId` is empty, too long, or not visible ASCII.
    #[error("the elicitation id is not 1 to {MAX_ELICITATION_ID} visible ASCII characters")]
    ElicitationId,
}

impl SignIn {
    /// `user` has to sign in, and `text` says to them for what. There is no page to open.
    ///
    /// # Errors
    ///
    /// [`InvalidSignIn::Text`].
    pub fn new(user: &CredentialUser, text: &str) -> Result<Self, InvalidSignIn> {
        let length = text.chars().take(MAX_SIGN_IN_TEXT + 1).count();
        if !(1..=MAX_SIGN_IN_TEXT).contains(&length) || text.chars().any(char::is_control) {
            return Err(InvalidSignIn::Text);
        }
        Ok(Self(Arc::new(Asked {
            user: user.clone(),
            text: text.to_owned(),
            page: None,
        })))
    }

    /// With the page at `url`, and the `elicitationId` of this one question (MCP specification
    /// 2025-11-25, URL mode elicitation).
    ///
    /// # Errors
    ///
    /// [`InvalidSignIn::Url`] and [`InvalidSignIn::ElicitationId`].
    pub fn with_page(self, url: &str, elicitation_id: &str) -> Result<Self, InvalidSignIn> {
        if !is_page_url(url) {
            return Err(InvalidSignIn::Url);
        }
        if !(1..=MAX_ELICITATION_ID).contains(&elicitation_id.len())
            || !elicitation_id.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(InvalidSignIn::ElicitationId);
        }
        let mut asked = Arc::unwrap_or_clone(self.0);
        asked.page = Some(SignInPage {
            url: url.to_owned(),
            elicitation_id: elicitation_id.to_owned(),
        });
        Ok(Self(Arc::new(asked)))
    }

    /// Whom it is for.
    pub fn user(&self) -> &CredentialUser {
        &self.0.user
    }

    /// What the source says to the user.
    pub fn text(&self) -> &str {
        &self.0.text
    }

    /// The address of the page, and the `elicitationId`.
    pub fn page(&self) -> Option<(&str, &str)> {
        let page = self.0.page.as_ref()?;
        Some((&page.url, &page.elicitation_id))
    }
}

/// Can a user be sent to `url` ([`InvalidSignIn::Url`])?
fn is_page_url(url: &str) -> bool {
    if url.len() > MAX_SIGN_IN_URL || !crate::auth::is_challenge_url(url) {
        return false;
    }
    reqwest::Url::parse(url).is_ok_and(|parsed| {
        let safe = match parsed.scheme() {
            "https" => true,
            "http" => crate::proxy::is_loopback(&parsed),
            _ => false,
        };
        safe && parsed.username().is_empty() && parsed.password().is_none()
    })
}

impl std::fmt::Debug for SignIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignIn")
            .field("user", &self.0.user)
            .field("has_page", &self.0.page.is_some())
            .finish_non_exhaustive()
    }
}

/// Why a user's credential cannot be had. Its `Display` and `Debug` hold no text of the source,
/// so nothing secret can reach a log line through it. The source logs what an operator needs.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UserCredentialError {
    /// The user has to sign in first: the text and the page of the [`SignIn`] go to the agent.
    /// [`crate::REASON_UPSTREAM_SIGN_IN_REQUIRED`].
    #[error("the user has to sign in first")]
    SignInRequired(SignIn),
    /// The broker does not give this user a credential: unknown there, not linked, or blocked.
    /// `502` [`crate::REASON_UPSTREAM_USER_REFUSED`].
    #[error("the broker refused the user")]
    UserRefused,
    /// The broker refuses attenuo itself, or its answer cannot be used: an operator has to act.
    /// `502` [`crate::REASON_UPSTREAM_CREDENTIAL_UNAVAILABLE`].
    #[error("the broker cannot be used")]
    BrokerUnusable,
    /// No credential can be had now, and a later request may get one. `503` with `Retry-After`,
    /// [`crate::REASON_UPSTREAM_CREDENTIAL_UNAVAILABLE`].
    #[error("no credential can be had now")]
    Unavailable {
        /// `Retry-After`, in seconds (at least 1 is sent).
        retry_after_seconds: u64,
    },
    /// The keys that open what is stored for the user cannot be had now. `503` with
    /// `Retry-After`, [`crate::REASON_ENCRYPTION_KEY_UNAVAILABLE`].
    #[error("the keys of the stored credential are unavailable")]
    KeysUnavailable {
        /// `Retry-After`, in seconds (at least 1 is sent).
        retry_after_seconds: u64,
    },
    /// The signer that states who the user is gave no signature. `503` with `Retry-After`,
    /// [`crate::REASON_SIGNER_UNAVAILABLE`].
    #[error("the signer is unavailable")]
    SignerUnavailable {
        /// `Retry-After`, in seconds (at least 1 is sent).
        retry_after_seconds: u64,
    },
}

/// The credentials to search an upstream's answer for
/// ([`UserCredentialSource::to_search_for`]). Cheap to clone, so a source can keep one per user
/// and make a new one only when it changes. `Debug` shows how many it holds.
#[derive(Clone, Default)]
pub struct SearchList(Arc<Listed>);

#[derive(Default)]
struct Listed {
    credentials: Vec<UserCredential>,
    /// Made by the first search, so that a list which is made and not used costs little.
    index: OnceLock<TokenIndex>,
}

/// So many tokens are searched for one after the other, which takes no longer than one pass with
/// an index.
const FEW: usize = 4;

impl SearchList {
    /// Does `body` hold one of the tokens byte for byte ([`UpstreamCredential::appears_in`])?
    /// It goes over `body` once, however many tokens there are. Only for tokens that end
    /// with one short text over and over it may search for one after the other.
    pub fn appears_in(&self, body: &[u8]) -> bool {
        let credentials = &self.0.credentials;
        let found = (credentials.len() > FEW)
            .then(|| self.0.index.get_or_init(|| TokenIndex::of(credentials)))
            .and_then(|index| index.find(credentials, body));
        found.unwrap_or_else(|| credentials.iter().any(|c| c.credential().appears_in(body)))
    }

    /// How many credentials it holds.
    pub fn len(&self) -> usize {
        self.0.credentials.len()
    }

    /// It holds none.
    pub fn is_empty(&self) -> bool {
        self.0.credentials.is_empty()
    }
}

impl Token for UserCredential {
    fn bytes(&self) -> &[u8] {
        self.credential().secret()
    }
}

impl FromIterator<UserCredential> for SearchList {
    fn from_iter<I: IntoIterator<Item = UserCredential>>(credentials: I) -> Self {
        Self(Arc::new(Listed {
            credentials: credentials.into_iter().collect(),
            index: OnceLock::new(),
        }))
    }
}

impl std::fmt::Debug for SearchList {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SearchList({} credentials)", self.len())
    }
}

/// A source that [`crate::ProxyConfig::with_user_credential_source`] does not take.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UserCredentialSourceError {
    /// No upstream of the config has this name.
    #[error("no upstream is named {0:?}")]
    UnknownUpstream(String),
    /// More than one upstream has this name, so which one the source is for is not known.
    #[error("more than one upstream is named {0:?}")]
    AmbiguousUpstream(String),
    /// The upstream has a shared credential or another source. It has one or the other, so that
    /// a call never goes out with a shared secret in place of the user's own.
    #[error("the upstream {0:?} already has a credential")]
    HasCredential(String),
}

/// The sources of the upstreams that take the user's own credential, by upstream name
/// ([`crate::ProxyConfig::user_credentials`]). Two are equal when they hold the same sources
/// under the same names and URLs. `Debug` lists names and record values.
#[derive(Clone, Default)]
pub struct UserCredentialSources(BTreeMap<String, SourceForUrl>);

/// A source, and the URL its upstream had when the source was set.
#[derive(Clone)]
struct SourceForUrl {
    url: String,
    source: Arc<dyn UserCredentialSource>,
}

impl UserCredentialSources {
    pub(crate) fn insert(
        &mut self,
        name: String,
        url: String,
        source: Arc<dyn UserCredentialSource>,
    ) {
        self.0.insert(name, SourceForUrl { url, source });
    }

    /// The source set for the upstream `name` at exactly `url`.
    pub(crate) fn get_for(&self, name: &str, url: &str) -> Option<&Arc<dyn UserCredentialSource>> {
        let entry = self.0.get(name).filter(|s| s.url == url)?;
        Some(&entry.source)
    }

    /// The source of the upstream named `name`.
    pub fn get(&self, name: &str) -> Option<&Arc<dyn UserCredentialSource>> {
        self.0.get(name).map(|s| &s.source)
    }

    /// The names of the upstreams that have a source.
    pub fn upstreams(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }

    /// No upstream has a source.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl PartialEq for UserCredentialSources {
    fn eq(&self, other: &Self) -> bool {
        self.0.len() == other.0.len()
            && self.0.iter().zip(&other.0).all(|((an, a), (bn, b))| {
                an == bn
                    && a.url == b.url
                    && std::ptr::addr_eq(Arc::as_ptr(&a.source), Arc::as_ptr(&b.source))
            })
    }
}

impl Eq for UserCredentialSources {}

impl std::fmt::Debug for UserCredentialSources {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_map()
            .entries(
                self.0
                    .iter()
                    .map(|(name, s)| (name, s.source.record_value())),
            )
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::test_chain;
    use attenuo_core::Capability;

    /// Knows users by one of the attributes their identity provider vouched for.
    struct ByAttribute(&'static str);

    #[async_trait]
    impl UserCredentialSource for ByAttribute {
        fn record_value(&self) -> &'static str {
            "by_attribute"
        }
        fn user_key<'c>(&self, _upstream: &str, chain: &'c DelegationChain) -> Option<&'c str> {
            chain.originating_user.attributes.get(self.0)?.as_str()
        }
        async fn credential(&self, _: &CredentialKey) -> Result<Obtained, UserCredentialError> {
            Err(UserCredentialError::BrokerUnusable)
        }
        fn newest(&self, _: &CredentialKey) -> Option<UserCredential> {
            None
        }
        fn to_search_for(&self, _: &CredentialUser) -> SearchList {
            SearchList::default()
        }
        fn refused(&self, _: &UserCredential) -> Option<SignIn> {
            None
        }
    }

    fn chain(oid: Option<&str>) -> DelegationChain {
        let mut chain = test_chain("alice", "planner", [Capability::new("*", "*")]);
        if let Some(oid) = oid {
            let attributes = &mut chain.originating_user.attributes;
            attributes.insert("oid".into(), oid.into());
        }
        chain
    }

    fn key(oid: Option<&str>) -> Option<CredentialKey> {
        CredentialKey::of(
            &ByAttribute("oid"),
            "u",
            "https://u.example/mcp",
            &chain(oid),
        )
    }

    #[test]
    fn a_key_holds_what_the_chain_says_and_there_is_none_without_a_user_or_an_agent() {
        let made = key(Some("0-1")).unwrap();
        assert_eq!(made.user().user_key(), "0-1");
        assert_eq!(made.user().issuer(), "https://idp.test");
        assert_eq!(made.user().upstream(), "u");
        assert_eq!(made.agents(), [AgentId::new("planner")]);
        assert_ne!(made, key(Some("0-2")).unwrap());
        assert_eq!(key(None), None);
        assert_eq!(key(Some("")), None);
        let mut no_hops = chain(Some("0-1"));
        no_hops.hops.clear();
        assert_eq!(
            CredentialKey::of(&ByAttribute("oid"), "u", "https://u.example/mcp", &no_hops),
            None
        );
    }

    #[test]
    fn a_token_is_held_to_its_bounds() {
        let key = key(Some("0-1")).unwrap();
        let make = |token: &str| UserCredential::new(&key, token, None);
        assert!(make(&"a".repeat(MIN_SECRET_BYTES)).is_ok());
        assert!(make(&"a".repeat(MAX_USER_SECRET_BYTES)).is_ok());
        for bad in [
            "a".repeat(MIN_SECRET_BYTES - 1),
            "a".repeat(MAX_USER_SECRET_BYTES + 1),
            "=".repeat(20),
            format!("{}=a", "a".repeat(20)),
            format!("={}", "a".repeat(20)),
            format!("{}\u{e9}", "a".repeat(20)),
        ] {
            assert_eq!(make(&bad), Err(InvalidUserToken));
        }
        // The length counts the `=` at the end.
        assert!(make(&format!("a{}", "=".repeat(MIN_SECRET_BYTES - 1))).is_ok());
        assert!(make(&format!("{}=", "a".repeat(MAX_USER_SECRET_BYTES))).is_err());
        // Every other character of ASCII, at the start, in the middle and at the end.
        let long = "a".repeat(20);
        for c in (0..=127).map(char::from) {
            let allowed = c.is_ascii_alphanumeric() || "-._~+/".contains(c);
            for (token, ok) in [
                (format!("{c}{long}"), allowed),
                (format!("{long}{c}{long}"), allowed),
                (format!("{long}{c}"), allowed || c == '='),
            ] {
                assert_eq!(make(&token).is_ok(), ok, "{c:?}");
            }
        }
    }

    /// A list finds each of its tokens, of a list of any length. A long one does so with its
    /// index, which is made by the first search and only once, and a short one needs none.
    #[test]
    fn a_list_of_any_length_finds_each_of_its_tokens() {
        let key = key(Some("0-1")).unwrap();
        for n in [0, 1, FEW, FEW + 1, 300] {
            let tokens: Vec<String> = (0..=n)
                .map(|i| format!("head.{i}.{}", format!("{i:03}").repeat(10)))
                .collect();
            let make = |t: &String| UserCredential::new(&key, t, None).unwrap();
            let list: SearchList = tokens[..n].iter().map(make).collect();
            assert_eq!((list.len(), list.is_empty()), (n, n == 0));
            for (i, token) in tokens.iter().enumerate() {
                assert!(list.0.index.get().is_none() || i > 0);
                // Next to bytes that are not UTF-8.
                let body = [&[0xff, 0xc3][..], token.as_bytes(), &[0xe2, 0x82]].concat();
                assert_eq!(list.clone().appears_in(&body), i < n, "{i} of {n}");
                assert!(!list.appears_in(&token.as_bytes()[..token.len() - 1]));
                assert_eq!(list.0.index.get().is_some(), n > FEW);
            }
        }
    }

    /// Tokens that repeat themselves, for which the index gives up, are found all the same.
    #[test]
    fn a_list_finds_tokens_that_repeat_themselves() {
        let key = key(Some("0-1")).unwrap();
        let tokens: Vec<String> = (0..10)
            .map(|i| format!("{i}{}", "a".repeat(4_000)))
            .collect();
        let make = |t: &String| UserCredential::new(&key, t, None).unwrap();
        let list: SearchList = tokens.iter().map(make).collect();
        let body = format!("{}!", "a".repeat(3_999)).repeat(5);
        assert!(!list.appears_in(body.as_bytes()));
        let index = list.0.index.get().unwrap();
        assert_eq!(index.find(&list.0.credentials, body.as_bytes()), None);
        for token in &tokens {
            assert!(list.appears_in(format!("{body}{token}{body}").as_bytes()));
        }
    }

    #[test]
    fn debug_shows_neither_the_token_nor_the_user() {
        let key = key(Some("person-77")).unwrap();
        let token = "x".repeat(40);
        let credential = UserCredential::new(&key, &token, None).unwrap();
        let list: SearchList = [credential.clone()].into_iter().collect();
        assert!(list.appears_in(token.as_bytes()));
        let obtained = Obtained::at_once(credential.clone());
        let shown = format!("{key:?} {credential:?} {list:?} {obtained:?} {InvalidUserToken}");
        assert!(!shown.contains(&token) && !shown.contains("person-77"));
        assert!(shown.contains("[redacted]"), "{shown}");
    }

    #[test]
    fn a_sign_in_is_held_to_its_bounds() {
        let user = key(Some("person-77")).unwrap().user().clone();
        for bad in [
            "",
            "a\nb",
            "a\u{85}b",
            &"\u{e9}".repeat(MAX_SIGN_IN_TEXT + 1),
        ] {
            assert_eq!(SignIn::new(&user, bad), Err(InvalidSignIn::Text), "{bad:?}");
        }
        assert!(SignIn::new(&user, &"\u{e9}".repeat(MAX_SIGN_IN_TEXT)).is_ok());
        let plain = SignIn::new(&user, "Sign in to the tracker.").unwrap();
        assert_eq!((plain.user(), plain.page()), (&user, None));
        let page = |url: &str, id: &str| plain.clone().with_page(url, id);
        let long = |n: usize| format!("https://a.example/{}", "p".repeat(n - 18));
        for good in [
            "https://a.example/connect/to/t?e=1",
            "http://127.0.0.1:8080/connect",
            "http://[::1]/connect",
            "http://localhost/connect",
            &long(MAX_SIGN_IN_URL),
        ] {
            assert_eq!(page(good, "id-1").unwrap().page(), Some((good, "id-1")));
        }
        for bad in [
            "",
            "/connect",
            "http://a.example/connect",
            "javascript:alert(1)",
            "https://person@a.example/",
            "https://:word@a.example/",
            "https://a.example/a b",
            "https://a.example/\u{e9}",
            &long(MAX_SIGN_IN_URL + 1),
        ] {
            assert_eq!(page(bad, "id-1"), Err(InvalidSignIn::Url), "{bad:?}");
        }
        let url = "https://a.example/connect";
        assert!(page(url, &"i".repeat(MAX_ELICITATION_ID)).is_ok());
        for bad in ["", "a b", "\u{e9}", &"i".repeat(MAX_ELICITATION_ID + 1)] {
            assert_eq!(page(url, bad), Err(InvalidSignIn::ElicitationId));
        }

        let made = page("https://a.example/connect?e=note-1", "note-1").unwrap();
        let error = UserCredentialError::SignInRequired(made.clone());
        let shown = format!("{made:?} {error:?} {error}");
        for hidden in ["person-77", "a.example", "note-1", "tracker"] {
            assert!(!shown.contains(hidden), "{hidden}: {shown}");
        }
    }

    #[test]
    fn two_sets_of_sources_are_equal_when_they_hold_the_same_ones() {
        let one: Arc<dyn UserCredentialSource> = Arc::new(ByAttribute("oid"));
        let set = |source: &Arc<dyn UserCredentialSource>| {
            let mut set = UserCredentialSources::default();
            set.insert("u".into(), "https://u.example/mcp".into(), source.clone());
            set
        };
        assert_eq!(set(&one), set(&one));
        let other: Arc<dyn UserCredentialSource> = Arc::new(ByAttribute("email"));
        assert_ne!(set(&one), set(&other));
        assert_ne!(set(&one), UserCredentialSources::default());
        assert_eq!(format!("{:?}", set(&one)), r#"{"u": "by_attribute"}"#);
    }
}

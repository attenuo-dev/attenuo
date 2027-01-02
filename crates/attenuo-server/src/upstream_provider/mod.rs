//! The client of a tool at which users sign in once: an `[[upstream_providers]]` entry (ADR-0046
//! section 8). Nothing in the server calls it yet: every setting of the second step is refused at
//! start.
//!
//! [`ProviderClient`] has one method for each thing that attenuo asks a tool for: the address of
//! the sign-in ([`authorization_url`](ProviderClient::authorization_url)), the login for a code
//! ([`redeem`](ProviderClient::redeem)), a new access token ([`refresh`](ProviderClient::refresh))
//! and the end of a login ([`end_login`](ProviderClient::end_login)). What differs between the
//! kinds of tool is in `oauth.rs`, `github.rs` and `slack.rs`.
//!
//! **Nothing is sent twice.** Each method sends each request once, on a connection of its own,
//! and has no retry. A code and a refresh token that rotates are good for one request, and a tool
//! may end the whole login when one comes again. The documentation of each method says whether the
//! caller may call it again. A caller that goes away in the middle loses the answer, so a call
//! that must be finished belongs in a task of its own.
//!
//! **What is not done here.** The caller compares the digest of the settings and looks whether
//! this node leads, right before the call; it limits the requests at one tool; and it stores what
//! it gets.
//!
//! **Fetch rules** are those of the brokers (`token_endpoint.rs`): the addresses are those of the
//! entry and are never learnt, no redirect is followed, an answer has at most 64 KiB, a request
//! has 10 seconds with the connection, and a tenant's client asks the tenant's egress rule before
//! each connection.
//!
//! **Secrets** are wiped when they are dropped, and `Debug` does not show them. A log line shows of
//! an answer the `error` and `error_description` alone, cut and escaped, and neither when it
//! repeats a secret of the request.

mod github;
mod oauth;
#[cfg(not(test))]
mod slack;
#[cfg(test)]
pub(crate) mod slack;

use std::collections::BTreeMap;
use std::time::Duration;

use attenuo_core::log_limit::LogLimit;
use attenuo_proxy::user_credential::is_bearer_token;
use attenuo_token::subject::is_invisible;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use reqwest::header::{self, HeaderValue};
use reqwest::{RequestBuilder, StatusCode};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::config::{
    url_host_is_loopback, BrokerClientAuth, UpstreamProvider, UpstreamProviderKind,
};
use crate::idp::jwks::{build_egress, check_fetch_url, error_chain, read_ca_pem};
use crate::tenancy::egress::ClientEgress;
use crate::token_endpoint::{
    basic_header, code_shown, form_body, http_client, object_or, present, quoted, retry_after,
    send, shown, spellings, whole_body, whole_seconds, Failure, NoBody, Said, Why, LOG_EVERY,
    MAX_CAUSE, MAX_DESCRIPTION, MAX_EXPIRES_IN,
};

/// The longest refresh token, in bytes. The store takes no longer one.
const MAX_REFRESH_TOKEN: usize = 16 * 1024;
/// The longest time after which a refresh token ends that is given on, in seconds: 3,650 days,
/// the longest `max_connection_days`.
const MAX_REFRESH_EXPIRES_IN: u64 = 3650 * 24 * 60 * 60;
/// The longest name of an account, in characters.
const MAX_ACCOUNT: usize = 200;
/// The most of the scopes of an answer that is given on, in bytes.
const MAX_SCOPES: usize = 4096;
/// The most digits of a number of seconds that stands in a text.
const MAX_DIGITS: usize = 10;
/// How many characters in a row of a secret make a text one that repeats it.
const SECRET_RUN: usize = 16;

/// A secret text: a code, a token, the verifier of a sign-in, or an address with a `state` in it.
/// It is wiped when it is dropped, and `Debug` does not show it.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    /// `text`, from now on kept as a secret.
    pub fn new(text: String) -> Self {
        Self(Zeroizing::new(text))
    }

    /// The text itself.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[redacted]")
    }
}

/// A token that the upstream is called with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessToken {
    /// The token.
    pub token: Secret,
    /// `expires_in`, counted from when the request was sent: the caller takes the time before it
    /// asks. `None` when the answer has none. A year at most.
    pub expires_in: Option<Duration>,
}

/// What a login is kept as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credential {
    /// The refresh token.
    Refresh(Secret),
    /// An access token, when the tool gave no refresh token: one that never ends, or that of a
    /// login that is not kept ([`RedeemError::NotKept`]).
    Access(Secret),
}

/// The login that a tool gave for a code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewLogin {
    /// The first access token.
    pub access: AccessToken,
    /// What to store.
    pub credential: Credential,
    /// When the refresh token ends, counted as [`AccessToken::expires_in`], if the tool says it
    /// (`refresh_token_expires_in`).
    pub refresh_expires_in: Option<Duration>,
    /// The scopes that the tool gave, or those asked for when it names none (RFC 6749 section
    /// 5.1).
    pub scopes: Vec<String>,
    /// The name of the account or the workspace at the tool, when the answer has one: at most 200
    /// characters, with no control or invisible formatting character. It is text from outside, so
    /// whoever shows it escapes it.
    pub account: Option<String>,
}

/// What a tool gave for a refresh token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refreshed {
    /// The new access token.
    pub access: AccessToken,
    /// The refresh token that takes the place of the one that was sent. `None` when the tool gave
    /// none, or the same one again: the old one is still good (RFC 6749 section 6).
    pub new_refresh_token: Option<Secret>,
    /// As [`NewLogin::refresh_expires_in`].
    pub refresh_expires_in: Option<Duration>,
    /// The scopes, when the tool names them.
    pub scopes: Option<Vec<String>>,
}

/// Why a tool gave nothing. It holds no text from outside: what an operator needs is logged where
/// the failure is read, at most once a minute for each entry, request and kind of failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AskError {
    /// The tool refuses the code or the login, for good. Nothing but a new sign-in helps.
    #[error("the tool refuses the login")]
    Refused,
    /// The tool refuses attenuo or the request, not the login: another `4xx` or error code. An
    /// operator has to act. The login is as it was.
    #[error("the tool refuses attenuo's request")]
    NotAccepted,
    /// There is an answer and it cannot be used: a redirect, one that breaks a rule, or one with
    /// status 200 that has a token beside an error code. An operator has to act.
    #[error("the tool's answer cannot be used")]
    Unreadable,
    /// The tool cannot answer now (`5xx`, `429`, `408`, or an error code that says so). Try later.
    #[error("the tool cannot answer now")]
    Busy {
        /// `Retry-After`, in seconds, when there is one that can be read. 60 at most.
        retry_after_seconds: Option<u64>,
    },
    /// No connection, so nothing was sent. Try later.
    #[error("there is no connection to the tool")]
    NoConnection,
    /// The request was sent, or a part of it, and the connection closed before a whole answer, also
    /// in the middle of an answer with status 200.
    #[error("the tool gave no answer")]
    NoAnswer,
    /// As [`NoAnswer`](Self::NoAnswer), but the time was over.
    #[error("the tool gave no answer in time")]
    TimedOut,
}

impl AskError {
    /// May the tool have used the code or the refresh token that it was sent? When it may, the
    /// next request with the same refresh token can be refused, or can end the login at a tool
    /// that sees a token come again. A code is never sent again, whatever this says.
    pub fn may_have_been_used(self) -> bool {
        match self {
            Self::Refused | Self::NotAccepted | Self::NoConnection => false,
            Self::Unreadable | Self::Busy { .. } | Self::NoAnswer | Self::TimedOut => true,
        }
    }
}

/// Why a login that a tool gave is not one to keep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotKept {
    /// The access token ends and there is no refresh token, so the login would end with it.
    EndsSoon,
    /// The token never ends, and the entry has no `allow_non_expiring = true`.
    NeverEnds,
}

/// Why a code gave no login.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RedeemError {
    /// The tool gave none.
    #[error(transparent)]
    Failed(AskError),
    /// The tool gave one that is not kept. The caller asks the tool to end it.
    #[error("the login cannot be kept")]
    NotKept {
        /// Why.
        why: NotKept,
        /// What [`ProviderClient::end_login`] takes.
        login: Credential,
    },
}

/// What a tool said it ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// The login: the refresh token, or the one token that there is.
    Login,
    /// An access token. The tool's documentation does not say whether the refresh token ended
    /// with it, so the page also says where the user can end the login.
    AccessToken,
    /// Nothing: the tool refuses the refresh token that was kept. The login has ended, or the
    /// answer to an earlier refresh was lost and the login goes on with a token that nobody here
    /// has. So the page says where the user can end the login, as for an access token.
    NotKnown,
}

/// Why a login was not ended at the tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EndError {
    /// The entry has no `revoke_url`, so nothing was sent.
    #[error("the entry has no revoke_url")]
    NoAddress,
    /// The tool did not say that it ended it.
    #[error(transparent)]
    Failed(AskError),
    /// The refresh that has to come first worked, and the tool did not say that it ended the
    /// access token that came of it. The stored refresh token is used up, and the new one is
    /// dropped: the login goes on at the tool and nobody here can end it.
    #[error("the login was refreshed and then not ended: {0}")]
    AfterRefresh(AskError),
}

/// Why the `iss` of an answer to a sign-in is refused (RFC 9207).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IssRefused {
    /// It is not the issuer of the entry.
    #[error("the answer is of another issuer")]
    Another,
    /// There is none, and the entry has `iss_required = true`.
    #[error("the answer has no iss")]
    Missing,
    /// There is one, and the entry has no `issuer` to compare it with.
    #[error("the answer has an iss and the entry has no issuer")]
    NoIssuer,
}

/// What a request is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Purpose {
    Redeem,
    Refresh,
    End,
}

impl Purpose {
    /// As a log line names it.
    fn as_str(self) -> &'static str {
        match self {
            Self::Redeem => "redeem a code",
            Self::Refresh => "refresh",
            Self::End => "end a login",
        }
    }
}

/// What an error code of a tool says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Meaning {
    /// The code or the login is refused for good.
    Refused,
    /// The tool cannot answer now.
    Busy,
    /// Anything else: the request or attenuo is refused.
    NotAccepted,
}

/// How attenuo says at the token endpoint which client it is.
enum ClientAuth {
    /// The Basic credential, marked sensitive.
    Basic(HeaderValue),
    /// `client_id` and `client_secret` in the form.
    Post,
    /// `client_id` in the form and no secret: a public client of Slack.
    IdOnly,
}

/// One address of a tool, with the client for it. The addresses of an entry share one
/// ([`Address::beside`]).
struct Address {
    url: reqwest::Url,
    http: reqwest::Client,
    /// The egress rule of the tenant the client was made for. `None` for the platform's.
    egress: Option<ClientEgress>,
}

impl Address {
    fn new(key: &str, url: &str, roots: &[reqwest::Certificate]) -> Result<Self, String> {
        let parsed = Self::checked(key, url)?;
        #[cfg(test)]
        if !roots.is_empty() {
            crate::idp::jwks::CA_CLIENTS_MADE.with(|n| n.set(n.get() + 1));
        }
        let egress = build_egress().map(|e| e.for_source([url]));
        let http = roots
            .iter()
            .cloned()
            .fold(
                http_client(url, egress.as_ref()),
                reqwest::ClientBuilder::add_root_certificate,
            )
            // GitHub refuses a request without one.
            .user_agent(concat!("attenuo/", env!("CARGO_PKG_VERSION")))
            // The library sends a request again when a server turns it away on the level of the
            // protocol. Here nothing is ever sent again.
            .retry(reqwest::retry::never())
            .build()
            .map_err(|e| format!("the HTTP client cannot be built ({})", error_chain(&e)))?;
        Ok(Self {
            url: parsed,
            http,
            egress,
        })
    }

    /// The address `url` of the same entry, with the client of this one: the same certificates,
    /// times and egress rule, which is asked for each address ([`Self::send`]). No connection is
    /// kept, so the two share none. Only a client of the platform depends on its address, as one on
    /// loopback is asked without the environment's proxy. An address on the other side of that gets
    /// a client of its own.
    fn beside(&self, key: &str, url: &str, roots: &[reqwest::Certificate]) -> Result<Self, String> {
        let is_local = url_host_is_loopback(self.url.as_str());
        if self.egress.is_none() && url_host_is_loopback(url) != is_local {
            return Self::new(key, url, roots);
        }
        Ok(Self {
            url: Self::checked(key, url)?,
            http: self.http.clone(),
            egress: self.egress.as_ref().map(|e| e.for_source([url])),
        })
    }

    fn checked(key: &str, url: &str) -> Result<reqwest::Url, String> {
        check_fetch_url(url).map_err(|e| format!("{key}: {e}"))?;
        reqwest::Url::parse(url).map_err(|e| format!("{key}: not a URL ({e})"))
    }

    /// Send `request`, made with the client of this address, once.
    async fn send(&self, request: RequestBuilder) -> Result<Answer, Failure> {
        if let Some(egress) = &self.egress {
            egress
                .check_target(&self.url)
                .map_err(|e| Failure::NoConnection(e.to_string()))?;
        }
        let resp = send(request).await?;
        let status = resp.status();
        if status == StatusCode::REQUEST_TIMEOUT {
            return Err(Failure::Busy {
                status: status.as_u16(),
                retry_after_seconds: retry_after(resp.headers()),
            });
        }
        if status == StatusCode::NO_CONTENT {
            return Ok(Answer {
                status,
                body: Zeroizing::default(),
            });
        }
        if status != StatusCode::OK && !status.is_client_error() {
            return Err(Failure::rule(status, "the status is not 200"));
        }
        let body = whole_body(resp).await.map_err(|no_body| match no_body {
            // The tool did what it was asked, and what it gave is lost.
            NoBody::EndsEarly(StatusCode::OK) => {
                Failure::Closed("the answer ends before its end".to_owned())
            }
            other => other.into(),
        })?;
        Ok(Answer { status, body })
    }
}

/// An answer with status 200, 204 or `4xx`.
struct Answer {
    status: StatusCode,
    body: Zeroizing<Vec<u8>>,
}

/// The addresses of an entry. Those that are called are known before a client is made.
struct Addresses {
    authorize: String,
    token: String,
    /// Where a login is ended.
    end: Option<String>,
}

/// The client of one `[[upstream_providers]]` entry. It holds the client secret, which `Debug` does
/// not show.
pub struct ProviderClient {
    name: String,
    kind: UpstreamProviderKind,
    client_id: String,
    client_secret: Zeroizing<String>,
    auth: ClientAuth,
    /// The spellings in which a text of the tool may repeat the client secret.
    spellings: Vec<Zeroizing<String>>,
    authorize_url: String,
    token: Address,
    /// Where a login is ended. `None` for an `oauth` entry without `revoke_url`.
    end: Option<Address>,
    /// The scopes to ask for.
    scopes: Vec<String>,
    resource: Option<String>,
    extra_authorize_params: BTreeMap<String, String>,
    pkce: bool,
    issuer: Option<String>,
    iss_required: bool,
    allow_non_expiring: bool,
    log: LogLimit,
}

impl std::fmt::Debug for ProviderClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderClient")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("client_secret", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl ProviderClient {
    /// The client of `provider`, an entry that passed the start checks, with its client secret as
    /// the file has it, without the line end. Made inside the egress rule of a tenant it is the
    /// client of that tenant.
    ///
    /// # Errors
    ///
    /// A message, without the entry's name, when an address is not one a secret may be sent to,
    /// when the file of `ca_pem_path` cannot be used, or when the HTTP client cannot be built.
    pub fn new(
        provider: &UpstreamProvider,
        client_secret: Zeroizing<String>,
    ) -> Result<Self, String> {
        let addresses = match provider.kind {
            UpstreamProviderKind::OAuth => oauth::addresses(provider),
            UpstreamProviderKind::GitHub => github::addresses(provider),
            UpstreamProviderKind::Slack => Some(slack::addresses_of(&provider.client_id)),
        };
        let addresses = addresses.ok_or("the entry has no address that can be used")?;
        Self::at(provider, client_secret, addresses)
    }

    /// The client of `provider` at `addresses`.
    fn at(
        provider: &UpstreamProvider,
        client_secret: Zeroizing<String>,
        addresses: Addresses,
    ) -> Result<Self, String> {
        let p = provider;
        let roots = match &p.ca_pem_path {
            Some(path) => {
                read_ca_pem(path).map_err(|e| format!("ca_pem_path {}: {e}", path.display()))?
            }
            None => Vec::new(),
        };
        let token = Address::new("token_url", &addresses.token, &roots)?;
        let end = match &addresses.end {
            Some(url) => Some(token.beside("revoke_url", url, &roots)?),
            None => None,
        };
        let pkce = p.sends_pkce();
        let basic = || basic_header(&p.client_id, &client_secret).map(ClientAuth::Basic);
        let auth = match p.kind {
            UpstreamProviderKind::OAuth => match p.client_auth {
                None | Some(BrokerClientAuth::ClientSecretBasic) => basic()?,
                Some(BrokerClientAuth::ClientSecretPost) => ClientAuth::Post,
            },
            // Its documentation has both in the request and names no header.
            UpstreamProviderKind::GitHub => ClientAuth::Post,
            // An app that turned PKCE on is a public client there, and sends no secret.
            UpstreamProviderKind::Slack if pkce => ClientAuth::IdOnly,
            UpstreamProviderKind::Slack => basic()?,
        };
        let mut scopes = p.scopes.clone();
        if p.kind == UpstreamProviderKind::GitHub {
            github::add_offline_access(&mut scopes);
        }
        Ok(Self {
            name: p.name.clone(),
            kind: p.kind,
            client_id: p.client_id.clone(),
            spellings: spellings(&p.client_id, &client_secret),
            client_secret,
            auth,
            authorize_url: addresses.authorize,
            token,
            end,
            scopes,
            resource: p.resource.clone(),
            extra_authorize_params: p.extra_authorize_params.clone(),
            pkce,
            issuer: p.known_issuer().map(str::to_owned),
            iss_required: p.iss_required,
            allow_non_expiring: p.allow_non_expiring,
            log: LogLimit::new(LOG_EVERY),
        })
    }

    /// The host at which the user signs in, as an address has it, with a port that is not the usual
    /// one. Empty for an address without one, which the start refuses.
    pub fn host(&self) -> String {
        let url = reqwest::Url::parse(&self.authorize_url).ok();
        let Some((url, host)) = url.as_ref().and_then(|url| Some((url, url.host_str()?))) else {
            return String::new();
        };
        match url.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        }
    }

    /// Whether there is an address that a login can be ended at.
    pub(crate) fn can_end(&self) -> bool {
        self.end.is_some()
    }

    /// The scopes that are asked for.
    pub fn scopes(&self) -> &[String] {
        &self.scopes
    }

    /// The tenant whose egress rule the client keeps to. `None` for one of the platform's.
    pub fn bound_to(&self) -> Option<&str> {
        self.token.egress.as_ref().map(ClientEgress::tenant)
    }

    /// The page of the tool where the user signs in, for one sign-in: with its `state`, and with
    /// the challenge of its `verifier` (RFC 7636, `S256`) when the entry sends one. Nothing is
    /// sent, so it may be called again.
    ///
    /// `verifier` is 43 to 128 letters, digits and `-._~`, and new for each sign-in. The one who
    /// calls [`redeem`](Self::redeem) gives the same one.
    pub fn authorization_url(&self, redirect_uri: &str, state: &str, verifier: &Secret) -> Secret {
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.expose()));
        let (scope, separator) = match self.kind {
            UpstreamProviderKind::OAuth | UpstreamProviderKind::GitHub => ("scope", " "),
            UpstreamProviderKind::Slack => ("user_scope", ","),
        };
        let scopes = self.scopes.join(separator);
        let mut fields = vec![
            ("response_type", "code"),
            ("client_id", self.client_id.as_str()),
            ("redirect_uri", redirect_uri),
            ("state", state),
        ];
        if !scopes.is_empty() {
            fields.push((scope, &scopes));
        }
        if self.pkce {
            fields.push(("code_challenge", &challenge));
            fields.push(("code_challenge_method", "S256"));
        }
        fields.extend(self.resource.as_deref().map(|r| ("resource", r)));
        if self.kind == UpstreamProviderKind::GitHub {
            fields.push(("prompt", "select_account"));
        }
        let extra = self.extra_authorize_params.iter();
        fields.extend(extra.map(|(name, value)| (name.as_str(), value.as_str())));
        let page = &self.authorize_url;
        // Room for every byte as `%xx`, so that growing leaves no copy of the `state` behind.
        let of_fields: usize = fields
            .iter()
            .map(|(k, v)| 3 * (k.len() + v.len()) + 2)
            .sum();
        let mut url = String::with_capacity(page.len() + 1 + of_fields);
        url.push_str(page);
        // The start checks refuse a query in `authorize_url`.
        url.push('?');
        let start = url.len();
        let mut url = form_urlencoded::Serializer::for_suffix(url, start);
        url.extend_pairs(fields);
        Secret::new(url.finish())
    }

    /// Compare the `iss` of an answer to a sign-in, form-decoded, with the issuer of the entry,
    /// byte for byte (RFC 9207 section 2.4). To be called before anything else of the answer is
    /// used, for an answer with an `error` too. Nothing is sent, so it may be called again.
    ///
    /// # Errors
    ///
    /// Why the answer is refused. The code in it must not be sent then.
    pub fn check_iss(&self, iss: Option<&str>) -> Result<(), IssRefused> {
        let refused = match (iss, &self.issuer) {
            (Some(iss), Some(issuer)) if iss == issuer => return Ok(()),
            (None, _) if !self.iss_required => return Ok(()),
            (Some(_), Some(_)) => IssRefused::Another,
            (None, _) => IssRefused::Missing,
            (Some(_), None) => IssRefused::NoIssuer,
        };
        if let Some(left_out) = self.may_log(&format!("iss {refused:?}")) {
            let setting = match refused {
                IssRefused::Another | IssRefused::NoIssuer => "issuer",
                IssRefused::Missing => "iss_required",
            };
            tracing::warn!(
                tenant = self.bound_to(),
                provider = %self.name,
                setting,
                left_out,
                "an answer to a sign-in at a tool was refused: {refused}"
            );
        }
        Err(refused)
    }

    /// Give the tool `code` and get the login. `redirect_uri` and `verifier` are those of
    /// [`authorization_url`](Self::authorization_url).
    ///
    /// **Must not be called again with the same code,** whatever comes of it: a tool may end what
    /// it gave for a code that comes a second time (RFC 6749 section 4.1.2). The user signs in
    /// again instead.
    ///
    /// # Errors
    ///
    /// [`RedeemError`]. After a failure that is not [`RedeemError::NotKept`] there is no token to
    /// end the login with, also when [`AskError::may_have_been_used`] says that the tool may have
    /// made one.
    pub async fn redeem(
        &self,
        code: &Secret,
        redirect_uri: &str,
        verifier: &Secret,
    ) -> Result<NewLogin, RedeemError> {
        let mut fields = vec![
            ("grant_type", "authorization_code"),
            ("code", code.expose()),
            ("redirect_uri", redirect_uri),
        ];
        if self.pkce {
            fields.push(("code_verifier", verifier.expose()));
        }
        fields.extend(self.resource.as_deref().map(|r| ("resource", r)));
        let given = self
            .ask_for_tokens(Purpose::Redeem, fields)
            .await
            .map_err(|failure| {
                let secrets = [code.expose(), verifier.expose()];
                RedeemError::Failed(self.failed(Purpose::Redeem, &failure, &secrets))
            })?;
        let not_kept = |why, token| {
            Err(RedeemError::NotKept {
                why,
                login: Credential::Access(token),
            })
        };
        let credential = match (given.refresh_token, given.access.expires_in) {
            (Some(token), _) => Credential::Refresh(token),
            (None, Some(_)) => return not_kept(NotKept::EndsSoon, given.access.token),
            (None, None) if !self.allow_non_expiring => {
                return not_kept(NotKept::NeverEnds, given.access.token)
            }
            (None, None) => Credential::Access(given.access.token.clone()),
        };
        Ok(NewLogin {
            access: given.access,
            credential,
            refresh_expires_in: given.refresh_expires_in,
            scopes: given.scopes.unwrap_or_else(|| self.scopes.clone()),
            account: given.account,
        })
    }

    /// Give the tool `refresh_token` and get a new access token.
    ///
    /// **Not to be called again without a look at the error.** Many tools take a refresh token
    /// once. After a success with [`Refreshed::new_refresh_token`] the old one must not be sent
    /// again. After an error, [`AskError::may_have_been_used`] says whether the tool may have used
    /// it: when it may, one more call is safe only within the tool's grace period, if it has one.
    /// This method sends the token once and never again by itself.
    ///
    /// # Errors
    ///
    /// [`AskError`]. [`AskError::Refused`] alone says that the login has ended.
    pub async fn refresh(&self, refresh_token: &Secret) -> Result<Refreshed, AskError> {
        let mut fields = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token.expose()),
        ];
        fields.extend(self.resource.as_deref().map(|r| ("resource", r)));
        let given = self
            .ask_for_tokens(Purpose::Refresh, fields)
            .await
            .map_err(|failure| {
                self.failed(Purpose::Refresh, &failure, &[refresh_token.expose()])
            })?;
        Ok(Refreshed {
            access: given.access,
            new_refresh_token: given.refresh_token.filter(|new| new != refresh_token),
            refresh_expires_in: given.refresh_expires_in,
            scopes: given.scopes,
        })
    }

    /// Ask the tool to end a login. `credential` is what was kept of it, and `access` is an access
    /// token of it that has not ended, when the caller has one.
    ///
    /// - `oauth`: the token of `credential` goes to `revoke_url` (RFC 7009).
    /// - `github` and `slack` end an access token only. They get that of `credential`, else
    ///   `access`. Without either, `credential` is refreshed first and the access token that this
    ///   gives is ended: two requests, and the refresh token is used up.
    ///
    /// The tool ends one login of the user at a time, or all that belong to the same sign-in: RFC
    /// 7009 section 2.1 leaves that to the tool. So the caller asks only while the user has no
    /// newer login there.
    ///
    /// It may be called again after an error with an access token, and at an `oauth` entry. It must
    /// not be called again with a refresh token alone at `github` and `slack`: see
    /// [`refresh`](Self::refresh).
    ///
    /// # Errors
    ///
    /// [`EndError`]. A token that the tool does not know any more is no error.
    /// [`EndError::AfterRefresh`] says that the stored refresh token is used up.
    pub async fn end_login(
        &self,
        credential: &Credential,
        access: Option<&Secret>,
    ) -> Result<Ended, EndError> {
        let Some(end) = &self.end else {
            return Err(EndError::NoAddress);
        };
        if self.kind == UpstreamProviderKind::OAuth {
            let (token, hint) = match credential {
                Credential::Refresh(token) => (token, "refresh_token"),
                Credential::Access(token) => (token, "access_token"),
            };
            let request = self.form_request(
                end,
                vec![("token", token.expose()), ("token_type_hint", hint)],
            );
            return self.end_token(end, request, token, Ended::Login).await;
        }
        let refreshed;
        let (token, ended) = match (credential, access) {
            (Credential::Access(token), _) => (token, Ended::Login),
            (Credential::Refresh(_), Some(token)) => (token, Ended::AccessToken),
            (Credential::Refresh(token), None) => match self.refresh(token).await {
                Ok(new) => {
                    refreshed = new.access.token;
                    (&refreshed, Ended::AccessToken)
                }
                Err(AskError::Refused) => return Ok(Ended::NotKnown),
                Err(e) => return Err(EndError::Failed(e)),
            },
        };
        let after_refresh = access.is_none() && matches!(credential, Credential::Refresh(_));
        let not_ended = |e| match e {
            EndError::Failed(e) if after_refresh => EndError::AfterRefresh(e),
            e => e,
        };
        let request = match self.kind {
            UpstreamProviderKind::Slack => slack::end_request(end, token),
            _ => github::end_request(end, &self.client_id, &self.client_secret, token),
        }
        .map_err(|rule| {
            let failure = Failure::Unusable {
                status: None,
                why: Why::Rule(rule),
            };
            not_ended(EndError::Failed(self.failed(Purpose::End, &failure, &[])))
        })?;
        self.end_token(end, request, token, ended)
            .await
            .map_err(not_ended)
    }

    /// Send `request`, which asks `end` to end `token`.
    async fn end_token(
        &self,
        end: &Address,
        request: RequestBuilder,
        token: &Secret,
        ended: Ended,
    ) -> Result<Ended, EndError> {
        let answer = end.send(request).await;
        let result = answer.and_then(|answer| self.read_end(&answer));
        match result {
            Ok(()) => Ok(ended),
            Err(failure) => Err(EndError::Failed(self.failed(
                Purpose::End,
                &failure,
                &[token.expose()],
            ))),
        }
    }

    /// Whether the tool ended the token.
    fn read_end(&self, answer: &Answer) -> Result<(), Failure> {
        match self.kind {
            UpstreamProviderKind::OAuth => oauth::read_end(answer),
            UpstreamProviderKind::GitHub => github::read_end(answer),
            UpstreamProviderKind::Slack => slack::read_end(answer),
        }
    }

    /// A `POST` of a form to `address`, with attenuo's client authentication.
    fn form_request<'a>(
        &'a self,
        address: &Address,
        mut fields: Vec<(&'a str, &'a str)>,
    ) -> RequestBuilder {
        let mut request = address
            .http
            .post(address.url.clone())
            .header(header::ACCEPT, "application/json")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        match &self.auth {
            ClientAuth::Basic(value) => {
                request = request.header(header::AUTHORIZATION, value.clone());
            }
            ClientAuth::Post => {
                fields.push(("client_id", &self.client_id));
                fields.push(("client_secret", &self.client_secret));
            }
            ClientAuth::IdOnly => fields.push(("client_id", &self.client_id)),
        }
        request.body(form_body(fields))
    }

    /// Send `fields` to the token endpoint and read what it gives.
    async fn ask_for_tokens<'a>(
        &'a self,
        purpose: Purpose,
        fields: Vec<(&'a str, &'a str)>,
    ) -> Result<Given, Failure> {
        let request = self.form_request(&self.token, fields);
        let answer = self.token.send(request).await?;
        let status = answer.status;
        let members: Members = refusal(&answer, |code| match self.kind {
            UpstreamProviderKind::OAuth => oauth::meaning(code),
            UpstreamProviderKind::GitHub => github::meaning(purpose, code),
            UpstreamProviderKind::Slack => slack::meaning(code),
        })?;
        let given = match self.kind {
            UpstreamProviderKind::OAuth => {
                read_tokens(members, TokenType::Bearer, char::is_whitespace)
            }
            UpstreamProviderKind::GitHub => {
                read_tokens(members, TokenType::Bearer, github::between_scopes)
            }
            UpstreamProviderKind::Slack => slack::read_tokens(purpose, members, &answer.body),
        };
        given.map_err(|rule| Failure::rule(status, rule))
    }

    /// What the caller learns of a failure, which is logged here. No text that repeats one of
    /// `secrets` reaches the log.
    fn failed(&self, purpose: Purpose, failure: &Failure, secrets: &[&str]) -> AskError {
        self.log_failure(purpose, failure, secrets);
        match failure {
            Failure::UserRefused(_) => AskError::Refused,
            Failure::Unusable {
                why: Why::Said(_), ..
            } => AskError::NotAccepted,
            Failure::Unusable {
                status,
                why: Why::Rule(_),
            } => match status {
                Some(400..=499) => AskError::NotAccepted,
                _ => AskError::Unreadable,
            },
            Failure::Busy {
                retry_after_seconds,
                ..
            } => AskError::Busy {
                retry_after_seconds: *retry_after_seconds,
            },
            Failure::NoConnection(_) => AskError::NoConnection,
            Failure::TimedOut(_) => AskError::TimedOut,
            Failure::Closed(_) => AskError::NoAnswer,
        }
    }

    /// `Some`, with the number of lines left out since the last one, when a line of `kind` may
    /// be written now.
    fn may_log(&self, kind: &str) -> Option<u64> {
        // The clock of tokio, which is that of the system, and which a test can move.
        self.log
            .allow_at(kind, tokio::time::Instant::now().into_std())
    }

    fn log_failure(&self, purpose: Purpose, failure: &Failure, secrets: &[&str]) {
        let request = purpose.as_str();
        let Some(left_out) = self.may_log(&format!("{request} {}", failure.kind())) else {
            return;
        };
        // `None`, and then left out, for one of the platform's.
        let tenant = self.bound_to();
        let provider = self.name.as_str();
        let shown = |text: &str, max: usize| {
            let left_out = "(left out: it repeats a secret of the request)";
            shown(text, max, left_out, |text| self.repeats(text, secrets))
        };
        let said = |said: &Said| {
            let error = code_shown(&said.error, shown).into_owned();
            let description = match &said.description {
                Some(text) => shown(text, MAX_DESCRIPTION).into_owned(),
                None => "(none)".to_owned(),
            };
            (error, description)
        };
        match failure {
            Failure::UserRefused(refusal) => {
                let (error, description) = said(refusal);
                tracing::warn!(
                    tenant, provider, request, status = refusal.status, %error, %description,
                    left_out, "a tool refused the login of a user"
                );
            }
            Failure::Unusable {
                why: Why::Said(refusal),
                ..
            } => {
                let (error, description) = said(refusal);
                tracing::error!(
                    tenant, provider, request, status = refusal.status, %error, %description,
                    left_out,
                    "a tool refused attenuo's request: its entry or the tool has to be changed"
                );
            }
            Failure::Unusable {
                status,
                why: Why::Rule(rule),
            } => tracing::error!(
                tenant,
                provider,
                request,
                status,
                rule,
                left_out,
                "the answer of a tool cannot be used"
            ),
            Failure::Busy {
                status,
                retry_after_seconds,
            } => tracing::warn!(
                tenant,
                provider,
                request,
                status,
                retry_after_seconds,
                left_out,
                "a tool cannot answer now"
            ),
            Failure::NoConnection(cause) => tracing::warn!(
                tenant, provider, request, cause = %quoted(cause, MAX_CAUSE), left_out,
                "no connection to a tool"
            ),
            Failure::TimedOut(cause) => tracing::warn!(
                tenant, provider, request, cause = %quoted(cause, MAX_CAUSE), left_out,
                "a tool gave no answer in time"
            ),
            Failure::Closed(cause) => tracing::warn!(
                tenant, provider, request, cause = %quoted(cause, MAX_CAUSE), left_out,
                "a tool closed the connection without a whole answer"
            ),
        }
    }

    /// Does `text` repeat the client secret, or one of `secrets`: all of it, or [`SECRET_RUN`]
    /// characters in a row?
    fn repeats(&self, text: &str, secrets: &[&str]) -> bool {
        self.spellings.iter().any(|s| text.contains(s.as_str()))
            || secrets
                .iter()
                .chain([&self.client_secret.as_str()])
                .any(|secret| {
                    let run = SECRET_RUN.min(secret.len()).max(1);
                    secret
                        .as_bytes()
                        .windows(run)
                        .any(|part| text.as_bytes().windows(run).any(|w| w == part))
                })
    }
}

/// A member of an answer. A text is wiped when it is dropped.
enum Member {
    Text(Zeroizing<String>),
    Other(Value),
}

impl Member {
    fn text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            Self::Other(_) => None,
        }
    }

    fn is_true(&self) -> bool {
        matches!(self, Self::Other(Value::Bool(true)))
    }
}

/// As [`present`], for a member that may be a secret. One that is `null` is one that is not there:
/// some tools write a member without a value so.
fn member<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Member>, D::Error> {
    Ok(present(d)?.and_then(|value| match value {
        Value::Null => None,
        Value::String(text) => Some(Member::Text(Zeroizing::new(text))),
        other => Some(Member::Other(other)),
    }))
}

/// The members of an answer that count, at the top of it or in Slack's `authed_user`. Each may
/// stand once.
#[derive(Deserialize)]
struct Members {
    #[serde(default, deserialize_with = "member")]
    ok: Option<Member>,
    #[serde(default, deserialize_with = "member")]
    error: Option<Member>,
    #[serde(default, deserialize_with = "member")]
    error_description: Option<Member>,
    #[serde(default, deserialize_with = "member")]
    access_token: Option<Member>,
    #[serde(default, deserialize_with = "member")]
    token_type: Option<Member>,
    #[serde(default, deserialize_with = "member")]
    expires_in: Option<Member>,
    #[serde(default, deserialize_with = "member")]
    refresh_token: Option<Member>,
    #[serde(default, deserialize_with = "member")]
    refresh_token_expires_in: Option<Member>,
    #[serde(default, deserialize_with = "member")]
    scope: Option<Member>,
}

/// `body` as a JSON object with the members of `T`.
///
/// # Errors
///
/// The rule it breaks.
fn object<'de, T: Deserialize<'de>>(body: &'de [u8]) -> Result<T, &'static str> {
    object_or(
        body,
        "the answer has a member twice, or one of another form",
    )
}

/// The members of `answer` when it is no refusal: status 200 with no `error`, and at Slack `ok`
/// is looked at besides. An `error` counts whatever the status is, since some tools send it with
/// 200. `meaning` says what a code means.
fn refusal(answer: &Answer, meaning: impl Fn(&str) -> Meaning) -> Result<Members, Failure> {
    let status = answer.status;
    let rule = |rule| Failure::rule(status, rule);
    let mut members: Members = object(&answer.body).map_err(rule)?;
    let error = match members.error.take() {
        None if status == StatusCode::OK => return Ok(members),
        None => return Err(rule("the refusal has no error code")),
        Some(Member::Text(error)) => error,
        Some(Member::Other(_)) => return Err(rule("the error code is not a string")),
    };
    let there = |member: &Option<Member>| match member {
        Some(Member::Text(token)) => !token.is_empty(),
        other => other.is_some(),
    };
    // The tool may have used up the refresh token it was sent, so this is no plain refusal.
    if status == StatusCode::OK && (there(&members.access_token) || there(&members.refresh_token)) {
        return Err(rule("the answer has a token beside an error code"));
    }
    let said = |error: &str| Said {
        status: status.as_u16(),
        error: Zeroizing::new(error.to_owned()),
        description: members
            .error_description
            .as_ref()
            .and_then(Member::text)
            .map(|text| Zeroizing::new(text.to_owned())),
    };
    Err(match meaning(&error) {
        Meaning::Refused => Failure::UserRefused(said(&error)),
        Meaning::Busy => Failure::Busy {
            status: status.as_u16(),
            retry_after_seconds: None,
        },
        Meaning::NotAccepted => Failure::Unusable {
            status: Some(status.as_u16()),
            why: Why::Said(said(&error)),
        },
    })
}

/// The `token_type` that an answer has to have.
#[derive(Clone, Copy, PartialEq, Eq)]
enum TokenType {
    /// `Bearer` in any letter case (RFC 6749 section 5.1), or none: the RFC requires one, but
    /// Atlassian's documentation shows answers without it.
    Bearer,
    /// This word, byte for byte.
    Exactly(&'static str),
}

/// What an answer with a token gives.
struct Given {
    access: AccessToken,
    refresh_token: Option<Secret>,
    refresh_expires_in: Option<Duration>,
    scopes: Option<Vec<String>>,
    account: Option<String>,
}

/// The tokens of `members`, which have to be of the type `token_type`.
///
/// # Errors
///
/// The rule that the answer breaks.
fn read_tokens(
    members: Members,
    token_type: TokenType,
    between_scopes: impl Fn(char) -> bool,
) -> Result<Given, &'static str> {
    let access_token =
        match members.access_token {
            Some(Member::Text(token)) if is_bearer_token(&token) => Secret(token),
            Some(Member::Text(_)) => return Err(
                "access_token is not 16 to 16384 characters of a bearer token (letters, digits \
                 and -._~+/, with = only at the end)",
            ),
            Some(Member::Other(_)) => return Err("access_token is not a string"),
            None => return Err("the answer has no access_token"),
        };
    let given = members.token_type.as_ref();
    match token_type {
        TokenType::Bearer => {
            let bearer = |t: &Member| t.text().is_some_and(|t| t.eq_ignore_ascii_case("bearer"));
            if !given.is_none_or(bearer) {
                return Err("token_type is not Bearer");
            }
        }
        TokenType::Exactly(wanted) => {
            if given.and_then(Member::text) != Some(wanted) {
                return Err("token_type is not that of a user's token");
            }
        }
    }
    let expires_in = match &members.expires_in {
        None => None,
        Some(value) => {
            Some(seconds_of(value).ok_or("expires_in is not a whole number of seconds")?)
        }
    };
    let refresh_token = match members.refresh_token {
        None => None,
        Some(Member::Text(token)) if token.is_empty() => None,
        // The characters of RFC 6749 appendix A.17.
        Some(Member::Text(token))
            if token.len() <= MAX_REFRESH_TOKEN
                && token.bytes().all(|b| (0x20..=0x7e).contains(&b)) =>
        {
            Some(Secret(token))
        }
        Some(_) => return Err("refresh_token is not 1 to 16384 characters of printable ASCII"),
    };
    // No RFC has it, so one that cannot be read is one that is not there.
    let refresh_expires_in = members
        .refresh_token_expires_in
        .as_ref()
        .and_then(seconds_of);
    let seconds = |n: u64, max: u64| Duration::from_secs(n.min(max));
    Ok(Given {
        access: AccessToken {
            token: access_token,
            expires_in: expires_in.map(|n| seconds(n, MAX_EXPIRES_IN)),
        },
        refresh_expires_in: refresh_expires_in
            .filter(|_| refresh_token.is_some())
            .map(|n| seconds(n, MAX_REFRESH_EXPIRES_IN)),
        refresh_token,
        scopes: members
            .scope
            .as_ref()
            .and_then(Member::text)
            .map(|text| scopes_of(text, between_scopes)),
        account: None,
    })
}

/// A number of seconds ([`whole_seconds`]), also as a text of 1 to [`MAX_DIGITS`] digits: RFC 6749
/// has a number there, and some tools put it between quotes.
fn seconds_of(value: &Member) -> Option<u64> {
    match value {
        Member::Other(value) => whole_seconds(value),
        Member::Text(text) => {
            let digits = text.len() <= MAX_DIGITS && text.bytes().all(|b| b.is_ascii_digit());
            // An empty text is no number.
            digits.then(|| text.parse().ok()).flatten()
        }
    }
}

/// The scopes of `text`, up to [`MAX_SCOPES`] bytes. What cannot be a scope (RFC 6749 section 3.3)
/// is left out: they are kept to be shown, and decide nothing.
fn scopes_of(text: &str, between: impl Fn(char) -> bool) -> Vec<String> {
    let one = |s: &&str| {
        let known = |b: u8| b.is_ascii_graphic() && b != b'"' && b != b'\\';
        !s.is_empty() && s.bytes().all(known)
    };
    let mut room = MAX_SCOPES;
    text.split(between)
        .filter(one)
        .take_while(|s| match room.checked_sub(s.len()) {
            Some(left) => {
                room = left;
                true
            }
            None => false,
        })
        .map(str::to_owned)
        .collect()
}

/// The name of an account from outside: without control and invisible formatting characters, with
/// no white space but a space, none at either end, and at most [`MAX_ACCOUNT`] characters. `None` when nothing is
/// left.
fn account_name(text: &str) -> Option<String> {
    let name: String = text
        .chars()
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .filter(|c| !c.is_control() && !is_invisible(*c))
        .collect();
    let name: String = name.trim().chars().take(MAX_ACCOUNT).collect();
    (!name.is_empty()).then(|| name.trim_end().to_owned())
}

#[cfg(test)]
mod client_tests;

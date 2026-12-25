//! The request to a `[[token_brokers]]` entry: one `POST` that gives a statement attenuo signed
//! and gets the token of one user for one upstream (ADR-0046 sections 3 and 5).
//!
//! [`BrokerClient::fetch`] sends the statement once and never again: the broker accepts its
//! `jti` once. The connection is made by the rules of the key fetches (`crate::idp::jwks`): the
//! URL must pass [`check_fetch_url`], no redirect is followed, `localhost` is this machine, the
//! CAs of `ca_pem_path` are trusted beside the built-in ones, and a tenant's client keeps to the
//! tenant's egress rule. A loopback broker is never reached through a proxy named in the
//! environment, which would see the client secret. Each request makes a connection of its own:
//! the broker may close a kept one just when a statement is sent on it, and the statement could
//! not be sent again.
//!
//! **Time.** A connection has [`CONNECT_TIMEOUT`], and everything from the call of `fetch` to
//! the end of the answer has [`REQUEST_TIMEOUT`]. [`Fetched::expires_in`] is what the broker
//! said. It counts from when the request was sent, and nothing is taken off here: the caller
//! takes the time before it calls `fetch`.
//!
//! **What counts as an answer.** Once the status line and the headers are there the broker has
//! answered, and the status decides. An answer that ends in the middle of its body is then one
//! that cannot be used ([`FetchError::Unusable`]), for the user it was for. A connection that
//! the broker closes before that has given no answer. It is neither a [`FetchError::TimedOut`]
//! nor a [`FetchError::NoConnection`], which can pause the broker for all users, but
//! [`FetchError::Closed`]: the request was sent and may have been the cause, so it counts for
//! its own user, agents and upstream only.
//!
//! **What is logged.** Text of the broker reaches a log line in two places only, the OAuth
//! `error` and `error_description` of a refusal. Both are cut, escaped, and left out when they
//! repeat the client secret or the signature of the statement ([`BrokerClient::shown`]). A
//! `200` answer that breaks a rule is logged by the name of the rule.

use std::borrow::Cow;
use std::collections::{BTreeSet, HashSet};
use std::time::Duration;

use attenuo_core::log_limit::LogLimit;
use attenuo_proxy::credential::{name_for_debug, url_for_debug};
use attenuo_proxy::user_credential::is_bearer_token;
use attenuo_proxy::CredentialConfig;
use attenuo_token::exchange::TOKEN_EXCHANGE_GRANT_TYPE;
use attenuo_token::subject::is_invisible;
use axum::body::Bytes;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use reqwest::header::{self, HeaderValue};
use reqwest::StatusCode;
use serde::Deserialize;
use serde_json::Value;
use zeroize::Zeroizing;

use super::fetch::{FetchError, Fetched};
use crate::config::{url_host_is_loopback, BrokerClientAuth, BrokerGrant, TokenBroker};
use crate::idp::jwks::{build_egress, check_fetch_url, error_chain, pin_localhost, read_ca_pem};
use crate::idp::JWT_BEARER_GRANT_TYPE;
use crate::tenancy::egress::ClientEgress;

/// The longest a request may take, from the call of [`BrokerClient::fetch`] to the last byte of
/// the answer.
pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// The longest the connection may take, the look-up of the name and the TLS handshake included.
/// A broker that cannot be connected to in this time counts as [`FetchError::NoConnection`].
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// The largest answer that is read.
const MAX_ANSWER_BYTES: usize = 64 * 1024;
/// The shortest `expires_in` accepted, in seconds. A shorter one would mean a request to the
/// broker for almost every call.
const MIN_EXPIRES_IN: u64 = 30;
/// The longest `expires_in` given on, in seconds: a year. A broker that says more is taken at a
/// year, so that no time made from it is out of range.
const MAX_EXPIRES_IN: u64 = 365 * 24 * 60 * 60;
/// The longest `Retry-After` given on, in seconds.
const MAX_RETRY_AFTER: u64 = 60;
/// How much of an `error_description` a log line shows, in characters.
const MAX_DESCRIPTION: usize = 200;
/// How much of an `error` that is not a registered code a log line shows, in characters.
const MAX_CODE: usize = 64;
/// How much of the cause of a failed connection a log line shows, in characters.
const MAX_CAUSE: usize = 500;
/// How many characters in a row of a statement's signature make a text one that repeats it.
const SIGNATURE_RUN: usize = 16;
/// At most one log line of a kind for each broker in this time.
const LOG_EVERY: Duration = Duration::from_secs(60);

/// The token type both grants are asked for (RFC 8693 section 3).
const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";

/// The OAuth error codes in the registry of IANA that a token endpoint can answer. Any other
/// `error` is text from outside.
const REGISTERED_CODES: &[&str] = &[
    "access_denied",
    "authorization_pending",
    "consent_required",
    "expired_token",
    "insufficient_user_authentication",
    "interaction_required",
    "invalid_authorization_details",
    "invalid_client",
    "invalid_dpop_proof",
    "invalid_grant",
    "invalid_request",
    "invalid_scope",
    "invalid_target",
    "login_required",
    "server_error",
    "slow_down",
    "temporarily_unavailable",
    "unauthorized_client",
    "unsupported_grant_type",
    "unsupported_response_type",
    "unsupported_token_type",
    "use_dpop_nonce",
];

/// What an upstream's entry asks the broker for. `Debug` shows the values as those of
/// [`CredentialConfig`]: without what could be a secret in a URL.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Target {
    /// The upstream's name, for log lines.
    pub(crate) upstream: String,
    /// `audience`, with the token exchange only.
    pub(crate) audience: Option<String>,
    /// `resource`.
    pub(crate) resource: Option<String>,
    /// `scope`.
    pub(crate) scope: Option<String>,
}

impl Target {
    /// Of the upstream named `upstream`, whose `[upstreams.credential]` is `credential`.
    pub(crate) fn of(upstream: &str, credential: &CredentialConfig) -> Self {
        Self {
            upstream: upstream.to_owned(),
            audience: credential.audience.clone(),
            resource: credential.resource.clone(),
            scope: credential.scope.clone(),
        }
    }
}

impl std::fmt::Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Target")
            .field("upstream", &self.upstream)
            .field("audience", &self.audience.as_deref().map(name_for_debug))
            .field("resource", &self.resource.as_deref().map(url_for_debug))
            .field("scope", &self.scope)
            .finish()
    }
}

/// The client of one `[[token_brokers]]` entry. It holds the client secret, which `Debug` does
/// not show.
pub(crate) struct BrokerClient {
    name: String,
    token_url: reqwest::Url,
    grant: BrokerGrant,
    subject_token_type: String,
    client_id: String,
    client_secret: Zeroizing<String>,
    /// The Basic credential, marked sensitive. `None` with `client_secret_post`.
    authorization: Option<HeaderValue>,
    /// The spellings in which a text of the broker may repeat the client secret.
    spellings: Vec<Zeroizing<String>>,
    http: reqwest::Client,
    /// The egress rule of the tenant the client was made for. `None` for the platform's.
    egress: Option<ClientEgress>,
    log: LogLimit,
}

impl std::fmt::Debug for BrokerClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrokerClient")
            .field("name", &self.name)
            .field("grant", &self.grant)
            .field("client_secret", &"[redacted]")
            .finish_non_exhaustive()
    }
}

/// Why a request gave no token, with what the log line says. It holds text of the broker, so it
/// stays in this module and has no `Debug`.
enum Failure {
    UserRefused(Said),
    Unusable {
        status: Option<u16>,
        why: Why,
    },
    Busy {
        status: u16,
        retry_after_seconds: Option<u64>,
    },
    /// With the cause.
    NoConnection(String),
    /// No whole answer in time, with the cause.
    TimedOut(String),
    /// The connection closed without an answer, with the cause.
    Closed(String),
}

/// Why an answer cannot be used.
enum Why {
    /// The rule it breaks.
    Rule(&'static str),
    /// The broker refuses attenuo.
    Said(Said),
}

/// The `error` and `error_description` of a refusal, as the broker sent them.
struct Said {
    status: u16,
    error: String,
    description: Option<String>,
}

impl Failure {
    fn rule(status: StatusCode, rule: &'static str) -> Self {
        Self::Unusable {
            status: Some(status.as_u16()),
            why: Why::Rule(rule),
        }
    }

    fn error(&self) -> FetchError {
        match self {
            Self::UserRefused(_) => FetchError::UserRefused,
            Self::Unusable { .. } => FetchError::Unusable,
            Self::Busy {
                retry_after_seconds,
                ..
            } => FetchError::Busy {
                retry_after_seconds: *retry_after_seconds,
            },
            Self::NoConnection(_) => FetchError::NoConnection,
            Self::TimedOut(_) => FetchError::TimedOut,
            Self::Closed(_) => FetchError::Closed,
        }
    }

    /// The kind of its log line: each has a limit of its own.
    fn kind(&self) -> &'static str {
        match self {
            Self::UserRefused(_) => "user_refused",
            Self::Unusable { .. } => "unusable",
            Self::Busy { .. } => "busy",
            Self::NoConnection(_) | Self::TimedOut(_) | Self::Closed(_) => "no_answer",
        }
    }
}

/// The members of a `200` answer that count. Each may stand once. A `refresh_token` is skipped
/// while the answer is read, as every other member is.
#[derive(Deserialize)]
struct TokenAnswer {
    #[serde(default, deserialize_with = "present")]
    access_token: Option<Value>,
    #[serde(default, deserialize_with = "present")]
    token_type: Option<Value>,
    #[serde(default, deserialize_with = "present")]
    issued_token_type: Option<Value>,
    #[serde(default, deserialize_with = "present")]
    expires_in: Option<Value>,
    #[serde(default, deserialize_with = "present")]
    scope: Option<Value>,
}

/// The members of a `4xx` answer that count. Each may stand once.
#[derive(Deserialize)]
struct ErrorAnswer {
    #[serde(default, deserialize_with = "present")]
    error: Option<Value>,
    #[serde(default, deserialize_with = "present")]
    error_description: Option<Value>,
}

/// A member that is there, also when it is `null`, which is a value of the wrong type and not a
/// member that is missing.
fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(d).map(Some)
}

/// `body` as a JSON object whose members in `T` stand once at most.
///
/// # Errors
///
/// The rule it breaks. The parser's own message may quote the answer and is dropped.
fn object<'de, T: Deserialize<'de>>(body: &'de [u8]) -> Result<T, &'static str> {
    // A struct can be read from an array too, member by member.
    if body.trim_ascii_start().first() != Some(&b'{') {
        return Err("the answer is not a JSON object");
    }
    serde_json::from_slice(body).map_err(|e| match e.classify() {
        // Every member is read as any value, so only a second one of a name is left.
        serde_json::error::Category::Data => "the answer has a member twice",
        _ => "the answer is not JSON",
    })
}

impl BrokerClient {
    /// The client of the entry `broker`, with its client secret as the file has it, without the
    /// line end. Made inside [`crate::idp::jwks::with_egress`] it is the client of that tenant.
    ///
    /// # Errors
    ///
    /// A message, without the entry's name, when the URL is not one a secret may be sent to,
    /// when the file of `ca_pem_path` cannot be used, or when the HTTP client cannot be built.
    pub(crate) fn new(
        broker: &TokenBroker,
        client_secret: Zeroizing<String>,
    ) -> Result<Self, String> {
        check_fetch_url(&broker.token_url).map_err(|e| format!("token_url: {e}"))?;
        let token_url = reqwest::Url::parse(&broker.token_url)
            .map_err(|e| format!("token_url: not a URL ({e})"))?;
        let egress = build_egress().map(|e| e.for_source([broker.token_url.as_str()]));
        let roots = match &broker.ca_pem_path {
            Some(path) => {
                read_ca_pem(path).map_err(|e| format!("ca_pem_path {}: {e}", path.display()))?
            }
            None => Vec::new(),
        };
        let http = roots
            .into_iter()
            .fold(
                http_client(&broker.token_url, egress.as_ref()),
                reqwest::ClientBuilder::add_root_certificate,
            )
            .build()
            .map_err(|e| format!("the HTTP client cannot be built ({})", error_chain(&e)))?;

        let basic = |id: &str, secret: &str| Zeroizing::new(format!("{id}:{secret}"));
        // Form-encoded first (RFC 6749 section 2.3.1).
        let encoded = Zeroizing::new(form_encoded(&client_secret));
        let credential = basic(&form_encoded(&broker.client_id), &encoded);
        let authorization = match broker.client_auth {
            BrokerClientAuth::ClientSecretBasic => {
                let value = Zeroizing::new(format!("Basic {}", STANDARD.encode(&*credential)));
                let mut value = HeaderValue::from_str(&value)
                    .map_err(|_| "the client secret cannot be sent in a header".to_owned())?;
                value.set_sensitive(true);
                Some(value)
            }
            BrokerClientAuth::ClientSecretPost => None,
        };
        let mut spellings = vec![client_secret.clone()];
        for text in [
            &client_secret,
            &credential,
            &basic(&broker.client_id, &client_secret),
        ] {
            // Without padding, so that a text with it and one without are both found.
            for alphabet in [STANDARD_NO_PAD, URL_SAFE_NO_PAD] {
                spellings.push(Zeroizing::new(alphabet.encode(text.as_bytes())));
            }
        }
        Ok(Self {
            name: broker.name.clone(),
            token_url,
            grant: broker.grant,
            subject_token_type: broker.subject_token_type().to_owned(),
            client_id: broker.client_id.clone(),
            client_secret,
            authorization,
            spellings,
            http,
            egress,
            log: LogLimit::new(LOG_EVERY),
        })
    }

    /// The tenant whose egress rule the client keeps to. `None` for one of the platform's.
    pub(crate) fn bound_to(&self) -> Option<&str> {
        self.egress.as_ref().map(ClientEgress::tenant)
    }

    /// Give the broker `statement` (a signed JWT) and get the token for `target`. One request,
    /// which ends within [`REQUEST_TIMEOUT`] of this call. A failure is logged here.
    ///
    /// # Errors
    ///
    /// Every [`FetchError`] but [`FetchError::NotMade`] and [`FetchError::SignerUnavailable`].
    pub(crate) async fn fetch(
        &self,
        statement: &str,
        target: &Target,
    ) -> Result<Fetched, FetchError> {
        self.ask(statement, target).await.map_err(|failure| {
            self.log_failure(&failure, statement, target);
            failure.error()
        })
    }

    async fn ask(&self, statement: &str, target: &Target) -> Result<Fetched, Failure> {
        if self.grant == BrokerGrant::JwtBearer && target.audience.is_some() {
            // The start checks refuse this. A request without the field could get a token that
            // is good for more than the entry says.
            return Err(Failure::Unusable {
                status: None,
                why: Why::Rule("the grant `jwt_bearer` has no field for the entry's audience"),
            });
        }
        if let Some(egress) = &self.egress {
            egress
                .check_target(&self.token_url)
                .map_err(|e| Failure::NoConnection(e.to_string()))?;
        }
        let mut request = self
            .http
            .post(self.token_url.clone())
            .header(header::ACCEPT, "application/json")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(self.form(statement, target));
        if let Some(value) = &self.authorization {
            request = request.header(header::AUTHORIZATION, value.clone());
        }
        let resp = request.send().await.map_err(no_answer)?;
        let status = resp.status();
        if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
            return Err(Failure::Busy {
                status: status.as_u16(),
                retry_after_seconds: retry_after(resp.headers()),
            });
        }
        if status.is_redirection() {
            return Err(Failure::rule(status, "the answer is a redirect"));
        }
        if status != StatusCode::OK && !status.is_client_error() {
            return Err(Failure::rule(status, "the status is not 200"));
        }
        let body = whole_body(resp).await?;
        if status == StatusCode::OK {
            self.read_token(&body, target)
                .map_err(|rule| Failure::rule(status, rule))
        } else {
            Err(self.read_error(status, &body))
        }
    }

    /// The form of the request: the fields of the table in ADR-0046 section 3.
    fn form(&self, statement: &str, target: &Target) -> Bytes {
        let mut fields = match self.grant {
            BrokerGrant::TokenExchange => vec![
                ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
                ("subject_token", statement),
                ("subject_token_type", self.subject_token_type.as_str()),
                ("requested_token_type", ACCESS_TOKEN_TYPE),
            ],
            BrokerGrant::JwtBearer => vec![
                ("grant_type", JWT_BEARER_GRANT_TYPE),
                ("assertion", statement),
            ],
        };
        for (name, value) in [
            ("audience", &target.audience),
            ("resource", &target.resource),
            ("scope", &target.scope),
        ] {
            fields.extend(value.as_deref().map(|value| (name, value)));
        }
        if self.authorization.is_none() {
            fields.push(("client_id", &self.client_id));
            fields.push(("client_secret", &self.client_secret));
        }
        // Room for every byte as `%xx`, so that growing leaves no copy of the secret behind.
        let room = fields.iter().map(|(k, v)| k.len() + 3 * v.len() + 2).sum();
        let mut form = form_urlencoded::Serializer::new(String::with_capacity(room));
        form.extend_pairs(fields);
        Bytes::from_owner(Zeroizing::new(form.finish().into_bytes()))
    }

    /// The token of a `200` answer.
    ///
    /// # Errors
    ///
    /// The rule of ADR-0046 section 3 that the answer breaks.
    fn read_token(&self, body: &[u8], target: &Target) -> Result<Fetched, &'static str> {
        let answer: TokenAnswer = object(body)?;
        let token = match answer.access_token {
            Some(Value::String(token)) => Zeroizing::new(token),
            Some(_) => return Err("access_token is not a string"),
            None => return Err("the answer has no access_token"),
        };
        if !is_bearer_token(&token) {
            return Err(
                "access_token is not 16 to 16384 characters of a bearer token (letters, digits \
                 and -._~+/, with = only at the end)",
            );
        }
        if !text(&answer.token_type).is_some_and(|t| t.eq_ignore_ascii_case("bearer")) {
            return Err("token_type is not Bearer");
        }
        if self.grant == BrokerGrant::TokenExchange
            && text(&answer.issued_token_type) != Some(ACCESS_TOKEN_TYPE)
        {
            return Err("issued_token_type is not the type of an access token");
        }
        let expires_in = match &answer.expires_in {
            None => None,
            Some(value) => {
                let seconds =
                    whole_seconds(value).ok_or("expires_in is not a whole number of seconds")?;
                if seconds < MIN_EXPIRES_IN {
                    return Err("expires_in is below 30 seconds");
                }
                Some(Duration::from_secs(seconds.min(MAX_EXPIRES_IN)))
            }
        };
        match &answer.scope {
            None => {}
            Some(Value::String(given)) => self.compare_scope(given, target),
            Some(_) => return Err("scope is not a string"),
        }
        Ok(Fetched { token, expires_in })
    }

    /// Warn when the broker gave a scope that was not asked for.
    fn compare_scope(&self, given: &str, target: &Target) {
        let scopes = |text: &str| -> BTreeSet<String> {
            text.split_ascii_whitespace().map(str::to_owned).collect()
        };
        let asked = scopes(target.scope.as_deref().unwrap_or_default());
        if scopes(given).is_subset(&asked) {
            return;
        }
        let Some(left_out) = self.may_log(&format!("scope {}", target.upstream)) else {
            return;
        };
        tracing::warn!(
            tenant = self.bound_to(),
            broker = %self.name,
            upstream = %target.upstream,
            left_out,
            "the token broker gave a token with a wider scope than the upstream's entry asks for"
        );
    }

    /// What a `4xx` answer says, by the table of ADR-0046 section 5.
    fn read_error(&self, status: StatusCode, body: &[u8]) -> Failure {
        let answer: ErrorAnswer = match object(body) {
            Ok(answer) => answer,
            Err(rule) => return Failure::rule(status, rule),
        };
        let Some(Value::String(error)) = answer.error else {
            return Failure::rule(status, "the refusal has no error code");
        };
        let user = match error.as_str() {
            "invalid_grant" | "access_denied" => true,
            // RFC 8693 section 2.2.2 has this one for a subject token that is not accepted.
            "invalid_request" => self.grant == BrokerGrant::TokenExchange,
            _ => false,
        };
        let said = Said {
            status: status.as_u16(),
            error,
            description: match answer.error_description {
                Some(Value::String(text)) => Some(text),
                _ => None,
            },
        };
        if user {
            Failure::UserRefused(said)
        } else {
            Failure::Unusable {
                status: Some(status.as_u16()),
                why: Why::Said(said),
            }
        }
    }

    /// `Some`, with the number of lines left out since the last one, when a line of `kind` may
    /// be written now.
    fn may_log(&self, kind: &str) -> Option<u64> {
        // The clock of tokio, which is that of the system, and which a test can move.
        self.log
            .allow_at(kind, tokio::time::Instant::now().into_std())
    }

    fn log_failure(&self, failure: &Failure, statement: &str, target: &Target) {
        let Some(left_out) = self.may_log(failure.kind()) else {
            return;
        };
        // `None`, and then left out, for one of the platform's.
        let tenant = self.bound_to();
        let (broker, upstream) = (self.name.as_str(), target.upstream.as_str());
        match failure {
            Failure::UserRefused(said) => {
                let (error, description) = self.what_was_said(said, statement);
                tracing::warn!(
                    tenant, broker, upstream, status = said.status, %error, %description, left_out,
                    "the token broker refused a user. When it refuses every user, it does not \
                     accept attenuo's key, audience or clock"
                );
            }
            Failure::Unusable {
                why: Why::Said(said),
                ..
            } => {
                let (error, description) = self.what_was_said(said, statement);
                tracing::error!(
                    tenant, broker, upstream, status = said.status, %error, %description, left_out,
                    "the token broker refused attenuo's request: its entry or the broker has to \
                     be changed"
                );
            }
            Failure::Unusable {
                status,
                why: Why::Rule(rule),
            } => tracing::error!(
                tenant,
                broker,
                upstream,
                status,
                rule,
                left_out,
                "the token broker's answer cannot be used"
            ),
            Failure::Busy {
                status,
                retry_after_seconds,
            } => tracing::warn!(
                tenant,
                broker,
                upstream,
                status,
                retry_after_seconds,
                left_out,
                "the token broker cannot answer now"
            ),
            Failure::NoConnection(cause) => tracing::warn!(
                tenant, broker, upstream, cause = %quoted(cause, MAX_CAUSE), left_out,
                "no connection to the token broker"
            ),
            Failure::TimedOut(cause) => tracing::warn!(
                tenant, broker, upstream, cause = %quoted(cause, MAX_CAUSE), left_out,
                "the token broker gave no answer in time"
            ),
            Failure::Closed(cause) => tracing::warn!(
                tenant, broker, upstream, cause = %quoted(cause, MAX_CAUSE), left_out,
                "the token broker closed the connection without an answer"
            ),
        }
    }

    /// The `error` and `error_description` of a refusal as a log line shows them.
    fn what_was_said<'a>(
        &self,
        said: &'a Said,
        statement: &str,
    ) -> (Cow<'a, str>, Cow<'static, str>) {
        let error = if REGISTERED_CODES.contains(&said.error.as_str()) {
            Cow::Borrowed(said.error.as_str())
        } else {
            self.shown(&said.error, MAX_CODE, statement)
        };
        let description = match &said.description {
            Some(text) => self.shown(text, MAX_DESCRIPTION, statement),
            None => Cow::Borrowed("(none)"),
        };
        (error, description)
    }

    /// `text` of the broker as a log line shows it: its first `max` characters, [`quoted`]. The
    /// whole of it is left out when any part of it, also one after the cut, repeats the client
    /// secret (as it is, form-encoded, or in Base64 alone or as the Basic credential) or
    /// [`SIGNATURE_RUN`] characters in a row of the signature of `statement`.
    fn shown(&self, text: &str, max: usize, statement: &str) -> Cow<'static, str> {
        let signature = statement.rsplit('.').next().unwrap_or_default().as_bytes();
        let runs: HashSet<&[u8]> = signature.windows(SIGNATURE_RUN).collect();
        let repeats = |text: &str| {
            self.spellings.iter().any(|s| text.contains(s.as_str()))
                || text
                    .as_bytes()
                    .windows(SIGNATURE_RUN)
                    .any(|w| runs.contains(w))
        };
        // The second is the text with form encoding undone, whatever the case of its digits.
        if repeats(text)
            || form_urlencoded::parse(text.as_bytes()).any(|(k, v)| repeats(&k) || repeats(&v))
        {
            return Cow::Borrowed("(left out: it repeats the client secret or the statement)");
        }
        Cow::Owned(quoted(text, max))
    }
}

/// The client for `token_url`, without the CAs of the entry.
fn http_client(token_url: &str, egress: Option<&ClientEgress>) -> reqwest::ClientBuilder {
    let b = attenuo_tls::http_client_builder(attenuo_tls::Peer::TokenBroker)
        .timeout(REQUEST_TIMEOUT)
        .connect_timeout(CONNECT_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .pool_max_idle_per_host(0);
    match egress {
        // No proxy, and every name through the tenant's rule.
        Some(egress) => egress.apply(b),
        None => {
            let b = pin_localhost(b);
            if url_host_is_loopback(token_url) {
                b.no_proxy()
            } else {
                b
            }
        }
    }
}

/// `text` form-encoded (`application/x-www-form-urlencoded`).
fn form_encoded(text: &str) -> String {
    form_urlencoded::byte_serialize(text.as_bytes()).collect()
}

/// The text of a member, when it is there and is text.
fn text(value: &Option<Value>) -> Option<&str> {
    value.as_ref()?.as_str()
}

/// A number of seconds that is whole and not negative, also one written as `3600.0` or `3.6e3`.
/// One too large for the type is the largest. A number in a string is none: RFC 6749 has a JSON
/// number there, and no broker that this feature works with is known to send a string.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn whole_seconds(value: &Value) -> Option<u64> {
    value.as_u64().or_else(|| {
        let seconds = value.as_f64()?;
        // The cast stops at the largest `u64`.
        (seconds >= 0.0 && seconds.fract() == 0.0).then_some(seconds as u64)
    })
}

/// `Retry-After` in seconds, at most [`MAX_RETRY_AFTER`]. `None` when there is none, more than
/// one, or one that is not a number of seconds.
fn retry_after(headers: &header::HeaderMap) -> Option<u64> {
    let mut values = headers.get_all(header::RETRY_AFTER).iter();
    let value = values.next()?.to_str().ok()?.trim();
    if values.next().is_some() || value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // Digits that do not fit are a number above every limit.
    Some(value.parse().unwrap_or(u64::MAX).min(MAX_RETRY_AFTER))
}

/// The whole body of an answer, of at most [`MAX_ANSWER_BYTES`].
async fn whole_body(mut resp: reqwest::Response) -> Result<Zeroizing<Vec<u8>>, Failure> {
    let status = resp.status();
    let too_large = || Failure::rule(status, "the answer is larger than 64 KiB");
    if resp
        .content_length()
        .is_some_and(|n| n > MAX_ANSWER_BYTES as u64)
    {
        return Err(too_large());
    }
    // Room for all of it at once, so that growing leaves no copy of a token behind.
    let mut body = Zeroizing::new(Vec::with_capacity(MAX_ANSWER_BYTES));
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) if body.len() + chunk.len() > MAX_ANSWER_BYTES => {
                return Err(too_large());
            }
            Ok(Some(chunk)) => body.extend_from_slice(&chunk),
            Ok(None) => return Ok(body),
            Err(e) if e.is_timeout() => return Err(no_answer(e)),
            Err(_) => return Err(Failure::rule(status, "the answer ends before its end")),
        }
    }
}

/// Why there is no status line, or no whole answer in time.
fn no_answer(e: reqwest::Error) -> Failure {
    let not_http = {
        let mut at: Option<&(dyn std::error::Error + 'static)> = Some(&e);
        std::iter::from_fn(|| {
            let this = at?;
            at = this.source();
            Some(this)
        })
        .filter_map(|e| e.downcast_ref::<hyper::Error>())
        .any(hyper::Error::is_parse)
    };
    let (no_connection, timed_out) = (e.is_connect(), e.is_timeout());
    let cause = error_chain(&e.without_url());
    if no_connection {
        Failure::NoConnection(cause)
    } else if timed_out {
        Failure::TimedOut(cause)
    } else if not_http {
        Failure::Unusable {
            status: None,
            why: Why::Rule("the answer is not HTTP"),
        }
    } else {
        Failure::Closed(cause)
    }
}

/// The first `max` characters of `text` between quotes, with every control character, every
/// character that does not show ([`is_invisible`]), every white space but a space, `"` and `\`
/// escaped. So a text cannot end its field, start a line or read as another text.
fn quoted(text: &str, max: usize) -> String {
    let mut out = String::from("\"");
    for c in text.chars().take(max) {
        match c {
            '"' | '\\' => out.extend(['\\', c]),
            c if c.is_control() || is_invisible(c) || (c.is_whitespace() && c != ' ') => {
                out.extend(c.escape_unicode());
            }
            c => out.push(c),
        }
    }
    if text.chars().nth(max).is_some() {
        out.push_str("...");
    }
    out.push('"');
    out
}

#[cfg(test)]
#[path = "broker_tests.rs"]
mod tests;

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
//! not be sent again. The parts of this that the client of a tool has too are in
//! `crate::token_endpoint`.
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
use axum::body::Bytes;
use reqwest::header::{self, HeaderValue};
use reqwest::StatusCode;
use serde::Deserialize;
use serde_json::Value;
use zeroize::Zeroizing;

use super::fetch::{FetchError, Fetched};
use crate::config::{BrokerClientAuth, BrokerGrant, TokenBroker};
use crate::idp::jwks::{build_egress, check_fetch_url, error_chain, read_ca_pem};
use crate::idp::JWT_BEARER_GRANT_TYPE;
use crate::tenancy::egress::ClientEgress;
use crate::token_endpoint::{
    basic_header, code_shown, form_body, http_client, object, present, quoted, send, shown,
    spellings, text, whole_body, whole_seconds, Failure, Said, Why, LOG_EVERY, MAX_CAUSE,
    MAX_DESCRIPTION, MAX_EXPIRES_IN,
};

/// The shortest `expires_in` accepted, in seconds. A shorter one would mean a request to the
/// broker for almost every call.
const MIN_EXPIRES_IN: u64 = 30;
/// How many characters in a row of a statement's signature make a text one that repeats it.
const SIGNATURE_RUN: usize = 16;

/// The token type both grants are asked for (RFC 8693 section 3).
const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";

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

/// What the caller learns of a failure, without the text of the broker.
fn error_of(failure: &Failure) -> FetchError {
    match failure {
        Failure::UserRefused(_) => FetchError::UserRefused,
        Failure::Unusable { .. } => FetchError::Unusable,
        Failure::Busy {
            retry_after_seconds,
            ..
        } => FetchError::Busy {
            retry_after_seconds: *retry_after_seconds,
        },
        Failure::NoConnection(_) => FetchError::NoConnection,
        Failure::TimedOut(_) => FetchError::TimedOut,
        Failure::Closed(_) => FetchError::Closed,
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

        let authorization = match broker.client_auth {
            BrokerClientAuth::ClientSecretBasic => {
                Some(basic_header(&broker.client_id, &client_secret)?)
            }
            BrokerClientAuth::ClientSecretPost => None,
        };
        Ok(Self {
            name: broker.name.clone(),
            token_url,
            grant: broker.grant,
            subject_token_type: broker.subject_token_type().to_owned(),
            client_id: broker.client_id.clone(),
            spellings: spellings(&broker.client_id, &client_secret),
            client_secret,
            authorization,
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
            error_of(&failure)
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
        let resp = send(request).await?;
        let status = resp.status();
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
        form_body(fields)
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
            error: Zeroizing::new(error),
            description: match answer.error_description {
                Some(Value::String(text)) => Some(Zeroizing::new(text)),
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
        let error = code_shown(&said.error, |text, max| self.shown(text, max, statement));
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
        let left_out = "(left out: it repeats the client secret or the statement)";
        shown(text, max, left_out, repeats)
    }
}

// Names that the tests below take from here.
#[cfg(test)]
use {
    crate::token_endpoint::form_encoded,
    base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    base64::Engine as _,
};

#[cfg(test)]
#[path = "broker_tests.rs"]
mod tests;

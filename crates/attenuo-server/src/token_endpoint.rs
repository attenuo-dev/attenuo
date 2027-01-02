//! What the clients of a token endpoint share: the HTTP client, the limits, how an answer is read
//! and why there is none, and how text from outside reaches a log line. The clients are that of a
//! broker (`user_exchange/broker.rs`, ADR-0046 sections 3 and 5) and that of a tool
//! ([`crate::upstream_provider`], section 8).
//!
//! The connection is made by the rules of the key fetches (`crate::idp::jwks`): no redirect is
//! followed, `localhost` is this machine, and a tenant's client keeps to the tenant's egress rule.
//! A loopback endpoint is never reached through a proxy named in the environment, which would see
//! the client secret. Each request makes a connection of its own: the endpoint may close a kept one
//! just when a request is sent on it.
//!
//! Nothing here writes a log line. The client that asked does, under its own words.

use std::borrow::Cow;
use std::time::Duration;

use attenuo_token::subject::is_invisible;
use axum::body::Bytes;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use reqwest::header::{self, HeaderValue};
use reqwest::StatusCode;
use serde::Deserialize;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::config::url_host_is_loopback;
use crate::idp::jwks::{error_chain, pin_localhost};
use crate::tenancy::egress::ClientEgress;

/// The longest a request may take, the connection included, to the last byte of the answer.
pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// The longest the connection may take, the look-up of the name and the TLS handshake included.
/// An endpoint that cannot be connected to in this time counts as [`Failure::NoConnection`].
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// The largest answer that is read.
const MAX_ANSWER_BYTES: usize = 64 * 1024;
/// The longest `expires_in` given on, in seconds: a year. An endpoint that says more is taken
/// at a year, so that no time made from it is out of range.
pub(crate) const MAX_EXPIRES_IN: u64 = 365 * 24 * 60 * 60;
/// The longest `Retry-After` given on, in seconds.
const MAX_RETRY_AFTER: u64 = 60;
/// How much of an `error_description` a log line shows, in characters.
pub(crate) const MAX_DESCRIPTION: usize = 200;
/// How much of an `error` that is not a registered code a log line shows, in characters.
pub(crate) const MAX_CODE: usize = 64;
/// How much of the cause of a failed connection a log line shows, in characters.
pub(crate) const MAX_CAUSE: usize = 500;
/// At most one log line of a kind for each entry in this time.
pub(crate) const LOG_EVERY: Duration = Duration::from_secs(60);

/// The OAuth error codes in the registry of IANA that a token endpoint can answer. Any other
/// `error` is text from outside.
pub(crate) const REGISTERED_CODES: &[&str] = &[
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

/// Why a request gave nothing, with what the log line says. It holds text from outside, so it has
/// no `Debug` and stays in the module of the client that asked.
pub(crate) enum Failure {
    /// The endpoint refuses the user, or the login that it was asked with.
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
pub(crate) enum Why {
    /// The rule it breaks.
    Rule(&'static str),
    /// The endpoint refuses attenuo.
    Said(Said),
}

/// The `error` and `error_description` of a refusal, as the endpoint sent them. Either may repeat a
/// secret of the request, so both are wiped when they are dropped.
pub(crate) struct Said {
    pub(crate) status: u16,
    pub(crate) error: Zeroizing<String>,
    pub(crate) description: Option<Zeroizing<String>>,
}

/// Why [`whole_body`] has no body.
pub(crate) enum NoBody {
    /// The connection closed before the end of the answer that has this status.
    EndsEarly(StatusCode),
    /// Anything else.
    Failed(Failure),
}

impl From<NoBody> for Failure {
    /// An answer that ends early breaks a rule, for a client to which it makes no difference
    /// whether the endpoint did what it was asked.
    fn from(no_body: NoBody) -> Self {
        match no_body {
            NoBody::EndsEarly(status) => Self::rule(status, "the answer ends before its end"),
            NoBody::Failed(failure) => failure,
        }
    }
}

impl Failure {
    pub(crate) fn rule(status: StatusCode, rule: &'static str) -> Self {
        Self::Unusable {
            status: Some(status.as_u16()),
            why: Why::Rule(rule),
        }
    }

    /// The kind of its log line: each has a limit of its own.
    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Self::UserRefused(_) => "user_refused",
            Self::Unusable { .. } => "unusable",
            Self::Busy { .. } => "busy",
            Self::NoConnection(_) | Self::TimedOut(_) | Self::Closed(_) => "no_answer",
        }
    }
}

/// A member that is there, also when it is `null`, which is a value of the wrong type and not a
/// member that is missing.
pub(crate) fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(d).map(Some)
}

/// `body` as a JSON object whose members in `T` stand once at most.
///
/// # Errors
///
/// The rule it breaks. The parser's own message may quote the answer and is dropped.
pub(crate) fn object<'de, T: Deserialize<'de>>(body: &'de [u8]) -> Result<T, &'static str> {
    // Every member is read as any value, so only a second one of a name is left.
    object_or(body, "the answer has a member twice")
}

/// As [`object`], for a `T` that asks for more than any value: `not_t` is the rule that an answer
/// with a member twice breaks, or with one that `T` does not take.
///
/// # Errors
///
/// As [`object`].
pub(crate) fn object_or<'de, T: Deserialize<'de>>(
    body: &'de [u8],
    not_t: &'static str,
) -> Result<T, &'static str> {
    // A struct can be read from an array too, member by member.
    if body.trim_ascii_start().first() != Some(&b'{') {
        return Err("the answer is not a JSON object");
    }
    serde_json::from_slice(body).map_err(|e| match e.classify() {
        serde_json::error::Category::Data => not_t,
        _ => "the answer is not JSON",
    })
}

/// The Basic credential of a client: both parts form-encoded first (RFC 6749 section 2.3.1), as
/// text and as a header value marked sensitive.
///
/// # Errors
///
/// A message, when the secret cannot be sent in a header.
pub(crate) fn basic_header(client_id: &str, client_secret: &str) -> Result<HeaderValue, String> {
    let credential = basic_credential(client_id, client_secret);
    let encoded = Zeroizing::new(STANDARD.encode(&*credential));
    let value = Zeroizing::new(format!("Basic {}", encoded.as_str()).into_bytes());
    // The value keeps these bytes and makes no copy of them, so they are wiped with it.
    let mut value = HeaderValue::from_maybe_shared(Bytes::from_owner(value))
        .map_err(|_| "the client secret cannot be sent in a header".to_owned())?;
    value.set_sensitive(true);
    Ok(value)
}

fn basic_credential(client_id: &str, client_secret: &str) -> Zeroizing<String> {
    let encoded = Zeroizing::new(form_encoded(client_secret));
    Zeroizing::new(format!("{}:{}", form_encoded(client_id), encoded.as_str()))
}

/// The spellings in which a text from outside may repeat the client secret: as it is, and in
/// Base64 alone or as the Basic credential.
pub(crate) fn spellings(client_id: &str, client_secret: &str) -> Vec<Zeroizing<String>> {
    let mut spellings = vec![Zeroizing::new(client_secret.to_owned())];
    for text in [
        client_secret,
        &basic_credential(client_id, client_secret),
        &Zeroizing::new(format!("{client_id}:{client_secret}")),
    ] {
        // Without padding, so that a text with it and one without are both found.
        for alphabet in [STANDARD_NO_PAD, URL_SAFE_NO_PAD] {
            spellings.push(Zeroizing::new(alphabet.encode(text.as_bytes())));
        }
    }
    spellings
}

/// The body of a form with `fields`.
pub(crate) fn form_body(fields: Vec<(&str, &str)>) -> Bytes {
    // Room for every byte as `%xx`, so that growing leaves no copy of the secret behind.
    let room = fields.iter().map(|(k, v)| k.len() + 3 * v.len() + 2).sum();
    let mut form = form_urlencoded::Serializer::new(String::with_capacity(room));
    form.extend_pairs(fields);
    Bytes::from_owner(Zeroizing::new(form.finish().into_bytes()))
}

/// Send `request`, once, and give the answer when its status can be one to read: no `5xx`, no
/// `429` and no redirect.
pub(crate) async fn send(request: reqwest::RequestBuilder) -> Result<reqwest::Response, Failure> {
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
    Ok(resp)
}

/// The `error` code of a refusal as a log line shows it: one that is registered as it is, and any
/// other by `shown`.
pub(crate) fn code_shown<'a>(
    error: &'a str,
    shown: impl Fn(&str, usize) -> Cow<'static, str>,
) -> Cow<'a, str> {
    if REGISTERED_CODES.contains(&error) {
        Cow::Borrowed(error)
    } else {
        shown(error, MAX_CODE)
    }
}

/// `text` from outside as a log line shows it: its first `max` characters, [`quoted`]. The whole of
/// it is left out, and `left_out` stands for it, when any part of it, also one after the cut,
/// `repeats` a secret, as it is or with form encoding undone.
pub(crate) fn shown(
    text: &str,
    max: usize,
    left_out: &'static str,
    repeats: impl Fn(&str) -> bool,
) -> Cow<'static, str> {
    // The second is the text with form encoding undone, whatever the case of its digits.
    if repeats(text)
        || form_urlencoded::parse(text.as_bytes()).any(|(k, v)| repeats(&k) || repeats(&v))
    {
        return Cow::Borrowed(left_out);
    }
    Cow::Owned(quoted(text, max))
}

/// The client for one address, `token_url`, without the CAs of the entry. A tool and a broker
/// count as one kind of peer in the metric on key exchanges: both give a user's token.
pub(crate) fn http_client(
    token_url: &str,
    egress: Option<&ClientEgress>,
) -> reqwest::ClientBuilder {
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
pub(crate) fn form_encoded(text: &str) -> String {
    form_urlencoded::byte_serialize(text.as_bytes()).collect()
}

/// The text of a member, when it is there and is text.
pub(crate) fn text(value: &Option<Value>) -> Option<&str> {
    value.as_ref()?.as_str()
}

/// A number of seconds that is whole and not negative, also one written as `3600.0` or `3.6e3`.
/// One too large for the type is the largest. A number in a string is none: RFC 6749 has a JSON
/// number there, and no broker that attenuo works with is known to send a string. The client of a
/// tool reads those itself.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub(crate) fn whole_seconds(value: &Value) -> Option<u64> {
    value.as_u64().or_else(|| {
        let seconds = value.as_f64()?;
        // The cast stops at the largest `u64`.
        (seconds >= 0.0 && seconds.fract() == 0.0).then_some(seconds as u64)
    })
}

/// `Retry-After` in seconds, at most [`MAX_RETRY_AFTER`]. `None` when there is none, more than
/// one, or one that is not a number of seconds.
pub(crate) fn retry_after(headers: &header::HeaderMap) -> Option<u64> {
    let mut values = headers.get_all(header::RETRY_AFTER).iter();
    let value = values.next()?.to_str().ok()?.trim();
    if values.next().is_some() || value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // Digits that do not fit are a number above every limit.
    Some(value.parse().unwrap_or(u64::MAX).min(MAX_RETRY_AFTER))
}

/// The whole body of an answer, of at most [`MAX_ANSWER_BYTES`].
pub(crate) async fn whole_body(mut resp: reqwest::Response) -> Result<Zeroizing<Vec<u8>>, NoBody> {
    let status = resp.status();
    let too_large = || NoBody::Failed(Failure::rule(status, "the answer is larger than 64 KiB"));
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
            Err(e) if e.is_timeout() => return Err(NoBody::Failed(no_answer(e))),
            Err(_) => return Err(NoBody::EndsEarly(status)),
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
pub(crate) fn quoted(text: &str, max: usize) -> String {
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

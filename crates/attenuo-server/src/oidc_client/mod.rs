//! The parts of a sign-in at an OpenID Connect provider that do not depend on who signs in: the
//! provider's discovery document with its checks, the authorization URL, the redemption of a
//! code, random values, cookies, and the bounded log
//! lines about a provider that fails. The console's sign-in ([`crate::console_oidc`]) uses them.
//! The refusals and their codes, the labels and the names of the cookies are the caller's.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use attenuo_core::log_limit::LogLimit;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use futures_util::future::{BoxFuture, FutureExt as _, Shared};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::idp::jwks;

/// The target of these log lines. It is the path of the module this code was first in, kept
/// because the target is part of every line and operators filter on it with `RUST_LOG`.
const LOG_TARGET: &str = "attenuo_server::console_oidc";
/// How long the discovery document is kept.
const DISCOVERY_TTL: Duration = Duration::from_secs(300);
/// How long a failed fetch of the discovery document is the answer before the next one.
const DISCOVERY_FAILURE_STANDS: Duration = Duration::from_secs(5);
/// Largest token endpoint answer read.
const MAX_TOKEN_RESPONSE_BYTES: usize = 64 * 1024;

/// The endpoints of the provider's discovery document that sign-in uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Discovery {
    pub(crate) authorization_endpoint: String,
    pub(crate) token_endpoint: String,
    pub(crate) end_session_endpoint: Option<String>,
}

/// How a fetch of the discovery document ended, and when.
type Fetched = (Result<Arc<Discovery>, ProviderFault>, Instant);

/// How long `outcome` is the answer, from the end of its fetch.
fn stands(outcome: &Result<Arc<Discovery>, ProviderFault>) -> Duration {
    match outcome {
        Ok(_) => DISCOVERY_TTL,
        Err(_) => DISCOVERY_FAILURE_STANDS,
    }
}

/// Why the provider gave no answer that can be used. The log says what was wrong; the caller
/// answers with a refusal of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProviderFault {
    /// The provider cannot be reached, or its discovery document is refused.
    Unavailable,
    /// The token endpoint refused the code (used, expired, wrong verifier) or sent no ID token.
    CodeRefused,
    /// The token endpoint refused this client (HTTP 401 or `invalid_client`), whatever the code.
    ClientRefused,
    /// The token endpoint is asked too often (HTTP 429) or failed (HTTP 5xx): ask nothing for
    /// this long.
    AskLess(Duration),
}

/// How long a token endpoint is left alone that answered 429 without saying how long.
const PAUSE_TOO_OFTEN: Duration = Duration::from_secs(5);
/// How long it is left alone after an error of its own, without saying how long. Short, since
/// some providers answer a made-up code with one.
const PAUSE_FAILED: Duration = Duration::from_secs(1);
/// The longest pause taken from a `Retry-After`.
const LONGEST_PAUSE: Duration = Duration::from_secs(60);

/// How long the answer with `status` and `headers` asks to leave the token endpoint alone: its
/// `Retry-After` in seconds, 1 to [`LONGEST_PAUSE`], or a time of our own. `None` for an answer
/// that is about the code.
fn pause_of(status: StatusCode, headers: &HeaderMap) -> Option<Duration> {
    let own = match status {
        StatusCode::TOO_MANY_REQUESTS => PAUSE_TOO_OFTEN,
        s if s.is_server_error() => PAUSE_FAILED,
        _ => return None,
    };
    let asked = headers
        .get(header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse().ok())
        .map(|s| Duration::from_secs(s).clamp(Duration::from_secs(1), LONGEST_PAUSE));
    Some(asked.unwrap_or(own))
}

/// What the provider and its client agreed on in advance, without the client's secret.
pub(crate) struct Registration {
    pub(crate) issuer: String,
    pub(crate) client_id: String,
    pub(crate) redirect_uri: String,
    pub(crate) scopes: Vec<String>,
}

/// A client registered at an OpenID Connect provider, and what was fetched from the provider.
/// The fields are private to this module, so nothing outside it reads the secret.
pub(crate) struct OidcClient {
    /// What signs in, as every log line begins: `console sign-in`.
    flow: &'static str,
    /// The bound on the lines about a provider that fails ([`idp_warn_at`]).
    log: &'static LogLimit,
    issuer: String,
    client_id: String,
    client_secret: Zeroizing<String>,
    redirect_uri: String,
    scopes: Vec<String>,
    http: jwks::FetchClient,
    /// The last fetch of the discovery document, running or ended; `None` before the first
    /// sign-in.
    discovery: Mutex<Option<Shared<BoxFuture<'static, Fetched>>>>,
}

impl OidcClient {
    /// The client of `registration`, with nothing fetched yet. `flow` begins its log lines, and
    /// `log` bounds those about a provider that fails.
    pub(crate) fn new(
        flow: &'static str,
        log: &'static LogLimit,
        registration: Registration,
        client_secret: Zeroizing<String>,
        http: jwks::FetchClient,
    ) -> Self {
        let Registration {
            issuer,
            client_id,
            redirect_uri,
            scopes,
        } = registration;
        Self {
            flow,
            log,
            issuer,
            client_id,
            client_secret,
            redirect_uri,
            scopes,
            http,
            discovery: Mutex::new(None),
        }
    }

    /// The provider's discovery document, at most [`DISCOVERY_TTL`] old.
    ///
    /// One fetch runs at a time, and all who need the document wait for its end. It runs in a
    /// task of its own, so it goes on when those who wait go away. A failed one is the answer
    /// for [`DISCOVERY_FAILURE_STANDS`]. So the number of requests that need the document does
    /// not decide how often the provider is asked for it.
    pub(crate) async fn discovery(self: &Arc<Self>) -> Result<Arc<Discovery>, ProviderFault> {
        loop {
            let fetch = {
                let mut last = self.discovery.lock().unwrap_or_else(|p| p.into_inner());
                let ended = last.as_ref().and_then(|fetch| fetch.peek());
                match (&*last, ended) {
                    (_, Some((outcome, at))) if at.elapsed() < stands(outcome) => {
                        return outcome.clone();
                    }
                    (Some(running), None) => running.clone(),
                    _ => last.insert(self.start_fetch()).clone(),
                }
            };
            // A fetch that ended with nobody waiting for it is read here for the first time, so
            // its time may be over.
            let (outcome, at) = fetch.await;
            if at.elapsed() < stands(&outcome) {
                return outcome;
            }
        }
    }

    /// Fetch the discovery document in a task of its own, and give what waits for its end. A
    /// task that stopped without an outcome counts as a failed fetch. It takes no place of the
    /// request along: there is one such task at a time, and it ends at the client's timeout.
    fn start_fetch(self: &Arc<Self>) -> Shared<BoxFuture<'static, Fetched>> {
        let client = Arc::clone(self);
        let task = tokio::spawn(async move {
            let outcome = client.fetch_discovery().await;
            (outcome, Instant::now())
        });
        async move {
            task.await
                .unwrap_or_else(|_| (Err(ProviderFault::Unavailable), Instant::now()))
        }
        .boxed()
        .shared()
    }

    async fn fetch_discovery(&self) -> Result<Arc<Discovery>, ProviderFault> {
        let url = format!(
            "{}/.well-known/openid-configuration",
            self.issuer.trim_end_matches('/')
        );
        let doc = jwks::fetch_json(&self.http, &url, jwks::MAX_JWKS_BYTES)
            .await
            .map_err(|e| {
                self.warn("discovery", &e, "the provider's discovery failed");
                ProviderFault::Unavailable
            })?;
        self.read_discovery(&doc).map(Arc::new).map_err(|e| {
            self.warn("discovery_refused", &e, "the discovery document is refused");
            ProviderFault::Unavailable
        })
    }

    /// The discovery document's endpoints, if it names the configured issuer exactly and
    /// every endpoint is `https` (or plain `http` on loopback when the issuer itself is).
    fn read_discovery(&self, doc: &Value) -> Result<Discovery, String> {
        if doc.get("issuer").and_then(Value::as_str) != Some(self.issuer.as_str()) {
            return Err("the discovery document names a different issuer".into());
        }
        let issuer_http = self.issuer.starts_with("http://");
        let endpoint = |key: &str| -> Result<Option<String>, String> {
            let Some(v) = doc.get(key) else {
                return Ok(None);
            };
            let url = v.as_str().ok_or_else(|| format!("{key} is not a string"))?;
            jwks::check_fetch_url(url).map_err(|e| format!("{key}: {e}"))?;
            if url.starts_with("http://") && !issuer_http {
                return Err(format!("{key} is http:// while the issuer is https://"));
            }
            Ok(Some(url.to_owned()))
        };
        Ok(Discovery {
            authorization_endpoint: endpoint("authorization_endpoint")?
                .ok_or("no authorization_endpoint")?,
            token_endpoint: endpoint("token_endpoint")?.ok_or("no token_endpoint")?,
            end_session_endpoint: endpoint("end_session_endpoint")?,
        })
    }

    /// The provider's authorization URL for a sign-in with `state` and `nonce`, and the S256
    /// challenge of the PKCE `verifier` (RFC 7636), with the parameters `more` at its end.
    pub(crate) fn authorization_url(
        &self,
        d: &Discovery,
        state: &str,
        nonce: &str,
        verifier: &str,
        more: &[(&str, &str)],
    ) -> Result<String, ProviderFault> {
        let challenge = b64(&sha256(verifier.as_bytes()));
        let mut url = reqwest::Url::parse(&d.authorization_endpoint)
            .map_err(|_| ProviderFault::Unavailable)?;
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("response_type", "code")
                .append_pair("client_id", &self.client_id)
                .append_pair("redirect_uri", &self.redirect_uri)
                .append_pair("scope", &self.scopes.join(" "))
                .append_pair("state", state)
                .append_pair("nonce", nonce)
                .append_pair("code_challenge", &challenge)
                .append_pair("code_challenge_method", "S256");
            for (name, value) in more {
                q.append_pair(name, value);
            }
        }
        Ok(url.to_string())
    }

    /// Redeem `code` at the token endpoint with `client_secret_basic` (RFC 6749 section
    /// 2.3.1: the id and the secret are form-encoded first) and the PKCE verifier; the ID
    /// token of the answer.
    pub(crate) async fn redeem(
        &self,
        d: &Discovery,
        code: &str,
        verifier: &str,
    ) -> Result<String, ProviderFault> {
        let enc = |s: &str| form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
        let secret = Zeroizing::new(enc(&self.client_secret));
        let sent = self
            .http
            .post(&d.token_endpoint)
            .basic_auth(enc(&self.client_id), Some(secret.as_str()))
            .header(header::ACCEPT, "application/json")
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", self.redirect_uri.as_str()),
                ("code_verifier", verifier),
            ])
            .send()
            .await;
        let unavailable = |detail: String| {
            self.warn("token_endpoint", &detail, "the token endpoint failed");
            ProviderFault::Unavailable
        };
        let mut resp = sent.map_err(|e| unavailable(jwks::error_chain(&e.without_url())))?;
        if resp.status().is_redirection() {
            return Err(unavailable(format!(
                "answered with a redirect (HTTP {}); redirects are not followed",
                resp.status()
            )));
        }
        if let Some(pause) = pause_of(resp.status(), resp.headers()) {
            self.warn(
                "token_endpoint",
                &format!("answered HTTP {}", resp.status()),
                "the token endpoint asks for less or failed",
            );
            return Err(ProviderFault::AskLess(pause));
        }
        // RFC 6749 section 5.1: a successful answer has the status 200, and no other one.
        let status = resp.status();
        let ok = status == reqwest::StatusCode::OK;
        let mut body = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| unavailable(jwks::error_chain(&e.without_url())))?
        {
            if body.len() + chunk.len() > MAX_TOKEN_RESPONSE_BYTES {
                return Err(unavailable("the answer is too large".into()));
            }
            body.extend_from_slice(&chunk);
        }
        let doc: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        if !ok {
            // The provider's `error` only, cut short and Debug-formatted; never the body.
            let error: String = doc
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("")
                .chars()
                .take(64)
                .collect();
            tracing::info!(target: LOG_TARGET, %status, error = ?error, "{}: the token endpoint refused the code", self.flow);
            // RFC 6749 section 5.2.
            if status == StatusCode::UNAUTHORIZED || error == "invalid_client" {
                return Err(ProviderFault::ClientRefused);
            }
            return Err(ProviderFault::CodeRefused);
        }
        doc.get("id_token")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| {
                tracing::info!(target: LOG_TARGET, "{}: the token endpoint answered no id_token", self.flow);
                ProviderFault::CodeRefused
            })
    }

    /// [`idp_warn_at`] now, for this client.
    fn warn(&self, what: &'static str, detail: &dyn std::fmt::Debug, message: &'static str) {
        let message = format!("{}: {message}", self.flow);
        idp_warn_at(
            self.log,
            Instant::now(),
            what,
            &self.issuer,
            detail,
            &message,
        );
    }
}

/// 32 bytes from the operating system's generator.
pub(crate) fn random32() -> [u8; 32] {
    use ring::rand::SecureRandom;
    let mut b = [0u8; 32];
    ring::rand::SystemRandom::new()
        .fill(&mut b)
        .expect("the operating system's random generator failed");
    b
}

pub(crate) fn b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

pub(crate) fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// `Set-Cookie` of the cookie `name`: `HttpOnly; Secure; Path=/` with this `SameSite`, and no
/// expiry. `value` has only characters that a cookie may have, as base64url does.
pub(crate) fn set_cookie(name: &str, value: &str, same_site: &'static str) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{name}={value}; HttpOnly; Secure; SameSite={same_site}; Path=/"
    ))
    .expect("base64url is a valid header value")
}

/// `Set-Cookie` that removes the cookie `name` that [`set_cookie`] set.
pub(crate) fn clear_cookie(name: &str, same_site: &'static str) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{name}=; HttpOnly; Secure; SameSite={same_site}; Path=/; Max-Age=0"
    ))
    .expect("static text")
}

/// The value of the cookie `name` in the `Cookie` headers, when it is there exactly once.
/// Twice (a planted copy) reads as absent.
pub(crate) fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut found = None;
    for raw in headers.get_all(header::COOKIE) {
        let Ok(text) = raw.to_str() else { continue };
        for pair in text.split(';') {
            let Some((k, v)) = pair.trim().split_once('=') else {
                continue;
            };
            if k == name {
                if found.is_some() {
                    return None;
                }
                found = Some(v);
            }
        }
    }
    found
}

/// The 32 bytes of a random cookie value, if it is exactly that in base64url.
pub(crate) fn cookie_bytes(value: &str) -> Option<[u8; 32]> {
    let v = URL_SAFE_NO_PAD.decode(value).ok()?;
    v.try_into().ok()
}

/// Log that the identity provider `issuer` failed (`what`, a fixed key) with `detail`: a warn
/// line when `limit` allows one at `now`, with the count left out, else a line at debug.
/// The key is `what` and the issuer of the configuration,
/// so one provider's outage does not hide another's, and the keys are few.
pub(crate) fn idp_warn_at(
    limit: &LogLimit,
    now: Instant,
    what: &'static str,
    issuer: &str,
    detail: &dyn std::fmt::Debug,
    message: &str,
) {
    match limit.allow_at(&format!("{what}\0{issuer}"), now) {
        Some(suppressed) => {
            tracing::warn!(target: LOG_TARGET, issuer = ?issuer, detail = ?detail, suppressed, "{message}");
        }
        None => {
            tracing::debug!(target: LOG_TARGET, issuer = ?issuer, detail = ?detail, "{message}")
        }
    }
}

#[cfg(test)]
mod client_tests;

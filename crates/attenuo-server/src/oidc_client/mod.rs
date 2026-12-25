//! The parts of a sign-in at an OpenID Connect provider that do not depend on who signs in: the
//! provider's discovery document with its checks, the redemption of a code, random values,
//! reading a cookie, and the bounded log lines about a provider that fails. The console's
//! sign-in ([`crate::console_oidc`]) uses them.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::{header, HeaderMap};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::console_oidc::{idp_warn, ConsoleOidc, Refusal};
use crate::idp::jwks;

/// How long the discovery document is kept.
const DISCOVERY_TTL: Duration = Duration::from_secs(300);
/// Largest token endpoint answer read.
const MAX_TOKEN_RESPONSE_BYTES: usize = 64 * 1024;

/// The endpoints of the provider's discovery document that sign-in uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Discovery {
    pub(crate) authorization_endpoint: String,
    pub(crate) token_endpoint: String,
    pub(crate) end_session_endpoint: Option<String>,
}

impl ConsoleOidc {
    pub(crate) async fn discovery(&self) -> Result<Arc<Discovery>, Refusal> {
        if let Some((d, at)) = self
            .discovery
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
        {
            if at.elapsed() < DISCOVERY_TTL {
                return Ok(d.clone());
            }
        }
        let url = format!(
            "{}/.well-known/openid-configuration",
            self.section.issuer.trim_end_matches('/')
        );
        let doc = jwks::fetch_json(&self.http, &url, jwks::MAX_JWKS_BYTES)
            .await
            .map_err(|e| {
                idp_warn(
                    "discovery",
                    &self.section.issuer,
                    &e,
                    "console sign-in: the provider's discovery failed",
                );
                Refusal::IdpUnavailable
            })?;
        let d = Arc::new(self.read_discovery(&doc).map_err(|e| {
            idp_warn(
                "discovery_refused",
                &self.section.issuer,
                &e,
                "console sign-in: the discovery document is refused",
            );
            Refusal::IdpUnavailable
        })?);
        *self.discovery.lock().unwrap_or_else(|p| p.into_inner()) =
            Some((d.clone(), Instant::now()));
        Ok(d)
    }

    /// The discovery document's endpoints, if it names the configured issuer exactly and
    /// every endpoint is `https` (or plain `http` on loopback when the issuer itself is).
    fn read_discovery(&self, doc: &Value) -> Result<Discovery, String> {
        if doc.get("issuer").and_then(Value::as_str) != Some(self.section.issuer.as_str()) {
            return Err("the discovery document names a different issuer".into());
        }
        let issuer_http = self.section.issuer.starts_with("http://");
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

    /// Redeem `code` at the token endpoint with `client_secret_basic` (RFC 6749 section
    /// 2.3.1: the id and the secret are form-encoded first) and the PKCE verifier; the ID
    /// token of the answer.
    pub(crate) async fn redeem(
        &self,
        d: &Discovery,
        code: &str,
        verifier: &str,
    ) -> Result<String, Refusal> {
        let enc = |s: &str| form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
        let secret = Zeroizing::new(enc(&self.client_secret));
        let sent = self
            .http
            .post(&d.token_endpoint)
            .basic_auth(enc(&self.section.client_id), Some(secret.as_str()))
            .header(header::ACCEPT, "application/json")
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", self.section.redirect_uri.as_str()),
                ("code_verifier", verifier),
            ])
            .send()
            .await;
        let unavailable = |detail: String| {
            idp_warn(
                "token_endpoint",
                &self.section.issuer,
                &detail,
                "console sign-in: the token endpoint failed",
            );
            Refusal::IdpUnavailable
        };
        let mut resp = sent.map_err(|e| unavailable(jwks::error_chain(&e.without_url())))?;
        if resp.status().is_redirection() {
            return Err(unavailable(format!(
                "answered with a redirect (HTTP {}); redirects are not followed",
                resp.status()
            )));
        }
        let ok = resp.status().is_success();
        let status = resp.status();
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
            tracing::info!(%status, error = ?error, "console sign-in: the token endpoint refused the code");
            return Err(Refusal::CodeRefused);
        }
        doc.get("id_token")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| {
                tracing::info!("console sign-in: the token endpoint answered no id_token");
                Refusal::CodeRefused
            })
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

/// [`idp_warn`] with `limit` at `now`. The key is `what` and the issuer of the configuration,
/// so one provider's outage does not hide another's, and the keys are few.
pub(crate) fn idp_warn_at(
    limit: &attenuo_core::log_limit::LogLimit,
    now: Instant,
    what: &'static str,
    issuer: &str,
    detail: &dyn std::fmt::Debug,
    message: &'static str,
) {
    match limit.allow_at(&format!("{what}\0{issuer}"), now) {
        Some(suppressed) => {
            tracing::warn!(issuer = ?issuer, detail = ?detail, suppressed, "{message}");
        }
        None => tracing::debug!(issuer = ?issuer, detail = ?detail, "{message}"),
    }
}

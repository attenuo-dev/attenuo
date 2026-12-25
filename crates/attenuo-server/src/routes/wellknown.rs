//! Health and discovery: `/healthz`, `/.well-known/jwks.json`,
//! `/.well-known/attenuo-key-certificates.json`, `/.well-known/attenuo-audit-keys.json`,
//! `/.well-known/authzen-configuration`.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue};
use axum::Json;
use serde_json::{json, Value};
use time::OffsetDateTime;

use crate::config::is_loopback_host;
use crate::error::ApiError;
use crate::issuer_keys::{IssuerKeys, KEY_CERTIFICATES_FORMAT};
use crate::state::AppState;
use crate::tenant::TenantCtx;

/// `GET /healthz`
///
/// On Postgres it is 503 `{"status":"lease_thread_stopped",...}` when the thread that ticks
/// the leader lease has stopped (it ends only with the process otherwise): such a node can
/// never lead again, and a restart is the cure. A tick that panicked does not stop it; it is
/// counted in `cluster_lease_tick_panics_total`.
pub async fn healthz(State(state): State<Arc<AppState>>) -> (axum::http::StatusCode, Json<Value>) {
    if !state.leadership.ticking() {
        tracing::error!("liveness: the leader lease thread has stopped; restart the server");
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "status": "lease_thread_stopped", "version": env!("CARGO_PKG_VERSION") })),
        );
    }
    (
        axum::http::StatusCode::OK,
        Json(json!({ "status": "ok", "version": env!("CARGO_PKG_VERSION") })),
    )
}

/// `Cache-Control` of what lists the token keys: how long it may be kept when delegated keys
/// sign the tokens ([`IssuerKeys::jwks_max_age`]), and no header otherwise.
fn cache_for(keys: &IssuerKeys, now: OffsetDateTime) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Some(age) = keys.jwks_max_age(now) {
        let value = format!("public, max-age={}", age.whole_seconds().max(0));
        if let Ok(value) = HeaderValue::try_from(value) {
            headers.insert(header::CACHE_CONTROL, value);
        }
    }
    headers
}

/// `GET /.well-known/jwks.json`: the Ed25519 public keys that sign and signed the tokens, so
/// other verifiers can check attenuo tokens without sharing a PEM out of band. At
/// `/t/{tenant}/.well-known/jwks.json`, that tenant's keys only (plan PR 7, PR 8).
///
/// It is the set of the second it is asked for in: a delegated key
/// ([`attenuo_token::delegation`]) is listed until a time of its own, which a verifier that reads
/// only the JWKS does not see.
///
/// # Errors
///
/// 500 `server_error` when the set cannot be built from the keys in force, which their types
/// do not allow in practice.
pub async fn jwks(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
) -> Result<(HeaderMap, Bytes), ApiError> {
    let (keys, now) = (tenant.keys(), state.now());
    let body = keys
        .jwks_body(now)
        .map_err(|e| ApiError::internal(format!("{e:#}")))?;
    let mut headers = cache_for(&keys, now);
    let json = HeaderValue::from_static("application/json");
    headers.insert(header::CONTENT_TYPE, json);
    Ok((headers, body))
}

/// `GET /.well-known/attenuo-key-certificates.json` (ADR-0041 section 2): the certificate of
/// each delegated key in the JWKS, with which the issuer key says for whom, for which node and
/// from when to when the key signs. Whoever knows the issuer key checks that the server's JWKS
/// lists no other key; a verifier of tokens needs none of it. It holds public keys, names and
/// times only, and is as public as the JWKS. `certificates` is empty while the issuer key signs
/// the tokens itself. At `/t/{tenant}/.well-known/attenuo-key-certificates.json`, that
/// tenant's.
pub async fn key_certificates(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
) -> (HeaderMap, Json<Value>) {
    let (keys, now) = (tenant.keys(), state.now());
    let body = json!({
        "format": KEY_CERTIFICATES_FORMAT,
        "certificates": keys.certificates(now),
    });
    (cache_for(&keys, now), Json(body))
}

/// How long what [`audit_keys`] answers may be kept.
const AUDIT_KEYS_CACHE: HeaderValue = HeaderValue::from_static("public, max-age=300");

/// `GET /.well-known/attenuo-audit-keys.json`: the public keys that verify the audit log
/// ([`IssuerKeys::audit_keys`]), the one that signs it first, in every mode and with every kind of
/// key. They are the keys of the JWKS unless `[issuer] previous_audit_key_paths` lists some or
/// delegated keys sign the tokens. `authorities` has the keys that certified the delegated ones.
/// Public, like the JWKS. At `/t/{tenant}/.well-known/attenuo-audit-keys.json`, that tenant's; the
/// platform chain's are at `GET /admin/platform/audit/keys`.
///
/// # Errors
///
/// 500 `server_error` when the document cannot be built from the keys in force, which their
/// types do not allow in practice.
pub async fn audit_keys(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
) -> Result<(HeaderMap, Bytes), ApiError> {
    let body = tenant
        .keys()
        .audit_keys_body(state.now())
        .map_err(|e| ApiError::internal(format!("{e:#}")))?;
    let json = HeaderValue::from_static("application/json");
    let headers = [
        (header::CONTENT_TYPE, json),
        (header::CACHE_CONTROL, AUDIT_KEYS_CACHE),
    ];
    Ok((HeaderMap::from_iter(headers), body))
}

/// `GET /.well-known/authzen-configuration`: AuthZEN 1.0 PDP metadata (sections 9.1.1 and 9.2).
///
/// Public, like the JWKS: no credential is asked for and `Authorization` is ignored, because a
/// PEP reads it before it knows where to send credentials and the specification does not
/// protect it (9.2.1, 11.8). It holds only the base URL and the three endpoint paths
/// (evaluation, batch evaluation, action search). `search_subject_endpoint` and
/// `search_resource_endpoint` are left out because those APIs are not served (9.1.1: absent
/// means unsupported). `capabilities` is left out because the AuthZEN capabilities registry has
/// no entry this server could name, and `signed_metadata` because nothing signs the document.
///
/// # Errors
///
/// 400 `invalid_host` when `[server] public_url` is unset and the `Host` header is not a loopback
/// name (`localhost`, `127.0.0.1` or `[::1]`), so a forged `Host` never reaches a cached discovery
/// document (SR-19).
pub async fn authzen_configuration(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    // A tenant other than the default is a PDP of its own at `<public_url>/t/<tenant>`, its
    // metadata at `/.well-known/authzen-configuration/t/<tenant>` (plan PR 8): every URL in it
    // is under its prefix, none the default tenant's or another's.
    let base = format!("{}{}", base_url(&state, &headers)?, tenant.route_prefix());
    Ok(Json(json!({
        "policy_decision_point": base,
        "access_evaluation_endpoint": format!("{base}/access/v1/evaluation"),
        "access_evaluations_endpoint": format!("{base}/access/v1/evaluations"),
        "search_action_endpoint": format!("{base}{}", super::authzen::SEARCH_ACTION_PATH),
    })))
}

/// Error code when discovery is asked with a `Host` it will not echo (SR-19).
pub const INVALID_HOST: &str = "invalid_host";

/// `[server] public_url` if set. Otherwise (only possible on a loopback listener, see
/// `ServerSection::check_public_url`) `http://<Host>`, where `Host` must be a loopback name:
/// anything else is refused with 400, so a forged `Host` cannot end up in a discovery document
/// that a shared cache then serves to others (SR-19).
fn base_url(state: &AppState, headers: &HeaderMap) -> Result<String, ApiError> {
    if let Some(url) = &state.public_url {
        return Ok(url.trim_end_matches('/').to_string());
    }
    let host = match headers.get(header::HOST) {
        None => "localhost",
        Some(h) => h
            .to_str()
            .ok()
            .filter(|h| is_loopback_host(h))
            .ok_or_else(|| {
                tracing::debug!(host = ?h, "discovery refused: Host is not a loopback name");
                ApiError::bad_request(
                    INVALID_HOST,
                    "Host must be localhost, 127.0.0.1 or [::1] when [server] public_url is unset",
                )
            })?,
    };
    Ok(format!("http://{host}"))
}

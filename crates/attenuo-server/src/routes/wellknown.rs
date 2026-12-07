//! Health and discovery: `/healthz`, `/.well-known/jwks.json`,
//! `/.well-known/authzen-configuration`.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{header, HeaderMap};
use axum::Json;
use serde_json::{json, Value};

use crate::config::is_loopback_host;
use crate::error::ApiError;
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

/// `GET /.well-known/jwks.json`: the issuer's Ed25519 public key, so other verifiers can check
/// attenuo tokens without sharing a PEM out of band. At `/t/{tenant}/.well-known/jwks.json`,
/// that tenant's keys only (plan PR 7, PR 8).
pub async fn jwks(tenant: TenantCtx) -> Json<Value> {
    Json(tenant.keys().jwks.clone())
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

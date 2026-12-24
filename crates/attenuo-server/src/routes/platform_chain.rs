//! The platform chain's audit routes, `/admin/platform/audit/*` (ADR-0039 section 6; the
//! tenancy design, section 3.8).
//!
//! **What they are.** The platform's records (tenants and guard reloads, accesses, takeovers,
//! operators and TLS reloads, console sign-ins) are written to the platform chain once the store
//! is enabled for tenancy (section 3.5). These routes read it, each the twin of a default
//! chain's audit route and served by the same handler on the platform chain's view
//! (`routes::admin::ChainView`): `GET /admin/platform/audit`, `/verify`, `/entries/{seq}`,
//! `/records/{id}`, `/checkpoints`, `/checkpoint` and `/export` (format
//! `attenuo-audit-export-v3`, or v4 with a sealed entry in the range; the header names the
//! chain), and `GET /admin/platform/audit/keys`, the platform chain's public keys as a JWK Set, which an offline
//! `attenuo audit verify --platform` needs.
//!
//! **Who reaches them.** Every route is a [`crate::operators::ScopeKind::Platform`] route
//! (role `viewer`). A tenant's operator is tried on its own tenant's path only, so its token
//! is no credential here: `401 invalid_token`. The default tenant's own operator, whose scope
//! does not cover the platform, gets the unknown tenant's whole answer (`404
//! tenant_unknown`), as on every out-of-scope route. Mounted only with tenancy on, on the
//! admin API and the console listener, never under `/t/{tenant}/` and never on the
//! forwarding listener; without tenancy the paths are unknown paths.
//!
//! **When the platform chain is not ready.** Every route is leader-only: a standby answers
//! `503 not_leader` before anything else. A node that runs the store's rules with tenancy on
//! reads the platform chain once its store is enabled and the node holds the platform key
//! (`AppState::platform_records`). Before that every route answers `503
//! temporarily_unavailable` (`platform_chain_not_ready`): nothing of another chain is ever
//! read in its place.
//!
//! **Not here.** The platform chain's prune routes and its automatic prune: the store refuses
//! every prune of the platform chain, since its first record is what binds the platform key
//! (the tenancy design, section 3.13, "The platform chain is never pruned"). The platform
//! key's own reload is in `tenancy::platform_keys`.

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use axum::Json;
use serde_json::Value;

use super::admin::{self, AuditQuery, ChainView, CheckpointsQuery, ExportQuery, VerifyAnswer};
use super::extract::{Path, Query};
use crate::error::ApiError;
use crate::state::AppState;

/// `503 temporarily_unavailable` (`platform_chain_not_ready`).
pub(crate) fn not_ready() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        "this node does not hold the platform chain yet: the store is not enabled for tenancy \
         as this node read it, or the node has no platform key; retry, or ask the leader",
    )
    .with_description("platform_chain_not_ready")
    .with_retry_after(1)
}

/// The platform chain's audit reads (`/admin/platform/audit/*`, the tenancy design, section
/// 3.8), mounted with tenancy on only: on the admin API (`admin_routes` in the crate root) and
/// on the console listener (`admin_ui::tenancy_routes`). Each is a platform route.
pub(crate) fn reads() -> axum::Router<Arc<AppState>> {
    use axum::routing::get;
    axum::Router::new()
        .route("/admin/platform/audit", get(range))
        .route("/admin/platform/audit/verify", get(verify))
        .route("/admin/platform/audit/entries/{seq}", get(entry))
        .route("/admin/platform/audit/records/{id}", get(record))
        .route("/admin/platform/audit/checkpoints", get(checkpoints))
        .route("/admin/platform/audit/checkpoint", get(checkpoint))
        .route("/admin/platform/audit/export", get(export))
        .route("/admin/platform/audit/keys", get(keys))
}

/// Whether this node holds the platform chain: the store is enabled for tenancy as it read
/// it, and a platform key is installed. Every platform chain route answers
/// `platform_chain_not_ready` otherwise.
pub(crate) fn holds_platform_chain(state: &AppState) -> bool {
    state.platform_records().is_some() && state.platform_chain().holds_key()
}

/// The platform chain to read, once this node holds it ([`holds_platform_chain`]): what the
/// routes here and `/readyz` read (`crate::tenancy::readiness::platform_chain`).
pub(crate) fn to_read(
    state: &AppState,
) -> Option<std::sync::Arc<attenuo_audit::TenantScoped<dyn attenuo_audit::AuditStore>>> {
    state
        .platform_records()
        .filter(|_| state.platform_chain().holds_key())
}

/// The platform chain's view, once this node holds it ([`holds_platform_chain`]).
fn view(state: &AppState) -> Result<ChainView, ApiError> {
    to_read(state)
        .map(ChainView::of_platform)
        .ok_or_else(not_ready)
}

/// `GET /admin/platform/audit`: as `GET /admin/audit`, on the platform chain.
///
/// # Errors
///
/// As `GET /admin/audit`, and `503 temporarily_unavailable` (`platform_chain_not_ready`).
pub async fn range(
    State(state): State<Arc<AppState>>,
    Query(q): Query<AuditQuery>,
) -> Result<Json<Value>, ApiError> {
    let view = view(&state)?;
    admin::audit_range_in(&state, view, q).await
}

/// `GET /admin/platform/audit/verify`: as `GET /admin/audit/verify`, on the platform chain,
/// under the platform key this node installed. `span_counts_ok` is always `true`: the
/// platform chain has no runs.
///
/// # Errors
///
/// As `GET /admin/audit/verify`, and `503 temporarily_unavailable`
/// (`platform_chain_not_ready`).
pub async fn verify(State(state): State<Arc<AppState>>) -> Result<Json<VerifyAnswer>, ApiError> {
    let view = view(&state)?;
    admin::audit_verify_in(&state, view).await
}

/// `GET /admin/platform/audit/entries/{seq}`: as `GET /admin/audit/entries/{seq}`, on the
/// platform chain. `lease_states` is always empty: the platform's records name no lease.
///
/// # Errors
///
/// As `GET /admin/audit/entries/{seq}`, and `503 temporarily_unavailable`
/// (`platform_chain_not_ready`).
pub async fn entry(
    State(state): State<Arc<AppState>>,
    Path(params): Path<HashMap<String, String>>,
) -> Result<Json<Value>, ApiError> {
    let view = view(&state)?;
    admin::audit_entry_in(&state, view, params).await
}

/// `GET /admin/platform/audit/records/{id}`: as `GET /admin/audit/records/{id}`, on the
/// platform chain.
///
/// # Errors
///
/// As `GET /admin/audit/records/{id}`, and `503 temporarily_unavailable`
/// (`platform_chain_not_ready`).
pub async fn record(
    State(state): State<Arc<AppState>>,
    Path(params): Path<HashMap<String, String>>,
) -> Result<Json<Value>, ApiError> {
    let view = view(&state)?;
    admin::audit_record_in(&state, view, params).await
}

/// `GET /admin/platform/audit/checkpoints`: as `GET /admin/audit/checkpoints`, on the platform
/// chain.
///
/// # Errors
///
/// As `GET /admin/audit/checkpoints`, and `503 temporarily_unavailable`
/// (`platform_chain_not_ready`).
pub async fn checkpoints(
    State(state): State<Arc<AppState>>,
    Query(q): Query<CheckpointsQuery>,
) -> Result<Json<Value>, ApiError> {
    let view = view(&state)?;
    admin::audit_checkpoints_in(&state, view, q).await
}

/// `GET /admin/platform/audit/checkpoint`: as `GET /admin/audit/checkpoint`, on the platform
/// chain, signed with the platform key.
///
/// # Errors
///
/// As `GET /admin/audit/checkpoint`, and `503 temporarily_unavailable`
/// (`platform_chain_not_ready`).
pub async fn checkpoint(State(state): State<Arc<AppState>>) -> Result<Json<Value>, ApiError> {
    let view = view(&state)?;
    admin::audit_checkpoint_in(&state, view).await
}

/// `GET /admin/platform/audit/export`: as `GET /admin/audit/export`, on the platform chain, in
/// format `attenuo-audit-export-v3`, or v4 with a sealed entry in the range (the header's
/// `chain` names `platform`). Verify it offline with `attenuo audit verify --platform --file` and the JWK Set of
/// `GET /admin/platform/audit/keys`.
///
/// # Errors
///
/// As `GET /admin/audit/export`, and `503 temporarily_unavailable`
/// (`platform_chain_not_ready`).
pub async fn export(
    State(state): State<Arc<AppState>>,
    Query(q): Query<ExportQuery>,
) -> Result<Response, ApiError> {
    let view = view(&state)?;
    admin::audit_export_in(state, view, q).await
}

/// `GET /admin/platform/audit/keys`: the platform chain's public keys as a JWK Set
/// (`{"keys": [...]}`, the signing key first, then the retired ones), as this node installed
/// them. Public keys only. What `attenuo audit verify --platform` checks an export with; a
/// copy kept off the host makes that check independent of the server.
///
/// # Errors
///
/// `503 temporarily_unavailable` (`platform_chain_not_ready`) while this node holds no
/// platform key.
pub async fn keys(State(state): State<Arc<AppState>>) -> Result<Json<Value>, ApiError> {
    view(&state)?;
    state
        .platform_chain()
        .jwks()
        .map(Json)
        .ok_or_else(not_ready)
}

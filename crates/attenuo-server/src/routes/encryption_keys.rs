//! `GET /admin/encryption/keys`: the key bundle of the chain's tenant (ADR-0040 section 8, plan
//! PR 8), and its twin `GET /t/{tenant}/admin/encryption/keys`.
//!
//! The bundle holds the tenant's key rows, each key wrapped under the tenant's KEK as the store
//! holds it. Nothing is unwrapped and the key service is not asked, so the route answers while
//! the key service is away, and on a node that cannot use the KEK.
//!
//! **Role `viewer`**, as `GET /admin/audit/export`: a bundle is made to be kept beside the
//! exports, and it opens nothing without the use of the KEK, which this server never gives
//! away. Everything in it but the wrapped bytes is in the clear key records of the export
//! already. A stricter role would only make an operator who may export the log ask for `admin`
//! rights to get the second file of the pair.
//!
//! **No audit record**, as for the export routes: a read of the log's own data.
//!
//! **Leader only**, as every read of the audit log: a standby has not put its operators files
//! into force, and a platform admin's access to a tenant lives on the leader.
//!
//! Not on the console listener: the console has no use for it.

use std::sync::Arc;

use attenuo_audit::KeyBundle;
use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::response::{IntoResponse, Response};

use crate::error::ApiError;
use crate::state::AppState;
use crate::tenant::TenantCtx;

/// `GET /admin/encryption/keys`: the bundle, format `attenuo-key-bundle-v1`.
///
/// # Errors
///
/// 404 `not_found`, code `no_encryption_keys`, for a tenant with no key rows; 500 for a store
/// fault, or a store whose rows are over the bounds of a bundle.
pub async fn export_keys(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
) -> Result<Response, ApiError> {
    let exported_at = state.now();
    let body = tenant
        .blocking(&state, move |_, tenant| {
            let leases = &tenant.stores.leases;
            let rows = leases.key_rows()?;
            if rows.is_empty() {
                return Err(ApiError::not_found(
                    "this tenant has no encryption keys: its log and its values are in the clear",
                )
                .with_code("no_encryption_keys"));
            }
            KeyBundle::new(leases.tenant().clone(), exported_at, rows)
                .and_then(|bundle| bundle.to_json())
                .map_err(ApiError::internal)
        })
        .await?;
    Ok(([(CONTENT_TYPE, "application/json")], body).into_response())
}

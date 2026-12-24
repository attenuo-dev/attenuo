//! `GET /admin/encryption/keys`: the key bundle of the chain's tenant (ADR-0040 section 8, plan
//! PR 8), and its twin `GET /t/{tenant}/admin/encryption/keys`.
//!
//! The bundle holds the tenant's key rows, each key wrapped under the tenant's KEK as the store
//! holds it. To make it nothing is unwrapped and the key service is not asked.
//!
//! **Role `viewer`**, as `GET /admin/audit/export`: a bundle is made to be kept beside the
//! exports, and it opens nothing without the use of the KEK, which this server never gives
//! away. A stricter role would only make an operator who may export the log ask for `admin`
//! rights to get the second file of the pair.
//!
//! **An audit record before the answer** (`admin.encryption.keys.export`, ADR-0040 section 7). The
//! exports of the log write none, since what they give stays in the log. A bundle is a copy of
//! rows that a shred of the tenant deletes, and it works for as long as the KEK does, so the log
//! says who took one and when: an allowed `admin` record in the chain of the bundle's tenant,
//! whose arguments are the count of keys (`{"keys": n}`, kept as their digest) and whose `at` is
//! the bundle's `exported_at`. Every call writes its own. When the record cannot be written, or
//! the store cannot say whether it was, the answer is `admin_action_not_audited` and holds no key.
//! The other way round a record can stand for a bundle nobody received: the caller went away, or
//! the record was written after all.
//!
//! The record is on disk before the answer, whatever `[audit] durability` says
//! ([`super::audit_admin_synced`]): a bundle that has left works on, so a power loss must not take
//! the only trace of it. A failover of Postgres with `replication = "async_accepted"` still can: it
//! may lose the newest commits, and this record with them.
//!
//! In a chain that is sealed the record is too, so there the route needs the tenant's keys as
//! every other append does.
//!
//! **Leader only**, as every read of the audit log: a standby has not put its operators files
//! into force, and a platform admin's access to a tenant lives on the leader.
//!
//! Not on the console listener: the console has no use for it.

use std::sync::Arc;

use attenuo_audit::KeyBundle;
use attenuo_core::Decision;
use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::response::{IntoResponse, Response};
use axum::Extension;
use serde_json::json;

use super::{audit_admin_synced, unrecorded, REASON_ADMIN_ACTION};
use crate::error::ApiError;
use crate::operators::AdminIdentity;
use crate::state::AppState;
use crate::tenant::TenantCtx;

/// The tool of the audit record of a bundle given out.
pub(crate) const TOOL: &str = "admin.encryption.keys.export";

/// `GET /admin/encryption/keys`: the bundle, format `attenuo-key-bundle-v1`, once the record of
/// it is durable in the tenant's chain.
///
/// # Errors
///
/// 404 `not_found`, code `no_encryption_keys`, for a tenant with no key rows, and 500 for a store
/// fault or a store whose rows are over the bounds of a bundle: nothing is recorded then.
/// `503 not_leader` from a node that no longer leads. `admin_action_not_audited`, 503 or 500 as
/// the audit log's own answer has it, when the record could not be written.
pub async fn export_keys(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    Extension(who): Extension<AdminIdentity>,
) -> Result<Response, ApiError> {
    let now = state.now();
    let body = tenant
        .blocking(&state, move |state, tenant| {
            let leases = &tenant.stores.leases;
            let rows = leases.key_rows()?;
            if rows.is_empty() {
                return Err(ApiError::not_found(
                    "this tenant has no encryption keys: its log and its values are in the clear",
                )
                .with_code("no_encryption_keys"));
            }
            let keys = rows.len();
            // The whole answer is made before its record: a bundle that cannot be is not
            // recorded as given.
            let body = KeyBundle::new(leases.tenant().clone(), now, rows)
                .and_then(|bundle| bundle.to_json())
                .map_err(ApiError::internal)?;
            let audit_id = audit_admin_synced(
                state,
                tenant,
                &who,
                TOOL,
                Decision::Allow,
                REASON_ADMIN_ACTION,
                Vec::new(),
                json!({ "keys": keys }),
                now,
            )
            .map_err(|e| not_given(tenant.name(), &who, e))?;
            tracing::info!(
                tenant = tenant.name(),
                operator = %who.name,
                operator_subject = %who.subject(),
                keys,
                %audit_id,
                "the tenant's wrapped encryption keys were given out as a bundle"
            );
            Ok(body)
        })
        .await?;
    Ok(([(CONTENT_TYPE, "application/json")], body).into_response())
}

/// The answer in place of a bundle whose record was not written, for the cause `audit`. A node
/// that no longer leads answers as such: the leader is the one to ask.
fn not_given(tenant: &str, who: &AdminIdentity, audit: ApiError) -> ApiError {
    tracing::error!(
        tool = TOOL,
        tenant,
        operator = %who.name,
        code = audit.stable_code(),
        error = ?audit.detail,
        "a key bundle was not given out: its audit record could not be written"
    );
    if audit.stable_code() == crate::cluster::NOT_LEADER {
        return audit;
    }
    unrecorded(
        &audit,
        "the audit record of this export could not be written, so no key bundle is given",
        "the audit store could not say whether the record of this export was written, so no key \
         bundle is given; the log may hold a record of it (see the server log)",
    )
}

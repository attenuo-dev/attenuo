//! `POST /admin/tenants/{tenant}/access` (ADR-0039 sections 1 and 4; plan PR 10): a platform
//! admin's time-boxed access to one tenant.
//!
//! Platform roles do not include reading or changing a tenant's state. To act inside a tenant,
//! a platform admin (an operator with `scope = "platform"` and role `admin`, or `[admin]
//! token`) calls this route with a reason. It appends a `platform.access` record to the
//! tenant's own chain, so the tenant sees it in its own log, and one to the platform's chain,
//! then gives that operator the tenant's `admin` role on the tenant's admin routes for one hour
//! ([`crate::operators::ACCESS_LIFETIME`]). A second call within the hour writes both records
//! again and starts a new hour.
//!
//! **The platform's chain.** With tenancy on, platform records belong to the platform chain
//! (ADR-0039 section 6). Until that chain exists (plan PR 13, `store enable-tenancy`), every
//! platform record of this server goes to the default chain, as the tenants reload's and the
//! guard reload's do; so does this one. For the default tenant the two are one chain, and one
//! record is written.
//!
//! **Order.** The tenant's record first, then the platform's, then the grant: an access whose
//! records cannot both be written is not granted (`admin_action_not_audited`). When the
//! tenant's record was written and the platform's was not, a `deny` with the same tool and the
//! reason `admin_action_not_audited` follows in the tenant's chain, so the tenant's log does not
//! show a grant that was never made (a failure of that one is logged).
//!
//! **Where the grant lives.** In the memory of the node that answered, which is the leader
//! (the route is leader-only): a restart ends every grant, and a node that did not grant it
//! (a standby, or the leader after a takeover) knows none, which fails closed.

use std::sync::Arc;

use attenuo_core::{Decision, TenantId};
use axum::extract::State;
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use time::format_description::well_known::Rfc3339;

use crate::error::ApiError;
use crate::operators::{AdminIdentity, ACCESS_LIFETIME};
use crate::state::AppState;

/// The audit record's tool, in the tenant's chain and in the platform's.
pub(crate) const TOOL: &str = "platform.access";

/// Longest `reason`, in characters.
pub(crate) const MAX_REASON: usize = 500;

/// The body: why the platform admin needs the tenant.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccessBody {
    /// Why access is needed: 1 to [`MAX_REASON`] characters, no control character. Recorded in
    /// both chains.
    pub(crate) reason: String,
}

/// The tenant a path segment names for an access: any enabled tenant the registry routes, or
/// the default tenant by its name.
fn tenant_of(state: &AppState, segment: &str) -> Result<TenantId, ApiError> {
    if segment == crate::tenant::DEFAULT_TENANT {
        return Ok(TenantId::default_tenant());
    }
    let id = TenantId::parse(segment).map_err(|_| crate::tenancy::routes::tenant_unknown())?;
    state
        .tenants()
        .routable(&id)
        .map(|_| id)
        .ok_or_else(crate::tenancy::routes::tenant_unknown)
}

/// `POST /admin/tenants/{tenant}/access` with `{"reason": "..."}` (role `admin`, a platform
/// route, mounted only with tenancy on): see the module docs. `{tenant}` is a tenant served
/// here or `default`.
///
/// Answers `{tenant, expires_at, audit_id, platform_audit_id}`: when the access ends, and the
/// ids of the two records (`platform_audit_id` equals `audit_id` for the default tenant).
///
/// # Errors
///
/// `404 tenant_unknown` for a segment that is not a tenant served here; `400 invalid_request`
/// for a body that is not `{"reason"}` with a reason of 1 to 500 characters and no control
/// character; `503 not_leader`; `admin_action_not_audited` when a record cannot be written.
/// None of them grants anything.
pub(crate) async fn grant_access(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(segment): axum::extract::Path<String>,
    Extension(who): Extension<AdminIdentity>,
    crate::routes::extract::Body(body): crate::routes::extract::Body,
) -> Result<Json<Value>, ApiError> {
    if state.tenancy().is_none() {
        // Mounted only with tenancy on; fail closed anyway.
        return Err(ApiError::not_found("tenancy is not on"));
    }
    let tenant = tenant_of(&state, &segment)?;
    let parsed: AccessBody = crate::routes::parse_json(&body)?;
    let reason = parsed.reason;
    if reason.trim().is_empty()
        || reason.chars().count() > MAX_REASON
        || reason.chars().any(char::is_control)
    {
        return Err(ApiError::bad_request(
            "invalid_request",
            format!(
                "reason must be 1 to {MAX_REASON} characters with no control character; no \
                 access was granted"
            ),
        ));
    }
    let now = state.now();
    let until = now + ACCESS_LIFETIME;
    let until_text = until.format(&Rfc3339).map_err(ApiError::internal)?;
    let args = json!({
        "tenant": tenant.as_str(),
        "reason": reason,
        "expires_at": until_text,
    });
    let subject = who.subject();
    let t = tenant.clone();
    let (audit_id, platform_audit_id) = state
        .blocking(move |s| {
            // A node that lost its term writes nothing and grants nothing.
            s.leadership.may_change()?;
            let record = |decision, why: &str| {
                crate::routes::admin_record(
                    &who,
                    TOOL,
                    decision,
                    why,
                    Vec::new(),
                    args.clone(),
                    now,
                )
            };
            let append = |chain: &TenantId, r| {
                attenuo_audit::AuditSink::append(s.stores_of(chain.clone()).audit.as_ref(), r)
                    .map_err(|e| crate::routes::not_audited(TOOL, &ApiError::from(e)))
            };
            // The tenant's own chain first: the tenant sees the access in its log.
            let first = record(Decision::Allow, crate::routes::REASON_ADMIN_ACTION);
            let audit_id = first.id;
            append(&t, first)?;
            // Then the platform's (the default chain until the platform chain exists).
            let platform_audit_id = if t.is_default() {
                audit_id
            } else {
                let second = record(Decision::Allow, crate::routes::REASON_ADMIN_ACTION);
                let id = second.id;
                if let Err(e) = append(&TenantId::default_tenant(), second) {
                    let undo = record(Decision::Deny, "admin_action_not_audited");
                    if let Err(also) = append(&t, undo) {
                        tracing::error!(
                            tenant = %t,
                            error = ?also.detail,
                            "the follow-up deny of a platform access not granted was not audited"
                        );
                    }
                    return Err(e);
                }
                id
            };
            // The grant changes what this node enforces: only in the term that wrote the
            // records.
            s.leadership
                .change_memory(|_| s.admin_access.grant(&subject, &t, until, now))?;
            Ok::<_, ApiError>((audit_id, platform_audit_id))
        })
        .await?;
    tracing::warn!(
        tenant = %tenant,
        until = %until_text,
        "a platform admin was granted access to a tenant for one hour"
    );
    Ok(Json(json!({
        "tenant": tenant.as_str(),
        "expires_at": until_text,
        "audit_id": audit_id,
        "platform_audit_id": platform_audit_id,
    })))
}

//! `POST /admin/tenants/{tenant}/access` (ADR-0039 sections 1 and 4; plan PR 10): a platform
//! admin's time-boxed access to one tenant.
//!
//! Platform roles do not include reading or changing a tenant's state. To act inside a tenant,
//! a platform admin (an operator with `scope = "platform"` and role `admin`, or `[admin]
//! token`) calls this route with a reason. It appends a `platform.access` record to the
//! tenant's own chain, so the tenant sees in its own log that the platform entered, when, who
//! and until when, and one to the platform's chain, then gives that credential the tenant's
//! `admin` role on the tenant's admin routes for one hour
//! ([`crate::operators::ACCESS_LIFETIME`]). A second call within the hour writes both records
//! again and starts a new hour.
//!
//! **What the records hold.** The tenant, the reason and the end time are the record's
//! arguments, which an audit record keeps as their digest only (as for every admin record):
//! the log shows who entered and when, and the reason can be checked against the digest, but
//! the reason's text is not in the record. Showing it to the tenant takes a readable member
//! of the record, a change of the record's format owed to the step that gives the platform
//! its own chain (plan PR 13).
//!
//! **The platform's chain.** With tenancy on, platform records belong to the platform chain
//! (ADR-0039 section 6). Until that chain exists (plan PR 13), every platform record of this
//! server goes to the default chain, as the tenants reload's and the guard reload's do; so
//! does this one. For the default tenant the two are one chain, and one record is written.
//!
//! **Order.** The tenant's record first, then the platform's, then the grant: an access whose
//! records cannot both be written is not granted (`admin_action_not_audited`). When the
//! tenant's record was written and the platform's was not, a `deny` with the same tool and the
//! reason `admin_action_not_audited` follows in the tenant's chain; when both were written and
//! the grant itself is refused (the node lost its term), a `deny` follows in both chains. So
//! no log shows a grant that was never made. The follow-ups are best effort: one that cannot
//! be written is logged.
//!
//! **Where the grant lives.** In the memory of the node that answered, which is the leader
//! (the route is leader-only), held by the credential that asked
//! ([`crate::operators::AccessGrants`]).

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

/// The reason of a follow-up `deny`.
const NOT_AUDITED: &str = "admin_action_not_audited";

/// The body: why the platform admin needs the tenant.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccessBody {
    /// Why access is needed: 1 to [`MAX_REASON`] characters, no control character and no
    /// invisible formatting character ([`reason_problem`]). Recorded in both chains, as part
    /// of the arguments' digest.
    pub(crate) reason: String,
}

/// Why `reason` is refused, if it is: blank, longer than [`MAX_REASON`] characters, or holding
/// a control character or a character that changes how text around it reads without showing
/// (bidirectional controls and isolates, zero-width characters, the word joiner, the byte
/// order mark, the soft hyphen), so that a reason shown later reads as it was written.
pub(crate) fn reason_problem(reason: &str) -> Option<&'static str> {
    const INVISIBLE: &[char] = &[
        '\u{00AD}', // soft hyphen
        '\u{061C}', // Arabic letter mark
        '\u{180E}', // Mongolian vowel separator
        '\u{200B}', '\u{200C}', '\u{200D}', '\u{200E}', '\u{200F}', // zero-width, marks
        '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', // embeddings, overrides
        '\u{2060}', '\u{2061}', '\u{2062}', '\u{2063}', '\u{2064}', // word joiner, invisibles
        '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}', // isolates
        '\u{206A}', '\u{206B}', '\u{206C}', '\u{206D}', '\u{206E}', '\u{206F}', // deprecated
        '\u{FEFF}', // byte order mark
    ];
    if reason.trim().is_empty() {
        return Some("is blank");
    }
    if reason.chars().count() > MAX_REASON {
        return Some("is too long");
    }
    if reason.chars().any(char::is_control) {
        return Some("holds a control character");
    }
    if reason.chars().any(|c| INVISIBLE.contains(&c)) {
        return Some("holds an invisible formatting character");
    }
    None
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

/// The grant, through [`crate::cluster::Leadership::change_memory`]: only in the term that
/// wrote the records.
fn grant(
    s: &AppState,
    who: &AdminIdentity,
    tenant: &TenantId,
    until: time::OffsetDateTime,
    now: time::OffsetDateTime,
) -> Result<(), ApiError> {
    #[cfg(test)]
    if s.tenancy().is_some_and(|t| {
        t.fail_access_grant
            .load(std::sync::atomic::Ordering::SeqCst)
    }) {
        return Err(attenuo_audit::AuditError::NotLeader { epoch: None }.into());
    }
    let granted = s.leadership.change_memory(|_| {
        // The term served now is the request's: `change_memory` checked it.
        let term = s.leadership.serving();
        s.admin_access.grant(who, tenant, until, now, term)
    })?;
    if granted {
        Ok(())
    } else {
        // Not expected: `require_admin` gives every bearer its credential.
        Err(ApiError::internal(
            "a platform access asked by an identity with no credential",
        ))
    }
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
/// for a body that is not `{"reason"}` with a reason [`reason_problem`] accepts; `503
/// not_leader`; `admin_action_not_audited` when a record cannot be written. None of them
/// grants anything.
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
    if let Some(problem) = reason_problem(&reason) {
        return Err(ApiError::bad_request(
            "invalid_request",
            format!(
                "the reason {problem}: it must be 1 to {MAX_REASON} characters with no control \
                 or invisible formatting character; no access was granted"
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
            // A follow-up `deny` in `chain`, best effort: a failure is logged.
            let follow_up = |chain: &TenantId| {
                if let Err(also) = append(chain, record(Decision::Deny, NOT_AUDITED)) {
                    tracing::error!(
                        tenant = %t,
                        chain = %chain,
                        error = ?also.detail,
                        "the follow-up deny of a platform access not granted was not audited"
                    );
                }
            };
            let platform = TenantId::default_tenant();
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
                if let Err(e) = append(&platform, second) {
                    follow_up(&t);
                    return Err(e);
                }
                id
            };
            // The grant changes what this node enforces: only in the term that wrote the
            // records. Refused, both chains get their `deny`.
            if let Err(e) = grant(s, &who, &t, until, now) {
                follow_up(&t);
                if !t.is_default() {
                    follow_up(&platform);
                }
                return Err(e);
            }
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

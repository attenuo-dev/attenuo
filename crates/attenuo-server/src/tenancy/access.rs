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
//! arguments, which an audit record keeps as their digest only (as for every admin record).
//! Once the store is enabled for tenancy, both records also carry the `access` member
//! (record format version 2; the tenancy design, sections 3.2 and 3.7): the tenant, the
//! reason as text, the end, and the ids of the tenant's record and of the platform chain's.
//! So the tenant reads in its own chain who entered, when, why and until when. The follow-up
//! `deny`s carry the same member. The grant ends at the `expires_at` the records carry, never
//! at a time taken later.
//!
//! **The platform's chain.** Platform records belong to the platform chain (ADR-0039 section
//! 6): once the store is enabled for tenancy, the second record goes there, and for the
//! default tenant that is two records in two chains. With a store not enabled (tenancy off,
//! or the tests' states that run no store rules) the second record goes to the default chain
//! as before, without the `access` member, and for the default tenant the two are one record.
//!
//! **Order.** The tenant's record first, then the platform's, then the grant: an access whose
//! records cannot both be written is not granted (`admin_action_not_audited`). When the
//! tenant's record was written and the platform's was not, a `deny` with the same tool and the
//! reason `admin_action_not_audited` follows in the tenant's chain; when both were written and
//! the grant itself is refused (the node lost its term, a tenants reload changed, disabled
//! or removed the tenant after it was checked, an operators reload removed or changed the
//! credential that asked, or it expired), a `deny` follows in both chains. So each chain that
//! holds an `allow` of an access that was not granted, or may hold one, is owed a `deny`. The
//! follow-ups are best effort: when the tenant's chain does not take its `deny`, the platform's
//! chain is tried. The server's log says what is missing:
//!
//! - a chain that is owed a `deny` and does not take it: an error with the tenant, the chain and
//!   the id of that chain's record;
//! - the tenant's chain when the tenant has no keys by then: a warning with the id of that
//!   chain's record, since that chain is not asked;
//! - the platform's chain when it is tried only in place of the tenant's, and its own record is
//!   surely not there: a warning;
//! - neither chain took a `deny`: one more error with the ids of both records.
//!
//! **A tenant that lost its keys.** The chain of a tenant that is held, or that was disabled or
//! removed, takes no record of the server's
//! ([`crate::tenancy::key_reload::chain_takes_no_record`]). The access asks right before the
//! tenant's record: with no keys by then the tenant is one that is not served, and nothing is
//! written in either chain. It asks again before each follow-up `deny` in the tenant's chain:
//! with no keys by then the `deny` goes in the platform's chain only.
//!
//! **Where the grant lives.** In the memory of the node that answered, which is the leader
//! (the route is leader-only), held by the credential that asked
//! ([`crate::operators::AccessGrants`]).

use std::sync::Arc;

use attenuo_core::display_text::is_invisible;
use attenuo_core::{Decision, TenantId};
use axum::extract::State;
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use time::format_description::well_known::Rfc3339;

use crate::error::ApiError;
use crate::operators::{AdminIdentity, PlatformAdmin, ACCESS_LIFETIME};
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
/// ([`is_invisible`]: format characters such as bidirectional controls and isolates, zero-width
/// characters, the word joiner, the byte order mark, the soft hyphen and tags; line and
/// paragraph separators; fillers and variation selectors), so that a reason shown later reads
/// as it was written.
pub(crate) fn reason_problem(reason: &str) -> Option<&'static str> {
    if reason.trim().is_empty() {
        return Some("is blank");
    }
    if reason.chars().count() > MAX_REASON {
        return Some("is too long");
    }
    if reason.chars().any(char::is_control) {
        return Some("holds a control character");
    }
    if reason.chars().any(is_invisible) {
        return Some("holds an invisible formatting character");
    }
    None
}

/// Refuse a reason that [`reason_problem`] finds a problem with: 400 `invalid_request`, saying the
/// rule and, in `outcome`, that nothing was done.
///
/// # Errors
///
/// That refusal.
pub(crate) fn check_reason(reason: &str, outcome: &str) -> Result<(), ApiError> {
    match reason_problem(reason) {
        None => Ok(()),
        Some(problem) => Err(ApiError::bad_request(
            "invalid_request",
            format!(
                "the reason {problem}: it must be 1 to {MAX_REASON} characters with no control \
                 or invisible formatting character; {outcome}"
            ),
        )),
    }
}

/// The tenant a path segment names for an access: any enabled tenant the registry routes, or
/// the default tenant by its name; with the mark of its grants' ends
/// ([`crate::operators::AccessGrants::ended_for`]), taken before the tenant is looked up.
fn tenant_of(state: &AppState, segment: &str) -> Result<(TenantId, u64), ApiError> {
    if segment == crate::tenant::DEFAULT_TENANT {
        let id = TenantId::default_tenant();
        return Ok((id, state.admin_access.ended_for(segment)));
    }
    let id = TenantId::parse(segment).map_err(|_| crate::tenancy::routes::tenant_unknown())?;
    let mark = state.admin_access.ended_for(id.as_str());
    match state.tenants().routable(&id) {
        Some(_) => Ok((id, mark)),
        None => Err(crate::tenancy::routes::tenant_unknown()),
    }
}

/// Which chains get a follow-up `deny` of a `platform.access` whose append failed with
/// `tenant` (the tenant chain's append, the first) or `platform` (the platform chain's, after
/// the tenant chain's was written): `(tenant chain, platform chain)`. The chain whose append
/// failed gets one when its record may be in it ([`attenuo_audit::AuditError::may_be_in_log`]);
/// the tenant chain always does once its own record was written.
fn follow_ups(
    tenant: Option<&attenuo_audit::AuditError>,
    platform: Option<&attenuo_audit::AuditError>,
) -> (bool, bool) {
    match (tenant, platform) {
        (Some(e), _) => (e.may_be_in_log(), false),
        (None, Some(e)) => (true, e.may_be_in_log()),
        (None, None) => (false, false),
    }
}

/// The grant, through [`crate::cluster::Leadership::change_memory`]: only in the term that
/// wrote the records, only while the tenant is served, and only when the tenant's grants were
/// not ended since the access checked it (`mark`): a tenants reload that loaded the tenant
/// with other files, disabled or removed it meanwhile is `404 tenant_unknown` and grants
/// nothing. Only while the credential that asked still holds role `admin` with a platform
/// scope, unexpired, in the operators in force: otherwise nothing is granted and the access
/// is answered as a request with the credential would be answered now (`403
/// admin_role_insufficient`, `404 tenant_unknown`, `401 admin_credential_expired` or `401
/// invalid_token`). A reload of the tenant's policies ends no grant, so it stops no access either.
/// The tenants reload swaps the tenants and ends their grants under `change_memory` too, so
/// none falls between this check and the grant.
fn grant(
    s: &AppState,
    who: &AdminIdentity,
    tenant: &TenantId,
    mark: u64,
    until: time::OffsetDateTime,
    now: time::OffsetDateTime,
) -> Result<(), ApiError> {
    #[cfg(test)]
    if let Some(t) = s.tenancy() {
        if t.fail_access_grant
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(attenuo_audit::AuditError::NotLeader { epoch: None }.into());
        }
        let hook = t
            .before_access_grant
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(hook) = hook {
            hook(tenant.as_str());
        }
    }
    let granted = s.leadership.change_memory(|_| {
        if !tenant.is_default() && s.tenants().routable(tenant).is_none() {
            return Granted::TenantChanged;
        }
        // An operators reload swaps the credentials and ends the grants of the ones that no
        // longer hold `admin` on the platform under `change_memory` too: a credential it
        // removed or demoted after the access was checked is granted nothing.
        // A console session's role was worked out at this request from the mappings in force
        // (`console_auth`); it has no entry in the operators. An operators reload ends every
        // session's grant (`AccessGrants::retain` keeps platform admins' tokens only).
        if let (Some(credential), None) = (&who.credential, &who.sso) {
            let stands =
                s.admin_credentials
                    .snapshot()
                    .platform_admin_at(credential, &who.subject(), now);
            if stands != PlatformAdmin::Holds {
                return Granted::CredentialChanged(stands);
            }
        }
        // The term served now is the request's: `change_memory` checked it.
        let term = s.leadership.serving();
        match s
            .admin_access
            .grant_unless_ended(who, tenant, mark, until, now, term)
        {
            Some(true) => Granted::Yes,
            None => Granted::TenantChanged,
            Some(false) => Granted::NoCredential,
        }
    })?;
    match granted {
        Granted::Yes => Ok(()),
        Granted::TenantChanged => Err(crate::tenancy::routes::tenant_unknown()),
        // As a request with the credential would be answered now (`require_admin`).
        Granted::CredentialChanged(PlatformAdmin::NotAdmin) => Err(ApiError::new(
            axum::http::StatusCode::FORBIDDEN,
            "admin_role_insufficient",
            "this route needs the `admin` role; an operators reload changed the credential's \
             role after the access was checked, and no access was granted",
        )),
        Granted::CredentialChanged(PlatformAdmin::NotPlatform) => {
            Err(crate::tenancy::routes::tenant_unknown())
        }
        Granted::CredentialChanged(PlatformAdmin::Expired) => Err(ApiError::unauthorized(
            crate::routes::admin::REASON_ADMIN_CREDENTIAL_EXPIRED,
            "the admin credential expired after the access was checked",
        )),
        Granted::CredentialChanged(PlatformAdmin::Unknown | PlatformAdmin::Holds) => {
            Err(ApiError::unauthorized(
                crate::error::REASON_INVALID_TOKEN,
                "the admin credential was removed after the access was checked",
            ))
        }
        // Not expected: `require_admin` gives every bearer its credential.
        Granted::NoCredential => Err(ApiError::internal(
            "a platform access asked by an identity with no credential",
        )),
    }
}

/// What [`grant`] found under `change_memory`.
enum Granted {
    Yes,
    /// A tenants reload changed, disabled or removed the tenant since the access checked it.
    TenantChanged,
    /// Since the access checked it, an operators reload removed the credential or took away
    /// its role `admin` or its platform scope, or the credential expired.
    CredentialChanged(PlatformAdmin),
    /// The identity has no credential.
    NoCredential,
}

/// `POST /admin/tenants/{tenant}/access` with `{"reason": "..."}` (role `admin`, a platform
/// route, mounted only with tenancy on): see the module docs. `{tenant}` is a tenant served
/// here or `default`.
///
/// Answers `{tenant, expires_at, audit_id, platform_audit_id}`: when the access ends, and the
/// ids of the two records. Once the store is enabled for tenancy the two are always in two
/// chains, the tenant's and the platform's, with two ids, for the default tenant too; with
/// tenancy off (or on a store not enabled) the default tenant's access is one record in the
/// default chain and `platform_audit_id` equals `audit_id`.
///
/// # Errors
///
/// `404 tenant_unknown` for a segment that is not a tenant served here, or a tenant that a
/// tenants reload changed, disabled or removed, or that lost its keys, before the grant (its
/// records are followed by a `deny` in each chain that holds one, but nothing more is written in
/// the chain of a tenant with no keys); when an operators reload removed or changed the credential, or it
/// expired, before the grant, the answer a request with it would get now (the same
/// follow-ups); `400 invalid_request`
/// for a body that is not `{"reason"}` with a reason [`reason_problem`] accepts; `503
/// not_leader`; `admin_action_not_audited` when a record cannot be written. None of them
/// grants anything.
// The `Err` is a full response, built once per refused request; boxing it buys nothing.
#[allow(clippy::result_large_err)]
pub(crate) async fn grant_access(
    State(state): State<Arc<AppState>>,
    axum::extract::Path(segment): axum::extract::Path<String>,
    Extension(who): Extension<AdminIdentity>,
    crate::routes::extract::Body(body): crate::routes::extract::Body,
) -> Result<Json<Value>, axum::response::Response> {
    use axum::response::IntoResponse as _;
    access_of(state, segment, who, body).await.map_err(|e| {
        // A credential that no longer authenticates is answered as `require_admin` answers
        // its next request: a 401 that names the admin realm.
        let unauthorized = e.status == axum::http::StatusCode::UNAUTHORIZED;
        let mut resp = e.into_response();
        if unauthorized {
            resp.headers_mut().insert(
                axum::http::header::WWW_AUTHENTICATE,
                axum::http::HeaderValue::from_static("Bearer realm=\"attenuo-admin\""),
            );
        }
        resp
    })
}

/// [`grant_access`], with its refusal as an [`ApiError`].
async fn access_of(
    state: Arc<AppState>,
    segment: String,
    who: AdminIdentity,
    body: axum::body::Bytes,
) -> Result<Json<Value>, ApiError> {
    if state.tenancy().is_none() {
        // Mounted only with tenancy on; fail closed anyway.
        return Err(ApiError::not_found("tenancy is not on"));
    }
    let (tenant, mark) = tenant_of(&state, &segment)?;
    let parsed: AccessBody = crate::routes::parse_json(&body)?;
    let reason = parsed.reason;
    check_reason(&reason, "no access was granted")?;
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
            // The platform's chain: the platform chain once the store is enabled for tenancy,
            // the default chain otherwise.
            let platform = crate::routes::platform_audit(s)?;
            let enabled = platform.tenant().is_platform();
            let tenant_chain = s.stores_of(t.clone()).audit;
            // Two records in two chains, but for the default tenant on a store not enabled,
            // whose two chains are one.
            let two = enabled || !t.is_default();
            let (tenant_record_id, platform_record_id) = if two {
                (uuid::Uuid::new_v4(), uuid::Uuid::new_v4())
            } else {
                let one = uuid::Uuid::new_v4();
                (one, one)
            };
            // The `access` member, once the store is enabled (a version 2 member): the reason
            // and the end as text, and the ids of both records.
            let access = enabled.then(|| attenuo_core::AccessInfo {
                tenant: t.as_str().to_owned(),
                reason: reason.clone(),
                expires_at: until,
                tenant_record_id,
                platform_record_id,
            });
            let record = |decision, why: &str, id: Option<uuid::Uuid>| {
                let mut r = crate::routes::admin_record(
                    &who,
                    TOOL,
                    decision,
                    why,
                    Vec::new(),
                    args.clone(),
                    now,
                );
                if let Some(id) = id {
                    r.id = id;
                }
                r.access = access.clone();
                r
            };
            let append = |audit: &attenuo_audit::TenantScoped<dyn attenuo_audit::AuditStore>, r| {
                attenuo_audit::AuditSink::append(audit, r).map(drop)
            };
            let refused =
                |e: attenuo_audit::AuditError| crate::routes::not_audited(TOOL, &ApiError::from(e));
            // A follow-up `deny` in the chain of `audit`, best effort. Whether it was written.
            // `owed` is the id of the chain's own record when the chain holds it or may hold it:
            // without the `deny` that chain shows an access that was not granted.
            let follow_up = |audit: &attenuo_audit::TenantScoped<dyn attenuo_audit::AuditStore>,
                             owed: Option<uuid::Uuid>| {
                let deny = record(Decision::Deny, NOT_AUDITED, None);
                let Err(also) = attenuo_audit::AuditSink::append(audit, deny).and_then(told) else {
                    return true;
                };
                if let Some(id) = owed {
                    tracing::error!(
                        tenant = %t,
                        chain = %audit.tenant(),
                        record = %id,
                        error = %also,
                        "a chain that has, or may have, the record of a platform access not \
                         granted did not take the deny that says so"
                    );
                } else {
                    tracing::warn!(
                        tenant = %t,
                        chain = %audit.tenant(),
                        error = %also,
                        "a chain did not take the follow-up deny of a platform access not \
                         granted"
                    );
                }
                false
            };
            // The chain of a tenant that has no keys by now takes no record. The default
            // tenant is never held, and is not in the keyring.
            let closed = || {
                !t.is_default() && crate::tenancy::key_reload::chain_takes_no_record(s, t.as_str())
            };
            // The follow-up in the tenant's chain, which asks again. Whether it was written: not
            // when the tenant has no keys by now.
            let tenant_follow_up = || {
                if closed() {
                    tracing::warn!(
                        tenant = %t,
                        record = %tenant_record_id,
                        "the tenant lost its keys while an access to it was recorded: its chain \
                         gets no follow-up deny, and no access was granted"
                    );
                    return false;
                }
                follow_up(&tenant_chain, Some(tenant_record_id))
            };
            // The follow-ups of an access that was not granted and may have a record in the
            // tenant's chain: the `deny` there, and in the platform's chain when that one is
            // owed its own (`platform_too`) or the tenant's took none. Best effort: when neither
            // chain took one, the log alone says that nothing was granted.
            let not_granted = |platform_too: bool| {
                let told = tenant_follow_up();
                let owed = platform_too.then_some(platform_record_id);
                let told_platform = two && (platform_too || !told) && follow_up(&platform, owed);
                if !told && !told_platform {
                    tracing::error!(
                        tenant = %t,
                        tenant_record = %tenant_record_id,
                        platform_record = %platform_record_id,
                        "a platform access was not granted, and neither the tenant's chain nor \
                         the platform's took the deny that says so"
                    );
                }
            };
            #[cfg(test)]
            hooks::before_tenant_append(s, t.as_str());
            if closed() {
                return Err(crate::tenancy::routes::tenant_unknown());
            }
            // The tenant's own chain first: the tenant sees the access in its log.
            let first = record(
                Decision::Allow,
                crate::routes::REASON_ADMIN_ACTION,
                Some(tenant_record_id),
            );
            // A failed append whose record may be in its chain (`may_be_in_log`) gets its
            // follow-up `deny` there too, as an allowed record of each chain does. When that is
            // not written, or the tenant has no keys by then, the platform's chain is tried.
            if let Err(e) = append(&tenant_chain, first) {
                #[cfg(test)]
                hooks::after_tenant_append_failed(s, t.as_str());
                if follow_ups(Some(&e), None).0 {
                    not_granted(false);
                }
                return Err(refused(e));
            }
            // Then the platform's.
            if two {
                let second = record(
                    Decision::Allow,
                    crate::routes::REASON_ADMIN_ACTION,
                    Some(platform_record_id),
                );
                #[cfg(test)]
                hooks::before_platform_append(s, t.as_str());
                if let Err(e) = append(&platform, second) {
                    // The tenant's chain holds an `allow`: it is owed a `deny` always. When it
                    // takes none, the platform's is tried though its own record is surely not
                    // there.
                    let (tenant_too, platform_too) = follow_ups(None, Some(&e));
                    if tenant_too {
                        not_granted(platform_too);
                    }
                    return Err(refused(e));
                }
            }
            // The grant changes what this node enforces: only in the term that wrote the
            // records, and only for the tenant as it was checked, until the end the records
            // carry. Refused, both chains get their `deny`, the tenant's only while it has keys.
            if let Err(e) = grant(s, &who, &t, mark, until, now) {
                not_granted(true);
                return Err(e);
            }
            let (audit_id, platform_audit_id) = (tenant_record_id, platform_record_id);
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

/// Whether `deny`, the entry of a follow-up, tells what was not done: not when it holds its
/// header only, which names neither the action nor the record it follows.
pub(crate) fn told(deny: attenuo_audit::AuditEntry) -> Result<(), attenuo_audit::AuditError> {
    if deny.is_header_only() {
        return Err(attenuo_audit::AuditError::Sealing {
            kind: attenuo_audit::SealingFault::Unavailable,
            detail: "the deny was written with its header only".into(),
        });
    }
    Ok(())
}

/// Tests: hooks run just before each chain's append of an access to a tenant.
#[cfg(test)]
pub(crate) mod hooks {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    type Hook = Box<dyn FnOnce() + Send>;
    /// By the state's address and the tenant's name: tests run side by side.
    type Hooks = Mutex<BTreeMap<(usize, String), Hook>>;

    static BEFORE_TENANT: Hooks = Mutex::new(BTreeMap::new());
    static BEFORE_PLATFORM: Hooks = Mutex::new(BTreeMap::new());
    static TENANT_FAILED: Hooks = Mutex::new(BTreeMap::new());

    fn key(state: &crate::AppState, tenant: &str) -> (usize, String) {
        (std::ptr::from_ref(state) as usize, tenant.to_owned())
    }

    fn set(hooks: &Hooks, key: (usize, String), f: Hook) {
        hooks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key, f);
    }

    fn run(hooks: &Hooks, key: &(usize, String)) {
        let hook = hooks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(key);
        if let Some(f) = hook {
            f();
        }
    }

    /// Run `f` once, in the next access to `tenant` on `state`, just before it asks whether the
    /// tenant's chain takes its first record.
    pub(crate) fn on_tenant_append(
        state: &crate::AppState,
        tenant: &str,
        f: impl FnOnce() + Send + 'static,
    ) {
        set(&BEFORE_TENANT, key(state, tenant), Box::new(f));
    }

    /// Run `f` once, just before `state`'s platform chain append of the next access to
    /// `tenant`.
    pub(crate) fn on_platform_append(
        state: &crate::AppState,
        tenant: &str,
        f: impl FnOnce() + Send + 'static,
    ) {
        set(&BEFORE_PLATFORM, key(state, tenant), Box::new(f));
    }

    /// Run `f` once, when the tenant's chain fails the first record of the next access to
    /// `tenant` on `state`, before any follow-up.
    pub(crate) fn on_tenant_append_failed(
        state: &crate::AppState,
        tenant: &str,
        f: impl FnOnce() + Send + 'static,
    ) {
        set(&TENANT_FAILED, key(state, tenant), Box::new(f));
    }

    pub(super) fn after_tenant_append_failed(state: &crate::AppState, tenant: &str) {
        run(&TENANT_FAILED, &key(state, tenant));
    }

    pub(super) fn before_tenant_append(state: &crate::AppState, tenant: &str) {
        run(&BEFORE_TENANT, &key(state, tenant));
    }

    pub(super) fn before_platform_append(state: &crate::AppState, tenant: &str) {
        run(&BEFORE_PLATFORM, &key(state, tenant));
    }
}

#[cfg(test)]
mod tests {
    use attenuo_audit::AuditError;

    use super::follow_ups;

    /// The tenant chain's append fails: a follow-up there only when its record may be in it,
    /// none owed to the platform chain (nothing was written there). The platform chain's fails:
    /// the tenant chain's written record always gets one, the platform chain's when its record
    /// may be in it.
    #[test]
    fn a_follow_up_goes_to_each_chain_that_may_hold_the_record() {
        let open = AuditError::OutcomeUnknown { found: true };
        let none = AuditError::Unstorable("refused".into());
        assert_eq!(follow_ups(Some(&open), None), (true, false));
        assert_eq!(follow_ups(Some(&none), None), (false, false));
        assert_eq!(follow_ups(None, Some(&open)), (true, true));
        assert_eq!(follow_ups(None, Some(&none)), (true, false));
    }
}

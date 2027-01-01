//! Approvals of calls gated by `@obligation("approval")` (output labelling, ADR-0009).
//!
//! A gated call gets JSON-RPC `-32008` with an `approval_id`. The approval is decided through
//! a channel the agent does not control:
//!
//! | Route | Auth | Purpose |
//! |---|---|---|
//! | `POST /approvals/{id}` | an ID token of the run's originating user, from a trusted `[[idps]]` | grant or decline (`by = "user"`) |
//! | `GET /approvals/{id}` | that user's ID token, or a delegation token of the same run with live leases | the exact call, labels (and matched arguments, `untrusted_args`), state and expiry |
//! | `POST /admin/approvals/{id}` | admin credential, role `operator` or `admin` | grant or decline as an operator (`by = "operator"`, approver the operator's subject) |
//! | `GET /admin/approvals/{id}`, `GET /admin/approvals?chain_id=&state=&cursor=` | admin bearer | one approval; approvals newest first, paged with a cursor (console, CLI) |
//!
//! The ID token is checked as hop-0 intake checks it (signature, `iss`, `aud`/`azp` bound to
//! the run's root agent's client id or to `[approvals] client_id`, expiry), its `sub` and
//! `iss` must equal the chain's originating user, and it is used once: the replay cache that
//! makes intake credentials single use also refuses an ID token already presented, so the
//! credential an agent redeemed at hop 0 cannot approve that agent's calls. A delegation
//! token is never accepted for `POST`. `GET` with an ID token does not use the token up.
//!
//! **Approval token.** While an approval is granted and unexpired, every answer about it here
//! (the grant itself and both `GET`s) also carries `approval_token`: a JWT with header
//! `typ: attenuo-approval+jwt`, signed with the issuer key that signs delegation tokens (same
//! `kid`, same JWKS), whose claims (`iss`, `aud`, `sub` = the approver, `by`, `chain_id`,
//! `lease`, `ch` = the call hash, `iat` = when it was granted, `exp` = `expires_at`, `jti` =
//! the approval id, and `cnf.jkt` or `cnf.x5t#S256` when the request that asked for it proved
//! the calling hop's DPoP key or TLS client certificate, ADR-0027) all come from
//! the stored approval, so every answer carries the same token
//! ([`attenuo_token::approval`]) until a key reload. It is signed for the first answer and kept
//! in memory until it expires (`crate::approval_tokens`); the approval itself, its state and the
//! caller are checked on every request before. The agent may retry with it in
//! `params._meta["dev.attenuo/approval"]` (AuthZEN: `context.approval_token`) instead of
//! relying on the identical-retry lookup; the stored approval still makes it single use.
//!
//! The store change and the audit record go together: a grant or decline is written to the
//! lease store first (which checks the approval is pending and unexpired and its lease live,
//! in one transaction), then an `approval_grant` record is appended. If the append fails, the
//! approval is deleted, so no grant exists that the log does not show; the agent's next retry
//! asks again. When the append's outcome is unknown (the record may be in the log, ADR-0037
//! section 10) the approval is deleted all the same, and the answer is 500 with code
//! `audit_outcome_unknown`: a grant record with no grant behind it lets nothing through.

use std::collections::HashMap;
use std::sync::Arc;

use attenuo_audit::{
    Approval, ApprovalMethod, ApprovalState, ApprovalStore, Approver, AuditError, ChainOptions,
    LeaseRegistry, RecordedChanges,
};
use attenuo_core::{
    ApprovalInfo, Decision, DecisionRecord, LeaseId, RecordKind, ToolCall,
    REASON_APPROVAL_DECLINED, REASON_APPROVAL_GRANTED,
};
use attenuo_token::{IssuedApproval, TokenError};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use super::extract::{param, Body, Path, Query};
use super::page;
use super::{bearer_of, commit_recorded, parse_json};
use crate::authz::quarantine::{retry_undo, UndoKind};
use crate::error::{ApiError, REASON_MISSING_TOKEN};
use crate::operators::AdminIdentity;
use crate::state::AppState;
use crate::tenant::{TenantCtx, TenantState};

/// Most approvals one `GET /admin/approvals` page returns; a larger `limit` is a 400.
pub const MAX_LIST: usize = 500;
/// Page size of `GET /admin/approvals` without `limit`.
pub const DEFAULT_LIST: usize = 100;

/// Body of a decision: `{"decision": "grant" | "decline"}`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecideBody {
    /// `grant` or `decline`; anything else is a 400 `invalid_request`.
    pub decision: String,
}

impl DecideBody {
    fn grant(&self) -> Result<bool, ApiError> {
        match self.decision.as_str() {
            "grant" => Ok(true),
            "decline" => Ok(false),
            _ => Err(ApiError::bad_request(
                "invalid_request",
                "decision must be \"grant\" or \"decline\"",
            )),
        }
    }
}

/// Query of `GET /admin/approvals`.
#[derive(Debug, Deserialize)]
pub struct ListQuery {
    /// Only the approvals of this delegation run.
    pub chain_id: Option<String>,
    /// Only approvals in this state (`pending`, `granted`, `declined`, `consumed`).
    pub state: Option<String>,
    /// The `next_cursor` of the previous page ([`super::page`]).
    pub cursor: Option<String>,
    /// Page size (default [`DEFAULT_LIST`], at most [`MAX_LIST`]).
    pub limit: Option<usize>,
}

fn fmt(t: OffsetDateTime) -> String {
    t.format(&Rfc3339).unwrap_or_default()
}

/// The JSON form of an approval, as every route here returns it.
pub fn approval_json(a: &Approval, now: OffsetDateTime) -> Value {
    let mut v = json!({
        "approval_id": a.id,
        "state": a.state.as_str(),
        "expired": a.is_expired(now),
        "chain_id": a.chain_id,
        "lease": a.lease,
        "call_hash": a.call_hash,
        "call": { "server": a.server, "tool": a.tool, "arguments": a.arguments },
        "labels": a.labels,
        "decision_id": a.decision_id,
        "subject": a.chain.originating_user.subject,
        "issuer": a.chain.originating_user.issuer,
        "agents": a.chain.hops.iter().map(|h| h.agent.0.as_str()).collect::<Vec<_>>(),
        "created_at": fmt(a.created_at),
        "expires_at": fmt(a.expires_at),
        "binding": binding_json(a),
    });
    if let Some(p) = &a.approver {
        v["approver"] = json!({
            "subject": p.subject,
            "method": p.method.as_str(),
            "by": p.method.by(),
        });
    }
    if let Some(t) = a.decided_at {
        v["decided_at"] = json!(fmt(t));
    }
    if let Some(d) = &a.consumed_by {
        v["consumed_by"] = json!(d);
    }
    // The arguments that matched an untrusted result (ADR-0009 phase 2), when any did.
    if !a.untrusted_args.is_empty() {
        v["untrusted_args"] = crate::authz::untrusted_args_json(&a.untrusted_args);
    }
    if a.untrusted_args_left_out > 0 {
        v["untrusted_args_left_out"] = json!(a.untrusted_args_left_out);
    }
    if a.index_incomplete {
        v["index_incomplete"] = json!(true);
    }
    v
}

/// The holder binding of the request that asked for `a` (ADR-0027): `{"kind": "none"}`,
/// `{"kind": "dpop", "thumbprint": <jkt>}` or `{"kind": "certificate", "thumbprint":
/// <x5t#S256>}`. Only a request that proves that key or certificate consumes it, so an
/// approver can tell an approval asked for by the hop from one asked for without its binding
/// (a PEP's unsigned chain).
pub fn binding_json(a: &Approval) -> Value {
    match (a.jkt.as_deref(), a.x5t_s256.as_deref()) {
        (Some(t), _) => json!({"kind": "dpop", "thumbprint": t}),
        (None, Some(t)) => json!({"kind": "certificate", "thumbprint": t}),
        (None, None) => json!({"kind": "none"}),
    }
}

/// The ids of the other live approvals (pending or granted, unexpired) of the same hop and
/// call whose holder binding differs from `a`'s, oldest first. Two such approvals look alike
/// but are consumed by different requests: granting the wrong one lets the other holder
/// through (ADR-0027). Only a live `a` is looked at, so a finished row costs nothing;
/// `lookup` reads one state of the run's approvals for the call
/// ([`ApprovalStore::approvals_for_call`](attenuo_audit::ApprovalStore::approvals_for_call),
/// an index lookup in SQLite).
fn same_call_waiting(
    a: &Approval,
    now: OffsetDateTime,
    mut lookup: impl FnMut(ApprovalState) -> Result<Vec<Approval>, AuditError>,
) -> Result<Vec<String>, AuditError> {
    let live = matches!(a.state, ApprovalState::Pending | ApprovalState::Granted);
    if !live || a.is_expired(now) {
        return Ok(Vec::new());
    }
    let mut ids = Vec::new();
    for st in [ApprovalState::Pending, ApprovalState::Granted] {
        for o in lookup(st)? {
            if o.id != a.id
                && o.lease == a.lease
                && o.call_hash == a.call_hash
                && (o.jkt != a.jkt || o.x5t_s256 != a.x5t_s256)
                && !o.is_expired(now)
            {
                ids.push((o.created_at, o.id));
            }
        }
    }
    ids.sort();
    Ok(ids.into_iter().map(|(_, id)| id).collect())
}

/// `v` (an approval's JSON) plus `same_call_waiting` when [`same_call_waiting`] finds any:
/// for the admin routes and for the originating user's ID token, never for a delegation
/// token (a sub-agent must not learn of other holders' approvals).
fn with_twins(
    tenant: &TenantState,
    mut v: Value,
    a: &Approval,
    now: OffsetDateTime,
) -> Result<Value, AuditError> {
    let twins = same_call_waiting(a, now, |st| {
        tenant
            .stores
            .leases
            .approvals_for_call(&a.chain_id, &a.call_hash, st)
    })?;
    if !twins.is_empty() {
        v["same_call_waiting"] = json!(twins);
    }
    Ok(v)
}

/// [`approval_body`] with [`with_twins`], read off the async runtime.
async fn user_body(
    state: &Arc<AppState>,
    tenant: &TenantCtx,
    a: Approval,
    now: OffsetDateTime,
) -> Result<Value, ApiError> {
    let tenant = tenant.clone();
    state
        .blocking(move |_| {
            Ok(with_twins(
                &tenant,
                approval_body(&tenant, &a, now)?,
                &a,
                now,
            )?)
        })
        .await
}

/// The approval token for `a` (see the module docs), or `None` unless `a` is granted and
/// unexpired at `now`.
pub fn approval_token(
    issuer: &attenuo_token::Issuer,
    a: &Approval,
    now: OffsetDateTime,
) -> Option<String> {
    token_with(a, now, |grant| issuer.issue_approval_at(grant, now)).map(|t| t.token)
}

/// As [`approval_token`], with the token of the grant from `sign`, which is asked only for an
/// approval that is granted and unexpired at `now`.
fn token_with(
    a: &Approval,
    now: OffsetDateTime,
    sign: impl FnOnce(&attenuo_token::ApprovalGrant<'_>) -> Result<IssuedApproval, TokenError>,
) -> Option<IssuedApproval> {
    if a.state != ApprovalState::Granted || a.is_expired(now) {
        return None;
    }
    let approver = a.approver.as_ref()?;
    let grant = attenuo_token::ApprovalGrant {
        approval_id: &a.id,
        approver: &approver.subject,
        by: approver.method.by(),
        chain_id: &a.chain_id.0,
        lease: &a.lease.0,
        call_hash: &a.call_hash,
        granted_at: a.decided_at.unwrap_or(a.created_at),
        expires_at: a.expires_at,
        jkt: a.jkt.as_deref(),
        x5t_s256: a.x5t_s256.as_deref(),
    };
    match sign(&grant) {
        Ok(t) => Some(t),
        Err(e) => {
            tracing::error!(error = %e, approval = %a.id, "approval token could not be signed");
            None
        }
    }
}

/// Whether every lease of `chain` is live at `now`: neither ended nor revoked, not held after an
/// undo that failed, and each one issued at this tenant for the hop that names it.
fn leases_live(
    tenant: &TenantState,
    chain: &attenuo_core::DelegationChain,
    now: OffsetDateTime,
) -> Result<bool, AuditError> {
    let leases = chain.leases();
    let status = tenant.stores.leases.check_all(&leases, now)?;
    let held = tenant.pipeline.quarantine().lease_refusal(&leases, now);
    Ok(status.active && held.is_none() && crate::authz::issued_here(tenant.id(), &status, chain))
}

/// The approval token of `a` ([`token_with`]) by `tenant`'s key, signed once and then kept until
/// it expires or the keys change.
fn kept_token(tenant: &TenantState, a: &Approval, now: OffsetDateTime) -> Option<IssuedApproval> {
    let keys = tenant.keys();
    token_with(a, now, |grant| {
        tenant.approval_tokens.get_or_sign(&keys, grant, now)
    })
}

/// [`approval_json`] plus `approval_token` while the approval is granted and unexpired and the
/// leases of its run's hops, down to the one that asked, are live ([`leases_live`]). A token
/// that ends before the approval does (a delegated key signs none that outlives it) brings
/// `approval_token_expires_at`: the same request then gets a new one, so the approval's own
/// `expires_at` would mislead.
fn approval_body(
    tenant: &TenantState,
    a: &Approval,
    now: OffsetDateTime,
) -> Result<Value, AuditError> {
    let mut v = approval_json(a, now);
    if a.state != ApprovalState::Granted || a.is_expired(now) {
        return Ok(v);
    }
    // An approval held after a change to it was not recorded gets no token: no call could
    // use it. Nor could one use a token of a lease that has ended.
    if tenant.pipeline.quarantine().approval_held(&a.id, now)
        || !leases_live(tenant, &a.chain, now)?
    {
        return Ok(v);
    }
    if let Some(t) = kept_token(tenant, a, now) {
        show_token(&mut v, a, &t);
    }
    Ok(v)
}

/// Put `token`, the token of `a`, into the body `v` of an answer about `a`, with its end when it
/// is before the approval's.
fn show_token(v: &mut Value, a: &Approval, token: &IssuedApproval) {
    v["approval_token"] = json!(token.token);
    // The token has whole seconds, so only a full one less is an earlier end.
    if token.expires_at.unix_timestamp() < a.expires_at.unix_timestamp() {
        v["approval_token_expires_at"] = json!(fmt(token.expires_at));
    }
}

/// The 404 for an approval that is not stored, or that this caller may not learn exists: the
/// same answer as the store's [`AuditError::UnknownApproval`], from the central mapping.
fn unknown_approval(id: &str) -> ApiError {
    AuditError::UnknownApproval(id.to_owned()).into()
}

fn load(tenant: &TenantState, id: &str) -> Result<Approval, ApiError> {
    tenant
        .stores
        .leases
        .approval(id)?
        .ok_or_else(|| unknown_approval(id))
}

/// Grant or decline `id` as `approver`, then record it. See the module docs for the order.
fn decide(
    state: &AppState,
    tenant: &TenantState,
    id: &str,
    grant: bool,
    approver: Approver,
    now: OffsetDateTime,
) -> Result<Approval, ApiError> {
    let quarantine = tenant.pipeline.quarantine();
    if quarantine.approval_held(id, now) {
        // Its request, or an earlier grant of it, was not recorded: it is refused to every
        // call, so a decision would mean nothing.
        tracing::warn!(approval = %id, "refused to decide an approval held after a change to it was not recorded");
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "approval_unrecorded",
            "the approval cannot be decided: a change to it could not be recorded; the agent \
             asks again",
        ));
    }
    // Whoever decides was checked against the tenant's state the request found (its operators, or
    // its identity providers): it is still the one in force.
    crate::tenancy::require_in_force_to_commit(state, tenant, "decide")?;
    // A call that takes the approval between the grant below and its record waits for the
    // record (`Quarantine::await_decided`). The guard, once armed by the grant, holds the
    // approval when it is dropped without the record (an error, an early return, a panic).
    let mut deciding = grant.then(|| quarantine.begin_decide(id, &state.metrics));
    // The decision and its record commit together (one transaction on Postgres).
    let unit = tenant.stores.recorded.begin_change();
    let a = unit
        .decide_approval(id, grant, &approver, now)
        .map_err(|e| {
            if matches!(e, AuditError::ApprovalExpired(_)) {
                state.metrics.approval_expired();
            }
            ApiError::from(e)
        })?;
    if let Some(d) = deciding.as_mut() {
        d.granted(a.expires_at, now);
    }
    #[cfg(test)]
    tests::after_decide(&a.id);
    let call = ToolCall::new(a.server.clone(), a.tool.clone(), a.arguments.clone());
    let (decision, reason) = if grant {
        (Decision::Allow, REASON_APPROVAL_GRANTED)
    } else {
        (Decision::Deny, REASON_APPROVAL_DECLINED)
    };
    let mut record = DecisionRecord::new(now, decision, reason, &a.chain, &call, Vec::new())
        .with_kind(RecordKind::ApprovalGrant);
    record.decision_id = uuid::Uuid::parse_str(&a.decision_id).ok();
    let approval_id = uuid::Uuid::parse_str(&a.id).map_err(ApiError::internal)?;
    let mut info = ApprovalInfo::new(approval_id);
    info.by = Some(approver.method.by().to_string());
    info.call_hash = Some(a.call_hash.clone());
    info.expires_at = Some(a.expires_at);
    info.approver = Some(approver.subject.clone());
    info.method = Some(approver.method.as_str().to_string());
    info.outcome = Some(if grant { "grant" } else { "decline" }.to_string());
    record.approval = Some(info);
    if let Err(failed) = commit_recorded(state, unit, vec![record], ChainOptions::default()) {
        state.metrics.audit_append_error();
        let e = failed.error;
        if failed.applied {
            // No grant the log does not show: drop the approval; the agent's retry asks
            // again. Also when the record may be in the log (ADR-0037 section 10): a grant
            // record with no grant behind it lets nothing through.
            drop_unrecorded_grant(state, tenant, &a, grant, now);
        }
        // Else nothing was written (Postgres): the approval stays pending, to be decided
        // again.
        if let Some(d) = deciding.as_mut() {
            d.undone();
        }
        // A key that cannot be used has its own answer, as at the decision itself.
        if e.may_be_in_log() || e.is_key_unusable() {
            return Err(e.into());
        }
        return Err(ApiError::internal(format!(
            "approval decision could not be recorded: {e}"
        )));
    }
    if let Some(d) = deciding.as_mut() {
        d.recorded();
    }
    state.metrics.approval_decided(grant, approver.method.by());
    if let Some(n) = &tenant.approval_notifier {
        // Only queues: the answer does not wait for the webhook.
        n.handle().decided(&a);
    }
    // Subject and tool come from the request and the agent: Debug-format them (SR-18).
    tracing::info!(
        approval = %a.id,
        outcome = if grant { "grant" } else { "decline" },
        by = approver.method.by(),
        approver = ?tenant.pipeline.subject_log().show(&approver.subject),
        tool = ?a.tool,
        "approval decided"
    );
    Ok(a)
}

/// Remove an approval whose decision could not be recorded, trying a few times. A grant is
/// also held in memory until the approval expires (`Quarantine::hold_approval`), whether
/// the removal worked or not: a call that took it while the record was being written
/// (it waits for this decision to end) is refused by the hold, since the removal cannot
/// take back an approval already consumed. If the removal fails, the failure is logged and
/// counted (`undo_failed_total{kind="approval_decision"}`), and for a grant the hold keeps it
/// from being used until it expires or the server restarts. A decline grants nothing, so a
/// decline left in the store needs no hold.
fn drop_unrecorded_grant(
    state: &AppState,
    tenant: &TenantState,
    a: &Approval,
    grant: bool,
    now: OffsetDateTime,
) {
    let removed = retry_undo(|| tenant.stores.leases.remove_approval(&a.id));
    if grant {
        tenant
            .pipeline
            .quarantine()
            .hold_approval(&a.id, a.expires_at, removed.is_err(), now);
    }
    if let Err((e, tries)) = removed {
        state.metrics.undo_failed(UndoKind::ApprovalDecision);
        tracing::error!(
            approval = %a.id,
            error = %e,
            tries,
            grant,
            expires_at = %a.expires_at,
            "could not remove an approval whose decision was not recorded; a grant is refused \
             in memory until it expires or the server restarts"
        );
    }
}

/// The bearer of a request, required.
fn required_bearer(headers: &HeaderMap) -> Result<&str, ApiError> {
    bearer_of(headers)?
        .ok_or_else(|| ApiError::unauthorized(REASON_MISSING_TOKEN, "a bearer token is required"))
}

/// Is `token` one of this server's delegation tokens (by its unverified `iss`)?
fn is_delegation_token(tenant: &TenantState, token: &str) -> bool {
    crate::idp::unverified_issuer(token).as_deref()
        == Some(tenant.keys().issuer.config().issuer.as_str())
}

/// Check that `id_token` is an ID token of the originating user of `a`'s run. Returns the
/// verified assertion; does not use the token up.
async fn verify_user(
    tenant: &TenantState,
    a: &Approval,
    id_token: &str,
    now: OffsetDateTime,
) -> Result<crate::idp::VerifiedAssertion, ApiError> {
    let root_agent = a
        .chain
        .hops
        .first()
        .map(|h| h.agent.0.clone())
        .unwrap_or_default();
    let verified = tenant
        .idps
        .verify_approval(
            id_token,
            tenant.approvals_client_id.as_deref(),
            &root_agent,
            now,
        )
        .await
        .map_err(|e| {
            // Only the stable sub-code is returned; the verifier's text (an audience, a `kid`)
            // is logged at debug level (SR-17).
            let d = e.description();
            tracing::debug!(reason = d, detail = ?e.to_string(), "approval ID token refused");
            ApiError::new(StatusCode::UNAUTHORIZED, "invalid_token", d).with_description(d)
        })?;
    let user = &a.chain.originating_user;
    if verified.subject != user.subject || verified.issuer != user.issuer {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "wrong_user",
            "the ID token is not the originating user's of this delegation run",
        ));
    }
    Ok(verified)
}

/// `POST /approvals/{id}` with `Authorization: Bearer <ID token>` and
/// `{"decision": "grant" | "decline"}`: the originating user decides.
///
/// # Errors
///
/// 400 `invalid_request` when the body is not JSON or its `decision` is neither `grant` nor
/// `decline`; 401 `unauthorized` when no bearer token is sent, and 401 `invalid_token` when the ID
/// token does not verify; 403 `agent_token_refused` for a delegation token and 403 `wrong_user` for
/// another user's ID token; 400 `invalid_grant` (`replayed`) for an ID token already used, and 503
/// when its use cannot be recorded (`replay_cache_full`, `replay_store_unavailable`); 404 `not_found` for an unknown approval; 409
/// `approval_not_pending`, `approval_expired` or `lease_revoked` when it cannot be decided, and
/// 409 `approval_unrecorded` when the server holds it after a change to it was not recorded;
/// 500 `server_error` when the store fails or the decision cannot be audited (the decision is
/// then dropped).
pub async fn user_decide(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    Path(mut params): Path<HashMap<String, String>>,
    headers: HeaderMap,
    Body(body): Body,
) -> Result<Json<Value>, ApiError> {
    let id = param(&mut params, "id")?;
    let body: DecideBody = parse_json(&body)?;
    let grant = body.grant()?;
    let token = required_bearer(&headers)?.to_owned();
    if is_delegation_token(&tenant, &token) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "agent_token_refused",
            "approvals are not accepted with a delegation token; present the user's ID token",
        ));
    }
    let now = state.now();
    let id2 = id.clone();
    let a = tenant.blocking(&state, move |_, t| load(t, &id2)).await?;
    let verified = verify_user(&tenant, &a, &token, now).await?;
    let markers = verified.markers(&token, state.used_at(tenant.id()));
    let approver = Approver {
        subject: verified.subject.clone(),
        method: ApprovalMethod::IdToken,
    };
    let deciding = tenant.clone();
    let a = state
        .blocking(move |s| {
            // Before the ID token is used up; `decide` asks again.
            crate::tenancy::require_in_force_to_commit(s, &deciding, "id_token")?;
            // Used once, like an intake credential: a token the agent saw cannot approve.
            let keys = crate::replay::as_keys(&markers);
            s.replay.use_all_once(deciding.id(), &keys, now)?;
            decide(s, &deciding, &id, grant, approver, now)
        })
        .await?;
    // Only an ID token decides here, so the user sees a twin of another holder.
    Ok(Json(user_body(&state, &tenant, a, now).await?))
}

/// `GET /approvals/{id}`: the approval, for its originating user (ID token, not used up) or
/// for an agent of the same delegation run (its delegation token, with a DPoP proof when the
/// token is bound to a key, or over a connection that shows the certificate it is bound to).
/// Anyone else gets 404, as for an unknown approval.
///
/// # Errors
///
/// 401 `unauthorized` when no bearer token is sent or a delegation token does not verify
/// (`invalid_token` or `token_expired`), or when an ID token does not verify; 401 with a DPoP code
/// when a bound delegation token comes without a valid proof; 403 `wrong_user` for another user's
/// ID token; 404 `not_found` for an unknown approval and for a delegation token of another run,
/// with a dead lease, or whose chain is not the one its leases were issued for; 500 `server_error`
/// when the store fails.
pub async fn user_get(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    Path(mut params): Path<HashMap<String, String>>,
    headers: HeaderMap,
    extensions: axum::http::Extensions,
) -> Result<Json<Value>, ApiError> {
    let id = param(&mut params, "id")?;
    let token = required_bearer(&headers)?.to_owned();
    let now = state.now();
    let id2 = id.clone();
    let a = tenant.blocking(&state, move |_, t| load(t, &id2)).await?;
    if is_delegation_token(&tenant, &token) {
        let verified = tenant
            .keys()
            .verifier
            .verify_ignoring_resources(&token, now)
            .map_err(|e| ApiError::bad_token(&e))?;
        // A token bound to a TLS client certificate needs the request's certificate
        // (`crate::cert_binding`).
        let cert = extensions.get::<crate::client_cert::ClientCertificate>();
        let binding = crate::cert_binding::check_presented(
            &state.dpop,
            &crate::cert_binding::Presented {
                cnf: verified.claims.cnf.as_ref(),
                token: &token,
                proof: crate::dpop::header_proof(&headers)?,
                dpop_scheme: crate::cert_binding::dpop_scheme(&headers),
                cert: cert.map(crate::client_cert::ClientCertificate::sha256),
                method: "GET",
                url: &state
                    .dpop
                    .expected_url_for(&headers, &tenant.path(&format!("/approvals/{id}"))),
                tenant: tenant.id(),
            },
            now,
        )?;
        if attenuo_core::chain_id_of(&verified.chain).as_deref() != Some(a.chain_id.0.as_str()) {
            // Not this run's: do not confirm the approval exists.
            return Err(unknown_approval(&id));
        }
        // After the run check, so that another run's token learns nothing of the approval.
        if binding.cert() {
            crate::cert_binding::check_revocation(&tenant.clients, &verified.chain, cert, now)?;
        }
        // A token whose lease (or an ancestor's) was revoked or has expired speaks for no
        // agent any more, though its signature still verifies (SR-60): answer it as one of
        // another run.
        let chain = verified.chain.clone();
        let live = tenant
            .blocking(&state, move |_, tenant| leases_live(tenant, &chain, now))
            .await?;
        if !live {
            return Err(unknown_approval(&id));
        }
        // A delegation token: never `same_call_waiting`, so a hop learns nothing of
        // approvals other holders asked for. On the blocking pool: signing the approval token
        // may wait for an external signer (ADR-0035).
        return Ok(Json(
            state
                .blocking(move |_| approval_body(&tenant, &a, now))
                .await?,
        ));
    }
    verify_user(&tenant, &a, &token, now).await?;
    Ok(Json(user_body(&state, &tenant, a, now).await?))
}

/// `POST /admin/approvals/{id}` with `{"decision": "grant" | "decline"}`: an operator decides
/// (`by = "operator"`, method `admin_token`, approver the operator's subject:
/// `urn:attenuo:admin` for `[admin] token`, `urn:attenuo:admin:<name>` for a named operator,
/// [`AdminIdentity::subject`]). On the console with sign-in on, a grant from a console
/// session needs a recent sign-in at the provider, as the step-up routes do
/// ([`crate::console_oidc::require_recent_for`], checked here because the gate runs before the
/// body is read); a decline does not, nor does an admin bearer.
///
/// # Errors
///
/// 400 `invalid_request` when the body is not JSON or its `decision` is neither `grant` nor
/// `decline`; 401 `step_up_required` for a grant from a console session whose sign-in is not
/// recent; 404 `not_found` for an unknown approval; 409 `approval_not_pending`,
/// `approval_expired` or `lease_revoked` when it cannot be decided, and 409
/// `approval_unrecorded` when the server holds it after a change to it was not recorded; 500
/// `server_error` when the store fails or the decision cannot be audited (the decision is then
/// dropped).
pub async fn admin_decide(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    Extension(who): Extension<AdminIdentity>,
    console: Option<Extension<crate::console_oidc::ConsoleAuth>>,
    Path(mut params): Path<HashMap<String, String>>,
    Body(body): Body,
) -> Result<Json<Value>, ApiError> {
    let id = param(&mut params, "id")?;
    let body: DecideBody = parse_json(&body)?;
    let grant = body.grant()?;
    if grant {
        crate::console_oidc::require_recent_for(&state, console.as_ref().map(|c| &c.0))?;
    }
    let now = state.now();
    state
        .blocking(move |s| {
            let approver = Approver {
                subject: who.subject(),
                method: ApprovalMethod::AdminToken,
            };
            let a = decide(s, &tenant, &id, grant, approver, now)?;
            Ok(Json(with_twins(
                &tenant,
                approval_body(&tenant, &a, now)?,
                &a,
                now,
            )?))
        })
        .await
}

/// `GET /admin/approvals/{id}`.
///
/// # Errors
///
/// 404 `not_found` for an unknown approval, and 500 `server_error` when the store fails.
pub async fn admin_get(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    Path(mut params): Path<HashMap<String, String>>,
) -> Result<Json<Value>, ApiError> {
    let id = param(&mut params, "id")?;
    let now = state.now();
    state
        .blocking(move |_| {
            let a = load(&tenant, &id)?;
            Ok(Json(with_twins(
                &tenant,
                approval_body(&tenant, &a, now)?,
                &a,
                now,
            )?))
        })
        .await
}

/// `GET /admin/approvals?chain_id=&state=&cursor=&limit=`: approvals newest first, of one run
/// when `chain_id` is given and in one state when `state` is, as `{approvals, next_cursor}`.
/// Paging is the one style of [`super::page`]; the cursor's position is the store's approval
/// position, so every approval is reachable however many there are, and approvals created
/// while a client pages sort above the first page instead of shifting the rest. Both filters
/// are applied by the store before the limit; send the same ones with each cursor.
///
/// # Errors
///
/// 400 `invalid_request` for an unknown `state` or a `limit` of 0 or above [`MAX_LIST`], 400
/// `invalid_cursor` for a cursor that is malformed or of another route, and 500 `server_error`
/// when the store fails.
pub async fn admin_list(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    Query(q): Query<ListQuery>,
) -> Result<Json<Value>, ApiError> {
    let want = match q.state.as_deref() {
        None | Some("") => None,
        Some(s) => Some(
            attenuo_audit::ApprovalState::parse(s)
                .map_err(|_| ApiError::bad_request("invalid_request", "unknown state"))?,
        ),
    };
    let limit = page::limit(q.limit, DEFAULT_LIST, MAX_LIST)?;
    let dir = page::Direction::Descending;
    let before = page::decode(q.cursor.as_deref(), page::List::Approvals, dir)?;
    let now = state.now();
    tenant
        .blocking(&state, move |_, tenant| {
            let chain = q.chain_id.filter(|c| !c.is_empty()).map(LeaseId::new);
            // One more than the page, to tell whether anything follows it.
            let mut listed =
                tenant
                    .stores
                    .leases
                    .approvals(chain.as_ref(), want, before, limit + 1)?;
            let next = (listed.len() > limit).then(|| listed[limit - 1].0);
            listed.truncate(limit);
            let approvals = listed
                .iter()
                .map(|(_, a)| with_twins(tenant, approval_json(a, now), a, now))
                .collect::<Result<Vec<Value>, AuditError>>()?;
            Ok(Json(json!({
                "approvals": approvals,
                "next_cursor": next.map(|p| page::encode(page::List::Approvals, dir, p)),
            })))
        })
        .await
}

#[cfg(test)]
pub(crate) use tests::on_decided;

#[cfg(test)]
mod tests {
    use super::*;
    use attenuo_core::{AgentId, CapabilitySet, DelegationChain, Hop, OriginatingUser};
    use std::cell::Cell;

    fn approval(id: &str, state: ApprovalState, jkt: Option<&str>) -> Approval {
        let t = OffsetDateTime::UNIX_EPOCH + time::Duration::days(20_000);
        let hop = Hop {
            agent: AgentId::new("coder"),
            capabilities: CapabilitySet::default(),
            issued_at: t,
            expires_at: t + time::Duration::hours(1),
            lease: LeaseId::new("l1"),
        };
        Approval {
            id: id.into(),
            chain_id: LeaseId::new("l1"),
            lease: LeaseId::new("l1"),
            call_hash: "h".into(),
            server: "github".into(),
            tool: "delete_repo".into(),
            arguments: json!({}),
            labels: Vec::new(),
            untrusted_args: Vec::new(),
            untrusted_args_left_out: 0,
            index_incomplete: false,
            decision_id: "d".into(),
            chain: DelegationChain {
                originating_user: OriginatingUser {
                    subject: "alice".into(),
                    issuer: "https://idp.example".into(),
                    authenticated_at: t,
                    attributes: Default::default(),
                },
                hops: vec![hop],
            },
            created_at: t,
            expires_at: t + time::Duration::seconds(120),
            state,
            approver: None,
            decided_at: None,
            consumed_by: None,
            jkt: jkt.map(str::to_owned),
            x5t_s256: None,
        }
    }

    /// The approval of [`approval`], granted by an operator.
    fn granted(id: &str) -> Approval {
        let mut a = approval(id, ApprovalState::Granted, None);
        a.approver = Some(Approver {
            subject: "urn:attenuo:admin".into(),
            method: ApprovalMethod::AdminToken,
        });
        a.decided_at = Some(a.created_at);
        a
    }

    /// The lease of `a`'s hop registered at `tenant` until the hop ends, with its binding, as
    /// the issue of the hop leaves it.
    fn issue_lease(tenant: &TenantState, a: &Approval) {
        let hop = &a.chain.hops[0];
        let leases = &tenant.stores.leases;
        leases.register(&hop.lease, None, hop.expires_at).unwrap();
        crate::authz::bind_hops(&**leases, a.chain.clone());
    }

    fn shown(tenant: &TenantState, a: &Approval, now: OffsetDateTime) -> Option<String> {
        approval_body(tenant, a, now)
            .unwrap()
            .get("approval_token")
            .map(|t| t.as_str().unwrap().to_owned())
    }

    /// What an approval does not name is in its JSON only when there is some.
    #[test]
    fn an_approval_says_what_it_does_not_name() {
        let mut a = granted("a");
        let v = approval_json(&a, a.created_at);
        assert!(v.get("index_incomplete").is_none(), "{v}");
        assert!(v.get("untrusted_args_left_out").is_none(), "{v}");
        a.index_incomplete = true;
        a.untrusted_args_left_out = 2;
        let v = approval_json(&a, a.created_at);
        assert_eq!(v["index_incomplete"], true);
        assert_eq!(v["untrusted_args_left_out"], 2);
    }

    /// A token that ends before its approval says when, so that the reader does not take the
    /// approval's end for the token's; the fraction of a second a token cannot hold is no
    /// earlier end.
    #[test]
    fn a_token_that_ends_before_its_approval_says_when() {
        let mut a = granted("a");
        a.expires_at += time::Duration::milliseconds(400);
        let whole = a.expires_at.replace_nanosecond(0).unwrap();
        for (expires_at, says) in [
            (whole, false),
            (whole - time::Duration::seconds(1), true),
            (whole - time::Duration::minutes(5), true),
        ] {
            let mut v = json!({});
            let token = "t".to_owned();
            show_token(&mut v, &a, &IssuedApproval { token, expires_at });
            assert_eq!(v["approval_token"], "t");
            let end = v.get("approval_token_expires_at");
            assert_eq!(end, says.then(|| json!(fmt(expires_at))).as_ref());
        }
    }

    /// Showing a granted approval again gives the same token with no new signature; a key
    /// reload gives one of the new key.
    #[test]
    fn a_granted_approval_shown_again_is_not_signed_again() {
        use crate::approval_tokens::CountingSigner;
        let (_dir, state, _, _) = gated();
        let tenant = state.tenants().default_tenant();
        let config = tenant.keys().issuer.config().clone();
        let a = granted("a");
        issue_lease(tenant, &a);
        let now = a.created_at;
        let mut last = None;
        for _ in 0..2 {
            let signer = CountingSigner::new();
            tenant.keys.swap(
                signer.keys(config.clone()),
                &crate::cluster::Changing::for_tests(),
            );
            let first = shown(tenant, &a, now).expect("a token");
            for s in [0, 1, 119] {
                let later = now + time::Duration::seconds(s);
                assert_eq!(shown(tenant, &a, later).as_ref(), Some(&first));
            }
            assert_eq!(signer.signed(), 1);
            tenant.keys().verifier.verify_approval(&first, now).unwrap();
            assert_ne!(last, Some(first.clone()));
            last = Some(first);
        }
    }

    /// The state and the expiry of the approval as stored now decide, and so does a hold: a
    /// token kept from when it was granted is not shown.
    #[test]
    fn a_kept_token_is_not_shown_once_the_approval_is_not_live() {
        let (_dir, state, _, _) = gated();
        let tenant = state.tenants().default_tenant();
        let a = granted("a");
        issue_lease(tenant, &a);
        let now = a.created_at;
        assert!(shown(tenant, &a, now).is_some());
        for st in [
            ApprovalState::Pending,
            ApprovalState::Declined,
            ApprovalState::Consumed,
        ] {
            let mut b = a.clone();
            b.state = st;
            assert_eq!(shown(tenant, &b, now), None, "{st:?}");
        }
        assert_eq!(shown(tenant, &a, a.expires_at), None);
        assert!(shown(tenant, &a, now).is_some());
        tenant
            .pipeline
            .quarantine()
            .hold_approval(&a.id, a.expires_at, true, now);
        assert_eq!(shown(tenant, &a, now), None);
    }

    /// A granted approval brings a token only while the lease of its hop is live: not when the
    /// store does not know the lease, holds it for another chain, or has it held, ended
    /// or revoked. A kept token is not shown then either, and nothing is signed.
    #[test]
    fn an_approval_token_is_signed_only_while_its_lease_is_live() {
        use crate::approval_tokens::CountingSigner;
        let (_dir, state, _, _) = gated();
        let tenant = state.tenants().default_tenant();
        let signer = CountingSigner::new();
        tenant.keys.swap(
            signer.keys(tenant.keys().issuer.config().clone()),
            &crate::cluster::Changing::for_tests(),
        );
        let mut a = granted("a");
        let (now, ends) = (a.created_at, a.chain.hops[0].expires_at);
        // The approval outlives its hop's lease here, so that the lease alone decides.
        a.expires_at = ends + time::Duration::hours(1);
        assert_eq!(shown(tenant, &a, now), None, "an unknown lease");
        issue_lease(tenant, &a);
        let mut other = a.clone();
        other.chain.originating_user.subject = "bob".into();
        assert_eq!(shown(tenant, &other, now), None, "another chain's lease");
        assert_eq!(shown(tenant, &a, ends), None, "an ended lease");
        assert_eq!(signer.signed(), 0);
        assert!(shown(tenant, &a, now).is_some());
        assert_eq!(shown(tenant, &a, ends), None, "an ended lease, token kept");
        let later = now + time::Duration::seconds(1);
        let lease = &a.lease;
        let holds = tenant.pipeline.quarantine();
        // Held from `later` on, as by a renewal that is not recorded.
        let prior = holds.hold_renewal(lease, later, ends, now);
        assert!(shown(tenant, &a, now).is_some());
        assert_eq!(shown(tenant, &a, later), None, "a held lease");
        holds.restore(lease, prior, later);
        assert!(shown(tenant, &a, later).is_some());
        tenant.stores.leases.revoke(lease, "test", later).unwrap();
        assert_eq!(shown(tenant, &a, later), None, "a revoked lease");
        assert_eq!(signer.signed(), 1);
    }

    /// Two tenants with an approval of the same id and content: each gets a token of its own key
    /// and `iss`.
    #[tokio::test]
    async fn a_kept_token_is_never_shown_to_another_tenant() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let (tenants, keys) = (root.join("tenants"), root.join("keys"));
        std::fs::create_dir(&keys).unwrap();
        for t in ["alpha", "beta"] {
            std::fs::create_dir_all(tenants.join(t)).unwrap();
            std::fs::write(
                tenants.join(t).join(crate::tenancy::spec::TENANT_FILE),
                format!("display_name = \"{t}\"\n"),
            )
            .unwrap();
        }
        let mut cfg = crate::Config::from_toml(
            "[server]\nlisten = \"127.0.0.1:0\"\npublic_url = \"https://attenuo.example\"\n",
        )
        .unwrap();
        // Reachable from another host by its `public_url`, so the start wants a strong token
        // and `serve_on_main_listener`.
        cfg.admin.token = Some("0123456789abcdef0123456789abcdef".into());
        cfg.admin.serve_on_main_listener = true;
        cfg.tenancy = Some(crate::config::TenancySection {
            enabled: true,
            directory: Some(tenants),
            egress_allow: vec!["mcp.example.com".into()],
            keys_directory: Some(keys),
            ..Default::default()
        });
        let state = Arc::new(AppState::from_config_with_tenancy_for_tests(&cfg).unwrap());
        let a = granted("a");
        let now = a.created_at;
        let mut seen = Vec::new();
        for t in ["default", "alpha", "beta"] {
            let tenant = if t == "default" {
                Arc::clone(state.tenants().default_tenant())
            } else {
                let id = attenuo_core::TenantId::parse(t).unwrap();
                crate::tenancy::routes::resolve(&state, &id).await.unwrap()
            };
            let token = kept_token(&tenant, &a, now).unwrap().token;
            let again = kept_token(&tenant, &a, now).unwrap().token;
            assert_eq!(again, token);
            tenant.keys().verifier.verify_approval(&token, now).unwrap();
            assert!(!seen.contains(&token));
            seen.push(token);
        }
    }

    /// Hooks run by [`decide`] between the store's decision and its record, by approval id
    /// (so that tests running at the same time do not run each other's).
    type Hook = Box<dyn FnOnce() + Send>;

    static AFTER_DECIDE: std::sync::Mutex<Vec<(String, Hook)>> = std::sync::Mutex::new(Vec::new());

    /// Run `f` once, between the next decision of the approval `id` and its record.
    pub(crate) fn on_decided(id: &str, f: impl FnOnce() + Send + 'static) {
        let hook: Hook = Box::new(f);
        AFTER_DECIDE.lock().unwrap().push((id.to_owned(), hook));
    }

    pub(super) fn after_decide(id: &str) {
        let hook = {
            let mut hooks = AFTER_DECIDE.lock().unwrap();
            let i = hooks.iter().position(|(h, _)| h == id);
            i.map(|i| hooks.remove(i).1)
        };
        if let Some(f) = hook {
            f();
        }
    }

    /// A server whose policy gates every call behind an approval, a run lease, and the
    /// chain and call of that run.
    fn gated() -> (tempfile::TempDir, Arc<AppState>, DelegationChain, ToolCall) {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = crate::Config::default();
        cfg.audit.sqlite_path = dir.path().join("a.sqlite").to_string_lossy().into_owned();
        let policy = dir.path().join("policies.cedar");
        std::fs::write(
            &policy,
            "permit(principal, action, resource);\n\
             @id(\"ask\")\n@obligation(\"approval\")\n\
             forbid (principal, action, resource) when { !context.approval.present };\n",
        )
        .unwrap();
        cfg.policy.policies_path = Some(policy);
        cfg.policy.catalog = std::collections::BTreeMap::from([(
            "github".to_string(),
            std::collections::BTreeMap::from([(
                "delete_repo".to_string(),
                attenuo_policy::ToolAttrs::new(),
            )]),
        )]);
        let (_router, state) = crate::build(&cfg).unwrap();
        let now = state.now();
        let lease = attenuo_core::LeaseId::new("run0");
        state
            .tenants()
            .default_tenant()
            .stores
            .leases
            .register(&lease, None, now + time::Duration::hours(1))
            .unwrap();
        let chain = DelegationChain::root(
            OriginatingUser {
                subject: "alice".into(),
                issuer: "https://idp.example".into(),
                authenticated_at: now,
                attributes: Default::default(),
            },
            AgentId::new("planner"),
            CapabilitySet::from_iter(vec![attenuo_core::Capability::new("github", "*")]),
            now,
            time::Duration::hours(1),
            lease,
        )
        .unwrap();
        let store = &state.tenants().default_tenant().stores.leases;
        let chain = crate::authz::bind_hops(&**store, chain);
        let call = ToolCall::new("github", "delete_repo", json!({"repo": "x"}));
        (dir, state, chain, call)
    }

    /// A call that takes an approval between its grant and the grant's record waits for the
    /// record: refused when the record fails, allowed (and recorded after the grant) when it
    /// goes in.
    #[test]
    fn a_grant_is_not_used_before_its_record() {
        type Slot =
            Arc<std::sync::Mutex<Option<std::thread::JoinHandle<crate::authz::PipelineDecision>>>>;
        for record_fails in [true, false] {
            let (_dir, state, chain, call) = gated();
            let ctx = attenuo_proxy::CallContext {
                token_presented: true,
                ..Default::default()
            };
            let now = state.now();
            let asked = state
                .tenants()
                .default_tenant()
                .pipeline
                .decide_with(&chain, &call, &ctx, now);
            let id = asked
                .approval
                .expect("an approval is opened")
                .approval_id
                .to_string();
            // Between the grant and its record: the agent's identical retry takes the
            // approval, and waits for the record.
            let slot: Slot = Arc::default();
            let (hook_slot, hook_state, hook_id) = (slot.clone(), state.clone(), id.clone());
            AFTER_DECIDE.lock().unwrap().push((
                id.clone(),
                Box::new(move || {
                    let (done_tx, done_rx) = std::sync::mpsc::channel();
                    let caller = hook_state.clone();
                    let worker = std::thread::spawn(move || {
                        let d = caller
                            .tenants()
                            .default_tenant()
                            .pipeline
                            .decide_with(&chain, &call, &ctx, now);
                        // The hook may be gone by then.
                        let _ = done_tx.send(());
                        d
                    });
                    // Until the call waits for this record, or (were there no wait) is done.
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
                    while hook_state
                        .tenants()
                        .default_tenant()
                        .pipeline
                        .quarantine()
                        .waiting()
                        == 0
                        && done_rx.try_recv().is_err()
                    {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "the call never took {hook_id}"
                        );
                        std::thread::yield_now();
                    }
                    if record_fails {
                        hook_state
                            .unscoped_audit()
                            .fail_next_commit(attenuo_audit::CommitFault::AutoRolledBack, true);
                    }
                    *hook_slot.lock().unwrap() = Some(worker);
                }),
            ));
            let operator = Approver {
                subject: "urn:attenuo:admin".into(),
                method: ApprovalMethod::AdminToken,
            };
            let decided = decide(
                &state,
                state.tenants().default_tenant(),
                &id,
                true,
                operator,
                now,
            );
            assert_eq!(decided.is_err(), record_fails, "{:?}", decided.err());
            let worker = slot.lock().unwrap().take().expect("the hook ran");
            let d = worker.join().unwrap();
            if record_fails {
                assert!(!d.is_allow(), "{d:#?}");
                assert_eq!(d.reason, attenuo_core::REASON_APPROVAL_INVALID, "{d:#?}");
                assert!(
                    d.diagnostics.iter().any(|m| m.contains("was not recorded")),
                    "{d:#?}"
                );
            } else {
                assert!(d.is_allow(), "{d:#?}");
                // The grant's record comes right before the record of the call that used it.
                let used = state
                    .unscoped_audit()
                    .entry_by_record_id(&d.decision_id.to_string())
                    .unwrap()
                    .unwrap();
                let before = state
                    .unscoped_audit()
                    .entry_at(used.seq - 1)
                    .unwrap()
                    .unwrap();
                assert_eq!(before.record.kind, attenuo_core::RecordKind::ApprovalGrant);
            }
        }
    }

    /// The route stops between the grant and its record (a panic here; an early return
    /// drops the guard the same way) while a call that took the approval waits: the call is
    /// refused, since the grant has no record, and the hold is counted and shown on
    /// `/readyz` like a failed undo.
    #[test]
    fn a_grant_dropped_before_its_record_lets_no_waiting_call_through() {
        type Slot =
            Arc<std::sync::Mutex<Option<std::thread::JoinHandle<crate::authz::PipelineDecision>>>>;
        let (_dir, state, chain, call) = gated();
        let ctx = attenuo_proxy::CallContext {
            token_presented: true,
            ..Default::default()
        };
        let now = state.now();
        let id = state
            .tenants()
            .default_tenant()
            .pipeline
            .decide_with(&chain, &call, &ctx, now)
            .approval
            .expect("an approval is opened")
            .approval_id
            .to_string();
        let slot: Slot = Arc::default();
        let (hook_slot, hook_state, hook_id) = (slot.clone(), state.clone(), id.clone());
        AFTER_DECIDE.lock().unwrap().push((
            id.clone(),
            Box::new(move || {
                let (done_tx, done_rx) = std::sync::mpsc::channel();
                let caller = hook_state.clone();
                let worker = std::thread::spawn(move || {
                    let d = caller
                        .tenants()
                        .default_tenant()
                        .pipeline
                        .decide_with(&chain, &call, &ctx, now);
                    let _ = done_tx.send(());
                    d
                });
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
                while hook_state
                    .tenants()
                    .default_tenant()
                    .pipeline
                    .quarantine()
                    .waiting()
                    == 0
                    && done_rx.try_recv().is_err()
                {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "the call never took {hook_id}"
                    );
                    std::thread::yield_now();
                }
                *hook_slot.lock().unwrap() = Some(worker);
                panic!("stopped between the grant and its record");
            }),
        ));
        let operator = Approver {
            subject: "urn:attenuo:admin".into(),
            method: ApprovalMethod::AdminToken,
        };
        let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            decide(
                &state,
                state.tenants().default_tenant(),
                &id,
                true,
                operator,
                now,
            )
        }));
        assert!(stopped.is_err());
        let d = slot
            .lock()
            .unwrap()
            .take()
            .expect("the hook ran")
            .join()
            .unwrap();
        assert!(!d.is_allow(), "{d:#?}");
        assert_eq!(d.reason, attenuo_core::REASON_APPROVAL_INVALID, "{d:#?}");
        assert!(state
            .tenants()
            .default_tenant()
            .pipeline
            .quarantine()
            .approval_held(&id, now));
        // Seen like a failed undo: counted, and on `/readyz`.
        let metrics = state.metrics.render();
        assert!(
            metrics.contains("attenuo_undo_failed_total{kind=\"approval_decision\"} 1\n"),
            "{metrics}"
        );
        assert!(state
            .tenants()
            .default_tenant()
            .pipeline
            .quarantine()
            .undo_failed(now));
    }

    /// A finished approval (consumed, declined, or expired) looks nothing up, so a page of
    /// them costs no store reads; a live one reads the two live states of its call once each.
    #[test]
    fn only_a_live_approval_looks_for_twins() {
        let now = OffsetDateTime::UNIX_EPOCH + time::Duration::days(20_000);
        let lookups = Cell::new(0);
        let twin = approval("b", ApprovalState::Pending, Some("k"));
        let lookup = |st: ApprovalState| {
            lookups.set(lookups.get() + 1);
            Ok(if st == ApprovalState::Pending {
                vec![twin.clone()]
            } else {
                Vec::new()
            })
        };
        for state in [ApprovalState::Consumed, ApprovalState::Declined] {
            let a = approval("a", state, None);
            assert!(same_call_waiting(&a, now, lookup).unwrap().is_empty());
        }
        let expired = approval("a", ApprovalState::Pending, None);
        let late = now + time::Duration::seconds(121);
        assert!(same_call_waiting(&expired, late, lookup)
            .unwrap()
            .is_empty());
        assert_eq!(lookups.get(), 0, "no lookup for a finished row");

        let live = approval("a", ApprovalState::Granted, None);
        assert_eq!(same_call_waiting(&live, now, lookup).unwrap(), ["b"]);
        assert_eq!(lookups.get(), 2);
        // The same binding is not a twin.
        let same = approval("a", ApprovalState::Pending, Some("k"));
        assert!(same_call_waiting(&same, now, lookup).unwrap().is_empty());
    }
}

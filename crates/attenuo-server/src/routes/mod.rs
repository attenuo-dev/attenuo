//! HTTP handlers, one module per concern.

pub mod admin;
pub mod approvals;
pub mod authzen;
pub mod dev_root;
pub mod encryption_keys;
pub mod extract;
pub mod keys;
pub(crate) mod opened_export;
pub mod ops;
pub mod page;
pub mod platform_chain;
pub mod policies;
pub mod renew;
pub mod retention;
pub mod rewrap;
pub(crate) mod shown_entry;
pub mod tls_reload;
pub mod token;
pub mod wellknown;

use attenuo_audit::{AuditLog, HopLimit, LeaseRegistry};
use attenuo_core::{Decision, DecisionRecord, DelegationChain, LeaseId, RecordKind, ToolCall};
use axum::body::Bytes;
use axum::http::{header, HeaderMap, HeaderValue};
use serde::de::DeserializeOwned;
use serde_json::Value;
use time::OffsetDateTime;

use crate::cert_binding::Binding;
use crate::error::{ApiError, REASON_INVALID_TOKEN};
use crate::metrics::TokenKind;
use crate::operators::AdminIdentity;
use crate::state::AppState;
use crate::tenant::TenantState;

/// Logical server name used in audit records for events the server itself performs.
pub const AUDIT_SERVER: &str = "attenuo";
/// Audit `reason` for a successful token issuance (root mint or exchange).
pub const REASON_TOKEN_ISSUED: &str = "token_issued";
/// Audit `reason` for a successful lease renewal.
pub const REASON_LEASE_RENEWED: &str = "lease_renewed";

/// The token from `Authorization: Bearer <token>` (or `DPoP <token>`, RFC 9449 §7.1),
/// `Ok(None)` when the header is absent, or an error when it is present but neither. The
/// parsing is [`attenuo_core::authorization::token_of`], shared with the proxy.
pub(crate) fn bearer_of(headers: &HeaderMap) -> Result<Option<&str>, ApiError> {
    let Some(raw) = headers.get(header::AUTHORIZATION) else {
        return Ok(None);
    };
    let raw = raw.to_str().map_err(|_| {
        ApiError::unauthorized(REASON_INVALID_TOKEN, "authorization header is not ASCII")
    })?;
    attenuo_core::authorization::token_of(raw)
        .map(Some)
        .ok_or_else(|| {
            ApiError::unauthorized(
                REASON_INVALID_TOKEN,
                "expected `Authorization: Bearer <token>`",
            )
        })
}

/// Parse a JSON body with a JSON error on failure (axum's own rejection is plain text).
pub(crate) fn parse_json<T: DeserializeOwned>(body: &Bytes) -> Result<T, ApiError> {
    serde_json::from_slice(body)
        .map_err(|e| ApiError::bad_request("invalid_request", e.to_string()))
}

/// Mark a response as not cacheable (token responses, per RFC 6749 §5.1).
pub(crate) fn no_store(headers: &mut HeaderMap) {
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
}

/// The answer to a token exchange whose subject token's chain cannot delegate (`reason` is
/// one of the lease reasons of [`Pipeline::check_leases`](crate::authz::Pipeline::check_leases),
/// `detail` what it found): 400 `invalid_grant` with `reason` as its code.
pub(crate) fn cannot_delegate(reason: &'static str, detail: &[String]) -> ApiError {
    ApiError::bad_request(
        "invalid_grant",
        format!(
            "subject token cannot delegate: {reason} ({})",
            detail.join("; ")
        ),
    )
    .with_code(reason)
}

/// Why [`register_issued`] failed.
pub(crate) enum IssueError {
    /// The new lease's parent, or a lease above it, was revoked after the caller's chain
    /// check: [`cannot_delegate`]'s answer for a revoked chain, which a token exchange records
    /// as a refusal like the chain check's.
    AncestorRevoked(ApiError),
    /// The tenant already holds as many live leases as its quota (`429
    /// tenant_quota_exceeded`): the caller's doing, which a token exchange records as a
    /// refusal (`tenant_quota_exceeded`), and nothing was written.
    QuotaExceeded(ApiError),
    /// Anything else, a server fault.
    Other(ApiError),
}

impl IssueError {
    /// The answer of a lease registered with no parent: a root has no ancestor to be
    /// revoked, so [`IssueError::AncestorRevoked`] cannot happen there, and is a server fault
    /// if it ever does.
    pub(crate) fn of_root(self) -> ApiError {
        match self {
            IssueError::AncestorRevoked(_) => {
                ApiError::internal("a root lease was refused for a revoked ancestor")
            }
            IssueError::QuotaExceeded(e) | IssueError::Other(e) => e,
        }
    }
}

impl From<ApiError> for IssueError {
    fn from(e: ApiError) -> Self {
        IssueError::Other(e)
    }
}

impl From<attenuo_audit::AuditError> for IssueError {
    fn from(e: attenuo_audit::AuditError) -> Self {
        IssueError::Other(ApiError::of_token_request(e))
    }
}

/// Register the lease of a token this server just minted, with everything recorded with it,
/// in one store transaction (`LeaseRegistry::register_issued`). `verifier` is that of the keys
/// the token was signed with (the request's snapshot, [`TenantState::keys`]), so a key reload
/// meanwhile cannot make it fail. Every mint path (token exchange, dev root, IdP intake) comes
/// through here.
///
/// The writes go through `unit`, which the caller commits with the issuance record
/// ([`commit_issuance`]): on Postgres the lease, everything recorded with it, its hop limits
/// and the record commit together (plan PR 7b-2c).
///
/// The lease expiry is [`TenantState::initial_lease_expiry`]. What goes with the lease: the
/// binding, the digest of the chain exactly as the signed token carries it
/// (`LeaseRegistry::bind`), so an AuthZEN body chain can later be matched against what was
/// issued (SR-08); the token's resources (`LeaseRegistry::record_resources`), so such a chain
/// is held to them (ADR-0032); the token's `cnf` thumbprint (`LeaseRegistry::record_cnf`), so
/// such a chain cannot open an approval for a bound hop (ADR-0033); and the chain's
/// originating user (`LeaseRegistry::record_originating_user`), so `POST /admin/leases/revoke`
/// with `{"user": ...}` finds the lease and the admin lease tree finds the run's per-user
/// windows. Written together, a revocation by user either commits first (and this lease is a
/// grant made after it) or finds the lease and revokes it: it cannot land between the lease
/// and its subject and miss a token that is then handed out.
#[allow(clippy::too_many_arguments)]
pub(crate) fn register_issued(
    tenant: &TenantState,
    unit: &dyn attenuo_audit::ChangeUnit,
    verifier: &attenuo_token::Verifier,
    token: &str,
    lease: &LeaseId,
    parent: Option<&LeaseId>,
    token_exp: OffsetDateTime,
    now: OffsetDateTime,
) -> Result<(), IssueError> {
    let verified = verifier
        .verify_ignoring_resources(token, now)
        .map_err(|e| ApiError::internal(format!("cannot re-verify an issued token: {e}")))?;
    let chain = verified.chain;
    let issued = attenuo_audit::IssuedLease::new(
        lease.clone(),
        parent.cloned(),
        tenant.initial_lease_expiry(now, token_exp),
        chain.digest(),
        chain.originating_user.issuer.clone(),
        chain.originating_user.subject.clone(),
    )
    .with_resources(verified.claims.resources.clone())
    .with_cnf(verified.claims.cnf.clone())
    // The `now` the tenant's live leases are counted at against its quota.
    .with_issued_at(now);
    // The store refuses a parent revoked since the caller's chain check (or any lease above
    // it): the same answer as that check gives, so the race changes nothing a client sees.
    unit.register_issued(&issued).map_err(|e| match e {
        attenuo_audit::AuditError::LeaseRevoked(id) => {
            IssueError::AncestorRevoked(cannot_delegate(
                crate::authz::REASON_LEASE_REVOKED,
                &[format!("revoked leases: {id}")],
            ))
        }
        e @ attenuo_audit::AuditError::TenantQuotaExceeded { .. } => {
            IssueError::QuotaExceeded(e.into())
        }
        e => e.into(),
    })?;
    // Run limits (ADR-0010): keep the hop's limits as issued (after clamping), for the admin
    // console. Display only, so a failure is logged and the issuance stands (in the unit,
    // a failed write leaves the others as they were).
    if let Some(hop) = chain.hops.last() {
        let limited: Vec<HopLimit> = hop
            .capabilities
            .iter()
            .enumerate()
            .filter(|(_, c)| !c.limits.is_empty())
            .map(|(cap, c)| HopLimit {
                cap,
                server: c.server.clone(),
                tool: c.tool.clone(),
                limits: c.limits.clone(),
            })
            .collect();
        if !limited.is_empty() {
            if let Err(e) = unit.record_hop_limits(lease, &limited) {
                tracing::warn!(error = %e, lease = %lease.0, "could not keep the hop's limits for the console");
            }
        }
    }
    Ok(())
}

/// Revoke the lease of a token whose issuance record could not be written: the token is
/// dropped unanswered, and its lease must not stay live without a record. The revocation is
/// tried a few times ([`retry_undo`](crate::authz::quarantine::retry_undo)). If it still
/// fails, the lease is refused in memory as `lease_revoked` until `token_exp` (the server
/// holds the only copy of the token, and drops it; the hold covers a chain built from the
/// record, which may be in the log), and the failure is logged and counted
/// (`undo_failed_total{kind="lease_issue"}`). An unknown lease needs no revocation.
pub(crate) fn undo_issuance(
    state: &AppState,
    tenant: &TenantState,
    lease: &LeaseId,
    token_exp: OffsetDateTime,
    now: OffsetDateTime,
) {
    let undone = crate::authz::quarantine::retry_undo(|| {
        match tenant.stores.leases.revoke(lease, "audit_error", now) {
            Ok(_) | Err(attenuo_audit::AuditError::UnknownLease(_)) => Ok(()),
            Err(e) => Err(e),
        }
    });
    if let Err((e, tries)) = undone {
        tenant
            .pipeline
            .quarantine()
            .hold_unrevoked(lease, token_exp, now);
        state
            .metrics
            .undo_failed(crate::authz::quarantine::UndoKind::LeaseIssue);
        tracing::error!(
            lease = %lease.0,
            error = %e,
            tries,
            expires_at = %token_exp,
            "could not revoke the lease of an issuance that was not recorded; it is refused in \
             memory until it expires or the server restarts: revoke it with \
             POST /admin/leases/revoke once the lease store accepts writes"
        );
    }
}

/// Prefix of subjects reserved for the server's own audit records. No user can have one:
/// IdP intake and the dev root mint refuse a subject that starts with it (SR-34).
pub const RESERVED_SUBJECT_PREFIX: &str = "urn:attenuo:";
/// `originating_subject` of audit records for actions taken with `[admin] token`, and the
/// prefix of the subjects of named operators (`urn:attenuo:admin:<name>`,
/// [`crate::operators::AdminIdentity::subject`]). It starts with [`RESERVED_SUBJECT_PREFIX`],
/// so no IdP user can produce records that look like admin actions (SR-34).
pub const ADMIN_SUBJECT: &str = "urn:attenuo:admin";
/// Audit `reason` of a successful admin action.
pub const REASON_ADMIN_ACTION: &str = "admin_action";
/// Audit `reason` of an admin action that did a part of its work, which stands, and then failed:
/// the operator was told to send the call again.
pub const REASON_ADMIN_ACTION_UNFINISHED: &str = "admin_action_unfinished";

/// A user subject the store cannot record (ADR-0037, the PR 6 note on U+0000): on Postgres
/// the triggers turn a record into text, which cannot hold the character U+0000, so a
/// request whose record would name such a subject is refused before its record is built
/// (`400 invalid_grant`, code `invalid_subject`) instead of failing at its append. SQLite
/// stores the character, so nothing is refused there (`records_refuse_nul` false).
///
/// # Errors
///
/// The refusal above.
pub(crate) fn check_subject_text(
    records_refuse_nul: bool,
    subject: &str,
) -> Result<(), crate::error::ApiError> {
    if records_refuse_nul && subject.contains('\0') {
        return Err(crate::error::ApiError::bad_request(
            "invalid_grant",
            "the subject holds the character U+0000, which the audit log cannot record",
        )
        .with_code(crate::error::INVALID_SUBJECT));
    }
    Ok(())
}

/// Does `id` hold a control character (U+0000 to U+001F, U+007F to U+009F)? No agent id
/// may: an agent id goes into tokens and into the `agents` of records, and a record with
/// U+0000 is one the Postgres store cannot write (finding E2).
pub(crate) fn has_control_character(id: &str) -> bool {
    id.chars().any(char::is_control)
}

/// Refuse a requested `may_act` that names an agent id with a control character, as
/// `400 invalid_request` with code `may_act_control_character`. Such an id can never act (an
/// exchange refuses it as `actor`), so a token that names it is refused where it is minted.
///
/// # Errors
///
/// The refusal above.
pub(crate) fn check_may_act_text(
    may_act: Option<&attenuo_token::MayAct>,
) -> Result<(), crate::error::ApiError> {
    if may_act.is_some_and(|m| m.sub.iter().any(|id| has_control_character(id))) {
        return Err(crate::error::ApiError::bad_request(
            "invalid_request",
            "a `may_act` entry holds a control character; an agent id may not",
        )
        .with_description("may_act_control_character"));
    }
    Ok(())
}

/// Is `subject` reserved for the server's own records ([`RESERVED_SUBJECT_PREFIX`])?
pub fn is_reserved_subject(subject: &str) -> bool {
    subject
        .get(..RESERVED_SUBJECT_PREFIX.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(RESERVED_SUBJECT_PREFIX))
}

/// The tools whose records are the platform's and the platform's alone (the tenancy design,
/// section 1.1 and rule 3 of section 3.11): with the store enabled for tenancy they go to the
/// platform chain ([`audit_platform`], [`crate::cluster_status::record_reload`] with
/// [`RecordChain::Platform`]), never to a tenant's chain, the default's included. With tenancy
/// off they stay in the default chain, as before. `platform.access` is not among them: its
/// tenant's record goes to the tenant's chain and its second record to the platform chain
/// (`crate::tenancy::access`).
pub(crate) const PLATFORM_TOOLS: [&str; 19] = [
    "admin.operators.reload",
    "admin.tls.reload",
    "admin.tenants.reload",
    "admin.guard.reload",
    attenuo_audit::PROMOTE_TOOL,
    "admin.console.login",
    "admin.console.logout",
    "admin.console.step_up",
    "admin.console.sessions.revoke",
    "admin.platform.keys.reload",
    crate::restored::RESTORE_TOOL,
    crate::join_settings::SESSIONS_RESET_TOOL,
    crate::scim::accounts::CREATE_TOOL,
    crate::scim::accounts::ACTIVATE_TOOL,
    crate::scim::accounts::DEACTIVATE_TOOL,
    crate::scim::accounts::DELETE_TOOL,
    crate::scim::group_calls::CREATE_TOOL,
    crate::scim::group_calls::CHANGE_TOOL,
    crate::scim::group_calls::DELETE_TOOL,
];

/// Whether `tool` is one of [`PLATFORM_TOOLS`].
pub(crate) fn is_platform_tool(tool: &str) -> bool {
    PLATFORM_TOOLS.contains(&tool)
}

/// Which chain a record of the platform's writers goes to (the tenancy design, section 3.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecordChain {
    /// The default tenant's chain: its keys, policies and agents reloads.
    Default,
    /// The platform's: the platform chain once the store is enabled for tenancy, the default
    /// chain with tenancy off ([`platform_audit`]).
    Platform,
}

/// The handle the platform's records go to (the tenancy design, section 3.5, "One choice
/// point"): the platform chain once the store is enabled for tenancy; with tenancy off the
/// default tenant's chain, so every byte of every record is as before.
///
/// # Errors
///
/// `500 server_error` while the store's rules run with tenancy on and the store is not yet
/// enabled (the step that finishes turning tenancy on has not run on this node): a platform
/// record then has nowhere to go, and is never written to the default chain.
pub(crate) fn platform_audit(
    state: &AppState,
) -> Result<std::sync::Arc<attenuo_audit::TenantScoped<dyn attenuo_audit::AuditStore>>, ApiError> {
    state.platform_record_chain().ok_or_else(|| {
        ApiError::internal(
            "a platform record before the store is enabled for tenancy on this node: the \
             platform chain is not ready, and the record is not written to a tenant's chain",
        )
    })
}

/// Refuse a record of one of [`PLATFORM_TOOLS`] appended through a chain other than the
/// platform's while the store is enabled for tenancy, or pending on a node that runs its rules
/// with tenancy on (rule 3 of the tenancy design, section 3.11): a writer that names a
/// tenant's handle for a platform record is a fault, never written.
pub(crate) fn refuse_platform_tool_elsewhere(
    state: &AppState,
    audit: &attenuo_audit::TenantScoped<dyn attenuo_audit::AuditStore>,
    tool: &str,
) -> Result<(), ApiError> {
    refuse_platform_tool_in_unit(state, Some(audit.tenant()), tool)
}

/// [`refuse_platform_tool_elsewhere`] for a record of a change unit in the chain `chain`
/// (`None`: the default chain), as a takeover's promotion and a leader's reload write them.
pub(crate) fn refuse_platform_tool_in_unit(
    state: &AppState,
    chain: Option<&attenuo_core::TenantId>,
    tool: &str,
) -> Result<(), ApiError> {
    if is_platform_tool(tool)
        && !chain.is_some_and(attenuo_core::TenantId::is_platform)
        && (state.platform_chain().is_enabled() || state.platform_records_required())
    {
        let chain = chain.map_or("default", attenuo_core::TenantId::as_str);
        tracing::error!(
            tool,
            chain = %chain,
            "a platform record was sent to a tenant's chain: refused"
        );
        return Err(ApiError::internal(format!(
            "the record of {tool} is the platform's: it is written to the platform chain only"
        )));
    }
    Ok(())
}

/// Record an action taken by an admin credential (lease revocation, policy reload, dev root
/// mint) in the audit log (SR-15).
///
/// There is no delegation chain behind an admin request, so the record names
/// `originating_subject` = the operator's subject ([`AdminIdentity::subject`]:
/// `urn:attenuo:admin` for `[admin] token`, `urn:attenuo:admin:<name>` for a named operator),
/// no agents, depth 0 and
/// the chain digest of nothing (`sha256` of JSON `null`). `leases` holds the leases the action
/// touched, `server` is `attenuo` and `tool` is `admin.<action>`; the arguments are stored as
/// a digest as usual. The record goes to the chain of `tenant`; a platform record goes through
/// [`audit_platform`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn audit_admin(
    state: &AppState,
    tenant: &TenantState,
    actor: &AdminIdentity,
    tool: &str,
    decision: Decision,
    reason: &str,
    leases: Vec<LeaseId>,
    arguments: Value,
    now: OffsetDateTime,
) -> Result<uuid::Uuid, ApiError> {
    audit_admin_in(
        state,
        &tenant.stores.audit,
        actor,
        tool,
        decision,
        reason,
        leases,
        arguments,
        now,
    )
}

/// [`audit_admin`] for a record of the platform's (one of [`PLATFORM_TOOLS`]): to the chain
/// [`platform_audit`] names.
///
/// # Errors
///
/// As [`platform_audit`] and [`audit_admin`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn audit_platform(
    state: &AppState,
    actor: &AdminIdentity,
    tool: &str,
    decision: Decision,
    reason: &str,
    leases: Vec<LeaseId>,
    arguments: Value,
    now: OffsetDateTime,
) -> Result<uuid::Uuid, ApiError> {
    let audit = platform_audit(state)?;
    audit_admin_in(
        state, &audit, actor, tool, decision, reason, leases, arguments, now,
    )
}

/// [`audit_admin`] for an action that cannot be taken back once it is answered (a key bundle):
/// on `Ok` the record is on disk, whatever `[audit] durability` says
/// ([`attenuo_audit::AuditSink::append_synced`]). What else can lose a commit the store has
/// confirmed, a failover of Postgres with `replication = "async_accepted"`, can lose this one.
/// Only for work of a request: a takeover's record is held back and not yet written on `Ok`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn audit_admin_synced(
    state: &AppState,
    tenant: &TenantState,
    actor: &AdminIdentity,
    tool: &str,
    decision: Decision,
    reason: &str,
    leases: Vec<LeaseId>,
    arguments: Value,
    now: OffsetDateTime,
) -> Result<uuid::Uuid, ApiError> {
    append_admin(
        state,
        &tenant.stores.audit,
        actor,
        tool,
        decision,
        reason,
        leases,
        arguments,
        now,
        Commit::Synced,
    )
}

/// [`audit_admin`] through the chain handle `audit`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn audit_admin_in(
    state: &AppState,
    audit: &attenuo_audit::TenantScoped<dyn attenuo_audit::AuditStore>,
    actor: &AdminIdentity,
    tool: &str,
    decision: Decision,
    reason: &str,
    leases: Vec<LeaseId>,
    arguments: Value,
    now: OffsetDateTime,
) -> Result<uuid::Uuid, ApiError> {
    append_admin(
        state,
        audit,
        actor,
        tool,
        decision,
        reason,
        leases,
        arguments,
        now,
        Commit::AsSet,
    )
}

/// How the commit of an admin record is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Commit {
    /// As `[audit] durability` says, like the record of any decision.
    AsSet,
    /// Synced to disk before the call returns, always.
    Synced,
}

/// The one way of an admin record to the chain handle `audit`.
#[allow(clippy::too_many_arguments)]
fn append_admin(
    state: &AppState,
    audit: &attenuo_audit::TenantScoped<dyn attenuo_audit::AuditStore>,
    actor: &AdminIdentity,
    tool: &str,
    decision: Decision,
    reason: &str,
    leases: Vec<LeaseId>,
    arguments: Value,
    now: OffsetDateTime,
    commit: Commit,
) -> Result<uuid::Uuid, ApiError> {
    refuse_platform_tool_elsewhere(state, audit, tool)?;
    let record = admin_record(
        actor,
        tool,
        decision,
        reason,
        leases,
        arguments.clone(),
        now,
    );
    let id = record.id;
    // A takeover's record waits for its promotion record (`crate::cluster_status::hold`).
    let Some(record) = crate::cluster_status::hold(
        state,
        record,
        crate::cluster_status::Held::Strict { arguments },
    ) else {
        return Ok(id);
    };
    state.metrics.time_audit_append(|| match commit {
        Commit::AsSet => attenuo_audit::AuditSink::append(audit, record),
        Commit::Synced => attenuo_audit::AuditSink::append_synced(audit, record),
    })?;
    Ok(id)
}

/// Whether [`audit_taken_action`] may use the audit log's checkpoint slack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Slack {
    /// A defensive or recovery action that changed something: a lease revocation that
    /// revoked a lease, a keys reload that changed a key, an operators or agents reload that
    /// only removes or narrows entries, a call of the console's identity provider that took
    /// access away from a person who could sign in or had a session.
    Use,
    /// Anything else: a revocation or keys reload that changed nothing, a block of a person who
    /// was blocked already, a budget refund. Its
    /// record is appended as any other; when that fails it goes unaudited as below.
    No,
}

/// Append the record of an operator's action that has taken effect, and that must not be
/// undone because its record cannot be written: a lease revocation (undoing it would be the
/// unsafe direction), a keys reload (how the signer is fixed), an operators or agents reload
/// that only removes or narrows entries (how a leaked credential is taken away), and a
/// budget refund (two stores, see ADR-0035). The record is allowed, with `reason`:
/// [`REASON_ADMIN_ACTION`], [`REASON_ADMIN_ACTION_UNFINISHED`], or
/// [`attenuo_audit::ACCOUNT_REFUSED_CALL`] for a call of the console's identity provider that was
/// refused and ended access all the same. With
/// [`Slack::Use`] it uses the audit log's checkpoint slack
/// ([`attenuo_audit::AuditLog::append_with_slack`]): while the log is at its bound of
/// unsigned entries and the external signer cannot sign, up to `min(64, checkpoint_every)`
/// such records are written anyway. Only those actions, and only when they changed something, use
/// it, and so do the calls of the console's identity provider that took access away from a person
/// who had it ([`crate::scim::accounts`]). Nothing an agent or an unauthenticated caller can cause
/// does, but for the records of an encrypted tenant's keys, which the store appends itself.
///
/// Returns the record's id, or `None` when it could not be written even so: the slack is used
/// up, or the log fails. The action stands then; the record it would have had, with its
/// arguments and the operator, is logged at error level, and
/// `admin_actions_unaudited_total{tool}` counts it.
#[allow(clippy::too_many_arguments)]
pub(crate) fn audit_taken_action(
    state: &AppState,
    tenant: &attenuo_audit::TenantScoped<dyn attenuo_audit::AuditStore>,
    actor: &AdminIdentity,
    tool: &'static str,
    reason: &'static str,
    leases: Vec<LeaseId>,
    arguments: Value,
    now: OffsetDateTime,
    slack: Slack,
) -> Option<uuid::Uuid> {
    let record = admin_record(
        actor,
        tool,
        Decision::Allow,
        reason,
        leases,
        arguments.clone(),
        now,
    );
    let id = record.id;
    // A takeover's record waits for its promotion record (`crate::cluster_status::hold`).
    let Some(record) = crate::cluster_status::hold(
        state,
        record,
        crate::cluster_status::Held::Taken {
            slack,
            actor: actor.clone(),
            tool,
            arguments: arguments.clone(),
        },
    ) else {
        return Some(id);
    };
    append_taken(state, tenant, actor, tool, &arguments, record, slack)
}

/// The append of [`audit_taken_action`]: `record` with the slack `slack` allows, through the
/// chain handle `audit`, logged and counted when it cannot be written.
pub(crate) fn append_taken(
    state: &AppState,
    audit: &attenuo_audit::TenantScoped<dyn attenuo_audit::AuditStore>,
    actor: &AdminIdentity,
    tool: &'static str,
    arguments: &Value,
    record: DecisionRecord,
    slack: Slack,
) -> Option<uuid::Uuid> {
    let id = record.id;
    let logged = serde_json::to_string(&record).unwrap_or_default();
    if let Err(e) = refuse_platform_tool_elsewhere(state, audit, tool) {
        let refused = attenuo_audit::AuditError::Storage(e.detail.clone());
        log_unaudited(&state.metrics, actor, tool, arguments, &logged, &refused);
        return None;
    }
    let appended = state.metrics.time_audit_append(|| match slack {
        Slack::Use => audit.append_with_slack(record),
        Slack::No => attenuo_audit::AuditSink::append(audit, record),
    });
    match appended {
        Ok(_) => Some(id),
        Err(e) => {
            log_unaudited(&state.metrics, actor, tool, arguments, &logged, &e);
            None
        }
    }
}

/// An operator's action that took effect without its audit record (`logged`, the record as
/// JSON): logged at error level with the record, and counted in
/// `admin_actions_unaudited_total{tool}`.
pub(crate) fn log_unaudited(
    metrics: &crate::metrics::Metrics,
    actor: &AdminIdentity,
    tool: &str,
    arguments: &Value,
    logged: &str,
    e: &attenuo_audit::AuditError,
) {
    metrics.admin_action_unaudited(tool);
    // The words the log said before the record was added to the line.
    let what = match tool {
        "admin.lease.revoke" => "admin revoke",
        "admin.keys.reload" => "keys reload",
        "admin.keys.withdraw" => "withdrawal of the delegated token keys",
        "admin.budget.refund" => "budget refund",
        crate::connect::deletion::TOOL => "delete of a user's connections",
        "admin.operators.reload" => "operators reload",
        "admin.agents.reload" => "agents reload",
        crate::scim::accounts::DEACTIVATE_TOOL => "deactivate of a console account",
        crate::scim::accounts::DELETE_TOOL => "delete of a console account",
        crate::scim::group_calls::CREATE_TOOL => "create of a group of console accounts",
        crate::scim::group_calls::CHANGE_TOOL => "change of a group of console accounts",
        crate::scim::group_calls::DELETE_TOOL => "delete of a group of console accounts",
        other => other,
    };
    tracing::error!(
        error = %e,
        // The record may be in the log after all (ADR-0037 section 10).
        may_be_in_log = e.may_be_in_log(),
        tool,
        operator = %actor.name,
        operator_subject = %actor.subject(),
        arguments = %arguments,
        record = %logged,
        "{what} was not audited: it took effect without its audit record, and the \
         record it would have had is in this line"
    );
}

/// What a revocation changed, for its record: the leases the record names, its arguments,
/// and how many leases it revoked.
pub(crate) type RevocationShown<'a, T> = &'a dyn Fn(&T) -> (Vec<LeaseId>, Value, u64);

/// What a revocation answers: how many leases it revoked, for one lease and its descendants, or
/// which, for a selector.
pub(crate) trait Revoked: Sized {
    /// The answer of a revocation of `leases`.
    fn of(leases: Vec<LeaseId>) -> Self;

    /// This answer and that of `later`, the same revocation made again, as one.
    fn joined(self, later: Self) -> Self;

    /// The leases it names as revoked: none for a count.
    fn leases(&self) -> Vec<LeaseId>;
}

impl Revoked for u64 {
    fn of(leases: Vec<LeaseId>) -> Self {
        leases.len() as u64
    }

    fn joined(self, _: Self) -> Self {
        self
    }

    fn leases(&self) -> Vec<LeaseId> {
        Vec::new()
    }
}

impl Revoked for attenuo_audit::SelectorRevocation {
    fn of(leases: Vec<LeaseId>) -> Self {
        Self {
            matched: leases.clone(),
            revoked: leases,
        }
    }

    fn joined(self, later: Self) -> Self {
        attenuo_audit::SelectorRevocation::joined(self, later)
    }

    fn leases(&self) -> Vec<LeaseId> {
        self.revoked.clone()
    }
}

/// The revocation made again with its record pending, given the record it writes.
pub(crate) type RevokeAgain<'a, T> =
    &'a dyn Fn(
        &dyn attenuo_audit::PendingRecords,
        &dyn Fn(&T) -> DecisionRecord,
    ) -> Result<attenuo_audit::Recorded<T>, attenuo_audit::AuditError>;

/// Commit the unit of an operator's revocation (`unit`, whose revocation answered `value`)
/// with its record (tool `admin.lease.revoke`), and answer what the revocation did and the
/// record's id. A revocation always applies; only its record may be missing:
///
/// - on SQLite the revocation is in the store once the unit's write succeeded, and a record
///   that cannot be written is logged and counted ([`log_unaudited`]), as before units;
/// - on Postgres a unit that did not commit wrote nothing (or, when its outcome is unknown,
///   maybe all of it), so the revocation is made again with its record pending (`again`,
///   [`attenuo_audit::PendingRecords`]): never refused at the log's bound, it is chained
///   once the log takes it, and the answer names it. So it is after a unit that committed a
///   revocation by user and then found a lease of that user under a newer index key
///   (ADR-0040 section 6): the two answers are put together ([`Revoked::joined`]). Should that
///   fail too, the revocation is made alone (`plain`) and its record logged as unaudited, as
///   before units; what the unit revoked, or may have, and what the second try committed before
///   it failed are joined into that answer too. A failure of that is the route's error,
///   [`attenuo_audit::AuditError::RevokedInPart`] when an earlier try revoked leases or may have.
///   It names the leases the unit and the second try are known to have revoked, which have
///   their record, and those of `plain`, which have none.
///
/// `pending` is the store's pending records, `None` on SQLite.
///
/// The record uses the checkpoint slack when the revocation revoked a lease ([`Slack`]).
///
/// The answer's third part says the record is pending: durable (in `audit_pending`, with the
/// revocation) but not in the chain yet. After a revocation made again with its record
/// pending, the route waits for the drain up to the append timeout
/// ([`AppState::append_timeout`]); a record still pending then (or whose wait failed) is
/// answered `"audit_pending": true`, with the `audit_id` it will have in the chain
/// (ADR-0037 section 5).
#[allow(clippy::too_many_arguments)]
pub(crate) fn record_revocation<T: Revoked>(
    state: &AppState,
    pending: Option<&dyn attenuo_audit::PendingRecords>,
    actor: &AdminIdentity,
    unit: Box<dyn attenuo_audit::ChangeUnit + '_>,
    value: T,
    shown: RevocationShown<'_, T>,
    again: RevokeAgain<'_, T>,
    plain: &dyn Fn() -> Result<T, attenuo_audit::AuditError>,
    now: OffsetDateTime,
) -> Result<(T, Option<uuid::Uuid>, bool), attenuo_audit::AuditError> {
    const TOOL: &str = "admin.lease.revoke";
    let record_of = |v: &T| {
        let (leases, arguments, _) = shown(v);
        admin_record(
            actor,
            TOOL,
            Decision::Allow,
            REASON_ADMIN_ACTION,
            leases,
            arguments,
            now,
        )
    };
    let (_, arguments, revoked) = shown(&value);
    let record = record_of(&value);
    let id = record.id;
    let logged = serde_json::to_string(&record).unwrap_or_default();
    let opts = attenuo_audit::ChainOptions {
        slack: revoked > 0,
        ..attenuo_audit::ChainOptions::default()
    };
    let Err(failed) = commit_recorded(state, unit, vec![record], opts) else {
        return Ok((value, Some(id), false));
    };
    let Some(pending) = pending else {
        // The revocation is in the store; its record is not.
        log_unaudited(
            &state.metrics,
            actor,
            TOOL,
            &arguments,
            &logged,
            &failed.error,
        );
        return Ok((value, None, false));
    };
    if failed.applied {
        tracing::warn!(
            error = %failed.error,
            may_be_in_log = failed.error.may_be_in_log(),
            "a revocation has to be made again, its record pending: the first one and its record \
             committed, or may have"
        );
    } else {
        tracing::warn!(
            error = %failed.error,
            may_be_in_log = failed.error.may_be_in_log(),
            "a revocation and its record did not commit; revoking again, its record pending"
        );
    }
    // A unit whose outcome is unknown, or that must be followed by another revocation, may have
    // revoked its leases already, and a later try does not name them: what the unit saw is in
    // the answer then.
    let with_first = |value: T, later: T| {
        if failed.applied {
            value.joined(later)
        } else {
            later
        }
    };
    match again(pending, &record_of) {
        Ok(r) => {
            let id = uuid::Uuid::parse_str(&r.record_id).ok();
            let chained = match pending.wait_recorded(&r.record_id, state.append_timeout) {
                Ok(entry) => entry.is_some(),
                Err(e) => {
                    tracing::warn!(error = %e, "could not wait for the pending revocation record");
                    false
                }
            };
            if !chained {
                tracing::warn!(
                    audit_id = %r.record_id,
                    "the revocation stands and its record is durable but not yet in the audit \
                     chain (audit_pending); it is chained once the log takes it"
                );
            }
            Ok((with_first(value, r.value), id, !chained))
        }
        Err(e) => {
            tracing::error!(error = %e, "the revocation with a pending record failed too");
            // Only a key's fault is sure to have changed nothing: another one can be that of a
            // commit which the store made and could not confirm.
            let may_have_revoked =
                failed.applied || !matches!(e, attenuo_audit::AuditError::Sealing { .. });
            // What the second try committed before it failed; a third does not name it.
            let (recorded, unrecorded) = match e {
                attenuo_audit::AuditError::RevokedInPart {
                    ref recorded,
                    ref unrecorded,
                    ..
                } => (recorded.clone(), unrecorded.clone()),
                _ => (Vec::new(), Vec::new()),
            };
            let later = match plain() {
                Ok(later) if recorded.is_empty() && unrecorded.is_empty() => later,
                Ok(later) => T::of([recorded, unrecorded].concat()).joined(later),
                Err(last) if may_have_revoked => {
                    // The unit's leases have its record, when it is sure to have committed.
                    let committed = failed.applied
                        && !matches!(
                            failed.error,
                            attenuo_audit::AuditError::OutcomeUnknown { found: false }
                        );
                    let mut all = Vec::new();
                    if committed {
                        all = value.leases();
                    } else if failed.applied {
                        tracing::error!(
                            record = %logged,
                            "a revocation failed after a first try whose commit could not be \
                             confirmed: that try and its record may stand"
                        );
                    }
                    all.extend(recorded);
                    return Err(last.after_a_revocation(all, unrecorded));
                }
                Err(last) => return Err(last),
            };
            let value = with_first(value, later);
            let (_, arguments, _) = shown(&value);
            let logged = serde_json::to_string(&record_of(&value)).unwrap_or_default();
            log_unaudited(&state.metrics, actor, TOOL, &arguments, &logged, &e);
            Ok((value, None, false))
        }
    }
}

/// The answer to an admin change that passed its checks but whose audit record could not be
/// written (`audit`, the error of [`audit_admin`]): the change is not applied. `code`
/// `admin_action_not_audited`, with `503 temporarily_unavailable` when the append's own
/// answer was a 503 (the log is at its bound of unsigned entries and the external signer
/// cannot sign) or the keys its records are sealed with cannot be used, and `500
/// server_error` otherwise; the cause is logged, not answered.
pub(crate) fn not_audited(tool: &str, audit: &ApiError) -> ApiError {
    tracing::error!(
        tool,
        code = audit.stable_code(),
        error = ?audit.detail,
        "admin change not applied: its audit record could not be written"
    );
    // The record may be in the log (ADR-0037 section 10): it then names a change that was not
    // applied, which the operator reconciles from the server log.
    unrecorded(
        audit,
        "the change passed its checks but its audit record could not be written, so it was \
         not applied; what was in force stays in force",
        "the change passed its checks but the audit store could not say whether its record \
         was written, so it was not applied; what was in force stays in force, and the log \
         may hold a record of the change (see the server log)",
    )
}

/// The answer `admin_action_not_audited` to an operator's call that is carried out only once its
/// record is written, when that failed (`audit`). `not_known` is its text when the store could
/// not say whether the record was written, `not_written` for any other cause.
pub(crate) fn unrecorded(
    audit: &ApiError,
    not_written: &'static str,
    not_known: &'static str,
) -> ApiError {
    use axum::http::StatusCode;
    // Keys that were withdrawn (410) are for the change what keys out of reach are: the record
    // cannot be sealed until they can be used again.
    let withdrawn = audit.stable_code() == "encryption_key_withdrawn";
    let (status, error) = if audit.status == StatusCode::SERVICE_UNAVAILABLE || withdrawn {
        (StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable")
    } else {
        (StatusCode::INTERNAL_SERVER_ERROR, "server_error")
    };
    let detail = if audit.stable_code() == "audit_outcome_unknown" {
        not_known
    } else {
        not_written
    };
    ApiError::new(status, error, detail).with_code("admin_action_not_audited")
}

/// The record [`audit_admin`] appends, built without appending it: the prune of the audit log
/// writes its record inside its own transaction (`POST /admin/audit/prune`).
pub(crate) fn admin_record(
    actor: &AdminIdentity,
    tool: &str,
    decision: Decision,
    reason: &str,
    leases: Vec<LeaseId>,
    arguments: Value,
    now: OffsetDateTime,
) -> DecisionRecord {
    let subject = actor.subject();
    admin_record_by(subject, tool, decision, reason, leases, arguments, now)
}

/// [`admin_record`] of the originating subject `subject`: for a change that no caller of the
/// admin API made, or for what a user did on the connect pages ([`crate::connect`]).
pub(crate) fn admin_record_by(
    subject: String,
    tool: &str,
    decision: Decision,
    reason: &str,
    leases: Vec<LeaseId>,
    arguments: Value,
    now: OffsetDateTime,
) -> DecisionRecord {
    let call = ToolCall::new(AUDIT_SERVER, tool, arguments);
    DecisionRecord {
        id: uuid::Uuid::new_v4(),
        at: now,
        kind: if tool == "admin.lease.revoke" {
            RecordKind::LeaseRevoke
        } else {
            RecordKind::Admin
        },
        chain_id: None,
        decision,
        reason: reason.to_string(),
        originating_subject: subject,
        agents: Vec::new(),
        chain_depth: 0,
        chain_digest: attenuo_core::digest::sha256_json(&Value::Null),
        leases,
        server: AUDIT_SERVER.to_string(),
        tool: call.tool.clone(),
        arguments_digest: call.arguments_digest(),
        session_id: None,
        policy_ids: Vec::new(),
        policy_source: None,
        dpop_bound: false,
        cert_bound: false,
        decision_id: None,
        result: None,
        labels: None,
        approval: None,
        budget: None,
        usage: None,
        search: None,
        id_jag_ceiling: None,
        upstream_credential: None,
        single_writer: None,
        tenant: None,
        tenancy: None,
        access: None,
        encryption: None,
    }
}

/// The record of a token issuance.
///
/// The audit log stores decision records only, so an issuance is written as an `allow` with
/// reason `token_issued`, server `attenuo` and tool `token.exchange` (or `token.root` for a
/// root token). The chain is the *new* chain, so the record names the new hop's agent and
/// lease; the arguments (actor, requested capabilities) are stored as a digest like any call.
/// `binding` records whether the new token is bound to a key (`dpop_bound`, SR-24) or to a
/// TLS client certificate (`cert_bound`, RFC 8705 §3). `ceiling` is the record's
/// `id_jag_ceiling` member for a root token minted under `[idps.id_jag_ceiling]` (SR-126);
/// `None` leaves it out.
pub(crate) fn issuance_record(
    tool: &str,
    chain: &DelegationChain,
    arguments: Value,
    binding: Binding,
    ceiling: Option<attenuo_core::CeilingInfo>,
    now: OffsetDateTime,
) -> DecisionRecord {
    let kind = if tool == "token.root" {
        RecordKind::RootToken
    } else {
        RecordKind::Exchange
    };
    let mut record = event_record(kind, tool, chain, arguments, binding, now);
    record.id_jag_ceiling = ceiling;
    record
}

/// Commit the unit of an issuance ([`register_issued`]) with its records, the issuance record
/// first. When they cannot be written, the issuance must not be usable: the token is dropped
/// unanswered, and a lease the unit may have left in the store is revoked
/// ([`undo_issuance`]); on Postgres nothing was written, unless the commit's outcome is
/// unknown. Counted in `tokens_issued_total` once written.
pub(crate) fn commit_issuance(
    state: &AppState,
    tenant: &TenantState,
    unit: Box<dyn attenuo_audit::ChangeUnit + '_>,
    records: Vec<DecisionRecord>,
    lease: &LeaseId,
    token_exp: OffsetDateTime,
    now: OffsetDateTime,
) -> Result<(), ApiError> {
    let root = records.first().is_some_and(|r| r.tool == "token.root");
    if let Err(failed) =
        commit_recorded(state, unit, records, attenuo_audit::ChainOptions::default())
    {
        state.metrics.audit_append_error();
        if failed.applied {
            undo_issuance(state, tenant, lease, token_exp, now);
        }
        return Err(ApiError::of_token_request(failed.error));
    }
    state.metrics.token_issued(if root {
        TokenKind::Root
    } else {
        TokenKind::Exchange
    });
    Ok(())
}

/// Commit `unit` with `records` ([`attenuo_audit::ChangeUnit::commit_with`]), timed as an
/// append (`audit_append_seconds`, `audit_append_total`).
pub(crate) fn commit_recorded(
    state: &AppState,
    unit: Box<dyn attenuo_audit::ChangeUnit + '_>,
    records: Vec<DecisionRecord>,
    opts: attenuo_audit::ChainOptions,
) -> Result<Vec<attenuo_audit::AuditEntry>, attenuo_audit::ChangeFailed> {
    let (mut applied, mut not_replicated) = (false, false);
    state
        .metrics
        .time_audit_append(|| {
            unit.commit_with(records, opts).map_err(|f| {
                applied = f.applied;
                not_replicated = f.not_replicated;
                f.error
            })
        })
        .map_err(|error| attenuo_audit::ChangeFailed {
            error,
            applied,
            not_replicated,
        })
}

/// The record of a server-performed event (issuance, lease renewal): an `allow` decision
/// record (reason `token_issued`, or `lease_renewed` for a renewal), server `attenuo` and
/// `tool` naming the event, and the record's `dpop_bound` and `cert_bound` flags.
pub(crate) fn event_record(
    kind: RecordKind,
    tool: &str,
    chain: &DelegationChain,
    arguments: Value,
    binding: Binding,
    now: OffsetDateTime,
) -> DecisionRecord {
    let reason = match kind {
        RecordKind::LeaseRenew => REASON_LEASE_RENEWED,
        _ => REASON_TOKEN_ISSUED,
    };
    let call = ToolCall::new(AUDIT_SERVER, tool, arguments)
        .with_dpop_bound(binding.dpop())
        .with_cert_bound(binding.cert());
    DecisionRecord::new(now, Decision::Allow, reason, chain, &call, Vec::new()).with_kind(kind)
}

/// Append `record` to the audit log, timed (`audit_append_seconds`), and count a failure
/// (`audit_append_errors_total`). A failure is the caller's error: the action it records
/// must not happen, or be answered, without its record (fail closed).
pub(crate) fn append_audit(
    state: &AppState,
    tenant: &TenantState,
    record: DecisionRecord,
) -> Result<uuid::Uuid, ApiError> {
    let id = record.id;
    if let Err(e) = state.metrics.time_audit_append(|| {
        attenuo_audit::AuditSink::append(tenant.stores.audit.as_ref(), record)
    }) {
        state.metrics.audit_append_error();
        return Err(e.into());
    }
    Ok(id)
}

#[cfg(test)]
mod subject_text_tests {
    use super::check_subject_text;

    /// A subject with U+0000 is refused `invalid_subject` only where records refuse it.
    #[test]
    fn a_nul_subject_is_refused_only_where_records_refuse_it() {
        let nul = format!("al{}ice", '\0');
        let e = check_subject_text(true, &nul).unwrap_err();
        assert_eq!(e.status, axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(e.code, "invalid_grant");
        assert_eq!(e.description, Some(crate::error::INVALID_SUBJECT));
        assert!(check_subject_text(false, &nul).is_ok());
        assert!(check_subject_text(true, "alice").is_ok());
    }
}

#[cfg(test)]
mod revocation_tests {
    //! What [`super::record_revocation`] answers and logs when the unit of a revocation fails, on
    //! a unit of the SQLite store and a fake of the Postgres store's pending records: no store of
    //! a server under test seals values on Postgres.

    use std::cell::Cell;
    use std::sync::{Arc, Mutex};

    use attenuo_audit::{
        Approval, Approver, AuditEntry, AuditError, CommitFault, LeaseRegistry, LeaseSelector,
        PendingRecords, Recorded, RecordedChanges, SealingFault, SelectorRevocation,
    };
    use attenuo_core::{DecisionRecord, LeaseId};
    use serde_json::json;
    use time::OffsetDateTime;

    use super::{record_revocation, Revoked};
    use crate::{AppState, Config};

    /// The pending records of a store on which the wait for the drain finds nothing yet.
    struct Pending;

    impl PendingRecords for Pending {
        fn revoke_recorded(
            &self,
            _: &LeaseId,
            _: &str,
            _: OffsetDateTime,
            _: &dyn Fn(u64) -> DecisionRecord,
        ) -> Result<Recorded<u64>, AuditError> {
            unreachable!("the test's `again` answers")
        }
        fn revoke_selected_recorded(
            &self,
            _: &LeaseSelector,
            _: &str,
            _: OffsetDateTime,
            _: &dyn Fn(&SelectorRevocation) -> DecisionRecord,
        ) -> Result<Recorded<SelectorRevocation>, AuditError> {
            unreachable!("the test's `again` answers")
        }
        fn refund_recorded(
            &self,
            _: &str,
            _: OffsetDateTime,
            _: &dyn Fn(u64) -> DecisionRecord,
        ) -> Result<Recorded<u64>, AuditError> {
            unreachable!("no refund here")
        }
        fn grant_approval_recorded(
            &self,
            _: &str,
            _: &Approver,
            _: OffsetDateTime,
            _: &dyn Fn(&Approval) -> DecisionRecord,
        ) -> Result<Recorded<Approval>, AuditError> {
            unreachable!("no approval here")
        }
        fn pending_records(&self) -> Result<u64, AuditError> {
            Ok(1)
        }
        fn wait_recorded(
            &self,
            _: &str,
            _: std::time::Duration,
        ) -> Result<Option<AuditEntry>, AuditError> {
            Ok(None)
        }
    }

    type Leases = Vec<&'static str>;

    impl Revoked for Leases {
        fn of(leases: Vec<LeaseId>) -> Self {
            leases.into_iter().map(|l| &*l.0.leak()).collect()
        }
        fn joined(self, later: Self) -> Self {
            [self, later].concat()
        }
        fn leases(&self) -> Vec<LeaseId> {
            ids(self)
        }
    }

    fn ids(names: &[&str]) -> Vec<LeaseId> {
        names.iter().map(|l| LeaseId((*l).into())).collect()
    }

    /// The leases the answer names, or the error, and what was logged.
    type Answer = (Result<Leases, AuditError>, String);

    /// Record the revocation of `first` by a unit that fails, having written something when
    /// `applied`; then `again` with a pending record and, when that fails, `plain`.
    fn revoke(
        applied: bool,
        again: Result<Leases, AuditError>,
        plain: Result<Leases, AuditError>,
    ) -> Answer {
        revoke_with(CommitFault::AutoRolledBack, applied, again, plain)
    }

    /// As [`revoke`], the commit of the unit's record failing as `fault`.
    fn revoke_with(
        fault: CommitFault,
        applied: bool,
        again: Result<Leases, AuditError>,
        plain: Result<Leases, AuditError>,
    ) -> Answer {
        let mut cfg = Config::default();
        cfg.audit.sqlite_path = ":memory:".into();
        let state = AppState::from_config(&cfg).unwrap();
        let now = state.now();
        let tenant = state.tenants().default_tenant();
        let lease = LeaseId("first".into());
        let expires = now + time::Duration::hours(1);
        tenant
            .stores
            .leases
            .register(&lease, None, expires)
            .unwrap();
        let unit = tenant.stores.recorded.begin_change();
        if applied {
            unit.revoke(&lease, "left", now).unwrap();
        }
        state.unscoped_audit().fail_next_commit(fault, true);
        let (again, plain) = (Cell::new(Some(again)), Cell::new(Some(plain)));
        logged(|| {
            record_revocation(
                &state,
                Some(&Pending),
                &crate::takeover::who(),
                unit,
                vec!["first"],
                &|v: &Leases| (ids(v), json!({"revoked": v}), v.len() as u64),
                &|_, record| {
                    let value = again.take().expect("asked once")?;
                    let record_id = record(&value).id.to_string();
                    Ok(Recorded { value, record_id })
                },
                &|| plain.take().expect("asked once"),
                now,
            )
            .map(|(v, ..)| v)
        })
    }

    /// What `f` logs, as text.
    fn logged<T>(f: impl FnOnce() -> T) -> (T, String) {
        #[derive(Clone, Default)]
        struct Buf(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Buf {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buf = Buf::default();
        let w = buf.clone();
        let sub = tracing_subscriber::fmt()
            .with_writer(move || w.clone())
            .with_ansi(false)
            .finish();
        // A dispatcher that lives as long as the process keeps tracing's cached interest in these
        // events when another test drops its own.
        static KEEP: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
        KEEP.get_or_init(|| tracing::Dispatch::new(tracing_subscriber::registry()));
        let out = tracing::subscriber::with_default(sub, f);
        let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        (out, text)
    }

    fn no_key() -> AuditError {
        AuditError::Sealing {
            kind: SealingFault::Unavailable,
            detail: "the key service does not answer".into(),
        }
    }

    const NOT_COMMITTED: &str = "did not commit";

    /// The leases of a first try that committed, or may have, are in the answer of the second try,
    /// which does not name them itself, and nothing says that the first try did not commit.
    #[test]
    fn what_a_first_try_revoked_is_in_the_answer_of_the_second() {
        let (answer, log) = revoke(true, Ok(vec!["second"]), Ok(vec![]));
        assert_eq!(answer.unwrap(), ["first", "second"]);
        assert!(log.contains("committed, or may have"), "{log}");
        assert!(!log.contains(NOT_COMMITTED), "{log}");

        // Without a write there is nothing to join: the second try names every lease.
        let (answer, log) = revoke(false, Ok(vec!["first", "second"]), Ok(vec![]));
        assert_eq!(answer.unwrap(), ["first", "second"]);
        assert!(log.contains(NOT_COMMITTED), "{log}");
    }

    /// So they are when the second try fails and the revocation is made with no record: the answer
    /// names them, and so does the line with the record that could not be written.
    #[test]
    fn what_a_first_try_revoked_is_in_the_answer_of_a_revocation_with_no_record() {
        let locked = || AuditError::Storage("the database is locked".into());
        let (answer, log) = revoke(true, Err(locked()), Ok(vec!["third"]));
        assert_eq!(answer.unwrap(), ["first", "third"]);
        let line = log
            .lines()
            .find(|l| l.contains("was not audited"))
            .unwrap_or_else(|| panic!("{log}"));
        assert!(line.contains(r#"{"revoked":["first","third"]}"#), "{line}");

        let (answer, _) = revoke(false, Err(locked()), Ok(vec!["first", "third"]));
        assert_eq!(answer.unwrap(), ["first", "third"]);

        // The second try committed a pass before it failed.
        let second = || no_key().after_a_revocation(ids(&["second"]), Vec::new());
        let (answer, _) = revoke(true, Err(second()), Ok(vec!["third"]));
        assert_eq!(answer.unwrap(), ["first", "second", "third"]);
        let (answer, _) = revoke(false, Err(second()), Ok(vec![]));
        assert_eq!(answer.unwrap(), ["second"]);
    }

    /// When every try fails, the error names the leases each try is known to have revoked, and
    /// which of them have a record: those of the unit and of the second try, not of the last.
    #[test]
    fn the_error_of_a_revocation_names_what_its_tries_revoked() {
        const COMMITTED: CommitFault = CommitFault::ErrorAfterCommit;
        const ROLLED_BACK: CommitFault = CommitFault::AutoRolledBack;
        let named = |fault, applied, again, plain| {
            let (answer, log) = revoke_with(fault, applied, Err(again), Err(plain));
            assert_eq!(log.contains("may stand"), fault == ROLLED_BACK && applied);
            match answer.unwrap_err() {
                AuditError::RevokedInPart {
                    recorded,
                    unrecorded,
                    ..
                } => (recorded, unrecorded),
                e => panic!("{e}"),
            }
        };
        assert_eq!(
            named(COMMITTED, true, no_key(), no_key()),
            (ids(&["first"]), Vec::new())
        );
        let second = no_key().after_a_revocation(ids(&["second"]), Vec::new());
        let last = no_key().after_a_revocation(Vec::new(), ids(&["third"]));
        assert_eq!(
            named(COMMITTED, true, second, last),
            (ids(&["first", "second"]), ids(&["third"]))
        );
        // One whose commit was not found is not named: the log has its record. Nor is a unit that
        // wrote nothing.
        assert_eq!(
            named(ROLLED_BACK, true, no_key(), no_key()),
            (Vec::new(), Vec::new())
        );
        let last = no_key().after_a_revocation(Vec::new(), ids(&["first"]));
        assert_eq!(
            named(
                ROLLED_BACK,
                false,
                AuditError::Storage("locked".into()),
                last
            ),
            (Vec::new(), ids(&["first"]))
        );
    }

    /// A change whose record has no key is not made, and is answered as one to send again: also
    /// when the key was withdrawn, since that is no fault of the change.
    #[test]
    fn a_change_whose_record_has_no_key_is_a_503() {
        use axum::http::StatusCode;
        for (kind, status) in [
            (SealingFault::Unavailable, StatusCode::SERVICE_UNAVAILABLE),
            (SealingFault::Withdrawn, StatusCode::SERVICE_UNAVAILABLE),
            (SealingFault::Refused, StatusCode::INTERNAL_SERVER_ERROR),
        ] {
            let e = AuditError::Sealing {
                kind,
                detail: "why".into(),
            };
            let e = super::not_audited("admin.policies.reload", &crate::error::ApiError::from(e));
            assert_eq!(
                (e.status, e.stable_code()),
                (status, "admin_action_not_audited")
            );
        }
    }

    /// When every try fails, the error says whether one of them revoked leases, or may have.
    #[test]
    fn a_revocation_whose_tries_all_fail_says_whether_one_of_them_revoked() {
        let in_part = |applied, again| {
            let (answer, _) = revoke(applied, Err(again), Err(no_key()));
            match answer.unwrap_err() {
                AuditError::RevokedInPart { error, .. } => {
                    assert!(matches!(*error, AuditError::Sealing { .. }), "{error}");
                    true
                }
                AuditError::Sealing { .. } => false,
                e => panic!("{e}"),
            }
        };
        assert!(!in_part(false, no_key()), "no try revoked anything");
        assert!(in_part(true, no_key()), "the unit did");
        let second = no_key().after_a_revocation(Vec::new(), Vec::new());
        assert!(in_part(false, second), "the second");
        let unknown = AuditError::OutcomeUnknown { found: false };
        assert!(in_part(false, unknown), "the second may have");
        let lost = AuditError::Storage("the connection was lost at COMMIT".into());
        assert!(in_part(false, lost), "the second may have");
    }
}

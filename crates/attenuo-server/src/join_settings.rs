//! The settings that decide which account a console sign-in belongs to, told to the store each
//! time a server starts to lead ([`apply`], ADR-0045 section 6).

use crate::state::AppState;

/// The tool of the record that a server which starts to lead found other settings for which
/// account a sign-in belongs to than the last one had, and ended every console session. No operator
/// did it, so its name has no `admin.`, as `cluster.promote`.
pub(crate) const SESSIONS_RESET_TOOL: &str = "console.sessions.reset";

/// The operator of a [`SESSIONS_RESET_TOOL`] record made when a single node starts. In a cluster
/// it is the takeover's ([`crate::takeover::TAKEOVER_OPERATOR`]). No operator can have either
/// name: an operator's name has no dot.
pub(crate) const START_OPERATOR: &str = "server.start";

/// Tell the store the settings that decide which account a sign-in belongs to: the issuer, the
/// `client_id`, `join_claim` and `unknown_accounts`, or that accounts are not looked up
/// (without `[admin_ui.scim]`, and without `[admin_ui.oidc]` too). When they are not the ones
/// of the last server that led, the store ends every console session and every sign-in in
/// progress, and everyone signs in again
/// ([`attenuo_audit::ConsoleSessionStore::console_apply_join_settings`]).
///
/// Called once each time a server starts to lead: at the start of a single node, before a
/// listener answers, and in a takeover, once the digests of the node's files were compared with
/// those in force and the promotion is recorded, before the node serves. Always, also with the
/// console off: a server that did not say so would hide from the next one that the settings
/// were off in between.
///
/// A change writes a [`SESSIONS_RESET_TOOL`] record on the platform's chain, also when nothing was
/// live: it is another rule for who may sign in. When it ended something, a warning says how
/// much. The change stands when the record cannot be written: taking it back would be the unsafe
/// direction. So a server that stops between the two leaves a change with no record.
///
/// Blocking.
///
/// # Errors
///
/// The store failed: whether the settings are in force is unknown, so the caller must not serve.
pub(crate) fn apply(state: &AppState, operator: &str) -> Result<(), String> {
    let (settings, limits) = match state.console_oidc() {
        Some(oidc) => (oidc.join_settings(), *oidc.sessions().limits()),
        None => (None, crate::console_oidc::limits_without_sign_in()),
    };
    let now = state.now();
    let changed = state
        .unscoped_leases()
        .console_apply_join_settings(settings.as_ref(), &limits, now.unix_timestamp())
        .map_err(|e| format!("the settings of the console's accounts could not be applied: {e}"))?;
    let Some(ended) = changed else {
        return Ok(());
    };
    if ended.sessions == 0 && ended.sign_ins == 0 {
        tracing::info!(
            accounts = settings.is_some(),
            join_claim = settings.as_ref().map(|s| s.join_claim.as_str()),
            unknown_accounts = settings
                .as_ref()
                .map(|s| tracing::field::debug(s.unknown_accounts)),
            "the settings that decide which account a console sign-in belongs to changed; no \
             console session was live"
        );
    } else {
        tracing::warn!(
            sessions = ended.sessions,
            sign_ins_cancelled = ended.sign_ins,
            accounts = settings.is_some(),
            join_claim = settings.as_ref().map(|s| s.join_claim.as_str()),
            unknown_accounts = settings
                .as_ref()
                .map(|s| tracing::field::debug(s.unknown_accounts)),
            "every console session ended: the settings that decide which account a console \
             sign-in belongs to are not those of the last server that led ([admin_ui.oidc] \
             issuer and client_id, [admin_ui.scim] join_claim and unknown_accounts); everyone \
             signs in again"
        );
    }
    let who = crate::operators::AdminIdentity {
        name: operator.to_owned(),
        ..crate::takeover::who()
    };
    let arguments = serde_json::json!({
        "sessions": ended.sessions,
        "sign_ins_cancelled": ended.sign_ins,
        "accounts": settings.is_some(),
    });
    if let Err(e) = crate::routes::audit_platform(
        state,
        &who,
        SESSIONS_RESET_TOOL,
        attenuo_core::Decision::Allow,
        crate::routes::REASON_ADMIN_ACTION,
        Vec::new(),
        arguments,
        now,
    ) {
        tracing::error!(
            error = ?e.detail,
            "the change of the settings of the console's accounts was not audited; every console \
             session stays ended"
        );
    }
    Ok(())
}

// Postgres only: the file says so (`#![cfg(feature = "postgres")]`).
#[cfg(test)]
pub(crate) mod cluster_tests;

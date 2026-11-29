//! The RFC 8707 resource check (ADR-0032, [`crate::resource`]) of a request whose token and
//! DPoP proof verified, before anything else is done for it.

use super::*;

/// Where a request reached the resource check: `/mcp/{server}` or the gateway route.
#[derive(Clone, Copy)]
pub(super) enum Route {
    /// `POST`, `GET` or `DELETE /mcp/{server}`.
    Mcp,
    /// `/ext-authz/v1/mcp/{server}`.
    Gateway,
}

impl Route {
    fn as_str(self) -> &'static str {
        match self {
            Route::Mcp => "mcp",
            Route::Gateway => "gateway",
        }
    }
}

/// May `who`'s token be used at `server` ([`crate::ResourceBinding::check`])? On a refusal,
/// a `deny` record against the token's chain under the fixed name `tool` (`http.POST`,
/// `http.GET`, `http.DELETE`) with the reason, as other refusals of a verified token are
/// recorded, and the error with the record's id. The token verified, so the record names a
/// principal attenuo issued a token to (SR-18).
///
/// The records are bounded as lease refusals are ([`record_lease_refusal`], the same
/// [`AppState::lease_refusal_records`] window): one per delegation chain, server, route, tool
/// and reason per `[proxy] record_window_seconds`. The server and the route
/// ([`Route`]) are in the key so that a repeat only ever names a record of the same server
/// and route; as for lease refusals, the session is not (a client could vary it at will). A refusal inside the window is still refused, names the
/// window's record and is logged with `record_suppressed`. It is not counted in
/// `audit_records_suppressed_total`, whose `reason` labels are the lease and stream ones. A
/// record that could not be written opens no window and names no id (SR-81).
pub(super) async fn check(
    state: &AppState,
    who: &Authenticated,
    server: &str,
    route: Route,
    tool: &'static str,
    session_id: Option<&str>,
    now: OffsetDateTime,
) -> Result<(), (AuthError, Option<Uuid>)> {
    let Err(reason) = state.resource_binding.check(server, &who.resources) else {
        return Ok(());
    };
    let err = AuthError::Resource {
        reason,
        dpop: who.dpop_bound,
    };
    // The chain digest is hex and a server name has no NUL, so keys cannot run together.
    let key = format!("{}\0{server}\0{}", who.chain.digest(), route.as_str());
    let records = &state.lease_refusal_records;
    match records.admit(&key, tool, reason, state.clock.now()) {
        Admission::Suppress { first } => {
            tracing::warn!(
                server = ?server,
                reason,
                tool,
                decision_id = ?first.map(|id| id.to_string()),
                chain_id = ?chain_id_of(&who.chain),
                record_suppressed = true,
                "request refused, not recorded: the token is not bound to this resource, \
                 recorded earlier in the window"
            );
            return Err((err, first));
        }
        Admission::Record { suppressed_before } if suppressed_before > 0 => {
            tracing::info!(
                reason,
                tool,
                suppressed = suppressed_before,
                chain_id = ?chain_id_of(&who.chain),
                "resource refusal records suppressed in the previous window"
            );
        }
        Admission::Record { .. } => {}
    }
    let mut call = ToolCall::new(server, tool, serde_json::json!({}))
        .with_dpop_bound(who.dpop_bound)
        .with_cert_bound(who.cert_bound);
    if let Some(sid) = session_id {
        call = call.with_session(session_tag(sid));
    }
    let Some(id) = state
        .authorizer
        .record_rejection_checked(&who.chain, &call, reason, now)
        .await
    else {
        records.forget(&key, tool, reason);
        tracing::warn!(
            server = ?server,
            reason,
            tool,
            "request refused, record not written: the token is not bound to this resource"
        );
        return Err((err, None));
    };
    records.recorded(&key, tool, reason, id);
    tracing::warn!(
        server = ?server,
        reason,
        decision_id = %id,
        "request refused and recorded: the token is not bound to this resource"
    );
    Err((err, Some(id)))
}

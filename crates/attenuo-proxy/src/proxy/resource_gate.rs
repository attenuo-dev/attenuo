//! The RFC 8707 resource check (ADR-0032, [`crate::resource`]) of a request whose token and
//! DPoP proof verified, before anything else is done for it.

use super::*;

/// May `who`'s token be used at `server` ([`crate::ResourceBinding::check`])? On a refusal,
/// a `deny` record against the token's chain under the fixed name `tool` (`http.POST`,
/// `http.GET`, `http.DELETE`) with the reason, as other refusals of a verified token are
/// recorded, and the error with the record's id. The token verified, so the record names a
/// principal attenuo issued a token to (SR-18).
pub(super) async fn check(
    state: &AppState,
    who: &Authenticated,
    server: &str,
    tool: &'static str,
    session_id: Option<&str>,
    now: OffsetDateTime,
) -> Result<(), (AuthError, Uuid)> {
    let Err(reason) = state.resource_binding.check(server, &who.resources) else {
        return Ok(());
    };
    let mut call = ToolCall::new(server, tool, serde_json::json!({}))
        .with_dpop_bound(who.dpop_bound)
        .with_cert_bound(who.cert_bound);
    if let Some(sid) = session_id {
        call = call.with_session(session_tag(sid));
    }
    let id = state
        .authorizer
        .record_rejection(&who.chain, &call, reason, now)
        .await;
    tracing::warn!(
        server = ?server,
        reason,
        decision_id = %id,
        "request refused and recorded: the token is not bound to this resource"
    );
    Err((AuthError::Resource(reason.to_owned()), id))
}

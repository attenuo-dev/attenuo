//! The takeover reload (ADR-0037 section 2, its first takeover step; plan PR 7b-1): a node
//! that enters a new term re-reads every file set an `/admin/*/reload` route covers before it
//! serves a request of that term, so it enforces what the files say now, not what it loaded
//! at start. A reload the old leader made is in the files; a standby cannot make one (the
//! reload routes are leader-only), so it makes them all when it takes over.
//!
//! Each reload runs as its route would, with its audit record, as the operator
//! [`TAKEOVER_OPERATOR`]: policies, `[[admin.operators]]`, `[[agents]]` and `[[peps]]` (with
//! their CRLs), the `[issuer]` keys, and the `[server.tls]` certificate. A set that is not
//! configured (`reload_unavailable`) is skipped. The checks of a reload that guard against a
//! file that lowers trust by mistake (a dropped signing key, a dropped audit key, an empty
//! agent list) are waived here: the file is what the old leader enforced, and less trust is
//! the safe side. The check that the file is this server's at all (`config_file_mismatch`) is
//! not waived. Any other refusal fails the takeover: the node does not serve, steps down, and
//! tries again at its next term ([`crate::cluster::Leadership::ensure_ready`]).

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Extension, State};

use crate::error::ApiError;
use crate::operators::{AdminIdentity, AdminRole};
use crate::routes::extract::Body;
use crate::state::AppState;

/// The operator name the takeover reload's audit records carry
/// (`urn:attenuo:admin:cluster.takeover`).
pub const TAKEOVER_OPERATOR: &str = "cluster.takeover";

/// Make `state`'s leadership run [`reload_files`] at each new term. Nothing on a single node.
pub(crate) fn install(state: &Arc<AppState>) {
    if state.leadership.is_single() {
        return;
    }
    let weak = Arc::downgrade(state);
    state.leadership.install_takeover(Box::new(move || {
        let weak = weak.clone();
        Box::pin(async move {
            let Some(state) = weak.upgrade() else {
                return Err("the server is stopping".to_owned());
            };
            reload_files(&state).await
        })
    }));
}

fn who() -> AdminIdentity {
    AdminIdentity {
        name: TAKEOVER_OPERATOR.to_owned(),
        role: AdminRole::Admin,
        expires_at: None,
    }
}

/// `Ok` for a reload that was made or had nothing to reload; the set and its refusal otherwise.
fn outcome<T>(set: &str, r: Result<T, ApiError>) -> Result<(), String> {
    match r {
        Ok(_) => Ok(()),
        Err(e) if e.stable_code() == "reload_unavailable" => Ok(()),
        Err(e) => Err(format!("{set}: {} ({})", e.stable_code(), e.detail)),
    }
}

/// Re-read every reloadable file set, in the order of the admin table: the first refusal
/// stops the reload and is answered.
///
/// # Errors
///
/// The set whose reload was refused, and why.
pub(crate) async fn reload_files(state: &Arc<AppState>) -> Result<(), String> {
    use crate::routes::{admin, keys, tls_reload};
    let body = |json: &'static [u8]| Body(Bytes::from_static(json));
    outcome(
        "policies",
        admin::reload_policies(State(state.clone()), Extension(who())).await,
    )?;
    outcome(
        "operators",
        admin::reload_operators(State(state.clone()), Extension(who())).await,
    )?;
    outcome(
        "agents",
        admin::reload_agents(
            State(state.clone()),
            Extension(who()),
            body(br#"{"allow_empty": true}"#),
        )
        .await,
    )?;
    outcome(
        "keys",
        keys::reload_keys(
            State(state.clone()),
            Extension(who()),
            body(br#"{"allow_drop_current": true, "allow_drop_audit_key": true}"#),
        )
        .await,
    )?;
    outcome(
        "tls",
        tls_reload::reload_tls(State(state.clone()), Extension(who())).await,
    )?;
    tracing::info!("takeover reload: every file set is the one on disk");
    Ok(())
}

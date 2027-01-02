//! `POST /admin/encryption/rewrap`: wrap every encryption key of this server's tenant again with
//! the newest version of its KEK (ADR-0040 section 7, plan PR 10), so that the versions before it
//! can be disabled. What a run does is in [`crate::encryption::rewrap`].
//!
//! **Not reachable yet**: no config that has `[encryption]` starts, and without it the answer is
//! `no_encryption_keys`.
//!
//! **Role `admin`**, and for a console session a route that needs a recent sign-in
//! ([`crate::console_oidc::STEP_UP_ROUTES`]). Not on the console listener: the console has no use
//! for it.
//!
//! **In parts.** One call goes on for `RUN_FOR` at most, or half of `[limits]
//! request_timeout_seconds` when that is less, and tries as many keys as the request says. It then
//! answers how many are left and where it stopped, and the caller asks again. What is left is read
//! from the rows, so a call that is never made costs nothing, and a call from the start does no key
//! twice. One run at a time on a node: a second call is refused at once, since it could only do the
//! same keys once more.
//!
//! **A record before the first key.** Who asked is in the chain (`admin.encryption.rewrap`) before
//! a row changes; that all keys are done is a record of its own, `encryption.rewrap`, which the
//! run writes. When the first one cannot be written nothing is done.
//!
//! **Leader only**, as everything that writes.

use std::sync::Arc;
use std::time::{Duration, Instant};

use attenuo_audit::AuditError;
use attenuo_core::{Decision, TenantId};
use axum::extract::State;
use axum::http::StatusCode;
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::{json, Value};

use super::extract::Body;
use super::{audit_admin, unrecorded, REASON_ADMIN_ACTION};
use crate::encryption::rewrap::{Bounds, End, RewrapRun};
use crate::error::ApiError;
use crate::operators::AdminIdentity;
use crate::state::AppState;
use crate::tenant::TenantCtx;

/// The tool of the record of who asked.
pub(crate) const TOOL: &str = "admin.encryption.rewrap";

/// The longest that one call begins another key.
pub(crate) const RUN_FOR: Duration = Duration::from_secs(20);

/// The longest id of a key.
const MOST_ID: usize = 64;

/// The body: what to do in this call. Without one, from the first key for as long as a call may.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RewrapBody {
    /// Go on after this key: `next` of the answer before.
    #[serde(default)]
    after: Option<String>,
    /// Try at most this many keys.
    #[serde(default)]
    max_keys: Option<std::num::NonZeroUsize>,
}

/// `POST /admin/encryption/rewrap` with an optional `RewrapBody`.
///
/// The answer: `state` (`finished`: no key needs an older version and the log says so;
/// `more_to_do`: call again with `after` = `next`; `keys_left`: every key was tried, and those in
/// `not_rewrapped` still need an older version), `kek_version` (the newest one), `rewrapped` (in
/// this call), `left`, `next`, `not_rewrapped` (`key_id`, `kek_version`, `reason`, `detail`) and `audit_id`,
/// the record of who asked. No key and no wrapped key.
///
/// # Errors
///
/// 404 `not_found`, code `no_encryption_keys`, without `[encryption]`; 400 `invalid_request` for
/// the body; 409 `rewrap_in_progress`; `admin_action_not_audited`, 503 or 500: in each nothing was
/// done. 503 `encryption_key_unavailable`, 410 `encryption_key_withdrawn`, 503 `not_leader` and 500
/// for a store fault can come after some keys were done: those are, and the next call does the
/// rest.
pub async fn rewrap(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    Extension(who): Extension<AdminIdentity>,
    Body(body): Body,
) -> Result<Json<Value>, ApiError> {
    let body: RewrapBody = match body.is_empty() {
        true => RewrapBody::default(),
        // An object and nothing else: a list would be read as the members in order.
        false => serde_json::from_slice::<serde_json::Map<String, Value>>(&body)
            .and_then(|members| serde_json::from_value(Value::Object(members)))
            .map_err(|e| {
                ApiError::bad_request(
                    "invalid_request",
                    format!("the body is not a request to wrap keys again: {e}"),
                )
            })?,
    };
    if body.after.as_ref().is_some_and(|id| !is_key_id(id)) {
        return Err(ApiError::bad_request(
            "invalid_request",
            "`after` is not the id of a key: give `next` of the answer before",
        ));
    }
    let until = Instant::now() + RUN_FOR.min(state.limits.request_timeout() / 2);
    let now = state.now();
    tenant
        .blocking(&state, move |state, tenant| {
            let Some(turn) = state.encryption().rewrap_turn() else {
                return Err(ApiError::not_found(
                    "this server has no [encryption] section: there is no key to wrap again",
                )
                .with_code("no_encryption_keys"));
            };
            let _turn = turn.map_err(|_| {
                ApiError::new(
                    StatusCode::CONFLICT,
                    "rewrap_in_progress",
                    "another call is wrapping the keys again on this server: ask again when it \
                     has answered",
                )
            })?;
            let asked = json!({
                "after": body.after,
                "max_keys": body.max_keys,
            });
            let audit_id = audit_admin(
                state,
                tenant,
                &who,
                TOOL,
                Decision::Allow,
                REASON_ADMIN_ACTION,
                Vec::new(),
                asked,
                now,
            )
            .map_err(|e| not_begun(&e))?;
            let bounds = Bounds {
                until: Some(until),
                rows: body.max_keys.map(Into::into),
                after: body.after,
            };
            let run = state.rewrap_keys(&who.subject(), &bounds)?;
            answer(run, tenant.id(), audit_id).map(Json)
        })
        .await
}

fn is_key_id(id: &str) -> bool {
    let one = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
    (1..=MOST_ID).contains(&id.len()) && id.bytes().all(one)
}

/// The answer to a run, or the error that ended it.
fn answer(run: RewrapRun, tenant: &TenantId, audit_id: uuid::Uuid) -> Result<Value, ApiError> {
    let state = match run.end {
        End::Finished => "finished",
        End::AtItsBounds => "more_to_do",
        End::RowsLeft => "keys_left",
        End::Stopped(why) => {
            tracing::error!(
                rewrapped = run.rewrapped,
                left = run.left,
                error = %why,
                "wrapping the keys again stopped: the keys that were done are, and the next call \
                 does the rest"
            );
            return Err(ApiError::from(why.into_store_error(tenant)));
        }
    };
    let not_rewrapped: Vec<Value> = run
        .not_rewrapped
        .iter()
        .map(|row| {
            json!({
                "key_id": row.id,
                "kek_version": row.kek_version,
                "reason": row.why.code(),
                "detail": row.why.to_string(),
            })
        })
        .collect();
    Ok(json!({
        "state": state,
        "kek_version": run.version,
        "rewrapped": run.rewrapped,
        "left": run.left,
        "next": run.next,
        "not_rewrapped": not_rewrapped,
        "audit_id": audit_id,
    }))
}

/// The answer when the record of who asked was not written. A node that no longer leads answers as
/// such.
fn not_begun(audit: &ApiError) -> ApiError {
    if audit.stable_code() == crate::cluster::NOT_LEADER {
        return ApiError::from(AuditError::LeaderFenced { epoch: None });
    }
    unrecorded(
        audit,
        "the audit record of this call could not be written, so no key was wrapped again",
        "the audit store could not say whether the record of this call was written, so no key \
         was wrapped again; the log may hold a record of it (see the server log)",
    )
}

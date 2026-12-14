//! `POST /admin/platform/keys/reload`: the platform chain's key reload (D4 of the tenancy
//! design; section 3.8).
//!
//! The platform chain signs with a key of its own (D2), read from where the platform keeps it
//! (`<keys_directory>/platform/`, or the pinned Vault key). This reload reads it again and puts
//! it on the platform chain: a new signing key (a rotation, with the old one kept among the
//! retired keys in `previous/`) and new retired keys. It is a platform route (role `admin`),
//! mounted with tenancy on only.
//!
//! **Only adds, in this release.** A reload whose keys leave out a key the platform chain signs
//! with or trusts now is refused: `keys_reload_drops_current` for the signing key,
//! `keys_reload_drops_audit_key` for a retired one, and no body flag overrides either. A key
//! the platform chain drops must be kept under a ceiling for the rows it signed, and the
//! newest checkpoint of the platform chain in the sink must still verify under the keys that
//! stay, or no node could take over (the platform chain is never served unjudged, section
//! 3.3); neither is built for the platform chain yet. A dropped key leaves the files only
//! with a restart, which holds the key to the start's rules.
//!
//! **The checks**, under the keyring lock that every change of a tenant's or the platform's
//! keys holds: no `kid` of the new keys is the default tenant's, a key of the store's own chain
//! or one it trusts, or a key a tenant holds, signs with or trusts (`tenant_key_shared`); and
//! the store's strict check ([`attenuo_audit::AuditChainsIn::chain_check_kids`]) once more when
//! the keys are installed. The first record of the platform chain names a key the platform
//! chain trusts, and a reload that drops nothing keeps it.
//!
//! **The record** (`admin.platform.keys.reload`) goes to the platform chain, before the swap.
//! On a leader on Postgres serving a term it commits with the digests in force
//! (`platform-keys` with the new digest, signed with the platform key in force, which every
//! standby holds) in one change unit of the platform chain. As every keys reload, one that
//! passed its checks is applied even when its record cannot be written, since it is how a
//! failing signer is put right (logged and counted as unaudited); with nothing dropped there
//! is no flag to apply only with the record. A refusal is audited as a `deny` in the platform
//! chain.

use std::collections::BTreeSet;
use std::sync::Arc;

use attenuo_core::{Decision, TenantId};
use axum::extract::State;
use axum::http::StatusCode;
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use time::OffsetDateTime;

use crate::error::ApiError;
use crate::issuer_keys::IssuerKeys;
use crate::operators::AdminIdentity;
use crate::routes::extract::Body;
use crate::state::AppState;

/// The audit record's tool: a platform record ([`crate::routes::PLATFORM_TOOLS`]).
pub(crate) const TOOL: &str = "admin.platform.keys.reload";

/// What the answer of a refusal says is unchanged.
const UNCHANGED: &str = "the platform chain's signing key and verifying keys are unchanged";

/// The body: empty, or `{}`. No flag is taken: this reload never drops a key.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PlatformKeysReloadBody {}

/// `POST /admin/platform/keys/reload` (role `admin`, a platform route, mounted with tenancy
/// on only): read the platform key again and put it on the platform chain. See the module
/// docs. Answers `signing_kid`, `previous_signing_kid`, `changed`, `verifying_kids`, `added`,
/// `removed` (always empty), `audit_signing_kid` and `audit_id`.
///
/// # Errors
///
/// Nothing changes on a refusal (a 4xx, or a 503 before the record). 400 `invalid_request`
/// for a body that is not empty or `{}`;
/// 409 `reload_unavailable` with tenancy off; 503 `temporarily_unavailable`
/// (`platform_chain_not_ready`) on a node that does not hold the platform chain; 503
/// `not_leader` on a node that may not change anything now; 422 `key_file_unreadable` (a
/// missing signing key too: a reload never makes the platform key), `key_file_invalid`,
/// `key_duplicate` or `keys_signer_failed` when the key cannot be read; 422
/// `tenant_key_shared` for a key of another chain; 422 `keys_reload_drops_current` and
/// `keys_reload_drops_audit_key` for keys that leave out a key the platform chain signs with
/// or trusts; 503 `cluster_in_force_unrecorded` when the digests in force could not be
/// written; 500 `platform_keys_swap_failed` when the store fails at the swap, after the
/// record: the signer in force before is put back when it can be, and the answer says
/// whether it was. The 422s are audited as a `deny` in the platform chain.
pub(crate) async fn reload_platform_keys(
    State(state): State<Arc<AppState>>,
    Extension(who): Extension<AdminIdentity>,
    Body(body): Body,
) -> Result<Json<Value>, ApiError> {
    if !body.is_empty() {
        let _: PlatformKeysReloadBody = crate::routes::parse_json(&body)?;
    }
    let tenancy = state.tenancy().cloned().ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "reload_unavailable",
            "tenancy is off: there is no platform chain whose key could be reloaded",
        )
    })?;
    // A node that does not hold the platform chain (not enabled, or no platform key) has no
    // key on it to change.
    if !crate::routes::platform_chain::holds_platform_chain(&state) {
        return Err(crate::routes::platform_chain::not_ready());
    }
    // One reload at a time, from reading the key to the swap and its record; moved into the
    // blocking task below, so a request that goes away still ends its reload first.
    let reloading = Arc::clone(&state.platform_chain().reload)
        .lock_owned()
        .await;
    let now = state.now();
    let read = state
        .blocking(move |s| {
            crate::tenancy::platform::read_key(tenancy.key_source(), tenancy.platform(), &s.metrics)
        })
        .await;
    let new = match read {
        Ok(Some(k)) => k,
        Ok(None) => {
            let refusal = ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "key_file_unreadable",
                format!(
                    "the platform chain's signing key file is missing: a reload never makes the \
                     platform key; {UNCHANGED}"
                ),
            );
            return Err(refused(&state, who, json!({}), refusal, now).await);
        }
        Err(e) => {
            let refusal = ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                e.code(),
                format!("the platform key: {e}; {UNCHANGED}"),
            );
            return Err(refused(&state, who, json!({}), refusal, now).await);
        }
    };
    let platform = TenantId::platform();
    let audit = Arc::clone(state.unscoped_audit());
    // A first read of the keys the platform chain holds, to refuse a reload that drops one
    // before the keyring lock; `apply` reads them again under it and decides from that read.
    let old_signing = audit.chain_signer_kid(&platform);
    let old_kids: BTreeSet<String> = crate::tenancy::key_reload::platform_chain_kids(&state);
    let new_signing = new.issuer.key_id();
    let new_kids: BTreeSet<String> = new.kids().into_iter().collect();
    let refusal_args = json!({
        "signing_kid": new_signing,
        "previous_signing_kid": old_signing,
        "verifying_kids": new.kids(),
    });
    if let Some(refusal) = drop_refusal(old_signing.as_deref(), &old_kids, &new_signing, &new_kids)
    {
        return Err(refused(&state, who, refusal_args, refusal, now).await);
    }
    let refusal_who = who.clone();
    let done = state
        .blocking(move |s| apply(s, reloading, new, new_kids, who, now))
        .await;
    let applied = match done {
        Ok(Ok(a)) => a,
        Ok(Err(refusal)) => {
            return Err(refused(&state, refusal_who, refusal_args, refusal, now).await);
        }
        Err(e) => return Err(e),
    };
    let audit_signing_kid = audit.chain_signer_kid(&platform);
    Ok(Json(json!({
        "signing_kid": new_signing,
        "previous_signing_kid": applied.previous_signing_kid,
        "changed": applied.changed,
        "verifying_kids": trusted_kids(&state),
        "added": applied.added,
        "removed": Vec::<String>::new(),
        "audit_signing_kid": audit_signing_kid,
        "warnings": Vec::<String>::new(),
        "audit_id": applied.audit_id,
    })))
}

/// The `kid`s the platform chain trusts now, signing key included, as the answer lists them.
fn trusted_kids(state: &AppState) -> Vec<String> {
    crate::tenancy::key_reload::platform_chain_kids(state)
        .into_iter()
        .collect()
}

/// The refusal of keys that leave out a key the platform chain signs with (`old_signing`) or
/// trusts (`old_kids`): this reload never drops a key. `None` when nothing is dropped.
pub(crate) fn drop_refusal(
    old_signing: Option<&str>,
    old_kids: &BTreeSet<String>,
    new_signing: &str,
    new_kids: &BTreeSet<String>,
) -> Option<ApiError> {
    if let Some(old) = old_signing.filter(|o| *o != new_signing && !new_kids.contains(*o)) {
        return Some(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "keys_reload_drops_current",
            format!(
                "the new signing key of the platform chain is kid `{new_signing}` and the \
                 current one, kid `{old}`, is not among its retired keys (`previous/`): keep it \
                 there. The platform keys reload never drops a key; {UNCHANGED}"
            ),
        ));
    }
    let dropped: Vec<&String> = old_kids.difference(new_kids).collect();
    if dropped.is_empty() {
        return None;
    }
    Some(ApiError::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "keys_reload_drops_audit_key",
        format!(
            "the new keys of the platform chain leave out kid {}, which the platform chain \
             trusts now: keep it among the retired keys (`previous/`). The platform keys reload \
             never drops a key (a key leaves only with a restart); {UNCHANGED}",
            dropped
                .iter()
                .map(|k| format!("`{k}`"))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    ))
}

/// What [`apply`] did: decided from the keys the platform chain held under the keyring lock.
struct Applied {
    audit_id: Option<uuid::Uuid>,
    changed: bool,
    added: Vec<String>,
    previous_signing_kid: Option<String>,
}

/// The checks under the keyring lock, the record and the swap, on the blocking pool. `Ok(Err)`
/// is a refusal to audit as a `deny`; `Err` an error answered as it is. Whether the reload
/// changes anything, and what its record says, come from the keys the platform chain holds
/// under the lock, never from the handler's first read: a takeover may have put others on it
/// in between.
fn apply(
    s: &AppState,
    reloading: tokio::sync::OwnedMutexGuard<()>,
    new: IssuerKeys,
    new_kids: BTreeSet<String>,
    who: AdminIdentity,
    now: OffsetDateTime,
) -> Result<Result<Applied, ApiError>, ApiError> {
    let _reloading = reloading;
    #[cfg(test)]
    if let Some(h) = s.tenancy().and_then(|t| {
        t.before_platform_keys_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }) {
        h(attenuo_core::tenant::PLATFORM);
    }
    // A node that lost its term changes nothing and writes nothing: `not_leader`.
    s.leadership.may_change()?;
    let audit = Arc::clone(s.unscoped_audit());
    // From the checks to the swap: no tenant's keys reload, nor the default tenant's, can put
    // one of these keys in force meanwhile.
    let (_keyring, clash) = crate::tenancy::key_reload::lock_for_platform_keys(s, &new_kids);
    if let Some((tenant, kid)) = clash {
        return Ok(Err(shared(&format!("a key of tenant `{tenant}`"), &kid)));
    }
    let others = crate::tenancy::platform::others_now(s, &*audit);
    if let Some(kid) = new_kids.intersection(&others).next() {
        return Ok(Err(shared(
            "a key of the default tenant, of the store's own chain, or of a tenant",
            kid,
        )));
    }
    // The keys the platform chain holds now, read again under the lock: a takeover may have
    // put others on it since the handler's first read.
    let platform = TenantId::platform();
    let old_signing = audit.chain_signer_kid(&platform);
    let old_kids = crate::tenancy::key_reload::platform_chain_kids(s);
    let new_signing = new.issuer.key_id();
    if let Some(refusal) = drop_refusal(old_signing.as_deref(), &old_kids, &new_signing, &new_kids)
    {
        return Ok(Err(refusal));
    }
    let changed = old_signing.as_deref() != Some(new_signing.as_str()) || new_kids != old_kids;
    let added: Vec<String> = new_kids.difference(&old_kids).cloned().collect();
    let args = json!({
        "signing_kid": new_signing,
        "previous_signing_kid": old_signing,
        "changed": changed,
        "verifying_kids": new.kids(),
        "added": added,
        "removed": [],
    });
    // The record, before the swap: on a leader on Postgres with the digests in force, in one
    // change unit of the platform chain.
    let (in_force, audit_id) = crate::cluster_status::record_reload(
        s,
        crate::cluster_status::PLATFORM_KEYS,
        crate::cluster_status::keys_digest(&new),
        None,
        None,
        crate::cluster_status::ReloadRecord {
            actor: who,
            tool: TOOL,
            arguments: args,
            now,
            taken: Some(if changed {
                crate::routes::Slack::Use
            } else {
                crate::routes::Slack::No
            }),
            chain: crate::routes::RecordChain::Platform,
        },
    )?;
    if changed {
        #[cfg(test)]
        let fault = s.tenancy().is_some_and(|t| {
            t.fail_platform_keys_trust
                .load(std::sync::atomic::Ordering::SeqCst)
        });
        #[cfg(not(test))]
        let fault = false;
        let before_trust = || {
            if fault {
                Err(attenuo_audit::AuditError::Storage(
                    "a store fault put in by a test".into(),
                ))
            } else {
                Ok(())
            }
        };
        // A failed swap puts the signer in force before back in the same term: the store's
        // swap takes the new signer off again when it cannot set the trust, which would leave
        // the platform chain with no signer.
        let installed = s.leadership.change_memory(|_| {
            crate::tenancy::platform::install_with(&*audit, &new, &before_trust)
                .map(|()| s.platform_chain().installed(&new))
                .map_err(|e| {
                    let back = audit
                        .chain_set_signer(&TenantId::platform(), s.platform_chain().signer())
                        .map(drop);
                    (e, back)
                })
        })?;
        if let Err((e, back)) = installed {
            return swap_failed(&e, back);
        }
    }
    if let Some(w) = in_force {
        w.done();
    }
    tracing::info!(
        signing_kid = %new_signing,
        changed,
        "the platform chain's key reloaded"
    );
    Ok(Ok(Applied {
        audit_id,
        changed,
        added,
        previous_signing_kid: old_signing,
    }))
}

/// The answer to a swap that failed (`e`), once the signer in force before is put back: the
/// store's swap takes the new signer off again when it cannot set the trust, which would leave
/// the platform chain with no signer. A key another chain holds is a refusal (`422
/// tenant_key_shared`, audited as a `deny`), and nothing is changed but the record written
/// before the swap. Anything else is a store fault: `500 platform_keys_swap_failed`, which says
/// whether the signer was put back.
fn swap_failed(
    e: &anyhow::Error,
    back: Result<(), attenuo_audit::AuditError>,
) -> Result<Result<Applied, ApiError>, ApiError> {
    if let Err(b) = &back {
        tracing::error!(error = %b, "the platform chain's signer could not be put back after a failed swap");
    }
    if crate::tenancy::platform::is_key_shared(e) && back.is_ok() {
        tracing::warn!(error = %format!("{e:#}"), "the platform keys reload was refused at its swap");
        return Ok(Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "tenant_key_shared",
            format!("{e:#}; {UNCHANGED}"),
        )));
    }
    tracing::error!(error = %format!("{e:#}"), "the platform keys reload failed at its swap");
    let state = if back.is_ok() {
        "the signer and the verifying keys in force before were put back"
    } else {
        "the platform chain may have no signer now (it writes nothing until it has one): reload \
         again, or restart the node"
    };
    Err(ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "platform_keys_swap_failed",
        format!(
            "the platform chain's new keys could not be put in force ({e:#}); {state}. The \
             reload's record was written before the swap"
        ),
    ))
}

/// `422 tenant_key_shared` for `kid`, a key of `whose`.
fn shared(whose: &str, kid: &str) -> ApiError {
    ApiError::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "tenant_key_shared",
        format!(
            "the key `{kid}` is {whose}: the platform chain signs and verifies with keys of its \
             own only; {UNCHANGED}"
        ),
    )
}

/// Write the `deny` of `refusal` in the platform chain, and give `refusal` back. A failure to
/// audit is logged.
async fn refused(
    state: &Arc<AppState>,
    who: AdminIdentity,
    args: Value,
    refusal: ApiError,
    now: OffsetDateTime,
) -> ApiError {
    let reason = refusal.stable_code().to_string();
    state
        .blocking(move |s| {
            if let Err(e) = crate::routes::audit_platform(
                s,
                &who,
                TOOL,
                Decision::Deny,
                &reason,
                Vec::new(),
                args,
                now,
            ) {
                tracing::error!(error = ?e, "a refused platform keys reload was not audited");
            }
        })
        .await;
    refusal
}

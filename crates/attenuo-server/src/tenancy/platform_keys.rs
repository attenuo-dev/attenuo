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
//! with a restart, which holds the key to the start's rules. One case takes keys out of the
//! store's trust without a reload asking for it: a swap the store failed whose trust could not
//! be put back (`platform_keys_swap_failed` says so) may leave the platform chain trusting its
//! signing key alone. The platform key this node installed still holds the retired keys, and
//! the next reload is judged against the store's keys and those together, so it cannot leave
//! one out either; a reload of the same keys puts the trust back.
//!
//! **The time the read has.** The key is read while the reload holds the lock that keeps two of
//! them apart, and `GET /admin/platform/audit/verify` may wait for that lock too, so the read has
//! the limit of a tenant's keys reload ([`crate::tenancy::key_reload::RELOADED_KEYS_LIMIT`]). A
//! late read is refused as a key that cannot be read, and what it gives later is dropped. A
//! takeover does not wait for this lock.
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
//! chain, and so is a swap the store failed after the record (`platform_keys_swap_failed`).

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

/// The body: empty, or `{}`. No flag is taken: this reload never asks to drop a key.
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
/// `key_duplicate`, `keys_signer_failed`, or `tenant_key_shared` (a Vault key named as the
/// `[issuer.vault]` key), when the key cannot be read or used, or is not read in time
/// (`key_file_unreadable`, or `keys_signer_failed` for a key in Vault; see the module docs); 422 `tenant_key_shared` for a
/// key of another chain, found by the checks under the keyring lock or by the store at the
/// swap; 422 `keys_reload_drops_current` and `keys_reload_drops_audit_key` for keys that
/// leave out a key the platform chain signs with or trusts; 503
/// `cluster_in_force_unrecorded` when the digests in force could not be written; 500
/// `platform_keys_swap_failed` when the store fails at the swap, after the record: the signer
/// and the verifying keys in force before are put back when the store allows it, and the
/// answer says which were. The 422s and the 500 are audited as a `deny` in the platform
/// chain, with the arguments of the keys read under the keyring lock when the lock was
/// reached.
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
    // Before the key is read, as every reload under such a lock: its term may be over by now.
    crate::tenancy::key_reload::may_still_change(&state)?;
    let now = state.now();
    let from = Arc::clone(&tenancy);
    let whose = TenantId::platform();
    let read = crate::tenancy::key_reload::read_reloaded_keys(&state, &tenancy, &whose, move |s| {
        crate::tenancy::platform::read_key(from.key_source(), from.platform(), &s.metrics)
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
    let old_kids: BTreeSet<String> = crate::tenancy::key_reload::platform_kids_held(&state);
    // Who signs the chain.
    let new_signing = new.issuer.detached_signer().kid();
    let new_kids: BTreeSet<String> = new.all_kids().into_iter().collect();
    if let Some(refusal) = drop_refusal(old_signing.as_deref(), &old_kids, &new_signing, &new_kids)
    {
        let args = refusal_args(&new_signing, old_signing.as_deref(), &new);
        return Err(refused(&state, who, args, refusal, now).await);
    }
    let refusal_who = who.clone();
    let done = state
        .blocking(move |s| apply(s, reloading, new, new_kids, who, now))
        .await;
    let applied = match done {
        Ok(Ok(a)) => a,
        // A refusal decided under the keyring lock, or a failed swap: its `deny` carries the
        // arguments of the keys `apply` read under the lock, not those of the first read.
        Ok(Err(Refusal { error, args })) => {
            return Err(refused(&state, refusal_who, args, error, now).await);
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

/// The arguments of a refusal's `deny` record: the new keys, and the signing key the
/// platform chain held when the refusal was decided.
fn refusal_args(new_signing: &str, old_signing: Option<&str>, new: &IssuerKeys) -> Value {
    json!({
        "signing_kid": new_signing,
        "previous_signing_kid": old_signing,
        "verifying_kids": new.all_kids(),
    })
}

/// A reload [`apply`] did not put in force: the answer, and the arguments of the `deny` record
/// that audits it.
struct Refusal {
    error: ApiError,
    args: Value,
}

/// What [`apply`] did: decided from the keys the platform chain held under the keyring lock.
struct Applied {
    audit_id: Option<uuid::Uuid>,
    changed: bool,
    added: Vec<String>,
    previous_signing_kid: Option<String>,
}

/// The checks under the keyring lock, the record and the swap, on the blocking pool. `Ok(Err)`
/// is a refusal, or a swap that failed after the record, to audit as a `deny` with the
/// arguments it carries; `Err` an error answered as it is. Whether the reload changes
/// anything, what its record says and what a refusal's `deny` says, come from the keys the
/// platform chain holds under the lock, never from the handler's first read: a takeover may
/// have put others on it in between.
fn apply(
    s: &AppState,
    reloading: tokio::sync::OwnedMutexGuard<()>,
    new: IssuerKeys,
    new_kids: BTreeSet<String>,
    who: AdminIdentity,
    now: OffsetDateTime,
) -> Result<Result<Applied, Refusal>, ApiError> {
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
    // The keys the platform chain holds now, read again under the lock: a takeover may have
    // put others on it since the handler's first read. What it must not drop is judged
    // against the store's keys and the platform key this node installed together (`held`):
    // after a swap whose trust could not be put back, the store may trust the signing key
    // alone. Whether anything changes is the store's alone (`old_kids`), so a reload of the
    // same keys puts such a trust right.
    let platform = TenantId::platform();
    let old_signing = audit.chain_signer_kid(&platform);
    let old_kids = crate::tenancy::key_reload::platform_chain_kids(s);
    let held = crate::tenancy::key_reload::platform_kids_held(s);
    // Who signs the chain.
    let new_signing = new.issuer.detached_signer().kid();
    let refusal = |error: ApiError| {
        Ok(Err(Refusal {
            error,
            args: refusal_args(&new_signing, old_signing.as_deref(), &new),
        }))
    };
    if let Some((tenant, kid)) = clash {
        return refusal(shared(&format!("a key of tenant `{tenant}`"), &kid));
    }
    let others = crate::tenancy::platform::others_now(s, &*audit);
    if let Some(kid) = new_kids.intersection(&others).next() {
        return refusal(shared(
            "a key of the default tenant, of the store's own chain, or of a tenant",
            kid,
        ));
    }
    if let Some(refused) = drop_refusal(old_signing.as_deref(), &held, &new_signing, &new_kids) {
        return refusal(refused);
    }
    let changed = old_signing.as_deref() != Some(new_signing.as_str()) || new_kids != old_kids;
    let added: Vec<String> = new_kids.difference(&old_kids).cloned().collect();
    let args = json!({
        "signing_kid": new_signing,
        "previous_signing_kid": old_signing,
        "changed": changed,
        "verifying_kids": new.all_kids(),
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
            arguments: args.clone(),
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
            #[cfg(test)]
            run_hook(s, |t| &t.during_platform_keys_swap);
            if fault {
                Err(attenuo_audit::AuditError::Storage(
                    "a store fault put in by a test".into(),
                ))
            } else {
                Ok(())
            }
        };
        // A failed swap puts the signer and the trust in force before back in the same term:
        // the store's swap takes the new signer off again when it cannot set the trust, which
        // would leave the platform chain with no signer, and a store fault inside the trust's
        // own step leaves the chain trusting its signer's key alone (on Postgres), which the
        // store's own put-back cannot undo while the fault lasts.
        let trust_before = audit.chain_trust(&platform);
        let installed = s.leadership.change_memory(|_| {
            crate::tenancy::platform::install_with(&*audit, &new, &before_trust)
                .map(|()| s.platform_chain().installed(&new))
                .map_err(|e| {
                    #[cfg(test)]
                    run_hook(s, |t| &t.before_platform_keys_put_back);
                    let signer = audit
                        .chain_set_signer(&platform, s.platform_chain().signer())
                        .map(drop);
                    let trust = audit.chain_apply_trust(&platform, trust_before);
                    (e, PutBack { signer, trust })
                })
        })?;
        if let Err((e, back)) = installed {
            return Ok(Err(swap_failed(&e, &back, args)));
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

/// Where a test hook of [`crate::tenancy::Tenancy`] is kept.
#[cfg(test)]
type HookSlot = std::sync::Mutex<Option<crate::tenancy::TestHook>>;

/// Tests: run the hook `which` of the tenancy, with `platform`, when one is set.
#[cfg(test)]
fn run_hook(s: &AppState, which: impl Fn(&crate::tenancy::Tenancy) -> &HookSlot) {
    if let Some(h) = s.tenancy().and_then(|t| {
        which(t)
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }) {
        h(attenuo_core::tenant::PLATFORM);
    }
}

/// What putting back the keys in force before a failed swap gave: the signer's step and the
/// trust's step, each on its own.
struct PutBack {
    signer: Result<(), attenuo_audit::AuditError>,
    trust: Result<(), attenuo_audit::AuditError>,
}

/// The refusal of a swap that failed (`e`), once the signer and the trust in force before were
/// put back as far as the store allowed (`back`), with `args` (the reload's record's) for its
/// `deny`. A key another chain holds, with both put back, is `422 tenant_key_shared`, and
/// nothing is changed but the record written before the swap. Anything else is a store fault:
/// `500 platform_keys_swap_failed`, whose message says what was put back and what was not.
fn swap_failed(e: &anyhow::Error, back: &PutBack, args: Value) -> Refusal {
    if let Err(b) = &back.signer {
        tracing::error!(error = %b, "the platform chain's signer could not be put back after a failed swap");
    }
    if let Err(b) = &back.trust {
        tracing::error!(error = %b, "the platform chain's verifying keys could not be put back after a failed swap");
    }
    let both = back.signer.is_ok() && back.trust.is_ok();
    if crate::tenancy::platform::is_key_shared(e) && both {
        tracing::warn!(error = %format!("{e:#}"), "the platform keys reload was refused at its swap");
        return Refusal {
            error: ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "tenant_key_shared",
                format!("{e:#}; {UNCHANGED}"),
            ),
            args,
        };
    }
    tracing::error!(error = %format!("{e:#}"), "the platform keys reload failed at its swap");
    let state = match (back.signer.is_ok(), back.trust.is_ok()) {
        (true, true) => "the signer and the verifying keys in force before were put back",
        (true, false) => {
            "the signer in force before was put back, but its verifying keys were not: the \
             platform chain may trust its signing key alone now, so checkpoints of its retired \
             keys do not verify: reload again, or restart the node"
        }
        (false, true) => {
            "the verifying keys in force before were put back, but the signer was not: the \
             platform chain may have no signer now (it writes nothing until it has one): reload \
             again, or restart the node"
        }
        (false, false) => {
            "neither the signer nor the verifying keys in force before could be put back: the \
             platform chain may have no signer and trust no key now (it writes nothing until it \
             has a signer): reload again, or restart the node"
        }
    };
    Refusal {
        error: ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "platform_keys_swap_failed",
            format!(
                "the platform chain's new keys could not be put in force ({e:#}); {state}. The \
                 reload's record was written before the swap. {KEEP_NEW_KEY}"
            ),
        ),
        args,
    }
}

/// What every `platform_keys_swap_failed` says: the new signer was on the store for a moment,
/// so a checkpoint it signed then may be in the platform chain, and only the new key verifies
/// it.
const KEEP_NEW_KEY: &str = "A checkpoint signed with the new key between the swap's steps \
     stays in the platform chain: keep the new key in the platform key's files (as the signing \
     key, or in `previous/`) until a reload succeeds";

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

#[cfg(test)]
mod tests {
    use super::*;

    /// What putting back the signer and the trust gave: each step done or failed.
    fn put_back(signer: bool, trust: bool) -> PutBack {
        let step = |done: bool| {
            if done {
                Ok(())
            } else {
                Err(attenuo_audit::AuditError::Storage(
                    "the store is down".into(),
                ))
            }
        };
        PutBack {
            signer: step(signer),
            trust: step(trust),
        }
    }

    /// A key another chain holds answers `422 tenant_key_shared` only with both steps put
    /// back; with either one failed it is a store fault (`500`), whose message says which
    /// step was put back. Every `500` says to keep the new key.
    #[test]
    fn a_failed_swap_answers_what_was_put_back() {
        let shared = crate::tenancy::platform::key_shared_for_tests("the key is a tenant's");
        let refusal = swap_failed(&shared, &put_back(true, true), json!({}));
        assert_eq!(refusal.error.stable_code(), "tenant_key_shared");
        assert_eq!(refusal.error.status, StatusCode::UNPROCESSABLE_ENTITY);
        for (signer, trust) in [(true, false), (false, true), (false, false)] {
            let refusal = swap_failed(&shared, &put_back(signer, trust), json!({}));
            assert_eq!(
                refusal.error.stable_code(),
                "platform_keys_swap_failed",
                "signer put back {signer}, trust put back {trust}"
            );
        }
        let fault = anyhow::anyhow!("a store fault");
        for (signer, trust, says) in [
            (
                true,
                true,
                "the signer and the verifying keys in force before were put back",
            ),
            (
                true,
                false,
                "the signer in force before was put back, but its verifying keys were not",
            ),
            (
                false,
                true,
                "the verifying keys in force before were put back, but the signer was not",
            ),
            (
                false,
                false,
                "neither the signer nor the verifying keys in force before could be put back",
            ),
        ] {
            let refusal = swap_failed(&fault, &put_back(signer, trust), json!({}));
            assert_eq!(refusal.error.status, StatusCode::INTERNAL_SERVER_ERROR);
            assert_eq!(refusal.error.stable_code(), "platform_keys_swap_failed");
            let detail = &refusal.error.detail;
            assert!(detail.contains(says), "{signer} {trust}: {detail}");
            assert!(detail.contains(KEEP_NEW_KEY), "{detail}");
        }
    }
}

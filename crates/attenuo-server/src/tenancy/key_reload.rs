//! A tenant's keys reload (ADR-0039 section 3; plan PR 7): the function behind
//! `POST /t/{tenant}/admin/keys/reload`, which plan PR 10 mounts. It reads the tenant's key
//! again from where the platform keeps it ([`crate::tenancy::keys::KeySource`]), checks it as
//! the default tenant's keys reload checks its keys, and puts it in force for that tenant
//! alone: its issuer, verifier, JWKS and checkpoint keys, and the signer and the trusted keys
//! of its audit chain. No other tenant's keys and not the platform's are read or changed.
//!
//! A reload never makes a key: a missing signing key is refused. A tenant that has no keys
//! (its key could not be read) gets them from a reload that reads them. A key that shares a
//! `kid` with the platform's keys or another tenant's is refused (`tenant_key_shared`).
//!
//! The record (`admin.keys.reload`, an `allow` or a refused `deny`) goes in the tenant's own
//! audit chain. As the default tenant's, a reload that passed its checks is applied even when
//! its record cannot be written, since it is how a tenant whose signer fails is put right: the
//! action is then logged and counted as unaudited.

use std::collections::BTreeSet;
use std::sync::Arc;

use attenuo_audit::AuditLog;
use attenuo_core::{Decision, TenantId};
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{json, Value};
use time::OffsetDateTime;

use crate::error::ApiError;
use crate::issuer_keys::IssuerKeys;
use crate::operators::AdminIdentity;
use crate::state::AppState;
use crate::tenancy::keys::{kids_of, shared_kid, KeyLoadError};

/// The audit record's tool, as the default tenant's keys reload.
const TOOL: &str = "admin.keys.reload";

/// What the answer says is unchanged after a refusal.
const UNCHANGED: &str = "the tenant's signing key and verifying keys in force are unchanged";

/// The body of a tenant's keys reload: empty, or overrides of two refusals, as for the
/// default tenant (`allow_mismatch` has no meaning here: no config file is read).
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantKeysReloadBody {
    /// Accept a new signing key while the current one is not among the new verifying keys
    /// (`keys_reload_drops_current` without it).
    #[serde(default)]
    pub allow_drop_current: bool,
    /// Accept new verifying keys that leave out a key that signed a checkpoint or anchor the
    /// tenant's chain holds, or signs them now (`keys_reload_drops_audit_key` without it).
    #[serde(default)]
    pub allow_drop_audit_key: bool,
}

/// The `kid`s of the platform's keys (the default tenant's): no tenant may use one.
pub(crate) fn platform_kids(state: &AppState) -> BTreeSet<String> {
    kids_of(&state.tenants().default_tenant().keys())
}

/// The `kid`s of every tenant's keys but `tenant`'s, by tenant.
fn other_tenants_kids(state: &AppState, tenant: &str) -> Vec<(String, BTreeSet<String>)> {
    state
        .tenants()
        .keyring()
        .iter()
        .filter(|(n, _)| n.as_str() != tenant)
        .filter_map(|(n, k)| k.keys().ok().map(|k| (n.clone(), kids_of(&k))))
        .collect()
}

/// Reload the keys of `tenant` (a tenant other than the default) for the operator `who`, and
/// answer as the default tenant's keys reload does, with `tenant` and `issuer` added:
/// `signing_kid`, `previous_signing_kid` (`null` for a tenant that had no keys), `changed`,
/// `verifying_kids`, `added`, `removed`, `audit_signing_kid`, `warnings` and `audit_id`.
///
/// # Errors
///
/// Nothing changes on any error. 409 `reload_unavailable` with tenancy off; 404
/// `tenant_unknown` for a tenant the registry holds no keys for (unknown, never loaded, or
/// the default, whose keys reload is `POST /admin/keys/reload`); 422 `key_file_unreadable`,
/// `key_file_invalid`, `key_duplicate` or `keys_signer_failed` when the key cannot be read
/// (or a missing signing key, which a reload never makes); 422 `tenant_key_shared` for a key
/// of the platform or of another tenant; 422 `keys_reload_drops_current` and
/// `keys_reload_drops_audit_key` without their overrides. The 422s are audited as a `deny` in
/// the tenant's chain.
pub async fn reload_tenant_keys(
    state: &Arc<AppState>,
    tenant: &str,
    who: AdminIdentity,
    opts: TenantKeysReloadBody,
) -> Result<Value, ApiError> {
    let tenancy = state.tenancy().cloned().ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "reload_unavailable",
            "tenancy is off: no tenant other than the default has keys to reload",
        )
    })?;
    let unknown = || {
        ApiError::new(
            StatusCode::NOT_FOUND,
            "tenant_unknown",
            "no such tenant has keys here",
        )
    };
    let id = TenantId::parse(tenant).map_err(|_| unknown())?;
    if id.is_default() {
        return Err(unknown());
    }
    let entry = state.tenants().tenant_keys(tenant).ok_or_else(unknown)?;
    // One reload of this tenant at a time, from reading the key to the swap and its record.
    // Owned, and moved into the blocking task below, as the default tenant's.
    let reloading = Arc::clone(&entry.reload).lock_owned().await;
    // Read again under the lock: a tenants reload may have put another entry in force.
    let entry = state.tenants().tenant_keys(tenant).ok_or_else(unknown)?;
    let now = state.now();
    let current = entry.keys().ok();
    // The `iss`, `aud` and lifetimes in force; for a tenant with no keys, those of its spec.
    let config = match &current {
        Some(k) => k.issuer.config().clone(),
        None => {
            let others = state.tenants().others();
            let spec = others
                .entries
                .get(tenant)
                .and_then(|e| e.spec.clone())
                .ok_or_else(unknown)?;
            crate::tenancy::keys::issuer_config(tenancy.platform(), &spec)
                .map_err(|e| ApiError::internal(format!("{e:#}")))?
        }
    };
    let source = tenancy.key_source().clone();
    let reading = id.clone();
    let read = state
        .blocking(move |s| {
            source
                .load(&reading, config, &s.metrics, false)
                .and_then(|issuer| {
                    IssuerKeys::new(issuer).map_err(|e| KeyLoadError::Signer(format!("{e:#}")))
                })
        })
        .await;
    let new = match read {
        Ok(new) => new,
        Err(e) => {
            let refusal = ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                e.code(),
                format!("tenant `{tenant}`: {e}; {UNCHANGED}"),
            );
            return Err(refused(state, &id, who, json!({}), refusal, now).await);
        }
    };
    let new_signing = new.issuer.key_id();
    let new_kids = new.kids();
    let old_signing = current.as_ref().map(|k| k.issuer.key_id());
    let old_kids = current.as_ref().map(|k| k.kids()).unwrap_or_default();
    let kid_args = || {
        json!({
            "signing_kid": new_signing,
            "previous_signing_kid": old_signing,
            "verifying_kids": new_kids,
        })
    };
    // Never a key of the platform's or of another tenant's.
    let others = other_tenants_kids(state, tenant);
    if let Some(e) = shared_kid(
        tenant,
        &kids_of(&new),
        &platform_kids(state),
        others.iter().map(|(n, k)| (n.as_str(), k.clone())),
    ) {
        // `shared_kid` answers only `KeyLoadError::Shared`.
        let refusal = ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "tenant_key_shared",
            format!("{e}; {UNCHANGED}"),
        );
        return Err(refused(state, &id, who, kid_args(), refusal, now).await);
    }
    if let Some(old) = &old_signing {
        if *old != new_signing && !new_kids.contains(old) && !opts.allow_drop_current {
            let refusal = ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "keys_reload_drops_current",
                format!(
                    "tenant `{tenant}`: the new signing key is kid `{new_signing}` and the current \
                     one, kid `{old}`, is not among its retired keys: every token it signed would \
                     stop verifying at once. Keep it in the tenant's retired keys for an overlap, \
                     or send {{\"allow_drop_current\": true}} to drop it; {UNCHANGED}"
                ),
            );
            return Err(refused(state, &id, who, kid_args(), refusal, now).await);
        }
    }
    // The keys that signed what the tenant's chain holds, and the key that signs it now.
    let stores_tenant = id.clone();
    let audit_kids = state
        .blocking(move |s| {
            let stores = s.stores_of(stores_tenant);
            let mut kids = stores.audit.signing_kids()?;
            kids.extend(stores.audit.checkpoint_signer_kid());
            Ok::<_, attenuo_audit::AuditError>(kids)
        })
        .await?;
    let dropped_audit: Vec<String> = audit_kids
        .into_iter()
        .filter(|k| !new_kids.contains(k))
        .collect();
    if !dropped_audit.is_empty() && !opts.allow_drop_audit_key {
        let mut args = kid_args();
        args["dropped_audit_kids"] = json!(dropped_audit);
        let refusal = ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "keys_reload_drops_audit_key",
            format!(
                "tenant `{tenant}`: the new verifying keys leave out kid {}, which signed \
                 checkpoints or anchors of the tenant's chain (or signs them now): they would no \
                 longer count. Keep it among the tenant's retired keys, or send \
                 {{\"allow_drop_audit_key\": true}} to drop it; {UNCHANGED}",
                dropped_audit
                    .iter()
                    .map(|k| format!("`{k}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
        return Err(refused(state, &id, who, args, refusal, now).await);
    }
    let changed = new_kids != old_kids;
    let added: Vec<String> = new_kids
        .iter()
        .filter(|k| !old_kids.contains(k))
        .cloned()
        .collect();
    let removed: Vec<String> = old_kids
        .iter()
        .filter(|k| !new_kids.contains(k))
        .cloned()
        .collect();
    let mut warnings: Vec<String> = removed
        .iter()
        .map(|kid| {
            format!("tokens of tenant `{tenant}` signed by kid `{kid}`, or rooted under it, no longer verify")
        })
        .collect();
    if !dropped_audit.is_empty() {
        warnings.push(format!(
            "checkpoints and anchors of the tenant's chain signed by kid {} no longer count",
            dropped_audit
                .iter()
                .map(|k| format!("`{k}`"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    let issuer = entry.issuer_url().to_owned();
    let args = json!({
        "tenant": tenant,
        "signing_kid": new_signing,
        "previous_signing_kid": old_signing,
        "changed": changed,
        "verifying_kids": new_kids,
        "added": added,
        "removed": removed,
    });
    let name = tenant.to_owned();
    let answer_signing = new_signing.clone();
    let swapped = changed || current.is_none();
    let (audit_signing_kid, audit_id) = state
        .blocking(move |s| {
            let _reloading = reloading;
            let stores = s.stores_of(id);
            // The record first, in the tenant's chain. A reload that passed its checks stands
            // even when it cannot be recorded (logged and counted), as the default tenant's.
            let record = crate::routes::admin_record(
                &who,
                TOOL,
                Decision::Allow,
                crate::routes::REASON_ADMIN_ACTION,
                Vec::new(),
                args.clone(),
                now,
            );
            let record_id = record.id;
            let logged = serde_json::to_string(&record).unwrap_or_default();
            let appended = if swapped {
                stores.audit.append_with_slack(record)
            } else {
                attenuo_audit::AuditSink::append(stores.audit.as_ref(), record)
            };
            let audit_id = match appended {
                Ok(_) => Some(record_id),
                Err(e) => {
                    crate::routes::log_unaudited(s, &who, TOOL, &args, &logged, &e);
                    None
                }
            };
            if swapped {
                // The verifying set first, then the chain's signer and trust: a checkpoint
                // signed with the new key is never checked against a set without it.
                s.leadership.change_memory(|c| match entry.shared() {
                    Some(shared) => {
                        shared.swap(new, c);
                    }
                    None => {
                        let mut next = (*s.tenants().keyring()).clone();
                        next.insert(name.clone(), Arc::new(entry.with_keys(new)));
                        s.tenants().replace_keyring(c, Arc::new(next));
                    }
                })?;
                let now_in_force = s.tenants().tenant_keys(&name);
                crate::state::install_chain_key(s, &name, now_in_force.as_deref());
                tracing::info!(
                    tenant = %name,
                    signing_kid = %new_signing,
                    changed,
                    "tenant keys reloaded"
                );
            }
            Ok::<_, ApiError>((stores.audit.checkpoint_signer_kid(), audit_id))
        })
        .await?;
    Ok(json!({
        "tenant": tenant,
        "issuer": issuer,
        "signing_kid": answer_signing,
        "previous_signing_kid": old_signing,
        "changed": changed,
        "verifying_kids": new_kids,
        "added": added,
        "removed": removed,
        "audit_signing_kid": audit_signing_kid,
        "warnings": warnings,
        "audit_id": audit_id,
    }))
}

/// Audit a refused reload in the tenant's chain as a `deny` whose reason is the refusal's
/// code, then hand the refusal back. A failure to audit is logged.
async fn refused(
    state: &Arc<AppState>,
    tenant: &TenantId,
    who: AdminIdentity,
    mut args: Value,
    refusal: ApiError,
    now: OffsetDateTime,
) -> ApiError {
    args["tenant"] = json!(tenant.as_str());
    let reason = refusal.stable_code().to_string();
    let tenant = tenant.clone();
    let written = state
        .blocking(move |s| {
            let record = crate::routes::admin_record(
                &who,
                TOOL,
                Decision::Deny,
                &reason,
                Vec::new(),
                args,
                now,
            );
            attenuo_audit::AuditSink::append(s.stores_of(tenant).audit.as_ref(), record)
        })
        .await;
    if let Err(e) = written {
        tracing::error!(error = %e, "a refused tenant keys reload was not audited");
    }
    refusal
}

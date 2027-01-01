//! `POST /admin/keys/reload`: rotate the issuer's signing key, and change the retired keys that
//! still verify, without a restart. What follows the reload and what does not is in
//! [`crate::issuer_keys`].

use std::collections::BTreeSet;
use std::sync::Arc;

use attenuo_audit::AuditLog;
use axum::extract::State;
use axum::http::StatusCode;
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::{json, Value};

use super::admin::{audited_refusal, audited_refusal_with, IDENTITY_SECTIONS};
use super::extract::Body;
use super::Slack;
use crate::delegated_keys::{AdoptError, NOT_WITHDRAWN, WITHDRAW_TOOL};
use crate::error::ApiError;
use crate::external_signer::ExternalKey;
use crate::issuer_keys::{IssuerKeys, KeyFileError, KeyPaths, RetiredKeyFiles};
use crate::operators::AdminIdentity;
use crate::reload_reads::{of_file, CHECK_LIMIT, READ_LIMIT};
use crate::state::AppState;
use crate::tenant::TenantCtx;

/// The audit record's tool.
const TOOL: &str = "admin.keys.reload";

/// What the new signing key is read from, the external signer already connected.
enum Signing {
    /// The issuer whose key `[issuer.vault]`, `[issuer.gcp_kms]` or `[issuer.pkcs11]` holds.
    External(Box<attenuo_token::Issuer>),
    /// `[issuer] private_key_pem_path`, with the settings in force.
    File(attenuo_token::IssuerConfig, std::path::PathBuf),
}

/// The body of `POST /admin/keys/reload`: empty, or overrides of three refusals, and the
/// withdrawal of the delegated token keys.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeysReloadBody {
    /// Accept a new signing key while the current one is not among the new verifying keys:
    /// every token it signed stops verifying at once. Without it that is refused
    /// (`keys_reload_drops_current`).
    #[serde(default)]
    pub allow_drop_current: bool,
    /// Accept new verifying keys that leave out a key that signed an audit checkpoint or prune
    /// anchor the log still holds (or the key that signs them now): `audit verify` then
    /// reports them as signed by an unknown key. Without it that is refused
    /// (`keys_reload_drops_audit_key`).
    #[serde(default)]
    pub allow_drop_audit_key: bool,
    /// Accept a file whose `[issuer]` (but its key files) or `[audit]` differs from the config
    /// in force: without it that is refused (`config_file_mismatch`), since it is most likely
    /// another server's file.
    #[serde(default)]
    pub allow_mismatch: bool,
    /// Withdraw every delegated token key first (ADR-0041 section 2): what one of them signed
    /// verifies no more. It is done whatever becomes of the reload after it.
    #[serde(default)]
    pub withdraw_delegated_keys: bool,
}

/// Whether a keys reload by `who` sent with a drop flag (`drop_flag`) is applied only with its
/// record (D4 of the tenancy design): for a tenant's caller, the default tenant's own
/// operator among them (an operator token with `tenant = "default"`, or a console session
/// whose role there decides the request). A platform caller keeps the break-glass rule.
pub(crate) fn drop_flags_need_record(who: &AdminIdentity, drop_flag: bool) -> bool {
    matches!(who.scope, crate::operators::AdminScope::Tenant(_)) && drop_flag
}

/// Name the limit of signatures now in force and the one before in `named` (the answer or the
/// record of a keys reload), when it is `new`: one that did not change is not named.
fn name_limits(named: &mut Value, new: Option<Option<u32>>, before: Option<u32>) {
    if let Some(limit) = new {
        named["max_signatures_per_second"] = json!(limit);
        named["previous_max_signatures_per_second"] = json!(before);
    }
}

/// Name in `named` (the answer or the record of a keys reload) which of its `verifying_kids` are
/// for the audit log only, `None` when there were none before it and are none after.
fn name_audit_only(named: &mut Value, audit_only: Option<&[String]>) {
    if let Some(kids) = audit_only {
        named["audit_only_kids"] = json!(kids);
    }
}

/// The kids of `all` that verify no token.
fn audit_only_of(all: &[String], token: &[String]) -> Vec<String> {
    let only = all.iter().filter(|k| !token.contains(k));
    only.cloned().collect()
}

/// `POST /admin/keys/reload`: re-read `[issuer] private_key_pem_path` (or `[issuer.vault]`,
/// `[issuer.gcp_kms]` or `[issuer.pkcs11]`), `previous_key_paths` and `previous_audit_key_paths`
/// from the config file the server was started with (the paths as the file on disk gives them
/// now), read those key files (or connect to the external signer again, read its keys and run
/// the self-test), and put the new signing key and the new verifying keys in force in one step.
/// Tokens signed by a key that is still among those that verify tokens keep verifying; new
/// tokens, approval tokens, audit checkpoints and prune anchors are signed with the new key; the
/// JWKS lists the keys that verify tokens. The other settings of `[issuer]` (`issuer`,
/// `audience`, the lifetimes) stay as they are; a section of the file that differs from the one
/// in force is named in `restart_needed` and is not applied.
///
/// Answers the `kid`s only, never a key or a file's content: `signing_kid` and
/// `previous_signing_kid`, `changed` (whether the signing key or the verifying set differs, or what
/// a key of it verifies), `verifying_kids` (the signing key first, those for the audit log only
/// last), `audit_only_kids` (those for the audit log only, which verify no token; left out when
/// there are none now and were none before), the kids `added` to and `removed` from the
/// verifying set, `audit_signing_kid`, `kept_until_restart` (what stays keyed by the startup
/// key: DPoP nonces, subject digests), `restart_needed`, `warnings`, and the id of the audit
/// record. When it changed the limit of signatures (`max_signatures_per_second` of the section
/// that holds the key), also the limit now in force under that name and
/// `previous_max_signatures_per_second`, each `null` for none.
///
/// The delegated token keys (ADR-0041 section 2, `crate::delegated_keys`; no setting turns them on
/// yet) that a key among the new ones certified stay in force until their time, the one that
/// signs too, and the next one is made under the new signing key at once. Those of a key that
/// is not listed any more go with it. With delegated keys the answer has `token_signing_kid`,
/// the one that signs the tokens now, `null` when there is none.
///
/// With `withdraw_delegated_keys` they are all withdrawn before anything else, and then the
/// reload is made. Its answer has `withdrawal` with the `kid`s `withdrawn`, those that were
/// `in_force` (from an hour before on), whether that read failed (`read_failed`), and the id of
/// its own audit record (`admin.keys.withdraw`). When it withdrew none, `warnings` says so, with
/// the time by this server's clock. A reload that is refused after that does not
/// undo the withdrawal: the answer is a 200 with `refused` (`error` and `detail`) and the keys in
/// force, unchanged.
///
/// # Errors
///
/// Nothing changes on any error. 409 `reload_unavailable` when the server was not started
/// from a config file; 500 `config_unreadable` when the file cannot be read (the cause is in
/// the log); 400 `invalid_request` for a body that is not the expected JSON; 422
/// `keys_config_invalid` when the file does not parse as the server's config, sets no
/// `[issuer] private_key_pem_path` and no section of an external signer (a reload never
/// generates a key), or sets more than one; 422 `keys_signer_failed` when the external signer
/// cannot be used; 422
/// `config_file_mismatch` without `allow_mismatch`; 422 `key_file_unreadable`,
/// `key_file_invalid` or `key_duplicate` for a key file that cannot be read (the reads have a
/// time limit of 10 s), holds no Ed25519
/// key of the kind wanted, or holds the same key as another; 422 `tenant_key_shared` for a key
/// that is a tenant's or the platform chain's (with tenancy on; checked under the keyring
/// lock); 404 `tenant_unknown`
/// for a tenant other than the default; 422 `keys_reload_drops_current`
/// without `allow_drop_current`; 422 `keys_reload_drops_audit_key` without
/// `allow_drop_audit_key`; 500 `server_error` when the file cannot be compared with the config
/// in force (not expected). The 422s are audited as a `deny`; the 400, 409 and 500s are not.
pub async fn reload_keys(
    State(state): State<Arc<AppState>>,
    tenant: TenantCtx,
    Extension(who): Extension<AdminIdentity>,
    Body(body): Body,
) -> Result<Json<Value>, ApiError> {
    platform_tenant_only(tenant.id())?;
    let opts: KeysReloadBody = if body.is_empty() {
        KeysReloadBody::default()
    } else {
        super::parse_json(&body)?
    };
    if !opts.withdraw_delegated_keys {
        let mut answer = reload_from_file(&state, &tenant, who, &opts).await?;
        name_token_key(&state, &tenant, &mut answer).await;
        return Ok(Json(answer));
    }
    // First, and with nothing of the file, the key service or a reload that waits for them: they
    // may be what is wrong.
    let (asker, needs_record) = (who.clone(), drop_flags_need_record(&who, true));
    let withdrawal = tenant
        .blocking(&state, move |state, _| {
            state.delegated_keys().withdraw(&asker, needs_record)
        })
        .await;
    let withdrawal = match withdrawal {
        Ok(withdrawal) => withdrawal,
        Err(e) => {
            // Only what the store did not take is a refusal of the withdrawal itself.
            if e.stable_code() == NOT_WITHDRAWN {
                let path = state.config_path.clone().unwrap_or_default();
                let now = state.now();
                return Err(
                    audited_refusal(&state, &tenant, who, WITHDRAW_TOOL, &path, e, now).await,
                );
            }
            return Err(e);
        }
    };
    // The keys are gone. A reload that is refused now changes nothing of that, so it is answered
    // beside it and not in its place.
    let mut answer = match reload_from_file(&state, &tenant, who, &opts).await {
        Ok(answer) => answer,
        Err(refusal) => nothing_reloaded(&state, &tenant, &refusal),
    };
    if let (Some(none), Some(warnings)) =
        (withdrawal.found_none(), answer["warnings"].as_array_mut())
    {
        warnings.push(json!(none));
    }
    answer["withdrawal"] = json!({
        "withdrawn": withdrawal.withdrawn,
        "in_force": withdrawal.in_force,
        "read_failed": withdrawal.read_failed,
        "audit_id": withdrawal.audit_id,
    });
    name_token_key(&state, &tenant, &mut answer).await;
    Ok(Json(answer))
}

/// Where delegated keys sign the tokens, name the one that signs now in `answer`, after another
/// try to make one when there is none: `token_signing_kid`, `null` while no token is signed. Not
/// at a takeover, which makes its key once it is promoted.
async fn name_token_key(state: &Arc<AppState>, tenant: &TenantCtx, answer: &mut Value) {
    if state.delegated_keys().delegates() && !crate::delegated_keys::in_takeover() {
        let kid = tenant
            .blocking(state, |state, _| state.delegated_keys().sign_again())
            .await;
        answer["token_signing_kid"] = json!(kid);
    }
}

/// The answer of a request whose withdrawal was made and whose reload was refused: the keys in
/// force, unchanged, and the refusal.
fn nothing_reloaded(state: &AppState, tenant: &TenantCtx, refusal: &ApiError) -> Value {
    let keys = tenant.keys();
    let (kid, kids) = (keys.issuer.key_id(), keys.all_kids());
    let detail = &refusal.detail;
    tracing::warn!(
        code = refusal.stable_code(),
        %detail,
        "the delegated token keys were withdrawn, and the keys reload after it was refused"
    );
    let kept_until_restart: &[&str] = if kid == state.startup_kid {
        &[]
    } else {
        &state.startup_key_uses
    };
    let audit_only = audit_only_of(&kids, &keys.token_config_kids());
    let mut answer = json!({
        "signing_kid": kid,
        "previous_signing_kid": kid,
        "changed": false,
        "verifying_kids": kids,
        "added": [],
        "removed": [],
        "audit_signing_kid": tenant.stores.audit.checkpoint_signer_kid(),
        "kept_until_restart": kept_until_restart,
        "restart_needed": [],
        "warnings": [],
        "audit_id": null,
        "refused": { "error": refusal.stable_code(), "detail": detail },
    });
    name_audit_only(
        &mut answer,
        (!audit_only.is_empty()).then_some(audit_only.as_slice()),
    );
    answer
}

/// The reload of [`reload_keys`]: its answer, or its refusal, which changed nothing.
async fn reload_from_file(
    state: &Arc<AppState>,
    tenant: &TenantCtx,
    who: AdminIdentity,
    opts: &KeysReloadBody,
) -> Result<Value, ApiError> {
    // Only the default tenant's own operator (a credential scoped to `default`) is a tenant
    // caller; see `taken` below.
    let flags_need_record =
        drop_flags_need_record(&who, opts.allow_drop_current || opts.allow_drop_audit_key);
    let path = state.config_path.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "reload_unavailable",
            "the server was not started from a config file; there is nothing to reload",
        )
    })?;
    // One reload at a time, from reading the file to the swap and its audit record. An owned
    // guard, moved into the blocking task below: it is freed when that task ends, even when
    // this request is dropped while the task runs.
    let reloading = std::sync::Arc::clone(&tenant.keys_reload)
        .lock_owned()
        .await;
    let text = state
        .reload_reads
        .text(&path)
        .await
        .map_err(|e| ApiError::internal(e).with_code("config_unreadable"))?;
    let now = state.now();
    let unchanged = "the signing key and the verifying keys in force are unchanged";
    let (file, env_set) =
        match crate::config::Config::reparse_with_overrides(&text, std::env::vars_os()) {
            Ok(parsed) => parsed,
            Err(e) => {
                let refusal = ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "keys_config_invalid",
                    format!("{e:#}; {unchanged}"),
                );
                return Err(audited_refusal(state, tenant, who, TOOL, &path, refusal, now).await);
            }
        };
    let token_signing =
        check_source(state, &file.issuer).and_then(|()| file.issuer.delegated_key_times());
    if let Err(e) = &token_signing {
        let refusal = ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "keys_config_invalid",
            format!("{e:#}; {unchanged}"),
        );
        return Err(audited_refusal(state, tenant, who, TOOL, &path, refusal, now).await);
    }
    let external = ExternalKey::of(&file.issuer);
    // The limit the file gives the server's signers. A file with neither section says nothing
    // about it: tenants may still sign through the connection of the start, and keep the limit
    // in force. Only a keys reload changes it, and this one holds their lock.
    let limit = external
        .as_ref()
        .map(ExternalKey::max_signatures_per_second);
    let source = match (external, &file.issuer.private_key_pem_path) {
        (Some(key), _) => Source::External(key),
        (None, Some(path)) => Source::File(path.clone()),
        (None, None) => {
            let refusal = ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "keys_config_invalid",
                format!(
                    "the file sets no [issuer] private_key_pem_path: a reload reads the signing key \
                     from a file and never generates one (or from Vault, with [issuer.vault], from \
                     Google Cloud KMS, with [issuer.gcp_kms], or from an HSM, with \
                     [issuer.pkcs11]); {unchanged}"
                ),
            );
            return Err(audited_refusal(state, tenant, who, TOOL, &path, refusal, now).await);
        }
    };
    // Not expected to fail: the config serialized at startup. Without the comparison the
    // mismatch check cannot be made, so nothing is applied.
    let sections = file.section_digests().map_err(|e| {
        ApiError::internal(format!(
            "the file could not be compared with the config in force ({e:#}); {unchanged}"
        ))
    })?;
    let restart_needed = state.config_sections.differing(&sections);
    let foreign: Vec<&str> = IDENTITY_SECTIONS
        .into_iter()
        .filter(|s| restart_needed.iter().any(|r| r == s))
        .collect();
    if !foreign.is_empty() && !opts.allow_mismatch {
        let refusal = ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "config_file_mismatch",
            format!(
                "the file's {} differs from the running config: it may be another server's \
                 file. Send {{\"allow_mismatch\": true}} (attenuo admin key reload \
                 --allow-mismatch) to reload its keys anyway; {unchanged}",
                foreign.join(" and ")
            ),
        );
        return Err(audited_refusal(state, tenant, who, TOOL, &path, refusal, now).await);
    }

    let current = tenant.keys();
    let retired = RetiredKeyFiles::of(&file.issuer);
    // The files a keys reload reads, by name: an error about their reading says which.
    let key_files = file
        .issuer
        .private_key_pem_path
        .iter()
        .chain(retired.paths())
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    // The `iss`, `aud` and lifetimes in force: only the keys change.
    let config = current.issuer.config().clone();
    let signing = match source {
        Source::External(key) => {
            let section = key.section();
            // Connecting and the self-test wait on the key service or the HSM: off the async
            // workers.
            let connecting = std::sync::Arc::clone(state);
            let connected = state
                .reload_reads
                .within(&of_file(section, &text), CHECK_LIMIT, async move {
                    connecting
                        .blocking(move |s| {
                            let tenant = crate::tenant::DEFAULT_TENANT;
                            key.issuer(config, tenant, &s.signature_limiter, &s.metrics)
                        })
                        .await
                        .map_err(|e| format!("{e:#}"))
                })
                .await
                .map_err(|e| format!("connecting to {section}: {e}"))
                .and_then(|connected| connected);
            match connected {
                Ok(issuer) => Signing::External(Box::new(issuer)),
                Err(e) => {
                    let refusal = ApiError::new(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "keys_signer_failed",
                        format!("{e}; {unchanged}"),
                    );
                    return Err(
                        audited_refusal(state, tenant, who, TOOL, &path, refusal, now).await,
                    );
                }
            }
        }
        Source::File(path) => Signing::File(config, path),
    };
    let read = state
        .reload_reads
        .within(&key_files, READ_LIMIT, async move {
            match signing {
                Signing::External(issuer) => {
                    crate::issuer_keys::read_previous_key_files(*issuer, &retired).await
                }
                Signing::File(config, path) => {
                    crate::issuer_keys::read_key_files(config, &path, &retired).await
                }
            }
        })
        .await;
    let read = match read {
        Ok(read) => read,
        Err(e) => {
            let refusal = ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "key_file_unreadable",
                format!("reading the key files {key_files}: {e}; {unchanged}"),
            );
            return Err(audited_refusal(state, tenant, who, TOOL, &path, refusal, now).await);
        }
    };
    let issuer = match read {
        Ok(issuer) => issuer,
        Err(e) => {
            let detail = format!("{e}; {unchanged}");
            let refusal = match e {
                KeyFileError::Unreadable { .. } => ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "key_file_unreadable",
                    detail,
                ),
                KeyFileError::Invalid { .. } => {
                    ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "key_file_invalid", detail)
                }
                KeyFileError::Duplicate { .. } | KeyFileError::AuditKeyInUse { .. } => {
                    ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "key_duplicate", detail)
                }
            };
            return Err(audited_refusal(state, tenant, who, TOOL, &path, refusal, now).await);
        }
    };
    let new = IssuerKeys::new(issuer)
        .map_err(|e| ApiError::internal(format!("{e:#}")))?
        .with_paths(KeyPaths::of(&file.issuer))
        // The lifetimes in force stay: a reload changes keys, not `[issuer]` lifetimes.
        .with_max_ttl(current.max_ttl());
    let (old_signing, new_signing) = (current.issuer.key_id(), new.issuer.key_id());
    // Every key, whatever it is for, and by what each verifies: a token, or the audit log.
    let (old_kids, new_kids) = (current.all_kids(), new.all_kids());
    let (old_token_kids, new_token_kids) = (current.token_config_kids(), new.token_config_kids());
    let new_audit_kids = new.audit_kids();
    let audit_only = audit_only_of(&new_kids, &new_token_kids);
    let had_audit_only = !audit_only_of(&old_kids, &old_token_kids).is_empty();
    let audit_only = (had_audit_only || !audit_only.is_empty()).then_some(audit_only);
    let kid_args = || {
        let mut args = json!({
            "signing_kid": new_signing,
            "previous_signing_kid": old_signing,
            "verifying_kids": new_kids,
        });
        name_audit_only(&mut args, audit_only.as_deref());
        args
    };

    // Listed as dropped and among the keys read: one of the two is a mistake.
    let listed = file.issuer.dropped_audit_kids.clone();
    if let Err(e) = crate::key_change::check_dropped(&new, &listed) {
        let refusal = ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "keys_config_invalid",
            format!("{e}; {unchanged}"),
        );
        return Err(audited_refusal(state, tenant, who, TOOL, &path, refusal, now).await);
    }

    // Every live token signed by the current key would stop verifying at once.
    if new_signing != old_signing
        && !new_token_kids.contains(&old_signing)
        && !opts.allow_drop_current
    {
        let refusal = ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "keys_reload_drops_current",
            format!(
                "the new signing key is kid `{new_signing}` and the current one, kid \
                 `{old_signing}`, is not in [issuer] previous_key_paths: every token it signed \
                 would stop verifying at once. List the current key file in previous_key_paths \
                 for an overlap, or send {{\"allow_drop_current\": true}} (attenuo admin key \
                 reload --allow-drop-current) to drop it; {unchanged}"
            ),
        );
        return Err(audited_refusal_with(
            state,
            tenant,
            who,
            TOOL,
            &path,
            kid_args(),
            refusal,
            now,
        )
        .await);
    }

    // Without keys for the audit log only, the texts below are those of before there were any.
    let audit_list = [current.paths(), new.paths()]
        .iter()
        .any(|p| !p.previous_audit.is_empty());
    // Keys that signed what the audit log holds, and the key that signs it now.
    let audit_kids = tenant
        .blocking(state, move |_, tenant| {
            let mut kids = tenant.stores.audit.signing_kids()?;
            kids.extend(tenant.stores.audit.checkpoint_signer_kid());
            Ok::<_, attenuo_audit::AuditError>(kids)
        })
        .await?;
    let unknown = audit_kids
        .into_iter()
        .filter(|k| !new_audit_kids.contains(k));
    // A key the file lists as dropped is not asked for.
    let (mut dropped_audit, left_out) = crate::key_change::without_dropped(unknown, &listed);
    if !dropped_audit.is_empty() && !opts.allow_drop_audit_key {
        let mut args = kid_args();
        args["dropped_audit_kids"] = json!(dropped_audit);
        let lists = if audit_list {
            "previous_audit_key_paths (previous_key_paths only if the tokens it signed must go on verifying)"
        } else {
            "previous_key_paths"
        };
        let refusal = ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "keys_reload_drops_audit_key",
            format!(
                "the new verifying keys leave out kid {}, which signed audit checkpoints or \
                 anchors the log holds (or signs them now): `audit verify` would report them as \
                 signed by an unknown key. Keep its file in [issuer] {lists}, or send \
                 {{\"allow_drop_audit_key\": true}} (attenuo admin key reload \
                 --allow-drop-audit-key) to drop it; {unchanged}",
                backquoted(&dropped_audit)
            ),
        );
        return Err(
            audited_refusal_with(state, tenant, who, TOOL, &path, args, refusal, now).await,
        );
    }

    dropped_audit.extend(left_out.iter().cloned());

    // A key that moves from one list to the other changes what is trusted, though the same keys
    // are known.
    let changed = new_kids != old_kids
        || new_token_kids != old_token_kids
        || new_audit_kids != current.audit_kids();
    let added: Vec<&String> = new_kids.iter().filter(|k| !old_kids.contains(k)).collect();
    let removed: Vec<&String> = old_kids.iter().filter(|k| !new_kids.contains(k)).collect();
    // Also of a key that is for the audit log only from now on, which is not `removed`.
    let mut warnings: Vec<String> = old_token_kids
        .iter()
        .filter(|kid| !new_token_kids.contains(kid))
        .map(|kid| {
            // A child token's `ou_sig` is checked under the key its `ou_kid` names, so a
            // token signed by a kept key but rooted under this one stops verifying too.
            if *kid == old_signing {
                format!(
                    "tokens signed by kid `{kid}`, or rooted under it (ou_kid), no longer \
                     verify: their agents must get new ones"
                )
            } else {
                format!(
                    "tokens signed by the retired kid `{kid}`, or rooted under it (ou_kid), no \
                     longer verify"
                )
            }
        })
        .collect();
    // The other way: a known key that verified no token before. Whether it signed any before it
    // was for the log only is not known here.
    let again = |k: &&String| old_kids.contains(k) && !old_token_kids.contains(k);
    for kid in new_token_kids.iter().filter(again) {
        warnings.push(format!(
            "kid `{kid}` was for the audit log only and verifies tokens from now on: also those \
             it signed before, if any, until they expire"
        ));
    }
    // A key path set by the environment wins over the file at a reload as at startup, so an
    // edit of that line in the file does nothing.
    for o in env_set
        .iter()
        .filter(|o| KEY_PATH_KEYS.contains(&o.key.as_str()))
    {
        warnings.push(format!(
            "{} comes from the environment ({}), not from the file: an edit of that line in \
             the file has no effect while the variable is set",
            o.key, o.variable
        ));
    }
    if token_signing.is_ok_and(|times| times != state.delegated_keys().times()) {
        warnings.push(
            "token_signing, delegated_key_lifetime_seconds and jwks_publish_ahead_seconds are \
             read at a start only: the file's are not in force before a restart"
                .into(),
        );
    }
    if !dropped_audit.is_empty() {
        warnings.push(format!(
            "audit checkpoints and anchors signed by kid {} no longer verify against the {}",
            backquoted(&dropped_audit),
            if audit_list { "audit keys" } else { "JWKS" }
        ));
    }
    if !left_out.is_empty() {
        warnings.push(format!(
            "the check of the keys left out kid {}, which {} lists",
            backquoted(&left_out),
            crate::key_change::DROPPED
        ));
    }
    // An issuer held by a key service or an HSM was connected again for this reload: a new token file,
    // CA file, PIN file, address or timeout is in the new client, so it goes in force even when
    // the keys are the same.
    let reconnected = new.issuer.signer_backend().is_some();
    let other_paths = new.paths() != current.paths();
    // Whether the reload put anything in force: one that did not uses no checkpoint slack.
    let swapped = changed || reconnected || other_paths;
    // What stays keyed by the startup key, once the signing key is another.
    let kept_until_restart: &[&str] = if new_signing == state.startup_kid {
        &[]
    } else {
        &state.startup_key_uses
    };
    for w in &warnings {
        tracing::warn!(warning = ?w, "keys reload");
    }
    let limit_before = state.signature_limiter.rate();
    // Both limits, when the reload changes it: in the answer, the log line and the record.
    let new_limit = limit.filter(|l| *l != limit_before);
    let mut args = json!({
        "path": path,
        "signing_kid": new_signing,
        "previous_signing_kid": old_signing,
        "changed": changed,
        "verifying_kids": new_kids,
        "added": added,
        "removed": removed,
        "restart_needed": restart_needed,
    });
    name_audit_only(&mut args, audit_only.as_deref());
    name_limits(&mut args, new_limit, limit_before);
    // The reload stands even if it cannot be recorded: it is how a failing signer is put
    // right, and it uses the audit log's checkpoint slack ([`audit_taken_action`]) when it put
    // something in force. One that changed nothing does not: its record is appended as any
    // other, and goes unaudited (logged and counted) when that fails.
    let slack = if swapped { Slack::Use } else { Slack::No };
    // Every swap, its log line and its audit record in one task on the blocking pool: the
    // signer swap waits for a checkpoint or prune transaction that holds the key (a short one,
    // but a disk write), and tokio runs a blocking task to its end even when this request is
    // dropped, so a client that goes away cannot leave the keys swapped without the record.
    // Nothing between here and the task's spawn yields.
    let logged = (
        new_signing.clone(),
        old_signing.clone(),
        added.iter().map(|k| (*k).clone()).collect::<Vec<String>>(),
        removed
            .iter()
            .map(|k| (*k).clone())
            .collect::<Vec<String>>(),
    );
    let restart = restart_needed.clone();
    let in_tenant = tenant.clone();
    let new_kid_set: BTreeSet<String> = new_kids.iter().cloned().collect();
    let who_refused = who.clone();
    let subject = who.subject();
    let shared_args = kid_args();
    let logged_audit_only = audit_only.clone();
    let done = tenant
        .blocking(state, move |state, tenant| {
            let _reloading = reloading;
            // From the check below to the swaps, under the keyring lock: no tenant's keys
            // reload can put one of these keys in force meanwhile, nor this reload one of a
            // tenant's.
            let (keyring, clash) =
                crate::tenancy::key_reload::lock_for_platform_keys(state, &new_kid_set);
            // A key of the platform chain is never the default tenant's: the platform chain
            // signs with a key of its own only (D2 of the tenancy design), at a takeover too.
            // A takeover has read that key and may not have installed it yet.
            let mut of_platform = crate::tenancy::key_reload::platform_kids_held(state);
            of_platform.extend(state.platform_chain().read_kids());
            if let Some(kid) = of_platform.intersection(&new_kid_set).next() {
                return Ok(Err(ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "tenant_key_shared",
                    format!(
                        "the key `{kid}` is a key of the platform chain: the default tenant \
                         signs and verifies with keys of its own only; {unchanged}"
                    ),
                )));
            }
            let takeover = matches!(
                crate::cluster::Scope::current(),
                Some(crate::cluster::Scope::Takeover { .. })
            );
            if clash.is_some() && takeover {
                // A takeover: the keys on this node's disk win. A tenant that still holds one
                // of them here (a key it gave up on the old leader, which the platform took
                // since) fails closed now, and its keys are read again later in the takeover,
                // the platform's checked first.
                crate::tenancy::key_reload::platform_keys_win(state, &new_kid_set)?;
            } else if let Some((tenant, kid)) = clash {
                return Ok(Err(ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "tenant_key_shared",
                    format!(
                        "the key `{kid}` is a key of tenant `{tenant}`: the platform signs and \
                         verifies with keys of its own only; {unchanged}"
                    ),
                )));
            }
            // The delegated token keys, held until the swap: nobody makes, uses or withdraws one
            // meanwhile. Before the audit signer below and not after it: the record of a new key
            // or of a withdrawal is written under this lock and may wait for that signer, so the
            // other order could leave each waiting for the other. A withdrawal therefore waits
            // for the signatures of the record below (`crate::delegated_keys::Manager` says for
            // how long).
            let mut adopting = state.delegated_keys().adopting();
            let new = match adopting.keys(new) {
                Ok(new) => new,
                Err(AdoptError::Delegated(kid, list)) => {
                    return Ok(Err(ApiError::new(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "key_file_delegated",
                        format!(
                            "[issuer] {list} lists the key `{kid}`, which was a \
                             delegated token key of this server: such a key is trusted for the \
                             time of its certificate only, and never for the audit log. Take \
                             its file out of the list; {unchanged}"
                        ),
                    )));
                }
                Err(AdoptError::Failed(e)) => {
                    return Err(ApiError::internal(format!("{e:#}; {unchanged}")));
                }
            };
            // What the swaps wait for or read is done first, with no lock of the leadership
            // held: the signer swap waits for a checkpoint or prune transaction that holds
            // the key (and holds the next ones off until it is committed or dropped), and the
            // trust plan reads which keys signed the log's rows. A plan that cannot be read
            // fails the reload, and nothing is swapped.
            let signer = (changed || reconnected)
                .then(|| {
                    tenant
                        .stores
                        .audit
                        .prepare_checkpoint_signer(new.issuer.detached_signer())
                })
                .transpose()
                .unwrap_or_else(|e| {
                    // Not expected: the server always signs checkpoints.
                    tracing::error!(error = %e, "the audit checkpoint signer was not swapped");
                    None
                });
            // A takeover trusts what the file lists, and a key the file dropped only up to
            // the ceiling a leader stored when it dropped it (Postgres: a row signed by a key
            // the file lists, the lowest of them): never a ceiling read from the log, which
            // would count rows the key's holder inserted after another node dropped it. With
            // no such row the key is not trusted at all. The leader that drops a key keeps
            // it under a ceiling from its own trust, checked against the rows it reads now
            // and never above a stored one, unless that is 0.
            let trust = if matches!(
                crate::cluster::Scope::current(),
                Some(crate::cluster::Scope::Takeover { .. })
            ) {
                tenant
                    .stores
                    .audit
                    .listed_checkpoint_trust(&new.checkpoint_keys)?
            } else {
                tenant
                    .stores
                    .audit
                    .plan_checkpoint_trust(&new.checkpoint_keys)?
            };
            // The record, before the swap. On a leader on Postgres the digests in force with
            // these keys and the ceiling of every key the file dropped, both signed with the
            // new signing key (a standby with the new file checks them with it), commit with
            // it in one transaction; a failure refuses the reload. A reload that drops no key
            // is applied even when its record cannot be written (how the signer is fixed);
            // one that drops a key is applied only with its record and its ceilings.
            let new_signer = new.issuer.detached_signer();
            let (in_force, audit_id) = crate::cluster_status::record_reload(
                state,
                "keys",
                crate::cluster_status::keys_digest(&new),
                Some(&new_signer),
                Some((&trust, &new.checkpoint_keys)),
                crate::cluster_status::ReloadRecord {
                    actor: who,
                    tool: TOOL,
                    arguments: args,
                    now,
                    // D4 of the tenancy design: the drop flags follow the caller. A platform
                    // caller (`[admin] token`, a platform admin with an access, the takeover,
                    // and every credential with tenancy off) keeps the break-glass rule: the
                    // reload stands without its record. The default tenant's own operator
                    // gets a tenant's rule: a reload sent with a drop flag is applied only
                    // with its record, as `POST /t/{tenant}/admin/keys/reload`.
                    taken: (!flags_need_record).then_some(slack),
                    chain: crate::routes::RecordChain::Default,
                },
            )?;
            // Only while the request's term is the one served (a takeover's reload: while it
            // runs), checked under the reload lock, right before the swaps.
            state.leadership.change_memory(|c| {
                if !changed && !reconnected && other_paths {
                    // The same keys from other files: only what an agents reload compares
                    // changes.
                    in_tenant.keys.swap(new, c);
                } else if changed || reconnected {
                    // The verifying set first, then the audit signer: a checkpoint signed with
                    // the new key is never checked against a set without it. A request in
                    // flight finishes with the snapshot it took.
                    in_tenant.keys.swap(new, c);
                    if let Some(Err(e)) = signer.map(attenuo_audit::SignerSwap::commit) {
                        tracing::error!(error = %e, "the audit checkpoint signer was not swapped");
                    }
                }
                if let Some(limit) = limit {
                    state.signature_limiter.set_rate(limit);
                }
                // The audit log trusts the keys the file lists, the previous ones too, and no
                // other (its own signer stays trusted); a key the file dropped stays trusted
                // only for the rows it signed before (its ceiling): checkpoints another node
                // signed with the listed keys (a leader that rotated its key while this node
                // stood by) verify here from now on, and new ones of a key the file dropped
                // do not.
                tenant.stores.audit.apply_checkpoint_trust(trust);
            })?;
            if swapped {
                state.delegated_keys().adopted(adopting);
            }
            if let Some(w) = in_force {
                w.done();
            }
            let (new_signing, old_signing, added, removed) = logged;
            tracing::info!(
                signing_kid = %new_signing,
                previous_signing_kid = %old_signing,
                changed,
                added = ?added,
                removed = ?removed,
                restart_needed = ?restart,
                "issuer keys reloaded"
            );
            if let Some(kids) = &logged_audit_only {
                tracing::info!(audit_only_kids = ?kids, "the keys for the audit log only");
            }
            if let Some(limit) = new_limit {
                let shown = |l: Option<u32>| l.map_or("none".to_owned(), |l| l.to_string());
                tracing::info!(
                    max_signatures_per_second = %shown(limit),
                    previous_max_signatures_per_second = %shown(limit_before),
                    "the limit of signatures a second (max_signatures_per_second) changed"
                );
            }
            // Who signs through the limit, and whether it is enough for them, once more.
            state.signers_changed(
                &state
                    .shares_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            );
            let kid = tenant.stores.audit.checkpoint_signer_kid();
            // This may wait for signatures: no other change of keys waits with it.
            drop(keyring);
            // The next start compares the log's newest checkpoint with the keys.
            let settled = if changed {
                let keys = tenant.keys();
                crate::key_change::settle_reload(
                    &tenant.stores.audit,
                    &keys.checkpoint_keys,
                    &keys.issuer.key_id(),
                    &subject,
                )
            } else {
                Ok(())
            };
            Ok::<_, ApiError>(Ok((kid, audit_id, settled)))
        })
        .await?;
    let (audit_signing_kid, audit_id, settled) = match done {
        Ok(done) => done,
        Err(refusal) => {
            return Err(audited_refusal_with(
                state,
                tenant,
                who_refused,
                TOOL,
                &path,
                shared_args,
                refusal,
                now,
            )
            .await);
        }
    };
    if let Err(why) = settled {
        warnings.push(crate::key_change::not_settled(
            "a start refuses the keys",
            &why,
        ));
    }
    warnings.extend(state.signature_limiter.crowded().map(|c| c.to_string()));
    let mut answer = json!({
        "signing_kid": new_signing,
        "previous_signing_kid": old_signing,
        "changed": changed,
        "verifying_kids": new_kids,
        "added": added,
        "removed": removed,
        "audit_signing_kid": audit_signing_kid,
        "kept_until_restart": kept_until_restart,
        "restart_needed": restart_needed,
        "warnings": warnings,
        "audit_id": audit_id,
    });
    name_audit_only(&mut answer, audit_only.as_deref());
    name_limits(&mut answer, new_limit, limit_before);
    Ok(answer)
}

/// `Ok` for the default tenant, whose keys this reload reads from the config file; for any
/// other, `404 tenant_unknown`: a tenant's keys reload is its own
/// ([`crate::tenancy::key_reload::reload_tenant_keys`]) and reads no config file.
pub(crate) fn platform_tenant_only(tenant: &attenuo_core::TenantId) -> Result<(), ApiError> {
    if tenant.is_default() {
        return Ok(());
    }
    Err(ApiError::new(
        StatusCode::NOT_FOUND,
        "tenant_unknown",
        "this reload is the default tenant's; a tenant's keys are reloaded by its own keys \
         reload",
    ))
}

/// What `[issuer]` of the config file may not say on this server, found before a key is read
/// or a signer is asked: by a keys reload, and by a report of this node's files
/// ([`crate::cluster_status::on_disk`]), which reads no key of an external signer and must not
/// pass over a file that a takeover would refuse.
///
/// # Errors
///
/// Two sources of the signing key; the key in Google Cloud KMS or in an HSM with tenancy on.
pub(crate) fn check_source(
    state: &AppState,
    issuer: &crate::config::IssuerSection,
) -> anyhow::Result<()> {
    crate::issuer_load::check_key_source(issuer)?;
    crate::external_signer::check_tenancy(issuer, state.tenancy().is_some())
}

/// Where a reload takes the signing key from.
enum Source {
    /// `[issuer.vault]`, `[issuer.gcp_kms]` or `[issuer.pkcs11]`.
    External(ExternalKey),
    /// `[issuer] private_key_pem_path`.
    File(std::path::PathBuf),
}

/// The `[issuer]` keys that name key files, as an [`crate::config::EnvOverride`] names them.
/// (`[issuer.vault]` keys can be set from the environment too; they are not key files.)
const KEY_PATH_KEYS: [&str; 3] = [
    "[issuer] private_key_pem_path",
    "[issuer] previous_key_paths",
    "[issuer] previous_audit_key_paths",
];

/// `` `a`, `b` `` for a refusal's text.
fn backquoted(kids: &[String]) -> String {
    let set: BTreeSet<&String> = kids.iter().collect();
    set.into_iter()
        .map(|k| format!("`{k}`"))
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, TenancySection};
    use crate::state::AppState;
    use tower::ServiceExt as _;

    /// With tenancy on, a reload to `[issuer.gcp_kms]` or `[issuer.pkcs11]` is refused by its
    /// section, as a start refuses it; one of `[issuer.vault]` with a limit gets as far as the
    /// token file. The report of the node's files says the same of a refused file, since a
    /// takeover would refuse it.
    #[tokio::test]
    async fn a_reload_to_google_or_an_hsm_is_refused_with_tenancy() {
        let tmp = tempfile::tempdir().unwrap();
        let tenants = tmp.path().join("tenants");
        std::fs::create_dir(&tenants).unwrap();
        let admin = uuid::Uuid::new_v4().simple().to_string();
        let base = format!(
            "[server]\nlisten = \"127.0.0.1:0\"\npublic_url = \"https://attenuo.example\"\n\
             [admin]\nserve_on_main_listener = true\ntoken = \"{admin}\"\n"
        );
        let path = tmp.path().join("attenuo.toml");
        std::fs::write(&path, &base).unwrap();
        let mut config = Config::load(&path).unwrap();
        // The platform's own keys and the platform chain's are in Vault, as the tenants' are.
        let in_vault = crate::vault_for_tests::TestVault::start();
        config.issuer.vault = Some(in_vault.issuer());
        config.tenancy = Some(TenancySection {
            enabled: true,
            directory: Some(tenants),
            egress_allow: vec!["10.0.0.0/8".into()],
            vault: Some(in_vault.tenancy(&[])),
            ..TenancySection::default()
        });
        let state = Arc::new(AppState::from_config_with_tenancy_for_tests(&config).unwrap());
        let app = crate::router(Arc::clone(&state), config.upstreams.clone(), &config);
        // Nothing listens there, and the token file is missing: neither is read.
        let vault = "[issuer.vault]\naddress = \"https://127.0.0.1:1\"\nkey = \"k\"\n\
                     key_version = 1\nexpected_kids = []\ntoken_path = \"missing\"\n";
        let limited = format!("{vault}max_signatures_per_second = 50\n");
        // Google Cloud KMS and an HSM hold the key of a server with one tenant only (ADR-0041).
        let kms = "[issuer.gcp_kms]\n\
                   key = \"projects/p/locations/global/keyRings/r/cryptoKeys/k\"\n\
                   key_version = 1\nexpected_kids = []\ntoken_signing = \"direct\"\n\
                   max_signatures_per_second = 50\ncredentials = \"metadata\"\n";
        let hsm = "[issuer.pkcs11]\nmodule_path = \"/none.so\"\nmodule_sha256 = \"00\"\n\
                   slot_label = \"a\"\npin_path = \"pin\"\nexpected_kids = []\n";
        for (section, want, in_config) in [
            (&*limited, "token_path", false),
            (vault, "token_path", false),
            (
                kms,
                "[issuer.gcp_kms] is not supported with [tenancy] enabled",
                true,
            ),
            (
                hsm,
                "[issuer.pkcs11] is not supported with [tenancy] enabled",
                true,
            ),
        ] {
            std::fs::write(&path, format!("{base}{section}")).unwrap();
            let request = axum::http::Request::post("/admin/keys/reload")
                .header("authorization", format!("Bearer {admin}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from("{\"allow_mismatch\": true}"))
                .unwrap();
            let resp = app.clone().oneshot(request).await.unwrap();
            assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
            let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .unwrap();
            let body = String::from_utf8(body.to_vec()).unwrap();
            assert!(body.contains(want), "{body}");
            assert_eq!(body.contains("keys_config_invalid"), in_config);
            match crate::cluster_status::on_disk(&state).await {
                Ok(read) => {
                    assert!(!in_config, "{section}");
                    let keys = &read.digests.0["keys"];
                    assert_eq!(keys, crate::cluster_status::UNCHECKED);
                }
                Err(e) => assert!(in_config && e.contains(want), "{e}"),
            }
        }
    }

    /// A FIFO nobody writes to: an open for reading waits until [`Fifo`] is dropped.
    #[cfg(unix)]
    struct Fifo(std::path::PathBuf);

    #[cfg(unix)]
    impl Fifo {
        fn at(path: std::path::PathBuf) -> Self {
            crate::test_mkfifo(&path);
            Self(path)
        }
    }

    #[cfg(unix)]
    impl Drop for Fifo {
        /// End the reads that wait, or the test's runtime waits for their threads for ever.
        fn drop(&mut self) {
            use std::os::unix::fs::OpenOptionsExt as _;
            let _ = std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(rustix::fs::OFlags::NONBLOCK.bits().cast_signed())
                .open(&self.0);
        }
    }

    /// A server started from a config file with file keys and policies, and its admin's calls.
    #[cfg(unix)]
    struct Server {
        dir: tempfile::TempDir,
        config: std::path::PathBuf,
        base: String,
        admin: String,
        state: Arc<AppState>,
        app: axum::Router,
    }

    #[cfg(unix)]
    impl Server {
        fn start() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let at = |name: &str| dir.path().join(name);
            let admin = uuid::Uuid::new_v4().simple().to_string();
            std::fs::write(at("policies.cedar"), "").unwrap();
            let base = format!(
                "[server]\nlisten = \"127.0.0.1:0\"\npublic_url = \"https://attenuo.example\"\n\
                 [admin]\nserve_on_main_listener = true\ntoken = \"{admin}\"\n\
                 [policy]\npolicies_path = \"{}\"\n",
                at("policies.cedar").display()
            );
            let config_path = at("attenuo.toml");
            let issuer = format!(
                "[issuer]\nprivate_key_pem_path = \"{}\"\n",
                at("k.pem").display()
            );
            let base = format!("{base}{issuer}");
            std::fs::write(&config_path, &base).unwrap();
            let config = Config::load(&config_path).unwrap();
            let state = Arc::new(AppState::from_config(&config).unwrap());
            let app = crate::router(Arc::clone(&state), config.upstreams.clone(), &config);
            Self {
                dir,
                config: config_path,
                base,
                admin,
                state,
                app,
            }
        }

        /// Wait 0.3 s for the reads whose name contains `name`, the ones that must not end.
        /// Every other read has its usual time, so a busy machine does not fail it.
        fn hurry(&self, name: &str) {
            self.state
                .reload_reads
                .set_limit(name, std::time::Duration::from_millis(300));
        }

        /// Give every read its usual time again.
        fn usual_time(&self) {
            self.state
                .reload_reads
                .set_limit("no such read", std::time::Duration::ZERO);
        }

        /// The number of the newest audit record.
        fn records(&self) -> u64 {
            use attenuo_audit::AuditSink as _;
            let tenant = self.state.tenants().default_tenant();
            tenant.stores.audit.head().unwrap().map_or(0, |e| e.seq)
        }

        /// The status and the body of a reload. It must answer: its reads have a limit.
        async fn reload(&self, what: &str) -> (StatusCode, String) {
            let request = axum::http::Request::post(format!("/admin/{what}/reload"))
                .header("authorization", format!("Bearer {}", self.admin))
                .body(axum::body::Body::empty())
                .unwrap();
            let answered = tokio::time::timeout(
                std::time::Duration::from_secs(20),
                self.app.clone().oneshot(request),
            );
            let resp = answered.await.expect("the reload answers").unwrap();
            let status = resp.status();
            let body = axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .unwrap();
            (status, String::from_utf8(body.to_vec()).unwrap())
        }
    }

    /// A config file whose read does not end: the reload answers `config_unreadable`, and
    /// the next one, with the file readable again, is not held up by it.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_config_file_that_cannot_be_read_in_time_ends_the_reload() {
        for what in ["keys", "operators", "agents"] {
            let server = Server::start();
            let fifo = Fifo::at(server.dir.path().join("fifo"));
            std::fs::remove_file(&server.config).unwrap();
            std::os::unix::fs::symlink(&fifo.0, &server.config).unwrap();
            server.hurry("attenuo.toml");
            let (status, body) = server.reload(what).await;
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{what}: {body}");
            assert!(body.contains("config_unreadable"), "{what}: {body}");
            std::fs::remove_file(&server.config).unwrap();
            std::fs::write(&server.config, &server.base).unwrap();
            server.usual_time();
            let (status, body) = server.reload(what).await;
            assert_eq!(status, StatusCode::OK, "{what}: {body}");
        }
    }

    /// The same for the policy file.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_policy_file_that_cannot_be_read_in_time_ends_the_reload() {
        let server = Server::start();
        let policies = server.dir.path().join("policies.cedar");
        let fifo = Fifo::at(server.dir.path().join("fifo"));
        std::fs::remove_file(&policies).unwrap();
        std::os::unix::fs::symlink(&fifo.0, &policies).unwrap();
        server.hurry("policies.cedar");
        let (status, body) = server.reload("policies").await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        std::fs::remove_file(&policies).unwrap();
        std::fs::write(&policies, "").unwrap();
        server.usual_time();
        let (status, body) = server.reload("policies").await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// The same for a CA file that an agent of the config file names.
    #[cfg(unix)]
    #[tokio::test]
    async fn an_agents_ca_file_that_cannot_be_read_in_time_ends_the_reload() {
        let server = Server::start();
        let fifo = Fifo::at(server.dir.path().join("fifo"));
        let agent = format!(
            "[[agents]]\nid = \"a\"\njwks_url = \"https://127.0.0.1:1/jwks\"\nca_pem_path = \"{}\"\n",
            fifo.0.display()
        );
        std::fs::write(&server.config, format!("{}{agent}", server.base)).unwrap();
        server.hurry("[[agents]]");
        let (status, body) = server.reload("agents").await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(
            body.contains("agents_invalid") && body.contains("not done within 0.3 s"),
            "{body}"
        );
        std::fs::write(&server.config, &server.base).unwrap();
        server.usual_time();
        let (status, body) = server.reload("agents").await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    /// The same for the key files and for the files of `[issuer.vault]`: a refusal that names
    /// what was read, the keys in force unchanged.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_key_file_that_cannot_be_read_in_time_ends_the_reload() {
        let server = Server::start();
        let kids = server.state.tenants().default_tenant().keys().all_kids();
        let fifo = Fifo::at(server.dir.path().join("fifo"));
        let at = fifo.0.display().to_string();
        let own = server.dir.path().join("k.pem").display().to_string();
        let token = server.dir.path().join("vault-token");
        std::fs::write(&token, "t").unwrap();
        std::fs::set_permissions(&token, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .unwrap();
        let vault = format!(
            "[issuer.vault]\naddress = \"https://127.0.0.1:1\"\nkey = \"k\"\n\
             key_version = 1\nexpected_kids = []\ntoken_path = \"{}\"\nca_pem_path = \"{at}\"\n",
            token.display()
        );
        let signing_line = format!("private_key_pem_path = \"{own}\"\n");

        for (file, code, named) in [
            (
                server.base.replace(&own, &at),
                "key_file_unreadable",
                at.as_str(),
            ),
            (
                format!("{}previous_key_paths = [\"{at}\"]\n", server.base),
                "key_file_unreadable",
                at.as_str(),
            ),
            (
                format!("{}previous_audit_key_paths = [\"{at}\"]\n", server.base),
                "key_file_unreadable",
                at.as_str(),
            ),
            (
                server.base.replace(&signing_line, "") + &vault,
                "keys_signer_failed",
                "[issuer.vault]",
            ),
        ] {
            std::fs::write(&server.config, file).unwrap();
            server.hurry(named);
            let records = server.records();
            let (status, body) = server.reload("keys").await;
            assert_eq!(server.records(), records + 1, "the refusal is audited");
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
            assert!(body.contains(code) && body.contains(named), "{body}");
            assert!(body.contains("not done within 0.3 s"), "{body}");
        }
        std::fs::write(&server.config, &server.base).unwrap();
        server.usual_time();
        let (status, body) = server.reload("keys").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            server.state.tenants().default_tenant().keys().all_kids(),
            kids
        );
    }
}

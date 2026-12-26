//! A tenant's keys reload (ADR-0039 section 3; plan PR 7): the function behind
//! `POST /t/{tenant}/admin/keys/reload`, one of the tenant's admin routes (plan PR 10,
//! `crate::tenancy::admin_routes`). It reads the tenant's key
//! again from where the platform keeps it ([`crate::tenancy::keys::KeySource`]), checks it as
//! the default tenant's keys reload checks its keys, and puts it in force for that tenant
//! alone: its issuer, verifier, JWKS and checkpoint keys, and the signer and the trusted keys
//! of its audit chain. No other tenant's keys and not the platform's are read or changed.
//!
//! A reload never makes a key: a missing signing key is refused. A tenant that has no keys
//! (its key could not be read) gets them from a reload that reads them. A key that shares a
//! `kid` with the platform's keys or another tenant's is refused (`tenant_key_shared`).
//!
//! **The order.** A reload waits for the lock that keeps two reloads of the tenant apart, and
//! asks first, once it holds it, whether the node may still change anything (one whose term is
//! over answers `not_leader`, reads nothing and writes nothing). Then it reads the key without
//! the keyring lock, checks it, and writes its `allow` record, all outside the keyring lock. Only
//! then does it take that lock, check again what other owners could have changed, and swap. A
//! check that fails under the lock writes a `deny` that names the `allow` record, after the
//! lock is released. A reload whose keys are unchanged still puts a changed `[issuer]`
//! setting of the tenant in force (`config_changed`).
//!
//! The record (`admin.keys.reload`, an `allow` or a refused `deny`) goes in the tenant's own
//! audit chain. A reload that passed its checks is applied even when its record cannot be
//! written, since it is how a tenant whose signer fails is put right: the action is then
//! logged and counted as unaudited. Two exceptions are applied only with their record, and
//! refused (`admin_action_not_audited`) when it cannot be written: a reload sent with
//! `allow_drop_current` or `allow_drop_audit_key`, whose flag waives a check that guards the
//! tenant's trust, and, as for the default tenant, on a leader on Postgres serving a term, a
//! reload that drops a key from the chain's trust. Otherwise a reload that drops a key is
//! applied on SQLite with the checkpoint slack, as the default's.
//!
//! **One change of keys at a time.** The checks that matter to other owners (the tenant still
//! registered and enabled, with the entry the reload began with; no `kid` of the platform's or
//! of another tenant's) are made again under the keyring lock, which every change of a
//! tenant's or the platform's keys holds from its last check to its swap: two reloads that
//! read the same key cannot both put it in force, and a tenant removed or disabled meanwhile
//! gets nothing.
//!
//! **The time the read has.** A reload reads the key while it holds the lock that keeps two
//! reloads of the tenant apart, and a takeover takes that lock of every tenant before it reads
//! their keys again (`reread_for_takeover`). So the read has a limit,
//! `RELOADED_KEYS_LIMIT`, and the takeover waits for the one reload that reads when it begins:
//! those in line behind it are of an ended term and leave at once. A read that is late is
//! refused as a key that cannot be read, the keys in force stay (a tenant with none still has
//! none), the lock is free again, and what the read gives later is dropped.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use attenuo_audit::AuditLog;
use attenuo_core::{Decision, TenantId};
use axum::http::StatusCode;
use serde::Deserialize;
use serde_json::{json, Value};
use time::OffsetDateTime;

use crate::error::ApiError;
use crate::issuer_keys::IssuerKeys;
use crate::limits::TenantReload;
use crate::operators::AdminIdentity;
use crate::reload_reads::NotRead;
use crate::state::AppState;
use crate::tenancy::imports::{Imports, NotTaken, Unwritten};
use crate::tenancy::keys::{
    contest_kids, kids_of, shared_kid, Claim, KeyLoadError, KeyRead, Missing,
};

/// The audit record's tool, as the default tenant's keys reload.
const TOOL: &str = "admin.keys.reload";

/// What the answer says is unchanged after a refusal.
const UNCHANGED: &str = "the tenant's signing key and verifying keys in force are unchanged";

/// What the answer to a reload on Postgres that drops a key of the tenant's audit chain says.
const NO_AUDIT_KEY_DROP: &str = "Dropping a key of a tenant's audit chain is not available on \
     Postgres yet: keep it among the tenant's retired keys. Only for a key that must go at once, \
     such as a stolen one, send {\"allow_drop_audit_key\": true, \"allow_hold_unjudged\": true}: \
     what it signed in the chain then no longer counts";

/// The body of a tenant's keys reload: empty, or overrides of two refusals, as for the
/// default tenant (`allow_mismatch` has no meaning here: no config file is read), and the
/// hold of a tenant whose dropped key the sink cannot rule out.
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
    /// Drop the keys anyway when the sink's checkpoint of the tenant's chain does not verify
    /// under the new keys, or the sink cannot be read to tell (`keys_reload_drops_reference_key`
    /// without it): the dropped keys are trusted no more, and the tenant is held with no keys
    /// until a reload judges its chain under the keys it reads. For a key that must go at once,
    /// such as a stolen one, while the sink is down.
    #[serde(default)]
    pub allow_hold_unjudged: bool,
}

/// `POST /t/{tenant}/admin/keys/reload` (role `admin`, a tenant route, mounted only with
/// tenancy on; ADR-0039 sections 3 and 4): [`reload_tenant_keys`] for the tenant of the
/// request's context, which the dispatch of the tenant routes resolved from the path. The body
/// is empty or a [`TenantKeysReloadBody`]. The gate in front of it let the caller in as an admin
/// of the tenant, so only such a request counts against `[limits] tenant_reloads_per_minute`,
/// before anything else: the admin API and the console both mount this handler.
///
/// # Errors
///
/// As [`crate::limits::Limits::admit_reload`] (not recorded); 400 `invalid_request` for a body that is not the expected JSON; as [`reload_tenant_keys`].
pub(crate) async fn reload_own_keys(
    axum::extract::State(state): axum::extract::State<Arc<AppState>>,
    tenant: crate::tenant::TenantCtx,
    axum::Extension(who): axum::Extension<AdminIdentity>,
    crate::routes::extract::Body(body): crate::routes::extract::Body,
) -> Result<axum::Json<Value>, ApiError> {
    let (reload, now) = (TenantReload::Keys, std::time::Instant::now());
    state.limits.admit_reload(tenant.id(), reload, now)?;
    let opts: TenantKeysReloadBody = if body.is_empty() {
        TenantKeysReloadBody::default()
    } else {
        crate::routes::parse_json(&body)?
    };
    reload_tenant_keys(&state, tenant.name(), who, opts)
        .await
        .map(axum::Json)
}

/// The `kid`s of the platform's keys, which no tenant may use: the default tenant's verifying
/// keys (its JWKS, the signing key and the retired ones), the key that signs the store's own
/// chain, and every key that chain trusts, a dropped key kept under a ceiling among them, and
/// the platform chain's key, the retired keys read with it and the keys that chain trusts
/// ([`platform_kids_held`]), and the platform key a takeover has read and not installed yet.
/// Read under the keyring lock ([`crate::tenant::TenantRegistry::lock_keyring`]).
pub(crate) fn platform_kids(state: &AppState) -> BTreeSet<String> {
    let audit = state.unscoped_audit();
    let mut kids = kids_of(&state.tenants().default_tenant().keys());
    kids.extend(audit.checkpoint_signer_kid());
    kids.extend(audit.checkpoint_trust().kids().map(str::to_owned));
    // The platform chain's key, which no tenant may claim either.
    kids.extend(platform_kids_held(state));
    kids.extend(state.platform_chain().read_kids());
    kids
}

/// The `kid`s of the platform chain's key: the key it signs with and every key it trusts.
/// No tenant may claim one, and the default tenant's keys reload refuses one too.
pub(crate) fn platform_chain_kids(state: &AppState) -> BTreeSet<String> {
    let audit = state.unscoped_audit();
    let platform = TenantId::platform();
    let mut kids: BTreeSet<String> = audit.chain_signer_kid(&platform).into_iter().collect();
    kids.extend(audit.chain_trust(&platform).kids().map(str::to_owned));
    kids
}

/// The `kid`s a platform keys reload must keep: those the platform chain signs with or trusts
/// on the store ([`platform_chain_kids`]), and those of the platform key this node installed
/// (`PlatformChain::checkpoint_keys_now`). The two differ after a swap the store failed whose
/// trust could not be put back: the store may then trust the signing key alone while the
/// retired keys are still the platform key's, and a reload judged on the store alone would
/// let them go unseen.
pub(crate) fn platform_kids_held(state: &AppState) -> BTreeSet<String> {
    let mut kids = platform_chain_kids(state);
    kids.extend(
        state
            .platform_chain()
            .checkpoint_keys_now()
            .0
            .kids()
            .map(str::to_owned),
    );
    kids
}

/// Take the keyring lock for the default tenant's keys reload, and say which tenant, if any,
/// holds one of `kids` (the keys about to be the platform's): a tenant's verifying keys, or a
/// key its chain signs with or trusts, as `(tenant, kid)`. The platform signs and verifies with
/// none of a tenant's keys, as a tenant with none of the platform's. The reload holds the guard
/// to its swap.
pub(crate) fn lock_for_platform_keys<'a>(
    state: &'a AppState,
    kids: &BTreeSet<String>,
) -> (std::sync::MutexGuard<'a, ()>, Option<(String, String)>) {
    let guard = state.tenants().lock_keyring();
    let keyring = state.tenants().keyring();
    let audit = state.unscoped_audit();
    let clash = keyring.iter().find_map(|(name, entry)| {
        let mut theirs: BTreeSet<String> = entry.keys().map(|k| kids_of(&k)).unwrap_or_default();
        if let Ok(t) = TenantId::parse(name) {
            theirs.extend(audit.chain_trust(&t).kids().map(str::to_owned));
            theirs.extend(audit.chain_signer_kid(&t));
        }
        kids.intersection(&theirs)
            .next()
            .map(|k| (name.clone(), k.clone()))
    });
    (guard, clash)
}

/// The claims of the enabled tenants other than `except` that have no keys in force: their
/// keys read now from where the platform keeps them, as a tenants reload reads them (a
/// missing signing key made, but in memory only and never put in force: [`Missing::Claim`],
/// so a tenant with only retired keys claims them as it would there). A tenant's keys reload
/// contests over these too, so it settles a `kid` the way the next tenants reload, takeover
/// or start will: the claim set is every registered tenant's keys, keyless ones included. A
/// read that fails, or holds a key of the platform's, is no claim, as there.
///
/// # Errors
///
/// A read that was late (a slow Vault): a tenants reload might read it in time and find a
/// claim, so the keys reload is refused for now rather than settled without it.
async fn keyless_claims(
    state: &Arc<AppState>,
    tenancy: &Arc<crate::tenancy::Tenancy>,
    except: &str,
) -> Result<Vec<Claim>, String> {
    let keyring = state.tenants().keyring();
    let others = state.tenants().others();
    let specs: Vec<Arc<crate::tenancy::spec::TenantSpec>> = keyring
        .iter()
        .filter(|(name, entry)| name.as_str() != except && entry.keys().is_err())
        .filter_map(|(name, _)| {
            others
                .entries
                .get(name)
                .filter(|e| e.enabled())
                .and_then(|e| e.spec.clone())
        })
        .collect();
    if specs.is_empty() {
        return Ok(Vec::new());
    }
    let platform = platform_kids(state);
    let (read, late) =
        read_keys_noting_late(state, tenancy, specs, KeyReads::Claims, &BTreeSet::new()).await;
    if let Some(name) = late.first() {
        // A tenants reload could read it and find a claim: no claim is left out for being
        // slow. The other tenant is not named to this tenant's admin.
        tracing::warn!(
            tenant = %except,
            late = %name,
            "a tenant's keys reload is refused for now: another tenant's key, which the \
             reload must settle against, was not read in time"
        );
        return Err(
            "the key of another tenant, which these keys are settled against, was not read \
             in time"
                .to_owned(),
        );
    }
    Ok(read
        .into_iter()
        .filter_map(|(name, (_, keys))| {
            let k = keys.ok()?;
            let kids = kids_of(&k);
            kids.is_disjoint(&platform).then(|| Claim::of(&name, &k))
        })
        .collect())
}

/// Settle the keys `new` of `tenant` against the platform's keys and every other registered
/// tenant's keys: those in force, and `keyless` (the keys read now of the tenants with none in
/// force, [`keyless_claims`]; one that has keys in force by now is taken as in force). A `kid`
/// of the platform's refuses the tenant; a `kid` another tenant claims too is settled by
/// [`contest`](crate::tenancy::keys::contest), the rule of a start, a tenants reload and a
/// takeover, over the same claims.
///
/// A tenant's keys reload changes only that tenant and the tenants that lose a key to it:
/// those with keys in force that list among their retired keys the key `tenant` signs with.
/// Any other `kid` the claims share (between two other tenants, a keyless one among them) is
/// left as it is in force, and settled by the next tenants reload, takeover or start, which
/// read every tenant's files; so one tenant's reload never takes keys from a tenant it does
/// not take a key from.
///
/// # Errors
///
/// Why `tenant` is refused the keys ([`KeyLoadError::Shared`]): the answer names no other
/// tenant (the log does, and the refusal is counted). Otherwise answers the tenants with keys
/// in force that lose a key to it (each lists among its retired keys the key `tenant` signs
/// with), with why.
fn settle_against(
    state: &AppState,
    tenant: &str,
    new: &IssuerKeys,
    keyless: &[Claim],
) -> Result<BTreeMap<String, KeyLoadError>, KeyLoadError> {
    if let Some(e) = shared_kid(
        tenant,
        &kids_of(new),
        &platform_kids(state),
        std::iter::empty(),
    ) {
        return Err(e);
    }
    let keyring = state.tenants().keyring();
    let in_force: Vec<Claim> = keyring
        .iter()
        .filter(|(n, _)| n.as_str() != tenant)
        .filter_map(|(n, k)| k.keys().ok().map(|k| Claim::of(n, &k)))
        .collect();
    let mut others: Vec<Claim> = keyless
        .iter()
        .filter(|c| c.name != tenant && !in_force.iter().any(|f| f.name == c.name))
        .cloned()
        .collect();
    others.extend(in_force);
    let mine = Claim::of(tenant, new);
    let claims: Vec<Claim> = others
        .iter()
        .cloned()
        .chain(std::iter::once(mine.clone()))
        .collect();
    let mut refused = contest_kids(&claims);
    match refused.remove(tenant) {
        Some((kid, e)) => {
            tracing::warn!(
                tenant = %tenant,
                error = %e,
                "a tenant's keys reload is refused a key another tenant claims too"
            );
            state.metrics.tenant_key_shared();
            Err(KeyLoadError::Shared(format!(
                "tenant `{tenant}`: the key `{kid}` is claimed by another tenant too, and a \
                 `kid` belongs only to the one tenant that signs with it, so these keys are \
                 refused; a tenant signs and verifies with keys of its own only"
            )))
        }
        None => {
            // Only the tenants with keys in force that list the key `tenant` signs with.
            Ok(refused
                .into_iter()
                .filter(|(name, _)| {
                    others
                        .iter()
                        .any(|o| o.name == *name && o.kids.contains(&mine.signing))
                        && keyring.get(name).is_some_and(|k| k.keys().is_ok())
                })
                .map(|(name, (_, e))| (name, e))
                .collect())
        }
    }
}

/// What a refusal says it left, for a tenant held.
const HELD: &str = "the tenant is held with no keys until a tenants reload puts its keys in force";

/// Hold the tenant `id` for `why`, its import that does not agree, when `entry` is still in
/// force and has keys; whether it is held. The hold keeps the digest of the keys it had, the
/// ones the digests in force name.
async fn hold_for_import(
    state: &Arc<AppState>,
    entry: &Arc<crate::tenancy::keys::TenantKeys>,
    id: &TenantId,
    why: &KeyLoadError,
) -> bool {
    let (entry, id, code, shown) = (Arc::clone(entry), id.clone(), why.code(), why.to_string());
    state
        .blocking(move |s| {
            {
                let _keyring = s.tenants().lock_keyring();
                let in_force = s
                    .tenants()
                    .tenant_keys(id.as_str())
                    .is_some_and(|e| Arc::ptr_eq(&e, &entry));
                if !in_force || entry.keys().is_err() {
                    return in_force;
                }
                let held = crate::tenancy::keys::Unjudged::holding(entry.keys(), shown);
                crate::tenancy::hold_one(s, id.as_str(), KeyLoadError::Import(code, held));
            }
            crate::tenancy::forget_unserved(s);
            true
        })
        .await
}

/// The refusal of new keys that leave out the key of the prune anchor over the tenant's import
/// record ([`NotTaken::DropsAnchorKey`]). No flag of the reload overrides it. `said`, which
/// names the key, goes in the log only.
fn drops_anchor_key(tenant: &str, said: Option<&str>) -> ApiError {
    tracing::warn!(
        tenant = %tenant,
        code = "keys_reload_drops_audit_key",
        reason = said.unwrap_or("the anchor could not be read again"),
        "a tenant's keys reload is refused: the new keys leave out the key of the prune anchor \
         over its import record"
    );
    ApiError::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "keys_reload_drops_audit_key",
        format!(
            "tenant `{tenant}`: the new verifying keys leave out the key that signed the newest \
             prune anchor over the chain's `tenant.import` record. Without it nothing shows that \
             the record was pruned, and the tenant would be held. Keep the key among the \
             tenant's retired keys until a later prune has stored an anchor signed with a key \
             that stays; {{\"allow_drop_audit_key\": true}} does not drop it; {UNCHANGED}"
        ),
    )
}

/// The answer of a tenant's keys reload refused for a chain that was not judged or did not take
/// the keys, for an import, or for a key of another, by the code of `why`, ending
/// with `after`: what the refusal leaves. `why` itself may name another tenant or show the
/// store's error, and is for the log.
fn hold_refusal(tenant: &str, why: &KeyLoadError, after: &str) -> ApiError {
    use attenuo_audit::tenant_import as import;
    let text = |why: &str| format!("tenant `{tenant}`: {why}; {after}");
    match why.code() {
        // Not written for now (the store could not take them): try again.
        import::TENANT_IMPORT_PENDING => ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            text("its import records cannot be read or written now (the cause is in the server log)"),
        )
        .with_description("tenant_import_pending"),
        "tenant_chain_unjudged" => ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            text(
                "its audit chain could not be judged against the rollback reference under the keys \
                 read (the cause is in the server log)",
            ),
        )
        .with_description("tenant_chain_unjudged"),
        crate::tenancy::keys::TENANT_CHAIN_UNKEYED => ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            text("its audit chain did not take the keys read (the cause is in the server log)"),
        )
        .with_description("tenant_chain_unkeyed"),
        import::TENANT_IMPORT_MISMATCH => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "tenant_import_mismatch",
            text("its import does not agree with its import marker (what differs is in the server log)"),
        ),
        import::TENANT_IMPORT_UNPINNED => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "tenant_import_unpinned",
            text("the platform's config does not pin its import marker ([tenancy.imports])"),
        ),
        import::TENANT_IMPORT_UNRECORDED => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "tenant_import_unrecorded",
            text("its chain is an imported one the store holds no import marker for"),
        ),
        import::TENANT_KEY_IMPORTED => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "tenant_key_imported",
            text(
                "its keys hold a key that signed the store it was imported from: give it a new \
                 signing key of its own",
            ),
        ),
        _ => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "tenant_key_shared",
            text("one of its keys is a key of the platform or of another tenant"),
        ),
    }
}

/// Reload the keys of `tenant` (a tenant other than the default) for the operator `who`, and
/// answer as the default tenant's keys reload does, with `tenant` and `issuer` added:
/// `signing_kid`, `previous_signing_kid` (`null` for a tenant that had no keys), `changed`,
/// `verifying_kids`, `added`, `removed`, `audit_signing_kid`, `warnings` and `audit_id`.
///
/// # Errors
///
/// Nothing changes on any error but these, which leave the tenant held with no keys, and the
/// answer says so: its import does not agree with its import marker, under the new keys and
/// under those in force; or its chain does not take the keys (503
/// `temporarily_unavailable`, `tenant_chain_unkeyed`, for a store fault). 409 `reload_unavailable` with tenancy off; 404
/// `tenant_unknown` for a tenant the registry holds no keys for (unknown, never loaded,
/// disabled, or the default, whose keys reload is `POST /admin/keys/reload`), also when it
/// was removed, disabled, held or given other keys while this one ran; 422 `key_file_unreadable`,
/// `key_file_invalid`, `key_duplicate` or `keys_signer_failed` when the key cannot be read
/// (or a missing signing key, which a reload never makes), or not within
/// `RELOADED_KEYS_LIMIT` (`key_file_unreadable`, or `keys_signer_failed` for a key in
/// Vault); 422 `tenant_key_shared` for a key
/// of the platform or of another tenant; 422 `tenant_keys_not_in_force` for keys of another
/// digest than the one in force, for a tenant whose keys this node could not read at its
/// takeover; 422 `keys_reload_drops_current` and
/// `keys_reload_drops_audit_key` without their overrides; 422 `tenant_key_imported`,
/// `tenant_import_mismatch`, `tenant_import_unpinned` or `tenant_import_unrecorded` and 503
/// `temporarily_unavailable` (`tenant_import_pending`) for a tenant held for its import
/// (`crate::tenancy::imports`); 503 `not_leader`, not audited, once the request's term is over.
/// The 422s are audited as a `deny` in the tenant's chain, or in the platform chain while the
/// tenant is held for its import or because its chain has no key.
/// `admin_action_not_audited`, and nothing changes, when the record cannot be written for a
/// reload sent with `allow_drop_current` or `allow_drop_audit_key`, or for one
/// that drops a key on a leader on Postgres (see the module docs).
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
    let gone_tenant = tenant.to_owned();
    let gone = move || {
        let tenant = &gone_tenant;
        ApiError::new(
            StatusCode::NOT_FOUND,
            "tenant_unknown",
            format!(
                "tenant `{tenant}` was removed, disabled, held or given other keys while its keys \
                 reload ran: the keys this reload read are not in force"
            ),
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
    // A takeover takes this lock too, and may stand in line behind any number of reloads that
    // came in the term before it: each of them leaves here, before it reads anything.
    may_still_change(state)?;
    // A tenants reload may take the entry away meanwhile (a tenant removed or disabled), or
    // put a new one in force (a tenant removed and loaded again, whose new entry has a lock of
    // its own): the swap below checks, under the keyring lock, that `entry` is still the one in
    // force, so nothing read for an entry no longer in force is put in force.
    let now = state.now();
    let current = entry.keys().ok();
    // The `iss`, `aud` and lifetimes of the tenant's spec in force: a lifetime changed in
    // `tenant.toml` takes effect here, since a tenants reload keeps the keys it had.
    let (config, max_ttl) = {
        let others = state.tenants().others();
        let spec = others
            .entries
            .get(tenant)
            .and_then(|e| e.spec.clone())
            .ok_or_else(unknown)?;
        let internal = |e: anyhow::Error| ApiError::internal(format!("{e:#}"));
        (
            crate::tenancy::keys::issuer_config(tenancy.platform(), &spec).map_err(internal)?,
            crate::tenancy::keys::max_ttl(tenancy.platform(), &spec).map_err(internal)?,
        )
    };
    let source = tenancy.key_source().clone();
    let reading = id.clone();
    let read = read_reloaded_keys(state, &tenancy, &id, move |s| {
        source
            .load(&reading, config, &s.metrics, false)
            .and_then(|issuer| {
                IssuerKeys::new(issuer)
                    .map(|k| k.with_max_ttl(max_ttl))
                    .map_err(|e| KeyLoadError::of_signer(&e))
            })
    })
    .await;
    // A tenant whose keys this node could not read at its takeover gets only the keys the
    // digests in force name for it, before its chain is judged under any
    // (`crate::cluster_status::kept_refusal`, `tenant_keys_not_in_force`).
    let read = read.and_then(
        |k| match crate::cluster_status::kept_refusal(state, tenant, &k) {
            Some(e) => Err(e),
            None => Ok(k),
        },
    );
    // A tenant with no keys gets them only once its chain is judged under them
    // ([`judge_before_keys`]).
    let read = if current.is_none() {
        let judged = judge_before_keys(
            state,
            &attenuo_audit::KeyPass::default(),
            [(tenant.to_owned(), (String::new(), read))]
                .into_iter()
                .collect(),
            Judge::Keyless,
        )
        .await;
        // A rollback found there: nothing is written, not even a `deny` into the chain.
        if let Some(found) = rollback_found(state) {
            return Err(found);
        }
        judged
            .into_values()
            .next()
            .map_or_else(|| Err(KeyLoadError::signer("not read".into())), |(_, r)| r)
    } else {
        read
    };
    // A tenant brought in by an import gets keys only once its import records are written and
    // agree with its import marker: before anything of this reload goes in its chain, which
    // takes those records first. A hold is lifted here only by an import that is finished.
    let read = match read {
        Ok(k) => {
            let (reading, name) = (Arc::clone(&tenancy), tenant.to_owned());
            let in_force = current.clone();
            let kid_args = json!({
                "signing_kid": k.issuer.key_id(),
                "previous_signing_kid": current.as_ref().map(|c| c.issuer.key_id()),
                "verifying_kids": k.all_kids(),
            });
            let checked = state
                .blocking(move |s| {
                    s.leadership.may_change()?;
                    let audit = &**s.unscoped_audit();
                    let imports = Imports::read_for_reload(s)?;
                    let unwritten = crate::tenancy::imports::unwritten_of(s, &reading, now);
                    let checked =
                        imports.check_new(audit, &name, in_force.as_deref(), &k, unwritten);
                    Ok::<_, ApiError>(checked.map(|()| k))
                })
                .await?;
            match checked {
                Ok(k) => Ok(k),
                Err(NotTaken::DropsAnchorKey(said)) => {
                    let refusal = drops_anchor_key(tenant, said.as_deref());
                    return Err(refused(state, &id, who, kid_args, refusal, now).await);
                }
                Err(NotTaken::Refused(e)) => Err(e),
            }
        }
        Err(e) => Err(e),
    };
    let new = match read {
        Ok(new) => new,
        Err(e) => {
            // The operators' log says why in full; the answer, which the tenant's own admin
            // reads, names no other tenant and shows no text of the store.
            tracing::warn!(
                tenant = %tenant,
                code = e.code(),
                reason = %e,
                "a tenant's keys reload is refused"
            );
            let text = format!("tenant `{tenant}`: {e}; {UNCHANGED}");
            // An import that does not agree with its marker, or has none, is no reason to keep
            // the keys in force: the tenant is held. One that could not be read says nothing of
            // the import: the tenant keeps what it has.
            let hold = matches!(
                &e,
                KeyLoadError::Import(code, _) if crate::tenancy::imports::disagrees(code)
            );
            let after = if hold && hold_for_import(state, &entry, &id, &e).await {
                HELD
            } else {
                UNCHANGED
            };
            let refusal = match e {
                KeyLoadError::Unjudged(_) | KeyLoadError::Import(..) | KeyLoadError::Shared(_) => {
                    hold_refusal(tenant, &e, after)
                }
                KeyLoadError::NotInForce(_) => ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "tenant_keys_not_in_force",
                    text,
                ),
                _ => ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, e.code(), text),
            };
            return Err(refused(state, &id, who, json!({}), refusal, now).await);
        }
    };
    let new_signing = new.issuer.key_id();
    let new_kids = new.all_kids();
    // What verifies a token, and what the audit log.
    let (new_token_kids, new_audit_kids) = (new.token_config_kids(), new.audit_kids());
    let old_signing = current.as_ref().map(|k| k.issuer.key_id());
    let old_kids = current.as_ref().map(|k| k.all_kids()).unwrap_or_default();
    let kid_args = || {
        json!({
            "signing_kid": new_signing,
            "previous_signing_kid": old_signing,
            "verifying_kids": new_kids,
        })
    };
    // Never a key of the platform's, and a `kid` another tenant claims too goes to the one
    // that signs with it ([`contest`]), over the keys of every registered tenant, those with
    // none in force included. Checked again under the keyring lock.
    let keyless = match keyless_claims(state, &tenancy, tenant).await {
        Ok(claims) => claims,
        Err(why) => {
            let refusal = ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                format!("tenant `{tenant}`: {why}; {UNCHANGED}"),
            )
            .with_description("tenant_keys_unsettled")
            .with_retry_after(1);
            return Err(refused(state, &id, who, kid_args(), refusal, now).await);
        }
    };
    if let Err(e) = settle_against(state, tenant, &new, &keyless) {
        let refusal = shared_refusal(&e);
        return Err(refused(state, &id, who, kid_args(), refusal, now).await);
    }
    if let Some(old) = &old_signing {
        if *old != new_signing && !new_token_kids.contains(old) && !opts.allow_drop_current {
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
    let in_force = current.clone();
    let (new, audit_kids) = state
        .blocking(move |s| {
            let stores = s.stores_of(stores_tenant.clone());
            let mut kids = stores.audit.signing_kids()?;
            kids.extend(stores.audit.checkpoint_signer_kid());
            // The keys of the store an imported tenant came from are no keys of its own: they
            // are given to its chain from the import marker each time, so no reload drops them.
            // Its import is asked again: it may have stopped agreeing since it was checked, or a
            // prune may have stored an anchor or deleted rows.
            let audit = &**s.unscoped_audit();
            let name = stores_tenant.as_str();
            let imports = Imports::read_for_reload(s)?;
            let later = Unwritten::Later;
            if let Err(e) = imports.check_new(audit, name, in_force.as_deref(), &new, later) {
                return Ok((new, Err(e)));
            }
            if let Some(source) = imports.source_kids(name) {
                kids.retain(|k| !source.contains(k));
            }
            Ok::<_, attenuo_audit::AuditError>((new, Ok(kids)))
        })
        .await?;
    let audit_kids = match audit_kids {
        Ok(kids) => kids,
        Err(NotTaken::DropsAnchorKey(said)) => {
            let refusal = drops_anchor_key(tenant, said.as_deref());
            return Err(refused(state, &id, who, kid_args(), refusal, now).await);
        }
        Err(NotTaken::Refused(why)) => {
            tracing::warn!(
                tenant = %tenant,
                code = why.code(),
                reason = %why,
                "a tenant's keys reload is refused"
            );
            let hold = crate::tenancy::imports::disagrees(why.code());
            let after = if hold && hold_for_import(state, &entry, &id, &why).await {
                HELD
            } else {
                UNCHANGED
            };
            let refusal = hold_refusal(tenant, &why, after);
            return Err(refused(state, &id, who, kid_args(), refusal, now).await);
        }
    };
    let unknown = audit_kids
        .into_iter()
        .filter(|k| !new_audit_kids.contains(k));
    let quoted = |kids: &[String]| {
        let kids: Vec<String> = kids.iter().map(|k| format!("`{k}`")).collect();
        kids.join(", ")
    };
    // On Postgres nothing stores how far a key that a tenant's reload drops still counts: the
    // chain's verify fails from then on, and so does every prune after an anchor the key
    // signed.
    let on_postgres = matches!(
        crate::tenancy::names::writes_of(state),
        crate::tenancy::names::Writes::Leader
    );
    // A key the platform lists as dropped is not asked for. None is on Postgres, where a key of
    // the chain is dropped by the rules below only.
    let listed = crate::state::dropped_kids_of(state);
    let (mut dropped_audit, left_out) = crate::key_change::without_dropped(unknown, listed);
    if let Some(why) = crate::key_change::holds_dropped(&new, listed) {
        let refusal = ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            crate::key_change::TENANT_AUDIT_KEY_REPLACED,
            format!("tenant `{tenant}`: {why}; {UNCHANGED}"),
        );
        return Err(refused(state, &id, who, kid_args(), refusal, now).await);
    }
    if !dropped_audit.is_empty() && !opts.allow_drop_audit_key {
        let mut args = kid_args();
        args["dropped_audit_kids"] = json!(dropped_audit);
        let way = if on_postgres {
            NO_AUDIT_KEY_DROP.to_owned()
        } else {
            "Keep it among the tenant's retired keys, or send {\"allow_drop_audit_key\": true} \
             to drop it"
                .to_owned()
        };
        let refusal = ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "keys_reload_drops_audit_key",
            format!(
                "tenant `{tenant}`: the new verifying keys leave out kid {}, which signed \
                 checkpoints or anchors of the tenant's chain (or signs them now): they would no \
                 longer count. {way}; {UNCHANGED}",
                quoted(&dropped_audit)
            ),
        );
        return Err(refused(state, &id, who, args, refusal, now).await);
    }
    dropped_audit.extend(left_out.iter().cloned());
    let changed = new_kids != old_kids;
    let removed: Vec<String> = old_kids
        .iter()
        .filter(|k| !new_kids.contains(k))
        .cloned()
        .collect();
    // On Postgres, keys that do not verify the newest checkpoint of the tenant's chain in the
    // sink are never put in force by a reload that drops a key, `allow_drop_audit_key` or
    // not: at the next takeover, restart or reconnect the chain could not be judged against
    // the sink, the tenant would be held with no keys, and with no keys no checkpoint under
    // the new key would ever reach the sink. Drop the key once a checkpoint signed with a key
    // that stays has been delivered.
    // With `allow_hold_unjudged` the keys go anyway and the tenant is held with no keys
    // instead: its chain is judged under the keys a later reload reads before any go in force.
    let hold = if removed.is_empty() {
        None
    } else {
        match reference_unverified(state, &id, &new).await {
            Some(why) if opts.allow_hold_unjudged => Some(why),
            Some(why) => {
                let mut args = kid_args();
                args["removed"] = json!(removed);
                let refusal = ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "keys_reload_drops_reference_key",
                    format!(
                        "tenant `{tenant}`: {why}. Keep the key that signed it among the \
                         tenant's retired keys until a checkpoint signed with a key that stays \
                         has reached the sink, or send {{\"allow_hold_unjudged\": true}} to drop \
                         it now and hold the tenant with no keys until a reload judges its chain; \
                         {UNCHANGED}"
                    ),
                );
                return Err(refused(state, &id, who, args, refusal, now).await);
            }
            None => None,
        }
    };
    // A key dropped by an earlier reload is not among these: the store names only the kids
    // whose rows verify under the keys the chain has now.
    if on_postgres && !dropped_audit.is_empty() && !opts.allow_hold_unjudged {
        let mut args = kid_args();
        args["dropped_audit_kids"] = json!(dropped_audit);
        let refusal = ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "keys_reload_drops_audit_key",
            format!(
                "tenant `{tenant}`: the new verifying keys leave out kid {}, which signed \
                 checkpoints or anchors of the tenant's chain (or signs them now). \
                 {NO_AUDIT_KEY_DROP}; {UNCHANGED}",
                quoted(&dropped_audit)
            ),
        );
        return Err(refused(state, &id, who, args, refusal, now).await);
    }
    // The `iss`, `aud` and lifetimes changed in the tenant's spec in force: put in force too,
    // with the same keys, so a changed `default_ttl_seconds` or `max_ttl_seconds` takes effect
    // at this reload on every node that makes it.
    let config_changed = current
        .as_ref()
        .is_some_and(|k| k.issuer.config() != new.issuer.config() || k.max_ttl() != new.max_ttl());
    let added: Vec<String> = new_kids
        .iter()
        .filter(|k| !old_kids.contains(k))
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
            quoted(&dropped_audit)
        ));
        if on_postgres {
            warnings.push(
                "a verify of the tenant's chain reports them, and a prune of it is refused after \
                 an anchor signed by a dropped key, until the key is back among the tenant's \
                 retired keys"
                    .to_owned(),
            );
        }
    }
    if !left_out.is_empty() {
        warnings.push(format!(
            "the check of the keys left out kid {}, which {} lists",
            quoted(&left_out),
            crate::key_change::TENANTS_DROPPED
        ));
    }
    if let Some(why) = &hold {
        warnings.push(format!(
            "tenant `{tenant}` is held with no keys ({why}): it serves nothing until a reload \
             judges its chain under the keys it reads"
        ));
    }
    let issuer = new.issuer.config().issuer.clone();
    let mut args = json!({
        "tenant": tenant,
        "signing_kid": new_signing,
        "previous_signing_kid": old_signing,
        "changed": changed,
        "config_changed": config_changed,
        "verifying_kids": new_kids,
        "added": added,
        "removed": removed,
    });
    if let Some(why) = &hold {
        args["held"] = json!(true);
        args["held_reason"] = json!(why);
    }
    let name = tenant.to_owned();
    let answer_signing = new_signing.clone();
    let was_keyless = current.is_none();
    let swapped = changed || config_changed || was_keyless;
    let drops = !removed.is_empty();
    // A reload sent with a flag that waives a refusal (`allow_drop_current`,
    // `allow_drop_audit_key`, `allow_hold_unjudged`) overrides a check that guards the
    // tenant's trust: it is applied only with its record.
    let overrides =
        opts.allow_drop_current || opts.allow_drop_audit_key || opts.allow_hold_unjudged;
    let held = hold.is_some();
    let hold_text = hold.map(|why| {
        let text = format!(
            "its keys reload dropped a key the rollback reference could not be judged without \
             ({why}): it has no keys until a reload judges its chain"
        );
        (text, why)
    });
    let refusal_args = args.clone();
    #[cfg(test)]
    let hook = tenancy
        .before_keyring_lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    // The record, then the checks that matter to other owners and the swap under the keyring
    // lock. The record goes first so that nothing that can wait on the tenant's chain (an
    // append waits at the chain's bound for the signing budget) runs under the keyring lock,
    // which every change of a tenant's or the platform's keys takes: one tenant reloading in
    // a loop cannot hold the others off. And so a key a reload drops is in force only once its
    // record is (the Postgres rule below). A check under the lock that refuses the reload
    // after its record was written writes a `deny` that names that record, after the lock
    // is released.
    let done = state
        .blocking(move |s| {
            let _reloading = reloading;
            #[cfg(test)]
            if let Some(h) = hook {
                h(&name);
            }
            // A node that lost its term changes nothing and writes nothing: `not_leader`.
            s.leadership.may_change()?;
            // Still registered and enabled, with the entry this reload began with: a tenants
            // reload that removed or disabled the tenant meanwhile took its entry away, and a
            // reload never gives keys to a tenant that is not in force. Checked here for every
            // reload, and again under the keyring lock for one that changes the keys.
            let began = Arc::downgrade(&entry);
            let registered = |s: &AppState| {
                let (tenants, keyring) = (s.tenants().others(), s.tenants().keyring());
                crate::cluster_status::keys_change_stands(&tenants, &keyring, &name, &began)
            };
            if !registered(s) {
                let refusal = gone();
                write_refusal(s, &id, who, refusal_args, &refusal, now);
                return Ok(Err(refusal));
            }
            let stores = s.stores_of(id.clone());
            // The new keys in the digests in force first, on a leader on Postgres serving a
            // term: the record goes in the tenant's chain, which cannot commit with them. So no
            // node has the new keys in force, and no record names them, before the digests in
            // force do; a reload whose digests in force cannot be written is refused
            // (`cluster_in_force_unrecorded`) with nothing changed. Until `ahead` is dropped
            // every record of the digests in force names the new keys, while this reload can
            // still put them in force; dropped, the digests of what is in force are recorded
            // again: the old keys when the reload is given up, the new ones and the tenants
            // that lost a key to them once it is made. A crash in between leaves the new keys
            // in force: a standby with the old key files is refused at its takeover, one with
            // the new ones judges the chain under them.
            #[cfg(test)]
            named_hook(s, &name);
            let ahead = if swapped {
                let digest = crate::cluster_status::keys_digest(&new);
                match crate::cluster_status::record_ahead(s, &name, &entry, digest) {
                    Ok(ahead) => ahead,
                    Err(crate::cluster_status::NotAhead::Refused(e)) => return Err(e),
                    // Another change ended this one since the check above.
                    Err(crate::cluster_status::NotAhead::Ended) => {
                        let refusal = gone();
                        write_refusal(s, &id, who, refusal_args, &refusal, now);
                        return Ok(Err(refusal));
                    }
                }
            } else {
                None
            };
            // A reload that passed its checks stands even when it cannot be recorded (logged
            // and counted), as the default tenant's, with two exceptions, applied only with
            // their record and refused when it cannot be written: a reload sent with
            // `allow_drop_current` or `allow_drop_audit_key`, and, on a leader on Postgres
            // serving a term, a reload that drops a key from the chain's trust (the default's
            // rule too).
            let bound = overrides || (drops && crate::cluster_status::drops_need_record(s));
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
            #[cfg(test)]
            record_hook(s, &name);
            let appended = if swapped {
                stores.audit.append_with_slack(record)
            } else {
                attenuo_audit::AuditSink::append(stores.audit.as_ref(), record)
            };
            let audit_id = match appended {
                Ok(_) => Some(record_id),
                Err(e) if bound => {
                    return Err(crate::routes::not_audited(TOOL, &ApiError::from(e)));
                }
                Err(e) => {
                    crate::routes::log_unaudited(&s.metrics, &who, TOOL, &args, &logged, &e);
                    None
                }
            };
            if !swapped {
                // The same keys: a failed build of the tenant's state is still tried again at
                // its next request, as after any reload.
                s.tenants().note_reload();
                return Ok(Ok((stores.audit.checkpoint_signer_kid(), audit_id, Ok(()))));
            }
            let mut holders_changed = was_keyless;
            let refusal = {
                // From the checks to the swap, under the keyring lock: every other change of a
                // tenant's keys or the platform's waits, so the checks hold when the keys go in
                // force. Nothing in here waits for another task's use of a chain. The steps
                // that read the import and give the chain its keys do wait on the store, each
                // for up to three tries when it is too busy (`key_step`).
                let _keyring = s.tenants().lock_keyring();
                let settled = if !registered(s) {
                    Err(gone())
                } else if hold_text.is_some() {
                    // No other tenant loses a key to keys that are not put in force.
                    Ok(BTreeMap::new())
                } else {
                    // Checked again against the keys in force now: another tenant's keys
                    // reload, a tenants reload, or the platform's keys reload may have put the
                    // same key in force since the first check. The keyless claims are those of
                    // the first check (a read cannot wait under this lock), so they can only
                    // repeat its answer; they are passed so that both checks settle one claim
                    // set.
                    settle_against(s, &name, &new, &keyless).map_err(|e| shared_refusal(&e))
                };
                let mut refusal = settled.as_ref().err().cloned();
                // Whether its import still lets it have these keys, before any of them is in
                // force. An import that does not agree, under the keys in force either,
                // holds the tenant at once: it is never served with a chain that has no
                // key. For any other cause a tenant that has keys keeps them.
                let settled = settled.ok().and_then(|losers| {
                    let audit = &**s.unscoped_audit();
                    let had = entry.keys().ok();
                    let checked = Imports::read_for_reload(s)
                        .map_err(|e| NotTaken::Refused(crate::tenancy::imports::held_for(e, &new)))
                        .and_then(|i| {
                            let later = Unwritten::Later;
                            i.check_new(audit, &name, had.as_deref(), &new, later)
                        });
                    match checked {
                        Ok(()) => Some(losers),
                        Err(NotTaken::DropsAnchorKey(said)) => {
                            refusal = Some(drops_anchor_key(&name, said.as_deref()));
                            None
                        }
                        Err(NotTaken::Refused(why)) => {
                            tracing::warn!(
                                tenant = %name,
                                code = why.code(),
                                reason = %why,
                                "a tenant's keys reload is refused"
                            );
                            let disagrees = crate::tenancy::imports::disagrees(why.code());
                            if had.is_some() && !disagrees {
                                refusal = Some(hold_refusal(&name, &why, UNCHANGED));
                            } else {
                                refusal = Some(hold_refusal(&name, &why, HELD));
                                // Held with the digest of the keys it had, those in force: the
                                // new ones never were.
                                let why = match had.as_deref() {
                                    Some(had) => why.holding(had),
                                    None => why,
                                };
                                crate::tenancy::hold_one(s, &name, why);
                                holders_changed = true;
                            }
                            None
                        }
                    }
                });
                let digest = crate::cluster_status::keys_digest(&new);
                if let (Some(_), Some((text, why))) = (&settled, hold_text) {
                    // Held: the tenant's entry has no keys and its chain neither signs nor
                    // trusts, so nothing the dropped keys signed counts, and the new keys go
                    // in force only through a reload that judges the chain. Their digest is
                    // noted first: this change ends with the entry it began with, and every
                    // record of the digests in force made after it names them all the same.
                    s.leadership.change_memory(|c| {
                        crate::cluster_status::note_enforced(s, &name, digest);
                        let mut next = (*s.tenants().keyring()).clone();
                        next.insert(
                            name.clone(),
                            Arc::new(entry.replaced(
                                entry.issuer_url().to_owned(),
                                Err(KeyLoadError::Unjudged(crate::tenancy::keys::Unjudged::of(
                                    text,
                                    Some(&new),
                                ))),
                            )),
                        );
                        s.tenants().replace_keyring(c, Arc::new(next));
                    })?;
                    crate::state::close_chain(s, &name);
                    // A reload that judges the chain while the sink is silent does not end it.
                    // Kept once the chain has no key: a check that takes its keys later finds
                    // none, and one that took them before does not end it either.
                    #[cfg(feature = "postgres")]
                    if let Some(check) = s.leadership.full_check() {
                        check.await_answer(&id, &new.checkpoint_keys, why);
                    }
                    #[cfg(not(feature = "postgres"))]
                    let _ = why;
                    holders_changed = true;
                } else if let Some(losers) = settled {
                    // The tenants that list among their retired keys a key this one signs with
                    // lose their keys first ([`contest`]), so the store never sees one key on
                    // two chains. Then the verifying set, then the chain's signer and trust: a
                    // checkpoint signed with the new key is never checked against a set
                    // without it. A tenant with no keys gets them in force only once its
                    // chain has them: it is not routable before.
                    let served = entry.shared().is_some();
                    let (swap, fresh) = match entry.shared() {
                        Some(shared) => (Some((shared, new)), None),
                        None => (None, Some(Arc::new(entry.with_keys(new)))),
                    };
                    s.leadership.change_memory(|c| {
                        if !losers.is_empty() {
                            let mut next = (*s.tenants().keyring()).clone();
                            for (lost, why) in &losers {
                                if let Some(k) = next.get(lost) {
                                    let refused =
                                        k.replaced(k.issuer_url().to_owned(), Err(why.clone()));
                                    next.insert(lost.clone(), Arc::new(refused));
                                }
                            }
                            s.tenants().replace_keyring(c, Arc::new(next));
                        }
                        if let Some((shared, new)) = swap {
                            shared.swap(new, c);
                            // In place: no new keys entry, so say that the keys changed.
                            s.tenants().note_reload();
                        }
                    })?;
                    // Its chain may still refuse them below: they are then the last ones all the
                    // same, as the digests in force name them.
                    if served {
                        crate::cluster_status::note_enforced(s, &name, digest);
                    }
                    holders_changed |= !losers.is_empty();
                    for (lost, why) in &losers {
                        tracing::warn!(
                            tenant = %lost,
                            error = %why,
                            "a tenant's key is another tenant's signing key: the tenant is \
                             refused it and fails closed"
                        );
                        s.metrics.tenant_key_shared();
                        crate::state::close_chain(s, lost);
                    }
                    // Its chain did not take the keys, for any cause (the store failed, or
                    // another chain holds one): the tenant is held, then its chain closed,
                    // and the answer says so.
                    let audit = &**s.unscoped_audit();
                    let given = fresh.as_ref().unwrap_or(&entry).keys().map_or(Ok(()), |k| {
                        crate::state::give_chain_key(
                            audit,
                            crate::state::import_pins_of(s),
                            &name,
                            &k,
                            false,
                        )
                    });
                    #[cfg(test)]
                    crate::tenancy::run_before_keys_in_force(s);
                    // So for keys judged before the last run of the full check began, which
                    // may have found the chain with no key.
                    let given = given.map_err(|e| e.into_refused().why).and_then(|()| {
                        let Some(fresh) = &fresh else { return Ok(()) };
                        let one = BTreeMap::from([(name.clone(), Arc::clone(fresh))]);
                        crate::tenancy::judged_too_early(s, &one, std::slice::from_ref(&name))
                            .into_values()
                            .next()
                            .map_or(Ok(()), |early| Err(early.why))
                    });
                    match (given, fresh) {
                        (Err(why), _) => {
                            refusal = Some(hold_refusal(&name, &why, HELD));
                            crate::tenancy::hold_one(s, &name, why);
                            holders_changed = true;
                        }
                        (Ok(()), Some(fresh)) => {
                            let put = s.leadership.change_memory(|c| {
                                let mut next = (*s.tenants().keyring()).clone();
                                next.insert(name.clone(), fresh);
                                s.tenants().replace_keyring(c, Arc::new(next));
                            });
                            if let Err(e) = put {
                                // The term ended meanwhile: the tenant stays with no keys,
                                // and so do those that lost a key above. Their workers stop.
                                crate::state::close_chain(s, &name);
                                crate::tenancy::forget_unserved(s);
                                return Err(e);
                            }
                        }
                        (Ok(()), None) => {}
                    }
                    // The tenant has keys now: a digest kept for it goes.
                    crate::cluster_status::prune_kept(s);
                }
                refusal
            };
            if holders_changed {
                // A tenant got keys or lost them: its workers follow ([`crate::tenancy::workers::runs`]).
                crate::tenancy::forget_unserved(s);
            }
            // The digests in force once more: with every tenant whose keys the swap changed
            // (a tenant that lost a key to this one has none), or without the new keys when
            // the reload is refused, before its `deny`, which may wait. A failure is logged:
            // the digests in force already name this tenant's new keys, and a standby whose
            // files still give the loser its key is refused at its takeover (fail closed).
            drop(ahead);
            if let Some(refusal) = refusal {
                // After the keyring lock is released: the `deny` waits on the chain as any
                // append, and names the `allow` it follows.
                let mut deny_args = refusal_args;
                deny_args["allow_audit_id"] = json!(audit_id);
                write_refusal(s, &id, who, deny_args, &refusal, now);
                return Ok(Err(refusal));
            }
            tracing::info!(
                tenant = %name,
                signing_kid = %new_signing,
                changed,
                config_changed,
                "tenant keys reloaded"
            );
            // The next start compares the chain's newest checkpoint with the keys. After the
            // keyring lock is released: this waits for a signature.
            let settled = settle_chain(s, &stores.audit, &who.subject());
            Ok(Ok((
                stores.audit.checkpoint_signer_kid(),
                audit_id,
                settled,
            )))
        })
        .await?;
    let (audit_signing_kid, audit_id, settled) = done?;
    if let Err(why) = settled {
        let then = "a start holds the tenant with no keys";
        warnings.push(crate::key_change::not_settled(then, &why));
    }
    Ok(json!({
        "tenant": tenant,
        "issuer": issuer,
        "signing_kid": answer_signing,
        "previous_signing_kid": old_signing,
        "changed": changed,
        "config_changed": config_changed,
        "verifying_kids": new_kids,
        "added": added,
        "removed": removed,
        "held": held,
        "audit_signing_kid": audit_signing_kid,
        "warnings": warnings,
        "audit_id": audit_id,
    }))
}

/// [`crate::key_change::settle_reload`] for the chain of a tenant, under the keys in force for it
/// now. Nothing for a tenant with none, since nothing signs its chain, and nothing on Postgres,
/// where no start compares the two.
fn settle_chain(
    s: &AppState,
    chain: &attenuo_audit::TenantScoped<dyn attenuo_audit::AuditStore>,
    subject: &str,
) -> Result<(), crate::key_change::NotSettled> {
    if matches!(
        crate::tenancy::names::writes_of(s),
        crate::tenancy::names::Writes::Leader
    ) {
        return Ok(());
    }
    let id = chain.tenant();
    let Some(keys) = s
        .tenants()
        .tenant_keys(id.as_str())
        .and_then(|k| k.keys().ok())
    else {
        return Ok(());
    };
    let audit = &**s.unscoped_audit();
    let pins = crate::state::import_pins_of(s);
    let trust = crate::state::chain_trust_of(audit, None, pins, id, &keys).map_err(|_| {
        crate::key_change::NotSettled::Unsigned("its import could not be read".to_owned())
    })?;
    crate::key_change::settle_reload(
        chain,
        &trust.uncapped_keys(),
        &keys.issuer.key_id(),
        subject,
    )
}

/// The refusal of a key that shares a `kid` with the platform or another tenant
/// ([`shared_kid`], which answers only [`KeyLoadError::Shared`]).
fn shared_refusal(e: &KeyLoadError) -> ApiError {
    ApiError::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "tenant_key_shared",
        format!("{e}; {UNCHANGED}"),
    )
}

/// Audit a refused reload in the tenant's chain as a `deny` whose reason is the refusal's
/// code, then hand the refusal back. A failure to audit is logged.
async fn refused(
    state: &Arc<AppState>,
    tenant: &TenantId,
    who: AdminIdentity,
    args: Value,
    refusal: ApiError,
    now: OffsetDateTime,
) -> ApiError {
    let tenant = tenant.clone();
    let reason = refusal.stable_code().to_string();
    state
        .blocking(move |s| write_refusal_reason(s, &tenant, who, args, &reason, now))
        .await;
    refusal
}

/// [`refused`] on the blocking pool, for a refusal made there: the `deny` is written before
/// the refusal is answered. A failure to audit is logged.
fn write_refusal(
    state: &AppState,
    tenant: &TenantId,
    who: AdminIdentity,
    args: Value,
    refusal: &ApiError,
    now: OffsetDateTime,
) {
    let reason = refusal.stable_code().to_string();
    write_refusal_reason(state, tenant, who, args, &reason, now);
}

fn write_refusal_reason(
    state: &AppState,
    tenant: &TenantId,
    who: AdminIdentity,
    mut args: Value,
    reason: &str,
    now: OffsetDateTime,
) {
    args["tenant"] = json!(tenant.as_str());
    let record = crate::routes::admin_record(
        &who,
        TOOL,
        Decision::Deny,
        reason,
        Vec::new(),
        args.clone(),
        now,
    );
    #[cfg(test)]
    record_hook(state, tenant.as_str());
    // No `deny` goes in the chain of a tenant with no keys: nothing vouches for what follows
    // the hold there, and the store checks an import's marker for the chain's first own record
    // only. It goes in the platform chain, which names the tenant. (The `allow` of a reload that
    // gives such a tenant its keys goes in its own chain before the chain has them, once its
    // import was checked.)
    if !chain_takes_no_record(state, tenant.as_str()) {
        let audit = state.stores_of(tenant.clone()).audit;
        match attenuo_audit::AuditSink::append(audit.as_ref(), record) {
            Ok(_) => return,
            // An imported chain takes no record before its import record either.
            Err(e) if crate::tenancy::imports::refused_for_import(&e) => {}
            Err(e) => {
                tracing::error!(error = %e, "a refused tenant keys reload was not audited");
                return;
            }
        }
    }
    let leases = Vec::new();
    let written =
        crate::routes::audit_platform(state, &who, TOOL, Decision::Deny, reason, leases, args, now);
    if let Err(e) = written {
        tracing::error!(error = %e.detail, "a refused tenant keys reload was not audited");
    }
}

/// Whether `tenant` has no keys, whatever the cause: they are held or could not be read, or it
/// has no entry (it was disabled, removed or retired meanwhile, and its chain closed). Nothing
/// signs its chain, so the server writes no record of its own there meanwhile. The store does
/// not ask: it takes a record in the chain of a retired name too.
pub(crate) fn chain_takes_no_record(state: &AppState, tenant: &str) -> bool {
    state
        .tenants()
        .tenant_keys(tenant)
        .is_none_or(|e| e.keys().is_err())
}

/// The longest one tenant's key read may take at a takeover or a tenants reload: a tenant
/// whose key (a key file, or Vault's answer and the signer's self-test) is not read by then
/// has no keys and fails closed until its own keys reload, and the others go on.
pub const KEY_READ_DEADLINE: Duration = Duration::from_secs(5);

/// How many tenants' keys are read at once.
pub const KEY_READS_AT_ONCE: usize = 16;

/// The longest the reads of every tenant's key may take together: a tenant whose read has not
/// ended by then has no keys, as one past [`KEY_READ_DEADLINE`]. Well inside the takeover's
/// 60 s limit, so a slow Vault cannot make the takeover itself time out.
pub const KEY_READS_TOTAL: Duration = Duration::from_secs(20);

/// The longest a tenant's keys reload waits for the tenant's key, and the platform keys reload
/// for the platform chain's, in files or in Vault: as long as the keys reload of the default
/// tenant waits for its key files. What Vault is asked for (the key's versions and two test
/// signatures) has limits of its own, 2.5 s each, so it is a file that uses this one up.
///
/// It is longer than the [`KEY_READ_DEADLINE`] a takeover gives one tenant, since a reload is
/// how a key is replaced that must go at once, and it leaves a takeover room in its 60 s. The
/// takeover reads the platform chain's key first, for [`KEY_READ_DEADLINE`] at most, and waits
/// for the lock of a tenant whose reload is under way. That reload holds it for this limit when
/// its read hangs, or, when its read ends just in time, up to [`KEY_READS_TOTAL`] more for the
/// keys of the tenants that have none ([`keyless_claims`]). Then the takeover's own reads take
/// up to [`KEY_READS_TOTAL`]. That is 55 s. The delegated token keys come last and wait for
/// half of what is left at most (`take_token_keys` in `crate::takeover`). (The one takeover in the life of a store that
/// finishes turning tenancy on also makes the platform chain's key, with as long again, and so
/// does one whose rollback check has to read that key before, because this node has none or the
/// leader replaced it; it is tried again when it does not fit, as every takeover.) The reloads of several tenants run beside each
/// other, and those that wait for a lock add nothing, however many there are and however slow
/// the files: their term is over, which each asks before it reads ([`reload_tenant_keys`]).
pub(crate) const RELOADED_KEYS_LIMIT: Duration = crate::reload_reads::READ_LIMIT;

const _: () = {
    let (limit, reads) = (RELOADED_KEYS_LIMIT.as_secs(), KEY_READS_TOTAL.as_secs());
    let platform = KEY_READ_DEADLINE.as_secs();
    let takeover = crate::cluster::RELOAD_TIMEOUT.as_secs();
    assert!(platform + limit + 2 * reads < takeover);
};

/// Run `read`, the read of the keys of `whose` (a tenant, or the platform chain) that its keys
/// reload makes while it holds its lock, on the blocking pool, and wait for it at most
/// [`RELOADED_KEYS_LIMIT`].
///
/// # Errors
///
/// As `read`; or it was late, or not run because earlier ones have not ended
/// ([`crate::tenancy::keys::KeySource::not_read`]), which is logged, and counted for a tenant
/// (`tenant_key_reads_late_total`). What a late read gives is dropped.
pub(crate) async fn read_reloaded_keys<T: Send + 'static>(
    state: &Arc<AppState>,
    tenancy: &crate::tenancy::Tenancy,
    whose: &TenantId,
    read: impl FnOnce(&AppState) -> Result<T, KeyLoadError> + Send + 'static,
) -> Result<T, KeyLoadError> {
    let what = if whose.is_platform() {
        crate::reload_reads::PLATFORM_KEYS.to_owned()
    } else {
        crate::reload_reads::keys_of_tenant(whose.as_str())
    };
    #[cfg(test)]
    let (hook, reading) = (
        tenancy
            .before_key_read
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone(),
        whose.clone(),
    );
    let reader = Arc::clone(state);
    let done = state
        .reload_reads
        .within(&what, RELOADED_KEYS_LIMIT, async move {
            reader
                .blocking(move |s| {
                    #[cfg(test)]
                    if let Some(h) = hook {
                        h(reading.as_str());
                    }
                    read(s)
                })
                .await
        })
        .await;
    done.unwrap_or_else(|late| {
        tracing::warn!(
            whose = %whose,
            reason = %late,
            "a keys reload did not get the keys in time: what is in force stays"
        );
        if !whose.is_platform() {
            state.metrics.tenant_key_read_late();
        }
        Err(tenancy.key_source().not_read(whose, &late))
    })
}

/// What the keys of many tenants are read for ([`read_keys_noting_late`]). The reads of each
/// that have not ended count apart ([`crate::reload_reads`]).
#[derive(Debug, Clone, Copy)]
enum KeyReads {
    /// The keys reload of another tenant, for its claims ([`keyless_claims`]).
    Claims,
    /// A tenants reload, for the tenants that have none ([`read_first_keys`]).
    First,
    /// A takeover ([`reread_for_takeover`]).
    Takeover,
}

impl KeyReads {
    /// The name of the read of the keys of the tenant `name`.
    fn of(self, name: &str) -> String {
        match self {
            Self::Claims => crate::reload_reads::claimed_keys_of(name),
            Self::First => crate::reload_reads::first_keys_of(name),
            Self::Takeover => crate::reload_reads::takeover_keys_of(name),
        }
    }

    /// What a missing signing key answers.
    fn missing(self) -> Missing {
        match self {
            Self::Claims => Missing::Claim,
            Self::First => Missing::Make,
            Self::Takeover => Missing::Fail,
        }
    }
}

/// Read the keys of the tenants of `specs` for a takeover (a missing key is an error), with no
/// keyring lock held, at most [`KEY_READS_AT_ONCE`] at a time, each within
/// [`KEY_READ_DEADLINE`] and all within [`KEY_READS_TOTAL`]. A tenant whose read is late gets an
/// error (it fails closed), logged and counted (`tenant_key_reads_late_total`). A read that is
/// late goes on on its thread; what it reads is not used.
///
/// Two late reads of one tenant's keys and 64 of all may go on; a further one is not run and
/// counts as late. So the tenants whose earlier reads have not ended are read last: the others
/// have their keys before those use up what is left of the reads and of the time.
pub(crate) async fn read_keys(
    state: &Arc<AppState>,
    tenancy: &Arc<crate::tenancy::Tenancy>,
    specs: Vec<Arc<crate::tenancy::spec::TenantSpec>>,
) -> BTreeMap<String, KeyRead> {
    read_keys_noting_late(state, tenancy, specs, KeyReads::Takeover, &BTreeSet::new())
        .await
        .0
}

/// The first keys of the tenants of `specs`, for a tenants reload: [`read_keys`] with a missing
/// signing key made ([`Missing::Make`]), except for the tenants of `never_make`, read as a keys
/// reload reads them ([`Missing::Fail`]): those that had keys in force
/// (`crate::cluster_status::tenants_with_last_keys`), which a key made could never match.
pub(crate) async fn read_first_keys(
    state: &Arc<AppState>,
    tenancy: &Arc<crate::tenancy::Tenancy>,
    specs: Vec<Arc<crate::tenancy::spec::TenantSpec>>,
    never_make: &BTreeSet<String>,
) -> BTreeMap<String, KeyRead> {
    read_keys_noting_late(state, tenancy, specs, KeyReads::First, never_make)
        .await
        .0
}

/// [`read_keys`] for `reads_for`, with the tenants whose read was late; the tenants of `never_make`
/// are read with [`Missing::Fail`] whatever `reads_for` says.
async fn read_keys_noting_late(
    state: &Arc<AppState>,
    tenancy: &Arc<crate::tenancy::Tenancy>,
    mut specs: Vec<Arc<crate::tenancy::spec::TenantSpec>>,
    reads_for: KeyReads,
    never_make: &BTreeSet<String>,
) -> (BTreeMap<String, KeyRead>, BTreeSet<String>) {
    #[cfg(not(test))]
    let deadline = KEY_READ_DEADLINE;
    #[cfg(test)]
    let deadline = tenancy
        .key_read_deadline
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .unwrap_or(KEY_READ_DEADLINE);
    #[cfg(not(test))]
    let total = KEY_READS_TOTAL;
    #[cfg(test)]
    let total = tenancy
        .key_reads_total
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .unwrap_or(KEY_READS_TOTAL);
    let late = |shown: String| Err(KeyLoadError::Signer { shown, retry: true });
    let mut out: BTreeMap<String, KeyRead> = BTreeMap::new();
    let mut pending: BTreeSet<String> = BTreeSet::new();
    let mut was_late: BTreeSet<String> = BTreeSet::new();
    // Each read runs as its caller does: in a takeover it tests no key that passed before
    // ([`crate::external_signer::SelfTest`]).
    let scope = crate::cluster::Scope::current();
    specs.sort_by_cached_key(|s| state.reload_reads.unended(&reads_for.of(s.id.as_str())));
    let mut waiting = VecDeque::new();
    for spec in specs {
        let name = spec.id.as_str().to_owned();
        let url = crate::tenancy::keys::issuer_config(tenancy.platform(), &spec)
            .map(|c| c.issuer)
            .unwrap_or_default();
        out.insert(
            name.clone(),
            (
                url.clone(),
                late(format!(
                    "its key was not read within {} ms, the bound of reading every tenant's \
                     key; it has no keys until its keys reload",
                    total.as_millis()
                )),
            ),
        );
        pending.insert(name.clone());
        waiting.push_back((name, url, spec));
    }
    let mut reads = tokio::task::JoinSet::new();
    let until = tokio::time::Instant::now() + total;
    loop {
        while reads.len() < KEY_READS_AT_ONCE {
            let Some((name, url, spec)) = waiting.pop_front() else {
                break;
            };
            let missing = if never_make.contains(&name) {
                Missing::Fail
            } else {
                reads_for.missing()
            };
            let (state, tenancy) = (Arc::clone(state), Arc::clone(tenancy));
            reads.spawn(async move {
                #[cfg(test)]
                let hook = tenancy
                    .before_key_read
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                #[cfg(test)]
                let reading = name.clone();
                let reader = Arc::clone(&state);
                let read = async move {
                    let read = move |s: &AppState| {
                        #[cfg(test)]
                        if let Some(h) = hook {
                            h(&reading);
                        }
                        let (from, platform) = (tenancy.key_source(), tenancy.platform());
                        crate::tenancy::keys::read_key(from, platform, &spec, &s.metrics, missing)
                    };
                    reader.blocking(read).await
                };
                let what = reads_for.of(&name);
                let read = crate::cluster::scoped(scope, read);
                let read = state.reload_reads.try_within(&what, deadline, read).await;
                (name, url, read)
            });
        }
        match tokio::time::timeout_at(until, reads.join_next()).await {
            Ok(Some(Ok((name, url, read)))) => {
                pending.remove(&name);
                let read = read.unwrap_or_else(|not| {
                    was_late.insert(name.clone());
                    tracing::warn!(
                        tenant = %name,
                        deadline_ms = deadline.as_millis(),
                        reason = %not,
                        "a tenant's key was not read within its deadline: it has no keys and \
                         fails closed until its keys reload"
                    );
                    state.metrics.tenant_key_read_late();
                    let why = match not {
                        NotRead::Late(_) => format!("within {} ms", deadline.as_millis()),
                        NotRead::Refused(why) => format!("({why})"),
                    };
                    let why =
                        format!("its key was not read {why}; it has no keys until its keys reload");
                    (url, late(why))
                });
                out.insert(name, read);
            }
            // A read that panicked: its tenant keeps the error it was given above.
            Ok(Some(Err(e))) => {
                tracing::error!(error = %e, "a tenant's key read panicked");
            }
            Ok(None) => break,
            Err(_) => {
                reads.abort_all();
                for name in &pending {
                    tracing::warn!(
                        tenant = %name,
                        "a tenant's key was not read within the bound of reading every \
                         tenant's key: it has no keys and fails closed until its keys reload"
                    );
                    state.metrics.tenant_key_read_late();
                }
                was_late.extend(pending);
                break;
            }
        }
    }
    (out, was_late)
}

/// Why the keys `new` of `tenant` do not verify the newest checkpoint of its chain in the
/// sink (`crate::rollback::FullCheck::reference_verifies`), on Postgres with a full check;
/// `None` when they do, and elsewhere.
async fn reference_unverified(
    state: &Arc<AppState>,
    tenant: &TenantId,
    new: &IssuerKeys,
) -> Option<String> {
    #[cfg(feature = "postgres")]
    {
        let check = state.leadership.full_check().cloned()?;
        let (tenant, keys) = (tenant.clone(), new.checkpoint_keys.clone());
        state
            .blocking(move |_| check.reference_verifies(&tenant, &keys).err())
            .await
    }
    #[cfg(not(feature = "postgres"))]
    {
        let _ = (state, tenant, new);
        None
    }
}

/// `503 audit_rollback_detected` once the node found the database rolled back (by
/// [`judge_before_keys`] or any other check): what judged keys may no longer do. A reload that
/// judged a chain asks it before it writes anything, so it writes no record into a chain of a
/// database found rolled back; `Leadership::may_change` alone would not say why.
pub(crate) fn rollback_found(state: &AppState) -> Option<ApiError> {
    #[cfg(feature = "postgres")]
    if let Some(why) = state.leadership.rollback_detected() {
        return Some(ApiError::from(attenuo_audit::AuditError::RollbackDetected(
            why,
        )));
    }
    let _ = state;
    None
}

/// Asked by a reload as soon as it has the lock it waited for, and before it reads a file: `Ok`
/// while its term is served. A takeover waits for the same locks, so a reload of the term before
/// must leave at once, and not first read for as long as its limit allows.
///
/// # Errors
///
/// `503 not_leader`, or why the node gave the lead up when it found the database rolled back
/// ([`rollback_found`]).
pub(crate) fn may_still_change(state: &AppState) -> Result<(), ApiError> {
    let may = state.leadership.may_change();
    may.map_err(|e| rollback_found(state).unwrap_or(e))
}

/// Which tenants' chains [`judge_before_keys`] judges.
#[derive(Debug, Clone, Default)]
pub(crate) enum Judge {
    /// Those whose chain has no key in the store now (a tenants reload's first loads, the
    /// keys reload of a tenant with no keys).
    #[default]
    Keyless,
    /// At a takeover's re-read: those whose chain has no key, those whose keys read differ
    /// from the keys their chain holds now (the keys the takeover's full check judged it
    /// under), and the tenants that check held (`crate::rollback::FullCheck::take_held`).
    /// Read only on Postgres, the one store with a full check.
    Takeover(#[cfg_attr(not(feature = "postgres"), allow(dead_code))] BTreeSet<String>),
}

/// The hold of a tenant whose chain the full rollback check did not judge under the keys it
/// is about to be given: each read of `read` that holds keys, for a tenant `which` names, has
/// its chain judged under the keys read before they can go in force
/// (`crate::rollback::FullCheck::judge_tenant`). A chain that is not judged (rolled back, its
/// checkpoint in the sink does not verify under those keys, or the check cannot be made)
/// leaves the tenant with no keys ([`KeyLoadError::Unjudged`]): it fails closed, and a later
/// reload judges it again. A rollback found here is kept and the lease gives the lead up
/// (`crate::cluster::Leadership::found_rollback`), as at a takeover's check. Only on Postgres
/// with a full check; elsewhere `read` as it is. Called with no lock held: it reads the sink
/// and the database, as a part of `pass`.
pub(crate) async fn judge_before_keys(
    state: &Arc<AppState>,
    #[cfg_attr(not(feature = "postgres"), allow(unused_variables))] pass: &attenuo_audit::KeyPass,
    read: BTreeMap<String, KeyRead>,
    which: Judge,
) -> BTreeMap<String, KeyRead> {
    #[cfg(feature = "postgres")]
    {
        let Some(check) = state.leadership.full_check().cloned() else {
            return read;
        };
        let pass = pass.clone();
        state
            .blocking(move |s| {
                let _pass = pass.enter();
                let audit = s.unscoped_audit();
                let due = |name: &str, t: &TenantId, k: &IssuerKeys| {
                    let trust: BTreeSet<String> =
                        audit.chain_trust(t).kids().map(str::to_owned).collect();
                    match &which {
                        Judge::Keyless => trust.is_empty(),
                        Judge::Takeover(held) => {
                            trust.is_empty()
                                || held.contains(name)
                                || trust
                                    != k.checkpoint_keys
                                        .kids()
                                        .map(str::to_owned)
                                        .collect::<BTreeSet<_>>()
                        }
                    }
                };
                let asked: Vec<_> = read
                    .iter()
                    .filter_map(|(name, (_, keys))| {
                        let (t, k) = (TenantId::parse(name).ok()?, keys.as_ref().ok()?);
                        due(name, &t, k).then(|| (t, k.checkpoint_keys.clone()))
                    })
                    .collect();
                // Unjudged until its outcome says otherwise: a tenant asked for never goes on
                // without one.
                let nothing = || {
                    Err(attenuo_audit::RollbackVerdict::Unavailable(
                        "nothing was judged".into(),
                    ))
                };
                let names: Vec<String> = asked.iter().map(|(t, _)| t.as_str().into()).collect();
                let mut verdicts: BTreeMap<String, _> =
                    names.iter().map(|n| (n.clone(), nothing())).collect();
                verdicts.extend(names.into_iter().zip(check.judge_tenants(asked)));
                read.into_iter()
                    .map(|(name, (url, keys))| {
                        let keys = keys.and_then(|k| match verdicts.remove(&name) {
                            Some(Err(v)) => {
                                if let attenuo_audit::RollbackVerdict::Rollback(why) = &v {
                                    s.leadership.found_rollback(why);
                                }
                                Err(KeyLoadError::Unjudged(crate::tenancy::keys::Unjudged::of(
                                    unjudged(&v),
                                    Some(&k),
                                )))
                            }
                            Some(Ok(())) | None => Ok(k),
                        });
                        (name, (url, keys))
                    })
                    .collect()
            })
            .await
    }
    #[cfg(not(feature = "postgres"))]
    {
        let _ = (state, which);
        read
    }
}

/// Why a tenant's chain was not judged, for its keys entry and the logs.
#[cfg(feature = "postgres")]
fn unjudged(v: &attenuo_audit::RollbackVerdict) -> String {
    match v {
        attenuo_audit::RollbackVerdict::Rollback(why) => format!(
            "its audit chain was found rolled back before its keys went in force: {why}; this \
             node does not lead again until it restarts"
        ),
        attenuo_audit::RollbackVerdict::Unavailable(why) => format!(
            "its audit chain could not be judged against the rollback reference before its \
             keys went in force: {why}; it has no keys until a reload judges it"
        ),
    }
}

/// Tests: hold the first `held` reads of the keys of each of `whose` until the answer is
/// dropped, and give every read of a keys reload `limit`. A held read blocks its thread, so the
/// clock cannot be paused.
#[cfg(test)]
pub(crate) fn hold_reloaded_keys(
    state: &AppState,
    whose: &[&str],
    held: usize,
    limit: Duration,
) -> std::sync::mpsc::Sender<()> {
    use std::sync::{Mutex, PoisonError};
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let wait = Mutex::new(wait);
    let left: BTreeMap<String, usize> = whose.iter().map(|w| ((*w).to_owned(), held)).collect();
    let left = Mutex::new(left);
    let hook: crate::tenancy::TestHook = Arc::new(move |name: &str| {
        let mut left = left.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(more) = left.get_mut(name).filter(|n| **n > 0) else {
            return;
        };
        *more -= 1;
        drop(left);
        let _ = wait.lock().unwrap_or_else(PoisonError::into_inner).recv();
    });
    if let Some(t) = state.tenancy() {
        *t.before_key_read
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hook);
    }
    state.reload_reads.set_limit("the reloaded keys of", limit);
    release
}

/// Tests: run [`crate::tenancy::Tenancy::before_tenant_record`].
#[cfg(test)]
fn record_hook(state: &AppState, tenant: &str) {
    let hook = state.tenancy().and_then(|t| {
        t.before_tenant_record
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    });
    if let Some(h) = hook {
        h(tenant);
    }
}

/// Tests: run [`crate::tenancy::Tenancy::before_keys_named`].
#[cfg(test)]
fn named_hook(state: &AppState, tenant: &str) {
    let hook = state.tenancy().and_then(|t| {
        t.before_keys_named
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    });
    if let Some(h) = hook {
        h(tenant);
    }
}

/// A takeover's re-read of every tenant's keys (ADR-0039 section 3; plan PR 7), the step after
/// its tenants reload: each tenant in force reads its keys again from where the platform keeps
/// them, as a node that starts reads them, and fails closed. A key that cannot be read, or
/// is not read in time ([`read_keys`]), leaves the tenant with no keys (its chain then has no
/// signer and trusts nothing), not with the keys it had; a key that shares a `kid` with the
/// platform's keys (checked first) or another tenant's is refused the same way, the tenant
/// that signs with a `kid` keeping it ([`crate::tenancy::keys::contest`]); a missing key
/// is never made. The overrides of a keys reload's checks are waived, as for the default
/// tenant's keys in a takeover: the chain trusts exactly the keys read.
///
/// What the last leader had in force for a tenant is compared after this, at the promotion
/// (`tenant-keys:<name>` in `crate::cluster_status`): a standby whose tenant key files give
/// other keys is refused until an operator accepts them. A tenant whose key cannot be read,
/// or not in time, is held with no keys and keeps the digest in force: the takeover goes on.
///
/// The keys are read under every tenant's reload lock but with no keyring lock held; the
/// keyring lock is taken only for the checks and the swap. A tenant's lock is waited for no
/// longer than a keys reload may hold it, whatever its files do ([`RELOADED_KEYS_LIMIT`]). Each re-read entry is a new one, so
/// a failed takeover that puts the old keyring back puts the old keys back with it.
///
/// # Errors
///
/// As [`crate::cluster::Leadership::change_memory`]: the takeover ended. Nothing changes.
pub(crate) async fn reread_for_takeover(state: &Arc<AppState>) -> Result<(), ApiError> {
    let Some(tenancy) = state.tenancy().cloned() else {
        return Ok(());
    };
    let mut held = Vec::new();
    for entry in state.tenants().keyring().values() {
        held.push(Arc::clone(&entry.reload).lock_owned().await);
    }
    let snapshot = state.tenants().keyring();
    let others = state.tenants().others();
    let specs: Vec<Arc<crate::tenancy::spec::TenantSpec>> = snapshot
        .keys()
        .filter_map(|name| {
            others
                .entries
                .get(name)
                .filter(|e| e.enabled())
                .and_then(|e| e.spec.clone())
        })
        .collect();
    let read = read_keys(state, &tenancy, specs).await;
    // A tenant whose chain the takeover's full check did not judge under the keys read (it
    // had none, they changed since, or the check held it) is judged under them before they
    // go in force.
    let held_by_check = held_at_takeover(state);
    let pass = attenuo_audit::KeyPass::default();
    let read = judge_before_keys(state, &pass, read, Judge::Takeover(held_by_check)).await;
    // A rollback found while judging gives the lease up: this takeover serves nothing.
    if let Some(found) = rollback_found(state) {
        return Err(found);
    }
    // An import that does not agree with its marker gives its tenant no keys. One whose
    // records are not written keeps them in memory: the takeover's last step writes them, or
    // holds the tenant, before the node serves.
    let checking = pass.clone();
    let mut read = state
        .blocking(move |s| {
            let _pass = checking.enter();
            let audit = &**s.unscoped_audit();
            let imports = Imports::read(audit, crate::state::import_pins_of(s))?;
            // The keys this node has in memory: a tenant whose files leave out the key of the
            // anchor over its import record, which one of those is, is held.
            let before = s.tenants().keyring();
            Ok::<_, ApiError>(imports.check_reads(audit, &before, read, Unwritten::Later))
        })
        .await?;
    state
        .blocking(move |s| {
            let _held = held;
            let _pass = pass.enter();
            s.leadership.may_change()?;
            let _keyring = s.tenants().lock_keyring();
            let before = s.tenants().keyring();
            let mut next = crate::tenancy::keys::Keyring::new();
            let mut fresh = Vec::new();
            for (name, entry) in before.iter() {
                if !snapshot.get(name).is_some_and(|e| Arc::ptr_eq(e, entry)) {
                    // Put in force since the keys were read, by a change that read them then.
                    next.insert(name.clone(), Arc::clone(entry));
                    continue;
                }
                let Some((url, keys)) = read.remove(name) else {
                    // Disabled or gone: no entry.
                    continue;
                };
                let url = if url.is_empty() {
                    entry.issuer_url().to_owned()
                } else {
                    url
                };
                fresh.push((name.clone(), Arc::new(entry.replaced(url, keys))));
            }
            crate::tenancy::keys::settle(&mut next, fresh, &platform_kids(s), &s.metrics);
            let tenants = next.len();
            crate::tenancy::put_keyring_in_force(s, &before, next, |_| {}, || {})?;
            // Each tenant's workers follow who has keys now.
            crate::tenancy::forget_unserved(s);
            tracing::info!(tenants, "takeover: every tenant's keys were read again");
            Ok::<_, ApiError>(())
        })
        .await
}

/// The tenants the takeover's full check held (`crate::rollback::FullCheck::take_held`),
/// taken.
fn held_at_takeover(state: &AppState) -> BTreeSet<String> {
    #[cfg(feature = "postgres")]
    if let Some(check) = state.leadership.full_check() {
        return check
            .take_held()
            .into_keys()
            .map(|t| t.as_str().to_owned())
            .collect();
    }
    let _ = state;
    BTreeSet::new()
}

/// At a takeover, the platform's keys win over a tenant's stale ones: every tenant whose keys,
/// or whose chain's signer or trust, hold one of `kids` (the keys about to be the platform's)
/// is left with no keys ([`KeyLoadError::Shared`]) and fails closed, here, before the platform's
/// keys go in. A key a tenant gave up on the old leader that the platform then took is still
/// the tenant's on a standby until its re-read ([`reread_for_takeover`], which checks the
/// platform's keys first); refusing the platform's keys for it would fail every takeover until
/// a restart. Called by the default tenant's keys reload under the keyring lock, in the
/// takeover's scope only.
///
/// # Errors
///
/// As [`crate::cluster::Leadership::change_memory`]: the takeover ended. Nothing changes.
pub(crate) fn platform_keys_win(state: &AppState, kids: &BTreeSet<String>) -> Result<(), ApiError> {
    let before = state.tenants().keyring();
    let audit = state.unscoped_audit();
    let mut next = (*before).clone();
    let mut lost = Vec::new();
    for (name, entry) in before.iter() {
        let mut theirs: BTreeSet<String> = entry.keys().map(|k| kids_of(&k)).unwrap_or_default();
        if let Ok(t) = TenantId::parse(name) {
            theirs.extend(audit.chain_trust(&t).kids().map(str::to_owned));
            theirs.extend(audit.chain_signer_kid(&t));
        }
        let Some(kid) = kids.intersection(&theirs).next() else {
            continue;
        };
        let why = KeyLoadError::Shared(format!(
            "tenant `{name}`: the key `{kid}` is one of the platform's keys now; a tenant signs \
             and verifies with keys of its own only"
        ));
        tracing::warn!(
            tenant = %name,
            kid = %kid,
            "takeover: a tenant's key is the platform's now: the tenant has no keys and fails \
             closed until its keys are read again"
        );
        next.insert(
            name.clone(),
            Arc::new(entry.replaced(entry.issuer_url().to_owned(), Err(why))),
        );
        lost.push(name.clone());
    }
    if lost.is_empty() {
        return Ok(());
    }
    crate::tenancy::put_keyring_in_force(state, &before, next, |_| {}, || {})
}

//! The platform routes of the tenant registry (role `admin`), mounted only when tenancy is on:
//! `GET /admin/tenants` and `POST /admin/tenants/reload`.
//!
//! Neither shows a file's contents or a path outside the tenants directory: a tenant is shown
//! by name, with its files named relative to its own directory and their digests, and a
//! refusal's text has the tenants directory's own path replaced by `<tenants>`.
//!
//! **A reload that refuses some tenants.** The reload reads the whole directory and puts in
//! force every tenant that loaded; a tenant whose files are refused keeps what it had (or
//! stays absent when it never loaded) and is named in `refused` with the reason. The answer is
//! `200` whenever the new snapshot was put in force, with `"complete": false` when anything was
//! refused or an enabled tenant has no keys: it is named in `held` (`KeyLoadError::holds`) or in
//! `without_keys`. A `4xx` or `5xx` answer from a reload means, here as for every other reload
//! of the admin API, that what is in force did not change (the name guard's rows and records,
//! written before, stay: `crate::tenancy::names`; so do the holds found); a partly refused reload did change what is
//! in force, so it is not one. A client that must notice a refusal reads `complete`.

use std::sync::Arc;

use attenuo_audit::TenantFileKey;
use axum::extract::State;
use axum::http::StatusCode;
use axum::{Extension, Json};
use serde_json::{json, Value};
use time::format_description::well_known::Rfc3339;

use crate::error::ApiError;
use crate::operators::AdminIdentity;
use crate::state::AppState;
use crate::tenancy::digests::Shown;
use crate::tenancy::{Changes, Tenancy, TenantEntry, Tenants};

/// The audit record's tool of a tenants reload.
pub(crate) const RELOAD_TOOL: &str = "admin.tenants.reload";

fn tenancy(state: &AppState) -> Result<&Arc<Tenancy>, ApiError> {
    // The routes are mounted only with tenancy on; fail closed anyway.
    state
        .tenancy()
        .ok_or_else(|| ApiError::not_found("tenancy is not on"))
}

/// The store's key for what is shown of the tenants' files, there whenever tenancy is on.
pub(crate) fn file_key(state: &AppState) -> Result<&TenantFileKey, ApiError> {
    tenancy(state)?;
    state.tenant_file_key().ok_or_else(|| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "the store's key for the tenants' files is not known",
        )
    })
}

fn time_text(t: Option<time::OffsetDateTime>) -> Value {
    t.and_then(|t| t.format(&Rfc3339).ok())
        .map_or(Value::Null, Value::String)
}

/// `text` with the tenants directory's path replaced by `<tenants>`, so an answer never shows
/// where the directory is on the host.
pub(crate) fn scrub(tenancy: &Tenancy, text: &str) -> String {
    let dir = tenancy.directory().display().to_string();
    if dir.is_empty() {
        return text.to_owned();
    }
    text.replace(&dir, "<tenants>")
}

/// What `GET /admin/tenants` looks at for its answer, by tenant; the answer of a reload has none.
struct LookedAt {
    /// The readiness of each tenant served.
    ready: std::collections::BTreeMap<String, Value>,
    /// Whether the files of each tenant are at another place than the last reading recorded
    /// ([`places_moved`]).
    moved: std::collections::BTreeMap<String, bool>,
}

/// One tenant's entry; with `ready` (its readiness, `null` when not served) and `files_moved`
/// (`null` when not known) when `looked_at` is given.
fn entry_json(
    tenancy: &Tenancy,
    key: &TenantFileKey,
    name: &str,
    e: &TenantEntry,
    looked_at: Option<&LookedAt>,
) -> Value {
    let spec = e.spec.as_deref();
    let shown = spec.map(|s| s.shown(key));
    let mut entry = json!({
        "name": name,
        "display_name": spec.and_then(|s| s.file.display_name.clone()),
        "loaded": spec.is_some(),
        "enabled": e.enabled(),
        "digest": shown.as_ref().map(Shown::digest),
        "files": shown.as_ref().map(Shown::files_json),
        "loaded_at": time_text(e.loaded_at),
        "last_error": e.last_error.as_deref().map(|t| scrub(tenancy, t)),
        "console_roles_refused": spec.and_then(|s| s.console_roles_refused.clone()),
    });
    if let Some(of) = looked_at {
        entry["ready"] = json!(of.ready.get(name));
        entry["files_moved"] = json!(of.moved.get(name));
    }
    entry
}

fn tenants_json(
    tenancy: &Tenancy,
    key: &TenantFileKey,
    tenants: &Tenants,
    looked_at: Option<&LookedAt>,
) -> Value {
    json!({
        "scanned_at": time_text(tenants.scanned_at),
        "tenants": tenants
            .entries
            .iter()
            .map(|(n, e)| entry_json(tenancy, key, n, e, looked_at))
            .collect::<Vec<_>>(),
        "refused_entries": tenants
            .refused
            .iter()
            .map(|(n, r)| json!({ "name": n, "reason": scrub(tenancy, r) }))
            .collect::<Vec<_>>(),
    })
}

/// The name of the read of [`places_moved`].
const PLACES: &str = "the places of the tenants' files, for their list";

/// Whether the files of each of `tenants` are at another place now than when it was loaded, by
/// name, without those that cannot tell ([`crate::tenancy::spec::moved_now`]) and those that are
/// not loaded. The tenants are looked at one after another, in all within
/// [`LIST_READS_DEADLINE`](crate::tenancy::readiness::LIST_READS_DEADLINE): those not looked at by
/// then are left out.
async fn places_moved(
    state: &Arc<AppState>,
    tenancy: &Arc<Tenancy>,
    tenants: &Arc<Tenants>,
) -> std::collections::BTreeMap<String, bool> {
    use std::sync::{Mutex, PoisonError};
    let found = Arc::new(Mutex::new(std::collections::BTreeMap::new()));
    let specs: Vec<_> = tenants
        .entries
        .values()
        .filter_map(|e| e.spec.clone())
        .collect();
    let (reader, tenancy) = (Arc::clone(state), Arc::clone(tenancy));
    // Gone when nobody waits for the answer any more: then no further tenant is looked at.
    let into = Arc::downgrade(&found);
    let read = async move {
        for spec in specs {
            #[cfg(test)]
            crate::read_limits_tests::held(&reader, &format!("{PLACES}: {}", spec.id)).await;
            let (tenancy, name) = (Arc::clone(&tenancy), spec.id.to_string());
            let look = move |_: &AppState| {
                let limit = crate::tenancy::spec::LOOK_TIME;
                crate::tenancy::spec::moved_now(tenancy.directory(), &spec, limit)
            };
            let moved = reader.blocking(look).await;
            let Some(into) = into.upgrade() else {
                return;
            };
            if let Some(moved) = moved {
                into.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(name, moved);
            }
        }
    };
    let limit = crate::tenancy::readiness::LIST_READS_DEADLINE;
    if let Err(why) = state.reload_reads.within(PLACES, limit, read).await {
        tracing::warn!(reason = %why, "where the files of some tenants are now is not known");
    }
    let mut found = found.lock().unwrap_or_else(PoisonError::into_inner);
    std::mem::take(&mut *found)
}

/// `GET /admin/tenants` (role `admin`): every tenant other than the default as loaded last,
/// with whether it is loaded and enabled, the digest of its files, each file by name with its
/// digest, when it was loaded, why its last reading was refused, and for a tenant served
/// (loaded and enabled) its readiness (`ready`, as `GET /t/{tenant}/admin/readyz` answers it,
/// [`crate::tenancy::readiness`]; `null` for a tenant not served), and whether its files are at
/// another place now than that load recorded (`files_moved`, [`places_moved`]; `null` when it
/// cannot be told); and the entries of the directory that are not tenant directories.
///
/// # Errors
///
/// `404 not_found` when tenancy is off (the route is then not mounted at all).
pub(crate) async fn list_tenants(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Value>, ApiError> {
    let tenancy = tenancy(&state)?;
    let tenants = state.tenants().others();
    let served: Vec<String> = tenants
        .entries
        .keys()
        .filter(|n| crate::tenancy::serves(&tenants, n))
        .cloned()
        .collect();
    // Each served tenant's chain head, read at most `HEAD_READS_AT_ONCE` at a time and each
    // within its own bound, so one chain that stalls costs one bound, once, and never holds
    // the list up for longer.
    #[cfg(test)]
    let cap = tenancy
        .head_reads_at_once
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .unwrap_or(crate::tenancy::readiness::HEAD_READS_AT_ONCE);
    #[cfg(not(test))]
    let cap = crate::tenancy::readiness::HEAD_READS_AT_ONCE;
    let at_once = Arc::new(tokio::sync::Semaphore::new(cap));
    let mut reads = tokio::task::JoinSet::new();
    // Each read in a task of its own, under this request's scope (crate::cluster::Scope) and
    // with its place (crate::place): a task starts with none, and on Postgres a fenced read with
    // no scope is refused.
    let scope = crate::cluster::Scope::current();
    for name in served.clone() {
        let Ok(id) = attenuo_core::TenantId::parse(&name) else {
            continue;
        };
        let (state, at_once) = (Arc::clone(&state), Arc::clone(&at_once));
        reads.spawn(crate::place::along(crate::cluster::scoped(
            scope,
            async move {
                let _place = at_once.acquire_owned().await;
                let audit = state.stores_of(id).audit;
                let head = crate::tenancy::readiness::read_head(&state, &name, audit).await;
                (name, head)
            },
        )));
    }
    // The whole list within one deadline: with every chain stalled, the reads not done by
    // then are given up (each read already started goes on, alone, until it ends), and those
    // tenants are shown as not read.
    #[cfg(test)]
    let total = tenancy
        .list_reads_deadline
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .unwrap_or(crate::tenancy::readiness::LIST_READS_DEADLINE);
    #[cfg(not(test))]
    let total = crate::tenancy::readiness::LIST_READS_DEADLINE;
    let deadline = tokio::time::Instant::now() + total;
    let read_heads = async {
        let mut heads = std::collections::BTreeMap::new();
        while let Ok(Some(done)) = tokio::time::timeout_at(deadline, reads.join_next()).await {
            if let Ok((name, head)) = done {
                heads.insert(name, head);
            }
        }
        reads.abort_all();
        heads
    };
    let (mut heads, moved) = tokio::join!(read_heads, places_moved(&state, tenancy, &tenants));
    let ready: std::collections::BTreeMap<String, Value> = served
        .into_iter()
        .filter(|n| attenuo_core::TenantId::parse(n).is_ok())
        .map(|name| {
            let head = heads
                .remove(&name)
                .unwrap_or(crate::tenancy::readiness::HeadRead::NotRead);
            let r = crate::tenancy::readiness::of(&state, &name, head).json();
            (name, r)
        })
        .collect();
    Ok(Json(tenants_json(
        tenancy,
        file_key(&state)?,
        &tenants,
        Some(&LookedAt { ready, moved }),
    )))
}

fn changes_json(tenancy: &Tenancy, c: &Changes) -> Value {
    json!({
        "added": c.added,
        "changed": c.changed,
        "disabled": c.disabled,
        "removed": c.removed,
        "unchanged": c.unchanged,
        "refused": c
            .refused
            .iter()
            .map(|r| json!({
                "name": r.name,
                "reason": scrub(tenancy, &r.reason),
                "kept_previous": r.kept_previous,
            }))
            .collect::<Vec<_>>(),
    })
}

/// Each read of `read` that holds keys refused by `crate::cluster_status::kept_refusal`,
/// replaced by that refusal: the tenant gets no keys.
fn not_in_force(
    state: &AppState,
    read: std::collections::BTreeMap<String, crate::tenancy::keys::KeyRead>,
) -> std::collections::BTreeMap<String, crate::tenancy::keys::KeyRead> {
    read.into_iter()
        .map(|(name, (url, keys))| {
            let keys =
                keys.and_then(
                    |k| match crate::cluster_status::kept_refusal(state, &name, &k) {
                        Some(e) => Err(e),
                        None => Ok(k),
                    },
                );
            (name, (url, keys))
        })
        .collect()
}

/// `POST /admin/tenants/reload` (role `admin`): read `[tenancy] directory` again and put in
/// force every tenant that loaded: tenants added, changed, disabled (`enabled = false`) and
/// removed (their directory is gone). A tenant whose files are refused keeps what it had and
/// is named in `refused` with the reason; the others load. The `admin.tenants.reload` record
/// (in the default tenant's chain until plan PR 5 gives the platform its own) is written
/// before the swap, on a leader on Postgres in one transaction with the digests in force
/// (each tenant's, `tenant:<name>`): when it cannot be, nothing changes.
///
/// Answers `200` with what changed, `held` (each enabled tenant whose keys were read and not
/// given to it, or taken away, by name with the code of why), `without_keys` (each other
/// enabled tenant with no keys: its key files or its Vault key could not be used or not read
/// in time), both as the keyring in force says once the reload is done, whoever took the keys,
/// `complete` (whether nothing was refused and every enabled tenant has keys), the tenants now in force as
/// `GET /admin/tenants` shows them, `warnings` (that `[issuer.vault]
/// max_signatures_per_second` is too low for the tenants that sign through it now, which are
/// all served: `Limiter::crowded`), and `audit_id`.
///
/// # Errors
///
/// `503 not_leader` when the node may not change anything now, or not any more once the reload
/// has its lock ([`crate::tenancy::key_reload::may_still_change`]),
/// `500 hardlinks_unprotected` when the host's setting is off or cannot be read, and that is not
/// allowed ([`crate::tenancy::hardlinks`]), `500 tenants_directory_unreadable` when the directory
/// cannot be read at all, or not in time ([`crate::tenancy::reads`]; a tenant whose own files are
/// late is refused, and named),
/// `admin_action_not_audited` when the record cannot be written, and
/// `503 cluster_in_force_unrecorded` when the digests in force cannot: nothing of the reload
/// comes into force. A tenant held on the way, because its import no longer agrees or cannot be
/// read, stays held.
pub(crate) async fn reload_tenants(
    State(state): State<Arc<AppState>>,
    Extension(who): Extension<AdminIdentity>,
) -> Result<Json<Value>, ApiError> {
    let tenancy = Arc::clone(tenancy(&state)?);
    let file_key = file_key(&state)?.clone();
    let reloading = tenancy.reload.whole().await;
    // Before anything is read: a takeover may wait behind this reload.
    crate::tenancy::key_reload::may_still_change(&state)?;
    let ground = tenancy.check_hardlinks().map_err(|why| {
        tracing::error!(why = %why, "tenants reload refused; nothing changed");
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "the host is not known to keep a file from getting a second name in a tenant's \
             directory; nothing changed (the cause and what to do are in the server log)",
        )
        .with_code("hardlinks_unprotected")
    })?;
    if let Some(ground) = ground {
        ground.log();
    }
    let now = state.now();
    // Each tenant's policies are checked with the guard in force: a tenant the guard does not
    // validate against is refused and keeps what it had (ADR-0039 section 5, rule 5). The
    // guard reload and this one hold the tenants reload's lock, so the guard does not change
    // between this check and the swap.
    let guard = state.tenants().guard();
    let scan = tenancy.scan_within(&state, now, guard).await;
    let crate::tenancy::WithinLimits { scan, late } = scan.map_err(|why| {
        tracing::error!(why = %why, "tenants reload: the tenants directory cannot be read");
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "the tenants directory cannot be read; nothing changed (the cause is in the server \
             log)",
        )
        .with_code("tenants_directory_unreadable")
    })?;
    // The name guard (`crate::tenancy::names`), on the leader under this lock: each name
    // found gets its row, and a directory whose name was retired is refused, unless a
    // current confirmation serves it again for the same party. The task owns the lock and
    // hands it back when it ends: it goes on when the request is gone, and no other reload or
    // retire runs meanwhile. An error drops the lock with the task.
    let guarded = Arc::clone(&tenancy);
    let named_by = who.clone();
    let (mut scan, verdict, reloading) = state
        .blocking(move |s| {
            let verdict = crate::tenancy::names::at_reload(s, &guarded, &named_by, &scan, now)?;
            Ok::<_, ApiError>((scan, verdict, reloading))
        })
        .await?;
    crate::tenancy::names::refuse_in_scan(&mut scan, &verdict);
    let old = state.tenants().others();
    // A tenant's operator that has the token of a platform credential refuses the tenant,
    // which keeps what it had (ADR-0039 section 4). An operators reload holds this reload's
    // lock from its check to its swap, so the platform's set does not change meanwhile.
    // So does one that has a token of the identity provider (ADR-0045).
    let platform = state.admin_credentials.snapshot();
    let mut scan = crate::tenancy::compare_tokens(scan, &platform, state.console_scim());
    // A new tenant directory that would leave a default share no place is refused, and is
    // not served; the directories counted before are not changed.
    crate::tenancy::refuse_unfit_dirs(scan.scan_mut(), &old, &tenancy);
    let (mut next, mut changes) = crate::tenancy::merge(&old, scan, now);
    // Whatever refused a tenant, its policies are built again when that is mended. Only a read
    // that was late refuses nothing in the files: none was looked at, so what is known stands,
    // for the bytes it was made from alone.
    let of_a_late_read = |r: &&crate::tenancy::Refused| late.get(&r.name) == Some(&r.reason);
    for r in changes.refused.iter().filter(|r| !of_a_late_read(r)) {
        tenancy.policy_checks.forget(&r.name);
    }
    // A tenant refused for its retired name keeps nothing it had.
    let dropped = crate::tenancy::names::drop_refused(&mut next, &mut changes, &verdict);
    next.names = Arc::new(verdict.names);
    // Every retired name, with a directory or not: none of them holds a tenant to its last
    // keys, also when the retire's commit gave no answer.
    let mut retired = verdict.retired;
    retired.extend(dropped.iter().cloned());
    for r in &changes.refused {
        tracing::warn!(
            tenant = %r.name,
            kept_previous = r.kept_previous,
            reason = %scrub(&tenancy, &r.reason),
            "tenants reload: refused"
        );
    }
    let arguments = json!({
        "changes": changes_json(&tenancy, &changes),
        "digests": next
            .entries
            .iter()
            .filter_map(|(n, e)| {
                let shown = e.spec.as_ref()?.shown(&file_key);
                Some((n.clone(), Value::String(shown.digest())))
            })
            .collect::<serde_json::Map<_, _>>(),
    });
    // The first keys of the tenants added or enabled again (plan PR 7), read now with no lock
    // held, each within its deadline (`key_reload::read_keys`): a slow Vault holds no other
    // change of keys off, and a tenant whose key is late fails closed.
    // A tenant this leader knows the last keys in force of is never given a key made here. One
    // with a kept digest (turned off since, or its keys not read at this node's takeover) is
    // given no keys of another digest either (`tenant_keys_not_in_force`): it keeps no keys,
    // and its chain is not judged under them.
    let seen = state.tenants().keyring();
    let first = crate::tenancy::keys::first_loads(&seen, &next);
    let had = crate::cluster_status::tenants_with_last_keys(&state);
    let read = crate::tenancy::key_reload::read_first_keys(&state, &tenancy, first, &had).await;
    let read = not_in_force(&state, read);
    // A tenant whose chain has no key (one added, enabled again, or with no keys till now) is
    // judged against the rollback reference under the keys read before they go in force.
    // Every step of the tenants' keys from here on is one pass: a store too busy for one of
    // them is not asked three times for each tenant after it.
    let pass = attenuo_audit::KeyPass::default();
    let read = crate::tenancy::key_reload::judge_before_keys(
        &state,
        &pass,
        read,
        crate::tenancy::key_reload::Judge::Keyless,
    )
    .await;
    // A rollback found there: the reload writes nothing.
    if let Some(found) = crate::tenancy::key_reload::rollback_found(&state) {
        return Err(found);
    }
    // A tenant brought in by an import gets keys only once its import records are written
    // (here, on a node that leads and is not taking over) and agree with its import marker.
    // Before the keyring lock: an append may wait on its chain.
    let imports_of = Arc::clone(&tenancy);
    let checking = pass.clone();
    // A tenant that has keys, which this reload leaves as they are, is checked too: one whose
    // import no longer agrees, or cannot be read, is held. The task owns the lock, as the name
    // guard's: it writes in the tenants' chains, and a retire's record is a chain's last one.
    let (read, imports, reloading) = state
        .blocking(move |s| {
            #[cfg(test)]
            crate::tenancy::names::hooks::step(
                &**s.unscoped_audit(),
                crate::tenancy::names::hooks::IMPORTS,
            );
            let _pass = checking.enter();
            s.leadership.may_change()?;
            let audit = &**s.unscoped_audit();
            let imports = crate::tenancy::imports::Imports::read(audit, imports_of.import_pins())?;
            let unwritten = crate::tenancy::imports::unwritten_of(s, &imports_of, now);
            let refused = imports.check_keyring(audit, &s.tenants().keyring(), unwritten);
            // Held at once, before anything of this reload is recorded or in force: a reload
            // refused from here on (its record cannot be written), or whose request is gone,
            // leaves them held.
            let held = {
                let _keyring = s.tenants().lock_keyring();
                crate::tenancy::hold_refused(s, refused)
            };
            if !held.is_empty() {
                crate::tenancy::forget_unserved(s);
            }
            let before = s.tenants().keyring();
            let read = imports.check_reads(audit, &before, read, unwritten);
            Ok::<_, ApiError>((read, imports, reloading))
        })
        .await?;
    // The record and the swap: one task on the blocking pool that owns the reload lock, as
    // the other reloads. On a leader on Postgres the digests in force, with each tenant's new
    // digest, commit with the record.
    // The grants of a platform admin's access end for each tenant loaded with other files,
    // disabled or removed: a grant was made for the tenant as it was.
    let ended: Vec<String> = changes
        .changed
        .iter()
        .chain(&changes.disabled)
        .chain(&changes.removed)
        .chain(&dropped)
        .cloned()
        .collect();
    let keys_of = Arc::clone(&tenancy);
    let key_of_files = file_key.clone();
    #[cfg(test)]
    let hook = tenancy
        .before_keyring_lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let (audit_id, held, without_keys, mut warnings) = state
        .blocking(move |s| {
            let _reloading = reloading;
            let _pass = pass.enter();
            #[cfg(test)]
            if let Some(h) = hook {
                h(RELOAD_TOOL);
            }
            s.leadership.may_change()?;
            // The tenants' keys (plan PR 7), under the keyring lock from the check of the new
            // keys to the swap: a tenant with keys keeps them (only its own keys reload changes
            // them), a tenant enabled with no keys gets the first ones read above, a tenant
            // held since those reads began, here or by any other path, stays as it is, a tenant
            // disabled or removed has none. The keyring lock comes before the lock of the
            // digests in force that the record takes (the lock order of
            // `TenantRegistry::lock_keyring`); the record is the default chain's, as the
            // platform's keys reload's. The only wait for tenants' chains under it is the one for
            // the last checkpoints below, for one signing budget in all.
            let _keyring = s.tenants().lock_keyring();
            let before = s.tenants().keyring();
            let keyring = keys_of.keyring_for(
                &crate::tenancy::key_reload::platform_kids(s),
                &s.metrics,
                &seen,
                &before,
                &next,
                read,
            );
            // On a leader on Postgres: the last keys of the tenants this reload turns off, in
            // the same record, so that a later enable with other keys is refused in every term.
            let mut off = std::collections::BTreeMap::new();
            let (in_force, audit_id) = crate::cluster_status::record_reload_with(
                s,
                "tenants",
                |d| {
                    off = crate::cluster_status::turned_off(s, &next, &retired);
                    d.set_tenants(&next, Some(&key_of_files));
                    d.set_tenant_keys(keys_of.key_source(), &next, &keyring);
                    // A tenant's keys reload recorded ahead of its swap stays named, unless
                    // this reload ends it: its tenant is off in `next`, or has another entry
                    // in `keyring`.
                    crate::cluster_status::settle_keys(s, &next, &keyring, d);
                    d.keep(&off);
                    for name in &retired {
                        d.drop_tenant(name);
                    }
                },
                None,
                None,
                crate::cluster_status::ReloadRecord {
                    actor: who,
                    tool: RELOAD_TOOL,
                    arguments,
                    now,
                    taken: None,
                    chain: crate::routes::RecordChain::Platform,
                },
            )?;
            // Before the swap: from here on every record of the digests in force names them.
            crate::cluster_status::keep_last_keys(s, off);
            for name in &retired {
                crate::cluster_status::forget_kept(s, name);
            }
            // The last checkpoints of the tenants this reload takes out: the store's calls under
            // this lock may take longer already, and the signer needs none of the locks held. A
            // takeover asks for none: the keys it finds in memory were not judged in its term.
            let gone = if crate::cluster_status::in_takeover() {
                Vec::new()
            } else {
                crate::tenancy::last_checkpoints::taken_out(&before, &keyring)
            };
            let mut warnings = Vec::new();
            let put = crate::tenancy::put_keyring_in_force(
                s,
                &before,
                keyring,
                |c| {
                    s.tenants().replace_others(c, next);
                    for name in &ended {
                        s.admin_access.forget_tenant(name);
                    }
                },
                || warnings = crate::tenancy::last_checkpoints::sign(s, &gone, now),
            );
            if put.is_err() {
                // The tenants of the reload may be in force, with those that were to get keys
                // held.
                crate::cluster_status::prune_kept(s);
                crate::tenancy::forget_unserved(s);
            }
            put?;
            let keyring = s.tenants().keyring();
            imports.note_others(&**s.unscoped_audit(), &keyring, &keys_of.import_faults);
            // A tenant given keys keeps no last digest: its keys are the ones in force.
            crate::cluster_status::prune_kept(s);
            crate::tenancy::forget_unserved(s);
            if let Some(w) = in_force {
                w.done();
            }
            let (mut held, mut without_keys) = (Vec::new(), Vec::new());
            for (name, entry) in keyring.iter() {
                let Err(why) = entry.keys() else { continue };
                let named = json!({"name": name, "code": why.code()});
                if why.holds() {
                    held.push(named);
                } else {
                    without_keys.push(named);
                }
            }
            Ok::<_, ApiError>((audit_id, held, without_keys, warnings))
        })
        .await?;
    let tenants = state.tenants().others();
    tracing::info!(
        added = ?changes.added,
        changed = ?changes.changed,
        disabled = ?changes.disabled,
        removed = ?changes.removed,
        refused = changes.refused.len(),
        held = held.len(),
        without_keys = without_keys.len(),
        "tenants reloaded"
    );
    let mut body = tenants_json(&tenancy, &file_key, &tenants, None);
    warnings.extend(state.signature_limiter.crowded().map(|c| c.to_string()));
    body["warnings"] = json!(warnings);
    // An enabled tenant with no keys serves nothing, whatever the reload changed: the reload is
    // not complete.
    body["complete"] = json!(changes.complete() && held.is_empty() && without_keys.is_empty());
    body["held"] = json!(held);
    body["without_keys"] = json!(without_keys);
    body["changes"] = changes_json(&tenancy, &changes);
    body["audit_id"] = json!(audit_id);
    Ok(Json(body))
}

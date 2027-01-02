//! A tenant's policy reload (ADR-0039 section 5; plan PR 9): the function behind
//! `POST /t/{tenant}/admin/policies/reload`, one of the tenant's admin routes (plan PR 10,
//! `crate::tenancy::admin_routes`), mounted only with tenancy on. A platform admin reaches it
//! only with a live grant of `POST /admin/tenants/{tenant}/access`, as any tenant route.
//!
//! **What it reads, and from which bytes.** A tenant's state is built only from the bytes a
//! load checked and whose digest is recorded in its spec (plan PR 8, "From the bytes the reload
//! checked"). A policy reload keeps that rule: it puts a new spec in force, never an engine
//! built from a file read on the side. It reads every file of the tenant again through the path
//! rule; every file but the policy file must be the one the spec in force recorded
//! (`409 tenant_files_changed` otherwise: a tenants reload puts such changes in force). Then it
//! loads the tenant as a tenants reload does
//! ([`crate::tenancy::Tenancy::read_for_tenant_route`]: from the `tenant.toml` it compared,
//! read once, and with a URL the egress rule refuses answered without its reason): the
//! policy file within the tenant's `max_policy_bytes` before it is parsed, no `platform:` id
//! in its set, the platform guard in force validated against its schema, and every section
//! checked, from the bytes it digests. The engine of the answer is built again from exactly
//! those bytes ([`crate::tenancy::spec::read_checked`]). Its record names the new SHA-256 of
//! the policy file and the new digest of the tenant's files.
//!
//! **What it changes.** Only the tenant's entry in the registry: its spec, with the new digest.
//! The next request of the tenant builds its state again from that spec (its holds kept, as for
//! any rebuild: `TenantRegistry::quarantine_of`), with the guard in force; the state built from
//! the old spec is let go at the swap ([`crate::tenancy::drop_out_of_force`]). No other tenant's
//! entry, state or decisions change, nor the default tenant's. A reload that is refused changes
//! nothing and keeps the old spec, and so the old engine.
//!
//! **Its log.** The tenant's admin may send it as often as `[limits] tenant_reloads_per_minute`
//! allows, and the log is the platform's. So the load and the build of the engine log nothing
//! of what they build, and the warnings of the policies, the `[[idps]]`, the `[[upstreams]]` and
//! the `[[token_brokers]]` are logged once, with the tenant's name, when the reload has put
//! another policy file in force ([`log_put_in_force`]). A reload that changes nothing or is
//! refused logs none of them: what is left for it is the line of a URL that the egress rule
//! refuses and the line of files that were not read in time, each of which has a bound of its
//! own. The answer has the policy warnings each time.
//!
//! **Its size.** The policy file is bounded by the tenant's `max_policy_bytes` before any file
//! is read whole: found by the path rule, opened once without following a link at any
//! component and without blocking, checked to be the file at the resolved path (else `409
//! tenant_files_changed`), its size checked first, and a read that stops one byte past the bound (`422
//! policy_too_large`). A file that grows past it before the load reads it is
//! refused for its size too, not as invalid; one that grows, is replaced or goes while the load
//! reads it is told as changed (`409 tenant_files_changed`), whatever its size is then. Every file of a tenant is also capped at 16 MiB by
//! the path rule (`crate::tenancy::paths::MAX_FILE_BYTES`), whatever `max_policy_bytes` says.
//!
//! **Order and locks.** It holds the tenants reload's lock from its first read to its swap,
//! shared with the policy reloads of other tenants, a lock of its own tenant and one of the places
//! for the policy reloads under way ([`crate::tenancy::reload_lock`]). So a tenants reload, a
//! guard reload or another policy reload of this tenant never crosses it, and it waits for other
//! tenants' policy reloads only while those have every place. The check of the policies keeps the
//! place until it ends, also when the request is gone. A tenant that lost its keys while the
//! reload waited for the lock, or before its record, is answered `404 tenant_unknown`: nothing
//! goes in its chain and its policies stay. A node that no longer serves the request's term
//! answers `503 not_leader` before anything is written.
//! Every read has a limit, and all of one reload's have one together
//! ([`crate::tenancy::reads`]), so files that do not answer keep the lock from a tenants reload
//! for that long at most, however many tenants have such files; the reload answers
//! `503 tenant_files_not_read` then. The `allow` record goes in the tenant's own chain before
//! the swap; when it cannot be written, nothing changes (`admin_action_not_audited`). On a
//! leader on Postgres the digests in force are recorded again after the swap
//! ([`crate::cluster_status::record_in_force_now`]).
//!
//! **Why not one transaction with the digests in force.** The other reloads write their record
//! and the digests in force in one transaction
//! ([`crate::cluster_status::record_reload_with`]). That cannot hold this record: it goes in
//! the tenant's own chain, and the cluster's change unit reaches the cluster's rows and the
//! default chain only (`attenuo_audit::ClusterChange`, whose unit names no tenant). Writing
//! both in one transaction would need the audit crate to chain a tenant's records in the
//! cluster's unit, which this change does not make. So the record is written first, the swap
//! made, and the digests in force recorded after it; a failure of that last write is logged,
//! and the digests in force then name the tenant's old files, so a standby with the new files
//! is refused at a takeover until an operator accepts them (fail closed). A node that loses
//! its term between the record and the swap keeps the record and swaps nothing (the swap is
//! refused), as for every reload.

use std::path::Path;
use std::sync::Arc;

use attenuo_core::{Decision, TenantId};
use axum::extract::State;
use axum::http::StatusCode;
use axum::{Extension, Json};
use serde_json::{json, Value};

use crate::error::ApiError;
use crate::limits::TenantReload;
use crate::operators::AdminIdentity;
use crate::state::{AppState, PolicyBounds};
use crate::tenancy::digests::FileDigest;
use crate::tenancy::reads::{OneAfterAnother, TENANT_READ_LIMIT};
use crate::tenancy::spec::RouteLoadError;
use crate::tenancy::{Tenancy, TenantEntry};

/// The audit record's tool, as the default tenant's policy reload.
pub(crate) const TOOL: &str = "admin.policies.reload";

/// What the answer says is unchanged after a refusal.
const UNCHANGED: &str = "the tenant's policies in force are unchanged";

/// Why a reload whose files changed while it ran is refused.
const CHANGED: &str = "the tenant's files changed during the reload (send the reload again when \
                       only the policy file did)";

/// What [`size_of`] found of a tenant's policy file.
pub(crate) enum Sized {
    /// Within the bound, or not readable this way (the load then refuses it).
    Within,
    /// Above the bound: its size, or at least one byte over it when it grew.
    Above(u64),
    /// The file opened is not the file at the resolved path (none, or one of another device or
    /// inode): it was replaced or removed while it was opened or measured.
    Changed,
}

/// How large the tenant's policy file `rel` is against `max`: read by the path rule (inside
/// the tenant's directory once links are resolved, a regular file, no link at any component of
/// that place, opened without blocking), through one handle whose device and inode must be
/// those of the file at the resolved path, at most one byte past `max`. Nothing of the file is
/// kept: the load reads it again through the path rule.
pub(crate) fn size_of(directory: &Path, id: &TenantId, rel: &str, max: u64) -> Sized {
    use crate::tenancy::paths::{its_own, NotOwn};
    use std::io::Read as _;
    let Ok(mut dir) = crate::tenancy::paths::TenantDir::open(directory, id.clone()) else {
        return Sized::Within;
    };
    let Ok(canonical) = dir.file("policies_path", Path::new(rel)) else {
        return Sized::Within;
    };
    let Ok((mut file, held, name)) = dir.open_named(&canonical) else {
        return Sized::Within;
    };
    let not_own = |file: &std::fs::File| match its_own(&held, name, file) {
        Ok(()) => None,
        Err(NotOwn::Replaced) => Some(Sized::Changed),
        // The load refuses it.
        Err(NotOwn::MoreNames | NotOwn::NoFile | NotOwn::Unreadable(_)) => Some(Sized::Within),
    };
    if let Some(why) = not_own(&file) {
        return why;
    }
    let Ok(meta) = file.metadata() else {
        return Sized::Within;
    };
    let size = if meta.len() > max {
        Sized::Above(meta.len())
    } else {
        let mut bounded = (&mut file).take(max.saturating_add(1));
        match std::io::copy(&mut bounded, &mut std::io::sink()) {
            Ok(read) if read > max => Sized::Above(read),
            _ => Sized::Within,
        }
    };
    not_own(&file).unwrap_or(size)
}

/// Reload the policies of the tenant `tenant` (not the default, whose reload is
/// `POST /admin/policies/reload`) as `who` (see the module docs). Answers `tenant`,
/// `policy_ids`, `warnings`, `path` (as its `tenant.toml` writes it), `sha256` (of the
/// policy file), `digest` (of the tenant's files), `changed` (whether the policy file differs
/// from the one in force) and `audit_id`.
///
/// # Errors
///
/// `409 reload_unavailable` with tenancy off or when the tenant has no `[policy]
/// policies_path`; `404 tenant_unknown` for a name that is not an enabled tenant here (the
/// default included); `409 tenant_files_changed` when a file of the tenant other than its
/// policy file changed since its last load, or a file, the policy file as well, changed while
/// it was read; `422 policy_too_large` when the policy file is larger than its
/// `max_policy_bytes`; `422 policy_invalid` when the tenant does not load with
/// it (it does not parse or validate, holds a `platform:` id, the guard in force does not
/// validate against its schema, or another check of its files refuses it); the refusals of
/// every reload (`503 not_leader`, `admin_action_not_audited`); `503 tenant_files_not_read` with
/// `Retry-After` when the tenant's files are not read in time ([`crate::tenancy::reads`]). Each
/// changes nothing; the `409 tenant_files_changed`, the 422s and `tenant_files_not_read` are
/// recorded as a `deny` in the tenant's chain.
pub(crate) async fn reload_tenant_policies(
    state: &Arc<AppState>,
    tenant: &str,
    who: AdminIdentity,
) -> Result<Value, ApiError> {
    /// Forgets what is known of the tenant's policies unless the reload answered that it put
    /// them in force: also when its client went away before the answer, or a read was late. A
    /// load that still runs then forgets them itself when it refuses the tenant
    /// ([`reload_policies`]). When it passes, they are known again: the policies did build.
    struct Unless<'a> {
        in_force: bool,
        state: &'a AppState,
        tenant: &'a str,
    }
    impl Drop for Unless<'_> {
        fn drop(&mut self) {
            if let (false, Some(t)) = (self.in_force, self.state.tenancy()) {
                t.policy_checks.forget(self.tenant);
            }
        }
    }
    let mut forget = Unless {
        in_force: false,
        state,
        tenant,
    };
    let answer = reload_policies(state, tenant, who).await;
    forget.in_force = answer.is_ok();
    answer
}

/// [`reload_tenant_policies`], which forgets what a reload checked that did not end well.
async fn reload_policies(
    state: &Arc<AppState>,
    tenant: &str,
    who: AdminIdentity,
) -> Result<Value, ApiError> {
    let tenancy = state.tenancy().cloned().ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "reload_unavailable",
            "tenancy is off: no tenant other than the default has policies to reload",
        )
    })?;
    let file_key = crate::tenancy::admin::file_key(state)?.clone();
    let unknown = || {
        ApiError::new(
            StatusCode::NOT_FOUND,
            "tenant_unknown",
            "no such tenant has policies here",
        )
    };
    let id = TenantId::parse(tenant).map_err(|_| unknown())?;
    if id.is_default() {
        return Err(unknown());
    }
    // From the first read to the swap: no tenants reload, guard reload or other policy reload of
    // this tenant crosses it. Those of other tenants run meanwhile, a few at a time.
    let reloading = tenancy.reload.of_tenant(&id).await;
    // A takeover takes this lock for its own reloads, behind those that wait for it already:
    // the ones of the term before leave here, and do not each read files first.
    crate::tenancy::key_reload::may_still_change(state)?;
    let now = state.now();
    let entry: TenantEntry = state
        .tenants()
        .others()
        .entries
        .get(id.as_str())
        .cloned()
        .filter(TenantEntry::enabled)
        .ok_or_else(unknown)?;
    let old = entry.spec.clone().ok_or_else(unknown)?;
    // What held the lock before this one may have taken the tenant's keys away (a tenants
    // reload that holds it): the route was open when the request came in, not any more.
    if state.tenants().routable(&id).is_none() {
        return Err(held(tenant));
    }
    let policy_path = old.file.policy.policies_path.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "reload_unavailable",
            format!("tenant `{tenant}` has no [policy] policies_path; there is nothing to reload"),
        )
    })?;
    let rel = old.name_of(&policy_path).ok_or_else(unknown)?.to_owned();
    let max = old.caps.max_policy_bytes;
    let too_large = |len: u64| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "policy_too_large",
            format!(
                "tenant `{tenant}`: the policy file `{rel}` is {len} bytes, above \
                 max_policy_bytes ({max}); {UNCHANGED}"
            ),
        )
    };
    // All the reads of this reload share one limit.
    let mut reads = OneAfterAnother::start(state);
    // The bound first, before any file is read whole (`size_of`).
    let (t, i, r) = (Arc::clone(&tenancy), id.clone(), rel.clone());
    let sized = read_in_time(state, &mut reads, &id, move || {
        size_of(t.directory(), &i, &r, max)
    })
    .await;
    let sized = match sized {
        Ok(sized) => sized,
        Err(late) => return Err(refused(state, &id, who, json!({ "path": rel }), late, now).await),
    };
    let swapped = "the policy file changed while it was read";
    match sized {
        Sized::Within => {}
        Sized::Above(len) => {
            let args = json!({ "path": rel });
            return Err(refused(state, &id, who, args, too_large(len), now).await);
        }
        Sized::Changed => {
            let refusal = files_changed(&tenancy, tenant, swapped);
            return Err(refused(state, &id, who, json!({ "path": rel }), refusal, now).await);
        }
    }

    // Every file as it is now, by the path rule: all but the policy file must be the ones the
    // spec in force recorded.
    let (t, i) = (Arc::clone(&tenancy), id.clone());
    let on_disk = read_in_time(state, &mut reads, &id, move || {
        crate::tenancy::spec::file_digests(t.directory(), &i)
    })
    .await;
    let on_disk = match on_disk {
        Err(late) => return Err(refused(state, &id, who, json!({ "path": rel }), late, now).await),
        Ok(Ok(files)) => files,
        Ok(Err(why)) => {
            let refusal = files_changed(&tenancy, tenant, &why);
            return Err(refused(state, &id, who, json!({ "path": rel }), refusal, now).await);
        }
    };
    if !on_disk.same_but(&old.files, &rel) {
        let refusal = files_changed(
            &tenancy,
            tenant,
            "a file other than the policy file changed since the tenant was last loaded",
        );
        return Err(refused(state, &id, who, json!({ "path": rel }), refusal, now).await);
    }
    let policy_file = on_disk.get(&rel).cloned();
    // A policy file holds no secret (a load refuses one that another key names as a secret's).
    let new_sha = policy_file.as_ref().and_then(FileDigest::shown_sha256);

    // Load the tenant as a tenants reload does, with the guard in force, and build the engine
    // again from exactly the bytes that load digested. Its `tenant.toml` must be the one just
    // compared with the spec in force (`read_for_tenant_route`): the load reads it once and
    // checks those bytes, so a file swapped in between is never loaded, and a URL the egress
    // rule refuses is answered without its reason.
    let tenant_file_sha256 = old
        .files
        .get(crate::tenancy::spec::TENANT_FILE)
        .map(|f| f.sha256.clone())
        .ok_or_else(unknown)?;
    let guard = state.tenants().guard();
    let reading_guard = guard.clone();
    let (t, i) = (Arc::clone(&tenancy), id.clone());
    let read = read_in_time(state, &mut reads, &id, move || {
        #[cfg(test)]
        {
            let hook = t
                .before_policy_load
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if let Some(h) = hook {
                h(i.as_str());
            }
        }
        t.read_for_tenant_route(&i, now, reading_guard, &tenant_file_sha256)
            .map_err(|e| match e {
                RouteLoadError::FilesChanged => None,
                RouteLoadError::Refused(why) => Some(why),
            })
    })
    .await;
    let read = match read {
        Ok(read) => read,
        Err(late) => return Err(refused(state, &id, who, json!({ "path": rel }), late, now).await),
    };
    // From the bytes that read gave, with no time limit: the time a policy set takes to validate
    // is no file's, and `[tenancy] max_policy_checks` bounds its work.
    let (t, i) = (Arc::clone(&tenancy), id.clone());
    let place = reloading.place();
    let loaded = crate::tenancy::reads::run_check(state, id.as_str().to_owned(), move || {
        // Until the check ends, also when nobody waits for it any more.
        let _place = place;
        let load = || {
            let loaded = read?
                .check(&t.load_context(now, guard.clone()))
                .map_err(Some)?;
            let spec = loaded.spec;
            let (engine, config) = crate::tenancy::files::with_checked(loaded.files, || {
                let c = crate::tenancy::runtime::tenant_config(t.platform(), &spec)?;
                let bounds = PolicyBounds::of_caps(&spec.caps, guard);
                let inputs = crate::state::PolicyInputs::read(&c, i.as_str(), &bounds)?;
                inputs.build().map(|(engine, _)| (engine, c))
            })
            .map_err(|e| {
                let why = crate::tenancy::bounds::short(format!("{e:#}"), t.directory());
                Some(format!("tenant `{i}`: {why}"))
            })?;
            Ok::<_, Option<String>>((spec, engine, config))
        };
        // Here, where the load ends: it goes on when nobody waits for the answer any more.
        load().inspect_err(|_| t.policy_checks.forget(i.as_str()))
    })
    .await;
    let (spec, engine, config) = match loaded {
        Ok(ok) => ok,
        // `tenant.toml` is not the one compared above, or a file changed while it was read: say
        // only that.
        Err(None) => {
            let refusal = files_changed(&tenancy, tenant, CHANGED);
            return Err(refused(state, &id, who, json!({ "path": rel }), refusal, now).await);
        }
        Err(Some(why)) => {
            // No reason before the files are known to be the ones compared above: a reason
            // read from files swapped in meanwhile is the answer to a question the reload did
            // not ask.
            let (t, i) = (Arc::clone(&tenancy), id.clone());
            let now_on_disk = read_in_time(state, &mut reads, &id, move || {
                crate::tenancy::spec::file_digests(t.directory(), &i)
            })
            .await;
            let now_on_disk = match now_on_disk {
                Ok(read) => read,
                Err(late) => {
                    return Err(refused(state, &id, who, json!({ "path": rel }), late, now).await)
                }
            };
            if now_on_disk.map_or(true, |files| !files.same_but(&old.files, &rel)) {
                let refusal = files_changed(&tenancy, tenant, CHANGED);
                return Err(refused(state, &id, who, json!({ "path": rel }), refusal, now).await);
            }
            // A file that grew past the bound since the check above is refused for its size,
            // not as invalid: the same bounded read says which.
            let (t, i, r) = (Arc::clone(&tenancy), id.clone(), rel.clone());
            let sized = read_in_time(state, &mut reads, &id, move || {
                size_of(t.directory(), &i, &r, max)
            })
            .await;
            let refusal = match sized {
                Err(late) => late,
                Ok(Sized::Above(len)) => too_large(len),
                Ok(Sized::Changed) => files_changed(&tenancy, tenant, swapped),
                Ok(Sized::Within) => ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "policy_invalid",
                    format!(
                        "{}; {UNCHANGED}",
                        crate::tenancy::admin::scrub(&tenancy, &why)
                    ),
                ),
            };
            let args = json!({ "path": rel, "sha256": new_sha });
            return Err(refused(state, &id, who, args, refusal, now).await);
        }
    };
    // The files must still be the ones checked above: a file changed while the tenant loaded
    // is a change of another file, or a policy file other than the one this reload names.
    if !spec.files.same_but(&old.files, &rel) || spec.files.get(&rel) != policy_file.as_ref() {
        let refusal = files_changed(&tenancy, tenant, CHANGED);
        return Err(refused(state, &id, who, json!({ "path": rel }), refusal, now).await);
    }
    let changed = spec.files != old.files;
    let digest = spec.shown(&file_key).digest();
    let previous_digest = old.shown(&file_key).digest();
    let policy_ids = engine.policy_ids();
    let warnings = engine.validation_warnings().to_vec();
    let args = json!({
        "tenant": tenant,
        "path": rel,
        "sha256": new_sha,
        "digest": digest,
        "previous_digest": previous_digest,
        "changed": changed,
        "policy_ids": policy_ids,
    });
    let name = tenant.to_owned();
    let record_tenant = id.clone();
    let sha = new_sha.clone();
    let audit_id = state
        .blocking(move |s| {
            let _reloading = reloading;
            // A node that lost its term writes nothing and changes nothing.
            s.leadership.may_change()?;
            // Asked again right before the record: the tenant's own keys reload, which does
            // not take the reload lock, may hold the tenant too.
            if s.tenants().routable(&record_tenant).is_none() {
                return Err(held(&name));
            }
            // The `allow` in the tenant's own chain, before the swap: applied only with it.
            let record = crate::routes::admin_record(
                &who,
                TOOL,
                Decision::Allow,
                crate::routes::REASON_ADMIN_ACTION,
                Vec::new(),
                args,
                now,
            );
            let audit_id = record.id;
            attenuo_audit::AuditSink::append(s.stores_of(record_tenant).audit.as_ref(), record)
                .map_err(|e| crate::routes::not_audited(TOOL, &ApiError::from(e)))?;
            if changed {
                // Only this tenant's entry changes; every other entry is the same allocation,
                // so no other tenant's built state is dropped. The tenants are read here, in the
                // step that puts them back: another tenant's policy reload may have changed its
                // own entry since this one began.
                s.leadership.change_memory(|c| {
                    let mut next = (*s.tenants().others()).clone();
                    #[cfg(test)]
                    {
                        let hook = tenancy
                            .before_policy_swap
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .clone();
                        if let Some(h) = hook {
                            h(&name);
                        }
                    }
                    next.entries.insert(
                        name.clone(),
                        TenantEntry {
                            spec: Some(Arc::new(spec)),
                            loaded_at: Some(now),
                            last_error: None,
                            retire_unknown: None,
                        },
                    );
                    // A platform admin's grant of access stays: the tenant's operators would
                    // otherwise end the platform's access at will with a reload of their own.
                    s.tenants().replace_others(c, next);
                })?;
                // The state built from the spec this replaces goes now, not at the tenant's next
                // request. This look reads no file and has the registry's locks of the built
                // states and the builds for a moment each, so no other tenant holds it up. It
                // comes before the record below, which waits for the store.
                crate::tenancy::drop_out_of_force(s);
                // No `forget_unserved`: the tenant's other files are the ones in force, and the
                // policy file is none of them (`spec::check_paths` refuses a tenant that names
                // it twice). So its caps, its keys, its users' token settings and its notifiers
                // and sinks are the same, and that call may read the files of other tenants
                // under a lock. Where the same files are at another place by now, the next build
                // takes the token settings that name it, and a notifier or a sink runs on until
                // the next tenants reload.
                crate::cluster_status::record_in_force_now(s);
                // Here, where it came in force: also when the client has gone away.
                log_put_in_force(&name, &config, &engine, sha.as_deref());
            }
            Ok::<_, ApiError>(audit_id)
        })
        .await?;
    tracing::info!(tenant = %tenant, policies = ?policy_ids, changed, "tenant policies reloaded");
    Ok(json!({
        "tenant": tenant,
        "policy_ids": policy_ids,
        "warnings": warnings,
        "path": rel,
        "sha256": new_sha,
        "digest": digest,
        "changed": changed,
        "audit_id": audit_id,
    }))
}

/// Log what the quiet load of this reload did not: the warnings of what it built from
/// `config`, the platform's config with the sections of `tenant` in place, and `engine`, whose
/// policy file has the SHA-256 `sha256`. The warnings of the client entries and of the console
/// roles are not among them: a policy reload changes neither, and a start and a tenants reload
/// log them.
fn log_put_in_force(
    tenant: &str,
    config: &crate::config::Config,
    engine: &attenuo_policy::PolicyEngine,
    sha256: Option<&str>,
) {
    crate::state::log_policies(tenant, &config.policy, engine, sha256);
    if config
        .approvals
        .client_id_missing(engine.asks_for_approval())
    {
        tracing::warn!(tenant = %tenant, "{}", crate::config::UNSET_APPROVAL_CLIENT_ID);
    }
    crate::idp::log_warnings(tenant, &config.idps);
    config.log_upstream_warnings(tenant);
    config.log_unused_brokers(Some(tenant));
    config.log_provider_warnings(Some(tenant));
}

/// Run `read`, the next of `reads`, a read of the files of the tenant `id`, on the blocking pool
/// within its limit and the one of them all ([`crate::tenancy::reads`]): the reload shares the
/// tenants reload's lock, which every reload of all the tenants waits for.
///
/// # Errors
///
/// `503 tenant_files_not_read` when it is late, with `Retry-After`: the time one read may take.
async fn read_in_time<T: Send + 'static>(
    state: &Arc<AppState>,
    reads: &mut OneAfterAnother,
    id: &TenantId,
    read: impl FnOnce() -> T + Send + 'static,
) -> Result<T, ApiError> {
    let what = crate::reload_reads::of_tenant(id.as_str());
    let read = reads.one(state, &what, move |_| read()).await;
    read.map_err(|late| {
        tracing::warn!(
            tenant = %id,
            reason = %late,
            "a tenant's policy reload did not get its files in time: what is in force stays"
        );
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            format!("tenant `{id}`: its files were not read: {late}; {UNCHANGED}"),
        )
        .with_description("tenant_files_not_read")
        .with_retry_after(TENANT_READ_LIMIT.as_secs())
    })
}

/// `404 tenant_unknown` for a tenant that has no keys now (held, disabled or removed), the
/// answer its routes give then: nothing goes in its chain.
fn held(tenant: &str) -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "tenant_unknown",
        format!("tenant `{tenant}` is not served now: it has no keys here; {UNCHANGED}"),
    )
}

fn files_changed(tenancy: &Tenancy, tenant: &str, why: &str) -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "tenant_files_changed",
        format!(
            "tenant `{tenant}`: {}; a policy reload puts a new policy file in force only, and a \
             tenants reload (POST /admin/tenants/reload) checks the other files; {UNCHANGED}",
            crate::tenancy::admin::scrub(tenancy, why)
        ),
    )
}

/// Record a refused reload as a `deny` in the tenant's chain, whose reason is the refusal's
/// code, and hand the refusal back; in the platform's records for a tenant that lost its keys
/// meanwhile, whose chain takes none
/// ([`crate::tenancy::key_reload::chain_takes_no_record`]). A failure to record is logged.
async fn refused(
    state: &Arc<AppState>,
    id: &TenantId,
    who: AdminIdentity,
    mut args: Value,
    refusal: ApiError,
    now: time::OffsetDateTime,
) -> ApiError {
    args["tenant"] = json!(id.as_str());
    let reason = refusal.stable_code().to_string();
    let tenant = id.clone();
    let _ = state
        .blocking(move |s| {
            let (deny, leases) = (Decision::Deny, Vec::new());
            if crate::tenancy::key_reload::chain_takes_no_record(s, tenant.as_str()) {
                return crate::routes::audit_platform(
                    s, &who, TOOL, deny, &reason, leases, args, now,
                )
                .map(drop)
                .map_err(|e| e.detail);
            }
            let record = crate::routes::admin_record(&who, TOOL, deny, &reason, leases, args, now);
            attenuo_audit::AuditSink::append(s.stores_of(tenant).audit.as_ref(), record)
                .map(drop)
                .map_err(|e| e.to_string())
        })
        .await
        .inspect_err(|e| tracing::error!(error = %e, "refused tenant policy reload not audited"));
    refusal
}

/// `POST /t/{tenant}/admin/policies/reload` (role `admin`, a tenant route, mounted only with
/// tenancy on; ADR-0039 sections 4 and 5): [`reload_tenant_policies`] for the tenant of the
/// request's context, which the dispatch of the tenant routes resolved from the path. The
/// credential's scope was checked for that tenant before this runs: the tenant's own admins,
/// or a platform admin with a live grant of `POST /admin/tenants/{tenant}/access`. It counts
/// against `[limits] tenant_reloads_per_minute` before the reload waits for its lock: the
/// admin API and the console both mount this handler.
///
/// # Errors
///
/// As [`crate::limits::Limits::admit_reload`] (not recorded) and [`reload_tenant_policies`].
pub(crate) async fn reload_own_policies(
    State(state): State<Arc<AppState>>,
    tenant: crate::tenant::TenantCtx,
    Extension(who): Extension<AdminIdentity>,
) -> Result<Json<Value>, ApiError> {
    let (reload, now) = (TenantReload::Policies, std::time::Instant::now());
    state.limits.admit_reload(tenant.id(), reload, now)?;
    reload_tenant_policies(&state, tenant.name(), who)
        .await
        .map(Json)
}

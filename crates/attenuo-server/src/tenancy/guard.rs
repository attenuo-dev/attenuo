//! The platform guard on the server (ADR-0039 section 5; plan PR 9): `[tenancy] guard_policies`,
//! one Cedar file of `forbid` policies the platform owns, applied to every tenant, the default
//! included, whenever it is configured.
//!
//! **Where it lives.** The guard in force is in the tenant registry
//! ([`crate::tenant::TenantRegistry::guard`]). Every engine a tenant decides with is built with
//! it ([`crate::state::build_engine_for`] with [`crate::state::PolicyBounds`]), which validates
//! it against that tenant's schema and holds it apart from the tenant's set
//! ([`attenuo_policy::Guard`]). So every decision made with a tenant's engine goes through the
//! guard: an AuthZEN evaluation, evaluations and action search, a decision on a granted
//! approval, the admin dry run, and the list screen of the default tenant's MCP proxy. The
//! routes of a tenant other than the default are those its built state serves
//! (`crate::tenancy::routes`), its MCP proxy and gateway check among them
//! (`crate::tenancy::proxy`). Token issuance evaluates no Cedar.
//!
//! **The default tenant.** The ADR applies the guard to every tenant, and the default tenant is
//! one; without `[tenancy]`, or without `guard_policies`, there is no guard and nothing changes.
//! The platform owns both the default tenant's config and the guard, so a guard that does not
//! validate against the default tenant's schema is refused whole: at start (the server does not
//! start) and at a reload (`422 guard_invalid`, the guard in force stays).
//!
//! **Another tenant it does not validate against.** That tenant alone stops: its state is not
//! built with the guard, so its routes answer `404 tenant_unknown` (the fixed answer of every
//! tenant whose state cannot be built, which names nothing, before any credential is read),
//! the failure is logged and counted, and the guard reload names it in `stopped`. The other
//! tenants and the default go on with the new guard. The tenant serves again once its files or
//! the guard are changed so that they fit, through a tenants reload or a guard reload. A tenants
//! reload checks each tenant's policies with the guard in force, so a tenant whose new files
//! the guard does not validate against is refused there and keeps what it had.
//!
//! **The file.** Read through one open handle, within `[tenancy] max_policy_bytes`, and only
//! when the file that handle opened is outside the tenants directory (its path canonicalized at
//! each read, so a symbolic link made later into the tenants directory is refused, not
//! followed: [`read_guard_file`]). A file that holds no policy (empty, white space or comments
//! only) is refused unless asked for: at start without `[tenancy] guard_allow_empty = true`,
//! at a reload without `{"allow_empty": true}` (an empty or cut-off file reads that way, and
//! it would drop every platform rule).
//!
//! **A guard reload** (`POST /admin/guard/reload`, platform admin, [`reload_guard`]) reads the
//! file again, parses it (a `permit`, a template or an `@obligation` is refused), checks it
//! against the default tenant (refused whole when it does not validate) and against every
//! enabled tenant (each that it does not validate against is named in `stopped`, and each
//! whose files cannot be read in `not_checked`: the build of its state checks it with the new
//! guard before it serves again), writes its record
//! (`admin.guard.reload`, in the default chain with the platform's other records, with the
//! file's SHA-256 and the ids it adds and removes) and, on a leader on Postgres, the digests in
//! force with the new `guard` digest in the same transaction
//! ([`crate::cluster_status::GUARD`]), and then puts it in force with the default tenant's
//! engine. The states of the other tenants are built again at their next request, with it. A
//! reload that is refused changes nothing and is recorded as a `deny`. It holds the tenants
//! reload's lock, so a tenants reload or a tenant's policy reload never checks a tenant with
//! one guard and puts it in force under another, and the default tenant's policy reload lock,
//! so the default's engine is never swapped back to the old guard.

use std::path::Path;
use std::sync::Arc;

use attenuo_core::Decision;
use axum::extract::State;
use axum::http::StatusCode;
use axum::{Extension, Json};
use serde_json::{json, Value};
use sha2::Digest as _;

use crate::error::ApiError;
use crate::operators::AdminIdentity;
use crate::routes::extract::Body;
use crate::state::{AppState, PolicyBounds};
use crate::tenancy::policy_checks::{Counts, PolicyPass};
use crate::tenancy::reads::NoAnswer;
use crate::tenancy::spec::{NotAsChecked, TenantSpec};
use crate::tenancy::Tenancy;
use crate::tenant::GuardInForce;

/// The audit record's tool of a guard reload.
pub(crate) const RELOAD_TOOL: &str = "admin.guard.reload";

#[cfg(test)]
#[path = "guard_tests.rs"]
pub(crate) mod guard_tests;

/// Why the guard file was not read.
#[derive(Debug)]
pub(crate) enum GuardFileError {
    /// It cannot be opened or read, or is not a regular file.
    Unreadable(String),
    /// The file it opens is under the tenants directory (through a symbolic link, or a path
    /// changed since the start), or changed while it was opened: a tenant must not be able to
    /// write the platform's rules.
    InsideTenants,
    /// It is larger than `[tenancy] max_policy_bytes`.
    TooLarge {
        /// Its size, or at least one byte over the bound when it grew.
        len: u64,
        /// The bound.
        max: u64,
    },
    /// It is not UTF-8.
    NotText,
}

impl std::fmt::Display for GuardFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreadable(e) => write!(f, "[tenancy] guard_policies cannot be read: {e}"),
            Self::InsideTenants => write!(
                f,
                "[tenancy] guard_policies is not read: the file it opens is in the tenants \
                 directory, or it changed while it was opened, and a tenant must not be able to \
                 write the platform's rules"
            ),
            Self::TooLarge { len, max } => write!(
                f,
                "[tenancy] guard_policies is {len} bytes, above max_policy_bytes ({max}): the \
                 guard is not parsed"
            ),
            Self::NotText => write!(f, "[tenancy] guard_policies is not UTF-8"),
        }
    }
}

/// The text of the guard file at `path` and its SHA-256 (hex), read once through one open
/// handle, at most `max` bytes, and only when that file is outside `tenants` (the canonical
/// tenants directory).
///
/// The path is checked before anything is opened: it is canonicalized (every symbolic link
/// resolved, so one into the tenants directory is refused), and what it names must be a
/// regular file, so a FIFO or a device is refused without being opened (opening one could
/// block the reload). The canonical path is then opened without following a link at its last
/// component and without blocking ([`crate::tenancy::paths::open_no_follow`]), and the open
/// handle must again be a regular file and, on Unix, the very file checked (same device and
/// inode), with the path still resolving to the same place; a file swapped in between is
/// refused. The size is checked from the open file before anything is read, and the read stops
/// one byte past the bound, so a file that grows meanwhile is refused as well.
///
/// # Errors
///
/// [`GuardFileError`].
pub(crate) fn read_guard_file(
    path: &Path,
    tenants: &Path,
    max: u64,
) -> Result<(String, String), GuardFileError> {
    use std::io::Read as _;
    let unreadable = |e: std::io::Error| GuardFileError::Unreadable(e.kind().to_string());
    let not_regular = || GuardFileError::Unreadable("not a regular file".into());
    // The path first, with nothing opened.
    let canonical = std::fs::canonicalize(path).map_err(unreadable)?;
    if canonical.starts_with(tenants) {
        return Err(GuardFileError::InsideTenants);
    }
    let checked = std::fs::symlink_metadata(&canonical).map_err(unreadable)?;
    if !checked.is_file() {
        return Err(not_regular());
    }
    // Then the file, without following a link and without blocking.
    let file = crate::tenancy::paths::open_no_follow(&canonical).map_err(unreadable)?;
    let meta = file.metadata().map_err(unreadable)?;
    if !meta.is_file() {
        return Err(not_regular());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (checked.dev(), checked.ino()) != (meta.dev(), meta.ino()) {
            return Err(GuardFileError::InsideTenants);
        }
    }
    if std::fs::canonicalize(path).map_err(unreadable)? != canonical {
        return Err(GuardFileError::InsideTenants);
    }
    if meta.len() > max {
        return Err(GuardFileError::TooLarge {
            len: meta.len(),
            max,
        });
    }
    let mut bytes = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(unreadable)?;
    if bytes.len() as u64 > max {
        return Err(GuardFileError::TooLarge {
            len: bytes.len() as u64,
            max,
        });
    }
    let sha = hex::encode(sha2::Sha256::digest(&bytes));
    let text = String::from_utf8(bytes).map_err(|_| GuardFileError::NotText)?;
    Ok((text, sha))
}

/// `[tenancy] guard_policies` of `tenancy`, `None` without one.
fn guard_path(tenancy: &Tenancy) -> Option<std::path::PathBuf> {
    tenancy
        .platform()
        .tenancy
        .as_ref()
        .and_then(|t| t.guard_policies.clone())
}

/// The cluster's `guard` digest of this node's guard file as it is on disk now
/// ([`crate::cluster_status::GUARD`]): its SHA-256, read as a guard reload reads it, nothing
/// parsed; [`crate::cluster_status::NONE`] without `guard_policies`. Blocking.
///
/// # Errors
///
/// When the file cannot be read as a guard reload would read it.
pub(crate) fn file_digest(tenancy: &Tenancy) -> Result<String, String> {
    let read = file_text(tenancy)?;
    Ok(read.map_or_else(|| crate::cluster_status::NONE.to_owned(), |(_, sha)| sha))
}

/// The text of this node's guard file as it is on disk now and its SHA-256, read as a guard
/// reload reads it, nothing parsed; `None` without `guard_policies`. Blocking.
///
/// # Errors
///
/// As [`file_digest`].
pub(crate) fn file_text(tenancy: &Tenancy) -> Result<Option<(String, String)>, String> {
    let Some(path) = guard_path(tenancy) else {
        return Ok(None);
    };
    read_guard_file(&path, tenancy.directory(), tenancy.caps().max_policy_bytes)
        .map(Some)
        .map_err(|e| e.to_string())
}

/// The guard of `tenancy`'s `guard_policies`, read and parsed, loaded at `now`; the empty
/// value without `guard_policies`. Blocking. Used at start, before anything decides
/// (`crate::state::AppState::install_tenancy`).
///
/// # Errors
///
/// When the file cannot be read, is too large, is in the tenants directory, does not parse as
/// a guard, or holds no policy without `[tenancy] guard_allow_empty = true`.
pub(crate) fn load_at_start(
    tenancy: &Tenancy,
    now: time::OffsetDateTime,
) -> anyhow::Result<GuardInForce> {
    let Some(path) = guard_path(tenancy) else {
        return Ok(GuardInForce::default());
    };
    let (text, sha256) =
        read_guard_file(&path, tenancy.directory(), tenancy.caps().max_policy_bytes)
            .map_err(anyhow::Error::msg)?;
    let guard = attenuo_policy::Guard::parse(&text)?;
    let allow_empty = tenancy
        .platform()
        .tenancy
        .as_ref()
        .is_some_and(|t| t.guard_allow_empty);
    if guard.is_empty() && !allow_empty {
        anyhow::bail!(
            "[tenancy] guard_policies {} holds no policy: an empty or cut-off file reads that \
             way, and the server would start with no platform rule. Fix the file, or set \
             [tenancy] guard_allow_empty = true to start with an empty guard",
            path.display()
        );
    }
    tracing::info!(policies = ?guard.policy_ids(), sha256 = %sha256, "platform guard loaded");
    Ok(GuardInForce {
        guard: Some(Arc::new(guard)),
        sha256: Some(sha256),
        loaded_at: Some(now),
    })
}

/// The files of the tenant of `spec` for [`check_tenant`], as the tenants reload checked them
/// (`crate::tenancy::spec::read_checked`). Blocking: the read a guard reload gives a time
/// limit.
///
/// What is known of the tenant's policies is dropped with every refusal but one: when the
/// files are not the ones the tenants reload checked ([`NotAsChecked::OtherFiles`]). Their
/// policies were not looked at, so nothing is said about them, and what is known stands for the
/// bytes it was made from alone. In a takeover that is tried again those can be the changed
/// files: the tenants reload of the first try built them, and that of this one, which comes
/// after the guard, need not. It is dropped here, where the refusal is decided: a read goes on
/// when nobody waits for it any more. A read that is late has not refused anything yet.
///
/// # Errors
///
/// Why there are none, without the tenant's name.
fn read_tenant(
    tenancy: &Tenancy,
    spec: &TenantSpec,
) -> Result<crate::tenancy::files::CheckedFiles, String> {
    match crate::tenancy::spec::read_checked(tenancy.directory(), spec) {
        Ok(files) => Ok(files),
        Err(NotAsChecked::OtherFiles(why)) => Err(why),
        Err(NotAsChecked::Refused(why)) => {
            tenancy.policy_checks.forget(spec.id.as_str());
            Err(why)
        }
    }
}

/// Whether `guard` may be put with the engine of the tenant of `spec`: its engine built from
/// `files` ([`read_tenant`]) within its `max_policy_bytes`, with the guard and its ids
/// reserved, unless `checked` knows that it builds. What `checked` knew of the tenant is
/// dropped when it may not. Reads no file. Blocking.
///
/// # Errors
///
/// Why not, as text that names the tenant and never a file's contents.
pub(crate) fn check_tenant(
    tenancy: &Tenancy,
    spec: &TenantSpec,
    files: crate::tenancy::files::CheckedFiles,
    guard: &Arc<attenuo_policy::Guard>,
    checked: &PolicyPass<'_>,
) -> Result<(), String> {
    let name = spec.id.as_str();
    crate::tenancy::files::with_checked(Arc::new(files), || {
        let c = crate::tenancy::runtime::tenant_config(tenancy.platform(), spec)?;
        let bounds = PolicyBounds::of_caps(&spec.caps, Some(Arc::clone(guard)));
        // A guard asks for no approval, so what a load found of `[approvals]` holds.
        checked.check(crate::state::PolicyInputs::read(&c, name, &bounds)?)?;
        Ok::<_, anyhow::Error>(())
    })
    .map_err(|e| {
        checked.forget(name);
        let why = crate::tenancy::bounds::short(format!("{e:#}"), tenancy.directory());
        format!("tenant `{name}`: {why}")
    })
}

/// Why a guard reload does not answer that a tenant takes the new guard.
enum Unfit {
    /// The guard does not validate against it: it stops.
    Stopped(String),
    /// Its files cannot be read as its tenants reload checked them, so nothing is known.
    NotChecked(String),
}

fn tenancy_of(state: &AppState) -> Result<&Arc<Tenancy>, ApiError> {
    // Mounted only with tenancy on; fail closed anyway.
    state
        .tenancy()
        .ok_or_else(|| ApiError::not_found("tenancy is not on"))
}

/// The body of `POST /admin/guard/reload`: empty, or `{"allow_empty": true}`.
#[derive(Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GuardReloadBody {
    /// Put in force a guard file that holds no policy (empty, white space or comments only):
    /// without it that is refused (`guard_invalid`), since an empty or cut-off file reads that
    /// way and would drop every platform rule.
    #[serde(default)]
    pub(crate) allow_empty: bool,
}

/// `POST /admin/guard/reload` (role `admin`, platform; mounted only with tenancy on): read
/// `[tenancy] guard_policies` again and put it in force for every tenant (see the module docs).
/// The body is empty or `{"allow_empty": true}` ([`GuardReloadBody`]).
///
/// Answers `200` with `sha256` (of the file), `policy_ids` (each `platform:<name>`), `added`
/// and `removed` (the ids it adds to and removes from the guard in force), `complete`
/// (whether every enabled tenant was checked and takes it), `stopped` (each tenant it does not
/// validate against, with why: that tenant answers `tenant_unknown` until its files or the
/// guard fit), `not_checked` (each tenant whose files could not be read, with why: it is
/// checked with the new guard before it serves again, and answers `tenant_unknown` until its
/// files can be read) and `audit_id`. The record lists `added`, `removed`, `stopped` and
/// `not_checked` too.
///
/// # Errors
///
/// `400 invalid_request` for a body that is not the expected JSON (not recorded); `409
/// reload_unavailable` without `guard_policies`; `500 guard_unreadable` when the file cannot be
/// read, or the file it opens is in the tenants directory; `422 policy_too_large` when it is
/// larger than `[tenancy] max_policy_bytes`; `422 guard_invalid` when it does not parse, holds
/// a `permit`, a template or an `@obligation`, holds no policy without `allow_empty`, or does
/// not validate against the default tenant's schema; the refusals of every reload (`503
/// not_leader`, `admin_action_not_audited`, `503 cluster_in_force_unrecorded`). Each changes
/// nothing; the 422s and `guard_unreadable` are recorded as a `deny`.
pub(crate) async fn reload_guard(
    State(state): State<Arc<AppState>>,
    Extension(who): Extension<AdminIdentity>,
    Body(body): Body,
) -> Result<Json<Value>, ApiError> {
    let opts: GuardReloadBody = if body.is_empty() {
        GuardReloadBody::default()
    } else {
        crate::routes::parse_json(&body)?
    };
    let tenancy = Arc::clone(tenancy_of(&state)?);
    let path = guard_path(&tenancy).ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "reload_unavailable",
            "[tenancy] guard_policies is not configured; there is no guard to reload",
        )
    })?;
    // The tenants reload's lock first (a tenants reload and a tenant's policy reload check
    // tenants with the guard in force and swap under it), then the default tenant's policy
    // reload lock (its reload compiles from the engine in force and swaps it back).
    let reloading = tenancy.reload.whole().await;
    let default = Arc::clone(state.tenants().default_tenant());
    let default_reloading = Arc::clone(&default.policy_reload).lock_owned().await;
    // Before anything is read: a takeover may wait behind this reload.
    crate::tenancy::key_reload::may_still_change(&state)?;
    let now = state.now();
    let max = tenancy.caps().max_policy_bytes;
    let (reading, within) = (path.clone(), Arc::clone(&tenancy));
    let what = format!("[tenancy] guard_policies {}", path.display());
    let read = crate::tenancy::reads::one(&state, &what, move |_| {
        read_guard_file(&reading, within.directory(), max)
    })
    .await
    .unwrap_or_else(|late| Err(GuardFileError::Unreadable(late)));
    let (text, sha256) = match read {
        Ok(read) => read,
        Err(e) => {
            let refusal = match &e {
                GuardFileError::TooLarge { .. } => ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "policy_too_large",
                    format!("{e}; the guard in force is unchanged"),
                ),
                GuardFileError::Unreadable(_)
                | GuardFileError::InsideTenants
                | GuardFileError::NotText => ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    format!("{e}; the guard in force is unchanged"),
                )
                .with_code("guard_unreadable"),
            };
            return Err(refused(&state, who, json!({}), refusal, now).await);
        }
    };
    let invalid = |detail: String| {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "guard_invalid",
            format!("{detail}; the guard in force is unchanged"),
        )
    };
    let guard = match attenuo_policy::Guard::parse(&text) {
        Ok(g) => Arc::new(g),
        Err(e) => {
            let args = json!({ "sha256": sha256 });
            return Err(refused(&state, who, args, invalid(e.to_string()), now).await);
        }
    };
    // What it adds and removes, against the guard in force (none without one).
    let policy_ids = guard.policy_ids();
    let before: Vec<String> = state
        .tenants()
        .guard()
        .map(|g| g.policy_ids())
        .unwrap_or_default();
    let added: Vec<String> = policy_ids
        .iter()
        .filter(|id| !before.contains(id))
        .cloned()
        .collect();
    let removed: Vec<String> = before
        .iter()
        .filter(|id| !policy_ids.contains(id))
        .cloned()
        .collect();
    // An empty or cut-off file parses, with no policy: refuse dropping every rule unasked.
    if guard.is_empty() && !opts.allow_empty {
        let args = json!({ "sha256": sha256, "removed": removed });
        let detail = "the guard file holds no policy: an empty or cut-off file reads that way, \
                      and every platform rule would go. Send {\"allow_empty\": true} to put an \
                      empty guard in force"
            .to_owned();
        return Err(refused(&state, who, args, invalid(detail), now).await);
    }
    // The default tenant's engine with the new guard, compiled from the engine in force with
    // no lock held but the reload's own: the platform owns both, so a guard that does not
    // validate against the default tenant's schema is refused whole.
    let composing = Arc::clone(&guard);
    let default_engine = Arc::clone(&default);
    let composed = state
        .blocking(move |_| {
            default_engine
                .pipeline
                .policy_snapshot()
                .with_guard(Some(composing))
        })
        .await;
    let engine = match composed {
        Ok(e) => Arc::new(e),
        Err(e) => {
            let args = json!({ "sha256": sha256, "policy_ids": policy_ids });
            let detail = format!("the default tenant: {e}");
            return Err(refused(&state, who, args, invalid(detail), now).await);
        }
    };
    // Every enabled tenant, checked from the bytes its tenants reload checked: those the guard
    // does not validate against are named, and stop once it is in force. Those whose files
    // cannot be read as they were checked are named apart: whether the guard fits them is not
    // known. A tenant's state is built again with the new guard at its next request, from
    // those files, and the guard checked then, so no tenant ever serves unchecked.
    let checked_guard = Arc::clone(&guard);
    // No tenant changes meanwhile: this holds the tenants reload's lock.
    let others = state.tenants().others();
    let enabled = others
        .entries
        .iter()
        .filter(|(_, e)| e.enabled())
        .map(|(name, _)| name.clone())
        .collect();
    let total = crate::tenancy::reads::Total::start(&state);
    let (reading, checking) = (Arc::clone(&tenancy), Arc::clone(&tenancy));
    let counts = Arc::new(Counts::default());
    let counting = Arc::clone(&counts);
    let (all, of) = (Arc::clone(&state), Arc::clone(&tenancy));
    // To its end, also when nobody waits for it any more: what it checked is known then.
    let checked = crate::tenancy::reads::to_its_end(async move {
        let checked = crate::tenancy::reads::each(
            &all,
            total,
            enabled,
            move |name| {
                let spec = others.entries.get(name).and_then(|e| e.spec.clone())?;
                let files = read_tenant(&reading, &spec);
                Some((spec, files))
            },
            move |_, read| {
                let Some((spec, files)) = read else {
                    return Ok(());
                };
                let files = files.map_err(Unfit::NotChecked)?;
                let pass = checking.policy_checks.pass_of(&counting);
                check_tenant(&checking, &spec, files, &checked_guard, &pass).map_err(Unfit::Stopped)
            },
        )
        .await;
        for (name, _) in checked
            .iter()
            .filter(|(_, c)| matches!(c, Err(NoAnswer::Stopped)))
        {
            of.policy_checks.forget(name);
        }
        counts.log("guard");
        checked
    })
    .await;
    let (mut stopped, mut not_checked) = (Vec::new(), Vec::new());
    for (name, checked) in checked {
        match checked {
            Ok(Ok(())) => {}
            Ok(Err(Unfit::Stopped(why))) => stopped.push((name, why)),
            Ok(Err(Unfit::NotChecked(e))) => {
                not_checked.push((name.clone(), format!("tenant `{name}`: {e}")));
            }
            Err(late) => {
                let why = format!("tenant `{name}`: reading its files: {late}");
                not_checked.push((name, why));
            }
        }
    }
    for (tenant, why) in &not_checked {
        tracing::warn!(
            tenant = %tenant,
            reason = %crate::tenancy::admin::scrub(&tenancy, why),
            "guard reload: the tenant's files could not be read, so whether the guard fits them \
             is not known; it is checked with the guard before the tenant serves again, and \
             answers tenant_unknown until then"
        );
    }
    for (tenant, why) in &stopped {
        tracing::warn!(
            tenant = %tenant,
            reason = %crate::tenancy::admin::scrub(&tenancy, why),
            "guard reload: the guard does not validate against the tenant, which stops until \
             its files or the guard fit"
        );
    }
    let warnings = engine.validation_warnings().to_vec();
    let arguments = json!({
        "path": path,
        "sha256": sha256,
        "policy_ids": policy_ids,
        "added": added,
        "removed": removed,
        "stopped": stopped.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>(),
        "not_checked": not_checked.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>(),
    });
    let in_force = Arc::new(GuardInForce {
        guard: Some(Arc::clone(&guard)),
        sha256: Some(sha256.clone()),
        loaded_at: Some(now),
    });
    let swapping = Arc::clone(&default);
    let digest = sha256.clone();
    let audit_id = state
        .blocking(move |s| {
            let _reloading = reloading;
            let _default_reloading = default_reloading;
            s.leadership.may_change()?;
            // The record and, on a leader on Postgres, the digests in force with the new
            // `guard` digest, in one transaction, before the swap.
            let (written, audit_id) = crate::cluster_status::record_reload(
                s,
                crate::cluster_status::GUARD,
                digest,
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
            s.leadership.change_memory(|c| {
                // The default tenant's engine with the new guard, swapped while its loaded
                // policy info is held (its digest is unchanged: the same policy set), then the
                // guard every other tenant's next build takes.
                swapping.loaded_policies.update(c, |_| {
                    swapping.pipeline.policy().swap(engine, c);
                });
                s.tenants().replace_guard(c, in_force);
            })?;
            // No tenant is served from a state built with the guard it replaces.
            crate::tenancy::drop_out_of_force(s);
            if let Some(w) = written {
                w.done();
            }
            Ok::<_, ApiError>(audit_id)
        })
        .await?;
    tracing::info!(
        policies = ?policy_ids,
        stopped = stopped.len(),
        not_checked = not_checked.len(),
        "platform guard reloaded"
    );
    let named = |tenants: &[(String, String)]| -> Vec<Value> {
        let shown = |(n, why): &(String, String)| {
            json!({
                "tenant": n,
                "reason": crate::tenancy::admin::scrub(&tenancy, why),
            })
        };
        tenants.iter().map(shown).collect()
    };
    Ok(Json(json!({
        "sha256": sha256,
        "policy_ids": policy_ids,
        "added": added,
        "removed": removed,
        "warnings": warnings,
        "complete": stopped.is_empty() && not_checked.is_empty(),
        "stopped": named(&stopped),
        "not_checked": named(&not_checked),
        "audit_id": audit_id,
    })))
}

/// Record a refused guard reload as a `deny` in the platform's chain (the platform chain once
/// the store is enabled for tenancy), whose reason is the refusal's code, and hand the
/// refusal back. A failure to record is logged.
async fn refused(
    state: &Arc<AppState>,
    who: AdminIdentity,
    args: Value,
    refusal: ApiError,
    now: time::OffsetDateTime,
) -> ApiError {
    let reason = refusal.stable_code().to_string();
    let _ = state
        .blocking(move |s| {
            crate::routes::audit_platform(
                s,
                &who,
                RELOAD_TOOL,
                Decision::Deny,
                &reason,
                Vec::new(),
                args,
                now,
            )
        })
        .await
        .inspect_err(|e| tracing::error!(error = ?e.detail, "refused guard reload not audited"));
    refusal
}

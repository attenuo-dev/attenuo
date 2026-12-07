//! The platform guard on the server (ADR-0039 section 5; plan PR 9): `[tenancy] guard_policies`,
//! one Cedar file of `forbid` policies the platform owns, applied to every tenant, the default
//! included, whenever it is configured.
//!
//! **Where it lives.** The guard in force is in the tenant registry
//! ([`crate::tenant::TenantRegistry::guard`]). Every engine a tenant decides with is built with
//! it ([`crate::state::build_engine_for`] with [`crate::state::PolicyBounds`]), which validates
//! it against that tenant's schema and holds it apart from the tenant's set
//! ([`attenuo_policy::Guard`]). So every decision of a tenant, wherever it is made (a tool call
//! through the proxy or a gateway, an AuthZEN evaluation, evaluations or search, a list screen,
//! the admin dry run, a decision on a granted approval), goes through the guard: they all ask
//! the tenant's engine.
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
//! **A guard reload** (`POST /admin/guard/reload`, platform admin, [`reload_guard`]) reads the
//! file again within `[tenancy] max_policy_bytes`, parses it (a `permit`, a template or an
//! `@obligation` is refused), checks it against the default tenant (refused whole when it does
//! not validate) and against every enabled tenant (each that it does not validate against is
//! named), writes its record (`admin.guard.reload`, in the default chain with the platform's
//! other records, with the file's SHA-256), and then puts it in force with the default tenant's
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
use crate::state::{AppState, PolicyBounds};
use crate::tenancy::spec::TenantSpec;
use crate::tenancy::Tenancy;
use crate::tenant::GuardInForce;

/// The audit record's tool of a guard reload.
pub(crate) const RELOAD_TOOL: &str = "admin.guard.reload";

#[cfg(test)]
#[path = "guard_tests.rs"]
mod guard_tests;

/// Why the guard file was not read.
#[derive(Debug)]
pub(crate) enum GuardFileError {
    /// It cannot be opened or read, or is not a regular file.
    Unreadable(String),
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
            Self::TooLarge { len, max } => write!(
                f,
                "[tenancy] guard_policies is {len} bytes, above max_policy_bytes ({max}): the \
                 guard is not parsed"
            ),
            Self::NotText => write!(f, "[tenancy] guard_policies is not UTF-8"),
        }
    }
}

/// The text of the guard file at `path` and its SHA-256 (hex), read once, at most `max` bytes:
/// the size is checked from the open file before anything is read, and the read stops one byte
/// past the bound, so a file that grows meanwhile is refused too.
///
/// # Errors
///
/// [`GuardFileError`].
pub(crate) fn read_guard_file(path: &Path, max: u64) -> Result<(String, String), GuardFileError> {
    use std::io::Read as _;
    let file =
        std::fs::File::open(path).map_err(|e| GuardFileError::Unreadable(e.kind().to_string()))?;
    let meta = file
        .metadata()
        .map_err(|e| GuardFileError::Unreadable(e.kind().to_string()))?;
    if !meta.is_file() {
        return Err(GuardFileError::Unreadable("not a regular file".into()));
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
        .map_err(|e| GuardFileError::Unreadable(e.kind().to_string()))?;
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

/// The guard of `tenancy`'s `guard_policies`, read and parsed, loaded at `now`; the empty
/// value without `guard_policies`. Blocking. Used at start, before anything decides.
///
/// # Errors
///
/// When the file cannot be read, is too large, or does not parse as a guard.
// Only the tests start with tenancy on until `[tenancy] enabled = true` is accepted at start.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn load_at_start(
    tenancy: &Tenancy,
    now: time::OffsetDateTime,
) -> anyhow::Result<GuardInForce> {
    let Some(path) = tenancy
        .platform()
        .tenancy
        .as_ref()
        .and_then(|t| t.guard_policies.clone())
    else {
        return Ok(GuardInForce::default());
    };
    let (text, sha256) =
        read_guard_file(&path, tenancy.caps().max_policy_bytes).map_err(anyhow::Error::msg)?;
    let guard = attenuo_policy::Guard::parse(&text)?;
    tracing::info!(policies = ?guard.policy_ids(), sha256 = %sha256, "platform guard loaded");
    Ok(GuardInForce {
        guard: Some(Arc::new(guard)),
        sha256: Some(sha256),
        loaded_at: Some(now),
    })
}

/// Whether `guard` may be put with the engine of the tenant of `spec`: its files read as the
/// tenants reload checked them (`crate::tenancy::spec::read_checked`), its engine built from
/// those bytes within its `max_policy_bytes` and with the guard's ids reserved, and the guard
/// validated against its schema. Blocking.
///
/// # Errors
///
/// Why not, as text that names the tenant and never a file's contents.
pub(crate) fn check_tenant(
    tenancy: &Tenancy,
    spec: &TenantSpec,
    guard: &attenuo_policy::Guard,
) -> Result<(), String> {
    let name = spec.id.as_str();
    let files = crate::tenancy::spec::read_checked(tenancy.directory(), spec)
        .map_err(|e| format!("tenant `{name}`: {e}"))?;
    crate::tenancy::files::with_checked(Arc::new(files), || {
        let c = crate::tenancy::runtime::tenant_config(tenancy.platform(), spec)?;
        let bounds = PolicyBounds {
            max_bytes: Some(spec.caps.max_policy_bytes),
            guard: None,
            reserve_platform_ids: true,
        };
        let (engine, _) = crate::state::build_engine_for(&c, name, &bounds)?;
        engine.check_guard(guard)?;
        Ok::<_, anyhow::Error>(())
    })
    .map_err(|e| format!("tenant `{name}`: {e:#}"))
}

fn tenancy_of(state: &AppState) -> Result<&Arc<Tenancy>, ApiError> {
    // Mounted only with tenancy on; fail closed anyway.
    state
        .tenancy()
        .ok_or_else(|| ApiError::not_found("tenancy is not on"))
}

/// `POST /admin/guard/reload` (role `admin`, platform; mounted only with tenancy on): read
/// `[tenancy] guard_policies` again and put it in force for every tenant (see the module docs).
///
/// Answers `200` with `sha256` (of the file), `policy_ids` (each `platform:<name>`),
/// `complete` (whether every enabled tenant takes it), `stopped` (each tenant it does not
/// validate against, with why: that tenant answers `tenant_unknown` until its files or the
/// guard fit) and `audit_id`.
///
/// # Errors
///
/// `409 reload_unavailable` without `guard_policies`; `500 guard_unreadable` when the file
/// cannot be read; `422 policy_too_large` when it is larger than `[tenancy] max_policy_bytes`;
/// `422 guard_invalid` when it does not parse, holds a `permit`, a template or an
/// `@obligation`, or does not validate against the default tenant's schema; the refusals of
/// every reload (`503 not_leader`, `admin_action_not_audited`, `503
/// cluster_in_force_unrecorded`). Each changes nothing; the 4xx and `guard_unreadable` are
/// recorded as a `deny`.
pub(crate) async fn reload_guard(
    State(state): State<Arc<AppState>>,
    Extension(who): Extension<AdminIdentity>,
) -> Result<Json<Value>, ApiError> {
    let tenancy = Arc::clone(tenancy_of(&state)?);
    let path = tenancy
        .platform()
        .tenancy
        .as_ref()
        .and_then(|t| t.guard_policies.clone())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::CONFLICT,
                "reload_unavailable",
                "[tenancy] guard_policies is not configured; there is no guard to reload",
            )
        })?;
    // The tenants reload's lock first (a tenants reload and a tenant's policy reload check
    // tenants with the guard in force and swap under it), then the default tenant's policy
    // reload lock (its reload compiles from the engine in force and swaps it back).
    let reloading = Arc::clone(&tenancy.reload).lock_owned().await;
    let default = Arc::clone(state.tenants().default_tenant());
    let default_reloading = Arc::clone(&default.policy_reload).lock_owned().await;
    let now = state.now();
    let max = tenancy.caps().max_policy_bytes;
    let reading = path.clone();
    let read = state
        .blocking(move |_| read_guard_file(&reading, max))
        .await;
    let (text, sha256) = match read {
        Ok(read) => read,
        Err(e) => {
            let refusal = match &e {
                GuardFileError::TooLarge { .. } => ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "policy_too_large",
                    format!("{e}; the guard in force is unchanged"),
                ),
                GuardFileError::Unreadable(_) | GuardFileError::NotText => ApiError::new(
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
            let args = json!({ "sha256": sha256, "policy_ids": guard.policy_ids() });
            let detail = format!("the default tenant: {e}");
            return Err(refused(&state, who, args, invalid(detail), now).await);
        }
    };
    // Every enabled tenant, checked from the bytes its tenants reload checked: those the guard
    // does not validate against are named, and stop once it is in force.
    let checking = Arc::clone(&tenancy);
    let checked_guard = Arc::clone(&guard);
    let stopped: Vec<(String, String)> = state
        .blocking(move |s| {
            let others = s.tenants().others();
            others
                .entries
                .iter()
                .filter_map(|(name, e)| e.spec.as_ref().filter(|s| s.enabled).map(|s| (name, s)))
                .filter_map(|(name, spec)| {
                    check_tenant(&checking, spec, &checked_guard)
                        .err()
                        .map(|why| (name.clone(), why))
                })
                .collect()
        })
        .await;
    for (tenant, why) in &stopped {
        tracing::warn!(
            tenant = %tenant,
            reason = %crate::tenancy::admin::scrub(&tenancy, why),
            "guard reload: the guard does not validate against the tenant, which stops until \
             its files or the guard fit"
        );
    }
    let policy_ids = guard.policy_ids();
    let warnings = engine.validation_warnings().to_vec();
    let arguments = json!({
        "path": path,
        "sha256": sha256,
        "policy_ids": policy_ids,
        "stopped": stopped.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>(),
    });
    let in_force = Arc::new(GuardInForce {
        guard: Some(Arc::clone(&guard)),
        sha256: Some(sha256.clone()),
        loaded_at: Some(now),
    });
    let swapping = Arc::clone(&default);
    let audit_id = state
        .blocking(move |s| {
            let _reloading = reloading;
            let _default_reloading = default_reloading;
            s.leadership.may_change()?;
            let (written, audit_id) = crate::cluster_status::record_reload_with(
                s,
                "guard",
                |_| {},
                None,
                None,
                crate::cluster_status::ReloadRecord {
                    actor: who,
                    tool: RELOAD_TOOL,
                    arguments,
                    now,
                    taken: None,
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
            if let Some(w) = written {
                w.done();
            }
            Ok::<_, ApiError>(audit_id)
        })
        .await?;
    tracing::info!(policies = ?policy_ids, stopped = stopped.len(), "platform guard reloaded");
    Ok(Json(json!({
        "sha256": sha256,
        "policy_ids": policy_ids,
        "warnings": warnings,
        "complete": stopped.is_empty(),
        "stopped": stopped
            .iter()
            .map(|(n, why)| json!({
                "tenant": n,
                "reason": crate::tenancy::admin::scrub(&tenancy, why),
            }))
            .collect::<Vec<_>>(),
        "audit_id": audit_id,
    })))
}

/// Record a refused guard reload as a `deny` in the default chain, whose reason is the
/// refusal's code, and hand the refusal back. A failure to record is logged.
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
            crate::routes::audit_admin(
                s,
                s.tenants().default_tenant(),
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

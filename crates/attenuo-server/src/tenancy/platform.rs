//! The store's tenancy rules at a start and at a takeover, and the platform chain's key
//! (ADR-0039 sections 6 and 7; the tenancy design, sections 3.1, 3.3, 3.4 and 4.10).
//!
//! **The rules.** A start, and a takeover again (a standby may have waited while the store
//! changed), reads the store's tenancy state from its marker and chains
//! ([`attenuo_audit::AuditTenancy::tenancy_state`]) and refuses:
//!
//! - with tenancy on, a store not enabled for it (`tenancy_store_not_enabled`);
//! - with tenancy off, a store pending or enabled (`tenancy_required_by_store`);
//! - a marker that does not agree with the chains (`tenant_rows_without_tenancy`,
//!   `tenancy_marker_mismatch`, `tenancy_records_mismatch`);
//! - with tenancy on, a platform key that cannot be read (`platform_key_unavailable`), that
//!   lacks the `kid` the platform chain's first record names (`platform_key_mismatch`), or
//!   that is a key of the default tenant or of the store's own chain
//!   (`platform_key_shared`). A missing key is no refusal only on a pending store whose
//!   platform chain is empty: the step that finishes turning tenancy on makes it.
//!
//! **The step.** On a pending store the node that leads appends the two enable records
//! ([`attenuo_audit::complete_enable`]): a SQLite server at its start, a Postgres node at its
//! takeover, after the rollback check and before the DPoP fence and the reloads. Only there is
//! the platform key made, and only on a file source.
//!
//! **Not reachable yet.** The rules run only on a state the test seams start
//! (`AppState::from_config_accepting_tenancy_for_tests` and its Postgres twin): a real start
//! refuses `[tenancy] enabled = true`, and opens no store that is pending or enabled, since
//! the shipped reader version is 1 and the command raised the store's to 2.

use std::collections::BTreeSet;
use std::sync::Arc;

use anyhow::Context as _;
use attenuo_audit::{AuditError, AuditStore, EnableOutcome, TenancyState};
use attenuo_core::TenantId;

use crate::issuer_keys::IssuerKeys;
use crate::tenancy::keys::{kids_of, KeyLoadError, KeySource};

/// Refused: tenancy is on and the store is not enabled for it.
pub(crate) const TENANCY_STORE_NOT_ENABLED: &str = "tenancy_store_not_enabled";
/// Refused: the store is pending or enabled and tenancy is off.
pub(crate) const TENANCY_REQUIRED_BY_STORE: &str = "tenancy_required_by_store";
/// Refused: the platform key cannot be read.
pub(crate) const PLATFORM_KEY_UNAVAILABLE: &str = "platform_key_unavailable";
/// Refused: the platform key lacks the `kid` the platform chain's first record names.
pub(crate) const PLATFORM_KEY_MISMATCH: &str = "platform_key_mismatch";
/// Refused: the platform key is a key of another chain.
pub(crate) const PLATFORM_KEY_SHARED: &str = "platform_key_shared";

/// The rules a start runs, and a takeover again: set by the test seams only, until the
/// config that turns tenancy on is accepted.
#[derive(Debug, Clone)]
pub(crate) struct StoreRules {
    /// `[tenancy] enabled = true`.
    pub(crate) tenancy_on: bool,
    /// The store: the SQLite file's canonical path, or the Postgres schema (the tests' hook
    /// between the steps is kept by it).
    pub(crate) place: String,
}

/// What a start read of the platform key: `Ok(None)` for a key file source without a signing
/// key file.
pub(crate) type PlatformRead = Result<Option<IssuerKeys>, KeyLoadError>;

/// What rule 7 gives.
pub(crate) enum PlatformKey {
    /// The key read, to install.
    Use(Box<IssuerKeys>),
    /// No key, on a pending store with an empty platform chain: the step makes it.
    Make,
}

/// `code: detail`, the form of every refusal here.
fn refused(code: &str, detail: impl std::fmt::Display) -> anyhow::Error {
    anyhow::anyhow!("{code}: {detail}")
}

/// A refusal of the store's tenancy state keeps its code in front.
fn state_error(e: AuditError) -> anyhow::Error {
    match e {
        AuditError::Tenancy { code, detail } => refused(code, detail),
        other => anyhow::Error::new(other).context("the store's tenancy state could not be read"),
    }
}

/// Rules 5, 6 and 6a: the store's state, as `rules` requires it.
///
/// # Errors
///
/// `tenancy_store_not_enabled`, `tenancy_required_by_store`, the refusals of the marker
/// checks, or a store fault.
pub(crate) fn check_store(
    audit: &dyn AuditStore,
    rules: &StoreRules,
) -> anyhow::Result<TenancyState> {
    let state = audit.tenancy_state().map_err(state_error)?;
    match (&state, rules.tenancy_on) {
        (TenancyState::NotEnabled, true) => Err(refused(
            TENANCY_STORE_NOT_ENABLED,
            "the store is not enabled for tenancy: run `attenuo store enable-tenancy` with \
             every server stopped",
        )),
        (TenancyState::Pending(_) | TenancyState::Enabled(_), false) => Err(refused(
            TENANCY_REQUIRED_BY_STORE,
            "the store was enabled for tenancy; set [tenancy] enabled = true",
        )),
        _ => Ok(state),
    }
}

/// Rule 7: the platform key `read` against the store's `state` and the kids of the other
/// chains (`others`: the default tenant's keys, and every key the store's own chain signs
/// with or trusts).
///
/// # Errors
///
/// `platform_key_unavailable`, `platform_key_mismatch`, `platform_key_shared`.
pub(crate) fn check_key(
    state: &TenancyState,
    read: PlatformRead,
    others: &BTreeSet<String>,
) -> anyhow::Result<PlatformKey> {
    let Some(progress) = state.progress() else {
        return Err(refused(
            TENANCY_STORE_NOT_ENABLED,
            "the store is not enabled for tenancy",
        ));
    };
    match read {
        Err(e) => Err(refused(PLATFORM_KEY_UNAVAILABLE, e)),
        Ok(None) if !progress.platform_done => Ok(PlatformKey::Make),
        Ok(None) => Err(refused(
            PLATFORM_KEY_UNAVAILABLE,
            "the platform chain's signing key is missing; it is made only once, when tenancy is \
             turned on: put the key back",
        )),
        Ok(Some(keys)) => {
            let kids = kids_of(&keys);
            if let Some(named) = progress.platform_kid() {
                if !kids.contains(named) {
                    return Err(refused(
                        PLATFORM_KEY_MISMATCH,
                        format!(
                            "the platform key does not hold the key `{named}` the platform \
                             chain's first record names"
                        ),
                    ));
                }
            }
            if let Some(k) = kids.intersection(others).next() {
                return Err(refused(
                    PLATFORM_KEY_SHARED,
                    format!(
                        "the key `{k}` of the platform chain is a key of the default tenant or \
                         of the store's own chain; the platform chain signs with a key of its \
                         own only"
                    ),
                ));
            }
            Ok(PlatformKey::Use(Box::new(keys)))
        }
    }
}

/// The default tenant's kids (`keys`) and the kids of every key `audit`'s own chain signs
/// with or trusts.
pub(crate) fn default_kids(audit: &dyn AuditStore, keys: &BTreeSet<String>) -> BTreeSet<String> {
    let mut out = keys.clone();
    out.extend(audit.checkpoint_signer_kid());
    out.extend(audit.checkpoint_trust().kids().map(str::to_owned));
    out
}

/// Put `keys` on the platform chain of `audit`: its signer, and trust in its keys alone.
///
/// # Errors
///
/// `platform_key_shared` when the store holds the key for another chain; a store fault.
pub(crate) fn install(audit: &dyn AuditStore, keys: &IssuerKeys) -> anyhow::Result<()> {
    let platform = TenantId::platform();
    let set = audit
        .chain_set_signer(&platform, Some(keys.issuer.detached_signer()))
        .map(drop)
        .and_then(|()| {
            audit.chain_apply_trust(
                &platform,
                attenuo_audit::CheckpointTrust::of_keys(&keys.checkpoint_keys),
            )
        });
    match set {
        Ok(()) => Ok(()),
        Err(AuditError::KeyOfAnotherChain(why)) => Err(refused(PLATFORM_KEY_SHARED, why)),
        Err(e) => Err(anyhow::Error::new(e).context("the platform chain's key was not set")),
    }
}

/// Read the platform key from `source`, as `platform`'s `[issuer]` settings say. Blocking.
pub(crate) fn read_key(
    source: &KeySource,
    platform: &crate::config::Config,
    metrics: &Arc<crate::metrics::Metrics>,
) -> PlatformRead {
    let config = crate::state::issuer_config(platform)
        .map_err(|e| KeyLoadError::Signer(format!("{e:#}")))?;
    source.read_platform(config, metrics)
}

/// Make the platform key on `source` (files only) and read it back. Blocking.
///
/// # Errors
///
/// `platform_key_unavailable`: a Vault source, or a key that cannot be written or read.
pub(crate) fn make_key(
    source: &KeySource,
    platform: &crate::config::Config,
    metrics: &Arc<crate::metrics::Metrics>,
) -> anyhow::Result<IssuerKeys> {
    let config = crate::state::issuer_config(platform)?;
    source
        .make_platform(config, metrics)
        .map_err(|e| refused(PLATFORM_KEY_UNAVAILABLE, e))
}

/// Finish turning tenancy on ([`attenuo_audit::complete_enable`]) with the platform key
/// `kid` on the platform chain: on a pending store, the records it lacks.
///
/// # Errors
///
/// The step's refusals (`tenancy_enable_unknown` for an append whose outcome is not known),
/// or a store fault.
pub(crate) fn complete(
    audit: &Arc<dyn AuditStore>,
    kid: &str,
    now: time::OffsetDateTime,
    checkpoints: bool,
    place: &str,
) -> anyhow::Result<EnableOutcome> {
    #[cfg(test)]
    let mut test_hook = hooks::take(place);
    #[cfg(not(test))]
    let _ = place;
    let store = Arc::clone(audit);
    let mut hook = move |point: attenuo_audit::EnablePoint| -> Result<(), AuditError> {
        #[cfg(test)]
        if let Some(h) = test_hook.as_mut() {
            return h(point, &*store);
        }
        let _ = (point, &store);
        Ok(())
    };
    let out = attenuo_audit::complete_enable(&**audit, kid, now, checkpoints, &mut hook)
        .map_err(state_error)?;
    if out.wrote_platform || out.wrote_default {
        tracing::info!(
            platform_record = out.wrote_platform,
            default_record = out.wrote_default,
            "tenancy is on for this store: its enable records are written"
        );
    }
    Ok(out)
}

/// What a start with the rules (`rules`) does before the store's signer starts: rules 5, 6
/// and 6a, then, with tenancy on, rule 7 on the key `read` before the stores opened (against
/// the default tenant's kids, `default_keys`), and the
/// key installed on the platform chain. Answers the state and what is left to do with the
/// key; the kids of an installed key are added to `platform_kids`, so no tenant may claim
/// them.
///
/// # Errors
///
/// The rules' refusals.
pub(crate) fn before_signer(
    audit: &dyn AuditStore,
    rules: &StoreRules,
    read: Option<PlatformRead>,
    default_keys: &BTreeSet<String>,
    platform_kids: &mut BTreeSet<String>,
) -> anyhow::Result<(TenancyState, Option<PlatformKey>)> {
    let state = check_store(audit, rules)?;
    if !rules.tenancy_on {
        return Ok((state, None));
    }
    let read = read.unwrap_or(Ok(None));
    let others = default_kids(audit, default_keys);
    let key = check_key(&state, read, &others)?;
    if let PlatformKey::Use(keys) = &key {
        install(audit, keys)?;
        platform_kids.extend(kids_of(keys));
    }
    Ok((state, Some(key)))
}

/// What a SQLite start does once the signer runs: on a pending store, make the platform key
/// when it is missing, install it, and finish turning tenancy on.
///
/// # Errors
///
/// The key's and the step's refusals.
pub(crate) fn finish_at_start(
    audit: &Arc<dyn AuditStore>,
    rules: &StoreRules,
    state: &TenancyState,
    key: Option<PlatformKey>,
    tenancy: &crate::tenancy::Tenancy,
    metrics: &Arc<crate::metrics::Metrics>,
    now: time::OffsetDateTime,
) -> anyhow::Result<()> {
    let TenancyState::Pending(_) = state else {
        return Ok(());
    };
    let keys = match key {
        Some(PlatformKey::Use(k)) => *k,
        Some(PlatformKey::Make) => {
            let k = make_key(tenancy.key_source(), tenancy.platform(), metrics)?;
            install(&**audit, &k)?;
            k
        }
        None => return Ok(()),
    };
    complete(audit, &keys.issuer.key_id(), now, true, &rules.place)?;
    Ok(())
}

/// The takeover's re-run of the rules (D18 of the tenancy design), right after the version
/// check and the rollback check and before the DPoP fence: the rules of a start, the platform
/// key read again (made on a pending store with an empty platform chain), the platform chain
/// judged under it, then, on a pending store, the step, with no checkpoint asked for (the
/// signer does not sign at the new term before the takeover's keys are in force). Nothing
/// outside a state the test seams started.
///
/// # Errors
///
/// Why the takeover may not go on, as text: the node steps down.
pub(crate) async fn at_takeover(state: &Arc<crate::state::AppState>) -> Result<(), String> {
    let Some(rules) = state.store_rules().cloned() else {
        return Ok(());
    };
    state
        .blocking(move |s| {
            takeover_step(s, &rules).map_err(|e| {
                tracing::error!(error = %format!("{e:#}"), "takeover refused by the store's tenancy rules");
                format!("{e:#}")
            })
        })
        .await
}

fn takeover_step(s: &crate::state::AppState, rules: &StoreRules) -> anyhow::Result<()> {
    let audit = Arc::clone(s.unscoped_audit());
    let state = check_store(&*audit, rules)?;
    if !rules.tenancy_on {
        return Ok(());
    }
    let tenancy = s
        .tenancy()
        .context("tenancy is on, but the server holds no tenancy")?;
    let read = read_key(tenancy.key_source(), tenancy.platform(), &s.metrics);
    let mut others = default_kids(
        &*audit,
        &kids_of(&s.tenants().default_tenant().keys.snapshot()),
    );
    for entry in s.tenants().keyring().values() {
        if let Ok(k) = entry.keys() {
            others.extend(kids_of(&k));
        }
    }
    let keys = match check_key(&state, read, &others)? {
        PlatformKey::Use(k) => *k,
        PlatformKey::Make => make_key(tenancy.key_source(), tenancy.platform(), &s.metrics)?,
    };
    #[cfg(feature = "postgres")]
    if let Some(check) = s.leadership.full_check() {
        check
            .judge_tenant(&TenantId::platform(), &keys.checkpoint_keys)
            .map_err(|v| match v {
                attenuo_audit::RollbackVerdict::Rollback(why) => {
                    s.leadership.found_rollback(&why);
                    anyhow::anyhow!("{}: {why}", crate::rollback::ROLLBACK_DETECTED)
                }
                attenuo_audit::RollbackVerdict::Unavailable(why) => refused(
                    PLATFORM_KEY_UNAVAILABLE,
                    format!("the platform chain cannot be judged under its key: {why}"),
                ),
            })?;
    }
    install(&*audit, &keys)?;
    if matches!(state, TenancyState::Pending(_)) {
        complete(&audit, &keys.issuer.key_id(), s.now(), false, &rules.place)?;
    }
    Ok(())
}

/// Tests: a hook between the steps of the step that finishes turning tenancy on, per store.
#[cfg(test)]
pub(crate) mod hooks {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use attenuo_audit::{AuditError, AuditStore, EnablePoint};

    /// Called at each point; an error stops the step there, as a crash would.
    pub(crate) type Hook =
        Box<dyn FnMut(EnablePoint, &dyn AuditStore) -> Result<(), AuditError> + Send>;

    static HOOKS: Mutex<BTreeMap<String, Hook>> = Mutex::new(BTreeMap::new());

    /// Run `hook` in the next step on the store at `place` (a SQLite file's canonical path,
    /// or a Postgres schema), once.
    pub(crate) fn set(place: &str, hook: Hook) {
        HOOKS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(place.to_owned(), hook);
    }

    pub(super) fn take(place: &str) -> Option<Hook> {
        HOOKS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(place)
    }
}

/// Tests: point `config` at a new SQLite store in `dir`, enabled for tenancy by the command
/// (pending: the step is left to the start), and read it as a build that reads tenancy
/// records. Answers the store's place.
#[cfg(test)]
pub(crate) fn pending_sqlite_for_tests(
    config: &mut crate::config::Config,
    dir: &std::path::Path,
) -> String {
    let path = dir.join("audit.db");
    drop(attenuo_audit::SqliteAudit::open(&path).expect("a new store"));
    let ask = attenuo_audit::EnableCommand {
        operator: "test-operator".into(),
        dry_run: false,
        at: time::OffsetDateTime::now_utc(),
    };
    attenuo_audit::sqlite::enable_tenancy(&path, &ask).expect("enabled");
    let place = std::fs::canonicalize(&path)
        .expect("the store")
        .to_string_lossy()
        .into_owned();
    attenuo_audit::read_as_tenancy_build_for_tests(&place);
    config.audit.sqlite_path = path.to_string_lossy().into_owned();
    place
}

#[cfg(test)]
#[path = "platform_tests.rs"]
mod platform_tests;

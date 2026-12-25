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
//!   that is a key of the default tenant, of a tenant, or of the store's own chain
//!   (`platform_key_shared`). A missing key is no refusal only on a pending store whose
//!   platform chain is empty: the step that finishes turning tenancy on makes it.
//!
//! **The step.** On a pending store the node that leads appends the two enable records
//! ([`attenuo_audit::complete_enable`]): a SQLite server at its start, a Postgres node at its
//! takeover, after the rollback check and before the DPoP fence and the reloads. Only there is
//! the platform key made, and only on a file source.
//!
//! **On every start.** Every start of the server and every takeover runs the rules, with
//! `[tenancy]` on or off. Without tenancy they are one read of the store
//! ([`check_store`]) and nothing else: no platform key is read, nothing is put on the
//! platform chain, no step runs and nothing is written. A marked store also needs a reader of
//! version 2 ([`attenuo_audit::READER_VERSION`]), so a build whose reader version is 1 refuses
//! it before any rule, when it opens the store or checks the versions at a takeover.
//!
//! **What an operator sees** of a server with tenancy on: the gauge `tenancy_store_state` and
//! `/readyz`'s `checks.platform_chain` ([`PlatformChain::store_state`],
//! [`PlatformChain::trouble`]).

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

/// The rules a start runs, and a takeover again. Every start has them, with tenancy on or
/// off: whether they are there says nothing about tenancy, [`tenancy_on`](Self::tenancy_on)
/// does.
#[derive(Debug, Clone)]
pub(crate) struct StoreRules {
    /// `[tenancy] enabled = true`. Without it only the store's state is read and checked.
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

/// What a running server holds of the platform chain: its key once installed (the signer of
/// the platform's sets, D16 of the tenancy design, and the keys a standby checks them with),
/// and whether the store is enabled for tenancy, which sends the platform's records to the
/// platform chain ([`crate::state::AppState::platform_records`]). Set by a start with tenancy
/// on, by a takeover and by the rollback check's loader; never by a request. Once enabled a
/// store never goes back (its markers are immutable), so the flag is never cleared. Without
/// tenancy nothing here is ever set.
#[derive(Default)]
pub(crate) struct PlatformChain {
    /// The platform key's signer and checkpoint keys, as last installed on the store.
    keys: std::sync::RwLock<Option<(attenuo_token::DetachedSigner, attenuo_audit::CheckpointKeys)>>,
    /// The `kid`s of the platform key a takeover read and has not put on the platform chain
    /// yet: no tenant may claim them meanwhile. Empty once a key is installed.
    read: std::sync::RwLock<BTreeSet<String>>,
    /// How many times keys were installed: a read of the platform chain that took the keys
    /// before an install checks again with the keys after it, as a tenant's does.
    generation: std::sync::atomic::AtomicU64,
    /// The JWK Set of the platform key's public keys, as last installed
    /// (`GET /admin/platform/audit/keys`): its signing key and its retired keys.
    jwks: std::sync::RwLock<Option<serde_json::Value>>,
    /// Held by `POST /admin/platform/keys/reload` from reading the key to its swap and its
    /// record, so two reloads cannot cross ([`crate::tenancy::platform_keys`]). It changes
    /// nothing itself.
    pub(crate) reload: Arc<tokio::sync::Mutex<()>>,
    /// The store is enabled for tenancy (both enable records written).
    enabled: std::sync::atomic::AtomicBool,
    /// The record of the digests in force the store's marker names: the last one made before
    /// the store was enabled, the only one an `[issuer]` signature vouches for once it is
    /// (D16 of the tenancy design). Set with `enabled`, from the immutable marker.
    pre_enable_in_force: std::sync::OnceLock<Option<attenuo_audit::InForceMark>>,
    /// The store's state as this node last read it ([`StoreStateSeen`]).
    seen: Arc<StoreStateSeen>,
    /// Why this node could not take the platform chain at its last try, by what found it.
    /// Each is set and cleared by its own finder, so one that passes hides no other.
    trouble: std::sync::Mutex<Troubles>,
    /// Tests: run once by `GET /admin/platform/audit/verify` right after it took the platform
    /// chain's keys and before it reads the chain, so a test can put other keys in force in
    /// between.
    #[cfg(test)]
    pub(crate) after_verify_keys: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Tests: run once by [`PlatformChain::checkpoint_keys_settled`] before it waits for a
    /// running reload to end.
    #[cfg(test)]
    pub(crate) before_settled_keys: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

/// A store's tenancy state as this node last read it, for the gauge `tenancy_store_state`: at
/// its start, at each takeover, and when it reads a platform key it started without. The
/// reports of a node that waits as a standby read the state too (`marked_in_force`) and do
/// not keep it here. Kept apart from the keys, so the metrics that show it hold no key.
#[derive(Debug, Default)]
pub(crate) struct StoreStateSeen {
    /// One above the state's number; 0 before the first read.
    number: std::sync::atomic::AtomicU8,
}

impl StoreStateSeen {
    /// Keep `state`.
    fn set(&self, state: &TenancyState) {
        self.number
            .store(state.as_number() + 1, std::sync::atomic::Ordering::Release);
    }

    /// The step that finishes turning tenancy on is done.
    fn set_enabled(&self) {
        self.number.store(3, std::sync::atomic::Ordering::Release);
    }

    /// `0` not enabled, `1` pending, `2` enabled; `None` before the first read.
    pub(crate) fn number(&self) -> Option<u8> {
        self.number
            .load(std::sync::atomic::Ordering::Acquire)
            .checked_sub(1)
    }
}

/// For a node's cluster report only: `None` when the store is not marked for tenancy, else the
/// record of the digests in force its marker names, if it names one. Reads the store and keeps
/// nothing: what this node knows of the store changes at a start and a takeover alone.
///
/// # Errors
///
/// The store cannot be read, or its marker does not agree with its chains
/// ([`AuditError::Tenancy`]).
#[cfg(feature = "postgres")]
pub(crate) fn marked_in_force(
    state: &crate::AppState,
) -> Result<Option<Option<attenuo_audit::InForceMark>>, AuditError> {
    let found = state.unscoped_audit().tenancy_state()?;
    Ok(found.progress().map(|p| p.marker.pre_enable_in_force))
}

/// Why a node cannot take the platform chain, as `/readyz` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChainTrouble {
    /// `nokey`: the platform key could not be read or made, was refused, or could not be put on
    /// the chain.
    NoKey,
    /// `unjudged`: the store's rules refused its state, or the chain could not be judged under
    /// its key.
    Unjudged,
}

impl ChainTrouble {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::NoKey => "nokey",
            Self::Unjudged => "unjudged",
        }
    }
}

/// What each finder last found ([`PlatformChain::trouble`]).
#[derive(Debug, Default)]
struct Troubles {
    /// The platform key: a takeover's read of it or its install, or the read of a key the
    /// node started without. Cleared with `rules`, and by a key installed.
    key: bool,
    /// A takeover could not make the platform key a pending store needs. Cleared by a
    /// takeover that has the key, and by a key installed: a check that finds the store still
    /// waits for one says nothing of whether this node can make it.
    make: bool,
    /// The store's rules, or a takeover's own judgement of the chain under the key it read.
    /// Cleared by a takeover, or a read of a missing key, whose rules pass.
    rules: bool,
    /// The full rollback check. Cleared by a run that judges the chain.
    check: bool,
}

impl PlatformChain {
    /// The store's state as this node last read it, for the metrics.
    pub(crate) fn store_state(&self) -> Arc<StoreStateSeen> {
        Arc::clone(&self.seen)
    }

    /// Why this node could not take the platform chain at its last try; `None` when nothing
    /// failed since. A node that waits as a standby makes no try of its own: what failed
    /// stays until the step that found it passes ([`Troubles`]), at the latest at its next
    /// takeover, or a restart.
    pub(crate) fn trouble(&self) -> Option<ChainTrouble> {
        let t = self.troubles();
        if t.key || t.make {
            Some(ChainTrouble::NoKey)
        } else if t.rules || t.check {
            Some(ChainTrouble::Unjudged)
        } else {
            None
        }
    }

    fn troubles(&self) -> std::sync::MutexGuard<'_, Troubles> {
        self.trouble
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The full rollback check judged the platform chain (`Ok`), or could not and why.
    #[cfg(feature = "postgres")]
    pub(crate) fn judged_by_the_check(&self, judged: Result<(), ChainTrouble>) {
        let mut t = self.troubles();
        match judged {
            Ok(()) => t.check = false,
            Err(ChainTrouble::NoKey) => t.key = true,
            Err(ChainTrouble::Unjudged) => t.check = true,
        }
    }

    /// The rules passed, and the platform key was read and accepted, or none is needed yet.
    fn rules_passed(&self) {
        let mut t = self.troubles();
        t.key = false;
        t.rules = false;
    }

    /// Keep what a takeover's rules, or the read of a missing key, refused. A read of the
    /// store that failed there is not kept: it says nothing of the key or the chain, and the
    /// probe shows the database. (A judgement of the chain that could not end for such a
    /// fault, of the store or of the sink, is kept: the check's until its next run that
    /// judges the chain, a takeover's own until the next takeover, or until the read of a
    /// missing key passes.)
    fn note_refusal(&self, e: &anyhow::Error) {
        if is_key_shared(e) {
            self.troubles().key = true;
        } else if let Some(r) = e.downcast_ref::<Refusal>() {
            let mut t = self.troubles();
            match r.code {
                PLATFORM_KEY_UNAVAILABLE | PLATFORM_KEY_MISMATCH | PLATFORM_KEY_SHARED => {
                    t.key = true;
                }
                _ => t.rules = true,
            }
        }
    }

    /// `keys` were installed on the platform chain.
    pub(crate) fn installed(&self, keys: &IssuerKeys) {
        *self
            .keys
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((keys.issuer.detached_signer(), keys.checkpoint_keys.clone()));
        self.set_read(BTreeSet::new());
        let mut t = self.troubles();
        t.key = false;
        t.make = false;
        drop(t);
        *self
            .jwks
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(keys.audit_jwks.clone());
        self.generation
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
    }

    fn set_read(&self, kids: BTreeSet<String>) {
        *self
            .read
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = kids;
    }

    /// The `kid`s of the platform key read by the takeover that runs, until it is installed.
    pub(crate) fn read_kids(&self) -> BTreeSet<String> {
        self.read
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// The checkpoint keys of the platform key installed (empty while none is) and the
    /// generation they are of: what the platform chain's reads verify with.
    pub(crate) fn checkpoint_keys_now(&self) -> (attenuo_audit::CheckpointKeys, u64) {
        let keys = self
            .keys
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|(_, k)| k.clone())
            .unwrap_or_default();
        (
            keys,
            self.generation.load(std::sync::atomic::Ordering::Acquire),
        )
    }

    /// [`checkpoint_keys_now`](Self::checkpoint_keys_now) once no platform keys reload runs.
    /// A reload puts its keys on the store first and here right after, so a read that found
    /// the store's signer missing from the keys it took waits for the reload to end, then
    /// takes the keys it installed. Blocking: never call it from async code, nor while
    /// holding the reload's lock.
    pub(crate) fn checkpoint_keys_settled(&self) -> (attenuo_audit::CheckpointKeys, u64) {
        #[cfg(test)]
        {
            let hook = self
                .before_settled_keys
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            if let Some(h) = hook {
                h();
            }
        }
        drop(self.reload.blocking_lock());
        self.checkpoint_keys_now()
    }

    /// The JWK Set of the platform key installed: public keys only. `None` while none is.
    pub(crate) fn jwks(&self) -> Option<serde_json::Value> {
        self.jwks
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// The store is enabled for tenancy: from now on the platform's records go to the
    /// platform chain. `state` is the store's state as the rules read it; its marker names the
    /// last record of the digests in force made before the enable.
    pub(crate) fn mark_enabled(&self, state: &TenancyState) {
        let mark = state.progress().and_then(|p| p.marker.pre_enable_in_force);
        let _ = self.pre_enable_in_force.set(mark);
        // Both records are written, also when `state` was read before the step wrote them.
        self.seen.set_enabled();
        self.enabled
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// The record of the digests in force the store's marker names, once the store is
    /// enabled: the only one an `[issuer]` signature vouches for.
    #[cfg(feature = "postgres")]
    pub(crate) fn pre_enable_in_force(&self) -> Option<attenuo_audit::InForceMark> {
        self.pre_enable_in_force.get().copied().flatten()
    }

    /// Tests: as a node that runs the store's rules before the platform chain is ready (a
    /// pending store, before the step that finishes it).
    #[cfg(test)]
    pub(crate) fn unmark_for_tests(&self) {
        self.enabled
            .store(false, std::sync::atomic::Ordering::Release);
    }

    /// Whether the store is enabled for tenancy, as this node last read it.
    pub(crate) fn is_enabled(&self) -> bool {
        self.enabled.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Whether a platform key is installed: with none, every platform chain route answers
    /// `platform_chain_not_ready`.
    pub(crate) fn holds_key(&self) -> bool {
        self.keys
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }

    /// Tests: forget the platform key installed, as a node that never installed one.
    #[cfg(test)]
    pub(crate) fn forget_key(&self) {
        *self
            .keys
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        *self
            .jwks
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    /// The signer of the platform key installed, if any.
    pub(crate) fn signer(&self) -> Option<attenuo_token::DetachedSigner> {
        self.keys
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|(s, _)| s.clone())
    }

    /// The checkpoint keys of the platform key installed, if any: what the platform's sets
    /// are checked with.
    #[cfg(feature = "postgres")]
    pub(crate) fn checkpoint_keys(&self) -> Option<attenuo_audit::CheckpointKeys> {
        self.keys
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|(_, k)| k.clone())
    }

    /// Note what the rules found at a start or a takeover: the key installed, and the store
    /// enabled when its state says so.
    pub(crate) fn note(&self, state: &TenancyState, keys: Option<&IssuerKeys>) {
        self.seen.set(state);
        if let Some(k) = keys {
            self.installed(k);
        }
        if matches!(state, TenancyState::Enabled(_)) {
            self.mark_enabled(state);
        }
    }
}

/// A refusal of the rules: `code: detail`.
#[derive(Debug)]
struct Refusal {
    code: &'static str,
    detail: String,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for Refusal {}

/// `code: detail`, the form of every refusal here.
fn refused(code: &'static str, detail: impl std::fmt::Display) -> anyhow::Error {
    anyhow::Error::new(Refusal {
        code,
        detail: detail.to_string(),
    })
}

/// A refusal of the store's tenancy state keeps its code in front.
fn state_error(e: AuditError) -> anyhow::Error {
    coded(e, "the store's tenancy state could not be read")
}

/// `e` with its code in front when it is a refusal of the tenancy rules, and with `what` when
/// it is a fault of the store.
fn coded(e: AuditError, what: &'static str) -> anyhow::Error {
    match e {
        AuditError::Tenancy { code, detail } => refused(code, detail),
        other => anyhow::Error::new(other).context(what),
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
    require(read_state(audit)?, rules)
}

/// The store's state (rule 6a: its marker agrees with its chains).
fn read_state(audit: &dyn AuditStore) -> anyhow::Result<TenancyState> {
    audit.tenancy_state().map_err(state_error)
}

/// Rules 5 and 6: `state`, when a server with `rules` may run on it.
fn require(state: TenancyState, rules: &StoreRules) -> anyhow::Result<TenancyState> {
    match (&state, rules.tenancy_on) {
        (TenancyState::NotEnabled, true) => Err(refused(
            TENANCY_STORE_NOT_ENABLED,
            "the store is not enabled for tenancy: run `attenuo store enable-tenancy` with \
             every server stopped",
        )),
        (TenancyState::Pending(_) | TenancyState::Enabled(_), false) => Err(refused(
            TENANCY_REQUIRED_BY_STORE,
            "the store was enabled for tenancy (`attenuo store enable-tenancy`), which cannot \
             be undone: only a server with [tenancy] enabled = true may run on it. Set [tenancy] \
             enabled = true, with the directory of the tenants and the place of their keys, or \
             restore the backup made before it was enabled",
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
    let key = judge_key(state, read, others)?;
    if let (PlatformKey::Use(keys), Some(p)) = (&key, state.progress()) {
        if !p.platform_done {
            // A key already there on a store whose platform chain is empty is taken up: the
            // step made it before a stop, or the operator put it there. It is logged here, and
            // the first record names it, so the chain says which key started it.
            tracing::warn!(
                kid = %keys.issuer.detached_signer().kid(),
                "the platform chain's signing key found in place is taken up; the platform \
                 chain's first record will name it"
            );
        }
    }
    Ok(key)
}

/// Rule 7 itself, without the log line of a key taken up.
fn judge_key(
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
        // The server keeps no list of the keys it made, so it cannot tell a key lost from one
        // it never made (a first record someone else wrote): the text names both.
        Ok(None) => Err(refused(
            PLATFORM_KEY_UNAVAILABLE,
            format!(
                "the platform chain's signing key is missing; its first record names the key \
                 `{}`. The key is made only once, when tenancy is turned on: put that key back \
                 from a copy. If no copy of it exists (it was lost, or this store's servers \
                 never made it), the store cannot start: restore it from a backup made before \
                 tenancy was turned on and turn tenancy on again",
                progress.platform_kid().unwrap_or("(not kept)")
            ),
        )),
        Ok(Some(_)) if progress.platform_done && progress.platform_kid().is_none() => {
            // The first record is gone (a prune past it): nothing names the key the chain was
            // started with, so no key can be bound to the chain. This build never prunes the
            // platform chain; a build that does must bind the key to what the prune left.
            Err(refused(
                PLATFORM_KEY_MISMATCH,
                "the platform chain's first record is not kept, so the platform key cannot be \
                 told to be the one the chain was started with",
            ))
        }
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
                        "the key `{k}` of the platform chain is a key of the default tenant, \
                         of a tenant, or of the store's own chain; the platform chain signs \
                         with a key of its own only"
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

/// Put `keys` on the platform chain of `audit`: its signer, and trust in its keys alone. First
/// every kid of `keys` is held to the store's strict check
/// ([`attenuo_audit::AuditChainsIn::chain_check_kids`]): a key another chain signs with or
/// trusts, one it keeps under a ceiling after dropping it included, refuses the keys and
/// nothing is set (the signer and the trust in force before stay). Setting the signer alone
/// would let such a key through, and putting the trust in force would take it from that
/// chain, whose rows it signed would then read as unsigned. Then the signer and the trust
/// are set, as `set_keys` says.
///
/// # Errors
///
/// `platform_key_shared` when the store holds the key for another chain; a store fault.
pub(crate) fn install(audit: &dyn AuditStore, keys: &IssuerKeys) -> anyhow::Result<()> {
    install_with(audit, keys, &|| Ok(()))
}

/// [`install`], with `before_trust` run between the signer and the trust (tests: a store
/// fault there).
pub(crate) fn install_with(
    audit: &dyn AuditStore,
    keys: &IssuerKeys,
    before_trust: &dyn Fn() -> Result<(), AuditError>,
) -> anyhow::Result<()> {
    let kids: Vec<String> = kids_of(keys).into_iter().collect();
    let checked = audit.chain_check_kids(&TenantId::platform(), &kids);
    shared_or(checked).and_then(|()| set_keys_with(audit, keys, before_trust))
}

/// [`install`]'s refusal of a key another chain holds, as against a store fault: its text is
/// `platform_key_shared: <why>`.
#[derive(Debug)]
pub(crate) struct KeyShared(String);

impl std::fmt::Display for KeyShared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{PLATFORM_KEY_SHARED}: {}", self.0)
    }
}

impl std::error::Error for KeyShared {}

/// Tests: the error [`install`] gives for a key another chain holds.
#[cfg(test)]
pub(crate) fn key_shared_for_tests(why: &str) -> anyhow::Error {
    anyhow::Error::new(KeyShared(why.to_owned()))
}

/// Whether [`install`] failed because another chain holds one of the keys ([`KeyShared`]),
/// not for a store fault.
pub(crate) fn is_key_shared(e: &anyhow::Error) -> bool {
    e.downcast_ref::<KeyShared>().is_some()
}

/// The signer, then the trust, of [`install`]. When the trust cannot be set (another chain
/// took one of the keys since the check, or a store fault), the signer just set is taken off
/// again and the trust put back as it was, so the chain never has a signer without the trust
/// that goes with it: the loader of the rollback check ([`load_missing_key`]) and the check
/// itself then agree on what the chain holds. When the keys replace others (a takeover), the
/// signer in force before is not put back (the store hands no signer out): the chain is left
/// with no signer and the trust it had, which fails closed, and the takeover that called this
/// is refused.
///
/// # Errors
///
/// As [`install`].
#[cfg(test)]
pub(crate) fn set_keys(audit: &dyn AuditStore, keys: &IssuerKeys) -> anyhow::Result<()> {
    set_keys_with(audit, keys, &|| Ok(()))
}

fn set_keys_with(
    audit: &dyn AuditStore,
    keys: &IssuerKeys,
    before_trust: &dyn Fn() -> Result<(), AuditError>,
) -> anyhow::Result<()> {
    let platform = TenantId::platform();
    let trust_before = audit.chain_trust(&platform);
    let set = audit
        .chain_set_signer(&platform, Some(keys.issuer.detached_signer()))
        .map(drop)
        .and_then(|()| {
            before_trust()
                .and_then(|()| {
                    audit.chain_apply_trust(
                        &platform,
                        attenuo_audit::CheckpointTrust::of_keys(&keys.checkpoint_keys),
                    )
                })
                .inspect_err(|_| {
                    let undone = audit
                        .chain_set_signer(&platform, None)
                        .and_then(|_| audit.chain_apply_trust(&platform, trust_before.clone()));
                    if let Err(e) = undone {
                        tracing::warn!(
                            error = %e,
                            "the platform chain's signer and trust could not be put back after \
                             its trust was refused"
                        );
                    }
                })
        });
    shared_or(set)
}

/// `platform_key_shared` for a key another chain holds; any other error as a store fault.
fn shared_or(r: Result<(), AuditError>) -> anyhow::Result<()> {
    match r {
        Ok(()) => Ok(()),
        Err(AuditError::KeyOfAnotherChain(why)) => Err(anyhow::Error::new(KeyShared(why))),
        Err(e) => Err(anyhow::Error::new(e).context("the platform chain's key was not set")),
    }
}

/// Read the platform key from `source`, as `platform`'s `[issuer]` settings say. Blocking.
pub(crate) fn read_key(
    source: &KeySource,
    platform: &crate::config::Config,
    metrics: &Arc<crate::metrics::Metrics>,
) -> PlatformRead {
    let config = crate::state::issuer_config(platform).map_err(|e| KeyLoadError::of_signer(&e))?;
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

/// Make the platform key ([`make_key`]) and hold what was made, or found made meanwhile by
/// another process, to rule 7 like a key read: it must not be a key of another chain
/// (`others`) and must hold the key the platform chain's first record names, if any.
///
/// # Errors
///
/// The refusals of [`make_key`] and [`check_key`].
pub(crate) fn make_checked(
    state: &TenancyState,
    source: &KeySource,
    platform: &crate::config::Config,
    metrics: &Arc<crate::metrics::Metrics>,
    others: &BTreeSet<String>,
) -> anyhow::Result<IssuerKeys> {
    judge_made(state, make_key(source, platform, metrics)?, others)
}

/// Rule 7 for the key [`make_key`] answered.
fn judge_made(
    state: &TenancyState,
    made: IssuerKeys,
    others: &BTreeSet<String>,
) -> anyhow::Result<IssuerKeys> {
    match judge_key(state, Ok(Some(made)), others)? {
        PlatformKey::Use(k) => Ok(*k),
        PlatformKey::Make => Err(refused(
            PLATFORM_KEY_UNAVAILABLE,
            "the platform key made could not be read back",
        )),
    }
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
    let out = attenuo_audit::complete_enable(&**audit, kid, now, checkpoints, &mut hook).map_err(
        |e| {
            coded(
                e,
                "the step that turns tenancy on for this store could not be finished",
            )
        },
    )?;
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
/// the default tenant's kids, `default_keys`, and, until the platform chain's first record is
/// written, those of each tenant's key read for the start, `tenant_keys`). Answers the state
/// and what is left to do with the key; the kids of a key to use are added to
/// `platform_kids`, so no tenant may claim them. The key is not installed here: the start
/// gives each tenant's chain its keys first, then installs it ([`install_at_start`]), so the
/// store's check sees every key a tenant's chain holds, under a ceiling too.
///
/// # Errors
///
/// The rules' refusals.
pub(crate) fn before_signer(
    audit: &dyn AuditStore,
    rules: &StoreRules,
    read: Option<PlatformRead>,
    default_keys: &BTreeSet<String>,
    tenant_keys: &BTreeSet<String>,
    platform_kids: &mut BTreeSet<String>,
) -> anyhow::Result<(TenancyState, Option<PlatformKey>)> {
    let state = check_store(audit, rules)?;
    if !rules.tenancy_on {
        return Ok((state, None));
    }
    let read = read.unwrap_or(Ok(None));
    let mut others = default_kids(audit, default_keys);
    // Until the platform chain's first record names the platform key, a tenant's key there is
    // refused. Once it does, the key is the platform's, and a tenant that claims it is refused
    // instead (`tenant_key_shared`).
    if !state.progress().is_some_and(|p| p.platform_done) {
        others.extend(tenant_keys.iter().cloned());
    }
    let key = check_key(&state, read, &others)?;
    if let PlatformKey::Use(keys) = &key {
        platform_kids.extend(kids_of(keys));
    }
    Ok((state, Some(key)))
}

/// Install the key [`before_signer`] answered to use, once each tenant's chain has its keys.
///
/// # Errors
///
/// As [`install`]: `platform_key_shared` for a key a tenant's chain holds.
pub(crate) fn install_at_start(
    audit: &dyn AuditStore,
    state: &TenancyState,
    key: Option<&PlatformKey>,
    chain: &PlatformChain,
) -> anyhow::Result<()> {
    let installed = match key {
        Some(PlatformKey::Use(keys)) => {
            install(audit, keys)?;
            Some(&**keys)
        }
        _ => None,
    };
    chain.note(state, installed);
    Ok(())
}

/// What a SQLite start does once the signer runs: on a pending store, make the platform key
/// when it is missing, install it, and finish turning tenancy on.
///
/// # Errors
///
/// The key's and the step's refusals.
#[allow(clippy::too_many_arguments)]
pub(crate) fn finish_at_start(
    audit: &Arc<dyn AuditStore>,
    rules: &StoreRules,
    state: &TenancyState,
    key: Option<PlatformKey>,
    tenancy: &crate::tenancy::Tenancy,
    metrics: &Arc<crate::metrics::Metrics>,
    default_keys: &BTreeSet<String>,
    now: time::OffsetDateTime,
    chain: &PlatformChain,
) -> anyhow::Result<()> {
    let TenancyState::Pending(_) = state else {
        return Ok(());
    };
    let keys = match key {
        Some(PlatformKey::Use(k)) => *k,
        Some(PlatformKey::Make) => {
            let others = default_kids(&**audit, default_keys);
            let k = make_checked(
                state,
                tenancy.key_source(),
                tenancy.platform(),
                metrics,
                &others,
            )?;
            install(&**audit, &k)?;
            k
        }
        None => return Ok(()),
    };
    let signer = keys.issuer.detached_signer().kid();
    complete(audit, &signer, now, true, &rules.place)?;
    chain.installed(&keys);
    chain.mark_enabled(state);
    Ok(())
}

/// The platform key a takeover read, to put on the platform chain once the takeover's digests
/// are compared ([`finish_takeover`]): the store's tenancy state then, the key, and the store's
/// place (for the step's test seams).
pub(crate) struct TakeoverKey {
    state: TenancyState,
    keys: IssuerKeys,
    place: String,
}

impl TakeoverKey {
    /// The cluster's digest of the key read (`platform-keys`): what the takeover compares with
    /// the digests in force, and records once it is on the chain.
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub(crate) fn digest(&self) -> String {
        crate::cluster_status::keys_digest(&self.keys)
    }

    /// The checkpoint keys of the key read: what the takeover checks the newest record of the
    /// digests in force with, as a node with the key installed does.
    #[cfg(feature = "postgres")]
    pub(crate) fn checkpoint_keys(&self) -> &attenuo_audit::CheckpointKeys {
        &self.keys.checkpoint_keys
    }

    /// The record of the digests in force the store's marker names (the last made before the
    /// enable), as [`PlatformChain::mark_enabled`] takes it.
    #[cfg(feature = "postgres")]
    pub(crate) fn pre_enable_in_force(&self) -> Option<attenuo_audit::InForceMark> {
        self.state
            .progress()
            .and_then(|p| p.marker.pre_enable_in_force)
    }
}

/// The takeover's re-run of the rules (D18 of the tenancy design), right after the version
/// check and the rollback check and before the DPoP fence: the rules of a start, and the
/// platform key read again (made on a pending store with an empty platform chain) and held to
/// rule 7. Nothing is put on the platform chain and nothing is written to it here: the key is
/// compared with the digests in force at the promotion, with every other set, and only then
/// judged, installed and, on a pending store, the step finished ([`finish_takeover`]). So a
/// takeover refused for its digests leaves the platform chain as it was. `None` with tenancy
/// off, where the state of the store is all that is read, and refused when it is pending or
/// enabled (a leader without tenancy would write the platform's records in the default chain).
///
/// # Errors
///
/// Why the takeover may not go on, as text: the node steps down.
pub(crate) async fn at_takeover(
    state: &Arc<crate::state::AppState>,
) -> Result<Option<TakeoverKey>, String> {
    // `None` only on a state the tests built with no rules at all.
    let Some(rules) = state.store_rules().cloned() else {
        return Ok(None);
    };
    state
        .blocking(move |s| {
            takeover_read(s, &rules).map_err(|e| {
                tracing::error!(error = %format!("{e:#}"), "takeover refused by the store's tenancy rules");
                format!("{e:#}")
            })
        })
        .await
}

/// Put the platform key a takeover read on the platform chain, once the takeover's digests
/// were compared with the ones in force and passed (or were accepted): the platform chain
/// judged under it first, then the key installed, then, on a pending store, the step that
/// finishes turning tenancy on, with no checkpoint asked for (the signer does not sign at the
/// new term before the takeover's keys are in force). Blocking.
///
/// # Errors
///
/// Why the takeover may not go on, as text: the node steps down.
pub(crate) fn finish_takeover(s: &crate::state::AppState, key: &TakeoverKey) -> Result<(), String> {
    let done = finish_step(s, key);
    if let Err(e) = &done {
        s.platform_chain().note_refusal(e);
    }
    done.map_err(|e| {
        tracing::error!(error = %format!("{e:#}"), "takeover refused by the store's tenancy rules");
        format!("{e:#}")
    })
}

/// The cluster's digest of the platform chain's key in force on this node (`platform-keys`,
/// `crate::cluster_status::platform_keys_in_memory`), read from the store's own chains.
pub(crate) fn keys_in_force_digest(s: &crate::state::AppState) -> String {
    crate::cluster_status::platform_keys_in_memory(&**s.unscoped_audit())
}

/// The kids no platform key may share on a running server: the default tenant's, the
/// store's own chain's, and those of every tenant's keys in force.
pub(crate) fn others_now(s: &crate::state::AppState, audit: &dyn AuditStore) -> BTreeSet<String> {
    let mut others = default_kids(
        audit,
        &kids_of(&s.tenants().default_tenant().keys.snapshot()),
    );
    for entry in s.tenants().keyring().values() {
        if let Ok(k) = entry.keys() {
            others.extend(kids_of(&k));
        }
    }
    others
}

/// What the full rollback check calls when it finds no key on the platform chain
/// ([`crate::rollback::FullCheck::load_platform_key_with`]): a node that started while the
/// store was pending holds no platform key, and another node may have made it and started the
/// chain since. Read the key, hold it to rules 5 to 7 as a start does, and install it; a
/// pending store whose platform chain is still empty needs none yet (only the step makes
/// one). Nothing without tenancy.
///
/// # Errors
///
/// Why the key could not be installed, as text: the check's run fails with it.
#[cfg(feature = "postgres")]
pub(crate) fn load_missing_key(s: &crate::state::AppState) -> Result<(), String> {
    let Some(rules) = s.store_rules().filter(|r| r.tenancy_on) else {
        return Ok(());
    };
    let audit = Arc::clone(s.unscoped_audit());
    // Keyed on the trust, as the check that calls it is: a chain that trusts a key has one.
    let has_key = || {
        let trust = audit.chain_trust(&TenantId::platform());
        let any = trust.kids().next().is_some();
        any
    };
    if has_key() {
        return Ok(());
    }
    let load = || -> anyhow::Result<()> {
        let state = read_state(&*audit)?;
        s.platform_chain().seen.set(&state);
        let state = require(state, rules)?;
        let tenancy = s
            .tenancy()
            .context("tenancy is on, but the server holds no tenancy")?;
        let read = in_time(s, tenancy, read_key).and_then(|read| read);
        // From the check to the install, under the keyring lock, which every reload of a
        // tenant's or the platform's keys takes: none of them can put this key in force
        // elsewhere meanwhile. (The takeover's own install, `finish_step`, takes none: see
        // there.) Taken after the read, which may wait on Vault.
        let _keyring = s.tenants().lock_keyring();
        if has_key() {
            return Ok(());
        }
        if let PlatformKey::Use(k) = check_key(&state, read, &others_now(s, &*audit))? {
            install(&*audit, &k)?;
            s.platform_chain().installed(&k);
            tracing::info!(
                kid = %k.issuer.detached_signer().kid(),
                "the platform chain's key is installed: it was made after this node started"
            );
        }
        s.platform_chain().rules_passed();
        Ok(())
    };
    load().map_err(|e| {
        s.platform_chain().note_refusal(&e);
        format!("{e:#}")
    })
}

/// What the full rollback check calls when the keys this node holds do not verify the sink's
/// newest checkpoint of the platform chain
/// ([`crate::rollback::FullCheck::read_platform_key_again_with`]): the platform keys as they
/// are kept now, held to the store's rules and to rule 7 as at a start. Nothing is installed
/// or kept: they only judge that checkpoint, as the takeover's own step judges the chain
/// again under the key it reads, after its digests were compared ([`finish_takeover`]).
///
/// A reconnect runs on the lease's thread, which waits on no key service: there only key files
/// are read.
///
/// # Errors
///
/// Why the keys could not be read, or are refused, as text.
#[cfg(feature = "postgres")]
pub(crate) fn read_keys_again(
    s: &crate::state::AppState,
    when: crate::rollback::When,
) -> Result<attenuo_audit::CheckpointKeys, String> {
    let read = || -> anyhow::Result<attenuo_audit::CheckpointKeys> {
        let rules = s
            .store_rules()
            .filter(|r| r.tenancy_on)
            .context("tenancy is not on")?;
        let tenancy = s
            .tenancy()
            .context("tenancy is on, but the server holds no tenancy")?;
        may_read_again(tenancy.key_source(), when)?;
        let audit = Arc::clone(s.unscoped_audit());
        let state = require(read_state(&*audit)?, rules)?;
        let read = in_time(s, tenancy, read_key).and_then(|read| read);
        match check_key(&state, read, &others_now(s, &*audit))? {
            PlatformKey::Use(k) => Ok(k.checkpoint_keys.clone()),
            PlatformKey::Make => anyhow::bail!("the platform key is not made yet"),
        }
    };
    read().map_err(|e| format!("{e:#}"))
}

/// Whether [`read_keys_again`] reads the keys of `source` at `when`.
#[cfg(feature = "postgres")]
fn may_read_again(source: &KeySource, when: crate::rollback::When) -> anyhow::Result<()> {
    if when == crate::rollback::When::Reconnect && !matches!(source, KeySource::Directory(_)) {
        anyhow::bail!(
            "a platform key in Vault is read again at a takeover only: put the leader's \
             `[tenancy.vault.platform]` pin in this node's config and restart it"
        );
    }
    Ok(())
}

fn takeover_read(
    s: &crate::state::AppState,
    rules: &StoreRules,
) -> anyhow::Result<Option<TakeoverKey>> {
    if !rules.tenancy_on {
        check_store(&**s.unscoped_audit(), rules)?;
        return Ok(None);
    }
    let read = takeover_key(s, rules);
    match &read {
        Ok(_) => {
            s.platform_chain().rules_passed();
            s.platform_chain().troubles().make = false;
        }
        Err(e) => s.platform_chain().note_refusal(e),
    }
    read.map(Some)
}

/// Run `on_source` ([`read_key`] or [`make_key`]) for a takeover or the full rollback check, on
/// a thread of its own, and wait for it at most
/// [`KEY_READ_DEADLINE`](crate::tenancy::key_reload::KEY_READ_DEADLINE): key files or a Vault
/// that do not answer must not hold the takeover, or the thread that renews the lease, which
/// the check runs on. What a late one gives is dropped; a key it still makes on disk is found
/// there by the next takeover, as one made before a stop is.
///
/// # Errors
///
/// It was late, or earlier ones have not ended
/// ([`KeySource::not_read`](crate::tenancy::keys::KeySource::not_read)): the platform key could
/// not be read, so the takeover or the check fails and is tried again.
fn in_time<T: Send + 'static>(
    s: &crate::state::AppState,
    tenancy: &Arc<crate::tenancy::Tenancy>,
    on_source: impl FnOnce(&KeySource, &crate::config::Config, &Arc<crate::metrics::Metrics>) -> T
        + Send
        + 'static,
) -> Result<T, KeyLoadError> {
    let (from, metrics) = (Arc::clone(tenancy), Arc::clone(&s.metrics));
    let done = s.reload_reads.within_blocking(
        crate::reload_reads::PLATFORM_KEYS_AT_TAKEOVER,
        crate::tenancy::key_reload::KEY_READ_DEADLINE,
        move || {
            #[cfg(test)]
            {
                let hook = from
                    .before_key_read
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                if let Some(h) = hook {
                    h(attenuo_core::tenant::PLATFORM);
                }
            }
            on_source(from.key_source(), from.platform(), &metrics)
        },
    );
    done.map_err(|late| tenancy.key_source().not_read(&TenantId::platform(), &late))
}

/// [`takeover_read`] with tenancy on: the store's state, then the platform key.
fn takeover_key(s: &crate::state::AppState, rules: &StoreRules) -> anyhow::Result<TakeoverKey> {
    let audit = Arc::clone(s.unscoped_audit());
    let state = read_state(&*audit)?;
    s.platform_chain().seen.set(&state);
    let state = require(state, rules)?;
    let tenancy = s
        .tenancy()
        .context("tenancy is on, but the server holds no tenancy")?;
    let read = in_time(s, tenancy, read_key).and_then(|read| read);
    let others = others_now(s, &*audit);
    let keys = match check_key(&state, read, &others)? {
        PlatformKey::Use(k) => *k,
        PlatformKey::Make => in_time(s, tenancy, make_key)
            .unwrap_or_else(|late| Err(refused(PLATFORM_KEY_UNAVAILABLE, late)))
            .and_then(|made| judge_made(&state, made, &others))
            .inspect_err(|_| s.platform_chain().troubles().make = true)?,
    };
    // The tenants' keys are read again before this one is installed: held from them till then.
    s.platform_chain().set_read(kids_of(&keys));
    Ok(TakeoverKey {
        state,
        keys,
        place: rules.place.clone(),
    })
}

fn finish_step(s: &crate::state::AppState, key: &TakeoverKey) -> anyhow::Result<()> {
    let audit = Arc::clone(s.unscoped_audit());
    #[cfg(feature = "postgres")]
    if let Some(check) = s.leadership.full_check() {
        check
            .judge_tenant(&TenantId::platform(), &key.keys.checkpoint_keys)
            .map_err(|v| match v {
                attenuo_audit::RollbackVerdict::Rollback(why) => {
                    s.leadership.found_rollback(&why);
                    anyhow::anyhow!("{}: {why}", crate::rollback::ROLLBACK_DETECTED)
                }
                attenuo_audit::RollbackVerdict::Unavailable(why) => {
                    s.platform_chain().troubles().rules = true;
                    anyhow::anyhow!(
                        "{PLATFORM_KEY_UNAVAILABLE}: the platform chain cannot be judged under \
                         its key: {why}"
                    )
                }
            })?;
    }
    // Without the keyring lock. No reload of another term runs now (`Leadership::may_change`),
    // the takeover's own reloads are done, and a hold only takes keys away. The key's `kid`s
    // were held from every tenant and the default tenant since the key was read
    // (`PlatformChain::read_kids`), and the store refuses a key another chain holds.
    install(&*audit, &key.keys)?;
    s.platform_chain().installed(&key.keys);
    if matches!(key.state, TenancyState::Pending(_)) {
        complete(
            &audit,
            &key.keys.issuer.detached_signer().kid(),
            s.now(),
            false,
            &key.place,
        )?;
    }
    // Both records are written: the platform's records go to the platform chain from now on.
    s.platform_chain().mark_enabled(&key.state);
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

#[cfg(test)]
#[path = "platform_tests.rs"]
pub(crate) mod platform_tests;

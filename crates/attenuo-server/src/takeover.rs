//! The takeover reload (ADR-0037 section 2, its first takeover step; plan PR 7b-1): a node
//! that enters a new term re-reads every file set an `/admin/*/reload` route covers before it
//! serves a request of that term, so it enforces what the files say now, not what it loaded
//! at start. A reload the old leader made is in the files; a standby cannot make one (the
//! reload routes are leader-only), so it makes them all when it takes over.
//!
//! Each reload runs as its route would, with its audit record, as the operator
//! [`TAKEOVER_OPERATOR`]: the `[issuer]` keys first, then policies, `[[admin.operators]]`,
//! `[[agents]]` and `[[peps]]` (with their CRLs), the `[server.tls]` certificate, and, with
//! `[tenancy]` on, the platform guard (`POST /admin/guard/reload`, plan PR 9), the tenants
//! directory (`POST /admin/tenants/reload`) and then every
//! tenant's keys, read again and failing closed
//! (`tenancy::key_reload::reread_for_takeover`). The
//! keys come first so that the checkpoints of the takeover's own records, and of everything
//! after, are signed with the key the file names, and so that the node trusts the keys the
//! file lists (current and previous), and no others (a key the file dropped vouches only for
//! the rows it signed before the drop), before it checks a checkpoint another node signed.
//! The stores' checkpoint signer and drain do not run at the new epoch until the takeover's
//! digest check passed ([`crate::cluster::Leadership::keys_in_force`], called by the
//! promotion): a standby whose keys file is stale must not sign with a key the cluster
//! dropped before its takeover is refused. A set that is not configured
//! (`reload_unavailable`) is skipped.
//!
//! **What the takeover trusts.** It enforces the files on this node's own disk, and on Postgres
//! only when their digests are the ones the last leader recorded as in force
//! (`crate::cluster_status`, plan PR 7b-2a): a node whose disk is behind does not serve. The
//! records of the reloads are held back; once the digests of what the reload put in force are
//! checked, the promotion record (`cluster.promote`) is written, in one transaction with those
//! digests as the ones in force at the new epoch, and it lists the reloads (`reloads`) in place of
//! records of their own. The checks of a reload that guard against a file that lowers trust by
//! mistake (a dropped signing key, a dropped audit key, an empty agent list) are waived here, as
//! less trust is the safe side; the check that the file is this server's at all
//! (`config_file_mismatch`) is not waived.
//!
//! **Before the reload** (plan PR 7b-2b) the takeover checks that this build may lead on the schema
//! and record format the database holds now (ADR-0037 section 9; a migration may have run while the
//! node waited), then runs the full rollback check (section 7, on Postgres: no record is chained
//! onto a database that lost commits), and takes the DPoP fence (section 2, step 5): it reads the
//! liveness marker the last leader left, refuses every proof with `iat` at or before it, and writes
//! its own marker. Any of them failing fails the takeover before anything is written. A DPoP fence
//! raised by a takeover that fails later stays raised: it only refuses more. The users' sign-ins at
//! tools end before the reload too, where the database is in another place than the one they were
//! written in (`crate::restored::end_sign_ins`, on Postgres), and they stay ended.
//!
//! **A refused takeover changes nothing in memory.** Any refusal fails the takeover, and so do a
//! panic and a reload cut off at its time limit: the stores' admission is withdrawn, then what the
//! sets reloaded before put in force is put back (the trusted checkpoint keys too, exactly, and the
//! TLS certificate), so the node holds what it held before; it does not serve, steps down, and
//! tries again later ([`crate::cluster::Leadership::ensure_ready`]). The one thing that does not
//! come back is the delegated token keys of an earlier term, which the takeover drops first: a
//! node that does not lead holds none (`crate::delegated_keys`). The put back runs on the
//! blocking pool (setting the audit signer waits for a checkpoint transaction). On Postgres one
//! refusal record (`cluster.promote`, decision `deny`) lists the sets reloaded before the refusal
//! and the refused one. A reload cut off while its last step runs on the blocking pool cannot swap
//! that set after the put back: each swap is checked by `Leadership::change_memory`, which refuses
//! the takeover's own work once the takeover ended.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Extension, State};

use crate::error::ApiError;
use crate::operators::{AdminIdentity, AdminRole};
use crate::routes::extract::Body;
use crate::state::AppState;
use crate::tenant::TenantCtx;

/// The operator name the takeover reload's audit records carry
/// (`urn:attenuo:admin:cluster.takeover`).
pub const TAKEOVER_OPERATOR: &str = "cluster.takeover";

/// Make `state`'s leadership run [`reload_files`] at each new term, and put back what a
/// failed one changed. Nothing on a single node.
pub(crate) fn install(state: &Arc<AppState>) {
    if state.leadership.is_single() {
        return;
    }
    // What was in force before the reload that runs now: taken when it starts, put back when
    // it failed (a refusal, a panic, or the time limit: the leadership calls the undo after
    // it withdrew the stores' admission), dropped when it succeeded.
    let before: Arc<std::sync::Mutex<Option<InForce>>> = Arc::default();
    let weak = Arc::downgrade(state);
    let kept = Arc::clone(&before);
    state.leadership.install_takeover(Box::new(move |pair| {
        let weak = weak.clone();
        let kept = Arc::clone(&kept);
        Box::pin(async move {
            let Some(state) = weak.upgrade() else {
                return Err("the server is stopping".to_owned());
            };
            // A new term on this node: every grant of a tenant's access ends first (each is
            // also live in its own term only), whatever the takeover does next.
            state.admin_access.clear();
            // And no delegated token key of an earlier term is trusted from here on: another
            // leader may have withdrawn it. The keys that are still in force come back with
            // their rows ([`take_token_keys`]), before the node serves if they can be read.
            state
                .blocking(|s| s.delegated_keys().begin_term())
                .await
                .map_err(|e| format!("the delegated token keys of an earlier term: {e:#}"))?;
            // Before anything is written or changed: a schema or record format this build
            // may not lead on (ADR-0037 section 9), then the full rollback check (section 7:
            // nothing may be chained onto a database that lost commits), then the store's
            // encryption rules (ADR-0040) and its tenancy rules again, with the end of turning
            // tenancy on (ADR-0039 section 6), then the DPoP fence (section 2, step 5).
            crate::cluster_status::check_versions(&state).await?;
            let keyless = crate::cluster_status::KeylessToTell::new(&state);
            let rollback_check = crate::cluster_status::takeover_rollback_check(&state).await?;
            check_encryption_again(&state).await?;
            // Then the users' sign-ins at tools, which end where the database is in another place
            // than the one they were written in (ADR-0046): before the node serves one, and written
            // down only once the promotion is.
            #[cfg(feature = "postgres")]
            let ended_sign_ins = crate::restored::end_sign_ins(&state).await?;
            // The platform key is read and held to the rules here, and put on the platform
            // chain only at the promotion, once every digest was compared.
            let platform = crate::tenancy::platform::at_takeover(&state).await?;
            take_dpop_fence(&state).await?;
            *kept
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(InForce::take(&state));
            // The reload's records are held back: after the reload, the digest check, then the
            // promotion record, which lists them, with the record of the digests in force
            // (`crate::cluster_status`).
            crate::cluster_status::begin_holding(&state);
            let reloaded = reload_files(&state).await;
            drop(keyless);
            if let Err(e) = reloaded {
                crate::cluster_status::reload_failed(&state, pair, &e).await;
                return Err(e);
            }
            // Each tenant's share of replay markers counts the live markers its requests
            // recorded, on whichever node, before this node serves (ADR-0039 section 7).
            if let Err(e) = seed_replay_shares(&state).await {
                crate::cluster_status::reload_failed(&state, pair, &e).await;
                return Err(e);
            }
            crate::cluster_status::promote(&state, pair, rollback_check, platform).await?;
            #[cfg(feature = "postgres")]
            if let Some(ended) = ended_sign_ins {
                crate::restored::record_ended_sign_ins(&state, ended).await;
            }
            take_token_keys(&state).await;
            Ok(())
        })
    }));
    let weak = Arc::downgrade(state);
    state
        .leadership
        .install_takeover_undo(Box::new(move |succeeded| {
            let taken = before
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            if let (false, Some(before), Some(state)) = (succeeded, taken, weak.upgrade()) {
                before.restore(&state);
            }
        }));
    install_reconnect_hold(state);
    install_platform_key_load(state);
    install_issuer_keys_read(state);
}

/// Have the full rollback check read the `[issuer]` keys again when those this node trusts do
/// not verify what the default chain's check read (`FullCheck::read_issuer_keys_again_with`):
/// the leader was given a new key since. Nothing is installed: [`reload_files`] does that, once
/// the check passed.
fn install_issuer_keys_read(state: &Arc<AppState>) {
    #[cfg(feature = "postgres")]
    {
        let (Some(check), Ok(runtime)) = (
            state.leadership.full_check(),
            tokio::runtime::Handle::try_current(),
        ) else {
            return;
        };
        let weak = Arc::downgrade(state);
        check.read_issuer_keys_again_with(Box::new(move |when| {
            let Some(state) = weak.upgrade() else {
                return Err("the server is stopping".to_owned());
            };
            // The check runs on a thread that may wait: the lease's own, or the blocking pool. A
            // stop joins the lease's thread from the blocking pool, while the runtime runs.
            runtime.block_on(crate::issuer_keys::read_again(&state, when))
        }));
    }
    #[cfg(not(feature = "postgres"))]
    let _ = state;
}

/// The start rules of `[encryption]` about the store, again: encryption may have been turned on
/// for it since this node started ([`crate::encryption::of_server::OfServer::check_again`]).
async fn check_encryption_again(state: &Arc<AppState>) -> Result<(), String> {
    state
        .blocking(|s| s.encryption().check_again())
        .await
        .map_err(|e| {
            tracing::error!(error = %format!("{e:#}"), "takeover refused: the store's encryption");
            format!("encryption: {e:#}")
        })
}

/// With tenancy on, have the full rollback check hold a tenant whose chain it cannot judge
/// under its keys when the lease's connection is opened again, rather than keep the node from
/// renewing for good (`FullCheck::hold_at_reconnect`): the hold runs on a task of its own
/// (`crate::tenancy::hold_tenants`), since the check runs on the lease's thread, and the check
/// passes at a later run, once the hold has taken the keys.
fn install_reconnect_hold(state: &Arc<AppState>) {
    #[cfg(feature = "postgres")]
    {
        let (Some(_), Some(check), Ok(runtime)) = (
            state.tenancy(),
            state.leadership.full_check(),
            tokio::runtime::Handle::try_current(),
        ) else {
            return;
        };
        let weak = Arc::downgrade(state);
        check.hold_at_reconnect(Box::new(move |held| {
            let Some(state) = weak.upgrade() else {
                return;
            };
            runtime.spawn(async move {
                state
                    .blocking(move |s| crate::tenancy::hold_tenants(s, held))
                    .await;
            });
        }));
    }
    #[cfg(not(feature = "postgres"))]
    let _ = state;
}

/// With tenancy on, have the full rollback check install the platform chain's key when it
/// finds none, before it judges that chain (`FullCheck::load_platform_key_with`), at a
/// takeover and at a reconnect alike: a node that started while the store was pending holds
/// no platform key, and another node may have made it since. The key is held to the rules of
/// a start (`crate::tenancy::platform::load_missing_key`); the check still judges the chain
/// under it, and fails when it cannot be installed. And have it read the keys again, and
/// install nothing, when those the node holds do not verify the sink's newest checkpoint of
/// that chain (`FullCheck::read_platform_key_again_with`): the leader rotated the key since.
fn install_platform_key_load(state: &Arc<AppState>) {
    #[cfg(feature = "postgres")]
    {
        // Every server runs the store's rules: only with tenancy on is there a platform key.
        let (true, Some(check)) = (
            state.platform_records_required(),
            state.leadership.full_check(),
        ) else {
            return;
        };
        let chain = state.platform_chain_shared();
        check.tell_platform_judged(Box::new(move |judged| chain.judged_by_the_check(judged)));
        let weak = Arc::downgrade(state);
        check.load_platform_key_with(Box::new(move || {
            let Some(state) = weak.upgrade() else {
                return Err("the server is stopping".to_owned());
            };
            crate::tenancy::platform::load_missing_key(&state)
        }));
        let weak = Arc::downgrade(state);
        check.read_platform_key_again_with(Box::new(move |when| {
            let Some(state) = weak.upgrade() else {
                return Err("the server is stopping".to_owned());
            };
            crate::tenancy::platform::read_keys_again(&state, when)
        }));
    }
    #[cfg(not(feature = "postgres"))]
    let _ = state;
}

/// The takeover's DPoP fence (ADR-0037 section 2, step 5; plan PR 7b-2b): read the liveness
/// marker the last leader left (at the new epoch, so the old leader can no longer raise it),
/// refuse from now on every proof with `iat` at or before it, and write this node's marker
/// ahead of the clock before the node serves. Every proof the old leader accepted had its
/// `iat` at or before a marker it had committed, so none of them is accepted here again,
/// whatever the replay caches of the two nodes held. Without a marker kept (no liveness on
/// this node), nothing. Nothing either on a SQLite file (a test leadership there): the file's
/// single-writer lock lets no other process write in, and the restart fence taken at start
/// already covers the process before this one, while the marker in the file is this
/// process's own, which would only fence this node against itself.
///
/// # Errors
///
/// The marker cannot be read or written: the takeover fails, and the node does not serve.
async fn take_dpop_fence(state: &Arc<AppState>) -> Result<(), String> {
    if state.dpop.liveness().is_none() || state.store_fence().is_some() {
        return Ok(());
    }
    state
        .blocking(|s| {
            let marker = s
                .unscoped_leases()
                .dpop_max_iat()
                .map_err(|e| format!("the DPoP liveness marker could not be read: {e}"))?;
            if let Some(b) = marker {
                s.dpop.raise_fence(b);
            }
            let now = s.now().unix_timestamp();
            if let Some(live) = s.dpop.liveness() {
                live.extend(now)
                    .map_err(|e| format!("the DPoP liveness marker could not be written: {e}"))?;
            }
            if let Some(b) = marker.filter(|&b| b >= now) {
                tracing::info!(
                    marker = b,
                    seconds = b.saturating_add(1).saturating_sub(now),
                    "takeover: DPoP proofs with iat at or before `marker` are refused \
                     (invalid_dpop_proof), since the last leader may have accepted them"
                );
            }
            Ok(())
        })
        .await
}

/// The longest a takeover waits for the delegated token keys ([`take_token_keys`]). The reads
/// before it may take 55 s of the takeover's 60 (`crate::tenancy::key_reload`), so this does not
/// add up with them: the wait is also never more than half of the time that is left.
const TOKEN_KEYS_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// How long a takeover that has `left` of its time waits for them.
fn token_keys_wait(left: std::time::Duration) -> std::time::Duration {
    (left / 2).min(TOKEN_KEYS_WAIT)
}

/// The delegated token keys of the new term (ADR-0041 section 2, `crate::delegated_keys`): the
/// rows in force, the old leader's among them, so that the tokens it issued verify here from the
/// first request on, and then, where such keys sign the tokens, a key of this node. The keys
/// reload put the issuer keys of the file in force before this, and the promotion is recorded:
/// the record of the new key comes after it, at the new epoch.
///
/// It fails no takeover. A key service that is away stops the issuing of tokens, not the checks
/// of those that were issued, and a node that serves without a key is of more use than none. So
/// it waits for a short time only, and less when little of the takeover's own time is left; the
/// thread of the keys goes on with what was not done, and says so.
async fn take_token_keys(state: &Arc<AppState>) {
    let wait = token_keys_wait(state.leadership.takeover_time_left());
    let keys = state.blocking(|s| s.delegated_keys().take_over());
    if tokio::time::timeout(wait, keys).await.is_err() {
        tracing::warn!(
            waited_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
            "takeover: the delegated token keys are not there yet; this node serves without them \
             until they are"
        );
    }
}

/// Count each tenant's share of replay markers again from the database
/// ([`crate::replay::ReplayCache::seed_from_store`]), at the new epoch, after the tenants
/// reload put the shares of the tenants on disk in force: the markers another node recorded
/// for a tenant count against its share here too.
///
/// # Errors
///
/// The markers cannot be read: the takeover fails, and the node does not serve.
async fn seed_replay_shares(state: &Arc<AppState>) -> Result<(), String> {
    state
        .blocking(|s| {
            s.replay
                .seed_from_store(s.now())
                .map_err(|e| format!("the tenants' replay markers could not be counted: {e}"))
        })
        .await
}

/// The identity the takeover's records carry (operator [`TAKEOVER_OPERATOR`]).
pub(crate) fn who() -> AdminIdentity {
    AdminIdentity {
        name: TAKEOVER_OPERATOR.to_owned(),
        role: AdminRole::Admin,
        // Never checked: the takeover calls the reload handlers itself, past `require_admin`.
        scope: crate::operators::AdminScope::Unscoped,
        expires_at: None,
        sso: None,
        credential: None,
    }
}

/// `Ok` for a reload that was made or had nothing to reload; the set and its refusal otherwise.
fn outcome<T>(set: &str, r: Result<T, ApiError>) -> Result<(), String> {
    match r {
        Ok(_) => Ok(()),
        Err(e) if e.stable_code() == "reload_unavailable" => Ok(()),
        Err(e) => Err(format!("{set}: {} ({})", e.stable_code(), e.detail)),
    }
}

/// What the reloads of a takeover may change in memory, as it was before them.
struct InForce {
    policy: Arc<attenuo_policy::PolicyEngine>,
    loaded: Arc<crate::state::LoadedPolicies>,
    operators: Arc<crate::operators::AdminCredentials>,
    clients: Arc<crate::clientauth::ClientSets>,
    keys: Arc<crate::issuer_keys::IssuerKeys>,
    /// The limit of `max_signatures_per_second` of the external signer (the keys reload changes
    /// it).
    signature_rate: Option<u32>,
    /// What the audit log trusted for checkpoints and anchors, ceilings included.
    trust: attenuo_audit::CheckpointTrust,
    /// The `[server.tls]` certificate in force (the TLS reload is the last step, but the
    /// digest check after it can still refuse the takeover).
    tls: Option<Arc<crate::tls::Material>>,
    /// The `[admin_ui.tls]` certificate in force (the same TLS reload swaps it).
    console_tls: Option<Arc<crate::tls::Material>>,
    /// The `[admin_ui.scim.tls]` certificate in force (the same TLS reload swaps it).
    scim_tls: Option<Arc<crate::tls::Material>>,
    /// The tenants other than the default (the tenants reload, with `[tenancy]` on).
    tenants: Arc<crate::tenancy::Tenants>,
    /// Their keys, which the tenants reload reads for the tenants it adds or changes.
    keyring: Arc<crate::tenancy::keys::Keyring>,
    /// The platform guard (the guard reload, with `[tenancy]` on).
    guard: Arc<crate::tenant::GuardInForce>,
    /// The console's role mappings (`[[admin_ui.oidc.roles]]`, which the operators reload
    /// swaps), with console sign-in on.
    console_roles: Option<Arc<Vec<crate::config::ConsoleRoleMapping>>>,
    /// The provider's tokens (`[[admin_ui.scim.tokens]]`, which the operators reload swaps),
    /// with `[admin_ui.scim]` on.
    scim_tokens: Option<Arc<crate::console_scim::ScimTokens>>,
}

impl InForce {
    fn take(state: &AppState) -> Self {
        // The default tenant's sets, and the snapshot of the others the tenants reload
        // replaces.
        let tenant = state.tenants().default_tenant();
        Self {
            policy: tenant.pipeline.policy().snapshot(),
            loaded: tenant.loaded_policies.snapshot(),
            operators: state.admin_credentials.snapshot(),
            clients: tenant.clients.snapshot(),
            keys: tenant.keys.snapshot(),
            signature_rate: state.signature_limiter.rate(),
            trust: state.unscoped_audit().checkpoint_trust(),
            tls: state.main_tls.as_ref().map(|t| t.current()),
            console_tls: state.console_tls.as_ref().map(|t| t.current()),
            scim_tls: state.scim_tls.as_ref().map(|t| t.current()),
            tenants: state.tenants().others(),
            keyring: state.tenants().keyring(),
            guard: state.tenants().guard_in_force(),
            console_roles: state.console_oidc().map(|o| o.roles()),
            scim_tokens: state.console_scim().map(|s| s.tokens()),
        }
    }

    /// Put every set back as it was, the TLS certificates too, and the trusted checkpoint keys
    /// exactly as they were: a key the failed reload's file added is not trusted after, even
    /// if it signed a row meanwhile.
    fn restore(self, state: &AppState) {
        // The key that signs the log, which is not the issuer key where there is an audit key.
        let own_signer = self.keys.issuer.detached_signer();
        // The keys of the platform and the tenants go back under the keyring lock, as every
        // change of them is made, taken before the store's signer lock (the lock order of
        // `TenantRegistry::lock_keyring`).
        let _keyring = state.tenants().lock_keyring();
        // The tenants' chain keys first, as they were: the store refuses the platform's old
        // key while a tenant's chain the failed takeover re-read holds it.
        let taken = state.tenants().keyring();
        // One refused its keys here is refused them again below, and held.
        drop(crate::state::install_chain_keys(
            state,
            &self.keyring,
            &taken,
        ));
        // Blocking (it waits for a checkpoint transaction that holds the key): made before
        // the leadership's lock, and committed under it. The undo runs on the blocking pool.
        let signer = if state.unscoped_audit().checkpoint_signer_kid() == Some(own_signer.kid()) {
            None
        } else {
            match state.unscoped_audit().prepare_checkpoint_signer(own_signer) {
                Ok(s) => Some(s),
                Err(e) => {
                    tracing::error!(error = %e, "the audit checkpoint signer was not put back");
                    None
                }
            }
        };
        let tenant = state.tenants().default_tenant();
        let mut replaced = None;
        let put_back = state.leadership.put_back_memory(|c| {
            tenant.pipeline.policy().swap(self.policy, c);
            tenant.loaded_policies.replace(c, self.loaded);
            state.admin_credentials.swap(self.operators, c);
            tenant.clients.swap(self.clients, c);
            tenant.keys.put_back(self.keys, c);
            if let Some(Err(e)) = signer.map(attenuo_audit::SignerSwap::commit) {
                tracing::error!(error = %e, "the audit checkpoint signer was not put back");
            }
            state.signature_limiter.set_rate(self.signature_rate);
            // The checkpoint keys trusted before, as they were, and no key the failed
            // reload's file added.
            state.unscoped_audit().apply_checkpoint_trust(self.trust);
            if let (Some(tls), Some(material)) = (&state.main_tls, self.tls) {
                let not_after = material.not_after_unix();
                tls.put_back(material, c);
                state.metrics.tls_certificate_not_after(not_after);
            }
            for (tls, material) in [
                (&state.console_tls, self.console_tls),
                (&state.scim_tls, self.scim_tls),
            ] {
                if let (Some(tls), Some(material)) = (tls, material) {
                    tls.put_back(material, c);
                }
            }
            state.tenants().put_back_others(c, self.tenants);
            state.tenants().replace_guard(c, self.guard);
            if let (Some(oidc), Some(roles)) = (state.console_oidc(), self.console_roles) {
                oidc.set_roles(roles.as_ref().clone());
            }
            if let (Some(scim), Some(tokens)) = (state.console_scim(), self.scim_tokens) {
                scim.swap(tokens, c);
            }
            replaced = Some(
                state
                    .tenants()
                    .replace_keyring(c, Arc::clone(&self.keyring)),
            );
        });
        // Each tenant's chain signs and trusts with the keys put back; when nothing was put
        // back, with the keys still in force.
        let refused = match replaced {
            Some(replaced) => crate::state::install_chain_keys(state, &self.keyring, &replaced),
            None => crate::state::install_chain_keys(state, &taken, &self.keyring),
        };
        crate::tenancy::hold_refused(state, refused);
        crate::tenancy::forget_unserved(state);
        if put_back.is_some() {
            tracing::warn!(
                "takeover reload refused: every file set in memory is as it was before it"
            );
        }
    }
}

/// Re-read every reloadable file set, the keys first (see the module docs): the first
/// refusal stops the reload and is answered.
///
/// # Errors
///
/// The set whose reload was refused, and why.
pub(crate) async fn reload_files(state: &Arc<AppState>) -> Result<(), String> {
    use crate::routes::{admin, keys, tls_reload};
    let body = |json: &'static [u8]| Body(Bytes::from_static(json));
    // The default tenant's files, the only tenant's: each reload reaches its state through
    // the context its route would give it.
    let tenant = || TenantCtx::of(Arc::clone(state.tenants().default_tenant()));
    outcome(
        "keys",
        keys::reload_keys(
            State(state.clone()),
            tenant(),
            Extension(who()),
            body(br#"{"allow_drop_current": true, "allow_drop_audit_key": true}"#),
        )
        .await,
    )?;
    outcome(
        "policies",
        admin::reload_policies(State(state.clone()), tenant(), Extension(who())).await,
    )?;
    outcome(
        "operators",
        // Without the check against the tenants' operators: the tenants in memory may be
        // older than the files on this node's disk, and the tenants reload below refuses a
        // tenant whose files share a token with the platform's new set.
        admin::reload_operators_with(state.clone(), tenant(), who(), admin::TenantClash::Ignore)
            .await,
    )?;
    outcome(
        "agents",
        admin::reload_agents(
            State(state.clone()),
            tenant(),
            Extension(who()),
            body(br#"{"allow_empty": true}"#),
        )
        .await,
    )?;
    outcome(
        "tls",
        tls_reload::reload_tls(State(state.clone()), tenant(), Extension(who())).await,
    )?;
    // The tenants other than the default, with `[tenancy]` on: a tenant whose files are
    // refused keeps what it had, as in `POST /admin/tenants/reload`, so this step fails only
    // when the kernel's setting on hard links is not as it must be
    // (`crate::tenancy::hardlinks`), the directory cannot be read or the record cannot be
    // written. The digest check after the reload compares each tenant's digest.
    if state.tenancy().is_some() {
        // The platform guard first, so that the tenants reload checks every tenant with the
        // guard on this node's disk (`reload_unavailable` without `guard_policies`, skipped).
        // An empty guard file is taken only when an empty guard is already in force or
        // `[tenancy] guard_allow_empty` is set; otherwise it fails the takeover (fail closed:
        // with no digests in force to compare, nothing else would notice that every platform
        // rule was dropped).
        let tenancy_section = state.tenancy().and_then(|t| t.platform().tenancy.clone());
        let allow_empty = state
            .tenants()
            .guard_in_force()
            .guard
            .as_ref()
            .is_some_and(|g| g.is_empty())
            || tenancy_section.is_some_and(|t| t.guard_allow_empty);
        let guard_body = if allow_empty {
            body(br#"{"allow_empty": true}"#)
        } else {
            body(br#"{}"#)
        };
        outcome(
            "guard",
            crate::tenancy::guard::reload_guard(State(state.clone()), Extension(who()), guard_body)
                .await,
        )?;
        outcome(
            "tenants",
            crate::tenancy::admin::reload_tenants(State(state.clone()), Extension(who())).await,
        )?;
        // Then every tenant's keys, read again and failing closed: the tenants reload keeps
        // the keys a tenant had, and only this re-read makes them the ones on this node's disk.
        outcome(
            "tenant keys",
            crate::tenancy::key_reload::reread_for_takeover(state).await,
        )?;
    }
    tracing::info!("takeover reload: every file set is the one on disk");
    Ok(())
}

/// Tests: what puts back what is in force now, as a failed takeover does.
#[cfg(test)]
pub(crate) fn undo_for_tests(state: &AppState) -> impl FnOnce(&AppState) {
    let kept = InForce::take(state);
    move |state| kept.restore(state)
}

#[cfg(test)]
mod tests {
    /// The delegated token keys never take the rest of a takeover's time, however little the
    /// reads before them left.
    #[test]
    fn the_wait_for_the_token_keys_leaves_half_of_the_time_that_is_left() {
        let wait = |ms| super::token_keys_wait(std::time::Duration::from_millis(ms)).as_millis();
        assert_eq!([wait(60_000), wait(20_000)], [10_000, 10_000]);
        assert_eq!([wait(5_000), wait(1), wait(0)], [2_500, 0, 0]);
    }

    /// No reload of the takeover waives `config_file_mismatch`: a file that is another
    /// server's fails the takeover, whichever step reads it first (the keys step does today,
    /// and the agents step checks the same sections). The cluster test
    /// `a_config_file_of_another_server_fails_the_takeover` shows the refusal; this pins that
    /// no later step waives it either.
    #[test]
    fn no_takeover_reload_waives_the_mismatch_check() {
        let src = include_str!("takeover.rs");
        let code = &src[..src.find("#[cfg(test)]").expect("the tests")];
        assert!(
            !code.contains("allow_mismatch"),
            "a takeover reload waives the check"
        );
        // Every body the takeover sends is one of these.
        let bodies: Vec<&str> = code
            .match_indices("body(br#\"")
            .map(|(at, _)| {
                let rest = &code[at + 9..];
                &rest[..rest.find("\"#)").expect("a body ends")]
            })
            .collect();
        assert_eq!(
            bodies,
            [
                r#"{"allow_drop_current": true, "allow_drop_audit_key": true}"#,
                r#"{"allow_empty": true}"#,
                r#"{"allow_empty": true}"#,
                r#"{}"#,
            ]
        );
    }

    /// A failed takeover puts back the key that signs the log. That is the audit key where there
    /// is one: here the reload that failed had put the issuer key itself on the chain.
    #[test]
    fn a_failed_takeover_puts_the_audit_key_back_on_the_chain() {
        let mut config = crate::config::Config::default();
        config.audit.sqlite_path = ":memory:".into();
        let state = crate::state::AppState::from_config_with_leadership(
            &config,
            attenuo_core::clock::system_clock(),
            crate::cluster::Leadership::manual(None),
        )
        .unwrap();
        let ic = crate::state::issuer_config(&config).unwrap();
        let (issuer, audit) = (
            attenuo_token::Issuer::generate(ic.clone()),
            attenuo_token::Issuer::generate(ic),
        );
        let (of_tokens, of_log) = (issuer.detached_signer(), audit.key_id());
        let keys = issuer.with_audit_key(audit).unwrap();
        let store = state.unscoped_audit();
        store.set_checkpoint_signer(keys.detached_signer()).unwrap();
        let keys = crate::issuer_keys::IssuerKeys::new(keys).unwrap();
        let changing = crate::cluster::Changing::for_tests();
        drop(state.tenants().default_tenant().keys.swap(keys, &changing));
        let kept = super::InForce::take(&state);
        store.set_checkpoint_signer(of_tokens.clone()).unwrap();
        assert_eq!(store.checkpoint_signer_kid(), Some(of_tokens.kid()));
        kept.restore(&state);
        assert_eq!(store.checkpoint_signer_kid(), Some(of_log));
    }

    /// A failed takeover puts back the limit on signatures its keys reload changed, with
    /// the keys.
    #[test]
    fn a_failed_takeover_puts_the_signature_limit_back() {
        let mut config = crate::config::Config::default();
        config.audit.sqlite_path = ":memory:".into();
        // A node that does not serve, as one whose takeover failed.
        let state = crate::state::AppState::from_config_with_leadership(
            &config,
            attenuo_core::clock::system_clock(),
            crate::cluster::Leadership::manual(None),
        )
        .unwrap();
        for (before, reloaded) in [(None, Some(50)), (Some(20), Some(50)), (Some(20), None)] {
            state.signature_limiter.set_rate(before);
            let kept = super::InForce::take(&state);
            state.signature_limiter.set_rate(reloaded);
            kept.restore(&state);
            assert_eq!(state.signature_limiter.rate(), before);
        }
    }
}

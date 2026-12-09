//! Each tenant's notifiers and export sinks (ADR-0039 sections 6 and 7; plan PR 12): the
//! `[approvals.notify]`, `[leases.notify]` and `[[audit.export]]` of a `tenant.toml`, run for
//! that tenant alone.
//!
//! **What runs.** For each tenant served (loaded and enabled) whose file names any of them, the
//! registry keeps a [`TenantWorkers`]: an approval notifier, a revocation notifier and the
//! export sinks, each started from the tenant's file as its last tenants reload checked it.
//! Each has threads and a bounded queue of its own, so a slow or failing receiver of one tenant
//! holds up no other tenant and not the platform. Each reaches the stores through the tenant's
//! own handles ([`crate::tenant::TenantStores`]): a notifier stores, reads, settles and prunes
//! the tenant's rows of the outbox only, and the export sinks follow the tenant's chain with
//! the tenant's cursors only. Their threads' store work runs as background work of its own kind
//! (`attenuo_audit::BackgroundJob`, `notify` and `export`), never in a place of the tenant's
//! requests. A state of the tenant is built with the ones in force
//! ([`crate::tenant::TenantRegistry::built`]), so its routes store their notices through them.
//!
//! **Secrets and egress.** A tenant's notifier signs with the secret in its `secret_path` file,
//! read through the files the tenants reload checked; nothing of the platform's environment is
//! read (the file may not name a variable). Every client is built under `[tenancy]
//! egress_allow` with the server's own listeners refused, and each request's URL is checked
//! before it is sent ([`crate::tenancy::egress::Egress`]). A secret is never logged, never in
//! an audit record or a status, and no admin route shows one.
//!
//! **When they change** ([`reconcile`]). After every change of the tenants in force (a tenants
//! reload, a tenant's policy reload, a takeover's put-back, the start), under the lock of
//! [`crate::tenancy::forget_unserved`]: a tenant newly served whose file names them gets them
//! started; a tenant whose sections or the files they name changed gets the changed ones
//! stopped and started again; and a tenant removed or disabled, or whose file no longer names
//! one, gets it stopped. A tenant whose files cannot be read now as they were checked keeps
//! what runs.
//!
//! **A part that cannot start.** A notifier whose start fails is held
//! ([`ApprovalNotifier::held`]): it runs no thread and sends nothing, but every notice of the
//! tenant is still stored in the outbox, and its status is degraded. It is started again at
//! each reconcile and every [`RETRY_HELD_EVERY`] ([`retry_held_ticks`]); the notifier started
//! then sends what was stored, oldest first.
//!
//! **What a stop keeps.** A stop is at once and waits for nothing: what the queue holds is not
//! delivered, and a request already in flight ends by its own timeout. Every notice stays open
//! in the outbox, and every cursor where it is, as the tenant's: a removed or disabled tenant's
//! notices are kept and not delivered (the conservative choice: nothing of a tenant that is
//! not served leaves the host). They are delivered if the tenant is served again, by the
//! notifier then started, which reads every open row of the tenant (at its start, or with a
//! leader lease at the start of each term).

use std::sync::Arc;

#[cfg(test)]
use attenuo_core::TenantId;
use sha2::Digest as _;

use crate::audit_export::{AuditExport, Prepared};
use crate::notify::{ApprovalNotifier, LeaseNotifier, NotifierOwner, TenantNotifier};
use crate::state::AppState;
use crate::tenancy::spec::TenantSpec;
use crate::tenant::{TenantState, TenantStores};

/// A part running, with what it was started from (`key`).
struct Part<T> {
    key: [u8; 32],
    running: Arc<T>,
}

/// Whether a part could not start and is held: a notifier that stores its notices and
/// delivers nothing ([`ApprovalNotifier::held`]). A held part is started again at each
/// reconcile, and by the timer of [`retry_held`].
trait Holds {
    fn is_held(&self) -> bool;
}

impl Holds for ApprovalNotifier {
    fn is_held(&self) -> bool {
        ApprovalNotifier::is_held(self)
    }
}

impl Holds for LeaseNotifier {
    fn is_held(&self) -> bool {
        LeaseNotifier::is_held(self)
    }
}

impl Holds for AuditExport {
    fn is_held(&self) -> bool {
        false
    }
}

impl<T: Holds> Part<T> {
    /// The key of a part that runs: `None` when it is held, so the next reconcile starts it.
    fn running_key(&self) -> Option<[u8; 32]> {
        (!self.running.is_held()).then_some(self.key)
    }
}

/// How often the notifiers that could not start are tried again ([`retry_held`]).
pub(crate) const RETRY_HELD_EVERY: std::time::Duration = std::time::Duration::from_secs(30);

impl<T> Clone for Part<T> {
    fn clone(&self) -> Self {
        Self {
            key: self.key,
            running: Arc::clone(&self.running),
        }
    }
}

/// The notifiers and export sinks of one tenant other than the default, as started from its
/// file, and the store handles they act through (the export sinks hold a weak reference to
/// the log, which this keeps alive).
pub(crate) struct TenantWorkers {
    approval: Option<Part<ApprovalNotifier>>,
    lease: Option<Part<LeaseNotifier>>,
    export: Option<Part<AuditExport>>,
    /// The tenant's handle on the log the export sinks follow.
    log: Arc<dyn attenuo_audit::TenantAuditStore>,
}

impl std::fmt::Debug for TenantWorkers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TenantWorkers")
            .field("approval", &self.approval.is_some())
            .field("lease", &self.lease.is_some())
            .field("export", &self.export.is_some())
            .finish_non_exhaustive()
    }
}

impl TenantWorkers {
    /// The approval notifier, when one runs.
    pub(crate) fn approval_notifier(&self) -> Option<Arc<ApprovalNotifier>> {
        self.approval.as_ref().map(|p| Arc::clone(&p.running))
    }

    /// The revocation notifier, when one runs.
    pub(crate) fn lease_notifier(&self) -> Option<Arc<LeaseNotifier>> {
        self.lease.as_ref().map(|p| Arc::clone(&p.running))
    }

    /// The export sinks, when any run.
    pub(crate) fn audit_export(&self) -> Option<Arc<AuditExport>> {
        self.export.as_ref().map(|p| Arc::clone(&p.running))
    }

    fn is_empty(&self) -> bool {
        self.approval.is_none() && self.lease.is_none() && self.export.is_none()
    }

    /// Whether a notifier of the tenant could not start and is held.
    fn has_held(&self) -> bool {
        self.approval.as_ref().is_some_and(|p| p.running.is_held())
            || self.lease.as_ref().is_some_and(|p| p.running.is_held())
    }

    /// Stop everything at once (see the module docs, "What a stop keeps").
    fn stop_now(&self) {
        if let Some(p) = &self.approval {
            p.running.stop_now();
        }
        if let Some(p) = &self.lease {
            p.running.stop_now();
        }
        if let Some(p) = &self.export {
            p.running.stop_now();
        }
    }

    /// Stop everything, each delivering what it holds until `grace` has passed (the
    /// server's shutdown), all at once. Blocks, and returns by then (the export sinks half a
    /// second later at most): a receiver that never answers holds up no shutdown.
    pub(crate) fn shutdown(&self, grace: std::time::Duration) {
        let until = crate::sink::instant_after(std::time::Instant::now(), grace);
        if let Some(p) = &self.approval {
            p.running.stop_by(until);
        }
        if let Some(p) = &self.lease {
            p.running.stop_by(until);
        }
        if let Some(p) = &self.export {
            p.running.stop_by(until);
        }
        if let Some(p) = &self.approval {
            p.running.shutdown_by(until);
        }
        if let Some(p) = &self.lease {
            p.running.shutdown_by(until);
        }
        if let Some(p) = &self.export {
            p.running
                .shutdown(until.saturating_duration_since(std::time::Instant::now()));
        }
    }
}

/// Whether `state` was built with the notifiers and export sinks in force now (`current`, the
/// registry's for its tenant): the same allocations, or none of them on both sides. A state
/// built with others is built again, so its routes store their notices through the ones that
/// run.
pub(crate) fn same_workers(state: &TenantState, current: Option<Arc<TenantWorkers>>) -> bool {
    fn same<T>(a: &Option<Arc<T>>, b: Option<Arc<T>>) -> bool {
        match (a, b) {
            (None, None) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(a, &b),
            _ => false,
        }
    }
    let c = current.as_deref();
    same(
        &state.approval_notifier,
        c.and_then(TenantWorkers::approval_notifier),
    ) && same(
        &state.lease_notifier,
        c.and_then(TenantWorkers::lease_notifier),
    ) && same(&state.audit_export, c.and_then(TenantWorkers::audit_export))
}

/// The key of a part: SHA-256 over a label, the section as it is serialized, and the bytes
/// of each file it names as the tenants reload checked them. A part whose key is unchanged is
/// kept running; one whose key changed is started again.
fn key_of(label: &str, section: &impl serde::Serialize, files: &[&std::path::Path]) -> [u8; 32] {
    let mut h = sha2::Sha256::new();
    h.update(label.as_bytes());
    h.update(b"\0");
    h.update(serde_json::to_vec(section).unwrap_or_default());
    for path in files {
        h.update(b"\0");
        h.update(path.as_os_str().as_encoded_bytes());
        h.update(b"\0");
        match crate::tenancy::files::checked(path, u64::MAX) {
            Some(Ok(bytes)) => h.update(sha2::Sha256::digest(&bytes)),
            _ => h.update(b"unread"),
        }
    }
    h.finalize().into()
}

/// The signing secret of a tenant's notifier section `section`, from `path`: read through
/// the files the tenants reload checked (a secret file, not open to others), one trailing
/// newline dropped, at least `NOTIFY_SECRET_MIN_LEN` bytes. The message names the section and
/// the file, never the secret.
///
/// # Errors
///
/// When the file cannot be read or is open to others, or the secret is too short.
pub(crate) fn notify_secret(
    section: &str,
    path: &std::path::Path,
) -> anyhow::Result<zeroize::Zeroizing<Vec<u8>>> {
    let (source, raw) =
        crate::upstream_credentials::read_secret(section, "secret", None, Some(path), &|_| None)?;
    let text = crate::upstream_credentials::strip_one_newline(&raw);
    if text.len() < crate::config::NOTIFY_SECRET_MIN_LEN {
        anyhow::bail!(
            "{section}: {source}: the signing secret is shorter than {} bytes",
            crate::config::NOTIFY_SECRET_MIN_LEN
        );
    }
    Ok(zeroize::Zeroizing::new(text.as_bytes().to_vec()))
}

/// What one reconcile wants of a tenant: each part's key and how to start it.
struct Wanted {
    approval: Option<[u8; 32]>,
    lease: Option<[u8; 32]>,
    export: Option<[u8; 32]>,
}

/// The path `p` names, as a list of at most one.
fn paths(p: &Option<std::path::PathBuf>) -> Vec<&std::path::Path> {
    p.iter().map(std::path::PathBuf::as_path).collect()
}

fn wanted(spec: &TenantSpec) -> Wanted {
    let f = &spec.file;
    Wanted {
        approval: f
            .approvals
            .notify
            .as_ref()
            .map(|n| key_of("approvals.notify", n, &paths(&n.secret_path))),
        lease: f
            .leases
            .notify
            .as_ref()
            .map(|n| key_of("leases.notify", n, &paths(&n.secret_path))),
        export: (!f.audit.export.is_empty()).then(|| {
            let files: Vec<&std::path::Path> = f
                .audit
                .export
                .iter()
                .flat_map(|s| {
                    [
                        &s.token_path,
                        &s.hmac_secret_path,
                        &s.ca_pem_path,
                        &s.client_cert_pem_path,
                        &s.client_key_pem_path,
                    ]
                })
                .filter_map(|p| p.as_deref())
                .collect();
            key_of("audit.export", &f.audit.export, &files)
        }),
    }
}

/// Bring the notifiers and export sinks of every tenant other than the default in line with the
/// tenants in force (see the module docs). Called by [`crate::tenancy::forget_unserved`], under
/// its lock, after every change of the tenants in force, so one reconcile runs at a time.
/// Blocking: it reads the tenants' files and starts threads; it never waits on a receiver. It
/// works on a copy of the registry's map and puts the result in place at the end, so the
/// registry's lock is never held while it reads, builds or starts: a request reading a
/// tenant's workers meanwhile gets the ones in force until then.
pub(crate) fn reconcile(state: &AppState, others: &crate::tenancy::Tenants) {
    let Some(tenancy) = state.tenancy() else {
        return;
    };
    let mut map = state.tenants().workers_lock().clone();
    #[cfg(test)]
    if let Some(hook) = WHILE_BUILDING.with(|h| h.borrow_mut().take()) {
        hook();
    }
    // Tenants no longer served, or no longer loaded: stopped once the new map is in place,
    // their rows kept.
    let ended: Vec<String> = map
        .keys()
        .filter(|n| !crate::tenancy::serves(others, n))
        .cloned()
        .collect();
    let mut stop = Vec::new();
    for name in ended {
        if let Some(w) = map.remove(&name) {
            stop.push(w);
            state.metrics.forget_tenant_workers(&name, true, true);
            tracing::info!(
                tenant = %name,
                "the tenant is not served: its notifiers and export sinks stop; its open \
                 notices and its export cursors are kept, and are not delivered while it is not \
                 served"
            );
        }
    }
    for (name, entry) in &others.entries {
        let Some(spec) = entry.spec.as_ref().filter(|s| s.enabled) else {
            continue;
        };
        let current = map.get(name).cloned();
        let f = &spec.file;
        let names_any =
            f.approvals.notify.is_some() || f.leases.notify.is_some() || !f.audit.export.is_empty();
        if !names_any && current.is_none() {
            continue;
        }
        let files = match crate::tenancy::spec::read_checked(tenancy.directory(), spec) {
            Ok(files) => files,
            Err(why) => {
                tracing::warn!(
                    tenant = %name,
                    reason = %why,
                    "the tenant's notifiers and export sinks are left as they run: its files \
                     cannot be read as the tenants reload checked them"
                );
                continue;
            }
        };
        let next = crate::tenancy::files::with_checked(Arc::new(files), || {
            next_workers(state, tenancy, spec, current.as_deref())
        });
        match next {
            None => {}
            Some(w) if w.is_empty() => {
                map.remove(name);
                state.metrics.forget_tenant_workers(name, true, true);
            }
            Some(w) => {
                map.insert(name.clone(), Arc::new(w));
            }
        }
    }
    *state.tenants().workers_lock() = map;
    for w in stop {
        w.stop_now();
    }
    // The checkpoint sink's lanes of the tenants no longer served stop too.
    if let Some(sink) = &state.checkpoint_sink {
        sink.retire_lanes_except(|n| crate::tenancy::serves(others, n));
    }
}

#[cfg(test)]
thread_local! {
    /// Tests: run inside a reconcile on this thread, after it copied the registry's map and
    /// before it builds anything.
    pub(crate) static WHILE_BUILDING: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
    /// Tests: the next starts of a tenant's notifier on this thread that fail.
    pub(crate) static FAIL_NOTIFIER_STARTS: std::cell::Cell<u32> =
        const { std::cell::Cell::new(0) };
}

/// Whether a notifier of any tenant could not start and is held.
pub(crate) fn any_held(state: &AppState) -> bool {
    state
        .tenants()
        .workers_lock()
        .values()
        .any(|w| w.has_held())
}

/// Try again to start the notifiers that could not start: a reconcile
/// ([`crate::tenancy::forget_unserved`], which applies the tenants in force again, a change
/// of nothing else), when any is held. `true` when it ran. Blocking. The server calls it
/// every [`RETRY_HELD_EVERY`].
pub(crate) fn retry_held(state: &AppState) -> bool {
    if !any_held(state) {
        return false;
    }
    crate::tenancy::forget_unserved(state);
    true
}

/// The timer of [`retry_held`]: every [`RETRY_HELD_EVERY`], until `stop` resolves, on the
/// blocking pool. Quiet while no notifier is held (a read of the registry's map).
pub(crate) async fn retry_held_ticks(
    state: Arc<AppState>,
    stop: impl std::future::Future<Output = ()>,
) {
    tokio::pin!(stop);
    loop {
        tokio::select! {
            () = &mut stop => return,
            () = tokio::time::sleep(RETRY_HELD_EVERY) => {}
        }
        if any_held(&state) {
            state.blocking(retry_held).await;
        }
    }
}

/// The workers of `spec`'s tenant after this reconcile, from `current`: `None` when nothing
/// changes. Each part whose key is the same is kept; each changed one is stopped and started
/// again; each the file no longer names is stopped. A notifier that fails to start is held
/// (it stores its notices and delivers nothing) and an export sink that fails is left out;
/// either is tried again at the next reconcile, a held notifier also by [`retry_held`].
fn next_workers(
    state: &AppState,
    tenancy: &crate::tenancy::Tenancy,
    spec: &TenantSpec,
    current: Option<&TenantWorkers>,
) -> Option<TenantWorkers> {
    let want = wanted(spec);
    let keys_now = (
        current.and_then(|c| c.approval.as_ref().and_then(Part::running_key)),
        current.and_then(|c| c.lease.as_ref().and_then(Part::running_key)),
        current.and_then(|c| c.export.as_ref().and_then(Part::running_key)),
    );
    if (want.approval, want.lease, want.export) == keys_now {
        return None;
    }
    let id = spec.id.clone();
    let name = id.as_str().to_owned();
    // The handles of a tenant are the same whichever state holds them; the log the export
    // sinks follow is kept with the workers.
    let stores: TenantStores = state.stores_of(id.clone());
    let log = current.map_or_else(
        || -> Arc<dyn attenuo_audit::TenantAuditStore> { stores.audit.clone() },
        |c| Arc::clone(&c.log),
    );
    let leases: Arc<dyn attenuo_audit::TenantServerStore> = stores.leases.clone();
    let gate = state.worker_gate.clone();
    let counters = state.metrics.tenant_notify(&name);
    let owner = |i: usize| NotifierOwner {
        tenant: Some(id.clone()),
        counters: Some(Arc::clone(&counters[i])),
    };
    let f = &spec.file;
    let failed = |part: &str, e: &anyhow::Error| {
        tracing::error!(
            tenant = %name,
            error = %e,
            "{part} of the tenant could not start; it is tried again at the next tenants reload"
        );
    };
    // A notifier that cannot start is held: its notices are stored, and delivered by the one
    // started later (at the next reconcile, or by the timer of `retry_held`).
    let held = |part: &str, e: &anyhow::Error| {
        tracing::error!(
            tenant = %name,
            error = %e,
            "{part} of the tenant could not start: its notices are stored and wait; it is \
             tried again every {} seconds and at the next tenants reload",
            RETRY_HELD_EVERY.as_secs()
        );
    };
    #[cfg(test)]
    let test_fault = || -> anyhow::Result<()> {
        if FAIL_NOTIFIER_STARTS.with(|n| n.replace(n.get().saturating_sub(1))) > 0 {
            anyhow::bail!("a start refused for this test");
        }
        Ok(())
    };
    #[cfg(not(test))]
    let test_fault = || -> anyhow::Result<()> { Ok(()) };

    let approval = match (current.and_then(|c| c.approval.clone()), want.approval) {
        (Some(p), Some(k)) if p.running_key() == Some(k) => Some(p),
        (old, want_key) => {
            if let Some(p) = old {
                p.running.stop_now();
            }
            want_key.and_then(|key| {
                let cfg = f.approvals.notify.as_ref()?;
                let started = test_fault()
                    .and_then(|()| {
                        tenant_notifier(
                            cfg.secret_path.as_deref(),
                            "[approvals.notify]",
                            tenancy,
                            owner(0),
                        )
                    })
                    .and_then(|t| {
                        ApprovalNotifier::start_for_tenant(
                            cfg,
                            t,
                            state.metrics.clone(),
                            Arc::clone(&leases),
                            state.clock.clone(),
                            gate.clone(),
                        )
                    });
                match started {
                    Ok(n) => Some(Part {
                        key,
                        running: Arc::new(n),
                    }),
                    Err(e) => {
                        held("[approvals.notify]", &e);
                        Some(Part {
                            key,
                            running: Arc::new(ApprovalNotifier::held(
                                cfg,
                                state.metrics.clone(),
                                Arc::clone(&leases),
                                state.clock.clone(),
                                gate.is_some(),
                                owner(0),
                            )),
                        })
                    }
                }
            })
        }
    };
    let lease = match (current.and_then(|c| c.lease.clone()), want.lease) {
        (Some(p), Some(k)) if p.running_key() == Some(k) => Some(p),
        (old, want_key) => {
            if let Some(p) = old {
                p.running.stop_now();
            }
            want_key.and_then(|key| {
                let cfg = f.leases.notify.as_ref()?;
                let started = test_fault()
                    .and_then(|()| {
                        tenant_notifier(
                            cfg.secret_path.as_deref(),
                            "[leases.notify]",
                            tenancy,
                            owner(1),
                        )
                    })
                    .and_then(|t| {
                        LeaseNotifier::start_for_tenant(
                            cfg,
                            t,
                            state.metrics.clone(),
                            Arc::clone(&leases),
                            state.clock.clone(),
                            gate.clone(),
                        )
                    });
                match started {
                    Ok(n) => Some(Part {
                        key,
                        running: Arc::new(n),
                    }),
                    Err(e) => {
                        held("[leases.notify]", &e);
                        Some(Part {
                            key,
                            running: Arc::new(LeaseNotifier::held(
                                cfg,
                                state.metrics.clone(),
                                Arc::clone(&leases),
                                state.clock.clone(),
                                gate.is_some(),
                                owner(1),
                            )),
                        })
                    }
                }
            })
        }
    };
    let export = match (current.and_then(|c| c.export.clone()), want.export) {
        (Some(p), Some(k)) if p.running_key() == Some(k) => Some(p),
        (old, want_key) => {
            if let Some(p) = old {
                p.running.stop_now();
                state.metrics.forget_tenant_workers(&name, false, true);
            }
            want_key.and_then(|key| {
                let started =
                    Prepared::for_tenant(&f.audit.export, id.clone(), tenancy.egress().clone())
                        .and_then(|p| {
                            p.start(
                                &log,
                                state.metrics.clone(),
                                state.clock.clone(),
                                gate.clone(),
                                gate.is_none(),
                            )
                        });
                match started {
                    Ok(Some(e)) => Some(Part {
                        key,
                        running: Arc::new(e),
                    }),
                    Ok(None) => None,
                    Err(e) => {
                        failed("[[audit.export]]", &e);
                        None
                    }
                }
            })
        }
    };
    if approval.is_none() && lease.is_none() {
        state.metrics.forget_tenant_workers(&name, true, false);
    }
    Some(TenantWorkers {
        approval,
        lease,
        export,
        log,
    })
}

/// What a tenant's notifier starts with besides its section: its secret from `secret_path`
/// (required in a tenant's file), the egress rule and its owner.
fn tenant_notifier(
    secret_path: Option<&std::path::Path>,
    section: &str,
    tenancy: &crate::tenancy::Tenancy,
    owner: NotifierOwner,
) -> anyhow::Result<TenantNotifier> {
    let path = secret_path
        .ok_or_else(|| anyhow::anyhow!("{section} needs secret_path in a tenant's file"))?;
    Ok(TenantNotifier {
        owner,
        secret: notify_secret(section, path)?,
        egress: tenancy.egress().clone(),
    })
}

/// Tests: the tenant `id`'s workers in force.
#[cfg(test)]
pub(crate) fn of(state: &AppState, id: &TenantId) -> Option<Arc<TenantWorkers>> {
    state.tenants().workers_of(id.as_str())
}

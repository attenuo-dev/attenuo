//! Each tenant's notifiers and export sinks (ADR-0039 sections 6 and 7; plan PR 12): the
//! `[approvals.notify]`, `[leases.notify]` and `[[audit.export]]` of a `tenant.toml`, run for
//! that tenant alone.
//!
//! **What runs.** For each tenant served (loaded and enabled) with keys in force ([`runs`]: a
//! tenant held with no keys has none) whose file names any of them, the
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
//! reload, a tenant's keys reload that changes who has keys, a
//! takeover's re-read of the keys and its put-back, the start), under the lock of
//! [`crate::tenancy::forget_unserved`]: a tenant newly served whose file names them gets them
//! started; a tenant whose sections or the files they name changed gets the changed ones
//! stopped and started again; and a tenant removed or disabled, or whose file no longer names
//! one, gets it stopped. A tenant whose files cannot be read now as they were checked keeps
//! what runs. A tenant's policy reload makes no reconcile: it changes none of these sections and
//! files, and must not wait for the files of another tenant.
//!
//! **A part that cannot start.** A notifier whose start fails is held
//! ([`ApprovalNotifier::held`]): it runs no thread and sends nothing, but every notice of the
//! tenant is still stored in the outbox, and its status is degraded. It is started again at
//! each reconcile and by a timer ([`retry_held_ticks`]), which tries the held tenants alone,
//! each after a wait that grows from [`RETRY_HELD_EVERY`] to [`RETRY_HELD_MAX`]; the notifier
//! started then sends what was stored, oldest first, and its sweeps send what is stored later
//! where no queue holds it. Nothing starts once the shutdown took the workers.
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

/// How often the timer of [`retry_held`] looks for held notifiers, and the first wait before
/// a held tenant's notifiers are tried again after a try that failed.
pub(crate) const RETRY_HELD_EVERY: std::time::Duration = std::time::Duration::from_secs(30);

/// The longest wait between two tries of a tenant's held notifiers: the wait doubles from
/// [`RETRY_HELD_EVERY`] up to it.
pub(crate) const RETRY_HELD_MAX: std::time::Duration = std::time::Duration::from_secs(300);

/// The wait after the `tries`-th try in a row that left a notifier of the tenant held.
fn held_wait(tries: u32) -> std::time::Duration {
    RETRY_HELD_EVERY
        .saturating_mul(1u32 << tries.saturating_sub(1).min(16))
        .min(RETRY_HELD_MAX)
}

/// When a tenant's held notifiers are tried again by [`retry_held`]: the tries in a row that
/// left one held, and when the next is due.
#[derive(Debug, Clone, Copy)]
struct HeldRetry {
    tries: u32,
    next: std::time::Instant,
}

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
    /// When a notifier is held: when [`retry_held`] tries it again.
    held_retry: Option<HeldRetry>,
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

/// The key of a part of the tenant of `spec`: SHA-256 over a label, the section as it is
/// serialized, and the digest of each file it names as the tenants reload checked it
/// ([`TenantSpec::files`]), so nothing is read for it. A part whose key is unchanged is kept
/// running; one whose key changed is started again.
fn key_of(
    tenancy: &crate::tenancy::Tenancy,
    spec: &TenantSpec,
    label: &str,
    section: &impl serde::Serialize,
    files: &[&std::path::Path],
) -> [u8; 32] {
    let mut h = sha2::Sha256::new();
    h.update(label.as_bytes());
    h.update(b"\0");
    h.update(serde_json::to_vec(section).unwrap_or_default());
    for path in files {
        h.update(b"\0");
        h.update(path.as_os_str().as_encoded_bytes());
        h.update(b"\0");
        let name = crate::tenancy::policy_reload::relative_name(tenancy, &spec.id, path);
        let known = spec.files.iter().find(|(n, _)| *n == name);
        // Every file a section names is among them; for one that was not, any change of the
        // tenant's files is a change of it.
        h.update(known.map_or(&spec.digest, |(_, sha)| sha));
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

fn wanted(tenancy: &crate::tenancy::Tenancy, spec: &TenantSpec) -> Wanted {
    let f = &spec.file;
    Wanted {
        approval: f
            .approvals
            .notify
            .as_ref()
            .map(|n| key_of(tenancy, spec, "approvals.notify", n, &paths(&n.secret_path))),
        lease: f
            .leases
            .notify
            .as_ref()
            .map(|n| key_of(tenancy, spec, "leases.notify", n, &paths(&n.secret_path))),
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
            key_of(tenancy, spec, "audit.export", &f.audit.export, &files)
        }),
    }
}

/// Whether the tenant `name` has workers: it is served (enabled), and it has keys in force. A
/// tenant held with no keys (its key could not be read or was refused, or its chain was not
/// judged under its keys against the rollback reference) has none: nothing reads or ships its
/// chain or its notices until it has keys, and a reconcile after its keys go in force starts
/// them.
pub(crate) fn runs(state: &AppState, others: &crate::tenancy::Tenants, name: &str) -> bool {
    crate::tenancy::serves(others, name)
        && state
            .tenants()
            .tenant_keys(name)
            .is_some_and(|k| k.keys().is_ok())
}

/// Bring the notifiers and export sinks of every tenant other than the default in line with the
/// tenants in force (see the module docs). Called by [`crate::tenancy::forget_unserved`], under
/// its lock, after every change of the tenants in force, so one reconcile runs at a time.
/// Blocking: it reads the tenants' files and starts threads; it never waits on a receiver. It
/// works on a copy of the registry's map and puts the result in place at the end, so the
/// registry's lock is never held while it reads, builds or starts: a request reading a
/// tenant's workers meanwhile gets the ones in force until then.
pub(crate) fn reconcile(state: &AppState, others: &crate::tenancy::Tenants) {
    reconcile_in(state, others, None);
}

/// [`reconcile`] of the tenants `only` names, alone ([`crate::tenancy::reconcile_some`]).
pub(crate) fn reconcile_only(
    state: &AppState,
    others: &crate::tenancy::Tenants,
    only: &std::collections::BTreeSet<String>,
) {
    reconcile_in(state, others, Some(only));
}

/// [`reconcile`], of the tenants `only` names when set: no other tenant's files are read and
/// no other tenant's workers change. Nothing starts once the server's shutdown has begun
/// ([`crate::tenant::TenantRegistry::close_workers`]): the new map is put in place only
/// while the registry is open, checked under the same lock as the swap, and what this
/// reconcile started is stopped otherwise.
fn reconcile_in(
    state: &AppState,
    others: &crate::tenancy::Tenants,
    only: Option<&std::collections::BTreeSet<String>>,
) {
    let Some(tenancy) = state.tenancy() else {
        return;
    };
    let picked = |name: &str| only.is_none_or(|o| o.contains(name));
    let mut map = {
        let current = state.tenants().workers_lock();
        if state.tenants().workers_closed() {
            return;
        }
        current.clone()
    };
    #[cfg(test)]
    if let Some(hook) = WHILE_BUILDING.with(|h| h.borrow_mut().take()) {
        hook();
    }
    // Tenants no longer served, or no longer loaded: stopped once the new map is in place,
    // their rows kept.
    let ended: Vec<String> = map
        .keys()
        .filter(|n| picked(n) && !runs(state, others, n))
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
    let before = map.clone();
    let until = std::time::Instant::now()
        + state
            .reload_reads
            .limit(EVERY_RECONCILE, crate::tenancy::reads::TENANTS_READ_LIMIT);
    for (name, entry) in &others.entries {
        if !picked(name) {
            continue;
        }
        let Some(spec) = entry.spec.as_ref().filter(|s| s.enabled) else {
            continue;
        };
        if !runs(state, others, name) {
            continue;
        }
        #[cfg(test)]
        READ_FOR.with(|r| r.borrow_mut().push(name.clone()));
        let current = map.get(name).cloned();
        let f = &spec.file;
        let names_any =
            f.approvals.notify.is_some() || f.leases.notify.is_some() || !f.audit.export.is_empty();
        if !names_any && current.is_none() {
            continue;
        }
        if unchanged(tenancy, spec, current.as_deref()) {
            continue;
        }
        let files = match read_in_time(state, tenancy, spec, until) {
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
        if next.is_empty() {
            map.remove(name);
            state.metrics.forget_tenant_workers(name, true, true);
        } else {
            map.insert(name.clone(), Arc::new(next));
        }
    }
    {
        let mut current = state.tenants().workers_lock();
        if state.tenants().workers_closed() {
            // The shutdown began while this built: it stops what it read, and nothing this
            // reconcile started is put in place.
            drop(current);
            for (name, w) in &map {
                if !before.get(name).is_some_and(|b| Arc::ptr_eq(b, w)) {
                    w.stop_now();
                }
            }
            tracing::info!(
                "the server is stopping: the tenants' notifiers and export sinks are not changed"
            );
            return;
        }
        *current = map;
    }
    for w in stop {
        w.stop_now();
    }
    // The checkpoint sink's lanes of the tenants no longer served stop too. The platform
    // chain's lane is no tenant's: it is never retired.
    if only.is_none() {
        if let Some(sink) = &state.checkpoint_sink {
            let platform = attenuo_core::TenantId::platform();
            sink.retire_lanes_except(|n| n == platform.as_str() || runs(state, others, n));
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Tests: the tenants whose files a reconcile on this thread read, in order.
    pub(crate) static READ_FOR: std::cell::RefCell<Vec<String>> =
        const { std::cell::RefCell::new(Vec::new()) };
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

/// Try again to start the notifiers that could not start, of the tenants whose wait is over
/// (it doubles from [`RETRY_HELD_EVERY`] after each try that leaves one held, up to
/// [`RETRY_HELD_MAX`]): a reconcile of those tenants alone, under the lock of
/// [`crate::tenancy::forget_unserved`], so it runs one at a time with the others and reads no
/// other tenant's files. `true` when it ran. Blocking. The server calls it every
/// [`RETRY_HELD_EVERY`].
pub(crate) fn retry_held(state: &AppState) -> bool {
    let now = std::time::Instant::now();
    let due: std::collections::BTreeSet<String> = state
        .tenants()
        .workers_lock()
        .iter()
        .filter(|(_, w)| w.held_retry.is_some_and(|r| now >= r.next))
        .map(|(n, _)| n.clone())
        .collect();
    if due.is_empty() {
        return false;
    }
    crate::tenancy::reconcile_some(state, &due);
    true
}

/// The timer of [`retry_held`]: every [`RETRY_HELD_EVERY`], until `stop` resolves, on the
/// blocking pool. Quiet while no notifier is held (a read of the registry's map).
pub(crate) async fn retry_held_ticks(
    state: Arc<AppState>,
    stop: impl std::future::Future<Output = ()>,
) {
    retry_held_every(state, RETRY_HELD_EVERY, stop).await;
}

/// [`retry_held_ticks`] every `every`.
async fn retry_held_every(
    state: Arc<AppState>,
    every: std::time::Duration,
    stop: impl std::future::Future<Output = ()>,
) {
    tokio::pin!(stop);
    loop {
        tokio::select! {
            () = &mut stop => return,
            () = tokio::time::sleep(every) => {}
        }
        if any_held(&state) {
            state.blocking(retry_held).await;
        }
        // The lanes of the checkpoint sink whose thread does not run are tried here too,
        // never by a status read.
        if let Some(sink) = &state.checkpoint_sink {
            sink.retry_lanes();
        }
    }
}

/// Whether every worker the files of `spec` name runs in `current` with their settings, and no
/// other: nothing changes, and no file has to be read.
fn unchanged(
    tenancy: &crate::tenancy::Tenancy,
    spec: &TenantSpec,
    current: Option<&TenantWorkers>,
) -> bool {
    let want = wanted(tenancy, spec);
    let keys_now = (
        current.and_then(|c| c.approval.as_ref().and_then(Part::running_key)),
        current.and_then(|c| c.lease.as_ref().and_then(Part::running_key)),
        current.and_then(|c| c.export.as_ref().and_then(Part::running_key)),
    );
    (want.approval, want.lease, want.export) == keys_now
}

/// The name of the reads of one reconcile together, for a test's limit.
const EVERY_RECONCILE: &str = "the files for the notifiers and sinks of every tenant";

/// The files of the tenant of `spec` as its tenants reload checked them, within the limit of a
/// tenant's read ([`crate::tenancy::reads`]) and not past `until`: the reconcile holds the lock
/// of the change it follows.
fn read_in_time(
    state: &AppState,
    tenancy: &Arc<crate::tenancy::Tenancy>,
    spec: &Arc<TenantSpec>,
    until: std::time::Instant,
) -> Result<crate::tenancy::files::CheckedFiles, String> {
    let left = until.saturating_duration_since(std::time::Instant::now());
    if left.is_zero() {
        return Err("no time was left for them after the files of other tenants".into());
    }
    let what = crate::reload_reads::of_tenant(spec.id.as_str());
    let (t, s) = (Arc::clone(tenancy), Arc::clone(spec));
    #[cfg(test)]
    let (hook, reading) = (
        tenancy
            .before_files_read
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone(),
        what.clone(),
    );
    let limit = crate::tenancy::reads::TENANT_READ_LIMIT.min(left);
    state.reload_reads.within_blocking(&what, limit, move || {
        #[cfg(test)]
        if let Some(h) = hook {
            h(&reading);
        }
        crate::tenancy::spec::read_checked(t.directory(), &s).map_err(|e| e.to_string())
    })?
}

/// The workers of `spec`'s tenant after this reconcile, from `current`, when they are not
/// [`unchanged`]. Each part whose key is the same is kept; each changed one is stopped and
/// started again; each the file no longer names is stopped. A notifier that fails to start is
/// held (it stores its notices and delivers nothing) and an export sink that fails is left
/// out; either is tried again at the next reconcile, a held notifier also by [`retry_held`].
fn next_workers(
    state: &AppState,
    tenancy: &crate::tenancy::Tenancy,
    spec: &TenantSpec,
    current: Option<&TenantWorkers>,
) -> TenantWorkers {
    let want = wanted(tenancy, spec);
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
    let mut w = TenantWorkers {
        approval,
        lease,
        export,
        log,
        held_retry: None,
    };
    if w.has_held() {
        // The first held is tried at the next tick; each try that leaves one held waits
        // longer before the next.
        let now = std::time::Instant::now();
        w.held_retry = Some(match current.and_then(|c| c.held_retry) {
            Some(r) => {
                let tries = r.tries.saturating_add(1);
                HeldRetry {
                    tries,
                    next: crate::sink::instant_after(now, held_wait(tries)),
                }
            }
            None => HeldRetry {
                tries: 0,
                next: now,
            },
        });
    }
    w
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

/// Tests: the ticks of [`retry_held_ticks`] every `every`.
#[cfg(test)]
pub(crate) async fn retry_held_ticks_every(
    state: Arc<AppState>,
    every: std::time::Duration,
    stop: impl std::future::Future<Output = ()>,
) {
    retry_held_every(state, every, stop).await;
}

/// Tests: the tries in a row that left a notifier of the tenant held, and when the next is
/// due; `None` when none is held.
#[cfg(test)]
pub(crate) fn held_tries(w: &TenantWorkers) -> Option<(u32, std::time::Instant)> {
    w.held_retry.map(|r| (r.tries, r.next))
}

/// Tests: the tenant `id`'s workers in force.
#[cfg(test)]
pub(crate) fn of(state: &AppState, id: &TenantId) -> Option<Arc<TenantWorkers>> {
    state.tenants().workers_of(id.as_str())
}

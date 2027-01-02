//! The tenant registry from files (ADR-0039 section 2; PR 6 of the multi-tenancy plan).
//!
//! `[tenancy] directory` holds one subdirectory per tenant, named after it, with a
//! `tenant.toml` ([`spec`]) and the files it names ([`paths`]). Each is loaded into a
//! validated [`spec::TenantSpec`] and put in the registry's snapshot of the tenants other than
//! the default ([`crate::tenant::TenantRegistry`]). `POST /admin/tenants/reload` reads the
//! directory again (`tenancy::admin`).
//!
//! **What the directory may hold.** Every entry is a tenant directory whose name is a valid
//! tenant name ([`attenuo_core::TenantId`]: 1 to 40 of `a-z`, `0-9`, `-`, starting with a
//! letter; not `default`, `platform` or a name starting with `attenuo`), or starts with `.`
//! and is left alone (`.git`, an editor's swap file). Anything else (a malformed or reserved
//! name, a file, a symbolic link) is refused and reported by name, not skipped: a directory
//! named `Acme` that silently did nothing would look like a tenant that loaded. A refused
//! entry does not stop the others.
//!
//! **Routes.** A tenant other than the default is a [`spec::TenantSpec`]: its checked config,
//! the caps in force, its digest and whether it is enabled; and its keys (PR 7). Its routes on
//! the main listener, under `/t/{tenant}/` (`routes`, PR 8), are served from a
//! [`crate::tenant::TenantState`] built from both at its first request (`runtime`). Its admin
//! routes are under `/t/{tenant}/admin/` (`admin_routes`, PR 10), for its own `[[operators]]`
//! and for a platform admin with a grant of `POST /admin/tenants/{tenant}/access` (`access`).
//! Its notifiers and export sinks run from its file, for it alone (`workers`). Its MCP proxy
//! and gateway route are a proxy router of its own, built with its state (`proxy`).
//!
//! **When it is on.** With `[tenancy] enabled = true`, on a store that `attenuo store
//! enable-tenancy` turned tenancy on for: each without the other refuses the start
//! (`platform`). The command writes the store's marker and cannot be undone.

pub(crate) mod access;
pub(crate) mod admin;
pub(crate) mod admin_routes;
#[cfg(unix)]
pub(crate) mod beneath;
#[cfg(not(unix))]
#[path = "beneath_elsewhere.rs"]
pub(crate) mod beneath;
pub(crate) mod bounds;
mod compared;
pub(crate) mod digests;
pub mod egress;
pub(crate) mod files;
pub(crate) mod guard;
pub(crate) mod hardlinks;
mod held;
pub(crate) mod imports;
pub mod key_reload;
pub mod keys;
pub(crate) mod last_checkpoints;
pub(crate) mod names;
pub mod paths;
pub(crate) mod platform;
pub(crate) mod platform_keys;
pub(crate) mod policy_checks;
pub(crate) mod policy_reload;
pub(crate) mod proxy;
pub(crate) mod readiness;
pub(crate) mod reads;
pub(crate) mod reload_lock;
pub(crate) mod report_checks;
pub(crate) mod routes;
pub(crate) mod runtime;
pub mod spec;
pub(crate) mod taken_out;
pub(crate) mod user_tokens;
pub(crate) mod workers;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use attenuo_core::TenantId;
use time::OffsetDateTime;

use crate::config::{Config, TenantCaps};
use spec::TenantSpec;

pub(crate) use compared::{compare_tokens, Compared};

pub use held::{held_kids, HeldKids, HeldKidsError};

/// The tenancy settings of a server with tenancy on: the canonical directory, the egress rule,
/// the caps, and the platform config the tenant checks start from.
pub struct Tenancy {
    directory: PathBuf,
    egress: egress::Egress,
    keys: keys::KeySource,
    caps: TenantCaps,
    /// The caps of each tenant `[tenancy.overrides]` names, in place of `caps`.
    overrides: BTreeMap<String, TenantCaps>,
    /// What all tenants may hold together of each shared pool.
    totals: crate::config::TenantTotals,
    platform: Arc<Config>,
    /// The import markers `[tenancy.imports]` pins, read once: every path that judges an
    /// import takes them.
    pins: attenuo_audit::tenant_import::ImportPins,
    /// Held whole by `POST /admin/tenants/reload` from reading the directory to the swap, and by
    /// what must not cross it; shared by the policy reloads of tenants ([`reload_lock`]).
    pub(crate) reload: reload_lock::ReloadLock,
    /// Which tenants' policies this process has built, by the digest of what they were built
    /// from ([`policy_checks`]).
    pub(crate) policy_checks: policy_checks::PolicyChecks,
    /// Held while the `tenant.import` records of one import are read and written
    /// ([`imports`]). Taken on the blocking pool with no keyring lock held.
    pub(crate) import_writes: std::sync::Mutex<()>,
    /// The imports in the store that no served tenant stands for and that do not agree with
    /// their marker or were not judged, as the last pass over them found ([`imports::Imports::note_others`]).
    pub(crate) import_faults: std::sync::Mutex<BTreeMap<String, imports::Fault>>,
    /// The names whose retire ended as not known on this node, each with the record id of that
    /// retire, until a tenants reload has read them. Written and read only under `reload`'s
    /// lock, by the blocking tasks of the retire and of the tenants reload, which own it also
    /// once their request is gone. In memory only: a start reads every name afresh.
    pub(crate) open_retires: std::sync::Mutex<BTreeMap<attenuo_core::TenantId, String>>,
    /// Tests: run by a tenant's keys reload with the tenant's name once it has read and
    /// checked the key, right before it takes the keyring lock, so a test can make another
    /// reload run in between. A tenants reload runs it at the same place, with the name of its
    /// record's tool.
    #[cfg(test)]
    pub(crate) before_keyring_lock: std::sync::Mutex<Option<TestHook>>,
    /// Tests: run by a tenants reload with the name of each tenant it takes out, right before it
    /// asks for their last checkpoints ([`last_checkpoints::sign`]).
    #[cfg(test)]
    pub(crate) before_last_checkpoints: std::sync::Mutex<Option<TestHook>>,
    /// Tests: run by a tenant's keys reload each time it asks whether the tenant's import takes
    /// the new keys, with [`imports::ASKS_NEW`] before that question and
    /// [`imports::ASKS_IN_FORCE`] before the one about the keys in force that may follow, so a
    /// test can change the store in between.
    #[cfg(test)]
    pub(crate) before_import_read: std::sync::Mutex<Option<TestHook>>,
    /// Tests: run with the tenant's name on the blocking thread that reads a tenant's key at a
    /// takeover or a tenants reload ([`key_reload::read_keys`]) or at a keys reload
    /// ([`key_reload::read_reloaded_keys`], with `platform` for the platform chain's), before
    /// it reads, so a test can hold a read past its deadline.
    #[cfg(test)]
    pub(crate) before_key_read: std::sync::Mutex<Option<TestHook>>,
    /// Tests: the deadline of one tenant's key read in place of
    /// [`key_reload::KEY_READ_DEADLINE`].
    #[cfg(test)]
    pub(crate) key_read_deadline: std::sync::Mutex<Option<std::time::Duration>>,
    /// Tests: the bound of all of one reading of tenants' keys, in place of
    /// [`key_reload::KEY_READS_TOTAL`].
    #[cfg(test)]
    pub(crate) key_reads_total: std::sync::Mutex<Option<std::time::Duration>>,
    /// Tests: run with the tenant's name in a tenant's keys reload that found its tenant still
    /// on, right before it names its new keys in the digests in force.
    #[cfg(test)]
    pub(crate) before_keys_named: std::sync::Mutex<Option<TestHook>>,
    /// Tests: run with the tenant's name right before a tenant's keys reload appends a record
    /// (its `allow` or a `deny`) to the tenant's chain.
    #[cfg(test)]
    pub(crate) before_tenant_record: std::sync::Mutex<Option<TestHook>>,
    /// Tests: run with the tenant's name on the blocking thread of a tenant's policy reload,
    /// after its size check and right before it loads the tenant, so a test can change the
    /// policy file in between.
    #[cfg(test)]
    pub(crate) before_policy_load: std::sync::Mutex<Option<TestHook>>,
    /// Tests: run by a tenant's policy reload as it puts its policies in force, once it read
    /// the tenants in force that it puts its own among.
    #[cfg(test)]
    pub(crate) before_policy_swap: std::sync::Mutex<Option<TestHook>>,
    /// Tests: run by each try to record the digests in force after a change
    /// ([`crate::cluster_status::record_in_force_now`]), right after it read them from memory, so
    /// a test can make a change that they do not hold, and count the tries.
    #[cfg(all(test, feature = "postgres"))]
    pub(crate) after_in_force_read: std::sync::Mutex<Option<TestHook>>,
    /// Tests: make the grant of `POST /admin/tenants/{tenant}/access` fail as a node that lost
    /// its term between the records and the grant does (`not_leader`).
    #[cfg(test)]
    pub(crate) fail_access_grant: std::sync::atomic::AtomicBool,
    /// Tests: run with the tenant's name on the blocking thread of
    /// `POST /admin/tenants/{tenant}/access`, after its records and right before its grant, so
    /// a test can reload the tenants in between.
    #[cfg(test)]
    pub(crate) before_access_grant: std::sync::Mutex<Option<TestHook>>,
    /// Tests: run with `platform` on the blocking thread of `POST /admin/platform/keys/reload`,
    /// right before it takes the keyring lock, so a test can change the platform chain's keys
    /// between the handler's first read of them and the checks under the lock.
    #[cfg(test)]
    pub(crate) before_platform_keys_lock: std::sync::Mutex<Option<TestHook>>,
    /// Tests: make the swap of `POST /admin/platform/keys/reload` fail as a store fault does,
    /// once the new signer is set and before the trust is.
    #[cfg(test)]
    pub(crate) fail_platform_keys_trust: std::sync::atomic::AtomicBool,
    /// Tests: run with `platform` in the swap of `POST /admin/platform/keys/reload`, once the
    /// new signer is set and before the trust is (before the fault of
    /// `fail_platform_keys_trust`), so a test can sign a checkpoint with the new key there.
    #[cfg(test)]
    pub(crate) during_platform_keys_swap: std::sync::Mutex<Option<TestHook>>,
    /// Tests: run with `platform` right before a failed swap of
    /// `POST /admin/platform/keys/reload` puts back the signer and the trust in force before.
    #[cfg(test)]
    pub(crate) before_platform_keys_put_back: std::sync::Mutex<Option<TestHook>>,
    /// The tenants whose chain head a readiness read is reading now, each with its read
    /// ([`readiness::read_head`]): at most one read per tenant runs at a time, and a caller
    /// meanwhile waits for it.
    pub(crate) head_reads:
        std::sync::Mutex<std::collections::BTreeMap<String, readiness::InFlightRead>>,
    /// The tenants (and `platform`) whose key files a cluster report is reading now
    /// (`crate::cluster_status::on_disk`): a report reads at most one tenant's files once at a
    /// time, so reads that end late never pile up.
    pub(crate) report_key_reads: std::sync::Mutex<std::collections::BTreeSet<String>>,
    /// Which tenants' files a load would refuse, of those a cluster report found changed
    /// ([`report_checks`]).
    pub(crate) report_checks: report_checks::ReportChecks,
    /// Tests: run with the tenant's name on the blocking thread of a cluster report's read of
    /// its key files, before it reads, so a test can hold a read past the report's bound.
    #[cfg(test)]
    pub(crate) before_report_key_read: std::sync::Mutex<Option<TestHook>>,
    /// Tests: the bound of a cluster report's reads of key files, in place of
    /// [`key_reload::KEY_READ_DEADLINE`].
    #[cfg(test)]
    pub(crate) report_key_reads_deadline: std::sync::Mutex<Option<std::time::Duration>>,
    /// Tests: run with the tenant's name on the blocking thread of a readiness read of its
    /// chain head, before it reads; an `Err` fails the read, and a hook that blocks stalls it.
    #[cfg(test)]
    pub(crate) before_head_read: std::sync::Mutex<Option<HeadHook>>,
    /// Tests: the bound of a readiness read of a chain head in place of
    /// [`readiness::HEAD_READ_TIMEOUT`].
    #[cfg(test)]
    pub(crate) head_read_timeout: std::sync::Mutex<Option<std::time::Duration>>,
    /// Tests: how many chain heads `GET /admin/tenants` reads at once, in place of
    /// [`readiness::HEAD_READS_AT_ONCE`].
    #[cfg(test)]
    pub(crate) head_reads_at_once: std::sync::Mutex<Option<usize>>,
    /// Tests: how long `GET /admin/tenants` waits for the chain heads, in place of
    /// [`readiness::LIST_READS_DEADLINE`].
    #[cfg(test)]
    pub(crate) list_reads_deadline: std::sync::Mutex<Option<std::time::Duration>>,
    /// Tests: run with the name of each read of [`reads`], on its blocking thread before it
    /// reads, so a test can hold one.
    #[cfg(test)]
    pub(crate) before_files_read: std::sync::Mutex<Option<TestHook>>,
    /// Tests: run with the name of the read of a tenant's files on the blocking thread that
    /// checks what it gave ([`reads::each`]), before it does, so a test can slow the checks.
    #[cfg(test)]
    pub(crate) before_files_check: std::sync::Mutex<Option<TestHook>>,
    /// The tenant the next reading of all the tenants' files begins with
    /// ([`reads::each`]): the first one the last reading that ran out of time had none for.
    pub(crate) read_first: std::sync::Mutex<Option<String>>,
}

/// Each tenant directory found, by name: the state of its files, or why they cannot be read
/// ([`Tenancy::files_states`]).
pub type FilesStates = BTreeMap<String, Result<spec::FilesState, String>>;

/// Tests: a hook of [`Tenancy::before_head_read`].
#[cfg(test)]
pub(crate) type HeadHook = Arc<dyn Fn(&str) -> Result<(), String> + Send + Sync>;

/// Tests: a hook of [`Tenancy::before_keyring_lock`].
#[cfg(test)]
pub(crate) type TestHook = Arc<dyn Fn(&str) + Send + Sync>;

impl std::fmt::Debug for Tenancy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tenancy")
            .field("directory", &self.directory)
            .field("egress", &self.egress)
            .finish_non_exhaustive()
    }
}

/// Whether another account than root and `account` can change a directory of this owner and mode.
/// In a sticky one only its owner and the owner of an entry may rename or remove that entry, which
/// is enough for a directory `above` the one asked about.
#[cfg(unix)]
fn others_can_change(owner: u32, mode: u32, account: u32, above: bool) -> bool {
    let sticky = above && mode & 0o1000 != 0;
    ![0, account].contains(&owner) || (mode & 0o022 != 0 && !sticky)
}

impl Tenancy {
    /// The settings of `config`'s `[tenancy]` with tenancy on, checked
    /// ([`crate::config::TenancySection::check_enabled`]). `None` without the section or with
    /// `enabled = false`.
    ///
    /// # Errors
    ///
    /// As [`crate::config::TenancySection::check_enabled`].
    pub fn from_config(config: &Config) -> anyhow::Result<Option<Self>> {
        let Some(section) = config.tenancy.as_ref().filter(|t| t.enabled) else {
            return Ok(None);
        };
        let directory = section.check_enabled(config)?;
        let allow = egress::EgressAllow::parse(&section.egress_allow)
            .map_err(|e| anyhow::anyhow!("[tenancy] egress_allow: {e}"))?
            .with_own_listeners(
                egress::OwnListeners::of(config)
                    .map_err(|e| anyhow::anyhow!("[tenancy] own_addresses: {e}"))?,
            );
        Ok(Some(Self {
            directory,
            egress: egress::Egress::new(allow),
            keys: keys::KeySource::from_config(config)?,
            caps: section.caps(config)?,
            overrides: section.override_caps(config)?,
            totals: crate::config::TenantTotals::of(config),
            platform: Arc::new(config.clone()),
            pins: section.import_pins()?,
            reload: reload_lock::ReloadLock::default(),
            policy_checks: policy_checks::PolicyChecks::default(),
            import_writes: std::sync::Mutex::default(),
            import_faults: std::sync::Mutex::default(),
            open_retires: std::sync::Mutex::default(),
            #[cfg(test)]
            before_keyring_lock: std::sync::Mutex::new(None),
            #[cfg(test)]
            before_last_checkpoints: std::sync::Mutex::new(None),
            #[cfg(test)]
            before_import_read: std::sync::Mutex::new(None),
            #[cfg(test)]
            before_key_read: std::sync::Mutex::new(None),
            #[cfg(test)]
            key_read_deadline: std::sync::Mutex::new(None),
            #[cfg(test)]
            key_reads_total: std::sync::Mutex::new(None),
            #[cfg(test)]
            before_tenant_record: std::sync::Mutex::new(None),
            #[cfg(test)]
            before_keys_named: std::sync::Mutex::new(None),
            #[cfg(test)]
            before_policy_load: std::sync::Mutex::new(None),
            #[cfg(test)]
            before_policy_swap: std::sync::Mutex::new(None),
            #[cfg(all(test, feature = "postgres"))]
            after_in_force_read: std::sync::Mutex::new(None),
            #[cfg(test)]
            fail_access_grant: Default::default(),
            #[cfg(test)]
            before_access_grant: std::sync::Mutex::new(None),
            #[cfg(test)]
            before_platform_keys_lock: std::sync::Mutex::new(None),
            #[cfg(test)]
            fail_platform_keys_trust: Default::default(),
            #[cfg(test)]
            during_platform_keys_swap: std::sync::Mutex::new(None),
            #[cfg(test)]
            before_platform_keys_put_back: std::sync::Mutex::new(None),
            head_reads: std::sync::Mutex::default(),
            report_key_reads: std::sync::Mutex::default(),
            report_checks: report_checks::ReportChecks::default(),
            #[cfg(test)]
            before_report_key_read: std::sync::Mutex::new(None),
            #[cfg(test)]
            report_key_reads_deadline: std::sync::Mutex::new(None),
            #[cfg(test)]
            before_head_read: std::sync::Mutex::new(None),
            #[cfg(test)]
            head_read_timeout: std::sync::Mutex::new(None),
            #[cfg(test)]
            head_reads_at_once: std::sync::Mutex::new(None),
            #[cfg(test)]
            list_reads_deadline: std::sync::Mutex::new(None),
            #[cfg(test)]
            before_files_read: std::sync::Mutex::new(None),
            #[cfg(test)]
            before_files_check: std::sync::Mutex::new(None),
            read_first: std::sync::Mutex::default(),
        }))
    }

    /// The canonical tenants directory.
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// Whether a tenant's directory is safe from a second name of another account's file, as a
    /// start and each tenants reload need it ([`hardlinks::check`]).
    ///
    /// # Errors
    ///
    /// Why it is not.
    pub(crate) fn check_hardlinks(&self) -> Result<Option<hardlinks::Ground>, String> {
        let section = self.platform.tenancy.as_ref();
        hardlinks::check(section.is_some_and(|t| t.allow_unprotected_hardlinks))
    }

    /// What a start warns of: a tenants directory, or a directory above it, that another account
    /// than the platform's may change. The directories above it are those of its path as the
    /// config writes it and of the path with its links resolved.
    pub(crate) fn start_warnings(&self) -> Vec<String> {
        let mut warnings = Vec::new();
        #[cfg(unix)]
        let written = self.platform.tenancy.as_ref();
        #[cfg(unix)]
        for dir in self
            .directory
            .ancestors()
            .chain(
                written
                    .and_then(|t| t.directory.as_deref())
                    .into_iter()
                    .flat_map(|w| w.ancestors().skip(1)),
            )
            .collect::<std::collections::BTreeSet<_>>()
        {
            use std::os::unix::fs::MetadataExt as _;
            let Ok(meta) = std::fs::metadata(dir) else {
                continue;
            };
            let account = rustix::process::geteuid().as_raw();
            let above = dir != self.directory;
            if others_can_change(meta.uid(), meta.mode(), account, above) {
                warnings.push(format!(
                    "another account can change {}, which holds the tenants' directories \
                     ([tenancy] directory): its owner is {} and its mode {:04o}. Whoever can \
                     change it chooses what a tenant is, so it must be the platform's alone",
                    dir.display(),
                    meta.uid(),
                    meta.mode() & 0o7777
                ));
            }
        }
        warnings
    }

    /// The egress rule of the tenants.
    pub fn egress(&self) -> &egress::Egress {
        &self.egress
    }

    /// `self`, with the platform's and the tenants' signers (`[tenancy.vault]`) under
    /// `limiter`, the one of the server's `[issuer.vault]`. Nothing for key files.
    pub(crate) fn with_signature_limiter(
        mut self,
        shared: &Arc<crate::external_signer::limiter::Limiter>,
    ) -> Self {
        if let keys::KeySource::Vault { limiter, .. } = &mut self.keys {
            *limiter = Arc::clone(shared);
        }
        self
    }

    /// Tests: `self`, with the egress rule resolving names through `resolver`.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn with_resolver_for_tests(
        mut self,
        resolver: Arc<dyn reqwest::dns::Resolve>,
    ) -> Self {
        self.egress = egress::Egress::with_resolver(self.egress.allow().clone(), resolver);
        self
    }

    /// Where the tenants' keys are.
    pub fn key_source(&self) -> &keys::KeySource {
        &self.keys
    }

    /// The platform config the tenants are loaded against.
    pub fn platform(&self) -> &Config {
        &self.platform
    }

    /// [`platform`](Self::platform), for a read that may outlive its caller.
    pub(crate) fn shared_platform(&self) -> Arc<Config> {
        Arc::clone(&self.platform)
    }

    /// The import markers the platform's config pins.
    pub(crate) fn import_pins(&self) -> &attenuo_audit::tenant_import::ImportPins {
        &self.pins
    }

    /// The keys `[tenancy] dropped_audit_kids` lists: none on Postgres, where the digests in
    /// force hold a tenant to its keys, and a keys reload alone drops one.
    pub(crate) fn dropped_audit_kids(&self) -> &[String] {
        if self.platform.store.is_postgres() {
            return &[];
        }
        self.platform
            .tenancy
            .as_ref()
            .map_or(&[], |t| &t.dropped_audit_kids)
    }

    /// The caps every tenant gets from `[tenancy]` (a `tenant.toml` may lower them).
    pub fn caps(&self) -> &TenantCaps {
        &self.caps
    }

    /// Tests: what all tenants other than the default may hold together of each shared pool,
    /// as the fit check counts it.
    #[cfg(test)]
    pub(crate) fn totals(&self) -> &crate::config::TenantTotals {
        &self.totals
    }

    /// The keyring for `next`, a snapshot of the tenants about to be put in force, from
    /// `old_keys` ([`keys::next_keyring`]): a tenant with an entry keeps it, an enabled tenant
    /// with none gets its first keys from `read` ([`Tenancy::read_first_loads`]), and a
    /// disabled or removed tenant has none. `seen` is the keyring those reads began from.
    /// Reads nothing.
    pub(crate) fn keyring_for(
        &self,
        platform_kids: &std::collections::BTreeSet<String>,
        metrics: &crate::metrics::Metrics,
        seen: &keys::Keyring,
        old_keys: &keys::Keyring,
        next: &Tenants,
        read: std::collections::BTreeMap<String, keys::KeyRead>,
    ) -> keys::Keyring {
        keys::next_keyring(platform_kids, metrics, seen, old_keys, next, read)
    }

    /// Read, one after another, the keys of the tenants of `next` that `old_keys` holds no
    /// entry for, made when missing ([`keys::first_loads`]). Blocking; for the start, where
    /// nothing else waits. A reload reads them with deadlines
    /// ([`crate::tenancy::key_reload::read_keys`]). Called by `TenancyAtStart::prepare`, which
    /// a start with tenancy on runs before the stores open.
    pub(crate) fn read_first_loads(
        &self,
        metrics: &Arc<crate::metrics::Metrics>,
        old_keys: &keys::Keyring,
        next: &Tenants,
    ) -> std::collections::BTreeMap<String, keys::KeyRead> {
        keys::first_loads(old_keys, next)
            .into_iter()
            .map(|spec| {
                let read = keys::read_key(
                    &self.keys,
                    &self.platform,
                    &spec,
                    metrics,
                    keys::Missing::Make,
                );
                (spec.id.as_str().to_owned(), read)
            })
            .collect()
    }

    /// Read every entry of the directory and load each tenant, its policies checked with
    /// `guard` (the platform guard in force). Blocking: it reads files and builds what the
    /// checks build, a few tenants at a time (`policy_checks::in_order`). The policies of a
    /// tenant are not built when this process has built the same ones (`policy_checks`).
    ///
    /// # Errors
    ///
    /// When the directory itself cannot be read: nothing is loaded.
    pub fn scan(
        &self,
        now: OffsetDateTime,
        guard: Option<Arc<attenuo_policy::Guard>>,
    ) -> Result<Scan, String> {
        let cx = self.load_context(now, guard);
        let (ids, refused) = self.entries()?;
        let loaded = policy_checks::in_order(&ids, policy_checks::at_once(), |id| {
            spec::load(&self.directory, id, &cx)
        });
        cx.policies.log("tenants");
        let tenants: BTreeMap<_, _> = ids
            .iter()
            .map(|id| id.as_str().to_owned())
            .zip(loaded)
            .collect();
        self.policy_checks
            .keep_only(|name| tenants.contains_key(name));
        Ok(Scan { tenants, refused })
    }

    /// [`scan`](Self::scan) for a reload of a server that serves: the list of the directory
    /// and each tenant's files read within their limits ([`reads`]), and what was read checked
    /// outside them. A tenant whose files are late is refused, as one whose files do not load,
    /// and named in [`WithinLimits::late`] too. It goes on to its end when the caller goes away
    /// ([`reads::to_its_end`]).
    ///
    /// # Errors
    ///
    /// When the directory itself cannot be read, or not in time: nothing is loaded.
    pub(crate) async fn scan_within(
        self: &Arc<Self>,
        state: &Arc<crate::state::AppState>,
        now: OffsetDateTime,
        guard: Option<Arc<attenuo_policy::Guard>>,
    ) -> Result<WithinLimits, String> {
        let (tenancy, state) = (Arc::clone(self), Arc::clone(state));
        reads::to_its_end(async move { tenancy.read_and_check(&state, now, guard).await }).await
    }

    /// [`scan_within`](Self::scan_within), while the caller waits.
    async fn read_and_check(
        self: &Arc<Self>,
        state: &Arc<crate::state::AppState>,
        now: OffsetDateTime,
        guard: Option<Arc<attenuo_policy::Guard>>,
    ) -> Result<WithinLimits, String> {
        let total = reads::Total::start(state);
        let listing = Arc::clone(self);
        let (ids, refused) = reads::one(state, reads::DIRECTORY, move |_| listing.entries())
            .await
            .map_err(|e| format!("the tenants directory cannot be read: {e}"))??;
        let names = ids.iter().map(|id| id.as_str().to_owned()).collect();
        let (reading, checking) = (Arc::clone(self), Arc::clone(self));
        let with = guard.clone();
        let counts = Arc::new(policy_checks::Counts::default());
        let counting = Arc::clone(&counts);
        let loaded = reads::each(
            state,
            total,
            names,
            move |name| {
                let id = TenantId::parse(name).map_err(|e| e.to_string())?;
                let cx = reading.load_context(now, guard.clone());
                spec::read(&reading.directory, &id, &cx)
            },
            move |_, read: Result<spec::ReadTenant, String>| {
                let cx = spec::LoadContext {
                    policies: checking.policy_checks.pass_of(&counting),
                    ..checking.load_context(now, with.clone())
                };
                Ok(read?.check(&cx)?.spec)
            },
        )
        .await;
        counts.log("tenants");
        self.policy_checks
            .keep_only(|name| loaded.contains_key(name));
        let mut late = BTreeMap::new();
        let mut tenants = BTreeMap::new();
        for (name, loaded) in loaded {
            let loaded = loaded.unwrap_or_else(|e| {
                let why = format!("tenant `{name}`: reading its files: {e}");
                if matches!(e, reads::NoAnswer::Late(_)) {
                    late.insert(name.clone(), why.clone());
                }
                Err(why)
            });
            tenants.insert(name, loaded);
        }
        let scan = Scan { tenants, refused };
        Ok(WithinLimits { scan, late })
    }

    /// Read the tenant `id` for one of its own routes ([`spec::read_for_tenant_route`]): from
    /// the `tenant.toml` whose SHA-256 is `tenant_file_sha256`, with no egress reason in the
    /// answer. Blocking.
    ///
    /// # Errors
    ///
    /// As [`spec::read_for_tenant_route`].
    pub(crate) fn read_for_tenant_route(
        &self,
        id: &TenantId,
        now: OffsetDateTime,
        guard: Option<Arc<attenuo_policy::Guard>>,
        tenant_file_sha256: &digests::ContentSha256,
    ) -> Result<spec::ReadTenant, spec::RouteLoadError> {
        spec::read_for_tenant_route(
            &self.directory,
            id,
            &self.load_context(now, guard),
            tenant_file_sha256,
        )
    }

    /// What a tenant is loaded with: the platform's config, egress rule and caps, `now`, and
    /// the platform guard `guard`.
    pub(crate) fn load_context(
        &self,
        now: OffsetDateTime,
        guard: Option<Arc<attenuo_policy::Guard>>,
    ) -> spec::LoadContext<'_> {
        spec::LoadContext {
            platform: &self.platform,
            directory: &self.directory,
            egress: self.egress.allow(),
            caps: self.caps,
            overrides: &self.overrides,
            now,
            guard,
            policies: self.policy_checks.pass(),
        }
    }

    /// The digests of each tenant directory's files as they are on disk now, by name, each with
    /// where they are and whether the tenant's `tenant.toml` enables it now
    /// ([`spec::files_state`]): bytes only,
    /// nothing validated or built. For the periodic cluster report, which runs every few
    /// seconds. Entries that are not tenant directories are left out.
    ///
    /// # Errors
    ///
    /// When the directory itself cannot be read.
    pub fn files_states(&self) -> Result<FilesStates, String> {
        let (ids, _) = self.entries()?;
        Ok(ids
            .into_iter()
            .map(|id| {
                let d = spec::files_state(&self.directory, &id);
                (id.as_str().to_owned(), d)
            })
            .collect())
    }

    /// [`entries_of`] the tenants directory.
    fn entries(&self) -> Result<(Vec<TenantId>, RefusedEntries), String> {
        entries_of(&self.directory)
    }
}

/// The entries of `directory` (the tenants directory, or one with a directory for each tenant
/// as it has), in name order: the tenant names, and each entry that is not a tenant's with
/// why. Names starting with `.` are left alone.
fn entries_of(directory: &Path) -> Result<(Vec<TenantId>, RefusedEntries), String> {
    let entries = std::fs::read_dir(directory)
        .map_err(|e| format!("the tenants directory cannot be read: {e}"))?;
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("the tenants directory cannot be read: {e}"))?;
        names.push(entry.file_name());
    }
    names.sort();
    let (mut ids, mut refused) = (Vec::new(), Vec::new());
    for raw in names {
        let shown = raw.to_string_lossy().into_owned();
        if shown.starts_with('.') {
            continue;
        }
        let Some(name) = raw.to_str() else {
            refused.push((
                shown,
                "the name is not UTF-8, so it is not a tenant name".into(),
            ));
            continue;
        };
        match TenantId::parse(name) {
            Ok(id) => ids.push(id),
            Err(e) => refused.push((
                shown,
                format!(
                    "`{name}` is not a tenant name ({e}); every entry of [tenancy] \
                     directory is a tenant directory or starts with `.`"
                ),
            )),
        }
    }
    Ok((ids, refused))
}

/// The entries of the tenants directory that are not tenant directories, each with why.
type RefusedEntries = Vec<(String, String)>;

/// One reading of the tenants directory.
#[derive(Debug, Default)]
pub struct Scan {
    /// Each entry with a valid tenant name, loaded or refused (the reason names the tenant).
    pub tenants: BTreeMap<String, Result<TenantSpec, String>>,
    /// Each entry that is not a tenant directory (a malformed or reserved name), with why.
    pub refused: Vec<(String, String)>,
}

/// What [`Tenancy::scan_within`] gives.
#[derive(Debug)]
pub(crate) struct WithinLimits {
    /// The reading.
    pub(crate) scan: Scan,
    /// The tenants refused in it because their files were not read in time, each with that
    /// reason.
    pub(crate) late: BTreeMap<String, String>,
}

/// What the registry holds for one tenant other than the default.
#[derive(Debug, Clone, Default)]
pub struct TenantEntry {
    /// The tenant as loaded last, `None` when it never loaded.
    pub spec: Option<Arc<TenantSpec>>,
    /// When [`spec`](Self::spec) was loaded.
    pub loaded_at: Option<OffsetDateTime>,
    /// Why the last reading of its files was refused, `None` when it loaded.
    pub last_error: Option<String>,
    /// Set while the outcome of a retire of its name is not known: from that retire until the
    /// next tenants reload is in force. The tenant is then dropped, with no spec.
    pub retire_unknown: Option<RetireUnknown>,
}

/// What a retire whose outcome is not known left of a tenant ([`TenantEntry::retire_unknown`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetireUnknown {
    /// Whether the last reading found a directory of that name. Without one, the entry is there
    /// only to show the retire: it is no tenant directory, and is not counted as one.
    pub had_directory: bool,
}

impl TenantEntry {
    /// Whether the tenant is loaded and enabled.
    pub fn enabled(&self) -> bool {
        self.spec.as_ref().is_some_and(|s| s.enabled)
    }
}

/// The registry's snapshot of the tenants other than the default.
#[derive(Debug, Clone, Default)]
pub struct Tenants {
    /// By name.
    pub entries: BTreeMap<String, TenantEntry>,
    /// The entries of the directory that are not tenant directories, from the last reading.
    pub refused: Vec<(String, String)>,
    /// When the directory was last read; `None` before the first reading.
    pub scanned_at: Option<OffsetDateTime>,
    /// The names of the store's tenants, as the name guard of that reading left them
    /// (`names::Verdict::names`).
    pub names: Arc<BTreeMap<String, attenuo_audit::NameState>>,
}

/// What a reading changed, by tenant name.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Changes {
    /// Loaded for the first time.
    pub added: Vec<String>,
    /// Loaded with other files than before, still enabled.
    pub changed: Vec<String>,
    /// Loaded with `enabled = false`, enabled before or new.
    pub disabled: Vec<String>,
    /// Gone from the directory.
    pub removed: Vec<String>,
    /// The same files as before.
    pub unchanged: Vec<String>,
    /// Refused: each with why. A tenant that had loaded before keeps what it had.
    pub refused: Vec<Refused>,
}

/// A refused tenant or directory entry.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Refused {
    /// The entry's name.
    pub name: String,
    /// Why.
    pub reason: String,
    /// Whether it keeps what it had loaded before.
    pub kept_previous: bool,
}

impl Changes {
    /// Whether nothing was refused.
    pub fn complete(&self) -> bool {
        self.refused.is_empty()
    }
}

/// Hold the tenants of `held`, whose chain the full rollback check could not judge under
/// their keys at a reconnect (the reason of each): each that has keys loses them
/// ([`keys::KeyLoadError::Unjudged`]), whatever the term (`Leadership::hold_memory`), and its
/// workers stop; each, with keys or not, loses its chain's signer and trust. Its chain is judged under the keys read
/// before they go in force again: a tenants reload, its keys reload, a takeover's re-read.
#[cfg(feature = "postgres")]
pub(crate) fn hold_tenants(state: &crate::state::AppState, held: BTreeMap<TenantId, String>) {
    let taken: Vec<String> = {
        let _keyring = state.tenants().lock_keyring();
        let mut next = (*state.tenants().keyring()).clone();
        let mut taken = Vec::new();
        for (tenant, why) in &held {
            let name = tenant.as_str();
            if let Some((k, held)) = next
                .get(name)
                .and_then(|k| k.keys().ok().map(|held| (k, held)))
            {
                let refused = k.replaced(
                    k.issuer_url().to_owned(),
                    Err(keys::KeyLoadError::Unjudged(keys::Unjudged::of(
                        format!(
                            "its audit chain could not be judged against the rollback \
                             reference under its keys when the node's database connection was \
                             opened again: {why}; it has no keys until a reload judges it"
                        ),
                        Some(&held),
                    ))),
                );
                next.insert(name.to_owned(), Arc::new(refused));
                taken.push(name.to_owned());
            }
        }
        if !taken.is_empty() {
            state.leadership.hold_memory(|c| {
                state.tenants().replace_keyring(c, Arc::new(next));
            });
            crate::cluster_status::note_held(state);
        }
        // Every held tenant's chain, with keys taken just now or none before: a chain that
        // still holds a signer or a trust its tenant's keys no longer back is cleared too, so
        // the check's next run finds it with no keys.
        for tenant in held.keys() {
            crate::state::close_chain(state, tenant.as_str());
        }
        taken
    };
    for (tenant, why) in held
        .iter()
        .filter(|(t, _)| taken.iter().any(|n| n == t.as_str()))
    {
        tracing::error!(
            tenant = %tenant,
            reason = %why,
            "the full rollback check could not judge a tenant's chain under its keys when the \
             database connection was opened again: the tenant is held with no keys"
        );
    }
    if !taken.is_empty() {
        forget_unserved(state);
    }
}

/// Hold each tenant of `refused` that still has the keys refused, then close its chain: its
/// import does not agree or could not be read, or its chain did not take its keys
/// ([`crate::state::install_chain_keys`]). With its keys left in the keyring it would be served
/// with a chain nothing signs. Takes keys away only, so whatever the term. The caller holds the
/// keyring lock, and brings the workers in line after ([`forget_unserved`]). The tenants held.
pub(crate) fn hold_refused(
    s: &crate::state::AppState,
    refused: BTreeMap<String, imports::Refused>,
) -> Vec<String> {
    if refused.is_empty() {
        return Vec::new();
    }
    let mut next = (*s.tenants().keyring()).clone();
    let held = imports::hold_in(&mut next, refused);
    if !held.is_empty() {
        s.leadership
            .hold_memory(|c| s.tenants().replace_keyring(c, Arc::new(next)));
        crate::cluster_status::note_held(s);
    }
    for name in &held {
        crate::state::close_chain(s, name);
    }
    held
}

/// Hold the tenant `name` for `why`, whatever keys it has, then close its chain, as
/// [`hold_refused`]. Nothing for a tenant with no entry.
pub(crate) fn hold_one(s: &crate::state::AppState, name: &str, why: keys::KeyLoadError) {
    let mut next = (*s.tenants().keyring()).clone();
    let Some(entry) = next.get(name) else { return };
    let held = entry.replaced(entry.issuer_url().to_owned(), Err(why));
    next.insert(name.to_owned(), Arc::new(held));
    s.leadership
        .hold_memory(|c| s.tenants().replace_keyring(c, Arc::new(next)));
    crate::cluster_status::note_held(s);
    crate::state::close_chain(s, name);
}

/// Put the keyring `next` in force after `before`, with what `with` changes in the same step,
/// and each tenant's keys on its chain, so that no tenant is routable with a chain that does
/// not hold its keys:
///
/// 1. `next` goes in force with every tenant that gets keys held
///    ([`keys::KeyLoadError::being_given`]); a tenant that keeps its entry stays served, and
///    its chain keeps its signer. Then `before_chains` runs: the tenants that `next` leaves out are
///    not routable any more, and their chains still have their keys
///    ([`last_checkpoints`]);
/// 2. the chains get their keys ([`crate::state::install_chain_keys`]);
/// 3. a tenant that keeps its entry and whose chain refused its keys is held, then its chain
///    closed; so is a tenant that gets keys judged before the last run of the full rollback
///    check began ([`judged_too_early`]);
/// 4. the tenants whose chains took their keys get them in force, and the others stay held,
///    now with the cause.
///
/// The caller holds the keyring lock, and brings the workers in line after
/// ([`forget_unserved`]).
///
/// # Errors
///
/// As [`crate::cluster::Leadership::change_memory`]: refused at step 1, nothing changes;
/// refused at step 4 (the term ended meanwhile), the tenants that were to get keys stay held
/// and their chains are closed. In a takeover, keys judged too early refuse the whole step the
/// same way, and the next attempt runs the check again.
pub(crate) fn put_keyring_in_force(
    s: &crate::state::AppState,
    before: &keys::Keyring,
    mut next: keys::Keyring,
    with: impl FnOnce(&crate::in_force::Changing<'_>),
    before_chains: impl FnOnce(),
) -> Result<(), crate::error::ApiError> {
    let mut shown = next.clone();
    let mut fresh = Vec::new();
    for (name, entry) in &next {
        let Ok(k) = entry.keys() else { continue };
        if before.get(name).is_some_and(|b| Arc::ptr_eq(b, entry)) {
            continue;
        }
        let held = entry.replaced(
            entry.issuer_url().to_owned(),
            Err(keys::KeyLoadError::being_given(&k)),
        );
        shown.insert(name.clone(), Arc::new(held));
        fresh.push(name.clone());
    }
    // Until this returns, a tenant without keys may be one that gets its own back.
    let _giving = s.tenants().give_keys();
    s.leadership.change_memory(|c| {
        with(c);
        s.tenants().replace_keyring(c, Arc::new(shown));
    })?;
    before_chains();
    // The comparison below comes after this step. A run of the check that begins before a chain
    // has its keys is seen by it, and a later run judges the chain under them.
    let refused = {
        #[cfg(test)]
        run_before_keys_in_force(s);
        crate::state::install_chain_keys(s, &next, before)
    };
    hold_refused(s, refused.clone());
    if fresh.is_empty() {
        return Ok(());
    }
    let close = |names: &[String]| {
        for name in names {
            crate::state::close_chain(s, name);
        }
    };
    imports::hold_in(&mut next, refused);
    let early = judged_too_early(s, &next, &fresh);
    let put = if !early.is_empty() && crate::cluster_status::holding(s) {
        Err(crate::error::ApiError::new(
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "a tenant's audit chain must be judged once more: since it was judged, the database \
             connection was opened again or the tenant was held for an answer of the sink",
        ))
    } else {
        close(&imports::hold_in(&mut next, early));
        s.leadership
            .change_memory(|c| s.tenants().replace_keyring(c, Arc::new(next)))
    };
    put.inspect_err(|_| close(&fresh)).map(drop)
}

/// The tenants of `names` whose keys in `next` are on their chains and were judged before the
/// last run of the full rollback check began
/// (`crate::rollback::FullCheck::judged_since_the_last_run`): such a run may have passed the
/// chain with no key. Each with its hold. None without a full check.
pub(crate) fn judged_too_early(
    s: &crate::state::AppState,
    next: &keys::Keyring,
    names: &[String],
) -> BTreeMap<String, imports::Refused> {
    #[cfg(feature = "postgres")]
    if let Some(check) = s.leadership.full_check() {
        return names
            .iter()
            .filter_map(|name| {
                let keys = next.get(name)?.keys().ok()?;
                let tenant = TenantId::parse(name).ok()?;
                (!check.judged_since_the_last_run(&tenant, &keys.checkpoint_keys)).then(|| {
                    tracing::error!(
                        tenant = %tenant,
                        "the full rollback check ran again, or the tenant was held for an answer \
                         of the sink, after its chain was judged and before its keys went in \
                         force: the tenant is held with no keys"
                    );
                    let why = keys::KeyLoadError::Unjudged(keys::Unjudged::of(
                        "after its audit chain was judged and before its keys went in force, the \
                         node's database connection was opened again or the tenant was held for \
                         an answer of the sink; it has no keys until a reload judges its chain"
                            .into(),
                        Some(&keys),
                    ));
                    (name.clone(), imports::Refused { keys, why })
                })
            })
            .collect();
    }
    let _ = (s, next, names);
    BTreeMap::new()
}

#[cfg(test)]
type StateHook = Box<dyn FnOnce(&crate::state::AppState)>;

#[cfg(test)]
thread_local! {
    static BEFORE_KEYS_IN_FORCE: std::cell::RefCell<Option<StateHook>> =
        const { std::cell::RefCell::new(None) };
}

/// Run the hook of [`before_keys_in_force`], once.
#[cfg(test)]
pub(crate) fn run_before_keys_in_force(s: &crate::state::AppState) {
    if let Some(hook) = BEFORE_KEYS_IN_FORCE.with(|h| h.borrow_mut().take()) {
        hook(s);
    }
}

/// Run `hook` once, on this thread, while the next keys of a tenant with none are being given:
/// before the keyring that makes it routable is in force. In [`put_keyring_in_force`] that is
/// after its first step, before any chain gets its keys; in a tenant's keys reload, after its
/// chain got them.
#[cfg(test)]
pub(crate) fn before_keys_in_force(hook: StateHook) {
    BEFORE_KEYS_IN_FORCE.with(|h| *h.borrow_mut() = Some(hook));
}

/// Drop the rate tables and DPoP replay parts of each tenant other than the default that the
/// tenants in force no longer serve (removed or disabled), after that set changed; a replay
/// part goes once none of its proofs is live ([`crate::dpop::Dpop::drop_replay_parts_except`]).
/// The limit of the external signer splits its slots between the tenants that have keys now
/// ([`crate::state::AppState::signers_changed`]).
/// A tenant still served keeps them, rebuilt or not, so a reload resets no count. And bring
/// each tenant's notifiers and export sinks in line with the set ([`workers::reconcile`]), and
/// its users' tokens for its upstreams ([`user_tokens`]): one got with settings that are no
/// longer in force is not sent from here on, and those of a tenant without routes, a held one too,
/// are dropped. The sessions of the connect pages of such a tenant end, and those that came
/// through a sign-in whose settings are no longer in force
/// ([`crate::tenant::TenantRegistry::follow_connect_sessions`]). And let go of every state built for a tenant that
/// it is no longer served from ([`drop_out_of_force`]).
///
/// A request still in flight for such a tenant cannot make them again after this: the tables
/// and the cache ask [`crate::tenant::TenantRegistry::served_check`] under their own lock
/// before they keep anything new for a tenant, and this runs after the tenants in force
/// changed.
///
/// It may read files ([`workers::reconcile`]) while it holds its lock, so a tenant's policy
/// reload, which nobody else's files may hold up, does not call it, and lets go of the states
/// itself.
pub(crate) fn forget_unserved(state: &crate::state::AppState) {
    // One call at a time, each reading the tenants in force only once it holds the lock.
    // Every write of the tenants in force (a tenants reload, the start, and a takeover's
    // put-back, which puts an older set back) is followed by a call of this. Only a tenant's
    // policy reload makes none: it changes the policies and can put the files in force at a new
    // place. Here that decides only which built states stay, and it calls `drop_out_of_force`
    // for them. So whichever call takes
    // the lock last reads the tenants as they stand after every write before it, and a write
    // after it is followed by a call that takes the lock later still: what is applied last is
    // always the set written last, never one read before a later write.
    let mut last_oversubscribed = state
        .shares_lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let others = state.tenants().others();
    #[cfg(test)]
    if let Some(hook) = AFTER_READING_TENANTS.with(|h| h.borrow_mut().take()) {
        hook();
    }
    let served = |name: &str| serves(&others, name);
    let closed_tokens = state.tenants().follow_user_tokens(&state.metrics);
    if let Some(connect) = &state.connect {
        state.tenants().follow_connect_sessions(&connect.sessions);
    }
    state.limits.retain_tenants(&served);
    state.dpop.drop_replay_parts_except(&served, state.now());
    state.serve_tenant_shares(&others, &mut last_oversubscribed);
    state.signers_changed(&last_oversubscribed);
    // Before the workers, whose files may take a while to read.
    drop_out_of_force(state);
    // Each tenant's notifiers and export sinks follow the same set (plan PR 12).
    workers::reconcile(state, &others);
    // And what was built with workers that no longer run.
    drop_out_of_force(state);
    // The tokens of a tenant with many users take a while to drop, and no other change of the
    // tenants waits for it.
    drop(last_oversubscribed);
    drop(closed_tokens);
}

/// Let go of each state built for a tenant other than the default that is not in force any more
/// ([`crate::tenant::TenantRegistry::take_out_of_force`]): it is dropped once the last request
/// that uses it ends, on a thread that holds no lock ([`taken_out`]). Called after every change
/// of the tenants, their keys, their workers or the guard in force. Any lock but the registry's
/// own of the built states and the builds may be held.
pub(crate) fn drop_out_of_force(state: &crate::state::AppState) {
    let registry = state.tenants();
    registry.take_out_of_force().let_go(registry);
}

/// [`forget_unserved`]'s reconcile of the workers of the tenants `only` names, alone, under
/// the same lock: nothing else of the tenants in force is applied again
/// ([`workers::retry_held`]).
pub(crate) fn reconcile_some(
    state: &crate::state::AppState,
    only: &std::collections::BTreeSet<String>,
) {
    let _one_at_a_time = state
        .shares_lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let others = state.tenants().others();
    workers::reconcile_only(state, &others, only);
    drop_out_of_force(state);
}

#[cfg(test)]
thread_local! {
    static AFTER_READING_TENANTS: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Run `hook` in the next [`forget_unserved`] on this thread, right after it read the
/// tenants in force.
#[cfg(test)]
pub(crate) fn after_reading_tenants(hook: Box<dyn FnOnce()>) {
    AFTER_READING_TENANTS.with(|h| *h.borrow_mut() = Some(hook));
}

/// Whether `tenant` is the state its tenant is served from now: the default tenant always; any
/// other while it has routes (enabled, with keys) and the state kept for its spec and keys
/// entry in force is this one. A request that found its state before a tenants reload
/// replaced, disabled or removed it is decided on it only while this holds.
pub(crate) fn in_force(app: &crate::state::AppState, tenant: &crate::tenant::TenantState) -> bool {
    if tenant.id().is_default() {
        return true;
    }
    let registry = app.tenants();
    let Some((spec, keys)) = registry.routable(tenant.id()) else {
        return false;
    };
    matches!(
        registry.built(tenant.id().as_str(), &spec, &keys, app.now()),
        Some(Some(s)) if std::ptr::eq(Arc::as_ptr(&s), tenant)
    )
}

/// [`in_force`], for a request that is about to change something of `tenant` or to issue a token
/// for it: what the request was checked against (the tenant's clients, identity providers,
/// operators and policy) must be what the tenant is served with now.
///
/// It is asked at two points. The body extractor of the routes
/// ([`Body`](crate::routes::extract::Body)) asks once the body is read, since a client may send
/// it slowly. A step that commits asks right before it writes
/// ([`require_in_force_to_commit`]), since a key fetch or an external signer may have taken
/// time. A reload that ends between the last check and the end of the commit does not stop that
/// commit. The request's own proofs may be used up by then: a client assertion and a DPoP proof
/// are recorded when they are checked.
///
/// # Errors
///
/// `404 tenant_unknown` when the tenant has no routes any more, as for a request sent now; else
/// `503 temporarily_unavailable` (`tenant_changed`): the same request sent again is checked on
/// the state in force.
pub(crate) fn require_in_force(
    app: &crate::state::AppState,
    tenant: &crate::tenant::TenantState,
) -> Result<(), crate::error::ApiError> {
    if in_force(app, tenant) {
        return Ok(());
    }
    if app.tenants().routable(tenant.id()).is_none() {
        return Err(routes::tenant_unknown());
    }
    Err(replaced())
}

/// The refusal of a request whose tenant's state was replaced meanwhile.
fn replaced() -> crate::error::ApiError {
    crate::error::ApiError::new(
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        "the tenant was reloaded while the request was under way; send the request again, with a \
         new client assertion, DPoP proof or approver's ID token if it had one",
    )
    .with_description(crate::authz::TENANT_CHANGED)
}

/// [`require_in_force`], right before `step` uses anything up or writes.
pub(crate) fn require_in_force_to_commit(
    app: &crate::state::AppState,
    tenant: &crate::tenant::TenantState,
    step: &'static str,
) -> Result<(), crate::error::ApiError> {
    #[cfg(test)]
    if app.tenants().run_commit_hook(step) {
        return Err(replaced());
    }
    require_in_force(app, tenant).inspect_err(|_| {
        tracing::debug!(tenant = %tenant.id(), step, "tenant replaced before the commit");
    })
}

/// Every tenant of `tenants` that was loaded (enabled or not): the tenants the full rollback
/// check judges besides the chains the database lists.
#[cfg(feature = "postgres")]
pub(crate) fn registered(tenants: &Tenants) -> Vec<attenuo_core::TenantId> {
    tenants
        .entries
        .iter()
        .filter(|(_, e)| e.spec.is_some())
        .filter_map(|(n, _)| attenuo_core::TenantId::parse(n).ok())
        .collect()
}

/// Whether `tenants` know the tenant `name` as one that is not meant to be served, so that its
/// chain has no keys by design (`crate::rollback::FullCheck::resting_by`): it is disabled, its
/// name is retired (or may be: a retire takes only a tenant that is disabled or has no
/// directory), or it has no directory while the store has its name. Not a tenant whose files were
/// refused, whatever it was before: nobody knows what they were to say.
#[cfg(feature = "postgres")]
pub(crate) fn at_rest(tenants: &Tenants, name: &str) -> bool {
    use attenuo_audit::NameState;
    let in_store = tenants.names.get(name);
    let Some(entry) = tenants.entries.get(name) else {
        return in_store.is_some();
    };
    match &entry.spec {
        _ if entry.retire_unknown.is_some() => true,
        Some(spec) if entry.last_error.is_none() => !spec.enabled,
        _ => in_store == Some(&NameState::Retired),
    }
}

/// Whether `tenants` serve the tenant `name` (other than the default): loaded and enabled.
pub(crate) fn serves(tenants: &Tenants, name: &str) -> bool {
    tenants.entries.get(name).is_some_and(TenantEntry::enabled)
}

/// Refuse, in `scan`, each tenant whose `[[operators]]` hold the token of a credential of
/// `platform` (`[admin] token` or any `[[admin.operators]]` entry, expired or not), before
/// [`merge`] (ADR-0039 section 4): a token is never both a platform credential and a tenant's
/// operator. A tenant refused on a reload keeps what it had (as for any refusal); at the
/// start it is not served. The same token in two tenants is allowed: a tenant's operator is
/// only ever tried on its own tenant's path. The reason names the operator, never the token
/// or its digest.
fn refuse_platform_tokens(scan: &mut Scan, platform: &crate::operators::AdminCredentials) {
    let platform: std::collections::BTreeSet<[u8; 32]> =
        platform.named_digests().map(|(_, d)| d).collect();
    for (name, slot) in &mut scan.tenants {
        let Ok(spec) = slot else { continue };
        let mut taken: Vec<&str> = spec
            .operators
            .named_digests()
            .filter(|(_, d)| platform.contains(d))
            .map(|(op, _)| op)
            .collect();
        taken.sort_unstable();
        if let Some(op) = taken.first() {
            *slot = Err(format!(
                "tenant `{name}`: [[operators]] `{op}` has the token of a platform credential; a \
                 tenant's operator may not share a token with a platform credential"
            ));
        }
    }
}

/// Each loaded tenant's operator (enabled tenant or not) whose token `platform` would hold,
/// as `(tenant, operator)`, sorted: an operators reload that would make one of them a
/// platform credential is refused (ADR-0039 section 4). Empty with tenancy off.
pub(crate) fn tenant_operators_in(
    state: &crate::state::AppState,
    platform: &crate::operators::AdminCredentials,
) -> Vec<(String, String)> {
    if state.tenancy().is_none() {
        return Vec::new();
    }
    let platform: std::collections::BTreeSet<[u8; 32]> =
        platform.named_digests().map(|(_, d)| d).collect();
    let mut taken: Vec<(String, String)> = Vec::new();
    for (name, entry) in &state.tenants().others().entries {
        let Some(spec) = entry.spec.as_ref() else {
            continue;
        };
        for (op, d) in spec.operators.named_digests() {
            if platform.contains(&d) {
                taken.push((name.clone(), op.to_owned()));
            }
        }
    }
    taken.sort();
    taken
}

/// Part of the reason a tenants reload gives a directory it refuses because it does not fit
/// ([`refuse_unfit_dirs`]): such a directory is checked again at each reload.
pub(crate) const DOES_NOT_FIT: &str = "the tenant directory does not fit in the tenants' shares";

/// Whether `e` is a directory a tenants reload refused because it did not fit: never loaded,
/// and refused for that.
fn refused_for_fit(e: &TenantEntry) -> bool {
    e.spec.is_none()
        && e.last_error
            .as_deref()
            .is_some_and(|r| r.contains(DOES_NOT_FIT))
}

impl Tenancy {
    /// The caps the platform gives the tenant `name`, whatever its own files say: its
    /// `[tenancy.overrides.<name>]` when it has one, else `[tenancy]`'s.
    pub(crate) fn platform_caps_of(&self, name: &str) -> &TenantCaps {
        self.overrides.get(name).unwrap_or(&self.caps)
    }

    /// Whether the default shares fit for the tenant directories `names`
    /// ([`crate::config::default_shares_fit`]), each counted at the platform's value: its
    /// override, or one place for a default share. Every directory counts, enabled or not,
    /// loaded or refused, so nothing in a tenant's own files (`enabled`, `[limits]`) changes
    /// the answer: only the platform's directories, overrides and totals do.
    ///
    /// # Errors
    ///
    /// The first pool that does not fit.
    pub(crate) fn dirs_fit<'a>(
        &self,
        names: impl IntoIterator<Item = &'a str>,
    ) -> Result<(), crate::config::Unfit> {
        let caps: Vec<TenantCaps> = names
            .into_iter()
            .map(|n| *self.platform_caps_of(n))
            .collect();
        crate::config::default_shares_fit(&self.totals, &caps)
    }
}

/// Refuse, in `scan`, each tenant directory that is new to this reload (not in `old`, in it
/// only for a retire of a name with no directory, or refused by an earlier reload because it
/// did not fit) and does not fit
/// ([`Tenancy::dirs_fit`]), before [`merge`]. The directories counted before stay counted,
/// whatever their tenants' files now say; the new ones are taken in name order, each refused
/// (and so not served) if it does not fit beside those counted. A directory gone from the
/// disk is no longer counted. Nothing else changes: no tenant served is refused here.
pub(crate) fn refuse_unfit_dirs(scan: &mut Scan, old: &Tenants, tenancy: &Tenancy) {
    let counted_before = |name: &str| {
        old.entries.get(name).is_some_and(|e| {
            !refused_for_fit(e) && e.retire_unknown.is_none_or(|r| r.had_directory)
        })
    };
    let mut counted: Vec<String> = scan
        .tenants
        .keys()
        .filter(|n| counted_before(n))
        .cloned()
        .collect();
    let new: Vec<String> = scan
        .tenants
        .keys()
        .filter(|n| !counted_before(n))
        .cloned()
        .collect();
    for name in new {
        counted.push(name.clone());
        if let Err(why) = tenancy.dirs_fit(counted.iter().map(String::as_str)) {
            counted.pop();
            if let Some(slot) = scan.tenants.get_mut(&name) {
                *slot = Err(format!(
                    "tenant `{name}`: {DOES_NOT_FIT}: {why}; give a tenant a smaller \
                     override, or remove a tenant directory"
                ));
            }
        }
    }
}

/// The lock that keeps an operators reload and a tenants reload apart, so that each checks
/// the other's credentials as they are at its swap ([`tenant_operators_in`],
/// [`refuse_platform_tokens`]): the tenants reload's lock, whole, `None` with tenancy off. Taken
/// after `AppState::operators_reload`, never before it.
pub(crate) async fn lock_tenants_reload(
    state: &crate::state::AppState,
) -> Option<tokio::sync::OwnedRwLockWriteGuard<()>> {
    match state.tenancy() {
        Some(t) => Some(t.reload.whole().await),
        None => None,
    }
}

/// The snapshot after `scan`, from `old`: a tenant that loaded is put in (added, changed,
/// disabled or unchanged); a tenant whose files are refused keeps its old spec, with the
/// reason; a tenant gone from the directory is removed. The tokens of the operators were compared
/// before ([`compare_tokens`]).
pub(crate) fn merge(old: &Tenants, scan: Compared, now: OffsetDateTime) -> (Tenants, Changes) {
    let scan = scan.into_scan();
    let mut next = Tenants {
        entries: BTreeMap::new(),
        refused: Vec::new(),
        scanned_at: Some(now),
        names: Arc::clone(&old.names),
    };
    let mut changes = Changes::default();
    for (name, loaded) in scan.tenants {
        let before = old.entries.get(&name);
        let before_spec = before.and_then(|e| e.spec.clone());
        match loaded {
            Ok(spec) => {
                let same = before_spec.as_ref().is_some_and(|b| b.files == spec.files);
                if same {
                    changes.unchanged.push(name.clone());
                } else if !spec.enabled && before_spec.as_ref().is_none_or(|b| b.enabled) {
                    changes.disabled.push(name.clone());
                } else if before_spec.is_none() {
                    changes.added.push(name.clone());
                } else {
                    changes.changed.push(name.clone());
                }
                // The same files can be at other places now (a mounted volume written again).
                // That is no change, but what is built from here on reads them there.
                let kept = before_spec.filter(|b| same && b.same_places(&spec));
                let entry = if same {
                    TenantEntry {
                        spec: kept.or_else(|| Some(Arc::new(spec))),
                        loaded_at: before.and_then(|e| e.loaded_at),
                        last_error: None,
                        retire_unknown: None,
                    }
                } else {
                    TenantEntry {
                        spec: Some(Arc::new(spec)),
                        loaded_at: Some(now),
                        last_error: None,
                        retire_unknown: None,
                    }
                };
                next.entries.insert(name, entry);
            }
            Err(reason) => {
                changes.refused.push(Refused {
                    name: name.clone(),
                    reason: reason.clone(),
                    kept_previous: before_spec.is_some(),
                });
                next.entries.insert(
                    name,
                    TenantEntry {
                        spec: before_spec,
                        loaded_at: before.and_then(|e| e.loaded_at),
                        last_error: Some(reason),
                        retire_unknown: None,
                    },
                );
            }
        }
    }
    for name in old.entries.keys() {
        if !next.entries.contains_key(name) {
            changes.removed.push(name.clone());
        }
    }
    for (name, reason) in scan.refused {
        changes.refused.push(Refused {
            name: name.clone(),
            reason: reason.clone(),
            kept_previous: false,
        });
        next.refused.push((name, reason));
    }
    (next, changes)
}

#[cfg(test)]
mod meeting_for_tests;

#[cfg(test)]
mod registry_tests;

#[cfg(test)]
mod memory_tests;

#[cfg(test)]
mod names_tests;

#[cfg(test)]
mod signature_limit_tests;

#[cfg(test)]
pub(crate) mod admin_scope_tests;

// Runs in a process of its own: it sets the proxy variables (see the file).
#[cfg(test)]
mod egress_proxy_tests;

// Postgres only: the file says so (`#![cfg(feature = "postgres")]`).
#[cfg(test)]
pub(crate) mod cluster_tests;

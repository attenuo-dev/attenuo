//! Each tenant's issuer and keys (ADR-0039 section 3, "Tokens (K2)"; plan PR 7).
//!
//! **The issuer.** A tenant other than the default has its own issuer URL,
//! `<[server] public_url>/t/<tenant>` ([`issuer_url`]), which is both the `iss` and the `aud`
//! of its tokens and approval tokens, and the `aud` an ID-JAG for it must carry. Its
//! lifetimes come from its `tenant.toml` (`[issuer]`), and the rest of `[issuer]` from the
//! platform. A token of tenant A therefore fails at tenant B twice over: its `iss` is not B's,
//! and its key is not one B trusts.
//!
//! **The key.** The platform says where it is, never the tenant's own file (ADR-0039 section
//! 2):
//!
//! - `[tenancy] keys_directory`: `<keys_directory>/<tenant>/signing.pem`, an Ed25519 PKCS#8
//!   private key, made (mode 0600, in a directory of mode 0700) at the tenant's first load in
//!   this process when it is missing, as `[issuer] private_key_pem_path` is at start; and the
//!   retired keys that still verify, one PEM file each (private or public), in
//!   `<keys_directory>/<tenant>/previous/`, read in name order. A file there that does not end
//!   in `.pem` is refused, so a key left under another name is not silently dropped; a name
//!   that starts with `.` is left alone.
//! - `[tenancy.vault]`: the Vault Transit key `<key_prefix><tenant>`, reached with the
//!   connection settings of `[issuer.vault]`, signing with the version and trusting only the
//!   `kid`s `[tenancy.vault.tenants.<tenant>]` pins.
//!
//! **Fail closed, one tenant at a time.** A tenant whose key cannot be read or made, or whose
//! Vault key has no pin, has no keys: it issues and verifies nothing, its chain is signed by
//! nothing, and the reason is kept. The other tenants and the default tenant are not
//! affected. A tenant whose keys share a `kid` with the platform's keys is refused the same
//! way. When two tenants name the same `kid`, the tenant that held it before keeps it and the
//! newcomer is refused; when neither held it, both are refused (each refusal is logged and
//! counted in `attenuo_tenant_keys_shared_total`), so a key planted for one tenant cannot take
//! another tenant's keys away. The platform's keys here are its verifying keys and every
//! key the store's own chain signs with or trusts, a dropped key under a ceiling among them
//! (`key_reload::platform_kids`); the default tenant's keys reload refuses a
//! tenant's key in turn, and the store itself refuses a key given to two chains
//! (`AuditChainsIn::chain_check_kids`). Each check runs under the keyring lock
//! (`TenantRegistry::lock_keyring`) against the keys in force when the new
//! ones go in, so no tenant signs or verifies with a key of the platform's or of another
//! tenant's. A tenant Vault key named as the platform's own is refused too.
//!
//! **When a tenant's key is read.** At its first load in the process (or when it is enabled
//! again), by its own keys reload, and at a takeover (which reads every tenant's keys again,
//! failing closed). A tenants reload never changes the keys of a tenant that has them, even
//! when its files changed: a changed `[issuer]` lifetime takes effect at its keys reload.
//!
//! **What follows a tenant's keys.** Its [`IssuerKeys`]: the issuer, the verifier, the JWKS
//! and the checkpoint keys, swapped whole by its keys reload
//! ([`reload_tenant_keys`](crate::tenancy::key_reload::reload_tenant_keys)); and the signer
//! and the trusted keys of its audit chain in the store
//! (`crate::state::install_chain_keys`), so its
//! checkpoints and anchors are signed with its own key and count only under its own keys.
//! The DPoP nonce key and the subject digest key stay the platform's (ADR-0039).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use attenuo_core::TenantId;
use attenuo_token::{Issuer, IssuerConfig};

use crate::config::{Config, TenantVaultKey, VaultSignerSection};
use crate::issuer_keys::{IssuerKeys, KeyFileError, SharedKeys};
use crate::metrics::Metrics;
use crate::tenancy::spec::TenantSpec;

#[cfg(test)]
#[path = "keys_tests.rs"]
mod keys_tests;

/// The signing key's file in a tenant's keys directory.
pub const SIGNING_FILE: &str = "signing.pem";

/// The directory of a tenant's retired keys, in its keys directory.
pub const PREVIOUS_DIR: &str = "previous";

/// What a message shows in place of the keys directory's own path.
const KEYS_SHOWN: &str = "<keys>";

/// The issuer URL of `tenant`: `public_url` (without a trailing `/`) with `/t/<tenant>` after
/// it. The `iss` and `aud` of the tenant's tokens.
pub fn issuer_url(public_url: &str, tenant: &TenantId) -> String {
    format!("{}/t/{}", public_url.trim_end_matches('/'), tenant)
}

/// Where the tenants' keys are, as the platform's `[tenancy]` says.
#[derive(Clone)]
pub enum KeySource {
    /// `[tenancy] keys_directory`, canonical.
    Directory(PathBuf),
    /// `[tenancy.vault]`.
    Vault {
        /// `key_prefix`.
        prefix: String,
        /// `[tenancy.vault.tenants]`.
        pins: BTreeMap<String, TenantVaultKey>,
        /// `[issuer.vault]`, whose connection settings every tenant's key is reached with;
        /// `None` when the platform has none, and then no tenant has a key.
        connection: Option<Box<VaultSignerSection>>,
    },
}

impl std::fmt::Debug for KeySource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Directory(d) => f.debug_tuple("Directory").field(d).finish(),
            Self::Vault { prefix, pins, .. } => f
                .debug_struct("Vault")
                .field("prefix", prefix)
                .field("tenants", &pins.keys().collect::<Vec<_>>())
                .finish_non_exhaustive(),
        }
    }
}

/// Why a tenant has no keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyLoadError {
    /// A key file cannot be read, holds no key of the kind wanted, or repeats another
    /// (`key_file_unreadable`, `key_file_invalid`, `key_duplicate`). The text names the file
    /// under `<keys>`, never what is in it.
    File(KeyFileError, String),
    /// The Vault key cannot be used, or the tenant has no pin (`keys_signer_failed`).
    Signer(String),
    /// A `kid` of the tenant's keys is one of the platform's or of another tenant's
    /// (`tenant_key_shared`).
    Shared(String),
}

impl KeyLoadError {
    /// The error code a keys reload answers it with.
    pub fn code(&self) -> &'static str {
        match self {
            Self::File(KeyFileError::Unreadable { .. }, _) => "key_file_unreadable",
            Self::File(KeyFileError::Invalid { .. }, _) => "key_file_invalid",
            Self::File(KeyFileError::Duplicate { .. }, _) => "key_duplicate",
            Self::Signer(_) => "keys_signer_failed",
            Self::Shared(_) => "tenant_key_shared",
        }
    }
}

impl std::fmt::Display for KeyLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::File(_, shown) | Self::Signer(shown) | Self::Shared(shown) => f.write_str(shown),
        }
    }
}

impl std::error::Error for KeyLoadError {}

impl KeySource {
    /// The key source of `config`'s `[tenancy]`, with tenancy on and its checks passed
    /// ([`crate::config::TenancySection::check_enabled`]).
    ///
    /// # Errors
    ///
    /// When the section names neither source, or `keys_directory` cannot be made canonical.
    pub fn from_config(config: &Config) -> anyhow::Result<Self> {
        let section = config
            .tenancy
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("no [tenancy]"))?;
        match (&section.keys_directory, &section.vault) {
            (Some(dir), None) => Ok(Self::Directory(
                std::fs::canonicalize(dir)
                    .map_err(|e| anyhow::anyhow!("[tenancy] keys_directory cannot be used: {e}"))?,
            )),
            (None, Some(v)) => Ok(Self::Vault {
                prefix: v.key_prefix.clone(),
                pins: v.tenants.clone(),
                connection: config.issuer.vault.clone().map(Box::new),
            }),
            _ => anyhow::bail!(
                "[tenancy] needs exactly one of keys_directory and [tenancy.vault]: the platform \
                 says where each tenant's signing key is, never the tenant's own file"
            ),
        }
    }

    /// The keys directory of `tenant` (a file source only).
    fn dir_of(&self, tenant: &TenantId) -> Option<PathBuf> {
        match self {
            Self::Directory(d) => Some(d.join(tenant.as_str())),
            Self::Vault { .. } => None,
        }
    }

    /// `text` with the keys directory's own path replaced by `<keys>`, so a message never shows
    /// where the platform keeps the keys.
    pub fn scrub(&self, text: &str) -> String {
        match self {
            Self::Directory(d) => {
                let shown = d.display().to_string();
                if shown.is_empty() {
                    text.to_owned()
                } else {
                    text.replace(&shown, KEYS_SHOWN)
                }
            }
            Self::Vault { .. } => text.to_owned(),
        }
    }

    /// The Vault key of `tenant`: its connection, name and pin.
    ///
    /// # Errors
    ///
    /// [`KeyLoadError::Signer`] when the platform has no `[issuer.vault]` to connect with, or
    /// no pin for the tenant.
    pub fn vault_section(&self, tenant: &TenantId) -> Result<VaultSignerSection, KeyLoadError> {
        let Self::Vault {
            prefix,
            pins,
            connection,
        } = self
        else {
            return Err(KeyLoadError::Signer("the tenants' keys are files".into()));
        };
        let connection = connection.as_ref().ok_or_else(|| {
            KeyLoadError::Signer(
                "[tenancy.vault] reaches Vault with the connection settings of [issuer.vault], \
                 and the platform has no [issuer.vault]"
                    .into(),
            )
        })?;
        let pin = pins.get(tenant.as_str()).ok_or_else(|| {
            KeyLoadError::Signer(format!(
                "[tenancy.vault.tenants.{tenant}] is not set: the platform pins the kids of each \
                 tenant's Vault key, and a tenant with no pin has no key"
            ))
        })?;
        let mut section = (**connection).clone();
        let key = format!("{prefix}{tenant}");
        if key == section.key {
            // Refused at load too ([`crate::config::TenancySection::check_enabled`]).
            return Err(KeyLoadError::Shared(format!(
                "tenant `{tenant}`: its Vault key `{key}` is the platform's ([issuer.vault] key); \
                 a tenant signs and verifies with keys of its own only"
            )));
        }
        section.key = key;
        section.key_version = pin.key_version;
        section.expected_kids = pin.expected_kids.clone();
        Ok(section)
    }

    /// The issuer of `tenant` from its key source, with `config` (its `iss`, `aud` and
    /// lifetimes). With `generate`, a key file source makes the tenant's directory and its
    /// signing key when the key is missing; a reload never does. Blocking: it reads files or
    /// asks Vault.
    ///
    /// # Errors
    ///
    /// [`KeyLoadError`], with every path under the keys directory shown as `<keys>/...`.
    pub fn load(
        &self,
        tenant: &TenantId,
        config: IssuerConfig,
        metrics: &Arc<Metrics>,
        generate: bool,
    ) -> Result<Issuer, KeyLoadError> {
        match self.dir_of(tenant) {
            Some(dir) => self.load_files(&dir, config, generate),
            None => {
                let section = self.vault_section(tenant)?;
                crate::state::external_issuer(config, &section, metrics)
                    .map_err(|e| KeyLoadError::Signer(format!("{e:#}")))
            }
        }
    }

    fn load_files(
        &self,
        dir: &Path,
        config: IssuerConfig,
        generate: bool,
    ) -> Result<Issuer, KeyLoadError> {
        let file_error = |e: KeyFileError| {
            let shown = self.scrub(&e.to_string());
            KeyLoadError::File(e, shown)
        };
        let signing = dir.join(SIGNING_FILE);
        if generate && !signing.exists() {
            make_private_dir(dir).map_err(|e| {
                file_error(KeyFileError::Unreadable {
                    path: dir.to_path_buf(),
                    why: e.to_string(),
                })
            })?;
            let issuer = Issuer::generate(config.clone());
            crate::state::write_private_key(&signing, &issuer.private_key_pem()).map_err(|e| {
                file_error(KeyFileError::Unreadable {
                    path: signing.clone(),
                    why: format!("{e:#}"),
                })
            })?;
            tracing::info!(
                key = %self.scrub(&signing.display().to_string()),
                kid = %issuer.key_id(),
                "generated a new tenant signing key"
            );
        }
        let previous = previous_files(&dir.join(PREVIOUS_DIR)).map_err(file_error)?;
        crate::issuer_keys::read_key_files_blocking(config, &signing, &previous).map_err(file_error)
    }
}

/// `dir` and its missing parents, the last with mode 0700.
fn make_private_dir(dir: &Path) -> std::io::Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(dir)
}

/// The retired key files in `dir`, by name: every `*.pem` entry; nothing when `dir` does not
/// exist. A name that starts with `.` is left alone; any other entry is refused.
fn previous_files(dir: &Path) -> Result<Vec<PathBuf>, KeyFileError> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(KeyFileError::Unreadable {
                path: dir.to_path_buf(),
                why: e.to_string(),
            })
        }
    };
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| KeyFileError::Unreadable {
            path: dir.to_path_buf(),
            why: e.to_string(),
        })?;
        let name = entry.file_name();
        let shown = name.to_string_lossy();
        if shown.starts_with('.') {
            continue;
        }
        if !shown.ends_with(".pem") {
            return Err(KeyFileError::Invalid {
                path: entry.path(),
                why: "is in the retired keys directory but its name does not end in `.pem`",
                cause: None,
            });
        }
        out.push(entry.path());
    }
    out.sort();
    Ok(out)
}

/// The issuer settings of the tenant `spec`: its issuer URL as `iss` and `aud`, its
/// lifetimes, and the platform's depth.
///
/// # Errors
///
/// When the platform has no `[server] public_url` (refused when tenancy is on), or a lifetime
/// is refused (it was checked at load).
pub fn issuer_config(platform: &Config, spec: &TenantSpec) -> anyhow::Result<IssuerConfig> {
    let public = platform
        .server
        .public_url
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("[tenancy] needs [server] public_url"))?;
    let url = issuer_url(public, &spec.id);
    let mut c = platform.clone();
    if let Some(v) = spec.file.issuer.default_ttl_seconds {
        c.issuer.default_ttl_seconds = v;
    }
    c.issuer.issuer = url.clone();
    c.issuer.audience = url;
    crate::state::issuer_config(&c)
}

/// The `[[idps]]` of the tenant `spec`, built as the platform's are, with the tenant's issuer
/// URL as the `aud` an ID-JAG for it must carry: an ID-JAG made for another tenant's issuer,
/// or for the platform's, is refused at this tenant's intake (`audience_mismatch`).
///
/// # Errors
///
/// As [`issuer_config`], and when an entry is refused (it was checked at load).
pub fn idp_registry(
    platform: &Config,
    spec: &TenantSpec,
) -> anyhow::Result<crate::idp::IdpRegistry> {
    let config = issuer_config(platform, spec)?;
    crate::idp::IdpRegistry::from_config(&spec.file.idps, &config.issuer)
}

/// One tenant's keys in the registry ([`crate::tenant::TenantRegistry::tenant_keys`]).
pub struct TenantKeys {
    issuer_url: String,
    keys: Result<SharedKeys, KeyLoadError>,
    /// Held by the tenant's keys reload from reading the key to the swap, so two reloads of
    /// one tenant cannot cross. Taken owned, as the other reloads' locks.
    pub(crate) reload: Arc<tokio::sync::Mutex<()>>,
}

impl std::fmt::Debug for TenantKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TenantKeys")
            .field("issuer_url", &self.issuer_url)
            .field("keys", &self.keys.as_ref().map(SharedKeys::snapshot))
            .finish()
    }
}

impl TenantKeys {
    /// The tenant's issuer URL.
    pub fn issuer_url(&self) -> &str {
        &self.issuer_url
    }

    /// The keys in force now, or why the tenant has none. A request takes them once and uses
    /// them throughout.
    ///
    /// # Errors
    ///
    /// Why the tenant has no keys.
    pub fn keys(&self) -> Result<Arc<IssuerKeys>, &KeyLoadError> {
        self.keys.as_ref().map(SharedKeys::snapshot)
    }

    /// The shared keys a reload swaps, when the tenant has keys.
    pub(crate) fn shared(&self) -> Option<&SharedKeys> {
        self.keys.as_ref().ok()
    }

    /// A new entry for the same tenant, with `issuer_url` and `keys` (or why it has none) and
    /// the same reload lock: what a takeover's re-read puts in place of this one, which stays
    /// as it was for the put-back of a failed takeover.
    pub(crate) fn replaced(
        &self,
        issuer_url: String,
        keys: Result<IssuerKeys, KeyLoadError>,
    ) -> Self {
        Self {
            issuer_url,
            keys: keys.map(SharedKeys::new),
            reload: Arc::clone(&self.reload),
        }
    }

    /// This entry with `keys` in force: the entry a keys reload puts in the keyring for a
    /// tenant that had none (it has no [`SharedKeys`] to swap). The reload lock is the same.
    pub(crate) fn with_keys(&self, keys: IssuerKeys) -> Self {
        Self {
            issuer_url: self.issuer_url.clone(),
            keys: Ok(SharedKeys::new(keys)),
            reload: Arc::clone(&self.reload),
        }
    }
}

/// The tenants' keys, by name.
pub type Keyring = BTreeMap<String, Arc<TenantKeys>>;

/// Every `kid` of `keys`.
pub(crate) fn kids_of(keys: &IssuerKeys) -> BTreeSet<String> {
    keys.kids().into_iter().collect()
}

/// Why `kids` (of `tenant`) may not be used: a `kid` the platform's keys hold, or one another
/// tenant's keys hold. `None` when every `kid` is the tenant's own.
pub fn shared_kid<'a>(
    tenant: &str,
    kids: &BTreeSet<String>,
    platform: &BTreeSet<String>,
    others: impl IntoIterator<Item = (&'a str, BTreeSet<String>)>,
) -> Option<KeyLoadError> {
    if let Some(k) = kids.intersection(platform).next() {
        return Some(KeyLoadError::Shared(format!(
            "tenant `{tenant}`: the key `{k}` is one of the platform's keys; a tenant signs and \
             verifies with keys of its own only"
        )));
    }
    for (other, theirs) in others {
        if other == tenant {
            continue;
        }
        if let Some(k) = kids.intersection(&theirs).next() {
            return Some(KeyLoadError::Shared(format!(
                "tenant `{tenant}`: the key `{k}` is also a key of tenant `{other}`; a tenant \
                 signs and verifies with keys of its own only"
            )));
        }
    }
    None
}

/// What reading one tenant's key gives: its issuer URL (empty when its issuer config could
/// not be made) and its keys.
pub(crate) type KeyRead = (String, Result<IssuerKeys, KeyLoadError>);

/// Read the key of the tenant of `spec` from `source`, made when missing with `generate`.
/// Blocking: it reads files or asks Vault.
pub(crate) fn read_key(
    source: &KeySource,
    platform: &Config,
    spec: &TenantSpec,
    metrics: &Arc<Metrics>,
    generate: bool,
) -> KeyRead {
    match issuer_config(platform, spec) {
        Err(e) => (String::new(), Err(KeyLoadError::Signer(format!("{e:#}")))),
        Ok(ic) => {
            let url = ic.issuer.clone();
            let keys = source
                .load(&spec.id, ic, metrics, generate)
                .and_then(|issuer| {
                    IssuerKeys::new(issuer).map_err(|e| KeyLoadError::Signer(format!("{e:#}")))
                });
            (url, keys)
        }
    }
}

/// The enabled tenants of `tenants` that `old` holds no entry for: the ones whose keys a
/// tenants reload reads ([`next_keyring`]).
pub(crate) fn first_loads(
    old: &Keyring,
    tenants: &crate::tenancy::Tenants,
) -> Vec<Arc<TenantSpec>> {
    tenants
        .entries
        .iter()
        .filter(|(name, _)| !old.contains_key(*name))
        .filter_map(|(_, entry)| entry.spec.clone().filter(|_| entry.enabled()))
        .collect()
}

/// The keyring for the tenants `tenants` puts in force, from `old`. A tenant that has an entry
/// in `old` keeps it as it is, whatever changed in its files: only its own keys reload
/// ([`reload_tenant_keys`](crate::tenancy::key_reload::reload_tenant_keys)) changes the keys of
/// a tenant that has them, or reads them again for one whose keys were refused. An enabled
/// tenant with no entry (added, or enabled again) gets the keys `read` holds for it, read with
/// no lock held before ([`first_loads`]; one `read` does not hold fails closed). A tenant that
/// is disabled, never loaded, or gone from `tenants` has no entry. The new keys are checked
/// against the platform's keys (`platform_kids`) and the kept entries, then against each other
/// ([`add_checked`]): a new key that shares a `kid` with any of them is refused, and that
/// tenant fails closed. Reads nothing.
pub(crate) fn next_keyring(
    platform_kids: &BTreeSet<String>,
    metrics: &Metrics,
    old: &Keyring,
    tenants: &crate::tenancy::Tenants,
    mut read: BTreeMap<String, KeyRead>,
) -> Keyring {
    let mut next = Keyring::new();
    let mut fresh: Vec<(String, Arc<TenantKeys>)> = Vec::new();
    for (name, entry) in &tenants.entries {
        if entry.spec.is_none() || !entry.enabled() {
            continue;
        }
        if let Some(kept) = old.get(name) {
            next.insert(name.clone(), Arc::clone(kept));
            continue;
        }
        let (issuer_url, keys) = read.remove(name).unwrap_or_else(|| {
            (
                String::new(),
                Err(KeyLoadError::Signer(
                    "its key was not read before the keyring was made".into(),
                )),
            )
        });
        fresh.push((
            name.clone(),
            Arc::new(TenantKeys {
                issuer_url,
                keys: keys.map(SharedKeys::new),
                reload: Arc::new(tokio::sync::Mutex::new(())),
            }),
        ));
    }
    add_checked(&mut next, fresh, platform_kids, old, metrics);
    next
}

/// Put each of `fresh` in `next`, each checked against the platform's keys (`platform_kids`),
/// every entry already in `next` (entries in force), and the other entries of `fresh`. A
/// `kid` of the platform's or of an entry in `next` is refused to a fresh entry. A `kid` two
/// fresh entries claim is kept by the one that held it in `before` (the keyring in force
/// before this one: the incumbent) when only one did, and refused to the others; when none
/// did, it is refused to all of them. So a public key of tenant B planted among tenant A's
/// retired keys makes A fail closed, not B, whatever their names. An entry refused a key has
/// its keys refused ([`KeyLoadError::Shared`]) and fails closed; a refusal between tenants is
/// logged and counted (`tenant_keys_shared_total`).
pub(crate) fn add_checked(
    next: &mut Keyring,
    fresh: Vec<(String, Arc<TenantKeys>)>,
    platform_kids: &BTreeSet<String>,
    before: &Keyring,
    metrics: &Metrics,
) {
    let kids_of_entry =
        |e: &TenantKeys| -> BTreeSet<String> { e.keys().map(|k| kids_of(&k)).unwrap_or_default() };
    // Who holds each `kid` now: the entries in force.
    let mut in_force: BTreeMap<String, String> = BTreeMap::new();
    for (name, e) in next.iter() {
        for kid in kids_of_entry(e) {
            in_force.entry(kid).or_insert_with(|| name.clone());
        }
    }
    // Who claims each `kid` among the fresh entries.
    let claimed: Vec<(String, BTreeSet<String>)> = fresh
        .iter()
        .map(|(n, e)| (n.clone(), kids_of_entry(e)))
        .collect();
    let held_before = |name: &str, kid: &str| {
        before
            .get(name)
            .is_some_and(|e| kids_of_entry(e).contains(kid))
    };
    for (name, mut made) in fresh {
        let mine = claimed
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, k)| k.clone())
            .unwrap_or_default();
        let mut refusal = shared_kid(&name, &mine, platform_kids, std::iter::empty());
        let mut between_tenants = false;
        if refusal.is_none() {
            for kid in &mine {
                if let Some(holder) = in_force.get(kid).filter(|h| **h != name) {
                    refusal = Some(KeyLoadError::Shared(format!(
                        "tenant `{name}`: the key `{kid}` is also a key of tenant `{holder}`, \
                         which holds it; a tenant signs and verifies with keys of its own only"
                    )));
                    between_tenants = true;
                    break;
                }
                let rivals: Vec<&str> = claimed
                    .iter()
                    .filter(|(n, k)| *n != name && k.contains(kid))
                    .map(|(n, _)| n.as_str())
                    .collect();
                if rivals.is_empty() {
                    continue;
                }
                let incumbents = std::iter::once(name.as_str())
                    .chain(rivals.iter().copied())
                    .filter(|n| held_before(n, kid))
                    .count();
                if incumbents == 1 && held_before(&name, kid) {
                    continue;
                }
                let why = if incumbents == 1 {
                    "which held it before"
                } else {
                    "and neither held it before, so each is refused it"
                };
                refusal = Some(KeyLoadError::Shared(format!(
                    "tenant `{name}`: the key `{kid}` is also a key of tenant `{}`, {why}; a \
                     tenant signs and verifies with keys of its own only",
                    rivals.join("`, `")
                )));
                between_tenants = true;
                break;
            }
        }
        if let Some(e) = refusal {
            if between_tenants {
                tracing::warn!(
                    tenant = %name,
                    error = %e,
                    "a tenant's key is another tenant's too: the tenant is refused it and fails \
                     closed"
                );
                metrics.tenant_key_shared();
            }
            let m = Arc::get_mut(&mut made).expect("not shared yet");
            m.keys = Err(e);
        }
        if let Err(e) = &made.keys {
            tracing::warn!(tenant = %name, error = %e, "the tenant has no keys: it fails closed");
        }
        if let Ok(k) = made.keys() {
            for kid in kids_of(&k) {
                in_force.entry(kid).or_insert_with(|| name.clone());
            }
        }
        next.insert(name, made);
    }
}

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
//! way. When two tenants name the same `kid`, the one tenant that signs with it keeps it and
//! every tenant that only lists it among its retired keys is refused; when none or several
//! sign with it, all of them are refused (`contest`; each refusal is logged and counted in
//! `attenuo_tenant_keys_shared_total`, and a keys reload's answer names no other tenant). A
//! refused tenant loses all its keys, not only the contested one: its chain is signed by
//! nothing and it serves nothing. The claims are the same on every path: the keys of every
//! enabled tenant, those with keys in force as they are in force and those with none as read
//! now (a missing signing key made in memory only, as a tenants reload would make it, so a
//! tenant with only retired keys claims them), so a start, a tenants reload, a takeover and a
//! tenant's keys reload settle the same claims the same way. A keys reload that cannot read a
//! keyless tenant's key in time is refused for now rather than settled without its claim. A
//! tenant's keys reload changes only that tenant and the tenants with keys in force that list
//! the key it signs with; a `kid` two other tenants share is settled by the next tenants
//! reload, takeover or start. A start and a takeover read every tenant's files, so after a
//! refused keys reload whose files were left as they are, they settle what the files hold.
//!
//! What the rule gives, and what it does not. No tenant writes key files or Vault pins, only
//! the platform does, so every shared `kid` is the platform's mistake, and the rule says who
//! pays for it. A public key planted among tenant A's retired keys refuses A, never the tenant
//! that signs with it. A retired key two tenants list and none signs with refuses both. The
//! private key A signs with, copied into tenant C's place, refuses both (two signers). A key A
//! only lists (one it retired), copied into C's place as C's signing key, goes to C, and A
//! loses all its keys while it still lists it. A keys reload that would leave a `kid` with no
//! single signer is refused, and the tenant keeps what it has in force.
//!
//! The platform's keys here are its verifying
//! keys and every key the store's own chain signs with or trusts, a dropped key under a
//! ceiling among them (`key_reload::platform_kids`); the default tenant's keys reload refuses
//! a tenant's key in turn, and the store itself refuses a key given to two chains
//! (`AuditChainsIn::chain_check_kids`). Each check runs under the keyring lock
//! (`TenantRegistry::lock_keyring`) against the keys in force when the new ones go in, so no
//! tenant signs or verifies with a key of the platform's or of another tenant's. A tenant Vault key named as the platform's own is refused too.
//!
//! **When a tenant's key is read.** At its first load in the process (or when it is enabled
//! again), at each tenants reload while it has no keys (so a tenant whose key files were fixed
//! is put right without a restart), by its own keys reload, and at a takeover (which reads
//! every tenant's keys again, failing closed). A tenants reload never changes the keys of a
//! tenant that has them, even when its files changed: a changed `[issuer]` lifetime takes
//! effect at its keys reload. It can only take them away, when a newcomer signs with a key the
//! tenant lists among its retired keys (`contest`). A tenant's keys reload also reads the
//! keys of every tenant with none in force, to contest over them, and makes no key file.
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
use crate::external_signer::limiter::Limiter;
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
        /// `[tenancy.vault.platform]`: the pin of the platform chain's key.
        platform: Option<TenantVaultKey>,
        /// `[issuer.vault]`, whose connection settings every tenant's key is reached with;
        /// `None` when the platform has none, and then no tenant has a key.
        connection: Option<Box<VaultSignerSection>>,
        /// The limit on how often that connection is asked for signatures: the server's one
        /// (`crate::tenancy::Tenancy::with_signature_limiter`), so the platform's and every
        /// tenant's signer take their slots from the same place.
        limiter: Arc<Limiter>,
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

/// The code of a tenant held because its audit chain did not take its keys
/// ([`KeyLoadError::Chain`]).
pub const TENANT_CHAIN_UNKEYED: &str = "tenant_chain_unkeyed";

/// Why a tenant has no keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyLoadError {
    /// A key file cannot be read, holds no key of the kind wanted, or repeats another
    /// (`key_file_unreadable`, `key_file_invalid`, `key_duplicate`). The text names the file
    /// under `<keys>`, never what is in it.
    File(KeyFileError, String),
    /// The Vault key cannot be used, or the tenant has no pin (`keys_signer_failed`).
    Signer {
        /// Why, for people.
        shown: String,
        /// The same read may work later with nothing changed: Vault did not answer, not in
        /// time, or limits the rate (`external_signer::may_pass`). Not so for what
        /// Vault refused or answered, or what the config or a pin says.
        retry: bool,
    },
    /// A `kid` of the tenant's keys is one of the platform's or of another tenant's
    /// (`tenant_key_shared`).
    Shared(String),
    /// The tenant's chain could not be judged against the rollback reference under the keys
    /// read, so they are not put in force (`tenant_chain_unjudged`; Postgres).
    Unjudged(Unjudged),
    /// Keys read for a tenant that is held to its last keys: this node could not read them at
    /// its takeover while the digests in force still name the ones the last leader enforced,
    /// or the tenant was turned off with keys in force and is on again. Keys of another
    /// digest are not put in force by a reload (`tenant_keys_not_in_force`). Only a takeover
    /// an operator accepts them at puts them in force.
    NotInForce(String),
    /// The tenant was brought in by `attenuo tenant import`, and is held: its keys hold a key
    /// of the store it was imported from (`tenant_key_imported`), or its import records are
    /// not written or do not agree with its import marker, or the platform's config does not
    /// pin that marker (`tenant_import_pending`, `tenant_import_mismatch`,
    /// `tenant_import_unrecorded`, `tenant_import_unpinned`). The code, then why with the
    /// digest of the keys read (none for `tenant_key_imported`, whose keys are refused as
    /// another's).
    Import(&'static str, Unjudged),
    /// The tenant's keys were read and may be its own, but its audit chain did not take them:
    /// the store failed or does not serve the chain (`tenant_chain_unkeyed`), another chain
    /// still holds one of them (`tenant_key_shared`), or they are not the keys the chain was
    /// signed with (`tenant_audit_key_replaced`). The tenant is held: with its keys in
    /// force it would be served with a chain nothing signs. The code, then why with the digest
    /// of the keys read.
    Chain(&'static str, Unjudged),
}

/// Why a tenant's keys are held ([`KeyLoadError::Unjudged`], [`KeyLoadError::Import`],
/// [`KeyLoadError::Chain`]): the text shown, and the cluster digest of the keys read and held (the one their files give,
/// `crate::cluster_status::keys_digest`), when keys were read. A held tenant signs and verifies
/// nothing, but its files hold those keys: the cluster's digests compare it by them, so a node
/// that holds a tenant it cannot judge does not differ from a leader that served the same key
/// files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unjudged {
    shown: String,
    read: Option<String>,
}

impl Unjudged {
    /// Held keys `read` (`None` when none were read), with why as `shown`.
    pub(crate) fn of(shown: String, read: Option<&IssuerKeys>) -> Self {
        Self {
            shown,
            read: read.map(crate::cluster_status::keys_digest),
        }
    }

    /// The same keys held, with why as `shown`.
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub(crate) fn with_shown(&self, shown: String) -> Self {
        Self {
            shown,
            read: self.read.clone(),
        }
    }

    /// A tenant held now, with why as `shown`, whose entry had the keys `before`: the keys it
    /// had are the ones held, and a tenant already held keeps the keys it holds. Any other
    /// error holds none.
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub(crate) fn holding(before: Result<Arc<IssuerKeys>, &KeyLoadError>, shown: String) -> Self {
        match before {
            Ok(keys) => Self::of(shown, Some(&keys)),
            Err(
                KeyLoadError::Unjudged(held)
                | KeyLoadError::Import(_, held)
                | KeyLoadError::Chain(_, held),
            ) => held.with_shown(shown),
            Err(_) => shown.into(),
        }
    }

    /// The text shown.
    pub(crate) fn shown(&self) -> &str {
        &self.shown
    }

    /// The cluster digest of the keys held, when keys were read.
    pub(crate) fn read_digest(&self) -> Option<&str> {
        self.read.as_deref()
    }
}

impl From<String> for Unjudged {
    fn from(shown: String) -> Self {
        Self { shown, read: None }
    }
}

impl From<&str> for Unjudged {
    fn from(shown: &str) -> Self {
        shown.to_owned().into()
    }
}

impl KeyLoadError {
    /// [`Signer`](Self::Signer) for a cause that only a change puts right.
    pub(crate) fn signer(shown: String) -> Self {
        Self::Signer {
            shown,
            retry: false,
        }
    }

    /// [`Signer`](Self::Signer) for `e`, the error of reading a key or of making its issuer.
    pub(crate) fn of_signer(e: &anyhow::Error) -> Self {
        Self::Signer {
            shown: format!("{e:#}"),
            retry: crate::external_signer::may_pass(e),
        }
    }

    /// The error code a keys reload answers it with.
    pub fn code(&self) -> &'static str {
        match self {
            Self::File(KeyFileError::Unreadable { .. }, _) => "key_file_unreadable",
            Self::File(KeyFileError::Invalid { .. }, _) => "key_file_invalid",
            // A tenant has no list for the audit log only, so never the second.
            Self::File(KeyFileError::Duplicate { .. } | KeyFileError::AuditKeyInUse { .. }, _) => {
                "key_duplicate"
            }
            Self::Signer { .. } => "keys_signer_failed",
            Self::Shared(_) => "tenant_key_shared",
            Self::Unjudged(_) => "tenant_chain_unjudged",
            Self::NotInForce(_) => "tenant_keys_not_in_force",
            Self::Import(code, _) | Self::Chain(code, _) => code,
        }
    }

    /// Whether the tenant is held: its keys were read, and it was not given them. `false` when
    /// its own key files or its Vault key could not be used or not read in time. Either way it
    /// has no routes, its keys reload among them: once the cause is gone, a tenants reload, a
    /// takeover or a start gives it its keys.
    pub(crate) fn holds(&self) -> bool {
        !matches!(self, Self::File(..) | Self::Signer { .. })
    }

    /// The hold of a tenant whose chain did not take `keys`: `e` is the store's answer.
    pub(crate) fn of_chain(e: &attenuo_audit::AuditError, keys: &IssuerKeys) -> Self {
        let code = match e {
            attenuo_audit::AuditError::KeyOfAnotherChain(_) => "tenant_key_shared",
            _ => TENANT_CHAIN_UNKEYED,
        };
        let shown = format!(
            "its keys could not be put on its audit chain: {e}; it has no keys until a tenants \
             reload puts them there"
        );
        Self::Chain(code, Unjudged::of(shown, Some(keys)))
    }

    /// The same hold with the digest of `keys`, those a tenant had in force, in place of the
    /// digest of the ones it was refused. An error that holds no keys stays as it is.
    pub(crate) fn holding(self, keys: &IssuerKeys) -> Self {
        let of = |held: Unjudged| Unjudged::of(held.shown, Some(keys));
        match self {
            Self::Unjudged(held) => Self::Unjudged(of(held)),
            Self::Import(code, held) => Self::Import(code, of(held)),
            Self::Chain(code, held) => Self::Chain(code, of(held)),
            other => other,
        }
    }

    /// The hold of a tenant for as long as it takes to put its new `keys` on its chain.
    pub(crate) fn being_given(keys: &IssuerKeys) -> Self {
        Self::Chain(
            TENANT_CHAIN_UNKEYED,
            Unjudged::of(
                "its keys are being put on its audit chain".into(),
                Some(keys),
            ),
        )
    }
}

impl std::fmt::Display for KeyLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::File(_, shown)
            | Self::Signer { shown, .. }
            | Self::Shared(shown)
            | Self::NotInForce(shown) => f.write_str(shown),
            Self::Unjudged(held) | Self::Import(_, held) | Self::Chain(_, held) => {
                f.write_str(&held.shown)
            }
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
                platform: v.platform.clone(),
                connection: config.issuer.vault.clone().map(Box::new),
                limiter: Limiter::of(
                    config
                        .issuer
                        .vault
                        .as_ref()
                        .and_then(|v| v.max_signatures_per_second),
                ),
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

    /// The keys of `tenant` were not read in time, or not at all because earlier reads of them
    /// have not ended (`why`): the error of a key file that cannot be read, or of a Vault key
    /// that cannot be used, as in the default tenant's keys reload.
    pub(crate) fn not_read(&self, tenant: &TenantId, why: &str) -> KeyLoadError {
        let Some(path) = self.dir_of(tenant) else {
            // No answer yet: what Vault answers next may differ.
            return KeyLoadError::Signer {
                shown: format!("connecting to Vault for its key: {why}"),
                retry: true,
            };
        };
        let shown = self.scrub(&format!(
            "reading the key files in {}: {why}",
            path.display()
        ));
        let why = why.to_owned();
        KeyLoadError::File(KeyFileError::Unreadable { path, why }, shown)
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
            platform,
            connection,
            ..
        } = self
        else {
            return Err(KeyLoadError::signer("the tenants' keys are files".into()));
        };
        let connection = connection.as_ref().ok_or_else(|| {
            KeyLoadError::signer(
                "[tenancy.vault] reaches Vault with the connection settings of [issuer.vault], \
                 and the platform has no [issuer.vault]"
                    .into(),
            )
        })?;
        let pin = if tenant.is_platform() {
            platform.as_ref().ok_or_else(|| {
                KeyLoadError::signer(
                    "[tenancy.vault.platform] is not set: the operator makes the platform \
                     chain's Vault key and pins its kids there"
                        .into(),
                )
            })?
        } else {
            pins.get(tenant.as_str()).ok_or_else(|| {
                KeyLoadError::signer(format!(
                    "[tenancy.vault.tenants.{tenant}] is not set: the platform pins the kids of \
                     each tenant's Vault key, and a tenant with no pin has no key"
                ))
            })?
        };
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
        match self {
            Self::Directory(keys) => {
                let dir = keys.join(tenant.as_str());
                if generate {
                    self.make_files(&dir, &config, "tenant")?;
                }
                self.read_files(&dir, config)?
                    .ok_or_else(|| self.no_signing_file(&dir))
            }
            Self::Vault { limiter, .. } => {
                let section = self.vault_section(tenant)?;
                // The platform's key is one, and signs the records of a takeover: it is tested
                // each time.
                let once = !tenant.is_platform();
                let name = tenant.as_str();
                crate::issuer_load::external_issuer(config, &section, name, limiter, metrics, once)
                    .map_err(|e| KeyLoadError::of_signer(&e))
            }
        }
    }

    /// [`load`](Self::load) for a claim ([`Missing::Claim`]): a key file source whose signing
    /// key file is missing answers a key made in memory, with the tenant's retired keys.
    pub(crate) fn load_for_claim(
        &self,
        tenant: &TenantId,
        config: IssuerConfig,
        metrics: &Arc<Metrics>,
    ) -> Result<Issuer, KeyLoadError> {
        let Some(dir) = self.dir_of(tenant) else {
            return self.load(tenant, config, metrics, false);
        };
        let Some(opened) = self.open_dir(&dir)? else {
            return Ok(Issuer::generate(config));
        };
        let signing = read_signing(&opened, &dir).map_err(|e| self.file_error(e))?;
        let previous = read_previous(&opened, &dir).map_err(|e| self.file_error(e))?;
        self.same_dir(&dir, &opened)?;
        if let Some(signing) = signing {
            return KeyFiles { signing, previous }
                .issuer(config)
                .map_err(|e| self.file_error(e));
        }
        let issuer = Issuer::generate(config);
        let seen = vec![(issuer.key_id(), dir.join(SIGNING_FILE))];
        crate::issuer_keys::trust_key_pems(issuer, seen, &previous).map_err(|e| self.file_error(e))
    }

    /// `e` with every path under the keys directory shown as `<keys>/...`.
    fn file_error(&self, e: KeyFileError) -> KeyLoadError {
        let shown = self.scrub(&e.to_string());
        KeyLoadError::File(e, shown)
    }

    /// The refusal of the key directory `dir`, or of a file made in it at `path`, for `why`.
    fn unreadable(&self, path: &Path, why: String) -> KeyLoadError {
        self.file_error(KeyFileError::Unreadable {
            path: path.to_path_buf(),
            why,
        })
    }

    /// What a load says when `dir` holds no signing key file.
    fn no_signing_file(&self, dir: &Path) -> KeyLoadError {
        // "No such file", as the system says it.
        let missing = std::io::Error::from_raw_os_error(2);
        self.unreadable(&dir.join(SIGNING_FILE), missing.to_string())
    }

    /// The key directory `dir` of a tenant or of the platform, open and checked
    /// ([`check_key_dir`]); `None` when there is none.
    fn open_dir(&self, dir: &Path) -> Result<Option<OpenKeyDir>, KeyLoadError> {
        if let Err(e) = std::fs::symlink_metadata(dir) {
            if e.kind() == std::io::ErrorKind::NotFound {
                return Ok(None);
            }
        }
        check_key_dir(dir)
            .map(Some)
            .map_err(|e| self.unreadable(dir, e.to_string()))
    }

    /// The path `dir` still names the directory the files were read from.
    fn same_dir(&self, dir: &Path, opened: &OpenKeyDir) -> Result<(), KeyLoadError> {
        #[cfg(test)]
        meanwhile::run();
        same_key_dir(dir, opened.id()).map_err(|e| self.unreadable(dir, e.to_string()))
    }

    /// The issuer of the key files in `dir`, a tenant's or the platform's, each read through
    /// the directory as it was checked ([`check_key_dir`], [`read_signing`],
    /// [`read_previous`]). `None` when there is no signing key file, or no directory.
    fn read_files(&self, dir: &Path, config: IssuerConfig) -> Result<Option<Issuer>, KeyLoadError> {
        let Some(opened) = self.open_dir(dir)? else {
            return Ok(None);
        };
        let Some(signing) = read_signing(&opened, dir).map_err(|e| self.file_error(e))? else {
            return Ok(None);
        };
        let previous = read_previous(&opened, dir).map_err(|e| self.file_error(e))?;
        self.same_dir(dir, &opened)?;
        KeyFiles { signing, previous }
            .issuer(config)
            .map(Some)
            .map_err(|e| self.file_error(e))
    }

    /// Make a signing key in `dir` when it holds none, the directory first ([`make_key_dir`]):
    /// a new Ed25519 key with mode 0600 that never replaces a file already there
    /// ([`write_key_file`]). `whose` names it in the log.
    fn make_files(
        &self,
        dir: &Path,
        config: &IssuerConfig,
        whose: &str,
    ) -> Result<(), KeyLoadError> {
        let signing = dir.join(SIGNING_FILE);
        make_key_dir(dir).map_err(|e| self.unreadable(dir, e.to_string()))?;
        if signing.exists() {
            return Ok(());
        }
        let issuer = Issuer::generate(config.clone());
        let pem = zeroize::Zeroizing::new(issuer.private_key_pem());
        match write_key_file(&signing, &pem) {
            Ok(()) => tracing::info!(
                key = %self.scrub(&signing.display().to_string()),
                kid = %issuer.key_id(),
                "made a new signing key: {whose}"
            ),
            // Made meanwhile: the key there is the one the caller reads.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(self.unreadable(&signing, e.kind().to_string())),
        }
        Ok(())
    }
}

impl KeySource {
    /// The keys of `tenant`'s key files as they are on disk now, for the cluster report: never
    /// a key made, never a Vault call (`None` for a Vault source, whose pin is what the report
    /// compares), `Ok(None)` when there is no signing key file. Blocking.
    ///
    /// # Errors
    ///
    /// [`KeyLoadError`] for a key that cannot be read, every path shown under `<keys>`.
    pub(crate) fn read_files_for_report(
        &self,
        tenant: &TenantId,
        config: IssuerConfig,
    ) -> Option<Result<Option<IssuerKeys>, KeyLoadError>> {
        let dir = self.dir_of(tenant)?;
        Some(self.read_files(&dir, config).and_then(|issuer| {
            issuer
                .map(IssuerKeys::new)
                .transpose()
                .map_err(|e| KeyLoadError::of_signer(&e))
        }))
    }

    /// The kids of `tenant`'s retired key files alone, for a tenant with no signing key file
    /// yet: a start makes that one and then trusts these too. `None` for keys in Vault.
    /// Blocking; it makes nothing.
    pub(crate) fn read_retired_kids(
        &self,
        tenant: &TenantId,
    ) -> Option<Result<Vec<String>, KeyLoadError>> {
        let dir = self.dir_of(tenant)?;
        Some(self.retired_kids_in(&dir))
    }

    fn retired_kids_in(&self, dir: &Path) -> Result<Vec<String>, KeyLoadError> {
        let Some(opened) = self.open_dir(dir)? else {
            return Ok(Vec::new());
        };
        let previous = read_previous(&opened, dir).map_err(|e| self.file_error(e))?;
        self.same_dir(dir, &opened)?;
        previous
            .iter()
            .map(|(path, pem)| crate::issuer_keys::previous_key_id(path, pem))
            .collect::<Result<_, _>>()
            .map_err(|e| self.file_error(e))
    }

    /// The pin of `tenant`'s Vault key (`[tenancy.vault.tenants.<tenant>]`, or
    /// `[tenancy.vault.platform]` for the platform chain), as read at start: `None` for a key
    /// file source or a tenant with no pin.
    pub(crate) fn vault_pin(&self, tenant: &TenantId) -> Option<&TenantVaultKey> {
        match self {
            Self::Directory(_) => None,
            Self::Vault { pins, platform, .. } => {
                if tenant.is_platform() {
                    platform.as_ref()
                } else {
                    pins.get(tenant.as_str())
                }
            }
        }
    }

    /// Whether the keys are in Vault.
    pub(crate) fn is_vault(&self) -> bool {
        matches!(self, Self::Vault { .. })
    }
}

impl KeySource {
    /// Read the platform chain's key (its own key, never the `[issuer]` key): the signing key
    /// `<keys_directory>/platform/signing.pem` and the retired keys in `previous/`, or the
    /// Vault Transit key `<key_prefix>platform` pinned in `[tenancy.vault.platform]`. `Ok(None)`
    /// when a key file source has no signing key file: only the step that finishes turning
    /// tenancy on makes it ([`KeySource::make_platform`]), never a read. Blocking.
    ///
    /// # Errors
    ///
    /// [`KeyLoadError`] for a key that cannot be read or used, with every path shown under
    /// `<keys>`.
    pub(crate) fn read_platform(
        &self,
        config: IssuerConfig,
        metrics: &Arc<Metrics>,
    ) -> Result<Option<IssuerKeys>, KeyLoadError> {
        let platform = TenantId::platform();
        let issuer = match self.dir_of(&platform) {
            Some(dir) => match self.read_files(&dir, config)? {
                Some(issuer) => issuer,
                None => return Ok(None),
            },
            None => self.load(&platform, config, metrics, false)?,
        };
        IssuerKeys::new(issuer)
            .map(Some)
            .map_err(|e| KeyLoadError::of_signer(&e))
    }

    /// Make the platform chain's signing key and read it back: a new Ed25519 key written to
    /// `<keys_directory>/platform/signing.pem` with mode 0600, through a temporary file in the
    /// same directory (mode 0700) that is linked into place, so the file is never seen half
    /// written and a key already there is never replaced (it is read instead). A Vault source
    /// is refused: the operator makes a Vault key and pins it. Blocking.
    ///
    /// # Errors
    ///
    /// [`KeyLoadError`]: a Vault source, a file that cannot be written or read back.
    pub(crate) fn make_platform(
        &self,
        config: IssuerConfig,
        metrics: &Arc<Metrics>,
    ) -> Result<IssuerKeys, KeyLoadError> {
        let platform = TenantId::platform();
        let Some(dir) = self.dir_of(&platform) else {
            return Err(KeyLoadError::signer(
                "the platform chain's Vault key is made by the operator and pinned in \
                 [tenancy.vault.platform]; the server makes no Vault key"
                    .into(),
            ));
        };
        self.make_files(&dir, &config, "the platform chain's")?;
        self.read_platform(config, metrics)?.ok_or_else(|| {
            KeyLoadError::signer("the platform chain's key could not be read back".into())
        })
    }
}

/// Write `pem` to `path` (which must not exist), mode 0600: into a new temporary file in the
/// same directory, synced, then linked to `path` (which fails when `path` exists, so a key is
/// never replaced) and the temporary name removed; the directory is synced last.
fn write_key_file(path: &Path, pem: &str) -> std::io::Result<()> {
    use std::io::Write;
    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    let tmp = dir.join(format!(
        ".{SIGNING_FILE}.{}.tmp",
        uuid::Uuid::new_v4().simple()
    ));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let out = opts.open(&tmp).and_then(|mut f| {
        f.write_all(pem.as_bytes())?;
        f.sync_all()?;
        drop(f);
        std::fs::hard_link(&tmp, path)
    });
    let _ = std::fs::remove_file(&tmp);
    out?;
    #[cfg(unix)]
    std::fs::File::open(dir)?.sync_all()?;
    Ok(())
}

/// The key directory `dir`, a tenant's or the platform's, made with its missing parents (each
/// with mode 0700) when it is not there, and checked ([`check_key_dir`]). Each directory made is
/// synced into its parent, so the directory that will hold the only copy of the key survives a
/// power loss once the key is written into it and the first record that names the key is durable.
fn make_key_dir(dir: &Path) -> std::io::Result<()> {
    let mut missing = Vec::new();
    let mut at = Some(dir);
    while let Some(d) = at {
        match std::fs::symlink_metadata(d) {
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                missing.push(d.to_path_buf());
                at = d.parent();
            }
            Err(e) => return Err(e),
        }
    }
    if !missing.is_empty() {
        let mut b = std::fs::DirBuilder::new();
        b.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        b.create(dir)?;
        // From the top down: each new directory's entry in its parent.
        for made in missing.iter().rev() {
            if let Some(parent) = made.parent() {
                sync_dir(parent)?;
            }
        }
    }
    check_key_dir(dir).map(drop)
}

/// Sync the directory `dir`, so the entries made in it are durable.
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    std::fs::File::open(dir)?.sync_all()?;
    #[cfg(test)]
    synced::push(dir);
    Ok(())
}

/// Tests: the directories synced by this thread.
#[cfg(test)]
pub(crate) mod synced {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    thread_local! {
        static SYNCED: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
    }

    pub(super) fn push(dir: &Path) {
        SYNCED.with(|s| s.borrow_mut().push(dir.to_path_buf()));
    }

    /// The directories synced since the last call.
    pub(crate) fn take() -> Vec<PathBuf> {
        SYNCED.with(|s| std::mem::take(&mut *s.borrow_mut()))
    }
}

/// Tests: what this thread does once, after the key files of a directory are read and before
/// its path is compared again.
#[cfg(test)]
pub(crate) mod meanwhile {
    use std::cell::RefCell;

    type Step = Box<dyn FnOnce()>;

    thread_local! {
        static STEP: RefCell<Option<Step>> = const { RefCell::new(None) };
    }

    pub(super) fn run() {
        if let Some(step) = STEP.with(|s| s.borrow_mut().take()) {
            step();
        }
    }

    /// Do `step` at the next read of a key directory.
    pub(crate) fn set(step: impl FnOnce() + 'static) {
        STEP.with(|s| *s.borrow_mut() = Some(Box::new(step)));
    }
}

/// The directory a key directory check found: its device and inode, read from the
/// directory as it was opened. Compared again after the key files are read
/// ([`same_key_dir`]), so files read through a path that came to name another directory
/// meanwhile are refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KeyDirId {
    dev: u64,
    ino: u64,
}

/// A key directory, of a tenant or of the platform, open and checked ([`check_key_dir`]): the
/// key files are read through it, not by path.
#[derive(Debug)]
pub(crate) struct OpenKeyDir {
    #[cfg(unix)]
    file: std::fs::File,
    id: KeyDirId,
}

impl OpenKeyDir {
    pub(crate) fn id(&self) -> KeyDirId {
        self.id
    }
}

fn dir_refused(why: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::PermissionDenied, why)
}

/// Check the key directory `dir`, a tenant's or the platform's: the key in it signs a chain,
/// and a tenant's signs its tokens too, so no account but the server's and root may change
/// what it holds, or what the path names. The
/// directory that holds `dir` must be one no other account may change ([`parent_refusal`];
/// for a symbolic link, a mounted secret's layout, [`link_dir_refusal`]). The directory `dir`
/// names is opened once, with `O_DIRECTORY` and `O_NOFOLLOW` on the resolved path, and the
/// open directory's owner and mode are checked ([`dir_refusal`]); the path must still name
/// that directory afterwards. The key files are then read through the open directory
/// ([`read_signing`], [`read_previous`]). Reading by its group or others is not checked, as for the
/// issuer key files: the rule is about who may change the key, not who may read it.
#[cfg(unix)]
fn check_key_dir(dir: &Path) -> std::io::Result<OpenKeyDir> {
    use std::os::unix::fs::MetadataExt as _;
    let euid = rustix::process::geteuid().as_raw();
    let entry = std::fs::symlink_metadata(dir)?;
    let parent = dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let holder = std::fs::metadata(parent)?;
    let refusal = if entry.file_type().is_symlink() {
        link_dir_refusal(holder.uid(), holder.mode(), entry.uid(), euid)
    } else {
        parent_refusal(holder.uid(), holder.mode(), entry.uid(), euid)
    };
    if let Some(why) = refusal {
        return Err(dir_refused(why));
    }
    let resolved = std::fs::canonicalize(dir)?;
    let flags = rustix::fs::OFlags::RDONLY
        | rustix::fs::OFlags::DIRECTORY
        | rustix::fs::OFlags::NOFOLLOW
        | rustix::fs::OFlags::CLOEXEC;
    let opened = match rustix::fs::open(&resolved, flags, rustix::fs::Mode::empty()) {
        Ok(fd) => std::fs::File::from(fd),
        Err(rustix::io::Errno::NOTDIR) => return Err(dir_refused("is not a directory")),
        Err(e) => return Err(e.into()),
    };
    let meta = opened.metadata()?;
    if let Some(why) = dir_refusal(meta.is_dir(), meta.uid(), meta.mode(), euid) {
        return Err(dir_refused(why));
    }
    let id = KeyDirId {
        dev: meta.dev(),
        ino: meta.ino(),
    };
    same_key_dir(dir, id)?;
    Ok(OpenKeyDir { file: opened, id })
}

/// Off Unix: a directory of its own, not a symbolic link.
#[cfg(not(unix))]
fn check_key_dir(dir: &Path) -> std::io::Result<OpenKeyDir> {
    let meta = std::fs::symlink_metadata(dir)?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err(dir_refused("is not a directory of its own"));
    }
    Ok(OpenKeyDir {
        id: KeyDirId { dev: 0, ino: 0 },
    })
}

/// Refuse `dir` when it no longer names the directory `found` checked.
#[cfg(unix)]
fn same_key_dir(dir: &Path, found: KeyDirId) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    let meta = std::fs::metadata(dir)?;
    if (meta.dev(), meta.ino()) == (found.dev, found.ino) {
        Ok(())
    } else {
        Err(dir_refused("changed while it was checked or read"))
    }
}

#[cfg(not(unix))]
fn same_key_dir(_dir: &Path, _found: KeyDirId) -> std::io::Result<()> {
    Ok(())
}

/// A key file as read: the path that names it in errors, and its text.
type KeyFile = (PathBuf, zeroize::Zeroizing<String>);

/// The key files of a tenant or of the platform, read: the signing key and the retired keys.
pub(crate) struct KeyFiles {
    signing: KeyFile,
    previous: Vec<KeyFile>,
}

impl KeyFiles {
    /// The issuer of these files, as [`crate::issuer_keys::read_key_files_blocking`] reads it.
    fn issuer(&self, config: IssuerConfig) -> Result<Issuer, KeyFileError> {
        let (path, pem) = &self.signing;
        let issuer = crate::issuer_keys::signing_key(config, path, pem)?;
        let seen = vec![(issuer.key_id(), path.clone())];
        crate::issuer_keys::trust_key_pems(issuer, seen, &self.previous)
    }
}

/// Read the signing key file through the open key directory `opened` (`dir` names it in
/// errors): a regular file owned by the server's account or root that neither its group nor
/// others may write ([`file_refusal`]), opened relative to the directory, never by path. A
/// symbolic link (a mounted secret's files link into its `..data` directory) is followed when
/// the directory that holds it passes, and the link is the server's account's or root's
/// ([`link_dir_refusal`]); what it opens is checked as opened. `None` when there is none.
#[cfg(unix)]
fn read_signing(opened: &OpenKeyDir, dir: &Path) -> Result<Option<KeyFile>, KeyFileError> {
    let path = dir.join(SIGNING_FILE);
    let Some(file) = open_entry(&opened.file, SIGNING_FILE, false, &path)? else {
        return Ok(None);
    };
    let pem = zeroize::Zeroizing::new(crate::issuer_keys::read_key_text(file, &path)?);
    Ok(Some((path, pem)))
}

/// Read the retired key files through the open key directory `opened`: every `*.pem` in
/// `previous/`, by name; nothing when there is no `previous/`. A name that starts with `.` is
/// left alone; any other is refused. `previous/` is held to the directory rule
/// ([`dir_refusal`]), and each file is opened and checked as in [`read_signing`].
#[cfg(unix)]
fn read_previous(opened: &OpenKeyDir, dir: &Path) -> Result<Vec<KeyFile>, KeyFileError> {
    let previous_dir = dir.join(PREVIOUS_DIR);
    let Some(held) = open_entry(&opened.file, PREVIOUS_DIR, true, &previous_dir)? else {
        return Ok(Vec::new());
    };
    let unreadable = |e: std::io::Error| KeyFileError::Unreadable {
        path: previous_dir.clone(),
        why: e.to_string(),
    };
    let mut names = Vec::new();
    for entry in rustix::fs::Dir::read_from(&held).map_err(|e| unreadable(e.into()))? {
        let entry = entry.map_err(|e| unreadable(e.into()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        if !name.ends_with(".pem") {
            return Err(KeyFileError::Invalid {
                path: previous_dir.join(&name),
                why: "is in the retired keys directory but its name does not end in `.pem`",
                cause: None,
            });
        }
        names.push(name);
    }
    names.sort();
    let mut previous = Vec::new();
    for name in names {
        let path = previous_dir.join(&name);
        let Some(file) = open_entry(&held, &name, false, &path)? else {
            // Gone since it was listed: a retired key file removed meanwhile.
            continue;
        };
        let pem = zeroize::Zeroizing::new(crate::issuer_keys::read_key_text(file, &path)?);
        previous.push((path, pem));
    }
    Ok(previous)
}

/// Off Unix: the file by path.
#[cfg(not(unix))]
fn read_signing(_opened: &OpenKeyDir, dir: &Path) -> Result<Option<KeyFile>, KeyFileError> {
    let path = dir.join(SIGNING_FILE);
    if !path.exists() {
        return Ok(None);
    }
    let pem = zeroize::Zeroizing::new(crate::issuer_keys::read_key_file_blocking(&path)?);
    Ok(Some((path, pem)))
}

/// Off Unix: the files by path.
#[cfg(not(unix))]
fn read_previous(_opened: &OpenKeyDir, dir: &Path) -> Result<Vec<KeyFile>, KeyFileError> {
    let mut previous = Vec::new();
    for path in previous_files(&dir.join(PREVIOUS_DIR))? {
        let pem = zeroize::Zeroizing::new(crate::issuer_keys::read_key_file_blocking(&path)?);
        previous.push((path, pem));
    }
    Ok(previous)
}

/// The entry `name` of the open directory `held`, opened relative to it and checked as
/// opened: a directory ([`dir_refusal`]) when `want_dir`, else a key file ([`file_refusal`]).
/// A symbolic link is followed only when `held` and the link pass [`link_dir_refusal`].
/// `None` when there is no such entry. `path` names it in errors.
#[cfg(unix)]
fn open_entry(
    held: &std::fs::File,
    name: &str,
    want_dir: bool,
    path: &Path,
) -> Result<Option<std::fs::File>, KeyFileError> {
    use rustix::fs::{AtFlags, OFlags};
    use std::os::unix::fs::MetadataExt as _;
    let refused = |why: &'static str| KeyFileError::Invalid {
        path: path.to_path_buf(),
        why,
        cause: None,
    };
    let unreadable = |e: std::io::Error| KeyFileError::Unreadable {
        path: path.to_path_buf(),
        why: e.to_string(),
    };
    let euid = rustix::process::geteuid().as_raw();
    let entry = match rustix::fs::statat(held, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => st,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(e) => return Err(unreadable(e.into())),
    };
    let mut flags = OFlags::RDONLY | OFlags::CLOEXEC;
    if want_dir {
        flags |= OFlags::DIRECTORY;
    } else {
        // A FIFO in the key file's place must not hold the read up; on a regular file the
        // flag does nothing.
        flags |= OFlags::NONBLOCK;
    }
    if rustix::fs::FileType::from_raw_mode(entry.st_mode) == rustix::fs::FileType::Symlink {
        let holder = held.metadata().map_err(unreadable)?;
        if let Some(why) = link_dir_refusal(holder.uid(), holder.mode(), entry.st_uid, euid) {
            return Err(refused(why));
        }
    } else {
        flags |= OFlags::NOFOLLOW;
    }
    let file = match rustix::fs::openat(held, name, flags, rustix::fs::Mode::empty()) {
        Ok(fd) => std::fs::File::from(fd),
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(rustix::io::Errno::NOTDIR) if want_dir => return Err(refused("is not a directory")),
        Err(rustix::io::Errno::LOOP) => {
            return Err(refused("changed while it was checked or read"))
        }
        Err(e) => return Err(unreadable(e.into())),
    };
    let meta = file.metadata().map_err(unreadable)?;
    let refusal = if want_dir {
        dir_refusal(meta.is_dir(), meta.uid(), meta.mode(), euid)
    } else {
        file_refusal(meta.is_file(), meta.uid(), meta.mode(), euid)
    };
    match refusal {
        Some(why) => Err(refused(why)),
        None => Ok(Some(file)),
    }
}

/// Why a key directory with these properties (of the directory itself, as opened)
/// is refused, if it is: not a directory, owned by an account that is neither the server's
/// (`euid`) nor root, or writable by its group or others. Root owns a secret mounted by the
/// system; the server's account owns one it made. `mode` may carry the file type bits. The
/// same holds for its `previous/` directory.
#[cfg(unix)]
pub(crate) fn dir_refusal(is_dir: bool, uid: u32, mode: u32, euid: u32) -> Option<&'static str> {
    if !is_dir {
        Some("is not a directory")
    } else if uid != euid && uid != 0 {
        Some("is owned by neither the server's user nor root")
    } else if mode & 0o022 != 0 {
        Some("may be written by its group or others (no group or other write bit is allowed)")
    } else {
        None
    }
}

/// Why a key file with these properties (as opened) is refused, if it is: not a
/// regular file, owned by an account that is neither the server's (`euid`) nor root, or
/// writable by its group or others.
#[cfg(unix)]
pub(crate) fn file_refusal(is_file: bool, uid: u32, mode: u32, euid: u32) -> Option<&'static str> {
    if !is_file {
        Some("is not a regular file")
    } else if uid != euid && uid != 0 {
        Some("is owned by neither the server's user nor root")
    } else if mode & 0o022 != 0 {
        Some("may be written by its group or others (no group or other write bit is allowed)")
    } else {
        None
    }
}

/// Why a symbolic link owned by `link_uid`, in a directory owned by `dir_uid` with `mode`, may
/// not be followed to a key directory or to one of its key files, if it may not:
/// the directory that holds the link must be owned by the server's account or root, and not
/// writable by its group or others, unless it has the sticky bit and the link is the server's
/// account's or root's (only they may then replace it, as in a mounted secret's directory).
#[cfg(unix)]
pub(crate) fn link_dir_refusal(
    dir_uid: u32,
    mode: u32,
    link_uid: u32,
    euid: u32,
) -> Option<&'static str> {
    holder_refusal(dir_uid, mode, link_uid, euid).map(|own| {
        if own {
            "is a symbolic link in a directory owned by neither the server's user nor root"
        } else {
            "is a symbolic link in a directory its group or others may change"
        }
    })
}

/// Why a key directory, a directory owned by `entry_uid` in a directory owned by
/// `dir_uid` with `mode`, is refused for where it is, if it is: as [`link_dir_refusal`], since
/// whoever may rename entries there may put another directory in its place.
#[cfg(unix)]
pub(crate) fn parent_refusal(
    dir_uid: u32,
    mode: u32,
    entry_uid: u32,
    euid: u32,
) -> Option<&'static str> {
    holder_refusal(dir_uid, mode, entry_uid, euid).map(|own| {
        if own {
            "is in a directory owned by neither the server's user nor root"
        } else {
            "is in a directory its group or others may change"
        }
    })
}

/// `Some(true)` when the holding directory's owner is not trusted, `Some(false)` when others
/// may change its entries, `None` when it passes.
#[cfg(unix)]
fn holder_refusal(dir_uid: u32, mode: u32, entry_uid: u32, euid: u32) -> Option<bool> {
    let trusted = |uid: u32| uid == euid || uid == 0;
    if !trusted(dir_uid) {
        Some(true)
    } else if mode & 0o022 != 0 && !(mode & 0o1000 != 0 && trusted(entry_uid)) {
        Some(false)
    } else {
        None
    }
}

/// Off Unix: the retired key files in `dir`, by name: every `*.pem` entry; nothing when `dir` does
/// not exist. A name that starts with `.` is left alone; any other entry is refused.
#[cfg(not(unix))]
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
    let mut c = with_lifetimes(platform, spec);
    c.issuer.issuer = url.clone();
    c.issuer.audience = url;
    crate::state::issuer_config(&c)
}

/// The longest lifetime of a root token of the tenant `spec` (`[issuer] max_ttl_seconds`):
/// the tenant's, else the platform's, else the tenant's `default_ttl_seconds`.
///
/// # Errors
///
/// When the value is below the tenant's `default_ttl_seconds` (it was checked at load).
pub fn max_ttl(platform: &Config, spec: &TenantSpec) -> anyhow::Result<time::Duration> {
    crate::state::max_ttl(&with_lifetimes(platform, spec))
}

/// The platform's config with the lifetimes of the tenant `spec` over its own.
fn with_lifetimes(platform: &Config, spec: &TenantSpec) -> Config {
    let mut c = platform.clone();
    if let Some(v) = spec.file.issuer.default_ttl_seconds {
        c.issuer.default_ttl_seconds = v;
    }
    if let Some(v) = spec.file.issuer.max_ttl_seconds {
        c.issuer.max_ttl_seconds = Some(v);
    }
    c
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

    /// Tests: an entry with `keys`, or why it has none.
    #[cfg(test)]
    pub(crate) fn for_tests(keys: Result<IssuerKeys, KeyLoadError>) -> Self {
        Self {
            issuer_url: String::new(),
            keys: keys.map(SharedKeys::new),
            reload: Arc::new(tokio::sync::Mutex::new(())),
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

/// Every `kid` of `keys`, whatever the key is for ([`IssuerKeys::all_kids`]).
pub(crate) fn kids_of(keys: &IssuerKeys) -> BTreeSet<String> {
    keys.all_kids().into_iter().collect()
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

/// What a read of a tenant's key does when its signing key file is missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Missing {
    /// The read fails: a keys reload and a takeover make no key.
    Fail,
    /// A key is made and written: a tenant's first load, at a start or a tenants reload.
    Make,
    /// A key is made in memory, never written and never put in force, with the tenant's
    /// retired keys read as they are: what a tenants reload would read, for the claims a
    /// tenant's keys reload settles against (`key_reload::keyless_claims`). The made key's
    /// `kid` is new, so it never meets another claim.
    Claim,
}

/// What reading one tenant's key gives: its issuer URL (empty when its issuer config could
/// not be made) and its keys.
pub(crate) type KeyRead = (String, Result<IssuerKeys, KeyLoadError>);

/// Read the key of the tenant of `spec` from `source`; a missing signing key file is
/// answered as `missing` says. Blocking: it reads files or asks Vault.
pub(crate) fn read_key(
    source: &KeySource,
    platform: &Config,
    spec: &TenantSpec,
    metrics: &Arc<Metrics>,
    missing: Missing,
) -> KeyRead {
    match issuer_config(platform, spec).and_then(|ic| Ok((ic, max_ttl(platform, spec)?))) {
        Err(e) => (String::new(), Err(KeyLoadError::of_signer(&e))),
        Ok((ic, max_ttl)) => {
            let url = ic.issuer.clone();
            let loaded = if missing == Missing::Claim {
                source.load_for_claim(&spec.id, ic, metrics)
            } else {
                source.load(&spec.id, ic, metrics, missing == Missing::Make)
            };
            let keys = loaded.and_then(|issuer| {
                IssuerKeys::new(issuer)
                    .map(|k| k.with_max_ttl(max_ttl))
                    .map_err(|e| KeyLoadError::of_signer(&e))
            });
            (url, keys)
        }
    }
}

/// The enabled tenants of `tenants` whose keys a tenants reload reads ([`next_keyring`]):
/// those `old` holds no entry for (added, or enabled again), and those whose entry in `old`
/// holds no keys (their key could not be read, or was refused), so that a tenants reload puts
/// right a tenant whose key files were fixed, as a restart does.
pub(crate) fn first_loads(
    old: &Keyring,
    tenants: &crate::tenancy::Tenants,
) -> Vec<Arc<TenantSpec>> {
    tenants
        .entries
        .iter()
        .filter(|(name, _)| !old.get(*name).is_some_and(|e| e.keys().is_ok()))
        .filter_map(|(_, entry)| entry.spec.clone().filter(|_| entry.enabled()))
        .collect()
}

/// The keyring for the tenants `tenants` puts in force, from `old`. A tenant whose entry in
/// `old` holds keys keeps them, whatever changed in its files: only its own keys reload
/// ([`reload_tenant_keys`](crate::tenancy::key_reload::reload_tenant_keys)) changes the keys of
/// a tenant that has them. An enabled tenant with no entry (added, or enabled again), or whose
/// entry holds no keys, gets the keys `read` holds for it, read with no lock held before
/// ([`first_loads`]), and only while its entry in `old` is the one in `seen`, the keyring those
/// reads began from: an entry put in force since (the tenant was held for another cause) stays,
/// with no keys and why. So does the entry of one `read` does not hold; one with no entry that
/// `read` does not hold fails closed. A tenant that is disabled, never
/// loaded, or gone from `tenants` has no entry. The new keys are checked against the platform's
/// keys (`platform_kids`), then every `kid` two tenants claim is settled by [`settle`], the
/// kept entries among the claimants: the same rule as at a start, which has no entry to keep.
/// Reads nothing.
pub(crate) fn next_keyring(
    platform_kids: &BTreeSet<String>,
    metrics: &Metrics,
    seen: &Keyring,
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
        let kept = old.get(name);
        // Also one with no keys whose key this pass did not read, or whose entry is not the one
        // the reads began from: it was held since, and what holds it stands.
        let read_from = |k: &Arc<TenantKeys>| {
            read.contains_key(name) && seen.get(name).is_some_and(|s| Arc::ptr_eq(s, k))
        };
        if let Some(kept) = kept.filter(|k| k.keys().is_ok() || !read_from(k)) {
            next.insert(name.clone(), Arc::clone(kept));
            continue;
        }
        let (issuer_url, keys) = read.remove(name).unwrap_or_else(|| {
            (
                String::new(),
                Err(KeyLoadError::signer(
                    "its key was not read before the keyring was made".into(),
                )),
            )
        });
        let made = match kept {
            // A tenant whose keys were refused, read again: the same reload lock.
            Some(k) => {
                let url = if issuer_url.is_empty() {
                    k.issuer_url().to_owned()
                } else {
                    issuer_url
                };
                k.replaced(url, keys)
            }
            None => TenantKeys {
                issuer_url,
                keys: keys.map(SharedKeys::new),
                reload: Arc::new(tokio::sync::Mutex::new(())),
            },
        };
        fresh.push((name.clone(), Arc::new(made)));
    }
    settle(&mut next, fresh, platform_kids, metrics);
    next
}

/// One tenant's claim on keys: its name, the `kid` it signs with, and every `kid` it verifies
/// with (the signing one among them).
#[derive(Debug, Clone)]
pub(crate) struct Claim {
    /// The tenant.
    pub(crate) name: String,
    /// The `kid` of its signing key.
    pub(crate) signing: String,
    /// The `kid`s of its verifying keys.
    pub(crate) kids: BTreeSet<String>,
}

impl Claim {
    /// The claim of `name`'s keys `keys`.
    pub(crate) fn of(name: &str, keys: &IssuerKeys) -> Self {
        Self {
            name: name.to_owned(),
            signing: keys.issuer.key_id(),
            kids: kids_of(keys),
        }
    }
}

/// The owner rule for a `kid` two or more tenants claim, the same at a start, a tenants
/// reload, a takeover's re-read and a tenant's keys reload, and with no regard to who held the
/// `kid` before: a `kid` belongs to the one tenant that signs with it. Signing with a key
/// needs its private half (a key file the platform keeps for the tenant, or the tenant's Vault
/// key, whose self-test signed at the read), while a retired key is only a public key that any
/// file can hold; and whoever holds the private half can make a token or a checkpoint that
/// verifies under the key, so no other tenant may trust it. So:
///
/// - exactly one claimant signs with the `kid`: it keeps it, and every other claimant (which
///   lists it among its retired keys) is refused;
/// - no claimant signs with it, or two or more do: every claimant is refused.
///
/// A refused tenant fails closed whole. Every `kid` is settled over the claims as given, in
/// `kid` order, so the answer does not depend on the order of the claims or on a refusal made
/// for another `kid`. Answers each refused tenant with the reason of its first refused `kid`.
///
/// Who loses: a tenant that only lists a key another signs with (even when it held the key
/// first, as one it retired); every claimant of a key no one signs with, or two sign with.
/// Only the platform writes keys, so a shared `kid` is the platform's mistake; see the module
/// docs for what each mistake costs.
pub(crate) fn contest(claims: &[Claim]) -> BTreeMap<String, KeyLoadError> {
    contest_kids(claims)
        .into_iter()
        .map(|(name, (_, e))| (name, e))
        .collect()
}

/// [`contest`], with the `kid` each refused tenant is refused for (its first in `kid` order).
pub(crate) fn contest_kids(claims: &[Claim]) -> BTreeMap<String, (String, KeyLoadError)> {
    let mut by_kid: BTreeMap<&str, Vec<&Claim>> = BTreeMap::new();
    for c in claims {
        for kid in &c.kids {
            by_kid.entry(kid.as_str()).or_default().push(c);
        }
    }
    let mut refused: BTreeMap<String, (String, KeyLoadError)> = BTreeMap::new();
    for (kid, claimants) in by_kid {
        if claimants.len() < 2 {
            continue;
        }
        let signers: Vec<&str> = claimants
            .iter()
            .filter(|c| c.signing == kid)
            .map(|c| c.name.as_str())
            .collect();
        for c in &claimants {
            let others: Vec<&str> = claimants
                .iter()
                .map(|o| o.name.as_str())
                .filter(|n| *n != c.name)
                .collect();
            let why = match signers.as_slice() {
                [owner] if *owner == c.name => continue,
                [owner] => format!(
                    "the key `{kid}` is the signing key of tenant `{owner}`, and this tenant \
                     lists it among its retired keys"
                ),
                [] => format!(
                    "the key `{kid}` is also a retired key of tenant `{}`, and no tenant signs \
                     with it, so each is refused it",
                    others.join("`, `")
                ),
                _ => format!(
                    "the key `{kid}` is the signing key of tenant `{}` too, so each is refused it",
                    others.join("`, `")
                ),
            };
            refused.entry(c.name.clone()).or_insert_with(|| {
                (
                    kid.to_owned(),
                    KeyLoadError::Shared(format!(
                        "tenant `{}`: {why}; a tenant signs and verifies with keys of its own \
                         only",
                        c.name
                    )),
                )
            });
        }
    }
    refused
}

/// Put each of `fresh` in `next`, with every `kid` two tenants claim settled by [`contest`]
/// over the entries of `next` (kept entries, in force) and of `fresh` together. A fresh entry
/// with a `kid` of the platform's (`platform_kids`) is refused first. An entry refused a key,
/// fresh or kept, has its keys refused ([`KeyLoadError::Shared`]) and fails closed: a kept one
/// is replaced by a new entry with the same reload lock. A refusal between tenants is logged
/// and counted (`tenant_keys_shared_total`).
pub(crate) fn settle(
    next: &mut Keyring,
    fresh: Vec<(String, Arc<TenantKeys>)>,
    platform_kids: &BTreeSet<String>,
    metrics: &Metrics,
) {
    let mut fresh: Vec<(String, TenantKeys)> = fresh
        .into_iter()
        .map(|(n, e)| {
            let e = Arc::try_unwrap(e).unwrap_or_else(|shared| {
                shared.replaced(
                    shared.issuer_url.clone(),
                    Err(KeyLoadError::signer("its entry was shared".into())),
                )
            });
            (n, e)
        })
        .collect();
    for (name, made) in &mut fresh {
        let refusal = made
            .keys()
            .ok()
            .and_then(|k| shared_kid(name, &kids_of(&k), platform_kids, std::iter::empty()));
        if let Some(e) = refusal {
            made.keys = Err(e);
        }
    }
    let claims: Vec<Claim> = next
        .iter()
        .filter_map(|(n, e)| e.keys().ok().map(|k| Claim::of(n, &k)))
        .chain(
            fresh
                .iter()
                .filter_map(|(n, e)| e.keys().ok().map(|k| Claim::of(n, &k))),
        )
        .collect();
    let refused = contest(&claims);
    for (name, e) in &refused {
        tracing::warn!(
            tenant = %name,
            error = %e,
            "a tenant's key is another tenant's too: the tenant is refused it and fails closed"
        );
        metrics.tenant_key_shared();
        if let Some(kept) = next.get(name) {
            let lost = kept.replaced(kept.issuer_url().to_owned(), Err(e.clone()));
            next.insert(name.clone(), Arc::new(lost));
        }
    }
    for (name, mut made) in fresh {
        if let Some(e) = refused.get(&name) {
            made.keys = Err(e.clone());
        }
        if let Err(e) = &made.keys {
            tracing::warn!(tenant = %name, error = %e, "the tenant has no keys: it fails closed");
        }
        next.insert(name, Arc::new(made));
    }
}

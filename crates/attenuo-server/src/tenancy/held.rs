//! The key ids a server's configuration holds, read without starting a server: for `attenuo
//! tenant import`, which refuses a source signed by a key that already serves another chain of
//! the target. The keys are read by the code a start and a reload read them with. Nothing is
//! made here (a start makes a missing key file) and nothing is written, and no key service is
//! asked: for a key that Vault holds, the config lists the `kid` of every version a server may
//! trust, and that list is the answer.
//!
//! The answer is whole or an error. A key file or directory that is missing or cannot be read,
//! a key with no `kid` in the config, or a tenant whose key is not there, is refused, and the
//! caller goes no further.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use attenuo_core::TenantId;

use crate::config::{Config, IssuerSection};
use crate::issuer_keys::{previous_key_id, read_key_file_blocking, signing_key, Takes};
use crate::tenancy::keys::KeySource;

/// Why the key ids could not be told. No text of a key file is in it, and a path under
/// `[tenancy] keys_directory` is shown under `<keys>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeldKidsError {
    /// The config is not one of a server with tenancy on, or does not say where its keys are.
    Config(String),
    /// A key the config names is missing or cannot be read.
    Keys(String),
}

impl std::fmt::Display for HeldKidsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (Self::Config(why) | Self::Keys(why)) = self;
        f.write_str(why)
    }
}

impl std::error::Error for HeldKidsError {}

/// The key ids [`held_kids`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeldKids {
    /// Every one, with the first that holds it, as a message names it.
    pub all: BTreeMap<String, String>,
    /// Those of the platform chain's keys: one of them is the key the platform chain of the
    /// servers' store was started with, which tells whether a store is theirs.
    pub platform: BTreeSet<String>,
}

/// The `kid` of every key the servers of `config` sign or verify with, each with what holds
/// it: the `[issuer]` key and its retired ones, the platform chain's, and each tenant's, also
/// of a tenant that is disabled or not in the tenants directory any more but whose keys are
/// still there. `importing` is the tenant about to be imported: its signing key may be missing
/// still (its retired keys count), as may the key of a disabled tenant that no server made one for. Blocking: it reads files.
///
/// # Errors
///
/// [`HeldKidsError`]: nothing is left out in silence.
pub fn held_kids(config: &Config, importing: &TenantId) -> Result<HeldKids, HeldKidsError> {
    let Some(section) = config.tenancy.as_ref().filter(|t| t.enabled) else {
        return Err(HeldKidsError::Config(
            "the config has no [tenancy] section with enabled = true: give the config file of \
             the target's servers"
                .into(),
        ));
    };
    let mut held = HeldKids::default();
    issuer_kids(config, &mut held)?;
    let source = KeySource::from_config(config).map_err(|e| match &section.keys_directory {
        Some(_) if section.vault.is_none() => HeldKidsError::Keys(format!("{e:#}")),
        _ => HeldKidsError::Config(format!("{e:#}")),
    })?;
    match &source {
        KeySource::Directory(root) => {
            let tenants = section.directory.as_deref().ok_or_else(|| {
                HeldKidsError::Config("[tenancy] directory is required when tenancy is on".into())
            })?;
            file_kids(config, &source, root, tenants, importing, &mut held)?;
        }
        KeySource::Vault { pins, .. } => {
            pinned_kids(&source, &TenantId::platform(), &mut held)?;
            for name in pins.keys() {
                let tenant = TenantId::parse(name).map_err(|e| {
                    HeldKidsError::Config(format!(
                        "[tenancy.vault.tenants] {name:?} is not a tenant name: {e}"
                    ))
                })?;
                pinned_kids(&source, &tenant, &mut held)?;
            }
        }
    }
    Ok(held)
}

impl HeldKids {
    fn add(&mut self, kids: impl IntoIterator<Item = String>, holder: &str) {
        for kid in kids {
            self.all.entry(kid).or_insert_with(|| holder.to_owned());
        }
    }

    fn add_of(&mut self, tenant: &TenantId, kids: Vec<String>) {
        if tenant.is_platform() {
            self.platform.extend(kids.iter().cloned());
        }
        self.add(kids, &holder(tenant));
    }
}

/// What a message calls `tenant`.
fn holder(tenant: &TenantId) -> String {
    if tenant.is_platform() {
        "the platform chain".to_owned()
    } else {
        format!("tenant `{tenant}`")
    }
}

/// The kids of a key that Vault holds, as `section` of the config pins them.
fn pins(kids: &[String], section: &str) -> Result<Vec<String>, HeldKidsError> {
    if kids.is_empty() {
        return Err(HeldKidsError::Config(format!(
            "{section} expected_kids is empty: it must list the kid of every version of the key \
             that may be trusted"
        )));
    }
    Ok(kids.to_vec())
}

/// The kids of `[issuer]`: the key file or the pins of `[issuer.vault]`, and the retired keys.
fn issuer_kids(config: &Config, held: &mut HeldKids) -> Result<(), HeldKidsError> {
    const HOLDER: &str = "the [issuer] section";
    // Every field named: a new place for the signing key does not compile until it is read here.
    let IssuerSection {
        private_key_pem_path,
        previous_key_paths,
        previous_audit_key_paths,
        vault,
        // Refused with tenancy on, below. Once one is not, its `expected_kids` count here.
        gcp_kms: _,
        pkcs11: _,
        issuer: _,
        audience: _,
        max_depth: _,
        default_ttl_seconds: _,
        max_ttl_seconds: _,
        lease_interval_seconds: _,
    } = &config.issuer;
    let setting = |e: anyhow::Error| HeldKidsError::Config(format!("{e:#}"));
    let unread = |e: crate::issuer_keys::KeyFileError| HeldKidsError::Keys(e.to_string());
    crate::issuer_load::check_key_source(&config.issuer).map_err(setting)?;
    crate::external_signer::check_tenancy(&config.issuer, true).map_err(setting)?;
    match (vault, private_key_pem_path) {
        (Some(vault), _) => held.add(pins(&vault.expected_kids, "[issuer.vault]")?, HOLDER),
        (None, Some(path)) => {
            let ic = crate::state::issuer_config(config).map_err(setting)?;
            let pem = zeroize::Zeroizing::new(read_key_file_blocking(path).map_err(unread)?);
            let issuer = signing_key(ic, path, &pem).map_err(unread)?;
            held.add([issuer.key_id()], HOLDER);
        }
        (None, None) => {
            return Err(HeldKidsError::Config(
                "[issuer] names no signing key (private_key_pem_path or [issuer.vault]): a \
                 server makes a new one at each start, which nothing can read here"
                    .into(),
            ))
        }
    }
    for (paths, takes) in [
        (previous_key_paths, Takes::TenantTokens),
        (previous_audit_key_paths, Takes::Audit),
    ] {
        for path in paths {
            let pem = zeroize::Zeroizing::new(read_key_file_blocking(path).map_err(unread)?);
            held.add(
                [previous_key_id(path, &pem, takes).map_err(unread)?],
                HOLDER,
            );
        }
    }
    Ok(())
}

/// The kids of the key files in `root`: the platform chain's, those of each tenant of the
/// directory `tenants`, and those of any other tenant `root` has a key directory for.
fn file_kids(
    config: &Config,
    source: &KeySource,
    root: &Path,
    tenants: &Path,
    importing: &TenantId,
    held: &mut HeldKids,
) -> Result<(), HeldKidsError> {
    let platform = TenantId::platform();
    let (registered, _) = super::entries_of(tenants).map_err(HeldKidsError::Config)?;
    let (keyed, _) = super::entries_of(root).map_err(|_| {
        HeldKidsError::Keys("[tenancy] keys_directory cannot be read: <keys>".into())
    })?;
    let all: BTreeSet<TenantId> = registered
        .iter()
        .cloned()
        .chain(keyed)
        .chain([platform])
        .collect();
    for tenant in &all {
        let known = tenant.is_platform() || registered.contains(tenant);
        let ic = crate::state::issuer_config(config)
            .map_err(|e| HeldKidsError::Config(format!("{e:#}")))?;
        let read = source
            .read_files_for_report(tenant, ic)
            .ok_or_else(|| HeldKidsError::Config("the tenants' keys are not files".into()))?;
        match read {
            Ok(Some(keys)) => held.add_of(tenant, keys.all_kids()),
            // The first server that loads it makes its signing key, and trusts what is in
            // `previous/` as well.
            Ok(None) if tenant == importing => {
                let retired = source.read_retired_kids(tenant).unwrap_or(Ok(Vec::new()));
                held.add_of(tenant, retired.map_err(|e| unread(tenant, &e))?);
            }
            // A server makes no key for a tenant that was disabled from the start.
            Ok(None) if known && never_had_a_key(root, tenants, tenant) => {}
            Ok(None) => {
                let otherwise = if known {
                    "if it never had one, start a server once with it and stop the server"
                } else {
                    "if no tenant of this name was ever served, remove the directory"
                };
                return Err(HeldKidsError::Keys(format!(
                    "{} has no key at <keys>/{tenant}/{}: mount or restore it, or, {otherwise}; \
                     then run this again",
                    holder(tenant),
                    crate::tenancy::keys::SIGNING_FILE
                )));
            }
            Err(e) => return Err(unread(tenant, &e)),
        }
    }
    Ok(())
}

fn unread(tenant: &TenantId, e: &crate::tenancy::keys::KeyLoadError) -> HeldKidsError {
    HeldKidsError::Keys(format!("the key of {} cannot be read: {e}", holder(tenant)))
}

/// Whether `tenant` is disabled in its file and has no directory in `root`, which a server
/// makes with the tenant's first key. A key such a tenant had and lost is not missed: it is
/// known by the tenant's checkpoints, which the import reads in the target.
fn never_had_a_key(root: &Path, tenants: &Path, tenant: &TenantId) -> bool {
    let absent = |e: std::io::Error| e.kind() == std::io::ErrorKind::NotFound;
    std::fs::symlink_metadata(root.join(tenant.as_str())).is_err_and(absent)
        && !tenant.is_platform()
        && super::spec::files_state(tenants, tenant).is_ok_and(|(_, enabled)| !enabled)
}

/// The kids `[tenancy.vault]` pins for `tenant`.
fn pinned_kids(
    source: &KeySource,
    tenant: &TenantId,
    held: &mut HeldKids,
) -> Result<(), HeldKidsError> {
    let section = source
        .vault_section(tenant)
        .map_err(|e| HeldKidsError::Config(e.to_string()))?;
    let named = if tenant.is_platform() {
        "[tenancy.vault.platform]".to_owned()
    } else {
        format!("[tenancy.vault.tenants.{tenant}]")
    };
    held.add_of(tenant, pins(&section.expected_kids, &named)?);
    Ok(())
}

#[cfg(test)]
#[path = "held_tests.rs"]
mod held_tests;

//! `[tenancy]`: many tenants in one deployment (ADR-0039, PR 6 of the multi-tenancy plan).
//!
//! **Not accepted at start yet.** `enabled = true` is refused when the server starts, until
//! PR 13 of the plan turns tenancy on: nothing half built is reachable from a real config. The
//! section is parsed and checked here so that later PRs and the tests (through a test-only
//! constructor) share one definition. With `enabled = false`, or no section at all, nothing
//! changes.
//!
//! Which keys do what today:
//!
//! - `directory`: one subdirectory per tenant, each with a `tenant.toml` (`crate::tenancy`).
//!   Read by the tenant registry.
//! - `egress_allow`: the hosts and CIDR ranges a tenant's URLs may use, checked at load and
//!   again at connect (`crate::tenancy::egress`). Required when tenancy is on.
//! - `keys_directory` and `[tenancy.vault]` (PR 7): where each tenant's signing key is
//!   (`crate::tenancy::keys`). The tenant's issuer URL is `[server] public_url` with
//!   `/t/<tenant>` after it, so `public_url` is required when tenancy is on.
//! - `guard_policies` and `guard_allow_empty` (PR 9): the platform guard, loaded with tenancy
//!   on (`crate::tenancy::guard`).
//! - The caps of ADR-0039 section 8: `max_policy_bytes` is enforced at every policy load and
//!   reload (PR 9); `max_in_flight`, `rate_limit_max_keys`, `replay_capacity` and
//!   `audit_queue_max` by each tenant's shares (PR 11, `AppState::serve_tenant_shares`);
//!   `max_live_leases` and `max_pending_approvals` by the store, in the transaction of each
//!   write that adds one (`attenuo_audit::TenantQuotas`, set by `serve_tenant_shares`).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Default `[tenancy] max_policy_bytes`: 1 MiB.
pub const DEFAULT_MAX_POLICY_BYTES: u64 = 1024 * 1024;

/// Largest `[tenancy] max_policy_bytes`: 64 MiB.
pub const MAX_POLICY_BYTES: u64 = 64 * 1024 * 1024;

/// Longest `[tenancy.vault] key_prefix`, so that the prefix and the longest tenant name stay
/// a short Vault key name.
pub const MAX_KEY_PREFIX: usize = 64;

/// `[tenancy]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenancySection {
    /// Turn tenancy on. Default `false`. `true` is refused at start until PR 13 of the
    /// multi-tenancy plan.
    #[serde(default)]
    pub enabled: bool,
    /// The directory of tenant directories: each subdirectory is one tenant, named after it,
    /// with a `tenant.toml` and the files it names. Required when tenancy is on.
    #[serde(default)]
    pub directory: Option<PathBuf>,
    /// One Cedar file of `forbid` policies that applies to every tenant (ADR-0039 section 5).
    /// Checked to be a readable file outside `directory`; loaded as the platform guard
    /// (`crate::tenancy::guard`).
    #[serde(default)]
    pub guard_policies: Option<PathBuf>,
    /// Start with a `guard_policies` file that holds no policy (empty, white space or comments
    /// only). Default `false`: such a file refuses the start, since an empty or cut-off file
    /// reads that way and would drop every platform rule. A guard reload has the same check,
    /// waived by `{"allow_empty": true}` in its body.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub guard_allow_empty: bool,
    /// The directory that holds one subdirectory of signing keys per tenant, outside
    /// `directory` (ADR-0039 section 2, "Keys are not in the tenant's directory"):
    /// `<keys_directory>/<tenant>/signing.pem`, made at the tenant's first load when missing,
    /// and the retired keys in `<keys_directory>/<tenant>/previous/*.pem`
    /// (`crate::tenancy::keys`). Exactly one of this and `[tenancy.vault]` when tenancy is on.
    #[serde(default)]
    pub keys_directory: Option<PathBuf>,
    /// `[tenancy.vault]`: each tenant's signing key is the Vault Transit key
    /// `<key_prefix><tenant>`, reached with the connection settings of `[issuer.vault]`, and
    /// trusted only for the `kid`s `[tenancy.vault.tenants.<tenant>]` pins
    /// (`crate::tenancy::keys`).
    #[serde(default)]
    pub vault: Option<TenancyVaultSection>,
    /// The hosts and CIDR ranges a tenant's URLs may use: a host name (`idp.example.com`), a
    /// wildcard for its subdomains (`*.example.com`), an IP address, or a CIDR range
    /// (`10.20.0.0/16`). Every URL a `tenant.toml` names is checked against it at load, by
    /// host name or literal IP, and every address a tenant client connects to is checked
    /// against the CIDR ranges after DNS resolution. Required, and not empty, when tenancy is
    /// on. The default tenant is not subject to it.
    #[serde(default)]
    pub egress_allow: Vec<String>,
    /// Requests of one tenant in flight at once on the main listener (ADR-0039 section 8),
    /// taken before a place of `[limits] max_in_flight`. Default half of `[limits]
    /// max_in_flight`; at most what all tenants may use together ([`tenants_total`]).
    #[serde(default)]
    pub max_in_flight: Option<u64>,
    /// Callers each rate-limit table of one tenant tracks (each tenant has tables of its
    /// own). Default `[limits] rate_limit_max_keys`; at most that.
    #[serde(default)]
    pub rate_limit_max_keys: Option<u64>,
    /// Live replay markers one tenant may hold. Default half the server's replay capacity
    /// (100000); at most what all tenants may use together ([`tenants_total`]).
    #[serde(default)]
    pub replay_capacity: Option<u64>,
    /// Audit appends of one tenant waiting for the writer or being written. Default half of
    /// `[audit] append_queue_max`, at most [`DEFAULT_TENANT_AUDIT_QUEUE`]; at most what all
    /// tenants may use together ([`tenants_total`]).
    #[serde(default)]
    pub audit_queue_max: Option<u64>,
    /// Live leases one tenant may hold. Default: no cap. Enforced by the store
    /// (`attenuo_audit::TenantQuotas`).
    #[serde(default)]
    pub max_live_leases: Option<u64>,
    /// Pending approvals one tenant may hold. Default: no cap. Enforced by the store
    /// (`attenuo_audit::TenantQuotas`).
    #[serde(default)]
    pub max_pending_approvals: Option<u64>,
    /// Largest policy file of one tenant, in bytes. Default 1 MiB, at most 64 MiB. Checked
    /// only; PR 9 enforces it.
    #[serde(default = "default_max_policy_bytes")]
    pub max_policy_bytes: u64,
}

fn default_max_policy_bytes() -> u64 {
    DEFAULT_MAX_POLICY_BYTES
}

impl Default for TenancySection {
    fn default() -> Self {
        Self {
            enabled: false,
            directory: None,
            guard_policies: None,
            guard_allow_empty: false,
            keys_directory: None,
            vault: None,
            egress_allow: Vec::new(),
            max_in_flight: None,
            rate_limit_max_keys: None,
            replay_capacity: None,
            audit_queue_max: None,
            max_live_leases: None,
            max_pending_approvals: None,
            max_policy_bytes: DEFAULT_MAX_POLICY_BYTES,
        }
    }
}

/// `[tenancy.vault]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenancyVaultSection {
    /// The start of every tenant's Vault Transit key name: tenant `acme` signs with
    /// `<key_prefix>acme`. 1 to 64 of `A-Z`, `a-z`, `0-9`, `-` and `_`.
    pub key_prefix: String,
    /// `[tenancy.vault.tenants.<tenant>]`: the version that signs and the `kid`s trusted, per
    /// tenant, as `[issuer.vault]` pins them for the default tenant (ADR-0035: Vault is not
    /// trusted to say which keys are a tenant's). A tenant with no entry has no key: it fails
    /// closed, and the other tenants are not affected.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub tenants: std::collections::BTreeMap<String, TenantVaultKey>,
    /// `[tenancy.vault.platform]`: the version that signs and the `kid`s trusted of the
    /// platform chain's own key, the Vault Transit key `<key_prefix>platform`. The operator
    /// makes that key and pins it here; the server never makes a Vault key. Without it, a store
    /// enabled for tenancy has no platform key and does not start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<TenantVaultKey>,
}

/// `[tenancy.vault.tenants.<tenant>]`: what the platform pins of one tenant's Vault key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantVaultKey {
    /// The version that signs: a number, or `"latest"`, as `[issuer.vault] key_version`.
    pub key_version: super::VaultKeyVersion,
    /// The `kid` of every version that may be trusted; the signing version's must be listed.
    pub expected_kids: Vec<String>,
}

/// What all tenants other than the default may use together of a `whole` they share with the
/// default tenant and the platform's own routes: the whole less a reserve of one eighth of it,
/// at least 1 (ADR-0039 section 8). A constant rule, not a key: section 8 sets caps per tenant,
/// and the reserve is no tenant's cap. Each tenant's share is at most this, and the tenants'
/// shares together are held to it as well, so tenants at their shares, however many, leave
/// the reserve free. With a whole below 2 nothing is kept.
pub fn tenants_total(whole: u64) -> u64 {
    whole.saturating_sub((whole / 8).max(1)).max(1)
}

/// The default `audit_queue_max` at most: a tenant's appends that wait for the writer each hold
/// a thread of the server's blocking pool (512 threads by default), so a share of 64 keeps one
/// tenant's waiting appends to one eighth of that pool.
pub const DEFAULT_TENANT_AUDIT_QUEUE: u64 = 64;

/// The caps of one tenant (ADR-0039 section 8), as `[tenancy]` sets them for every tenant and
/// a `tenant.toml` `[limits]` may lower them. `None`: no cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct TenantCaps {
    /// Requests in flight.
    pub max_in_flight: u64,
    /// Callers per rate-limit table.
    pub rate_limit_max_keys: u64,
    /// Replay markers.
    pub replay_capacity: u64,
    /// Audit records waiting for the writer.
    pub audit_queue_max: u64,
    /// Live leases.
    pub max_live_leases: Option<u64>,
    /// Pending approvals.
    pub max_pending_approvals: Option<u64>,
    /// Bytes of the policy file.
    pub max_policy_bytes: u64,
    /// Which of the three shares were set (in `[tenancy]` or the tenant's `[limits]`). A share
    /// not set is a default: its value above is only its upper bound, and the server gives
    /// the tenant an even part of the tenants' total ([`TenantCaps::in_force`]). Not part of
    /// any digest: the values above are.
    #[serde(skip)]
    pub explicit: ExplicitShares,
}

/// Which shares of a tenant were set, rather than left to their default ([`TenantCaps`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ExplicitShares {
    /// `max_in_flight`.
    pub max_in_flight: bool,
    /// `replay_capacity`.
    pub replay_capacity: bool,
    /// `audit_queue_max`.
    pub audit_queue_max: bool,
}

/// The tenants' totals of the three shared pools: what all tenants other than the default may
/// use together of each ([`tenants_total`] of each whole).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TenantTotals {
    /// Of the in-flight cap.
    pub max_in_flight: u64,
    /// Of the replay capacity.
    pub replay_capacity: u64,
    /// Of the audit writer's queue.
    pub audit_queue_max: u64,
}

/// One share in force for one of `served` tenants ([`TenantCaps::in_force`]): `value` as
/// written when it was set (`explicit`), else `value` lowered to an even part of `total`,
/// `total / served` (at least 1).
pub fn share_part(explicit: bool, value: u64, total: u64, served: usize) -> u64 {
    if explicit {
        return value;
    }
    let n = u64::try_from(served.max(1)).unwrap_or(u64::MAX);
    value.min((total / n).max(1))
}

impl TenantCaps {
    /// The caps in force for one of `served` tenants: a share that was set is kept as written;
    /// a default one is an even part of the tenants' total, `total / served` (at least 1),
    /// never above its upper bound. So with default shares the tenants served can all hold
    /// their shares at once; a share set by hand can make the shares add up to more.
    pub fn in_force(&self, totals: &TenantTotals, served: usize) -> Self {
        let part =
            |explicit: bool, value: u64, total: u64| share_part(explicit, value, total, served);
        Self {
            max_in_flight: part(
                self.explicit.max_in_flight,
                self.max_in_flight,
                totals.max_in_flight,
            ),
            replay_capacity: part(
                self.explicit.replay_capacity,
                self.replay_capacity,
                totals.replay_capacity,
            ),
            audit_queue_max: part(
                self.explicit.audit_queue_max,
                self.audit_queue_max,
                totals.audit_queue_max,
            ),
            ..*self
        }
    }
}

impl TenancySection {
    /// The caps every tenant gets, from this section and the platform's own limits.
    ///
    /// # Errors
    ///
    /// When a cap is 0 or above the platform limit it is bounded by; the message names the key
    /// and the bound.
    pub fn caps(&self, platform: &super::Config) -> anyhow::Result<TenantCaps> {
        let global_in_flight = platform.limits.max_in_flight;
        let global_keys = platform.limits.rate_limit_max_keys;
        let global_replay = crate::replay::DEFAULT_REPLAY_CAPACITY as u64;
        let global_queue = platform.audit.append_queue_max;
        let bounded = |key: &str, value: Option<u64>, default: u64, max: u64, of: &str| {
            let v = value.unwrap_or(default);
            if v == 0 {
                anyhow::bail!("[tenancy] {key} must be at least 1");
            }
            if v > max {
                anyhow::bail!(
                    "[tenancy] {key} = {v} is above {max}, the most a tenant may have of {of}: \
                     all tenants together keep one eighth of the platform's whole for the \
                     default tenant and the platform's own routes"
                );
            }
            Ok(v)
        };
        // A share of something every tenant draws from: at most what all tenants may use
        // together, which keeps a reserve for the default tenant and the platform's own
        // routes (ADR-0039 section 8). Unset, the value is the default's upper bound; the
        // share in force is then an even part of the total (`TenantCaps::in_force`).
        let share = |key: &str, value: Option<u64>, whole: u64, default: u64, of: &str| {
            if whole < 2 {
                anyhow::bail!(
                    "[tenancy] {key}: {of} is {whole}, too small to share between tenants; \
                     set it to at least 2"
                );
            }
            let most = tenants_total(whole);
            bounded(key, value, default.min(most), most, of)
        };
        // `[limits] max_in_flight = 0` turns the global cap off; a tenant then gets no bound
        // from it.
        let in_flight_whole = if global_in_flight == 0 {
            super::MAX_LIMITS_COUNT
        } else {
            global_in_flight
        };
        let caps = TenantCaps {
            max_in_flight: share(
                "max_in_flight",
                self.max_in_flight,
                in_flight_whole,
                tenants_total(in_flight_whole),
                "[limits] max_in_flight",
            )?,
            // Each tenant has rate tables of its own, so its share is a size, not a part.
            rate_limit_max_keys: bounded(
                "rate_limit_max_keys",
                self.rate_limit_max_keys,
                global_keys,
                global_keys,
                "[limits] rate_limit_max_keys",
            )?,
            replay_capacity: share(
                "replay_capacity",
                self.replay_capacity,
                global_replay,
                tenants_total(global_replay),
                "the server's replay capacity",
            )?,
            audit_queue_max: share(
                "audit_queue_max",
                self.audit_queue_max,
                global_queue,
                DEFAULT_TENANT_AUDIT_QUEUE,
                "[audit] append_queue_max",
            )?,
            max_live_leases: self.max_live_leases,
            max_pending_approvals: self.max_pending_approvals,
            max_policy_bytes: self.max_policy_bytes,
            explicit: ExplicitShares {
                max_in_flight: self.max_in_flight.is_some(),
                replay_capacity: self.replay_capacity.is_some(),
                audit_queue_max: self.audit_queue_max.is_some(),
            },
        };
        for (key, v) in [
            ("max_live_leases", caps.max_live_leases),
            ("max_pending_approvals", caps.max_pending_approvals),
        ] {
            if v == Some(0) {
                anyhow::bail!("[tenancy] {key} must be at least 1; leave it out for no cap");
            }
        }
        if !(1..=MAX_POLICY_BYTES).contains(&caps.max_policy_bytes) {
            anyhow::bail!(
                "[tenancy] max_policy_bytes must be between 1 and {MAX_POLICY_BYTES}, not {}",
                caps.max_policy_bytes
            );
        }
        Ok(caps)
    }

    /// The start-up check: `enabled = true` is refused until PR 13 of the multi-tenancy plan
    /// accepts it. With `enabled = false` the section is accepted and nothing reads it.
    ///
    /// # Errors
    ///
    /// When `enabled = true`.
    pub fn refuse_at_start(&self) -> anyhow::Result<()> {
        if self.enabled {
            anyhow::bail!(
                "[tenancy] enabled = true is not accepted yet: tenancy is being built (ADR-0039) \
                 and a server cannot run with it until a later release turns it on. Remove the \
                 section or set enabled = false"
            );
        }
        Ok(())
    }

    /// The checks of a section with tenancy on (for the test-only constructor until PR 13):
    /// `directory` an existing directory; `egress_allow` set and valid; exactly one of
    /// `keys_directory` and `[tenancy.vault]`; `keys_directory` and `guard_policies` outside
    /// `directory`; the caps within the platform's limits. Returns the canonical `directory`.
    ///
    /// # Errors
    ///
    /// The first rule broken; the message names the key.
    pub fn check_enabled(&self, platform: &super::Config) -> anyhow::Result<PathBuf> {
        let dir = self
            .directory
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("[tenancy] directory is required when tenancy is on"))?;
        let dir = canonical_dir("directory", dir)?;
        if platform.server.public_url.is_none() {
            anyhow::bail!(
                "[tenancy] needs [server] public_url: each tenant's issuer URL is the public URL \
                 with /t/<tenant> after it"
            );
        }
        if self.egress_allow.is_empty() {
            anyhow::bail!(
                "[tenancy] egress_allow is required when tenancy is on: list the hosts and CIDR \
                 ranges tenant URLs may use"
            );
        }
        crate::tenancy::egress::EgressAllow::parse(&self.egress_allow)
            .map_err(|e| anyhow::anyhow!("[tenancy] egress_allow: {e}"))?;
        match (&self.keys_directory, &self.vault) {
            (Some(_), Some(_)) => {
                anyhow::bail!("[tenancy] set one of keys_directory and [tenancy.vault], not both")
            }
            (None, None) => anyhow::bail!(
                "[tenancy] needs keys_directory or [tenancy.vault]: the platform says where each \
                 tenant's signing key is, never the tenant's own file"
            ),
            (Some(keys), None) => {
                let keys = canonical_dir("keys_directory", keys)?;
                if keys.starts_with(&dir) || dir.starts_with(&keys) {
                    anyhow::bail!(
                        "[tenancy] keys_directory must be outside directory, and directory \
                         outside it: a private key must never sit in a directory a tenant writes"
                    );
                }
            }
            (None, Some(v)) => {
                check_key_prefix(&v.key_prefix)?;
                // The platform's own Vault key is never a tenant's: `<key_prefix><tenant>` must
                // not name it for any tenant there is or may be.
                if let Some(rest) = platform
                    .issuer
                    .vault
                    .as_ref()
                    .and_then(|pv| pv.key.strip_prefix(v.key_prefix.as_str()))
                {
                    if rest == attenuo_core::tenant::PLATFORM {
                        anyhow::bail!(
                            "[tenancy.vault] key_prefix `{}` names the platform's own key \
                             ([issuer.vault] key) as the platform chain's key: the platform \
                             chain signs with a key of its own only",
                            v.key_prefix
                        );
                    }
                    if attenuo_core::TenantId::parse(rest).is_ok_and(|t| !t.is_default()) {
                        anyhow::bail!(
                            "[tenancy.vault] key_prefix `{}` names the platform's own key \
                             ([issuer.vault] key) as the key of tenant `{rest}`: a tenant signs \
                             with a key of its own only",
                            v.key_prefix
                        );
                    }
                }
                if let Some(pin) = &v.platform {
                    if pin.expected_kids.is_empty() {
                        anyhow::bail!(
                            "[tenancy.vault.platform] expected_kids must list the kid of every \
                             version that may be trusted"
                        );
                    }
                    if pin.key_version == super::VaultKeyVersion::Number(0) {
                        anyhow::bail!("[tenancy.vault.platform] key_version starts at 1");
                    }
                }
                for (name, pin) in &v.tenants {
                    attenuo_core::TenantId::parse(name).map_err(|e| {
                        anyhow::anyhow!(
                            "[tenancy.vault.tenants] `{name}` is not a tenant name: {e}"
                        )
                    })?;
                    if pin.expected_kids.is_empty() {
                        anyhow::bail!(
                            "[tenancy.vault.tenants.{name}] expected_kids must list the kid of \
                             every version that may be trusted"
                        );
                    }
                    if pin.key_version == super::VaultKeyVersion::Number(0) {
                        anyhow::bail!("[tenancy.vault.tenants.{name}] key_version starts at 1");
                    }
                }
            }
        }
        if let Some(guard) = &self.guard_policies {
            let meta = std::fs::metadata(guard).map_err(|e| {
                anyhow::anyhow!(
                    "[tenancy] guard_policies {} cannot be used: {e}",
                    guard.display()
                )
            })?;
            if !meta.is_file() {
                anyhow::bail!("[tenancy] guard_policies {} is not a file", guard.display());
            }
            let guard = std::fs::canonicalize(guard).map_err(|e| {
                anyhow::anyhow!(
                    "[tenancy] guard_policies {} cannot be used: {e}",
                    guard.display()
                )
            })?;
            if guard.starts_with(&dir) {
                anyhow::bail!(
                    "[tenancy] guard_policies must be outside directory: a tenant must not be \
                     able to write the platform guard"
                );
            }
        }
        self.caps(platform)?;
        Ok(dir)
    }
}

/// `path` canonical, when it is an existing directory.
fn canonical_dir(key: &str, path: &Path) -> anyhow::Result<PathBuf> {
    let canonical = std::fs::canonicalize(path)
        .map_err(|e| anyhow::anyhow!("[tenancy] {key} {} cannot be used: {e}", path.display()))?;
    if !canonical.is_dir() {
        anyhow::bail!("[tenancy] {key} {} is not a directory", path.display());
    }
    Ok(canonical)
}

/// `[tenancy.vault] key_prefix`: 1 to [`MAX_KEY_PREFIX`] of `A-Z`, `a-z`, `0-9`, `-`, `_`.
fn check_key_prefix(prefix: &str) -> anyhow::Result<()> {
    let ok = (1..=MAX_KEY_PREFIX).contains(&prefix.len())
        && prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !ok {
        anyhow::bail!(
            "[tenancy.vault] key_prefix must be 1 to {MAX_KEY_PREFIX} of A-Z, a-z, 0-9, '-' and \
             '_'"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn section(dir: &Path) -> TenancySection {
        TenancySection {
            enabled: true,
            directory: Some(dir.to_path_buf()),
            egress_allow: vec!["10.0.0.0/8".into()],
            vault: Some(TenancyVaultSection {
                key_prefix: "tenant-".into(),
                ..TenancyVaultSection::default()
            }),
            ..TenancySection::default()
        }
    }

    fn platform() -> Config {
        let mut c = Config::default();
        c.server.public_url = Some("https://attenuo.example".into());
        c
    }

    /// `[tenancy] enabled = true` stops a real start; `enabled = false` does not.
    #[test]
    fn enabled_is_refused_at_start() {
        let e = TenancySection {
            enabled: true,
            ..TenancySection::default()
        }
        .refuse_at_start()
        .unwrap_err()
        .to_string();
        assert!(
            e.contains("[tenancy] enabled = true is not accepted yet"),
            "{e}"
        );
        TenancySection::default().refuse_at_start().unwrap();
    }

    #[test]
    fn the_enabled_checks() {
        let tmp = tempfile::tempdir().unwrap();
        let platform = platform();
        let mut s = section(tmp.path());
        assert_eq!(
            s.check_enabled(&platform).unwrap(),
            std::fs::canonicalize(tmp.path()).unwrap()
        );
        // The tenants' issuer URLs need the public URL.
        let e = s.check_enabled(&Config::default()).unwrap_err().to_string();
        assert!(e.contains("needs [server] public_url"), "{e}");
        // egress_allow is required.
        s.egress_allow.clear();
        let e = s.check_enabled(&platform).unwrap_err().to_string();
        assert!(e.contains("egress_allow is required"), "{e}");
        s.egress_allow = vec!["not a host!".into()];
        let e = s.check_enabled(&platform).unwrap_err().to_string();
        assert!(e.contains("[tenancy] egress_allow"), "{e}");
        s.egress_allow = vec!["10.0.0.0/8".into()];
        // A key location is required, and only one.
        s.vault = None;
        let e = s.check_enabled(&platform).unwrap_err().to_string();
        assert!(e.contains("needs keys_directory or [tenancy.vault]"), "{e}");
        let inside = tmp.path().join("keys");
        std::fs::create_dir(&inside).unwrap();
        s.keys_directory = Some(inside);
        let e = s.check_enabled(&platform).unwrap_err().to_string();
        assert!(
            e.contains("keys_directory must be outside directory"),
            "{e}"
        );
        let outside = tempfile::tempdir().unwrap();
        s.keys_directory = Some(outside.path().to_path_buf());
        s.check_enabled(&platform).unwrap();
        s.vault = Some(TenancyVaultSection {
            key_prefix: "x".into(),
            ..TenancyVaultSection::default()
        });
        let e = s.check_enabled(&platform).unwrap_err().to_string();
        assert!(e.contains("not both"), "{e}");
        s.keys_directory = None;
        s.vault = Some(TenancyVaultSection {
            key_prefix: "bad/prefix".into(),
            ..TenancyVaultSection::default()
        });
        let e = s.check_enabled(&platform).unwrap_err().to_string();
        assert!(e.contains("key_prefix"), "{e}");
        // A pin per tenant: a tenant name, with kids.
        let pin = |kids: Vec<String>| TenantVaultKey {
            key_version: crate::config::VaultKeyVersion::Latest,
            expected_kids: kids,
        };
        for (name, kids, want) in [
            ("Acme", vec!["k".to_string()], "not a tenant name"),
            ("acme", Vec::new(), "expected_kids"),
        ] {
            s.vault = Some(TenancyVaultSection {
                key_prefix: "ok_prefix-".into(),
                tenants: [(name.to_string(), pin(kids))].into(),
                platform: None,
            });
            let e = s.check_enabled(&platform).unwrap_err().to_string();
            assert!(e.contains(want), "{name}: {e}");
        }
        s.vault = Some(TenancyVaultSection {
            key_prefix: "ok_prefix-".into(),
            tenants: [("acme".to_string(), pin(vec!["k".into()]))].into(),
            platform: None,
        });
        s.check_enabled(&platform).unwrap();
        // Version 0 is not a Vault key version.
        s.vault = Some(TenancyVaultSection {
            key_prefix: "ok_prefix-".into(),
            tenants: [(
                "acme".to_string(),
                TenantVaultKey {
                    key_version: crate::config::VaultKeyVersion::Number(0),
                    expected_kids: vec!["k".into()],
                },
            )]
            .into(),
            platform: None,
        });
        let e = s.check_enabled(&platform).unwrap_err().to_string();
        assert!(e.contains("key_version starts at 1"), "{e}");
        // A prefix that names the platform's own Vault key as some tenant's is refused; one
        // that names it as no tenant's is not.
        let mut with_vault = platform.clone();
        with_vault.issuer.vault = Some(
            toml::from_str(
                "address = \"https://vault.example:8200\"\nmount = \"transit\"\n\
                 key = \"tenant-acme\"\nkey_version = 1\nexpected_kids = [\"p\"]\n\
                 token_env = \"VAULT_TOKEN\"\n",
            )
            .unwrap(),
        );
        s.vault = Some(TenancyVaultSection {
            key_prefix: "tenant-".into(),
            ..TenancyVaultSection::default()
        });
        let e = s.check_enabled(&with_vault).unwrap_err().to_string();
        assert!(e.contains("names the platform's own key"), "{e}");
        s.vault = Some(TenancyVaultSection {
            key_prefix: "tenants_".into(),
            ..TenancyVaultSection::default()
        });
        s.check_enabled(&with_vault).unwrap();
        s.vault = Some(TenancyVaultSection {
            key_prefix: "ok_prefix-".into(),
            tenants: [("acme".to_string(), pin(vec!["k".into()]))].into(),
            platform: None,
        });
        // The guard must be a file outside the tenants' directory.
        let guard = tmp.path().join("guard.cedar");
        std::fs::write(&guard, "").unwrap();
        s.guard_policies = Some(guard);
        let e = s.check_enabled(&platform).unwrap_err().to_string();
        assert!(
            e.contains("guard_policies must be outside directory"),
            "{e}"
        );
        let guard = outside.path().join("guard.cedar");
        std::fs::write(&guard, "").unwrap();
        s.guard_policies = Some(guard);
        s.check_enabled(&platform).unwrap();
        s.guard_policies = Some(outside.path().join("missing.cedar"));
        assert!(s.check_enabled(&platform).is_err());
        s.guard_policies = None;
        // No directory: refused.
        s.directory = Some(tmp.path().join("missing"));
        assert!(s.check_enabled(&platform).is_err());
        s.directory = None;
        let e = s.check_enabled(&platform).unwrap_err().to_string();
        assert!(e.contains("directory is required"), "{e}");
    }

    #[test]
    fn the_caps_stay_within_the_platform() {
        let mut platform = Config::default();
        let s = TenancySection::default();
        let caps = s.caps(&platform).unwrap();
        // Unset, a share's value is its default's upper bound; the share in force is an even
        // part of the tenants' total (`TenantCaps::in_force`).
        assert_eq!(
            caps.max_in_flight,
            tenants_total(platform.limits.max_in_flight)
        );
        assert_eq!(
            caps.rate_limit_max_keys,
            platform.limits.rate_limit_max_keys
        );
        assert_eq!(caps.audit_queue_max, DEFAULT_TENANT_AUDIT_QUEUE);
        assert_eq!(
            caps.replay_capacity,
            tenants_total(crate::replay::DEFAULT_REPLAY_CAPACITY as u64)
        );
        assert_eq!(caps.explicit, ExplicitShares::default());
        assert_eq!(caps.max_live_leases, None);
        let totals = TenantTotals {
            max_in_flight: 896,
            replay_capacity: 87_500,
            audit_queue_max: 896,
        };
        // One tenant: the whole total (the writer's at most 64); two: half each; three: a
        // third each. So the tenants served can all hold their default shares at once.
        for (n, in_flight, replay, audit) in [
            (1, 896, 87_500, 64),
            (2, 448, 43_750, 64),
            (3, 298, 29_166, 64),
            (20, 44, 4_375, 44),
        ] {
            let f = caps.in_force(&totals, n);
            assert_eq!(
                (f.max_in_flight, f.replay_capacity, f.audit_queue_max),
                (in_flight, replay, audit),
                "{n} tenants"
            );
            assert!(f.max_in_flight * n as u64 <= totals.max_in_flight);
            assert!(f.replay_capacity * n as u64 <= totals.replay_capacity);
            assert!(f.audit_queue_max * n as u64 <= totals.audit_queue_max);
        }
        // A share set by hand is kept as written, however many tenants are served.
        let set = TenancySection {
            max_in_flight: Some(600),
            ..TenancySection::default()
        }
        .caps(&platform)
        .unwrap();
        assert!(set.explicit.max_in_flight && !set.explicit.replay_capacity);
        assert_eq!(set.in_force(&totals, 3).max_in_flight, 600);
        assert_eq!(set.in_force(&totals, 3).replay_capacity, 29_166);
        // A share may be at most what all tenants may use together: the whole less one eighth.
        assert_eq!(tenants_total(1024), 896);
        assert_eq!(tenants_total(8), 7);
        assert_eq!(tenants_total(2), 1);
        let most = TenancySection {
            max_in_flight: Some(tenants_total(platform.limits.max_in_flight)),
            replay_capacity: Some(tenants_total(crate::replay::DEFAULT_REPLAY_CAPACITY as u64)),
            audit_queue_max: Some(tenants_total(platform.audit.append_queue_max)),
            ..TenancySection::default()
        };
        most.caps(&platform).unwrap();
        for (s, key) in [
            (
                TenancySection {
                    max_in_flight: Some(tenants_total(platform.limits.max_in_flight) + 1),
                    ..TenancySection::default()
                },
                "max_in_flight",
            ),
            (
                TenancySection {
                    max_in_flight: Some(platform.limits.max_in_flight),
                    ..TenancySection::default()
                },
                "max_in_flight",
            ),
            (
                TenancySection {
                    replay_capacity: Some(crate::replay::DEFAULT_REPLAY_CAPACITY as u64),
                    ..TenancySection::default()
                },
                "replay_capacity",
            ),
            (
                TenancySection {
                    audit_queue_max: Some(platform.audit.append_queue_max),
                    ..TenancySection::default()
                },
                "audit_queue_max",
            ),
            (
                TenancySection {
                    rate_limit_max_keys: Some(0),
                    ..TenancySection::default()
                },
                "rate_limit_max_keys",
            ),
            (
                TenancySection {
                    replay_capacity: Some(u64::MAX),
                    ..TenancySection::default()
                },
                "replay_capacity",
            ),
            (
                TenancySection {
                    audit_queue_max: Some(platform.audit.append_queue_max + 1),
                    ..TenancySection::default()
                },
                "audit_queue_max",
            ),
            (
                TenancySection {
                    max_live_leases: Some(0),
                    ..TenancySection::default()
                },
                "max_live_leases",
            ),
            (
                TenancySection {
                    max_policy_bytes: MAX_POLICY_BYTES + 1,
                    ..TenancySection::default()
                },
                "max_policy_bytes",
            ),
        ] {
            let e = s.caps(&platform).unwrap_err().to_string();
            assert!(e.contains(key), "{key}: {e}");
        }
        // With the global in-flight cap off, a tenant still gets a bound.
        platform.limits.max_in_flight = 0;
        let caps = TenancySection::default().caps(&platform).unwrap();
        assert_eq!(
            caps.max_in_flight,
            tenants_total(super::super::MAX_LIMITS_COUNT)
        );
        // A global cap of one cannot be shared.
        platform.limits.max_in_flight = 1;
        let e = TenancySection::default()
            .caps(&platform)
            .unwrap_err()
            .to_string();
        assert!(e.contains("too small to share"), "{e}");
    }
}

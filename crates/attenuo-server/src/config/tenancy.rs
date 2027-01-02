//! `[tenancy]`: many tenants in one deployment (ADR-0039, PR 6 of the multi-tenancy plan).
//!
//! With `enabled = true` a server serves the tenants of `directory`, on a store that `attenuo
//! store enable-tenancy` turned tenancy on for: a start refuses any other store, and a server
//! without the section refuses that one (`crate::tenancy::platform`). With `enabled = false`,
//! or no section at all, nothing changes.
//!
//! Which keys do what:
//!
//! - `directory`: one subdirectory per tenant, each with a `tenant.toml` (`crate::tenancy`).
//!   Read by the tenant registry.
//! - `egress_allow`: the hosts and CIDR ranges a tenant's URLs may use, checked at load and
//!   again at connect (`crate::tenancy::egress`). Required when tenancy is on.
//! - `own_addresses`: addresses and ranges that reach this server or its cluster, which no
//!   tenant URL may reach at any port (`crate::tenancy::egress::OwnListeners`).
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
//!   `max_sessions` is each tenant's share of `[proxy] max_sessions`, the MCP session
//!   bindings of its proxy (`crate::session_shares`), and `max_streams` its share of `[proxy]
//!   max_streams`, the streams open there (`crate::answer_rooms`).
//! - `[tenancy.overrides.<tenant>]`: the same caps for one tenant, set by the platform and
//!   never by the tenant's own files. An override may lower or raise what `[tenancy]` sets,
//!   within the same platform bounds ([`TenancySection::caps_of`]).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Default `[tenancy] max_policy_bytes`: 1 MiB.
pub const DEFAULT_MAX_POLICY_BYTES: u64 = 1024 * 1024;

/// Largest `[tenancy] max_policy_bytes`: 64 MiB.
pub const MAX_POLICY_BYTES: u64 = 64 * 1024 * 1024;

/// Default `[tenancy] max_policy_checks`: 5,000,000, about 10 to 20 seconds of one
/// processor.
pub const DEFAULT_MAX_POLICY_CHECKS: u64 = 5_000_000;

/// Largest `[tenancy] max_policy_checks`.
pub const MAX_POLICY_CHECKS: u64 = 100_000_000;

/// Longest `[tenancy.vault] key_prefix`, so that the prefix and the longest tenant name stay
/// a short Vault key name.
pub const MAX_KEY_PREFIX: usize = 64;

/// `[tenancy]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenancySection {
    /// Turn tenancy on. Default `false`. `true` needs a store that `attenuo store
    /// enable-tenancy` turned tenancy on for, and such a store needs `true`.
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
    /// Start on a system that lets an account give another account's file a second name (Linux
    /// with `fs.protected_hardlinks` not at 1, or not readable). Default `false`: that refuses
    /// the start and a tenants reload (`crate::tenancy::hardlinks`). `true` says that the
    /// host has it at 1, checked as root, or that nobody but the platform can write in the
    /// tenants' directories.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_unprotected_hardlinks: bool,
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
    /// IP addresses and CIDR ranges that reach this server or its cluster other than through
    /// the addresses of this host's interfaces: a load balancer's address, a NAT or hairpin
    /// address, a Kubernetes Service address, the other nodes of a cluster. No tenant URL may
    /// reach one, at any port, whatever `egress_allow` says. Default: none.
    #[serde(default)]
    pub own_addresses: Vec<String>,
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
    /// The most checks the policies of one tenant, and the guard, may take against the tenant's
    /// schema: it bounds the time and the memory that checking them takes. Default 5,000,000,
    /// at most 100,000,000.
    #[serde(default = "default_max_policy_checks")]
    pub max_policy_checks: u64,
    /// MCP session bindings one tenant's proxy may hold at once, a share of `[proxy]
    /// max_sessions`. Default: an even part of what all tenants may use together
    /// ([`tenants_total`] of `[proxy] max_sessions`); at most that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sessions: Option<u64>,
    /// Streams of one tenant's proxy open at once, the calls in progress counted too, a share of
    /// `[proxy] max_streams`. Default: an even part of what all tenants may use together
    /// ([`tenants_total`] of `[proxy] max_streams`), at most [`DEFAULT_TENANT_STREAMS`]; at most
    /// what all tenants may use together.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_streams: Option<u64>,
    /// `[tenancy.overrides.<tenant>]`: caps for one tenant, in place of the ones above. Set by
    /// the platform only: a tenant's own file cannot hold them. Each names a tenant whose
    /// directory is in `directory`, never `default`.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub overrides: std::collections::BTreeMap<String, TenantOverride>,
    /// Retired tenant names to serve again, each with the confirmation the refusal of its
    /// directory printed (`crate::tenancy::names`). A name is served again only to bring the
    /// same tenant back, never to give it to another party: a new party gets a new name. An
    /// entry is taken only while its `confirm` is the digest of what the name would take over
    /// now, and only when the tenant's keys verify the newest signed checkpoint (or anchor) of
    /// the name's old chain. Remove the entry once the name is served again: a start warns
    /// about an entry whose name is not retired.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reuse_names: Vec<ReuseName>,
    /// `[tenancy.imports.<tenant>]`: for each tenant brought in by `attenuo tenant import`, the
    /// digest of the import marker the command printed. The store alone cannot say which marker
    /// is the one the import wrote, so a tenant whose marker is not pinned here, or is not the
    /// one pinned, is held with no keys (`crate::tenancy::imports`). Never read from a tenant's
    /// own files.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub imports: std::collections::BTreeMap<String, PinnedImport>,
    /// Keys that signed a tenant's audit chain and must not be trusted any more, by `kid`: what
    /// `[issuer] dropped_audit_kids` is for the default tenant's. Read at start, on SQLite. A
    /// tenant whose keys hold one of them is held with no keys.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dropped_audit_kids: Vec<String>,
}

/// `[tenancy.imports.<tenant>]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedImport {
    /// The SHA-256 of the tenant's import marker: `sha256:` and 64 lower-case hex digits, as
    /// the import printed it.
    pub marker: String,
}

/// One entry of `[tenancy] reuse_names`: `{name = "...", confirm = "<digest>"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReuseName {
    /// The retired tenant name.
    pub name: String,
    /// The digest, 64 lower-case hex characters, that the refusal of the name's directory
    /// printed (in the server log and in the tenant's `last_error`).
    pub confirm: String,
}

/// `[tenancy.overrides.<tenant>]`: the caps the platform sets for one tenant, each in place of
/// the `[tenancy]` key of the same name (ADR-0039 section 8: "the platform may lower or raise
/// them per tenant"). A key left out keeps the `[tenancy]` value. Each is checked against the
/// same platform bound as the `[tenancy]` key, and the shares the overrides set for one pool
/// must fit together in what all tenants may use of it. The tenant's own `[limits]` may still
/// lower each.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantOverride {
    /// Requests in flight.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_in_flight: Option<u64>,
    /// Callers per rate-limit table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit_max_keys: Option<u64>,
    /// Replay markers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replay_capacity: Option<u64>,
    /// Audit records waiting for the writer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_queue_max: Option<u64>,
    /// Live leases.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_live_leases: Option<u64>,
    /// Pending approvals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_pending_approvals: Option<u64>,
    /// Bytes of the policy file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_policy_bytes: Option<u64>,
    /// Checks the policies may take against the tenant's schema.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_policy_checks: Option<u64>,
    /// MCP session bindings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_sessions: Option<u64>,
    /// Streams open at once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_streams: Option<u64>,
}

/// Refuse the value `v` of `key` when it is not between 1 and `max`.
fn policy_bound(key: &str, v: u64, max: u64) -> anyhow::Result<()> {
    if !(1..=max).contains(&v) {
        anyhow::bail!("{key} must be between 1 and {max}, not {v}");
    }
    Ok(())
}

fn default_max_policy_bytes() -> u64 {
    DEFAULT_MAX_POLICY_BYTES
}

fn default_max_policy_checks() -> u64 {
    DEFAULT_MAX_POLICY_CHECKS
}

impl Default for TenancySection {
    fn default() -> Self {
        Self {
            enabled: false,
            directory: None,
            guard_policies: None,
            guard_allow_empty: false,
            allow_unprotected_hardlinks: false,
            keys_directory: None,
            vault: None,
            egress_allow: Vec::new(),
            own_addresses: Vec::new(),
            max_in_flight: None,
            rate_limit_max_keys: None,
            replay_capacity: None,
            audit_queue_max: None,
            max_live_leases: None,
            max_pending_approvals: None,
            max_policy_bytes: DEFAULT_MAX_POLICY_BYTES,
            max_policy_checks: DEFAULT_MAX_POLICY_CHECKS,
            max_sessions: None,
            max_streams: None,
            overrides: std::collections::BTreeMap::new(),
            reuse_names: Vec::new(),
            imports: std::collections::BTreeMap::new(),
            dropped_audit_kids: Vec::new(),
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

/// The default `max_streams` at most, so that what one tenant's streams hold in memory stays the
/// same however few tenants there are.
pub const DEFAULT_TENANT_STREAMS: u64 = 512;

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
    /// Checks the policies may take against the tenant's schema.
    pub max_policy_checks: u64,
    /// MCP session bindings of the tenant's proxy.
    pub max_sessions: u64,
    /// Streams of the tenant's proxy open at once.
    pub max_streams: u64,
    /// Which of the five shares the platform set by hand (in `[tenancy]` for every tenant, or
    /// in the tenant's `[tenancy.overrides.<tenant>]`). A share not set is a default: its
    /// value above is only its upper bound, and the server gives the tenant an even part of
    /// the tenants' total ([`TenantCaps::in_force`]). A tenant's own `[limits]` never sets a
    /// share: its value only lowers the upper bound. Not part of any digest: the values above
    /// are.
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
    /// `max_sessions`.
    pub max_sessions: bool,
    /// `max_streams`.
    pub max_streams: bool,
}

/// The tenants' totals of the five shared pools: what all tenants other than the default may
/// use together of each ([`tenants_total`] of each whole).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TenantTotals {
    /// Of the in-flight cap.
    pub max_in_flight: u64,
    /// Of the replay capacity.
    pub replay_capacity: u64,
    /// Of the audit writer's queue.
    pub audit_queue_max: u64,
    /// Of the proxy's session bindings.
    pub max_sessions: u64,
    /// Of the proxy's open streams.
    pub max_streams: u64,
}

impl TenantTotals {
    /// The totals of the platform `platform`: [`tenants_total`] of each whole the tenants
    /// draw from (`[limits] max_in_flight`, the replay capacity, `[audit] append_queue_max`,
    /// `[proxy] max_sessions`, `[proxy] max_streams`).
    pub fn of(platform: &super::Config) -> Self {
        let b = Bounds::of(platform);
        Self {
            max_in_flight: tenants_total(b.in_flight_whole),
            replay_capacity: tenants_total(b.replay_whole),
            audit_queue_max: tenants_total(b.queue_whole),
            max_sessions: tenants_total(b.sessions_whole),
            max_streams: tenants_total(b.streams_whole),
        }
    }

    fn get(&self, i: usize) -> u64 {
        [
            self.max_in_flight,
            self.replay_capacity,
            self.audit_queue_max,
            self.max_sessions,
            self.max_streams,
        ][i]
    }
}

/// A pool whose shares set by hand leave a tenant with a default share no place of its own
/// ([`default_shares_fit`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unfit {
    /// The key of the pool, as `[tenancy]` and `[tenancy.overrides.<tenant>]` name it.
    pub key: &'static str,
    /// The shares set by hand, added up.
    pub set: u64,
    /// The tenants counted with a default share of the pool.
    pub defaults: usize,
    /// The tenants' total of the pool.
    pub total: u64,
}

impl std::fmt::Display for Unfit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "[tenancy.overrides] {key}: the overrides add up to {set} of the tenants' total of \
             {total}, which leaves {left} for the {defaults} tenant(s) with a default share of \
             {key}; each needs at least 1",
            key = self.key,
            set = self.set,
            total = self.total,
            left = self.total.saturating_sub(self.set),
            defaults = self.defaults,
        )
    }
}

/// Whether the default shares of the tenants counted (`served`: the server counts every tenant
/// directory at the caps the platform gives it) all fit: for each pool where a tenant counted
/// has a default share, the shares set by hand and one
/// place for each default share add up to at most the tenants' total of the pool. Then each
/// default share is at least 1 and all of them fit in what the shares set by hand leave
/// ([`TenantCaps::in_force_among`]), so default shares never make the shares add up to more
/// than the total. A pool where every share is set by hand (by `[tenancy]` for every tenant)
/// is not checked here: such shares may add up to more, which the server reports
/// (`tenant_shares_oversubscribed`).
///
/// # Errors
///
/// The first pool that does not fit, in the order of [`TenantTotals`]'s fields.
pub fn default_shares_fit(totals: &TenantTotals, served: &[TenantCaps]) -> Result<(), Unfit> {
    const KEYS: [&str; 5] = [
        "max_in_flight",
        "replay_capacity",
        "audit_queue_max",
        "max_sessions",
        "max_streams",
    ];
    for (i, key) in KEYS.into_iter().enumerate() {
        let (mut set, mut defaults) = (0u64, 0usize);
        for c in served {
            let (explicit, value) = c.share(i);
            if explicit {
                set = set.saturating_add(value);
            } else {
                defaults += 1;
            }
        }
        let total = totals.get(i);
        let need = set.saturating_add(u64::try_from(defaults).unwrap_or(u64::MAX));
        if defaults > 0 && need > total {
            return Err(Unfit {
                key,
                set,
                defaults,
                total,
            });
        }
    }
    Ok(())
}

/// How many of the tenants served have each share left to its default, and what the shares
/// set by hand leave of each total ([`TenantCaps::in_force_among`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DefaultSplit {
    /// The tenants served.
    pub served: usize,
    /// What the shares set by hand leave of each total (0 when they use it all).
    pub left: TenantTotals,
    /// The tenants whose share of each pool is a default one, in the order of
    /// [`TenantTotals`]'s fields.
    pub defaults: [usize; 5],
}

impl DefaultSplit {
    /// The split of `totals` among `served`, the caps of the tenants served.
    pub fn of(totals: &TenantTotals, served: &[TenantCaps]) -> Self {
        let mut left = *totals;
        let mut defaults = [0usize; 5];
        for c in served {
            let pools = [
                (
                    c.explicit.max_in_flight,
                    c.max_in_flight,
                    &mut left.max_in_flight,
                ),
                (
                    c.explicit.replay_capacity,
                    c.replay_capacity,
                    &mut left.replay_capacity,
                ),
                (
                    c.explicit.audit_queue_max,
                    c.audit_queue_max,
                    &mut left.audit_queue_max,
                ),
                (
                    c.explicit.max_sessions,
                    c.max_sessions,
                    &mut left.max_sessions,
                ),
                (c.explicit.max_streams, c.max_streams, &mut left.max_streams),
            ];
            for (i, (explicit, value, l)) in pools.into_iter().enumerate() {
                if explicit {
                    *l = l.saturating_sub(value);
                } else {
                    defaults[i] += 1;
                }
            }
        }
        Self {
            served: served.len(),
            left,
            defaults,
        }
    }

    /// The same split with one more tenant served whose shares are all defaults: what a tenant
    /// served before its own share is set gets.
    pub fn with_one_more(&self) -> Self {
        let mut next = *self;
        next.served += 1;
        for d in &mut next.defaults {
            *d += 1;
        }
        next
    }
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
    /// Whether the share of the pool `i` (in the order of [`TenantTotals`]'s fields) was set
    /// by hand, and its value.
    fn share(&self, i: usize) -> (bool, u64) {
        [
            (self.explicit.max_in_flight, self.max_in_flight),
            (self.explicit.replay_capacity, self.replay_capacity),
            (self.explicit.audit_queue_max, self.audit_queue_max),
            (self.explicit.max_sessions, self.max_sessions),
            (self.explicit.max_streams, self.max_streams),
        ][i]
    }

    /// The caps in force for one of `served` tenants: a share that was set is kept as written;
    /// a default one is an even part of the tenants' total, `total / served` (at least 1),
    /// never above its upper bound. So with default shares the tenants served can all hold
    /// their shares at once; a share set by hand can make the shares add up to more.
    pub fn in_force(&self, totals: &TenantTotals, served: usize) -> Self {
        let split = DefaultSplit {
            served,
            left: *totals,
            defaults: [served; 5],
        };
        self.in_force_among(totals, &split)
    }

    /// The caps in force for one of the tenants `split` counts: a share that was set is kept
    /// as written; a default one is the smaller of an even part of the tenants' total
    /// (`total / served`) and an even part of what the shares set by hand leave of it
    /// (`left / defaults`), at least 1 and never above its upper bound. So the default shares
    /// fit in what the shares set by hand leave, and are never larger than with no share set
    /// by hand.
    pub fn in_force_among(&self, totals: &TenantTotals, split: &DefaultSplit) -> Self {
        let part = |i: usize, explicit: bool, value: u64, total: u64, left: u64| {
            if explicit {
                return value;
            }
            let even = share_part(false, value, total, split.served);
            even.min(share_part(false, value, left, split.defaults[i]))
        };
        Self {
            max_in_flight: part(
                0,
                self.explicit.max_in_flight,
                self.max_in_flight,
                totals.max_in_flight,
                split.left.max_in_flight,
            ),
            replay_capacity: part(
                1,
                self.explicit.replay_capacity,
                self.replay_capacity,
                totals.replay_capacity,
                split.left.replay_capacity,
            ),
            audit_queue_max: part(
                2,
                self.explicit.audit_queue_max,
                self.audit_queue_max,
                totals.audit_queue_max,
                split.left.audit_queue_max,
            ),
            max_sessions: part(
                3,
                self.explicit.max_sessions,
                self.max_sessions,
                totals.max_sessions,
                split.left.max_sessions,
            ),
            max_streams: part(
                4,
                self.explicit.max_streams,
                self.max_streams,
                totals.max_streams,
                split.left.max_streams,
            ),
            ..*self
        }
    }
}

/// The platform's bounds of each cap of one tenant: the most a tenant may have of each
/// whole, and the wholes they come from.
struct Bounds {
    in_flight_whole: u64,
    keys: u64,
    replay_whole: u64,
    queue_whole: u64,
    sessions_whole: u64,
    streams_whole: u64,
}

impl Bounds {
    fn of(platform: &super::Config) -> Self {
        // `[limits] max_in_flight = 0` turns the global cap off; a tenant then gets no bound
        // from it.
        let in_flight_whole = if platform.limits.max_in_flight == 0 {
            super::MAX_LIMITS_COUNT
        } else {
            platform.limits.max_in_flight
        };
        Self {
            in_flight_whole,
            keys: platform.limits.rate_limit_max_keys,
            replay_whole: crate::replay::DEFAULT_REPLAY_CAPACITY as u64,
            queue_whole: platform.audit.append_queue_max,
            sessions_whole: u64::try_from(platform.proxy.max_sessions).unwrap_or(u64::MAX),
            streams_whole: u64::try_from(platform.proxy.max_streams).unwrap_or(u64::MAX),
        }
    }
}

/// The share pools, in the order of [`TenantTotals`]'s fields: the key, the whole and what
/// the whole is called in a message.
fn pools(b: &Bounds) -> [(&'static str, u64, &'static str); 5] {
    [
        ("max_in_flight", b.in_flight_whole, "[limits] max_in_flight"),
        (
            "replay_capacity",
            b.replay_whole,
            "the server's replay capacity",
        ),
        ("audit_queue_max", b.queue_whole, "[audit] append_queue_max"),
        ("max_sessions", b.sessions_whole, "[proxy] max_sessions"),
        ("max_streams", b.streams_whole, "[proxy] max_streams"),
    ]
}

/// `value` as a cap named `key` (in `section`): at least 1 and at most `max`.
fn bounded(section: &str, key: &str, v: u64, max: u64, of: &str) -> anyhow::Result<u64> {
    if v == 0 {
        anyhow::bail!("{section} {key} must be at least 1");
    }
    if v > max {
        anyhow::bail!(
            "{section} {key} = {v} is above {max}, the most a tenant may have of {of}: all \
             tenants together keep one eighth of the platform's whole for the default tenant \
             and the platform's own routes"
        );
    }
    Ok(v)
}

/// The most one tenant may have of a `whole` every tenant draws from (`key` in `section`).
fn share_bound(section: &str, key: &str, whole: u64, of: &str) -> anyhow::Result<u64> {
    if whole < 2 {
        anyhow::bail!(
            "{section} {key}: {of} is {whole}, too small to share between tenants; set it to at \
             least 2"
        );
    }
    Ok(tenants_total(whole))
}

impl TenancySection {
    /// The caps every tenant gets, from this section and the platform's own limits.
    ///
    /// # Errors
    ///
    /// When a cap is 0 or above the platform limit it is bounded by; the message names the key
    /// and the bound.
    pub fn caps(&self, platform: &super::Config) -> anyhow::Result<TenantCaps> {
        const S: &str = "[tenancy]";
        let b = Bounds::of(platform);
        // A share of something every tenant draws from: at most what all tenants may use
        // together, which keeps a reserve for the default tenant and the platform's own
        // routes (ADR-0039 section 8). Unset, the value is the default's upper bound; the
        // share in force is then an even part of the total (`TenantCaps::in_force`).
        let share = |key: &str, value: Option<u64>, whole: u64, default: u64, of: &str| {
            let most = share_bound(S, key, whole, of)?;
            bounded(S, key, value.unwrap_or(default.min(most)), most, of)
        };
        let caps = TenantCaps {
            max_in_flight: share(
                "max_in_flight",
                self.max_in_flight,
                b.in_flight_whole,
                tenants_total(b.in_flight_whole),
                "[limits] max_in_flight",
            )?,
            // Each tenant has rate tables of its own, so its share is a size, not a part.
            rate_limit_max_keys: bounded(
                S,
                "rate_limit_max_keys",
                self.rate_limit_max_keys.unwrap_or(b.keys),
                b.keys,
                "[limits] rate_limit_max_keys",
            )?,
            replay_capacity: share(
                "replay_capacity",
                self.replay_capacity,
                b.replay_whole,
                tenants_total(b.replay_whole),
                "the server's replay capacity",
            )?,
            audit_queue_max: share(
                "audit_queue_max",
                self.audit_queue_max,
                b.queue_whole,
                DEFAULT_TENANT_AUDIT_QUEUE,
                "[audit] append_queue_max",
            )?,
            max_live_leases: self.max_live_leases,
            max_pending_approvals: self.max_pending_approvals,
            max_policy_bytes: self.max_policy_bytes,
            max_policy_checks: self.max_policy_checks,
            max_sessions: share(
                "max_sessions",
                self.max_sessions,
                b.sessions_whole,
                tenants_total(b.sessions_whole),
                "[proxy] max_sessions",
            )?,
            max_streams: share(
                "max_streams",
                self.max_streams,
                b.streams_whole,
                DEFAULT_TENANT_STREAMS,
                "[proxy] max_streams",
            )?,
            explicit: ExplicitShares {
                max_in_flight: self.max_in_flight.is_some(),
                replay_capacity: self.replay_capacity.is_some(),
                audit_queue_max: self.audit_queue_max.is_some(),
                max_sessions: self.max_sessions.is_some(),
                max_streams: self.max_streams.is_some(),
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
        policy_bound(
            "[tenancy] max_policy_bytes",
            caps.max_policy_bytes,
            MAX_POLICY_BYTES,
        )?;
        policy_bound(
            "[tenancy] max_policy_checks",
            caps.max_policy_checks,
            MAX_POLICY_CHECKS,
        )?;
        Ok(caps)
    }

    /// The caps of the tenant `name` before its own `[limits]`: those of [`caps`](Self::caps)
    /// with its `[tenancy.overrides.<name>]` in place, each override a share set by hand.
    ///
    /// # Errors
    ///
    /// As [`caps`](Self::caps), and when an override is 0 or above the platform bound of its
    /// key; the message names the tenant and the key.
    pub fn caps_of(&self, platform: &super::Config, name: &str) -> anyhow::Result<TenantCaps> {
        let mut caps = self.caps(platform)?;
        let Some(o) = self.overrides.get(name) else {
            return Ok(caps);
        };
        let section = format!("[tenancy.overrides.{name}]");
        let s = section.as_str();
        let b = Bounds::of(platform);
        let [in_flight, replay, queue, sessions, streams] = pools(&b);
        let share = |v: Option<u64>, (key, whole, of): (&str, u64, &str)| -> anyhow::Result<_> {
            v.map(|v| bounded(s, key, v, share_bound(s, key, whole, of)?, of))
                .transpose()
        };
        if let Some(v) = share(o.max_in_flight, in_flight)? {
            caps.max_in_flight = v;
            caps.explicit.max_in_flight = true;
        }
        if let Some(v) = share(o.replay_capacity, replay)? {
            caps.replay_capacity = v;
            caps.explicit.replay_capacity = true;
        }
        if let Some(v) = share(o.audit_queue_max, queue)? {
            caps.audit_queue_max = v;
            caps.explicit.audit_queue_max = true;
        }
        if let Some(v) = share(o.max_sessions, sessions)? {
            caps.max_sessions = v;
            caps.explicit.max_sessions = true;
        }
        if let Some(v) = share(o.max_streams, streams)? {
            caps.max_streams = v;
            caps.explicit.max_streams = true;
        }
        if let Some(v) = o.rate_limit_max_keys {
            caps.rate_limit_max_keys = bounded(
                s,
                "rate_limit_max_keys",
                v,
                b.keys,
                "[limits] rate_limit_max_keys",
            )?;
        }
        for (key, v, cap) in [
            (
                "max_live_leases",
                o.max_live_leases,
                &mut caps.max_live_leases,
            ),
            (
                "max_pending_approvals",
                o.max_pending_approvals,
                &mut caps.max_pending_approvals,
            ),
        ] {
            match v {
                Some(0) => anyhow::bail!("{s} {key} must be at least 1"),
                Some(v) => *cap = Some(v),
                None => {}
            }
        }
        if let Some(v) = o.max_policy_bytes {
            policy_bound(&format!("{s} max_policy_bytes"), v, MAX_POLICY_BYTES)?;
            caps.max_policy_bytes = v;
        }
        if let Some(v) = o.max_policy_checks {
            policy_bound(&format!("{s} max_policy_checks"), v, MAX_POLICY_CHECKS)?;
            caps.max_policy_checks = v;
        }
        Ok(caps)
    }

    /// The caps of every tenant `[tenancy.overrides]` names ([`caps_of`](Self::caps_of)), by
    /// name, checked: each name a tenant name other than `default`, each override within its
    /// bound, and the shares the overrides set for one pool together within what all tenants
    /// may use of it, so the tenants with an override can all hold their shares at once.
    ///
    /// # Errors
    ///
    /// The first rule broken; the message names the tenant or the key.
    pub fn override_caps(
        &self,
        platform: &super::Config,
    ) -> anyhow::Result<std::collections::BTreeMap<String, TenantCaps>> {
        let mut out = std::collections::BTreeMap::new();
        for name in self.overrides.keys() {
            // `default` and `platform` are reserved and refused here: the default tenant has
            // no share to override (its limits are `[limits]` and `[proxy]`).
            attenuo_core::TenantId::parse(name).map_err(|e| {
                anyhow::anyhow!("[tenancy.overrides] `{name}` is not a tenant name: {e}")
            })?;
            out.insert(name.clone(), self.caps_of(platform, name)?);
        }
        let b = Bounds::of(platform);
        for (i, (key, whole, of)) in pools(&b).into_iter().enumerate() {
            let set = |o: &TenantOverride| -> Option<u64> {
                [
                    o.max_in_flight,
                    o.replay_capacity,
                    o.audit_queue_max,
                    o.max_sessions,
                    o.max_streams,
                ][i]
            };
            let sum = self
                .overrides
                .values()
                .filter_map(set)
                .fold(0u64, u64::saturating_add);
            let most = tenants_total(whole);
            if sum > most {
                anyhow::bail!(
                    "[tenancy.overrides] {key}: the overrides add up to {sum}, above {most}, what \
                     all tenants may use together of {of}; lower them so that each tenant can \
                     hold its share at the same time"
                );
            }
        }
        Ok(out)
    }

    /// The checks of a section with tenancy on, made by a start before it opens the store:
    /// `directory` an existing directory; on Linux the kernel's setting on hard links on, or
    /// allowed not to be (`crate::tenancy::hardlinks`); `[issuer] issuer` not under the tenants'
    /// issuer URLs (`check_platform_issuer`); `egress_allow` set and valid; exactly one of
    /// `keys_directory` and `[tenancy.vault]`; `keys_directory` and `guard_policies` outside
    /// `directory`; the caps within the platform's limits. Returns the canonical `directory`.
    ///
    /// # Errors
    ///
    /// The first rule broken; the message names the key.
    pub fn check_enabled(&self, platform: &super::Config) -> anyhow::Result<PathBuf> {
        // A tenant's files are reached through open directories (`crate::tenancy::beneath`).
        if cfg!(not(unix)) {
            anyhow::bail!(
                "[tenancy] enabled = true needs a Unix system (Linux or macOS): elsewhere the \
                 server cannot hold a tenant's files to the tenant's own directory"
            );
        }
        let dir = self
            .directory
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("[tenancy] directory is required when tenancy is on"))?;
        let dir = canonical_dir("directory", dir)?;
        crate::tenancy::hardlinks::check(self.allow_unprotected_hardlinks)
            .map_err(|why| anyhow::anyhow!("[tenancy] enabled = true: {why}"))?;
        if platform.server.public_url.is_none() {
            anyhow::bail!(
                "[tenancy] needs [server] public_url: each tenant's issuer URL is the public URL \
                 with /t/<tenant> after it"
            );
        }
        check_platform_issuer(platform)?;
        check_idp_skews(&platform.idps)?;
        let least = attenuo_audit::chain_share::smallest_pool(true);
        if platform.store.is_postgres() && platform.store.pool_size < least {
            anyhow::bail!(
                "[store] pool_size must be at least {least} when tenancy is on, not {}: one \
                 connection is kept for the platform's own work on the tenants' chains",
                platform.store.pool_size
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
        crate::tenancy::egress::OwnListeners::default()
            .with_addresses(&self.own_addresses)
            .map_err(|e| anyhow::anyhow!("[tenancy] own_addresses: {e}"))?;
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
        self.override_caps(platform)?;
        for name in self.overrides.keys() {
            if !dir.join(name).is_dir() {
                anyhow::bail!(
                    "[tenancy.overrides.{name}] names no tenant: there is no directory `{name}` \
                     in [tenancy] directory"
                );
            }
        }
        self.check_reuse_names()?;
        self.import_pins()?;
        crate::external_signer::check_kids(
            crate::key_change::TENANTS_DROPPED,
            &self.dropped_audit_kids,
            crate::external_signer::MAX_KIDS_OF_TENANTS,
        )?;
        Ok(dir)
    }

    /// The import markers `[tenancy.imports]` pins: each key a tenant name (not `default` or
    /// `platform`), each `marker` a digest.
    ///
    /// # Errors
    ///
    /// The first entry refused; the message names it.
    pub fn import_pins(&self) -> anyhow::Result<attenuo_audit::tenant_import::ImportPins> {
        let mut pins = attenuo_audit::tenant_import::ImportPins::default();
        for (name, import) in &self.imports {
            let tenant = attenuo_core::TenantId::parse(name)
                .map_err(|e| anyhow::anyhow!("[tenancy.imports.{name:?}] names no tenant: {e}"))?;
            pins.pin(tenant, &import.marker).map_err(|why| {
                anyhow::anyhow!(
                    "[tenancy.imports.{name}] marker: {why}; copy it from the output of \
                     `attenuo tenant import`"
                )
            })?;
        }
        Ok(pins)
    }

    /// `[tenancy] reuse_names`: each `name` a tenant name (not `default` or `platform`), at
    /// most once, and each `confirm` 64 lower-case hex characters.
    ///
    /// # Errors
    ///
    /// The first entry refused; the message names it.
    pub fn check_reuse_names(&self) -> anyhow::Result<()> {
        let mut seen = std::collections::BTreeSet::new();
        for entry in &self.reuse_names {
            // `default` and `platform` are reserved: no tenant name.
            attenuo_core::TenantId::parse(&entry.name).map_err(|e| {
                anyhow::anyhow!(
                    "[tenancy] reuse_names: {:?} is not a tenant name: {e}",
                    entry.name
                )
            })?;
            if !seen.insert(entry.name.as_str()) {
                anyhow::bail!("[tenancy] reuse_names: {:?} is listed twice", entry.name);
            }
            let hex = entry.confirm.len() == 64
                && entry
                    .confirm
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
            if !hex {
                anyhow::bail!(
                    "[tenancy] reuse_names: the confirm of {:?} is not 64 lower-case hex \
                     characters: copy it from the refusal of the name's directory",
                    entry.name
                );
            }
        }
        Ok(())
    }
}

/// `[issuer] issuer`, the default tenant's issuer URL, is not `<public_url>/t` and does not lie
/// under it, where the tenants' are. Otherwise a client assertion or an ID-JAG made for a
/// tenant could be valid at the default tenant too: `[issuer] issuer` is the one `aud` that the
/// default tenant takes for them. The whole prefix is refused, not only the names of the
/// tenants served now, since a tenants reload can add any. Both are compared as the URL parser
/// writes them, so that the case of the host, a default port or a `..` makes no difference.
///
/// # Errors
///
/// When it is or does.
fn check_platform_issuer(platform: &super::Config) -> anyhow::Result<()> {
    use crate::clientauth::normalised_url;
    let Some(public) = platform.server.public_url.as_deref() else {
        return Ok(());
    };
    let prefix = normalised_url(&format!("{}/t", public.trim_end_matches('/')));
    let issuer = &platform.issuer.issuer;
    let under = normalised_url(issuer)
        .strip_prefix(&prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
    if under {
        anyhow::bail!(
            "[issuer] issuer {issuer:?} is under [server] public_url with /t after it, where the \
             tenants' issuer URLs are when tenancy is on; set [issuer] issuer to another URL, \
             such as [server] public_url itself"
        );
    }
    Ok(())
}

/// No entry of `idps` has a `clock_skew_seconds` over [`crate::replay::MAX_SKEW_SECONDS`]. With
/// tenancy on, for the platform's entries and those of each tenant: two tenants may accept one
/// ID token, and the marker with which it is used once is kept for this skew, whichever took it.
///
/// # Errors
///
/// When one has; the message names it.
pub(crate) fn check_idp_skews(idps: &[super::IdpConfig]) -> anyhow::Result<()> {
    let most = crate::replay::MAX_SKEW_SECONDS;
    match idps.iter().find(|i| i.clock_skew_seconds > most) {
        None => Ok(()),
        Some(idp) => anyhow::bail!(
            "[[idps]] `{}`: clock_skew_seconds must be at most {most} when tenancy is on, not {}",
            crate::idp::jwks::url_for_log(&idp.issuer),
            idp.clock_skew_seconds
        ),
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
    use crate::tenancy::hardlinks;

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
        c.admin.serve_on_main_listener = true;
        // Reachable from another host by its `public_url`, so the start wants a strong token
        // and `serve_on_main_listener`.
        c.admin.token = Some("0123456789abcdef0123456789abcdef".into());
        c
    }

    #[test]
    fn a_long_clock_skew_of_an_idp_is_refused_with_tenancy_on() {
        let tmp = tempfile::tempdir().unwrap();
        let s = section(tmp.path());
        let check = |skews: [u64; 2]| {
            let mut c = platform();
            c.idps = (skews.iter().enumerate())
                .map(|(i, skew)| {
                    let entry = format!(
                        "issuer = \"https://idp{i}.example\"\nclock_skew_seconds = {skew}\n"
                    );
                    toml::from_str(&entry).unwrap()
                })
                .collect();
            s.check_enabled(&c).map(drop).map_err(|e| e.to_string())
        };
        assert_eq!(check([600, 0]), Ok(()));
        for skew in [601, u64::try_from(i64::MAX).unwrap()] {
            let e = check([60, skew]).unwrap_err();
            let says = format!(
                "[[idps]] `https://idp1.example`: clock_skew_seconds must be at most 600 when \
                 tenancy is on, not {skew}"
            );
            assert_eq!(e, says);
        }
        // The message shows no password of an issuer that is a URL with user info.
        let entry = "issuer = \"https://u:s3cret@idp.example\"\nclock_skew_seconds = 601\n";
        let e = check_idp_skews(&[toml::from_str(entry).unwrap()]).unwrap_err();
        let e = e.to_string();
        assert!(
            e.contains("@idp.example") && e.contains("at most 600"),
            "{e}"
        );
        assert!(!e.contains("s3cret"), "{e}");
    }

    #[test]
    fn an_issuer_under_the_tenants_prefix_is_refused_with_tenancy_on() {
        let tmp = tempfile::tempdir().unwrap();
        let s = section(tmp.path());
        let with = |public: &str, issuer: &str| {
            let mut c = platform();
            c.server.public_url = Some(public.into());
            c.issuer.issuer = issuer.into();
            c
        };
        let public = "https://attenuo.example";
        let refused = [
            (public, "https://attenuo.example/t/alpha"),
            (public, "https://attenuo.example/t/alpha/"),
            (public, "https://ATTENUO.example/t/alpha"),
            (public, "HTTPS://attenuo.example/t/alpha"),
            (public, "https://attenuo.example:443/t/alpha"),
            (public, "https://attenuo.example/x/../t/alpha"),
            (public, "https://attenuo.example/t"),
            (public, "https://attenuo.example/t/"),
            (
                "https://attenuo.example/",
                "https://attenuo.example/t/alpha",
            ),
            (
                "https://Attenuo.Example:443",
                "https://attenuo.example/t/alpha",
            ),
            (
                "https://attenuo.example/az",
                "https://attenuo.example/az/t/alpha",
            ),
        ];
        for (public, issuer) in refused {
            let e = s
                .check_enabled(&with(public, issuer))
                .unwrap_err()
                .to_string();
            assert!(e.contains("[issuer] issuer"), "{public} {issuer}: {e}");
            assert!(e.contains(issuer), "{public} {issuer}: {e}");
        }
        let accepted = [
            (public, "https://attenuo.example"),
            (public, "https://attenuo.example/tx"),
            (public, "https://attenuo.example/team"),
            (public, "https://attenuo.example/x/t/alpha"),
            (public, "https://attenuo.example:8443/t/alpha"),
            (public, "https://issuer.example/t/alpha"),
            (public, "attenuo"),
            (
                "https://attenuo.example/az",
                "https://attenuo.example/t/alpha",
            ),
        ];
        for (public, issuer) in accepted {
            s.check_enabled(&with(public, issuer))
                .unwrap_or_else(|e| panic!("{public} {issuer}: {e}"));
        }
        // Each start asks through this function; with tenancy off it asks nothing.
        let mut c = with(public, "https://attenuo.example/t/alpha");
        c.tenancy = Some(s.clone());
        let e = crate::tenancy::Tenancy::from_config(&c).unwrap_err();
        assert!(e.to_string().contains("[issuer] issuer"), "{e}");
        c.tenancy = Some(TenancySection {
            enabled: false,
            ..s
        });
        assert!(crate::tenancy::Tenancy::from_config(&c).unwrap().is_none());
        crate::state::AppState::from_config(&c).unwrap();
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
        // The kernel's setting on hard links must be on, or allowed not to be.
        for said in [hardlinks::fake::off(), hardlinks::fake::unread()] {
            let _said = hardlinks::fake::system_says(said);
            let e = s.check_enabled(&platform).unwrap_err().to_string();
            assert!(e.contains("fs.protected_hardlinks"), "{e}");
            assert!(e.contains("[tenancy] allow_unprotected_hardlinks"), "{e}");
            s.allow_unprotected_hardlinks = true;
            s.check_enabled(&platform).unwrap();
            s.allow_unprotected_hardlinks = false;
        }
        // The tenants' issuer URLs need the public URL.
        let e = s.check_enabled(&Config::default()).unwrap_err().to_string();
        assert!(e.contains("needs [server] public_url"), "{e}");
        // On Postgres one connection is kept for the platform's own work; on SQLite the
        // setting has no say.
        for (kind, size, refused) in [
            (crate::config::StoreBackend::Postgres, 1, true),
            (crate::config::StoreBackend::Postgres, 2, false),
            (crate::config::StoreBackend::Sqlite, 1, false),
        ] {
            let mut platform = platform.clone();
            platform.store.backend = kind;
            platform.store.pool_size = size;
            match s.check_enabled(&platform) {
                Ok(_) => assert!(!refused, "{kind:?} {size}"),
                Err(e) => {
                    assert!(refused, "{kind:?} {size}: {e}");
                    let said = "[store] pool_size must be at least 2 when tenancy is on, not 1";
                    assert!(e.to_string().contains(said), "{e}");
                }
            }
        }
        // egress_allow is required.
        s.egress_allow.clear();
        let e = s.check_enabled(&platform).unwrap_err().to_string();
        assert!(e.contains("egress_allow is required"), "{e}");
        s.egress_allow = vec!["not a host!".into()];
        let e = s.check_enabled(&platform).unwrap_err().to_string();
        assert!(e.contains("[tenancy] egress_allow"), "{e}");
        s.egress_allow = vec!["10.0.0.0/8".into()];
        // own_addresses: addresses and ranges only.
        for bad in ["lb.example.com", "10.0.0.0/33", "", "::ffff:10.0.0.0/90"] {
            s.own_addresses = vec![bad.into()];
            let e = s.check_enabled(&platform).unwrap_err().to_string();
            assert!(e.contains("[tenancy] own_addresses"), "{bad}: {e}");
        }
        s.own_addresses = vec![
            "203.0.113.10".into(),
            "10.96.0.0/12".into(),
            "2001:db8::/48".into(),
        ];
        s.check_enabled(&platform).unwrap();
        s.own_addresses.clear();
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
        // The connection's limit goes with tenants in Vault, who share it, and with tenants'
        // keys in files, where only the default tenant's key is asked of Vault.
        let limited = with_vault.issuer.vault.as_mut().unwrap();
        limited.max_signatures_per_second = Some(50);
        s.check_enabled(&with_vault).unwrap();
        let mut files = s.clone();
        files.vault = None;
        files.keys_directory = Some(outside.path().to_path_buf());
        files.check_enabled(&with_vault).unwrap();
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
            max_sessions: 87_500,
            max_streams: 7_168,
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
            (
                TenancySection {
                    max_policy_checks: MAX_POLICY_CHECKS + 1,
                    ..TenancySection::default()
                },
                "max_policy_checks",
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

    /// `[tenancy] max_sessions` is a share of `[proxy] max_sessions`: unset, its bound is what
    /// all tenants may hold together; 0, above that, or a whole too small to share are
    /// refused, each naming the key.
    #[test]
    fn the_session_share_stays_within_the_proxys_sessions() {
        let mut platform = Config::default();
        platform.proxy.max_sessions = 800;
        let caps = TenancySection::default().caps(&platform).unwrap();
        assert_eq!(caps.max_sessions, 700);
        assert!(!caps.explicit.max_sessions);
        let set = TenancySection {
            max_sessions: Some(700),
            ..TenancySection::default()
        }
        .caps(&platform)
        .unwrap();
        assert!(set.explicit.max_sessions);
        for (v, want) in [
            (0, "[tenancy] max_sessions must be at least 1"),
            (701, "[tenancy] max_sessions = 701 is above 700"),
            (800, "[proxy] max_sessions"),
        ] {
            let e = TenancySection {
                max_sessions: Some(v),
                ..TenancySection::default()
            }
            .caps(&platform)
            .unwrap_err()
            .to_string();
            assert!(e.contains(want), "{v}: {e}");
        }
        platform.proxy.max_sessions = 1;
        let e = TenancySection::default()
            .caps(&platform)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("max_sessions") && e.contains("too small to share"),
            "{e}"
        );
        // Default shares split the tenants' total evenly, as the other shares do.
        let totals = TenantTotals {
            max_in_flight: 896,
            replay_capacity: 87_500,
            audit_queue_max: 896,
            max_sessions: 700,
            max_streams: 7_168,
        };
        assert_eq!(caps.in_force(&totals, 2).max_sessions, 350);
    }

    /// A tenant's streams are a share of `[proxy] max_streams`, by default no more than
    /// [`DEFAULT_TENANT_STREAMS`]; the platform can give it more, for all tenants or for one.
    #[test]
    fn the_stream_share_stays_within_the_proxys_streams() {
        let mut platform = Config::default();
        let default = TenancySection::default();
        assert_eq!(default.caps(&platform).unwrap().max_streams, 512);
        let set = |v| TenancySection {
            max_streams: Some(v),
            ..TenancySection::default()
        };
        let caps = set(3_584).caps(&platform).unwrap();
        assert_eq!((caps.max_streams, caps.explicit.max_streams), (3_584, true));
        for (v, want) in [
            (0, "[tenancy] max_streams must be at least 1"),
            (3_585, "[tenancy] max_streams = 3585 is above 3584"),
        ] {
            let e = set(v).caps(&platform).unwrap_err().to_string();
            assert!(e.contains(want), "{v}: {e}");
        }
        let mut one = TenancySection::default();
        let acme = TenantOverride {
            max_streams: Some(2_000),
            ..TenantOverride::default()
        };
        one.overrides.insert("acme".into(), acme);
        let of = |name| one.caps_of(&platform, name).unwrap().max_streams;
        assert_eq!((of("acme"), of("other")), (2_000, 512));
        platform.proxy.max_streams = 16;
        assert_eq!(default.caps(&platform).unwrap().max_streams, 14);
    }

    /// An override sets one tenant's caps in place of `[tenancy]`'s: up or down, within the
    /// same platform bounds. A tenant with none gets `[tenancy]`'s. Each share an override
    /// sets is a share set by hand.
    #[test]
    fn an_override_raises_or_lowers_one_tenants_caps() {
        let platform = Config::default();
        let s: TenancySection = toml::from_str(
            "enabled = false\nmax_in_flight = 10\nmax_sessions = 20\nmax_live_leases = 5\n\
             [overrides.acme]\nmax_in_flight = 100\nmax_sessions = 4\nrate_limit_max_keys = 7\n\
             max_live_leases = 50\nmax_pending_approvals = 3\nmax_policy_bytes = 2048\n\
             max_policy_checks = 4096\nreplay_capacity = 9\naudit_queue_max = 2\n",
        )
        .unwrap();
        let base = s.caps(&platform).unwrap();
        let acme = s.caps_of(&platform, "acme").unwrap();
        assert_eq!(s.caps_of(&platform, "other").unwrap(), base);
        assert_eq!(
            (
                acme.max_in_flight,
                acme.max_sessions,
                acme.rate_limit_max_keys
            ),
            (100, 4, 7),
            "raised and lowered"
        );
        assert_eq!(
            (acme.max_live_leases, acme.max_pending_approvals),
            (Some(50), Some(3))
        );
        assert_eq!(
            (
                acme.max_policy_bytes,
                acme.replay_capacity,
                acme.audit_queue_max
            ),
            (2048, 9, 2)
        );
        assert_eq!(acme.max_policy_checks, 4096);
        assert_eq!(base.max_policy_checks, DEFAULT_MAX_POLICY_CHECKS);
        assert!(
            acme.explicit.max_in_flight
                && acme.explicit.max_sessions
                && acme.explicit.replay_capacity
                && acme.explicit.audit_queue_max
        );
        let all = s.override_caps(&platform).unwrap();
        assert_eq!(all.keys().collect::<Vec<_>>(), ["acme"]);
        assert_eq!(all["acme"], acme);
        // A key the override does not know is refused when the file is read.
        let e = toml::from_str::<TenancySection>("[overrides.acme]\nmax_sesions = 4\n")
            .unwrap_err()
            .to_string();
        assert!(e.contains("max_sesions"), "{e}");
    }

    /// Overrides that make no sense are refused, each with a message naming the tenant and
    /// the key: 0, above the platform bound of the key, a name that is not a tenant's or is
    /// the default tenant's, and shares of one pool that add up to more than all tenants may
    /// use together.
    #[test]
    fn nonsense_overrides_are_refused_naming_the_key() {
        let mut platform = Config::default();
        platform.proxy.max_sessions = 800;
        platform.limits.max_in_flight = 1024;
        let o = |toml_text: &str| -> TenancySection {
            toml::from_str(&format!("enabled = false\n{toml_text}")).unwrap()
        };
        let cases = [
            (
                "[overrides.acme]\nmax_sessions = 0\n",
                "[tenancy.overrides.acme] max_sessions must be at least 1",
            ),
            (
                "[overrides.acme]\nmax_in_flight = 0\n",
                "[tenancy.overrides.acme] max_in_flight must be at least 1",
            ),
            (
                "[overrides.acme]\nreplay_capacity = 0\n",
                "[tenancy.overrides.acme] replay_capacity must be at least 1",
            ),
            (
                "[overrides.acme]\naudit_queue_max = 0\n",
                "[tenancy.overrides.acme] audit_queue_max must be at least 1",
            ),
            (
                "[overrides.acme]\nrate_limit_max_keys = 0\n",
                "[tenancy.overrides.acme] rate_limit_max_keys must be at least 1",
            ),
            (
                "[overrides.acme]\nmax_live_leases = 0\n",
                "[tenancy.overrides.acme] max_live_leases must be at least 1",
            ),
            (
                "[overrides.acme]\nmax_pending_approvals = 0\n",
                "[tenancy.overrides.acme] max_pending_approvals must be at least 1",
            ),
            (
                "[overrides.acme]\nmax_policy_bytes = 0\n",
                "[tenancy.overrides.acme] max_policy_bytes must be between",
            ),
            (
                "[overrides.acme]\nmax_sessions = 701\n",
                "[tenancy.overrides.acme] max_sessions = 701 is above 700",
            ),
            (
                "[overrides.acme]\nmax_in_flight = 897\n",
                "[tenancy.overrides.acme] max_in_flight = 897 is above 896",
            ),
            (
                "[overrides.acme]\nreplay_capacity = 100000\n",
                "[tenancy.overrides.acme] replay_capacity = 100000 is above",
            ),
            (
                "[overrides.acme]\naudit_queue_max = 999999\n",
                "[tenancy.overrides.acme] audit_queue_max = 999999 is above",
            ),
            (
                "[overrides.acme]\nrate_limit_max_keys = 999999999\n",
                "[tenancy.overrides.acme] rate_limit_max_keys = 999999999 is above",
            ),
            (
                "[overrides.acme]\nmax_policy_bytes = 67108865\n",
                "[tenancy.overrides.acme] max_policy_bytes must be between",
            ),
            (
                "[overrides.acme]\nmax_policy_checks = 0\n",
                "[tenancy.overrides.acme] max_policy_checks must be between 1 and 100000000",
            ),
            (
                "[overrides.acme]\nmax_policy_checks = 100000001\n",
                "[tenancy.overrides.acme] max_policy_checks must be between 1 and 100000000",
            ),
            (
                "[overrides.Acme]\nmax_sessions = 1\n",
                "[tenancy.overrides] `Acme` is not a tenant name",
            ),
            (
                "[overrides.platform]\nmax_sessions = 1\n",
                "[tenancy.overrides] `platform` is not a tenant name",
            ),
            (
                "[overrides.default]\nmax_sessions = 1\n",
                "[tenancy.overrides] `default` is not a tenant name",
            ),
            (
                "[overrides.a]\nmax_sessions = 400\n[overrides.b]\nmax_sessions = 301\n",
                "[tenancy.overrides] max_sessions: the overrides add up to 701, above 700",
            ),
            (
                "[overrides.a]\nmax_in_flight = 500\n[overrides.b]\nmax_in_flight = 397\n",
                "[tenancy.overrides] max_in_flight: the overrides add up to 897, above 896",
            ),
            (
                "[overrides.a]\nreplay_capacity = 50000\n[overrides.b]\nreplay_capacity = 40000\n",
                "[tenancy.overrides] replay_capacity: the overrides add up to 90000",
            ),
            (
                "[overrides.a]\naudit_queue_max = 500\n[overrides.b]\naudit_queue_max = 400\n",
                "[tenancy.overrides] audit_queue_max: the overrides add up to 900",
            ),
        ];
        for (text, want) in cases {
            let e = o(text).override_caps(&platform).unwrap_err().to_string();
            assert!(e.contains(want), "{text}: {e}");
        }
        // At the bounds, and adding up to exactly the total, is accepted.
        o("[overrides.a]\nmax_sessions = 400\nmax_in_flight = 448\n\
           [overrides.b]\nmax_sessions = 300\nmax_in_flight = 448\n")
        .override_caps(&platform)
        .unwrap();
        // The tenants' own bound is not one an override can pass: an override within it,
        // with `[tenancy]` lower, is a raise.
        let raised = o("max_sessions = 10\n[overrides.a]\nmax_sessions = 700\n");
        assert_eq!(raised.caps_of(&platform, "a").unwrap().max_sessions, 700);
    }

    /// With tenancy on, an override must name a tenant whose directory is in `directory`.
    #[test]
    fn an_override_for_an_unknown_tenant_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let platform = platform();
        let mut s = section(tmp.path());
        s.overrides.insert(
            "ghost".into(),
            TenantOverride {
                max_sessions: Some(5),
                ..TenantOverride::default()
            },
        );
        let e = s.check_enabled(&platform).unwrap_err().to_string();
        assert!(
            e.contains("[tenancy.overrides.ghost] names no tenant"),
            "{e}"
        );
        std::fs::create_dir(tmp.path().join("ghost")).unwrap();
        s.check_enabled(&platform).unwrap();
        // A file of that name is not a tenant directory.
        s.overrides
            .insert("plain".into(), TenantOverride::default());
        std::fs::write(tmp.path().join("plain"), "").unwrap();
        let e = s.check_enabled(&platform).unwrap_err().to_string();
        assert!(
            e.contains("[tenancy.overrides.plain] names no tenant"),
            "{e}"
        );
    }

    /// Default shares fit in what the shares set by hand leave of each total, and are never
    /// larger than with no share set by hand.
    #[test]
    fn default_shares_fit_in_what_the_shares_set_by_hand_leave() {
        let platform = Config::default();
        let s: TenancySection =
            toml::from_str("[overrides.big]\nmax_sessions = 600\nmax_in_flight = 100\n").unwrap();
        let totals = TenantTotals {
            max_in_flight: 896,
            replay_capacity: 87_500,
            audit_queue_max: 896,
            max_sessions: 700,
            max_streams: 7_168,
        };
        let big = s.caps_of(&platform, "big").unwrap();
        let plain = s.caps_of(&platform, "plain").unwrap();
        let served = [big, plain, plain];
        let split = DefaultSplit::of(&totals, &served);
        assert_eq!(split.defaults, [2, 3, 3, 2, 3]);
        let p = plain.in_force_among(&totals, &split);
        // Sessions: (700 - 600) / 2 = 50, below 700 / 3.
        assert_eq!(p.max_sessions, 50);
        // In flight: (896 - 100) / 2 = 398, above 896 / 3 = 298: the even part holds.
        assert_eq!(p.max_in_flight, 298);
        assert_eq!(big.in_force_among(&totals, &split).max_sessions, 600);
        let sum = 600 + 2 * p.max_sessions;
        assert!(sum <= totals.max_sessions, "{sum}");
        // One more tenant, as one served before its share is set.
        let next = plain.in_force_among(&totals, &split.with_one_more());
        assert_eq!(next.max_sessions, 33);
        // No share set by hand: as before, an even part of the total.
        let even = DefaultSplit::of(&totals, &[plain, plain]);
        assert_eq!(
            plain.in_force_among(&totals, &even),
            plain.in_force(&totals, 2)
        );
    }

    /// Overrides that leave a tenant with a default share no place are found, naming the
    /// pool's key: a=400 and b=300 of 700 with a third tenant (701 places), and more tenants
    /// than places. Shares set by hand for every tenant are not checked (they may add up to
    /// more, which is reported). With the check passed, the default shares fit in what the
    /// overrides leave.
    #[test]
    fn default_shares_that_would_not_fit_are_found() {
        let mut platform = Config::default();
        platform.proxy.max_sessions = 800;
        let totals = TenantTotals::of(&platform);
        assert_eq!(totals.max_sessions, 700);
        let s: TenancySection = toml::from_str(
            "[overrides.a]\nmax_sessions = 400\n[overrides.b]\nmax_sessions = 300\n",
        )
        .unwrap();
        let (a, b) = (
            s.caps_of(&platform, "a").unwrap(),
            s.caps_of(&platform, "b").unwrap(),
        );
        let c = s.caps_of(&platform, "c").unwrap();
        assert_eq!(default_shares_fit(&totals, &[a, b]), Ok(()));
        let e = default_shares_fit(&totals, &[a, b, c]).unwrap_err();
        assert_eq!(
            e,
            Unfit {
                key: "max_sessions",
                set: 700,
                defaults: 1,
                total: 700
            }
        );
        let text = e.to_string();
        assert_eq!(
            text,
            "[tenancy.overrides] max_sessions: the overrides add up to 700 of the tenants' total \
             of 700, which leaves 0 for the 1 tenant(s) with a default share of max_sessions; \
             each needs at least 1"
        );
        // 699 of 700: one place left for c, its default share is 1, and the sum fits.
        let s: TenancySection = toml::from_str(
            "[overrides.a]\nmax_sessions = 400\n[overrides.b]\nmax_sessions = 299\n",
        )
        .unwrap();
        let (a, b) = (
            s.caps_of(&platform, "a").unwrap(),
            s.caps_of(&platform, "b").unwrap(),
        );
        let served = [a, b, c];
        assert_eq!(default_shares_fit(&totals, &served), Ok(()));
        let split = DefaultSplit::of(&totals, &served);
        assert_eq!(c.in_force_among(&totals, &split).max_sessions, 1);
        // More tenants than places, no override: refused at the first pool that is short.
        let small = TenantTotals {
            max_sessions: 2,
            ..totals
        };
        let plain = TenancySection::default().caps(&platform).unwrap();
        assert_eq!(default_shares_fit(&small, &[plain, plain]), Ok(()));
        let e = default_shares_fit(&small, &[plain, plain, plain]).unwrap_err();
        assert_eq!(
            (e.key, e.set, e.defaults, e.total),
            ("max_sessions", 0, 3, 2)
        );
        // Every share set by hand, adding up to more: not this check's to refuse.
        let mut by_hand = plain;
        by_hand.explicit.max_sessions = true;
        by_hand.max_sessions = 2;
        assert_eq!(
            default_shares_fit(&small, &[by_hand, by_hand, by_hand]),
            Ok(())
        );
    }

    /// `[tenancy.imports.<tenant>]` is read as the import prints it. A name that is no tenant's,
    /// a marker that is not a digest in the printed form, a missing or an unknown key refuse the
    /// config, and the message names the entry.
    #[test]
    fn an_import_pin_is_checked_at_load() {
        let dir = tempfile::tempdir().unwrap();
        let hex = "ab".repeat(32);
        let parse = |name: &str, marker: &str| {
            let text = format!("[imports.{name}]\nmarker = \"{marker}\"\n");
            let pins: TenancySection = toml::from_str(&text).unwrap();
            let s = TenancySection {
                imports: pins.imports,
                ..section(dir.path())
            };
            s.check_enabled(&platform())
                .map(|_| s.import_pins().unwrap())
                .map_err(|e| format!("{e:#}"))
        };
        let pins = parse("acme", &format!("sha256:{hex}")).expect("the printed form");
        let names: Vec<&str> = pins.tenants().map(attenuo_core::TenantId::as_str).collect();
        assert_eq!(names, ["acme"]);
        for (name, marker) in [
            ("acme", hex.clone()),
            ("acme", String::new()),
            ("acme", format!("sha256:{}", &hex[2..])),
            ("acme", format!("sha256:{}", hex.to_uppercase())),
            ("acme", format!("sha512:{hex}")),
            ("Acme", format!("sha256:{hex}")),
            ("default", format!("sha256:{hex}")),
            ("platform", format!("sha256:{hex}")),
        ] {
            let e = parse(name, &marker).expect_err(name);
            assert!(e.contains("[tenancy.imports."), "{e}");
            assert!(e.contains(name), "{e}");
        }
        for text in [
            "[imports.acme]\n",
            "[imports.acme]\nmarker = \"x\"\nkids = []\n",
        ] {
            assert!(toml::from_str::<TenancySection>(text).is_err(), "{text}");
        }
    }
}

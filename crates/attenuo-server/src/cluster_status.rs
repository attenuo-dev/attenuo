//! What each node enforces, and whether it may lead with it (plan PR 7b-2a; ADR-0037,
//! "PR 7b-2a as built").
//!
//! **Digests.** Each file set a takeover reloads has a digest ([`SETS`]): the keys (the
//! signing `kid` and every verifying `kid`), the policy file's text, the operators (name,
//! role, token digest and expiry of each), the agents and PEPs with their CA files and CRLs
//! (the digests an agents reload reports), and the TLS settings (whether `[server.tls]` is
//! set, its `client_certificates` and its `key_exchange`, and the `key_exchange` of
//! `[outgoing_tls]`). A node computes them from what it
//! holds in memory (`in_memory`) and from its files on disk, read as the reloads read them,
//! without putting anything in force (`on_disk`).
//!
//! **The platform guard** (plan PR 9): with `[tenancy]` on, one more digest, `guard`: the
//! SHA-256 of the `[tenancy] guard_policies` file in force ([`GUARD`]), or [`NONE`] without
//! one. It is recorded and compared as the policy file is: the guard reload records it in one
//! transaction with its record, and a node whose guard file differs from the one the last
//! leader enforced does not take over without an operator's acceptance. Without `[tenancy]`
//! there is no such digest, so the digests of a server without it are what they were.
//!
//! **The keys of the tenants and of the platform chain** (with `[tenancy]` on): one digest per
//! tenant, `tenant-keys:<name>` ([`TENANT_KEYS_PREFIX`]), and one of the platform chain's key,
//! `platform-keys` ([`PLATFORM_KEYS`]): the digest of the signing `kid` and every verifying
//! `kid` of the keys loaded, as the `keys` set's (`keys_digest`), with key files and with Vault
//! alike, so two nodes that loaded different versions of a Vault key differ; [`NOKEY`] for a
//! tenant without keys (disabled, or its keys refused as shared). A tenant held because its
//! chain could not be judged keeps the digest of the keys it read and holds. A tenant whose
//! keys this node could not read, or not in time, is [`UNREADABLE`] in memory; at a takeover
//! it is held with no keys and keeps the digest in force, so it neither refuses the takeover
//! nor changes what the next takeover compares. On disk, a Vault key is [`UNCHECKED`] (reading
//! it connects to Vault). No digest holds a key or a `kid`: each is a SHA-256 of `kid`s, which
//! are themselves digests of public keys. They are compared as the sets are, and a takeover
//! whose keys differ from the ones in force is refused, with the same override. The platform
//! chain's key a takeover reads is compared with the others at its promotion, before it is put
//! on the chain. Until a tenant kept at a takeover has keys again, a reload gives it only keys
//! of the digest kept (`kept_refusal`).
//!
//! **The console's role mappings** (finding C of an outside audit): with console sign-in on
//! (`[admin_ui.oidc]`), one more digest, `console_roles` ([`CONSOLE_ROLES`]): the SHA-256 of
//! `[[admin_ui.oidc.roles]]` in force, as a set, and `tenant_claims`, and with
//! `[admin_ui.scim]` its settings and its tokens, so that a standby whose file still lists a
//! token that was taken away does not take over and accept it again. The operators reload
//! re-reads the mappings, so it records this digest with its own, and a takeover compares it
//! as the other sets: a standby whose file maps claims to other roles does not take over with
//! them. A tenant's own `[[console_roles]]` are in its `tenant.toml`, so in `tenant:<name>`.
//! Without sign-in there is no such digest, so the digests of a server without it are what
//! they were.
//!
//! **The settings only a start reads** (one more digest, `config`, [`CONFIG`]): the policy
//! section with the catalog and the schema, the token rules, the identity providers, the root
//! grants, the upstreams, the limits and the like, as `crate::config::start_digest` says. No
//! reload changes them, so the leader cannot record a new value before a node with the new file
//! starts, and a difference is what every rolling restart with a changed file has. It is
//! therefore **shown and does not refuse** a takeover: it is in the drift of a report
//! ([`Digests::drift`]), the node warns, and a takeover with it says so in the log and in its
//! promotion record (`config_differs`). It is not among the sets [`Digests::differing`] names,
//! nor in the value an operator accepts. A record of a leader of a version without this digest
//! has none, and nothing is compared with it.
//!
//! **This node's own certificate** is not compared (plan PR 7b-2b): each node may serve its
//! own certificate, for its own name. Its SHA-256 is reported only (`tls_certificate`, in
//! memory and on disk), in `GET /admin/cluster` and in each node's row.
//!
//! **The digests in force.** The leader records the digests it enforces in
//! `cluster_in_force` (Postgres) when it serves a new term, in one transaction with the
//! promotion record, and in every `/admin/*/reload`, in one transaction with the reload's
//! record, before its swap (`record_reload`); each record is signed with the leader's issuer
//! key. A node that takes over compares the digests of its own files with the
//! newest record, which must verify under a key its own keys file lists. When they differ it
//! does not serve (`promote`), unless an operator accepted exactly these files over exactly
//! that record ([`crate::cluster::Leadership::accept_cluster_digests`], [`DigestOverride`]).
//! No record at all means the first leader ever: it goes ahead and writes the first record.
//!
//! **The promotion record** (`cluster.promote`, operator `cluster.takeover`) is the first
//! record of a new term. The takeover reloads the files first (ADR-0037 section 2, step 2),
//! with the records of its reloads held back (`hold`); it compares the digests of what the
//! reload put in force, then writes the promotion record with the digests in force, in one
//! transaction. The reloads are not records of their own on Postgres: the promotion record
//! lists them in `reloads` (`{tool, decision, reason, arguments}` each), and so does a
//! refusal record. It may use the checkpoint slack only when no digest differs, `config`
//! included: its reason then says that no digest differs, and a takeover with another `config`
//! has the reason of the other takeovers that change something, and their bound.
//!
//! On SQLite, and with a test leadership that has no database, none of this runs: the
//! single node needs no check, and `GET /admin/cluster` shows that node only.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::State;
use axum::Json;
use serde_json::{json, Value};
use sha2::Digest as _;

use crate::error::ApiError;
use crate::state::AppState;

/// The file sets a takeover reloads, in the order of the reload, as the digests name them.
pub const SETS: [&str; 5] = ["keys", "policies", "operators", "agents", "tls"];

/// The prefix of a tenant's digest: `tenant:<name>`, one per tenant other than the default
/// that is loaded (plan PR 6), made over what is shown of its files
/// (`crate::tenancy::digests`). None without `[tenancy]`, so the digests of a server without
/// it are what they were.
pub const TENANT_PREFIX: &str = "tenant:";

/// The digest of the platform guard (`[tenancy] guard_policies`, plan PR 9): the SHA-256 of
/// the guard file in force, [`NONE`] without one. Only with `[tenancy]` on; compared after the
/// [`SETS`] and before the tenants.
pub const GUARD: &str = "guard";

/// The prefix of a tenant's keys digest: `tenant-keys:<name>`, one per tenant other than the
/// default that is loaded, with `[tenancy]` on (`keys_digest` of the keys it holds, [`NOKEY`]
/// without keys). Compared after the tenants.
pub const TENANT_KEYS_PREFIX: &str = "tenant-keys:";

/// The prefix of the last keys digest of a tenant with no keys in force: `tenant-keys-kept:<name>`
/// names the keys the cluster enforced last for a tenant that is disabled or removed, or whose
/// keys were refused since. It is the store's memory, not a fact of a node's files: only the
/// record of the digests in force carries it (`settle_keys`), a takeover reads it back
/// (`keep_in_force_keys`), no two nodes are compared by it ([`Digests::differing`]) and the
/// value an operator accepts does not hold it ([`Digests::combined`]). A tenant with one is
/// given only keys of that digest (`kept_refusal`).
pub const TENANT_KEYS_KEPT_PREFIX: &str = "tenant-keys-kept:";

/// Every prefix of an entry: a digest named after a tenant. With thousands of tenants there are
/// thousands of these, so the record of the digests in force does not hold them in its text: they
/// are rows of their own, and the text has one digest over all of them ([`TENANTS`],
/// `Digests::to_record`). A tenant's name has no colon, so no two entries have one name.
pub const ENTRY_PREFIXES: [&str; 3] = [TENANT_PREFIX, TENANT_KEYS_PREFIX, TENANT_KEYS_KEPT_PREFIX];

/// The member of the signed text of a record of the digests in force that covers the entries
/// ([`ENTRY_PREFIXES`]): the SHA-256 of their canonical JSON, one object in name order. Only
/// there when there is an entry, so a server without `[tenancy]` signs the text it always did.
pub const TENANTS: &str = "tenants";

/// The most names a log line, a refusal and a node's row list of the sets that differ.
const SHOWN_NAMES: usize = 16;

/// The most characters of an error's text in a node's row, as JSON.
const SHOWN_ERROR: usize = 200;

/// The digest of the platform chain's key, with `[tenancy]` on: `keys_digest`'s form of the
/// key the platform chain signs with and trusts, [`NOKEY`] without one. Compared after the
/// guard and before the tenants.
pub const PLATFORM_KEYS: &str = "platform-keys";

/// The keys digest of a tenant, or of the platform chain, with no keys.
pub const NOKEY: &str = "nokey";

/// The digest of what decides who signs in to the console, with console sign-in on
/// (`[admin_ui.oidc]`): `[[admin_ui.oidc.roles]]` in force and `tenant_claims`, and with
/// `[admin_ui.scim]` the settings that join a sign-in to an account and the provider's tokens in
/// force (`ConsoleOidc::console_digest`). The operators reload updates it. Compared after the [`SETS`] and before the guard.
pub const CONSOLE_ROLES: &str = "console_roles";

/// The digest of the settings only a start reads (`crate::config::start_digest`). A node always
/// has one. Two nodes that differ in it show it ([`Digests::config_differs`]), and it refuses no
/// takeover.
pub const CONFIG: &str = "config";

/// The `set` labels of the drift and mismatch series, in their order: the [`SETS`], then the
/// digests of `[tenancy]` (the guard, every tenant's files counted as one, every tenant's keys
/// counted as one, the platform chain's key), then the console's role mappings, then the
/// settings only a start reads. One sample
/// each, never one per tenant, so the series stay bounded. The four of `[tenancy]` are written
/// only with `[tenancy]` on, and `console_roles` only with console sign-in on. `config` is in
/// the drift series only: it refuses no takeover, so there is no mismatch to count.
pub const DRIFT_SETS: [&str; 11] = [
    "keys",
    "policies",
    "operators",
    "agents",
    "tls",
    "guard",
    "tenants",
    "tenant_keys",
    "platform_keys",
    "console_roles",
    CONFIG,
];

/// The index in [`DRIFT_SETS`] that the digest named `digest` counts under.
pub fn drift_set(digest: &str) -> Option<usize> {
    if let Some(i) = SETS.iter().position(|s| *s == digest) {
        return Some(i);
    }
    let set = if digest == GUARD {
        "guard"
    } else if digest.starts_with(TENANT_PREFIX) {
        "tenants"
    } else if digest.starts_with(TENANT_KEYS_PREFIX) {
        "tenant_keys"
    } else if digest == PLATFORM_KEYS {
        "platform_keys"
    } else if digest == CONSOLE_ROLES {
        "console_roles"
    } else if digest == CONFIG {
        CONFIG
    } else {
        return None;
    };
    DRIFT_SETS.iter().position(|s| *s == set)
}

/// The digest of a set that has nothing in force (no `policy.policies_path`, no
/// `[server.tls]`).
pub const NONE: &str = "none";

/// The digest of a tenant whose files this node could not read for its report (the reason is
/// in the report's `tenant_errors`, or `key_errors` for key files), and in memory of a tenant
/// whose keys could not be read or not in time. It differs from any digest, so it shows as
/// drift.
pub const UNREADABLE: &str = "unreadable";

/// The digest of a set this node did not read (the keys of `[issuer.vault]`, `[issuer.gcp_kms]`,
/// `[issuer.pkcs11]` and `[tenancy.vault]`, between takeovers: reading them connects to the key
/// service; and any set a report did not read within 5 s).
pub const UNCHECKED: &str = "unchecked";

/// Digests by name.
type ByName = BTreeMap<String, String>;

/// The digests of the file sets, by set.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Digests(pub BTreeMap<String, String>);

impl Digests {
    /// The canonical JSON: an object of the sets, in name order.
    pub fn json(&self) -> String {
        serde_json::to_string(&self.0).unwrap_or_default()
    }

    /// The SHA-256 of [`json`](Self::json), hex: what an operator names to accept these
    /// digests for one takeover. Without the last keys digests of tenants with no keys
    /// ([`TENANT_KEYS_KEPT_PREFIX`]): they say nothing of this node's files. And without
    /// [`CONFIG`], which refuses no takeover, so there is nothing of it to accept.
    pub fn combined(&self) -> String {
        let mut files = self.clone();
        files.drop_kept();
        files.0.remove(CONFIG);
        sha_hex(files.json().as_bytes())
    }

    /// Take out every last keys digest of a tenant with no keys ([`TENANT_KEYS_KEPT_PREFIX`]).
    fn drop_kept(&mut self) {
        self.0
            .retain(|k, _| !k.starts_with(TENANT_KEYS_KEPT_PREFIX));
    }

    /// The digest that names the last keys in force for the tenant `name`, as `self` says: its
    /// keys digest when that names keys, else its [`TENANT_KEYS_KEPT_PREFIX`] entry.
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    fn last_keys(&self, name: &str) -> Option<&String> {
        [TENANT_KEYS_PREFIX, TENANT_KEYS_KEPT_PREFIX]
            .iter()
            .filter_map(|prefix| self.0.get(&format!("{prefix}{name}")))
            .find(|digest| names_keys(digest))
    }

    /// The digests a record signs in its text, and the entries ([`ENTRY_PREFIXES`]) that go in
    /// rows of their own.
    ///
    /// # Errors
    ///
    /// A name that is neither: one with a colon and no known prefix, or [`TENANTS`] itself.
    fn split(&self) -> Result<(ByName, ByName), String> {
        let (entries, mut sets): (ByName, ByName) = self
            .0
            .iter()
            .map(|(name, digest)| (name.clone(), digest.clone()))
            .partition(|(name, _)| is_entry(name));
        if let Some(name) = sets.keys().find(|n| n.contains(':') || *n == TENANTS) {
            return Err(format!("`{name}` is not the name of a digest in force"));
        }
        if !entries.is_empty() {
            sets.insert(TENANTS.to_owned(), entries_digest(&entries));
        }
        Ok((sets, entries))
    }

    /// What the store records for these digests: the text the record signs, and the entries.
    ///
    /// # Errors
    ///
    /// A digest with a name that is not known.
    #[cfg(feature = "postgres")]
    pub(crate) fn to_record(&self) -> Result<attenuo_audit::InForceDigests, String> {
        let (sets, entries) = self.split()?;
        let signed = serde_json::to_string(&sets).map_err(|e| e.to_string())?;
        Ok(attenuo_audit::InForceDigests { signed, entries })
    }

    /// The digests `row` records: the sets of its text and the entries of its rows, joined. The
    /// one way from a record to its digests. The signature is not looked at here
    /// ([`check_in_force`]).
    ///
    /// # Errors
    ///
    /// Why the record says nothing: a text that is not one of digests or names a tenant itself
    /// (the form of a build before the entries), too many rows, or rows that are not the ones
    /// whose digest the text holds.
    #[cfg(feature = "postgres")]
    fn of_record(row: &attenuo_audit::InForceRecord) -> Result<Self, String> {
        let mut sets: BTreeMap<String, String> = serde_json::from_str(&row.digests)
            .map_err(|_| "the record is not one of digests".to_owned())?;
        if let Some(name) = sets.keys().find(|n| n.contains(':')) {
            return Err(format!(
                "the record names `{name}` in its text, as a build between two releases did: \
                 this build takes no such record"
            ));
        }
        let entries = row.entries.as_ref().ok_or_else(|| {
            format!(
                "the record has more than {} entries",
                attenuo_audit::IN_FORCE_ENTRIES_MAX
            )
        })?;
        let signed = sets.remove(TENANTS);
        let found = (!entries.is_empty()).then(|| entries_digest(entries));
        if signed != found {
            return Err(
                "the entries of the tenants in `cluster_in_force_entries` are not the ones the \
                 record signs: they were changed, or put back, outside attenuo"
                    .to_owned(),
            );
        }
        if let Some(name) = entries.keys().find(|n| !is_entry(n)) {
            return Err(format!(
                "the record has an entry `{name}` this build does not know"
            ));
        }
        sets.extend(entries.iter().map(|(n, d)| (n.clone(), d.clone())));
        Ok(Self(sets))
    }

    /// These digests as a node's row has them: those of the platform by name, one over every
    /// tenant's ([`TENANTS`]; [`UNCHECKED`] when one of them was not read), and how many entries
    /// that is of, when there are any.
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    fn short_json(&self) -> Value {
        match self.split() {
            Ok((mut sets, entries)) => {
                if entries.values().any(|d| d == UNCHECKED) {
                    sets.insert(TENANTS.to_owned(), UNCHECKED.to_owned());
                }
                let mut v = json!({"digests": sets, "combined": self.combined()});
                if !entries.is_empty() {
                    v["tenant_entries"] = json!(entries.len());
                }
                v
            }
            Err(e) => json!({"error": cut(&e)}),
        }
    }

    /// The sets whose digests differ between `self` and `other` (a set missing on one side
    /// differs): the [`SETS`] in order, then the console's role mappings ([`CONSOLE_ROLES`]),
    /// the platform guard ([`GUARD`]) and the platform chain's key ([`PLATFORM_KEYS`]) when
    /// either side names them, then each tenant
    /// (`tenant:<name>`) either side names, in name order, then each tenant's keys
    /// (`tenant-keys:<name>`), in name order. A tenant one side has and the other has not
    /// differs, as a set does: an older node, which names no tenant, differs from one with
    /// tenants loaded; so do the guard and the keys. The last keys digest of a tenant with no
    /// keys ([`TENANT_KEYS_KEPT_PREFIX`]) is never compared. These are the sets a takeover is
    /// refused over, so [`CONFIG`] is not among them ([`config_differs`](Self::config_differs)).
    pub fn differing(&self, other: &Self) -> Vec<String> {
        let named = |prefix: &str| -> std::collections::BTreeSet<String> {
            self.0
                .keys()
                .chain(other.0.keys())
                .filter(|k| k.starts_with(prefix))
                .cloned()
                .collect()
        };
        let either = |set: &str| {
            (self.0.contains_key(set) || other.0.contains_key(set)).then(|| set.to_owned())
        };
        SETS.iter()
            .map(|s| (*s).to_owned())
            .chain(either(CONSOLE_ROLES))
            .chain(either(GUARD))
            .chain(either(PLATFORM_KEYS))
            .chain(named(TENANT_PREFIX))
            .chain(named(TENANT_KEYS_PREFIX))
            .filter(|s| !same_digest(self.of(s), other.of(s)))
            .collect()
    }

    /// The sets in which `self`, what a node that takes over holds, differs from `in_force`,
    /// what the last leader enforced ([`differing`](Self::differing)), without the keys of a
    /// tenant that `in_force` calls [`UNREADABLE`]: the last leader had no keys for that tenant
    /// and enforced none, so there is nothing to compare its keys with. (A tenant whose keys
    /// were in force before keeps their digest there, [`settle_keys`].) The keys such a tenant
    /// gets are those its files give, as at a tenants reload on the last leader.
    ///
    /// Answers those sets, and the ones left out for that cause: a promotion record names both.
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub(crate) fn refused_over(&self, in_force: &Self) -> (Vec<String>, Vec<String>) {
        self.differing(in_force).into_iter().partition(|s| {
            !(s.starts_with(TENANT_KEYS_PREFIX)
                && self.0.contains_key(s)
                && in_force.0.get(s).map(String::as_str) == Some(UNREADABLE))
        })
    }

    /// Whether the settings only a start reads ([`CONFIG`]) differ between `self` and `other`.
    /// `None` when one of them does not say: the record of a leader of a version without the
    /// digest.
    pub fn config_differs(&self, other: &Self) -> Option<bool> {
        Some(self.of(CONFIG)? != other.of(CONFIG)?)
    }

    /// The digest of `set`.
    fn of(&self, set: &str) -> Option<&str> {
        self.0.get(set).map(String::as_str)
    }

    /// As [`differing`](Self::differing), leaving out a set either side did not read, and with
    /// [`CONFIG`] when the settings only a start reads differ.
    pub fn drift(&self, other: &Self) -> Vec<String> {
        let mut sets = self.differing(other);
        if self.config_differs(other) == Some(true) {
            // Before the tenants, of which a node's row names only the first few.
            let at = sets.iter().position(|s| is_entry(s)).unwrap_or(sets.len());
            sets.insert(at, CONFIG.to_owned());
        }
        sets.into_iter()
            .filter(|s| {
                self.0.get(s).map(String::as_str) != Some(UNCHECKED)
                    && other.0.get(s).map(String::as_str) != Some(UNCHECKED)
            })
            .collect()
    }

    /// Every set `differing` compares when nothing can be compared (a record that does not
    /// verify or parse): the [`SETS`], the console's role mappings, the guard and the platform
    /// chain's key when this side names them, each tenant this side names, and each tenant's
    /// keys this side names. As `differing`, without [`CONFIG`].
    pub fn all_sets(&self) -> Vec<String> {
        let mine = |set: &str| self.0.contains_key(set).then(|| set.to_owned());
        let named = |prefix: &'static str| {
            self.0
                .keys()
                .filter(move |k| k.starts_with(prefix))
                .cloned()
        };
        SETS.iter()
            .map(|s| (*s).to_owned())
            .chain(mine(CONSOLE_ROLES))
            .chain(mine(GUARD))
            .chain(mine(PLATFORM_KEYS))
            .chain(named(TENANT_PREFIX))
            .chain(named(TENANT_KEYS_PREFIX))
            .collect()
    }

    fn set(&mut self, set: &str, digest: String) {
        self.0.insert(set.to_owned(), digest);
    }

    /// Replace the tenants' keys digests with those of the keys in `keyring` (from
    /// `source`), for each loaded tenant of `tenants` (the names `tenant:<name>` takes):
    /// [`tenant_keys_digest`] of its entry, [`NOKEY`] for a tenant without one (disabled).
    pub(crate) fn set_tenant_keys(
        &mut self,
        source: &crate::tenancy::keys::KeySource,
        tenants: &crate::tenancy::Tenants,
        keyring: &crate::tenancy::keys::Keyring,
    ) {
        self.0.retain(|k, _| !k.starts_with(TENANT_KEYS_PREFIX));
        for (name, e) in &tenants.entries {
            if e.spec.is_none() {
                continue;
            }
            let digest = keyring.get(name).map_or_else(
                || NOKEY.to_owned(),
                |entry| tenant_keys_digest(source, name, entry),
            );
            self.0.insert(format!("{TENANT_KEYS_PREFIX}{name}"), digest);
        }
    }

    /// Take out `name`'s digests (its files', its keys' and its last keys'): what
    /// [`set_tenants`] and [`set_tenant_keys`] give once its spec is dropped, for a retired
    /// name's tenant, which is held to no keys either ([`forget_kept`]).
    ///
    /// [`set_tenants`]: Self::set_tenants
    /// [`set_tenant_keys`]: Self::set_tenant_keys
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub(crate) fn drop_tenant(&mut self, name: &str) {
        self.0.remove(&format!("{TENANT_PREFIX}{name}"));
        self.0.remove(&format!("{TENANT_KEYS_PREFIX}{name}"));
        self.0.remove(&format!("{TENANT_KEYS_KEPT_PREFIX}{name}"));
    }

    /// Name the last keys digests `off` ([`turned_off`]) in entries of their own.
    pub(crate) fn keep(&mut self, off: &BTreeMap<String, String>) {
        for (name, digest) in off {
            self.set(&format!("{TENANT_KEYS_KEPT_PREFIX}{name}"), digest.clone());
        }
    }

    /// Replace the tenants' digests with those of `tenants` (each loaded tenant's), as they are
    /// shown on the store whose key is `key` ([`crate::tenancy::digests`]). A start with tenancy
    /// has the key or is refused; without it each tenant is [`UNREADABLE`], never left out.
    pub(crate) fn set_tenants(
        &mut self,
        tenants: &crate::tenancy::Tenants,
        key: Option<&attenuo_audit::TenantFileKey>,
    ) {
        self.0.retain(|k, _| !k.starts_with(TENANT_PREFIX));
        for (name, e) in &tenants.entries {
            if let Some(spec) = &e.spec {
                let digest = key.map_or_else(|| UNREADABLE.to_owned(), |k| spec.shown(k).digest());
                self.0.insert(format!("{TENANT_PREFIX}{name}"), digest);
            }
        }
    }
}

/// An operator's acceptance of changed files for one takeover (`--accept-cluster-digests`):
/// the combined digest of the files, and the record of the digests in force it overrides,
/// written `<combined>@<epoch>.<seq>`. It is honoured only while that record is the newest
/// one; the takeover it lets through writes a newer one, so it is spent for good, also across
/// restarts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigestOverride {
    /// The files' combined digest ([`Digests::combined`]), 64 lower-case hex digits.
    pub combined: String,
    /// The epoch of the record of the digests in force it overrides.
    pub epoch: u64,
    /// The seq of that record within its epoch.
    pub seq: u64,
}

impl DigestOverride {
    /// What accepts files of `digests` over `row`, the newest record of the digests in force:
    /// what a takeover takes, prints when it refuses, and `GET /admin/cluster` shows.
    #[cfg(feature = "postgres")]
    fn of(digests: &Digests, row: &attenuo_audit::InForceRecord) -> Self {
        Self {
            combined: digests.combined(),
            epoch: row.epoch,
            seq: row.seq,
        }
    }

    /// The value an operator passes: `<combined>@<epoch>.<seq>`.
    pub fn value(&self) -> String {
        format!("{}@{}.{}", self.combined, self.epoch, self.seq)
    }

    /// Parse `<combined>@<epoch>.<seq>`.
    ///
    /// # Errors
    ///
    /// Why the text is not one, as text.
    pub fn parse(text: &str) -> Result<Self, String> {
        let bad = || {
            "--accept-cluster-digests takes <combined>@<epoch>.<seq> exactly as the takeover's \
             refusal log line and GET /admin/cluster (in_force.accept_value) show it: 64 \
             lower-case hex digits, then the epoch and seq of the record of the digests in force \
             it overrides"
                .to_owned()
        };
        let (combined, at) = text.split_once('@').ok_or_else(bad)?;
        let (epoch, seq) = at.split_once('.').ok_or_else(bad)?;
        let number = |s: &str| {
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad());
            }
            s.parse::<u64>().map_err(|_| bad())
        };
        let hex = combined.len() == 64
            && combined
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !hex {
            return Err(bad());
        }
        Ok(Self {
            combined: combined.to_owned(),
            epoch: number(epoch)?,
            seq: number(seq)?,
        })
    }

    /// Whether it accepts files of `combined` over the record `(epoch, seq)`.
    pub fn accepts(&self, combined: &str, epoch: u64, seq: u64) -> bool {
        same_digest(Some(&self.combined), Some(combined)) && self.epoch == epoch && self.seq == seq
    }
}

/// Whether two digests are the same, or both are missing. One of them may come from outside this
/// process (a record of the store, a value an operator passes), so equal lengths take one time.
fn same_digest(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => crate::routes::admin::constant_time_eq(a.as_bytes(), b.as_bytes()),
        (a, b) => a.is_none() && b.is_none(),
    }
}

/// Whether `name` is that of an entry ([`ENTRY_PREFIXES`]).
fn is_entry(name: &str) -> bool {
    ENTRY_PREFIXES.iter().any(|p| name.starts_with(p))
}

/// The digest that covers `entries` ([`TENANTS`]). The JSON of a map from text to text has one
/// reading, so no other names and digests give the same bytes.
fn entries_digest(entries: &BTreeMap<String, String>) -> String {
    sha_hex(&serde_json::to_vec(entries).unwrap_or_default())
}

/// `names` as a log line or a refusal shows them: the first [`SHOWN_NAMES`], and how many more
/// there are.
pub(crate) fn shown(names: &[String]) -> String {
    let more = names.len().saturating_sub(SHOWN_NAMES);
    let first = names[..names.len() - more].join(", ");
    if more == 0 {
        first
    } else {
        format!("{first} and {more} more")
    }
}

/// `text`, cut where its JSON form would pass [`SHOWN_ERROR`] characters.
#[cfg_attr(not(feature = "postgres"), allow(dead_code))]
fn cut(text: &str) -> String {
    let mut taken = 0;
    let mut out = String::new();
    for c in text.chars() {
        // Without its quotes.
        taken += json!(c.to_string()).to_string().chars().count() - 2;
        if taken > SHOWN_ERROR {
            out.push('\u{2026}');
            break;
        }
        out.push(c);
    }
    out
}

fn sha_hex(bytes: &[u8]) -> String {
    hex::encode(sha2::Sha256::digest(bytes))
}

/// The keys' digest: the signing `kid`, then every verifying `kid` in order. A `kid` is the
/// digest of its public key, so the same digest means the same keys. Of the keys loaded, with
/// key files and Vault alike.
///
/// Keys that are for the audit log only are named after those, and nothing is where there are
/// none: a node of a version that does not know them gives the same digest for a config without
/// them, so a rolling upgrade finds the same keys on both.
pub(crate) fn keys_digest(keys: &crate::issuer_keys::IssuerKeys) -> String {
    let (signing, verifying) = (keys.issuer.key_id(), keys.token_config_kids());
    let mut text = kids_text(&signing, verifying.clone());
    let mut audit = keys.audit_kids().into_iter();
    if let Some(signer) = audit.next().filter(|signer| *signer != signing) {
        text.push_str(&format!("\naudit {signer}"));
    }
    // The issuer key is among them when it is listed beside an audit key.
    let retired = &verifying[1..];
    let mut only: Vec<String> = audit.filter(|kid| !retired.contains(kid)).collect();
    if !only.is_empty() {
        only.sort();
        text.push_str(&format!("\naudit-only {}", only.join(" ")));
    }
    sha_hex(text.as_bytes())
}

/// [`keys_digest`] of the signing `kid` `signing` and the verifying `kids`, in any order, with no
/// key for the audit log only.
fn kids_digest(signing: &str, kids: Vec<String>) -> String {
    sha_hex(kids_text(signing, kids).as_bytes())
}

/// What [`keys_digest`] is of, for the signing `kid` `signing` and the verifying `kids`, in any
/// order.
fn kids_text(signing: &str, mut kids: Vec<String>) -> String {
    kids.sort();
    format!("signing {signing}\nverifying {}", kids.join(" "))
}

/// The keys digest of the tenant `name`'s `entry` in the keyring, from `source`: of the keys
/// in force (loaded from files or from Vault), or of the keys it read and holds while its
/// chain is not judged or did not take them, or its import is not finished
/// ([`crate::tenancy::keys::Unjudged`]): the digests compare the nodes' files, and a hold comes
/// from the store they share, so a node that holds the tenant and a leader that serves it with the
/// same key files agree; [`UNREADABLE`] for a tenant whose keys could not be read, or not in time
/// (a key file that cannot be read or is not a key, Vault's answer); [`NOKEY`] for a tenant whose
/// keys were refused as another's (another tenant's, or the imported store's), held with none read,
/// or that has no Vault key (no pin: its files give none either).
pub(crate) fn tenant_keys_digest(
    source: &crate::tenancy::keys::KeySource,
    name: &str,
    entry: &crate::tenancy::keys::TenantKeys,
) -> String {
    use crate::tenancy::keys::KeyLoadError;
    match entry.keys() {
        Ok(keys) => keys_digest(&keys),
        Err(
            KeyLoadError::Unjudged(held)
            | KeyLoadError::Import(_, held)
            | KeyLoadError::Chain(_, held),
        ) => held.read_digest().unwrap_or(NOKEY).to_owned(),
        Err(KeyLoadError::File(..) | KeyLoadError::Signer { .. }) if !has_key(source, name) => {
            NOKEY.to_owned()
        }
        Err(KeyLoadError::File(..) | KeyLoadError::Signer { .. }) => UNREADABLE.to_owned(),
        // Keys refused as another's: none of them is in force.
        Err(KeyLoadError::Shared(_)) => NOKEY.to_owned(),
        // Only for a tenant with a kept digest, which stands for it ([`settle_keys`]).
        Err(KeyLoadError::NotInForce(_)) => UNREADABLE.to_owned(),
    }
}

/// Whether the config gives the tenant `name` a key: always with key files (a file that is
/// missing is a key that cannot be read); with Vault, only with a pin.
fn has_key(source: &crate::tenancy::keys::KeySource, name: &str) -> bool {
    !source.is_vault()
        || attenuo_core::TenantId::parse(name).is_ok_and(|t| source.vault_pin(&t).is_some())
}

/// The digest of the platform chain's key in force in `audit`: of the `kid` the chain signs
/// with and every `kid` its trust holds ([`keys_digest`]'s form, so it equals the digest of
/// the keys that were put on it, from files or Vault); [`NOKEY`] when the chain has no signer.
pub(crate) fn platform_keys_in_memory(audit: &dyn attenuo_audit::AuditStore) -> String {
    let platform = attenuo_core::TenantId::platform();
    let Some(signing) = audit.chain_signer_kid(&platform) else {
        return NOKEY.to_owned();
    };
    let kids = audit
        .chain_trust(&platform)
        .kids()
        .map(str::to_owned)
        .collect();
    kids_digest(&signing, kids)
}

/// The settings of console sign-in, other than the role mappings, that decide who gets a
/// console role and what a session may do with it, as the [`CONSOLE_ROLES`] digest takes
/// them: which provider and client a sign-in is accepted from (`issuer`, `client_id`), which
/// claims it asks for (`scopes`), which claims a tenant may map (`tenant_claims`), the
/// step-up rule (`step_up_acr`, `step_up_max_age_seconds`), whether an admin token still
/// opens the console (`allow_token_login`), whether a mapping on `email` may match an address
/// the provider did not verify (`allow_unverified_email`, only when on), whether the console may
/// change state (`[admin_ui] allow_write`), and how long a session lives (`session_idle_minutes`,
/// `session_max_hours`: sessions are kept in the shared store, so a node with longer ones
/// would keep a session alive that another ended). Not `redirect_uri` (each node may be
/// reached under its own name) nor the client secret. Every one of them is read at start and
/// no reload changes it, so the value is the one in memory, on both sides of the comparison:
/// a standby started from a file with other values differs in memory, and a file changed after
/// the start is in force only after a restart. Lists that are sets (`scopes`,
/// `tenant_claims`) are sorted. A JSON object with fixed names: no two settings give one
/// text.
pub(crate) fn console_settings(
    section: &crate::config::ConsoleOidcSection,
    allow_write: bool,
) -> Value {
    let set = |v: &[String]| {
        let mut v = v.to_vec();
        v.sort();
        v.dedup();
        v
    };
    let mut settings = json!({
        "allow_token_login": section.allow_token_login,
        "allow_write": allow_write,
        "client_id": section.client_id,
        "issuer": section.issuer,
        "scopes": set(&section.scopes),
        "session_idle_minutes": section.session_idle_minutes,
        "session_max_hours": section.session_max_hours,
        "step_up_acr": section.step_up_acr,
        "step_up_max_age_seconds": section.step_up_max_age_seconds,
        "tenant_claims": set(&section.tenant_claims),
    });
    // Only when on: a node with the default gives the digest of a node of a release without
    // the key, so a cluster can be upgraded one node at a time.
    if section.allow_unverified_email {
        settings["allow_unverified_email"] = json!(true);
    }
    settings
}

/// The settings of `[admin_ui.scim]` in the [`CONSOLE_ROLES`] digest: those that decide who may
/// sign in and what a node keeps of the provider's accounts. Not the listener and its
/// certificate, which are each node's own. The tokens are given apart, since a reload reads
/// them again ([`crate::console_oidc::ConsoleOidc::console_digest`]).
pub(crate) fn scim_settings(section: &crate::config::ConsoleScimSection) -> Value {
    json!({
        "join_claim": section.join_claim,
        "max_accounts": section.max_accounts,
        "max_groups": section.max_groups,
        "max_members": section.max_members,
        "name": section.name,
        "unknown_accounts": section.unknown_accounts,
    })
}

/// The [`CONSOLE_ROLES`] digest of the role mappings `roles` and the sign-in `settings`
/// ([`console_settings`]). A console role is the highest one any matching mapping gives, so
/// neither the order of the mappings nor a mapping given twice decides anything: the digest is
/// of the set of mappings (each its claim, value, scope, tenant and role). A SHA-256, so it
/// holds no claim value or setting in clear.
pub(crate) fn console_roles_digest(
    roles: &[crate::config::ConsoleRoleMapping],
    settings: &Value,
) -> String {
    let mut mappings: Vec<String> = roles
        .iter()
        .map(|m| json!([m.claim, m.value, m.scope, m.tenant, m.role]).to_string())
        .collect();
    mappings.sort();
    mappings.dedup();
    let text = json!({ "roles": mappings, "settings": settings }).to_string();
    sha_hex(format!("attenuo console roles\n{text}").as_bytes())
}

pub(crate) fn agents_digest(clients: &crate::clientauth::ClientSets) -> String {
    let (agents, peps) = clients.sha256();
    sha_hex(format!("agents {agents}\npeps {peps}").as_bytes())
}

/// The digests of what this node enforces now, from memory.
pub fn in_memory(state: &AppState) -> Digests {
    // The default tenant's sets, then one digest per other tenant loaded (none without
    // `[tenancy]`).
    let tenant = state.tenants().default_tenant();
    let mut d = Digests::default();
    d.set("keys", keys_digest(&tenant.keys()));
    d.set(
        "policies",
        tenant
            .loaded_policies
            .snapshot()
            .sha256
            .clone()
            .unwrap_or_else(|| NONE.to_owned()),
    );
    d.set(
        "operators",
        state.admin_credentials.snapshot().fingerprint(),
    );
    d.set("agents", agents_digest(&tenant.clients.snapshot()));
    d.set("tls", tls_digest(state));
    d.set(CONFIG, state.config_digest.clone());
    if let Some(oidc) = state.console_oidc() {
        d.set(
            CONSOLE_ROLES,
            oidc.console_digest(&oidc.roles(), oidc.scim().map(|s| s.tokens()).as_deref()),
        );
    }
    if state.tenancy().is_some() {
        d.set(GUARD, guard_digest(&state.tenants().guard_in_force()));
        d.set(
            PLATFORM_KEYS,
            crate::tenancy::platform::keys_in_force_digest(state),
        );
    }
    let others = state.tenants().others();
    // Without tenancy there are no others.
    d.set_tenants(&others, state.tenant_file_key());
    if let Some(tenancy) = state.tenancy() {
        let keyring = state.tenants().keyring();
        d.set_tenant_keys(tenancy.key_source(), &others, &keyring);
        settle_keys(state, &others, &keyring, &mut d);
    }
    d
}

/// Whether the keys digest `digest` names keys, and not why there are none.
fn names_keys(digest: &str) -> bool {
    ![NOKEY, UNREADABLE, UNCHECKED].contains(&digest)
}

/// Whether `tenants` holds the tenant `name`, enabled.
fn is_on(tenants: &crate::tenancy::Tenants, name: &str) -> bool {
    tenants
        .entries
        .get(name)
        .is_some_and(crate::tenancy::TenantEntry::enabled)
}

/// What the digests of the tenants' keys in `d` say for the digests in force, on this node.
/// `tenants` are the tenants `d` is of. A tenant with a kept digest (`Leadership::kept_keys`: the
/// last keys the cluster enforced for it, kept while it has none, [`prune_kept`]) that `d` calls
/// [`UNREADABLE`] (its keys could not be read, or are not of that digest) has the kept digest
/// instead: the keys an enabled tenant must have. Any other tenant this leader knows the last
/// keys of ([`KeptKeys::enforced`]) and cannot read now, as one held and read again is, has the
/// digest of those: only for the next leader, which compares its own files with them; a reload
/// on this one still takes the keys its files give. A keys change recorded ahead of its swap
/// ([`record_ahead`]) names its new keys while it can still be made with `tenants` and
/// `keyring` in force ([`keys_change_stands`]), and not else: that change is refused, and its
/// keys never go in force. Every other tenant with a kept digest (disabled,
/// removed, refused its keys as another's) has it in an entry of its own
/// ([`TENANT_KEYS_KEPT_PREFIX`]). `tenants` and `keyring` are the ones `d` is of. Reads only: a
/// report or a `GET` changes nothing here.
pub(crate) fn settle_keys(
    state: &AppState,
    tenants: &crate::tenancy::Tenants,
    keyring: &crate::tenancy::keys::Keyring,
    d: &mut Digests,
) {
    d.drop_kept();
    let (kept, enforced) = {
        let k = kept_digests(state);
        (k.last.clone(), k.enforced.clone())
    };
    for (name, digest) in enforced.iter().chain(&kept) {
        if let Some(now) =
            d.0.get_mut(&format!("{TENANT_KEYS_PREFIX}{name}"))
                .filter(|now| *now == UNREADABLE)
        {
            now.clone_from(digest);
        }
    }
    for (name, ahead) in keys_ahead(state).iter() {
        if ahead.stands(state, tenants, keyring, name) {
            d.set(&format!("{TENANT_KEYS_PREFIX}{name}"), ahead.digest.clone());
        }
    }
    for (name, digest) in kept {
        if d.0.get(&format!("{TENANT_KEYS_PREFIX}{name}")) != Some(&digest) {
            d.set(&format!("{TENANT_KEYS_KEPT_PREFIX}{name}"), digest);
        }
    }
}

/// What a leader on Postgres remembers of the tenants' keys (`Leadership::kept_keys`).
#[derive(Debug, Default)]
pub(crate) struct KeptKeys {
    /// The last keys digest the cluster enforced for each tenant that is held to it while it
    /// has no keys, by tenant name ([`settle_keys`], [`kept_refusal`]).
    pub(crate) last: BTreeMap<String, String>,
    /// The digest of the last keys in force for each tenant, by tenant name, whatever it has
    /// now: noted when keys go in force ([`prune_kept`], [`note_enforced`]) and at a takeover
    /// ([`keep_in_force_keys`]). None for a tenant held since a tenants reload loaded it
    /// first. It holds no tenant to anything until the tenant is turned off ([`turned_off`]).
    pub(crate) enforced: BTreeMap<String, String>,
}

/// The digest of the last keys in force of each tenant that a tenants reload to `next`
/// disables or removes, by tenant name: those the leader keeps ([`keep_last_keys`]) and names
/// in its record of the digests in force. From this leader's own memory
/// ([`KeptKeys::enforced`]) and not from the digests in force: those may say that a tenant's
/// keys cannot be read, or name keys that are held, or not in force yet ([`record_ahead`]).
/// Not for the names of `retired`, whose tenants are held to no keys, nor for a tenant with a
/// digest kept already.
pub(crate) fn turned_off(
    state: &AppState,
    next: &crate::tenancy::Tenants,
    retired: &std::collections::BTreeSet<String>,
) -> BTreeMap<String, String> {
    let kept = kept_digests(state);
    kept.enforced
        .iter()
        .filter(|(name, _)| {
            !retired.contains(*name) && !kept.last.contains_key(*name) && !is_on(next, name)
        })
        .map(|(name, digest)| (name.clone(), digest.clone()))
        .collect()
}

/// Note `digest` as that of the last keys in force of the tenant `name`: put in force by its
/// own keys reload, which may leave it held (an operator's flag allows that, or its chain did
/// not take the keys). The keys it had before do not come back then by turning it off and on:
/// the reload may have been there to replace a stolen key.
pub(crate) fn note_enforced(state: &AppState, name: &str, digest: String) {
    if on_postgres(state) {
        kept_digests(state).enforced.insert(name.to_owned(), digest);
    }
}

/// Whether this node is one of a cluster, whose digests in force are recorded.
#[cfg(feature = "postgres")]
fn on_postgres(state: &AppState) -> bool {
    state.leadership.cluster_store().is_some()
}

/// Whether this node is one of a cluster: not without Postgres.
#[cfg(not(feature = "postgres"))]
fn on_postgres(_state: &AppState) -> bool {
    false
}

/// What this node remembers of the tenants' keys.
fn kept_digests(state: &AppState) -> std::sync::MutexGuard<'_, KeptKeys> {
    state
        .leadership
        .kept_keys
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Keep the last keys digests `off` ([`turned_off`]) of the tenants a tenants reload on a
/// leader turns off: from its record of the digests in force, which names them, on.
pub(crate) fn keep_last_keys(state: &AppState, off: BTreeMap<String, String>) {
    kept_digests(state).last.extend(off);
}

/// The new keys of a tenant's keys reload, named in the digests in force ahead of its swap
/// ([`record_ahead`]).
#[derive(Debug, Clone)]
pub(crate) struct KeysAhead {
    /// Which change: a later one of the same tenant may be named meanwhile.
    id: uuid::Uuid,
    /// The (term, epoch) it was asked for in.
    asked_in: (u64, u64),
    /// The digest of the new keys.
    digest: String,
    /// The tenant's keys entry the change began with ([`keys_change_stands`]).
    entry: std::sync::Weak<crate::tenancy::keys::TenantKeys>,
}

impl KeysAhead {
    /// Whether the change can still be made with `tenants` and `keyring` in force
    /// ([`keys_change_stands`]): in its own term only. A later one of the same node refuses
    /// it, so neither the takeover's digests nor those of the term name its keys.
    fn stands(
        &self,
        state: &AppState,
        tenants: &crate::tenancy::Tenants,
        keyring: &crate::tenancy::keys::Keyring,
        name: &str,
    ) -> bool {
        state.leadership.holds(self.asked_in.0, self.asked_in.1)
            && keys_change_stands(tenants, keyring, name, &self.entry)
    }
}

/// The digests named ahead, by tenant name.
fn keys_ahead(state: &AppState) -> std::sync::MutexGuard<'_, BTreeMap<String, KeysAhead>> {
    state
        .leadership
        .in_force_ahead
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Whether a keys reload of the tenant `name` that began with its keys entry `entry` can still
/// put its keys in force, with `tenants` and `keyring` in force: the tenant is on, and that
/// entry is still its own. Another entry takes its place, or none, in a tenants reload that
/// turns the tenant off or reads the keys of one that had none, in a hold, and in the keys
/// reload of another tenant that signs with a key this one lists. The reload is then refused,
/// also when the tenant is on again by then. What its other checks under the keyring lock find
/// is not asked here: its keys stay named until those refuse it.
pub(crate) fn keys_change_stands(
    tenants: &crate::tenancy::Tenants,
    keyring: &crate::tenancy::keys::Keyring,
    name: &str,
    entry: &std::sync::Weak<crate::tenancy::keys::TenantKeys>,
) -> bool {
    is_on(tenants, name)
        && keyring
            .get(name)
            .is_some_and(|now| std::ptr::eq(Arc::as_ptr(now), entry.as_ptr()))
}

/// After tenants were held: when that ended a keys reload whose keys the digests in force name
/// ahead, have them recorded again without those ([`record_in_force_again`]). Takes neither the
/// keyring lock nor the in-force lock, so it may be called with both held.
pub(crate) fn note_held(state: &AppState) {
    let (tenants, keyring) = (state.tenants().others(), state.tenants().keyring());
    let ended = keys_ahead(state)
        .iter()
        .any(|(name, ahead)| !ahead.stands(state, &tenants, &keyring, name));
    if ended {
        want_in_force_recorded(state);
    }
}

/// The digest kept for the tenant `name` ([`settle_keys`]), if any.
fn kept_for(state: &AppState, name: &str) -> Option<String> {
    kept_digests(state).last.get(name).cloned()
}

/// The tenants this leader knows the last keys in force of, with a kept digest or not: a
/// reload makes no key for them (a key made is never one that was in force).
pub(crate) fn tenants_with_last_keys(state: &AppState) -> std::collections::BTreeSet<String> {
    let kept = kept_digests(state);
    kept.last
        .keys()
        .chain(kept.enforced.keys())
        .cloned()
        .collect()
}

/// Why the keys `keys` read for the tenant `name` may not go in force: the tenant has a kept
/// digest ([`settle_keys`]) and `keys` are of another one. A reload gives such a tenant only
/// the keys the last leader enforced; other keys go in force only at a takeover an operator
/// accepts them at (`--accept-cluster-digests`), as for a standby whose key files differ.
/// Logged; `None` when the keys may go in force.
pub(crate) fn kept_refusal(
    state: &AppState,
    name: &str,
    keys: &crate::issuer_keys::IssuerKeys,
) -> Option<crate::tenancy::keys::KeyLoadError> {
    let kept = kept_for(state, name)?;
    if keys_digest(keys) == kept {
        return None;
    }
    tracing::warn!(
        tenant = %name,
        "the keys read for a tenant are not the last ones the digests in force name for it: they \
         are not put in force (tenant_keys_not_in_force)"
    );
    Some(crate::tenancy::keys::KeyLoadError::NotInForce(format!(
        "tenant `{name}`: the keys read are not the last ones in force for it on the cluster; \
         put back the key files it had then, or take over with --accept-cluster-digests to \
         accept these keys"
    )))
}

/// Drop each kept digest whose tenant has keys in force now: a tenant with a kept digest is
/// given only keys of that digest ([`kept_refusal`]), so those are the last keys the cluster
/// enforced. A tenant disabled or removed keeps its digest until its name is retired
/// ([`forget_kept`]), so that enabling or adding it again with other keys is refused (a first
/// load would take any keys its files give, and make one for a missing file). A takeover reads
/// the kept digests from the digests in force, and an operator accepts other keys there. Called
/// by every change that gives a tenant keys or takes its entry away: it notes the keys in force
/// too ([`KeptKeys::enforced`]), on Postgres only: SQLite has no digests in force to hold a
/// tenant to.
///
/// Only under the keyring lock, which a test build checks. It reads the keyring and then
/// writes what it found for every tenant, so the keyring must not change in between: a keys
/// reload that holds a tenant notes its new digest and replaces its entry under that lock
/// ([`note_enforced`]), and a call beside it would write the old one back. A retire gives no
/// tenant keys and changes no entry, so it does not call this ([`forget_kept`] is its part).
pub(crate) fn prune_kept(state: &AppState) {
    #[cfg(test)]
    assert!(
        state.tenants().keyring_locked(),
        "prune_kept is called without the keyring lock"
    );
    let keyring = state.tenants().keyring();
    let mut kept = kept_digests(state);
    kept.last
        .retain(|name, _| !keyring.get(name).is_some_and(|e| e.keys().is_ok()));
    if !on_postgres(state) {
        return;
    }
    for (name, entry) in keyring.iter() {
        if let Ok(keys) = entry.keys() {
            kept.enforced.insert(name.clone(), keys_digest(&keys));
        }
    }
}

/// Drop the digest kept for the tenant `name`, if any: called once its name is retired (both
/// of the retire's records and its row written), as the digests in force no longer name it: by
/// the retire, or, when its outcome was unknown or its row was not written, by the next tenants
/// reload or takeover that reads the row as retired. A tenant served again under the name is taken only by an operator's act
/// and is not held to the retired tenant's keys. A kept digest exists on Postgres only, where
/// that act is the schema owner's step: the server checks no keys there, so the step itself has
/// to compare the keys with the last ones in force for the name. A retire whose records or row
/// may not be written keeps the digest.
pub(crate) fn forget_kept(state: &AppState, name: &str) {
    let mut kept = kept_digests(state);
    kept.last.remove(name);
    kept.enforced.remove(name);
}

/// The [`GUARD`] digest of `guard`: the SHA-256 of the file it was loaded from, [`NONE`]
/// without a guard.
pub(crate) fn guard_digest(guard: &crate::tenant::GuardInForce) -> String {
    guard.sha256.clone().unwrap_or_else(|| NONE.to_owned())
}

/// The `tls` set's digest: whether `[server.tls]` is set, its `client_certificates` and its
/// `key_exchange`, as read at start-up (a reload changes none of them). [`NONE`] without
/// `[server.tls]`. Not this node's certificate (see the module docs). The `key_exchange` of
/// `[outgoing_tls]` is in it too. The default `key_exchange` of either is left out, so the
/// digest is the one of a node of a version without the setting.
pub(crate) fn tls_digest(state: &AppState) -> String {
    tls_digest_of(
        state.main_tls.as_ref().map(|t| t.section()),
        attenuo_tls::outgoing(),
    )
}

fn tls_digest_of(
    section: Option<&crate::config::ServerTlsSection>,
    outgoing: attenuo_tls::KeyExchange,
) -> String {
    use crate::config::{ClientCertificates, KeyExchange};
    let outgoing = match outgoing {
        attenuo_tls::KeyExchange::PreferPostQuantum => "",
        attenuo_tls::KeyExchange::RequirePostQuantum => {
            "\noutgoing_tls key_exchange require_post_quantum"
        }
    };
    let Some(t) = section else {
        return if outgoing.is_empty() {
            NONE.to_owned()
        } else {
            sha_hex(format!("server.tls off{outgoing}").as_bytes())
        };
    };
    let certificates = match t.client_certificates {
        ClientCertificates::Off => "off",
        ClientCertificates::Optional => "optional",
    };
    let key_exchange = match t.key_exchange {
        KeyExchange::PreferPostQuantum => "",
        KeyExchange::RequirePostQuantum => "\nkey_exchange require_post_quantum",
    };
    sha_hex(
        format!("server.tls on\nclient_certificates {certificates}{key_exchange}{outgoing}")
            .as_bytes(),
    )
}

/// The SHA-256 of this node's own TLS certificate in force (hex); `None` without
/// `[server.tls]`. Reported, not compared.
pub(crate) fn own_certificate(state: &AppState) -> Option<String> {
    state
        .main_tls
        .as_ref()
        .map(|t| t.current().leaf_sha256_hex())
}

/// The digests of this node's files, read as the reloads read them, and the checkpoint keys
/// to check a signed record with.
pub(crate) struct OnDisk {
    pub(crate) digests: Digests,
    /// The checkpoint keys the `[issuer]` key files list; the keys in memory when the `keys`
    /// digest is [`UNCHECKED`] (the keys of an external signer, key files not read in time) or
    /// there is no config file.
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub(crate) keys: attenuo_audit::CheckpointKeys,
    /// The SHA-256 of the certificate `[server.tls] cert_pem_path` holds now (hex), as a TLS
    /// reload would read it, [`UNCHECKED`] when it was not read in time; `None` without
    /// `[server.tls]`. Reported, not compared.
    pub(crate) tls_certificate: Option<String>,
    /// What was not read within [`REPORT_READ_LIMIT`], with why: a set (its digest is
    /// [`UNCHECKED`]), [`TENANT_FILES`] (each tenant's digests are) or [`TLS_CERTIFICATE`].
    /// Without each tenant's key files, whose digests alone say so.
    pub(crate) unread: BTreeMap<&'static str, String>,
    /// Each tenant whose files could not be read, with why (its digest is [`UNREADABLE`]).
    pub(crate) tenant_errors: BTreeMap<String, String>,
    /// Each tenant whose files are at another place than this node's last reading of the tenants
    /// recorded ([`crate::tenancy::spec::TenantSpec::moved`]), by name: a mounted volume was
    /// written again since. No digest says it, since the names and the contents can be the same.
    pub(crate) tenants_moved: Vec<String>,
    /// The names with a directory here that no node of the cluster loads, because they are
    /// retired: they have no digest, as in the memory of a node that took over.
    pub(crate) retired_directories: std::collections::BTreeSet<String>,
    /// The sets a takeover may load otherwise than its files say ([`not_settled`]), so that
    /// whether it compares the digest shown here is not known before it.
    pub(crate) unsettled: std::collections::BTreeSet<String>,
    /// Why the platform guard's file could not be read (its digest is [`UNREADABLE`]), when
    /// it could not.
    pub(crate) guard_error: Option<String>,
    /// Each tenant whose key files could not be read, and `platform` when the platform chain's
    /// could not, with the error code of why (`key_file_unreadable`, `key_file_invalid`,
    /// `key_duplicate`, `keys_signer_failed`; its keys digest is [`UNREADABLE`]). A code
    /// only: no path, no `kid`, no key.
    pub(crate) key_errors: BTreeMap<String, &'static str>,
    /// The public keys of the platform key as its files hold them now (signing and retired),
    /// what a record of the digests in force is checked with in every report: a standby
    /// does not reload, so the key in its memory is the one it started with. `None` when they
    /// were not read (tenancy off, a Vault key, a read not ended in time) or cannot be.
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub(crate) platform_keys: Option<attenuo_audit::CheckpointKeys>,
}

impl OnDisk {
    /// The sets whose files differ from `in_force` ([`Digests::drift`]): what was not read
    /// counts on neither side. When the tenants' files were not read, that is every tenant,
    /// one that only `in_force` names too: whether this node's files have it is not known.
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    fn drift(&self, in_force: &Digests) -> Vec<String> {
        let tenants_read = !self.unread.contains_key(TENANT_FILES);
        let mut drift = self.digests.drift(in_force);
        drift.retain(|s| {
            tenants_read || !(s.starts_with(TENANT_PREFIX) || s.starts_with(TENANT_KEYS_PREFIX))
        });
        drift
    }

    /// Whether these digests are the ones a takeover of this node would compare, as far as a
    /// report can know: every file was read, and no set is [`unsettled`](Self::unsettled).
    #[cfg(feature = "postgres")]
    fn as_a_takeover_reads(&self) -> bool {
        let read = |d: &String| d != UNCHECKED && d != UNREADABLE;
        self.unread.is_empty() && self.unsettled.is_empty() && self.digests.0.values().all(read)
    }

    /// Whether this node did not read `set`.
    #[cfg(feature = "postgres")]
    fn unchecked(&self, set: &str) -> bool {
        self.digests.0.get(set).is_some_and(|d| d == UNCHECKED)
    }

    /// Whether the digests in force verify, from `ok`, their check with the keys of these
    /// files: not known (`None`) when it failed on a node that does not lead (`leads`) and the
    /// keys it takes (`needs`, [`keys_of`]) were not read ([`UNCHECKED`]: a key service or
    /// an HSM holds them, or their files were not read in time). The check then had the keys in
    /// memory, and a standby does not reload: after a rotation on the leader they are older than
    /// the record. The leader's are the keys in force, so there a failed check stays one.
    #[cfg(feature = "postgres")]
    fn verified(&self, ok: bool, needs: &[&str], leads: bool) -> Option<bool> {
        if !ok && !leads && needs.iter().any(|set| self.unchecked(set)) {
            tracing::warn!(
                "the digests in force do not verify with the keys in memory, and this node did \
                 not read its keys again (a key service or an HSM holds them, or their files did \
                 not answer in time): whether they verify is not known"
            );
            return None;
        }
        Some(ok)
    }

    /// Whether the ceiling `c` verifies under the `[issuer]` keys, as [`verified`](Self::verified)
    /// says for the digests in force.
    #[cfg(feature = "postgres")]
    fn ceiling_verified(&self, c: &attenuo_audit::KeyCeiling, leads: bool) -> Option<bool> {
        let ok = c.verify(&self.keys).is_ok();
        (ok || leads || !self.unchecked("keys")).then_some(ok)
    }

    /// The drift from `in_force`, the digests in force as recorded, `verified` as
    /// [`verified`](Self::verified) says: every set when they do not verify.
    #[cfg(feature = "postgres")]
    fn drift_from(&self, in_force: Option<&Digests>, verified: Option<bool>) -> Vec<String> {
        match in_force {
            Some(in_force) if verified != Some(false) => self.drift(in_force),
            _ => self.digests.all_sets(),
        }
    }

    /// As [`json`](Self::json), for this node's row: the digests as [`Digests::short_json`]
    /// has them, the first [`SHOWN_NAMES`] tenants with an error and how many more there are,
    /// and every text cut ([`cut`]). So the row has room for any number of tenants.
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    fn short_json(&self) -> Value {
        let mut v = self.digests.short_json();
        v["tls_certificate"] = json!(self.tls_certificate);
        let errors = |of: &mut dyn Iterator<Item = (&str, &str)>| {
            Value::Object(
                of.take(SHOWN_NAMES)
                    .map(|(n, e)| (n.to_owned(), json!({ "error": cut(e) })))
                    .collect(),
            )
        };
        let mut put = |name: &str, len: usize, of: Value| {
            if len > 0 {
                v[name] = of;
            }
            if len > SHOWN_NAMES {
                v[format!("{name}_left_out")] = json!(len - SHOWN_NAMES);
            }
        };
        let tenants = &self.tenant_errors;
        let mut of = tenants.iter().map(|(n, e)| (n.as_str(), e.as_str()));
        put("tenant_errors", tenants.len(), errors(&mut of));
        let moved = &self.tenants_moved;
        let first = json!(moved[..moved.len().min(SHOWN_NAMES)]);
        put("tenants_moved", moved.len(), first);
        let mut of = self.key_errors.iter().map(|(n, e)| (n.as_str(), *e));
        put("key_errors", self.key_errors.len(), errors(&mut of));
        // The sets, and what stands for all tenants: never one per tenant.
        let mut of = self.unread.iter().map(|(n, e)| (*n, e.as_str()));
        put("unread", self.unread.len(), errors(&mut of));
        let retired = &self.retired_directories;
        let first: Vec<&String> = retired.iter().take(SHOWN_NAMES).collect();
        put("retired_directories", retired.len(), json!(first));
        let unsettled = &self.unsettled;
        let first: Vec<&String> = unsettled.iter().take(SHOWN_NAMES).collect();
        put("unsettled", unsettled.len(), json!(first));
        if let Some(e) = &self.guard_error {
            v["guard_error"] = json!(cut(e));
        }
        v
    }

    fn json(&self) -> Value {
        let mut v = json!({
            "digests": self.digests.0,
            "combined": self.digests.combined(),
            "tls_certificate": self.tls_certificate,
        });
        if !self.tenant_errors.is_empty() {
            v["tenant_errors"] = json!(self
                .tenant_errors
                .iter()
                .map(|(n, e)| (n.clone(), json!({ "error": e })))
                .collect::<serde_json::Map<_, _>>());
        }
        if !self.tenants_moved.is_empty() {
            v["tenants_moved"] = json!(self.tenants_moved);
        }
        if !self.retired_directories.is_empty() {
            v["retired_directories"] = json!(self.retired_directories);
        }
        if !self.unsettled.is_empty() {
            v["unsettled"] = json!(self.unsettled);
        }
        if let Some(e) = &self.guard_error {
            v["guard_error"] = json!(e);
        }
        if !self.key_errors.is_empty() {
            v["key_errors"] = json!(self
                .key_errors
                .iter()
                .map(|(n, e)| (n.clone(), json!({ "error": e })))
                .collect::<serde_json::Map<_, _>>());
        }
        if !self.unread.is_empty() {
            v["unread"] = json!(self
                .unread
                .iter()
                .map(|(n, e)| ((*n).to_owned(), json!({ "error": e })))
                .collect::<serde_json::Map<_, _>>());
        }
        v
    }
}

/// The longest a report waits for one of its reads ([`on_disk`]). The reads of different sets
/// run side by side, and at most two follow each other (the config file, then the files it
/// names; the tenants' files, then side by side their key files, [`keys_on_disk`], and the check
/// of those that changed, [`refused_by_a_load`]), so all of them end
/// within twice this: `GET /admin/cluster` answers well inside the time a client or a load
/// balancer waits, and a node's row in `cluster_nodes` is written at least every 15 seconds
/// ([`REPORT_EVERY`] and twice this), as far as its files are concerned.
pub(crate) const REPORT_READ_LIMIT: std::time::Duration = std::time::Duration::from_secs(5);

/// What [`OnDisk::unread`] calls the files of the tenants, all read by one read.
const TENANT_FILES: &str = "tenants";

/// The name of the check of the tenants whose files changed ([`refused_by_a_load`]).
const CHANGED_TENANTS: &str = "changed tenants";

/// What [`OnDisk::unread`] calls the certificate of `[server.tls]`, as the report does.
const TLS_CERTIFICATE: &str = "tls_certificate";

/// Run `read`, a report's read of `what`, for at most [`REPORT_READ_LIMIT`]. It is counted
/// with the reads of the reloads ([`crate::reload_reads`]) under a name of its own, so reads
/// that never end are at most [`crate::reload_reads::MAX_UNENDED`] of one name however often
/// a report runs, and never keep a reload from reading the same file.
///
/// # Errors
///
/// Why there is no result: `read` is late, or too many earlier ones have not ended.
async fn read_for_report<T: Send + 'static>(
    state: &Arc<AppState>,
    what: &str,
    read: impl std::future::Future<Output = T> + Send + 'static,
) -> Result<T, String> {
    let what = format!("cluster report: {what}");
    #[cfg(test)]
    let read = {
        let held = crate::read_limits_tests::held(state, &what);
        async move {
            held.await;
            read.await
        }
    };
    state
        .reload_reads
        .within(&what, REPORT_READ_LIMIT, read)
        .await
}

/// Digests to put in place of those in memory, and what was not read in time.
#[derive(Default)]
struct Found {
    digests: Vec<(&'static str, String)>,
    unread: BTreeMap<&'static str, String>,
}

impl Found {
    fn set(&mut self, set: &'static str, digest: String) {
        self.digests.push((set, digest));
    }

    /// `set` was not read, for `why`.
    fn late(&mut self, set: &'static str, why: &str) {
        self.set(set, UNCHECKED.to_owned());
        self.unread.insert(set, why.to_owned());
    }
}

/// Read this node's files as the reloads do, and put nothing in force. A set the server
/// cannot reload (no config file, no `policy.policies_path`, no `[server.tls]`) has its
/// digest in memory: nothing can change it. The keys of an external signer are
/// [`UNCHECKED`] (reading them connects to it, or opens a session with the HSM), and so is a set
/// whose files were not read within [`REPORT_READ_LIMIT`]: it holds up no other set, and
/// [`OnDisk::unread`] names it.
///
/// # Errors
///
/// A file that cannot be read or that a reload would refuse, as text.
pub(crate) async fn on_disk(state: &Arc<AppState>) -> Result<OnDisk, String> {
    let mut d = in_memory(state);
    // The files name no last keys of a tenant that is off: only the record in force does.
    d.drop_kept();
    // What the last load refused, taken before the files are read: they are then as that load
    // read them, or newer.
    let takeover = state.leadership.refusals().takeover.clone();
    let refused = takeover.unwrap_or_else(|| LoadRefusals::in_memory(state));
    let (policies, config, tenants, tls_certificate) = tokio::join!(
        policies_on_disk(state),
        config_on_disk(state),
        tenancy_on_disk(state),
        certificate_on_disk(state),
    );
    let policies = policies?;
    let (config, keys) = config?;
    let tenants = tenants?;
    let mut unread = BTreeMap::new();
    for found in [policies, config] {
        for (set, digest) in found.digests {
            d.set(set, digest);
        }
        unread.extend(found.unread);
    }
    let mut on_disk = OnDisk {
        digests: d,
        keys,
        tls_certificate: None,
        tenant_errors: BTreeMap::new(),
        tenants_moved: Vec::new(),
        retired_directories: std::collections::BTreeSet::new(),
        unsettled: std::collections::BTreeSet::new(),
        guard_error: None,
        key_errors: BTreeMap::new(),
        platform_keys: None,
        unread,
    };
    if let Some(tenants) = tenants {
        let (source, enabled) = (Arc::clone(&tenants.tenancy), tenants.enabled());
        let would_refuse = tenants.would_refuse.clone();
        tenants.put_in(&mut on_disk, state.tenant_file_key());
        let (source, files) = (source.key_source(), &on_disk.digests);
        let seen = state.leadership.refusals().seen(&refused, files);
        let memory = in_memory(state);
        let loads = Loads {
            by_the_last: &refused,
            seen: &seen,
            by_the_next: &would_refuse,
        };
        on_disk.unsettled = not_settled(source, &loads, &enabled, files, &memory);
    }
    // The `tls` set is the settings read at start-up (a reload changes none of them); the
    // certificate is read, as a reload would, to report it and to find a file it would refuse.
    on_disk.tls_certificate = match tls_certificate {
        None => None,
        Some(Ok(read)) => Some(read?),
        Some(Err(why)) => {
            on_disk.unread.insert(TLS_CERTIFICATE, why);
            Some(UNCHECKED.to_owned())
        }
    };
    Ok(on_disk)
}

/// The tenants, by name, that a load refused: what a takeover that reads the same files refuses
/// too, so that what it compares for them is not what their files say.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct LoadRefusals {
    /// When the load read the tenants directory: another load has another time.
    at: Option<time::OffsetDateTime>,
    /// Refused their files: the load kept what was in memory, or nothing.
    files: std::collections::BTreeSet<String>,
    /// Refused their keys as another's, so with none ([`tenant_keys_digest`]: [`NOKEY`] for a
    /// tenant with an entry in the keyring).
    keys: std::collections::BTreeSet<String>,
}

impl LoadRefusals {
    /// Those of the load that gave `tenants` and `keyring`, with keys from `source`.
    fn of(
        source: &crate::tenancy::keys::KeySource,
        tenants: &crate::tenancy::Tenants,
        keyring: &crate::tenancy::keys::Keyring,
    ) -> Self {
        let files = tenants.entries.iter();
        let files = files.filter(|(_, e)| e.last_error.is_some());
        let keys = keyring.iter();
        let keys = keys.filter(|(name, entry)| {
            has_key(source, name) && tenant_keys_digest(source, name, entry) == NOKEY
        });
        Self {
            at: tenants.scanned_at,
            files: files.map(|(name, _)| name.clone()).collect(),
            keys: keys.map(|(name, _)| name.clone()).collect(),
        }
    }

    /// Those of the tenants in force in `state`, none without tenancy.
    fn in_memory(state: &AppState) -> Self {
        state.tenancy().map_or_else(Self::default, |tenancy| {
            let (tenants, keyring) = (state.tenants().others(), state.tenants().keyring());
            Self::of(tenancy.key_source(), &tenants, &keyring)
        })
    }
}

/// What a node keeps of refusals for its report (`Leadership::refusals`).
#[derive(Debug, Default)]
pub(crate) struct Refusals {
    /// The value that would have accepted this node's files at its last refused takeover
    /// (`<combined>@<epoch>.<seq>`, as its log line printed it).
    pub(crate) value: Option<DigestOverride>,
    /// What the load of that takeover refused. The takeover put back what was in memory before
    /// it, which does not say so.
    pub(crate) takeover: Option<LoadRefusals>,
    /// The digests of the tenants' files and keys, and of the platform key, as the first report
    /// after a load that refused some found them, with what it refused.
    seen: (LoadRefusals, BTreeMap<String, String>),
}

impl Refusals {
    /// The digests `files` had at the first report after the load that refused `load`. A digest
    /// not read then is the one of the first report that read it.
    fn seen(&mut self, load: &LoadRefusals, files: &Digests) -> BTreeMap<String, String> {
        if self.seen.0 != *load {
            self.seen = (load.clone(), BTreeMap::new());
        }
        for (set, digest) in &files.0 {
            let of_a_load = set.starts_with(TENANT_PREFIX) || is_a_chains_key(set);
            if of_a_load && digest != UNCHECKED && !self.seen.1.contains_key(set) {
                self.seen.1.insert(set.clone(), digest.clone());
            }
        }
        self.seen.1.clone()
    }
}

/// Whether `set` is the keys of a tenant or of the platform chain.
fn is_a_chains_key(set: &str) -> bool {
    set == PLATFORM_KEYS || set.starts_with(TENANT_KEYS_PREFIX)
}

/// What loads say of the files of a report, for [`not_settled`].
struct Loads<'a> {
    /// What the last load refused.
    by_the_last: &'a LoadRefusals,
    /// The digests of the files that load refused ([`Refusals::seen`]): files that changed since
    /// are as any others.
    seen: &'a BTreeMap<String, String>,
    /// The tenants whose files are not those in memory and that a load would refuse now, or of
    /// which that is not known ([`refused_by_a_load`]).
    by_the_next: &'a std::collections::BTreeSet<String>,
}

/// The sets of `files` that a takeover may load otherwise ([`OnDisk::unsettled`]), after a load
/// that left `memory`. `enabled` are the tenants the files enable.
///
/// - `tenant:<name>` of a tenant whose files were refused, or would be, unless their digest is
///   the one in `memory`. A takeover that refuses them keeps what is in memory, and one that
///   takes them has their digest. With nothing in memory a refusal gives the tenant no keys
///   either: `tenant-keys:<name>` too.
/// - `tenant-keys:<name>` of an enabled tenant whose keys were refused as another's, or that has
///   no signing key file (a takeover makes none for a tenant that had keys: it is held to the
///   keys in force). Keys refused as another's may be put right in the other's files, so a
///   change of any counts.
fn not_settled(
    source: &crate::tenancy::keys::KeySource,
    loads: &Loads<'_>,
    enabled: &[String],
    files: &Digests,
    memory: &Digests,
) -> std::collections::BTreeSet<String> {
    let Loads {
        by_the_last: refused,
        seen,
        by_the_next,
    } = *loads;
    let changed = |set: &str| match files.of(set) {
        Some(UNCHECKED) => false,
        now => seen.get(set).is_some_and(|then| now != Some(then)),
    };
    let mut keys = seen.keys().filter(|set| is_a_chains_key(set));
    let keys_changed = keys.any(|set| changed(set));
    let mut sets = std::collections::BTreeSet::new();
    for name in refused.files.union(by_the_next) {
        let set = format!("{TENANT_PREFIX}{name}");
        let (Some(file), held) = (files.of(&set), memory.of(&set)) else {
            continue;
        };
        let refused = by_the_next.contains(name) || !changed(&set);
        if same_digest(Some(file), held) || !refused {
            continue;
        }
        let keys = format!("{TENANT_KEYS_PREFIX}{name}");
        if held.is_none() && files.of(&keys).is_some() {
            sets.insert(keys);
        }
        sets.insert(set);
    }
    for name in enabled.iter().filter(|name| has_key(source, name)) {
        let set = format!("{TENANT_KEYS_PREFIX}{name}");
        let refused = refused.keys.contains(name) && !keys_changed;
        if refused || files.of(&set) == Some(NOKEY) {
            sets.insert(set);
        }
    }
    sets
}

/// The policy file of [`on_disk`]: nothing without `policy.policies_path`.
async fn policies_on_disk(state: &Arc<AppState>) -> Result<Found, String> {
    let mut found = Found::default();
    let Some(path) = state.tenants().default_tenant().policies_path.clone() else {
        return Ok(found);
    };
    let shown = path.display().to_string();
    let what = format!("policies {shown}");
    let read = read_for_report(state, &what, async move {
        tokio::fs::read_to_string(&path).await
    });
    match read.await {
        Ok(Ok(text)) => found.set("policies", sha_hex(text.as_bytes())),
        Ok(Err(e)) => return Err(format!("policies: reading {shown}: {e}")),
        Err(why) => found.late("policies", &why),
    }
    Ok(found)
}

/// The sets of [`on_disk`] that the config file gives (the keys, the operators, the console's
/// role mappings, the agents and PEPs), nothing without one; and the checkpoint keys its key
/// files list, those in memory when they were not read (as the platform chain's:
/// [`check_in_force_with`]): the keys of an external signer, and key files that are late.
async fn config_on_disk(
    state: &Arc<AppState>,
) -> Result<(Found, attenuo_audit::CheckpointKeys), String> {
    let mut found = Found::default();
    let tenant = state.tenants().default_tenant();
    // Taken where they are needed, not before the reads: a keys reload can end meanwhile.
    let in_memory = || tenant.keys().checkpoint_keys.clone();
    let Some(path) = state.config_path.clone() else {
        return Ok((found, in_memory()));
    };
    let shown = path.display().to_string();
    let what = format!("config {shown}");
    let read = read_for_report(state, &what, async move {
        tokio::fs::read_to_string(&path).await
    });
    let text = match read.await {
        Ok(text) => text.map_err(|e| format!("reading {shown}: {e}"))?,
        Err(why) => {
            for set in ["keys", "operators", "agents"] {
                found.late(set, &why);
            }
            if state.console_oidc().is_some() {
                found.late(CONSOLE_ROLES, &why);
            }
            return Ok((found, in_memory()));
        }
    };
    let (file, _) = crate::config::Config::reparse_with_overrides(&text, std::env::vars_os())
        .map_err(|e| format!("keys: {e:#}"))?;
    // Keys: as the keys reload reads them.
    crate::routes::keys::check_source(state, &file.issuer).map_err(|e| format!("keys: {e:#}"))?;
    let external = crate::external_signer::ExternalKey::of(&file.issuer);
    let key_files = match (external, &file.issuer.private_key_pem_path) {
        // Reading the keys of an external signer connects to it, or opens a session with the
        // HSM: not between takeovers.
        (Some(_), _) => None,
        (None, Some(signing)) => Some((
            signing.clone(),
            crate::issuer_keys::RetiredKeyFiles::of(&file.issuer),
        )),
        (None, None) => {
            return Err("keys: the file sets no [issuer] private_key_pem_path".into());
        }
    };
    let issuer = tenant.keys().issuer.config().clone();
    let read_keys = async {
        let (signing, retired) = key_files?;
        // The name is of these files: reads of others that hang do not refuse this one.
        let what = crate::reload_reads::of_file("keys", &format!("{signing:?} {retired:?}"));
        let read = read_for_report(state, &what, async move {
            crate::issuer_keys::read_key_files(issuer, &signing, &retired).await
        });
        Some(read.await)
    };
    // Agents and PEPs: as the agents reload checks them (it reads the CA files and CRLs).
    // The name is of those files, not of the whole config file, which may change often while
    // one of them hangs.
    let what = crate::reload_reads::of_file("agents", &client_files(&file));
    let (reader, rules) = (Arc::clone(state), Arc::clone(tenant));
    let (agents, peps) = (file.agents.clone(), file.peps.clone());
    let read_clients = read_for_report(state, &what, async move {
        reader
            .blocking(move |s| rules.client_rules.check(&agents, &peps, s.now()))
            .await
    });
    let (read_keys, clients) = tokio::join!(read_keys, read_clients);
    let keys = match read_keys {
        None => {
            found.set("keys", UNCHECKED.to_owned());
            in_memory()
        }
        Some(Ok(issuer)) => {
            let issuer = issuer.map_err(|e| format!("keys: {e}"))?;
            let read =
                crate::issuer_keys::IssuerKeys::new(issuer).map_err(|e| format!("keys: {e:#}"))?;
            found.set("keys", keys_digest(&read));
            read.checkpoint_keys.clone()
        }
        Some(Err(why)) => {
            found.late("keys", &why);
            in_memory()
        }
    };
    // Operators: as the operators reload reads them.
    let operators = crate::operators::operators_from_toml(&text)
        .and_then(|ops| state.admin_credentials.snapshot().with_operators(&ops))
        .map_err(|e| format!("operators: {e:#}"))?;
    found.set("operators", operators.fingerprint());
    // The console's role mappings: as the operators reload reads them. A file without
    // `[admin_ui.oidc]` keeps the mappings in force (turning sign-in off takes a restart).
    // The provider's tokens the same, with `[admin_ui.scim]` on.
    if let Some(oidc) = state.console_oidc() {
        let read = crate::console_oidc::reload::ReadAgain::from_toml(oidc, &text)
            .and_then(|r| r.check_apart(oidc, &operators).map(|()| r))
            .map_err(|e| format!("operators: {e:#}"))?;
        if let Some(digest) = read.digest(oidc) {
            found.set(CONSOLE_ROLES, digest);
        }
    }
    match clients {
        Ok(clients) => {
            let clients = clients.map_err(|e| format!("agents: {e:#}"))?.0;
            found.set("agents", agents_digest(&clients));
        }
        Err(why) => found.late("agents", &why),
    }
    Ok((found, keys))
}

/// The paths of the files that the check of the agents and PEPs of `file` reads, as text.
fn client_files(file: &crate::config::Config) -> String {
    let paths: std::collections::BTreeSet<String> = file
        .agents
        .iter()
        .chain(&file.peps)
        .map(|c| {
            let read = (
                &c.ca_pem_path,
                &c.tls_client_ca_pem_path,
                &c.tls_client_crl_paths,
                &c.tls_client_crl_issuer_pem_path,
                &c.tls_client_spiffe_bundle_ca_pem_path,
                &c.tls_client_spiffe_bundle_bootstrap_path,
                &c.tls_client_spiffe_bundle_state_path,
            );
            format!("{read:?}")
        })
        .collect();
    format!("{paths:?}")
}

/// The certificate of [`on_disk`], `None` without `[server.tls]`: its SHA-256, or why a reload
/// would refuse the files; the outer error is why they were not read in time.
async fn certificate_on_disk(
    state: &Arc<AppState>,
) -> Option<Result<Result<String, String>, String>> {
    let tls = state.main_tls.clone()?;
    let reader = Arc::clone(state);
    let read = read_for_report(state, crate::tls::SERVER_TLS, async move {
        reader
            .blocking(move |s| tls.read_new(s.now()).map(|m| m.leaf_sha256_hex()))
            .await
            .map_err(|e| format!("tls: {}", e.reload_message()))
    });
    Some(read.await)
}

/// What [`on_disk`] reads with `[tenancy]` on.
struct TenancyFound {
    /// The guard's digest, or why its file cannot be read; the outer error is why it was not
    /// read in time.
    guard: Result<Result<String, String>, String>,
    /// Each tenant directory found, without those in `retired`; the error is why they were not
    /// read in time, or that the retired names are not known.
    tenants: Result<crate::tenancy::FilesStates, String>,
    /// As [`OnDisk::tenants_moved`].
    moved: Vec<String>,
    /// The retired names with a directory ([`OnDisk::retired_directories`]).
    retired: std::collections::BTreeSet<String>,
    /// The keys digests ([`keys_on_disk`]).
    keys: BTreeMap<String, Result<String, &'static str>>,
    platform_keys: Option<attenuo_audit::CheckpointKeys>,
    /// The tenants whose files a load would refuse ([`refused_by_a_load`]).
    would_refuse: std::collections::BTreeSet<String>,
    tenancy: Arc<crate::tenancy::Tenancy>,
}

/// The guard, the tenants' files and their key files; `None` without `[tenancy]`.
async fn tenancy_on_disk(state: &Arc<AppState>) -> Result<Option<TenancyFound>, String> {
    let Some(tenancy) = state.tenancy().cloned() else {
        return Ok(None);
    };
    // The platform guard: the bytes of `guard_policies` as a guard reload reads them (the
    // same path checks and bound), nothing parsed.
    let (reader, reading) = (Arc::clone(state), Arc::clone(&tenancy));
    let guard = read_for_report(state, GUARD, async move {
        reader
            .blocking(move |_| crate::tenancy::guard::file_digest(&reading))
            .await
    });
    // The tenants: the digest of each tenant directory's bytes (`tenant.toml` and the files
    // it names, through the path rule), with nothing validated or built: this runs every few
    // seconds. Then the keys: each tenant's, and the platform chain's, as their files are now;
    // the platform chain's alone when the tenants' files were not read.
    let tenants = async {
        let (reader, reading) = (Arc::clone(state), Arc::clone(&tenancy));
        let read = read_for_report(state, TENANT_FILES, async move {
            reader.blocking(move |_| reading.files_states()).await
        });
        let (read, names) = tokio::join!(read, retired_for_report(state));
        let tenants = match read {
            Ok(found) => Ok(found.map_err(|e| format!("tenants: {e}"))?),
            Err(why) => Err(why),
        };
        let (tenants, retired) = without_retired(tenants, names);
        let none = BTreeMap::new();
        let found = tenants.as_ref().unwrap_or(&none);
        let (keys, would_refuse) = tokio::join!(
            keys_on_disk(state, &tenancy, found),
            refused_by_a_load(state, &tenancy, found, &retired),
        );
        Ok::<_, String>((tenants, retired, keys, would_refuse))
    };
    // The tenants as they are before their files are looked at.
    let loaded = state.tenants().others();
    let (guard, tenants) = tokio::join!(guard, tenants);
    let (tenants, retired, (keys, platform_keys), would_refuse) = tenants?;
    let moved = |(name, files): (&String, &Result<crate::tenancy::spec::FilesState, String>)| {
        let spec = loaded.entries.get(name)?.spec.as_ref()?;
        (spec.moved(&files.as_ref().ok()?.places)?).then(|| name.clone())
    };
    let moved = tenants.iter().flatten().filter_map(moved).collect();
    Ok(Some(TenancyFound {
        guard,
        tenants,
        moved,
        retired,
        keys,
        platform_keys,
        would_refuse,
        tenancy,
    }))
}

/// The tenants of `found` whose files are not those in memory and that a tenants reload would
/// refuse, with the guard on disk, or of which that is not known: their check was late or has not
/// begun, or the files changed meanwhile ([`crate::tenancy::report_checks`]).
/// `retired` are the other tenants with a directory. None without a cluster: no other node takes over.
async fn refused_by_a_load(
    state: &Arc<AppState>,
    tenancy: &Arc<crate::tenancy::Tenancy>,
    found: &crate::tenancy::FilesStates,
    retired: &std::collections::BTreeSet<String>,
) -> std::collections::BTreeSet<String> {
    use crate::tenancy::report_checks;
    if state.leadership.is_single() {
        return std::collections::BTreeSet::new();
    }
    let held = state.tenants().others();
    let mut refused = report_checks::unfit(found, retired, &held, tenancy);
    let changed = report_checks::changed(found, &held);
    if changed.is_empty() {
        return refused;
    }
    let all = changed.keys().cloned().collect();
    let (checker, checking) = (Arc::clone(state), Arc::clone(tenancy));
    let check = read_for_report(state, CHANGED_TENANTS, async move {
        checker
            .blocking(move |s| report_checks::refused(s, &checking, &changed))
            .await
    });
    refused.extend(check.await.unwrap_or(all));
    refused
}

/// The retired names, whose directories no node of a cluster loads (on Postgres only the schema
/// owner's step serves the name again); none without a cluster. The error is why they are not
/// known: the database does not answer, or not within [`REPORT_READ_LIMIT`].
async fn retired_for_report(
    state: &Arc<AppState>,
) -> Result<std::collections::BTreeSet<String>, String> {
    #[cfg(feature = "postgres")]
    if state.leadership.cluster_store().is_some() {
        let reader = Arc::clone(state);
        let read = read_for_report(state, "retired names", async move {
            reader.blocking(crate::tenancy::names::retired_names).await
        });
        return read
            .await
            .and_then(|names| names.map_err(|e| e.to_string()))
            .map_err(|e| format!("the retired names could not be read: {e}"));
    }
    let _ = state;
    Ok(std::collections::BTreeSet::new())
}

/// `found` without the directories of the names `retired`, and those of these names that have
/// one. The last leader has no digest of such a directory in force, and a takeover has none
/// either. When the names are not known it is not known which directories count, so none was
/// read.
fn without_retired(
    found: Result<crate::tenancy::FilesStates, String>,
    retired: Result<std::collections::BTreeSet<String>, String>,
) -> (
    Result<crate::tenancy::FilesStates, String>,
    std::collections::BTreeSet<String>,
) {
    match (found, retired) {
        (Ok(mut found), Ok(mut retired)) => {
            retired.retain(|name| found.remove(name).is_some());
            (Ok(found), retired)
        }
        (Err(why), _) | (_, Err(why)) => (Err(why), std::collections::BTreeSet::new()),
    }
}

impl TenancyFound {
    /// The tenants whose files enable them.
    fn enabled(&self) -> Vec<String> {
        let found = self.tenants.iter().flatten();
        let on = found.filter(|(_, files)| files.as_ref().is_ok_and(|state| state.enabled));
        on.map(|(name, _)| name.clone()).collect()
    }

    /// Put what was found in `on_disk`, whose digests are those in memory, each tenant's as it
    /// is shown on the store whose key is `key`, as those in memory are. Without the key none can
    /// be shown, and each is unreadable.
    fn put_in(self, on_disk: &mut OnDisk, key: Option<&attenuo_audit::TenantFileKey>) {
        let d = &mut on_disk.digests;
        // A guard file that cannot be read is `unreadable`, with why, and the rest is still
        // reported: it differs from every digest a leader records, so a takeover is refused
        // all the same.
        let guard = match self.guard {
            Ok(Ok(digest)) => digest,
            Ok(Err(e)) => {
                on_disk.guard_error = Some(e);
                UNREADABLE.to_owned()
            }
            Err(why) => {
                on_disk.unread.insert(GUARD, why);
                UNCHECKED.to_owned()
            }
        };
        d.set(GUARD, guard);
        let of_tenants =
            |k: &str| k.starts_with(TENANT_PREFIX) || k.starts_with(TENANT_KEYS_PREFIX);
        match self.tenants {
            Ok(tenants) => {
                d.0.retain(|k, _| !of_tenants(k));
                // A tenant whose files cannot be read is `unreadable`, with why.
                for (name, files) in tenants {
                    let shown = files.and_then(|state| {
                        let id = attenuo_core::TenantId::parse(&name).map_err(|e| e.to_string())?;
                        let key =
                            key.ok_or("the store's key for the tenants' files is not known")?;
                        Ok(state.files.shown(key, &id).digest())
                    });
                    let digest = shown.unwrap_or_else(|e| {
                        let why = crate::tenancy::admin::scrub(&self.tenancy, &e);
                        on_disk.tenant_errors.insert(name.clone(), why);
                        UNREADABLE.to_owned()
                    });
                    d.set(&format!("{TENANT_PREFIX}{name}"), digest);
                }
            }
            // Which tenants the files have is not known: those in memory, each not read.
            Err(why) => {
                for (_, digest) in d.0.iter_mut().filter(|(k, _)| of_tenants(k)) {
                    UNCHECKED.clone_into(digest);
                }
                on_disk.unread.insert(TENANT_FILES, why);
            }
        }
        for (name, read) in self.keys {
            let digest = read.unwrap_or_else(|code| {
                on_disk.key_errors.insert(name.clone(), code);
                UNREADABLE.to_owned()
            });
            if name == attenuo_core::tenant::PLATFORM {
                // With Vault it is never read between takeovers.
                if digest == UNCHECKED && !self.tenancy.key_source().is_vault() {
                    let why = "its key files were not read in time".to_owned();
                    on_disk.unread.insert(PLATFORM_KEYS, why);
                }
                d.set(PLATFORM_KEYS, digest);
            } else {
                d.set(&format!("{TENANT_KEYS_PREFIX}{name}"), digest);
            }
        }
        on_disk.tenants_moved = self.moved;
        on_disk.platform_keys = self.platform_keys;
        on_disk.retired_directories = self.retired;
    }
}

/// The keys digests of this node's key files, as they are on disk now: for each tenant of
/// `found` (the tenants directory read now), the digest of its key files when its
/// `tenant.toml` enables it, [`NOKEY`] when it disables it or there is no signing key file,
/// [`UNREADABLE`] when its `tenant.toml` cannot be read (said in `tenant_errors`) or, with the
/// error code of why, when its key files cannot be read; then the platform chain's, under the
/// name `platform`. With Vault, [`UNCHECKED`] for a key with a pin (reading it connects to
/// Vault) and [`NOKEY`] for one without.
///
/// Bounded, as this runs every few seconds and at each `GET /admin/cluster`: only an enabled
/// tenant's files are read, at most [`crate::tenancy::key_reload::KEY_READS_AT_ONCE`] at a
/// time and all within [`crate::tenancy::key_reload::KEY_READ_DEADLINE`]; a read not ended by
/// then is [`UNCHECKED`], and goes on on its thread. A tenant whose files a read of an earlier
/// report still reads is [`UNCHECKED`] too, and not read again, so late reads never pile up.
/// A key is never made here, and only `kid`s and public keys leave a read, never a private
/// key. With the digests, the public keys of the platform key read, if it was.
async fn keys_on_disk(
    state: &Arc<AppState>,
    tenancy: &Arc<crate::tenancy::Tenancy>,
    found: &crate::tenancy::FilesStates,
) -> (
    BTreeMap<String, Result<String, &'static str>>,
    Option<attenuo_audit::CheckpointKeys>,
) {
    use crate::tenancy::key_reload::{KEY_READS_AT_ONCE, KEY_READ_DEADLINE};
    let (mut out, to_read) = keys_to_read(tenancy.key_source(), found);
    #[cfg(not(test))]
    let deadline = KEY_READ_DEADLINE;
    #[cfg(test)]
    let deadline = tenancy
        .report_key_reads_deadline
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .unwrap_or(KEY_READ_DEADLINE);
    let permits = Arc::new(tokio::sync::Semaphore::new(KEY_READS_AT_ONCE));
    let mut reads = tokio::task::JoinSet::new();
    for name in to_read {
        // Not read until a read ends with its digest.
        out.insert(name.clone(), Ok(UNCHECKED.to_owned()));
        let Some(reading) = ReportKeyRead::start(tenancy, &name) else {
            continue;
        };
        let (state, permits) = (Arc::clone(state), Arc::clone(&permits));
        reads.spawn(async move {
            let _permit = permits.acquire_owned().await;
            state
                .blocking(move |s| (reading.name.clone(), reading.read(&s.metrics)))
                .await
        });
    }
    let until = tokio::time::Instant::now() + deadline;
    let mut platform = None;
    loop {
        match tokio::time::timeout_at(until, reads.join_next()).await {
            Ok(Some(Ok((name, read)))) => {
                out.insert(
                    name,
                    read.map(|(digest, keys)| {
                        platform = platform.take().or(keys);
                        digest
                    }),
                );
            }
            // A read that panicked: its tenant stays not read.
            Ok(Some(Err(_))) => {}
            Ok(None) => break,
            Err(_) => {
                reads.abort_all();
                break;
            }
        }
    }
    (out, platform)
}

/// The keys digests of [`keys_on_disk`] that need no read, and the names whose key files it
/// reads (each enabled tenant's and the platform chain's, with key files).
fn keys_to_read(
    source: &crate::tenancy::keys::KeySource,
    found: &crate::tenancy::FilesStates,
) -> (BTreeMap<String, Result<String, &'static str>>, Vec<String>) {
    let platform = attenuo_core::tenant::PLATFORM;
    let mut out: BTreeMap<String, Result<String, &'static str>> = BTreeMap::new();
    let mut to_read = Vec::new();
    // What a Vault key is on disk: not read.
    let vault = |tenant: &attenuo_core::TenantId| {
        if source.vault_pin(tenant).is_some() {
            UNCHECKED.to_owned()
        } else {
            NOKEY.to_owned()
        }
    };
    for (name, files) in found {
        let enabled = files.as_ref().map(|state| state.enabled);
        let digest = match (enabled, attenuo_core::TenantId::parse(name)) {
            (Ok(false), _) => NOKEY.to_owned(),
            // The tenant's own files cannot be read (said in `tenant_errors`).
            (Err(_), _) | (Ok(_), Err(_)) => UNREADABLE.to_owned(),
            (Ok(true), Ok(tenant)) if source.is_vault() => vault(&tenant),
            (Ok(true), Ok(_)) => {
                to_read.push(name.clone());
                continue;
            }
        };
        out.insert(name.clone(), Ok(digest));
    }
    if source.is_vault() {
        out.insert(
            platform.to_owned(),
            Ok(vault(&attenuo_core::TenantId::platform())),
        );
    } else {
        to_read.push(platform.to_owned());
    }
    (out, to_read)
}

/// A cluster report's read of one tenant's key files (or the platform chain's, `platform`),
/// in [`crate::tenancy::Tenancy::report_key_reads`] while it lives: dropped when the read ends,
/// or when it is given up before it began.
struct ReportKeyRead {
    tenancy: Arc<crate::tenancy::Tenancy>,
    name: String,
}

impl ReportKeyRead {
    /// The read of `name`'s key files, `None` while an earlier one still runs.
    fn start(tenancy: &Arc<crate::tenancy::Tenancy>, name: &str) -> Option<Self> {
        tenancy
            .report_key_reads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(name.to_owned())
            .then(|| Self {
                tenancy: Arc::clone(tenancy),
                name: name.to_owned(),
            })
    }

    /// Read the key files (blocking): their keys digest, [`NOKEY`] with no signing key file, or
    /// the error code of why they cannot be read; with the digest, the platform key's public
    /// keys when these are the platform chain's files.
    fn read(
        &self,
        metrics: &Arc<crate::metrics::Metrics>,
    ) -> Result<(String, Option<attenuo_audit::CheckpointKeys>), &'static str> {
        #[cfg(test)]
        {
            let hook = self
                .tenancy
                .before_report_key_read
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if let Some(h) = hook {
                h(&self.name);
            }
        }
        let source = self.tenancy.key_source();
        let config = crate::state::issuer_config(self.tenancy.platform())
            .map_err(|_| "keys_signer_failed")?;
        let read = if self.name == attenuo_core::tenant::PLATFORM {
            source.read_platform(config, metrics)
        } else {
            let tenant =
                attenuo_core::TenantId::parse(&self.name).map_err(|_| "key_file_unreadable")?;
            source
                .read_files_for_report(&tenant, config)
                .unwrap_or(Ok(None))
        };
        let platform = self.name == attenuo_core::tenant::PLATFORM;
        match read {
            Ok(None) => Ok((NOKEY.to_owned(), None)),
            Ok(Some(keys)) => Ok((
                keys_digest(&keys),
                platform.then(|| keys.checkpoint_keys.clone()),
            )),
            Err(e) => Err(e.code()),
        }
    }
}

impl Drop for ReportKeyRead {
    fn drop(&mut self) {
        self.tenancy
            .report_key_reads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.name);
    }
}

/// The rollback checks of a takeover (ADR-0037 section 7, plan PR 8), its first step after
/// [`check_versions`], before the DPoP fence, the reload and any record: the full check
/// against the sink's newest checkpoint and the export cursors. `Ok` with what the promotion
/// record says of them (`rollback_check`), `None` without the cluster tables (nothing to
/// check). A rollback is kept for good (the node never leads again in this process); a check
/// that could not be made refuses this takeover only. Nothing is written on a refusal: the
/// database is behind what was attested, and a record would be chained onto it.
///
/// # Errors
///
/// Why the takeover may not go on, as text.
pub(crate) async fn takeover_rollback_check(
    state: &Arc<AppState>,
) -> Result<Option<Value>, String> {
    #[cfg(feature = "postgres")]
    if state.leadership.cluster_store().is_some() {
        return rollback_checks(state).await.map(Some);
    }
    let _ = state;
    Ok(None)
}

#[cfg(feature = "postgres")]
async fn rollback_checks(state: &Arc<AppState>) -> Result<Value, String> {
    use attenuo_audit::RollbackVerdict;
    let facts = state.leadership.replication_facts().unwrap_or_default();
    let Some(check) = state.leadership.full_check().cloned() else {
        // Fail closed: a node on Postgres always has one (`AppState::from_config_on_postgres`).
        return Err("the full rollback check is not set: the takeover is refused".into());
    };
    let out = state
        .blocking(move |_| check.run(crate::rollback::When::Takeover))
        .await;
    match out {
        Ok(seq) => Ok(json!({
            "result": "ok",
            "replication": facts.mode.map(attenuo_audit::ReplicationMode::as_str),
            "rollback_reference": facts.reference.as_str(),
            "reference": facts.reference_kind,
            "reference_seq": seq,
        })),
        Err(RollbackVerdict::Rollback(why)) => {
            state.leadership.found_rollback(&why);
            Err(format!("{}: {why}", crate::rollback::ROLLBACK_DETECTED))
        }
        Err(RollbackVerdict::Unavailable(why)) => Err(format!(
            "the rollback check could not be made, so the takeover is refused: {why}"
        )),
    }
}

/// Tells the chains that a takeover's full rollback check passed with no key
/// (`crate::rollback::FullCheck::tell_keyless`) when it is dropped. The node may have waited as a
/// standby since before a tenant was added, disabled or enabled, so the takeover drops it after
/// its reload, which has read the tenants and their keys. A takeover that ends before drops it as
/// it ends. When its time ran out during the check, that run tells the chains as it ends
/// (or leaves them to the next takeover, if that one has begun).
pub(crate) struct KeylessToTell(
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))] Arc<AppState>,
);

impl KeylessToTell {
    /// Made before the check: a run that finds none waiting tells its chains itself.
    pub(crate) fn new(state: &Arc<AppState>) -> Self {
        #[cfg(feature = "postgres")]
        if let Some(check) = state.leadership.full_check() {
            check.keep_keyless();
        }
        Self(Arc::clone(state))
    }
}

impl Drop for KeylessToTell {
    fn drop(&mut self) {
        #[cfg(feature = "postgres")]
        if let Some(check) = self.0.leadership.full_check() {
            check.tell_keyless();
        }
    }
}

/// How a record held back during a takeover is written once the promotion record is in,
/// where the takeover has no cluster tables (on Postgres it goes into the promotion record).
pub(crate) enum Held {
    /// As [`crate::routes::audit_admin`] writes it: a failure to write it fails the takeover.
    Strict {
        /// The record's arguments (the record keeps only their digest).
        arguments: Value,
    },
    /// As [`crate::routes::audit_taken_action`] writes it: a failure is logged and counted.
    Taken {
        slack: crate::routes::Slack,
        actor: crate::operators::AdminIdentity,
        tool: &'static str,
        arguments: Value,
    },
}

/// A record a takeover's reload made, held back so that the promotion record comes first.
pub(crate) struct Pending {
    record: attenuo_core::DecisionRecord,
    held: Held,
}

impl Pending {
    /// What the promotion record (or the refusal record) says of this reload: its tool,
    /// decision, reason and arguments.
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    fn entry(&self) -> Value {
        let arguments = match &self.held {
            Held::Strict { arguments } | Held::Taken { arguments, .. } => arguments.clone(),
        };
        json!({
            "tool": self.record.tool,
            "decision": self.record.decision,
            "reason": self.record.reason,
            "arguments": arguments,
        })
    }
}

/// The reloads of a takeover, as its promotion record (or refusal record) lists them in
/// `reloads`, in the order they ran.
#[cfg_attr(not(feature = "postgres"), allow(dead_code))]
fn reloads(held: &[Pending]) -> Value {
    Value::Array(held.iter().map(Pending::entry).collect())
}

/// The records of the takeover attempt that runs now, held back until its promotion record
/// is written; `None` outside a takeover.
pub(crate) type HeldRecords = std::sync::Mutex<Option<(u64, Vec<Pending>)>>;

/// Hold `record` back when the work on this thread is a takeover's (its records come after
/// the promotion record), and answer `None`; otherwise give it back to be written now. In a
/// takeover's scope a record is given back only to the attempt that runs now, once it handed
/// its held records over (its promotion or its refusal); a step of an attempt that ended (cut
/// off at its time limit, still on the blocking pool) gets `None` and its record is not
/// written, whatever attempt holds now or whether one does.
pub(crate) fn hold(
    state: &AppState,
    record: attenuo_core::DecisionRecord,
    held: Held,
) -> Option<attenuo_core::DecisionRecord> {
    let Some(crate::cluster::Scope::Takeover {
        term,
        epoch,
        attempt,
    }) = crate::cluster::Scope::current()
    else {
        return Some(record);
    };
    let record = {
        let mut slot = state
            .leadership
            .held_records
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match slot.as_mut() {
            Some((a, list)) if *a == attempt => {
                list.push(Pending { record, held });
                return None;
            }
            Some(_) => None,
            None => Some(record),
        }
    };
    match record {
        Some(record) if state.leadership.runs_takeover(term, epoch, attempt) => Some(record),
        // A step of an attempt that ended: what it changed was put back, and its record is
        // not written.
        dropped => {
            tracing::warn!(
                tool = ?dropped.as_ref().map(|r| r.tool.as_str()),
                attempt,
                "a record of a takeover attempt that ended is not written"
            );
            None
        }
    }
}

/// Whether this task is a step of a takeover, of the attempt that runs or of one cut off.
pub(crate) fn in_takeover() -> bool {
    let scope = crate::cluster::Scope::current();
    matches!(scope, Some(crate::cluster::Scope::Takeover { .. }))
}

/// Whether a record made now is held back for a takeover's promotion record ([`hold`]): a
/// step of the takeover attempt whose records are held now. It compares the attempt of the
/// held records, not whether that attempt still runs ([`crate::cluster::Leadership::runs_takeover`]):
/// a step of an attempt cut off at its time limit, still on the blocking pool, keeps the
/// answer `true` (and the platform chain's handle on a pending store) until the next attempt
/// begins holding, and [`hold`] then puts its record in that attempt's dead list, which the
/// next [`begin_holding`] discards. Nothing of it is appended either way.
pub(crate) fn holding(state: &AppState) -> bool {
    let Some(crate::cluster::Scope::Takeover { attempt, .. }) = crate::cluster::Scope::current()
    else {
        return false;
    };
    state
        .leadership
        .held_records
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_ref()
        .is_some_and(|(a, _)| *a == attempt)
}

/// Start holding back the records of the takeover attempt that runs on this task.
pub(crate) fn begin_holding(state: &AppState) {
    let attempt = match crate::cluster::Scope::current() {
        Some(crate::cluster::Scope::Takeover { attempt, .. }) => attempt,
        _ => return,
    };
    let old = state
        .leadership
        .held_records
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .replace((attempt, Vec::new()));
    if let Some((_, list)) = old.filter(|(_, l)| !l.is_empty()) {
        tracing::warn!(
            records = list.len(),
            "the records of a takeover attempt cut off at its time limit are not written: \
             what it changed was put back"
        );
    }
}

/// Stop holding back records, and hand over those held.
pub(crate) fn end_holding(state: &AppState) -> Vec<Pending> {
    state
        .leadership
        .held_records
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
        .map(|(_, l)| l)
        .unwrap_or_default()
}

/// Write the held records in order. With `strict`, the first [`Held::Strict`] record that
/// cannot be written stops it with an error; without, every failure is only logged (a
/// takeover that failed already).
async fn write_held(state: &Arc<AppState>, held: Vec<Pending>, strict: bool) -> Result<(), String> {
    if held.is_empty() {
        return Ok(());
    }
    state
        .blocking(move |s| {
            for p in held {
                match p.held {
                    Held::Strict { .. } => {
                        let tool = p.record.tool.clone();
                        // A platform record to the platform's chain, the default tenant's
                        // (the takeover reloads its sets) to its own.
                        let r = held_chain(s, &tool).and_then(|audit| {
                            crate::routes::refuse_platform_tool_elsewhere(s, &audit, &tool)?;
                            s.metrics
                                .time_audit_append(|| {
                                    attenuo_audit::AuditSink::append(audit.as_ref(), p.record)
                                })
                                .map_err(ApiError::from)
                        });
                        if let Err(e) = r {
                            tracing::error!(tool, error = ?e.detail, "a takeover's record could not be written");
                            if strict {
                                return Err(format!(
                                    "the record of {tool} could not be written: the node does \
                                     not serve"
                                ));
                            }
                        }
                    }
                    Held::Taken {
                        slack,
                        actor,
                        tool,
                        arguments,
                    } => match held_chain(s, tool) {
                        Ok(audit) => {
                            let _ = crate::routes::append_taken(
                                s, &audit, &actor, tool, &arguments, p.record, slack,
                            );
                        }
                        Err(e) => {
                            tracing::error!(tool, error = ?e.detail, "a takeover's record could not be written");
                        }
                    },
                }
            }
            Ok(())
        })
        .await
}

/// The chain a held record of `tool` goes to: the platform's for one of
/// [`crate::routes::PLATFORM_TOOLS`], the default tenant's otherwise.
fn held_chain(
    s: &AppState,
    tool: &str,
) -> Result<Arc<attenuo_audit::TenantScoped<dyn attenuo_audit::AuditStore>>, ApiError> {
    if crate::routes::is_platform_tool(tool) {
        crate::routes::platform_audit(s)
    } else {
        Ok(Arc::clone(&s.tenants().default_tenant().stores.audit))
    }
}

/// The end of a takeover whose reload failed. On Postgres one refusal record
/// (`cluster.promote`, decision `deny`) lists in `reloads` what the takeover reloaded, the
/// refused reload last; its reason is that reload's (or `takeover_reload_failed`). Elsewhere
/// the held records are written as they can be, then the refusal. Best effort: the node does
/// not serve either way.
pub(crate) async fn reload_failed(state: &Arc<AppState>, (term, epoch): (u64, u64), why: &str) {
    let held = end_holding(state);
    #[cfg(feature = "postgres")]
    if state.leadership.cluster_store().is_some() {
        let reason = held
            .iter()
            .rev()
            .find(|p| p.record.decision == attenuo_core::Decision::Deny)
            .map_or_else(
                || "takeover_reload_failed".to_owned(),
                |p| p.record.reason.clone(),
            );
        let args = json!({
            "new_epoch": epoch,
            "term": term,
            "node_id": state.leadership.node_id().unwrap_or_default(),
            "refused": why,
            "reloads": reloads(&held),
        });
        let _ = state
            .blocking(move |s| {
                crate::routes::audit_platform(
                    s,
                    &crate::takeover::who(),
                    attenuo_audit::PROMOTE_TOOL,
                    attenuo_core::Decision::Deny,
                    &reason,
                    Vec::new(),
                    args,
                    s.now(),
                )
            })
            .await
            .inspect_err(|e| {
                tracing::error!(error = ?e.detail, "the refused takeover was not audited");
            });
        return;
    }
    let _ = (term, epoch, why);
    let _ = write_held(state, held, false).await;
}

/// The takeover's schema and record-format gates (ADR-0037 section 9; plan PR 7b-2b), its
/// first step: on Postgres, read at the new epoch the schema's version and the record format
/// `audit_meta` names, and refuse one this build may not lead on (a migration or a format
/// activation may have run while the node waited as a standby). Nothing elsewhere: the only
/// node checked them when it opened its file.
///
/// # Errors
///
/// Why this node may not lead on the database, as text.
pub(crate) async fn check_versions(state: &Arc<AppState>) -> Result<(), String> {
    #[cfg(feature = "postgres")]
    if state.leadership.cluster_store().is_some() {
        return state
            .blocking(|s| {
                s.leadership
                    .cluster_store()
                    .map_or(Ok(()), attenuo_audit::ClusterStore::check_versions)
            })
            .await
            .map_err(|e| {
                tracing::error!(
                    error = %e,
                    "takeover refused: this build may not lead on the database's schema or \
                     record format"
                );
                format!("schema_or_format: {e}")
            });
    }
    let _ = state;
    Ok(())
}

/// The takeover's steps after its reload, which put the files in force and held its records
/// back: on Postgres, compare the digests of what is now in force, with the platform chain's
/// key the takeover read (`platform`), with the newest record of the digests in force (signed
/// by a key the file lists); then put that key on the platform chain
/// ([`crate::tenancy::platform::finish_takeover`]); then write the promotion record, which
/// says what the rollback check the takeover ran first found (`rollback_check`), with the
/// digests in force at the new epoch (one transaction), then the reload's records. Elsewhere,
/// the platform chain's key, then the reload's records. Any refusal fails the takeover: what
/// the reload put in force is put back, the node does not serve and steps down; a refusal of
/// the digests leaves the platform chain as it was.
///
/// # Errors
///
/// Why the takeover may not go on, as text.
pub(crate) async fn promote(
    state: &Arc<AppState>,
    (term, epoch): (u64, u64),
    rollback_check: Option<Value>,
    platform: Option<crate::tenancy::platform::TakeoverKey>,
) -> Result<(), String> {
    let held = end_holding(state);
    #[cfg(feature = "postgres")]
    if state.leadership.cluster_store().is_some() {
        let rollback_check = rollback_check.unwrap_or(Value::Null);
        return promote_on_postgres(state, (term, epoch), held, rollback_check, platform).await;
    }
    let _ = (term, epoch, rollback_check);
    finish_platform(state, platform).await?;
    state.leadership.keys_in_force();
    write_held(state, held, true).await?;
    apply_join_settings(state).await?;
    finish_imports(state).await
}

/// The console's join settings of this node, told to the store
/// ([`crate::join_settings::apply`]). Only here, after the digests of the node's
/// files passed and the promotion is recorded: when they differ from those of the last leader,
/// every console session ends, so a standby with an old file that is refused again and again
/// must not get this far. Before the node serves: a failure fails the takeover, and the next
/// one does it again.
async fn apply_join_settings(state: &Arc<AppState>) -> Result<(), String> {
    state
        .blocking(|s| crate::join_settings::apply(s, crate::takeover::TAKEOVER_OPERATOR))
        .await
}

/// The last step of a takeover ([`crate::tenancy::imports::finish_takeover`]): nothing of a
/// takeover refused for its digests is written, since those were compared before.
async fn finish_imports(state: &Arc<AppState>) -> Result<(), String> {
    state
        .blocking(crate::tenancy::imports::finish_takeover)
        .await
}

/// Put the platform key the takeover read on the platform chain
/// ([`crate::tenancy::platform::finish_takeover`]), when it read one.
async fn finish_platform(
    state: &Arc<AppState>,
    platform: Option<crate::tenancy::platform::TakeoverKey>,
) -> Result<(), String> {
    match platform {
        Some(key) => {
            state
                .blocking(move |s| crate::tenancy::platform::finish_takeover(s, &key))
                .await
        }
        None => Ok(()),
    }
}

/// `args`, the arguments of a promotion record, with the sets the takeover passed over
/// ([`Digests::refused_over`]). Only with tenancy on: they are tenants' key sets, and the record
/// of a server without tenancy has no member for them.
#[cfg(feature = "postgres")]
fn name_passed_over(state: &AppState, args: &mut Value, passed_over: &[String]) {
    if state.tenancy().is_some() {
        args["passed_over_unreadable"] = json!(passed_over);
    }
    #[cfg(test)]
    promotions::made(state, args);
}

/// Tests: the arguments of the promotion records a node makes, refused ones included.
#[cfg(all(test, feature = "postgres"))]
pub(crate) mod promotions {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex, PoisonError};

    use serde_json::Value;

    use crate::state::AppState;

    /// The arguments of the last promotion record, once one is made: the record itself keeps
    /// only their digest.
    pub(crate) type Last = Arc<Mutex<Option<Value>>>;

    /// By the state's address: tests run side by side.
    static WATCHED: Mutex<BTreeMap<usize, Last>> = Mutex::new(BTreeMap::new());

    /// Watch the promotion records of `state` from now on.
    pub(crate) fn watch(state: &AppState) -> Last {
        let last = Last::default();
        WATCHED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(std::ptr::from_ref(state) as usize, Arc::clone(&last));
        last
    }

    pub(super) fn made(state: &AppState, args: &Value) {
        let watched = WATCHED.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(last) = watched.get(&(std::ptr::from_ref(state) as usize)) {
            *last.lock().unwrap_or_else(PoisonError::into_inner) = Some(args.clone());
        }
    }
}

#[cfg(feature = "postgres")]
async fn promote_on_postgres(
    state: &Arc<AppState>,
    (term, epoch): (u64, u64),
    held: Vec<Pending>,
    rollback_check: Value,
    platform: Option<crate::tenancy::platform::TakeoverKey>,
) -> Result<(), String> {
    let found = state
        .blocking(read_in_force)
        .await
        .map_err(|e| format!("the digests in force could not be read: {e}"))?;
    let node = state.leadership.node_id().unwrap_or_default().to_owned();
    // The newest record of the digests in force must verify (D16 of the tenancy design): on
    // a store enabled for tenancy under the platform key, or under the `[issuer]` keys for
    // the one record the store's marker names, the last made before the enable; any other
    // `[issuer]`-signed record is refused. On any other store under the `[issuer]` keys, as
    // before. Decided per record, so a takeover that finished the enable and then failed
    // leaves the next one comparing the digests for real.
    let issuer = state
        .tenants()
        .default_tenant()
        .keys()
        .checkpoint_keys
        .clone();
    // Checked once, with the platform key this takeover read in place of the one installed
    // (none is installed before these digests pass): the same rule as `check_in_force`.
    let checked = found
        .as_ref()
        .map(|found| check_in_force_at_takeover(state, found, &issuer, platform.as_ref()));
    // The names retired by now: a retire whose commit gave no answer may have left the last
    // keys digest of its name in the record.
    let retired = if state.tenancy().is_some() {
        state
            .blocking(crate::tenancy::names::retired_names)
            .await
            .map_err(|e| format!("the tenant names could not be read: {e}"))?
    } else {
        std::collections::BTreeSet::new()
    };
    // A tenant whose keys this node could not read, or not in time, is held with no keys and
    // keeps the keys digest in force (part one's rule: that tenant fails closed, the takeover
    // goes on), so neither this takeover nor the next one compares keys it never read. A tenant
    // that is off keeps the last keys digest in force for it, so that this term too refuses
    // other keys when it is turned on again.
    keep_in_force_keys(
        state,
        checked
            .as_ref()
            .and_then(|checked| checked.as_ref().ok().copied()),
        &retired,
    );
    let mut memory = in_memory(state);
    // The platform chain's key is the one this takeover read, not yet on the chain: it goes on
    // only once these digests pass, so a refused takeover leaves the chain as it was.
    if let Some(key) = &platform {
        memory.set(PLATFORM_KEYS, key.digest());
    }
    let combined = memory.combined();
    // What differs from the digests in force: every set when their record does not verify, or
    // its entries are not the ones it signs.
    // And the sets passed over: the tenants' keys those digests call unreadable.
    let mut passed_over = Vec::new();
    let (old_epoch, old_digests, differs): (Option<u64>, Option<Digests>, Vec<String>) =
        match (&found, checked) {
            (None, _) | (_, None) => (None, None, Vec::new()),
            (Some(Recorded { row, .. }), Some(checked)) => match checked {
                Ok(old) => {
                    let (d, passed) = memory.refused_over(old);
                    passed_over = passed;
                    (Some(row.epoch), Some(old.clone()), d)
                }
                Err(InForceCheck::Signer(why)) => {
                    tracing::error!(
                        in_force_epoch = row.epoch,
                        in_force_seq = row.seq,
                        kid = %row.kid,
                        why = %why,
                        code = CLUSTER_IN_FORCE_SIGNER,
                        "the newest record of the digests in force does not verify under the \
                         platform key (cluster_in_force_signer): on a store enabled for \
                         tenancy only the platform key vouches for the cluster's sets, and the \
                         `[issuer]` key only for the last record made before the enable"
                    );
                    (Some(row.epoch), None, memory.all_sets())
                }
                Err(InForceCheck::Unverified(why)) => {
                    tracing::error!(
                        in_force_epoch = row.epoch,
                        in_force_seq = row.seq,
                        kid = %row.kid,
                        why = %why,
                        "the newest record of the digests in force does not verify under a key \
                         this node's keys file lists"
                    );
                    (Some(row.epoch), None, memory.all_sets())
                }
                Err(InForceCheck::Entries(why)) => {
                    tracing::error!(
                        in_force_epoch = row.epoch,
                        in_force_seq = row.seq,
                        why = %why,
                        "the newest record of the digests in force cannot be used, though its \
                         signature verifies"
                    );
                    (Some(row.epoch), None, memory.all_sets())
                }
            },
        };
    // The value that accepts these files over the newest record: what the refusal prints,
    // and what an acceptance must be. With no record at all there is nothing to override.
    let wanted = found
        .as_ref()
        .map(|Recorded { row, .. }| DigestOverride::of(&memory, row));
    let armed = state.leadership.accepted_digests();
    let accepted = match (&armed, &wanted) {
        (Some(a), Some(w)) if a.accepts(&w.combined, w.epoch, w.seq) => Some(a.value()),
        _ => None,
    };
    if let (Some(a), None, false) = (&armed, &accepted, differs.is_empty()) {
        tracing::warn!(
            armed = %a.value(),
            wanted = ?wanted.as_ref().map(DigestOverride::value),
            "the accepted cluster digests do not apply: they name other files, or a record of \
             the digests in force that is no longer the newest (spent)"
        );
    }
    if !differs.is_empty() && accepted.is_none() {
        count_refused_takeover(&state.leadership.counters(), &differs);
        let sets = shown(&differs);
        let accept_value = wanted.as_ref().map(DigestOverride::value);
        tracing::error!(
            term,
            epoch,
            differing = %sets,
            combined = %combined,
            accept_value = accept_value.as_deref().unwrap_or_default(),
            "takeover refused: this node's files differ from the ones the last leader \
             enforced (cluster_digest_mismatch); copy the leader's files here, or, for files \
             changed on purpose, start this node with --accept-cluster-digests <accept_value>"
        );
        let refused = LoadRefusals::in_memory(state);
        state
            .leadership
            .note_refused_takeover(wanted.clone(), refused);
        let mut args = json!({
            "old_epoch": old_epoch,
            "new_epoch": epoch,
            "node_id": node,
            "digests": memory.0,
            "in_force_digests": old_digests.as_ref().map(|d| d.0.clone()),
            "differing": differs,
            "reloads": reloads(&held),
        });
        name_passed_over(state, &mut args, &passed_over);
        let _ = state
            .blocking(move |s| {
                crate::routes::audit_platform(
                    s,
                    &crate::takeover::who(),
                    attenuo_audit::PROMOTE_TOOL,
                    attenuo_core::Decision::Deny,
                    "cluster_digest_mismatch",
                    Vec::new(),
                    args,
                    s.now(),
                )
            })
            .await
            .inspect_err(|e| {
                tracing::error!(error = ?e.detail, "the refused promotion was not audited");
            });
        return Err(format!(
            "cluster_digest_mismatch: this node's files differ from the digests in force in \
             {sets}"
        ));
    }
    // The digest check passed: the platform key read goes on the platform chain (judged
    // first, and on a pending store the step finished), then the keys the reload put in force
    // are the cluster's, so the stores' own threads (the checkpoint signer, the drain) may act
    // at the new epoch, before the promotion record (which may need a checkpoint at the bound
    // of unsigned entries).
    finish_platform(state, platform).await?;
    state.leadership.keys_in_force();
    // The promotion record: the first record of the term. With no digest differing it may
    // use the checkpoint slack (the node enforces what the old leader did); otherwise (the
    // first leader, or files an operator accepted) it is written first, or the node does not
    // serve. It and the record of the digests now in force commit in one transaction (plan PR
    // 7b-2c): a failure leaves neither, and the node does not serve. The takeover's reloads
    // are not records of their own: the promotion record lists them (`reloads`), so the
    // promotion, the digests in force and what was reloaded commit together or not at all.
    //
    // Settings of the start that differ (`config`) refuse nothing, but this node enforces
    // something else than the old leader did: the record says so, and it is held to the bound
    // of the others. The signer runs from here on, as for the first leader.
    let config_differs = old_digests
        .as_ref()
        .and_then(|old| memory.config_differs(old));
    if config_differs == Some(true) {
        tracing::warn!(
            term,
            epoch,
            config = memory.of(CONFIG),
            in_force_config = old_digests.as_ref().and_then(|d| d.of(CONFIG)),
            "takeover: the settings that only a start reads (the digest `config`) differ between \
             this node's config and the last leader's; this node would lead with its own"
        );
    }
    let no_drift = found.is_some() && differs.is_empty() && config_differs != Some(true);
    let mut args = json!({
        "old_epoch": old_epoch,
        "new_epoch": epoch,
        "term": term,
        "node_id": node,
        "digests": memory.0,
        "in_force_digests": old_digests.as_ref().map(|d| d.0.clone()),
        "differing": differs,
        "config_differs": config_differs,
        "first_leader": found.is_none(),
        "accepted_digests": accepted,
        "rollback_check": rollback_check,
        "reloads": reloads(&held),
    });
    name_passed_over(state, &mut args, &passed_over);
    let reloaded: Vec<String> = held.iter().map(|p| p.record.tool.clone()).collect();
    if !passed_over.is_empty() {
        tracing::warn!(
            sets = %shown(&passed_over),
            "takeover: the last leader could not read the keys of these tenants, so the keys \
             this node read for them were compared with nothing"
        );
    }
    let default_sets = default_sets_changed(&differs, &memory, old_digests.as_ref());
    let recorded = memory.to_record()?;
    state
        .blocking(move |s| {
            let store = s
                .leadership
                .cluster_store()
                .ok_or_else(|| "no cluster store".to_owned())?;
            let reason = if no_drift {
                attenuo_audit::PROMOTE_NO_DRIFT
            } else {
                crate::routes::REASON_ADMIN_ACTION
            };
            let promotion = crate::routes::admin_record(
                &crate::takeover::who(),
                attenuo_audit::PROMOTE_TOOL,
                attenuo_core::Decision::Allow,
                reason,
                Vec::new(),
                args,
                s.now(),
            );
            // The promotion goes to the platform's chain: the platform chain once the store is
            // enabled for tenancy, the default chain with tenancy off.
            let chain = promotion_chain(s)?;
            // D17 of the tenancy design: a takeover that changes one of the default tenant's
            // sets says so in the default chain, since its promotion record is no longer
            // there. Written before the promotion (the two chains have no write in common),
            // naming its id, so that a failure of either leaves the digests in force as they
            // were and the next takeover sees the change again. When the promotion then
            // fails and is surely not written, a `deny` of the same tool naming the same
            // promotion follows in the default chain, best effort (none when its commit gave
            // no answer: the promotion may be in force); a crash in between leaves the `allow` alone, naming
            // a promotion the platform chain does not hold.
            let promotion_id = promotion.id;
            let mut told = None;
            if let (Some(platform), Some(changed)) = (chain.as_ref(), default_sets.as_ref()) {
                if platform.is_platform() {
                    write_default_sets(
                        s,
                        changed,
                        promotion_id,
                        (term, epoch),
                        attenuo_core::Decision::Allow,
                        crate::routes::REASON_ADMIN_ACTION,
                    )?;
                    told = Some(changed);
                }
            }
            let promoted = promote_unit(
                s,
                store,
                chain.as_ref(),
                promotion,
                epoch,
                &recorded,
                no_drift,
            );
            if let Some(changed) = owed_deny(&promoted, told) {
                // Best effort: a failure is logged by the write.
                let _ = write_default_sets(
                    s,
                    changed,
                    promotion_id,
                    (term, epoch),
                    attenuo_core::Decision::Deny,
                    DEFAULT_SETS_NOT_PROMOTED,
                );
            }
            promoted.map_err(|f| f.why)
        })
        .await?;
    let counters = state.leadership.counters();
    for d in &counters.digest_drift {
        d.store(0, std::sync::atomic::Ordering::Relaxed);
    }
    if accepted.is_some() {
        state.leadership.accepted_digests_used();
    }
    if state.tenancy().is_some() && found.is_some() && old_digests.is_none() {
        tracing::warn!(
            term,
            epoch,
            "takeover accepted over a record of the digests in force that could not be used: the \
             last keys of the tenants that are disabled or removed are not known, so one of them \
             turned on again gets the keys its files give"
        );
    }
    state.leadership.forget_refused_takeover();
    // Whatever was found before is of an older term: this one's record is the promotion's.
    note_in_force(state, in_force_wanted(state), true);
    // A field with no value is left out of the line: none without tenancy.
    let passed_over = state
        .tenancy()
        .map(|_| tracing::field::display(shown(&passed_over)));
    tracing::info!(
        term,
        epoch,
        old_epoch,
        first_leader = found.is_none(),
        accepted = accepted.is_some(),
        passed_over_unreadable = passed_over,
        reloads = ?reloaded,
        "promotion recorded (cluster.promote); the digests in force are this node's"
    );
    apply_join_settings(state).await?;
    finish_imports(state).await
}

/// The tenant whose keys the entry `key` of the digests is of, in force or kept.
#[cfg(feature = "postgres")]
fn tenant_of_keys(key: &str) -> Option<&str> {
    key.strip_prefix(TENANT_KEYS_KEPT_PREFIX)
        .or_else(|| key.strip_prefix(TENANT_KEYS_PREFIX))
}

/// Keep the last keys digest `in_force` (the newest record of the digests in force, verified;
/// `None` keeps none) names for each tenant ([`Digests::last_keys`]) that has no keys on this
/// node: one whose keys it could not read ([`UNREADABLE`] in memory, [`settle_keys`]), and one
/// disabled here or with no directory here. An enabled tenant with no key ([`NOKEY`]: refused
/// its keys as another's, say) keeps only what an earlier leader kept for it: a node that would
/// take keys in force away is refused by the digests themselves, until an operator accepts it.
/// Every other kept digest goes, and so does that of a name of `retired`.
/// The last keys in force of each tenant ([`KeptKeys::enforced`]) are the ones this node read
/// for it, which the takeover's comparison passes or an operator accepts, else the last ones
/// `in_force` names. A tenant held by now counts as one that had keys: the record does not say
/// whether it had.
#[cfg(feature = "postgres")]
pub(crate) fn keep_in_force_keys(
    state: &AppState,
    in_force: Option<&Digests>,
    retired: &std::collections::BTreeSet<String>,
) {
    let mut mine = Digests::default();
    let tenants = state.tenants().others();
    if let Some(tenancy) = state.tenancy() {
        mine.set_tenant_keys(tenancy.key_source(), &tenants, &state.tenants().keyring());
    }
    let kept = in_force
        .map(|d| {
            let names: std::collections::BTreeSet<&str> =
                d.0.keys().filter_map(|k| tenant_of_keys(k)).collect();
            names
                .into_iter()
                .filter(|name| !retired.contains(*name))
                .filter_map(|name| {
                    let here = mine.0.get(&format!("{TENANT_KEYS_PREFIX}{name}"));
                    let last = match here.map(String::as_str) {
                        Some(NOKEY) if is_on(&tenants, name) => {
                            d.0.get(&format!("{TENANT_KEYS_KEPT_PREFIX}{name}"))
                                .filter(|digest| names_keys(digest))
                        }
                        Some(digest) if names_keys(digest) => None,
                        _ => d.last_keys(name),
                    }?;
                    Some((name.to_owned(), last.clone()))
                })
                .collect()
        })
        .unwrap_or_default();
    let mut enforced = BTreeMap::new();
    for d in in_force.into_iter().chain([&mine]) {
        for name in d.0.keys().filter_map(|k| tenant_of_keys(k)) {
            if let Some(digest) = d.last_keys(name).filter(|_| !retired.contains(name)) {
                enforced.insert(name.to_owned(), digest.clone());
            }
        }
    }
    *kept_digests(state) = KeptKeys {
        last: kept,
        enforced,
    };
}

/// The promotion's change unit: the record of the digests in force at `epoch` and the
/// promotion record, in one transaction of `chain`'s change unit (the default chain's for
/// `None`). Neither is written when either fails.
#[cfg(feature = "postgres")]
fn promote_unit(
    s: &AppState,
    store: &attenuo_audit::ClusterStore,
    chain: Option<&attenuo_core::TenantId>,
    promotion: attenuo_core::DecisionRecord,
    epoch: u64,
    digests: &attenuo_audit::InForceDigests,
    no_drift: bool,
) -> Result<(), UnitFailed> {
    crate::routes::refuse_platform_tool_in_unit(s, chain, &promotion.tool)
        .map_err(|e| UnitFailed::not_written(format!("{}: the node does not serve", e.detail)))?;
    let change = match chain {
        Some(t) => store.begin_change_in(t),
        None => store.begin_change(),
    }
    .map_err(|e| {
        UnitFailed::not_written(format!(
            "the promotion could not begin ({e}): the node does not serve"
        ))
    })?;
    let signer = in_force_signer(s, None)
        .map_err(|why| UnitFailed::not_written(format!("{why}: the node does not serve")))?;
    if let Err(e) = change.record_in_force(epoch, digests, &signer) {
        let why = format!("the digests in force could not be recorded: {e}");
        let _ = change.abandon(e);
        return Err(UnitFailed::not_written(why));
    }
    let chained = s.metrics.time_audit_append(|| {
        change.chain(
            vec![promotion],
            attenuo_audit::ChainOptions {
                slack: no_drift,
                synced: false,
            },
        )
    });
    let committed = match chained {
        Ok(_) => change.commit(),
        Err(e) => Err(change.abandon(e)),
    };
    committed.map_err(|f| {
        let may_be_in_log = f.error.may_be_in_log();
        if may_be_in_log {
            tracing::error!(error = %f.error, "the promotion's commit gave no answer: the promotion record and the digests in force may both be written, or neither");
        } else {
            tracing::error!(error = %f.error, "neither the promotion record nor the digests in force were written");
        }
        UnitFailed {
            why: format!(
                "the promotion record could not be written ({}): the node does not serve",
                f.error
            ),
            may_be_in_log,
        }
    })
}

/// A promotion's change unit that failed ([`promote_unit`]): why, as text, and whether it may
/// have been written after all (its commit's outcome is unknown,
/// [`attenuo_audit::AuditError::may_be_in_log`]).
#[cfg(feature = "postgres")]
#[derive(Debug)]
pub(crate) struct UnitFailed {
    why: String,
    may_be_in_log: bool,
}

#[cfg(feature = "postgres")]
impl UnitFailed {
    /// A failure before the commit: nothing of the unit is written.
    fn not_written(why: String) -> Self {
        Self {
            why,
            may_be_in_log: false,
        }
    }
}

/// The sets `cluster.takeover.default_sets` told of (`told`) when its `deny` is owed after
/// the promotion (`promoted`): only when the promotion failed and is surely not written. A
/// promotion whose commit gave no answer may be in force: no `deny` then, the same rule as the
/// follow-ups of `platform.access`.
#[cfg(feature = "postgres")]
fn owed_deny<'a>(promoted: &Result<(), UnitFailed>, told: Option<&'a Value>) -> Option<&'a Value> {
    match promoted {
        Err(f) if !f.may_be_in_log => told,
        _ => None,
    }
}

/// The record of a leader's reload in the digests in force, held from the reload's record
/// (written with it) to its swap ([`record_reload`]). Dropped without [`done`](Self::done) (the
/// reload failed after the record), the digests of what is in memory are recorded again.
#[cfg_attr(not(feature = "postgres"), allow(dead_code))]
pub(crate) struct InForceWrite<'a> {
    state: &'a AppState,
    epoch: u64,
    done: bool,
    _lock: std::sync::MutexGuard<'a, ()>,
}

/// Tests: drop a held record of a leader's reload at `epoch` without its swap, as a reload that
/// failed after its record does.
#[cfg(all(test, feature = "postgres"))]
pub(crate) fn drop_in_force_write_for_tests(state: &AppState, epoch: u64) {
    let lock = state
        .leadership
        .in_force_lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    drop(InForceWrite {
        state,
        epoch,
        done: false,
        _lock: lock,
    });
}

impl InForceWrite<'_> {
    /// The reload put its set in force.
    pub(crate) fn done(mut self) {
        self.done = true;
    }
}

impl Drop for InForceWrite<'_> {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        #[cfg(feature = "postgres")]
        if let Some(store) = self.state.leadership.cluster_store() {
            let wanted = in_force_wanted(self.state);
            let digests = in_memory(self.state);
            let recorded = record_alone(self.state, store, self.epoch, &digests);
            note_in_force(self.state, wanted, recorded.is_ok());
            if let Err(e) = recorded {
                tracing::error!(
                    error = %e,
                    "a reload failed after it recorded its digests in force, and the digests \
                     of what is in force could not be recorded again: a standby with the \
                     reload's files may take over"
                );
            }
        }
        let _ = self.epoch;
    }
}

/// Record `digests` as the ones in force at `epoch`, with no audit record beside them. What can
/// never be stored is refused before the signer is asked.
#[cfg(feature = "postgres")]
fn record_alone(
    state: &AppState,
    store: &attenuo_audit::ClusterStore,
    epoch: u64,
    digests: &Digests,
) -> Result<attenuo_audit::InForceRecord, attenuo_audit::AuditError> {
    let digests = digests
        .to_record()
        .map_err(attenuo_audit::AuditError::Storage)?;
    let signer = in_force_signer(state, None).map_err(attenuo_audit::AuditError::Storage)?;
    store.record_in_force(epoch, &digests, &signer)
}

/// Record the digests of what this node enforces now as the ones in force, on a leader on
/// Postgres serving a term; nothing elsewhere. For a change whose record goes in a tenant's
/// own chain (a tenant's policy reload, plan PR 9), made after its swap: a failure is logged,
/// and the digests in force then name the tenant's files before the change, so a standby with
/// the new files is refused at a takeover until an operator accepts them (fail closed).
///
/// Changes of several tenants may ask at the same moment. A try that began after a change holds
/// what it changed, so of those that wait for the lock one tries for all: each waits for two
/// tries at most, the one under way and the next, and not for one of each tenant. When that try
/// failed the next report tries again, for all of them too.
pub(crate) fn record_in_force_now(state: &AppState) {
    #[cfg(feature = "postgres")]
    if let (Some(store), Some(crate::cluster::Scope::Term { epoch, .. })) = (
        state.leadership.cluster_store(),
        crate::cluster::Scope::current(),
    ) {
        use std::sync::atomic::Ordering::SeqCst;
        let (asked, tried) = (
            &state.leadership.in_force_asked,
            &state.leadership.in_force_tried,
        );
        let mine = asked.fetch_add(1, SeqCst) + 1;
        let _lock = state
            .leadership
            .in_force_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut tried = tried
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if tried.0 == epoch && tried.1 >= mine {
            return;
        }
        // Read before the digests: whoever asked by now has made its change.
        let all = asked.load(SeqCst);
        let wanted = in_force_wanted(state);
        let digests = {
            let read = in_memory(state);
            // Part of the read: whatever comes after it here comes after the hook too.
            #[cfg(test)]
            after_in_force_read(state);
            read
        };
        let written = record_alone(state, store, epoch, &digests);
        note_in_force(state, wanted, written.is_ok());
        *tried = (epoch, all);
        if let Err(e) = written {
            tracing::error!(
                error = %e,
                "the digests of what this leader enforces could not be recorded in force: until \
                 they are, a takeover compares a standby's files with the digests recorded \
                 before, and a standby with the files this leader enforces may be refused; this \
                 leader's report tries again every few seconds (cluster_in_force_unrecorded)"
            );
        }
    }
    let _ = state;
}

/// Tests: run the hook of [`crate::tenancy::Tenancy::after_in_force_read`].
#[cfg(all(test, feature = "postgres"))]
fn after_in_force_read(state: &AppState) {
    let hook = state.tenancy().and_then(|t| {
        t.after_in_force_read
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    });
    if let Some(h) = hook {
        h("the digests in force");
    }
}

/// The mark that the digests in force need another record
/// (`ClusterCounters::in_force_unrecorded`), `0` for none: read before the digests of a record
/// are made, and given to [`note_in_force`] with its outcome.
#[cfg_attr(not(feature = "postgres"), allow(dead_code))]
fn in_force_wanted(state: &AppState) -> u64 {
    state
        .leadership
        .counters()
        .in_force_unrecorded
        .load(std::sync::atomic::Ordering::SeqCst)
}

/// Have the digests in force recorded again by the next report of this leader. Each mark has a
/// number of its own in this process, so a record clears the one it read and no later one.
fn want_in_force_recorded(state: &AppState) {
    static MARKS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let mark = MARKS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    state
        .leadership
        .counters()
        .in_force_unrecorded
        .store(mark, std::sync::atomic::Ordering::SeqCst);
}

/// Note whether the digests of what this leader enforces were recorded in force after a change.
/// A record made does not count for what was found since `wanted` was read
/// ([`in_force_wanted`]): its digests may be from before that.
#[cfg_attr(not(feature = "postgres"), allow(dead_code))]
fn note_in_force(state: &AppState, wanted: u64, written: bool) {
    if written {
        let _ = state
            .leadership
            .counters()
            .in_force_unrecorded
            .compare_exchange(
                wanted,
                0,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            );
    } else {
        want_in_force_recorded(state);
    }
}

/// On a leader serving a term whose digests in force could not be recorded after a change
/// ([`record_in_force_now`]), or name what is no longer to go in force ([`note_held`]), record
/// them again now, in that term. Elsewhere the mark is cleared: the next leader records its own
/// at its promotion. From the report tick.
#[cfg_attr(not(feature = "postgres"), allow(dead_code))]
async fn record_in_force_again(state: &Arc<AppState>) {
    let wanted = in_force_wanted(state);
    if wanted == 0 {
        return;
    }
    let Some((term, epoch)) = state.leadership.serving() else {
        note_in_force(state, wanted, true);
        return;
    };
    state
        .blocking(move |s| {
            crate::cluster::Scope::run(Some(crate::cluster::Scope::Term { term, epoch }), || {
                record_in_force_now(s);
            });
        })
        .await;
}

/// A tenant's keys reload whose new keys are named in the digests in force ahead of its swap
/// ([`record_ahead`]): while it lives and can still be made ([`keys_change_stands`]), every
/// record of the digests in force names them. Dropped, the change was made or given up: the
/// digest leaves the overlay and the digests of what this node enforces are recorded again (a
/// failure logged). So a change given up is not left in force, and one made is recorded with
/// what it changed beside its own digest (another tenant that lost a key).
#[cfg_attr(not(feature = "postgres"), allow(dead_code))]
pub(crate) struct InForceAhead<'a> {
    state: &'a AppState,
    tenant: String,
    id: uuid::Uuid,
}

impl Drop for InForceAhead<'_> {
    fn drop(&mut self) {
        {
            let _lock = self
                .state
                .leadership
                .in_force_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut ahead = keys_ahead(self.state);
            // Only its own: a later change may have named the digest since.
            if ahead.get(&self.tenant).is_some_and(|a| a.id == self.id) {
                ahead.remove(&self.tenant);
            }
        }
        record_in_force_now(self.state);
    }
}

/// Why [`record_ahead`] named nothing: the keys reload is refused, and nothing changed.
#[derive(Debug)]
#[cfg_attr(not(feature = "postgres"), allow(dead_code))]
pub(crate) enum NotAhead {
    /// The change can no longer be made ([`keys_change_stands`]).
    Ended,
    /// `503 cluster_in_force_unrecorded`: the digests in force could not be written, or their
    /// write gave no answer. `503 not_leader`: the term the reload was asked for in is over.
    Refused(ApiError),
}

/// Record the digests in force with the keys digest of `tenant` set to `digest`, before its
/// keys reload, which began with the keys entry `entry`, writes its record or makes its swap:
/// on a leader on Postgres serving a term. The reload's record goes in the tenant's own chain,
/// which cannot commit with the digests in force: no such change is in force on any
/// node, or recorded, before the digests in force name it. A crash at any point after leaves
/// the digests in force naming the new digest: a standby whose files give the old one is
/// refused at its takeover; one whose files give the new one takes over and judges the
/// tenant's chain under the keys it reads, as every takeover does. Elsewhere nothing, and
/// `None`. The returned write keeps `digest` in every record of the digests in force made
/// until it is dropped ([`InForceAhead`]), while the change can still be made. Takes the
/// in-force lock for the write only, so it may be called with no keyring lock held and the
/// keyring lock taken after.
///
/// # Errors
///
/// [`NotAhead`]. Whether the change can still be made is asked under the in-force lock, which
/// a tenants reload holds until its swap: so a change named here is never one that such a
/// reload ended before, and never takes the place of one that can still be made.
///
/// After an error of the store the write may be in the database all the same (a commit whose
/// answer was lost): the digests of what is in force are then recorded again by this leader's
/// next report.
pub(crate) fn record_ahead<'a>(
    state: &'a AppState,
    tenant: &str,
    entry: &Arc<crate::tenancy::keys::TenantKeys>,
    digest: String,
) -> Result<Option<InForceAhead<'a>>, NotAhead> {
    #[cfg(feature = "postgres")]
    if let (Some(store), Some(crate::cluster::Scope::Term { term, epoch })) = (
        state.leadership.cluster_store(),
        crate::cluster::Scope::current(),
    ) {
        let _lock = state
            .leadership
            .in_force_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.leadership.may_change().map_err(NotAhead::Refused)?;
        let entry = Arc::downgrade(entry);
        let (tenants, keyring) = (state.tenants().others(), state.tenants().keyring());
        if !keys_change_stands(&tenants, &keyring, tenant, &entry) {
            return Err(NotAhead::Ended);
        }
        let id = uuid::Uuid::new_v4();
        let named = KeysAhead {
            id,
            asked_in: (term, epoch),
            digest,
            entry,
        };
        let before = keys_ahead(state).insert(tenant.to_owned(), named);
        let digests = in_memory(state).to_record();
        let refused = |e: &attenuo_audit::AuditError| {
            let mut ahead = keys_ahead(state);
            ahead.remove(tenant);
            // The one an earlier change named stays named until that change ends.
            ahead.extend(before.clone().map(|b| (tenant.to_owned(), b)));
            let set = format!("{TENANT_KEYS_PREFIX}{tenant}");
            NotAhead::Refused(in_force_refused(&set, digests.as_ref().ok(), e))
        };
        let digests = digests
            .as_ref()
            .map_err(|why| refused(&attenuo_audit::AuditError::Storage(why.clone())))?;
        let signer = in_force_signer(state, None)
            .map_err(|why| refused(&attenuo_audit::AuditError::Storage(why)))?;
        if let Err(e) = store.record_in_force(epoch, digests, &signer) {
            let refused = refused(&e);
            // A record too large is never sent.
            if digests.check_size().is_ok() {
                want_in_force_recorded(state);
            }
            return Err(refused);
        }
        return Ok(Some(InForceAhead {
            state,
            tenant: tenant.to_owned(),
            id,
        }));
    }
    let _ = (state, tenant, entry, digest);
    Ok(None)
}

/// The audit record of an `/admin/*/reload` that passed its checks, as [`record_reload`]
/// writes it: allowed, reason `admin_action`, no leases.
pub(crate) struct ReloadRecord {
    pub(crate) actor: crate::operators::AdminIdentity,
    pub(crate) tool: &'static str,
    pub(crate) arguments: Value,
    pub(crate) now: time::OffsetDateTime,
    /// `Some`: a defensive reload, applied even when its record cannot be written, with this
    /// slack ([`crate::routes::audit_taken_action`]); `None`: applied only once its record
    /// is written ([`crate::routes::audit_admin`]).
    pub(crate) taken: Option<crate::routes::Slack>,
    /// The chain the record goes to (the tenancy design, section 3.5): the platform's for the
    /// operators, TLS, tenants and guard reloads, the default tenant's for its keys, policies
    /// and agents reloads.
    pub(crate) chain: crate::routes::RecordChain,
}

/// Write the record of a reload of `set` (its digest now `digest`) that passed its checks,
/// before its swap. On a leader on Postgres serving a term, the digests in force with the
/// new digest (signed by `signer`, the key in force when `None`), the ceilings of the keys a
/// keys reload drops (`ceilings`: every key the trust plan keeps that the new keys file does
/// not list, signed by `signer`) and the record commit in one transaction (plan PR 7b-2c):
/// all or none. The returned write holds the leader's in-force lock until it is dropped; the
/// reload calls [`InForceWrite::done`] once its swap is made. Elsewhere (SQLite, a node with
/// no cluster store, a takeover's own reloads, whose records the takeover holds back and
/// writes with its promotion) only the record, as before, and no write.
///
/// A defensive reload (`taken`) is applied without its record when the record cannot be
/// written, as everywhere: on Postgres the digests in force are then recorded alone. A keys
/// reload that drops a key is not: its key ceilings are stored with its record or not at all.
///
/// # Errors
///
/// `503 cluster_in_force_unrecorded` when the digests in force could not be written,
/// `503 key_ceiling_unrecorded` when a ceiling could not, `admin_action_not_audited` when the
/// record of a reload applied only with its record could not: nothing is applied.
pub(crate) fn record_reload<'a>(
    state: &'a AppState,
    set: &str,
    digest: String,
    signer: Option<&attenuo_token::DetachedSigner>,
    ceilings: Option<(
        &attenuo_audit::CheckpointTrust,
        &attenuo_audit::CheckpointKeys,
    )>,
    record: ReloadRecord,
) -> Result<(Option<InForceWrite<'a>>, Option<uuid::Uuid>), ApiError> {
    record_reload_with(
        state,
        set,
        move |d| d.set(set, digest),
        signer,
        ceilings,
        record,
    )
}

/// Whether a keys reload that drops a key is applied only with its record here, as
/// [`record_reload`] applies the default tenant's: on a leader on Postgres serving a term.
/// Elsewhere (SQLite, a node with no cluster store, a takeover's own reloads) a reload that
/// passed its checks is applied even when its record cannot be written.
pub(crate) fn drops_need_record(state: &AppState) -> bool {
    #[cfg(feature = "postgres")]
    if state.leadership.cluster_store().is_some()
        && matches!(
            crate::cluster::Scope::current(),
            Some(crate::cluster::Scope::Term { .. })
        )
    {
        return true;
    }
    let _ = state;
    false
}

/// As [`record_reload`], for a reload whose new digests `edit` makes from those in memory
/// (`label` names it in the log): the tenants reload replaces every tenant's digest.
///
/// # Errors
///
/// As [`record_reload`].
pub(crate) fn record_reload_with<'a>(
    state: &'a AppState,
    label: &str,
    edit: impl FnOnce(&mut Digests),
    signer: Option<&attenuo_token::DetachedSigner>,
    ceilings: Option<(
        &attenuo_audit::CheckpointTrust,
        &attenuo_audit::CheckpointKeys,
    )>,
    record: ReloadRecord,
) -> Result<(Option<InForceWrite<'a>>, Option<uuid::Uuid>), ApiError> {
    #[cfg(feature = "postgres")]
    if let (Some(store), Some(crate::cluster::Scope::Term { epoch, .. })) = (
        state.leadership.cluster_store(),
        crate::cluster::Scope::current(),
    ) {
        return Reload {
            state,
            store,
            epoch,
        }
        .record(label, edit, signer, ceilings, record);
    }
    let _ = (label, edit, signer, ceilings);
    let ReloadRecord {
        actor,
        tool,
        arguments,
        now,
        taken,
        chain,
    } = record;
    let audit = match chain {
        crate::routes::RecordChain::Platform => crate::routes::platform_audit(state)
            .map_err(|e| crate::routes::not_audited(tool, &e))?,
        crate::routes::RecordChain::Default => {
            Arc::clone(&state.tenants().default_tenant().stores.audit)
        }
    };
    let id = match taken {
        Some(slack) => crate::routes::audit_taken_action(
            state,
            &audit,
            &actor,
            tool,
            crate::routes::REASON_ADMIN_ACTION,
            Vec::new(),
            arguments,
            now,
            slack,
        ),
        None => Some(
            crate::routes::audit_admin_in(
                state,
                &audit,
                &actor,
                tool,
                attenuo_core::Decision::Allow,
                crate::routes::REASON_ADMIN_ACTION,
                Vec::new(),
                arguments,
                now,
            )
            .map_err(|e| crate::routes::not_audited(tool, &e))?,
        ),
    };
    Ok((None, id))
}

/// The digests in force a change unit of a leader on Postgres writes with its own rows: the
/// in-force lock, held until [`InForceUnit::write`] is done or dropped, the digests in memory
/// edited by `edit`, and their signer. `None` off a leader's term on Postgres.
#[cfg(feature = "postgres")]
pub(crate) struct InForceUnit<'a> {
    /// Done once the memory matches [`digests`](Self::digests); dropped before, it records
    /// the digests in memory again ([`InForceWrite`]).
    pub(crate) write: InForceWrite<'a>,
    /// The term's epoch.
    pub(crate) epoch: u64,
    /// The edited digests, as the store records them.
    pub(crate) digests: attenuo_audit::InForceDigests,
    /// The key the record of the digests in force is signed with ([`in_force_signer`]).
    pub(crate) signer: attenuo_token::DetachedSigner,
}

/// [`InForceUnit`] for `state` with the digests in memory edited by `edit`.
///
/// # Errors
///
/// No key signs the record ([`in_force_signer`]), or a digest has a name that is not known.
#[cfg(feature = "postgres")]
pub(crate) fn in_force_unit<'a>(
    state: &'a AppState,
    edit: impl FnOnce(&mut Digests),
) -> Result<Option<InForceUnit<'a>>, String> {
    let (Some(_), Some(crate::cluster::Scope::Term { epoch, .. })) = (
        state.leadership.cluster_store(),
        crate::cluster::Scope::current(),
    ) else {
        return Ok(None);
    };
    let lock = state
        .leadership
        .in_force_lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let write = InForceWrite {
        state,
        epoch,
        done: false,
        _lock: lock,
    };
    let mut digests = in_memory(state);
    edit(&mut digests);
    let made = digests
        .to_record()
        .and_then(|digests| Ok((digests, in_force_signer(state, None)?)));
    match made {
        Ok((digests, signer)) => Ok(Some(InForceUnit {
            write,
            epoch,
            digests,
            signer,
        })),
        Err(why) => {
            write.done();
            Err(why)
        }
    }
}

/// A reload on a leader on Postgres serving the term of `epoch` ([`record_reload`]).
#[cfg(feature = "postgres")]
struct Reload<'a> {
    state: &'a AppState,
    store: &'a attenuo_audit::ClusterStore,
    epoch: u64,
}

#[cfg(feature = "postgres")]
impl<'a> Reload<'a> {
    fn record(
        self,
        set: &str,
        edit: impl FnOnce(&mut Digests),
        signer: Option<&attenuo_token::DetachedSigner>,
        ceilings: Option<(
            &attenuo_audit::CheckpointTrust,
            &attenuo_audit::CheckpointKeys,
        )>,
        record: ReloadRecord,
    ) -> Result<(Option<InForceWrite<'a>>, Option<uuid::Uuid>), ApiError> {
        use attenuo_audit::AuditError;
        let Self {
            state,
            store,
            epoch,
        } = self;
        let lock = state
            .leadership
            .in_force_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut digests = in_memory(state);
        edit(&mut digests);
        let digests = digests
            .to_record()
            .map_err(|why| in_force_refused(set, None, &AuditError::Storage(why)))?;
        // The key ceilings are signed by the chain's new signer (`signer`, the key in force
        // when `None`); the digests in force by the platform key once the store is enabled
        // for tenancy, whatever chain the unit is in (D16 of the tenancy design), and by the
        // ceilings' signer otherwise, as before.
        let own;
        let signer = match signer {
            Some(s) => s,
            None => {
                own = state
                    .tenants()
                    .default_tenant()
                    .keys()
                    .issuer
                    .detached_signer();
                &own
            }
        };
        let in_force_signer = in_force_signer(state, Some(signer))
            .map_err(|why| in_force_refused(set, Some(&digests), &AuditError::Storage(why)))?;
        let chain = match record.chain {
            crate::routes::RecordChain::Platform => promotion_chain(state)
                .map_err(|why| crate::routes::not_audited(record.tool, &ApiError::internal(why)))?,
            crate::routes::RecordChain::Default => None,
        };
        crate::routes::refuse_platform_tool_in_unit(state, chain.as_ref(), record.tool)
            .map_err(|e| crate::routes::not_audited(record.tool, &e))?;
        let dropped: Vec<(String, Vec<u8>, u64)> = ceilings
            .map(|(plan, listed)| {
                plan.ceilings()
                    .filter(|(kid, _, _)| !listed.contains(kid))
                    .map(|(kid, key, c)| (kid.to_owned(), key.to_vec(), c))
                    .collect()
            })
            .unwrap_or_default();
        // A keys reload that drops a key is applied only with its record: the ceilings and
        // the record go in together or not at all.
        let taken = record.taken.filter(|_| dropped.is_empty());
        let ReloadRecord {
            actor,
            tool,
            arguments,
            now,
            taken: asked,
            chain: _,
        } = record;
        let audit_record = crate::routes::admin_record(
            &actor,
            tool,
            attenuo_core::Decision::Allow,
            crate::routes::REASON_ADMIN_ACTION,
            Vec::new(),
            arguments.clone(),
            now,
        );
        let id = audit_record.id;
        let logged = serde_json::to_string(&audit_record).unwrap_or_default();
        let change = match &chain {
            Some(t) => store.begin_change_in(t),
            None => store.begin_change(),
        }
        .map_err(|e| in_force_refused(set, Some(&digests), &e))?;
        if let Err(e) = change.record_in_force(epoch, &digests, &in_force_signer) {
            let refused = in_force_refused(set, Some(&digests), &e);
            let _ = change.abandon(e);
            return Err(refused);
        }
        let mut written = Vec::with_capacity(dropped.len());
        for (kid, key, ceiling) in &dropped {
            match change.record_key_ceiling(kid, key, *ceiling, signer) {
                Ok(w) => written.push((kid.as_str(), *ceiling, w)),
                Err(e) => {
                    let refused = ceiling_refused(kid, &e);
                    let _ = change.abandon(e);
                    return Err(refused);
                }
            }
        }
        let opts = attenuo_audit::ChainOptions {
            slack: asked == Some(crate::routes::Slack::Use),
            synced: false,
        };
        let chained = state
            .metrics
            .time_audit_append(|| change.chain(vec![audit_record], opts));
        let committed = match chained {
            Ok(_) => change.commit(),
            Err(e) => Err(change.abandon(e)),
        };
        let write = InForceWrite {
            state,
            epoch,
            done: false,
            _lock: lock,
        };
        match committed {
            Ok(())
            | Err(attenuo_audit::ChangeFailed {
                error: AuditError::OutcomeUnknown { found: true },
                ..
            }) => {}
            Err(failed) if taken.is_some() => {
                // A defensive reload goes on without its record: the digests in force alone.
                if let Err(e) = store.record_in_force(epoch, &digests, &in_force_signer) {
                    // Its commit may have gone through all the same: the digests of what
                    // stays in force are recorded again as `write` drops.
                    return Err(in_force_refused(set, Some(&digests), &e));
                }
                crate::routes::log_unaudited(
                    &state.metrics,
                    &actor,
                    tool,
                    &arguments,
                    &logged,
                    &failed.error,
                );
                return Ok((Some(write), None));
            }
            Err(failed) => {
                // The rows and the record may be in the store together (an unknown outcome):
                // the digests of what stays in force are then recorded again as `write` drops.
                if !failed.error.may_be_in_log() {
                    write.done();
                }
                return Err(crate::routes::not_audited(
                    tool,
                    &ApiError::from(failed.error),
                ));
            }
        }
        if let Some((_, listed)) = ceilings {
            let counters = state.leadership.counters();
            for (kid, ceiling, w) in written {
                note_ceiling(&counters, listed, kid, ceiling, w);
            }
        }
        Ok((Some(write), Some(id)))
    }
}

/// Logged when the newest record of the digests in force on a store enabled for tenancy does
/// not verify under the platform key (D16 of the tenancy design): an `[issuer]`-signed record,
/// the default tenant's key, vouches for no set of the cluster once the store is enabled.
#[cfg(feature = "postgres")]
pub(crate) const CLUSTER_IN_FORCE_SIGNER: &str = "cluster_in_force_signer";

/// The key a record of the digests in force is signed with (D16 of the tenancy design): the
/// platform key once the store is enabled for tenancy, whatever chain the change is in;
/// otherwise `signer` (a keys reload's new key), else the `[issuer]` key in force, as before.
///
/// # Errors
///
/// The store is enabled and this node holds no platform key (not expected: the store is
/// marked enabled only once the key is installed). Nothing is signed with the `[issuer]` key
/// in its place.
#[cfg_attr(not(feature = "postgres"), allow(dead_code))]
pub(crate) fn in_force_signer(
    state: &AppState,
    signer: Option<&attenuo_token::DetachedSigner>,
) -> Result<attenuo_token::DetachedSigner, String> {
    if state.platform_chain().is_enabled() {
        return state.platform_chain().signer().ok_or_else(|| {
            "the store is enabled for tenancy and this node holds no platform key: the digests \
             in force are not signed with another key"
                .to_owned()
        });
    }
    Ok(signer.cloned().unwrap_or_else(|| {
        state
            .tenants()
            .default_tenant()
            .keys()
            .issuer
            .detached_signer()
    }))
}

/// The newest record of the digests in force as the store has it, and the digests it records,
/// or why it records none ([`Digests::of_record`]).
#[cfg(feature = "postgres")]
#[derive(Clone)]
pub(crate) struct Recorded {
    pub(crate) row: attenuo_audit::InForceRecord,
    pub(crate) digests: Result<Digests, String>,
}

#[cfg(feature = "postgres")]
impl Recorded {
    /// `row` with its digests.
    pub(crate) fn of(row: attenuo_audit::InForceRecord) -> Self {
        let digests = Digests::of_record(&row);
        Self { row, digests }
    }

    /// The digests, for a record whose signature verifies: what [`check_in_force`] answers, and
    /// the one way to them for what decides on them.
    fn counted(&self) -> Result<&Digests, InForceCheck> {
        self.digests
            .as_ref()
            .map_err(|why| InForceCheck::Entries(why.clone()))
    }
}

/// The newest record of the digests in force; `None` when none was made, or on a node with no
/// cluster store. A plain read.
///
/// # Errors
///
/// A store fault.
#[cfg(feature = "postgres")]
pub(crate) fn read_in_force(
    state: &AppState,
) -> Result<Option<Recorded>, attenuo_audit::AuditError> {
    let Some(store) = state.leadership.cluster_store() else {
        return Ok(None);
    };
    Ok(store.newest_in_force()?.map(Recorded::of))
}

/// Why a record of the digests in force does not count ([`check_in_force`]).
#[cfg(feature = "postgres")]
pub(crate) enum InForceCheck {
    /// On a store enabled for tenancy: not signed with the platform key, and not the one
    /// record made before the enable that the `[issuer]` key vouches for
    /// ([`CLUSTER_IN_FORCE_SIGNER`]).
    Signer(String),
    /// Not signed with a key the `[issuer]` keys list (a store not enabled).
    Unverified(String),
    /// Signed as it must be, but it records no digests: its entries are not the ones it signs,
    /// say ([`Digests::of_record`]).
    Entries(String),
}

/// Whether `row`, a record of the digests in force, counts (D16 of the tenancy design): on a
/// store enabled for tenancy, signed with the platform key; or, for the one record the
/// store's marker names (the last made before the enable, bound to the enable records by the
/// marker's digest), signed with a key of `issuer`. Every other record on an enabled store is
/// refused. On any other store, signed with a key of `issuer`, as before. Then its entries must
/// be the ones it signs. The digests of a record that counts. The takeover's check and the
/// node's report decide alike.
#[cfg(feature = "postgres")]
pub(crate) fn check_in_force<'a>(
    state: &AppState,
    found: &'a Recorded,
    issuer: &attenuo_audit::CheckpointKeys,
) -> Result<&'a Digests, InForceCheck> {
    check_in_force_with(state, found, issuer, None)
}

/// The sets of the keys [`check_in_force`] takes for `row`: on a store enabled for tenancy the
/// platform key, and the `[issuer]` keys only for the one record the store's marker names.
#[cfg(feature = "postgres")]
fn keys_of(state: &AppState, row: &attenuo_audit::InForceRecord) -> &'static [&'static str] {
    let chain = state.platform_chain();
    if chain.is_enabled() {
        keys_on_enabled(row, chain.pre_enable_in_force())
    } else {
        &["keys"]
    }
}

/// The sets of the keys [`check_enabled`] takes for `row`, `marked` the record the store's
/// marker names.
#[cfg(feature = "postgres")]
fn keys_on_enabled(
    row: &attenuo_audit::InForceRecord,
    marked: Option<attenuo_audit::InForceMark>,
) -> &'static [&'static str] {
    if marked.is_some_and(|m| (m.epoch, m.seq) == (row.epoch, row.seq)) {
        &["keys", PLATFORM_KEYS]
    } else {
        &[PLATFORM_KEYS]
    }
}

/// [`check_in_force`] under `platform`, the platform key's public keys as its files hold them
/// now, in place of the key in memory (the reports); the key in memory when `None`.
#[cfg(feature = "postgres")]
fn check_in_force_with<'a>(
    state: &AppState,
    found: &'a Recorded,
    issuer: &attenuo_audit::CheckpointKeys,
    platform: Option<&attenuo_audit::CheckpointKeys>,
) -> Result<&'a Digests, InForceCheck> {
    let chain = state.platform_chain();
    if !chain.is_enabled() {
        found.row.verify(issuer).map_err(InForceCheck::Unverified)?;
        return found.counted();
    }
    let memory = chain.checkpoint_keys();
    check_enabled(
        found,
        issuer,
        platform.or(memory.as_ref()),
        chain.pre_enable_in_force(),
    )
}

/// [`check_in_force`] at a takeover that read the platform chain's key (`platform`), which
/// goes on the chain only once the digests pass: the record is checked as on a store enabled
/// for tenancy, under the key read, with the record the store's marker names. On a pending
/// store too: the takeover finishes the step if the digests pass, so the record it compares
/// with must already be one the enabled store accepts. `None`: as [`check_in_force`].
#[cfg(feature = "postgres")]
fn check_in_force_at_takeover<'a>(
    state: &AppState,
    found: &'a Recorded,
    issuer: &attenuo_audit::CheckpointKeys,
    platform: Option<&crate::tenancy::platform::TakeoverKey>,
) -> Result<&'a Digests, InForceCheck> {
    match platform {
        Some(key) => check_enabled(
            found,
            issuer,
            Some(key.checkpoint_keys()),
            key.pre_enable_in_force(),
        ),
        None => check_in_force(state, found, issuer),
    }
}

/// The rule of [`check_in_force`] on a store enabled for tenancy, with the platform key's
/// checkpoint keys (`platform`; `None` when this node holds none) and the record the store's
/// marker names (`marked`).
#[cfg(feature = "postgres")]
fn check_enabled<'a>(
    found: &'a Recorded,
    issuer: &attenuo_audit::CheckpointKeys,
    platform: Option<&attenuo_audit::CheckpointKeys>,
    marked: Option<attenuo_audit::InForceMark>,
) -> Result<&'a Digests, InForceCheck> {
    let Some(platform) = platform else {
        return Err(InForceCheck::Signer(
            "platform_key_unavailable: the store is enabled for tenancy and this node holds no \
             platform key to check the digests in force with"
                .into(),
        ));
    };
    let row = &found.row;
    let by_platform = match row.verify(platform) {
        Ok(()) => return found.counted(),
        Err(e) => e,
    };
    let marked = marked.is_some_and(|m| (m.epoch, m.seq) == (row.epoch, row.seq));
    if marked && row.verify(issuer).is_ok() {
        return found.counted();
    }
    Err(InForceCheck::Signer(if marked {
        by_platform
    } else {
        format!(
            "{by_platform}; it is not the record made before the store was enabled, which is the \
             only one an `[issuer]` signature vouches for"
        )
    }))
}

/// The chain of a platform record's change unit: the platform chain once the store is
/// enabled for tenancy, `None` (the default chain) with tenancy off.
///
/// # Errors
///
/// As [`crate::routes::platform_audit`]: the store's rules run with tenancy on and the store
/// is not enabled yet on this node.
#[cfg_attr(not(feature = "postgres"), allow(dead_code))]
fn promotion_chain(state: &AppState) -> Result<Option<attenuo_core::TenantId>, String> {
    if state.platform_records().is_some() {
        return Ok(Some(attenuo_core::TenantId::platform()));
    }
    if state.platform_records_required() {
        return Err(
            "a platform record before the store is enabled for tenancy on this node".to_owned(),
        );
    }
    Ok(None)
}

/// The default tenant's sets (its keys, policies and agents) among the sets a takeover found
/// different from those in force (`differs`), with their digests now and in force: what
/// `cluster.takeover.default_sets` says (D17 of the tenancy design). `None` when none differs.
#[cfg(feature = "postgres")]
fn default_sets_changed(
    differs: &[String],
    memory: &Digests,
    in_force: Option<&Digests>,
) -> Option<Value> {
    let sets: Vec<&str> = DEFAULT_SETS
        .iter()
        .copied()
        .filter(|s| differs.iter().any(|d| d == s))
        .collect();
    if sets.is_empty() {
        return None;
    }
    let pick = |d: Option<&Digests>| -> BTreeMap<&str, Option<String>> {
        sets.iter()
            .map(|s| (*s, d.and_then(|d| d.0.get(*s).cloned())))
            .collect()
    };
    Some(json!({
        "sets": sets,
        "digests": pick(Some(memory)),
        "in_force_digests": pick(in_force),
    }))
}

/// The sets of the cluster's digests that are the default tenant's own material.
#[cfg(feature = "postgres")]
pub(crate) const DEFAULT_SETS: [&str; 3] = ["keys", "policies", "agents"];

/// The tool of the record D17 of the tenancy design writes in the default chain.
#[cfg(feature = "postgres")]
pub(crate) const DEFAULT_SETS_TOOL: &str = "cluster.takeover.default_sets";

/// The reason of the `deny` of [`DEFAULT_SETS_TOOL`] that follows when the promotion it named
/// was not written: the change it told of never came into force.
#[cfg(feature = "postgres")]
pub(crate) const DEFAULT_SETS_NOT_PROMOTED: &str = "promotion_not_recorded";

/// Write `cluster.takeover.default_sets` in the default chain: the default tenant's sets the
/// takeover changed (`changed`, [`default_sets_changed`]), with the id of the promotion record
/// it goes with. Written as an `allow` before the promotion; applied only with its record, so
/// a failure refuses the takeover. Written again as a `deny` with
/// [`DEFAULT_SETS_NOT_PROMOTED`] when the promotion it named then fails and is surely not
/// written ([`owed_deny`]).
///
/// # Errors
///
/// The record could not be written, as text: the node does not serve.
#[cfg(feature = "postgres")]
fn write_default_sets(
    s: &AppState,
    changed: &Value,
    promotion: uuid::Uuid,
    (term, epoch): (u64, u64),
    decision: attenuo_core::Decision,
    reason: &str,
) -> Result<(), String> {
    let mut args = changed.clone();
    args["promotion_record_id"] = json!(promotion);
    args["term"] = json!(term);
    args["new_epoch"] = json!(epoch);
    args["node_id"] = json!(s.leadership.node_id().unwrap_or_default());
    let record = crate::routes::admin_record(
        &crate::takeover::who(),
        DEFAULT_SETS_TOOL,
        decision,
        reason,
        Vec::new(),
        args,
        s.now(),
    );
    let audit = &s.tenants().default_tenant().stores.audit;
    s.metrics
        .time_audit_append(|| attenuo_audit::AuditSink::append(audit.as_ref(), record))
        // The deny that takes the change back has to name it.
        .and_then(crate::tenancy::access::told)
        .map_err(|e| {
            tracing::error!(error = %e, "the takeover's change of the default tenant's sets was not recorded in its chain");
            format!(
                "the record of {DEFAULT_SETS_TOOL} could not be written ({e}): the node does not \
                 serve"
            )
        })
}

/// The refusal of a reload whose digests in force (`digests`, the record's text) could not be
/// recorded. The store bounds the record's length and the number of its entries, of which each
/// tenant takes a few: a record that does not fit is refused whole, never cut, and the answer
/// says what makes room.
#[cfg(feature = "postgres")]
fn in_force_refused(
    set: &str,
    digests: Option<&attenuo_audit::InForceDigests>,
    e: &attenuo_audit::AuditError,
) -> ApiError {
    tracing::error!(set, error = %e, "the digests in force could not be recorded: the reload is refused");
    let detail = if let Some(Err(why)) = digests.map(attenuo_audit::InForceDigests::check_size) {
        format!(
            "the reload passed its checks, but {why}. So the reload was not applied; what was in \
             force stays in force. A tenant that is disabled or removed takes room until its name \
             is retired: retire the names no longer used, or add fewer tenants"
        )
    } else {
        "the reload passed its checks but the cluster's record of the digests in force could \
         not be written, so it was not applied; what was in force stays in force"
            .to_owned()
    };
    ApiError::new(
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        detail,
    )
    .with_code("cluster_in_force_unrecorded")
}

/// The refusal of a keys reload whose ceiling of the dropped key `kid` could not be stored.
#[cfg(feature = "postgres")]
fn ceiling_refused(kid: &str, e: &attenuo_audit::AuditError) -> ApiError {
    tracing::error!(kid, error = %e, "a key ceiling could not be stored: the keys reload is refused");
    ApiError::new(
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        "the keys reload passed its checks but the ceiling of a dropped audit key could not be \
         stored, so it was not applied; the keys in force are unchanged",
    )
    .with_code("key_ceiling_unrecorded")
}

/// What the store found when it stored the ceiling `ceiling` of the dropped key `kid`: a row
/// there already for that key and signer is kept. When it is lower than the one wanted (the
/// ceiling of an earlier drop), that is logged and counted: a node that starts or takes over
/// goes by the rows, so it trusts the key for less than this one. A higher one takes nothing
/// away. A row there that the signer did not make (a planted one) never gets here: the store logs
/// it, and with no row that answers it refuses the ceiling, and the keys reload with it.
#[cfg(feature = "postgres")]
fn note_ceiling(
    counters: &crate::cluster::ClusterCounters,
    listed: &attenuo_audit::CheckpointKeys,
    kid: &str,
    ceiling: u64,
    written: attenuo_audit::CeilingWrite,
) {
    let conflicts = &counters.key_ceiling_conflicts;
    match written {
        attenuo_audit::CeilingWrite::Inserted(at) if at == ceiling => {}
        attenuo_audit::CeilingWrite::Inserted(at) => {
            conflicts.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            tracing::warn!(
                kid,
                wanted = ceiling,
                stored = at,
                "a key ceiling was capped at the audit head: its row does not verify, \
                 so a node that takes over does not trust the key at all"
            );
        }
        attenuo_audit::CeilingWrite::Present(row) => {
            let verifies = row.verify(listed).is_ok();
            if !verifies || row.ceiling < ceiling {
                conflicts.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                tracing::warn!(
                    kid,
                    wanted = ceiling,
                    stored = row.ceiling,
                    verifies,
                    "a key ceiling row of this key and signer was there already, lower than the \
                     one this leader would store: after a restart or a takeover a node trusts \
                     the key up to the stored one, or, when that is 0, up to the lowest other \
                     ceiling of the key that verifies"
                );
            }
        }
    }
}

/// Count a takeover refused for the digests `differs` names: once under each [`DRIFT_SETS`]
/// entry one of them counts under (two tenants' keys count once, as `tenant_keys`), and the
/// drift of each such set set to 1.
#[cfg_attr(not(feature = "postgres"), allow(dead_code))]
fn count_refused_takeover(counters: &crate::cluster::ClusterCounters, differs: &[String]) {
    let sets: std::collections::BTreeSet<usize> =
        differs.iter().filter_map(|d| drift_set(d)).collect();
    for i in sets {
        counters.takeover_digest_mismatches[i].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        counters.digest_drift[i].store(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Set the drift gauge of each [`DRIFT_SETS`] entry: 1 when one of the digests `drift` names
/// counts under it, 0 otherwise.
#[cfg_attr(not(feature = "postgres"), allow(dead_code))]
fn set_drift(counters: &crate::cluster::ClusterCounters, drift: &[String]) {
    for (i, gauge) in counters.digest_drift.iter().enumerate() {
        gauge.store(
            u64::from(drift.iter().any(|d| drift_set(d) == Some(i))),
            std::sync::atomic::Ordering::Relaxed,
        );
    }
}

/// The import markers this node's config pins (`[tenancy.imports]`), by tenant, as it read them
/// at its start; `None` with tenancy off. For the node's report and `GET /admin/cluster` only:
/// no decision reads it, and it is no part of the digests.
fn shown_pins(state: &AppState) -> Option<BTreeMap<String, String>> {
    let pins = state.tenancy()?.import_pins();
    Some(
        pins.as_written()
            .map(|(tenant, pin)| (tenant.to_string(), pin))
            .collect(),
    )
}

/// The tenants whose pin in `own`, the pins of the node `node_id`, is not the one `leader`
/// shows, the row of the node the lease names; one that only one side pins differs. When the
/// lease has run out, that is the last node that took it, also one whose takeover was refused.
/// `None` when it is this node, or when its row is missing or shows no pins (an older release,
/// or tenancy off).
#[cfg(feature = "postgres")]
fn pins_unlike_leaders(
    own: &BTreeMap<String, String>,
    node_id: Option<&str>,
    leader: Option<&attenuo_audit::NodeRow>,
) -> Option<Vec<String>> {
    let leader = leader.filter(|l| Some(l.node_id.as_str()) != node_id)?;
    let theirs: BTreeMap<String, String> =
        serde_json::from_value(leader.report.get("import_pins")?.clone()).ok()?;
    if theirs
        .keys()
        .any(|t| attenuo_core::TenantId::parse(t).is_err())
    {
        return None;
    }
    let names: std::collections::BTreeSet<&String> = own.keys().chain(theirs.keys()).collect();
    Some(
        names
            .into_iter()
            .filter(|t| own.get(*t) != theirs.get(*t))
            .cloned()
            .collect(),
    )
}

/// The members of a node's report that did not fit in its last one.
type LeftOut = std::collections::BTreeSet<&'static str>;

/// The most characters the database takes for one node's report (`cluster_node_report`).
#[cfg(feature = "postgres")]
const REPORT_MAX: usize = 16_384;

/// Put `pins` and the tenants whose pin is `differing` in `report`. A member that would make
/// the report longer than the database takes is left out: the rest of the report matters more.
/// `left_out` has the members the node's report before this one left out: the log says it of a
/// member when that starts, not at each report while it lasts.
#[cfg(feature = "postgres")]
fn put_pins(
    report: &mut Value,
    pins: &BTreeMap<String, String>,
    differing: Option<&Vec<String>>,
    left_out: &mut LeftOut,
) {
    for (member, value) in [
        ("import_pins", json!(pins)),
        ("import_pins_differing", json!(differing)),
    ] {
        report[member] = value;
        if report.to_string().chars().count() > REPORT_MAX {
            if let Some(report) = report.as_object_mut() {
                report.remove(member);
            }
            if left_out.insert(member) {
                tracing::warn!(
                    member,
                    "this node's cluster report is too long with this member: it is left out of \
                     every report until it fits, which is not logged again"
                );
            }
        } else {
            left_out.remove(member);
        }
    }
}

/// With tenancy on, put this node's import pins in its `report`, with the tenants whose pin is
/// not the leader's, and set the gauge of their number. When the store does not give the
/// leader's row, the gauge stays as it was.
#[cfg(feature = "postgres")]
async fn report_pins(state: &Arc<AppState>, report: &mut Value, left_out: &mut LeftOut) {
    let Some(pins) = shown_pins(state) else {
        return;
    };
    let read = state
        .blocking(|s| {
            let store = s.leadership.cluster_store().expect("a report has a store");
            store.lease_holder_node()
        })
        .await;
    let differing = match read {
        Ok(leader) => {
            let differing = pins_unlike_leaders(&pins, state.leadership.node_id(), leader.as_ref());
            state.leadership.counters().import_pins_differing.store(
                differing.as_ref().map_or(0, |d| d.len() as u64 + 1),
                std::sync::atomic::Ordering::Relaxed,
            );
            differing
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                "the leader's report could not be read: whether this node pins the same import \
                 markers is not known"
            );
            None
        }
    };
    put_pins(report, &pins, differing.as_ref(), left_out);
}

/// How often a node on Postgres writes its own row in `cluster_nodes`.
pub const REPORT_EVERY: std::time::Duration = std::time::Duration::from_secs(5);

/// The newest record of the digests in force and the stored key ceilings, as the store has
/// them, and whether the record verifies on this node.
#[cfg(feature = "postgres")]
struct Judged {
    in_force: Option<Recorded>,
    ceilings: Vec<attenuo_audit::KeyCeiling>,
    /// `None` when that is not known ([`OnDisk::verified`]), or without a record.
    verified: Option<bool>,
    /// Whether this node led while the record was read and checked, with the keys in force.
    leads: bool,
}

/// What [`read_for_report`] calls the read of the store's tenancy state.
#[cfg(feature = "postgres")]
pub(crate) const STORE_STATE: &str = "the store's tenancy state";

/// By what a report judges the record of the digests in force ([`judged_by`]).
#[cfg(feature = "postgres")]
enum JudgedBy {
    /// What this node knows of the store ([`check_in_force_with`]).
    Memory,
    /// The store is marked for tenancy, and this node started before a leader finished that
    /// step. The record is judged as this node's takeover would judge it, on a store that still
    /// waits for the step too ([`check_in_force_at_takeover`]): under the platform key of its
    /// files, or for the one record the marker names (held here), under the `[issuer]` keys.
    Marker(Option<attenuo_audit::InForceMark>),
    /// The store's state is not known: nothing is said of the record.
    Unknown,
}

/// By what the report that asks judges the record of the digests in force. A node that waits as
/// a standby reads the store's tenancy state at its start and its takeover only, so one that
/// started before a leader finished turning tenancy on reads it here, in each report, within
/// [`REPORT_READ_LIMIT`]. Only the report learns it: nothing is kept, and the platform chain in
/// this node's memory stays as it is until the node takes over.
///
/// # Errors
///
/// The store could not be read.
#[cfg(feature = "postgres")]
async fn judged_by(state: &Arc<AppState>) -> Result<JudgedBy, attenuo_audit::AuditError> {
    if state.leadership.cluster_store().is_none()
        || !state.store_rules().is_some_and(|r| r.tenancy_on)
        || state.platform_chain().is_enabled()
    {
        return Ok(JudgedBy::Memory);
    }
    let reader = Arc::clone(state);
    let read = read_for_report(state, STORE_STATE, async move {
        reader
            .blocking(crate::tenancy::platform::marked_in_force)
            .await
    });
    let why = match read.await {
        Ok(Ok(marked)) => return Ok(marked.map_or(JudgedBy::Memory, JudgedBy::Marker)),
        // The store answered, and its marker does not agree with its chains.
        Ok(Err(e @ attenuo_audit::AuditError::Tenancy { .. })) => e.to_string(),
        Ok(Err(e)) => return Err(e),
        Err(why) => why,
    };
    tracing::warn!(
        why,
        "the store's tenancy state is not known: whether the digests in force verify is not \
         known either"
    );
    Ok(JudgedBy::Unknown)
}

#[cfg(feature = "postgres")]
impl JudgedBy {
    /// Whether `found` counts under the keys of `files`; `None` when that cannot be told.
    fn check(&self, state: &AppState, files: &OnDisk, found: &Recorded) -> Option<bool> {
        if found.counted().is_err() {
            // Whatever the keys are: no signature makes up for that.
            return Some(false);
        }
        let checked = match self {
            Self::Memory => {
                check_in_force_with(state, found, &files.keys, files.platform_keys.as_ref())
            }
            Self::Marker(marked) => {
                let memory = state.platform_chain().checkpoint_keys();
                // With no platform key here yet, the marker's record still counts.
                let platform = files.platform_keys.clone().or(memory).unwrap_or_default();
                check_enabled(found, &files.keys, Some(&platform), *marked)
            }
            Self::Unknown => return None,
        };
        Some(checked.is_ok())
    }

    /// The sets of the keys [`check`](Self::check) takes for `found`: none when keys do not
    /// matter to its answer.
    fn needs(&self, state: &AppState, found: &Recorded) -> &'static [&'static str] {
        match self {
            _ if found.counted().is_err() => &[],
            Self::Memory => keys_of(state, &found.row),
            Self::Marker(marked) => keys_on_enabled(&found.row, *marked),
            Self::Unknown => &[],
        }
    }
}

/// Judge `in_force` and `ceilings`, as read from the store, with the keys of `files` and the
/// record as `by` says. When a check fails with keys this node did not read, or cannot be made,
/// and it leads, both are read and checked again with the keys in memory ([`as_leader`]).
#[cfg(feature = "postgres")]
async fn judge(
    state: &Arc<AppState>,
    files: &mut OnDisk,
    by: &JudgedBy,
    in_force: Option<Recorded>,
    ceilings: Vec<attenuo_audit::KeyCeiling>,
) -> Result<Judged, attenuo_audit::AuditError> {
    let open = in_force.as_ref().is_some_and(|row| {
        by.check(state, files, row)
            .is_none_or(|ok| !ok && by.needs(state, row).iter().any(|set| files.unchecked(set)))
    }) || ceilings
        .iter()
        .any(|c| files.ceiling_verified(c, false).is_none());
    if open {
        let keys = (!files.unchecked("keys")).then(|| files.keys.clone());
        let platform = files.platform_keys.clone();
        let led = state
            .blocking(move |s| as_leader(s, keys, platform.as_ref()))
            .await?;
        if let Some((judged, keys)) = led {
            files.keys = keys;
            return Ok(judged);
        }
    }
    let verified = in_force.as_ref().and_then(|row| {
        let ok = by.check(state, files, row)?;
        files.verified(ok, by.needs(state, row), false)
    });
    Ok(Judged {
        in_force,
        ceilings,
        verified,
        leads: false,
    })
}

/// On a node that leads and serves: the record of the digests in force and the key ceilings,
/// read and checked under the lock that a reload holds from its record to its swap
/// (`in_force_lock`), so the keys in memory are never older than what was read. With `issuer`
/// and `platform`, the keys of the files that were read; those in memory otherwise. Also the
/// `[issuer]` keys it used. `None` on any other node.
#[cfg(feature = "postgres")]
fn as_leader(
    state: &AppState,
    issuer: Option<attenuo_audit::CheckpointKeys>,
    platform: Option<&attenuo_audit::CheckpointKeys>,
) -> Result<Option<(Judged, attenuo_audit::CheckpointKeys)>, attenuo_audit::AuditError> {
    // `None` too while a takeover is not finished: it has the keys it had as a standby.
    let serving = state.leadership.serving();
    if serving.is_none() {
        return Ok(None);
    }
    let Some(store) = state.leadership.cluster_store() else {
        return Ok(None);
    };
    let _lock = state
        .leadership
        .in_force_lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let in_force = read_in_force(state)?;
    let ceilings = store.key_ceilings()?;
    let issuer = issuer.unwrap_or_else(|| {
        let tenant = state.tenants().default_tenant();
        tenant.keys().checkpoint_keys.clone()
    });
    let verified = in_force
        .as_ref()
        .map(|row| check_in_force_with(state, row, &issuer, platform).is_ok());
    // Asked again after the reads: a later leader may have written what they found.
    if state.leadership.serving() != serving {
        return Ok(None);
    }
    let judged = Judged {
        in_force,
        ceilings,
        verified,
        leads: true,
    };
    Ok(Some((judged, issuer)))
}

/// What [`own_report`] found.
#[cfg_attr(not(feature = "postgres"), allow(dead_code))]
struct OwnReport {
    /// This node's row in `cluster_nodes`: short, its texts cut.
    row: Value,
    /// The sets whose files differ from the digests in force; `None` when not known.
    drift: Option<Vec<String>>,
    /// Why this node's files say nothing, in full, for the log.
    error: Option<String>,
    /// The files that were not read, each with the reason in full, for the log.
    unread: Vec<String>,
    /// The sets a takeover may load otherwise ([`OnDisk::unsettled`]).
    unsettled: std::collections::BTreeSet<String>,
}

/// What this node says of itself in `cluster_nodes`, short whatever the number of tenants
/// ([`OnDisk::short_json`]; [`cluster_status`] shows this node's own digests in full): the
/// digests of its files and of what it holds in memory, the sets whose files differ from the
/// digests in force (every set it has in memory when its files cannot be read or a reload would
/// refuse them: it would not take over), and its clock gap. And what the row leaves out: every
/// name of the drift, and the errors in full. No drift found (`None`) when the store did not
/// give the digests in force: it is not known.
#[cfg_attr(not(feature = "postgres"), allow(dead_code))]
async fn own_report(state: &Arc<AppState>) -> OwnReport {
    #[cfg(feature = "postgres")]
    let (mut files, by) = tokio::join!(on_disk(state), judged_by(state));
    #[cfg(not(feature = "postgres"))]
    let files = on_disk(state).await;
    let mut memory = in_memory(state);
    // The last keys of a tenant that is off are the record's, not what this node enforces.
    memory.drop_kept();
    #[cfg(feature = "postgres")]
    let in_force = state.blocking(read_in_force).await;
    #[cfg(not(feature = "postgres"))]
    let in_force: Option<()> = None;
    #[cfg_attr(not(feature = "postgres"), allow(unused_mut))]
    let mut drift = Some(Vec::new());
    #[cfg_attr(not(feature = "postgres"), allow(unused_mut))]
    let mut verified: Option<bool> = None;
    #[cfg(feature = "postgres")]
    let judged = match (&mut files, in_force, by) {
        (_, Ok(None), _) => Ok(()),
        (_, Err(e), _) => Err(e),
        (Err(_), Ok(Some(_)), _) => {
            verified = Some(false);
            drift = Some(memory.all_sets());
            Ok(())
        }
        // Under the keys the files hold now, the platform key's too: a standby does not
        // reload, and a leader's rotation signs the record with the new key.
        (Ok(f), Ok(in_force), Ok(by)) => {
            judge(state, f, &by, in_force, Vec::new())
                .await
                .map(|judged| {
                    verified = judged.verified;
                    if let Some(found) = judged.in_force {
                        if let Err(why) = &found.digests {
                            tracing::warn!(
                                why = %why,
                                "the newest record of the digests in force cannot be used"
                            );
                        }
                        drift = Some(f.drift_from(found.digests.as_ref().ok(), verified));
                    }
                })
        }
        (Ok(_), Ok(Some(_)), Err(e)) => Err(e),
    };
    #[cfg(feature = "postgres")]
    if let Err(e) = judged {
        tracing::warn!(
            error = %e,
            "the digests in force, or the store's tenancy state they are checked by, could not \
             be read: whether this node's files differ from them is not known"
        );
        drift = None;
    }
    #[cfg(not(feature = "postgres"))]
    let _ = &in_force;
    let mut in_memory = memory.short_json();
    in_memory["tls_certificate"] = json!(own_certificate(state));
    let mut report = json!({
        "files": match &files {
            Ok(f) => f.short_json(),
            Err(e) => json!({"error": cut(e)}),
        },
        "in_memory": in_memory,
        "drift": drift.as_ref().map(|d| &d[..d.len().min(SHOWN_NAMES)]),
        "in_force_verified": verified,
        "in_force_unrecorded": state
            .leadership
            .counters()
            .in_force_unrecorded
            .load(std::sync::atomic::Ordering::Relaxed)
            != 0,
        "clock_skew_seconds": clock_seconds(state),
    });
    if let Some(more) = drift.as_ref().map(|d| d.len().saturating_sub(SHOWN_NAMES)) {
        if more > 0 {
            report["drift_left_out"] = json!(more);
        }
    }
    let (error, unread, unsettled) = match files {
        Ok(f) => {
            let unread = f.unread.into_iter();
            let unread = unread.map(|(set, e)| format!("{set}: {e}")).collect();
            (None, unread, f.unsettled)
        }
        Err(e) => (Some(e), Vec::new(), std::collections::BTreeSet::new()),
    };
    OwnReport {
        row: report,
        drift,
        error,
        unread,
        unsettled,
    }
}

/// What a report's warnings say of `drift`, with the sets `unsettled` a takeover may load
/// otherwise ([`OnDisk::unsettled`]): the sets that refuse a takeover of this node, and whether
/// the settings only a start reads ([`CONFIG`]) differ, which refuses none.
#[cfg(feature = "postgres")]
fn drift_that_refuses(
    drift: Vec<String>,
    unsettled: &std::collections::BTreeSet<String>,
) -> (Vec<String>, bool) {
    let (config, mut refuse): (Vec<String>, Vec<String>) =
        drift.into_iter().partition(|set| set == CONFIG);
    refuse.retain(|set| !unsettled.contains(set));
    (refuse, !config.is_empty())
}

#[cfg_attr(not(feature = "postgres"), allow(dead_code))]
fn clock_seconds(state: &AppState) -> Option<f64> {
    #[cfg(feature = "postgres")]
    {
        state
            .leadership
            .clock_skew()
            .and_then(|(s, _)| s)
            .map(|s| s.seconds())
    }
    #[cfg(not(feature = "postgres"))]
    {
        let _ = state;
        None
    }
}

/// Write this node's row in `cluster_nodes` now, and set the gauges of the drift and, with
/// tenancy on, of the import pins that are not the leader's. Nothing without a cluster store.
///
/// # Errors
///
/// The store's refusal, as text.
#[doc(hidden)]
pub async fn report_now(state: &Arc<AppState>) -> Result<(), String> {
    report_after(state, &mut LeftOut::new()).await
}

/// [`report_now`], after a report that left out the members `left_out`, which are then those
/// this one leaves out.
async fn report_after(state: &Arc<AppState>, left_out: &mut LeftOut) -> Result<(), String> {
    #[cfg(feature = "postgres")]
    {
        if state.leadership.cluster_store().is_none() {
            return Ok(());
        }
        record_in_force_again(state).await;
        let OwnReport {
            mut row,
            drift,
            error,
            unread,
            unsettled,
        } = own_report(state).await;
        report_pins(state, &mut row, left_out).await;
        // Not known: the gauges stay as they were.
        if let Some(drift) = &drift {
            set_drift(&state.leadership.counters(), drift);
        }
        let drift = drift.unwrap_or_default();
        if let (Some(error), false) = (&error, drift.is_empty()) {
            tracing::warn!(
                error = %error,
                differing = %shown(&drift),
                "this node's files cannot be read, or a reload would refuse them: every set \
                 counts as different from the digests in force, and it would not take over"
            );
        } else if row["in_force_verified"] == json!(false) {
            tracing::warn!(
                "the newest record of the digests in force does not verify under this node's \
                 keys, or its entries are not the ones it signs: every set counts as different, \
                 and it would not take over"
            );
        } else {
            // `config` refuses no takeover, so it has a line of its own.
            let (refuse, config) = drift_that_refuses(drift, &unsettled);
            if !refuse.is_empty() {
                tracing::warn!(
                    differing = %shown(&refuse),
                    "this node's files differ from the digests in force: it would not take over"
                );
            }
            if !unsettled.is_empty() {
                let sets: Vec<String> = unsettled.into_iter().collect();
                tracing::warn!(
                    sets = %shown(&sets),
                    "a takeover may load these otherwise than this node's files say: the last \
                     load here refused the tenant's files or keys, or the files changed since and \
                     a load would refuse them now (or they are not checked yet), or its \
                     signing key file is missing. Whether they would refuse the takeover is not \
                     known"
                );
            }
            if config {
                tracing::warn!(
                    "the settings that only a start reads (the digest `config`) differ between \
                     this node's config and the leader's: that refuses no takeover, and this node \
                     would lead with its own"
                );
            }
        }
        if !unread.is_empty() {
            tracing::warn!(
                unread = %unread.join(", "),
                "this node's cluster report does not have these files: a file system may not \
                 answer, and a takeover, which reads them again, may fail on them"
            );
        }
        let (role, epoch) = role_and_epoch(state);
        state
            .blocking(move |s| {
                s.leadership
                    .cluster_store()
                    .map_or(Ok(()), |c| c.report(role, epoch, &row))
            })
            .await
            .map_err(|e| e.to_string())
    }
    #[cfg(not(feature = "postgres"))]
    {
        let _ = (state, left_out);
        Ok(())
    }
}

fn role_and_epoch(state: &AppState) -> (&'static str, u64) {
    match state.leadership.state().role {
        crate::cluster::Role::Leader { epoch } => ("leader", epoch),
        crate::cluster::Role::Standby => ("standby", 0),
        crate::cluster::Role::Unknown => ("unknown", 0),
    }
}

/// Write this node's row every [`REPORT_EVERY`] until `stop` resolves (Postgres; nothing
/// otherwise). A failed report is logged once until one succeeds, and a member that does not fit
/// in the report once until it does.
pub(crate) async fn report_ticks(
    state: Arc<AppState>,
    stop: impl std::future::Future<Output = ()>,
) {
    tokio::pin!(stop);
    let mut tick = tokio::time::interval(REPORT_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut failing = false;
    let mut left_out = LeftOut::new();
    loop {
        tokio::select! {
            () = &mut stop => return,
            _ = tick.tick() => {}
        }
        match report_after(&state, &mut left_out).await {
            Ok(()) => failing = false,
            Err(e) => {
                if !failing {
                    tracing::warn!(error = %e, "this node's cluster report was not written");
                }
                failing = true;
            }
        }
    }
}

/// Whether this server writes a cluster report (it has a cluster store).
pub(crate) fn reports(state: &AppState) -> bool {
    #[cfg(feature = "postgres")]
    {
        state.leadership.cluster_store().is_some()
    }
    #[cfg(not(feature = "postgres"))]
    {
        let _ = state;
        false
    }
}

/// The value of `--accept-cluster-digests` that accepts this node's files over `row`, the
/// newest record of the digests in force: the combined digest a takeover compares (of what
/// its reload puts in force), then the record ([`DigestOverride::of`], as the takeover makes it).
/// From the files on disk when they give every digest a takeover compares
/// ([`OnDisk::as_a_takeover_reads`]); with keys this node does not read between takeovers (those
/// of an external signer), files not read in time, or a tenant's files that its last load
/// refused or a load would refuse now, the value its last refused takeover printed over that
/// same record; otherwise `None`.
#[cfg(feature = "postgres")]
fn accept_value(
    files: Option<&OnDisk>,
    leadership: &crate::cluster::Leadership,
    row: &attenuo_audit::InForceRecord,
) -> Option<String> {
    if let Some(f) = files.filter(|f| f.as_a_takeover_reads()) {
        return Some(DigestOverride::of(&f.digests, row).value());
    }
    leadership
        .refused_override()
        .filter(|o| o.epoch == row.epoch && o.seq == row.seq)
        .map(|o| o.value())
}

/// `GET /admin/cluster` (role `admin`, every node): this node's role, epoch, term and clock
/// gap; the lease's holder and expiry; the digests of this node's files and of what it holds
/// in memory; the newest record of the digests in force and whether it verifies under this
/// node's keys (null when that is not known, `OnDisk::verified`); the sets whose files differ
/// from it (`drift`); each node's row (last seen, digests, drift, clock gap); the stored
/// ceilings of dropped audit keys, each with whether it verifies here; and, with tenancy on,
/// the import pins of the nodes. Reads only: a standby
/// serves it. On SQLite, the one node: no lease, no record, no other node.
///
/// # Errors
///
/// 500 `server_error` when the cluster tables cannot be read.
pub async fn cluster_status(State(state): State<Arc<AppState>>) -> Result<Json<Value>, ApiError> {
    #[cfg(feature = "postgres")]
    let (mut files, by) = tokio::join!(on_disk(&state), judged_by(&state));
    #[cfg(not(feature = "postgres"))]
    let files = on_disk(&state).await;
    let mut memory = in_memory(&state);
    memory.drop_kept();
    let leadership = &state.leadership;
    let rs = leadership.state();
    let (role, _) = role_and_epoch(&state);
    let serving = leadership.serving();
    #[cfg_attr(not(feature = "postgres"), allow(unused_mut))]
    let mut body = json!({
        "single_node": leadership.is_single(),
        "node": {
            "role": role,
            "serving": serving.is_some(),
            "term": rs.term,
            "epoch": match rs.role {
                crate::cluster::Role::Leader { epoch } => Some(epoch),
                _ => None,
            },
        },
        "files": match &files {
            Ok(f) => f.json(),
            Err(e) => json!({"error": e}),
        },
        "in_memory": {
            "digests": memory.0,
            "combined": memory.combined(),
            "tls_certificate": own_certificate(&state),
        },
        "accepted_digests": leadership.accepted_digests().map(|a| a.value()),
        "lease": Value::Null,
        "clock": Value::Null,
        "replication": Value::Null,
        "in_force": Value::Null,
        "drift": Vec::<String>::new(),
        "nodes": Vec::<Value>::new(),
        "key_ceilings": Vec::<Value>::new(),
    });
    let pins = shown_pins(&state);
    if let Some(pins) = &pins {
        body["import_pins"] = json!(pins);
        body["import_pins_differing"] = Value::Null;
    }
    #[cfg(feature = "postgres")]
    if leadership.cluster_store().is_some() {
        body["node"]["id"] = json!(leadership.node_id());
        if let Some(facts) = leadership.replication_facts() {
            body["replication"] = facts.json();
        }
        if let Some((skew, bound)) = leadership.clock_skew() {
            body["clock"] = json!({
                "skew_seconds": skew.map(|s| s.seconds()),
                "uncertainty_seconds": skew.map(|s| s.uncertainty_micros as f64 / 1e6),
                "max_seconds": bound.as_secs_f64(),
                "over_bound": skew.is_some_and(|s| s.exceeds(bound)),
            });
        }
        let read = state
            .blocking(move |s| {
                let store = s.leadership.cluster_store().expect("checked above");
                Ok::<_, attenuo_audit::AuditError>((
                    store.lease()?,
                    read_in_force(s)?,
                    store.nodes()?,
                    store.key_ceilings()?,
                    // Without tenancy no pins are compared.
                    s.tenancy()
                        .map(|_| store.lease_holder_node())
                        .transpose()?
                        .flatten(),
                ))
            })
            .await?;
        let (lease, in_force, nodes, ceilings, leader) = read;
        if let Some(pins) = &pins {
            body["import_pins_differing"] = json!(pins_unlike_leaders(
                pins,
                leadership.node_id(),
                leader.as_ref()
            ));
        }
        body["lease"] = json!({
            "holder": lease.holder,
            "epoch": lease.epoch,
            "until": lease.until,
            "expired": lease.expired,
        });
        // The same check as the takeover's and the node's report (D16 of the tenancy design):
        // on an enabled store the platform key, or the `[issuer]` keys for the one record the
        // store's marker names. Files in error verify nothing, as they would not take over.
        // A store fault in the read of the tenancy state alone does not take the rest of the
        // answer away.
        let by = by.unwrap_or_else(|e| {
            tracing::warn!(
                error = %e,
                "the store's tenancy state could not be read: whether the digests in force \
                 verify is not known"
            );
            JudgedBy::Unknown
        });
        let judged = match &mut files {
            Ok(f) => judge(&state, f, &by, in_force, ceilings).await?,
            Err(_) => Judged {
                in_force,
                ceilings,
                verified: Some(false),
                leads: false,
            },
        };
        let Judged {
            in_force,
            ceilings,
            verified,
            leads,
        } = judged;
        if let Some(Recorded { row, digests }) = &in_force {
            let old = digests.as_ref().ok();
            body["in_force"] = json!({
                "epoch": row.epoch,
                "seq": row.seq,
                "node_id": row.node_id,
                "kid": row.kid,
                "recorded_at": row.recorded_at,
                "digests": old.map(|d| &d.0),
                "verified": verified,
                "accept_value": accept_value(files.as_ref().ok(), leadership, row),
            });
            body["drift"] = json!(files
                .as_ref()
                .map_or_else(|_| memory.all_sets(), |f| f.drift_from(old, verified)));
        }
        body["nodes"] = nodes
            .into_iter()
            .map(|n| {
                let mut node = json!({
                    "node_id": n.node_id,
                    "role": n.role,
                    "epoch": n.epoch,
                    "first_seen": n.first_seen,
                    "last_seen": n.last_seen,
                    "seen_seconds_ago": n.seen_ms_ago as f64 / 1000.0,
                    "files": n.report.get("files"),
                    "in_memory": n.report.get("in_memory"),
                    "drift": n.report.get("drift"),
                    "drift_left_out": n.report.get("drift_left_out"),
                    "clock_skew_seconds": n.report.get("clock_skew_seconds"),
                });
                if pins.is_some() {
                    for member in ["import_pins", "import_pins_differing"] {
                        node[member] = json!(n.report.get(member));
                    }
                }
                node
            })
            .collect();
        let ceiling_verified = |c: &attenuo_audit::KeyCeiling| {
            let files = files.as_ref();
            files.map_or(Some(false), |f| f.ceiling_verified(c, leads))
        };
        body["key_ceilings"] = ceilings
            .into_iter()
            .map(|c| {
                json!({
                    "kid": c.kid,
                    "signer_kid": c.signer_kid,
                    "ceiling": c.ceiling,
                    "recorded_at": c.recorded_at,
                    // The default chain's ceilings: signed by that chain's signer, the
                    // `[issuer]` key, on an enabled store too (D16).
                    "verified": ceiling_verified(&c),
                })
            })
            .collect();
    }
    Ok(Json(body))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `deny` of `cluster.takeover.default_sets` is owed only after a promotion surely not
    /// written: none after one that was, or whose commit gave no answer.
    #[cfg(feature = "postgres")]
    #[test]
    fn a_default_sets_deny_is_owed_only_when_the_promotion_is_surely_not_written() {
        let told = json!({"sets": ["agents"]});
        let failed = |may_be_in_log| {
            Err(UnitFailed {
                why: String::new(),
                may_be_in_log,
            })
        };
        assert_eq!(owed_deny(&failed(false), Some(&told)), Some(&told));
        assert_eq!(owed_deny(&failed(true), Some(&told)), None);
        assert_eq!(owed_deny(&Ok(()), Some(&told)), None);
        assert_eq!(owed_deny(&failed(false), None), None);
    }

    fn digests(pairs: &[(&str, &str)]) -> Digests {
        Digests(
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        )
    }

    #[test]
    fn digests_differ_by_set_and_combine_in_one_order() {
        let a = digests(&[("keys", "1"), ("policies", "2"), ("tls", NONE)]);
        let b = digests(&[("tls", NONE), ("policies", "3"), ("keys", "1")]);
        assert_eq!(a.differing(&b), ["policies"]);
        assert_eq!(a.differing(&a), Vec::<&str>::new());
        // Missing on one side: differs.
        let c = digests(&[("keys", "1"), ("policies", "2")]);
        assert_eq!(a.differing(&c), ["tls"]);
        // The combined digest does not depend on the order the sets were set in.
        let d = digests(&[("policies", "2"), ("tls", NONE), ("keys", "1")]);
        assert_eq!(a.combined(), d.combined());
        assert_ne!(a.combined(), b.combined());
    }

    /// The name of a set of the platform holds no colon and is not the one that stands for the
    /// tenants, and a tenant's name cannot make one entry's name another's.
    #[test]
    fn no_two_digests_in_force_have_one_name() {
        let sets = SETS
            .into_iter()
            .chain([CONSOLE_ROLES, GUARD, PLATFORM_KEYS]);
        for set in sets {
            assert!(!set.contains(':') && set != TENANTS, "{set}");
        }
        // A tenant's name has no colon, so an entry's name ends its prefix at the first one.
        let mut prefixes = ENTRY_PREFIXES.to_vec();
        for p in ENTRY_PREFIXES {
            assert_eq!(p.find(':'), Some(p.len() - 1), "{p}");
            assert!(p.len() + attenuo_core::TenantId::MAX_LEN <= 64, "{p}");
        }
        prefixes.sort_unstable();
        prefixes.dedup();
        assert_eq!(prefixes.len(), ENTRY_PREFIXES.len());
        for name in ["a:b", "keys:acme", ":", "kept:acme"] {
            assert!(attenuo_core::TenantId::parse(name).is_err(), "{name}");
        }
    }

    /// The text of a record with no tenants is what it always was. With tenants it has one digest
    /// over their entries, and is as long for one as for thousands.
    #[test]
    fn the_signed_text_has_one_digest_for_all_tenants() {
        let sets = [
            "keys",
            "policies",
            "operators",
            "agents",
            "tls",
            CONSOLE_ROLES,
            GUARD,
            PLATFORM_KEYS,
        ];
        let sha = "ab".repeat(32);
        let of = |tenants: usize| {
            let mut d = Digests(sets.map(|s| (s.to_owned(), sha.clone())).into());
            for t in 0..tenants {
                for p in ENTRY_PREFIXES {
                    d.set(&format!("{p}t{t}"), sha.clone());
                }
            }
            d
        };
        let (signed, entries) = of(0).split().unwrap();
        assert!(entries.is_empty());
        assert_eq!(serde_json::to_string(&signed).unwrap(), of(0).json());
        let text = |n: usize| {
            let (signed, entries) = of(n).split().unwrap();
            assert_eq!(entries.len(), 3 * n);
            serde_json::to_string(&signed).unwrap()
        };
        assert_eq!(text(1).len(), text(2_000).len());
        // What `attenuo-audit`'s `tests/signed_message_sizes.rs` measures as the longest text.
        assert_eq!(text(2_000).len(), 699);
        // The digest of the entries is that of their JSON, in name order.
        let mut two = digests(&[("tenant:b", "2"), ("keys", "1"), ("tenant:a", "1")]);
        let (signed, _) = two.split().unwrap();
        let sha = sha_hex(br#"{"tenant:a":"1","tenant:b":"2"}"#);
        assert_eq!(signed[TENANTS], sha);
        // A name that is not known is refused, and so is the name that stands for the tenants.
        for name in ["other:a", ":", TENANTS] {
            two.set(name, "x".into());
            let e = two.split().unwrap_err();
            assert!(e.contains(&format!("`{name}`")), "{e}");
            two.0.remove(name);
        }
    }

    /// A record gives back the digests it was made of, and nothing when its rows are not the ones
    /// its text has the digest of: a row changed, added, taken away or renamed, all of them
    /// gone, too many to read. Nor when its text names a tenant itself, or is no text of digests.
    #[cfg(feature = "postgres")]
    #[test]
    fn a_record_counts_only_with_the_entries_it_signs() {
        let all = digests(&[
            ("keys", "k"),
            ("tenant:acme", "a"),
            ("tenant:beta", "b"),
            ("tenant-keys:acme", "ka"),
            ("tenant-keys-kept:beta", "kb"),
        ]);
        let made = all.to_record().unwrap();
        let row = |signed: &str, entries: Option<BTreeMap<String, String>>| {
            Digests::of_record(&attenuo_audit::InForceRecord {
                epoch: 1,
                seq: 1,
                node_id: "n".into(),
                digests: signed.to_owned(),
                kid: String::new(),
                signature: String::new(),
                recorded_at: None,
                entries,
            })
        };
        assert_eq!(row(&made.signed, Some(made.entries.clone())), Ok(all));
        let plain = digests(&[("keys", "k")]);
        let without = plain.to_record().unwrap();
        assert_eq!(without.signed, r#"{"keys":"k"}"#);
        // The text of a server without tenancy, as it was before there were entries.
        let five = digests(&[
            ("tls", "t"),
            ("policies", "p"),
            ("operators", "o"),
            ("keys", "k"),
            ("agents", "a"),
        ]);
        let five = five.to_record().unwrap();
        assert_eq!(
            five.signed,
            r#"{"agents":"a","keys":"k","operators":"o","policies":"p","tls":"t"}"#
        );
        assert!(five.entries.is_empty());
        assert_eq!(row(&without.signed, Some(BTreeMap::new())), Ok(plain));

        type Change = fn(&mut BTreeMap<String, String>);
        let changes: [(&str, Change); 6] = [
            ("changed", |e| {
                drop(e.insert("tenant:acme".into(), "x".into()))
            }),
            ("added", |e| drop(e.insert("tenant:new".into(), "x".into()))),
            ("taken away", |e| drop(e.remove("tenant-keys-kept:beta"))),
            ("renamed", |e| {
                let d = e.remove("tenant:beta").unwrap();
                e.insert("tenant:betb".into(), d);
            }),
            ("two exchanged", |e| {
                e.insert("tenant:acme".into(), "b".into());
                e.insert("tenant:beta".into(), "a".into());
            }),
            ("all gone", BTreeMap::clear),
        ];
        for (what, change) in changes {
            let mut entries = made.entries.clone();
            change(&mut entries);
            let e = row(&made.signed, Some(entries)).unwrap_err();
            assert!(
                e.contains("are not the ones the record signs"),
                "{what}: {e}"
            );
        }
        // Rows beside a record that signs none.
        let e = row(&without.signed, Some(made.entries.clone())).unwrap_err();
        assert!(e.contains("are not the ones the record signs"), "{e}");
        let e = row(&made.signed, None).unwrap_err();
        assert!(e.contains("more than 65536 entries"), "{e}");
        let e = row(r#"{"keys":"k","tenant:acme":"a"}"#, Some(BTreeMap::new())).unwrap_err();
        assert!(e.contains("names `tenant:acme` in its text"), "{e}");
        for text in ["[1]", "", r#"{"keys":1}"#] {
            let e = row(text, Some(BTreeMap::new())).unwrap_err();
            assert_eq!(e, "the record is not one of digests", "{text}");
        }
        // Entries with a name this build does not know, though the record signs them.
        let other = BTreeMap::from([("other:x".to_owned(), "1".to_owned())]);
        let text = format!(r#"{{"tenants":"{}"}}"#, entries_digest(&other));
        let e = row(&text, Some(other)).unwrap_err();
        assert!(e.contains("an entry `other:x`"), "{e}");
    }

    /// What a node says of itself fits its row for any number of tenants, also when each has
    /// drifted and has an error of the greatest length.
    #[cfg(feature = "postgres")]
    #[test]
    fn a_nodes_row_has_room_for_any_number_of_tenants() {
        // The bound of `cluster_node_report`.
        const ROW: usize = 16_384;
        let long = "\u{1}\"<é>".repeat(2_000);
        let sha = "ab".repeat(32);
        let name = |t: usize| format!("{t:0>40}");
        let mut d = Digests(
            SETS.into_iter()
                .chain([CONFIG, CONSOLE_ROLES, GUARD, PLATFORM_KEYS])
                .map(|s| (s.to_owned(), sha.clone()))
                .collect(),
        );
        for t in 0..5_000 {
            for p in ENTRY_PREFIXES {
                d.set(&format!("{p}{}", name(t)), sha.clone());
            }
        }
        let files = OnDisk {
            digests: d,
            keys: attenuo_audit::CheckpointKeys::default(),
            tls_certificate: Some(sha.clone()),
            tenant_errors: (0..5_000).map(|t| (name(t), long.clone())).collect(),
            tenants_moved: (0..5_000).map(name).collect(),
            retired_directories: (0..5_000).map(name).collect(),
            unsettled: (0..5_000).map(name).collect(),
            guard_error: Some(long.clone()),
            key_errors: (0..5_000)
                .map(|t| (name(t), "key_file_unreadable"))
                .collect(),
            platform_keys: None,
            unread: [
                TENANT_FILES,
                "keys",
                GUARD,
                "agents",
                "operators",
                CONSOLE_ROLES,
            ]
            .map(|s| (s, long.clone()))
            .into(),
        };
        let v = files.short_json();
        for errors in ["tenant_errors", "key_errors"] {
            assert_eq!(v[errors].as_object().unwrap().len(), SHOWN_NAMES);
            assert_eq!(v[format!("{errors}_left_out")], json!(4_984));
        }
        assert_eq!(v["tenants_moved"].as_array().unwrap().len(), SHOWN_NAMES);
        assert_eq!(v["tenants_moved_left_out"], json!(4_984));
        for names in ["retired_directories", "unsettled"] {
            assert_eq!(v[names].as_array().unwrap().len(), SHOWN_NAMES);
            assert_eq!(v[format!("{names}_left_out")], json!(4_984));
        }
        assert_eq!(v["tenant_entries"], json!(15_000));
        assert_eq!(
            v["digests"]["tenants"],
            json!(files.digests.split().unwrap().0[TENANTS])
        );
        let drift: Vec<String> = (0..SHOWN_NAMES)
            .map(|t| format!("{TENANT_KEYS_PREFIX}{}", name(t)))
            .collect();
        let all = json!({"files": v, "in_memory": files.digests.short_json(), "drift": drift});
        // What is left is for the few numbers and flags of the row.
        let chars = all.to_string().chars().count();
        assert!(chars < ROW - 1_000, "{chars}");

        // One entry that was not read makes the digest over all of them mean nothing.
        let mut one = files.digests.clone();
        one.set(
            &format!("{TENANT_KEYS_PREFIX}{}", name(1)),
            UNCHECKED.into(),
        );
        assert_eq!(one.short_json()["digests"][TENANTS], UNCHECKED);

        // Without tenants the row is what the route shows.
        let plain = OnDisk {
            digests: digests(&[("keys", "1"), ("tls", NONE)]),
            tenant_errors: BTreeMap::new(),
            tenants_moved: vec!["acme".to_owned()],
            retired_directories: std::collections::BTreeSet::new(),
            unsettled: std::collections::BTreeSet::new(),
            key_errors: BTreeMap::new(),
            guard_error: None,
            unread: BTreeMap::new(),
            ..files
        };
        assert_eq!(plain.short_json(), plain.json());
        assert_eq!(plain.json()["tenants_moved"], json!(["acme"]));
        let none = OnDisk {
            tenants_moved: Vec::new(),
            ..plain
        };
        assert!(none.json().get("tenants_moved").is_none());
    }

    /// A list of names is cut to the first ones, with the number of the others.
    #[test]
    fn a_list_of_names_is_cut_with_the_number_left_out() {
        let names = |n: usize| (0..n).map(|i| format!("n{i}")).collect::<Vec<_>>();
        assert_eq!(shown(&names(0)), "");
        assert_eq!(shown(&names(2)), "n0, n1");
        assert_eq!(shown(&names(16)), names(16).join(", "));
        assert_eq!(
            shown(&names(20)),
            format!("{} and 4 more", names(16).join(", "))
        );
        assert_eq!(cut("short"), "short");
        assert_eq!(cut(&"x".repeat(200)), "x".repeat(200));
        assert_eq!(
            cut(&"x".repeat(201)),
            format!("{}\u{2026}", "x".repeat(200))
        );
        // A character that takes more room in JSON counts for it.
        assert_eq!(
            cut(&"\"".repeat(200)),
            format!("{}\u{2026}", "\"".repeat(100))
        );
    }

    /// Nodes that differ in `key_exchange` differ in the `tls` set. At the default the digest is
    /// the one of a node of a version without the setting, so a rolling upgrade sees no change.
    #[test]
    fn the_tls_digest_covers_the_key_exchange() {
        use crate::config::{ClientCertificates, KeyExchange, ServerTlsSection};
        use attenuo_tls::KeyExchange::{PreferPostQuantum, RequirePostQuantum};
        let on = |client_certificates, key_exchange, outgoing| {
            let section = ServerTlsSection {
                cert_pem_path: "a.crt".into(),
                key_pem_path: "a.key".into(),
                client_certificates,
                key_exchange,
            };
            tls_digest_of(Some(&section), outgoing)
        };
        let digest = |c, k| on(c, k, PreferPostQuantum);
        assert_eq!(tls_digest_of(None, PreferPostQuantum), NONE);
        let mut seen = std::collections::BTreeSet::from([NONE.to_owned()]);
        assert!(seen.insert(tls_digest_of(None, RequirePostQuantum)));
        for (mode, name) in [
            (ClientCertificates::Off, "off"),
            (ClientCertificates::Optional, "optional"),
        ] {
            let prefer = digest(mode, KeyExchange::PreferPostQuantum);
            let before = format!("server.tls on\nclient_certificates {name}");
            assert_eq!(prefer, sha_hex(before.as_bytes()));
            assert!(seen.insert(prefer));
            assert!(seen.insert(digest(mode, KeyExchange::RequirePostQuantum)));
            for k in [
                KeyExchange::PreferPostQuantum,
                KeyExchange::RequirePostQuantum,
            ] {
                assert!(seen.insert(on(mode, k, RequirePostQuantum)));
            }
        }
    }

    /// The last keys digest of a tenant that is off is no fact of a node's files: two sides that
    /// differ in it alone do not differ, it is no set of a node, and the value an operator
    /// accepts is the same with and without it. The record of the digests in force holds it.
    #[test]
    fn the_last_keys_of_a_tenant_that_is_off_are_never_compared() {
        let plain = digests(&[("keys", "1"), ("tenant-keys:acme", NOKEY)]);
        let mut kept = plain.clone();
        kept.keep(&BTreeMap::from([("acme".to_owned(), "k1".to_owned())]));
        assert_eq!(
            kept.json(),
            r#"{"keys":"1","tenant-keys-kept:acme":"k1","tenant-keys:acme":"nokey"}"#
        );
        for (a, b) in [(&plain, &kept), (&kept, &plain)] {
            assert_eq!(a.differing(b), Vec::<&str>::new());
            assert_eq!(a.drift(b), Vec::<&str>::new());
            assert_eq!(a.refused_over(b), (Vec::new(), Vec::new()));
            assert_eq!(a.all_sets(), b.all_sets());
            assert_eq!(a.combined(), b.combined());
        }
        assert_eq!(drift_set("tenant-keys-kept:acme"), None);
        assert_eq!(kept.last_keys("acme"), Some(&"k1".to_owned()));
        assert_eq!(plain.last_keys("acme"), None);
        kept.drop_tenant("acme");
        assert_eq!(kept.json(), r#"{"keys":"1"}"#);
    }

    /// Each tenant's digest is compared as a set is: after the sets, by name; a tenant one
    /// side has and the other has not differs (an older node, which names no tenant, differs
    /// from a node with tenants loaded), and without tenants nothing changes.
    #[test]
    fn tenant_digests_are_compared_as_the_sets_are() {
        let base = [("keys", "1"), ("policies", "2")];
        let plain = digests(&base);
        let with = |extra: &[(&'static str, &'static str)]| {
            let mut pairs = base.to_vec();
            pairs.extend_from_slice(extra);
            digests(&pairs)
        };
        let a = with(&[("tenant:acme", "a1"), ("tenant:beta", "b1")]);
        let b = with(&[("tenant:acme", "a2"), ("tenant:beta", "b1")]);
        assert_eq!(a.differing(&b), ["tenant:acme"]);
        // Only on one side, either way.
        let c = with(&[("tenant:acme", "a1")]);
        assert_eq!(a.differing(&c), ["tenant:beta"]);
        assert_eq!(c.differing(&a), ["tenant:beta"]);
        assert_eq!(plain.differing(&a), ["tenant:acme", "tenant:beta"]);
        // A tenant's digest moves the combined digest an override names.
        assert_ne!(a.combined(), b.combined());
        // `all_sets`: every set, then this side's tenants.
        assert_eq!(
            a.all_sets(),
            [
                "keys",
                "policies",
                "operators",
                "agents",
                "tls",
                "tenant:acme",
                "tenant:beta"
            ]
        );
        assert_eq!(plain.all_sets(), SETS);
        // The drift leaves out an unchecked side, for tenants as for sets.
        let d = with(&[("tenant:acme", UNCHECKED), ("tenant:beta", "b1")]);
        assert!(a.drift(&d).is_empty());
    }

    /// The settings only a start reads are in the drift after the sets and before the tenants,
    /// of which a node's row names the first few only, and in nothing that refuses a takeover:
    /// not in `differing`, not in every set of a record that does not verify, not in the
    /// combined digest. A side without the digest differs from none.
    #[test]
    fn the_config_digest_is_in_the_drift_only() {
        let base = [("keys", "1"), ("guard", "g"), ("tenant:acme", "a1")];
        let mut a = digests(&base);
        let mut b = digests(&[("keys", "1"), ("guard", "h"), ("tenant:acme", "a2")]);
        let without = (a.combined(), a.all_sets());
        a.set(CONFIG, "c1".into());
        assert_eq!((a.combined(), a.all_sets()), without);
        assert_eq!(a.config_differs(&b), None);
        assert_eq!(b.config_differs(&a), None);
        assert_eq!(a.drift(&b), ["guard", "tenant:acme"]);
        assert_eq!(b.drift(&a), ["guard", "tenant:acme"]);
        b.set(CONFIG, "c2".into());
        assert_eq!(a.config_differs(&b), Some(true));
        assert_eq!(a.drift(&b), ["guard", CONFIG, "tenant:acme"]);
        assert_eq!(a.differing(&b), ["guard", "tenant:acme"]);
        assert_eq!(a.refused_over(&b).0, ["guard", "tenant:acme"]);
        b.set(CONFIG, "c1".into());
        assert_eq!(a.config_differs(&b), Some(false));
        assert_eq!(a.drift(&b), ["guard", "tenant:acme"]);
    }

    /// A tenant whose files a load refused counts while they are not those in memory, with its
    /// keys when nothing of it is in memory: with the same files, or none on disk, what a
    /// takeover has of it is known. The keys of an enabled tenant count when they were refused
    /// as another's or have no signing key file. Files that changed since do not count.
    #[test]
    fn what_a_takeover_may_load_otherwise_is_not_settled() {
        let sets = |names: &[&str]| -> Vec<String> { names.iter().map(|&n| n.into()).collect() };
        let refused = LoadRefusals {
            at: None,
            files: ["changed", "gone", "never", "same"]
                .map(str::to_owned)
                .into(),
            keys: ["shared", "off"].map(str::to_owned).into(),
        };
        let files = digests(&[
            ("tenant:changed", "2"),
            ("tenant:loaded", "2"),
            ("tenant:never", "2"),
            ("tenant:same", "1"),
            ("tenant-keys:changed", "k"),
            ("tenant-keys:loaded", "k"),
            ("tenant-keys:missing", NOKEY),
            ("tenant-keys:never", "k"),
            ("tenant-keys:off", NOKEY),
            ("tenant-keys:same", "k"),
            ("tenant-keys:shared", "k"),
        ]);
        let memory = digests(&[
            ("tenant:changed", "1"),
            ("tenant:gone", "1"),
            ("tenant:loaded", "1"),
            ("tenant:same", "1"),
        ]);
        let source = crate::tenancy::keys::KeySource::Directory("keys".into());
        let on = sets(&["changed", "loaded", "missing", "never", "same", "shared"]);
        let mut kept = Refusals::default();
        let settled = std::collections::BTreeSet::new();
        let mut found = |load: &LoadRefusals, files: &Digests| -> Vec<String> {
            let loads = Loads {
                by_the_last: load,
                seen: &kept.seen(load, files),
                by_the_next: &settled,
            };
            let sets = not_settled(&source, &loads, &on, files, &memory);
            sets.into_iter().collect()
        };
        let all = [
            "tenant-keys:missing",
            "tenant-keys:never",
            "tenant-keys:shared",
            "tenant:changed",
            "tenant:never",
        ];
        let with = |changes: &[(&str, &str)]| {
            let mut files = files.clone();
            files.set(PLATFORM_KEYS, "p".to_owned());
            for (set, digest) in changes {
                files.set(set, (*digest).to_owned());
            }
            files
        };
        assert_eq!(found(&refused, &with(&[])), all);
        assert_eq!(found(&refused, &with(&[])), all);
        // Not read this time, so not known to have changed.
        let late = with(&[
            ("tenant:changed", UNCHECKED),
            ("tenant-keys:loaded", UNCHECKED),
        ]);
        assert_eq!(found(&refused, &late), all);
        // Files changed since that load are as any others: a tenant's own, and for keys refused
        // as another's any key files. A key file that is missing still is.
        let own = with(&[("tenant:never", "3")]);
        assert_eq!(found(&refused, &own), [all[0], all[2], all[3]]);
        for set in ["tenant-keys:loaded", PLATFORM_KEYS] {
            let keys = with(&[(set, "k2")]);
            assert_eq!(found(&refused, &keys), [all[0], all[1], all[3], all[4]]);
        }
        // Another load read the files as they are now.
        let again = LoadRefusals {
            at: Some(time::OffsetDateTime::UNIX_EPOCH),
            ..refused.clone()
        };
        assert_eq!(found(&again, &own), all);
        // What the first report could not read is as the first one that read it found it.
        let third = LoadRefusals {
            at: Some(time::OffsetDateTime::UNIX_EPOCH + time::Duration::SECOND),
            ..refused.clone()
        };
        let not_read = with(&[
            ("tenant:never", UNCHECKED),
            ("tenant-keys:loaded", UNCHECKED),
        ]);
        assert_eq!(found(&third, &not_read), all);
        assert_eq!(found(&third, &with(&[])), all);
        // A tenant with no Vault key has none at a takeover either.
        let vault = crate::tenancy::keys::KeySource::Vault {
            prefix: "attenuo-".into(),
            pins: BTreeMap::new(),
            platform: None,
            connection: None,
            limiter: crate::external_signer::limiter::Limiter::of(None),
        };
        let none = LoadRefusals::default();
        let missing = &sets(&["missing"]);
        let none = Loads {
            by_the_last: &none,
            seen: &BTreeMap::new(),
            by_the_next: &settled,
        };
        assert!(not_settled(&vault, &none, missing, &files, &memory).is_empty());
        assert!(!not_settled(&source, &none, missing, &files, &memory).is_empty());
        // Files that a load would refuse now: whatever the last one said of them, and not when
        // they are those in memory. A tenant with no digest in the files is not named.
        let next = ["gone", "loaded", "never", "same"]
            .map(str::to_owned)
            .into();
        let would = |load: &LoadRefusals, seen: &BTreeMap<String, String>| -> Vec<String> {
            let loads = Loads {
                by_the_last: load,
                seen,
                by_the_next: &next,
            };
            let sets = not_settled(&source, &loads, &[], &files, &memory);
            sets.into_iter().collect()
        };
        let named = ["tenant-keys:never", "tenant:loaded", "tenant:never"];
        assert_eq!(would(&LoadRefusals::default(), &BTreeMap::new()), named);
        let before = ["tenant:changed", "tenant:never"].map(|set| (set.to_owned(), "1".to_owned()));
        let before = before.into();
        assert_eq!(would(&refused, &before), named);
    }

    /// The warning of a node that would not take over names no set that a takeover may load
    /// otherwise, and not the settings of the start, which refuse none.
    #[cfg(feature = "postgres")]
    #[test]
    fn a_report_says_which_drift_refuses_a_takeover() {
        let sets = |names: &[&str]| -> Vec<String> { names.iter().map(|&n| n.into()).collect() };
        let unsettled = sets(&["tenant-keys:beta", "tenant:acme"])
            .into_iter()
            .collect();
        let split = |drift: &[&str]| drift_that_refuses(sets(drift), &unsettled);
        assert_eq!(split(&[]), (Vec::new(), false));
        assert_eq!(split(&["config"]), (Vec::new(), true));
        assert_eq!(split(&["policies"]), (sets(&["policies"]), false));
        assert_eq!(
            split(&[
                "policies",
                "config",
                "tenant:acme",
                "tenant:beta",
                "tenant-keys:beta"
            ]),
            (sets(&["policies", "tenant:beta"]), true)
        );
    }

    /// The value `GET /admin/cluster` shows to accept this node's files is the one a takeover
    /// compares: from the files when every digest was read; with keys not read between
    /// takeovers (an external signer's), the value the last refused takeover printed over the same
    /// record, and none for another record (finding A6).
    #[cfg(feature = "postgres")]
    #[test]
    fn the_accept_value_shown_is_the_one_a_takeover_compares() {
        let row = |epoch, seq| attenuo_audit::InForceRecord {
            epoch,
            seq,
            node_id: "n".into(),
            digests: String::new(),
            kid: String::new(),
            signature: String::new(),
            recorded_at: None,
            entries: None,
        };
        let files = |keys: &str| OnDisk {
            digests: digests(&[("keys", keys), ("policies", "2")]),
            keys: attenuo_audit::CheckpointKeys::default(),
            tls_certificate: None,
            tenant_errors: BTreeMap::new(),
            tenants_moved: Vec::new(),
            retired_directories: std::collections::BTreeSet::new(),
            unsettled: std::collections::BTreeSet::new(),
            guard_error: None,
            key_errors: BTreeMap::new(),
            platform_keys: None,
            unread: BTreeMap::new(),
        };
        let leadership = crate::cluster::Leadership::manual(None);
        let read = files("1");
        assert_eq!(
            accept_value(Some(&read), &leadership, &row(3, 4)),
            Some(format!("{}@3.4", read.digests.combined()))
        );
        // The tenants' files not read, and no tenant in memory to say so by its digest: another
        // node may have added one, so these digests are not all a takeover compares.
        let mut late = files("1");
        late.unread.insert(TENANT_FILES, "why".into());
        assert_eq!(accept_value(Some(&late), &leadership, &row(3, 4)), None);
        // Nor with a tenant's files that cannot be read.
        let mut unreadable = files("1");
        let acme = format!("{TENANT_PREFIX}acme");
        unreadable.digests.set(&acme, UNREADABLE.to_owned());
        assert_eq!(
            accept_value(Some(&unreadable), &leadership, &row(3, 4)),
            None
        );
        // Nor when the last load refused a tenant's files: whether a takeover does is not known.
        let mut refused = files("1");
        refused.unsettled.insert("tenant:acme".into());
        assert_eq!(accept_value(Some(&refused), &leadership, &row(3, 4)), None);
        // The check of the digests in force: not known when it failed and the keys it takes are
        // among those not read, and only then.
        assert_eq!(late.verified(false, &["keys"], false), Some(false));
        let vault = files(UNCHECKED);
        assert_eq!(vault.verified(false, &["keys"], false), None);
        assert_eq!(vault.verified(false, &["keys", PLATFORM_KEYS], false), None);
        assert_eq!(vault.verified(false, &[PLATFORM_KEYS], false), Some(false));
        assert_eq!(vault.verified(true, &["keys"], false), Some(true));
        // The leader's keys in memory are the keys in force: a failed check stays one.
        assert_eq!(vault.verified(false, &["keys"], true), Some(false));
        assert_eq!(vault.verified(true, &["keys"], true), Some(true));
        let mut platform = files("1");
        platform.digests.set(PLATFORM_KEYS, UNCHECKED.to_owned());
        assert_eq!(platform.verified(false, &[PLATFORM_KEYS], false), None);
        assert_eq!(platform.verified(false, &["keys"], false), Some(false));
        assert_eq!(accept_value(Some(&vault), &leadership, &row(3, 4)), None);
        let refused = DigestOverride {
            combined: "ab".repeat(32),
            epoch: 3,
            seq: 4,
        };
        leadership.note_refused_takeover(Some(refused.clone()), LoadRefusals::default());
        assert_eq!(
            accept_value(Some(&vault), &leadership, &row(3, 4)),
            Some(refused.value())
        );
        assert_eq!(accept_value(Some(&vault), &leadership, &row(3, 5)), None);
        assert_eq!(
            accept_value(None, &leadership, &row(3, 4)),
            Some(refused.value())
        );
    }

    /// The keys of the tenants and of the platform chain are compared as the sets are: the
    /// platform chain's after the guard, each tenant's keys after every tenant's files; one
    /// side only differs; `all_sets` names them; and an unchecked side is no drift.
    #[test]
    fn tenant_and_platform_keys_are_compared_as_the_sets_are() {
        let base = [("keys", "1"), ("policies", "2"), ("guard", "g")];
        let with = |extra: &[(&'static str, &'static str)]| {
            let mut pairs = base.to_vec();
            pairs.extend_from_slice(extra);
            digests(&pairs)
        };
        let a = with(&[
            ("platform-keys", "p1"),
            ("tenant:acme", "a"),
            ("tenant-keys:acme", "k1"),
            ("tenant-keys:beta", NOKEY),
        ]);
        let b = with(&[
            ("platform-keys", "p2"),
            ("tenant:acme", "a"),
            ("tenant-keys:acme", "k2"),
            ("tenant-keys:beta", NOKEY),
        ]);
        assert_eq!(a.differing(&b), ["platform-keys", "tenant-keys:acme"]);
        // One side only, either way; `nokey` is a digest like any other.
        let c = with(&[
            ("platform-keys", "p1"),
            ("tenant:acme", "a"),
            ("tenant-keys:acme", "k1"),
        ]);
        assert_eq!(a.differing(&c), ["tenant-keys:beta"]);
        assert_eq!(c.differing(&a), ["tenant-keys:beta"]);
        let plain = digests(&base);
        assert_eq!(
            plain.differing(&a),
            [
                "platform-keys",
                "tenant:acme",
                "tenant-keys:acme",
                "tenant-keys:beta"
            ]
        );
        // A key moves the combined digest an override names.
        assert_ne!(a.combined(), b.combined());
        assert_eq!(
            a.all_sets(),
            [
                "keys",
                "policies",
                "operators",
                "agents",
                "tls",
                "guard",
                "platform-keys",
                "tenant:acme",
                "tenant-keys:acme",
                "tenant-keys:beta"
            ]
        );
        let d = with(&[
            ("platform-keys", UNCHECKED),
            ("tenant:acme", "a"),
            ("tenant-keys:acme", UNCHECKED),
            ("tenant-keys:beta", NOKEY),
        ]);
        assert!(a.drift(&d).is_empty());
        assert_eq!(a.differing(&d), ["platform-keys", "tenant-keys:acme"]);
    }

    /// Each digest counts under one bounded `set` label: the five sets as before, the guard,
    /// every tenant's files as `tenants`, every tenant's keys as `tenant_keys` (never under
    /// `tenants`, though both start with `tenant`), the platform chain's key, and the
    /// console's role mappings.
    #[test]
    fn each_digest_counts_under_one_bounded_set() {
        for (i, set) in SETS.iter().enumerate() {
            assert_eq!(drift_set(set), Some(i));
            assert_eq!(DRIFT_SETS[i], *set);
        }
        let at = |name: &str| DRIFT_SETS[drift_set(name).unwrap()];
        assert_eq!(at("guard"), "guard");
        assert_eq!(at("tenant:acme"), "tenants");
        assert_eq!(at("tenant:tenant-keys"), "tenants");
        assert_eq!(at("tenant-keys:acme"), "tenant_keys");
        assert_eq!(at("tenant-keys:tenant"), "tenant_keys");
        assert_eq!(at("platform-keys"), "platform_keys");
        assert_eq!(at("console_roles"), "console_roles");
        assert_eq!(at(CONFIG), "config");
        assert_eq!(DRIFT_SETS.len(), 11);
        assert_eq!(drift_set("tenants"), None);
        assert_eq!(drift_set("tenant_keys"), None);
        assert_eq!(drift_set("platform"), None);
        // Two tenants' keys count once, as one set.
        let counters = crate::cluster::ClusterCounters::default();
        count_refused_takeover(
            &counters,
            &[
                "tenant-keys:acme".to_owned(),
                "tenant-keys:beta".to_owned(),
                "guard".to_owned(),
                "console_roles".to_owned(),
            ],
        );
        let read = |a: &[std::sync::atomic::AtomicU64]| -> Vec<u64> {
            a.iter()
                .map(|n| n.load(std::sync::atomic::Ordering::SeqCst))
                .collect()
        };
        assert_eq!(
            read(&counters.takeover_digest_mismatches),
            [0, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0]
        );
        assert_eq!(
            read(&counters.digest_drift),
            [0, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0]
        );
        set_drift(
            &counters,
            &["tenant:acme".to_owned(), "platform-keys".to_owned()],
        );
        assert_eq!(
            read(&counters.digest_drift),
            [0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0]
        );
        set_drift(&counters, &[]);
        assert_eq!(read(&counters.digest_drift), [0; 11]);
    }

    /// The keys digest is the one the `keys` set always had (a digest of `kid`s only), and a
    /// pin's digest is made under a text of its own: it never equals a keys digest, and
    /// neither holds a key, a `kid` or a version as text.
    #[test]
    fn a_keys_digest_holds_kids_only_in_any_order() {
        let issuer = test_issuer();
        let kid = issuer.key_id();
        let pem = issuer.private_key_pem();
        let keys = crate::issuer_keys::IssuerKeys::new(issuer).unwrap();
        let digest = keys_digest(&keys);
        assert_eq!(
            digest,
            sha_hex(format!("signing {kid}\nverifying {kid}").as_bytes()),
            "the keys set's digest changed"
        );
        assert_eq!(digest.len(), 64);
        assert!(digest.bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(!digest.contains(&kid) && !pem.contains(digest.as_str()));
        // The verifying `kid`s in any order: the platform chain's trust lists them in its own
        // order, the key files in theirs.
        let (a, b) = ("kid-a".to_owned(), "kid-b".to_owned());
        assert_eq!(
            kids_digest(&a, vec![a.clone(), b.clone()]),
            kids_digest(&a, vec![b.clone(), a.clone()])
        );
        assert_ne!(
            kids_digest(&a, vec![a.clone(), b.clone()]),
            kids_digest(&b.clone(), vec![a, b]),
            "the signing kid counts"
        );
    }

    /// A ceiling row found in place of the one to store is a conflict when it leaves the key
    /// less: a lower one, one that does not verify, or a new one capped at the audit head. The
    /// same one or a higher one is none (a prune took the newest rows of the key since).
    #[cfg(feature = "postgres")]
    #[test]
    fn a_ceiling_found_in_place_is_a_conflict_when_it_leaves_the_key_less() {
        use attenuo_audit::{CeilingWrite, KeyCeiling, KEY_CEILING_CONTEXT};
        let (dropped, signer) = (test_issuer().detached_signer(), test_issuer());
        let listed = crate::issuer_keys::IssuerKeys::new(signer).unwrap();
        let other = crate::issuer_keys::IssuerKeys::new(test_issuer()).unwrap();
        let signer = listed.issuer.detached_signer();
        let kid = dropped.kid();
        let row = |ceiling| {
            let public_key = dropped.public_key();
            let payload = KeyCeiling::signing_payload(&kid, &public_key, ceiling);
            CeilingWrite::Present(KeyCeiling {
                chain: None,
                kid: kid.clone(),
                signer_kid: signer.kid(),
                public_key,
                ceiling,
                signature: signer.sign(KEY_CEILING_CONTEXT, &payload).unwrap(),
                recorded_at: None,
            })
        };
        let conflicts = |listed: &crate::issuer_keys::IssuerKeys, written| {
            let n = crate::cluster::ClusterCounters::default();
            note_ceiling(&n, &listed.checkpoint_keys, &kid, 9, written);
            n.key_ceiling_conflicts.into_inner()
        };
        for (written, count) in [
            (row(0), 1),
            (row(8), 1),
            (row(9), 0),
            (row(12), 0),
            (CeilingWrite::Inserted(9), 0),
            (CeilingWrite::Inserted(8), 1),
        ] {
            let what = format!("{written:?}");
            assert_eq!(conflicts(&listed, written), count, "{what}");
        }
        assert_eq!(conflicts(&other, row(12)), 1, "a row that does not verify");
    }

    fn test_issuer() -> attenuo_token::Issuer {
        attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
            issuer: "https://attenuo.example".into(),
            audience: "attenuo-test".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        })
    }

    /// A tenant's keys digest in memory is of the keys it loaded, whatever their source: two
    /// nodes that loaded two versions of one Vault key (`key_version = "latest"`, read at two
    /// times) differ. A tenant whose keys could not be read, or not in time, is `unreadable`;
    /// one refused a key as another's is `nokey`; one held keeps the digest of what it read.
    #[test]
    fn a_tenants_keys_digest_is_of_the_keys_it_loaded() {
        use crate::tenancy::keys::{KeyLoadError, KeySource, TenantKeys, Unjudged};
        let files = KeySource::Directory("/keys".into());
        let (k1, k2) = (test_issuer(), test_issuer());
        let k1 = crate::issuer_keys::IssuerKeys::new(k1).unwrap();
        let k2 = crate::issuer_keys::IssuerKeys::new(k2).unwrap();
        let loaded = |k: &crate::issuer_keys::IssuerKeys| {
            let again = crate::issuer_keys::IssuerKeys::new(
                attenuo_token::Issuer::from_pem(
                    k.issuer.config().clone(),
                    &k.issuer.private_key_pem(),
                )
                .unwrap(),
            )
            .unwrap();
            tenant_keys_digest(&files, "acme", &TenantKeys::for_tests(Ok(again)))
        };
        assert_eq!(loaded(&k1), keys_digest(&k1));
        assert_ne!(
            loaded(&k1),
            loaded(&k2),
            "two versions loaded do not compare equal"
        );
        let unreadable = KeyLoadError::File(
            crate::issuer_keys::KeyFileError::Unreadable {
                path: "signing.pem".into(),
                why: "gone".into(),
            },
            String::new(),
        );
        let late = KeyLoadError::signer("not read in time".into());
        for e in [unreadable, late] {
            assert_eq!(
                tenant_keys_digest(&files, "acme", &TenantKeys::for_tests(Err(e))),
                UNREADABLE
            );
        }
        let shared = KeyLoadError::Shared("another tenant's".into());
        assert_eq!(
            tenant_keys_digest(&files, "acme", &TenantKeys::for_tests(Err(shared))),
            NOKEY
        );
        let held = KeyLoadError::Unjudged(Unjudged::of("held".into(), Some(&k2)));
        assert_eq!(
            tenant_keys_digest(&files, "acme", &TenantKeys::for_tests(Err(held))),
            keys_digest(&k2)
        );
        // A tenant held for its import reports what its key files give, as the leader that
        // serves it does; one refused its source's key holds no key of its own.
        use attenuo_audit::tenant_import as import;
        for code in [
            import::TENANT_IMPORT_PENDING,
            import::TENANT_IMPORT_MISMATCH,
            import::TENANT_IMPORT_UNRECORDED,
        ] {
            let held = KeyLoadError::Import(code, Unjudged::of("held".into(), Some(&k1)));
            assert_eq!(
                tenant_keys_digest(&files, "acme", &TenantKeys::for_tests(Err(held))),
                loaded(&k1),
                "{code}"
            );
        }
        let source = KeyLoadError::Import(import::TENANT_KEY_IMPORTED, "its source's".into());
        assert_eq!(
            tenant_keys_digest(&files, "acme", &TenantKeys::for_tests(Err(source))),
            NOKEY
        );
        let none = KeyLoadError::Unjudged("held".into());
        assert_eq!(
            tenant_keys_digest(&files, "acme", &TenantKeys::for_tests(Err(none))),
            NOKEY
        );

        // With Vault: acme pinned to `latest`, beta with no pin. What acme loaded counts, not
        // its pin; beta has no key to read.
        let pin = crate::config::TenantVaultKey {
            key_version: crate::config::VaultKeyVersion::Latest,
            expected_kids: Vec::new(),
        };
        let vault = KeySource::Vault {
            prefix: "tenant-".into(),
            pins: [("acme".to_owned(), pin)].into(),
            platform: None,
            connection: None,
            limiter: crate::external_signer::limiter::Limiter::of(None),
        };
        let from_vault = |k: &crate::issuer_keys::IssuerKeys| {
            let again = attenuo_token::Issuer::from_pem(
                k.issuer.config().clone(),
                &k.issuer.private_key_pem(),
            )
            .unwrap();
            tenant_keys_digest(
                &vault,
                "acme",
                &TenantKeys::for_tests(Ok(crate::issuer_keys::IssuerKeys::new(again).unwrap())),
            )
        };
        assert_eq!(from_vault(&k1), keys_digest(&k1));
        assert_ne!(from_vault(&k1), from_vault(&k2));
        let failed = || KeyLoadError::signer("Vault did not answer".into());
        assert_eq!(
            tenant_keys_digest(&vault, "acme", &TenantKeys::for_tests(Err(failed()))),
            UNREADABLE
        );
        assert_eq!(
            tenant_keys_digest(&vault, "beta", &TenantKeys::for_tests(Err(failed()))),
            NOKEY
        );
    }

    /// The platform chain's digest in memory is of the key on the chain (its signer and its
    /// trust), the form of the key files' digest, whatever their source; `nokey` with none.
    #[test]
    fn the_platform_keys_digest_is_of_the_key_on_the_chain() {
        let audit = attenuo_audit::SqliteAudit::open_in_memory().unwrap();
        assert_eq!(platform_keys_in_memory(&audit), NOKEY);
        let retired = test_issuer();
        let mut signing = test_issuer();
        let config = signing.config().clone();
        signing
            .trust_previous_key(&retired.private_key_pem())
            .unwrap();
        let keys = crate::issuer_keys::IssuerKeys::new(signing).unwrap();
        assert_eq!(keys.audit_kids().len(), 2);
        crate::tenancy::platform::install(&audit, &keys).unwrap();
        assert_eq!(platform_keys_in_memory(&audit), keys_digest(&keys));
        let other =
            crate::issuer_keys::IssuerKeys::new(attenuo_token::Issuer::generate(config)).unwrap();
        crate::tenancy::platform::install(&audit, &other).unwrap();
        assert_eq!(platform_keys_in_memory(&audit), keys_digest(&other));
        assert_ne!(keys_digest(&other), keys_digest(&keys));
    }

    /// The digest of a config without keys for the audit log only is the one of every version
    /// before there were any, so a rolling upgrade finds no difference. Each such key, and whose
    /// it is, changes it.
    #[test]
    fn the_keys_digest_names_audit_keys_only_where_there_are_some() {
        use crate::issuer_keys::IssuerKeys;
        let (own, old, audit, version, retired) = (
            test_issuer(),
            test_issuer(),
            test_issuer(),
            test_issuer(),
            test_issuer(),
        );
        let same = |i: &attenuo_token::Issuer| {
            attenuo_token::Issuer::from_pem(i.config().clone(), &i.private_key_pem()).unwrap()
        };
        let sorted = |issuers: &[&attenuo_token::Issuer]| {
            let mut kids: Vec<String> = issuers.iter().map(|i| i.key_id()).collect();
            kids.sort();
            kids.join(" ")
        };
        let base = || {
            let mut issuer = same(&own);
            issuer.trust_previous_key(&old.public_key_pem()).unwrap();
            issuer
        };
        let digest = |issuer| keys_digest(&IssuerKeys::new(issuer).unwrap());
        let before = format!(
            "signing {}\nverifying {}",
            own.key_id(),
            sorted(&[&own, &old])
        );
        assert_eq!(digest(base()), sha_hex(before.as_bytes()));

        // The issuer key in the list says nothing new without an audit key.
        let mut listed = base();
        listed
            .trust_previous_audit_key(&own.public_key_pem())
            .unwrap();
        assert_eq!(digest(listed), sha_hex(before.as_bytes()));
        let mut only = base();
        for key in [&retired, &version] {
            only.trust_previous_audit_key(&key.public_key_pem())
                .unwrap();
        }
        let named = format!("{before}\naudit-only {}", sorted(&[&retired, &version]));
        assert_eq!(digest(only), sha_hex(named.as_bytes()));

        // With an audit key: its other versions, and the issuer key where it is listed.
        let with_audit_key = |list_own: bool| {
            let mut signs_log = same(&audit);
            signs_log
                .trust_previous_key(&version.public_key_pem())
                .unwrap();
            let mut issuer = base().with_audit_key(signs_log).unwrap();
            if list_own {
                issuer
                    .trust_previous_audit_key(&own.public_key_pem())
                    .unwrap();
            }
            digest(issuer)
        };
        let named = format!("{before}\naudit {}\naudit-only ", audit.key_id());
        let one = format!("{named}{}", version.key_id());
        assert_eq!(with_audit_key(false), sha_hex(one.as_bytes()));
        let two = format!("{named}{}", sorted(&[&version, &own]));
        assert_eq!(with_audit_key(true), sha_hex(two.as_bytes()));
    }

    /// The file's key is held by a key service or an HSM: the report of the files does not ask
    /// for it, as that opens a connection or a session. It is `unchecked`, not the digest in
    /// force, so a node whose file names another source does not pass for one that agrees; what a
    /// record is checked with are the keys in memory. A file that names two sources is one that a
    /// reload refuses: an error, not `unchecked`.
    #[tokio::test]
    async fn on_disk_a_key_of_an_external_signer_is_unchecked() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("attenuo.toml");
        let file = |issuer: &str| {
            let policies = dir.path().join("policies.cedar");
            std::fs::write(&policies, "").unwrap();
            let policies = policies.display();
            let text = format!("[policy]\npolicies_path = \"{policies}\"\n[issuer]\n{issuer}");
            std::fs::write(&path, text).unwrap();
        };
        let key = dir.path().join("k.pem");
        file(&format!("private_key_pem_path = \"{}\"\n", key.display()));
        let config = crate::config::Config::load(&path).unwrap();
        let state = Arc::new(AppState::from_config(&config).unwrap());
        let read = on_disk(&state).await.unwrap().digests;
        assert_eq!(read.0.get("keys"), in_memory(&state).0.get("keys"));
        for section in [
            "[issuer.pkcs11]\nmodule_path = \"/nowhere/hsm.so\"\nmodule_sha256 = \
             \"0000000000000000000000000000000000000000000000000000000000000000\"\n\
             slot_label = \"attenuo\"\nkey_label = \"issuer\"\nmechanism = \"eddsa\"\n\
             token_signing = \"direct\"\npin_path = \"/nowhere/pin\"\nexpected_kids = []\n",
            "[issuer.gcp_kms]\nkey = \"projects/p/locations/global/keyRings/r/cryptoKeys/k\"\n\
             key_version = 1\nexpected_kids = []\ntoken_signing = \"direct\"\n\
             max_signatures_per_second = 50\ncredentials = \"metadata\"\n",
            "[issuer.vault]\naddress = \"https://127.0.0.1:1\"\nkey = \"k\"\nkey_version = 1\n\
             expected_kids = []\n",
        ] {
            file(section);
            let read = on_disk(&state).await.unwrap();
            assert_eq!(read.digests.0["keys"], UNCHECKED, "{section}");
            let kids = |keys: &attenuo_audit::CheckpointKeys| -> Vec<String> {
                keys.kids().map(str::to_owned).collect()
            };
            let in_force = state.tenants().default_tenant().keys();
            assert_eq!(kids(&read.keys), kids(&in_force.checkpoint_keys));
            assert!(!kids(&read.keys).is_empty());
            let key = key.display();
            file(&format!("private_key_pem_path = \"{key}\"\n{section}"));
            let e = on_disk(&state).await.err().unwrap();
            assert!(e.starts_with("keys: [issuer] sets both"), "{e}");
        }
    }

    /// On disk, a Vault key is not read: `unchecked` with a pin (reading it connects to Vault),
    /// for a pinned tenant and a pinned platform alike, `nokey` without one. With key files,
    /// each enabled tenant's files and the platform chain's are read; a disabled tenant's are
    /// not.
    #[test]
    fn on_disk_a_vault_key_is_not_read_and_key_files_are() {
        use crate::tenancy::keys::KeySource;
        // As the files say it, in directories that have nothing but a `tenant.toml`.
        let dir = tempfile::tempdir().unwrap();
        let parent = std::fs::canonicalize(dir.path()).unwrap();
        let state = |name: &str, enabled: bool| {
            std::fs::create_dir(parent.join(name)).unwrap();
            let file = parent.join(name).join(crate::tenancy::spec::TENANT_FILE);
            std::fs::write(file, format!("enabled = {enabled}\n")).unwrap();
            let id = attenuo_core::TenantId::parse(name).unwrap();
            crate::tenancy::spec::files_state(&parent, &id)
        };
        let found: crate::tenancy::FilesStates = [
            ("acme".to_owned(), state("acme", true)),
            ("beta".to_owned(), state("beta", true)),
            ("gone".to_owned(), state("gone", false)),
            ("torn".to_owned(), Err("cannot be read".to_owned())),
        ]
        .into();
        let pin = crate::config::TenantVaultKey {
            key_version: crate::config::VaultKeyVersion::Number(2),
            expected_kids: Vec::new(),
        };
        let vault = |platform: Option<crate::config::TenantVaultKey>| KeySource::Vault {
            prefix: "tenant-".into(),
            pins: [("acme".to_owned(), pin.clone())].into(),
            platform,
            connection: None,
            limiter: crate::external_signer::limiter::Limiter::of(None),
        };
        let digest = |out: &BTreeMap<String, Result<String, &'static str>>, name: &str| {
            out[name].clone().unwrap()
        };
        let (out, to_read) = keys_to_read(&vault(Some(pin.clone())), &found);
        assert!(to_read.is_empty(), "{to_read:?}");
        assert_eq!(digest(&out, "acme"), UNCHECKED);
        assert_eq!(digest(&out, "beta"), NOKEY);
        assert_eq!(digest(&out, "gone"), NOKEY);
        assert_eq!(digest(&out, "torn"), UNREADABLE);
        assert_eq!(digest(&out, attenuo_core::tenant::PLATFORM), UNCHECKED);
        let (out, _) = keys_to_read(&vault(None), &found);
        assert_eq!(digest(&out, attenuo_core::tenant::PLATFORM), NOKEY);

        let (out, to_read) = keys_to_read(&KeySource::Directory("/keys".into()), &found);
        assert_eq!(to_read, ["acme", "beta", attenuo_core::tenant::PLATFORM]);
        assert_eq!(digest(&out, "gone"), NOKEY);
        assert_eq!(digest(&out, "torn"), UNREADABLE);
    }

    /// The console's role mappings are compared as the guard is: after the five sets, when
    /// either side names them; one side only differs (a node without sign-in, or an older
    /// one, against a record that names them); `all_sets` names them when this side does.
    #[test]
    fn console_roles_are_compared_as_the_sets_are() {
        let base = [("keys", "1"), ("policies", "2")];
        let with = |extra: &[(&'static str, &'static str)]| {
            let mut pairs = base.to_vec();
            pairs.extend_from_slice(extra);
            digests(&pairs)
        };
        let a = with(&[("console_roles", "r1"), ("guard", "g")]);
        let b = with(&[("console_roles", "r2"), ("guard", "g")]);
        assert_eq!(a.differing(&b), ["console_roles"]);
        assert_eq!(a.drift(&b), ["console_roles"]);
        assert_ne!(a.combined(), b.combined());
        let plain = digests(&base);
        assert_eq!(
            plain.differing(&with(&[("console_roles", "r1")])),
            ["console_roles"]
        );
        assert_eq!(
            with(&[("console_roles", "r1")]).differing(&plain),
            ["console_roles"]
        );
        assert_eq!(
            a.all_sets(),
            [
                "keys",
                "policies",
                "operators",
                "agents",
                "tls",
                "console_roles",
                "guard"
            ]
        );
        assert_eq!(plain.all_sets(), SETS);
    }

    /// The `console_roles` digest is of the mappings as a set (finding C of the outside
    /// audit): the highest role any matching mapping gives wins (`console_oidc::roles`), so
    /// another order or a repeated mapping gives the same digest, and so do `scopes` and
    /// `tenant_claims` in another order; any change of a claim, value, scope, tenant or role, a
    /// mapping more or less, or of any sign-in setting it covers gives another. It holds no
    /// claim value or setting in clear.
    #[test]
    fn the_console_roles_digest_is_of_the_mappings_as_a_set() {
        let m =
            |claim: &str, value: &str, scope: Option<&str>, tenant: Option<&str>, role: &str| {
                serde_json::from_value::<crate::config::ConsoleRoleMapping>(json!({
                    "claim": claim, "value": value, "scope": scope, "tenant": tenant, "role": role,
                }))
                .unwrap()
            };
        let section = || -> crate::config::ConsoleOidcSection {
            serde_json::from_value(json!({
                "issuer": "https://idp.example.com",
                "client_id": "console",
                "client_secret_file": "/run/secret",
                "redirect_uri": "https://console.example.com/admin/ui/callback",
                "scopes": ["openid", "groups"],
                "tenant_claims": ["team", "groups"],
            }))
            .unwrap()
        };
        let settings = console_settings(&section(), true);
        let admins = m("groups", "admins", Some("platform"), None, "admin");
        let viewers = m("groups", "viewers", None, Some("default"), "viewer");
        let d = console_roles_digest(&[admins.clone(), viewers.clone()], &settings);
        assert_eq!(d.len(), 64);
        for value in ["admins", "viewers", "groups", "team", "console", "idp"] {
            assert!(!d.contains(value));
        }
        let reordered = [viewers.clone(), admins.clone(), viewers.clone()];
        let mut sets_reordered = section();
        sets_reordered.scopes.reverse();
        sets_reordered.tenant_claims.reverse();
        assert_eq!(
            console_roles_digest(&reordered, &console_settings(&sets_reordered, true)),
            d
        );
        let other = |roles: &[crate::config::ConsoleRoleMapping], settings: &Value| {
            assert_ne!(
                console_roles_digest(roles, settings),
                d,
                "{roles:?} {settings}"
            );
        };
        let both = [admins.clone(), viewers.clone()];
        other(std::slice::from_ref(&admins), &settings);
        other(
            &[
                admins.clone(),
                viewers.clone(),
                m("email", "a", None, None, "viewer"),
            ],
            &settings,
        );
        for changed in [
            m("roles", "viewers", None, Some("default"), "viewer"),
            m("groups", "viewer", None, Some("default"), "viewer"),
            m("groups", "viewers", Some("platform"), None, "viewer"),
            m("groups", "viewers", None, None, "viewer"),
            m("groups", "viewers", None, Some("default"), "operator"),
        ] {
            other(&[admins.clone(), changed], &settings);
        }
        // Each setting the digest covers, changed alone.
        type Change = fn(&mut crate::config::ConsoleOidcSection);
        let changes: [Change; 10] = [
            |s| s.issuer = "https://other.example.com".into(),
            |s| s.client_id = "another".into(),
            |s| s.scopes.push("email".into()),
            |s| s.tenant_claims.truncate(1),
            |s| s.step_up_acr = Some("urn:mfa".into()),
            |s| s.step_up_max_age_seconds += 1,
            |s| s.allow_token_login = !s.allow_token_login,
            |s| s.session_idle_minutes += 1,
            |s| s.session_max_hours += 1,
            |s| s.allow_unverified_email = true,
        ];
        for change in changes {
            let mut s = section();
            change(&mut s);
            other(&both, &console_settings(&s, true));
        }
        other(&both, &console_settings(&section(), false));
        // `allow_unverified_email` is in the settings only when on, so a node with the default
        // gives the digest of a node of a release without the key.
        let mut names: Vec<&String> = settings.as_object().unwrap().keys().collect();
        names.sort();
        assert_eq!(
            names,
            [
                "allow_token_login",
                "allow_write",
                "client_id",
                "issuer",
                "scopes",
                "session_idle_minutes",
                "session_max_hours",
                "step_up_acr",
                "step_up_max_age_seconds",
                "tenant_claims",
            ]
        );
        // Neither the redirect URI nor the secret file: each node may have its own.
        let mut s = section();
        s.redirect_uri = "https://node2.example.com/admin/ui/callback".into();
        s.client_secret_file = Some("/elsewhere".into());
        assert_eq!(console_roles_digest(&both, &console_settings(&s, true)), d);
    }

    #[test]
    fn a_set_not_read_is_no_drift_but_still_differs() {
        let a = digests(&[("keys", UNCHECKED), ("policies", "2")]);
        let b = digests(&[("keys", "9"), ("policies", "2")]);
        assert!(a.drift(&b).is_empty());
        assert_eq!(a.differing(&b), ["keys"]);
    }

    #[cfg(feature = "postgres")]
    fn node_row(node_id: &str, report: Value) -> attenuo_audit::NodeRow {
        attenuo_audit::NodeRow {
            node_id: node_id.into(),
            first_seen: String::new(),
            last_seen: String::new(),
            seen_ms_ago: 0,
            role: "leader".into(),
            epoch: 1,
            report,
        }
    }

    /// The tenants whose import pin is not the one the leader's row shows, a pin on one side
    /// only among them; not known on the leader itself, with no row of a leader, and with a row
    /// that shows no pins or none this release can read.
    #[cfg(feature = "postgres")]
    #[test]
    fn import_pins_are_compared_with_the_leaders_row_only() {
        let own = BTreeMap::from([
            ("acme".to_owned(), "sha256:1".to_owned()),
            ("beta".to_owned(), "sha256:2".to_owned()),
        ]);
        let unlike = |leader: &str, report: Value| {
            pins_unlike_leaders(&own, Some("b"), Some(&node_row(leader, report)))
        };
        let known = |pins: Value| unlike("a", json!({"import_pins": pins}));
        let names = |of: &[&str]| Some(of.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>());
        assert_eq!(
            known(json!({"acme": "sha256:1", "beta": "sha256:2"})),
            names(&[])
        );
        assert_eq!(
            known(json!({"acme": "sha256:1", "beta": "sha256:3"})),
            names(&["beta"])
        );
        assert_eq!(known(json!({"acme": "sha256:1"})), names(&["beta"]));
        assert_eq!(
            known(json!({"acme": "sha256:1", "beta": "sha256:2", "gamma": "sha256:4"})),
            names(&["gamma"])
        );
        assert_eq!(known(json!({})), names(&["acme", "beta"]));
        for not_known in [
            unlike("a", json!({"drift": []})),
            known(Value::Null),
            known(json!(["acme"])),
            known(json!({"acme": 1})),
            known(json!({"not a tenant": "sha256:1"})),
            unlike("b", json!({"import_pins": {}})),
            pins_unlike_leaders(&own, Some("b"), None),
        ] {
            assert_eq!(not_known, None);
        }
    }

    /// Pins that would make a node's report longer than the database takes are left out, so the
    /// digests and the drift are still reported.
    #[cfg(feature = "postgres")]
    #[test]
    fn a_report_too_long_with_its_import_pins_leaves_them_out() {
        let pins = |n: usize| -> BTreeMap<String, String> {
            (0..n)
                .map(|i| (format!("t{i}"), format!("sha256:{}", "a".repeat(64))))
                .collect()
        };
        let put = |pins: &BTreeMap<String, String>, differing: &[&str]| {
            let mut report = json!({"drift": ["keys"]});
            let differing = differing.iter().map(|n| (*n).to_owned()).collect();
            put_pins(&mut report, pins, Some(&differing), &mut LeftOut::new());
            assert!(report.to_string().len() <= REPORT_MAX);
            assert_eq!(report["drift"], json!(["keys"]));
            report
        };
        let few = put(&pins(100), &["t1"]);
        assert_eq!(few["import_pins"], json!(pins(100)));
        assert_eq!(few["import_pins_differing"], json!(["t1"]));
        let many = put(&pins(300), &["t1"]);
        assert_eq!(many.get("import_pins"), None);
        assert_eq!(many["import_pins_differing"], json!(["t1"]));
        // A report as long as the database takes stays as it is.
        let mut full = json!({"drift": ""});
        full["drift"] = json!("x".repeat(REPORT_MAX - full.to_string().len()));
        let before = full.clone();
        assert_eq!(before.to_string().len(), REPORT_MAX);
        put_pins(&mut full, &pins(1), None, &mut LeftOut::new());
        assert_eq!(full, before);
        // The limit is the database's.
        let sql = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../attenuo-audit/src/postgres/triggers.sql");
        let sql = std::fs::read_to_string(sql).unwrap();
        assert!(sql.contains(&format!("length(p_report) > {REPORT_MAX} THEN")));
    }

    /// A member that does not fit in the node's report is logged when that starts, each member
    /// by itself, and not again while it lasts; once it fitted, it is logged the next time.
    #[cfg(feature = "postgres")]
    #[test]
    fn a_member_left_out_of_the_reports_is_logged_when_that_starts() {
        let logged = crate::tenancy::routes::routes_tests::proxy_tests::Logged::default();
        let _log = tracing::subscriber::set_default(logged.subscriber());
        let pins = BTreeMap::from([("t1".to_owned(), "a".repeat(1000))]);
        let differing = vec!["t1".repeat(100)];
        let mut left_out = LeftOut::new();
        // How often each member was logged so far, after a report with room for `room` more.
        let mut report = |room: usize| {
            let mut report = json!({"drift": ""});
            let used = report.to_string().len() + room;
            report["drift"] = json!("x".repeat(REPORT_MAX - used));
            put_pins(&mut report, &pins, Some(&differing), &mut left_out);
            let of = |member: &str| logged.lines(&format!("member=\"{member}\"")).len();
            (of("import_pins"), of("import_pins_differing"))
        };
        assert_eq!(report(2000), (0, 0));
        assert_eq!(report(500), (1, 0), "it starts");
        assert_eq!(report(500), (1, 0), "it lasts");
        assert_eq!(report(100), (1, 1), "the other member too");
        assert_eq!(report(100), (1, 1), "both last");
        assert_eq!(report(500), (1, 1), "one of them fits again");
        assert_eq!(report(100), (1, 2), "and starts again");
        assert_eq!(report(2000), (1, 2), "both fit");
        assert_eq!(report(100), (2, 3), "both start again");
    }

    /// No decision reads what a report says of the import pins. The members, the counter and
    /// the functions that make them are named by the node's report, `GET /admin/cluster` and
    /// the metrics, and nowhere else in the server or the store: not by a takeover, a reload, a
    /// hold, an import or the digests.
    #[test]
    fn nothing_decides_on_the_import_pins_of_a_report() {
        fn files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    files(&path, out);
                } else if path.extension().is_some_and(|e| e == "rs" || e == "sql") {
                    out.push(path);
                }
            }
        }
        let names = [
            "\"import_pins",
            "import_pins\"",
            "/import_pins",
            "import_pins_differing",
            "shown_pins",
            "pins_unlike_leaders",
            "put_pins",
            "report_pins",
            // The read of the leader's row, whose report has them.
            "lease_holder_node",
        ];
        // The one place each other function names them.
        let lines = [
            (
                "postgres/nodes.rs",
                "    pub fn lease_holder_node(&self) -> Result<Option<NodeRow>, AuditError> {\n",
            ),
            ("cluster.rs", "    pub import_pins_differing: AtomicU64,\n"),
            (
                "metrics.rs",
                "let pins = counters.map_or(0, |c| c.import_pins_differing.load(Ordering::Relaxed));",
            ),
            ("metrics.rs", "\"cluster_import_pins_differing\","),
            ("metrics.rs", "{PREFIX}_cluster_import_pins_differing {n}"),
            (
                "cluster_status.rs",
                "        report_pins(state, &mut row, left_out).await;\n",
            ),
        ];
        // What makes them, and the route that shows them, which decides nothing.
        let shows = [
            "\nfn shown_pins(",
            "\nfn pins_unlike_leaders(",
            "\nfn put_pins(",
            "\nasync fn report_pins(",
            "\npub async fn cluster_status(",
        ];
        let server = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let store = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../attenuo-audit/src");
        for src in [&server, &store] {
            let mut all = Vec::new();
            files(src, &mut all);
            assert!(all.len() > 10, "{}", src.display());
            for path in all
                .iter()
                .filter(|p| !p.to_string_lossy().ends_with("tests.rs"))
            {
                let text = std::fs::read_to_string(path).unwrap();
                let mut code = text
                    .find("#[cfg(test)]\nmod tests {")
                    .map_or(text.as_str(), |at| &text[..at])
                    .to_owned();
                let rel = path.strip_prefix(src).unwrap().to_string_lossy();
                for (_, line) in lines.iter().filter(|(file, _)| *file == rel) {
                    assert_eq!(code.matches(line).count(), 1, "{rel}: {line}");
                    code = code.replace(line, "");
                }
                if rel == "cluster_status.rs" {
                    for function in shows {
                        let start = code.find(function).expect("a function that shows them");
                        let len = code[start..].find("\n}\n").expect("its end");
                        code.replace_range(start..start + len, "");
                    }
                }
                for name in names {
                    assert!(!code.contains(name), "{rel} names {name}");
                }
            }
        }
    }
}

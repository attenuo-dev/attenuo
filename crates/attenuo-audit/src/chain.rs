//! Which audit chain a row, a checkpoint or an anchor belongs to (ADR-0039 section 6).
//!
//! A store holds one chain per tenant. The default tenant's chain is the chain every store
//! had before tenants: the `audit`, `checkpoints` and `audit_anchors` tables, the genesis
//! hash [`GENESIS_HASH`], records with no `tenant` field and version 1 checkpoints and
//! anchors. Nothing of it changes. Every other tenant's chain lives in the tenant tables
//! (`tenant_audit`, `tenant_checkpoints`, `tenant_audit_anchors`, and on Postgres
//! `tenant_audit_heads`), keyed by the tenant, and is bound to its tenant three ways:
//!
//! - it starts from [`genesis_v2`] of the tenant's name, so a chain moved to another tenant
//!   breaks at seq 1;
//! - each of its records carries the tenant's name in its `tenant` field
//!   ([`ChainRef::check_record`]), so a row copied from another chain names the wrong tenant;
//! - its checkpoints and anchors sign a version 2 payload that names the tenant
//!   (`crate::checkpoint`), so a signature over one chain does not verify for another.
//!
//! A store picks one of two fixed sets of tables from a [`ChainRef`]. No table name is ever
//! built from a tenant's name or any other input.

use attenuo_core::digest::sha256_bytes;
use attenuo_core::{DecisionRecord, TenantId};

use crate::log::GENESIS_HASH;

/// The tag of the genesis hash of a tenant's chain ([`genesis_v2`]).
pub const GENESIS_V2: &str = "attenuo-genesis-v2";

/// The `genesis_version` of a chain that starts from [`genesis_v2`], as `chain_meta` stores
/// it. The only version a store writes or reads in this release: a chain imported with an
/// older genesis (ADR-0039 section 6, point 15) is a later release's.
pub const CHAIN_GENESIS_VERSION: i64 = 2;

/// The `prev_hash` of the first entry of the chain of `tenant` (a tenant other than the
/// default): SHA-256, hex, of the RFC 8785 canonical JSON array
/// `["attenuo-genesis-v2", tenant]`. A tenant name holds only `a-z`, `0-9` and `-`, so the
/// array is the bytes `["attenuo-genesis-v2","<tenant>"]`.
pub fn genesis_v2(tenant: &str) -> String {
    let mut buf = Vec::with_capacity(tenant.len() + GENESIS_V2.len() + 7);
    buf.push(b'[');
    attenuo_core::jcs::write_str(&mut buf, GENESIS_V2);
    buf.push(b',');
    attenuo_core::jcs::write_str(&mut buf, tenant);
    buf.push(b']');
    sha256_bytes(&buf)
}

/// One audit chain of a store: the default tenant's, or another tenant's.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ChainRef(Option<TenantId>);

impl ChainRef {
    /// The default tenant's chain: the chain of a store without tenants.
    pub fn default_chain() -> Self {
        Self(None)
    }

    /// The chain of `tenant`: the default chain for the default tenant.
    pub fn of(tenant: &TenantId) -> Self {
        if tenant.is_default() {
            Self(None)
        } else {
            Self(Some(tenant.clone()))
        }
    }

    /// The tenant of a tenant's chain; `None` for the default chain.
    pub fn tenant(&self) -> Option<&TenantId> {
        self.0.as_ref()
    }

    /// Whether this is the default chain.
    pub fn is_default(&self) -> bool {
        self.0.is_none()
    }

    /// The `prev_hash` of the chain's first entry, and the head hash of the chain while it is
    /// empty: [`GENESIS_HASH`] for the default chain, [`genesis_v2`] for a tenant's.
    pub fn genesis_hash(&self) -> String {
        match &self.0 {
            None => GENESIS_HASH.to_string(),
            Some(t) => genesis_v2(t.as_str()),
        }
    }

    /// The name for messages: `the default chain` or ``the chain of tenant `<name>` ``.
    pub fn describe(&self) -> String {
        match &self.0 {
            None => "the default chain".to_string(),
            Some(t) => format!("the chain of tenant `{t}`"),
        }
    }

    /// `Ok` when `record` may be in this chain: in a tenant's chain its `tenant` field is the
    /// tenant's name; in the default chain it has none.
    ///
    /// # Errors
    ///
    /// What is wrong, as text.
    pub fn check_record(&self, record: &DecisionRecord) -> Result<(), String> {
        match (&self.0, record.tenant.as_deref()) {
            (None, None) => Ok(()),
            (Some(t), Some(r)) if t.as_str() == r => Ok(()),
            (None, Some(r)) => Err(format!(
                "the record names tenant `{r}`, but the default chain's records name none"
            )),
            (Some(t), Some(r)) => Err(format!(
                "the record names tenant `{r}`, not the chain's tenant `{t}`"
            )),
            (Some(t), None) => Err(format!(
                "the record names no tenant, but the chain is tenant `{t}`'s"
            )),
        }
    }

    /// `record` as it goes into this chain: its `tenant` field set to the chain's tenant (left
    /// out for the default chain).
    ///
    /// # Errors
    ///
    /// When `record` already names another tenant than this chain's, or names one for the
    /// default chain: the caller made it for another chain.
    pub fn stamp(&self, mut record: DecisionRecord) -> Result<DecisionRecord, String> {
        match (&self.0, record.tenant.as_deref()) {
            (None, None) => Ok(record),
            (Some(t), None) => {
                record.tenant = Some(t.as_str().to_string());
                Ok(record)
            }
            _ => {
                self.check_record(&record)?;
                Ok(record)
            }
        }
    }
}

impl std::fmt::Display for ChainRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.describe())
    }
}

/// Tests: a decision record, the `i`th of a run, with no `tenant` field.
#[cfg(test)]
pub(crate) fn test_record(i: i64) -> DecisionRecord {
    use attenuo_core::{
        AgentId, Capability, CapabilitySet, Decision, DelegationChain, LeaseId, OriginatingUser,
        ToolCall,
    };
    let at = time::macros::datetime!(2026-10-23 12:00 UTC);
    let chain = DelegationChain::root(
        OriginatingUser {
            subject: "user:mudit".into(),
            issuer: "https://idp.example".into(),
            authenticated_at: at,
            attributes: Default::default(),
        },
        AgentId::new("agent:planner"),
        CapabilitySet::from_iter([Capability::new("github", "*")]),
        at,
        time::Duration::hours(1),
        LeaseId::new("l1"),
    )
    .expect("a root chain");
    let call = ToolCall::new("github", "read_file", serde_json::json!({ "i": i }));
    DecisionRecord::new(
        at + time::Duration::seconds(i),
        Decision::Allow,
        "policy_allow",
        &chain,
        &call,
        vec![],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tenant(n: &str) -> TenantId {
        TenantId::parse(n).unwrap()
    }

    /// The genesis of a tenant's chain, computed apart: SHA-256 of the literal bytes.
    #[test]
    fn the_tenant_genesis_is_the_hash_of_the_tagged_name() {
        use sha2::Digest as _;
        let want = hex::encode(sha2::Sha256::digest(br#"["attenuo-genesis-v2","acme"]"#));
        assert_eq!(genesis_v2("acme"), want);
        assert_eq!(ChainRef::of(&tenant("acme")).genesis_hash(), want);
        assert_ne!(genesis_v2("acme"), genesis_v2("acme-2"));
        assert_ne!(genesis_v2("acme"), GENESIS_HASH);
        assert_eq!(ChainRef::default_chain().genesis_hash(), GENESIS_HASH);
        assert_eq!(
            ChainRef::of(&TenantId::default_tenant()),
            ChainRef::default_chain()
        );
    }

    #[test]
    fn a_record_names_its_chains_tenant_or_none() {
        let acme = ChainRef::of(&tenant("acme"));
        let default = ChainRef::default_chain();
        let mut r = test_record(0);
        assert!(default.check_record(&r).is_ok());
        assert!(acme.check_record(&r).is_err());
        r = acme.stamp(r).unwrap();
        assert_eq!(r.tenant.as_deref(), Some("acme"));
        assert!(acme.check_record(&r).is_ok());
        assert!(default.check_record(&r).is_err());
        assert!(default.stamp(r.clone()).is_err());
        assert!(ChainRef::of(&tenant("beta")).stamp(r.clone()).is_err());
        assert!(ChainRef::of(&tenant("beta")).check_record(&r).is_err());
    }

    /// A run of `n` entries of `chain`, each record stamped with its tenant.
    fn run(chain: &ChainRef, n: i64) -> Vec<crate::log::AuditEntry> {
        let mut out: Vec<crate::log::AuditEntry> = Vec::new();
        for i in 0..n {
            let r = chain.stamp(test_record(i)).unwrap();
            let e = crate::log::AuditEntry::next_in(chain, out.last(), r);
            out.push(e);
        }
        out
    }

    fn verify(chain: &ChainRef, entries: &[crate::log::AuditEntry]) -> crate::log::VerifyReport {
        crate::log::verify_entries_in(chain, entries.iter().cloned().map(Ok)).unwrap()
    }

    /// Plan test 3: a chain relabelled from tenant A to tenant B fails at seq 1, also when
    /// every record is rewritten to name B and every hash is made again: the run still starts
    /// from A's genesis.
    #[test]
    fn a_relabelled_chain_fails_at_its_first_entry() {
        let a = ChainRef::of(&tenant("tenant-a"));
        let b = ChainRef::of(&tenant("tenant-b"));
        let entries = run(&a, 3);
        assert!(verify(&a, &entries).ok);
        assert_eq!(entries[0].prev_hash, genesis_v2("tenant-a"));
        // As stored: the records name A.
        assert_eq!(verify(&b, &entries).first_bad_seq, Some(1));
        // Rewritten to name B, hashes made again from the same first link.
        let mut rewritten: Vec<crate::log::AuditEntry> = Vec::new();
        for e in &entries {
            let mut r = e.record.clone();
            r.tenant = Some("tenant-b".into());
            let prev = rewritten
                .last()
                .map_or(e.prev_hash.clone(), |p| p.entry_hash.clone());
            let entry_hash = crate::log::compute_entry_hash(e.seq, &prev, &r);
            rewritten.push(crate::log::AuditEntry {
                seq: e.seq,
                prev_hash: prev,
                record: r,
                entry_hash,
            });
        }
        assert_eq!(verify(&b, &rewritten).first_bad_seq, Some(1));
        // The default chain takes neither.
        assert_eq!(
            verify(&ChainRef::default_chain(), &entries).first_bad_seq,
            Some(1)
        );
    }

    /// Plan test 2, the verify's half: an entry copied from chain A into chain B at the same
    /// seq breaks B there.
    #[test]
    fn an_entry_copied_from_another_chain_breaks_the_chain_there() {
        let a = ChainRef::of(&tenant("tenant-a"));
        let b = ChainRef::of(&tenant("tenant-b"));
        let from_a = run(&a, 3);
        let mut into_b = run(&b, 3);
        into_b[1] = from_a[1].clone();
        assert_eq!(verify(&b, &into_b).first_bad_seq, Some(2));
        // Even one whose link was mended to B's entry before it, with its hash made again:
        // its record names A.
        let mut mended = from_a[1].clone();
        mended.prev_hash = into_b[0].entry_hash.clone();
        mended.entry_hash = crate::log::compute_entry_hash(2, &mended.prev_hash, &mended.record);
        into_b[1] = mended;
        assert_eq!(verify(&b, &into_b[..2]).first_bad_seq, Some(2));
    }
}

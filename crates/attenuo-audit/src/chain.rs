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
//!   ([`ChainRef::check_record_at`]), so a row copied from another chain names the wrong
//!   tenant;
//! - its checkpoints and anchors sign a version 2 payload that names the tenant
//!   (`crate::checkpoint`), so a signature over one chain does not verify for another.
//!
//! **Imported chains** (ADR-0039 section 6, point 15; schema 19). A tenant's chain may instead
//! be the chain of a single-tenant store, moved in as it was stored: it keeps that store's
//! genesis ([`GENESIS_HASH`]), its records name no tenant and its checkpoints and anchors are
//! version 1, up to the import point. Its `chain_meta` row ([`ChainMeta`]) says so:
//! `genesis_version` 1, `base_seq` (the last seq the source had pruned, 0 if none: the first
//! row is `base_seq + 1`) and `v2_from_seq` (the first seq the tenant writes itself). From
//! `v2_from_seq` on the chain is bound to its tenant as above, and the first version 2
//! checkpoint names a head hash that covers the whole imported section. Below it, nothing in
//! the rows names the tenant: a version 1 checkpoint signs a seq and a hash, and verifies for
//! any chain that holds that row, the source's own included. The source's signatures say
//! that the section is what the source held (the import takes it only when its head carries
//! one under the keys given); that it is this tenant's is said by the `chain_meta` row and by
//! the tenant's first version 2 checkpoint, which the store signs over it. On Postgres only
//! the schema owner writes either the row or the section; on SQLite anyone who can write the
//! file can, as with every other row.
//!
//! A store picks one of two fixed sets of tables from a [`ChainRef`]. No table name is ever
//! built from a tenant's name or any other input.

use attenuo_core::digest::sha256_bytes;
use attenuo_core::{DecisionRecord, TenantId};

use crate::log::GENESIS_HASH;

/// The tag of the genesis hash of a tenant's chain ([`genesis_v2`]).
pub const GENESIS_V2: &str = "attenuo-genesis-v2";

/// The `genesis_version` of a chain that starts from [`genesis_v2`], as `chain_meta` stores
/// it: every chain a store starts for a tenant.
pub const CHAIN_GENESIS_VERSION: i64 = 2;

/// The `genesis_version` of an imported chain ([`ChainMeta`]): it starts from
/// [`GENESIS_HASH`], as the chain of a single-tenant store does.
pub const IMPORTED_GENESIS_VERSION: i64 = 1;

/// The highest imported head: an imported chain's `v2_from_seq` is at most one past it, so a
/// tenant whose chain is imported keeps more than 2^62 seqs of its own (a seq is stored as a
/// signed 64-bit integer). The tables hold `chain_meta` to the same bound.
pub const IMPORTED_HEAD_MAX: u64 = 1 << 48;

/// What the `chain_meta` row of a tenant's chain says about the chain's form (schema 19): a
/// chain the store started for the tenant ([`ChainMeta::NATIVE`]), or one imported from a
/// single-tenant store ([`ChainMeta::imported`]). Its fields are read through its methods and
/// set only by [`ChainMeta::from_row`], so a value is always one of the two forms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ChainMeta {
    genesis_version: i64,
    base_seq: u64,
    v2_from_seq: u64,
}

impl ChainMeta {
    /// A chain the store started for its tenant: version 2 from seq 1, no base.
    pub const NATIVE: ChainMeta = ChainMeta {
        genesis_version: CHAIN_GENESIS_VERSION,
        base_seq: 0,
        v2_from_seq: 1,
    };

    /// An imported chain whose first row is `base_seq + 1` and whose first record of its own
    /// tenant is `v2_from_seq`.
    ///
    /// # Errors
    ///
    /// What is wrong, as text, as for [`ChainMeta::from_row`].
    pub fn imported(base_seq: u64, v2_from_seq: u64) -> Result<Self, String> {
        Self::from_row(IMPORTED_GENESIS_VERSION, base_seq, v2_from_seq)
    }

    /// The row as a store reads it, checked as the tables check it: version 2 from seq 1 with
    /// no base, or version 1 with at least one imported row (`v2_from_seq` past
    /// `base_seq + 1`) and an imported head of at most [`IMPORTED_HEAD_MAX`].
    ///
    /// # Errors
    ///
    /// What is wrong, as text.
    pub fn from_row(genesis_version: i64, base_seq: u64, v2_from_seq: u64) -> Result<Self, String> {
        let meta = Self {
            genesis_version,
            base_seq,
            v2_from_seq,
        };
        let imported_head = v2_from_seq.checked_sub(1);
        match genesis_version {
            CHAIN_GENESIS_VERSION if base_seq == 0 && v2_from_seq == 1 => Ok(meta),
            IMPORTED_GENESIS_VERSION
                if imported_head.is_some_and(|h| h > base_seq && h <= IMPORTED_HEAD_MAX) =>
            {
                Ok(meta)
            }
            _ => Err(format!(
                "chain_meta genesis_version {genesis_version}, base_seq {base_seq}, v2_from_seq \
                 {v2_from_seq} is not a form of chain this build reads"
            )),
        }
    }

    /// 2 for a chain started here, from [`genesis_v2`]; 1 for an imported chain, from
    /// [`GENESIS_HASH`].
    pub fn genesis_version(&self) -> i64 {
        self.genesis_version
    }

    /// The last seq of the chain that was pruned before it was imported (the `through_seq` of
    /// its newest anchor), 0 when none was: the chain's first row is `base_seq + 1`. Always 0
    /// for a chain started here.
    pub fn base_seq(&self) -> u64 {
        self.base_seq
    }

    /// The first seq whose record names the tenant and whose checkpoints and anchors are
    /// version 2. Always 1 for a chain started here; one past the imported head for an
    /// imported chain, so never below 2.
    pub fn v2_from_seq(&self) -> u64 {
        self.v2_from_seq
    }

    /// Whether this is an imported chain.
    pub fn is_imported(&self) -> bool {
        self.genesis_version == IMPORTED_GENESIS_VERSION
    }
}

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

/// One audit chain of a store: the default tenant's, or another tenant's, with the form
/// its `chain_meta` row gives it ([`ChainMeta`]).
///
/// [`ChainRef::of`] is a tenant's chain as the store starts it. A store that reads or
/// verifies a tenant's chain names it with its stored form ([`ChainRef::with_meta`]), so the
/// imported section of an imported chain is held to version 1 and the rest to version 2. A
/// chain named without its form is held to version 2 throughout: an imported section read
/// that way fails its checks, never passes them.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ChainRef {
    tenant: Option<TenantId>,
    meta: ChainMeta,
}

impl ChainRef {
    /// The default tenant's chain: the chain of a store without tenants.
    pub fn default_chain() -> Self {
        Self {
            tenant: None,
            meta: ChainMeta::NATIVE,
        }
    }

    /// The chain of `tenant`, as the store starts it ([`ChainMeta::NATIVE`]): the default
    /// chain for the default tenant.
    pub fn of(tenant: &TenantId) -> Self {
        Self {
            tenant: (!tenant.is_default()).then(|| tenant.clone()),
            meta: ChainMeta::NATIVE,
        }
    }

    /// The chain of `tenant` in the form its `chain_meta` row gives it.
    ///
    /// # Errors
    ///
    /// What is wrong, as text, for the default tenant with a form other than
    /// [`ChainMeta::NATIVE`] (the default chain has no `chain_meta` row), and for the platform
    /// chain in the imported form: only a tenant's chain is imported.
    pub fn with_meta(tenant: &TenantId, meta: ChainMeta) -> Result<Self, String> {
        if tenant.is_default() && meta != ChainMeta::NATIVE {
            return Err("the default chain is never an imported chain".into());
        }
        // By its name: the platform tenant itself is made only with tenancy turned on.
        if tenant.as_str() == attenuo_core::tenant::PLATFORM && meta != ChainMeta::NATIVE {
            return Err("the platform chain is never an imported chain".into());
        }
        Ok(Self {
            tenant: (!tenant.is_default()).then(|| tenant.clone()),
            meta,
        })
    }

    /// The tenant of a tenant's chain; `None` for the default chain.
    pub fn tenant(&self) -> Option<&TenantId> {
        self.tenant.as_ref()
    }

    /// The chain's form: [`ChainMeta::NATIVE`] for the default chain and for a tenant's chain
    /// named without one.
    pub fn meta(&self) -> ChainMeta {
        self.meta
    }

    /// The tenant a record, checkpoint or anchor at `seq` of this chain names: none for the
    /// default chain and for the imported section of an imported chain (below its
    /// `v2_from_seq`), the chain's tenant otherwise.
    pub fn tenant_at(&self, seq: u64) -> Option<&TenantId> {
        let tenant = self.tenant.as_ref()?;
        if self.meta.is_imported() && seq < self.meta.v2_from_seq {
            return None;
        }
        Some(tenant)
    }

    /// Whether a prune of this chain waits until `[audit.sink]` has delivered `anchor`, its
    /// newest one. Not for an anchor of an imported section: of a tenant's chain only those
    /// name no tenant. They are the source's, and nothing here ships them. The caller has
    /// read the anchor in the chain's stored form, and checked it as it checks any other of the
    /// chain.
    pub(crate) fn waits_for_delivery(&self, anchor: &crate::prune::StoredAnchor) -> bool {
        anchor.shipped_at.is_none() && (self.is_default() || anchor.anchor.tenant.is_some())
    }

    /// Whether this is the default chain.
    pub fn is_default(&self) -> bool {
        self.tenant.is_none()
    }

    /// The `prev_hash` of the chain's first entry, and the head hash of the chain while it is
    /// empty: [`GENESIS_HASH`] for the default chain and for an imported chain, [`genesis_v2`]
    /// for a chain the store started for a tenant. An imported chain whose source was pruned
    /// starts at its newest anchor instead.
    pub fn genesis_hash(&self) -> String {
        match &self.tenant {
            Some(t) if !self.meta.is_imported() => genesis_v2(t.as_str()),
            _ => GENESIS_HASH.to_string(),
        }
    }

    /// The name for messages: `the default chain` or ``the chain of tenant `<name>` ``.
    pub fn describe(&self) -> String {
        match &self.tenant {
            None => "the default chain".to_string(),
            Some(t) => format!("the chain of tenant `{t}`"),
        }
    }

    /// `Ok` when `record` may be in this chain at `seq`: its `tenant` field is
    /// [`ChainRef::tenant_at`] that seq (the tenant's name in a tenant's chain, none in the
    /// default chain and in an imported section).
    ///
    /// # Errors
    ///
    /// What is wrong, as text.
    pub fn check_record_at(&self, seq: u64, record: &DecisionRecord) -> Result<(), String> {
        match (self.tenant.as_ref(), self.tenant_at(seq)) {
            (Some(t), None) => match record.tenant.as_deref() {
                None => Ok(()),
                Some(r) => Err(format!(
                    "the record at seq {seq} names tenant `{r}`, but the imported section of \
                     the chain of tenant `{t}` names none"
                )),
            },
            _ => self.check_record(record),
        }
    }

    /// `Ok` when `record` may be written to this chain now: in a tenant's chain its `tenant`
    /// field is the tenant's name (every record the store writes is past an imported
    /// section); in the default chain it has none.
    ///
    /// # Errors
    ///
    /// What is wrong, as text.
    pub fn check_record(&self, record: &DecisionRecord) -> Result<(), String> {
        match (&self.tenant, record.tenant.as_deref()) {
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
        match (&self.tenant, record.tenant.as_deref()) {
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

    /// The forms `chain_meta` holds, as the tables check them: native is version 2 from seq 1
    /// with no base; imported is version 1 with its first own seq past its base.
    #[test]
    fn a_chain_meta_row_is_one_of_two_forms() {
        assert_eq!(ChainMeta::from_row(2, 0, 1), Ok(ChainMeta::NATIVE));
        assert!(!ChainMeta::NATIVE.is_imported());
        let imported = ChainMeta::imported(4, 8).unwrap();
        assert!(imported.is_imported());
        assert_eq!(ChainMeta::from_row(1, 4, 8), Ok(imported));
        assert!(ChainMeta::from_row(1, 0, 2).is_ok());
        assert!(ChainMeta::from_row(1, 0, IMPORTED_HEAD_MAX + 1).is_ok());
        assert_eq!(
            (
                imported.genesis_version(),
                imported.base_seq(),
                imported.v2_from_seq()
            ),
            (IMPORTED_GENESIS_VERSION, 4, 8)
        );
        for (version, base, v2_from) in [
            (2, 0, 2),
            (2, 1, 2),
            (1, 4, 4),
            (1, 4, 5),
            (1, 5, 4),
            // The empty imported form: no imported row.
            (1, 0, 1),
            (1, 0, 0),
            // Past the bound of an imported head.
            (1, 0, IMPORTED_HEAD_MAX + 2),
            (1, 0, 1 << 62),
            (1, 0, u64::MAX),
            (3, 0, 1),
            (0, 0, 1),
        ] {
            assert!(
                ChainMeta::from_row(version, base, v2_from).is_err(),
                "{version} {base} {v2_from}"
            );
        }
        // The default chain is never imported.
        assert!(ChainRef::with_meta(&TenantId::default_tenant(), imported).is_err());
        assert!(ChainRef::with_meta(&TenantId::default_tenant(), ChainMeta::NATIVE).is_ok());
        // Nor is the platform chain.
        assert!(ChainRef::with_meta(&TenantId::platform(), imported).is_err());
        assert!(ChainRef::with_meta(&TenantId::platform(), ChainMeta::NATIVE).is_ok());
        assert!(ChainRef::with_meta(&tenant("acme"), imported).is_ok());
    }

    /// No value of the form can make the imported section empty, so one before
    /// `v2_from_seq` never wraps.
    #[test]
    fn every_chain_meta_has_a_first_seq_of_its_own_past_zero() {
        for (version, base, v2_from) in [(1, 0, 0), (1, 0, 1), (2, 0, 0), (1, 3, 3), (1, 3, 4)] {
            assert!(ChainMeta::from_row(version, base, v2_from).is_err());
        }
        let m = ChainMeta::imported(0, 2).unwrap();
        assert_eq!(crate::chains::signed_floor(m), 1);
        assert_eq!(crate::chains::signed_floor(ChainMeta::NATIVE), 0);
    }

    /// An imported chain's records and signatures below `v2_from_seq` are the default chain's
    /// form (no tenant, version 1); at and past it they are the tenant's.
    #[test]
    fn an_imported_chain_names_its_tenant_from_v2_from_seq() {
        let t = tenant("acme");
        let chain = ChainRef::with_meta(&t, ChainMeta::imported(4, 8).unwrap()).unwrap();
        assert_eq!(chain.tenant(), Some(&t));
        assert_eq!(chain.tenant_at(7), None);
        assert_eq!(chain.tenant_at(8), Some(&t));
        assert_eq!(ChainRef::of(&t).tenant_at(1), Some(&t));
        let plain = test_record(0);
        let named = ChainRef::of(&t).stamp(test_record(1)).unwrap();
        assert!(chain.check_record_at(7, &plain).is_ok());
        assert!(chain.check_record_at(7, &named).is_err());
        assert!(chain.check_record_at(8, &named).is_ok());
        assert!(chain.check_record_at(8, &plain).is_err());
        let other = ChainRef::of(&tenant("beta")).stamp(test_record(2)).unwrap();
        assert!(chain.check_record_at(8, &other).is_err());
        use crate::checkpoint::version_problem;
        assert_eq!(version_problem(&chain, 7, None), None);
        assert!(version_problem(&chain, 7, Some("acme")).is_some());
        assert_eq!(version_problem(&chain, 8, Some("acme")), None);
        assert!(version_problem(&chain, 8, None).is_some());
        assert!(version_problem(&chain, 8, Some("beta")).is_some());
        assert!(version_problem(&ChainRef::default_chain(), 3, Some("acme")).is_some());
        assert_eq!(version_problem(&ChainRef::default_chain(), 3, None), None);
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
            rewritten.push(crate::log::AuditEntry::clear(e.seq, prev, r, entry_hash));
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

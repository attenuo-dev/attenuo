//! Signed checkpoints: the issuer countersigns `(seq, head_hash)` so truncation or a rewritten
//! history can be detected by anyone holding the JWKS, without trusting the host that stores
//! the log.
//!
//! A checkpoint is `{seq, head_hash, at, kid, signature}`. The signature is Ed25519 by the
//! issuer key `kid`, over the RFC 8785 canonical JSON array `[seq, head_hash, at, kid]`
//! ([`Checkpoint::signing_payload`]) framed with the context
//! string [`CHECKPOINT_CONTEXT`] (see `attenuo_token::detached`), so it cannot be replayed as
//! a token or any other signed object.
//!
//! What a valid checkpoint proves: the chain prefix `1..=seq` hashed to `head_hash` when the
//! issuer signed it. Rewriting any entry at or before `seq`, even with every later hash
//! recomputed, changes the hash at `seq` and no longer matches. Entries after the last
//! checkpoint are covered by the hash chain only until the next one is written
//! ([`SignedVerifyReport::unsigned_tail`] says how many).
//!
//! **Versions** (ADR-0039 section 6). A checkpoint or anchor of the default chain is version
//! 1, as above, and has no `tenant` member. One of a tenant's own chain is version 2: it
//! carries `tenant`, and its signature covers the tenant's name too, under its own context
//! ([`CHECKPOINT_CONTEXT_V2`], [`ANCHOR_CONTEXT_V2`]), so a signature over one chain verifies
//! for no other chain and for neither version. A verifier refuses a version 1 checkpoint or
//! anchor for a tenant's chain, a version 2 one for the default chain, and a version 2 one of
//! another tenant, before it looks at the signature.
//!
//! An imported chain ([`ChainMeta`](crate::ChainMeta)) is both: its checkpoints and anchors
//! below its `v2_from_seq` (an anchor by its `through_seq`) are version 1, signed by the
//! store it was imported from, and those at or past it are version 2 of its tenant. The
//! verifier takes the version each seq needs from the chain ([`ChainRef::tenant_at`]).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use attenuo_core::DecisionRecord;
use attenuo_token::verify_detached;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::chain::ChainRef;
use crate::error::AuditError;
use crate::log::{walk_signed, AuditEntry, VerifyReport};
use crate::newer::NewerRecords;

/// Domain-separation string for checkpoint signatures of the default chain (version 1).
pub const CHECKPOINT_CONTEXT: &str = "attenuo-checkpoint-v1";

/// Domain-separation string for checkpoint signatures of a tenant's chain (version 2), and the
/// first element of the array they sign ([`Checkpoint::signing_payload`]).
pub const CHECKPOINT_CONTEXT_V2: &str = "attenuo-checkpoint-v2";

/// A signed `(seq, head_hash)` pair. An empty log checkpoints as `(0, genesis hash)`
/// ([`GENESIS_HASH`](crate::GENESIS_HASH) for the default chain).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    /// Sequence number of the last entry the checkpoint covers.
    pub seq: u64,
    /// `entry_hash` of the entry at `seq` (the genesis hash for an empty log).
    pub head_hash: String,
    /// RFC 3339 UTC, whole seconds.
    pub at: String,
    /// Key id (JWKS `kid`) of the signing key.
    pub kid: String,
    /// base64url Ed25519 signature.
    pub signature: String,
    /// The tenant of the chain, for a checkpoint of a tenant's own chain (version 2); absent
    /// for the default chain (version 1), which keeps its JSON as it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
}

impl Checkpoint {
    /// The context the signature is framed with: [`CHECKPOINT_CONTEXT`] for version 1,
    /// [`CHECKPOINT_CONTEXT_V2`] for version 2 (a checkpoint with a `tenant`).
    pub fn context(&self) -> &'static str {
        if self.tenant.is_some() {
            CHECKPOINT_CONTEXT_V2
        } else {
            CHECKPOINT_CONTEXT
        }
    }

    /// The exact bytes the signature covers (before context framing). Version 1: the RFC 8785
    /// canonical JSON of `[seq, head_hash, at, kid]`. Version 2: that of
    /// `["attenuo-checkpoint-v2", tenant, seq, head_hash, at, kid]`.
    ///
    /// For an integer and three strings that is the same text `serde_json` wrote before SR-20
    /// (both escape exactly `"`, `\` and the control characters, the same way), so the
    /// signature construction, and [`CHECKPOINT_CONTEXT`], did not change; what changed is the
    /// entry hash a checkpoint's `head_hash` names
    /// ([`ENTRY_HASH_VERSION`](crate::ENTRY_HASH_VERSION)).
    pub fn signing_payload(&self) -> Vec<u8> {
        match &self.tenant {
            None => attenuo_core::jcs::to_vec(&(self.seq, &self.head_hash, &self.at, &self.kid)),
            Some(t) => attenuo_core::jcs::to_vec(&(
                CHECKPOINT_CONTEXT_V2,
                t,
                self.seq,
                &self.head_hash,
                &self.at,
                &self.kid,
            )),
        }
        .expect("checkpoint fields have a canonical JSON form")
    }

    /// Sign `(seq, head_hash)` of the default chain at `now` with `signer` (version 1).
    ///
    /// # Errors
    ///
    /// [`AuditError::TimeFormat`] when `now` cannot be written as RFC 3339 (a year outside
    /// 0000..=9999); [`AuditError::Signer`] when an external signer holds the key and gives no
    /// usable signature.
    pub fn sign(
        signer: &attenuo_token::DetachedSigner,
        seq: u64,
        head_hash: &str,
        now: OffsetDateTime,
    ) -> Result<Self, AuditError> {
        Self::sign_in(signer, &ChainRef::default_chain(), seq, head_hash, now)
    }

    /// Sign `(seq, head_hash)` of `chain` at `now` with `signer`: version 1 for the default
    /// chain, version 2, naming the tenant, for a tenant's chain.
    ///
    /// # Errors
    ///
    /// As [`Checkpoint::sign`].
    pub fn sign_in(
        signer: &attenuo_token::DetachedSigner,
        chain: &ChainRef,
        seq: u64,
        head_hash: &str,
        now: OffsetDateTime,
    ) -> Result<Self, AuditError> {
        let mut cp = Self {
            seq,
            head_hash: head_hash.to_string(),
            at: whole_seconds_utc(now)?,
            kid: signer.kid(),
            signature: String::new(),
            tenant: chain.tenant().map(|t| t.as_str().to_string()),
        };
        cp.signature = signer
            .sign(cp.context(), &cp.signing_payload())
            .map_err(signer_error)?;
        Ok(cp)
    }
}

/// The fields of a version 1 checkpoint as they always were; `tenant` only when it is set, so
/// that what a version 1 checkpoint prints does not change.
impl std::fmt::Debug for Checkpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("Checkpoint");
        d.field("seq", &self.seq)
            .field("head_hash", &self.head_hash)
            .field("at", &self.at)
            .field("kid", &self.kid)
            .field("signature", &self.signature);
        if let Some(t) = &self.tenant {
            d.field("tenant", t);
        }
        d.finish()
    }
}

/// As for [`Checkpoint`]: `tenant` only when it is set.
impl std::fmt::Debug for Anchor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("Anchor");
        d.field("through_seq", &self.through_seq)
            .field("through_hash", &self.through_hash)
            .field("prune_seq", &self.prune_seq)
            .field("prune_entry_hash", &self.prune_entry_hash)
            .field("previous_through_seq", &self.previous_through_seq)
            .field("archive_sha256", &self.archive_sha256)
            .field("at", &self.at)
            .field("kid", &self.kid)
            .field("signature", &self.signature);
        if let Some(t) = &self.tenant {
            d.field("tenant", t);
        }
        d.finish()
    }
}

/// Why a checkpoint or anchor at `seq` (an anchor's `through_seq`) of the tenant `tenant`
/// (`None`: version 1) cannot stand for `chain`, or `None` when its version and tenant are
/// the ones the chain has at that seq ([`ChainRef::tenant_at`]; ADR-0039 section 6).
pub fn version_problem(chain: &ChainRef, seq: u64, tenant: Option<&str>) -> Option<String> {
    match (chain.tenant_at(seq), tenant) {
        (None, None) => None,
        (Some(c), Some(t)) if c.as_str() == t => None,
        (None, Some(t)) => Some(match chain.tenant() {
            None => {
                format!("a version 2 signature of tenant `{t}` is not one of the default chain")
            }
            Some(c) => format!(
                "a version 2 signature of tenant `{t}` at seq {seq} is not one of the imported \
                 section of the chain of tenant `{c}`, which is version 1"
            ),
        }),
        (Some(c), None) => Some(format!(
            "a version 1 signature is not one of the chain of tenant `{c}`"
        )),
        (Some(c), Some(t)) => Some(format!(
            "a signature of tenant `{t}` is not one of the chain of tenant `{c}`"
        )),
    }
}

/// A signing failure as an [`AuditError`]: an external signer's, the only kind there is.
fn signer_error(e: attenuo_token::TokenError) -> AuditError {
    match e {
        attenuo_token::TokenError::Signer(e) => AuditError::Signer(e),
        other => AuditError::Storage(format!("checkpoint not signed: {other}")),
    }
}

/// Domain-separation string for audit anchor signatures ([`Anchor`]) of the default chain
/// (version 1).
pub const ANCHOR_CONTEXT: &str = "attenuo-audit-anchor-v1";

/// Domain-separation string for anchor signatures of a tenant's chain (version 2), and the
/// first element of the array they sign ([`Anchor::signing_payload`]).
pub const ANCHOR_CONTEXT_V2: &str = "attenuo-audit-anchor-v2";

/// The `tool` of the audit record a prune appends (kind `admin`, server `attenuo`).
pub const PRUNE_TOOL: &str = "admin.audit.prune";

/// A signed statement that the log now starts at `through_seq + 1`: the entries up to
/// `through_seq` were pruned through the server, by the record at `prune_seq`.
///
/// The signature is Ed25519 by the issuer key `kid` over the RFC 8785 canonical JSON array
/// `[through_seq, through_hash, prune_seq, prune_entry_hash, previous_through_seq,
/// archive_sha256, at, kid]` ([`Anchor::signing_payload`]) framed with [`ANCHOR_CONTEXT`], so
/// it can be neither replayed as a checkpoint nor made from one. A checkpoint at `through_seq`
/// is already in the file for anyone to copy; only the anchor's signature tells a prune made
/// through the server from a prefix deleted by someone who can write the file.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anchor {
    /// The last seq pruned (B). A signed checkpoint at this seq names `through_hash`.
    pub through_seq: u64,
    /// The entry hash at `through_seq`: the `prev_hash` of the first retained entry.
    pub through_hash: String,
    /// The seq of the prune's own audit record (tool [`PRUNE_TOOL`]).
    pub prune_seq: u64,
    /// The entry hash of that record, which binds the anchor to it.
    pub prune_entry_hash: String,
    /// `through_seq` of the prune before this one, if any: a series of prunes links.
    pub previous_through_seq: Option<u64>,
    /// The operator's statement of the archive's SHA-256 (hex), if given. The server never
    /// sees the archive.
    pub archive_sha256: Option<String>,
    /// RFC 3339 UTC, whole seconds.
    pub at: String,
    /// Key id (JWKS `kid`) of the signing key.
    pub kid: String,
    /// base64url Ed25519 signature.
    pub signature: String,
    /// The tenant of the chain, for an anchor of a tenant's own chain (version 2); absent for
    /// the default chain (version 1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
}

impl Anchor {
    /// The context the signature is framed with: [`ANCHOR_CONTEXT`] for version 1,
    /// [`ANCHOR_CONTEXT_V2`] for version 2 (an anchor with a `tenant`).
    pub fn context(&self) -> &'static str {
        if self.tenant.is_some() {
            ANCHOR_CONTEXT_V2
        } else {
            ANCHOR_CONTEXT
        }
    }

    /// The exact bytes the signature covers (before context framing). Version 1: the RFC 8785
    /// canonical JSON of `[through_seq, through_hash, prune_seq, prune_entry_hash,
    /// previous_through_seq, archive_sha256, at, kid]`, a missing value as `null`. Version 2:
    /// that array with `"attenuo-audit-anchor-v2"` and the tenant in front.
    pub fn signing_payload(&self) -> Vec<u8> {
        let fields = (
            self.through_seq,
            &self.through_hash,
            self.prune_seq,
            &self.prune_entry_hash,
            self.previous_through_seq,
            &self.archive_sha256,
            &self.at,
            &self.kid,
        );
        match &self.tenant {
            None => attenuo_core::jcs::to_vec(&fields),
            Some(t) => attenuo_core::jcs::to_vec(&(
                ANCHOR_CONTEXT_V2,
                t,
                fields.0,
                fields.1,
                fields.2,
                fields.3,
                fields.4,
                fields.5,
                fields.6,
                fields.7,
            )),
        }
        .expect("anchor fields have a canonical JSON form")
    }

    /// The arguments the prune record holds the digest of (its `arguments_digest` is
    /// `sha256_json` of this): `{through_seq, through_hash, previous_through_seq,
    /// archive_sha256}`.
    pub fn prune_arguments(
        through_seq: u64,
        through_hash: &str,
        previous_through_seq: Option<u64>,
        archive_sha256: Option<&str>,
    ) -> Value {
        serde_json::json!({
            "through_seq": through_seq,
            "through_hash": through_hash,
            "previous_through_seq": previous_through_seq,
            "archive_sha256": archive_sha256,
        })
    }

    /// The `arguments_digest` a genuine prune record of this anchor carries.
    pub fn prune_arguments_digest(&self) -> String {
        attenuo_core::digest::sha256_json(&Self::prune_arguments(
            self.through_seq,
            &self.through_hash,
            self.previous_through_seq,
            self.archive_sha256.as_deref(),
        ))
    }

    /// Sign an anchor of the default chain at `now` with `signer` (version 1).
    ///
    /// # Errors
    ///
    /// [`AuditError::TimeFormat`] when `now` cannot be written as RFC 3339 (a year outside
    /// 0000..=9999); [`AuditError::Signer`] as for [`Checkpoint::sign`].
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        signer: &attenuo_token::DetachedSigner,
        through_seq: u64,
        through_hash: &str,
        prune_seq: u64,
        prune_entry_hash: &str,
        previous_through_seq: Option<u64>,
        archive_sha256: Option<String>,
        now: OffsetDateTime,
    ) -> Result<Self, AuditError> {
        Self::sign_in(
            signer,
            &ChainRef::default_chain(),
            through_seq,
            through_hash,
            prune_seq,
            prune_entry_hash,
            previous_through_seq,
            archive_sha256,
            now,
        )
    }

    /// Sign an anchor of `chain` at `now` with `signer`: version 1 for the default chain,
    /// version 2, naming the tenant, for a tenant's chain (ADR-0039 section 6).
    ///
    /// # Errors
    ///
    /// As [`Anchor::sign`].
    #[allow(clippy::too_many_arguments)]
    pub fn sign_in(
        signer: &attenuo_token::DetachedSigner,
        chain: &ChainRef,
        through_seq: u64,
        through_hash: &str,
        prune_seq: u64,
        prune_entry_hash: &str,
        previous_through_seq: Option<u64>,
        archive_sha256: Option<String>,
        now: OffsetDateTime,
    ) -> Result<Self, AuditError> {
        let mut a = Self {
            through_seq,
            through_hash: through_hash.to_string(),
            prune_seq,
            prune_entry_hash: prune_entry_hash.to_string(),
            previous_through_seq,
            archive_sha256,
            at: whole_seconds_utc(now)?,
            kid: signer.kid(),
            signature: String::new(),
            tenant: chain.tenant().map(|t| t.as_str().to_string()),
        };
        a.signature = signer
            .sign(a.context(), &a.signing_payload())
            .map_err(signer_error)?;
        Ok(a)
    }

    /// Check an entry that claims to be this anchor's prune record: at `prune_seq`, hashing
    /// to `prune_entry_hash`, an `admin` record of [`PRUNE_TOOL`] by the server, allowed, whose
    /// `arguments_digest` is that of the anchor's values. Of a sealed entry, only that it is
    /// an allowed admin record is checked besides the hash: its tool and its digest are sealed.
    /// The anchor's signature covers `prune_entry_hash`, so the entry is the one signed for.
    ///
    /// # Errors
    ///
    /// What does not match, as text for [`BadAnchor::reason`].
    pub fn check_prune_record(&self, e: &AuditEntry) -> Result<(), String> {
        let r = &e.record;
        if e.seq != self.prune_seq || e.entry_hash != self.prune_entry_hash {
            return Err("the entry at prune_seq does not hash to prune_entry_hash".into());
        }
        if e.is_sealed() {
            return if r.kind == attenuo_core::RecordKind::Admin && r.decision.is_allow() {
                Ok(())
            } else {
                Err("the sealed entry at prune_seq is not an allowed admin record".into())
            };
        }
        check_prune_record(r, &self.prune_arguments_digest())
    }
}

/// Check that `r` is the record of a prune whose arguments have `digest`.
///
/// # Errors
///
/// What does not match, as text for [`BadAnchor::reason`].
pub(crate) fn check_prune_record(r: &DecisionRecord, digest: &str) -> Result<(), String> {
    if r.kind != attenuo_core::RecordKind::Admin
        || r.tool != PRUNE_TOOL
        || r.server != "attenuo"
        || !r.decision.is_allow()
    {
        return Err(format!(
            "the entry at prune_seq is not an allowed `{PRUNE_TOOL}` admin record"
        ));
    }
    if r.arguments_digest != digest {
        return Err("the prune record's arguments digest does not match the anchor".into());
    }
    Ok(())
}

/// `now` as RFC 3339 UTC, whole seconds: the `at` of checkpoints and anchors.
fn whole_seconds_utc(now: OffsetDateTime) -> Result<String, AuditError> {
    Ok(now
        .to_offset(time::UtcOffset::UTC)
        .replace_nanosecond(0)
        .unwrap_or(now)
        .format(&Rfc3339)?)
}

/// An anchor that failed verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BadAnchor {
    /// The `through_seq` the anchor claims.
    pub through_seq: u64,
    /// Why it failed: an unknown key, a bad signature, a checkpoint at `through_seq` that is
    /// missing or differs, a prune record that does not match, or a broken series.
    pub reason: String,
}

/// What an audit handle trusts for the checkpoints and anchors it reads: keys by `kid`, and
/// for a key the keys file no longer lists, the highest seq it may still vouch for (its
/// ceiling). Made by [`AuditLog::plan_checkpoint_trust`](crate::AuditLog::plan_checkpoint_trust)
/// (which reads the log) or [`AuditLog::checkpoint_trust`](crate::AuditLog::checkpoint_trust)
/// (what is trusted now), and put in force by
/// [`AuditLog::apply_checkpoint_trust`](crate::AuditLog::apply_checkpoint_trust), which reads
/// nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CheckpointTrust {
    /// Every key trusted, `kid` to raw public key.
    pub(crate) keys: BTreeMap<String, Vec<u8>>,
    /// For a key the file dropped: the highest seq of a checkpoint, or of an anchor's prune
    /// record, it may still vouch for. A row it signed above that counts as unsigned.
    pub(crate) ceilings: BTreeMap<String, u64>,
    /// Put in force as it is (what was trusted before, put back), not merged with what is
    /// trusted at the time.
    pub(crate) exact: bool,
    /// The keys whose ceiling comes from a key ceiling stored in the database and signed by a
    /// key the keys file lists (Postgres, plan PR 7b-2a): trusted up to that ceiling even when
    /// the handle did not trust them before (a node that takes over or starts after the drop).
    pub(crate) stored: BTreeSet<String>,
    /// The keys of a source store, `kid` to raw public key, trusted for the imported section of
    /// a tenant's chain only ([`with_source_keys`](Self::with_source_keys)): a version 1
    /// checkpoint or anchor they signed counts, a version 2 one (the tenant's own section,
    /// which names the tenant) counts for nothing. Kept apart from `keys`, `ceilings` and
    /// `stored`, so the order the two are given in does not matter, and a `kid` held here
    /// vouches for version 1 rows only even when `keys` holds it too. The store's own chain
    /// keeps none of them.
    pub(crate) source: BTreeMap<String, Vec<u8>>,
    /// The chain whose seqs `ceilings` are: `None` for the default chain (the store's own) or
    /// when no key is under a ceiling, else a tenant's chain or the platform chain (Postgres,
    /// schema 20). A ceiling counts
    /// only for rows of this chain: a key under a ceiling of another chain vouches for none
    /// of a chain's rows.
    pub(crate) ceilings_of: Option<attenuo_core::TenantId>,
}

impl CheckpointTrust {
    /// Every key of `keys`, for every seq, with no ceiling: the trust of a tenant's chain
    /// (multi-tenancy plan PR 7, `chain_keys`). Put in force with the chain's own signer added.
    /// A key `keys` holds as a source's key stays one.
    pub fn of_keys(keys: &CheckpointKeys) -> Self {
        let (source, keys): (BTreeMap<_, _>, BTreeMap<_, _>) = keys
            .keys
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .partition(|(kid, _)| keys.source.contains(kid));
        Self {
            keys,
            ceilings: BTreeMap::new(),
            exact: false,
            stored: BTreeSet::new(),
            source,
            ceilings_of: None,
        }
    }

    /// `self` with the keys of `source` added as a source store's keys: trusted for the
    /// imported section of a tenant's chain (version 1 checkpoints and anchors, below the
    /// chain's `v2_from_seq`) and for nothing of the tenant's own section, with no ceiling.
    /// Nothing else changes: a key `self` trusts for every row, or under a ceiling, stays so
    /// for the store's own chain (which is given no source key), and for
    /// a tenant's chain the mark wins, so the key vouches for version 1 rows only whichever was
    /// given first. The stores refuse to make such a key a chain's signer, or to trust a key
    /// that signed a row of an imported section for every row
    /// ([`AuditChainsIn::chain_set_signer`](crate::AuditChainsIn::chain_set_signer),
    /// [`AuditChainsIn::chain_apply_trust`](crate::AuditChainsIn::chain_apply_trust)).
    #[must_use]
    pub fn with_source_keys(mut self, source: &CheckpointKeys) -> Self {
        for (kid, key) in &source.keys {
            self.source.insert(kid.clone(), key.clone());
        }
        self
    }

    /// `self` without the source keys ([`with_source_keys`](Self::with_source_keys)): what
    /// the store's own chain, whose rows are all version 1, is given. Every other key, and
    /// every ceiling, stays as it is.
    /// (Only the Postgres store puts a trust in force for its own chain.)
    #[must_use]
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub(crate) fn without_source_keys(mut self) -> Self {
        self.source.clear();
        self
    }

    /// The source store's keys alone, marked as a source's: what
    /// [`with_source_keys`](Self::with_source_keys) takes.
    #[must_use]
    pub fn source_keys(&self) -> CheckpointKeys {
        CheckpointKeys {
            keys: self.source.clone(),
            source: self.source.keys().cloned().collect(),
            imported_through: None,
        }
    }

    /// The `kid`s trusted as a source store's keys only.
    pub fn source_kids(&self) -> impl Iterator<Item = &str> {
        self.source.keys().map(String::as_str)
    }

    /// Whether `kid` is trusted as a source store's key only: a version 2 checkpoint, anchor
    /// or delivery it signed counts for nothing.
    pub(crate) fn is_source_only(&self, kid: &str) -> bool {
        self.source.contains_key(kid)
    }

    /// The raw public key a row signed by `kid` is checked against: the source's key when
    /// `kid` is one (it wins), else the key trusted under `kid`.
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub(crate) fn key_of(&self, kid: &str) -> Option<&[u8]> {
        self.source
            .get(kid)
            .or_else(|| self.keys.get(kid))
            .map(Vec::as_slice)
    }

    /// Whether `kid` may vouch for a row at `seq` of a tenant's chain whose payload names
    /// `tenant` (`None`: version 1, the imported section): a source's key for version 1 rows
    /// only; any other trusted key with no ceiling; a key under a ceiling only for a version 2
    /// row of the chain its ceilings are of ([`ceilings_of`](Self::ceilings_of)) at or below
    /// that ceiling. A ceiling of the default chain, or of another tenant's, so counts for no
    /// row of the chain, and a ceiling never makes a key vouch for the imported section.
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub(crate) fn vouches_in_tenant_chain(
        &self,
        kid: &str,
        tenant: Option<&str>,
        seq: u64,
    ) -> bool {
        if self.source.contains_key(kid) {
            return tenant.is_none();
        }
        if !self.keys.contains_key(kid) {
            return false;
        }
        match self.ceilings.get(kid) {
            None => true,
            Some(&ceiling) => {
                tenant.is_some()
                    && self
                        .ceilings_of
                        .as_ref()
                        .map(attenuo_core::TenantId::as_str)
                        == tenant
                    && seq <= ceiling
            }
        }
    }

    /// The chain whose seqs the ceilings are: `None` for the default chain, or when no key is
    /// under a ceiling.
    pub fn ceilings_of(&self) -> Option<&attenuo_core::TenantId> {
        self.ceilings_of.as_ref()
    }

    /// The trust of a tenant's chain made from `self`: the keys with no ceiling, for every seq.
    /// A key under a ceiling is left out (fail closed): the store keeps no ceiling of a
    /// tenant's chain (SQLite and memory). The source's keys, which have no ceiling, are kept
    /// as they are.
    pub(crate) fn without_ceilings(self) -> Self {
        let ceilings = self.ceilings;
        Self {
            keys: self
                .keys
                .into_iter()
                .filter(|(kid, _)| !ceilings.contains_key(kid))
                .collect(),
            ceilings: BTreeMap::new(),
            exact: false,
            stored: BTreeSet::new(),
            source: self.source,
            ceilings_of: None,
        }
    }

    /// The trust of the chain of `tenant` made from `self` (Postgres, schema 20): the
    /// ceilings are kept only when they are that chain's own ([`ceilings_of`](Self::ceilings_of));
    /// otherwise every key under a ceiling is left out, as by
    /// [`without_ceilings`](Self::without_ceilings), since a ceiling of another chain says
    /// nothing of this one's seqs. Never put in force as it is: merged with what the chain
    /// trusts, so a ceiling never rises.
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub(crate) fn for_chain(self, tenant: &attenuo_core::TenantId) -> Self {
        let mut out = if self.ceilings_of.as_ref() == Some(tenant) {
            self
        } else {
            self.without_ceilings()
        };
        out.exact = false;
        out.ceilings_of = Some(tenant.clone());
        out
    }

    /// The keys trusted for every row and not as a source's: the keys a stored ceiling of the
    /// chain must be signed by (Postgres, schema 20).
    #[cfg(feature = "postgres")]
    pub(crate) fn own_uncapped_keys(&self) -> CheckpointKeys {
        CheckpointKeys {
            keys: self
                .keys
                .iter()
                .filter(|(kid, _)| {
                    !self.ceilings.contains_key(*kid) && !self.source.contains_key(*kid)
                })
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            source: BTreeSet::new(),
            imported_through: None,
        }
    }

    /// The trust of a tenant's chain with `kid` and its raw public key added (its own signer).
    /// A source's key stays one: the stores refuse such a signer before they get here.
    pub(crate) fn with_key(mut self, kid: String, key: Vec<u8>) -> Self {
        self.ceilings.remove(&kid);
        self.keys.insert(kid, key);
        self
    }

    /// The keys trusted for every seq (those with no ceiling), and the source's keys, as keys
    /// a checkpoint can be verified under: what a tenant's chain trusts (multi-tenancy plan
    /// PR 7). A source's key is marked as one there, with its own raw key.
    pub fn uncapped_keys(&self) -> CheckpointKeys {
        let mut keys: BTreeMap<String, Vec<u8>> = self
            .keys
            .iter()
            .filter(|(kid, _)| !self.ceilings.contains_key(*kid))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        keys.extend(self.source.iter().map(|(k, v)| (k.clone(), v.clone())));
        CheckpointKeys {
            keys,
            source: self.source.keys().cloned().collect(),
            imported_through: None,
        }
    }

    /// Whether `cp`, read back from outside the store, is a checkpoint of the default chain that
    /// this trust vouches for, by the rule for the stored ones: its key is trusted for every
    /// seq, or under a ceiling of that chain at or above its seq. `Ok(true)` when the key is
    /// under a ceiling: the keys file dropped it, so whoever holds it may have made `cp` since,
    /// and `cp` alone is no proof of what the chain held.
    ///
    /// # Errors
    ///
    /// The reason as text, as [`CheckpointKeys::verify_in`].
    pub fn verify_default(&self, cp: &Checkpoint) -> Result<bool, String> {
        let chain = crate::chain::ChainRef::default_chain();
        let why = match self.uncapped_keys().verify_in(&chain, cp) {
            Ok(()) => return Ok(false),
            Err(why) => why,
        };
        let capped =
            self.ceilings_of.is_none() && self.ceilings.get(&cp.kid).is_some_and(|&c| cp.seq <= c);
        let Some(key) = self.keys.get(&cp.kid).filter(|_| capped) else {
            return Err(why);
        };
        CheckpointKeys {
            keys: BTreeMap::from([(cp.kid.clone(), key.clone())]),
            source: BTreeSet::new(),
            imported_through: None,
        }
        .verify_in(&chain, cp)
        .map(|()| true)
    }

    /// The `kid`s trusted: for every row, under a ceiling, or as a source's key.
    pub fn kids(&self) -> impl Iterator<Item = &str> {
        self.keys
            .keys()
            .chain(self.source.keys().filter(|k| !self.keys.contains_key(*k)))
            .map(String::as_str)
    }

    /// The ceiling of `kid`: `None` when the key is trusted for every seq, or not at all.
    pub fn ceiling(&self, kid: &str) -> Option<u64> {
        self.ceilings.get(kid).copied()
    }

    /// Every key under a ceiling, with its raw public key and its ceiling: the keys a keys
    /// file dropped that are still trusted for the rows they signed before.
    pub fn ceilings(&self) -> impl Iterator<Item = (&str, &[u8], u64)> {
        self.ceilings.iter().filter_map(|(kid, &c)| {
            self.keys
                .get(kid)
                .map(|key| (kid.as_str(), key.as_slice(), c))
        })
    }
}

/// Public keys that may have signed checkpoints, by `kid`: the JWKS the server publishes, so
/// keys retired in a rotation keep verifying old checkpoints for as long as they are listed.
#[derive(Debug, Clone, Default)]
pub struct CheckpointKeys {
    keys: BTreeMap<String, Vec<u8>>,
    /// The keys that verify a version 1 checkpoint or anchor only (a source store's keys,
    /// [`CheckpointTrust::with_source_keys`]): one of a version 2 payload, which names a
    /// tenant, signed by such a key does not verify.
    source: BTreeSet<String>,
    /// The last seq of the imported section, as the operator states it
    /// ([`with_imported_through`](Self::with_imported_through)): a source's key vouches for
    /// an export's imported section only when the chain's form agrees with it.
    imported_through: Option<u64>,
}

impl CheckpointKeys {
    /// From a JWKS document (`{"keys": [{"kty":"OKP","crv":"Ed25519","kid":..,"x":..}]}`).
    /// Entries that are not Ed25519 OKP keys are skipped.
    ///
    /// # Errors
    ///
    /// [`AuditError::Jwks`] when the document has no `keys` array, or when an Ed25519 OKP entry's
    /// `x` is not base64url, does not decode to 32 bytes, is a weak key
    /// ([`attenuo_token::is_weak_ed25519_key`]), or is not the key its `kid` names (the
    /// server's `kid` is the first 16 bytes of the SHA-256 of the key's SPKI DER, base64url).
    pub fn from_jwks(jwks: &Value) -> Result<Self, AuditError> {
        let list = jwks
            .get("keys")
            .and_then(Value::as_array)
            .ok_or_else(|| AuditError::Jwks("missing `keys` array".into()))?;
        let mut keys = BTreeMap::new();
        for k in list {
            let field = |n: &str| k.get(n).and_then(Value::as_str);
            if field("kty") != Some("OKP") || field("crv") != Some("Ed25519") {
                continue;
            }
            let (Some(kid), Some(x)) = (field("kid"), field("x")) else {
                continue;
            };
            let raw = URL_SAFE_NO_PAD
                .decode(x)
                .map_err(|e| AuditError::Jwks(format!("key `{kid}`: bad `x`: {e}")))?;
            let Ok(x32) = <[u8; 32]>::try_from(raw.as_slice()) else {
                return Err(AuditError::Jwks(format!(
                    "key `{kid}`: Ed25519 key must be 32 bytes, got {}",
                    raw.len()
                )));
            };
            // Under a key of small order some signatures verify for every message.
            if attenuo_token::is_weak_ed25519_key(&x32) {
                return Err(AuditError::Jwks(format!(
                    "key `{kid}`: a point of small order or not canonically encoded, refused"
                )));
            }
            // The server's kid is a digest of the key, so a kid that names another key is a
            // JWKS that was edited, or is not the server's.
            let own = attenuo_token::Issuer::public_key_id(x32);
            if kid != own {
                return Err(AuditError::Jwks(format!(
                    "key `{kid}`: the kid is not the one of its `x` (`{own}`)"
                )));
            }
            keys.insert(kid.to_string(), raw);
        }
        Ok(Self {
            keys,
            source: BTreeSet::new(),
            imported_through: None,
        })
    }

    /// These keys as a source store's keys only: each verifies a version 1 checkpoint or
    /// anchor and no version 2 one ([`CheckpointTrust::with_source_keys`]).
    #[must_use]
    pub fn as_source(mut self) -> Self {
        self.source = self.keys.keys().cloned().collect();
        self
    }

    /// `self` with the operator's statement of where a tenant's imported section ends: its
    /// last seq, one below the chain's `v2_from_seq`. An export's header names the chain's
    /// form, but nothing in the file signs it, so a source store's key
    /// ([`as_source`](Self::as_source)) vouches for an export's imported section only when the
    /// form agrees with this statement ([`verify_export_in`](crate::verify_export_in)).
    /// Without it, no checkpoint or anchor signed by a source's key counts in an export.
    #[must_use]
    pub fn with_imported_through(mut self, seq: u64) -> Self {
        self.imported_through = Some(seq);
        self
    }

    /// The operator's statement of the imported section's last seq
    /// ([`with_imported_through`](Self::with_imported_through)).
    pub fn imported_through(&self) -> Option<u64> {
        self.imported_through
    }

    /// Whether the set holds any key as a source store's key.
    pub fn has_source_keys(&self) -> bool {
        !self.source.is_empty()
    }

    /// Every key that is not a source store's key, `kid` to raw public key: what the store's
    /// own chain may trust. A source's key ([`as_source`](Self::as_source)) vouches for a
    /// tenant's imported section only, so a store handed these keys never trusts it.
    #[cfg(feature = "postgres")]
    pub(crate) fn entries(&self) -> impl Iterator<Item = (&str, &[u8])> {
        self.keys
            .iter()
            .filter(|(k, _)| !self.source.contains(*k))
            .map(|(k, v)| (k.as_str(), v.as_slice()))
    }

    /// Whether the JWKS held no usable Ed25519 key.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// The `kid`s of these keys.
    pub fn kids(&self) -> impl Iterator<Item = &str> {
        self.keys.keys().map(String::as_str)
    }

    /// Whether the set holds the key `kid`.
    pub fn contains(&self, kid: &str) -> bool {
        self.keys.contains_key(kid)
    }

    /// Whether the set holds `kid` as a source store's key only ([`as_source`](Self::as_source)).
    pub fn is_source(&self, kid: &str) -> bool {
        self.source.contains(kid)
    }

    /// `Ok` when `signature` is a valid detached signature of `payload` under `context` by
    /// the key `kid` of this set (the signed records of the cluster tables, plan PR 7b-2a).
    ///
    /// # Errors
    ///
    /// The reason as text: `kid` names no key in the set, or the signature does not verify.
    pub fn verify_by(
        &self,
        kid: &str,
        context: &str,
        payload: &[u8],
        signature: &str,
    ) -> Result<(), String> {
        self.verify_signed(kid, context, payload, signature)
    }

    /// `Ok` when `cp` carries a valid signature by a known key.
    ///
    /// # Errors
    ///
    /// The reason as text, for [`BadCheckpoint::reason`]: `cp.kid` names no key in the set, or the
    /// signature does not verify against that key.
    pub fn verify(&self, cp: &Checkpoint) -> Result<(), String> {
        self.refuse_source_only(&cp.kid, cp.tenant.as_deref())?;
        self.verify_signed(&cp.kid, cp.context(), &cp.signing_payload(), &cp.signature)
    }

    /// `Ok` when `cp` is a checkpoint of `chain` (its version and tenant at its seq, which
    /// for an imported chain is version 1 below the chain's `v2_from_seq`,
    /// [`version_problem`]) with a valid signature by a known key.
    ///
    /// # Errors
    ///
    /// The reason as text, for [`BadCheckpoint::reason`].
    pub fn verify_in(&self, chain: &ChainRef, cp: &Checkpoint) -> Result<(), String> {
        if let Some(problem) = version_problem(chain, cp.seq, cp.tenant.as_deref()) {
            return Err(problem);
        }
        self.verify(cp)
    }

    /// `Ok` when `anchor` is an anchor of `chain` (its version and tenant at its
    /// `through_seq`) with a valid signature by a known key.
    ///
    /// # Errors
    ///
    /// The reason as text, for [`BadAnchor::reason`].
    pub fn verify_anchor_in(&self, chain: &ChainRef, anchor: &Anchor) -> Result<(), String> {
        if let Some(problem) = version_problem(chain, anchor.through_seq, anchor.tenant.as_deref())
        {
            return Err(problem);
        }
        self.verify_anchor(anchor)
    }

    /// `Ok` when `anchor` carries a valid signature by a known key, under [`ANCHOR_CONTEXT`].
    ///
    /// # Errors
    ///
    /// The reason as text, for [`BadAnchor::reason`]: `anchor.kid` names no key in the set, or
    /// the signature does not verify against that key.
    pub fn verify_anchor(&self, anchor: &Anchor) -> Result<(), String> {
        self.refuse_source_only(&anchor.kid, anchor.tenant.as_deref())?;
        self.verify_signed(
            &anchor.kid,
            anchor.context(),
            &anchor.signing_payload(),
            &anchor.signature,
        )
    }

    /// `Err` for a version 2 payload (one that names `tenant`) signed by `kid`, a key held as
    /// a source store's key only: it vouches for an imported section, never for a tenant's own.
    fn refuse_source_only(&self, kid: &str, tenant: Option<&str>) -> Result<(), String> {
        if tenant.is_some() && self.source.contains(kid) {
            return Err(format!(
                "the key `{kid}` is trusted for the imported section only, not for a version 2 \
                 payload"
            ));
        }
        Ok(())
    }

    fn verify_signed(
        &self,
        kid: &str,
        context: &str,
        payload: &[u8],
        signature: &str,
    ) -> Result<(), String> {
        let key = self
            .keys
            .get(kid)
            .ok_or_else(|| format!("unknown signing key `{kid}`"))?;
        if verify_detached(key, context, payload, signature) {
            Ok(())
        } else {
            Err("signature does not verify".to_string())
        }
    }
}

/// A checkpoint that failed verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BadCheckpoint {
    /// The `seq` the checkpoint claims to cover.
    pub seq: u64,
    /// Why it failed: an unknown key, a bad signature, a head hash that differs from the log,
    /// or a log that ends before it.
    pub reason: String,
}

/// Chain verification plus checkpoint verification. The first three fields are those of
/// [`VerifyReport`], so existing consumers of `/admin/audit/verify` keep working.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedVerifyReport {
    /// Entries examined.
    pub entries: u64,
    /// The chain is intact and every checkpoint verified.
    pub ok: bool,
    /// Sequence number of the first entry that breaks the hash chain, as in [`VerifyReport`].
    pub first_bad_seq: Option<u64>,
    /// Checkpoints examined.
    pub checkpoints: u64,
    /// Highest seq covered by a checkpoint whose signature and head hash both check out.
    pub last_signed_seq: Option<u64>,
    /// Entries after `last_signed_seq` (all of them when there is none): covered by the hash
    /// chain only, not yet countersigned.
    pub unsigned_tail: u64,
    /// Every checkpoint that failed verification, with the reason.
    pub bad_checkpoints: Vec<BadCheckpoint>,
    /// The last seq pruned, when a valid anchor says the run starts after it (a pruned log,
    /// or an export that starts right after a prune); `null` otherwise. `entries` then counts
    /// the retained entries only.
    #[serde(default)]
    pub pruned_through: Option<u64>,
    /// Anchors examined.
    #[serde(default)]
    pub anchors: u64,
    /// Every anchor that failed verification, with the reason. Any makes the report fail.
    #[serde(default)]
    pub bad_anchors: Vec<BadAnchor>,
    /// The widest stretch of entries between two neighbouring verified checkpoints
    /// ([`CheckpointGap`]); `null` when there is no such stretch. The start of a walk from
    /// genesis (seq 0) or from a prune anchor counts as a point too; the start of an export
    /// window does not, and neither does the unsigned tail. Facts only: it never changes `ok`.
    #[serde(default)]
    pub widest_checkpoint_gap: Option<CheckpointGap>,
    /// Of the entries that hold together, how many are sealed (ADR-0040). Their hashes, links,
    /// clear headers and checkpoints were checked, not what is sealed in them: that needs the
    /// key. Left out of the JSON when there is none.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub sealed_entries: u64,
    /// The records with members this version does not know ([`NewerRecords`]), `None` (and left
    /// out of the JSON) when there is none. With one, `ok` is false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub newer_records: Option<NewerRecords>,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// A stretch of entries with no verified checkpoint inside it: the entries after `after_seq`
/// through `through_seq`, which the checkpoint at `through_seq` alone covers.
///
/// With a healthy signer, checkpoints are at most `[audit] checkpoint_every` entries apart.
/// A wider stretch is not a fault by itself (a signer that was down signs the head when it
/// comes back, not each boundary it missed), and its entries are still covered by the
/// checkpoint at `through_seq`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointGap {
    /// Where the stretch starts: a verified checkpoint's seq, or the start of the walk
    /// (0 from genesis, the last seq pruned after a prune).
    pub after_seq: u64,
    /// The verified checkpoint that ends the stretch and covers it.
    pub through_seq: u64,
    /// Entries in the stretch: `through_seq - after_seq`.
    pub entries: u64,
}

impl CheckpointGap {
    /// Whether the stretch holds more entries than `every`, the interval of count checkpoints
    /// (`[audit] checkpoint_every`). Never for `every` 0, which turns count checkpoints off.
    pub fn wider_than(&self, every: u64) -> bool {
        every > 0 && self.entries > every
    }
}

/// The widest stretch between neighbouring points of `points` (seqs in ascending order, the
/// start of the walk first when it counts). The first of equal stretches wins.
fn widest_gap(points: impl IntoIterator<Item = u64>) -> Option<CheckpointGap> {
    let mut widest: Option<CheckpointGap> = None;
    let mut previous: Option<u64> = None;
    for seq in points {
        if let Some(after) = previous {
            let entries = seq.saturating_sub(after);
            if widest.is_none_or(|w| entries > w.entries) {
                widest = Some(CheckpointGap {
                    after_seq: after,
                    through_seq: seq,
                    entries,
                });
            }
        }
        previous = Some(seq);
    }
    widest
}

impl SignedVerifyReport {
    /// The plain chain result, without checkpoint fields.
    pub fn chain(&self) -> VerifyReport {
        VerifyReport {
            entries: self.entries,
            ok: self.first_bad_seq.is_none() && self.newer_records.is_none(),
            first_bad_seq: self.first_bad_seq,
            unauthenticated_start: None,
        }
    }

    /// Whether the one thing that keeps the report from `ok` is that the log holds records with
    /// members this version does not know: a later version of attenuo reads them. It is not a
    /// pass. Of an export ask [`ExportReport::only_newer`](crate::ExportReport::only_newer).
    pub fn only_newer(&self) -> bool {
        self.newer_records
            .as_ref()
            .is_some_and(|n| n.entries > 0 && n.unsigned_seq.is_none())
            && self.first_bad_seq.is_none()
            && self.bad_checkpoints.is_empty()
            && self.bad_anchors.is_empty()
    }
}

/// Where a verified run of entries starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Start {
    /// The run must begin at seq 1 with the genesis `prev_hash` (a whole log).
    Genesis,
    /// The run may begin anywhere (an export of `from..=to`); the first entry's `prev_hash`
    /// is taken as given and contiguity is checked from there.
    Window,
    /// The run must begin at `seq + 1` with `prev_hash` equal to `hash`: a log pruned through
    /// `seq`, whose [`Anchor`] (checked by the caller) names `seq` and `hash`. A checkpoint at
    /// `seq` is matched against `hash`.
    Anchored {
        /// The last seq pruned ([`Anchor::through_seq`]).
        seq: u64,
        /// The entry hash at `seq` ([`Anchor::through_hash`]).
        hash: String,
    },
}

impl Start {
    /// The seq and `prev_hash` the first entry of `chain` must have; `None` for
    /// [`Start::Window`].
    fn expected_first(&self, chain: &ChainRef) -> Option<(u64, String)> {
        match self {
            Start::Genesis => Some((1, chain.genesis_hash())),
            Start::Window => None,
            Start::Anchored { seq, hash } => Some((seq.saturating_add(1), hash.clone())),
        }
    }
}

/// Walk `entries` of the default chain and check each checkpoint in `checkpoints` against
/// them: [`verify_with_checkpoints_in`] for [`ChainRef::default_chain`].
///
/// # Errors
///
/// As [`verify_with_checkpoints_in`].
pub fn verify_with_checkpoints<I>(
    entries: I,
    checkpoints: &[Checkpoint],
    keys: &CheckpointKeys,
    start: Start,
) -> Result<SignedVerifyReport, AuditError>
where
    I: IntoIterator<Item = Result<AuditEntry, AuditError>>,
{
    verify_with_checkpoints_in(
        &ChainRef::default_chain(),
        entries,
        checkpoints,
        keys,
        start,
    )
}

/// Walk `entries` of `chain` and check each checkpoint in `checkpoints` against them. Each
/// entry's record must name the chain's tenant ([`ChainRef::check_record`]); a whole chain
/// ([`Start::Genesis`]) starts from the chain's genesis hash; each checkpoint must be of the
/// chain's version and tenant ([`CheckpointKeys::verify_in`]).
///
/// Only checkpoints inside the walked range are meaningful; callers exporting a window pass
/// just those. A checkpoint beyond the last entry is reported as `bad` (truncation) when the
/// chain itself is intact.
///
/// # Errors
///
/// Whatever error an item of `entries` carries other than [`AuditError::Corrupt`] (a store fault
/// while reading the log), which is propagated. A corrupt entry, a broken chain and a bad
/// checkpoint are not errors: they are reported in the [`SignedVerifyReport`].
///
/// The walk goes on past a record with members this version does not know when it is as written
/// in everything else, its text hashes to its `entry_hash`, and a checkpoint that verifies
/// covers it: `newer_records` has it, and the report is not `ok`. Without such a checkpoint it
/// is a break.
pub fn verify_with_checkpoints_in<I>(
    chain: &ChainRef,
    entries: I,
    checkpoints: &[Checkpoint],
    keys: &CheckpointKeys,
    start: Start,
) -> Result<SignedVerifyReport, AuditError>
where
    I: IntoIterator<Item = Result<AuditEntry, AuditError>>,
{
    let wanted: HashMap<u64, ()> = checkpoints.iter().map(|c| (c.seq, ())).collect();
    let mut hashes: HashMap<u64, String> = HashMap::new();
    let mut last_seq = None;
    let mut ok_count = 0u64;
    let mut sealed_entries = 0u64;
    let mut ordered: Vec<&Checkpoint> = checkpoints.iter().collect();
    ordered.sort_by_key(|c| c.seq);
    let checked: Vec<Result<(), String>> =
        ordered.iter().map(|cp| keys.verify_in(chain, cp)).collect();
    // What a checkpoint with a good signature says of each seq.
    let signed: HashSet<(u64, &str)> = ordered
        .iter()
        .zip(&checked)
        .filter(|(_, r)| r.is_ok())
        .map(|(cp, _)| (cp.seq, cp.head_hash.as_str()))
        .collect();
    let mut newer: Option<NewerRecords> = None;
    // The records with unknown members since the last checkpoint that vouches for the walk.
    let mut waiting: Option<NewerRecords> = None;
    let mut walked = walk_signed(chain, entries, start.expected_first(chain), |e| {
        last_seq = Some(e.seq);
        ok_count += 1;
        sealed_entries += u64::from(e.is_sealed());
        if wanted.contains_key(&e.seq) {
            hashes.insert(e.seq, e.entry_hash.clone());
        }
        if let Some(names) = e.newer_members() {
            let w = waiting.get_or_insert_default();
            w.entries += 1;
            w.first_seq.get_or_insert(e.seq);
            w.note(names);
        }
        if signed.contains(&(e.seq, e.entry_hash.as_str())) {
            if let Some(w) = waiting.take() {
                let n = newer.get_or_insert_default();
                n.entries += w.entries;
                n.first_seq = n.first_seq.or(w.first_seq);
                n.note(&w.members);
            }
        }
    })?;
    let mut bad = Vec::new();
    let mut last_signed: Option<u64> = None;
    // The seqs that bound a stretch, in order: the start of the walk when it is a fixed point
    // (genesis, or a prune anchor the caller checked), then each verified checkpoint.
    let mut points: Vec<u64> = match &start {
        Start::Genesis => vec![0],
        Start::Anchored { seq, .. } => vec![*seq],
        Start::Window => Vec::new(),
    };
    for (cp, checked) in ordered.iter().zip(checked) {
        let mut fail = |reason: String| {
            bad.push(BadCheckpoint {
                seq: cp.seq,
                reason,
            })
        };
        if let Err(reason) = checked {
            fail(reason);
            continue;
        }
        let actual = match &start {
            Start::Genesis if cp.seq == 0 => Some(chain.genesis_hash()),
            Start::Anchored { seq, hash } if cp.seq == *seq => Some(hash.clone()),
            _ if cp.seq == 0 => None,
            _ => hashes.get(&cp.seq).cloned(),
        };
        match actual {
            Some(h) if h == cp.head_hash => {
                last_signed = Some(last_signed.map_or(cp.seq, |s| s.max(cp.seq)));
                points.push(cp.seq);
            }
            Some(_) => fail("head hash differs from the log at that seq".into()),
            // Past the break the entry cannot be trusted, and the chain failure is already
            // reported; only a clean chain that is shorter than the checkpoint is truncation.
            None if walked.ok && last_seq.is_none_or(|l| cp.seq > l) => {
                fail("log ends before this checkpoint (truncated)".into())
            }
            None => {}
        }
    }
    // No checkpoint vouches for these, so nothing says that they were written and not changed:
    // the first is the break, also when the walk ended at a later one. Only when the walk ended
    // before a checkpoint that may cover them is nothing said of them.
    let to_come = !walked.ok && signed.iter().any(|(seq, _)| Some(*seq) > last_seq);
    if let Some(w) = waiting.filter(|_| !to_come) {
        let n = newer.get_or_insert_default();
        n.unsigned_seq = w.first_seq;
        n.note(&w.members);
        walked.ok = false;
        walked.first_bad_seq = w.first_seq;
    }
    let unsigned_tail = match (last_seq, last_signed) {
        (Some(l), Some(s)) => l.saturating_sub(s),
        (Some(_), None) => ok_count,
        (None, _) => 0,
    };
    Ok(SignedVerifyReport {
        entries: walked.entries,
        ok: walked.ok && bad.is_empty() && newer.is_none(),
        first_bad_seq: walked.first_bad_seq,
        checkpoints: checkpoints.len() as u64,
        last_signed_seq: last_signed,
        unsigned_tail,
        bad_checkpoints: bad,
        pruned_through: match start {
            Start::Anchored { seq, .. } => Some(seq),
            _ => None,
        },
        anchors: 0,
        bad_anchors: Vec::new(),
        // A start with no verified checkpoint after it closes no stretch.
        widest_checkpoint_gap: widest_gap(points),
        sealed_entries,
        newer_records: newer,
    })
}

#[cfg(test)]
mod tests {
    //! The version 2 formats (ADR-0039 section 6; multi-tenancy plan PR 5, tests 4 and 5).

    use super::*;
    use attenuo_core::TenantId;
    use base64::engine::general_purpose::STANDARD;

    /// A tenant's chain trusts the keys with no ceiling only (plan PR 7): a key the platform
    /// keeps under a ceiling, a seq of the default chain, counts for no tenant checkpoint.
    #[test]
    fn a_tenant_trust_leaves_out_the_keys_under_a_ceiling() {
        let mut t = CheckpointTrust::default();
        t.keys.insert("kept".into(), vec![1; 32]);
        t.keys.insert("capped".into(), vec![2; 32]);
        t.ceilings.insert("capped".into(), 7);
        t.stored.insert("capped".into());
        t.exact = true;
        let tenant = t.clone().without_ceilings();
        assert_eq!(tenant.kids().collect::<Vec<_>>(), vec!["kept"]);
        assert!(tenant.ceilings.is_empty() && tenant.stored.is_empty() && !tenant.exact);
        assert!(!t.uncapped_keys().contains("capped"));
        assert!(t.uncapped_keys().contains("kept"));
    }

    fn issuer() -> attenuo_token::Issuer {
        attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
            issuer: "https://attenuo.test".into(),
            audience: "attenuo".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        })
    }

    fn keys_of(i: &attenuo_token::Issuer) -> CheckpointKeys {
        let pem = i.public_key_pem();
        let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        let der = STANDARD.decode(b64).unwrap();
        CheckpointKeys::from_jwks(&serde_json::json!({ "keys": [{
            "kty": "OKP", "crv": "Ed25519", "kid": i.key_id(),
            "x": URL_SAFE_NO_PAD.encode(&der[12..]),
        }]}))
        .unwrap()
    }

    fn chain(t: &str) -> ChainRef {
        ChainRef::of(&TenantId::parse(t).unwrap())
    }

    const HASH: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    fn now() -> OffsetDateTime {
        time::macros::datetime!(2026-12-05 10:00 UTC)
    }

    /// The bytes each version signs, pinned: version 1 as it always was, version 2 with its
    /// tag and the tenant in front.
    #[test]
    fn each_version_signs_its_own_payload() {
        let i = issuer();
        let v1 = Checkpoint::sign(&i.detached_signer(), 7, HASH, now()).unwrap();
        let v2 = Checkpoint::sign_in(&i.detached_signer(), &chain("acme"), 7, HASH, now()).unwrap();
        let kid = i.key_id();
        assert_eq!(v1.tenant, None);
        assert_eq!(v1.context(), "attenuo-checkpoint-v1");
        assert_eq!(
            String::from_utf8(v1.signing_payload()).unwrap(),
            format!(r#"[7,"{HASH}","2026-12-05T10:00:00Z","{kid}"]"#)
        );
        assert_eq!(v2.tenant.as_deref(), Some("acme"));
        assert_eq!(v2.context(), "attenuo-checkpoint-v2");
        assert_eq!(
            String::from_utf8(v2.signing_payload()).unwrap(),
            format!(
                r#"["attenuo-checkpoint-v2","acme",7,"{HASH}","2026-12-05T10:00:00Z","{kid}"]"#
            )
        );
        // A version 1 checkpoint keeps its JSON: no `tenant` member.
        let json = serde_json::to_value(&v1).unwrap();
        assert!(json.get("tenant").is_none(), "{json}");
        assert_eq!(serde_json::to_value(&v2).unwrap()["tenant"], "acme");
        let keys = keys_of(&i);
        assert_eq!(keys.verify(&v1), Ok(()));
        assert_eq!(keys.verify(&v2), Ok(()));
    }

    /// A source store's key vouches for version 1 payloads only (an imported section): a
    /// version 2 checkpoint or anchor it signed does not verify, though its signature is good.
    /// The mark goes with the keys from a trust to the keys it verifies under, and a key made
    /// the chain's own signer, or already trusted for every row, is trusted for every row; the
    /// store's own chain is given none of them.
    #[test]
    fn a_source_key_vouches_for_version_1_only() {
        let (own, source) = (issuer(), issuer());
        let s = source.detached_signer();
        let v1 = Checkpoint::sign(&s, 7, HASH, now()).unwrap();
        let v2 = Checkpoint::sign_in(&s, &chain("acme"), 7, HASH, now()).unwrap();
        let a1 = Anchor::sign(&s, 4, HASH, 9, HASH, None, None, now()).unwrap();
        let a2 = Anchor::sign_in(&s, &chain("acme"), 4, HASH, 9, HASH, None, None, now()).unwrap();
        let trust = CheckpointTrust::of_keys(&keys_of(&own)).with_source_keys(&keys_of(&source));
        let keys = trust.uncapped_keys();
        assert_eq!(keys.verify(&v1), Ok(()));
        assert_eq!(keys.verify_anchor(&a1), Ok(()));
        for r in [keys.verify(&v2), keys.verify_anchor(&a2)] {
            assert!(
                r.as_ref()
                    .is_err_and(|m| m.contains("for the imported section only")),
                "{r:?}"
            );
        }
        // The same key given as keys of the source, or as the source's keys of a trust.
        assert!(keys_of(&source).as_source().verify(&v2).is_err());
        assert!(CheckpointTrust::of_keys(&keys_of(&source).as_source())
            .uncapped_keys()
            .verify(&v2)
            .is_err());
        assert_eq!(keys_of(&source).verify(&v2), Ok(()));
        // The mark wins whichever is given first: a key the trust already holds for every row,
        // or one made the chain's signer afterwards, vouches for version 1 rows only.
        let src = || keys_of(&source);
        let both = keys_of(&own).keys.into_iter().chain(src().keys).collect();
        let all = CheckpointKeys {
            keys: both,
            source: BTreeSet::new(),
            imported_through: None,
        };
        let first = CheckpointTrust::of_keys(&all).with_source_keys(&src());
        let then = CheckpointTrust::of_keys(&keys_of(&own))
            .with_source_keys(&src())
            .with_key(source.key_id(), src().keys[&source.key_id()].clone());
        for t in [&first, &then] {
            assert_eq!(
                t.source_kids().collect::<Vec<_>>(),
                vec![source.key_id().as_str()]
            );
            assert!(t.uncapped_keys().verify(&v2).is_err());
            assert_eq!(t.uncapped_keys().verify(&v1), Ok(()));
            assert!(t.vouches_in_tenant_chain(&source.key_id(), None, 1));
            assert!(!t.vouches_in_tenant_chain(&source.key_id(), Some("acme"), 1));
            assert!(t.vouches_in_tenant_chain(&own.key_id(), Some("acme"), 1));
        }
        assert_eq!(first.kids().count(), 2);
        // A key the store keeps under a ceiling stays so for the store's own chain: the mark
        // is kept apart and takes nothing away. A tenant's chain drops the capped key and keeps
        // the source's key, for version 1 rows.
        let mut capped = CheckpointTrust::of_keys(&src());
        capped.ceilings.insert(source.key_id(), 3);
        capped.stored.insert(source.key_id());
        let marked = capped.clone().with_source_keys(&src());
        assert_eq!(marked.clone().without_source_keys(), capped);
        assert_eq!(marked.ceiling(&source.key_id()), Some(3));
        let tenant = marked.without_ceilings();
        assert!(tenant.is_source_only(&source.key_id()));
        assert_eq!(tenant.ceilings().count(), 0);
        assert_eq!(tenant.uncapped_keys().verify(&v1), Ok(()));
        assert!(tenant.uncapped_keys().verify(&v2).is_err());
        // The store's own chain is given none of the source's keys, and keeps its own.
        let store = trust.without_source_keys();
        assert_eq!(
            store.kids().collect::<Vec<_>>(),
            vec![own.key_id().as_str()]
        );
        assert_eq!(store.source_kids().count(), 0);
    }

    /// A key under a ceiling vouches for a version 2 row of the chain its ceilings are of, at
    /// or below the ceiling, and for nothing else: not past it, not for another chain, not
    /// for the imported section, and not when the ceilings are the default chain's. Made for
    /// a chain, a trust keeps its ceilings only when they are that chain's; a source's key is
    /// never under a ceiling and keeps its rule.
    #[test]
    fn a_capped_key_vouches_for_its_own_chain_up_to_its_ceiling_only() {
        let (own, old, source) = (issuer(), issuer(), issuer());
        let acme = attenuo_core::TenantId::parse("acme").unwrap();
        let other = attenuo_core::TenantId::parse("other").unwrap();
        let mut trust = CheckpointTrust::of_keys(&keys_of(&own));
        trust
            .keys
            .insert(old.key_id(), keys_of(&old).keys[&old.key_id()].clone());
        trust.ceilings.insert(old.key_id(), 5);
        trust.stored.insert(old.key_id());
        let trust = trust.with_source_keys(&keys_of(&source));
        let (o, s) = (old.key_id(), source.key_id());

        // Ceilings of the default chain (the store's trust): none of a chain's rows.
        assert_eq!(trust.ceilings_of(), None);
        for seq in [1, 5] {
            assert!(!trust.vouches_in_tenant_chain(&o, Some("acme"), seq));
            assert!(!trust.vouches_in_tenant_chain(&o, None, seq));
        }
        // Ceilings of acme's chain.
        let mut mine = trust.clone();
        mine.ceilings_of = Some(acme.clone());
        assert!(mine.vouches_in_tenant_chain(&o, Some("acme"), 1));
        assert!(mine.vouches_in_tenant_chain(&o, Some("acme"), 5));
        assert!(!mine.vouches_in_tenant_chain(&o, Some("acme"), 6));
        assert!(!mine.vouches_in_tenant_chain(&o, Some("other"), 1));
        assert!(!mine.vouches_in_tenant_chain(&o, None, 1));
        // The source's key keeps its rule whatever the ceilings.
        assert!(mine.vouches_in_tenant_chain(&s, None, 100));
        assert!(!mine.vouches_in_tenant_chain(&s, Some("acme"), 1));
        assert!(mine.vouches_in_tenant_chain(&own.key_id(), Some("acme"), u64::MAX));

        // Made for acme: its own ceilings are kept; made for another chain, or from the
        // default chain's, the capped key is left out.
        let kept = mine.clone().for_chain(&acme);
        assert_eq!(kept.ceiling(&o), Some(5));
        assert_eq!(kept.ceilings_of(), Some(&acme));
        assert!(kept.vouches_in_tenant_chain(&o, Some("acme"), 5));
        // SQLite and memory, which store no ceilings, drop the key whatever chain its
        // ceilings are of.
        for dropped in [
            mine.clone().without_ceilings(),
            mine.for_chain(&other),
            trust.for_chain(&acme),
        ] {
            assert!(!dropped.kids().any(|k| k == o), "{dropped:?}");
            assert_eq!(dropped.ceilings().count(), 0);
            assert!(dropped.is_source_only(&s));
        }
    }

    /// Plan test 4: a version 1 checkpoint for a tenant's chain, and a version 2 one for the
    /// default chain, are refused, however good their signatures are.
    #[test]
    fn a_checkpoint_in_the_wrong_version_is_refused() {
        let i = issuer();
        let keys = keys_of(&i);
        let v1 = Checkpoint::sign(&i.detached_signer(), 7, HASH, now()).unwrap();
        let v2 = Checkpoint::sign_in(&i.detached_signer(), &chain("acme"), 7, HASH, now()).unwrap();
        assert_eq!(keys.verify_in(&ChainRef::default_chain(), &v1), Ok(()));
        assert_eq!(keys.verify_in(&chain("acme"), &v2), Ok(()));
        let e = keys.verify_in(&chain("acme"), &v1).unwrap_err();
        assert!(e.contains("version 1"), "{e}");
        let e = keys.verify_in(&ChainRef::default_chain(), &v2).unwrap_err();
        assert!(e.contains("version 2"), "{e}");
        // Relabelled by hand: the signature of the other version does not verify.
        let mut up = v1.clone();
        up.tenant = Some("acme".into());
        assert!(keys.verify_in(&chain("acme"), &up).is_err());
        let mut down = v2.clone();
        down.tenant = None;
        assert!(keys.verify_in(&ChainRef::default_chain(), &down).is_err());
    }

    /// Plan test 5: a checkpoint of tenant A does not verify for tenant B, even at the same
    /// seq and head hash: the tenant is in what is signed.
    #[test]
    fn one_tenants_checkpoint_does_not_verify_for_another() {
        let i = issuer();
        let keys = keys_of(&i);
        let a =
            Checkpoint::sign_in(&i.detached_signer(), &chain("tenant-a"), 7, HASH, now()).unwrap();
        let b =
            Checkpoint::sign_in(&i.detached_signer(), &chain("tenant-b"), 7, HASH, now()).unwrap();
        assert_ne!(a.signature, b.signature);
        let e = keys.verify_in(&chain("tenant-b"), &a).unwrap_err();
        assert!(e.contains("tenant-a"), "{e}");
        // Its tenant rewritten to B: the signature, made over A's name, does not verify.
        let mut relabelled = a.clone();
        relabelled.tenant = Some("tenant-b".into());
        assert_eq!(
            keys.verify_in(&chain("tenant-b"), &relabelled),
            Err("signature does not verify".into())
        );
        // And A's signature in B's checkpoint does not either.
        let mut swapped = b.clone();
        swapped.signature = a.signature.clone();
        assert!(keys.verify_in(&chain("tenant-b"), &swapped).is_err());
    }

    /// The same rules for anchors: each version signs its own payload under its own context,
    /// and an anchor of one chain does not stand for another.
    #[test]
    fn anchors_carry_their_version_too() {
        let i = issuer();
        let keys = keys_of(&i);
        let v1 = Anchor::sign(&i.detached_signer(), 4, HASH, 9, HASH, None, None, now()).unwrap();
        let mut v2 = v1.clone();
        v2.tenant = Some("acme".into());
        v2.signature = i
            .detached_signer()
            .sign(v2.context(), &v2.signing_payload())
            .unwrap();
        assert_eq!(v2.context(), "attenuo-audit-anchor-v2");
        assert!(String::from_utf8(v2.signing_payload())
            .unwrap()
            .starts_with(r#"["attenuo-audit-anchor-v2","acme",4,"#));
        assert_eq!(
            keys.verify_anchor_in(&ChainRef::default_chain(), &v1),
            Ok(())
        );
        assert_eq!(keys.verify_anchor_in(&chain("acme"), &v2), Ok(()));
        assert!(keys.verify_anchor_in(&chain("acme"), &v1).is_err());
        assert!(keys
            .verify_anchor_in(&ChainRef::default_chain(), &v2)
            .is_err());
        assert!(keys.verify_anchor_in(&chain("beta"), &v2).is_err());
        let mut relabelled = v2.clone();
        relabelled.tenant = Some("beta".into());
        assert!(keys.verify_anchor_in(&chain("beta"), &relabelled).is_err());
    }

    /// A verify of a tenant's chain refuses a version 1 checkpoint and checks the genesis
    /// checkpoint of an empty chain against the chain's own genesis.
    #[test]
    fn a_signed_verify_holds_each_checkpoint_to_the_chain() {
        let i = issuer();
        let keys = keys_of(&i);
        let acme = chain("acme");
        let genesis = acme.genesis_hash();
        let empty = std::iter::empty::<Result<AuditEntry, AuditError>>;
        let v2 = Checkpoint::sign_in(&i.detached_signer(), &acme, 0, &genesis, now()).unwrap();
        let r = verify_with_checkpoints_in(
            &acme,
            empty(),
            std::slice::from_ref(&v2),
            &keys,
            Start::Genesis,
        )
        .unwrap();
        assert!(r.ok, "{r:?}");
        assert_eq!(r.last_signed_seq, Some(0));
        let v1 = Checkpoint::sign(&i.detached_signer(), 0, &genesis, now()).unwrap();
        let r = verify_with_checkpoints_in(&acme, empty(), &[v1], &keys, Start::Genesis).unwrap();
        assert!(!r.ok);
        assert!(r.bad_checkpoints[0].reason.contains("version 1"), "{r:?}");
        // The default chain refuses the version 2 one.
        let r = verify_with_checkpoints(empty(), &[v2], &keys, Start::Genesis).unwrap();
        assert!(!r.ok);
        // Another tenant's genesis is not this chain's.
        let other = Checkpoint::sign_in(&i.detached_signer(), &acme, 0, &genesis_of("beta"), now())
            .unwrap();
        let r =
            verify_with_checkpoints_in(&acme, empty(), &[other], &keys, Start::Genesis).unwrap();
        assert!(!r.ok);
    }

    fn genesis_of(t: &str) -> String {
        crate::chain::genesis_v2(t)
    }
}

#[cfg(test)]
mod gap_tests {
    //! The widest stretch between verified checkpoints ([`CheckpointGap`]), computed in the
    //! one walk every store's signed verify goes through.

    use super::*;
    use crate::chain::test_record;
    use base64::engine::general_purpose::STANDARD;

    fn issuer() -> attenuo_token::Issuer {
        attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
            issuer: "https://attenuo.test".into(),
            audience: "attenuo".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        })
    }

    fn keys_of(i: &attenuo_token::Issuer) -> CheckpointKeys {
        let pem = i.public_key_pem();
        let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        let der = STANDARD.decode(b64).unwrap();
        CheckpointKeys::from_jwks(&serde_json::json!({ "keys": [{
            "kty": "OKP", "crv": "Ed25519", "kid": i.key_id(),
            "x": URL_SAFE_NO_PAD.encode(&der[12..]),
        }]}))
        .unwrap()
    }

    /// A log of the default chain, seq 1 to `n`.
    fn log(n: u64) -> Vec<AuditEntry> {
        let mut out: Vec<AuditEntry> = Vec::new();
        for i in 0..n {
            let e = AuditEntry::next(out.last(), test_record(i64::try_from(i).unwrap()));
            out.push(e);
        }
        out
    }

    /// Checkpoints at `seqs` of `log`, signed by `i`.
    fn signed(i: &attenuo_token::Issuer, log: &[AuditEntry], seqs: &[u64]) -> Vec<Checkpoint> {
        let at = time::macros::datetime!(2026-12-05 10:00 UTC);
        seqs.iter()
            .map(|&s| {
                let hash = &log[usize::try_from(s).unwrap() - 1].entry_hash;
                Checkpoint::sign(&i.detached_signer(), s, hash, at).unwrap()
            })
            .collect()
    }

    /// The signed verify of a whole log of `n` entries with checkpoints at `seqs`.
    fn whole(n: u64, seqs: &[u64]) -> SignedVerifyReport {
        let i = issuer();
        let log = log(n);
        let cps = signed(&i, &log, seqs);
        verify_with_checkpoints(log.into_iter().map(Ok), &cps, &keys_of(&i), Start::Genesis)
            .unwrap()
    }

    fn gap(after_seq: u64, through_seq: u64) -> Option<CheckpointGap> {
        Some(CheckpointGap {
            after_seq,
            through_seq,
            entries: through_seq - after_seq,
        })
    }

    #[test]
    fn even_spacing_reports_the_first_stretch_of_the_interval() {
        let r = whole(12, &[4, 8, 12]);
        assert!(r.ok, "{r:?}");
        assert_eq!(r.widest_checkpoint_gap, gap(0, 4));
        let g = r.widest_checkpoint_gap.unwrap();
        assert!(!g.wider_than(4));
        assert!(g.wider_than(3));
    }

    #[test]
    fn one_wide_stretch_is_found_where_it_is() {
        let r = whole(20, &[4, 8, 16, 20]);
        assert!(r.ok, "{r:?}");
        assert_eq!(r.widest_checkpoint_gap, gap(8, 16));
        assert!(r.widest_checkpoint_gap.unwrap().wider_than(4));
    }

    #[test]
    fn a_wide_stretch_at_the_start_counts_from_genesis() {
        let r = whole(12, &[10, 12]);
        assert_eq!(r.widest_checkpoint_gap, gap(0, 10));
        // A single checkpoint: the stretch from genesis to it.
        let r = whole(6, &[6]);
        assert_eq!(r.widest_checkpoint_gap, gap(0, 6));
        // A checkpoint of the empty log at seq 0 is a point too.
        let i = issuer();
        let genesis = ChainRef::default_chain().genesis_hash();
        let cp0 = Checkpoint::sign(
            &i.detached_signer(),
            0,
            &genesis,
            time::macros::datetime!(2026-12-05 10:00 UTC),
        )
        .unwrap();
        let r = verify_with_checkpoints(
            std::iter::empty::<Result<AuditEntry, AuditError>>(),
            &[cp0],
            &keys_of(&i),
            Start::Genesis,
        )
        .unwrap();
        assert!(r.ok, "{r:?}");
        assert_eq!(r.widest_checkpoint_gap, gap(0, 0));
    }

    #[test]
    fn no_checkpoint_means_no_stretch_and_the_unsigned_tail_is_not_one() {
        assert_eq!(whole(5, &[]).widest_checkpoint_gap, None);
        assert_eq!(whole(0, &[]).widest_checkpoint_gap, None);
        // 12 entries after seq 8 are the unsigned tail, not a stretch between checkpoints.
        let r = whole(20, &[4, 8]);
        assert_eq!(r.unsigned_tail, 12);
        assert_eq!(r.widest_checkpoint_gap, gap(0, 4));
    }

    #[test]
    fn after_a_prune_the_stretch_starts_at_the_anchor() {
        let i = issuer();
        let all = log(20);
        let b = 8u64;
        let retained: Vec<AuditEntry> = all[usize::try_from(b).unwrap()..].to_vec();
        let start = || Start::Anchored {
            seq: b,
            hash: all[usize::try_from(b).unwrap() - 1].entry_hash.clone(),
        };
        let run = |seqs: &[u64]| {
            let cps = signed(&i, &all, seqs);
            verify_with_checkpoints(
                retained.clone().into_iter().map(Ok),
                &cps,
                &keys_of(&i),
                start(),
            )
            .unwrap()
        };
        // The store keeps the checkpoint at the prune boundary: the stretch from it.
        let r = run(&[8, 12, 20]);
        assert!(r.ok, "{r:?}");
        assert_eq!(r.widest_checkpoint_gap, gap(12, 20));
        // An export right after a prune holds no checkpoint at the boundary: its anchor
        // stands for it, and nothing before it is counted.
        let r = run(&[14, 16]);
        assert!(r.ok, "{r:?}");
        assert_eq!(r.widest_checkpoint_gap, gap(8, 14));
    }

    #[test]
    fn a_window_does_not_count_its_start() {
        let i = issuer();
        let all = log(12);
        let window: Vec<AuditEntry> = all[4..].to_vec();
        let run = |seqs: &[u64]| {
            let cps = signed(&i, &all, seqs);
            verify_with_checkpoints(
                window.clone().into_iter().map(Ok),
                &cps,
                &keys_of(&i),
                Start::Window,
            )
            .unwrap()
        };
        let r = run(&[10, 12]);
        assert!(r.ok, "{r:?}");
        assert_eq!(r.widest_checkpoint_gap, gap(10, 12));
        assert_eq!(run(&[10]).widest_checkpoint_gap, None);
    }

    #[test]
    fn a_bad_checkpoint_bounds_no_stretch() {
        let i = issuer();
        let log = log(12);
        let mut cps = signed(&i, &log, &[4, 8, 12]);
        cps[1].signature = cps[0].signature.clone();
        let r =
            verify_with_checkpoints(log.into_iter().map(Ok), &cps, &keys_of(&i), Start::Genesis)
                .unwrap();
        assert!(!r.ok);
        assert_eq!(r.widest_checkpoint_gap, gap(4, 12));
    }

    #[test]
    fn wider_than_is_strict_and_never_for_count_checkpoints_off() {
        let g = gap(10, 20).unwrap();
        assert!(!g.wider_than(10), "exactly the interval is normal");
        assert!(g.wider_than(9));
        assert!(!g.wider_than(11));
        assert!(!g.wider_than(0), "a zero interval never warns");
        assert!(!gap(0, 0).unwrap().wider_than(0));
    }

    #[test]
    fn the_first_of_equal_stretches_wins_and_points_may_repeat() {
        assert_eq!(widest_gap([0, 5, 10, 15]), gap(0, 5));
        assert_eq!(widest_gap([3, 3, 7, 7]), gap(3, 7));
        assert_eq!(widest_gap([9]), None);
        assert_eq!(widest_gap([]), None);
    }

    #[test]
    fn a_report_without_the_field_still_reads() {
        // A report from before the field: the same report with the member taken out.
        let mut old = serde_json::to_value(whole(8, &[4, 8])).unwrap();
        old.as_object_mut()
            .unwrap()
            .remove("widest_checkpoint_gap")
            .unwrap();
        let r: SignedVerifyReport = serde_json::from_value(old).unwrap();
        assert!(r.ok);
        assert_eq!(r.widest_checkpoint_gap, None);
        let v = serde_json::to_value(whole(8, &[4, 8])).unwrap();
        assert_eq!(
            v["widest_checkpoint_gap"],
            serde_json::json!({"after_seq": 0, "through_seq": 4, "entries": 4})
        );
    }
}

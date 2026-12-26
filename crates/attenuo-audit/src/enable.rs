//! Turning tenancy on for a store (ADR-0039 section 7): the marker the offline command writes,
//! the store's state read back from the marker and the chains, and the two records the first
//! leader appends to finish the step.
//!
//! **States.** A store is *not enabled* (no marker, no tenant chain), *pending* (the marker is
//! there and one of the two records is not done) or *enabled* (the marker and both records,
//! `E` kept or pruned).
//! The command writes the marker and raises `min_reader_version` to 2 in one transaction
//! ([`AuditTenancy::enable_mark`]); it never writes a record. The server writes the records
//! ([`complete_enable`]): `P1`, the platform chain's first record, which names the default
//! chain's head, then `E`, a record of the default chain that names `P1`'s entry hash.
//!
//! **Done is read from the chains**, never from a flag the server sets, so a crash between any
//! two steps is read back the same way ([`judge`]):
//!
//! - `P1` is done when the platform chain holds a row or an anchor. The server writes nothing
//!   on the platform chain before `P1`, and a first record that is not the marker's `P1` is
//!   refused (see the checks below).
//! - `E` is done when the default chain holds the record the marker names, or when it was
//!   pruned: the default chain's newest anchor is past the head `P1` names and the rows after
//!   that head are gone. Neither alone proves a prune on Postgres: the runtime role may insert
//!   an anchor row, and may move the head past a seq no row holds, which leaves a gap with no
//!   prune. So the anchor counts only when a prune left it: one the prune role marked done, or
//!   one whose signature the store's trust verifies (a prune still deleting). A SQLite file
//!   has no roles: whoever can write it can write anything. `P1` names no head older than the
//!   one the store held when it was marked (the marker's `default_head`), so a prune made
//!   before the mark never passes for one that took `E`. The platform chain is never pruned,
//!   so its anchor says nothing of `E`.
//!
//! **Checks.** Every read of the state also checks the marker against the chains, and refuses
//! with [`AuditError::Tenancy`]: a tenant chain without a marker
//! ([`TENANT_ROWS_WITHOUT_TENANCY`]), a marker that does not parse or whose digest is not the
//! one the records carry ([`TENANCY_MARKER_MISMATCH`]), and records that are not where the
//! marker says, are not in the form the server writes them (the marker's subject among it),
//! do not name each other, or, for `P1`, name a default head the default chain does not hold
//! ([`TENANCY_RECORDS_MISMATCH`]).
//!
//! Each record must be, member for member, the one the server writes for the marker
//! ([`enable_record`]) with its own `tenancy` member; only its time is free.
//!
//! **Rows between the two records.** The default chain may gain rows after `P1` and before
//! `E`: a pending record drained by the drain timer or by `E`'s own append, or rows of a run
//! stopped between the two. So `E` comes after the head `P1` names, not right after it, and a
//! `P1` found with `E` not written may name a head older than the head now.
//!
//! **What the checks cannot tell.** Records are not signed one by one; a checkpoint signs a
//! chain's head. Before a checkpoint covers them, a `P1`, or a `P1` and an `E`, that someone
//! who may append to both chains wrote first (on Postgres, the runtime role) is taken if they
//! pass every check above and `P1`'s key id is one the server holds for the platform chain.
//! Such records are in the server's own form, but may name an earlier head of the default
//! chain than the server would have, and carry any time.

use attenuo_core::{
    Decision, DecisionRecord, RecordKind, TenancyInfo, TenancyStep, TenantId, ToolCall,
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::audit_store::AuditStore;
use crate::error::AuditError;
use crate::log::AuditEntry;
use crate::pending::ChainOptions;

/// The `audit_meta` key of the marker.
pub const TENANCY_MARKER_KEY: &str = "tenancy";

/// The version of the marker this build writes and reads.
pub const TENANCY_MARKER_VERSION: u32 = 1;

/// The tool both records name.
pub const ENABLE_TOOL: &str = "tenancy.enable";

/// The server both records name.
pub const ENABLE_SERVER: &str = "attenuo";

/// The reason both records carry.
pub const ENABLE_REASON: &str = "admin_action";

/// The subject of both records is this prefix and the operator the command was given.
pub const ENABLE_SUBJECT_PREFIX: &str = "urn:attenuo:cli:";

/// Refusal: a tenant chain (a `chain_meta` row, or a row or an anchor of the platform chain)
/// on a store without a marker. Deleting the marker never reads as "not enabled".
pub const TENANT_ROWS_WITHOUT_TENANCY: &str = "tenant_rows_without_tenancy";

/// Refusal: the marker does not parse, or its digest is not the one its records carry.
pub const TENANCY_MARKER_MISMATCH: &str = "tenancy_marker_mismatch";

/// Refusal: the records are not where the marker says, or do not name each other.
pub const TENANCY_RECORDS_MISMATCH: &str = "tenancy_records_mismatch";

/// Refusal: an append of [`complete_enable`] whose outcome is not known. The next run looks
/// the records up by their ids again.
pub const TENANCY_ENABLE_UNKNOWN: &str = "tenancy_enable_unknown";

/// Refusal: the key that signs the platform chain is not the one the platform chain's first
/// record names, or is not the platform chain's signer.
pub const PLATFORM_KEY_MISMATCH: &str = "platform_key_mismatch";

/// The marker `attenuo store enable-tenancy` writes into `audit_meta` ([`TENANCY_MARKER_KEY`]).
/// The two record ids are minted with it, so the server's step can find its own records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenancyMarker {
    /// [`TENANCY_MARKER_VERSION`].
    pub version: u32,
    /// The id of the platform chain's first record.
    pub platform_record_id: Uuid,
    /// The id of the default chain's record.
    pub default_record_id: Uuid,
    /// Who ran the command ([`check_operator`]).
    pub operator: String,
    /// When the command ran.
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    /// The store's `min_reader_version` before the command raised it, read in the command's
    /// write transaction. [`TenancyMarker::new`] sets the first format, which a store never
    /// enabled has; the store's write sets what the store held.
    pub reader_before: u32,
    /// The seq of the default chain's head when the command marked the store, read in the
    /// same transaction (0 for an empty chain). The platform chain's first record is written
    /// after the mark, so the head it names is never older than this. [`TenancyMarker::new`]
    /// sets 0; the store's write sets what the store held.
    pub default_head: u64,
    /// The newest record of the cluster's digests in force when the command marked the store
    /// (Postgres only; `None` on SQLite, and on a store that has none), read in the same
    /// transaction. It is the last such record made before the store was enabled, so the only
    /// one an `[issuer]` signature may vouch for on an enabled store (D16 of the tenancy
    /// design): every later one is signed with the platform key. The enable records hold the
    /// marker's digest, so the pair is bound to them. [`TenancyMarker::new`] sets `None`; the
    /// store's write sets what the store held.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_enable_in_force: Option<InForceMark>,
}

/// The place of one record of the cluster's digests in force: its epoch and its seq.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InForceMark {
    /// The leader epoch it was recorded at.
    pub epoch: u64,
    /// Its order among the records of that epoch.
    pub seq: u64,
}

impl TenancyMarker {
    /// A new marker for `operator` at `at`, with two new record ids.
    ///
    /// # Errors
    ///
    /// [`AuditError::Tenancy`] (`operator_invalid`) for an operator name [`check_operator`]
    /// refuses.
    pub fn new(operator: &str, at: OffsetDateTime) -> Result<Self, AuditError> {
        check_operator(operator)?;
        Ok(Self {
            version: TENANCY_MARKER_VERSION,
            platform_record_id: Uuid::new_v4(),
            default_record_id: Uuid::new_v4(),
            operator: operator.to_owned(),
            at,
            reader_before: attenuo_core::RECORD_FORMAT_FIRST,
            default_head: 0,
            pre_enable_in_force: None,
        })
    }

    /// The marker as stored: its canonical JSON (RFC 8785).
    pub fn to_text(&self) -> String {
        attenuo_core::jcs::to_string(self).expect("a marker has a canonical JSON form")
    }

    /// `text` read back as a marker: canonical JSON of this version, with an operator
    /// [`check_operator`] accepts. Anything else is refused, so a marker someone wrote by hand
    /// never reads as one the command wrote.
    ///
    /// # Errors
    ///
    /// [`AuditError::Tenancy`] ([`TENANCY_MARKER_MISMATCH`]).
    pub fn parse(text: &str) -> Result<Self, AuditError> {
        let bad = |why: &str| tenancy(TENANCY_MARKER_MISMATCH, format!("the marker {why}"));
        let marker: Self = serde_json::from_str(text).map_err(|_| bad("is not readable"))?;
        if marker.version != TENANCY_MARKER_VERSION {
            return Err(bad("is of another version"));
        }
        if check_operator(&marker.operator).is_err() {
            return Err(bad("names an operator that is not allowed"));
        }
        if marker.to_text() != text {
            return Err(bad("is not in the form the command writes"));
        }
        Ok(marker)
    }

    /// The subject both records name.
    pub fn subject(&self) -> String {
        format!("{ENABLE_SUBJECT_PREFIX}{}", self.operator)
    }
}

/// SHA-256 (hex) of a marker's stored text: the `marker` member of both records.
pub fn marker_digest(text: &str) -> String {
    attenuo_core::digest::sha256_bytes(text.as_bytes())
}

/// Refuse an operator name that is not 1 to 64 characters of `a-z`, `0-9`, `.`, `_` and `-`.
///
/// # Errors
///
/// [`AuditError::Tenancy`] (`operator_invalid`).
pub fn check_operator(operator: &str) -> Result<(), AuditError> {
    let ok = (1..=64).contains(&operator.len())
        && operator
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b));
    if ok {
        Ok(())
    } else {
        Err(tenancy(
            "operator_invalid",
            "an operator name is 1 to 64 characters of a-z, 0-9, '.', '_' and '-'".into(),
        ))
    }
}

/// What a store holds of tenancy, read in one snapshot ([`AuditTenancy::tenancy_facts`]).
/// [`judge`] turns it into a [`TenancyState`].
///
/// Without a marker `platform_first` and `default_anchor` are not read, and are `None`: a
/// server without tenancy reads the facts at every start, and a store never enabled must not
/// fail it for an anchor or a row that only a marked store is judged by. The other reads take
/// no more than the tables every store has.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TenancyFacts {
    /// The marker's stored text, `None` without one.
    pub marker: Option<String>,
    /// `chain_meta` holds a row: some tenant chain, the platform chain included, was written.
    pub tenant_chains: bool,
    /// The platform chain holds a row.
    pub platform_rows: bool,
    /// The `through_seq` of the platform chain's newest anchor.
    pub platform_anchor: Option<u64>,
    /// The platform chain's row at seq 1, while it is kept. Not read without a marker.
    pub platform_first: Option<AuditEntry>,
    /// The platform chain's record with the marker's `platform_record_id`.
    pub platform_record: Option<AuditEntry>,
    /// The default chain's record with the marker's `default_record_id`.
    pub default_record: Option<AuditEntry>,
    /// The `through_seq` of the default chain's newest anchor that a prune left (on Postgres,
    /// marked done by the prune role or signed under the store's trust; a planted row is
    /// passed over). Not read without a marker.
    pub default_anchor: Option<u64>,
    /// The `entry_hash` of the default chain's row at the head seq the platform record names,
    /// while that row is kept. `None` without a platform record, for a head seq of 0, or when
    /// the row is not there.
    pub default_at_head: Option<String>,
    /// The default chain no longer keeps the row one past the head seq the platform record
    /// names, and keeps a later one: rows after that head were deleted, which only a prune
    /// does. `false` without a platform record.
    pub default_pruned_after_head: bool,
    /// The import markers (`tenant_import:<tenant>`), key and value as stored, in key order
    /// ([`crate::tenant_import`]).
    pub import_markers: Vec<(String, String)>,
    /// The chains of the imported form (`chain_meta` version 1): each tenant's name as stored
    /// and the first seq of its own section, in name order.
    pub imported_chains: Vec<(String, u64)>,
}

/// The rows of one import ([`AuditTenancy::import_rows`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportRows {
    /// The oldest row kept of the tenant's own section, `None` while it is empty.
    pub first_own: Option<AuditEntry>,
    /// The platform chain's row with the twin's record id.
    pub twin: Option<AuditEntry>,
    /// The boundary (`through_seq`) of the chain's newest prune anchor that verifies under the
    /// trust the read was given. Read only when the oldest own row kept is not the section's
    /// first; `None` then says that no anchor verifies, or that no trust was given.
    pub pruned_through: Option<u64>,
    /// The chain's newest stored prune anchor, in either state, when it does not verify under
    /// the trust the read was given. `None` when it verifies, when the chain has no anchor, or
    /// when no trust was given.
    pub unverified_anchor: Option<UnverifiedAnchor>,
}

/// A stored prune anchor that does not verify ([`ImportRows::unverified_anchor`]). Both values
/// are as stored: nothing vouches for them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnverifiedAnchor {
    /// Its boundary (`through_seq`).
    pub through_seq: u64,
    /// The `kid` of the key it names as the one that signed it.
    pub kid: String,
}

/// Where a store is on the way to tenancy ([`AuditTenancy::tenancy_state`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TenancyState {
    /// No marker and no tenant chain.
    NotEnabled,
    /// The marker, and one of the two records is not done.
    Pending(TenancyProgress),
    /// The marker and both records, `E` kept or pruned.
    Enabled(TenancyProgress),
}

impl TenancyState {
    /// `0` not enabled, `1` pending, `2` enabled.
    pub fn as_number(&self) -> u8 {
        match self {
            Self::NotEnabled => 0,
            Self::Pending(_) => 1,
            Self::Enabled(_) => 2,
        }
    }

    /// `not_enabled`, `pending` or `enabled`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NotEnabled => "not_enabled",
            Self::Pending(_) => "pending",
            Self::Enabled(_) => "enabled",
        }
    }

    /// The progress of a pending or enabled store.
    pub fn progress(&self) -> Option<&TenancyProgress> {
        match self {
            Self::NotEnabled => None,
            Self::Pending(p) | Self::Enabled(p) => Some(p),
        }
    }
}

/// What a pending or enabled store holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenancyProgress {
    /// The marker.
    pub marker: TenancyMarker,
    /// [`marker_digest`] of its stored text.
    pub marker_digest: String,
    /// The platform chain's first record, while it is kept.
    pub platform_record: Option<AuditEntry>,
    /// The platform chain's first record is done.
    pub platform_done: bool,
    /// The default chain's record is done.
    pub default_done: bool,
}

impl TenancyProgress {
    /// The key id the platform chain's first record names, while that record is kept.
    pub fn platform_kid(&self) -> Option<&str> {
        self.platform_record
            .as_ref()
            .and_then(|e| e.record.tenancy.as_ref())
            .map(|t| t.platform_kid.as_str())
    }
}

/// The refusal `code` with `detail`.
fn tenancy(code: &'static str, detail: String) -> AuditError {
    AuditError::Tenancy { code, detail }
}

fn mismatch(detail: &str) -> AuditError {
    tenancy(TENANCY_RECORDS_MISMATCH, detail.to_owned())
}

/// The state `facts` describe, after the checks of the marker against the chains.
///
/// # Errors
///
/// [`AuditError::Tenancy`] with [`TENANT_ROWS_WITHOUT_TENANCY`], [`TENANCY_MARKER_MISMATCH`]
/// or [`TENANCY_RECORDS_MISMATCH`].
pub fn judge(facts: &TenancyFacts) -> Result<TenancyState, AuditError> {
    let platform_done = facts.platform_rows || facts.platform_anchor.is_some();
    let Some(text) = facts.marker.as_deref() else {
        if facts.tenant_chains || platform_done {
            return Err(tenancy(
                TENANT_ROWS_WITHOUT_TENANCY,
                "the store holds tenant chains but no tenancy marker".into(),
            ));
        }
        return Ok(TenancyState::NotEnabled);
    };
    let marker = TenancyMarker::parse(text)?;
    let digest = marker_digest(text);
    let genesis = crate::chain::genesis_v2(attenuo_core::tenant::PLATFORM);
    // The platform chain's first record: at seq 1, nothing else there.
    if let Some(first) = &facts.platform_first {
        if first.record.id != marker.platform_record_id {
            return Err(mismatch(
                "the platform chain's first record is not the one the marker names",
            ));
        }
    }
    let p1 = facts.platform_record.as_ref();
    if let Some(p1) = p1 {
        if p1.seq != 1 {
            return Err(mismatch(
                "the platform record the marker names is not the platform chain's first",
            ));
        }
        let info = enable_info(
            &p1.record,
            &marker,
            TenancyStep::PlatformStart,
            marker.platform_record_id,
            Some(attenuo_core::tenant::PLATFORM),
        )?;
        check_digest(info, &digest)?;
        let (Some(head_seq), Some(head_hash)) = (info.default_head_seq, &info.default_head_hash)
        else {
            return Err(mismatch("the platform chain's first record is malformed"));
        };
        if info.platform_genesis != genesis || info.platform_first_hash.is_some() {
            return Err(mismatch("the platform chain's first record is malformed"));
        }
        // The head it names is the default chain's: the row at that seq, kept, has that
        // hash; a pruned row is past checking (a checkpoint covered it before the prune).
        let holds = if head_seq == 0 {
            head_hash == crate::log::GENESIS_HASH
        } else {
            match &facts.default_at_head {
                Some(at_head) => at_head == head_hash,
                None => facts.default_anchor.is_some_and(|a| a >= head_seq),
            }
        };
        if !holds {
            return Err(mismatch(
                "the platform chain's first record names a default head the default chain \
                 does not hold",
            ));
        }
        // It was written after the mark, so it names no head older than the store held then.
        if head_seq < marker.default_head {
            return Err(mismatch(
                "the platform chain's first record names a default head older than the one \
                 the store held when it was marked",
            ));
        }
    } else if facts.platform_rows && facts.platform_anchor.is_none() {
        // Rows from seq 1, none pruned, and the first is not the marker's record.
        return Err(mismatch(
            "the platform chain holds rows but not the record the marker names",
        ));
    }
    // The default chain's record.
    if let Some(e) = &facts.default_record {
        let info = enable_info(
            &e.record,
            &marker,
            TenancyStep::DefaultMark,
            marker.default_record_id,
            None,
        )?;
        check_digest(info, &digest)?;
        if info.platform_genesis != genesis
            || info.platform_first_hash.is_none()
            || info.default_head_seq.is_some()
            || info.default_head_hash.is_some()
        {
            return Err(mismatch("the default chain's tenancy record is malformed"));
        }
        if !platform_done {
            return Err(mismatch(
                "the default chain's tenancy record is there without the platform chain's",
            ));
        }
        if let Some(p1) = p1 {
            let p1_info = enable_info(
                &p1.record,
                &marker,
                TenancyStep::PlatformStart,
                marker.platform_record_id,
                Some(attenuo_core::tenant::PLATFORM),
            )?;
            let names_it = info.platform_first_hash.as_deref() == Some(p1.entry_hash.as_str());
            let after = p1_info.default_head_seq.is_some_and(|s| s < e.seq);
            if !names_it || !after || info.platform_kid != p1_info.platform_kid {
                return Err(mismatch("the two tenancy records do not name each other"));
            }
        }
    }
    // `E` pruned: an anchor past the head `P1` names, and rows after that head gone. The
    // store gives only an anchor a prune left (on Postgres: marked done, or signed), since the
    // runtime role may insert an anchor row and may leave a gap with no prune.
    let past_head = p1
        .and_then(|p| p.record.tenancy.as_ref())
        .and_then(|t| t.default_head_seq)
        .zip(facts.default_anchor)
        .is_some_and(|(head, anchor)| anchor > head)
        && facts.default_pruned_after_head;
    let default_done = facts.default_record.is_some() || past_head;
    let progress = TenancyProgress {
        marker,
        marker_digest: digest,
        platform_record: p1.cloned(),
        platform_done,
        default_done,
    };
    Ok(if platform_done && default_done {
        TenancyState::Enabled(progress)
    } else {
        TenancyState::Pending(progress)
    })
}

/// The `tenancy` member of an enable record of `step`: the record must be the one
/// [`enable_record`] gives for `marker`, the id `id` and its own `tenancy` member, stamped for
/// `tenant`'s chain (`None` for the default chain), member for member. Only its time is not
/// checked: nothing the store holds bounds it.
fn enable_info<'r>(
    record: &'r DecisionRecord,
    marker: &TenancyMarker,
    step: TenancyStep,
    id: Uuid,
    tenant: Option<&str>,
) -> Result<&'r TenancyInfo, AuditError> {
    let refused = || mismatch("a record the marker names is not the tenancy record it should be");
    let info = record
        .tenancy
        .as_ref()
        .filter(|i| i.step == step)
        .ok_or_else(refused)?;
    let mut rebuilt = enable_record(marker, id, info.clone(), record.at);
    rebuilt.tenant = tenant.map(str::to_owned);
    if rebuilt != *record {
        return Err(refused());
    }
    Ok(info)
}

fn check_digest(info: &TenancyInfo, digest: &str) -> Result<(), AuditError> {
    if info.marker == digest {
        Ok(())
    } else {
        Err(tenancy(
            TENANCY_MARKER_MISMATCH,
            "the marker is not the one its records name".into(),
        ))
    }
}

/// What every store answers about tenancy: its state, read from the marker and the chains,
/// and the command's write of the marker.
///
/// # Errors
///
/// Store faults are listed on [`AuditSink`](crate::AuditSink).
pub trait AuditTenancy: Send + Sync {
    /// What the store holds of tenancy, read in one snapshot. The memory store holds no
    /// marker and no tenant chain table: what its chains hold.
    ///
    /// # Errors
    ///
    /// A store fault.
    fn tenancy_facts(&self) -> Result<TenancyFacts, AuditError>;

    /// The key under which the server shows what it knows of the tenants' secret files
    /// ([`TenantFileKey`](crate::TenantFileKey)): the store's own, the same on every handle and
    /// node of one store. The memory store makes one for its lifetime.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] when the stored key is not in clear hex (a store with
    /// customer-held keys has it sealed); a store fault.
    fn tenant_file_key(&self) -> Result<crate::TenantFileKey, AuditError>;

    /// The rows of an import into `tenant`, read in one snapshot: the oldest row the chain
    /// keeps at or above `first_own`, the first seq of its own section, and the platform chain's
    /// row whose record has the id `twin`. When the oldest own row kept is a later one, also
    /// the boundary of the chain's newest prune anchor that verifies under `trust`, the trust
    /// the chain is about to be given (with, on Postgres, the keys under a ceiling stored for
    /// the chain, which the store adds to it): read after the rows, and an anchor is stored
    /// before the first row it covers is deleted. An anchor that does not verify is no reason
    /// for a row to be gone. With a `trust` given, also the chain's newest stored anchor when
    /// that one does not verify under it, whether or not the rows it covers are deleted: an
    /// empty `trust` names that anchor whoever signed it. A plain read, made by any node (on Postgres in the platform scope,
    /// with no fence, so a node that does not lead judges an import as the leader does).
    ///
    /// # Errors
    ///
    /// [`AuditError::ChainNotServed`] for `default`; a store fault.
    fn import_rows(
        &self,
        tenant: &TenantId,
        first_own: u64,
        twin: uuid::Uuid,
        trust: Option<&crate::CheckpointTrust>,
    ) -> Result<ImportRows, AuditError>;

    /// The boundary (`through_seq`) of the newest prune anchor of the chain of `tenant` that
    /// verifies under `trust` (with, on Postgres, the keys under a ceiling stored for the
    /// chain, which the store adds to it), whether or not the rows it covers are deleted yet.
    /// The trust the chain has in force is not read. A plain read, as
    /// [`import_rows`](Self::import_rows).
    ///
    /// # Errors
    ///
    /// [`AuditError::ChainNotServed`] for `default`; a store fault.
    fn pruned_through_under(
        &self,
        tenant: &TenantId,
        trust: &crate::CheckpointTrust,
    ) -> Result<Option<u64>, AuditError>;

    /// The store's state ([`judge`] of [`tenancy_facts`](Self::tenancy_facts)).
    ///
    /// # Errors
    ///
    /// A store fault, and the refusals of [`judge`].
    fn tenancy_state(&self) -> Result<TenancyState, AuditError> {
        judge(&self.tenancy_facts()?)
    }

    /// Write `marker` and raise `min_reader_version` to 2, in one transaction: what
    /// `attenuo store enable-tenancy` does. Refused on a store that holds a marker or a
    /// tenant chain. A server never calls this. Answers the marker as stored: `marker` with
    /// its `reader_before` set from the store's `min_reader_version`.
    ///
    /// # Errors
    ///
    /// [`AuditError::Tenancy`] (`tenancy_marked`, `tenant_rows`) with nothing written;
    /// [`AuditError::ChainNotServed`] on the memory store, which keeps no marker; on
    /// Postgres the database's refusal for a role that is not the schema's owner; a store
    /// fault.
    fn enable_mark(&self, marker: &TenancyMarker) -> Result<TenancyMarker, AuditError>;

    /// Every row of `tenant_names` ([`crate::names`]), by name. A plain read, made by any
    /// node (on Postgres in the platform scope, with no fence, so a standby reads it too).
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] for more rows than
    /// [`TENANT_NAMES_MAX`](crate::names::TENANT_NAMES_MAX) (nothing is left out);
    /// [`AuditError::Corrupt`] for a row that is not a tenant's name or state; a store fault.
    fn tenant_names(&self) -> Result<Vec<crate::names::TenantName>, AuditError>;

    /// Insert a `served` row for each of `names` that has no row, at `now`; a name that has
    /// one keeps it as it is, retired or not. Answers the names inserted. On Postgres a
    /// fenced write: only the leader inserts.
    ///
    /// # Errors
    ///
    /// [`AuditError::ChainNotServed`] for `default` or `platform` (nothing is written); the
    /// fence's refusals; a store fault.
    fn tenant_names_serve(
        &self,
        names: &[TenantId],
        now: OffsetDateTime,
    ) -> Result<Vec<TenantId>, AuditError>;

    /// Retire `tenant`'s name, in one transaction: its row moves from `served` to `retired`
    /// with `record_id` (the platform chain's `tenant.retired` record) and `now`, each of
    /// the tenant's export cursors is marked inactive (the rows stay), and the delegated token
    /// keys made under the name are withdrawn, as
    /// [`DelegatedKeysIn::withdraw_delegated_keys`](crate::DelegatedKeysIn::withdraw_delegated_keys)
    /// does, so that nobody served under the name later trusts one. (A SQLite store opened in
    /// memory has its lease tables in another database, which this does not reach.) The record is written
    /// before, by the caller; on Postgres a change unit of the platform chain does both in one
    /// transaction (`ClusterChange::retire_name`). On Postgres a fenced write.
    ///
    /// # Errors
    ///
    /// [`AuditError::Tenancy`] `tenant_name_retired` for a name retired already and
    /// `tenant_name_unknown` for a name with no row, with nothing written;
    /// [`AuditError::ChainNotServed`] for `default` or `platform`; the fence's refusals; a
    /// store fault.
    fn tenant_name_retire(
        &self,
        tenant: &TenantId,
        record_id: &str,
        now: OffsetDateTime,
    ) -> Result<(), AuditError>;

    /// Serve the retired name `tenant` again: its row moves from `retired` to `served` with
    /// `record_id` (the platform chain's `tenant.name_reused` record) and `now`. The caller
    /// checked the operator's confirmation and the tenant's keys, and wrote the records first.
    ///
    /// # Errors
    ///
    /// [`AuditError::Tenancy`] `tenant_name_not_retired` for a name that is not retired, and
    /// `tenant_name_keys_in_force` while a delegated token key made under it is in force
    /// ([`NameCounts::keys_in_force`](crate::names::NameCounts::keys_in_force));
    /// [`AuditError::ChainNotServed`] for `default` or `platform`, and on Postgres always:
    /// there it is the schema owner's step, which the runtime role may not take; a store
    /// fault.
    fn tenant_name_reuse(
        &self,
        tenant: &TenantId,
        record_id: &str,
        now: OffsetDateTime,
    ) -> Result<(), AuditError>;

    /// What serving `tenant` again would take over ([`crate::names::NameCounts`]), counted at
    /// `now`, read in one snapshot within that tenant's rows (no fence).
    ///
    /// # Errors
    ///
    /// [`AuditError::ChainNotServed`] for `default` or `platform`; a store fault.
    fn tenant_name_counts(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
    ) -> Result<crate::names::NameCounts, AuditError>;

    /// How far the chain of `tenant` is signed, by the checkpoints and anchors the store holds, read
    /// in one snapshot within that tenant's rows (no fence). Their signatures are not checked here:
    /// the chain of a disabled tenant has no trust to check them with, and who serves its name again
    /// checks them under the tenant's keys.
    ///
    /// # Errors
    ///
    /// [`AuditError::ChainNotServed`] for `default` or `platform`; a store fault.
    fn tenant_chain_signed(
        &self,
        tenant: &TenantId,
    ) -> Result<crate::names::ChainSigned, AuditError>;
}

/// The point [`complete_enable`] reached, for a test hook between its steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnablePoint {
    /// Before the platform chain's first record is appended.
    BeforePlatform,
    /// The platform chain's first record is committed; the default chain's is not.
    AfterPlatform,
    /// Both records are committed; no checkpoint was asked for yet.
    AfterDefault,
}

/// What [`complete_enable`] wrote.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnableOutcome {
    /// The platform chain's first record was appended by this call.
    pub wrote_platform: bool,
    /// The default chain's record was appended by this call.
    pub wrote_default: bool,
}

/// Finish turning tenancy on for a pending store: append the platform chain's first record
/// if it is not done, then the default chain's if it is not done, then, with `checkpoints`,
/// ask for a checkpoint of both heads (a failure there is left to the checkpoint timer). A
/// takeover passes `false`: the signer does not sign at the new term before the takeover's
/// keys are in force. On an enabled store it writes nothing. `platform_kid` is the key id of the platform chain's signer, which the
/// store must have ([`AuditChainsIn::chain_signer_kid`](crate::AuditChainsIn::chain_signer_kid)).
/// `hook` is called at each [`EnablePoint`]; an error it returns stops the step there, as a
/// crash would.
///
/// # Errors
///
/// [`AuditError::Tenancy`]: `tenancy_store_not_enabled` for a store that is not enabled,
/// [`PLATFORM_KEY_MISMATCH`], [`TENANCY_ENABLE_UNKNOWN`] for an append whose outcome is not
/// known, and the refusals of [`judge`]; the append's own errors.
pub fn complete_enable(
    store: &dyn AuditStore,
    platform_kid: &str,
    now: OffsetDateTime,
    checkpoints: bool,
    hook: &mut dyn FnMut(EnablePoint) -> Result<(), AuditError>,
) -> Result<EnableOutcome, AuditError> {
    let platform = TenantId::platform();
    let mut out = EnableOutcome::default();
    let progress = match store.tenancy_state()? {
        TenancyState::NotEnabled => {
            return Err(tenancy(
                "tenancy_store_not_enabled",
                "the store is not enabled for tenancy: run `attenuo store enable-tenancy` \
                 with every server stopped"
                    .into(),
            ))
        }
        TenancyState::Enabled(_) => return Ok(out),
        TenancyState::Pending(p) => p,
    };
    if store.chain_signer_kid(&platform).as_deref() != Some(platform_kid) {
        return Err(tenancy(
            PLATFORM_KEY_MISMATCH,
            "the platform chain's signer is not the platform key".into(),
        ));
    }
    // The key P1 names must still be trusted on the platform chain; it need not sign any
    // more (a rotation between P1 and E keeps it among the retired keys).
    if let Some(kid) = progress.platform_kid() {
        if kid != platform_kid && !store.chain_trust(&platform).kids().any(|k| k == kid) {
            return Err(tenancy(
                PLATFORM_KEY_MISMATCH,
                "the platform key does not hold the key the platform chain's first record names"
                    .into(),
            ));
        }
    }
    let genesis = crate::chain::genesis_v2(attenuo_core::tenant::PLATFORM);
    if !progress.platform_done {
        hook(EnablePoint::BeforePlatform)?;
        let (head_seq, head_hash) = store.checkpoint()?;
        let info = TenancyInfo {
            step: TenancyStep::PlatformStart,
            platform_genesis: genesis.clone(),
            platform_kid: platform_kid.to_owned(),
            default_head_seq: Some(head_seq),
            default_head_hash: Some(head_hash),
            platform_first_hash: None,
            marker: progress.marker_digest.clone(),
        };
        let record = enable_record(
            &progress.marker,
            progress.marker.platform_record_id,
            info,
            now,
        );
        let opts = ChainOptions {
            slack: false,
            synced: true,
        };
        store
            .chain_append(&platform, record, opts)
            .map_err(unknown)?;
        out.wrote_platform = true;
        hook(EnablePoint::AfterPlatform)?;
    }
    let progress = match store.tenancy_state()? {
        TenancyState::Pending(p) | TenancyState::Enabled(p) => p,
        TenancyState::NotEnabled => return Err(mismatch("the marker went away")),
    };
    if !progress.default_done {
        let Some(p1) = progress.platform_record.as_ref() else {
            return Err(mismatch(
                "the platform chain's first record cannot be read back",
            ));
        };
        // A first record this call did not write may name a head older than the default
        // chain's head now: rows can land on the default chain between the two records (a
        // pending row drained by the drain timer, or by this record's own append). `judge`
        // has checked that the head it names is a row the default chain holds, with that
        // hash, which also puts it at or below the head now.
        // E names the key P1 names, whatever signs the platform chain now.
        let p1_kid = progress.platform_kid().unwrap_or(platform_kid).to_owned();
        let info = TenancyInfo {
            step: TenancyStep::DefaultMark,
            platform_genesis: genesis,
            platform_kid: p1_kid,
            default_head_seq: None,
            default_head_hash: None,
            platform_first_hash: Some(p1.entry_hash.clone()),
            marker: progress.marker_digest.clone(),
        };
        let record = enable_record(
            &progress.marker,
            progress.marker.default_record_id,
            info,
            now,
        );
        store.append_synced(record).map_err(unknown)?;
        out.wrote_default = true;
    }
    match store.tenancy_state()? {
        TenancyState::Enabled(_) => {}
        _ => return Err(mismatch("the store is not enabled after both records")),
    }
    hook(EnablePoint::AfterDefault)?;
    if checkpoints {
        // A reference of each head for the sink, soon. The checkpoint timer asks again.
        let _ = store.chain_checkpoint_if_new(&platform, now);
        let _ = store.checkpoint_if_new(now);
    }
    Ok(out)
}

/// An append whose outcome is not known refuses the step with its own code; the next run
/// looks the record up by its id.
fn unknown(e: AuditError) -> AuditError {
    if e.may_be_in_log() {
        tenancy(
            TENANCY_ENABLE_UNKNOWN,
            "a tenancy record's commit has an unknown outcome; the next start looks it up".into(),
        )
    } else {
        e
    }
}

/// One of the two records, with the id the marker minted for it.
pub fn enable_record(
    marker: &TenancyMarker,
    id: Uuid,
    info: TenancyInfo,
    now: OffsetDateTime,
) -> DecisionRecord {
    record_by(marker.subject(), id, info, now)
}

/// Whether `record` is the default chain's record of turning tenancy on, as [`enable_record`]
/// makes it for some marker and as the default chain keeps it, with no tenant: allowed, of
/// server [`ENABLE_SERVER`], tool [`ENABLE_TOOL`], kind `admin`, reason [`ENABLE_REASON`], step
/// [`TenancyStep::DefaultMark`], by a name [`check_operator`] takes under
/// [`ENABLE_SUBJECT_PREFIX`], every other member as [`enable_record`] sets it. Whether it is the
/// record the store's marker names is for [`judge`].
pub(crate) fn is_default_mark(record: &DecisionRecord) -> bool {
    let operator = record
        .originating_subject
        .strip_prefix(ENABLE_SUBJECT_PREFIX);
    let (Some(info), Some(operator)) = (&record.tenancy, operator) else {
        return false;
    };
    let subject = record.originating_subject.clone();
    info.step == TenancyStep::DefaultMark
        && check_operator(operator).is_ok()
        && record_by(subject, record.id, info.clone(), record.at) == *record
}

/// [`enable_record`] by `subject`.
fn record_by(subject: String, id: Uuid, info: TenancyInfo, now: OffsetDateTime) -> DecisionRecord {
    let arguments = serde_json::json!({ "step": info.step.as_str() });
    let call = ToolCall::new(ENABLE_SERVER, ENABLE_TOOL, arguments);
    DecisionRecord {
        id,
        at: now,
        kind: RecordKind::Admin,
        chain_id: None,
        decision: Decision::Allow,
        reason: ENABLE_REASON.to_owned(),
        originating_subject: subject,
        agents: Vec::new(),
        chain_depth: 0,
        chain_digest: attenuo_core::digest::sha256_json(&serde_json::Value::Null),
        leases: Vec::new(),
        server: call.server.clone(),
        tool: call.tool.clone(),
        arguments_digest: call.arguments_digest(),
        session_id: None,
        policy_ids: Vec::new(),
        policy_source: None,
        dpop_bound: false,
        cert_bound: false,
        decision_id: None,
        result: None,
        labels: None,
        approval: None,
        budget: None,
        usage: None,
        search: None,
        id_jag_ceiling: None,
        upstream_credential: None,
        single_writer: None,
        tenant: None,
        tenancy: Some(info),
        access: None,
        encryption: None,
    }
}

/// What `attenuo store enable-tenancy` is asked to do.
#[derive(Debug, Clone)]
pub struct EnableCommand {
    /// Who runs it ([`check_operator`]).
    pub operator: String,
    /// Make every check and write nothing.
    pub dry_run: bool,
    /// The time the marker records.
    pub at: OffsetDateTime,
}

/// What `attenuo store enable-tenancy` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnableReport {
    /// The marker was written and `min_reader_version` raised to 2.
    Marked(TenancyMarker),
    /// A dry run whose checks all passed: nothing was written.
    DryRun,
    /// The store was already pending or enabled: its state, with the marker and the records
    /// it holds. Nothing was written.
    Already(Box<TenancyState>),
}

/// The command's refusal: another server holds the store.
pub const REFUSED_IN_USE: &str = "in_use";
/// The command's refusal: the schema is not this build's.
pub const REFUSED_SCHEMA_NOT_CURRENT: &str = "schema_not_current";
/// The command's refusal (Postgres): the login does not have the rights of the role that
/// owns the schema's tables.
pub const REFUSED_NOT_OWNER: &str = "not_owner";
/// The command's refusal: a `store import` into the Postgres schema did not finish.
pub const REFUSED_IMPORT_PENDING: &str = "import_pending";
/// The command's refusal (SQLite): the file is on a network filesystem.
pub const REFUSED_NETWORK_FILESYSTEM: &str = "network_filesystem";
/// The command's refusal (Postgres): a prune of the default chain began to delete rows and did
/// not finish.
pub const REFUSED_PRUNE_UNFINISHED: &str = "prune_unfinished";
/// The command's refusal: a single-writer marker is not acknowledged and recorded.
pub const REFUSED_LATCHED: &str = "latched";
/// The command's refusal: the store holds a tenant chain.
pub const REFUSED_TENANT_ROWS: &str = "tenant_rows";
/// The command's refusal: the default chain does not verify by hash.
pub const REFUSED_CHAIN_BROKEN: &str = "chain_broken";
/// The command's refusal (Postgres): the transaction runs on another server session than the
/// one that took the migration's lock, as through a pooler in transaction mode.
pub const REFUSED_SESSION_MOVED: &str = "session_moved";

/// Why `attenuo store enable-tenancy` did not finish.
#[derive(Debug)]
pub enum EnableCommandError {
    /// A check refused the store; nothing was written. Exit code 2.
    Refused {
        /// The check's code (`in_use`, `schema_not_current`, `not_owner`, `import_pending`,
        /// `network_filesystem`, `prune_unfinished`, `latched`, `tenant_rows`, `chain_broken`, `session_moved`, `operator_invalid`, or a
        /// code of [`judge`]).
        code: &'static str,
        /// What was found, for people.
        detail: String,
    },
    /// The commit failed or its answer was lost: its outcome is not known. Run the command again: it reads the
    /// marker. Exit code 4.
    NotConfirmed(String),
    /// Any other error. Exit code 1.
    Failed(AuditError),
}

impl EnableCommandError {
    /// The command's exit code: 2 refused, 4 commit not confirmed, 1 any other error.
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Refused { .. } => 2,
            Self::NotConfirmed(_) => 4,
            Self::Failed(_) => 1,
        }
    }

    /// A refusal with `code`. The detail is one line of bounded length, as a tenant import's
    /// ([`shown_text`]).
    pub(crate) fn refused(code: &'static str, detail: impl Into<String>) -> Self {
        Self::Refused {
            code,
            detail: shown_text(detail.into()),
        }
    }
}

/// The longest text of a refusal or an error of this command and of the tenant import, in
/// characters.
pub(crate) const DETAIL_MAX: usize = 2048;

/// `text` as a refusal or an error of either command shows it: one line of at most
/// [`DETAIL_MAX`] characters ([`attenuo_core::display_text::bounded`]).
pub(crate) fn shown_text(text: impl std::fmt::Display) -> String {
    attenuo_core::display_text::bounded(&text.to_string(), DETAIL_MAX)
}

/// The text of a store's error can hold what the file or the database chose, so it is shown as
/// one line of bounded length (`shown_text`); the error itself is kept as it is.
impl std::fmt::Display for EnableCommandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused { code, detail } => write!(f, "{code}: {}", shown_text(detail)),
            Self::NotConfirmed(detail) => {
                write!(f, "commit not confirmed: {}", shown_text(detail))
            }
            Self::Failed(e) => f.write_str(&shown_text(e)),
        }
    }
}

impl std::error::Error for EnableCommandError {}

impl From<AuditError> for EnableCommandError {
    /// A refusal of [`judge`] or of the marker's write keeps its code; anything else fails.
    fn from(e: AuditError) -> Self {
        match e {
            AuditError::Tenancy { code, detail } => Self::refused(code, detail),
            other => Self::Failed(other),
        }
    }
}

/// The state a store with `facts` reports to the command: `Some` for a store already pending
/// or enabled, `None` for one that is not enabled (the checks go on).
pub(crate) fn already(facts: &TenancyFacts) -> Result<Option<EnableReport>, EnableCommandError> {
    if facts.marker.is_none() {
        return Ok(None);
    }
    let state = judge(facts)?;
    Ok(Some(EnableReport::Already(Box::new(state))))
}

#[cfg(test)]
mod tests;

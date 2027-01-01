//! Sealed entries in a chain, as they are read without the key (ADR-0040 section 2): what the
//! clear header of an envelope gives as a [`DecisionRecord`], and the rule on clear entries
//! after a sealed one.
//!
//! A chain is sealed from the record that its encryption was turned on
//! ([`crate::enable_encryption`]), and at the latest from the record of its first key or from its
//! first sealed entry (`ends_clear_records`). After that it has no clear entry but two kinds, each
//! of one fixed form:
//!
//! 1. a **key record** ([`key_record`]): a data key or an index key taken into use, which vouches
//!    for that key; or that the tenant's keys could not be used, or can again
//!    ([`KEY_STATE_TOOLS`]), or that they were all wrapped again ([`REWRAP_TOOL`]), which vouch for
//!    none;
//! 2. a **header-only record**: a denial while the tenant's key is unavailable
//!    ([`header_only_denial`]), or an operator's lease revocation at such a time
//!    ([`header_only_revocation`]). It holds the id, the time, the kind, the decision, a fixed
//!    reason, the lease ids and, of a denial, the chain id; and of a revocation the operator,
//!    the server and the tool in the clear. Nothing else.
//!
//! [`clear_after_sealed`] decides it by making the record again from its free members and
//! comparing the two whole, so a member outside the form is found whichever it is. In a chain that
//! was not imported the rule looks at the entries only: no position is stored that could move it.
//!
//! A chain of the imported form ([`crate::chain::ChainMeta`]) is two logs in one: the source's,
//! below its `v2_from_seq`, and the tenant's own. The source's encryption says nothing of the
//! tenant's, so there the rule starts again, and only at the entry the tenant's own section starts
//! with: its `tenant.import` record. Such a record at any other seq, and any other record at that
//! seq, is judged as every entry is.
//!
//! That position is stored, in `chain_meta` and in the header of an export, and nothing signs it.
//! The entries tie it down: every one below it names no tenant and every one from it on names the
//! chain's, which a walk of the whole chain checks, and the one at it is the import record. The
//! signer walks the new entries only, so it asks for the entry before that record too
//! (`opening.rs`).

use attenuo_core::digest::sha256_json;
use attenuo_core::{AgentId, Decision, DecisionRecord, EncryptionInfo, LeaseId, RecordKind};
use serde_json::Value;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::chain::ChainRef;
use crate::enable_encryption::is_enable_record;
use crate::key_rows::{
    valid_commitment, valid_kek_backend, valid_kek_ref, valid_key_id, valid_node_id,
};
use crate::log::AuditEntry;
use crate::record_seal::is_key_record;
use crate::seal::{RecordHeader, SealError, MAX_ROW_KEY_INT};
use crate::tenant_import::is_an_import_record;

/// The tool of the record of a data key taken into use.
pub const DEK_CREATED_TOOL: &str = "encryption.dek_created";
/// The tool of the record of an index key taken into use.
pub const INDEX_KEY_CREATED_TOOL: &str = "encryption.index_key_created";
/// The tools of the records of a key taken into use. ADR-0040 section 2 names more tools; each gets
/// its form with the code that writes it, and until then a clear record of that tool after a sealed
/// entry is a break like any other.
pub const KEY_RECORD_TOOLS: [&str; 2] = [DEK_CREATED_TOOL, INDEX_KEY_CREATED_TOOL];

/// The tool of the record that the key service could not be used and the keys were dropped.
pub const KEY_UNREACHABLE_TOOL: &str = "encryption.key_unreachable";
/// The tool of the record that the key service refused the tenant's keys.
pub const KEY_WITHDRAWN_TOOL: &str = "encryption.key_withdrawn";
/// The tool of the record that the keys can be used again.
pub const KEY_RESTORED_TOOL: &str = "encryption.key_restored";
/// The tools of the records about an outage of a tenant's keys. They have the form of a key
/// record, so they can be written while the keys are out, and name in `encryption` a key that the
/// chain vouches for already, by its own record. They vouch for none: whoever reads commitments,
/// or looks for the record of a key, looks at [`KEY_RECORD_TOOLS`] only.
pub const KEY_STATE_TOOLS: [&str; 3] =
    [KEY_UNREACHABLE_TOOL, KEY_WITHDRAWN_TOOL, KEY_RESTORED_TOOL];

/// The tool of the record that every key of the tenant is wrapped under a newer version of the KEK.
/// It has the form of a key record and names in `encryption` the newest data key that the chain
/// vouches for, with that version in place of the one in the key's own record: no key of the tenant
/// needs an older one any more. Like the records about an outage it vouches for no key.
pub const REWRAP_TOOL: &str = "encryption.rewrap";

/// Whether the records of `tool` have the form of a key record.
fn has_key_form(tool: &str) -> bool {
    KEY_RECORD_TOOLS.contains(&tool) || KEY_STATE_TOOLS.contains(&tool) || tool == REWRAP_TOOL
}

/// The reason of a denial recorded while the tenant's key is unavailable.
pub const KEY_UNAVAILABLE_REASON: &str = "encryption_key_unavailable";

/// The tool of an operator's lease revocation.
const REVOKE_TOOL: &str = "admin.lease.revoke";
const SERVER: &str = "attenuo";
const ADMIN_ACTION: &str = "admin_action";
const ADMIN_SUBJECT: &str = "urn:attenuo:admin";
/// The longest name after [`ADMIN_SUBJECT`] and its `:`.
const MAX_ADMIN_NAME: usize = 256;

/// The record with `id`, `at`, `kind`, `decision` and `reason`, and every other member empty.
fn empty_record(
    id: Uuid,
    at: OffsetDateTime,
    kind: RecordKind,
    decision: Decision,
    reason: &str,
) -> DecisionRecord {
    DecisionRecord {
        id,
        at,
        kind,
        chain_id: None,
        decision,
        reason: reason.to_owned(),
        originating_subject: String::new(),
        agents: Vec::new(),
        chain_depth: 0,
        chain_digest: String::new(),
        leases: Vec::new(),
        server: String::new(),
        tool: String::new(),
        arguments_digest: String::new(),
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
        tenancy: None,
        access: None,
        encryption: None,
    }
}

/// What the clear header of a sealed record says, as a record: its id, time, kind, decision,
/// reason, chain id, lease ids and tenant as they are, the header's keyed tags in place of the
/// subject, the agents, the server and the tool, and every other member empty. It is not the
/// sealed record, and its canonical JSON is not what the chain hashes.
///
/// # Errors
///
/// [`SealError::Malformed`] when the id, the time, the kind or the decision is not one a record
/// has, written as a record writes it.
pub fn header_record(header: &RecordHeader) -> Result<DecisionRecord, SealError> {
    let id = Uuid::parse_str(&header.id)
        .ok()
        .filter(|id| id.to_string() == header.id)
        .ok_or(SealError::Malformed("id"))?;
    let at = OffsetDateTime::parse(&header.at, &Rfc3339)
        .ok()
        .filter(|at| at.format(&Rfc3339).is_ok_and(|text| text == header.at))
        .ok_or(SealError::Malformed("at"))?;
    let kind: RecordKind = header
        .kind
        .parse()
        .map_err(|_| SealError::Malformed("kind"))?;
    let decision = match header.decision.as_str() {
        "allow" => Decision::Allow,
        "deny" => Decision::Deny,
        _ => return Err(SealError::Malformed("decision")),
    };
    Ok(DecisionRecord {
        chain_id: header.chain_id.clone(),
        originating_subject: header.subject.clone(),
        agents: header.agents.iter().cloned().map(AgentId).collect(),
        leases: header.leases.iter().cloned().map(LeaseId).collect(),
        server: header.server.clone(),
        tool: header.tool.clone(),
        tenant: header.tenant.clone(),
        ..empty_record(id, at, kind, decision, &header.reason)
    })
}

/// The record of a key taken into use: an allowed admin record of the server, `tool` one of
/// [`KEY_RECORD_TOOLS`], made by `subject` (`urn:attenuo:admin`, or that, `:` and a name). With
/// one of [`KEY_STATE_TOOLS`], the record about an outage; `info` is then that of the newest data
/// key the chain vouches for. With [`REWRAP_TOOL`] it is that too, with the version of the KEK that
/// every key is wrapped under now.
/// `at` is when the record is written; `info` says when the key went into use. The store sets its
/// tenant.
pub fn key_record(
    tool: &str,
    info: EncryptionInfo,
    subject: &str,
    id: Uuid,
    at: OffsetDateTime,
) -> DecisionRecord {
    let arguments_digest = sha256_json(&info);
    DecisionRecord {
        encryption: Some(info),
        ..admin_record(tool, subject, arguments_digest, id, at)
    }
}

/// An allowed admin record of the server in the default chain: `tool` with arguments of the
/// digest `arguments_digest`, by `subject`.
pub(crate) fn admin_record(
    tool: &str,
    subject: &str,
    arguments_digest: String,
    id: Uuid,
    at: OffsetDateTime,
) -> DecisionRecord {
    DecisionRecord {
        originating_subject: subject.to_owned(),
        chain_digest: sha256_json(&Value::Null),
        server: SERVER.to_owned(),
        tool: tool.to_owned(),
        arguments_digest,
        ..empty_record(id, at, RecordKind::Admin, Decision::Allow, ADMIN_ACTION)
    }
}

/// A denial recorded while the tenant's key is unavailable: what the header of the sealed
/// record would show in the clear, and nothing else. The store sets its tenant.
pub fn header_only_denial(
    kind: RecordKind,
    chain_id: Option<String>,
    leases: Vec<LeaseId>,
    id: Uuid,
    at: OffsetDateTime,
) -> DecisionRecord {
    DecisionRecord {
        chain_id,
        leases,
        ..empty_record(id, at, kind, Decision::Deny, KEY_UNAVAILABLE_REASON)
    }
}

/// An operator's lease revocation recorded while the tenant's key is unavailable: the lease
/// ids and the operator's `subject`, and nothing of what was asked. The store sets its tenant.
pub fn header_only_revocation(
    subject: &str,
    leases: Vec<LeaseId>,
    id: Uuid,
    at: OffsetDateTime,
) -> DecisionRecord {
    let kind = RecordKind::LeaseRevoke;
    DecisionRecord {
        leases,
        originating_subject: subject.to_owned(),
        server: SERVER.to_owned(),
        tool: REVOKE_TOOL.to_owned(),
        ..empty_record(id, at, kind, Decision::Allow, ADMIN_ACTION)
    }
}

/// What is recorded of `record` while the tenant's key is unavailable: the header-only form of a
/// denial ([`header_only_denial`]) or of an operator's lease revocation
/// ([`header_only_revocation`]), with the record's own id, time, tenant and leases. `None` for
/// every other record, which is then not written: what it stands for may not happen, or stands
/// without a record.
///
/// The denial of an approval request or of an approval decision has an effect, a stored approval
/// or a decided one, which its header does not show. So it has no such form here, though a
/// verifier takes one of any kind.
pub(crate) fn header_only_form(record: &DecisionRecord) -> Option<DecisionRecord> {
    let leases = record.leases.clone();
    let form = match (record.kind, &record.decision) {
        (RecordKind::ApprovalRequest | RecordKind::ApprovalGrant, _) => return None,
        (kind, Decision::Deny) => {
            header_only_denial(kind, record.chain_id.clone(), leases, record.id, record.at)
        }
        (RecordKind::LeaseRevoke, Decision::Allow) => {
            header_only_revocation(&record.originating_subject, leases, record.id, record.at)
        }
        _ => return None,
    };
    let form = DecisionRecord {
        tenant: record.tenant.clone(),
        ..form
    };
    clear_after_sealed(&form).then_some(form)
}

/// Whether `subject` is an operator's or the server's own under the admin name:
/// `urn:attenuo:admin`, or that, `:` and 1 to 256 of `A-Z a-z 0-9 . _ : -`.
fn is_admin_subject(subject: &str) -> bool {
    subject.strip_prefix(ADMIN_SUBJECT).is_some_and(|rest| {
        rest.is_empty()
            || rest.strip_prefix(':').is_some_and(|name| {
                (1..=MAX_ADMIN_NAME).contains(&name.len())
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
            })
    })
}

/// Whether each member of a key record's `encryption` is of the form the store's key rows
/// have. The epoch is below 2^53, so that a reader whose numbers are doubles holds it exactly.
fn is_key_info(i: &EncryptionInfo) -> bool {
    valid_key_id(&i.key_id)
        && valid_commitment(&i.commitment)
        && valid_kek_backend(&i.kek_backend)
        && valid_kek_ref(&i.kek_ref)
        && i.kek_version > 0
        && valid_node_id(&i.node)
        && i.epoch < MAX_ROW_KEY_INT
}

/// Whether the clear record `r` may follow a sealed entry: it is a key record, one of the three
/// records about an outage of the keys ([`KEY_STATE_TOOLS`]) or the one that they were wrapped again
/// ([`REWRAP_TOOL`]), which have its form, or a header-only record, member for member (the module's
/// text). Its `tenant` is not looked at here: the walk checks it against the chain for every record.
pub fn clear_after_sealed(r: &DecisionRecord) -> bool {
    let want = match (&r.encryption, r.kind, &r.decision) {
        (Some(info), ..) => {
            if !has_key_form(&r.tool)
                || !is_key_info(info)
                || !is_admin_subject(&r.originating_subject)
            {
                return false;
            }
            key_record(&r.tool, info.clone(), &r.originating_subject, r.id, r.at)
        }
        (None, kind, Decision::Deny) => {
            header_only_denial(kind, r.chain_id.clone(), r.leases.clone(), r.id, r.at)
        }
        (None, RecordKind::LeaseRevoke, Decision::Allow) => {
            if !is_admin_subject(&r.originating_subject) {
                return false;
            }
            header_only_revocation(&r.originating_subject, r.leases.clone(), r.id, r.at)
        }
        _ => return false,
    };
    *r == DecisionRecord {
        tenant: r.tenant.clone(),
        ..want
    }
}

/// Whether nothing clear may follow `e` but what [`clear_after_sealed`] allows: `e` is sealed, or
/// is a clear record that a chain has only since its encryption was turned on. Those are the
/// record of that step ([`crate::enable_encryption`]), and the record of a key taken into use
/// ([`KEY_RECORD_TOOLS`]), which is the first such record of a chain that lost the other to a
/// prune, and of a tenant's chain, which has none.
pub(crate) fn ends_clear_records(e: &AuditEntry) -> bool {
    e.is_sealed() || is_enable_record(&e.record) || is_key_record(&e.record)
}

/// Whether `e` is the entry that the tenant's own section of `chain`, a chain of the imported form,
/// starts with: at the chain's `v2_from_seq`, in the clear, and that tenant's `tenant.import`
/// record. No entry of any other chain is. The callers check that it hashes and links.
pub(crate) fn starts_own_section(chain: &ChainRef, e: &AuditEntry) -> bool {
    let meta = chain.meta();
    meta.is_imported()
        && e.seq == meta.v2_from_seq()
        && !e.is_sealed()
        && chain
            .tenant()
            .is_some_and(|tenant| is_an_import_record(&e.record, tenant))
}

/// The rule on clear entries in a sealed chain, as a walk applies it, entry by entry: whether one
/// that [`ends_clear_records`] was passed, in an imported chain since the tenant's own section
/// started ([`starts_own_section`]). Kept across the pages of one walk and across the files of one
/// log.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct AfterSealed(bool);

impl AfterSealed {
    /// Whether `e` may come next in `chain`.
    pub(crate) fn allows(self, chain: &ChainRef, e: &AuditEntry) -> bool {
        // The clear records that may come here have a fixed form, and one with a member this
        // version does not know is not of it.
        !self.0
            || e.is_sealed()
            || (!e.has_unknown_members() && clear_after_sealed(&e.record))
            || starts_own_section(chain, e)
    }

    /// The chain is sealed before the walk begins.
    pub(crate) fn seen(&mut self) {
        self.0 = true;
    }

    /// `e` of `chain` was walked.
    pub(crate) fn passed(&mut self, chain: &ChainRef, e: &AuditEntry) {
        if starts_own_section(chain, e) {
            self.0 = false;
        }
        self.0 |= ends_clear_records(e);
    }
}

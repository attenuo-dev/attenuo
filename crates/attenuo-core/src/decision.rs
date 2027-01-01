//! Authorization decisions and the record the audit log stores for each one.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::call::ToolCall;
use crate::chain::{AgentId, DelegationChain, LeaseId};

/// The outcome of authorizing one tool call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// The call may go ahead.
    Allow,
    /// The call is refused.
    Deny,
}

impl Decision {
    /// Is this [`Decision::Allow`]?
    pub fn is_allow(&self) -> bool {
        matches!(self, Decision::Allow)
    }

    /// The wire form, `"allow"` or `"deny"` (the same string serde writes).
    pub fn as_str(&self) -> &'static str {
        match self {
            Decision::Allow => "allow",
            Decision::Deny => "deny",
        }
    }
}

/// What sort of event an audit record is. Stored as the record's top-level `kind`, so an
/// export can be filtered or joined without reading anything nested.
///
/// Checkpoints are not records (they are signed separately and appear as `checkpoint` lines in
/// an export), so there is no kind for them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordKind {
    /// An authorization decision for a tool call (allow, or deny for any reason, including
    /// calls refused before the policy ran).
    Decision,
    /// A token exchange: a new hop was issued (`token.exchange`).
    Exchange,
    /// A root token was issued (IdP login intake, `token.root`).
    RootToken,
    /// A lease was renewed (`lease.renew`).
    LeaseRenew,
    /// A lease (and its subtree) was revoked with the admin bearer (`admin.lease.revoke`).
    LeaseRevoke,
    /// Any other action taken with the admin bearer (`admin.*`: policy reload, dev root mint).
    Admin,
    /// The upstream's answer to an allowed mediated call, recorded before it was relayed
    /// (output labelling, ADR-0009). Carries [`DecisionRecord::decision_id`] and
    /// [`DecisionRecord::result`]; the content itself is never stored.
    ToolResult,
    /// A call was gated by `@obligation("approval")` and a pending approval was stored for it
    /// (ADR-0009). Carries [`DecisionRecord::decision_id`] (the gated decision) and
    /// [`DecisionRecord::approval`] (id, call hash, expiry).
    ApprovalRequest,
    /// A pending approval was granted or declined by the originating user or an operator.
    /// Carries [`DecisionRecord::approval`] (id, call hash, approver, outcome, expiry). Using a
    /// granted approval is recorded on the decision that consumed it.
    ApprovalGrant,
    /// An AuthZEN action search was answered (`POST /access/v1/search/action`, SR-117): one
    /// record per request, not per candidate, with tool `authzen.search`. Not a decision: it
    /// allows nothing and charges nothing. Carries [`DecisionRecord::search`] (how many
    /// candidates were evaluated and how many were permitted).
    Search,
}

impl RecordKind {
    /// Every kind, in declaration order.
    pub const ALL: [RecordKind; 10] = [
        RecordKind::Decision,
        RecordKind::Exchange,
        RecordKind::RootToken,
        RecordKind::LeaseRenew,
        RecordKind::LeaseRevoke,
        RecordKind::Admin,
        RecordKind::ToolResult,
        RecordKind::ApprovalRequest,
        RecordKind::ApprovalGrant,
        RecordKind::Search,
    ];

    /// The wire string (`decision`, `exchange`, `root_token`, `lease_renew`, `lease_revoke`,
    /// `admin`, `tool_result`, `approval_request`, `approval_grant`, `search`).
    pub fn as_str(&self) -> &'static str {
        match self {
            RecordKind::Decision => "decision",
            RecordKind::Exchange => "exchange",
            RecordKind::RootToken => "root_token",
            RecordKind::LeaseRenew => "lease_renew",
            RecordKind::LeaseRevoke => "lease_revoke",
            RecordKind::Admin => "admin",
            RecordKind::ToolResult => "tool_result",
            RecordKind::ApprovalRequest => "approval_request",
            RecordKind::ApprovalGrant => "approval_grant",
            RecordKind::Search => "search",
        }
    }
}

impl std::fmt::Display for RecordKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for RecordKind {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        RecordKind::ALL
            .into_iter()
            .find(|k| k.as_str() == s)
            .ok_or_else(|| {
                let all: Vec<_> = RecordKind::ALL.iter().map(RecordKind::as_str).collect();
                format!("unknown record kind `{s}` (one of: {})", all.join(", "))
            })
    }
}

/// What the audit log records for every decision.
///
/// Arguments are stored as a digest, not in clear, because they routinely contain data the
/// log's readers should not see. The chain digest binds the record to the exact delegation
/// chain that was in force, so a later reader can prove which human and which agents were
/// involved without the log storing the full chain each time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionRecord {
    /// Unique id of this record.
    pub id: Uuid,
    /// When the event happened.
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    /// What sort of event this is ([`RecordKind`]).
    pub kind: RecordKind,
    /// Stable id of the delegation chain the event belongs to: the lease id of its first hop,
    /// which every later hop of the same run descends from. Unlike `chain_digest` it does not
    /// change as hops are added. Absent for records with no chain (admin actions).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_id: Option<String>,
    /// The outcome.
    pub decision: Decision,
    /// Short machine-readable reason (e.g. `policy_deny`, `lease_revoked`, `chain_invalid`).
    pub reason: String,
    /// Subject of the originating user.
    pub originating_subject: String,
    /// Every agent in the chain, root first. Lets a reader distinguish "the user did this"
    /// from "agent X did this for the user" at a glance.
    pub agents: Vec<AgentId>,
    /// Number of hops in the chain.
    pub chain_depth: usize,
    /// [`DelegationChain::digest`] of the chain in force.
    pub chain_digest: String,
    /// The lease of every hop, root first.
    pub leases: Vec<LeaseId>,
    /// Server the call was for.
    pub server: String,
    /// Tool (or call name) the call was for.
    pub tool: String,
    /// [`ToolCall::arguments_digest`] of the call's arguments.
    pub arguments_digest: String,
    /// MCP session the call arrived on, when there was one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Identifiers of the policies that determined the decision, if the engine reports them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policy_ids: Vec<String>,
    /// Who decided, when it was not the tenant's own policy set: `"platform"` on a decision the
    /// platform guard denied (ADR-0039 section 5), set only by the guard's evaluation, so a
    /// reader never has to trust the `platform:` prefix of an id. Absent on every other record,
    /// which keeps the hashes of older records unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_source: Option<String>,
    /// The token was sender-constrained (`cnf.jkt`) and the request carried a valid DPoP proof
    /// for it (SR-24). For an issuance record: the new token is bound. Absent (false) in
    /// records written before this field existed, which keeps their hashes unchanged.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dpop_bound: bool,
    /// The token was bound to a TLS client certificate (`cnf.x5t#S256`) and the request showed
    /// that certificate (RFC 8705 §3). For an issuance record: the new token is bound to one.
    /// Absent (false) on every other record, which keeps their hashes unchanged.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cert_bound: bool,
    /// The id of another record this one is about. For a [`RecordKind::ToolResult`] record:
    /// the decision record of the call the result answers (absent for a message the upstream
    /// sent on its own, [`DecisionRecord::upstream_message`]). For an approval request or grant:
    /// the gated decision. For a [`RecordKind::Decision`] record: the allow that this `deny`
    /// stopped, when the lease re-check after the append found the chain no longer live
    /// before the call was forwarded (ADR-0037 section 11); the allow stays in the log, and
    /// the call was not forwarded. No other decision record has it. Absent when there is no
    /// such record, which keeps the hashes of older records unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_id: Option<Uuid>,
    /// For a [`RecordKind::ToolResult`] record: what was recorded about the result. Absent on
    /// every other kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<ResultInfo>,
    /// For a decision: the output labels the delegation run carried when the call was decided.
    /// Absent when the run had none, which keeps the hashes of older records unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub labels: Option<RecordLabels>,
    /// The approval this record is about (ADR-0009). On a decision: the approval the call
    /// consumed (`id`, `by`). On an `approval_request` or `approval_grant` record: the
    /// approval's id, call hash, expiry and, for a grant, approver and outcome. Absent on every
    /// other record, which keeps the hashes of older records unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<ApprovalInfo>,
    /// Run limits (ADR-0010). For an allowed decision that drew on them, `budget.charged`:
    /// every counter it charged and what each held afterwards. For a `budget_exhausted`
    /// denial, `budget.refused`: the limit that refused it. Absent when the call matched no
    /// limit, which keeps the hashes of older records unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget: Option<RecordBudget>,
    /// For a decision on a call to a destructive tool: the run usage the policy saw
    /// (`context.usage`, run-limits design section 3.5), before this call. Absent for any other
    /// tool, and when the call was decided before usage was read (a lease denial), which keeps
    /// the hashes of older records unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<RecordUsage>,
    /// For a [`RecordKind::Search`] record: how many candidate tools the search evaluated and
    /// how many it returned as permitted. Absent on every other kind, which keeps the hashes of
    /// older records unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search: Option<SearchInfo>,
    /// For a [`RecordKind::RootToken`] record of an IdP intake under `[idps.id_jag_ceiling]`:
    /// which claims of the ID-JAG narrowed the root grant and a digest of their values
    /// (SR-126). Absent on every other record, an ID token's intake and an intake without the
    /// ceiling included, which keeps the hashes of older records unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_jag_ceiling: Option<CeilingInfo>,
    /// For an allowed [`RecordKind::Decision`] made by the MCP proxy: the kind of credential
    /// the proxy adds when it forwards the call to an upstream configured with one
    /// (`[upstreams.credential]`, ADR-0030), `bearer` or `header`. Never the value or the
    /// header name. Absent on a deny, on every other kind and when the upstream has no
    /// credential, which keeps the hashes of older records unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_credential: Option<String>,
    /// For the record a server appends when an operator acknowledged a single-writer latch
    /// (ADR-0038, tool `admin.audit.single_writer.acknowledge`): the foreign range the
    /// operator accepted. Absent on every other record, which keeps the hashes of older
    /// records unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub single_writer: Option<SingleWriterInfo>,
    /// The tenant whose audit chain holds the record (ADR-0039 section 6): set by the store
    /// on every record of a tenant's own chain, to the tenant's name. Absent on every record
    /// of the default chain, which keeps their bytes and hashes unchanged. A verifier refuses
    /// a record whose `tenant` is not the chain's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// For the two records that turn tenancy on for a store (ADR-0039 section 7): which step
    /// the record is and what it binds the platform chain and the default chain to. A member
    /// of record format 2 ([`RECORD_FORMAT_TENANCY`]): a store appends a record that carries
    /// it only when its readers must read format 2. Absent on every other record, which keeps
    /// their bytes and hashes unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenancy: Option<TenancyInfo>,
    /// For a `platform.access` record and the records that follow it: which tenant a
    /// platform admin was let in to, why, and until when (ADR-0039 section 4). A member of
    /// record format 2 ([`RECORD_FORMAT_TENANCY`]), as [`DecisionRecord::tenancy`]. Absent on
    /// every other record, which keeps their bytes and hashes unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<AccessInfo>,
    /// For a record of a data key or an index key taken into use (ADR-0040 section 2): the
    /// key's id and commitment, and the key that wrapped it. A member of record format 3
    /// ([`RECORD_FORMAT_SEALED`]). Absent on every other record, which keeps their bytes and
    /// hashes unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption: Option<EncryptionInfo>,
}

/// The record format of a record with no member of a later format: what every build reads.
pub const RECORD_FORMAT_FIRST: u32 = 1;

/// The record format of a record that carries [`DecisionRecord::tenancy`] or
/// [`DecisionRecord::access`]. A build reads it only when its reader version is at least this,
/// and a store holds such a record only when its `min_reader_version` is at least this, so a
/// build that cannot read it refuses the store rather than read the record wrong.
pub const RECORD_FORMAT_TENANCY: u32 = 2;

/// The record format of a sealed record, and of a clear record that carries
/// [`DecisionRecord::encryption`] (ADR-0040). A store holds either only when its
/// `min_reader_version` is at least this.
pub const RECORD_FORMAT_SEALED: u32 = 3;

impl DecisionRecord {
    /// The record format this record needs its readers to read: [`RECORD_FORMAT_SEALED`] when
    /// it carries [`DecisionRecord::encryption`], [`RECORD_FORMAT_TENANCY`] when it carries
    /// [`DecisionRecord::tenancy`] or [`DecisionRecord::access`], otherwise
    /// [`RECORD_FORMAT_FIRST`].
    pub fn format_version(&self) -> u32 {
        if self.encryption.is_some() {
            RECORD_FORMAT_SEALED
        } else if self.tenancy.is_some() || self.access.is_some() {
            RECORD_FORMAT_TENANCY
        } else {
            RECORD_FORMAT_FIRST
        }
    }
}

/// Which of the two records that turn tenancy on a record is (see [`TenancyInfo::step`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TenancyStep {
    /// The first record of the platform chain. It names the default chain's head as it was
    /// read just before.
    PlatformStart,
    /// The record of the default chain that says tenancy is on. It names the entry hash of
    /// the platform chain's first record.
    DefaultMark,
}

impl TenancyStep {
    /// The wire string, `platform_start` or `default_mark`.
    pub fn as_str(&self) -> &'static str {
        match self {
            TenancyStep::PlatformStart => "platform_start",
            TenancyStep::DefaultMark => "default_mark",
        }
    }
}

/// What a record that turns tenancy on says (see [`DecisionRecord::tenancy`]). The two records
/// name each other, so that neither chain can be swapped for one made later: the platform
/// chain's first record names the default chain's head, and the default chain's record names
/// the entry hash of the platform chain's first record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenancyInfo {
    /// Which of the two records this is.
    pub step: TenancyStep,
    /// The genesis hash of the platform chain (64 hex).
    pub platform_genesis: String,
    /// The key id that signs the platform chain.
    pub platform_kid: String,
    /// On the platform chain's first record: the seq of the default chain's head.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_head_seq: Option<u64>,
    /// On the platform chain's first record: the entry hash of that head (64 hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_head_hash: Option<String>,
    /// On the default chain's record: the entry hash of the platform chain's first record
    /// (64 hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_first_hash: Option<String>,
    /// SHA-256 (64 hex) of the store's tenancy marker as it was written.
    pub marker: String,
}

/// What a record of a platform admin's access to a tenant says (see
/// [`DecisionRecord::access`]). The tenant's record and the platform chain's record carry the
/// same member, with the ids of both.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessInfo {
    /// The tenant the access is to.
    pub tenant: String,
    /// Why the access was asked for, as the platform admin wrote it.
    pub reason: String,
    /// When the access ends.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    /// The id of the record in the tenant's chain.
    pub tenant_record_id: Uuid,
    /// The id of the record in the platform chain.
    pub platform_record_id: Uuid,
}

/// What the record of a data key or an index key says (see [`DecisionRecord::encryption`]). It
/// holds no key bytes: the commitment ties what is sealed under the key to that one key and
/// tells nothing about it (ADR-0040 section 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptionInfo {
    /// The key's id: the `dek` or `ix` that sealed records name.
    pub key_id: String,
    /// The key's commitment (64 hex).
    pub commitment: String,
    /// The backend of the key-encryption key (KEK) that wrapped it.
    pub kek_backend: String,
    /// The KEK's printable reference.
    pub kek_ref: String,
    /// The KEK version that wrapped it.
    pub kek_version: u32,
    /// The id of the node that made the key.
    pub node: String,
    /// The epoch of that node.
    pub epoch: u64,
    /// When the key went into use. The record's own time is when it was written, which is later
    /// for a record written again before a prune takes the first one from the log.
    #[serde(with = "time::serde::rfc3339")]
    pub made_at: OffsetDateTime,
}

/// What a single-writer acknowledgement record says (see [`DecisionRecord::single_writer`]):
/// where the latched server had left the head, where it found it, and the head the operator
/// acknowledged, which the next server went on from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SingleWriterInfo {
    /// The seq of the head the latched server had written last; absent when the marker could
    /// not be read and was removed as unreadable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_seq: Option<u64>,
    /// The entry hash of that head.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_hash: Option<String>,
    /// The seq of the head the server found instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub found_seq: Option<u64>,
    /// The entry hash of that head.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub found_hash: Option<String>,
    /// When the latch closed, as the marker said (RFC 3339).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latched_at: Option<String>,
    /// SHA-256 (hex) of a marker row that could not be read, which the operator removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unreadable_marker_sha256: Option<String>,
    /// The seq of the head when the operator acknowledged; 0 for an empty log.
    pub head_seq: u64,
    /// The entry hash of that head.
    pub head_hash: String,
    /// When the operator acknowledged (RFC 3339).
    pub acknowledged_at: String,
    /// The tenant whose audit chain the latch was found on, and whose head `head_seq` and
    /// `head_hash` are (ADR-0039 section 6); the record of the acknowledgement is in that
    /// chain. Absent for the default chain, so an acknowledgement of the default chain keeps
    /// its bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain: Option<String>,
}

/// What a [`RecordKind::Search`] record says about one action search (see
/// [`DecisionRecord::search`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SearchInfo {
    /// Candidate tools evaluated on this page.
    pub evaluated: u64,
    /// Of those, the tools returned as permitted (the answer's `page.count`).
    pub permitted: u64,
}

/// What a root token record says about the ID-JAG ceiling (see
/// [`DecisionRecord::id_jag_ceiling`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CeilingInfo {
    /// The ID-JAG claims that narrowed the root grant (`resource`, `scope`,
    /// `authorization_details`), in that order: the ones the ID-JAG carried with a value other
    /// than `null`. Empty when the ceiling applied but the ID-JAG carried none of them, so the
    /// root grant was kept as it is.
    pub claims: Vec<String>,
    /// SHA-256 (hex) of the RFC 8785 canonical JSON of an object mapping each name in
    /// `claims` to its full value in the verified ID-JAG ([`crate::digest::sha256_json`], as
    /// for `arguments_digest`). With no claims, the digest of `{}`.
    pub claims_digest: String,
}

impl CeilingInfo {
    /// The ceiling member for the claims `names` of the verified ID-JAG `claims`. A name the
    /// claims do not hold maps to `null`.
    pub fn new<'a>(
        names: impl IntoIterator<Item = &'a str>,
        claims: &serde_json::Map<String, serde_json::Value>,
    ) -> Self {
        let names: Vec<String> = names.into_iter().map(str::to_owned).collect();
        let values: serde_json::Map<String, serde_json::Value> = names
            .iter()
            .map(|n| {
                (
                    n.clone(),
                    claims.get(n).cloned().unwrap_or(serde_json::Value::Null),
                )
            })
            .collect();
        Self {
            claims_digest: crate::digest::sha256_json(&values),
            claims: names,
        }
    }
}

/// What a decision record says about run usage (see [`DecisionRecord::usage`]): the figures
/// Cedar saw as `context.usage`, before the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RecordUsage {
    /// Allowed calls of this server and tool in the run so far, all hops.
    pub calls: u64,
    /// Sum of the catalog's `amount` input over those calls; 0 when the catalog names none.
    pub amount: u64,
    /// The catalog's `destination` input value appeared in an earlier allowed call of this
    /// tool in the run.
    pub destination_seen: bool,
    /// The originating user's per-user windows of this tool (run limits phase 3), for the
    /// kinds a loaded policy reads. Absent when none is kept, so records written without
    /// windows hash as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_window: Option<RecordUserWindow>,
}

/// What a decision record says about the originating user's per-user windows of the called
/// tool (`context.usage.user_window`), before the call. Only the kinds the server keeps are
/// present.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RecordUserWindow {
    /// The UTC hour.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hour: Option<RecordWindow>,
    /// The UTC day.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub day: Option<RecordWindow>,
}

/// One per-user window as a decision record states it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RecordWindow {
    /// The window's start, Unix seconds UTC.
    pub start: i64,
    /// Allowed calls of the tool by any run of the user in the window.
    pub calls: u64,
    /// The sum of the catalog's `amount` input over those calls.
    pub amount: u64,
}

/// What a decision record says about run limits (see [`DecisionRecord::budget`]).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RecordBudget {
    /// Every counter the call was charged against, in the order of
    /// [`crate::limits::charges_for`]. Empty, and then omitted, on a `budget_exhausted` deny,
    /// which charged nothing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub charged: Vec<BudgetCharge>,
    /// On a `budget_exhausted` deny: the limit that refused the call. Omitted on every other
    /// record, so the hashes of older records do not change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<BudgetRefused>,
}

/// The limit that refused a `budget_exhausted` call (see [`RecordBudget::refused`]): which
/// limit, of which capability of which hop, what its counter held and what the call asked
/// for. The figures are counts or amounts, never an argument's value: `requested` is 1 for a
/// `calls` or `calls_per` limit, the summed amount for a `sum` limit, and for a `distinct`
/// limit the number of the call's values new to it (a list can bring several). When several
/// limits are met, the record names the first in [`crate::limits::charges_for`] order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetRefused {
    /// Position of the hop in the chain (0 is the root).
    pub hop: usize,
    /// Index of the capability in the hop's capability set.
    pub cap: usize,
    /// Which limit refused the call.
    pub kind: crate::limits::LimitKind,
    /// The argument a `sum`, `calls_per` or `distinct` limit counts; absent for `calls`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arg: Option<String>,
    /// The limit's `max`.
    pub max: u64,
    /// What the counter held before the call (for `distinct`, how many values it had seen).
    /// Unlike the denial's `data.limit.used`, it never counts values new earlier in the same
    /// call.
    pub used: u64,
    /// What the call would have added.
    pub requested: u64,
}

/// One counter a decision charged: which limit, of which capability of which hop, and what it
/// held after the charge. The hop is named by its position, not its lease id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetCharge {
    /// Position of the hop in the chain (0 is the root).
    pub hop: usize,
    /// Index of the capability in the hop's capability set.
    pub cap: usize,
    /// Which limit of the capability was charged.
    pub kind: crate::limits::LimitKind,
    /// The argument a `sum` or `calls_per` limit counts; absent for `calls`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arg: Option<String>,
    /// What the counter holds after this call.
    pub used_after: u64,
    /// The limit's `max`.
    pub max: u64,
}

/// What a record says about an approval (see [`DecisionRecord::approval`]). Every member but
/// `id` is optional and omitted when absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalInfo {
    /// The approval id (`approval_id` in the `-32008` error data).
    pub id: Uuid,
    /// Who stood behind the approval: `user` or `operator`. On a consuming decision and on a
    /// grant record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
    /// SHA-256 of the canonical `{server, tool, arguments}` the approval is bound to
    /// ([`ToolCall::call_hash`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_hash: Option<String>,
    /// When the approval stops being usable.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub expires_at: Option<OffsetDateTime>,
    /// Subject of the approver: the user's `sub`, or `urn:attenuo:admin` for an operator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver: Option<String>,
    /// How the approver authenticated: `id_token` or `admin_token`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// On a grant record: `grant` or `decline`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    /// On a consuming decision: `token` when the call presented a signed approval token.
    /// Omitted when the approval was found by the identical-retry lookup, so those records
    /// hash as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub presented: Option<String>,
    /// On an `approval_declined` decision: when the block on asking again for the call ends
    /// (the approval's `decided_at` plus `[approvals] decline_blocks_retry_seconds`). Omitted
    /// on every other record, so their hashes do not change.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub blocked_until: Option<OffsetDateTime>,
}

impl ApprovalInfo {
    /// Only the id; set the other members as needed.
    pub fn new(id: Uuid) -> Self {
        Self {
            id,
            by: None,
            call_hash: None,
            expires_at: None,
            approver: None,
            method: None,
            outcome: None,
            presented: None,
            blocked_until: None,
        }
    }
}

/// Label of an upstream result (output labelling, ADR-0009).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputLabel {
    /// The default for every upstream result: it may carry instructions an attacker placed
    /// there, so it taints the delegation run that read it.
    #[default]
    Untrusted,
    /// The deployment marked the tool's output trusted in the catalog (`output = "trusted"`).
    /// Recorded, but it does not taint the run.
    Trusted,
}

impl OutputLabel {
    /// The wire string, `untrusted` or `trusted`.
    pub fn as_str(&self) -> &'static str {
        match self {
            OutputLabel::Untrusted => "untrusted",
            OutputLabel::Trusted => "trusted",
        }
    }
}

/// What a [`RecordKind::ToolResult`] record says about one upstream result. No content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultInfo {
    /// SHA-256 (hex) of the RFC 8785 canonical JSON of the result: the JSON-RPC `result`
    /// member, or the `error` member for a JSON-RPC error.
    pub digest: String,
    /// Length in bytes of that canonical JSON.
    pub size: u64,
    /// The result was a JSON-RPC error from the upstream.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub error: bool,
    /// The label the result was given.
    pub label: OutputLabel,
    /// How many fingerprints of the result went into the run's span index for argument
    /// matching (ADR-0009 phase 2, [`crate::fingerprint`]). 0 for a trusted result, and in
    /// records written before phase 2.
    pub fingerprints: u64,
}

/// The labels a decision record carries (see [`DecisionRecord::labels`]).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RecordLabels {
    /// Audit `seq` of the `tool_result` records that tainted the run: the first untrusted
    /// result from each source (`<server>/<tool>`), in ascending order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tainted_by: Vec<u64>,
    /// Arguments of the call that count as untrusted (ADR-0009 phase 2): they matched an
    /// untrusted result of the run, or were not looked up ([`UntrustedKind::Unreadable`]). One
    /// entry per argument, result and kind, ordered by argument, then `seq`, then kind.
    /// Omitted when empty, so the hashes of records without matches do not change.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub untrusted_args: Vec<UntrustedArg>,
    /// How many more arguments of the call count as untrusted and have no entry in
    /// `untrusted_args`, which a record keeps a bounded number of. Omitted when 0.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub untrusted_args_left_out: u64,
    /// The run's span index may not hold all that the run's untrusted results held: one was
    /// cut when it was indexed, or taken out again to make room, or the run's state could not be
    /// read. An argument with no entry in `untrusted_args` may then still carry untrusted text.
    /// What the policies saw as `context.session.index_incomplete`. Omitted when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub index_incomplete: bool,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

impl RecordLabels {
    /// Nothing to record: no taint sources, no untrusted arguments, a complete span index.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// One argument that counts as untrusted: an entry of `labels.untrusted_args`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct UntrustedArg {
    /// The top-level argument name.
    pub arg: String,
    /// Audit `seq` of the `tool_result` record whose fingerprints the argument matched.
    /// Absent for [`UntrustedKind::Unreadable`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    /// How the argument came to count as untrusted.
    pub kind: UntrustedKind,
}

/// How an argument came to count as untrusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UntrustedKind {
    /// It contains a whole JSON string of the result.
    Leaf,
    /// It contains an entity (URL, host, email, IBAN, digits, path) of the result.
    Entity,
    /// It shares a winnowed k-gram with a long string of the result.
    Kgram,
    /// It could not be checked: it is too large to look up, or the span index could not be read
    /// (every unpinned argument with a fingerprint then). It counts as untrusted (fail closed).
    /// No `seq`.
    Unreadable,
}

impl UntrustedKind {
    /// The wire string: `leaf`, `entity`, `kgram` or `unreadable`.
    pub fn as_str(&self) -> &'static str {
        match self {
            UntrustedKind::Leaf => "leaf",
            UntrustedKind::Entity => "entity",
            UntrustedKind::Kgram => "kgram",
            UntrustedKind::Unreadable => "unreadable",
        }
    }
}

impl From<crate::fingerprint::FingerprintKind> for UntrustedKind {
    fn from(k: crate::fingerprint::FingerprintKind) -> Self {
        use crate::fingerprint::FingerprintKind;
        match k {
            FingerprintKind::Leaf => UntrustedKind::Leaf,
            FingerprintKind::Entity => UntrustedKind::Entity,
            FingerprintKind::Kgram => UntrustedKind::Kgram,
        }
    }
}

/// The chain id of `chain` (see [`DecisionRecord::chain_id`]).
pub fn chain_id_of(chain: &DelegationChain) -> Option<String> {
    chain.hops.first().map(|h| h.lease.0.clone())
}

impl DecisionRecord {
    /// Set the record's kind (the default from [`new`](Self::new) is [`RecordKind::Decision`]).
    /// Any kind but [`RecordKind::Decision`] drops [`DecisionRecord::upstream_credential`].
    pub fn with_kind(mut self, kind: RecordKind) -> Self {
        self.kind = kind;
        if kind != RecordKind::Decision {
            self.upstream_credential = None;
        }
        self
    }

    /// A [`RecordKind::Decision`] record of `decision` on `call` under `chain`, with a fresh id;
    /// the optional members start empty.
    pub fn new(
        at: OffsetDateTime,
        decision: Decision,
        reason: impl Into<String>,
        chain: &DelegationChain,
        call: &ToolCall,
        policy_ids: Vec<String>,
    ) -> Self {
        // Only an allow is forwarded, so only an allow says a credential is added.
        let upstream_credential = if decision.is_allow() {
            call.upstream_credential.clone()
        } else {
            None
        };
        Self {
            id: Uuid::new_v4(),
            at,
            kind: RecordKind::Decision,
            chain_id: chain_id_of(chain),
            decision,
            reason: reason.into(),
            originating_subject: chain.originating_user.subject.clone(),
            agents: chain.hops.iter().map(|h| h.agent.clone()).collect(),
            chain_depth: chain.depth(),
            chain_digest: chain.digest(),
            leases: chain.leases().into_iter().cloned().collect(),
            server: call.server.clone(),
            tool: call.tool.clone(),
            arguments_digest: call.arguments_digest(),
            session_id: call.session_id.clone(),
            policy_ids,
            policy_source: None,
            dpop_bound: call.dpop_bound,
            cert_bound: call.cert_bound,
            decision_id: None,
            result: None,
            labels: None,
            approval: None,
            budget: None,
            usage: None,
            search: None,
            id_jag_ceiling: None,
            upstream_credential,
            single_writer: None,
            tenant: None,
            tenancy: None,
            access: None,
            encryption: None,
        }
    }

    /// Attach what an action search evaluated and permitted ([`DecisionRecord::search`]).
    pub fn with_search(mut self, search: SearchInfo) -> Self {
        self.search = Some(search);
        self
    }

    /// Attach the ID-JAG ceiling of a root token intake ([`DecisionRecord::id_jag_ceiling`]).
    pub fn with_id_jag_ceiling(mut self, ceiling: CeilingInfo) -> Self {
        self.id_jag_ceiling = Some(ceiling);
        self
    }

    /// Attach the run's labels; empty labels leave the field absent.
    pub fn with_labels(mut self, labels: RecordLabels) -> Self {
        self.labels = (!labels.is_empty()).then_some(labels);
        self
    }

    /// The [`RecordKind::ToolResult`] record of a message the upstream sent to the client on
    /// its own (a request or a notification), `message` as [`ResultCall::upstream_message`]
    /// names it. It answers no call, so it has no `decision_id`.
    pub fn upstream_message(at: OffsetDateTime, message: &ResultCall, result: ResultInfo) -> Self {
        let mut record = Self::tool_result(at, message, Uuid::nil(), result);
        record.decision_id = None;
        record
    }

    /// The [`RecordKind::Decision`] record that says messages `message`'s upstream sent on its
    /// own to the run were withheld, over the run's budget of recorded messages
    /// ([`REASON_UPSTREAM_MESSAGES_WITHHELD`]): `deny`, the chain and the message's bounded
    /// name as [`DecisionRecord::upstream_message`] would name them, no `decision_id` and no
    /// `result`.
    pub fn upstream_messages_withheld(at: OffsetDateTime, message: &ResultCall) -> Self {
        let mut record = Self::upstream_message(
            at,
            message,
            ResultInfo {
                digest: String::new(),
                size: 0,
                error: false,
                label: OutputLabel::Untrusted,
                fingerprints: 0,
            },
        );
        record.kind = RecordKind::Decision;
        record.decision = Decision::Deny;
        record.reason = REASON_UPSTREAM_MESSAGES_WITHHELD.to_owned();
        record.result = None;
        record
    }

    /// The [`RecordKind::ToolResult`] record for the upstream's answer to `call`, which was
    /// allowed by decision `decision_id`. It names the chain and the call as the decision
    /// record does.
    pub fn tool_result(
        at: OffsetDateTime,
        call: &ResultCall,
        decision_id: Uuid,
        result: ResultInfo,
    ) -> Self {
        let names = &call.chain;
        Self {
            id: Uuid::new_v4(),
            at,
            kind: RecordKind::ToolResult,
            chain_id: names.chain_id.clone(),
            decision: Decision::Allow,
            reason: REASON_TOOL_RESULT.to_owned(),
            originating_subject: names.originating_subject.clone(),
            agents: names.agents.clone(),
            chain_depth: names.chain_depth,
            chain_digest: names.chain_digest.clone(),
            leases: names.leases.clone(),
            server: call.server.clone(),
            tool: call.tool.clone(),
            arguments_digest: call.arguments_digest.clone(),
            session_id: call.session_id.clone(),
            policy_ids: Vec::new(),
            policy_source: None,
            dpop_bound: call.dpop_bound,
            cert_bound: call.cert_bound,
            decision_id: Some(decision_id),
            result: Some(result),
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
}

/// What a [`RecordKind::ToolResult`] record says of the chain a call was made under: the run,
/// the user, the agent and lease of each hop, and the chain's digest. Not the capabilities,
/// which the digest covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChainNames {
    /// [`DecisionRecord::chain_id`].
    pub chain_id: Option<String>,
    /// [`DecisionRecord::originating_subject`].
    pub originating_subject: String,
    /// [`DecisionRecord::agents`].
    pub agents: Vec<AgentId>,
    /// [`DecisionRecord::chain_depth`].
    pub chain_depth: usize,
    /// [`DecisionRecord::chain_digest`].
    pub chain_digest: String,
    /// [`DecisionRecord::leases`].
    pub leases: Vec<LeaseId>,
}

impl ChainNames {
    /// The names of `chain`, as a record of a decision under it holds them.
    pub fn of(chain: &DelegationChain) -> Self {
        Self {
            chain_id: chain_id_of(chain),
            originating_subject: chain.originating_user.subject.clone(),
            agents: chain.hops.iter().map(|h| h.agent.clone()).collect(),
            chain_depth: chain.depth(),
            chain_digest: chain.digest(),
            leases: chain.leases().into_iter().cloned().collect(),
        }
    }
}

/// An allowed call as its [`RecordKind::ToolResult`] record names it: the names of its chain
/// and of the call, and the digest of its arguments, not the arguments. What a proxy keeps of
/// a call while it waits for the answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultCall {
    /// The chain the call was made under, shared by the calls of one request.
    pub chain: std::sync::Arc<ChainNames>,
    /// [`ToolCall::server`].
    pub server: String,
    /// [`ToolCall::tool`].
    pub tool: String,
    /// [`ToolCall::arguments_digest`].
    pub arguments_digest: String,
    /// [`ToolCall::session_id`].
    pub session_id: Option<String>,
    /// [`ToolCall::dpop_bound`].
    pub dpop_bound: bool,
    /// [`ToolCall::cert_bound`].
    pub cert_bound: bool,
}

impl ResultCall {
    /// `call` made under the chain named `chain`.
    pub fn new(chain: std::sync::Arc<ChainNames>, call: &ToolCall) -> Self {
        Self {
            chain,
            server: call.server.clone(),
            tool: call.tool.clone(),
            arguments_digest: call.arguments_digest(),
            session_id: call.session_id.clone(),
            dpop_bound: call.dpop_bound,
            cert_bound: call.cert_bound,
        }
    }

    /// `call` made under `chain`.
    pub fn of(chain: &DelegationChain, call: &ToolCall) -> Self {
        Self::new(std::sync::Arc::new(ChainNames::of(chain)), call)
    }

    /// A message that upstream `server` sent to a client of the chain named `chain` on its own
    /// (a request or a notification, with string `method`), as its record names it: `tool` is
    /// the method when it is an MCP method name ([`crate::names::is_method_name`]) or one of
    /// [`crate::names::SERVER_TO_CLIENT_METHODS`] (`ping` has no `/`), else [`OTHER_METHOD`],
    /// so the upstream cannot name a tool or write a name of any length. The server bounds it
    /// further: a method that is neither in that list nor a catalog entry of the upstream is
    /// recorded as [`OTHER_METHOD`] too. No arguments: the digest is that of `{}`, as for the
    /// proxy's own refusals.
    pub fn upstream_message(
        chain: std::sync::Arc<ChainNames>,
        server: &str,
        method: &str,
        session_id: Option<&str>,
        dpop_bound: bool,
        cert_bound: bool,
    ) -> Self {
        let tool = if crate::names::is_method_name(method)
            || crate::names::is_server_to_client_method(method)
        {
            method
        } else {
            OTHER_METHOD
        };
        Self {
            chain,
            server: server.to_owned(),
            tool: tool.to_owned(),
            arguments_digest: crate::digest::sha256_json(&serde_json::json!({})),
            session_id: session_id.map(str::to_owned),
            dpop_bound,
            cert_bound,
        }
    }

    /// This message named as `tool` instead (the server's bound on the names a message is
    /// recorded under).
    pub fn named(&self, tool: &str) -> Self {
        Self {
            tool: tool.to_owned(),
            ..self.clone()
        }
    }
}

/// The one name every message an upstream sent on its own is recorded under (its record's
/// `tool`, its run label's source `<server>/(other method)`) when its method is neither one of
/// [`crate::names::SERVER_TO_CLIENT_METHODS`] nor a catalog entry of that upstream, so an
/// upstream cannot make a run hold more labels by sending more method names. No call name
/// looks like it.
pub const OTHER_METHOD: &str = "(other method)";

/// `reason` of the [`RecordKind::Decision`] record (`deny`, no `decision_id`) that says the
/// proxy withheld messages an upstream sent on its own because the run's budget of recorded
/// messages for that upstream was used up for the minute
/// ([`DecisionRecord::upstream_messages_withheld`]). At most one such record per run, upstream
/// and minute.
pub const REASON_UPSTREAM_MESSAGES_WITHHELD: &str = "upstream_messages_withheld";

/// `reason` of every [`RecordKind::ApprovalRequest`] record.
pub const REASON_APPROVAL_REQUESTED: &str = "approval_requested";
/// `reason` of an [`RecordKind::ApprovalGrant`] record that granted the approval.
pub const REASON_APPROVAL_GRANTED: &str = "approval_granted";
/// `reason` of an [`RecordKind::ApprovalGrant`] record that declined the approval, and of a
/// deny decision that refused to ask again for a call the same holder had declined less than
/// `[approvals] decline_blocks_retry_seconds` ago (ADR-0029); that record's `approval` names
/// the declined approval and `blocked_until`.
pub const REASON_APPROVAL_DECLINED: &str = "approval_declined";
/// `reason` of a decision that refused a presented approval token (`params._meta
/// ["dev.attenuo/approval"]`, AuthZEN `context.approval_token`): its signature, type or expiry
/// does not verify, it is bound to another run, hop, call or key, or the approval it names is
/// not granted any more (consumed, declined, expired, or its lease revoked). A deny.
pub const REASON_APPROVAL_INVALID: &str = "approval_invalid";
/// `reason` of a decision that refused to open (or join) an approval because the request did
/// not prove the proof-of-possession binding of the calling hop's token (ADR-0033): a PEP's
/// unsigned AuthZEN chain for a hop whose token is bound to a DPoP key or TLS client
/// certificate, or whose lease was issued before the server recorded token bindings. The
/// policy gates the call; no approval is opened, so no unbound twin of the hop's own approval
/// exists. A deny.
pub const REASON_APPROVAL_HOLDER_REQUIRED: &str = "approval_holder_required";

/// `reason` of every [`RecordKind::ToolResult`] record.
pub const REASON_TOOL_RESULT: &str = "tool_result";

/// `reason` of every [`RecordKind::Search`] record: an AuthZEN action search was answered.
pub const REASON_SEARCH_ANSWERED: &str = "search_answered";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::OriginatingUser;

    fn chain() -> DelegationChain {
        DelegationChain {
            originating_user: OriginatingUser {
                subject: "user:a".into(),
                issuer: "https://idp.example".into(),
                authenticated_at: OffsetDateTime::UNIX_EPOCH,
                attributes: Default::default(),
            },
            hops: Vec::new(),
        }
    }

    /// A record with nothing left out has neither member, so a reader that does not know them
    /// still checks it.
    #[test]
    fn labels_name_what_was_left_out_only_when_something_was() {
        let of = |l: &RecordLabels| serde_json::to_value(l).unwrap();
        let mut labels = RecordLabels {
            tainted_by: vec![4],
            ..RecordLabels::default()
        };
        assert_eq!(of(&labels), serde_json::json!({"tainted_by": [4]}));
        labels.untrusted_args_left_out = 2;
        labels.index_incomplete = true;
        let v = serde_json::json!({
            "tainted_by": [4], "untrusted_args_left_out": 2, "index_incomplete": true
        });
        assert_eq!(of(&labels), v);
        assert_eq!(serde_json::from_value::<RecordLabels>(v).unwrap(), labels);
        for only in [
            RecordLabels {
                untrusted_args_left_out: 1,
                ..RecordLabels::default()
            },
            RecordLabels {
                index_incomplete: true,
                ..RecordLabels::default()
            },
        ] {
            assert!(!only.is_empty());
        }
        assert!(RecordLabels::default().is_empty());
    }

    /// A result record names the chain and the call as the decision on that call does,
    /// though the proxy keeps only their names and the digest of the arguments.
    #[test]
    fn a_result_record_names_what_the_decision_named() {
        let at = OffsetDateTime::UNIX_EPOCH;
        let mut c = chain();
        c.hops.push(crate::chain::Hop {
            agent: AgentId::new("agent:a"),
            capabilities: crate::capability::CapabilitySet::new(),
            issued_at: at,
            expires_at: at,
            lease: LeaseId::new("lease-a"),
        });
        let call = ToolCall::new(
            "github",
            "read_file",
            serde_json::json!({"path": "a", "n": 1.5}),
        )
        .with_session("tag")
        .with_upstream_credential(Some("bearer"));
        let info: ResultInfo = serde_json::from_value(serde_json::json!({
            "digest": "ab", "size": 1, "label": "trusted", "fingerprints": 0
        }))
        .unwrap();
        let mut want =
            DecisionRecord::new(at, Decision::Allow, REASON_TOOL_RESULT, &c, &call, vec![])
                .with_kind(RecordKind::ToolResult);
        want.decision_id = Some(Uuid::nil());
        want.result = Some(info.clone());
        let mut got =
            DecisionRecord::tool_result(at, &ResultCall::of(&c, &call), Uuid::nil(), info);
        got.id = want.id;
        assert_eq!(
            serde_json::to_value(&got).unwrap(),
            serde_json::to_value(&want).unwrap()
        );
    }

    /// ADR-0030: only an allowed decision says the proxy adds a credential; a deny, a result
    /// record and any other kind never do.
    #[test]
    fn only_an_allowed_decision_names_the_upstream_credential() {
        let at = OffsetDateTime::UNIX_EPOCH;
        let call = ToolCall::new("github", "read_file", serde_json::json!({}))
            .with_upstream_credential(Some("bearer"));
        let allow =
            DecisionRecord::new(at, Decision::Allow, "policy_allow", &chain(), &call, vec![]);
        assert_eq!(allow.upstream_credential.as_deref(), Some("bearer"));
        let deny = DecisionRecord::new(at, Decision::Deny, "policy_deny", &chain(), &call, vec![]);
        assert_eq!(deny.upstream_credential, None);
        let result = DecisionRecord::tool_result(
            at,
            &ResultCall::of(&chain(), &call),
            Uuid::nil(),
            serde_json::from_value(serde_json::json!({
                "digest": "ab", "size": 1, "label": "trusted", "fingerprints": 0
            }))
            .unwrap(),
        );
        assert_eq!(result.upstream_credential, None);
        let grant = allow.clone().with_kind(RecordKind::ApprovalGrant);
        assert_eq!(grant.upstream_credential, None);
        assert_eq!(
            allow
                .with_kind(RecordKind::Decision)
                .upstream_credential
                .as_deref(),
            Some("bearer")
        );
        // Never read from input: a call as a client could send it carries none.
        let sent: ToolCall = serde_json::from_value(serde_json::json!({
            "server": "github", "tool": "read_file", "upstream_credential": "bearer"
        }))
        .unwrap();
        assert_eq!(sent.upstream_credential, None);
        assert!(!serde_json::to_string(&call)
            .unwrap()
            .contains("upstream_credential"));
    }

    fn admin_record() -> DecisionRecord {
        let mut r = DecisionRecord::new(
            OffsetDateTime::UNIX_EPOCH,
            Decision::Allow,
            "admin_action",
            &chain(),
            &ToolCall::new("attenuo", "admin.operators.reload", serde_json::json!({})),
            vec![],
        )
        .with_kind(RecordKind::Admin);
        r.id = Uuid::from_u128(7);
        r
    }

    fn tenancy() -> TenancyInfo {
        TenancyInfo {
            step: TenancyStep::PlatformStart,
            platform_genesis: "a".repeat(64),
            platform_kid: "platform-1".into(),
            default_head_seq: Some(41230),
            default_head_hash: Some("b".repeat(64)),
            platform_first_hash: None,
            marker: "c".repeat(64),
        }
    }

    fn access() -> AccessInfo {
        AccessInfo {
            tenant: "acme".into(),
            reason: "ticket 12".into(),
            expires_at: OffsetDateTime::UNIX_EPOCH + time::Duration::hours(1),
            tenant_record_id: Uuid::from_u128(1),
            platform_record_id: Uuid::from_u128(2),
        }
    }

    /// A record without the members of format 2 is written exactly as before they existed:
    /// neither key is present and the canonical bytes are the ones pinned here, so every
    /// record a store with tenancy off writes keeps its hash.
    #[test]
    fn a_record_without_the_format_2_members_keeps_its_bytes() {
        let r = admin_record();
        assert_eq!(r.format_version(), RECORD_FORMAT_FIRST);
        let text = crate::jcs::to_string(&r).unwrap();
        assert_eq!(
            text,
            "{\"agents\":[],\"arguments_digest\":\
             \"44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a\",\
             \"at\":\"1970-01-01T00:00:00Z\",\"chain_depth\":0,\"chain_digest\":\
             \"1715d774927527c04b4165e91c68b9bd8d372e331b6291f4ddedef372acbb230\",\
             \"decision\":\"allow\",\"id\":\"00000000-0000-0000-0000-000000000007\",\
             \"kind\":\"admin\",\"leases\":[],\"originating_subject\":\"user:a\",\
             \"reason\":\"admin_action\",\"server\":\"attenuo\",\
             \"tool\":\"admin.operators.reload\"}"
        );
        assert!(!text.contains("tenancy") && !text.contains("access"));
        let back: DecisionRecord = serde_json::from_str(&text).unwrap();
        assert_eq!(back, r);
    }

    /// Each member of format 2 alone makes the record format 2, and both are written under
    /// their names with exactly the members the design gives, and read back the same.
    #[test]
    fn the_format_2_members_round_trip_and_raise_the_format() {
        let mut platform = admin_record();
        platform.tenancy = Some(tenancy());
        assert_eq!(platform.format_version(), RECORD_FORMAT_TENANCY);
        let v = serde_json::to_value(&platform).unwrap();
        let mut keys: Vec<&str> = v["tenancy"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "default_head_hash",
                "default_head_seq",
                "marker",
                "platform_genesis",
                "platform_kid",
                "step"
            ]
        );
        assert_eq!(v["tenancy"]["step"], "platform_start");
        let back: DecisionRecord = serde_json::from_value(v).unwrap();
        assert_eq!(back, platform);

        let mut mark = admin_record();
        mark.tenancy = Some(TenancyInfo {
            step: TenancyStep::DefaultMark,
            default_head_seq: None,
            default_head_hash: None,
            platform_first_hash: Some("d".repeat(64)),
            ..tenancy()
        });
        let v = serde_json::to_value(&mark).unwrap();
        assert_eq!(v["tenancy"]["step"], TenancyStep::DefaultMark.as_str());
        assert!(v["tenancy"].get("default_head_seq").is_none());
        assert_eq!(serde_json::from_value::<DecisionRecord>(v).unwrap(), mark);

        let mut granted = admin_record();
        granted.access = Some(access());
        assert_eq!(granted.format_version(), RECORD_FORMAT_TENANCY);
        let v = serde_json::to_value(&granted).unwrap();
        assert_eq!(
            v["access"],
            serde_json::json!({
                "tenant": "acme",
                "reason": "ticket 12",
                "expires_at": "1970-01-01T01:00:00Z",
                "tenant_record_id": "00000000-0000-0000-0000-000000000001",
                "platform_record_id": "00000000-0000-0000-0000-000000000002",
            })
        );
        assert_eq!(
            serde_json::from_value::<DecisionRecord>(v).unwrap(),
            granted
        );
    }

    /// A step this build does not know is not read as one it knows: the record does not
    /// decode, so a store refuses the row rather than read it wrong.
    #[test]
    fn an_unknown_tenancy_step_does_not_decode() {
        let mut v = serde_json::to_value({
            let mut r = admin_record();
            r.tenancy = Some(tenancy());
            r
        })
        .unwrap();
        v["tenancy"]["step"] = "platform_stop".into();
        assert!(serde_json::from_value::<DecisionRecord>(v).is_err());
    }
}

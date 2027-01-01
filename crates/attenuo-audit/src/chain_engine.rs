//! The rules of the hash chain that do not depend on the store: how a batch of records is
//! chained and how far the log may run past its newest signed checkpoint (ADR-0035, as
//! amended by ADR-0037 section 6), what the checkpoint signer owes and how a signed checkpoint
//! is stored, and how a prune checks its guards and writes its record and anchor (ADR-0015). A
//! store runs them over its own transactions through the small traits [`ChainTx`],
//! [`CheckpointTx`] and [`PruneTx`]; the SQLite store implements them on `BEGIN IMMEDIATE`
//! transactions (`sqlite/log.rs`, `sqlite/retention.rs`).
//!
//! **No signature is made inside a transaction.** An append batch signs nothing: it chains and
//! inserts the records that fit under the bound ([`append_in`]) and the store commits them.
//! The checkpoints are signed after the commit, by the store's signer, which derives what is
//! owed from the store alone ([`owed_in`]), signs with no lock held, and stores each signature
//! with [`store_signed`] in a transaction of its own. A prune signs its "before" checkpoint and
//! its anchor before its transaction ([`prune_prepare`], [`prune_sign`]) and checks every
//! guard and every signed value again inside it ([`prune_commit`]); its "after" checkpoint is
//! signed afterwards, by the signer, like any other.
//!
//! The engine opens and commits nothing. The store opens the transactions and commits what
//! the engine leaves in them, so the transaction scope and the durability of the commit stay
//! the store's: the SQLite store keeps its write gate, commits every signed checkpoint at
//! `synchronous=FULL` (SR-50), and calls its hooks after that commit. What the engine decides,
//! it decides the same way for every store: the entries and their hashes, the bound and the
//! slack, which checkpoint is owed and with which bytes, the order of the prune's guards and
//! their errors.

use std::time::{Duration, Instant};

use attenuo_core::digest::sha256_json;
use attenuo_core::{DecisionRecord, TenantId};
use serde_json::Value;
use time::OffsetDateTime;

use crate::chain::ChainRef;
use crate::checkpoint::{
    check_prune_record, verify_with_checkpoints_in, Anchor, BadAnchor, Checkpoint, CheckpointKeys,
    SignedVerifyReport, Start,
};
use crate::error::{AuditError, SealingFault};
use crate::log::{canonical_record_json, entry_hash_from_json, AuditEntry};
use crate::prune::{AnchorState, PruneExpect, PruneGuard, PruneLimits, PruneOutcome, StoredAnchor};
use crate::record_seal::is_key_record;
use crate::seal::{entry_hash_sealed, RecordEnvelope};
use crate::sealed_log::header_record;

#[cfg(test)]
pub(crate) mod memory;

/// The longest one signature may take (a checkpoint or an anchor), and the longest an append
/// at the bound waits for the signer (ADR-0035, as amended by ADR-0037 section 6). Every
/// signature is asked with this budget from the moment it is asked
/// ([`attenuo_token::DetachedSigner::within`]), and none is asked inside a transaction or
/// under the write gate, so a slow external signer holds no lock a revocation waits for. A
/// prune asks two signatures before its transaction, so the appends queued behind it wait for
/// at most twice this. A key file signs at once and never comes near it.
pub const SIGNING_BUDGET: Duration = Duration::from_millis(2500);

/// The most [`checkpoint_slack`] can be.
pub const CHECKPOINT_SLACK_MAX: u64 = 64;

/// `min(64, every)`: how far past the ordinary bound the log takes the records appended with
/// [`AuditLog::append_with_slack`](crate::AuditLog::append_with_slack) that are
/// [`slack_eligible`], and how far past `every` the ordinary bound is. Fixed, not
/// configurable. See [`ordinary_tail_limit`] and [`slack_tail_limit`].
pub fn checkpoint_slack(every: u64) -> u64 {
    every.min(CHECKPOINT_SLACK_MAX)
}

/// With automatic checkpoints every `every` entries (not 0), an ordinary append never leaves
/// this many or more entries past the newest checkpoint: `every + min(64, every)`. The records
/// that would are refused, after one wait for the signer of at most [`SIGNING_BUDGET`]. At
/// the default `every` of 1000 an ordinary append stops at 1,063 unsigned entries. The records
/// of [`held_to_no_bound`] are not ordinary ones.
pub fn ordinary_tail_limit(every: u64) -> u64 {
    every.saturating_add(checkpoint_slack(every))
}

/// With automatic checkpoints every `every` entries (not 0), no record held to a bound leaves
/// this many or more entries past the newest checkpoint: `every + 2 x min(64, every)`. Only a
/// batch made of [`slack_eligible`] records appended with the slack may go past
/// [`ordinary_tail_limit`], and
/// only up to this; and in an encrypted chain the record of a key taken into use
/// ([`crate::record_seal`]), whichever append the key was needed for. The record of an
/// acknowledgement, and in an encrypted chain what goes before it, is held to no bound, and
/// neither are the records of [`held_to_no_bound`]. At the default `every` of 1000 that is at
/// most 1,127 unsigned entries, and one more for each record held to no bound.
pub fn slack_tail_limit(every: u64) -> u64 {
    ordinary_tail_limit(every).saturating_add(checkpoint_slack(every))
}

/// The tools of the records
/// [`AuditLog::append_with_slack`](crate::AuditLog::append_with_slack) takes past the
/// ordinary bound: an operator's lease revocation, keys reload, an operators or agents
/// reload that only removes or narrows entries, a withdrawal of the delegated token keys
/// (ADR-0041), the deactivate and the delete of a console account by the identity provider,
/// and a change and the delete of a group of such accounts that signed someone out, all
/// defensive or recovery actions that have
/// taken effect before their record is written; and a new leader's promotion record when its
/// configuration is the old leader's ([`PROMOTE_TOOL`], ADR-0037 section 2). Only allowed
/// records of server `attenuo` (the server's own) of these tools and kinds, made by an
/// operator, qualify ([`slack_eligible`]).
pub const SLACK_TOOLS: [&str; 10] = [
    "admin.lease.revoke",
    "admin.keys.reload",
    "admin.operators.reload",
    "admin.agents.reload",
    "admin.keys.withdraw",
    PROMOTE_TOOL,
    ACCOUNT_DEACTIVATE_TOOL,
    ACCOUNT_DELETE_TOOL,
    GROUP_CHANGE_TOOL,
    GROUP_DELETE_TOOL,
];

/// The tool of the record that the identity provider ended a console account's access
/// (ADR-0045 section 8).
pub const ACCOUNT_DEACTIVATE_TOOL: &str = "admin.console.accounts.deactivate";

/// The tool of the record that the identity provider deleted a console account.
pub const ACCOUNT_DELETE_TOOL: &str = "admin.console.accounts.delete";

/// The tool of the record that the identity provider changed a group of console accounts.
pub const GROUP_CHANGE_TOOL: &str = "admin.console.groups.change";

/// The tool of the record that the identity provider deleted a group of console accounts.
pub const GROUP_DELETE_TOOL: &str = "admin.console.groups.delete";

/// The `reason` of an [`ACCOUNT_DEACTIVATE_TOOL`] or a [`GROUP_CHANGE_TOOL`] record for a call
/// that was refused and took the access away all the same (ADR-0045 section 7).
pub const ACCOUNT_REFUSED_CALL: &str = "refused_call_ended_access";

/// The tool of a new leader's promotion record (ADR-0037 section 2, takeover step 4). The
/// server's takeover writes it (PR 7b-2a, `attenuo_server::cluster_status`). It may use the
/// slack only when the record says that no configuration digest differs from the old
/// leader's ([`PROMOTE_NO_DRIFT`]).
pub const PROMOTE_TOOL: &str = "cluster.promote";

/// The `reason` of a promotion record ([`PROMOTE_TOOL`]) whose new leader found every
/// configuration digest equal to the old leader's, so that it enforces exactly what the old
/// one did. Only such a record may use the checkpoint slack; a promotion with a digest that
/// differs is recorded with reason `admin_action`, is record first, and never uses the slack.
pub const PROMOTE_NO_DRIFT: &str = "promote_no_config_drift";

/// The reason of every other slack-eligible record.
const ADMIN_ACTION: &str = "admin_action";

/// The reason of the record of a lease revocation that revoked leases and then failed.
const ADMIN_ACTION_UNFINISHED: &str = "admin_action_unfinished";

/// The subject of `[admin] token` in the audit log; a named operator's is this, `:`, and its
/// name. Under the reserved `urn:attenuo:` prefix, which no user can have.
const ADMIN_SUBJECT: &str = "urn:attenuo:admin";

/// Whether `record` may use the checkpoint slack: an allowed record of server `attenuo`, made
/// by an operator (subject `urn:attenuo:admin` or `urn:attenuo:admin:<name>`), that is
///
/// - a lease revocation: kind `lease_revoke`, tool `admin.lease.revoke`, reason
///   `admin_action`, or `admin_action_unfinished` for one that revoked leases and then failed;
/// - a keys, operators or agents reload, or a withdrawal of the delegated token keys: kind
///   `admin`, its tool in [`SLACK_TOOLS`], reason `admin_action`;
/// - the end of a console account's access by the identity provider: kind `admin`, tool
///   [`ACCOUNT_DEACTIVATE_TOOL`] with reason `admin_action` or [`ACCOUNT_REFUSED_CALL`], or
///   [`ACCOUNT_DELETE_TOOL`] with reason `admin_action`;
/// - a change of a group of console accounts, with the tool [`GROUP_CHANGE_TOOL`] and either of
///   these reasons, or its delete ([`GROUP_DELETE_TOOL`]) with reason `admin_action`;
/// - a promotion: kind `admin`, tool [`PROMOTE_TOOL`], reason [`PROMOTE_NO_DRIFT`] and no
///   other (a promotion recorded with `admin_action` had a configuration digest that differs).
///
/// A check on the record itself, behind the choice of
/// [`AuditLog::append_with_slack`](crate::AuditLog::append_with_slack) by the caller.
pub fn slack_eligible(record: &DecisionRecord) -> bool {
    use attenuo_core::{Decision, RecordKind};
    let by_operator = record
        .originating_subject
        .strip_prefix(ADMIN_SUBJECT)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(':'));
    let tool = record.tool.as_str();
    record.server == "attenuo"
        && record.decision == Decision::Allow
        && by_operator
        && match record.kind {
            RecordKind::LeaseRevoke => {
                tool == SLACK_TOOLS[0]
                    && [ADMIN_ACTION, ADMIN_ACTION_UNFINISHED].contains(&record.reason.as_str())
            }
            RecordKind::Admin if tool == PROMOTE_TOOL => record.reason == PROMOTE_NO_DRIFT,
            RecordKind::Admin if [ACCOUNT_DEACTIVATE_TOOL, GROUP_CHANGE_TOOL].contains(&tool) => {
                [ADMIN_ACTION, ACCOUNT_REFUSED_CALL].contains(&record.reason.as_str())
            }
            RecordKind::Admin => SLACK_TOOLS[1..].contains(&tool) && record.reason == ADMIN_ACTION,
            _ => false,
        }
}

/// Whether `subject` can be a platform operator's: `urn:attenuo:admin`,
/// `urn:attenuo:admin:<name>`, or `urn:attenuo:admin:oidc:<digest>` of a console sign-in. The
/// token of an operator of a tenant other than the default is
/// `urn:attenuo:admin:t:<tenant>:<name>`, which is refused. No name and no digest holds a `:`, so
/// a platform operator named `t` or `oidc` has neither of the longer forms.
///
/// A subject does not say everything: a console sign-in has one subject whatever the place of
/// its role, and the default tenant's operators have the plain forms. So this shuts out the
/// tokens of the other tenants' operators and no more. That only the platform writes these
/// records is kept by the routes, which take the platform's scope only.
fn is_platform_operator(subject: &str) -> bool {
    let Some(rest) = subject.strip_prefix(ADMIN_SUBJECT) else {
        return false;
    };
    let Some(name) = rest.strip_prefix(':') else {
        return rest.is_empty();
    };
    let name = name.strip_prefix("oidc:").unwrap_or(name);
    !name.is_empty() && !name.contains(':')
}

/// The tool of the record that a key which signed the newest checkpoint of a chain is trusted no
/// more, where the record of no keys reload says it.
pub const KEY_DROP_TOOL: &str = "admin.keys.drop_audit_key";

/// The subject of a [`KEY_DROP_TOOL`] record that a server writes for a setting of its config
/// file, not for a request.
pub const CONFIG_SUBJECT: &str = "urn:attenuo:operator:config";

/// Whether `record` is the [`KEY_DROP_TOOL`] record of a setting of the config file, on any chain
/// but the platform's. The new key signs the chain only after it: an append of it starts no
/// signer, and it is [`held_to_no_bound`].
pub(crate) fn is_key_drop_of_config(record: &DecisionRecord) -> bool {
    record.tool == KEY_DROP_TOOL
        && record.decision == attenuo_core::Decision::Allow
        && record.reason == ADMIN_ACTION
        && record.server == "attenuo"
        && record.kind == attenuo_core::RecordKind::Admin
        && record.originating_subject == CONFIG_SUBJECT
        && record.tenant.as_deref() != Some(attenuo_core::tenant::PLATFORM)
}

/// Whether `record` is written whatever the unsigned tail of its chain, because the chain can
/// have no signer when it is due, and no wait would end:
///
/// - the default chain's record of turning tenancy on, as [`crate::enable::enable_record`] makes
///   it. It is due in a takeover, before the new leader's keys are in force, and the node does
///   not lead without it. The platform chain's record of the same step is an ordinary one: it is
///   the first entry of its chain and fits under every bound;
/// - the records of a tenant's retire on the tenant's own chain
///   ([`TOOL_TENANT_RETIRED`](crate::TOOL_TENANT_RETIRED)): the `allow` with reason
///   `admin_action` or [`TENANT_RETIRED_UNSIGNED`](crate::TENANT_RETIRED_UNSIGNED), and the
///   `deny` with reason [`TENANT_NOT_RETIRED`](crate::TENANT_NOT_RETIRED) that corrects it when
///   the retire was not made. A tenant is retired while it is disabled, and the chain of a disabled tenant has no
///   keys;
/// - the allowed record of a retired name served again
///   ([`TOOL_TENANT_NAME_REUSED`](crate::TOOL_TENANT_NAME_REUSED)), reason `admin_action`, on
///   the tenant's own chain. It is due before the tenants reload that serves the name gives the
///   chain its keys;
/// - the record that a key of the chain is trusted no more, for a setting of the config file
///   ([`KEY_DROP_TOOL`], subject [`CONFIG_SUBJECT`]), on every chain but the platform's. It is
///   due before the new key signs the chain. A start or a tenants reload writes one for a chain
///   whose newest checkpoint is of a key the setting names, and then has the head signed, so
///   there is a second one only when the head could not be signed.
///
/// The records of a tenant's chain are of server `attenuo` and kind `admin`, with a subject a
/// platform operator can have: the token of a tenant's own operator does not qualify. The same
/// records on the platform chain are ordinary ones, since that chain has its own signer.
///
/// No agent and no unauthenticated caller can cause one. Each is one entry past whatever the
/// tail was. The default chain's is written once in the life of a store. A retire that is made
/// writes one entry, and each try that fails writes at most two, the `allow` and its `deny`. A
/// reuse writes one for each confirmation an operator gives, since a record that was written
/// changes the chain and makes its confirmation stale. So the worst case is
/// `slack_tail_limit(every) - 1` entries and these, with no fixed number for the tries. The next
/// checkpoint covers them all.
///
/// In an encrypted chain the record of a key taken into use goes before the first record sealed
/// under the key, and that one is held to [`slack_tail_limit`]. A record that needs it is not
/// helped past that limit. No server seals a tenant's chain yet.
///
/// A check on the record itself, so that every store holds it to the same and no caller
/// chooses.
pub fn held_to_no_bound(record: &DecisionRecord) -> bool {
    use attenuo_core::Decision;
    if is_key_drop_of_config(record) {
        return true;
    }
    let on_own_chain = record
        .tenant
        .as_deref()
        .is_some_and(|t| t != attenuo_core::tenant::PLATFORM);
    let reasons: &[&str] = match (record.tool.as_str(), &record.decision) {
        (crate::TOOL_TENANT_RETIRED, Decision::Allow) => {
            &[ADMIN_ACTION, crate::TENANT_RETIRED_UNSIGNED]
        }
        (crate::TOOL_TENANT_NAME_REUSED, Decision::Allow) => &[ADMIN_ACTION],
        (crate::TOOL_TENANT_RETIRED, Decision::Deny) => &[crate::TENANT_NOT_RETIRED],
        _ => return crate::enable::is_default_mark(record),
    };
    on_own_chain
        && record.server == "attenuo"
        && record.kind == attenuo_core::RecordKind::Admin
        && reasons.contains(&record.reason.as_str())
        && is_platform_operator(&record.originating_subject)
}

/// What [`append_in`] needs of one write transaction on the chain, and what the signer needs
/// to store a checkpoint ([`store_checkpoint`]). Every call reads or writes inside that
/// transaction; nothing is visible to others until the store commits it, and nothing of it is
/// kept when the store rolls it back.
pub(crate) trait ChainTx {
    /// `(seq, entry_hash)` of the newest entry, for chaining the next one. With no entry,
    /// the largest seq the store still names (a prune's record, or the newest checkpoint,
    /// whichever is larger), so that no seq is given twice; `(0, GENESIS_HASH)` for a log
    /// never written.
    ///
    /// # Errors
    ///
    /// A store fault, or [`AuditError::Corrupt`] for a stored seq that is not a seq.
    fn head_link(&mut self) -> Result<(u64, String), AuditError>;

    /// The seq of the newest checkpoint, 0 for none.
    ///
    /// # Errors
    ///
    /// A store fault.
    fn newest_checkpoint_seq(&mut self) -> Result<u64, AuditError>;

    /// The first seq this store signs a checkpoint at: `v2_from_seq` of an imported tenant
    /// chain, whose imported section only the source signed; 0 for every other chain.
    ///
    /// # Errors
    ///
    /// A store fault.
    fn first_signed_seq(&mut self) -> Result<u64, AuditError> {
        Ok(0)
    }

    /// The tenant of an imported chain and the stored text of its import marker, read in this
    /// transaction. [`append_in`] asks for it only while an imported chain holds no record of
    /// its own section. `None` (the default) refuses the append.
    ///
    /// # Errors
    ///
    /// A store fault.
    fn imported_by(&mut self) -> Result<Option<ImportedBy>, AuditError> {
        Ok(None)
    }

    /// Insert `entry`, whose record serializes to `record_json`.
    ///
    /// # Errors
    ///
    /// A store fault, including a seq or an entry hash that is stored already.
    fn insert_entry(&mut self, entry: &AuditEntry, record_json: &str) -> Result<(), AuditError>;

    /// The checkpoint stored at `seq`, if any. On Postgres, only one whose signature
    /// verifies under a key the handle trusts (`postgres/trust.rs`): the runtime role may
    /// insert checkpoint rows.
    ///
    /// # Errors
    ///
    /// A store fault.
    fn checkpoint_at(&mut self, seq: u64) -> Result<Option<Checkpoint>, AuditError>;

    /// Insert `cp` unless a checkpoint at its seq is stored already (SQLite `INSERT OR
    /// IGNORE`, Postgres `ON CONFLICT (seq) DO NOTHING`): `true` when this call inserted it.
    /// [`store_checkpoint`] reads the stored row when it did not.
    ///
    /// # Errors
    ///
    /// A store fault.
    fn insert_checkpoint_if_absent(&mut self, cp: &Checkpoint) -> Result<bool, AuditError>;

    /// The store's `min_reader_version` (`audit_meta`), read in this transaction: the record
    /// format every build that may open the store reads. [`append_in`] asks for it only when a
    /// record of the batch needs a later format than the first, so an ordinary append reads
    /// nothing more.
    ///
    /// # Errors
    ///
    /// A store fault, or [`AuditError::Storage`] for a value that is missing or not a version.
    fn min_reader_version(&mut self) -> Result<u32, AuditError>;
}

/// Whose import an imported chain is ([`ChainTx::imported_by`]).
pub(crate) struct ImportedBy {
    /// The chain's tenant.
    pub(crate) tenant: TenantId,
    /// The stored text of the import marker, `None` without one.
    pub(crate) marker: Option<String>,
}

/// Whether the chain of `tx` is an imported one that holds no record of its own section yet.
///
/// # Errors
///
/// A store fault.
pub(crate) fn awaits_import_record<T: ChainTx + ?Sized>(tx: &mut T) -> Result<bool, AuditError> {
    let first = tx.first_signed_seq()?;
    Ok(first > 0 && tx.head_link()?.0 < first)
}

/// The rule of an imported chain's first own record, checked in the transaction that would
/// write `records` onto `head`: it is the `tenant.import` record its import marker names, and
/// no other `tenant.import` record follows it in the chain. A chain that was not imported is
/// not looked at further.
///
/// # Errors
///
/// The refusals of [`crate::tenant_import::check_first_own_record`]; a store fault.
fn import_gate<T: ChainTx + ?Sized>(
    tx: &mut T,
    records: &[Item],
    head: (u64, &str),
) -> Result<(), AuditError> {
    let first_own = tx.first_signed_seq()?;
    if first_own == 0 || records.is_empty() {
        return Ok(());
    }
    let mut later = records;
    if head.0 < first_own {
        let by = tx.imported_by()?;
        let first = &records[0].record;
        crate::tenant_import::check_first_own_record(by.as_ref(), first, head, first_own)?;
        later = &records[1..];
    }
    later.iter().try_for_each(|i| {
        crate::tenant_import::refuse_another_import_record(std::slice::from_ref(&i.record))
    })
}

/// What the signer needs beyond [`ChainTx`]: the entries it signs and the newest anchor.
pub(crate) trait CheckpointTx: ChainTx {
    /// The entry at `seq`, decoded and checked against its columns, if it is stored.
    ///
    /// # Errors
    ///
    /// A store fault, or [`AuditError::Corrupt`] for a row that does not decode.
    fn entry(&mut self, seq: u64) -> Result<Option<AuditEntry>, AuditError>;

    /// The newest anchor (the largest `through_seq`), if any. On Postgres, the newest one
    /// whose signature verifies under a key the handle trusts (`postgres/trust.rs`).
    ///
    /// # Errors
    ///
    /// A store fault.
    fn newest_anchor(&mut self) -> Result<Option<StoredAnchor>, AuditError>;

    /// The first sealed entry in `(after, through]`, if any. Asked through [`first_sealed`] or
    /// [`look_for_sealed`], which read the store's reader version first.
    ///
    /// # Errors
    ///
    /// A store fault.
    fn first_sealed_row(&mut self, after: u64, through: u64) -> Result<Option<u64>, AuditError>;
}

/// The first sealed entry in `(after, through]`, if any: none, and no row read, while the
/// store's `min_reader_version` is below the format of sealed records, since its triggers
/// refuse such a row until then.
///
/// # Errors
///
/// A store fault.
pub(crate) fn first_sealed<T: CheckpointTx + ?Sized>(
    tx: &mut T,
    after: u64,
    through: u64,
) -> Result<Option<u64>, AuditError> {
    if after >= through || tx.min_reader_version()? < attenuo_core::RECORD_FORMAT_SEALED {
        return Ok(None);
    }
    tx.first_sealed_row(after, through)
}

/// The most rows one step of [`holds_sealed`] looks at.
const SEALED_LOOK_ROWS: u64 = 10_000;

/// What one step of [`holds_sealed`] found ([`look_for_sealed`]).
pub(crate) enum SealedLook {
    /// The answer for the whole range.
    Answer(bool),
    /// None in the rows after this seq; those through it are still to be looked at.
    Through(u64),
}

/// One step of [`holds_sealed`]: the newest rows of `from..=through` that the chain holds, at
/// most [`SEALED_LOOK_ROWS`] of them. On Postgres its reads are one transaction. On SQLite they
/// need not be: the reader version and the head only grow, and a row does not change.
///
/// # Errors
///
/// A store fault.
pub(crate) fn look_for_sealed<T: CheckpointTx + ?Sized>(
    tx: &mut T,
    from: u64,
    through: u64,
) -> Result<SealedLook, AuditError> {
    if tx.min_reader_version()? < attenuo_core::RECORD_FORMAT_SEALED {
        return Ok(SealedLook::Answer(false));
    }
    let through = through.min(tx.head_link()?.0);
    let before = from.saturating_sub(1);
    let after = before.max(through.saturating_sub(SEALED_LOOK_ROWS));
    if after >= through {
        return Ok(SealedLook::Answer(false));
    }
    Ok(if tx.first_sealed_row(after, through)?.is_some() {
        SealedLook::Answer(true)
    } else if after <= before {
        SealedLook::Answer(false)
    } else {
        SealedLook::Through(after)
    })
}

/// Whether `from..=through` holds a sealed entry, a step at a time from its end, each `step`
/// apart from the others ([`look_for_sealed`] with the seq the step gets): a long range in
/// the clear holds no connection and no snapshot for the whole look. The rows of a chain do not
/// change, so the steps say one thing together. Past the first sealed entry of a chain nearly
/// every entry is sealed, so the end of the range answers soonest.
///
/// # Errors
///
/// Those of `step`.
pub(crate) fn holds_sealed(
    through: u64,
    mut step: impl FnMut(u64) -> Result<SealedLook, AuditError>,
) -> Result<bool, AuditError> {
    let mut through = through;
    loop {
        match step(through)? {
            SealedLook::Answer(holds) => return Ok(holds),
            SealedLook::Through(seq) => through = seq,
        }
    }
}

/// Who answers for the sealed entries under a checkpoint that is owed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SealedRun {
    /// Nobody: the store has no keys for the chain. A checkpoint over one is refused
    /// ([`refuse_unopened`]).
    Refuse,
    /// The caller, which opens them before it signs ([`crate::opening::open_through`]).
    Opened,
}

/// `Err` when a checkpoint at `entry` would cover a sealed entry that no checkpoint covers yet,
/// itself or one before it: a checkpoint says that the server opened every sealed entry under
/// it (ADR-0040 section 2), and nothing here opens one. What an imported section holds is the
/// source's to have signed, so it is not looked at.
/// Not asked of a chain whose sealed entries the caller opens ([`SealedRun::Opened`]).
///
/// # Errors
///
/// [`AuditError::Sealing`] naming the sealed entry; a store fault. The entry holds together, so
/// this is not [`AuditError::Corrupt`]: the pass is tried again, and goes on once the store has
/// the keys.
pub(crate) fn refuse_unopened<T: CheckpointTx + ?Sized>(
    tx: &mut T,
    entry: &AuditEntry,
    sealed: SealedRun,
) -> Result<(), AuditError> {
    if sealed == SealedRun::Opened {
        return Ok(());
    }
    let sealed = if entry.is_sealed() {
        Some(entry.seq)
    } else {
        // On an imported chain this is never below the end of the imported section.
        let covered = tx.newest_checkpoint_seq()?;
        first_sealed(tx, covered, entry.seq)?
    };
    match sealed {
        Some(seq) => Err(AuditError::Sealing {
            kind: SealingFault::Unavailable,
            detail: format!(
                "the audit entry at seq {seq} is sealed, and the log has no keys to open it with \
                 before a checkpoint covers it"
            ),
        }),
        None => Ok(()),
    }
}

/// What a prune needs beyond [`CheckpointTx`].
pub(crate) trait PruneTx: CheckpointTx {
    /// `Err` while a checkpoint or anchor of the imported section of the chain does not verify
    /// under the keys the store trusts for the chain ([`crate::chains::imported_unverified`],
    /// refused with [`crate::chains::imported_unverified_refused`]): [`prune_prepare`] refuses
    /// every prune then, on every store, so that nothing the store cannot check is deleted. A
    /// chain that is not imported, and the default chain, have nothing to check. No default:
    /// each store says what it does.
    ///
    /// # Errors
    ///
    /// [`AuditError::ChainNotServed`]; a store fault.
    fn refuse_imported_unverified(&mut self) -> Result<(), AuditError>;

    /// The anchor of the prune through `through`, if there is one.
    ///
    /// # Errors
    ///
    /// A store fault.
    fn anchor_at(&mut self, through: u64) -> Result<Option<StoredAnchor>, AuditError>;

    /// The oldest anchor whose prune is still [`AnchorState::Deleting`], if any.
    ///
    /// # Errors
    ///
    /// A store fault. On Postgres also an error when the newest anchor row, or that one,
    /// does not verify under a key the handle trusts: no prune runs past it.
    fn deleting_anchor(&mut self) -> Result<Option<StoredAnchor>, AuditError>;

    /// `(entry_hash, at)` of the entry at `seq` as stored (`at` as RFC 3339 text), read
    /// without decoding the record.
    ///
    /// # Errors
    ///
    /// A store fault.
    fn entry_link(&mut self, seq: u64) -> Result<Option<(String, String)>, AuditError>;

    /// The first entry in `(floor, through]` written after `cutoff`, with its time: what the
    /// age guard refuses. By default only the entry at `through` is looked at, as on SQLite,
    /// whose one writer stamps the times in the order of the seqs. Postgres looks at every
    /// entry in the range: the runtime role can append rows of any time (ADR-0037's update of
    /// PR 6), so the boundary's time says nothing of the rows below it.
    ///
    /// # Errors
    ///
    /// A store fault, or a stored time that does not parse.
    fn first_too_recent(
        &mut self,
        floor: u64,
        through: u64,
        cutoff: OffsetDateTime,
    ) -> Result<Option<(u64, OffsetDateTime)>, AuditError> {
        let _ = floor;
        let Some((_, at)) = self.entry_link(through)? else {
            return Ok(None);
        };
        let at = parse_time(&at)?;
        Ok((at > cutoff).then_some((through, at)))
    }

    /// The first seq of any delegation chain whose root lease is still in the registry.
    ///
    /// # Errors
    ///
    /// A store fault.
    fn live_run_seq(&mut self) -> Result<Option<u64>, AuditError>;

    /// The `[[audit.export]]` sink that holds a prune back most with the head at `head`, and
    /// the seq it lets a prune reach; `None` when no sink is active (ADR-0036).
    ///
    /// # Errors
    ///
    /// A store fault.
    fn export_prune_bound(&mut self, head: u64) -> Result<Option<(u64, String)>, AuditError>;

    /// Count as dropped, on every active `[[audit.export]]` cursor below `through`, the
    /// records a prune through `through` (whose entry hash is `through_hash`) removes before
    /// the sink delivered them, and move the cursor to `through` (ADR-0036).
    ///
    /// # Errors
    ///
    /// A store fault.
    fn record_prune_drops(
        &mut self,
        through: u64,
        through_hash: &str,
        now: OffsetDateTime,
    ) -> Result<(), AuditError>;

    /// Insert a signed anchor in `state`, not yet shipped.
    ///
    /// # Errors
    ///
    /// A store fault, including an anchor through that seq that is stored already.
    fn insert_anchor(&mut self, anchor: &Anchor, state: AnchorState) -> Result<(), AuditError>;

    /// Called after each of the steps 1 to 6 of the prune's transaction (guards, "before"
    /// checkpoint, record, anchor check, an empty step where the "after" checkpoint was
    /// signed before ADR-0037, anchor row), so that a test can fail the transaction there.
    ///
    /// # Errors
    ///
    /// Only the failure a test asks for.
    fn after_prune_step(&mut self, step: u8) -> Result<(), AuditError> {
        let _ = step;
        Ok(())
    }
}

/// Store `cp`, signed outside the transaction, or find the checkpoint stored at its seq:
/// `(stored, true)` when this call inserted it, `(stored, false)` when another caller had
/// (the stored row is used and its hook has run already).
///
/// # Errors
///
/// [`AuditError::Corrupt`] when a checkpoint stored at that seq names another head hash: the
/// two cannot both be right, so neither is used. A store fault otherwise.
pub(crate) fn store_checkpoint<T: ChainTx + ?Sized>(
    tx: &mut T,
    cp: &Checkpoint,
) -> Result<(Checkpoint, bool), AuditError> {
    if tx.insert_checkpoint_if_absent(cp)? {
        return Ok((cp.clone(), true));
    }
    match tx.checkpoint_at(cp.seq)? {
        Some(stored) if stored.head_hash == cp.head_hash => Ok((stored, false)),
        Some(_) => Err(AuditError::Corrupt {
            seq: cp.seq,
            detail: fault::STORED_CONFLICT.into(),
        }),
        // `INSERT OR IGNORE` ignores more than a taken key; nothing stored is a failure.
        None => Err(AuditError::Storage(format!(
            "the checkpoint at seq {} was neither inserted nor found",
            cp.seq
        ))),
    }
}

/// One record on its way into a chain: in the clear, or sealed already. A store seals before it
/// takes a lock or opens a transaction (`record_seal.rs`), so nothing here seals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Item {
    /// The record as its writer made it. The rules that look at a record (the slack, an
    /// import's first record) look at this one, also when what is stored is sealed. Of a sealed
    /// record read back from `audit_pending`, only what its header says.
    pub(crate) record: DecisionRecord,
    sealed: Option<Sealed>,
}

/// What is stored of a sealed record.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Sealed {
    envelope: Box<RecordEnvelope>,
    /// The envelope's header, as a record.
    header: DecisionRecord,
}

impl From<DecisionRecord> for Item {
    /// An item stored in the clear.
    fn from(record: DecisionRecord) -> Self {
        Self {
            record,
            sealed: None,
        }
    }
}

impl Item {
    /// `record`, stored as `envelope`.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] when the header does not read, or is not of that record.
    pub(crate) fn sealed(
        record: DecisionRecord,
        envelope: RecordEnvelope,
    ) -> Result<Self, AuditError> {
        let mut item = Self::of_envelope(envelope)?;
        if (item.record.id, &item.record.tenant) != (record.id, &record.tenant) {
            return Err(AuditError::Storage(
                "a sealed record's header names another record".into(),
            ));
        }
        item.record = record;
        Ok(item)
    }

    /// A record of which only the envelope is known.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] when its header does not read.
    pub(crate) fn of_envelope(envelope: RecordEnvelope) -> Result<Self, AuditError> {
        let header = header_record(envelope.header())
            .map_err(|e| AuditError::Storage(format!("a sealed record's header: {e}")))?;
        Ok(Self {
            record: header.clone(),
            sealed: Some(Sealed {
                envelope: Box::new(envelope),
                header,
            }),
        })
    }

    /// Whether what is stored is sealed.
    pub(crate) fn is_sealed(&self) -> bool {
        self.sealed.is_some()
    }

    /// Whether it is the record of a key taken into use.
    pub(crate) fn is_key_record(&self) -> bool {
        !self.is_sealed() && is_key_record(&self.record)
    }

    /// The canonical JSON the store keeps, which the chain hashes.
    pub(crate) fn stored_json(&self) -> String {
        match &self.sealed {
            Some(s) => s.envelope.to_json(),
            None => canonical_record_json(&self.record),
        }
    }

    /// Whether the record may use the slack: as [`slack_eligible`], and the record of a key
    /// taken into use, which goes before a sealed record that may.
    fn may_slack(&self) -> bool {
        slack_eligible(&self.record) || self.is_key_record()
    }

    /// Whether the record is taken whatever the unsigned tail ([`held_to_no_bound`]).
    fn is_unbounded(&self) -> bool {
        held_to_no_bound(&self.record)
    }

    /// The record format its readers need.
    pub(crate) fn format_version(&self) -> u32 {
        if self.is_sealed() {
            attenuo_core::RECORD_FORMAT_SEALED
        } else {
            self.record.format_version()
        }
    }

    /// The entry of this item at `seq`, its stored text, and what [`Item::back`] needs beside
    /// the entry.
    fn chain(self, seq: u64, prev_hash: String) -> (AuditEntry, String, Option<DecisionRecord>) {
        let json = self.stored_json();
        match self.sealed {
            None => {
                let hash = entry_hash_from_json(seq, &prev_hash, &json);
                (
                    AuditEntry::clear(seq, prev_hash, self.record, hash),
                    json,
                    None,
                )
            }
            Some(Sealed { envelope, header }) => {
                let hash = entry_hash_sealed(seq, &prev_hash, &envelope);
                (
                    AuditEntry::sealed_with(seq, prev_hash, header, envelope, hash),
                    json,
                    Some(self.record),
                )
            }
        }
    }

    /// The item an entry was made of; `record` is what [`Item::chain`] gave beside it.
    fn back(entry: AuditEntry, record: Option<DecisionRecord>) -> Self {
        let (stored, envelope) = entry.into_parts();
        match envelope {
            None => stored.into(),
            Some(envelope) => Self {
                record: record.unwrap_or_else(|| stored.clone()),
                sealed: Some(Sealed {
                    envelope,
                    header: stored,
                }),
            },
        }
    }
}

/// A batch [`append_in`] left in the transaction, ready to commit.
pub(crate) struct Appended {
    /// One entry per record taken, in order: the longest prefix of the batch that fits under
    /// the bound.
    pub(crate) entries: Vec<AuditEntry>,
    /// For each entry, its record as its writer made it when the entry is sealed: for
    /// [`Appended::into_items`].
    unsealed: Vec<Option<DecisionRecord>>,
    /// The records past that prefix, in order, of which nothing was written: they would have
    /// taken the log to its bound ([`ordinary_tail_limit`], [`slack_tail_limit`]).
    pub(crate) rest: Vec<Item>,
    /// The seq of the head after the batch (the head before it when nothing was taken).
    pub(crate) head: u64,
    /// A checkpoint is owed after this commit (a multiple of `every` past the newest
    /// checkpoint is at or below the head): the store wakes its signer.
    pub(crate) owes: bool,
    /// The newest checkpoint's seq, as the batch read it: `head - last` is the unsigned tail
    /// right after this commit.
    pub(crate) last: u64,
    /// The newest multiple of `every` among the entries taken, with its hash, when there is
    /// one: what the signer is handed to check the row against before it signs it.
    pub(crate) boundary: Option<(u64, String)>,
}

impl Appended {
    /// The whole batch back, in order, for a store that rolled the transaction back.
    pub(crate) fn into_items(self) -> Vec<Item> {
        let taken = self.entries.into_iter().zip(self.unsealed);
        let mut back: Vec<Item> = taken.map(|(e, r)| Item::back(e, r)).collect();
        back.extend(self.rest);
        back
    }
}

/// How far past the newest checkpoint a batch of [`append_in`] may go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Bound {
    /// [`ordinary_tail_limit`].
    Ordinary,
    /// [`slack_tail_limit`], when every record of the batch is [`slack_eligible`] (a batch uses
    /// the slack whole or not at all).
    Slack,
    /// No bound: the record of an acknowledgement and what goes before it, on SQLite. The rows
    /// it accepts may be more than the bound, and nothing is signed before it is written.
    Unbounded,
}

impl Bound {
    /// The bound of an append that asked for the slack, or did not.
    pub(crate) fn of(slack: bool) -> Self {
        if slack {
            Self::Slack
        } else {
            Self::Ordinary
        }
    }
}

/// Why [`append_in`] left nothing to commit: the error, and the records back, in order. The
/// store rolls the transaction back.
pub(crate) type AppendFailure = (AuditError, Vec<Item>);

/// Chain onto the head of `tx` and insert the longest prefix of `records` that keeps the log
/// under its bound; the store then commits. Signs nothing.
///
/// With automatic checkpoints (`every` set and not 0) the bound is counted from the newest
/// checkpoint `last`: a record that would be entry `s` is taken only while `s - last` is below
/// the limit that `bound` names. The records past the prefix come back in [`Appended::rest`],
/// unwritten. A batch made of records [`held_to_no_bound`] alone is taken whole, whatever the
/// tail and `bound`; in a batch with any other record they are held as the others are, and
/// [`append_batch`] then tries them alone. Without `every` nothing is bounded, and nothing is a
/// boundary.
///
/// The record format gate comes first: when a record needs readers of a later format than the
/// first ([`DecisionRecord::format_version`], and every sealed one), the store's
/// `min_reader_version` is read and a record above it refuses the whole batch
/// ([`AuditError::FormatGate`]), before anything is read or written for it. So no store holds a
/// record that a build it still lets open cannot read.
///
/// Then, in order: the head link is read, and an imported chain's first own record is held to
/// its import marker ([`import_gate`]); then the newest checkpoint seq (only with `every`);
/// each record taken is serialized once, canonically (the same text is hashed and stored; of a
/// sealed record, its envelope), chained and inserted. The first error ends the batch.
pub(crate) fn append_in<T: ChainTx + ?Sized>(
    tx: &mut T,
    mut records: Vec<Item>,
    every: Option<u64>,
    bound: Bound,
) -> Result<Appended, AppendFailure> {
    if let Err(e) = format_gate(tx, &records) {
        return Err((e, records));
    }
    let (mut seq, mut prev_hash) = match tx.head_link() {
        Ok(h) => h,
        Err(e) => return Err((e, records)),
    };
    if let Err(e) = import_gate(tx, &records, (seq, &prev_hash)) {
        return Err((e, records));
    }
    // Read whenever checkpoints are kept (`every = 0` too): `head - last` is the unsigned
    // tail the store reports, which a head checkpoint of the timer shortens as well.
    let last = match every.map(|_| tx.newest_checkpoint_seq()).transpose() {
        Ok(last) => last.unwrap_or(0),
        Err(e) => return Err((e, records)),
    };
    let every = every.filter(|e| *e > 0);
    // How many records fit: entry `s` is taken while `s - last < limit`.
    let unbounded = bound == Bound::Unbounded || records.iter().all(Item::is_unbounded);
    let take = match every.filter(|_| !unbounded) {
        None => records.len(),
        Some(every) => {
            let limit = if bound == Bound::Slack && records.iter().all(Item::may_slack) {
                slack_tail_limit(every)
            } else {
                ordinary_tail_limit(every)
            };
            let highest = last.saturating_add(limit).saturating_sub(1);
            usize::try_from(highest.saturating_sub(seq))
                .unwrap_or(usize::MAX)
                .min(records.len())
        }
    };
    let rest = records.split_off(take);
    let mut jsons: Vec<String> = Vec::with_capacity(records.len());
    let mut entries: Vec<AuditEntry> = Vec::with_capacity(records.len());
    let mut unsealed = Vec::with_capacity(records.len());
    for record in records {
        seq += 1;
        let (entry, json, kept) = record.chain(seq, prev_hash);
        prev_hash = entry.entry_hash.clone();
        jsons.push(json);
        entries.push(entry);
        unsealed.push(kept);
    }
    let written = entries
        .iter()
        .zip(&jsons)
        .try_for_each(|(entry, json)| tx.insert_entry(entry, json));
    let owes = every.is_some_and(|every| seq - seq % every > last);
    let boundary = every.and_then(|every| {
        entries
            .iter()
            .rev()
            .find(|e| e.seq % every == 0)
            .map(|e| (e.seq, e.entry_hash.clone()))
    });
    let appended = Appended {
        entries,
        unsealed,
        rest,
        head: seq,
        owes,
        last,
        boundary,
    };
    match written {
        Ok(()) => Ok(appended),
        Err(e) => Err((e, appended.into_items())),
    }
}

/// The format gate of [`append_in`]: nothing is read for a batch of records of the first
/// format.
fn format_gate<T: ChainTx + ?Sized>(tx: &mut T, records: &[Item]) -> Result<(), AuditError> {
    if records
        .iter()
        .all(|r| r.format_version() <= attenuo_core::RECORD_FORMAT_FIRST)
    {
        return Ok(());
    }
    let min = tx.min_reader_version()?;
    records
        .iter()
        .try_for_each(|r| crate::log::check_format(r.format_version(), min))
}

/// A commit of one record handed back no entry. A commit returns one entry per record, so this
/// does not happen; if it ever did, the caller gets a storage error instead of a panic on the
/// request path.
pub(crate) fn no_entry_for_record() -> AuditError {
    AuditError::Storage("an append of one record returned no entry".into())
}

/// What one transaction of [`append_batch`] commits: the entries of the prefix it wrote and
/// the records refused at the bound (see [`append_in`]), or why it did not commit, or may not
/// have.
pub(crate) type Committed = Result<(Vec<AuditEntry>, Vec<Item>), CommitFailure>;

/// Why a transaction of [`append_batch`] wrote nothing it can vouch for (ADR-0037 section 10).
#[derive(Debug)]
pub(crate) enum CommitFailure {
    /// Nothing of it is in the store: it failed before its commit and rolled back (a
    /// statement, a constraint, a latch, the `BEGIN`), so its records may be committed again.
    /// The error, and the records back, in order.
    NotCommitted(AuditError, Vec<Item>),
    /// Its commit was sent and failed: an I/O error, a full disk, a lost connection or a busy
    /// timeout at the commit itself. The store looked the transaction's first record id up
    /// before answering ([`settle_commit`]); it is absent only when the transaction was left
    /// open and rolled back. It is never
    /// committed again, whole or record by record: that could store a record id twice.
    Uncertain(Uncertain),
}

impl From<AppendFailure> for CommitFailure {
    fn from((e, records): AppendFailure) -> Self {
        CommitFailure::NotCommitted(e, records)
    }
}

/// A commit whose outcome was open, as its store settled it ([`CommitFailure::Uncertain`]).
#[derive(Debug)]
pub(crate) struct Uncertain {
    /// What the lookup of the first record id found.
    pub(crate) outcome: Outcome,
    /// The commit's own error.
    pub(crate) error: AuditError,
    /// How many records the transaction held (its entries, in order).
    pub(crate) written: usize,
    /// How many records past them were refused at the bound and never in the transaction.
    pub(crate) rest: usize,
}

/// What a store found when it looked up the first record id of a transaction whose commit
/// failed with its outcome open ([`settle_commit`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// The record is in the store: the transaction committed, every record of it. `ours`:
    /// the row is the first entry the transaction wrote (same seq and entry hash), so the
    /// store treats the commit as it treats any other (hands its rows over to the signer).
    Committed {
        /// The row found is the transaction's own first entry.
        ours: bool,
    },
    /// The transaction was left open and rolled back, and the record is not there: nothing
    /// of the transaction committed.
    Absent,
    /// The lookup gave no answer, or found nothing after the store ended the transaction
    /// itself: the transaction may be durable or not.
    Unknown,
}

/// The rule of ADR-0037 section 10 for a commit whose outcome was open, the same for every
/// store: `found` is the store's lookup of the first record id of `entries` (the entries the
/// transaction wrote; Postgres passes its last entry alone), as `(seq, entry_hash)` of the
/// row that holds it, and `left_open` says
/// whether the store's transaction was still open right after the failed commit (the store
/// then rolled it back before the lookup, and the lookup fails if it could not).
///
/// - A row means the transaction committed. A transaction commits whole, so its first record
///   stands for all of them.
/// - No row means absent only when the transaction was left open and the store rolled it
///   back: nothing of it can be durable. When the store ended the transaction itself (an I/O
///   error, a full disk), no row says nothing about the disk: the batch may have reached it
///   and come back at the next recovery. The outcome stays unknown.
/// - A lookup that failed leaves the outcome unknown.
pub(crate) fn settle_commit(
    entries: &[AuditEntry],
    left_open: bool,
    found: Result<Option<(u64, String)>, AuditError>,
) -> Outcome {
    let Some(first) = entries.first() else {
        // Nothing was in the transaction: nothing can have committed.
        return Outcome::Absent;
    };
    match found {
        Ok(Some((seq, hash))) => Outcome::Committed {
            ours: seq == first.seq && hash == first.entry_hash,
        },
        Ok(None) if left_open => Outcome::Absent,
        Ok(None) | Err(_) => Outcome::Unknown,
    }
}

/// The error of a record of a transaction whose commit failed with its outcome open, as its
/// store settled it (`error` is the commit's own): [`AuditError::OutcomeUnknown`] unless the
/// lookup showed the transaction absent.
pub(crate) fn uncertain_error(outcome: Outcome, error: &AuditError) -> AuditError {
    match outcome {
        Outcome::Committed { .. } => AuditError::OutcomeUnknown { found: true },
        Outcome::Unknown => AuditError::OutcomeUnknown { found: false },
        Outcome::Absent => not_committed(error),
    }
}

/// The error of a record that is confirmed absent after a commit failed: its caller may undo
/// what it charged, as for any other failed append.
pub(crate) fn not_committed(e: &AuditError) -> AuditError {
    AuditError::Storage(format!(
        "the audit commit failed and its batch is not in the log (its first record id was \
         looked up): {e}"
    ))
}

/// One result per record of a transaction whose commit was uncertain: the records it held
/// fail with [`AuditError::OutcomeUnknown`] unless the lookup showed them absent, and the
/// records refused at the bound, never in it, fail as not committed.
fn refuse_uncertain(u: Uncertain, out: &mut Vec<Result<AuditEntry, AuditError>>) {
    out.extend((0..u.written).map(|_| Err(uncertain_error(u.outcome, &u.error))));
    out.extend((0..u.rest).map(|_| Err(not_committed(&u.error))));
}

/// Commit `records` in order, as one transaction when possible; one result per record.
///
/// `commit` runs one transaction (the store's, over [`append_in`]) of the records it is given,
/// the flag saying whether that transaction may use the checkpoint slack. The whole batch may
/// use the slack only when every record in it may (`slack[i]` for `records[i]`).
///
/// - The prefix under the bound commits. While records are left over (the log is at its
///   bound), `wait` is called (the store asks its signer for the checkpoints owed and waits
///   for them, holding no lock, within one [`SIGNING_BUDGET`] for the whole batch) and the
///   rest is committed again as one transaction.
/// - Once `wait` fails (the signer gave nothing, or the budget is spent), what is left is
///   tried one record at a time with its own `slack` flag, so that slack records still get
///   through up to [`slack_tail_limit`] and records [`held_to_no_bound`] whatever the tail;
///   every record that does not fit fails with the wait's error. One record already tried with
///   its own flag is not tried again, but for one held to no bound that was tried beside
///   others. `wait` is not called again after it failed.
/// - A record tried alone that still does not fit after a wait that answered (other appends
///   took the slots the checkpoint freed) waits and is tried again, until `wait` fails: a
///   race for the slot is never an error of its own.
/// - When a transaction fails before its commit ([`CommitFailure::NotCommitted`]: a bad
///   record, a store fault), its records are committed again one transaction each, in the
///   same order, so one record that cannot be written fails only its own append. A batch of
///   one is not retried, and neither is a transaction refused with
///   [`AuditError::SignerLatched`], [`AuditError::SingleWriterLatched`] or
///   [`AuditError::LeaderFenced`]: every record of it fails with that error.
/// - A transaction whose commit was uncertain ([`CommitFailure::Uncertain`], ADR-0037
///   section 10) is never tried again, whole or record by record, and nothing after it in
///   the batch is tried: its records fail with [`AuditError::OutcomeUnknown`], unless the
///   store's lookup showed them absent, and every other record left fails as not committed.
pub(crate) fn append_batch(
    records: Vec<Item>,
    slack: &[bool],
    mut commit: impl FnMut(Vec<Item>, bool) -> Committed,
    wait: impl FnMut() -> Result<(), AuditError>,
) -> Vec<Result<AuditEntry, AuditError>> {
    let n = records.len();
    let flag = |i: usize| slack.get(i).copied().unwrap_or(false);
    let all = |from: usize| from < n && (from..n).all(flag);
    let mut gate = WaitGate::new(wait);
    let mut out = Vec::with_capacity(n);
    // 1. The whole batch.
    let mut tried = all(0);
    let mut rest = match commit(records, tried) {
        Ok((entries, rest)) => {
            out.extend(entries.into_iter().map(Ok));
            rest
        }
        Err(CommitFailure::Uncertain(u)) => {
            refuse_uncertain(u, &mut out);
            return out;
        }
        Err(CommitFailure::NotCommitted(e, _)) if n == 1 => return vec![Err(e)],
        Err(CommitFailure::NotCommitted(e, records)) if is_latched(&e) => {
            refuse_all(&e, records.len(), &mut out);
            return out;
        }
        Err(CommitFailure::NotCommitted(_, records)) => {
            one_by_one(records, 0, &flag, &mut commit, &mut gate, &mut out);
            return out;
        }
    };
    // 2. At the bound: wait for the signer, then the rest again, while the signer answers.
    while !rest.is_empty() {
        let from = n - rest.len();
        let k = rest.len();
        let flag_now = all(from);
        if let Err(e) = gate.wait() {
            // 3. The signer gave nothing: what is left goes as far as its own flags take it.
            if k == 1 && tried == flag_now && !rest[0].is_unbounded() {
                // Tried with the only flag it has already: refused.
                out.push(Err(e));
            } else {
                one_by_one(rest, from, &flag, &mut commit, &mut gate, &mut out);
            }
            break;
        }
        tried = flag_now;
        match commit(rest, flag_now) {
            Ok((entries, still)) if entries.is_empty() => {
                // The signer answered and still nothing fits: one at a time, each waiting
                // once more at most.
                one_by_one(still, from, &flag, &mut commit, &mut gate, &mut out);
                break;
            }
            Ok((entries, still)) => {
                out.extend(entries.into_iter().map(Ok));
                rest = still;
            }
            Err(CommitFailure::Uncertain(u)) => {
                refuse_uncertain(u, &mut out);
                break;
            }
            Err(CommitFailure::NotCommitted(e, _)) if k == 1 => {
                out.push(Err(e));
                break;
            }
            Err(CommitFailure::NotCommitted(e, records)) if is_latched(&e) => {
                refuse_all(&e, records.len(), &mut out);
                break;
            }
            Err(CommitFailure::NotCommitted(_, records)) => {
                one_by_one(records, from, &flag, &mut commit, &mut gate, &mut out);
                break;
            }
        }
    }
    out
}

/// A transaction refused because a row this process committed was changed, because the
/// head is not the one this process wrote last, or because this node is not the leader (the
/// leader fence of Postgres): the whole batch is refused, not tried again one record at a
/// time (a retry would find the store latched and write the records over the changed row, or
/// would be refused all the same).
pub(crate) fn is_latched(e: &AuditError) -> bool {
    matches!(
        e,
        AuditError::SignerLatched { .. }
            | AuditError::SingleWriterLatched { .. }
            | AuditError::LeaderFenced { .. }
    )
}

/// Refuse `k` records with `e`.
fn refuse_all(e: &AuditError, k: usize, out: &mut Vec<Result<AuditEntry, AuditError>>) {
    out.extend((0..k).map(|_| Err(copy_error(e))));
}

/// The wait of [`append_batch`]: called while it succeeds, never again once it failed; its
/// error is repeated for every record it refuses.
struct WaitGate<F: FnMut() -> Result<(), AuditError>> {
    wait: F,
    failed: Option<AuditError>,
}

impl<F: FnMut() -> Result<(), AuditError>> WaitGate<F> {
    fn new(wait: F) -> Self {
        Self { wait, failed: None }
    }

    /// Wait for the signer, or the error of the wait that failed already.
    fn wait(&mut self) -> Result<(), AuditError> {
        if let Some(e) = &self.failed {
            return Err(copy_error(e));
        }
        match (self.wait)() {
            Ok(()) => Ok(()),
            Err(e) => {
                let copy = copy_error(&e);
                self.failed = Some(e);
                Err(copy)
            }
        }
    }
}

/// `e` again, for a second record it refuses. [`AuditError`] is not `Clone` (it wraps database
/// errors); the errors a wait returns are a signer's, which are, or a store's, kept as text.
/// [`AuditError::OutcomeUnknown`] is kept as it is: as text it would read as a failure that
/// may be undone.
pub(crate) fn copy_error(e: &AuditError) -> AuditError {
    match e {
        AuditError::Signer(s) => AuditError::Signer(s.clone()),
        AuditError::Storage(s) => AuditError::Storage(s.clone()),
        AuditError::ChainNotServed(s) => AuditError::ChainNotServed(s.clone()),
        AuditError::SignerLatched { seq } => AuditError::SignerLatched { seq: *seq },
        AuditError::SingleWriterLatched { expected, found } => AuditError::SingleWriterLatched {
            expected: *expected,
            found: *found,
        },
        AuditError::OutcomeUnknown { found } => AuditError::OutcomeUnknown { found: *found },
        AuditError::LeaderFenced { epoch } => AuditError::LeaderFenced { epoch: *epoch },
        AuditError::Sealing { kind, detail } => AuditError::Sealing {
            kind: *kind,
            detail: detail.clone(),
        },
        AuditError::NotLeader { epoch } => AuditError::NotLeader { epoch: *epoch },
        AuditError::Overloaded(why) => AuditError::Overloaded(why),
        other => AuditError::Storage(other.to_string()),
    }
}

/// Commit `records` one transaction each, in order, each with its own slack flag
/// (`flag(from + i)` for `records[i]`). A record refused at the bound waits for the signer ([`WaitGate`])
/// and is tried again, for as long as the wait answers: other appends can take the slot each
/// checkpoint frees before it (at `checkpoint_every = 1`, under load), and that is no fault.
/// The wait itself fails once the batch's deadline has passed (the store's wait returns the
/// signer's timeout then, a 503 to retry), so this ends. A commit that was uncertain ends it
/// too: that record fails as [`refuse_uncertain`] says, and every record after it fails as
/// not committed, untried.
fn one_by_one<F: FnMut() -> Result<(), AuditError>>(
    records: Vec<Item>,
    from: usize,
    flag: &dyn Fn(usize) -> bool,
    commit: &mut impl FnMut(Vec<Item>, bool) -> Committed,
    gate: &mut WaitGate<F>,
    out: &mut Vec<Result<AuditEntry, AuditError>>,
) {
    let mut records = records.into_iter().enumerate();
    while let Some((i, r)) = records.next() {
        let mut record = r;
        let result = loop {
            match commit(vec![record], flag(from + i)) {
                Ok((mut one, mut rest)) => match (one.pop(), rest.pop()) {
                    (Some(entry), _) => break Ok(entry),
                    (None, Some(back)) => match gate.wait() {
                        Ok(()) => record = back,
                        Err(e) => break Err(e),
                    },
                    (None, None) => break Err(no_entry_for_record()),
                },
                Err(CommitFailure::NotCommitted(e, _)) => break Err(e),
                Err(CommitFailure::Uncertain(u)) => {
                    let left = not_committed(&u.error);
                    refuse_uncertain(u, out);
                    refuse_all(&left, records.len(), out);
                    return;
                }
            }
        };
        out.push(result);
    }
}

/// Why a checkpoint is owed ([`owed_in`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Owed {
    /// The newest prune's record has no checkpoint at or past it: its "after" checkpoint,
    /// with the anchor's time.
    PruneRecord,
    /// A multiple of `every` past the newest checkpoint is at or below the head: the
    /// boundary, or the head when the boundary was there already when the signer last looked
    /// (it was missed, during an outage or before a restart), with that entry's time.
    Boundary,
    /// A checkpoint of the head was asked for (the timer, `GET /admin/audit/checkpoint`),
    /// with the time it was asked at.
    Head,
}

/// A checkpoint the signer owes: what it signs, `(seq, head_hash, at)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Target {
    pub(crate) seq: u64,
    pub(crate) head_hash: String,
    pub(crate) at: OffsetDateTime,
    pub(crate) why: Owed,
}

/// What the signer owes now, read from the store in one transaction, in seq order: the head's
/// seq and the targets.
///
/// 1. [`Owed::PruneRecord`]: the newest anchor's `prune_seq` is past the newest checkpoint.
///    The entry there must hash to the anchor's `prune_entry_hash`.
/// 2. [`Owed::Boundary`], with automatic checkpoints (`every` not 0): the largest multiple `m`
///    of `every` at or below the head is past the newest checkpoint (counting the target of
///    step 1). The target is `m` when the signer had not seen the head reach `m` yet
///    (`observed`, the head it read last; at its first look the head now), and the head
///    otherwise: a boundary that was missed is covered by a checkpoint of the head as soon as
///    the signer answers, which is how ADR-0035 recovers from a gap.
/// 3. [`Owed::Head`], when `head_request` is set: the head has no checkpoint (counting the
///    targets above), signed with the time asked.
///
/// Every entry it would sign is checked first ([`checked_entry`]): its hash recomputes from
/// its seq, `prev_hash` and record, and its `prev_hash` is the entry before it (or what stands
/// for that entry once it is pruned). That a row is still the one this process committed
/// there is the SQLite signer's own check, made before this in the same transaction.
///
/// A boundary checkpoint signs `(seq, entry_hash, at)` of a committed entry, `at` being that
/// entry's own time, so it is the same bytes a signature inside the append's transaction made.
///
/// # Errors
///
/// [`AuditError::Corrupt`] when an entry it would sign is missing, does not hold together,
/// or names another hash than the anchor, or a stored checkpoint at the head disagrees with
/// the log; its `detail` is one of the fixed texts of [`fault`], never the row's content. A
/// store fault, or a row that does not decode ([`AuditError::Corrupt`] with the decoder's
/// own detail).
pub(crate) fn owed_in<T: PruneTx + ?Sized>(
    tx: &mut T,
    every: u64,
    observed: Option<u64>,
    head_request: Option<OffsetDateTime>,
    sealed: SealedRun,
) -> Result<(u64, Vec<Target>), AuditError> {
    let (head, head_hash) = tx.head_link()?;
    let mut last = tx.newest_checkpoint_seq()?;
    let mut targets = Vec::new();
    if let Some(a) = tx.newest_anchor()?.filter(|a| a.anchor.prune_seq > last) {
        let p = a.anchor.prune_seq;
        let entry = checked_entry(tx, p, sealed)?;
        if entry.entry_hash != a.anchor.prune_entry_hash {
            return Err(AuditError::Corrupt {
                seq: p,
                detail: fault::ANCHOR.into(),
            });
        }
        targets.push(Target {
            seq: p,
            head_hash: entry.entry_hash,
            at: parse_time(&a.anchor.at)?,
            why: Owed::PruneRecord,
        });
        last = p;
    }
    if every > 0 {
        let m = head - head % every;
        if m > last {
            let seq = if m > observed.unwrap_or(head) {
                m
            } else {
                head
            };
            let entry = checked_entry(tx, seq, sealed)?;
            targets.push(Target {
                seq,
                head_hash: entry.entry_hash,
                at: entry.record.at,
                why: Owed::Boundary,
            });
        }
    }
    if let Some(now) = head_request {
        let signed = targets.last().is_some_and(|t| t.seq == head);
        if !signed {
            match tx.checkpoint_at(head)? {
                Some(cp) if cp.head_hash == head_hash => {}
                // Never sign over a conflict: the log and an earlier checkpoint disagree.
                Some(_) => {
                    return Err(AuditError::Corrupt {
                        seq: head,
                        detail: fault::CONFLICT.into(),
                    })
                }
                None => {
                    // An empty log is checkpointed at seq 0, the genesis hash: no entry.
                    let head_hash = if head == 0 {
                        head_hash
                    } else {
                        checked_entry(tx, head, sealed)?.entry_hash
                    };
                    targets.push(Target {
                        seq: head,
                        head_hash,
                        at: now,
                        why: Owed::Head,
                    });
                }
            }
        }
    }
    Ok((head, targets))
}

/// The entry at `seq`, which a checkpoint is about to sign, checked so that a row edited
/// after its commit is not signed:
///
/// - its `entry_hash` recomputes from its seq, `prev_hash` and record (the row decodes to a
///   record whose canonical JSON is the stored one, so this is the hash of the stored text);
/// - its `prev_hash` is the `entry_hash` of the entry at `seq - 1`; when that entry is gone
///   (pruned), the head hash of the checkpoint at `seq - 1`, which a prune keeps; for seq 1,
///   [`GENESIS_HASH`](crate::log::GENESIS_HASH).
///
/// A sealed entry is refused, and so is one above a sealed entry that no checkpoint covers yet
/// ([`refuse_unopened`]), unless `sealed` says that the caller opens them.
///
/// It checks the one link into `seq`, not the run from the newest checkpoint up to it: what a
/// signature attests is the file as it stands from there (see the threat model).
///
/// # Errors
///
/// [`AuditError::Corrupt`] for a missing entry or any check that fails; a store fault.
pub(crate) fn checked_entry<T: PruneTx + ?Sized>(
    tx: &mut T,
    seq: u64,
    sealed: SealedRun,
) -> Result<AuditEntry, AuditError> {
    let corrupt = |detail: &str| AuditError::Corrupt {
        seq,
        detail: detail.into(),
    };
    let entry = tx.entry(seq)?.ok_or_else(|| corrupt(fault::MISSING))?;
    if !entry.hash_matches() {
        return Err(corrupt(fault::HASH));
    }
    refuse_unopened(tx, &entry, sealed)?;
    let before = if seq <= 1 {
        Some(crate::log::GENESIS_HASH.to_string())
    } else {
        // Its stored hash, read without decoding the record: a row before the one signed
        // that does not decode is the verify's to report, not a reason to sign nothing.
        match tx.entry_link(seq - 1)? {
            Some((hash, _)) => Some(hash),
            None => tx.checkpoint_at(seq - 1)?.map(|cp| cp.head_hash),
        }
    };
    match before {
        Some(h) if h == entry.prev_hash => Ok(entry),
        Some(_) => Err(corrupt(fault::LINK)),
        None => Err(corrupt(fault::PREDECESSOR_MISSING)),
    }
}

/// What a checkpoint of the head of a tenant's chain needs ([`head_target_in`]).
#[derive(Debug)]
pub(crate) enum HeadCheckpoint {
    /// The head has a checkpoint already, of its hash; or the head is in the imported section
    /// of an imported chain, which the store does not sign.
    Stored,
    /// The head has none: what to sign.
    Owed(Target),
}

/// The checkpoint a tenant's chain owes at its head, asked for at `now`, read in one
/// transaction: [`owed_in`]'s [`Owed::Head`] for a chain with no prune and no automatic
/// checkpoints (multi-tenancy plan PR 5, part 5a; the signer per chain is part 5b). The entry
/// at the head is checked as [`checked_entry`] checks it, with the chain's own genesis at seq 1
/// and its record naming the chain's tenant ([`checked_entry_in`]).
///
/// # Errors
///
/// [`AuditError::Corrupt`] when a stored checkpoint at the head disagrees with the log or the
/// entry does not hold together (its `detail` one of the texts of [`fault`]); a store fault.
pub(crate) fn head_target_in<T: CheckpointTx + ?Sized>(
    tx: &mut T,
    chain: &ChainRef,
    now: OffsetDateTime,
    sealed: SealedRun,
) -> Result<HeadCheckpoint, AuditError> {
    let (head, head_hash) = tx.head_link()?;
    // The head of an imported section is the source's to have signed: nothing is owed.
    if head < tx.first_signed_seq()? {
        return Ok(HeadCheckpoint::Stored);
    }
    match tx.checkpoint_at(head)? {
        Some(cp) if cp.head_hash == head_hash => return Ok(HeadCheckpoint::Stored),
        Some(_) => {
            return Err(AuditError::Corrupt {
                seq: head,
                detail: fault::CONFLICT.into(),
            })
        }
        None => {}
    }
    // An empty chain is checkpointed at seq 0, its genesis hash: no entry.
    let head_hash = if head == 0 {
        head_hash
    } else {
        checked_entry_in(tx, chain, head, sealed)?.entry_hash
    };
    Ok(HeadCheckpoint::Owed(Target {
        seq: head,
        head_hash,
        at: now,
        why: Owed::Head,
    }))
}

/// [`checked_entry`] for the chain `chain`: the entry at `seq` hashes to its `entry_hash`, its
/// record names the chain's tenant ([`ChainRef::check_record_at`]), it covers no sealed entry
/// (as there), and its `prev_hash` is the
/// entry before's hash; when that entry is pruned, the head hash of the checkpoint at
/// `seq - 1`, which a prune keeps; at seq 1, the chain's genesis ([`ChainRef::genesis_hash`]).
///
/// # Errors
///
/// [`AuditError::Corrupt`] for a missing entry or any check that fails; a store fault.
pub(crate) fn checked_entry_in<T: CheckpointTx + ?Sized>(
    tx: &mut T,
    chain: &ChainRef,
    seq: u64,
    sealed: SealedRun,
) -> Result<AuditEntry, AuditError> {
    let corrupt = |detail: &str| AuditError::Corrupt {
        seq,
        detail: detail.into(),
    };
    let entry = tx.entry(seq)?.ok_or_else(|| corrupt(fault::MISSING))?;
    if !entry.hash_matches() {
        return Err(corrupt(fault::HASH));
    }
    refuse_unopened(tx, &entry, sealed)?;
    if chain.check_record_at(seq, &entry.record).is_err() {
        return Err(corrupt(fault::TENANT));
    }
    let before = if seq <= 1 {
        Some(chain.genesis_hash())
    } else {
        match tx.entry(seq - 1)? {
            Some(e) => Some(e.entry_hash),
            None => tx.checkpoint_at(seq - 1)?.map(|cp| cp.head_hash),
        }
    };
    match before {
        Some(h) if h == entry.prev_hash => Ok(entry),
        Some(_) => Err(corrupt(fault::LINK)),
        None => Err(corrupt(fault::PREDECESSOR_MISSING)),
    }
}

/// What the chain of a tenant owes now, read in one transaction, in seq order: its head's seq
/// and the targets ([`owed_in`] for a tenant's chain, multi-tenancy plan PR 5, parts 5b and 5c).
///
/// 0. [`Owed::PruneRecord`]: the chain's newest anchor's `prune_seq` is past its newest
///    checkpoint. The entry there must hash to the anchor's `prune_entry_hash`.
/// 1. [`Owed::Boundary`], with automatic checkpoints (`every` not 0): the largest multiple `m`
///    of `every` at or below the head is past the newest checkpoint of this chain. The target
///    is `m` when the signer had not seen this chain's head reach `m` yet (`observed`, the head
///    of this chain it read last; at its first look the newest checkpoint, so that a chain
///    this signer never read gets its boundary signed, not a head past it), and the head
///    otherwise: a boundary passed while the signer could not sign is not signed late.
/// 2. [`Owed::Head`], when `head_request` is set: the head has no checkpoint (counting the
///    target above), signed with the time asked ([`head_target_in`]).
///
/// Every entry it would sign is checked first ([`checked_entry_in`]): its hash, its link to the
/// entry before it or to the chain's own genesis, and that its record names the chain's tenant.
///
/// # Errors
///
/// As [`owed_in`].
pub(crate) fn owed_chain_in<T: CheckpointTx + ?Sized>(
    tx: &mut T,
    chain: &ChainRef,
    every: u64,
    observed: Option<u64>,
    head_request: Option<OffsetDateTime>,
    sealed: SealedRun,
) -> Result<(u64, Vec<Target>), AuditError> {
    let (head, _) = tx.head_link()?;
    let mut last = tx.newest_checkpoint_seq()?;
    let mut targets = Vec::new();
    if let Some(a) = tx.newest_anchor()?.filter(|a| a.anchor.prune_seq > last) {
        let p = a.anchor.prune_seq;
        let entry = checked_entry_in(tx, chain, p, sealed)?;
        if entry.entry_hash != a.anchor.prune_entry_hash {
            return Err(AuditError::Corrupt {
                seq: p,
                detail: fault::ANCHOR.into(),
            });
        }
        targets.push(Target {
            seq: p,
            head_hash: entry.entry_hash,
            at: parse_time(&a.anchor.at)?,
            why: Owed::PruneRecord,
        });
        last = p;
    }
    if every > 0 {
        let m = head - head % every;
        if m > last {
            let seq = if m > observed.unwrap_or(last) {
                m
            } else {
                head
            };
            let entry = checked_entry_in(tx, chain, seq, sealed)?;
            targets.push(Target {
                seq,
                head_hash: entry.entry_hash,
                at: entry.record.at,
                why: Owed::Boundary,
            });
        }
    }
    if let Some(now) = head_request {
        if !targets.last().is_some_and(|t| t.seq == head) {
            if let HeadCheckpoint::Owed(t) = head_target_in(tx, chain, now, sealed)? {
                targets.push(t);
            }
        }
    }
    Ok((head, targets))
}

/// The chains a signer pass serves, in the order it serves them: the owed chains `owed` (in
/// ascending order) starting with the first one past `after` (the last chain the previous pass
/// served), wrapping round, at most `cap` of them. So a chain that owes a checkpoint is served
/// within one round (as many passes as it takes to go through every owed chain once) whatever
/// the other chains append, and the order does not always start at the same chain (ADR-0039
/// section 6, point 7).
pub(crate) fn round_robin<K: Ord + Clone>(owed: &[K], after: Option<&K>, cap: usize) -> Vec<K> {
    let start = after.map_or(0, |a| owed.iter().position(|k| k > a).unwrap_or(0));
    owed.iter()
        .cycle()
        .skip(start)
        .take(owed.len().min(cap))
        .cloned()
        .collect()
}

/// [`sign_target`] for the chain `chain`: a version 2 checkpoint for a tenant's chain
/// ([`Checkpoint::sign_in`]).
///
/// # Errors
///
/// As [`sign_target`].
pub(crate) fn sign_target_in(
    signer: &attenuo_token::DetachedSigner,
    chain: &ChainRef,
    target: &Target,
    deadline: Option<Instant>,
) -> Result<Checkpoint, AuditError> {
    let budget = Instant::now() + SIGNING_BUDGET;
    let by = deadline.map_or(budget, |d| d.min(budget));
    Checkpoint::sign_in(
        &signer.within(by),
        chain,
        target.seq,
        &target.head_hash,
        target.at,
    )
}

/// The fixed texts of the faults [`owed_in`] finds (the `detail` of its
/// [`AuditError::Corrupt`]): what is wrong, never what the row holds, so that they can be
/// logged and returned as they are.
pub(crate) mod fault {
    pub(crate) const MISSING: &str = "the entry a checkpoint is owed at is missing";
    pub(crate) const HASH: &str =
        "the entry a checkpoint is owed at does not hash to its entry_hash";
    pub(crate) const LINK: &str =
        "the entry a checkpoint is owed at does not link to the entry before it";
    pub(crate) const PREDECESSOR_MISSING: &str =
        "the entry before the one a checkpoint is owed at is missing";
    pub(crate) const ANCHOR: &str = "the newest anchor names another hash than its prune record's";
    pub(crate) const CONFLICT: &str = "a stored checkpoint disagrees with the log at its seq";
    pub(crate) const STORED_CONFLICT: &str =
        "a stored checkpoint names another head hash than the one signed for its seq";
    pub(crate) const STORED_UNTRUSTED: &str =
        "a checkpoint is stored at its seq under a key this handle does not trust";
    pub(crate) const CHANGED: &str =
        "the entry changed between the read the checkpoint was signed from and its insert";
    pub(crate) const TENANT: &str =
        "the entry a checkpoint is owed at names another tenant than its chain";
    /// Any other fault: the row does not decode (its own detail can quote the record).
    pub(crate) const UNDECODABLE: &str = "the row does not decode";

    /// `detail` when it is one of the texts above, [`UNDECODABLE`] otherwise.
    pub(crate) fn class(detail: &str) -> &'static str {
        [
            MISSING,
            HASH,
            LINK,
            PREDECESSOR_MISSING,
            ANCHOR,
            CONFLICT,
            STORED_CONFLICT,
            STORED_UNTRUSTED,
            CHANGED,
            TENANT,
        ]
        .into_iter()
        .find(|c| *c == detail)
        .unwrap_or(UNDECODABLE)
    }
}

/// Sign `target` with `signer`, within [`SIGNING_BUDGET`] from now or by `deadline` when that
/// comes first. Called with no transaction open and no lock held.
///
/// # Errors
///
/// [`AuditError::Signer`] when the signer gives no usable signature in time,
/// [`AuditError::TimeFormat`] for a time that cannot be written.
pub(crate) fn sign_target(
    signer: &attenuo_token::DetachedSigner,
    target: &Target,
    deadline: Option<Instant>,
) -> Result<Checkpoint, AuditError> {
    let budget = Instant::now() + SIGNING_BUDGET;
    let by = deadline.map_or(budget, |d| d.min(budget));
    Checkpoint::sign(&signer.within(by), target.seq, &target.head_hash, target.at)
}

/// Store a checkpoint the signer made outside the transaction, inside `tx`: the values it
/// signed are checked against the store as it is now first.
///
/// 1. `cp.kid` must be `current_kid`, the key that signs checkpoints now: a signature made
///    with a key that was swapped out meanwhile (a keys reload) is not stored; the next pass
///    signs again with the key in force.
/// 2. The entry at `cp.seq` must still hash to `cp.head_hash` (for a seq with no entry, the
///    head link must be `(seq, head_hash)`: the genesis of an empty log, or a pruned log's
///    prune record).
/// 3. [`store_checkpoint`].
///
/// # Errors
///
/// [`AuditError::Corrupt`] when the entry or a stored checkpoint disagrees,
/// [`AuditError::Storage`] when the key was swapped, or when the chain was empty when it was signed
/// and is not any more; a store fault otherwise.
pub(crate) fn store_signed<T: CheckpointTx + ?Sized>(
    tx: &mut T,
    cp: &Checkpoint,
    current_kid: &str,
) -> Result<(Checkpoint, bool), AuditError> {
    if cp.kid != current_kid {
        return Err(AuditError::Storage(format!(
            "the checkpoint at seq {} was signed by kid `{}`, but kid `{current_kid}` signs \
             checkpoints now; it is not stored and is signed again",
            cp.seq, cp.kid
        )));
    }
    let names_it = match tx.entry(cp.seq)? {
        Some(e) => e.entry_hash == cp.head_hash,
        None => {
            let link = tx.head_link()?;
            if cp.seq == 0 && link.0 > 0 {
                return Err(AuditError::Storage(
                    "the chain was signed as an empty one and got its first record meanwhile; \
                     the checkpoint is not stored"
                        .into(),
                ));
            }
            link.0 == cp.seq && link.1 == cp.head_hash
        }
    };
    if !names_it {
        return Err(AuditError::Corrupt {
            seq: cp.seq,
            detail: fault::CHANGED.into(),
        });
    }
    store_checkpoint(tx, cp)
}

/// `now - min_age`, or the earliest time there is when that does not fit (a `min_age` of
/// centuries), so that nothing is old enough rather than a panic under the writer's lock.
pub(crate) fn age_cutoff(limits: &PruneLimits) -> OffsetDateTime {
    limits
        .now
        .checked_sub(limits.min_age)
        .unwrap_or(time::PrimitiveDateTime::MIN.assume_utc())
}

pub(crate) fn refused(guard: PruneGuard, detail: impl Into<String>) -> AuditError {
    AuditError::PruneRefused {
        guard,
        detail: detail.into(),
    }
}

/// `t` in UTC, whole seconds, RFC 3339; empty if it cannot be written.
pub(crate) fn fmt_utc(t: OffsetDateTime) -> String {
    t.to_offset(time::UtcOffset::UTC)
        .replace_nanosecond(0)
        .unwrap_or(t)
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

fn parse_time(s: &str) -> Result<OffsetDateTime, AuditError> {
    Ok(OffsetDateTime::parse(
        s,
        &time::format_description::well_known::Rfc3339,
    )?)
}

/// Refuse with [`PruneGuard::ArchiveMismatch`] when `expect` names another first seq than
/// `first` or another hash at `through` than `hash`; `what` names what was compared.
fn check_expect(
    expect: &PruneExpect,
    first: u64,
    through: u64,
    hash: &str,
    what: &str,
) -> Result<(), AuditError> {
    if let Some(from) = expect.from.filter(|f| *f != first) {
        return Err(refused(
            PruneGuard::ArchiveMismatch,
            format!(
                "the archive starts at seq {from}, but {what} starts at seq {first}: the \
                 entries before seq {from} would be pruned without being archived"
            ),
        ));
    }
    if let Some(h) = expect.through_hash.as_deref().filter(|h| *h != hash) {
        return Err(refused(
            PruneGuard::ArchiveMismatch,
            format!(
                "the archive's last entry hash {h} is not the entry hash at seq {through} in \
                 {what} ({hash})"
            ),
        ));
    }
    Ok(())
}

/// Check every guard on `through` that the store decides, plus the sink, inside the caller's
/// transaction, in this order: already pruned, a prune still deleting, a matching checkpoint
/// at `through`, the minimum age, a live run, the sink (the previous anchor delivered, unless
/// it is that of an imported section, then a checkpoint at or past `through` delivered), the
/// `[[audit.export]]` cursors. `Ok` carries the checkpoint at `through`.
fn check_guards<T: PruneTx + ?Sized>(
    tx: &mut T,
    chain: &ChainRef,
    through: u64,
    floor: u64,
    limits: &PruneLimits,
) -> Result<Checkpoint, AuditError> {
    // Below the boundary is gone whatever else holds, so it is answered first.
    if through <= floor {
        return Err(refused(
            PruneGuard::AlreadyPruned,
            format!(
                "the log is already pruned through seq {floor}; its first retained seq is {}",
                floor + 1
            ),
        ));
    }
    if let Some(a) = tx.deleting_anchor()? {
        return Err(refused(
            PruneGuard::InProgress,
            format!(
                "the prune through seq {} is still deleting its rows; try again once it is done",
                a.anchor.through_seq
            ),
        ));
    }
    let cp = tx.checkpoint_at(through)?;
    let link = tx.entry_link(through)?;
    let cp = match (cp, link) {
        (Some(cp), Some((hash, _))) if cp.head_hash == hash => cp,
        _ => {
            return Err(refused(
                PruneGuard::NotAtCheckpoint,
                format!(
                    "seq {through} has no signed checkpoint that matches its entry; ask \
                     GET /admin/audit/prune/plan for a boundary at a checkpoint"
                ),
            ))
        }
    };
    if let Some((seq, at)) = tx.first_too_recent(floor, through, age_cutoff(limits))? {
        return Err(refused(
            PruneGuard::TooRecent,
            format!(
                "the entry at seq {seq} was written at {}, less than [audit.retention] \
                 min_age_seconds ({}) ago",
                fmt_utc(at),
                limits.min_age.whole_seconds()
            ),
        ));
    }
    if let Some(live) = tx.live_run_seq()?.filter(|&l| l <= through) {
        return Err(refused(
            PruneGuard::LiveRun,
            format!(
                "seq {live} belongs to a delegation chain whose root lease is still in the \
                 registry; prune below it"
            ),
        ));
    }
    if let Some(sink) = limits.sink {
        // The anchor of the prune before must be off the host before another prune: it is
        // the only record of where the log starts that is not in this store. That of an
        // imported section is not waited for: the checkpoint asked for below is the tenant's
        // own, and it covers the record of the import.
        if let Some(prev) = tx.newest_anchor()?.filter(|a| chain.waits_for_delivery(a)) {
            return Err(refused(
                PruneGuard::SinkBehind,
                format!(
                    "[audit.sink] has not delivered the anchor of the prune through seq {} yet; \
                     try again once it has",
                    prev.anchor.through_seq
                ),
            ));
        }
        if sink.degraded || sink.delivered_through.is_none_or(|d| d < through) {
            return Err(refused(
                PruneGuard::SinkBehind,
                format!(
                    "[audit.sink] has not delivered a checkpoint at or after seq {through} \
                     (delivered through {}{}); try again once it has",
                    sink.delivered_through
                        .map_or_else(|| "none".to_string(), |d| d.to_string()),
                    if sink.degraded { ", degraded" } else { "" }
                ),
            ));
        }
    }
    // ADR-0036: refuse `through` when an active sink has not delivered it and its
    // `max_lag_records` does not let the prune go that far.
    let (head, _) = tx.head_link()?;
    if let Some((bound, name)) = tx.export_prune_bound(head)?.filter(|(b, _)| *b < through) {
        return Err(refused(
            PruneGuard::ExportBehind,
            format!(
                "[[audit.export]] `{name}` has not delivered the records through seq \
                 {through}: it lets a prune reach seq {bound}; try again once it has \
                 delivered them, or set its max_lag_records"
            ),
        ));
    }
    Ok(cp)
}

/// A prune [`prune_prepare`] checked, but for its record.
#[derive(Debug, Clone)]
pub(crate) struct PruneChecked {
    through: u64,
    through_hash: String,
    previous: Option<u64>,
    archive_sha256: Option<String>,
    /// The head H and its hash, as [`PrunePrepared`] has them.
    pub(crate) head: u64,
    pub(crate) head_hash: String,
    before: Option<Checkpoint>,
}

impl PruneChecked {
    /// The prune with its record, which `record` builds from [`Anchor::prune_arguments`], as the
    /// chain stores it, chained at `P = H + 1`.
    ///
    /// # Errors
    ///
    /// What `record` answers; [`AuditError::Storage`] when its record is not the one of this
    /// prune.
    pub(crate) fn prepared(
        self,
        record: impl FnOnce(&Value) -> Result<Item, AuditError>,
    ) -> Result<PrunePrepared, AuditError> {
        let arguments = Anchor::prune_arguments(
            self.through,
            &self.through_hash,
            self.previous,
            self.archive_sha256.as_deref(),
        );
        let item = record(&arguments)?;
        // The anchor says so of a record in the clear only.
        if check_prune_record(&item.record, &sha256_json(&arguments)).is_err() {
            return Err(not_the_prune_record());
        }
        let prune_seq = self.head + 1;
        let (entry, json, _) = item.chain(prune_seq, self.head_hash.clone());
        Ok(PrunePrepared {
            through: self.through,
            through_hash: self.through_hash,
            previous: self.previous,
            archive_sha256: self.archive_sha256,
            head: self.head,
            head_hash: self.head_hash,
            before: self.before,
            entry,
            json,
        })
    }
}

fn not_the_prune_record() -> AuditError {
    AuditError::Storage(
        "the prune record does not carry the digest of the prune's arguments".into(),
    )
}

/// A prune checked and built, with the values its signatures cover.
#[derive(Debug, Clone)]
pub(crate) struct PrunePrepared {
    /// The boundary B.
    pub(crate) through: u64,
    /// The entry hash at B (the checkpoint's there).
    pub(crate) through_hash: String,
    /// The boundary of the prune before, if any.
    pub(crate) previous: Option<u64>,
    /// The operator's archive digest.
    pub(crate) archive_sha256: Option<String>,
    /// The head H and its hash: the "before" checkpoint signs them.
    pub(crate) head: u64,
    pub(crate) head_hash: String,
    /// The checkpoint stored at H already, if any (then none is signed).
    pub(crate) before: Option<Checkpoint>,
    /// The prune record at P = H + 1, chained onto H, and its canonical JSON.
    pub(crate) entry: AuditEntry,
    pub(crate) json: String,
}

/// What [`prune_prepare`] found.
pub(crate) enum PruneStart {
    /// A repeat of a prune made already, with the same digest: its outcome; nothing to write.
    Already(Box<PruneOutcome>),
    /// A prune to build the record of, sign and then commit.
    Checked(Box<PruneChecked>),
}

/// The signatures of a prune, made by [`prune_sign`] before its transaction.
#[derive(Debug, Clone)]
pub(crate) struct PruneSigned {
    /// The "before" checkpoint of H, and whether it was signed now (not stored yet).
    pub(crate) before: Checkpoint,
    pub(crate) before_new: bool,
    /// The anchor over B, H + 1 and its hash.
    pub(crate) anchor: Anchor,
}

/// A prune [`prune_commit`] left in the transaction.
pub(crate) struct Pruned {
    /// What the prune answers. `checkpoint_after` is `None`: the "after" checkpoint is signed
    /// after the commit, by the signer.
    pub(crate) outcome: PruneOutcome,
    /// The "before" checkpoint, when this prune inserted it: for the store's hook.
    pub(crate) created_before: Option<Checkpoint>,
    /// The anchor this prune inserted: for the store's hook.
    pub(crate) created: Option<Anchor>,
}

impl Pruned {
    /// Whether there is something to commit: `false` for a repeat of a prune that was made
    /// already, which only read (the store rolls back).
    pub(crate) fn wrote(&self) -> bool {
        !self.outcome.already
    }
}

/// A repeat of a prune through `through` made already (an anchor through it): its outcome
/// when `archive_sha256` is the same, [`PruneGuard::Conflict`] when not, after checking
/// `expect` against it. `None` when no prune through `through` was made.
fn repeat_of<T: PruneTx + ?Sized>(
    tx: &mut T,
    through: u64,
    archive_sha256: Option<&String>,
    expect: &PruneExpect,
) -> Result<Option<PruneOutcome>, AuditError> {
    let Some(existing) = tx.anchor_at(through)? else {
        return Ok(None);
    };
    let a = &existing.anchor;
    check_expect(
        expect,
        a.previous_through_seq.map_or(1, |p| p + 1),
        through,
        &a.through_hash,
        "the stored prune through this seq",
    )?;
    if existing.anchor.archive_sha256.as_ref() != archive_sha256 {
        return Err(refused(
            PruneGuard::Conflict,
            format!(
                "the log was already pruned through seq {through} with another \
                 archive_sha256"
            ),
        ));
    }
    let p = existing.anchor.prune_seq;
    Ok(Some(PruneOutcome {
        checkpoint_before: tx.checkpoint_at(p.saturating_sub(1))?,
        checkpoint_after: tx.checkpoint_at(p)?,
        anchor: existing,
        already: true,
    }))
}

/// The guards of a prune through `through` and `expect` against the log, in `tx`: `(previous
/// boundary, the checkpoint at through)`.
fn guards_and_expect<T: PruneTx + ?Sized>(
    tx: &mut T,
    chain: &ChainRef,
    through: u64,
    expect: &PruneExpect,
    limits: &PruneLimits,
) -> Result<(Option<u64>, Checkpoint), AuditError> {
    let previous = tx.newest_anchor()?.map(|a| a.anchor.through_seq);
    let cp_b = check_guards(tx, chain, through, previous.unwrap_or(0), limits)?;
    check_expect(
        expect,
        previous.map_or(1, |p| p + 1),
        through,
        &cp_b.head_hash,
        "the log",
    )?;
    Ok((previous, cp_b))
}

/// The first part of a prune of `chain` through `through` (ADR-0015, ADR-0037 section 6), in a
/// read of `tx` that writes nothing: what a prune signs, but for its record
/// ([`PruneChecked::prepared`]). In order: a repeat of a prune made already
/// ([`repeat_of`]) answers [`PruneStart::Already`]; otherwise an imported section the store
/// cannot check refuses it ([`PruneTx::refuse_imported_unverified`]), and so does a sealed
/// entry in the log unless `sealed` says that the caller opens them; the guards are checked
/// ([`check_guards`]) and `expect` against the log; and the head `H`, which the record is
/// chained to and the "before" checkpoint names, is checked as an entry to sign is
/// ([`checked_entry`]), with its checkpoint (a stored one that disagrees with the head is
/// [`AuditError::Corrupt`]).
///
/// # Errors
///
/// [`AuditError::PruneRefused`] naming the guard that refused it, [`AuditError::Storage`] for a
/// log that holds a sealed entry, [`AuditError::Corrupt`], [`AuditError::TimeParse`], or a store
/// fault.
#[allow(clippy::too_many_arguments)]
pub(crate) fn prune_prepare<T: PruneTx + ?Sized>(
    tx: &mut T,
    chain: &ChainRef,
    sealed: SealedRun,
    through: u64,
    archive_sha256: Option<String>,
    expect: &PruneExpect,
    limits: &PruneLimits,
) -> Result<PruneStart, AuditError> {
    if let Some(outcome) = repeat_of(tx, through, archive_sha256.as_ref(), expect)? {
        return Ok(PruneStart::Already(Box::new(outcome)));
    }
    tx.refuse_imported_unverified()?;
    let (head, head_hash) = tx.head_link()?;
    // The record of a prune is written in the clear on a chain with no keys, which the chain
    // does not allow after a sealed entry.
    if sealed == SealedRun::Refuse {
        let found = match first_sealed(tx, 0, head)? {
            // The head is signed below, so it is read whatever the store's reader version says.
            None => tx.entry(head)?.filter(AuditEntry::is_sealed).map(|e| e.seq),
            found => found,
        };
        if let Some(seq) = found {
            return Err(AuditError::Storage(format!(
                "the log holds a sealed record (seq {seq}), and this server has no keys to seal \
                 the record of a prune with; nothing was pruned"
            )));
        }
    }
    let (previous, cp_b) = guards_and_expect(tx, chain, through, expect, limits)?;
    // What is sealed under it was judged above, or is for the caller to open.
    if chain.is_default() {
        checked_entry(tx, head, SealedRun::Opened)?;
    } else {
        checked_entry_in(tx, chain, head, SealedRun::Opened)?;
    }
    let before = tx.checkpoint_at(head)?;
    if before.as_ref().is_some_and(|cp| cp.head_hash != head_hash) {
        return Err(AuditError::Corrupt {
            seq: head,
            detail: "a stored checkpoint disagrees with the log at its seq".into(),
        });
    }
    Ok(PruneStart::Checked(Box::new(PruneChecked {
        through,
        through_hash: cp_b.head_hash,
        previous,
        archive_sha256,
        head,
        head_hash,
        before,
    })))
}

/// The two signatures of a prune, made with no transaction open and no write gate held, each
/// within its own [`SIGNING_BUDGET`]: the "before" checkpoint of `H` (unless one is stored),
/// with the prune's time, then the anchor over the boundary, `P` and `P`'s hash. The anchor
/// is checked against the prune record before it is used.
///
/// # Errors
///
/// [`AuditError::Signer`] when the signer gives no usable signature in time,
/// [`AuditError::TimeFormat`], or [`AuditError::Storage`] when the record does not carry the
/// digest of the prune's arguments.
pub(crate) fn prune_sign(
    p: &PrunePrepared,
    signer: &attenuo_token::DetachedSigner,
    now: OffsetDateTime,
) -> Result<PruneSigned, AuditError> {
    prune_sign_in(p, signer, &ChainRef::default_chain(), now)
}

/// [`prune_sign`] for `chain`: for a tenant's chain the "before" checkpoint and the anchor are
/// version 2, naming the tenant (ADR-0039 section 6).
///
/// # Errors
///
/// As [`prune_sign`].
pub(crate) fn prune_sign_in(
    p: &PrunePrepared,
    signer: &attenuo_token::DetachedSigner,
    chain: &ChainRef,
    now: OffsetDateTime,
) -> Result<PruneSigned, AuditError> {
    let (before, before_new) = match &p.before {
        Some(cp) => (cp.clone(), false),
        None => {
            let within = signer.within(Instant::now() + SIGNING_BUDGET);
            (
                Checkpoint::sign_in(&within, chain, p.head, &p.head_hash, now)?,
                true,
            )
        }
    };
    let anchor = Anchor::sign_in(
        &signer.within(Instant::now() + SIGNING_BUDGET),
        chain,
        p.through,
        &p.through_hash,
        p.entry.seq,
        &p.entry.entry_hash,
        p.previous,
        p.archive_sha256.clone(),
        now,
    )?;
    if anchor.check_prune_record(&p.entry).is_err() {
        return Err(not_the_prune_record());
    }
    Ok(PruneSigned {
        before,
        before_new,
        anchor,
    })
}

/// The values a prune signed before its transaction no longer match the store (the log moved,
/// another prune committed, the key was swapped): nothing is written, and a new request signs
/// again.
fn moved(what: &str) -> AuditError {
    AuditError::Storage(format!("{what} {MOVED}; nothing was written, try again"))
}

/// What [`moved`] says happened.
const MOVED: &str = "changed between the prune's signatures and its transaction";

/// Whether `e` is a prune refused because the log moved between its signatures and its
/// transaction ([`prune_commit`]): nothing was written, and the prune can be run again.
#[cfg(feature = "postgres")]
pub(crate) fn is_moved(e: &AuditError) -> bool {
    matches!(e, AuditError::Storage(m) if m.contains(MOVED))
}

/// The transaction of a prune signed by [`prune_sign`], inside `tx`; the store then commits
/// when [`Pruned::wrote`]. Every guard is checked again here, against the store as it is now,
/// and so is every value the signatures cover, so that a log that moved meanwhile cannot get
/// an anchor or a checkpoint that names another head.
///
/// In order: a repeat ([`repeat_of`]) answers as there and writes nothing; the guards and
/// `expect` again ([`check_guards`]), then the previous boundary and the hash at the boundary
/// must be the ones the anchor signs; the export cursors' drops are recorded (step 1); the
/// head must still be `(H, hash)` and the signatures by `current_kid`, then the "before"
/// checkpoint is stored ([`store_checkpoint`], step 2); the prune record is inserted at `P`
/// (step 3); the anchor is checked against it (step 4); step 5 is empty (the "after"
/// checkpoint is signed after the commit); the anchor row is inserted as
/// [`AnchorState::Deleting`] (step 6). The first error ends the prune.
///
/// # Errors
///
/// [`AuditError::PruneRefused`], [`AuditError::Corrupt`], [`AuditError::Storage`] when a
/// signed value no longer matches, a store fault. The store rolls back.
#[allow(clippy::too_many_arguments)]
pub(crate) fn prune_commit<T: PruneTx + ?Sized>(
    tx: &mut T,
    chain: &ChainRef,
    p: &PrunePrepared,
    s: &PruneSigned,
    expect: &PruneExpect,
    limits: &PruneLimits,
    current_kid: &str,
) -> Result<Pruned, AuditError> {
    if let Some(outcome) = repeat_of(tx, p.through, p.archive_sha256.as_ref(), expect)? {
        return Ok(Pruned {
            outcome,
            created_before: None,
            created: None,
        });
    }
    // 1. The guards, again, inside the transaction, and what the anchor signs of them.
    let (previous, cp_b) = guards_and_expect(tx, chain, p.through, expect, limits)?;
    if previous != p.previous || cp_b.head_hash != p.through_hash {
        return Err(moved("the boundary or the previous prune"));
    }
    // ADR-0036: a sink whose max_lag_records let the prune past it drops records.
    tx.record_prune_drops(p.through, &p.through_hash, limits.now)?;
    tx.after_prune_step(1)?;
    // 2. The head the signatures name, and the "before" checkpoint.
    let (head, head_hash) = tx.head_link()?;
    if head != p.head || head_hash != p.head_hash {
        return Err(moved("the head of the log"));
    }
    if s.anchor.kid != current_kid || (s.before_new && s.before.kid != current_kid) {
        return Err(moved("the key that signs checkpoints"));
    }
    let (before, inserted) = store_checkpoint(tx, &s.before)?;
    tx.after_prune_step(2)?;
    // 3. The prune record at P = H + 1.
    tx.insert_entry(&p.entry, &p.json)?;
    tx.after_prune_step(3)?;
    // 4. The anchor names P and its hash.
    if s.anchor.check_prune_record(&p.entry).is_err() || s.anchor.through_hash != cp_b.head_hash {
        return Err(not_the_prune_record());
    }
    tx.after_prune_step(4)?;
    // 5. Nothing: the "after" checkpoint at P is signed after the commit, by the signer.
    tx.after_prune_step(5)?;
    // 6. The anchor row, deleting.
    tx.insert_anchor(&s.anchor, AnchorState::Deleting)?;
    tx.after_prune_step(6)?;
    let outcome = PruneOutcome {
        anchor: StoredAnchor {
            anchor: s.anchor.clone(),
            state: AnchorState::Deleting,
            shipped_at: None,
        },
        checkpoint_before: Some(before.clone()),
        checkpoint_after: None,
        already: false,
    };
    Ok(Pruned {
        outcome,
        created_before: inserted.then_some(before),
        created: Some(s.anchor.clone()),
    })
}

/// `verify_chain_signed` of a log with anchors (`anchors` oldest first, read in the same
/// snapshot as `upper` and `checkpoints`).
///
/// The newest anchor decides where the log starts. When its signature verifies and the stored
/// checkpoint at its `through_seq` verifies and names its `through_hash`, the retained entries
/// are walked from `through_seq + 1` ([`Start::Anchored`]), and the entry at its `prune_seq`
/// must be its prune record ([`Anchor::check_prune_record`]). Otherwise the anchor is reported
/// in `bad_anchors` and every row is walked from genesis, as for a log never pruned: a prefix
/// cut without a valid anchor is a broken chain at its first row. Older anchors are checked for
/// their signature and that each names the one before it (`previous_through_seq`); their
/// checkpoints and prune records may be pruned by a later prune.
///
/// `entries(after)` walks the stored entries in seq order up to the store's upper bound, from
/// `after + 1` (from the first when `None`), each row that does not decode as its
/// [`AuditError::Corrupt`].
///
/// # Errors
///
/// A store fault the walk meets.
pub(crate) fn verify_pruned<I>(
    entries: impl FnMut(Option<u64>) -> I,
    checkpoints: &[Checkpoint],
    anchors: &[StoredAnchor],
    keys: &CheckpointKeys,
) -> Result<SignedVerifyReport, AuditError>
where
    I: IntoIterator<Item = Result<AuditEntry, AuditError>>,
{
    verify_pruned_in(
        &ChainRef::default_chain(),
        entries,
        checkpoints,
        anchors,
        keys,
    )
}

/// [`verify_pruned`] for `chain`: every anchor and checkpoint must also be of the chain's
/// version and tenant ([`CheckpointKeys::verify_anchor_in`], [`CheckpointKeys::verify_in`]),
/// so a version 1 anchor never stands for a tenant's chain, and every walked record must name
/// the chain's tenant.
///
/// # Errors
///
/// As [`verify_pruned`].
pub(crate) fn verify_pruned_in<I>(
    chain: &ChainRef,
    mut entries: impl FnMut(Option<u64>) -> I,
    checkpoints: &[Checkpoint],
    anchors: &[StoredAnchor],
    keys: &CheckpointKeys,
) -> Result<SignedVerifyReport, AuditError>
where
    I: IntoIterator<Item = Result<AuditEntry, AuditError>>,
{
    let mut bad: Vec<BadAnchor> = Vec::new();
    let fail = |bad: &mut Vec<BadAnchor>, a: &Anchor, reason: String| {
        bad.push(BadAnchor {
            through_seq: a.through_seq,
            reason,
        })
    };
    let mut previous: Option<u64> = None;
    for s in anchors {
        let a = &s.anchor;
        if let Err(reason) = keys.verify_anchor_in(chain, a) {
            fail(&mut bad, a, reason);
        } else if a.previous_through_seq != previous {
            fail(
                &mut bad,
                a,
                format!(
                    "previous_through_seq is {:?}, but the anchor before it is through {:?}",
                    a.previous_through_seq, previous
                ),
            );
        }
        previous = Some(a.through_seq);
    }
    let newest = &anchors[anchors.len() - 1].anchor;
    let newest_ok = !bad.iter().any(|b| b.through_seq == newest.through_seq)
        && match checkpoints.iter().find(|c| c.seq == newest.through_seq) {
            None => {
                fail(
                    &mut bad,
                    newest,
                    "no stored checkpoint at through_seq (it is never pruned)".into(),
                );
                false
            }
            Some(cp)
                if keys.verify_in(chain, cp).is_err() || cp.head_hash != newest.through_hash =>
            {
                fail(
                    &mut bad,
                    newest,
                    "the checkpoint at through_seq does not verify or names another hash".into(),
                );
                false
            }
            Some(_) => true,
        };
    let mut report = if newest_ok {
        let b = newest.through_seq;
        let mut prune_record: Option<Result<(), String>> = None;
        let walked = entries(Some(b)).into_iter().inspect(|item| {
            if let Ok(e) = item {
                if e.seq == newest.prune_seq {
                    prune_record = Some(newest.check_prune_record(e));
                }
            }
        });
        let retained: Vec<Checkpoint> =
            checkpoints.iter().filter(|c| c.seq >= b).cloned().collect();
        let report = verify_with_checkpoints_in(
            chain,
            walked,
            &retained,
            keys,
            Start::Anchored {
                seq: b,
                hash: newest.through_hash.clone(),
            },
        )?;
        match prune_record {
            Some(Ok(())) => {}
            Some(Err(reason)) => fail(&mut bad, newest, reason),
            None => fail(&mut bad, newest, "no entry at prune_seq".into()),
        }
        report
    } else {
        verify_with_checkpoints_in(chain, entries(None), checkpoints, keys, Start::Genesis)?
    };
    report.anchors = anchors.len() as u64;
    if !bad.is_empty() {
        report.ok = false;
    }
    report.bad_anchors = bad;
    Ok(report)
}

#[cfg(test)]
mod copy_tests {
    use super::{copy_error, AuditError};

    /// A copy of [`AuditError::OutcomeUnknown`] stays one: as text it would read as a failure
    /// its caller may undo (a refund of a charge whose record may be in the log).
    #[test]
    fn a_copy_of_outcome_unknown_may_still_be_in_the_log() {
        for found in [true, false] {
            let copy = copy_error(&AuditError::OutcomeUnknown { found });
            assert!(
                matches!(copy, AuditError::OutcomeUnknown { found: f } if f == found),
                "{copy:?}"
            );
            assert!(copy.may_be_in_log());
        }
    }
}

#[cfg(test)]
mod item_tests {
    use super::Item;

    /// A batch given back holds each record as its writer made it, beside the envelope it was
    /// sealed into, so that it is tried again as it was; and an envelope goes only with the
    /// record it was made of.
    #[test]
    fn a_sealed_item_comes_back_as_it_was() {
        use crate::record_seal::testing::TestRecordSealing;
        use crate::record_seal::{ChainKeyRecords, RecordSealing};
        let tenant = attenuo_core::TenantId::default_tenant();
        let log: std::sync::Weak<dyn ChainKeyRecords> =
            std::sync::Weak::<crate::SqliteAudit>::new();
        let rows = crate::MemoryLeaseStore::default();
        let sealing = TestRecordSealing::new(std::slice::from_ref(&tenant), &rows, log);
        let skip = &sealing.sealer(&tenant).skip_records;
        skip.store(true, std::sync::atomic::Ordering::SeqCst);
        let keys = sealing.tenant(&tenant).unwrap().prepare().unwrap();

        let mut record = crate::sealed_log::header_only_revocation(
            "urn:attenuo:admin:ops",
            Vec::new(),
            uuid::Uuid::new_v4(),
            time::OffsetDateTime::UNIX_EPOCH,
        );
        record.session_id = Some("s".into());
        let item = Item::sealed(record.clone(), keys.seal(&record).unwrap()).unwrap();
        assert!(item.may_slack() && item.is_sealed());
        let (entry, json, kept) = item.clone().chain(1, crate::GENESIS_HASH.into());
        assert_eq!(json, item.stored_json());
        assert!(entry.is_sealed() && entry.record.session_id.is_none());
        assert_eq!(Item::back(entry, kept), item);

        let clear = Item::from(record.clone());
        let (entry, _, kept) = clear.clone().chain(1, crate::GENESIS_HASH.into());
        assert_eq!(Item::back(entry, kept), clear);

        let mut other = record.clone();
        other.id = uuid::Uuid::new_v4();
        let mut of_tenant = record.clone();
        of_tenant.tenant = Some("acme".into());
        for changed in [other, of_tenant] {
            assert!(Item::sealed(changed, keys.seal(&record).unwrap()).is_err());
        }
    }
}

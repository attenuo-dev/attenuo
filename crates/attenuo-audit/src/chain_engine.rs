//! The rules of the hash chain that do not depend on the store: how a batch of records is
//! chained, which checkpoint it owes and when it may go without one (ADR-0035), and how a
//! prune checks its guards and writes its record, anchor and checkpoints (ADR-0015). A store
//! runs them over its own transaction through the small traits [`ChainTx`] and [`PruneTx`];
//! the SQLite store implements them on one `BEGIN IMMEDIATE` transaction (`sqlite/log.rs`,
//! `sqlite/retention.rs`).
//!
//! The engine opens and commits nothing. The store opens the transaction, hands it to
//! [`append_in`] or [`prune_in`], and commits what they leave in it, so the transaction scope
//! and the durability of the commit stay the store's: the SQLite store keeps its write gate,
//! its `synchronous=FULL` commits for signed checkpoints (SR-50) and its hooks after the
//! commit. What the engine decides, it decides the same way for every store: the entries and
//! their hashes, which checkpoint is signed and when, the signing budget, the slack, the order
//! of the prune's guards and their errors.

use std::time::{Duration, Instant};

use attenuo_core::DecisionRecord;
use serde_json::Value;
use time::OffsetDateTime;

use crate::checkpoint::{Anchor, Checkpoint};
use crate::error::AuditError;
use crate::log::{canonical_record_json, entry_hash_from_json, AuditEntry};
use crate::sqlite::{
    AnchorState, PruneExpect, PruneGuard, PruneLimits, PruneOutcome, StoredAnchor,
};

#[cfg(test)]
pub(crate) mod memory;

/// The budget one write transaction has for all the signatures it makes (ADR-0035): an append
/// batch's checkpoint, a prune's two checkpoints and anchor, a checkpoint of the head. It
/// starts once the transaction holds the write lock, and every signature in the transaction
/// shares it ([`attenuo_token::DetachedSigner::within`]): when it is spent the transaction
/// fails as a signer failure does and rolls back. Half the busy timeout the lease store waits
/// behind the lock for, so that a revocation made while a slow external signer is asked still
/// gets the lock. A key file signs at once and never comes near it.
pub const SIGNING_BUDGET: Duration = Duration::from_millis(2500);

/// The most [`checkpoint_slack`] can be.
pub const CHECKPOINT_SLACK_MAX: u64 = 64;

/// How many entries the log takes anyway from a checkpoint boundary that cannot be signed
/// (the boundary's own entry included), for records appended with
/// [`AuditLog::append_with_slack`](crate::AuditLog::append_with_slack) alone: `min(64, every)`.
/// Fixed, not configurable. With it the log holds fewer than `every + checkpoint_slack(every)`
/// entries past its newest signed checkpoint.
pub fn checkpoint_slack(every: u64) -> u64 {
    every.min(CHECKPOINT_SLACK_MAX)
}

/// The tools of the records [`AuditLog::append_with_slack`](crate::AuditLog::append_with_slack)
/// takes past a checkpoint that cannot be signed: an operator's lease revocation, keys reload,
/// and an operators or agents reload that only removes or narrows entries. All are defensive
/// or recovery actions that have taken effect before their record is written. Only allowed
/// records of server `attenuo` (the server's own) of these tools and kinds, made by an
/// operator, qualify.
pub const SLACK_TOOLS: [&str; 4] = [
    "admin.lease.revoke",
    "admin.keys.reload",
    "admin.operators.reload",
    "admin.agents.reload",
];

/// The subject of `[admin] token` in the audit log; a named operator's is this, `:`, and its
/// name. Under the reserved `urn:attenuo:` prefix, which no user can have.
const ADMIN_SUBJECT: &str = "urn:attenuo:admin";

/// Whether `record` may use the checkpoint slack: an allowed record of server `attenuo`, with
/// reason `admin_action`, made by an operator (subject `urn:attenuo:admin` or
/// `urn:attenuo:admin:<name>`), that is a lease revocation (kind `lease_revoke`, tool
/// `admin.lease.revoke`) or one of the reloads of [`SLACK_TOOLS`] (kind `admin`). A check on
/// the record itself, behind the choice of
/// [`AuditLog::append_with_slack`](crate::AuditLog::append_with_slack) by the caller.
pub fn slack_eligible(record: &DecisionRecord) -> bool {
    use attenuo_core::{Decision, RecordKind};
    let by_operator = record
        .originating_subject
        .strip_prefix(ADMIN_SUBJECT)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(':'));
    record.server == "attenuo"
        && record.decision == Decision::Allow
        && record.reason == "admin_action"
        && by_operator
        && match record.kind {
            RecordKind::LeaseRevoke => record.tool == SLACK_TOOLS[0],
            RecordKind::Admin => SLACK_TOOLS[1..].contains(&record.tool.as_str()),
            _ => false,
        }
}

/// The seq an append transaction must sign a checkpoint at, if any, when it takes the log
/// from head `before` to head `head`, the newest checkpoint being at `last` (0 for none). A
/// checkpoint is owed whenever a multiple of `every` in `(last, head]` has none: the last
/// multiple the batch reaches when it reaches one, or else the new head (a boundary was
/// missed before the batch, by slack or a change of `every`). One signature per transaction
/// at most. `None` with `every` 0. A checkpoint at the head made between boundaries (by the
/// timer or an admin call) covers the multiples before it, not the next one.
pub(crate) fn checkpoint_owed(before: u64, head: u64, last: u64, every: u64) -> Option<u64> {
    if every == 0 || head <= before {
        return None;
    }
    let multiple = head - head % every;
    if multiple <= last {
        return None;
    }
    Some(if multiple > before { multiple } else { head })
}

/// The first multiple of `every` past the newest checkpoint `last`: the boundary a log whose
/// signer fails stops at, and where its [`checkpoint_slack`] is counted from. `every` is not 0.
pub(crate) fn first_boundary_after(last: u64, every: u64) -> u64 {
    (last / every + 1) * every
}

/// What [`append_in`] and [`prune_in`] need of one write transaction on the chain. Every call
/// reads or writes inside that transaction; nothing is visible to others until the store
/// commits it, and nothing of it is kept when the store rolls it back.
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

    /// Insert `entry`, whose record serializes to `record_json`.
    ///
    /// # Errors
    ///
    /// A store fault, including a seq or an entry hash that is stored already.
    fn insert_entry(&mut self, entry: &AuditEntry, record_json: &str) -> Result<(), AuditError>;

    /// Insert a signed checkpoint.
    ///
    /// # Errors
    ///
    /// A store fault, including a seq that has a checkpoint already.
    fn insert_checkpoint(&mut self, cp: &Checkpoint) -> Result<(), AuditError>;
}

/// What [`prune_in`] needs beyond [`ChainTx`].
pub(crate) trait PruneTx: ChainTx {
    /// The anchor of the prune through `through`, if there is one.
    ///
    /// # Errors
    ///
    /// A store fault.
    fn anchor_at(&mut self, through: u64) -> Result<Option<StoredAnchor>, AuditError>;

    /// The newest anchor (the largest `through_seq`), if any.
    ///
    /// # Errors
    ///
    /// A store fault.
    fn newest_anchor(&mut self) -> Result<Option<StoredAnchor>, AuditError>;

    /// The oldest anchor whose prune is still [`AnchorState::Deleting`], if any.
    ///
    /// # Errors
    ///
    /// A store fault.
    fn deleting_anchor(&mut self) -> Result<Option<StoredAnchor>, AuditError>;

    /// The checkpoint stored at `seq`, if any.
    ///
    /// # Errors
    ///
    /// A store fault.
    fn checkpoint_at(&mut self, seq: u64) -> Result<Option<Checkpoint>, AuditError>;

    /// `(entry_hash, at)` of the entry at `seq` as stored (`at` as RFC 3339 text), read
    /// without decoding the record.
    ///
    /// # Errors
    ///
    /// A store fault.
    fn entry_link(&mut self, seq: u64) -> Result<Option<(String, String)>, AuditError>;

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

    /// Called after each of the prune's steps 1 to 6 (guards, "before" checkpoint, record,
    /// anchor, "after" checkpoint, anchor row), so that a test can fail the transaction there.
    ///
    /// # Errors
    ///
    /// Only the failure a test asks for.
    fn after_prune_step(&mut self, step: u8) -> Result<(), AuditError> {
        let _ = step;
        Ok(())
    }
}

/// Automatic checkpoints, for [`append_in`]: one every `every` entries, signed by the signer
/// `signer` returns when the batch signs (a key rotation takes effect at the next batch).
#[derive(Clone, Copy)]
pub(crate) struct CheckpointRule<'a> {
    /// Sign a checkpoint every this many entries; 0 signs none.
    pub(crate) every: u64,
    /// The signer in force now.
    pub(crate) signer: &'a dyn Fn() -> attenuo_token::DetachedSigner,
}

/// A batch [`append_in`] left in the transaction, ready to commit.
pub(crate) struct Appended {
    /// One entry per record, in order.
    pub(crate) entries: Vec<AuditEntry>,
    /// The checkpoint the batch signed, if it signed one: for the store's hook, after the
    /// commit.
    pub(crate) created: Vec<Checkpoint>,
    /// The seq of the head after the batch (the head before it for an empty batch).
    pub(crate) head: u64,
}

/// Why [`append_in`] left nothing to commit. Either way the records come back, in order.
pub(crate) enum AppendFailure {
    /// The batch failed; the store rolls the transaction back.
    Error(AuditError, Vec<DecisionRecord>),
    /// The batch owes a checkpoint and the store said it could not sign one in this
    /// transaction (`can_sign` false): nothing was written; the store rolls back and runs the
    /// batch again in a transaction that can.
    NeedsSync(Vec<DecisionRecord>),
}

fn records_of(entries: Vec<AuditEntry>) -> Vec<DecisionRecord> {
    entries.into_iter().map(|e| e.record).collect()
}

/// A commit of one record handed back no entry. A commit returns one entry per record, so this
/// does not happen; if it ever did, the caller gets a storage error instead of a panic on the
/// request path.
pub(crate) fn no_entry_for_record() -> AuditError {
    AuditError::Storage("an append of one record returned no entry".into())
}

/// Chain `records` onto the head of `tx`, insert them, and sign the checkpoint they owe, if
/// any; the store then commits. With `can_sign` false, a batch that owes a checkpoint comes
/// back as [`AppendFailure::NeedsSync`] before anything is inserted.
///
/// In order: the signing budget ([`SIGNING_BUDGET`]) starts; the head link is read, then the
/// newest checkpoint seq (only with `rule`); each record is serialized once, canonically (the
/// same text is hashed and stored), and chained; every entry is inserted; then the one
/// checkpoint owed ([`checkpoint_owed`]) is signed within the budget and inserted. When that
/// signature cannot be had the batch fails whole, unless `slack` is set, every record in it is
/// [`slack_eligible`], and its head is within `checkpoint_slack(every)` entries from the first
/// boundary past the newest checkpoint ([`first_boundary_after`], that entry included): then
/// it is kept without the checkpoint. Until one is signed every other batch owes it and fails,
/// and the next batch that can sign checkpoints its head. The first error ends the batch.
pub(crate) fn append_in<T: ChainTx + ?Sized>(
    tx: &mut T,
    records: Vec<DecisionRecord>,
    rule: Option<CheckpointRule<'_>>,
    slack: bool,
    can_sign: bool,
) -> Result<Appended, AppendFailure> {
    let deadline = Instant::now() + SIGNING_BUDGET;
    let (mut seq, mut prev_hash) = match tx.head_link() {
        Ok(h) => h,
        Err(e) => return Err(AppendFailure::Error(e, records)),
    };
    let before = seq;
    // The newest checkpoint, for a checkpoint missed before this batch and for the slack.
    let rule = rule.filter(|c| c.every > 0);
    let last = match rule.map(|_| tx.newest_checkpoint_seq()).transpose() {
        Ok(last) => last.unwrap_or(0),
        Err(e) => return Err(AppendFailure::Error(e, records)),
    };
    // Serialize each record once, canonically: the same text is hashed and stored as
    // `record_json`.
    let jsons: Vec<String> = records.iter().map(canonical_record_json).collect();
    let mut entries: Vec<AuditEntry> = Vec::with_capacity(records.len());
    for (record, json) in records.into_iter().zip(&jsons) {
        seq += 1;
        let entry_hash = entry_hash_from_json(seq, &prev_hash, json);
        let entry = AuditEntry {
            seq,
            prev_hash: std::mem::replace(&mut prev_hash, entry_hash.clone()),
            record,
            entry_hash,
        };
        entries.push(entry);
    }
    let owed = rule.and_then(|c| checkpoint_owed(before, seq, last, c.every).map(|at| (c, at)));
    if owed.is_some() && !can_sign {
        return Err(AppendFailure::NeedsSync(records_of(entries)));
    }
    let mut created = Vec::new();
    let written = entries
        .iter()
        .zip(&jsons)
        .try_for_each(|(entry, json)| tx.insert_entry(entry, json))
        .and_then(|()| {
            let Some((c, at)) = owed else {
                return Ok(());
            };
            let Some(entry) = entries.iter().find(|e| e.seq == at) else {
                return Err(AuditError::Storage(
                    "the checkpoint owed is not in the batch".into(),
                ));
            };
            let signer = (c.signer)().within(deadline);
            match Checkpoint::sign(&signer, entry.seq, &entry.entry_hash, entry.record.at) {
                Ok(cp) => {
                    tx.insert_checkpoint(&cp)?;
                    created.push(cp);
                    Ok(())
                }
                Err(AuditError::Signer(e))
                    if slack
                        && entries.iter().all(|e| slack_eligible(&e.record))
                        && seq
                            < first_boundary_after(last, c.every) + checkpoint_slack(c.every) =>
                {
                    // The audit crate has no logging of its own (no `tracing` or `log`):
                    // this goes to stderr like its other notices.
                    eprintln!(
                        "attenuo-audit: checkpoint at seq {at} not signed ({e}); seq {}..={seq} \
                         written in the checkpoint slack (up to seq {} at most)",
                        before + 1,
                        first_boundary_after(last, c.every) + checkpoint_slack(c.every) - 1,
                    );
                    Ok(())
                }
                Err(e) => Err(e),
            }
        });
    match written {
        Ok(()) => Ok(Appended {
            entries,
            created,
            head: seq,
        }),
        Err(e) => Err(AppendFailure::Error(e, records_of(entries))),
    }
}

/// Commit `records` in order, as one transaction when possible; one result per record.
/// `commit` runs one transaction (the store's, over [`append_in`]) of the records it is
/// given, the flag saying whether that transaction may use the checkpoint slack, and on
/// failure hands the records back. The whole batch may use the slack only when every record
/// in it may (`slack[i]` for `records[i]`). When the batch fails, its records are committed
/// again one transaction each, in the same order, each with its own `slack` flag, so one
/// record that cannot be written (a bad record, or one that may not use the slack while the
/// signer is down) fails only its own append. A batch of one is not retried.
pub(crate) fn append_batch(
    records: Vec<DecisionRecord>,
    slack: &[bool],
    mut commit: impl FnMut(
        Vec<DecisionRecord>,
        bool,
    ) -> Result<Vec<AuditEntry>, (AuditError, Vec<DecisionRecord>)>,
) -> Vec<Result<AuditEntry, AuditError>> {
    let n = records.len();
    let all_slack = !slack.is_empty() && slack.iter().all(|s| *s);
    match commit(records, all_slack) {
        Ok(entries) => entries.into_iter().map(Ok).collect(),
        Err((e, _)) if n == 1 => vec![Err(e)],
        // Something in the batch failed and the transaction rolled back. Find out which
        // record it was by committing them one at a time, in the same order.
        Err((_, records)) => records
            .into_iter()
            .zip(slack.iter().copied().chain(std::iter::repeat(false)))
            .map(|(r, slack)| match commit(vec![r], slack) {
                Ok(mut one) => one.pop().ok_or_else(no_entry_for_record),
                Err((e, _)) => Err(e),
            })
            .collect(),
    }
}

/// A prune [`prune_in`] left in the transaction.
pub(crate) struct Pruned {
    /// What the prune answers.
    pub(crate) outcome: PruneOutcome,
    /// The "before" checkpoint, when this prune signed it: for the store's hook.
    pub(crate) created_before: Option<Checkpoint>,
    /// The anchor and the "after" checkpoint this prune signed: for the store's hooks.
    pub(crate) created: Option<(Anchor, Checkpoint)>,
}

impl Pruned {
    /// Whether there is something to commit: `false` for a repeat of a prune that was made
    /// already, which only read (the store rolls back).
    pub(crate) fn wrote(&self) -> bool {
        !self.outcome.already
    }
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
/// at `through`, the minimum age, a live run, the sink (the previous anchor delivered, then a
/// checkpoint at or past `through` delivered), the `[[audit.export]]` cursors. `Ok` carries
/// the checkpoint at `through`.
fn check_guards<T: PruneTx + ?Sized>(
    tx: &mut T,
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
    let (cp, at) = match (cp, link) {
        (Some(cp), Some((hash, at))) if cp.head_hash == hash => (cp, at),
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
    let at = parse_time(&at)?;
    if at > age_cutoff(limits) {
        return Err(refused(
            PruneGuard::TooRecent,
            format!(
                "the entry at seq {through} was written at {}, less than [audit.retention] \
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
        // the only record of where the log starts that is not in this store.
        if let Some(prev) = tx.newest_anchor()?.filter(|a| a.shipped_at.is_none()) {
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

/// The prune through `through` inside `tx` (ADR-0015); the store then commits when
/// [`Pruned::wrote`]. `signer` signs its checkpoints and anchor, all within one
/// [`SIGNING_BUDGET`] that starts here.
///
/// In order: a repeat of a prune made already (an anchor through `through`) answers that
/// anchor when `archive_sha256` is the same and [`PruneGuard::Conflict`] when not, after
/// checking `expect` against it; otherwise the guards are checked again inside the
/// transaction ([`check_guards`]) and `expect` against the log, the export cursors' drops are
/// recorded (step 1); the "before" checkpoint of the head `H` is signed and inserted when the
/// head has none (step 2; a stored one that disagrees with the head is
/// [`AuditError::Corrupt`]); the prune record that `record` builds from
/// [`Anchor::prune_arguments`] is chained and inserted at `P = H + 1` (step 3); the anchor is
/// signed over the boundary and `P` and checked against the record (step 4); the "after"
/// checkpoint at `P` is signed and inserted (step 5); the anchor row is inserted as
/// [`AnchorState::Deleting`] (step 6). The first error ends the prune.
///
/// # Errors
///
/// [`AuditError::PruneRefused`] naming the guard that refused it, [`AuditError::Corrupt`],
/// [`AuditError::Signer`], [`AuditError::TimeFormat`] or [`AuditError::TimeParse`], or a store
/// fault. The store rolls back.
pub(crate) fn prune_in<T: PruneTx + ?Sized>(
    tx: &mut T,
    signer: &attenuo_token::DetachedSigner,
    through: u64,
    archive_sha256: Option<String>,
    expect: &PruneExpect,
    limits: &PruneLimits,
    record: impl FnOnce(&Value) -> DecisionRecord,
) -> Result<Pruned, AuditError> {
    let now = limits.now;
    // One budget for the up to three signatures below (ADR-0035): a slow external signer
    // fails the prune rather than hold the write lock a revocation waits for.
    let signer = signer.within(Instant::now() + SIGNING_BUDGET);
    // A repeat of a request that succeeded.
    if let Some(existing) = tx.anchor_at(through)? {
        let a = &existing.anchor;
        check_expect(
            expect,
            a.previous_through_seq.map_or(1, |p| p + 1),
            through,
            &a.through_hash,
            "the stored prune through this seq",
        )?;
        if existing.anchor.archive_sha256 == archive_sha256 {
            let p = existing.anchor.prune_seq;
            let outcome = PruneOutcome {
                checkpoint_before: tx.checkpoint_at(p.saturating_sub(1))?,
                checkpoint_after: tx.checkpoint_at(p)?,
                anchor: existing,
                already: true,
            };
            return Ok(Pruned {
                outcome,
                created_before: None,
                created: None,
            });
        }
        return Err(refused(
            PruneGuard::Conflict,
            format!(
                "the log was already pruned through seq {through} with another \
                 archive_sha256"
            ),
        ));
    }
    // 1. The guards, again, inside the transaction.
    let previous = tx.newest_anchor()?.map(|a| a.anchor.through_seq);
    let cp_b = check_guards(tx, through, previous.unwrap_or(0), limits)?;
    check_expect(
        expect,
        previous.map_or(1, |p| p + 1),
        through,
        &cp_b.head_hash,
        "the log",
    )?;
    // ADR-0036: a sink whose max_lag_records let the prune past it drops records.
    tx.record_prune_drops(through, &cp_b.head_hash, now)?;
    tx.after_prune_step(1)?;
    // 2. The "before" checkpoint of the head, if it has none.
    let (head, head_hash) = tx.head_link()?;
    let before = match tx.checkpoint_at(head)? {
        Some(cp) if cp.head_hash == head_hash => (cp, false),
        Some(_) => {
            return Err(AuditError::Corrupt {
                seq: head,
                detail: "a stored checkpoint disagrees with the log at its seq".into(),
            })
        }
        None => {
            let cp = Checkpoint::sign(&signer, head, &head_hash, now)?;
            tx.insert_checkpoint(&cp)?;
            (cp, true)
        }
    };
    tx.after_prune_step(2)?;
    // 3. The prune record at P = H + 1.
    let arguments = Anchor::prune_arguments(
        through,
        &cp_b.head_hash,
        previous,
        archive_sha256.as_deref(),
    );
    let record = record(&arguments);
    let json = canonical_record_json(&record);
    let prune_seq = head + 1;
    let entry = AuditEntry {
        seq: prune_seq,
        entry_hash: entry_hash_from_json(prune_seq, &head_hash, &json),
        prev_hash: head_hash,
        record,
    };
    tx.insert_entry(&entry, &json)?;
    tx.after_prune_step(3)?;
    // 4. The anchor, naming P and its hash.
    let anchor = Anchor::sign(
        &signer,
        through,
        &cp_b.head_hash,
        prune_seq,
        &entry.entry_hash,
        previous,
        archive_sha256.clone(),
        now,
    )?;
    if anchor.check_prune_record(&entry).is_err() {
        return Err(AuditError::Storage(
            "the prune record does not carry the digest of the prune's arguments".into(),
        ));
    }
    tx.after_prune_step(4)?;
    // 5. The "after" checkpoint at P.
    let after = Checkpoint::sign(&signer, prune_seq, &entry.entry_hash, now)?;
    tx.insert_checkpoint(&after)?;
    tx.after_prune_step(5)?;
    // 6. The anchor row, deleting.
    tx.insert_anchor(&anchor, AnchorState::Deleting)?;
    tx.after_prune_step(6)?;
    let created_before = before.1.then(|| before.0.clone());
    let outcome = PruneOutcome {
        anchor: StoredAnchor {
            anchor: anchor.clone(),
            state: AnchorState::Deleting,
            shipped_at: None,
        },
        checkpoint_before: Some(before.0),
        checkpoint_after: Some(after.clone()),
        already: false,
    };
    Ok(Pruned {
        outcome,
        created_before,
        created: Some((anchor, after)),
    })
}

//! Replication attestation and the database half of the rollback checks (ADR-0037 section 7;
//! plan PR 8).
//!
//! **What the operator attests** ([`ReplicationMode`], `[store] replication` once the server
//! config takes Postgres, plan PR 11): how a commit the server was told about survives the
//! loss of the Postgres primary. Each tick of the leader lease ([`super::LeaderLease`]) reads
//! the settings that decide it on the lease's own connection, before the tick's own
//! `SET LOCAL`s, and judges them ([`judge`]):
//!
//! - `synchronous_commit = off` is refused in every mode: a commit is acknowledged before it
//!   is on disk anywhere.
//! - [`ReplicationMode::Synchronous`]: `synchronous_commit` must be `on` or `remote_apply`
//!   and `synchronous_standby_names` must name a standby. Anything else is refused: the node
//!   does not lead, and a leader steps down at the tick that sees the change. The standbys
//!   that `pg_stat_replication` shows are reported; none in state `sync` or `quorum` is a
//!   warning, not a refusal (commits, the lease's renewal among them, then wait for one, so
//!   the leader fences itself).
//! - [`ReplicationMode::Storage`] and [`ReplicationMode::AsyncAccepted`] cannot be checked
//!   from inside Postgres; the server logs them at start, the second as a warning.
//!
//! **The cheap rollback check** ([`judge_head`]): each node keeps the last audit head it saw
//! and checks, at every tick, that the head did not move back and that the row at that seq
//! still has that hash (or was pruned with every row below it). A head that moved back is a database that lost commits (a failover
//! to a standby that was behind, a restore): the node does not lead again until it restarts.
//!
//! **The full check** ([`judge_reference`]) compares the database with the reference kept
//! outside it: the newest checkpoint the sink acknowledged, read back from the sink by the
//! server. It runs at start, at each takeover and after the lease's connection was opened
//! again.

use std::fmt;

/// How the operator says a commit survives the loss of the primary (ADR-0037 section 7). The
/// server refuses to start on Postgres without one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplicationMode {
    /// A synchronous standby: `synchronous_commit` is `on` or `remote_apply` and
    /// `synchronous_standby_names` is not empty. Checked at every tick of the lease.
    Synchronous,
    /// The service replicates below Postgres and loses no acknowledged commit (a storage
    /// layer that does). Not checkable; logged at every start.
    Storage,
    /// The operator accepts that a failover can lose acknowledged commits, revocations
    /// included. Logged as a warning at every start; the server needs a readable rollback
    /// reference with it.
    AsyncAccepted,
}

impl ReplicationMode {
    /// The config value: `synchronous`, `storage` or `async_accepted`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Synchronous => "synchronous",
            Self::Storage => "storage",
            Self::AsyncAccepted => "async_accepted",
        }
    }

    /// The mode a config value names, if any.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "synchronous" => Some(Self::Synchronous),
            "storage" => Some(Self::Storage),
            "async_accepted" => Some(Self::AsyncAccepted),
            _ => None,
        }
    }
}

impl fmt::Display for ReplicationMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether the server needs a rollback reference outside the database (ADR-0037 section 7,
/// "When a reference is required"). Default [`RollbackReference::Required`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RollbackReference {
    /// A reference is required: an `[audit.sink]` the server can read the newest acknowledged
    /// checkpoint back from (S3, or a webhook with `reference_url`).
    #[default]
    Required,
    /// `rollback_reference = "none_attested"`: the operator runs without one and says so;
    /// every promotion record carries it. Not allowed with
    /// [`ReplicationMode::AsyncAccepted`].
    NoneAttested,
}

impl RollbackReference {
    /// The config value: `required` or `none_attested`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::NoneAttested => "none_attested",
        }
    }
}

/// A standby as `pg_stat_replication` shows it to this login. The state columns are `None`
/// when the login may not see them (they need `pg_read_all_stats` or a superuser).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandbyState {
    /// `application_name`, the name `synchronous_standby_names` matches.
    pub name: String,
    /// `state`: `streaming`, `catchup`, ...
    pub state: Option<String>,
    /// `sync_state`: `sync`, `quorum`, `potential` or `async`.
    pub sync_state: Option<String>,
}

/// What the last tick of the lease found about replication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplicationReport {
    /// The mode attested.
    pub mode: ReplicationMode,
    /// `synchronous_commit` of the lease's session, as the runtime login gets it.
    pub synchronous_commit: String,
    /// `synchronous_standby_names` of the server.
    pub synchronous_standby_names: String,
    /// The standbys `pg_stat_replication` shows.
    pub standbys: Vec<StandbyState>,
    /// The Postgres timeline, when this login may read it (from the name of the WAL file
    /// written now, else `pg_control_checkpoint()`).
    pub timeline: Option<i64>,
    /// Why the settings are refused in this mode: the node does not lead while this is set.
    pub refusal: Option<String>,
    /// What is worth a warning but does not stop the node.
    pub warning: Option<String>,
}

/// The verdict on the replication settings in `mode`: (refusal, warning). See the module docs.
pub fn judge(
    mode: ReplicationMode,
    synchronous_commit: &str,
    synchronous_standby_names: &str,
    standbys: &[StandbyState],
) -> (Option<String>, Option<String>) {
    let sc = synchronous_commit.trim().to_ascii_lowercase();
    if sc == "off" {
        return (
            Some(
                "synchronous_commit is off: a commit is acknowledged before it is on disk, so a \
                 crash loses it; this is refused in every replication mode"
                    .into(),
            ),
            None,
        );
    }
    match mode {
        ReplicationMode::Synchronous => {
            if sc != "on" && sc != "remote_apply" {
                return (
                    Some(format!(
                        "replication is attested as synchronous, but synchronous_commit is \
                         {sc}: it must be on or remote_apply"
                    )),
                    None,
                );
            }
            if synchronous_standby_names.trim().is_empty() {
                return (
                    Some(
                        "replication is attested as synchronous, but synchronous_standby_names \
                         is empty: a commit waits for no standby, so a failover can lose it"
                            .into(),
                    ),
                    None,
                );
            }
            let synced = standbys
                .iter()
                .any(|s| matches!(s.sync_state.as_deref(), Some("sync") | Some("quorum")));
            let hidden = standbys.iter().any(|s| s.sync_state.is_none());
            let warning = (!synced && !hidden).then(|| {
                "no standby is synchronous now: every commit, the leader lease's renewal \
                 among them, waits until one is, so the leader fences itself"
                    .to_owned()
            });
            (None, warning)
        }
        ReplicationMode::Storage => (None, None),
        ReplicationMode::AsyncAccepted => (
            None,
            Some(
                "replication is attested as async_accepted: a failover of Postgres can lose \
                 commits that were acknowledged, revocations included"
                    .into(),
            ),
        ),
    }
}

/// The audit head as one tick saw it: `(seq, entry_hash)`.
pub type Head = (i64, String);

/// The cheap rollback check (ADR-0037 section 7, rule 4): the head seen now, `head`, against
/// the last one this node saw, `last`. `row_at_last` is the `entry_hash` of the row at
/// `last`'s seq now (`None` when there is no such row) and `first_retained` the lowest seq
/// still in `audit` (a prune deletes a prefix). `Err` names the rollback.
///
/// # Errors
///
/// The head moved back, or the row at the last seq seen has another hash, or is gone while
/// rows below it are not.
pub fn judge_head(
    last: Option<&Head>,
    head: &Head,
    row_at_last: Option<&str>,
    first_retained: Option<i64>,
) -> Result<(), String> {
    let Some((seq, hash)) = last else {
        return Ok(());
    };
    if head.0 < *seq {
        return Err(format!(
            "the audit head moved back from seq {seq} to seq {}: the database lost commits \
             this node saw (a failover to a standby that was behind, or a restore)",
            head.0
        ));
    }
    if head.0 == *seq && head.1 != *hash {
        return Err(format!(
            "the audit head at seq {seq} has another hash than the one this node saw there: \
             the database lost commits and took others"
        ));
    }
    match row_at_last {
        Some(h) if h != hash => Err(format!(
            "the audit row at seq {seq} has another hash than the one this node saw there: the \
             database lost commits and took others"
        )),
        Some(_) => Ok(()),
        None if *seq == 0 => Ok(()),
        None if first_retained.is_some_and(|f| f > *seq) => Ok(()),
        None => Err(format!(
            "the audit row at seq {seq}, which this node saw as the head, is gone while rows \
             below it are not pruned"
        )),
    }
}

/// The newest checkpoint the sink acknowledged, as read back from it: `(seq, head_hash)` of a
/// checkpoint whose signature verified under a key the node's keys file lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    /// The checkpoint's seq.
    pub seq: u64,
    /// The entry hash it signs.
    pub head_hash: String,
    /// Its signature, base64url.
    pub signature: String,
}

/// What the database holds that the full check compares with the reference, read in one
/// snapshot ([`super::PostgresAudit::rollback_view`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RollbackView {
    /// The audit head.
    pub head_seq: u64,
    /// Its hash.
    pub head_hash: String,
    /// The `entry_hash` of the row at the reference's seq, if there is such a row. At seq 0, where
    /// a checkpoint of an empty chain is, the chain's genesis hash: no row is lost there.
    pub entry_at_reference: Option<String>,
    /// `(head_hash, signature)` of the checkpoint row at the reference's seq, if any.
    pub checkpoint_at_reference: Option<(String, String)>,
    /// `(through_seq, through_hash)` of the newest prune anchor that verifies under a key the
    /// node trusts, if any.
    pub anchor: Option<(u64, String)>,
    /// The highest seq a checkpoint delivery row of this sink says was delivered, among the
    /// rows whose signature verifies.
    pub delivered_seq: Option<u64>,
    /// The highest `delivered_seq` of the audit export cursors.
    pub export_cursor_seq: Option<u64>,
}

/// The full rollback check (ADR-0037 section 7, rule 3) on what the database holds (`view`)
/// against the reference outside it: `reference` is `Ok(None)` when the sink holds no
/// checkpoint, `Err` when it could not be read. `required` says whether the node must have a
/// readable reference. `Ok` when the database holds everything the reference attests.
///
/// # Errors
///
/// [`RollbackVerdict::Rollback`] when the database is behind or off what was attested
/// outside it, [`RollbackVerdict::Unavailable`] when the reference could not be read and the
/// node may not go on without it.
pub fn judge_reference(
    view: &RollbackView,
    reference: Result<Option<&Reference>, &str>,
    required: bool,
) -> Result<(), RollbackVerdict> {
    judge_within(view)?;
    let reference = match reference {
        Err(why) => {
            if let Some(d) = view.delivered_seq {
                return Err(RollbackVerdict::Unavailable(format!(
                    "the sink's newest checkpoint could not be read ({why}), and the database \
                     records a delivery through seq {d}: the database cannot be checked \
                     against what left it"
                )));
            }
            if required {
                return Err(RollbackVerdict::Unavailable(format!(
                    "the sink's newest checkpoint could not be read ({why}), and a rollback \
                     reference is required"
                )));
            }
            return Ok(());
        }
        Ok(None) => {
            if let Some(d) = view.delivered_seq {
                return Err(RollbackVerdict::Unavailable(format!(
                    "the sink holds no checkpoint, but the database records a delivery through \
                     seq {d}: the sink is not the one the deliveries went to, or it lost them"
                )));
            }
            return Ok(());
        }
        Ok(Some(r)) => r,
    };
    if let Some(d) = view.delivered_seq.filter(|&d| d > reference.seq) {
        return Err(RollbackVerdict::Unavailable(format!(
            "the sink's newest checkpoint is at seq {}, but the database records a delivery \
             through seq {d}: the reference is behind and cannot be trusted",
            reference.seq
        )));
    }
    if view.head_seq < reference.seq {
        return Err(RollbackVerdict::Rollback(format!(
            "the audit head is at seq {}, below the checkpoint at seq {} that the sink \
             acknowledged: the database lost commits that were attested outside it",
            view.head_seq, reference.seq
        )));
    }
    match &view.entry_at_reference {
        Some(h) if *h != reference.head_hash => {
            return Err(RollbackVerdict::Rollback(format!(
                "the audit row at seq {} is not the one the sink's checkpoint signs: the \
                 database holds another history",
                reference.seq
            )));
        }
        Some(_) => {}
        None => match &view.anchor {
            Some((through, hash)) if *through == reference.seq && *hash != reference.head_hash => {
                return Err(RollbackVerdict::Rollback(format!(
                    "the prune anchor through seq {through} is not the history the sink's \
                     checkpoint signs"
                )));
            }
            Some((through, _)) if *through >= reference.seq => {}
            _ => {
                return Err(RollbackVerdict::Rollback(format!(
                    "the audit row at seq {} that the sink's checkpoint signs is gone and no \
                     trusted prune anchor covers it",
                    reference.seq
                )));
            }
        },
    }
    if let Some((hash, signature)) = &view.checkpoint_at_reference {
        if *hash != reference.head_hash || *signature != reference.signature {
            return Err(RollbackVerdict::Rollback(format!(
                "the checkpoint row at seq {} is not the one the sink holds",
                reference.seq
            )));
        }
    }
    Ok(())
}

/// The part of the full check that needs no reference outside the database (a node with no
/// sink that can be read back, and `none_attested`): no audit export cursor and no recorded
/// delivery of a checkpoint is above the audit head. Each was written at or below the head
/// of its time, and neither is ever moved back, so one above the head is a database that lost
/// commits.
///
/// # Errors
///
/// [`RollbackVerdict::Rollback`] when one is above the head.
pub fn judge_within(view: &RollbackView) -> Result<(), RollbackVerdict> {
    if let Some(c) = view.export_cursor_seq.filter(|&c| c > view.head_seq) {
        return Err(RollbackVerdict::Rollback(format!(
            "an audit export cursor says seq {c} was exported, but the audit head is at seq {}: \
             the database lost commits",
            view.head_seq
        )));
    }
    if let Some(d) = view.delivered_seq.filter(|&d| d > view.head_seq) {
        return Err(RollbackVerdict::Rollback(format!(
            "the database records a delivery of the checkpoint at seq {d}, but the audit head is \
             at seq {}: the database lost commits",
            view.head_seq
        )));
    }
    Ok(())
}

/// Why the full rollback check did not pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RollbackVerdict {
    /// The database is behind, or off, what was attested outside it: the node refuses to
    /// lead until an operator follows the recovery runbook (ADR-0037 section 7).
    Rollback(String),
    /// The check could not be made (the reference could not be read): the node does not
    /// lead now and tries again later.
    Unavailable(String),
}

impl RollbackVerdict {
    /// The text.
    pub fn detail(&self) -> &str {
        match self {
            Self::Rollback(s) | Self::Unavailable(s) => s,
        }
    }
}

impl fmt::Display for RollbackVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.detail())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn standby(sync: Option<&str>) -> StandbyState {
        StandbyState {
            name: "s1".into(),
            state: Some("streaming".into()),
            sync_state: sync.map(str::to_owned),
        }
    }

    #[test]
    fn synchronous_commit_off_is_refused_in_every_mode() {
        for mode in [
            ReplicationMode::Synchronous,
            ReplicationMode::Storage,
            ReplicationMode::AsyncAccepted,
        ] {
            let (refused, _) = judge(mode, "OFF", "s1", &[standby(Some("sync"))]);
            assert!(refused.is_some(), "{mode}");
        }
    }

    #[test]
    fn synchronous_needs_a_named_standby_and_a_waiting_commit() {
        let ok = judge(
            ReplicationMode::Synchronous,
            "on",
            "s1",
            &[standby(Some("sync"))],
        );
        assert_eq!(ok, (None, None));
        let ok = judge(
            ReplicationMode::Synchronous,
            "remote_apply",
            "ANY 1 (s1, s2)",
            &[standby(Some("quorum"))],
        );
        assert_eq!(ok, (None, None));
        assert!(judge(ReplicationMode::Synchronous, "on", "  ", &[])
            .0
            .is_some());
        for sc in ["local", "remote_write"] {
            assert!(
                judge(ReplicationMode::Synchronous, sc, "s1", &[])
                    .0
                    .is_some(),
                "{sc}"
            );
        }
        // Named but none in sync now: a warning, not a refusal.
        let (refused, warning) = judge(
            ReplicationMode::Synchronous,
            "on",
            "s1",
            &[standby(Some("async"))],
        );
        assert!(refused.is_none());
        assert!(warning.is_some());
        let (_, warning) = judge(ReplicationMode::Synchronous, "on", "s1", &[]);
        assert!(warning.is_some());
        // States this login may not see: no claim either way.
        let (_, warning) = judge(ReplicationMode::Synchronous, "on", "s1", &[standby(None)]);
        assert!(warning.is_none());
    }

    #[test]
    fn storage_and_async_are_not_checked_but_async_warns() {
        assert_eq!(
            judge(ReplicationMode::Storage, "local", "", &[]),
            (None, None)
        );
        let (refused, warning) = judge(ReplicationMode::AsyncAccepted, "on", "", &[]);
        assert!(refused.is_none());
        assert!(warning.is_some());
    }

    #[test]
    fn the_modes_parse_as_written() {
        for mode in [
            ReplicationMode::Synchronous,
            ReplicationMode::Storage,
            ReplicationMode::AsyncAccepted,
        ] {
            assert_eq!(ReplicationMode::parse(mode.as_str()), Some(mode));
        }
        assert_eq!(ReplicationMode::parse("Synchronous"), None);
    }

    #[test]
    fn the_cheap_check_finds_a_head_that_moved_back_or_changed() {
        let last: Head = (10, "a".into());
        assert!(judge_head(None, &(3, "x".into()), None, None).is_ok());
        assert!(judge_head(Some(&last), &(12, "c".into()), Some("a"), None).is_ok());
        assert!(judge_head(Some(&last), &(10, "a".into()), Some("a"), None).is_ok());
        assert!(judge_head(Some(&last), &(9, "z".into()), None, None).is_err());
        // Moved back, though the row it saw is still there (and nothing was pruned).
        assert!(judge_head(Some(&last), &(9, "z".into()), Some("a"), None).is_err());
        assert!(judge_head(Some(&last), &(9, "z".into()), Some("a"), Some(1)).is_err());
        assert!(judge_head(Some(&last), &(10, "b".into()), Some("b"), None).is_err());
        assert!(judge_head(Some(&last), &(12, "c".into()), Some("b"), None).is_err());
        assert!(judge_head(Some(&last), &(12, "c".into()), None, None).is_err());
        assert!(judge_head(Some(&last), &(12, "c".into()), None, Some(10)).is_err());
        assert!(judge_head(Some(&last), &(12, "c".into()), None, Some(11)).is_ok());
        assert!(judge_head(Some(&(0, "g".into())), &(0, "g".into()), None, None).is_ok());
    }

    fn view(head: u64) -> RollbackView {
        RollbackView {
            head_seq: head,
            head_hash: "h".into(),
            entry_at_reference: Some("r".into()),
            checkpoint_at_reference: Some(("r".into(), "sig".into())),
            anchor: None,
            delivered_seq: Some(20),
            export_cursor_seq: None,
        }
    }

    fn reference() -> Reference {
        Reference {
            seq: 20,
            head_hash: "r".into(),
            signature: "sig".into(),
        }
    }

    fn rollback(r: Result<(), RollbackVerdict>) -> bool {
        matches!(r, Err(RollbackVerdict::Rollback(_)))
    }

    fn unavailable(r: Result<(), RollbackVerdict>) -> bool {
        matches!(r, Err(RollbackVerdict::Unavailable(_)))
    }

    #[test]
    fn the_full_check_compares_the_head_with_the_reference() {
        let r = reference();
        assert!(judge_reference(&view(25), Ok(Some(&r)), true).is_ok());
        assert!(judge_reference(&view(20), Ok(Some(&r)), true).is_ok());
        assert!(rollback(judge_reference(&view(19), Ok(Some(&r)), true)));
        let mut v = view(25);
        v.entry_at_reference = Some("other".into());
        assert!(rollback(judge_reference(&v, Ok(Some(&r)), true)));
        let mut v = view(25);
        v.checkpoint_at_reference = Some(("r".into(), "another".into()));
        assert!(rollback(judge_reference(&v, Ok(Some(&r)), true)));
        // Pruned: an anchor at or past the seq covers it; one at it must agree.
        let mut v = view(25);
        v.entry_at_reference = None;
        v.checkpoint_at_reference = None;
        assert!(rollback(judge_reference(&v, Ok(Some(&r)), true)));
        v.anchor = Some((22, "x".into()));
        assert!(judge_reference(&v, Ok(Some(&r)), true).is_ok());
        v.anchor = Some((20, "x".into()));
        assert!(rollback(judge_reference(&v, Ok(Some(&r)), true)));
        v.anchor = Some((20, "r".into()));
        assert!(judge_reference(&v, Ok(Some(&r)), true).is_ok());
        // An export cursor past the head.
        let mut v = view(25);
        v.export_cursor_seq = Some(26);
        assert!(rollback(judge_reference(&v, Ok(Some(&r)), true)));
    }

    #[test]
    fn an_unreadable_reference_refuses_when_something_was_delivered_or_one_is_required() {
        let mut v = view(25);
        assert!(unavailable(judge_reference(&v, Err("down"), false)));
        // A delivery recorded above the head: lost commits, with or without a reference.
        let mut above = v.clone();
        above.delivered_seq = Some(above.head_seq + 1);
        assert!(rollback(judge_within(&above)));
        assert!(rollback(judge_reference(&above, Err("down"), false)));
        assert!(judge_within(&v).is_ok());
        assert!(unavailable(judge_reference(&v, Ok(None), false)));
        v.delivered_seq = None;
        assert!(unavailable(judge_reference(&v, Err("down"), true)));
        assert!(judge_reference(&v, Err("down"), false).is_ok());
        assert!(judge_reference(&v, Ok(None), true).is_ok());
        // A reference behind a recorded delivery is not trusted.
        let mut v = view(25);
        v.delivered_seq = Some(24);
        assert!(unavailable(judge_reference(
            &v,
            Ok(Some(&reference())),
            true
        )));
    }
}

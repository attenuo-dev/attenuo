//! The types of a prune behind a signed anchor (ADR-0015) that do not depend on the store:
//! the anchor as stored, the guards that refuse a prune and the limits they check, what a
//! request expects of the archive, and what a prune, a plan and a delete batch answer. The
//! chain engine (`chain_engine.rs`) and the [`AuditRetention`] trait use them, and every
//! store that prunes returns them. They are re-exported at the crate root and in
//! [`crate::sqlite`], where they were first defined.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

#[cfg(doc)]
use crate::audit_store::AuditRetention;
use crate::chain::ChainRef;
use crate::checkpoint::{Anchor, Checkpoint};
use crate::error::AuditError;

/// Where a prune's batched deletes are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnchorState {
    /// The prune is committed (every read starts after `through_seq`) and the rows at or
    /// below `through_seq` are being deleted in batches.
    Deleting,
    /// Every row at or below `through_seq`, and every checkpoint below it, is deleted.
    Done,
}

impl AnchorState {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Deleting => "deleting",
            Self::Done => "done",
        }
    }
}

/// An anchor as stored, with the state of its deletes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredAnchor {
    /// The signed anchor.
    #[serde(flatten)]
    pub anchor: Anchor,
    /// Where its batched deletes are.
    pub state: AnchorState,
    /// When `[audit.sink]` delivered the anchor (RFC 3339); `None` until then. The server
    /// queues an undelivered anchor again at start-up, and refuses the next prune with
    /// `sink_behind` until it is delivered. An anchor of a chain's imported section keeps what
    /// the source stored here: it is never queued, and no prune waits for it.
    pub shipped_at: Option<String>,
}

/// Which guard refused a prune ([`AuditError::PruneRefused`]). Each has its own HTTP code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PruneGuard {
    /// No signed checkpoint at the boundary, or one whose hash is not the entry's there.
    NotAtCheckpoint,
    /// The entry at the boundary is younger than the minimum age.
    TooRecent,
    /// A delegation chain whose root lease is still in the registry has a record at or below
    /// the boundary.
    LiveRun,
    /// The checkpoint sink is degraded or has not delivered a checkpoint at or after the
    /// boundary.
    SinkBehind,
    /// An earlier prune is still deleting its rows.
    InProgress,
    /// A prune through this boundary was already made with another archive digest.
    Conflict,
    /// The archive the request describes ([`PruneExpect`]) is not the prefix the prune
    /// removes: it does not start at the first retained seq, or its last entry is not the
    /// entry at the boundary. For a repeat, it does not match the stored anchor.
    ArchiveMismatch,
    /// The boundary is at or below the log's first retained seq already.
    AlreadyPruned,
    /// An `[[audit.export]]` sink has not delivered the records through the boundary, and
    /// its `max_lag_records` does not let the prune drop them (ADR-0036).
    ExportBehind,
    /// The prune would delete more entries than one prune may (Postgres only: its age check
    /// reads every entry it deletes, under the head's lock). Prune through an earlier
    /// boundary first; the plan names one.
    TooLarge,
}

impl PruneGuard {
    /// The stable code the server answers with.
    pub fn code(self) -> &'static str {
        match self {
            Self::NotAtCheckpoint => "prune_not_at_checkpoint",
            Self::TooRecent => "prune_too_recent",
            Self::LiveRun => "prune_live_run",
            Self::SinkBehind => "sink_behind",
            Self::InProgress => "prune_in_progress",
            Self::Conflict => "prune_conflict",
            Self::ArchiveMismatch => "prune_archive_mismatch",
            Self::AlreadyPruned => "audit_pruned",
            Self::ExportBehind => "export_behind",
            Self::TooLarge => "prune_too_large",
        }
    }
}

impl std::fmt::Display for PruneGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

/// How far the checkpoint sink has got, for the "sink caught up" guard. `None` in
/// [`PruneLimits::sink`] means there is no sink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SinkProgress {
    /// The sink reports itself degraded (queue full, or lagging past its limit).
    pub degraded: bool,
    /// The highest checkpoint seq it has delivered, if any.
    pub delivered_through: Option<u64>,
}

/// The guards that do not come from the file itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PruneLimits {
    /// The entry at the boundary must be at least this old (`[audit.retention]
    /// min_age_seconds`).
    pub min_age: time::Duration,
    /// The checkpoint sink, when one is configured.
    pub sink: Option<SinkProgress>,
    /// The time the guards are checked at, and the prune record's and signatures' time.
    pub now: OffsetDateTime,
}

/// What the request says about the archive it kept, checked inside the prune's transaction
/// (both optional, for clients that send only `through` and `archive_sha256`). Without them
/// nothing ties the digest to the entries the prune removes: an archive of `1001..=2000`
/// would let a prune through 2000 remove `1..=1000` archived nowhere.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PruneExpect {
    /// The archive's first seq: must be the log's first retained seq (1, or the previous
    /// boundary + 1).
    pub from: Option<u64>,
    /// The archive's last entry hash: must be the entry hash at `through`.
    pub through_hash: Option<String>,
}

/// A committed prune: the anchor, the two checkpoints around the prune record, and whether
/// this call made it or found it made already.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PruneOutcome {
    /// The anchor and its state.
    pub anchor: StoredAnchor,
    /// The checkpoint of the head before the prune record (`prune_seq - 1`).
    pub checkpoint_before: Option<Checkpoint>,
    /// The checkpoint at the prune record (`prune_seq`).
    pub checkpoint_after: Option<Checkpoint>,
    /// The same request was made before; nothing was written now.
    pub already: bool,
}

/// Why no row is deleted under an anchor whose signature does not verify ([`anchor_refused`]).
pub(crate) const ANCHOR_UNSIGNED: &str = "its signature does not verify under a trusted key";

/// The refusal of a prune's deletes on the chain of a tenant, `chain`, under its anchor through
/// `through`, for the reason `why`: the same answer on every store.
pub(crate) fn anchor_refused(chain: &ChainRef, through: u64, why: &str) -> AuditError {
    AuditError::Storage(format!(
        "the prune anchor of {} through seq {through} is not trusted ({why}); nothing was \
         deleted",
        chain.describe()
    ))
}

/// One batch of a prune's deletes ([`AuditRetention::prune_step`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PruneStep {
    /// The boundary of the prune whose rows were deleted; `None` when no prune is deleting.
    pub through_seq: Option<u64>,
    /// Entries deleted by this batch.
    pub deleted: u64,
    /// The prune is done: every row at or below its boundary is gone.
    pub done: bool,
}

/// What `GET /admin/audit/prune/plan` answers: the largest boundary the guards allow at or
/// below the one asked for, and which guard limited it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PrunePlan {
    /// The first retained seq now (1 for a log never pruned): the archive starts here.
    pub from: u64,
    /// The boundary the guards allow, if any.
    pub through: Option<u64>,
    /// Entries a prune through `through` removes.
    pub entries: u64,
    /// The checkpoint at `through`.
    pub checkpoint: Option<Checkpoint>,
    /// The time of the entry at `through`.
    pub at: Option<String>,
    /// The bounds each guard sets, and the one that limited `through` below the request.
    pub guards: PlanGuards,
    /// The newest anchor, if the log was pruned before.
    pub anchor: Option<StoredAnchor>,
}

/// The bound each guard of a [`PrunePlan`] sets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlanGuards {
    /// The boundary asked for (the head when none was given).
    pub requested: u64,
    /// With `before`: entries at or after this time are kept.
    pub before: Option<String>,
    /// Entries newer than this time are too recent to prune (`min_age_seconds`).
    pub min_age_cutoff: String,
    /// The first record of a chain whose root lease is still in the registry; the boundary
    /// must be below it.
    pub live_run_seq: Option<u64>,
    /// The highest checkpoint seq the sink has delivered (`None` without a sink).
    pub sink_delivered_through: Option<u64>,
    /// The sink is degraded: nothing can be pruned until it recovers.
    pub sink_degraded: bool,
    /// A prune is still deleting: nothing can be pruned until it is done.
    pub in_progress: bool,
    /// With a sink: the anchor of the newest prune is not delivered yet, so nothing can be
    /// pruned until it is (`sink_behind`). False for a log never pruned, without a sink, and
    /// for a tenant's chain whose newest anchor is that of its imported section: that one is
    /// never shipped, and no prune waits for it.
    pub anchor_undelivered: bool,
    /// What set `through` below `requested`: the refusal code of a guard, or `"before"` when
    /// it was the `before` time asked for; `None` when `through` is the request.
    pub limited_by: Option<&'static str>,
}

/// The boundary a plan is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanBound {
    /// Up to this seq.
    Through(u64),
    /// Entries older than this time.
    Before(OffsetDateTime),
}

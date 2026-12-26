//! Audit retention on Postgres (ADR-0015, ADR-0037 section 6): pruning a prefix of the log
//! behind a signed anchor, as on SQLite (`sqlite/retention.rs`), with the chain engine's guards
//! and steps (`chain_engine::prune_prepare`, `prune_sign`, `prune_commit`).
//!
//! **A prune**, in order: the guards and what is signed, read in one `REPEATABLE READ`
//! snapshot; the "before" checkpoint and the anchor signed with no transaction open; then one
//! write transaction behind the fence, committed with `synchronous_commit = on`, that locks
//! `audit_head` first, checks every guard and every signed value again, stores the "before"
//! checkpoint, appends the prune record at `H + 1` and inserts the anchor as `deleting`. The
//! "after" checkpoint is the signer's. Pending records are not drained in that transaction.
//!
//! While a prune runs, the appends of the same handle wait for it (the handle's prune gate),
//! as the ADR's writer takes no batches during a prune: at most two signatures. An append of
//! another handle that moves the head meanwhile makes the prune's transaction refuse with
//! "changed between the prune's signatures and its transaction"; nothing is written, and the
//! prune starts again from its signatures, at most `PRUNE_TRIES` times in all, with its
//! record made once (fail closed: a prune never signs over a head it did not read).
//!
//! **The deletes** ([`AuditRetention::prune_step`]) run as the prune login when one is set
//! ([`PostgresAudit::with_prune_login`](super::PostgresAudit::with_prune_login)): the delete
//! triggers refuse any other role (ADR-0037 section 8). Before any delete, the step checks
//! the anchor it deletes under: its signature under a key the handle trusts, a verified
//! checkpoint at its boundary of its hash, its prune record at `prune_seq`, and its previous
//! anchor. The triggers can check where an anchor points but not its signature, and the
//! runtime role may insert one (`trust.rs`).

use std::sync::RwLockWriteGuard;

use attenuo_core::DecisionRecord;
use serde_json::Value;
use time::OffsetDateTime;

use super::log::{seq_of, PgChainTx, PostgresAudit};
use super::opening::ChainReads;
use super::trust::{self, AnchorList, SignedScan};
use super::{get, limit, parse_time, Tx};
use crate::audit_store::{AuditLog, AuditRetention};
use crate::chain::ChainRef;
use crate::chain_engine::{
    self, age_cutoff, fmt_utc, ChainTx, PruneChecked, PruneStart, PruneTx, SealedRun,
};
use crate::checkpoint::{Anchor, Checkpoint, CheckpointKeys, SignedVerifyReport};
use crate::error::AuditError;
use crate::opening::Reads as _;
use crate::prune::{
    AnchorState, PlanBound, PlanGuards, PruneExpect, PruneGuard, PruneLimits, PruneOutcome,
    PrunePlan, PruneStep, StoredAnchor,
};
use crate::record_seal::{prune_not_started, restate, BeforePrune, Ready, PRUNE_ATTEMPTS};

/// How a prune starts ([`PostgresAudit::start_prune`]).
pub(super) enum Started<'a> {
    /// A repeat of a prune made already: its outcome.
    Already(Box<PruneOutcome>),
    /// The gate, closed; what was checked behind it; and what to seal the prune's record with.
    Checked(RwLockWriteGuard<'a, ()>, Box<PruneChecked>, Ready),
}

/// Times a prune is tried when another handle's append moved the head between its signatures
/// and its transaction: so a busy log does not refuse every prune, and no prune loops.
const PRUNE_TRIES: usize = 4;

/// Most checkpoints a plan looks at below the tightest bound before it gives up.
const PLAN_SCAN: i64 = 100_000;

/// `(entry_hash, at)` of the entry at `seq`, read without decoding the record.
fn entry_link(tx: &mut Tx<'_>, seq: u64) -> Result<Option<(String, String)>, AuditError> {
    let Ok(seq) = i64::try_from(seq) else {
        return Ok(None);
    };
    tx.query_opt("SELECT entry_hash, at FROM audit WHERE seq = $1", &[&seq])?
        .map(|r| Ok((get(&r, 0)?, get(&r, 1)?)))
        .transpose()
}

/// Rows the age check reads in one query.
const AGE_PAGE: i64 = 256;

/// How the age check walks the rows of a prune, and how many one prune may cover.
#[derive(Debug, Clone, Copy)]
pub(super) struct AgeWalk {
    /// Seqs one statement of the walk covers: the statement filters on the time, which no
    /// index serves, so each is bounded by seq (the primary key) instead.
    pub(super) window: i64,
    /// Rows one prune deletes at most: the walk runs again in the prune's transaction, which
    /// holds the head's lock, so a backlog is taken in several prunes.
    pub(super) max_rows: u64,
}

impl Default for AgeWalk {
    /// Windows of 50,000 seqs (a few tens of milliseconds a statement) and at most 250,000
    /// rows a prune (well under a second of the head's lock, at about 1.2 microseconds a row).
    fn default() -> Self {
        Self {
            window: 50_000,
            max_rows: 250_000,
        }
    }
}

/// The earliest time the age check writes: the year 1, as RFC 3339 has no earlier one.
const EARLIEST: OffsetDateTime = time::macros::datetime!(0001-01-01 0:00 UTC);

/// The first entry in `(floor, through]` written after `cutoff`, or at or after `before`, with
/// its time. Every entry in the range is looked at, not the one at `through`: the runtime role
/// can append rows of any time (the chain trigger ties a row's `at` to its record's, not to
/// the clock), so the times of the rows do not grow with their seqs. Postgres compares the
/// times at microseconds, so the query takes the rows from a millisecond before either bound
/// and the times are compared here, as the guard compares them. Each statement covers at most
/// `walk.window` seqs. With `tenant`, the rows of that tenant's chain (`tenant_audit`).
pub(super) fn first_too_new(
    tx: &mut Tx<'_>,
    walk: AgeWalk,
    floor: u64,
    through: u64,
    cutoff: OffsetDateTime,
    before: Option<OffsetDateTime>,
    tenant: Option<&str>,
) -> Result<Option<(u64, OffsetDateTime)>, AuditError> {
    let from = before.map_or(cutoff, |b| b.min(cutoff)).max(EARLIEST);
    let from = super::fmt_time(from)?;
    let mut lo = super::big(floor, "seq")?;
    let end = super::big(through, "seq")?;
    let window = walk.window.max(1);
    while lo < end {
        let hi = lo.saturating_add(window).min(end);
        loop {
            let rows = match tenant {
                None => tx.query(
                    "SELECT seq, at FROM audit WHERE seq > $1 AND seq <= $2 \
                     AND at::timestamptz >= $3::text::timestamptz - interval '1 millisecond' \
                     ORDER BY seq LIMIT $4",
                    &[&lo, &hi, &from, &AGE_PAGE],
                )?,
                Some(t) => tx.query(
                    "SELECT seq, at FROM tenant_audit WHERE tenant = $5 AND seq > $1 \
                     AND seq <= $2 \
                     AND at::timestamptz >= $3::text::timestamptz - interval '1 millisecond' \
                     ORDER BY seq LIMIT $4",
                    &[&lo, &hi, &from, &AGE_PAGE, &t],
                )?,
            };
            for r in &rows {
                let seq: i64 = get(r, 0)?;
                let at = parse_time(&get::<String>(r, 1)?)?;
                if at > cutoff || before.is_some_and(|b| at >= b) {
                    return Ok(Some((seq_of(seq)?, at)));
                }
                lo = seq;
            }
            if i64::try_from(rows.len()).unwrap_or(i64::MAX) < AGE_PAGE {
                break;
            }
        }
        lo = hi;
    }
    Ok(None)
}

/// The first record of any delegation chain whose root lease is still in the registry (the
/// `leases` table of the same schema), as on SQLite: one lookup per root lease on
/// `audit_chain_id_idx`.
fn live_run_seq(tx: &mut Tx<'_>) -> Result<Option<u64>, AuditError> {
    let min: Option<i64> = get(
        &tx.query_one(
            "SELECT MIN((SELECT a.seq FROM audit a WHERE a.chain_id = l.id ORDER BY a.seq \
             LIMIT 1)) FROM leases l WHERE l.parent IS NULL",
            &[],
        )?,
        0,
    )?;
    min.map(seq_of).transpose()
}

/// The chain engine's view of a prune's transaction on Postgres.
impl PruneTx for PgChainTx<'_, '_> {
    /// The default chain has no imported section.
    fn refuse_imported_unverified(&mut self) -> Result<(), AuditError> {
        Ok(())
    }

    /// Only an anchor whose signature verifies: a row there that does not is an error.
    fn anchor_at(&mut self, through: u64) -> Result<Option<StoredAnchor>, AuditError> {
        self.flush()?;
        trust::anchor_at(self.tx, self.trust, through)
    }

    /// The prune in progress, verified; an error when the newest anchor row or the one
    /// deleting does not verify, so that no prune signs over it (`trust::prune_blocker`).
    fn deleting_anchor(&mut self) -> Result<Option<StoredAnchor>, AuditError> {
        self.flush()?;
        trust::prune_blocker(self.tx, self.trust)
    }

    fn entry_link(&mut self, seq: u64) -> Result<Option<(String, String)>, AuditError> {
        self.flush()?;
        entry_link(self.tx, seq)
    }

    /// Every entry in the range, not the boundary's only (`first_too_new`).
    fn first_too_recent(
        &mut self,
        floor: u64,
        through: u64,
        cutoff: OffsetDateTime,
    ) -> Result<Option<(u64, OffsetDateTime)>, AuditError> {
        self.flush()?;
        let max = self.walk.max_rows;
        if through.saturating_sub(floor) > max {
            return Err(chain_engine::refused(
                PruneGuard::TooLarge,
                format!(
                    "a prune through seq {through} would delete {} entries, more than the {max} \
                     one prune may delete; prune through a boundary at or below seq {} first",
                    through - floor,
                    floor.saturating_add(max)
                ),
            ));
        }
        first_too_new(self.tx, self.walk, floor, through, cutoff, None, None)
    }

    fn live_run_seq(&mut self) -> Result<Option<u64>, AuditError> {
        self.flush()?;
        live_run_seq(self.tx)
    }

    fn export_prune_bound(&mut self, head: u64) -> Result<Option<(u64, String)>, AuditError> {
        self.flush()?;
        super::export_cursor::prune_bound(self.tx, head)
    }

    fn record_prune_drops(
        &mut self,
        through: u64,
        through_hash: &str,
        now: OffsetDateTime,
    ) -> Result<(), AuditError> {
        self.flush()?;
        super::export_cursor::record_prune_drops(self.tx, through, through_hash, now)
    }

    fn insert_anchor(&mut self, a: &Anchor, state: AnchorState) -> Result<(), AuditError> {
        self.flush()?;
        let through = super::big(a.through_seq, "seq")?;
        let prune = super::big(a.prune_seq, "seq")?;
        let previous = a
            .previous_through_seq
            .map(|p| super::big(p, "seq"))
            .transpose()?;
        self.tx.execute(
            "INSERT INTO audit_anchors (through_seq, through_hash, prune_seq, prune_entry_hash, \
             previous_through_seq, archive_sha256, at, kid, signature, state, shipped_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NULL)",
            &[
                &through,
                &a.through_hash,
                &prune,
                &a.prune_entry_hash,
                &previous,
                &a.archive_sha256,
                &a.at,
                &a.kid,
                &a.signature,
                &state.as_str(),
            ],
        )?;
        Ok(())
    }

    #[cfg(any(test, feature = "testing"))]
    fn after_prune_step(&mut self, step: u8) -> Result<(), AuditError> {
        if self.fail_at == step {
            return Err(AuditError::Storage(format!(
                "prune step {step} failed on purpose"
            )));
        }
        Ok(())
    }
}

impl AuditRetention for PostgresAudit {
    fn pruned_through(&self) -> Result<Option<u64>, AuditError> {
        Ok(self.newest_anchor()?.map(|a| a.anchor.through_seq))
    }

    fn first_retained_seq(&self) -> Result<u64, AuditError> {
        Ok(self.pruned_through()?.map_or(1, |b| b.saturating_add(1)))
    }

    /// The newest anchor this handle trusts (`trust.rs`): one nobody signed is passed over.
    fn newest_anchor(&self) -> Result<Option<StoredAnchor>, AuditError> {
        self.inner
            .store
            .fenced_snapshot(|tx| super::trust::trusted_anchor(tx, &self.inner.trust))
    }

    /// The trusted ones only (`trust::listed_anchors`).
    fn anchors_before(&self, before: u64, n: usize) -> Result<Vec<StoredAnchor>, AuditError> {
        if n == 0 {
            return Ok(Vec::new());
        }
        self.inner.store.fenced_snapshot(|tx| {
            trust::listed_anchors(tx, &self.inner.trust, AnchorList::Before(before, n))
        })
    }

    /// The trusted ones only: an anchor nobody signed is never shipped. With a delivery sink,
    /// one a verified delivery row names left the host already, whichever node shipped it,
    /// and is not listed (plan PR 8).
    fn unshipped_anchors(&self) -> Result<Vec<StoredAnchor>, AuditError> {
        let sink = self.inner.delivery_sink.as_deref();
        self.inner.store.fenced_snapshot(|tx| {
            let mut out = Vec::new();
            for mut a in trust::listed_anchors(tx, &self.inner.trust, AnchorList::Unshipped)? {
                if let Some(id) = sink {
                    super::deliveries::mark_shipped(tx, &self.inner.trust, id, &mut a)?;
                }
                if a.shipped_at.is_none() {
                    out.push(a);
                }
            }
            Ok(out)
        })
    }

    /// As the prune login when one is set (`with_prune_login`): only the prune role may
    /// mark an anchor shipped (ADR-0037's update of PR 6).
    fn mark_anchor_shipped(&self, through_seq: u64, at: OffsetDateTime) -> Result<(), AuditError> {
        let through = super::big(through_seq, "seq")?;
        let at = fmt_utc(at);
        let store = self.inner.prune.as_ref().unwrap_or(&self.inner.store);
        store.write(|tx| {
            tx.execute(
                "UPDATE audit_anchors SET shipped_at = $2 \
                 WHERE through_seq = $1 AND shipped_at IS NULL",
                &[&through, &at],
            )?;
            Ok(())
        })
    }

    fn prune_plan(&self, bound: PlanBound, limits: &PruneLimits) -> Result<PrunePlan, AuditError> {
        self.plan_with_scan(bound, limits, PLAN_SCAN)
    }

    fn prune_through_expecting(
        &self,
        through: u64,
        archive_sha256: Option<String>,
        expect: &PruneExpect,
        limits: &PruneLimits,
        record: &dyn Fn(&Value) -> DecisionRecord,
    ) -> Result<PruneOutcome, AuditError> {
        // `record` is called at most once: a try after the first reuses its record, built from
        // the same arguments (they name the boundary, not the head). Arguments that changed
        // get the first record, which the prune's own checks then refuse.
        let made: std::cell::RefCell<Option<(Value, DecisionRecord)>> =
            std::cell::RefCell::new(None);
        let once = |arguments: &Value| -> DecisionRecord {
            let mut made = made.borrow_mut();
            if let Some((_, r)) = made.as_ref() {
                return r.clone();
            }
            let r = record(arguments);
            *made = Some((arguments.clone(), r.clone()));
            r
        };
        let mut tries = 0;
        loop {
            tries += 1;
            match self.prune_expecting(through, archive_sha256.clone(), expect, limits, &once) {
                Err(e) if tries < PRUNE_TRIES && chain_engine::is_moved(&e) => {}
                other => return other,
            }
        }
    }

    fn verify_retained_through(
        &self,
        through: u64,
        keys: &CheckpointKeys,
    ) -> Result<SignedVerifyReport, AuditError> {
        let (head, _, checkpoints, anchors) = self.verify_snapshot()?;
        let newest_prune = anchors.last().map_or(0, |a| a.anchor.prune_seq);
        let upper = through.max(newest_prune).min(head);
        let checkpoints: Vec<Checkpoint> =
            checkpoints.into_iter().filter(|c| c.seq <= upper).collect();
        self.verify_signed_from(upper, None, &checkpoints, &anchors, keys)
    }

    fn write_export(
        &self,
        from: u64,
        through: u64,
        exported_at: String,
        out: &mut dyn std::io::Write,
    ) -> Result<u64, AuditError> {
        const PAGE: usize = 1_000;
        let io = |e: std::io::Error| AuditError::Storage(format!("writing the export: {e}"));
        let head = crate::log::AuditSink::head(self)?.map_or(0, |h| h.seq);
        if from == 0 || through < from || through > head {
            return Err(AuditError::Export(format!(
                "cannot export seq {from}..={through} of a log whose head is {head}"
            )));
        }
        let anchor = self.newest_anchor()?.map(|a| a.anchor);
        let floor = anchor.as_ref().map(|a| a.through_seq);
        if floor.is_some_and(|f| from <= f) {
            return Err(AuditError::Export(format!(
                "seq {from} is pruned: the log starts after seq {}",
                floor.unwrap_or(0)
            )));
        }
        let header_anchor = anchor.filter(|a| from == a.through_seq + 1);
        // The format goes by the rows of the range, so the archive made again is the same bytes.
        let header = crate::ExportHeader::new(from, through, exported_at)
            .with_sealed(crate::AuditLog::holds_sealed(self, from, through)?)
            .with_anchor(header_anchor);
        out.write_all(crate::header_line(&header).as_bytes())
            .map_err(io)?;
        let all = crate::RecordFilter::default();
        let mut next = from;
        let mut written = 0u64;
        while next <= through {
            let want = usize::try_from(through - next + 1)
                .unwrap_or(PAGE)
                .min(PAGE);
            let page = self.range_filtered(next, through, &all, want)?;
            if self.pruned_through()? != floor {
                return Err(AuditError::Export(
                    "the log was pruned while the export was written".to_string(),
                ));
            }
            // A page starts at `next` and skips no seq: an export never covers a hole.
            super::log::contiguous(&page, next, floor.unwrap_or(0))?;
            let Some(last) = page.last().map(|e| e.seq) else {
                return Err(super::trust::missing(next, floor.unwrap_or(0)));
            };
            header.admits(&page)?;
            let mut text = String::new();
            for e in page.iter().filter(|e| e.seq <= through) {
                text.push_str(&crate::entry_line(e));
                written += 1;
            }
            out.write_all(text.as_bytes()).map_err(io)?;
            next = last + 1;
        }
        let mut text = String::new();
        for c in self.checkpoints_between(from, through)? {
            text.push_str(&crate::checkpoint_line(&c));
        }
        out.write_all(text.as_bytes()).map_err(io)?;
        Ok(written)
    }

    fn prune_step(&self, batch_rows: usize) -> Result<PruneStep, AuditError> {
        let store = self.inner.prune.as_ref().unwrap_or(&self.inner.store);
        // Most ticks find nothing to delete: say so without a write transaction (but fenced:
        // a node that does not lead answers `NotLeader`, not "nothing to do").
        if !store.fenced_snapshot(trust::any_deleting)? {
            return Ok(PruneStep::default());
        }
        let n = limit(batch_rows.max(1));
        store.write(|tx| {
            // Row-locked, and checked: nothing is deleted under an anchor that does not
            // check out.
            let Some(a) = trust::lock_deleting_anchor(tx, &self.inner.trust)? else {
                return Ok(PruneStep::default());
            };
            #[cfg(any(test, feature = "testing"))]
            super::log::take_hook(&self.inner.hooks.on_prune_step);
            let b = super::big(a.anchor.through_seq, "seq")?;
            let deleted = tx.execute(
                "DELETE FROM audit WHERE seq IN \
                 (SELECT seq FROM audit WHERE seq <= $1 ORDER BY seq LIMIT $2)",
                &[&b, &n],
            )?;
            let done = i64::try_from(deleted).unwrap_or(i64::MAX) < n;
            if done {
                tx.execute("DELETE FROM checkpoints WHERE seq < $1", &[&b])?;
                tx.execute(
                    "UPDATE audit_anchors SET state = 'done' WHERE through_seq = $1",
                    &[&b],
                )?;
            }
            Ok(PruneStep {
                through_seq: Some(a.anchor.through_seq),
                deleted,
                done,
            })
        })
    }
}

impl PostgresAudit {
    /// Tests: the age check's statements cover `window` seqs, and one prune deletes at most
    /// `max_rows` (both set small, so that a test runs them over a few rows).
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    #[must_use]
    pub fn with_prune_walk(mut self, window: i64, max_rows: u64) -> Self {
        self.inner_mut().walk = AgeWalk { window, max_rows };
        self
    }

    /// Tests: [`prune_plan`](AuditRetention::prune_plan) looking at most `scan` checkpoints.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn prune_plan_with_scan(
        &self,
        bound: PlanBound,
        limits: &PruneLimits,
        scan: i64,
    ) -> Result<PrunePlan, AuditError> {
        self.plan_with_scan(bound, limits, scan)
    }

    /// As SQLite's plan, in one `REPEATABLE READ` snapshot, over checkpoints that verify
    /// only (`trust.rs`): a checkpoint row nobody signed is never a boundary. A newest anchor
    /// row that does not verify makes it fail, as it makes the prune fail.
    fn plan_with_scan(
        &self,
        bound: PlanBound,
        limits: &PruneLimits,
        scan: i64,
    ) -> Result<PrunePlan, AuditError> {
        let keys = &self.inner.trust;
        let walk = self.inner.walk;
        // In platform scope: the floor (`live_run_seq`) counts every tenant's leases.
        self.inner.store.platform_fenced_snapshot(|tx| {
            let in_progress = trust::prune_blocker(tx, keys)?.is_some();
            let anchor = trust::signed_anchor(tx, keys)?;
            let floor = anchor.as_ref().map_or(0, |a| a.anchor.through_seq);
            let head = seq_of(get(
                &tx.query_one("SELECT seq FROM audit_head WHERE id = 1", &[])?,
                0,
            )?)?;
            let (requested, before) = match bound {
                PlanBound::Through(b) => (b.min(head), None),
                PlanBound::Before(t) => (head, Some(t)),
            };
            let cutoff = age_cutoff(limits);
            let live = live_run_seq(tx)?;
            let delivery_sink = self.inner.delivery_sink.as_deref();
            let durable = super::deliveries::durable_limits(tx, keys, delivery_sink, limits)?;
            let sink = durable.sink;
            let mut anchor = anchor;
            if let (Some(id), Some(a)) = (delivery_sink, anchor.as_mut()) {
                super::deliveries::mark_shipped(tx, keys, id, a)?;
            }
            let anchor_undelivered =
                sink.is_some() && anchor.as_ref().is_some_and(|a| a.shipped_at.is_none());
            let mut guards = PlanGuards {
                requested,
                before: before.map(fmt_utc),
                min_age_cutoff: fmt_utc(cutoff),
                live_run_seq: live,
                sink_delivered_through: sink.and_then(|s| s.delivered_through),
                sink_degraded: sink.is_some_and(|s| s.degraded),
                in_progress,
                anchor_undelivered,
                limited_by: None,
            };
            let mut upper = requested;
            let mut limit = |bound: u64, code: &'static str, upper: &mut u64| {
                if bound < *upper {
                    *upper = bound;
                    guards.limited_by = Some(code);
                }
            };
            if in_progress {
                limit(0, PruneGuard::InProgress.code(), &mut upper);
            }
            if let Some(s) = sink {
                let delivered = if s.degraded || anchor_undelivered {
                    0
                } else {
                    s.delivered_through.unwrap_or(0)
                };
                limit(delivered, PruneGuard::SinkBehind.code(), &mut upper);
            }
            if let Some((b, _)) = super::export_cursor::prune_bound(tx, head)? {
                limit(b, PruneGuard::ExportBehind.code(), &mut upper);
            }
            if let Some(l) = live {
                limit(l.saturating_sub(1), PruneGuard::LiveRun.code(), &mut upper);
            }
            // The newest time among the rows a prune through `upper` deletes, not the
            // boundary's (`first_too_new`): a prune ends before the first row too recent.
            // One prune deletes `max_rows` at most: a backlog goes in several.
            limit(
                floor.saturating_add(walk.max_rows),
                PruneGuard::TooLarge.code(),
                &mut upper,
            );
            if upper > floor {
                if let Some((seq, at)) =
                    first_too_new(tx, walk, floor, upper, cutoff, before, None)?
                {
                    let code = if at > cutoff {
                        PruneGuard::TooRecent.code()
                    } else {
                        "before"
                    };
                    limit(seq - 1, code, &mut upper);
                }
            }
            let mut found: Option<(Checkpoint, String)> = None;
            let mut passed_over: Option<&'static str> = None;
            if upper > floor {
                let mut walk = SignedScan::new(floor + 1, upper, true, scan);
                while let Some(cp) = walk.next(tx, keys)? {
                    let Some((hash, at)) = entry_link(tx, cp.seq)? else {
                        passed_over.get_or_insert(PruneGuard::NotAtCheckpoint.code());
                        continue;
                    };
                    let t = parse_time(&at)?;
                    let why = if hash != cp.head_hash {
                        Some(PruneGuard::NotAtCheckpoint.code())
                    } else if t > cutoff {
                        Some(PruneGuard::TooRecent.code())
                    } else if before.is_some_and(|b| t >= b) {
                        Some("before")
                    } else {
                        None
                    };
                    match why {
                        None => {
                            if cp.seq < upper {
                                passed_over.get_or_insert(PruneGuard::NotAtCheckpoint.code());
                            }
                            found = Some((cp, at));
                            break;
                        }
                        Some(code) => {
                            passed_over.get_or_insert(code);
                        }
                    }
                }
            }
            if guards.limited_by.is_none() {
                guards.limited_by = passed_over.or_else(|| {
                    found.is_none().then_some(if upper <= floor {
                        PruneGuard::AlreadyPruned.code()
                    } else {
                        PruneGuard::NotAtCheckpoint.code()
                    })
                });
            }
            let through = found.as_ref().map(|(cp, _)| cp.seq);
            if through == Some(requested) {
                guards.limited_by = None;
            }
            Ok(PrunePlan {
                from: floor + 1,
                entries: through.map_or(0, |t| t - floor),
                through,
                at: found.as_ref().map(|(_, at)| at.clone()),
                checkpoint: found.map(|(cp, _)| cp),
                guards,
                anchor,
            })
        })
    }

    /// The start of a prune of `chain` through `through`: `prepare`'s answer, and the gate,
    /// closed from before that read on: the appends of this handle wait.
    ///
    /// On a chain whose records are sealed the prune's record is sealed with the keys this
    /// gets, and every sealed entry up to the head is opened, as before any checkpoint
    /// (`opening.rs`). On every chain, a key whose last record the prune would take gets a new
    /// one first. None of that is done with the gate closed but the opening of what was appended
    /// since, from memory; so `prepare` may run more than once.
    ///
    /// # Errors
    ///
    /// What `prepare` answers; [`AuditError::Sealing`] when the chain's keys cannot be had;
    /// [`AuditError::SignerLatched`] for an entry this server cannot have written.
    pub(super) fn start_prune(
        &self,
        chain: &ChainRef,
        signer: Option<&attenuo_token::DetachedSigner>,
        through: u64,
        prepare: impl Fn(SealedRun) -> Result<PruneStart, AuditError>,
    ) -> Result<Started<'_>, AuditError> {
        let inner = &self.inner;
        // The guards first, so that a prune they refuse, and one that was made already, asks for
        // no key and writes nothing. The same for a chain that nothing signs.
        let sealed = inner.sealing.sealed_run(chain);
        if sealed == SealedRun::Opened || signer.is_none() {
            if let PruneStart::Already(outcome) = prepare(sealed)? {
                return Ok(Started::Already(outcome));
            }
        }
        let signer = signer.ok_or(AuditError::NoCheckpointSigner)?;
        for _ in 0..PRUNE_ATTEMPTS {
            inner.open_to_head(chain, signer)?;
            // After what may take long: the keys are used once the lock is held.
            let seal = inner.sealing.ready(chain)?;
            let gate = inner
                .gate
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let checked = match prepare(seal.sealed_run())? {
                PruneStart::Already(outcome) => return Ok(Started::Already(outcome)),
                PruneStart::Checked(checked) => checked,
            };
            let head = (checked.head, checked.head_hash.as_str());
            let left = ChainReads { inner, chain }
                .read(|tx| {
                    let sealing = &inner.sealing;
                    Ok(sealing.before_prune(&seal, signer, chain, through, head, tx))
                })?
                .map_err(|e| inner.signer.not_opened(e))?;
            match left {
                BeforePrune::Nothing => return Ok(Started::Checked(gate, checked, seal)),
                BeforePrune::Restate(keys) => {
                    drop(gate);
                    restate(self, chain, keys)?;
                }
                BeforePrune::Open => {}
            }
        }
        Err(prune_not_started())
    }

    /// A prune through `through` (see the module docs). `record` is called at most once.
    fn prune_expecting(
        &self,
        through: u64,
        archive_sha256: Option<String>,
        expect: &PruneExpect,
        limits: &PruneLimits,
        record: &dyn Fn(&Value) -> DecisionRecord,
    ) -> Result<PruneOutcome, AuditError> {
        let inner = &self.inner;
        let c = inner
            .checkpointing
            .as_ref()
            .ok_or(AuditError::NoCheckpointSigner)?;
        self.ensure_threads();
        #[cfg(any(test, feature = "testing"))]
        let fail_at = inner
            .hooks
            .prune_fail_at
            .load(std::sync::atomic::Ordering::SeqCst);
        // 1. The guards and what is signed, in one snapshot.
        let sink = inner.delivery_sink.as_deref();
        // In platform scope: the prune's guards read the floor (`live_run_seq`), which counts
        // every tenant's leases. Platform scope reads them and can write none.
        let chain = ChainRef::default_chain();
        let signer = c.signer();
        let start = self.start_prune(&chain, Some(&signer), through, |sealed| {
            // Before the snapshot, so that it holds every row they name: appends may go on.
            let handed = inner.handed_off();
            inner.store.platform_fenced_snapshot(|tx| {
                let limits = super::deliveries::durable_limits(tx, &inner.trust, sink, limits)?;
                let mut ctx = PgChainTx::new(tx, false, &inner.trust);
                ctx.walk = inner.walk;
                ctx.deliveries = sink;
                inner.check_handed_off_from(&mut ctx, handed)?;
                chain_engine::prune_prepare(
                    &mut ctx,
                    &chain,
                    sealed,
                    through,
                    archive_sha256.clone(),
                    expect,
                    &limits,
                )
            })
        })?;
        let (gate, checked, seal) = match start {
            Started::Already(outcome) => return Ok(*outcome),
            Started::Checked(gate, checked, seal) => (gate, checked, seal),
        };
        let prepared = checked.prepared(|arguments| seal.item(record(arguments)))?;
        // 2. The two signatures, with no transaction open.
        let signed = chain_engine::prune_sign(&prepared, &signer, limits.now)?;
        #[cfg(any(test, feature = "testing"))]
        super::log::take_hook(&inner.hooks.on_prune_signed);
        // 3. Everything checked again, then written, in one transaction that locks the head
        // first. The key in force is held from its kid read to the commit.
        let current = c
            .signer
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let kid = current.kid();
        let mut hold = None;
        // Run again after a deadlock or a serialization failure, as every write is: the
        // server rolled the attempt back, and the next one checks everything again.
        let done = inner.store.platform_write_with(|tx| {
            tx.batch("SET LOCAL synchronous_commit = on")?;
            let limits = super::deliveries::durable_limits(tx, &inner.trust, sink, limits)?;
            let mut ctx = PgChainTx::new(tx, true, &inner.trust);
            ctx.walk = inner.walk;
            ctx.deliveries = sink;
            #[cfg(any(test, feature = "testing"))]
            {
                ctx.fail_at = fail_at;
            }
            ctx.head_link()?;
            inner.check_handed_off(&mut ctx)?;
            let pruned = chain_engine::prune_commit(
                &mut ctx, &chain, &prepared, &signed, expect, &limits, &kid,
            )?;
            ctx.flush()?;
            // A repeat only read: it rolls back.
            Ok(if pruned.wrote() {
                // A pass takes no gate and reads the prune record as soon as it is committed:
                // from here until this prune has called its own hooks, that checkpoint is kept
                // from the hook. None can be stored before: this transaction has the head.
                hold = Some(inner.signer.hold_hooks(&chain, prepared.entry.seq));
                super::End::Commit(pruned)
            } else {
                super::End::Rollback(pruned)
            })
        });
        drop(current);
        #[cfg(any(test, feature = "testing"))]
        super::log::take_hook(&inner.hooks.on_prune_committed);
        if done.as_ref().is_ok_and(|p| p.created.is_some()) {
            inner.signer.hand_off(
                (prepared.entry.seq, prepared.entry.entry_hash.clone()),
                None,
            );
            // Its "before" checkpoint covers rows it checked in this transaction.
            inner.signer.trust(prepared.head);
            inner.signer.note_tail(prepared.entry.seq, prepared.head);
        }
        drop(gate);
        let pruned = done?;
        // The hooks of an earlier prune of this chain go first, its anchor too: its hold is at
        // its record, at or below the head this prune began from, and this prune's own is one
        // past that head.
        if pruned.created.is_some() || pruned.created_before.is_some() {
            inner.signer.wait_for_prune_hooks(&chain, prepared.head);
        }
        if let Some(cp) = &pruned.created_before {
            if let Some(hook) = &c.on_created {
                inner.signer.run_hook("checkpoint", cp.seq, || hook(cp));
            }
        }
        if let Some(anchor) = &pruned.created {
            if let Some(hook) = &c.on_anchor {
                let seq = anchor.prune_seq;
                inner.signer.run_hook("anchor", seq, || hook(anchor));
            }
        }
        // The anchor is with its hook: the passes may hand over the checkpoints from its prune
        // record on.
        drop(hold);
        let mut outcome = pruned.outcome;
        if pruned.created.is_some() {
            // 4. The "after" checkpoint, the signer's; its error leaves it for a later pass.
            let deadline = std::time::Instant::now() + chain_engine::SIGNING_BUDGET;
            let _ = self.request_pass(deadline, None);
            // The prune committed: a node deposed since then answers what is true, the prune
            // with no "after" checkpoint (the new leader's signer owes it), not `NotLeader`.
            outcome.checkpoint_after = match self.checkpoint_covering(prepared.entry.seq) {
                Ok(cp) => cp.filter(|cp| cp.seq == prepared.entry.seq),
                Err(AuditError::NotLeader { .. } | AuditError::LeaderFenced { .. }) => None,
                Err(e) => return Err(e),
            };
        }
        Ok(outcome)
    }
}

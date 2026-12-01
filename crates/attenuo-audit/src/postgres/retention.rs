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

use attenuo_core::DecisionRecord;
use serde_json::Value;
use time::OffsetDateTime;
use tokio_postgres::Row;

use super::log::{bound, checkpoint_of, seq_of, PgChainTx, PostgresAudit};
use super::trust::Trust;
use super::{get, limit, parse_time, Tx};
use crate::audit_store::{AuditLog, AuditRetention};
use crate::chain_engine::{self, age_cutoff, fmt_utc, ChainTx, PruneTx};
use crate::checkpoint::{Anchor, Checkpoint, CheckpointKeys, SignedVerifyReport};
use crate::error::AuditError;
use crate::prune::{
    AnchorState, PlanBound, PlanGuards, PruneExpect, PruneGuard, PruneLimits, PruneOutcome,
    PrunePlan, PruneStep, StoredAnchor,
};

/// The columns of an anchor, in the order [`anchor_of`] reads them.
macro_rules! anchor_columns {
    () => {
        "through_seq, through_hash, prune_seq, prune_entry_hash, previous_through_seq, \
         archive_sha256, at, kid, signature, state, shipped_at"
    };
}

/// Times a prune is tried when another handle's append moved the head between its signatures
/// and its transaction: so a busy log does not refuse every prune, and no prune loops.
const PRUNE_TRIES: usize = 4;

/// Most checkpoints a plan looks at below the tightest bound before it gives up.
const PLAN_SCAN: i64 = 100_000;

fn anchor_of(row: &Row) -> Result<StoredAnchor, AuditError> {
    let state: String = get(row, 9)?;
    Ok(StoredAnchor {
        anchor: Anchor {
            through_seq: seq_of(get(row, 0)?)?,
            through_hash: get(row, 1)?,
            prune_seq: seq_of(get(row, 2)?)?,
            prune_entry_hash: get(row, 3)?,
            previous_through_seq: get::<Option<i64>>(row, 4)?.map(seq_of).transpose()?,
            archive_sha256: get(row, 5)?,
            at: get(row, 6)?,
            kid: get(row, 7)?,
            signature: get(row, 8)?,
        },
        state: if state == "done" {
            AnchorState::Done
        } else {
            AnchorState::Deleting
        },
        shipped_at: get(row, 10)?,
    })
}

/// Every stored anchor, oldest first.
pub(super) fn all_anchors(tx: &mut Tx<'_>) -> Result<Vec<StoredAnchor>, AuditError> {
    tx.query(
        concat!(
            "SELECT ",
            anchor_columns!(),
            " FROM audit_anchors ORDER BY through_seq"
        ),
        &[],
    )?
    .iter()
    .map(anchor_of)
    .collect()
}

/// The newest `n` stored anchors, newest first.
pub(super) fn newest_anchors(tx: &mut Tx<'_>, n: i64) -> Result<Vec<StoredAnchor>, AuditError> {
    tx.query(
        concat!(
            "SELECT ",
            anchor_columns!(),
            " FROM audit_anchors ORDER BY through_seq DESC LIMIT $1"
        ),
        &[&n],
    )?
    .iter()
    .map(anchor_of)
    .collect()
}

/// The anchor a prune step deletes under, checked before any delete (ADR-0037 section 8),
/// since the runtime role may insert anchors and the triggers cannot check a signature: its
/// signature under a key `trust` holds; a stored checkpoint at its boundary, of its
/// `through_hash`, signed by a trusted key; its prune record at `prune_seq`, of its
/// `prune_entry_hash`, the record of this prune; and the anchor before it, as it names it.
///
/// # Errors
///
/// [`AuditError::Storage`] naming what does not hold; a store fault.
fn check_anchor(tx: &mut Tx<'_>, trust: &Trust, a: &StoredAnchor) -> Result<(), AuditError> {
    let anchor = &a.anchor;
    let refuse = |why: &str| {
        AuditError::Storage(format!(
            "the prune anchor through seq {} is not trusted ({why}); nothing was deleted",
            anchor.through_seq
        ))
    };
    if !trust.anchor(anchor) {
        return Err(refuse("its signature does not verify under a trusted key"));
    }
    let through = super::big(anchor.through_seq, "seq")?;
    let cp = tx
        .query_opt(
            "SELECT seq, head_hash, at, kid, signature FROM checkpoints WHERE seq = $1",
            &[&through],
        )?
        .map(|r| checkpoint_of(&r))
        .transpose()?;
    if !cp.is_some_and(|cp| cp.head_hash == anchor.through_hash && trust.checkpoint(&cp)) {
        return Err(refuse("no signed checkpoint of its hash at its boundary"));
    }
    let record = super::log::entry_at(tx, anchor.prune_seq)?;
    if !record.is_some_and(|e| {
        e.entry_hash == anchor.prune_entry_hash && anchor.check_prune_record(&e).is_ok()
    }) {
        return Err(refuse("its prune record is not in the log"));
    }
    let previous: Option<i64> = get(
        &tx.query_one(
            "SELECT max(through_seq) FROM audit_anchors WHERE through_seq < $1",
            &[&through],
        )?,
        0,
    )?;
    if previous.map(seq_of).transpose()? != anchor.previous_through_seq {
        return Err(refuse("it does not name the anchor before it"));
    }
    Ok(())
}

pub(super) fn newest_anchor(tx: &mut Tx<'_>) -> Result<Option<StoredAnchor>, AuditError> {
    tx.query_opt(
        concat!(
            "SELECT ",
            anchor_columns!(),
            " FROM audit_anchors ORDER BY through_seq DESC LIMIT 1"
        ),
        &[],
    )?
    .map(|r| anchor_of(&r))
    .transpose()
}

fn deleting_anchor(tx: &mut Tx<'_>) -> Result<Option<StoredAnchor>, AuditError> {
    tx.query_opt(
        concat!(
            "SELECT ",
            anchor_columns!(),
            " FROM audit_anchors WHERE state = 'deleting' ORDER BY through_seq LIMIT 1"
        ),
        &[],
    )?
    .map(|r| anchor_of(&r))
    .transpose()
}

/// `(entry_hash, at)` of the entry at `seq`, read without decoding the record.
fn entry_link(tx: &mut Tx<'_>, seq: u64) -> Result<Option<(String, String)>, AuditError> {
    let Ok(seq) = i64::try_from(seq) else {
        return Ok(None);
    };
    tx.query_opt("SELECT entry_hash, at FROM audit WHERE seq = $1", &[&seq])?
        .map(|r| Ok((get(&r, 0)?, get(&r, 1)?)))
        .transpose()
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
    fn anchor_at(&mut self, through: u64) -> Result<Option<StoredAnchor>, AuditError> {
        self.flush()?;
        let Ok(through) = i64::try_from(through) else {
            return Ok(None);
        };
        self.tx
            .query_opt(
                concat!(
                    "SELECT ",
                    anchor_columns!(),
                    " FROM audit_anchors WHERE through_seq = $1"
                ),
                &[&through],
            )?
            .map(|r| anchor_of(&r))
            .transpose()
    }

    fn deleting_anchor(&mut self) -> Result<Option<StoredAnchor>, AuditError> {
        self.flush()?;
        deleting_anchor(self.tx)
    }

    fn entry_link(&mut self, seq: u64) -> Result<Option<(String, String)>, AuditError> {
        self.flush()?;
        entry_link(self.tx, seq)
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
            concat!(
                "INSERT INTO audit_anchors (",
                anchor_columns!(),
                ") VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NULL)"
            ),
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
            .read(|tx| super::trust::trusted_anchor(tx, &self.inner.trust))
    }

    fn anchors_before(&self, before: u64, n: usize) -> Result<Vec<StoredAnchor>, AuditError> {
        let before = bound(before);
        self.inner.store.read(|tx| {
            tx.query(
                concat!(
                    "SELECT ",
                    anchor_columns!(),
                    " FROM audit_anchors WHERE through_seq < $1 ORDER BY through_seq DESC \
                     LIMIT $2"
                ),
                &[&before, &limit(n)],
            )?
            .iter()
            .map(anchor_of)
            .collect()
        })
    }

    fn unshipped_anchors(&self) -> Result<Vec<StoredAnchor>, AuditError> {
        self.inner.store.read(|tx| {
            tx.query(
                concat!(
                    "SELECT ",
                    anchor_columns!(),
                    " FROM audit_anchors WHERE shipped_at IS NULL ORDER BY through_seq"
                ),
                &[],
            )?
            .iter()
            .map(anchor_of)
            .collect()
        })
    }

    fn mark_anchor_shipped(&self, through_seq: u64, at: OffsetDateTime) -> Result<(), AuditError> {
        let through = super::big(through_seq, "seq")?;
        let at = fmt_utc(at);
        self.inner.store.write(|tx| {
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
        let header =
            crate::ExportHeader::new(from, through, exported_at).with_anchor(header_anchor);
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
            let Some(last) = page.last().map(|e| e.seq) else {
                break;
            };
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
        // Most ticks find nothing to delete: say so without a write transaction.
        if store.read(deleting_anchor)?.is_none() {
            return Ok(PruneStep::default());
        }
        let n = limit(batch_rows.max(1));
        store.write(|tx| {
            // The anchor's row lock orders two steps of the same prune.
            let Some(a) = tx
                .query_opt(
                    concat!(
                        "SELECT ",
                        anchor_columns!(),
                        " FROM audit_anchors WHERE state = 'deleting' ORDER BY through_seq \
                         LIMIT 1 FOR UPDATE"
                    ),
                    &[],
                )?
                .map(|r| anchor_of(&r))
                .transpose()?
            else {
                return Ok(PruneStep::default());
            };
            // Nothing is deleted under an anchor that does not check out.
            check_anchor(tx, &self.inner.trust, &a)?;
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

    /// As SQLite's plan, in one `REPEATABLE READ` snapshot.
    fn plan_with_scan(
        &self,
        bound: PlanBound,
        limits: &PruneLimits,
        scan: i64,
    ) -> Result<PrunePlan, AuditError> {
        self.inner.store.snapshot(|tx| {
            let anchor = newest_anchor(tx)?;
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
            let in_progress = deleting_anchor(tx)?.is_some();
            let sink = limits.sink;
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
            if upper > floor {
                let mut old_enough = |seq: u64| -> Result<Option<&'static str>, AuditError> {
                    let Some((_, at)) = entry_link(tx, seq)? else {
                        return Ok(Some(PruneGuard::NotAtCheckpoint.code()));
                    };
                    let t = parse_time(&at)?;
                    Ok(if t > cutoff {
                        Some(PruneGuard::TooRecent.code())
                    } else if before.is_some_and(|b| t >= b) {
                        Some("before")
                    } else {
                        None
                    })
                };
                if let Some(code) = old_enough(upper)? {
                    let (mut lo, mut hi) = (floor, upper - 1);
                    while lo < hi {
                        let mid = lo + (hi - lo).div_ceil(2);
                        if old_enough(mid)?.is_none() {
                            lo = mid;
                        } else {
                            hi = mid - 1;
                        }
                    }
                    limit(lo, code, &mut upper);
                }
            }
            let mut found: Option<(Checkpoint, String)> = None;
            let mut passed_over: Option<&'static str> = None;
            if upper > floor {
                let rows = tx.query(
                    "SELECT c.seq, c.head_hash, c.at, c.kid, c.signature, a.entry_hash, a.at \
                     FROM checkpoints c JOIN audit a ON a.seq = c.seq \
                     WHERE c.seq <= $1 AND c.seq > $2 ORDER BY c.seq DESC LIMIT $3",
                    &[&super::log::bound(upper), &super::log::bound(floor), &scan],
                )?;
                for row in &rows {
                    let cp = checkpoint_of(row)?;
                    let hash: String = get(row, 5)?;
                    let at: String = get(row, 6)?;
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
        // The appends of this handle wait from here to the commit.
        let gate = inner
            .gate
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        #[cfg(any(test, feature = "testing"))]
        let fail_at = inner
            .hooks
            .prune_fail_at
            .load(std::sync::atomic::Ordering::SeqCst);
        // 1. The guards and what is signed, in one snapshot.
        let start = inner.store.snapshot(|tx| {
            let mut ctx = PgChainTx::new(tx, false, &inner.trust);
            inner.check_handed_off(&mut ctx)?;
            chain_engine::prune_prepare(
                &mut ctx,
                through,
                archive_sha256.clone(),
                expect,
                limits,
                record,
            )
        })?;
        let prepared = match start {
            chain_engine::PruneStart::Already(outcome) => return Ok(*outcome),
            chain_engine::PruneStart::Prepared(p) => p,
        };
        // 2. The two signatures, with no transaction open.
        let signed = chain_engine::prune_sign(&prepared, &c.signer(), limits.now)?;
        #[cfg(any(test, feature = "testing"))]
        super::log::take_hook(&inner.hooks.on_prune_signed);
        // 3. Everything checked again, then written, in one transaction that locks the head
        // first. The key in force is held from its kid read to the commit.
        let current = c
            .signer
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let kid = current.kid();
        // Run again after a deadlock or a serialization failure, as every write is: the
        // server rolled the attempt back, and the next one checks everything again.
        let done = inner.store.write_with(|tx| {
            tx.batch("SET LOCAL synchronous_commit = on")?;
            let mut ctx = PgChainTx::new(tx, true, &inner.trust);
            #[cfg(any(test, feature = "testing"))]
            {
                ctx.fail_at = fail_at;
            }
            ctx.head_link()?;
            inner.check_handed_off(&mut ctx)?;
            let pruned =
                chain_engine::prune_commit(&mut ctx, &prepared, &signed, expect, limits, &kid)?;
            ctx.flush()?;
            // A repeat only read: it rolls back.
            Ok(if pruned.wrote() {
                super::End::Commit(pruned)
            } else {
                super::End::Rollback(pruned)
            })
        });
        drop(current);
        if done.as_ref().is_ok_and(|p| p.created.is_some()) {
            inner.signer.hand_off(
                (prepared.entry.seq, prepared.entry.entry_hash.clone()),
                None,
            );
            // Its "before" checkpoint covers rows it checked in this transaction.
            inner.signer.trust(prepared.head);
        }
        drop(gate);
        let pruned = done?;
        if let Some(cp) = &pruned.created_before {
            if let Some(hook) = &c.on_created {
                super::signer::run_hook("checkpoint", cp.seq, || hook(cp));
            }
        }
        if let Some(anchor) = &pruned.created {
            if let Some(hook) = &c.on_anchor {
                let seq = anchor.prune_seq;
                super::signer::run_hook("anchor", seq, || hook(anchor));
            }
        }
        let mut outcome = pruned.outcome;
        if pruned.created.is_some() {
            // 4. The "after" checkpoint, the signer's; its error leaves it for a later pass.
            let deadline = std::time::Instant::now() + chain_engine::SIGNING_BUDGET;
            let _ = self.request_pass(deadline, None);
            outcome.checkpoint_after = self
                .checkpoint_covering(prepared.entry.seq)?
                .filter(|cp| cp.seq == prepared.entry.seq);
        }
        Ok(outcome)
    }
}

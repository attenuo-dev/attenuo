//! Audit retention (ADR-0015): pruning a prefix of the log at a signed checkpoint, behind a
//! signed [`Anchor`], and verifying a pruned log.
//!
//! A prune through `B` is one short transaction on the writer connection, under the write
//! gate, committed with `synchronous=FULL` ([`SqliteAudit::prune_through`]): the guards are
//! checked again, a checkpoint of the head `H` is signed if it has none (the "before"
//! checkpoint), the prune record is appended at `P = H + 1`, the anchor is signed over `B`,
//! the hash at `B`, `P` and `P`'s hash, a checkpoint at `P` is signed (the "after" checkpoint),
//! and the anchor row is inserted with `state = 'deleting'`. Only then are the rows at or
//! below `B` deleted, in batches of their own ([`SqliteAudit::prune_step`]), each a short
//! transaction under the gate; the last one deletes the checkpoints below `B` and sets the
//! anchor `done`. The batches run on the server's maintenance ticker, so a restart resumes them.
//!
//! The guards and the steps of the prune transaction are the chain engine's
//! (`chain_engine::prune_in`), run over that transaction; this file opens it, commits it at
//! `synchronous=FULL` and calls the hooks after the commit.
//!
//! From the commit on, every read clamps its lower bound to the newest anchor
//! ([`RETAINED`](super::log::RETAINED)), and verification reads the anchors in the same
//! snapshot as the head and the checkpoints. A prune therefore has two states only, before and
//! after, however the deletes are interrupted.

use std::sync::MutexGuard;

use attenuo_core::DecisionRecord;
use rusqlite::{params, Connection, OptionalExtension, Row};
use serde_json::Value;
use time::OffsetDateTime;

use super::connection::with_full_sync;
use super::log::{checkpoint_at, checkpoint_from_row, SqliteTx};
use super::tenant_chain::AnyTx;
use super::{parse_time, seq_to_i64, usize_to_i64, SqliteAudit};
use crate::audit_store::{AuditLog, AuditRetention};
use crate::chain::ChainRef;
use crate::chain_engine::{
    self, age_cutoff, fmt_utc, PruneChecked, PruneStart, PruneTx, SealedRun,
};
use crate::checkpoint::{Anchor, Checkpoint, CheckpointKeys, SignedVerifyReport};
use crate::error::AuditError;
// `log.rs` names `StoredAnchor` through this module, where it was defined before.
pub(super) use crate::prune::StoredAnchor;
use crate::prune::{
    AnchorState, PlanBound, PlanGuards, PruneExpect, PruneGuard, PruneLimits, PruneOutcome,
    PrunePlan, PruneStep,
};
use crate::record_seal::{prune_not_started, restate, BeforePrune, Ready, PRUNE_ATTEMPTS};

/// `(page_count * page_size, freelist_count * page_size)` of the file `conn` reads.
fn db_size_of(conn: &Connection) -> Result<(u64, u64), AuditError> {
    let pragma = |name: &str| -> Result<u64, AuditError> {
        let v: i64 = conn.query_row(&format!("PRAGMA {name}"), [], |r| r.get(0))?;
        Ok(u64_of(v))
    };
    let page = pragma("page_size")?;
    Ok((
        pragma("page_count")?.saturating_mul(page),
        pragma("freelist_count")?.saturating_mul(page),
    ))
}

pub(super) const ANCHOR_COLUMNS: &str = "through_seq, through_hash, prune_seq, prune_entry_hash, \
                              previous_through_seq, archive_sha256, at, kid, signature, state, \
                              shipped_at";

pub(super) fn u64_of(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

pub(super) fn anchor_from_row(row: &Row<'_>) -> rusqlite::Result<StoredAnchor> {
    let state: String = row.get(9)?;
    Ok(StoredAnchor {
        anchor: Anchor {
            through_seq: u64_of(row.get(0)?),
            through_hash: row.get(1)?,
            prune_seq: u64_of(row.get(2)?),
            prune_entry_hash: row.get(3)?,
            previous_through_seq: row.get::<_, Option<i64>>(4)?.map(u64_of),
            archive_sha256: row.get(5)?,
            at: row.get(6)?,
            kid: row.get(7)?,
            signature: row.get(8)?,
            tenant: None,
        },
        state: if state == "done" {
            AnchorState::Done
        } else {
            AnchorState::Deleting
        },
        shipped_at: row.get(10)?,
    })
}

/// Every stored anchor, oldest first.
pub(super) fn all_anchors(conn: &Connection) -> Result<Vec<StoredAnchor>, AuditError> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {ANCHOR_COLUMNS} FROM audit_anchors ORDER BY through_seq"
    ))?;
    let rows = stmt.query_map([], anchor_from_row)?;
    Ok(rows.collect::<Result<_, _>>()?)
}

pub(super) fn newest_anchor(conn: &Connection) -> Result<Option<StoredAnchor>, AuditError> {
    Ok(conn
        .prepare_cached(&format!(
            "SELECT {ANCHOR_COLUMNS} FROM audit_anchors ORDER BY through_seq DESC LIMIT 1"
        ))?
        .query_row([], anchor_from_row)
        .optional()?)
}

fn anchor_at(conn: &Connection, through: u64) -> Result<Option<StoredAnchor>, AuditError> {
    let Ok(through) = i64::try_from(through) else {
        return Ok(None);
    };
    Ok(conn
        .prepare_cached(&format!(
            "SELECT {ANCHOR_COLUMNS} FROM audit_anchors WHERE through_seq = ?1"
        ))?
        .query_row([through], anchor_from_row)
        .optional()?)
}

pub(super) fn deleting_anchor(conn: &Connection) -> Result<Option<StoredAnchor>, AuditError> {
    Ok(conn
        .prepare_cached(&format!(
            "SELECT {ANCHOR_COLUMNS} FROM audit_anchors WHERE state = 'deleting' \
             ORDER BY through_seq LIMIT 1"
        ))?
        .query_row([], anchor_from_row)
        .optional()?)
}

fn insert_anchor(conn: &Connection, a: &Anchor, state: AnchorState) -> Result<(), AuditError> {
    conn.execute(
        &format!(
            "INSERT INTO audit_anchors ({ANCHOR_COLUMNS}) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL)"
        ),
        params![
            seq_to_i64(a.through_seq)?,
            a.through_hash,
            seq_to_i64(a.prune_seq)?,
            a.prune_entry_hash,
            a.previous_through_seq.map(seq_to_i64).transpose()?,
            a.archive_sha256,
            a.at,
            a.kid,
            a.signature,
            state.as_str(),
        ],
    )?;
    Ok(())
}

/// `(entry_hash, at)` of the entry at `seq`, read without decoding the record.
fn entry_link(conn: &Connection, seq: u64) -> Result<Option<(String, String)>, AuditError> {
    let Ok(seq) = i64::try_from(seq) else {
        return Ok(None);
    };
    Ok(conn
        .prepare_cached("SELECT entry_hash, at FROM audit WHERE seq = ?1")?
        .query_row([seq], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?)
}

/// The first record of any delegation chain whose root lease is still in the registry (the
/// `leases` table of the same file). One lookup per root lease, each the first entry of
/// `audit_chain_id_idx` for that chain (the index is ordered by `(chain_id, seq)`), so the cost
/// grows with the number of roots in the registry and not with the records of their chains.
/// It runs under the write gate in a prune. Its plan is pinned by a test.
pub(super) const LIVE_RUN_SQL: &str = "SELECT MIN((SELECT a.seq FROM audit a \
     WHERE a.chain_id = l.id ORDER BY a.seq LIMIT 1)) \
     FROM leases l WHERE l.parent IS NULL";

fn live_run_seq(conn: &Connection) -> Result<Option<u64>, AuditError> {
    let min: Option<i64> = conn
        .prepare_cached(LIVE_RUN_SQL)?
        .query_row([], |r| r.get(0))?;
    Ok(min.map(u64_of))
}

/// The chain engine's view of a prune's transaction on the SQLite file.
impl PruneTx for SqliteTx<'_> {
    /// The default chain has no imported section.
    fn refuse_imported_unverified(&mut self) -> Result<(), AuditError> {
        Ok(())
    }

    fn anchor_at(&mut self, through: u64) -> Result<Option<StoredAnchor>, AuditError> {
        anchor_at(self.conn, through)
    }

    fn deleting_anchor(&mut self) -> Result<Option<StoredAnchor>, AuditError> {
        deleting_anchor(self.conn)
    }

    fn entry_link(&mut self, seq: u64) -> Result<Option<(String, String)>, AuditError> {
        entry_link(self.conn, seq)
    }

    fn live_run_seq(&mut self) -> Result<Option<u64>, AuditError> {
        live_run_seq(self.conn)
    }

    fn export_prune_bound(&mut self, head: u64) -> Result<Option<(u64, String)>, AuditError> {
        super::export_cursor::prune_bound(self.conn, head)
    }

    fn record_prune_drops(
        &mut self,
        through: u64,
        through_hash: &str,
        now: OffsetDateTime,
    ) -> Result<(), AuditError> {
        super::export_cursor::record_prune_drops(self.conn, through, through_hash, now)
    }

    fn insert_anchor(&mut self, anchor: &Anchor, state: AnchorState) -> Result<(), AuditError> {
        insert_anchor(self.conn, anchor, state)
    }

    fn after_prune_step(&mut self, step: u8) -> Result<(), AuditError> {
        self.log.map_or(Ok(()), |log| log.fail_prune_at(step))
    }
}

impl AuditRetention for SqliteAudit {
    fn pruned_through(&self) -> Result<Option<u64>, AuditError> {
        let conn = self.read_conn()?;
        Ok(newest_anchor(&conn)?.map(|a| a.anchor.through_seq))
    }

    fn first_retained_seq(&self) -> Result<u64, AuditError> {
        Ok(self.pruned_through()?.map_or(1, |b| b.saturating_add(1)))
    }

    fn newest_anchor(&self) -> Result<Option<StoredAnchor>, AuditError> {
        let conn = self.read_conn()?;
        newest_anchor(&conn)
    }

    fn anchors_before(&self, before: u64, limit: usize) -> Result<Vec<StoredAnchor>, AuditError> {
        let conn = self.read_conn()?;
        let mut stmt = conn.prepare_cached(&format!(
            "SELECT {ANCHOR_COLUMNS} FROM audit_anchors WHERE through_seq < ?1 \
             ORDER BY through_seq DESC LIMIT ?2"
        ))?;
        let rows = stmt.query_map(
            params![
                i64::try_from(before).unwrap_or(i64::MAX),
                usize_to_i64(limit)
            ],
            anchor_from_row,
        )?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn unshipped_anchors(&self) -> Result<Vec<StoredAnchor>, AuditError> {
        let conn = self.read_conn()?;
        let mut stmt = conn.prepare_cached(&format!(
            "SELECT {ANCHOR_COLUMNS} FROM audit_anchors WHERE shipped_at IS NULL \
             ORDER BY through_seq"
        ))?;
        let rows = stmt.query_map([], anchor_from_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn mark_anchor_shipped(&self, through_seq: u64, at: OffsetDateTime) -> Result<(), AuditError> {
        let conn = self.inner.conn.lock()?;
        let _gate = self.inner.gate.hold();
        conn.execute(
            "UPDATE audit_anchors SET shipped_at = ?2 \
             WHERE through_seq = ?1 AND shipped_at IS NULL",
            params![seq_to_i64(through_seq)?, fmt_utc(at)],
        )?;
        Ok(())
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
        self.prune_expecting(through, archive_sha256, expect, limits, record)
    }

    fn verify_retained_through(
        &self,
        through: u64,
        keys: &CheckpointKeys,
    ) -> Result<SignedVerifyReport, AuditError> {
        let (head, checkpoints, anchors) = self.verify_snapshot()?;
        let newest_prune = anchors.last().map_or(0, |a| a.anchor.prune_seq);
        let upper = i64::try_from(through.max(newest_prune))
            .unwrap_or(i64::MAX)
            .min(head);
        let checkpoints: Vec<Checkpoint> = checkpoints
            .into_iter()
            .filter(|c| i64::try_from(c.seq).is_ok_and(|s| s <= upper))
            .collect();
        self.verify_signed_from(upper, &checkpoints, &anchors, keys)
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
        #[cfg(any(test, feature = "testing"))]
        self.run_export_page_hook();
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
        // A store latched on another writer (ADR-0038) answers so, with nothing to delete or
        // not.
        self.inner.single.refuse_if_latched()?;
        // Most ticks find nothing to delete: say so from the reader, without a write
        // transaction. A prune that commits meanwhile is found by the next tick.
        if self.reader.is_some() && deleting_anchor(&*self.read_conn()?)?.is_none() {
            return Ok(PruneStep::default());
        }
        let mut conn = self.inner.conn.lock()?;
        let _gate = self.inner.gate.hold();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        // A store latched on another writer (ADR-0038) or on a changed row deletes nothing, and
        // a prune another process made is not carried out here: its record moved the head.
        self.inner.check_handed_off(&tx)?;
        let Some(a) = deleting_anchor(&tx)? else {
            return Ok(PruneStep::default());
        };
        let b = seq_to_i64(a.anchor.through_seq)?;
        let n = usize_to_i64(batch_rows.max(1));
        let deleted = tx
            .prepare_cached(
                "DELETE FROM audit WHERE seq IN \
                 (SELECT seq FROM audit WHERE seq <= ?1 ORDER BY seq LIMIT ?2)",
            )?
            .execute(params![b, n])?;
        let deleted = deleted as u64;
        let done = deleted < u64_of(n);
        if done {
            tx.execute("DELETE FROM checkpoints WHERE seq < ?1", [b])?;
            tx.execute(
                "UPDATE audit_anchors SET state = 'done' WHERE through_seq = ?1",
                [b],
            )?;
        }
        tx.commit()?;
        Ok(PruneStep {
            through_seq: Some(a.anchor.through_seq),
            deleted,
            done,
        })
    }
}

impl SqliteAudit {
    /// The size of the database file as SQLite sees it, `(page_count * page_size,
    /// freelist_count * page_size)` in bytes: the second is the part a `DELETE` freed, which
    /// new rows reuse. The server never shrinks the file; `attenuo audit compact` does,
    /// offline, with the server stopped ([`compact`](super::compact)).
    ///
    /// # Errors
    ///
    /// [`AuditError::Poisoned`] when a writer panicked holding the log's lock, or
    /// [`AuditError::Database`] when a pragma cannot be read.
    pub fn db_size(&self) -> Result<(u64, u64), AuditError> {
        let conn = self.read_conn()?;
        db_size_of(&conn)
    }

    /// [`db_size`](Self::db_size) when the connection it reads is free now; `Ok(None)` when
    /// a read (a whole-log verify, an export page) or, for an in-memory store, a write holds
    /// it. Never waits, so a metrics scrape cannot queue behind a long read or an append.
    ///
    /// # Errors
    ///
    /// As [`db_size`](Self::db_size).
    pub fn try_db_size(&self) -> Result<Option<(u64, u64)>, AuditError> {
        let lock = match &self.reader {
            Some(r) => r.try_lock(),
            None => self.inner.conn.try_lock(),
        };
        match lock {
            Ok(conn) => db_size_of(&conn).map(Some),
            Err(std::sync::TryLockError::WouldBlock) => Ok(None),
            Err(std::sync::TryLockError::Poisoned(_)) => Err(AuditError::Poisoned),
        }
    }

    /// Tests: [`prune_plan`](Self::prune_plan) looking at most `scan` checkpoints.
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

    fn plan_with_scan(
        &self,
        bound: PlanBound,
        limits: &PruneLimits,
        scan: i64,
    ) -> Result<PrunePlan, AuditError> {
        let mut conn = self.read_conn()?;
        let tx = conn.transaction()?;
        let plan = plan_in(
            &mut SqliteTx {
                conn: &tx,
                log: None,
            },
            &ChainRef::default_chain(),
            bound,
            limits,
            scan,
        )?;
        drop(tx);
        Ok(plan)
    }

    /// Prune the log through `through` (see the module docs): check the guards, sign the
    /// "before" checkpoint if the head has none and the anchor, with no transaction open and
    /// no write gate held; then, in one transaction committed with `synchronous=FULL`, check
    /// every guard and every signed value again, store the "before" checkpoint, append the
    /// prune record that `record` builds from the prune's arguments (its `seq` is the head
    /// plus one; [`Anchor::prune_arguments`] gives the arguments it must hold the digest of)
    /// and store the anchor as `deleting`. The checkpoint hook then sees the "before"
    /// checkpoint and the anchor hook the anchor. The "after" checkpoint, at the prune record,
    /// is the signer's: the prune waits for it at most [`SIGNING_BUDGET`](super::SIGNING_BUDGET)
    /// and answers with it when it came (`checkpoint_after`, `None` otherwise; the signer
    /// signs it later). The rows are deleted later, by [`prune_step`](Self::prune_step).
    ///
    /// The log's lock is held from the first read to the commit, so appends wait for the
    /// prune, at most two signing budgets plus the transaction; the write gate is held only
    /// for the transaction, so the lease store on the same file is not held up by the
    /// signatures.
    ///
    /// Repeating a request that succeeded (the same `through` and `archive_sha256`) answers
    /// with the stored anchor and `already: true`, and writes nothing.
    ///
    /// # Errors
    ///
    /// [`AuditError::PruneRefused`] naming the guard that refused it (nothing is written);
    /// [`AuditError::NoCheckpointSigner`] without [`with_checkpointing`](Self::with_checkpointing);
    /// [`AuditError::Signer`] when the signer gave no usable signature in time (nothing is
    /// written); [`AuditError::Storage`] when what was signed no longer matches the log at the
    /// transaction (nothing is written; another request signs again);
    /// [`AuditError::Corrupt`] when a stored checkpoint at the head disagrees with the log;
    /// [`AuditError::Poisoned`], [`AuditError::Database`], [`AuditError::TimeFormat`] or
    /// [`AuditError::TimeParse`] when the store fails (the transaction rolls back).
    ///
    /// In a log whose records are sealed, new records of its keys may be written before the
    /// prune is signed; a prune that fails after them leaves them, and the next one finds them.
    pub fn prune_through(
        &self,
        through: u64,
        archive_sha256: Option<String>,
        limits: &PruneLimits,
        record: impl FnOnce(&Value) -> DecisionRecord,
    ) -> Result<PruneOutcome, AuditError> {
        self.prune_expecting(
            through,
            archive_sha256,
            &PruneExpect::default(),
            limits,
            record,
        )
    }

    /// [`Self::prune_through`], refusing with [`PruneGuard::ArchiveMismatch`] unless the
    /// archive `expect` describes is the prefix the prune removes: `expect.from` is the first
    /// retained seq and `expect.through_hash` the entry hash at `through`, both checked before
    /// the signatures and again inside the transaction. A repeat of a request that succeeded
    /// compares them with the stored anchor (`previous_through_seq + 1`, or 1, and
    /// `through_hash`).
    ///
    /// # Errors
    ///
    /// As [`Self::prune_through`], and [`AuditError::PruneRefused`] with
    /// [`PruneGuard::ArchiveMismatch`].
    ///
    /// [`AuditRetention::prune_through_expecting`] is this with the record builder as
    /// `&dyn Fn`. The two have different names so that the trait method can never call
    /// itself.
    fn prune_expecting(
        &self,
        through: u64,
        archive_sha256: Option<String>,
        expect: &PruneExpect,
        limits: &PruneLimits,
        record: impl FnOnce(&Value) -> DecisionRecord,
    ) -> Result<PruneOutcome, AuditError> {
        let c = self
            .inner
            .checkpointing
            .as_ref()
            .ok_or(AuditError::NoCheckpointSigner)?;
        #[cfg(any(test, feature = "testing"))]
        self.run_prune_hook();
        // 1. The guards and what is signed, in a read transaction (it writes nothing). First,
        // under the lock: a signer that found a row of this process changed signs nothing
        // more, and neither does a prune, whose checkpoints would sign over that row; and the
        // rows this process handed over still hold (a changed one latches now).
        let chain = ChainRef::default_chain();
        let signer = c.signer();
        let start = self.start_prune(&chain, Some(&signer), through, |tx, sealed| {
            self.inner.check_handed_off(tx)?;
            chain_engine::prune_prepare(
                &mut SqliteTx {
                    conn: tx,
                    log: Some(self),
                },
                &chain,
                sealed,
                through,
                archive_sha256.clone(),
                expect,
                limits,
            )
        })?;
        let (mut conn, checked, seal) = match start {
            Started::Already(outcome) => return Ok(*outcome),
            Started::Checked(conn, checked, seal) => (conn, checked, seal),
        };
        let prepared = checked.prepared(|arguments| seal.item(record(arguments)))?;
        // 2. The two signatures, with no transaction open and no gate held.
        let signed = chain_engine::prune_sign(&prepared, &signer, limits.now)?;
        #[cfg(any(test, feature = "testing"))]
        self.run_prune_signed_hook();
        // 3. Everything checked again, then written, in one synced transaction.
        let gate = self.inner.gate.hold();
        // The key in force, held from its kid read to the commit, as a signer pass does: a key
        // swap waits for this transaction, so the anchor and checkpoint it stores are never
        // signed by a key retired meanwhile. Nothing under it reads the key again.
        let current = c
            .signer
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let kid = current.kid();
        // Set when the `COMMIT` itself failed: its outcome may be open.
        let commit_failed = std::cell::Cell::new(false);
        let done = with_full_sync(&mut conn, self.inner.relaxed_sync, |conn| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            // Again, in the transaction that deletes and signs: the connection was let go
            // while the prune signed.
            self.inner.check_handed_off(&tx)?;
            let pruned = chain_engine::prune_commit(
                &mut SqliteTx {
                    conn: &tx,
                    log: Some(self),
                },
                &chain,
                &prepared,
                &signed,
                expect,
                limits,
                &kid,
            )?;
            // A repeat only read: it rolls back.
            if pruned.wrote() {
                #[cfg(test)]
                {
                    self.inner.probe_commit(&tx, format!("prune {through}"));
                    let hook = self.inner.store_hook.lock().ok().and_then(|mut h| h.take());
                    if let Some(hook) = hook {
                        hook();
                    }
                }
                #[cfg(any(test, feature = "testing"))]
                let committed = match self.inner.take_prune_commit_fault() {
                    Some(fault) => {
                        let r = fault.apply(&self.inner, &tx);
                        drop(tx);
                        r
                    }
                    None => tx.commit().map_err(AuditError::from),
                };
                #[cfg(not(any(test, feature = "testing")))]
                let committed = tx.commit().map_err(AuditError::from);
                if let Err(e) = committed {
                    commit_failed.set(true);
                    return Err(e);
                }
            }
            Ok::<_, AuditError>(pruned)
        })?;
        drop(current);
        drop(gate);
        if commit_failed.get() {
            // Its `COMMIT` failed, so its outcome may be open: when a later write finds its
            // record at the head, it is this store's own, not another writer's (ADR-0038).
            // Nothing else can put a row with this entry hash there.
            self.inner.single.unsettled(
                (prepared.entry.seq - 1, prepared.entry.prev_hash.clone()),
                (prepared.entry.seq, prepared.entry.entry_hash.clone()),
            );
        }
        let mut hold = None;
        if done.as_ref().is_ok_and(|p| p.created.is_some()) {
            // Under the connection's lock too: no pass has read the prune record yet, so none
            // hands its checkpoint to the hook before this prune has called its own hooks.
            hold = Some(self.inner.signer.hold_hooks(&chain, prepared.entry.seq));
            // The prune record is the head, one past the "before" checkpoint.
            self.inner.note_tail(1);
            // The signer signs the prune record only while the row holds what this commit
            // wrote. Handed over under the connection's lock, as a commit does, so that no
            // pass reads the rows between this commit and the hand-off.
            self.inner.signer.hand_off(
                (prepared.entry.seq, prepared.entry.entry_hash.clone()),
                None,
            );
            // Its "before" checkpoint covers rows it checked in this transaction.
            self.inner.signer.trust(prepared.head);
            // The prune record is this store's own write: the head it wrote last.
            self.inner
                .single
                .committed((prepared.entry.seq, prepared.entry.entry_hash.clone()));
        }
        drop(conn);
        #[cfg(test)]
        self.run_prune_committed_hook();
        let pruned = done?;
        // After the synced commit, outside the gate: the sink only queues. A hook that panics
        // is logged and counted; the other hook, and the "after" checkpoint, still run.
        // The hooks of an earlier prune of this chain go first, its anchor too: its hold is at
        // its record, at or below the head this prune began from, and this prune's own is one
        // past that head.
        if pruned.created.is_some() || pruned.created_before.is_some() {
            self.inner
                .signer
                .wait_for_prune_hooks(&chain, prepared.head);
        }
        if let Some(cp) = &pruned.created_before {
            if let Some(hook) = &c.on_created {
                super::signer::run_hook(&self.inner.signer, "checkpoint", cp.seq, || hook(cp));
            }
        }
        if let Some(anchor) = &pruned.created {
            if let Some(hook) = &c.on_anchor {
                let seq = anchor.prune_seq;
                super::signer::run_hook(&self.inner.signer, "anchor", seq, || hook(anchor));
            }
        }
        // The anchor is with its hook: the passes may hand over the checkpoints from its prune
        // record on.
        drop(hold);
        let mut outcome = pruned.outcome;
        if pruned.created.is_some() {
            // 4. The "after" checkpoint, the signer's; its error leaves it for a later pass.
            let deadline = std::time::Instant::now() + super::SIGNING_BUDGET;
            let _ = self.request_pass(deadline, None);
            let conn = self.read_conn()?;
            outcome.checkpoint_after = checkpoint_at(&conn, prepared.entry.seq)?;
        }
        Ok(outcome)
    }

    /// The start of a prune of `chain` through `through`: `prepare`'s answer, and the
    /// connection's lock, held from that read on, so that no append moves the head.
    ///
    /// On a chain whose records are sealed the prune's record is sealed with the keys this
    /// gets, and every sealed entry up to the head is opened, as before any checkpoint
    /// (`opening.rs`). On every chain, a key whose last record the prune would take gets a new
    /// one first. None of that is done under the lock but the opening of what was appended
    /// since, from memory; so `prepare` may run more than once.
    ///
    /// # Errors
    ///
    /// What `prepare` answers; [`AuditError::NoCheckpointSigner`] with no `signer`;
    /// [`AuditError::Sealing`] when the chain's keys cannot be had;
    /// [`AuditError::SignerLatched`] for an entry this server cannot have written.
    pub(super) fn start_prune(
        &self,
        chain: &ChainRef,
        signer: Option<&attenuo_token::DetachedSigner>,
        through: u64,
        prepare: impl Fn(&Connection, SealedRun) -> Result<PruneStart, AuditError>,
    ) -> Result<Started<'_>, AuditError> {
        let sealing = &self.inner.sealing;
        // The guards first, so that a prune they refuse, and one that was made already, asks for
        // no key and writes nothing. The same for a chain that nothing signs.
        let sealed = sealing.sealed_run(chain);
        if sealed == SealedRun::Opened || signer.is_none() {
            let mut conn = self.inner.conn.lock()?;
            let tx = conn.transaction()?;
            if let PruneStart::Already(outcome) = prepare(&tx, sealed)? {
                return Ok(Started::Already(outcome));
            }
        }
        let signer = signer.ok_or(AuditError::NoCheckpointSigner)?;
        for _ in 0..PRUNE_ATTEMPTS {
            self.inner.open_to_head(chain, signer)?;
            // After what may take long: the keys are used once the lock is held.
            let seal = sealing.ready(chain)?;
            let mut conn = self.inner.conn.lock()?;
            let tx = conn.transaction()?;
            let checked = match prepare(&tx, seal.sealed_run())? {
                PruneStart::Already(outcome) => return Ok(Started::Already(outcome)),
                PruneStart::Checked(checked) => checked,
            };
            let head = (checked.head, checked.head_hash.as_str());
            let mut any = AnyTx::new(&tx, chain);
            let left = sealing
                .before_prune(&seal, signer, chain, through, head, &mut any)
                .map_err(|e| self.inner.signer.not_opened(e))?;
            drop(tx);
            match left {
                BeforePrune::Nothing => return Ok(Started::Checked(conn, checked, seal)),
                BeforePrune::Restate(keys) => {
                    drop(conn);
                    restate(self, chain, keys)?;
                }
                BeforePrune::Open => {}
            }
        }
        Err(prune_not_started())
    }

    /// Tests: make step `step` (1 to 6) of the next prune transactions fail, so that it rolls
    /// back there; 0 turns it off.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn fail_prune_at_step(&self, step: u8) {
        use std::sync::atomic::Ordering;
        self.inner.prune_fail_at.store(step, Ordering::Relaxed);
    }

    #[cfg(any(test, feature = "testing"))]
    fn fail_prune_at(&self, step: u8) -> Result<(), AuditError> {
        use std::sync::atomic::Ordering;
        if self.inner.prune_fail_at.load(Ordering::Relaxed) == step {
            return Err(AuditError::Storage(format!(
                "prune step {step} failed on purpose"
            )));
        }
        Ok(())
    }

    #[cfg(not(any(test, feature = "testing")))]
    #[allow(clippy::unused_self)]
    fn fail_prune_at(&self, _step: u8) -> Result<(), AuditError> {
        Ok(())
    }
}

/// How a prune starts ([`SqliteAudit::start_prune`]).
pub(super) enum Started<'a> {
    /// A repeat of a prune made already: its outcome.
    Already(Box<PruneOutcome>),
    /// The connection, locked; what was checked under the lock; and what to seal the prune's
    /// record with.
    Checked(MutexGuard<'a, Connection>, Box<PruneChecked>, Ready),
}

/// The checkpoints a prune plan looks at ([`plan_in`]), on one chain's tables.
pub(super) trait PlanScan {
    /// Each checkpoint with `floor < seq <= upper`, newest first, at most `scan` of them, with
    /// the `entry_hash` and `at` of the entry at its seq (a checkpoint with no entry is not
    /// visited), until `visit` answers `true`.
    ///
    /// # Errors
    ///
    /// A store fault, or what `visit` answers.
    fn scan_checkpoints(
        &mut self,
        upper: u64,
        floor: u64,
        scan: i64,
        visit: &mut dyn FnMut(Checkpoint, String, String) -> Result<bool, AuditError>,
    ) -> Result<(), AuditError>;
}

impl PlanScan for SqliteTx<'_> {
    fn scan_checkpoints(
        &mut self,
        upper: u64,
        floor: u64,
        scan: i64,
        visit: &mut dyn FnMut(Checkpoint, String, String) -> Result<bool, AuditError>,
    ) -> Result<(), AuditError> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT c.seq, c.head_hash, c.at, c.kid, c.signature, a.entry_hash, a.at \
             FROM checkpoints c JOIN audit a ON a.seq = c.seq \
             WHERE c.seq <= ?1 AND c.seq > ?2 ORDER BY c.seq DESC LIMIT ?3",
        )?;
        let mut rows = stmt.query(params![
            i64::try_from(upper).unwrap_or(i64::MAX),
            i64::try_from(floor).unwrap_or(i64::MAX),
            scan
        ])?;
        while let Some(row) = rows.next()? {
            let cp = checkpoint_from_row(row)?;
            if visit(cp, row.get(5)?, row.get(6)?)? {
                break;
            }
        }
        Ok(())
    }
}

/// The largest boundary the guards allow at or below `bound` ([`AuditRetention::prune_plan`]),
/// read in `tx` on one chain's tables: the default chain's ([`SqliteTx`]) or a tenant's
/// (`tenant_chain::TenantTx`), `chain` naming which.
pub(super) fn plan_in<T: PruneTx + PlanScan>(
    tx: &mut T,
    chain: &ChainRef,
    bound: PlanBound,
    limits: &PruneLimits,
    scan: i64,
) -> Result<PrunePlan, AuditError> {
    let anchor = tx.newest_anchor()?;
    let floor = anchor.as_ref().map_or(0, |a| a.anchor.through_seq);
    let head = tx.head_link()?.0;
    let (requested, before) = match bound {
        PlanBound::Through(b) => (b.min(head), None),
        PlanBound::Before(t) => (head, Some(t)),
    };
    let cutoff = age_cutoff(limits);
    let live = tx.live_run_seq()?;
    let in_progress = tx.deleting_anchor()?.is_some();
    let sink = limits.sink;
    let anchor_undelivered =
        sink.is_some() && anchor.as_ref().is_some_and(|a| chain.waits_for_delivery(a));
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
    // The bounds that do not depend on the entry's time, tightest first.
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
    if let Some((b, _)) = tx.export_prune_bound(head)? {
        limit(b, PruneGuard::ExportBehind.code(), &mut upper);
    }
    if let Some(l) = live {
        limit(l.saturating_sub(1), PruneGuard::LiveRun.code(), &mut upper);
    }
    // The newest entry that is old enough (and older than `before`), found by a binary
    // search on seq, so that the checkpoint scan below starts near it and not at the head
    // of a busy log. Entry times are in seq order but for clock steps; the scan checks
    // each checkpoint's own entry again, so a step can only make the plan smaller.
    if upper > floor {
        let mut old_enough = |seq: u64| -> Result<Option<&'static str>, AuditError> {
            let Some((_, at)) = tx.entry_link(seq)? else {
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
            // The largest seq in (floor, upper) that is old enough, or `floor`.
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
    // The newest checkpoint at or below `upper` that matches its entry and is old
    // enough (and older than `before`). Why the first one looked at was passed over says
    // which guard limited the plan, unless a bound above did already.
    let mut found: Option<(Checkpoint, String)> = None;
    let mut passed_over: Option<&'static str> = None;
    if upper > floor {
        tx.scan_checkpoints(upper, floor, scan, &mut |cp, hash, at| {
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
            Ok(match why {
                None => {
                    if cp.seq < upper {
                        passed_over.get_or_insert(PruneGuard::NotAtCheckpoint.code());
                    }
                    found = Some((cp, at));
                    true
                }
                Some(code) => {
                    passed_over.get_or_insert(code);
                    false
                }
            })
        })?;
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
}

/// Most checkpoints a plan looks at below the tightest bound before it gives up.
const PLAN_SCAN: i64 = 100_000;

/// Entries with `seq <= through` that are still in the table (deleted or not yet): for tests.
#[cfg(any(test, feature = "testing"))]
impl SqliteAudit {
    #[doc(hidden)]
    pub fn rows_at_or_below(&self, through: u64) -> Result<u64, AuditError> {
        let conn = self.inner.conn.lock()?;
        let n: i64 = conn.query_row(
            "SELECT COUNT(*) FROM audit WHERE seq <= ?1",
            [seq_to_i64(through)?],
            |r| r.get(0),
        )?;
        Ok(u64_of(n))
    }

    #[doc(hidden)]
    pub fn raw_entry(&self, seq: u64) -> Result<Option<crate::log::AuditEntry>, AuditError> {
        let conn = self.inner.conn.lock()?;
        let sql = format!(
            "SELECT {} FROM audit WHERE seq = ?1",
            super::log::ENTRY_COLUMNS
        );
        let mut stmt = conn.prepare(&sql)?;
        let mut rows = stmt.query([seq_to_i64(seq)?])?;
        match rows.next()? {
            Some(row) => super::log::entry_from_row(row).map(Some),
            None => Ok(None),
        }
    }
}

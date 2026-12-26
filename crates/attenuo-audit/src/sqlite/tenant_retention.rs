//! Audit retention of a tenant's chain on SQLite (ADR-0039 section 6, point 13; plan PR 5,
//! part 5c): pruning a prefix of one tenant's chain behind that chain's own anchor, as the
//! default chain is pruned (`retention.rs`, ADR-0015).
//!
//! **The same prune.** The guards, the "before" checkpoint, the prune record at `H + 1` and
//! the anchor are the chain engine's (`chain_engine::prune_prepare`, `prune_sign_in`,
//! `prune_commit`), run over the tenant's tables ([`TenantTx`]). What differs:
//!
//! - the "before" checkpoint and the anchor are version 2, naming the tenant (anchor payload
//!   v2 of part 5a), so neither stands for another chain;
//! - every statement names `tenant_audit`, `tenant_checkpoints` or `tenant_audit_anchors` and
//!   binds the tenant: a prune of one tenant reads, writes and deletes that tenant's rows only;
//! - the live-run guard reads the tenant's own root leases and the first record of each of its
//!   runs in its own chain (`tenant_audit_chain_id_idx`, migration 15);
//! - the tenant's own `[[audit.export]]` cursors (`tenant_export_cursors`, plan PR 12) hold
//!   its prune back and record its drops; the default chain's cursors are not read;
//! - the single-writer latch and the signer's hand-off are told of the tenant's head.
//!
//! The deletes run as the default chain's do ([`AuditRetention::prune_step`]), in short
//! transactions under the write gate, under the tenant's oldest anchor still deleting; the
//! guards of migration 15 refuse a delete above the tenant's newest anchor, so a statement that
//! forgot its tenant fails rather than reach another tenant's rows.

use attenuo_core::{DecisionRecord, TenantId};
use rusqlite::{params, Connection, OptionalExtension, Row};
use serde_json::Value;
use time::OffsetDateTime;

use super::connection::with_full_sync;
use super::log::{entry_from_row, SqliteAudit, ENTRY_COLUMNS};
use super::retention::{plan_in, u64_of, PlanScan, Started, ANCHOR_COLUMNS};
use super::tenant_chain::{stored_chain, TenantTx};
use super::{seq_to_i64, usize_to_i64};
use crate::audit_store::AuditRetention;
use crate::chain::ChainRef;
use crate::chain_engine::{self, fmt_utc, ChainTx, PruneTx};
use crate::chains::stamped;
use crate::checkpoint::{
    verify_with_checkpoints_in, Anchor, Checkpoint, CheckpointKeys, SignedVerifyReport, Start,
};
use crate::error::AuditError;
use crate::prune::{
    AnchorState, PlanBound, PruneExpect, PruneLimits, PruneOutcome, PrunePlan, PruneStep,
    StoredAnchor,
};

/// Most checkpoints a plan looks at below the tightest bound before it gives up, as for the
/// default chain.
const PLAN_SCAN: i64 = 100_000;

/// An anchor row of the tenant chain `chain` (named with its stored form): an anchor of
/// version 2 naming the tenant, or of version 1 in the imported section of an imported chain
/// (by its `through_seq`, [`ChainRef::tenant_at`]).
fn anchor_of(chain: &ChainRef) -> impl Fn(&Row<'_>) -> rusqlite::Result<StoredAnchor> + '_ {
    move |row| {
        let mut a = super::retention::anchor_from_row(row)?;
        a.anchor.tenant = chain
            .tenant_at(a.anchor.through_seq)
            .map(|t| t.as_str().to_string());
        Ok(a)
    }
}

/// The seq of the first checkpoint or anchor of the imported section of `chain` (named with
/// its stored form) that does not verify under `keys`, as every store judges it
/// ([`crate::chains::imported_unverified`]): its checkpoints below `v2_from_seq`, and its
/// anchors below it while it has none of its own.
fn imported_unverified_in(
    conn: &Connection,
    chain: &ChainRef,
    keys: &CheckpointKeys,
) -> Result<Option<u64>, AuditError> {
    let Some(tenant) = chain.tenant() else {
        return Ok(None);
    };
    if !chain.meta().is_imported() {
        return Ok(None);
    }
    let v2_from = seq_to_i64(chain.meta().v2_from_seq())?;
    let mut stmt = conn.prepare_cached(
        "SELECT seq, head_hash, at, kid, signature FROM tenant_checkpoints \
         WHERE tenant = ?1 AND seq < ?2 ORDER BY seq",
    )?;
    let checkpoints = stmt
        .query_map(params![tenant.as_str(), v2_from], |row| {
            let seq = u64_of(row.get(0)?);
            Ok(Checkpoint {
                seq,
                head_hash: row.get(1)?,
                at: row.get(2)?,
                kid: row.get(3)?,
                signature: row.get(4)?,
                tenant: chain.tenant_at(seq).map(|t| t.as_str().to_string()),
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {ANCHOR_COLUMNS} FROM tenant_audit_anchors \
         WHERE tenant = ?1 AND through_seq < ?2 ORDER BY through_seq"
    ))?;
    let anchors = stmt
        .query_map(params![tenant.as_str(), v2_from], anchor_of(chain))?
        .map(|a| a.map(|a| a.anchor))
        .collect::<Result<Vec<_>, _>>()?;
    let own_anchor: bool = conn
        .prepare_cached(
            "SELECT EXISTS (SELECT 1 FROM tenant_audit_anchors \
             WHERE tenant = ?1 AND through_seq >= ?2)",
        )?
        .query_row(params![tenant.as_str(), v2_from], |r| r.get(0))?;
    Ok(crate::chains::imported_unverified(
        chain,
        &checkpoints,
        &anchors,
        own_anchor,
        keys,
    ))
}

/// The `kid`s that signed a checkpoint or an anchor of the imported section of the chain of
/// `tenant` (its rows below `v2_from_seq`); empty for a chain that is not imported. The keys
/// of a chain refuse them as its signer, or trusted for every row
/// ([`crate::chains::refuse_source_key_promoted`]).
///
/// # Errors
///
/// A store fault.
pub(super) fn imported_kids_in(
    conn: &Connection,
    tenant: &TenantId,
) -> Result<std::collections::BTreeSet<String>, AuditError> {
    let chain = stored_chain(conn, tenant)?;
    if !chain.meta().is_imported() {
        return Ok(std::collections::BTreeSet::new());
    }
    let v2_from = seq_to_i64(chain.meta().v2_from_seq())?;
    let mut stmt = conn.prepare_cached(
        "SELECT kid FROM tenant_checkpoints WHERE tenant = ?1 AND seq < ?2 \
         UNION SELECT kid FROM tenant_audit_anchors WHERE tenant = ?1 AND through_seq < ?2",
    )?;
    let kids = stmt
        .query_map(params![tenant.as_str(), v2_from], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    Ok(kids)
}

/// Every anchor of `tenant`'s chain, oldest first.
pub(super) fn tenant_anchors(
    conn: &Connection,
    tenant: &TenantId,
) -> Result<Vec<StoredAnchor>, AuditError> {
    let chain = stored_chain(conn, tenant)?;
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {ANCHOR_COLUMNS} FROM tenant_audit_anchors WHERE tenant = ?1 ORDER BY through_seq"
    ))?;
    let rows = stmt.query_map([tenant.as_str()], anchor_of(&chain))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// The newest anchor of `tenant`'s chain, if it was ever pruned.
pub(super) fn tenant_newest_anchor(
    conn: &Connection,
    tenant: &TenantId,
) -> Result<Option<StoredAnchor>, AuditError> {
    let chain = stored_chain(conn, tenant)?;
    Ok(conn
        .prepare_cached(&format!(
            "SELECT {ANCHOR_COLUMNS} FROM tenant_audit_anchors WHERE tenant = ?1 \
             ORDER BY through_seq DESC LIMIT 1"
        ))?
        .query_row([tenant.as_str()], anchor_of(&chain))
        .optional()?)
}

fn tenant_deleting_anchor(
    conn: &Connection,
    tenant: &TenantId,
) -> Result<Option<StoredAnchor>, AuditError> {
    let chain = stored_chain(conn, tenant)?;
    Ok(conn
        .prepare_cached(&format!(
            "SELECT {ANCHOR_COLUMNS} FROM tenant_audit_anchors WHERE tenant = ?1 \
             AND state = 'deleting' ORDER BY through_seq LIMIT 1"
        ))?
        .query_row([tenant.as_str()], anchor_of(&chain))
        .optional()?)
}

/// The chain engine's view of a prune's transaction on one tenant's chain.
impl PruneTx for TenantTx<'_> {
    /// Under the keys this transaction was given ([`TenantTx::with_keys`]); one given none
    /// refuses an imported chain.
    fn refuse_imported_unverified(&mut self) -> Result<(), AuditError> {
        let stored = self.stored()?.clone();
        if !stored.meta().is_imported() {
            return Ok(());
        }
        let Some(keys) = &self.keys else {
            return Err(AuditError::ChainNotServed(format!(
                "a prune of {} is refused: no keys were given to check its imported section",
                stored.describe()
            )));
        };
        imported_unverified_in(self.conn, &stored, keys)?.map_or(Ok(()), |seq| {
            Err(crate::chains::imported_unverified_refused(
                &stored, seq, "a prune",
            ))
        })
    }

    fn anchor_at(&mut self, through: u64) -> Result<Option<StoredAnchor>, AuditError> {
        let Ok(through) = i64::try_from(through) else {
            return Ok(None);
        };
        Ok(self
            .conn
            .prepare_cached(&format!(
                "SELECT {ANCHOR_COLUMNS} FROM tenant_audit_anchors \
                 WHERE tenant = ?1 AND through_seq = ?2"
            ))?
            .query_row(
                params![self.tenant.as_str(), through],
                anchor_of(self.stored()?),
            )
            .optional()?)
    }

    fn deleting_anchor(&mut self) -> Result<Option<StoredAnchor>, AuditError> {
        tenant_deleting_anchor(self.conn, self.tenant)
    }

    fn entry_link(&mut self, seq: u64) -> Result<Option<(String, String)>, AuditError> {
        let Ok(seq) = i64::try_from(seq) else {
            return Ok(None);
        };
        Ok(self
            .conn
            .prepare_cached(
                "SELECT entry_hash, at FROM tenant_audit WHERE tenant = ?1 AND seq = ?2",
            )?
            .query_row(params![self.tenant.as_str(), seq], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()?)
    }

    /// The first record of any run of this tenant whose root lease is still in the registry,
    /// in this tenant's chain: one lookup per root lease of the tenant, on
    /// `tenant_audit_chain_id_idx`.
    fn live_run_seq(&mut self) -> Result<Option<u64>, AuditError> {
        let min: Option<i64> = self
            .conn
            .prepare_cached(
                "SELECT MIN((SELECT a.seq FROM tenant_audit a \
                 WHERE a.tenant = ?1 AND a.chain_id = l.id ORDER BY a.seq LIMIT 1)) \
                 FROM leases l WHERE +l.tenant = ?1 AND l.parent IS NULL",
            )?
            .query_row([self.tenant.as_str()], |r| r.get(0))?;
        Ok(min.map(u64_of))
    }

    /// The tenant's own `[[audit.export]]` sinks (plan PR 12), never the default chain's.
    fn export_prune_bound(&mut self, head: u64) -> Result<Option<(u64, String)>, AuditError> {
        super::tenant_export_cursor::prune_bound(self.conn, self.tenant, head)
    }

    /// The tenant's own active sinks below the boundary are moved and count the drop.
    fn record_prune_drops(
        &mut self,
        through: u64,
        through_hash: &str,
        now: OffsetDateTime,
    ) -> Result<(), AuditError> {
        super::tenant_export_cursor::record_prune_drops(
            self.conn,
            self.tenant,
            through,
            through_hash,
            now,
        )
    }

    /// An anchor that is not a version 2 anchor of this chain's tenant is refused before
    /// anything is written, and so is one whose boundary is below `v2_from_seq` of an
    /// imported chain: the store prunes from the tenant's first record of its own on.
    fn insert_anchor(&mut self, a: &Anchor, state: AnchorState) -> Result<(), AuditError> {
        let stored = self.stored()?;
        let problem = crate::checkpoint::version_problem(
            stored,
            a.through_seq,
            a.tenant.as_deref(),
        )
        .or_else(|| {
            crate::checkpoint::version_problem(self.chain, a.through_seq, a.tenant.as_deref())
        });
        if let Some(problem) = problem {
            return Err(AuditError::ChainNotServed(problem));
        }
        self.conn
            .prepare_cached(&format!(
                "INSERT INTO tenant_audit_anchors (tenant, {ANCHOR_COLUMNS}) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, NULL)"
            ))?
            .execute(params![
                self.tenant.as_str(),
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
            ])?;
        Ok(())
    }
}

impl PlanScan for TenantTx<'_> {
    fn scan_checkpoints(
        &mut self,
        upper: u64,
        floor: u64,
        scan: i64,
        visit: &mut dyn FnMut(Checkpoint, String, String) -> Result<bool, AuditError>,
    ) -> Result<(), AuditError> {
        // A boundary is never in an imported section: its checkpoints are the source's.
        let stored = self.stored()?.clone();
        let floor = floor.max(crate::chains::signed_floor(stored.meta()));
        let mut stmt = self.conn.prepare_cached(
            "SELECT c.seq, c.head_hash, c.at, c.kid, c.signature, a.entry_hash, a.at \
             FROM tenant_checkpoints c JOIN tenant_audit a \
             ON a.tenant = c.tenant AND a.seq = c.seq \
             WHERE c.tenant = ?1 AND c.seq <= ?2 AND c.seq > ?3 ORDER BY c.seq DESC LIMIT ?4",
        )?;
        let mut rows = stmt.query(params![
            self.tenant.as_str(),
            i64::try_from(upper).unwrap_or(i64::MAX),
            i64::try_from(floor).unwrap_or(i64::MAX),
            scan
        ])?;
        while let Some(row) = rows.next()? {
            let seq = u64_of(row.get(0)?);
            let cp = Checkpoint {
                seq,
                head_hash: row.get(1)?,
                at: row.get(2)?,
                kid: row.get(3)?,
                signature: row.get(4)?,
                tenant: stored.tenant_at(seq).map(|t| t.as_str().to_string()),
            };
            if visit(cp, row.get(5)?, row.get(6)?)? {
                break;
            }
        }
        Ok(())
    }
}

/// The retention of one tenant's chain ([`crate::AuditChainsIn::chain_retention`]).
pub(super) struct TenantRetention<'a> {
    pub(super) audit: &'a SqliteAudit,
    pub(super) chain: ChainRef,
    pub(super) tenant: TenantId,
}

impl TenantRetention<'_> {
    /// The newest seq, the checkpoints and the anchors of the chain, and its stored form, in
    /// one read transaction.
    fn snapshot(&self) -> Result<super::tenant_chain::TenantSnapshot, AuditError> {
        self.audit.tenant_snapshot(&self.tenant)
    }

    /// The signed verify of the chain (in its stored form, `chain`) up to `upper`, from its
    /// newest anchor when it has one.
    fn verify_from(
        &self,
        chain: &ChainRef,
        upper: i64,
        checkpoints: &[Checkpoint],
        anchors: &[StoredAnchor],
        keys: &CheckpointKeys,
    ) -> Result<SignedVerifyReport, AuditError> {
        self.audit
            .tenant_verify_signed_from(chain, &self.tenant, upper, checkpoints, anchors, keys)
    }

    /// The prune itself (see the module docs), as `SqliteAudit::prune_expecting` for the
    /// default chain.
    fn prune(
        &self,
        through: u64,
        archive_sha256: Option<String>,
        expect: &PruneExpect,
        limits: &PruneLimits,
        record: &dyn Fn(&Value) -> DecisionRecord,
    ) -> Result<PruneOutcome, AuditError> {
        let audit = self.audit;
        let inner = &audit.inner;
        let c = inner
            .checkpointing
            .as_ref()
            .ok_or(AuditError::NoCheckpointSigner)?;
        let chain = &self.chain;
        let tenant = &self.tenant;
        // What the store trusts for the chain: an imported section that does not verify under
        // it refuses the prune (`PruneTx::refuse_imported_unverified`).
        let keys = crate::AuditChainsIn::chain_trust(audit, tenant).uncapped_keys();
        // With the chain's own key (plan PR 7), or the store's for a chain never given keys.
        let signer = match inner.chain_keys.signer_for(tenant) {
            crate::chain_keys::ChainSigner::Store => Some(c.signer()),
            crate::chain_keys::ChainSigner::Own(s) => Some(s),
            crate::chain_keys::ChainSigner::None => None,
        };
        // 1. The guards and what is signed, in a read transaction that writes nothing.
        let start = audit.start_prune(chain, signer.as_ref(), through, |tx, sealed| {
            inner.check_single_writer_chain_head(tx, tenant)?;
            inner.check_handed_off_chain(tx, tenant)?;
            let mut ttx = TenantTx::new(tx, chain)
                .ok_or_else(|| AuditError::ChainNotServed("not a tenant chain".into()))?
                .with_keys(keys.clone());
            crate::chains::refuse_imported_boundary(ttx.stored()?, through)?;
            let archive = archive_sha256.clone();
            chain_engine::prune_prepare(&mut ttx, chain, sealed, through, archive, expect, limits)
        })?;
        let (mut conn, checked, seal) = match start {
            Started::Already(outcome) => return Ok(*outcome),
            Started::Checked(conn, checked, seal) => (conn, checked, seal),
        };
        // The record is the tenant's: it carries the tenant, inside its entry hash.
        let prepared = checked.prepared(|a| seal.item(stamped(chain, record(a))?))?;
        let signer = signer.ok_or(AuditError::NoCheckpointSigner)?;
        // 2. The two signatures, version 2 for this chain, with no transaction open.
        let signed = chain_engine::prune_sign_in(&prepared, &signer, chain, limits.now)?;
        // 3. Everything checked again, then written, in one synced transaction.
        let gate = inner.gate.hold();
        let current = c
            .signer
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let held = inner.chain_keys.hold();
        let kid = inner
            .chain_keys
            .kid_in(&held, tenant, &current.kid())
            .ok_or(AuditError::NoCheckpointSigner)?;
        let commit_failed = std::cell::Cell::new(false);
        let done = with_full_sync(&mut conn, inner.relaxed_sync, |conn| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            inner.check_single_writer_chain_head(&tx, tenant)?;
            inner.check_handed_off_chain(&tx, tenant)?;
            let mut ttx = TenantTx::new(&tx, chain)
                .ok_or_else(|| AuditError::ChainNotServed("not a tenant chain".into()))?;
            let pruned = chain_engine::prune_commit(
                &mut ttx, chain, &prepared, &signed, expect, limits, &kid,
            )?;
            if pruned.wrote() {
                if let Err(e) = tx.commit() {
                    commit_failed.set(true);
                    return Err(AuditError::from(e));
                }
            }
            Ok::<_, AuditError>(pruned)
        })?;
        drop(held);
        drop(current);
        drop(gate);
        let p = (prepared.entry.seq, prepared.entry.entry_hash.clone());
        if commit_failed.get() {
            inner.single.unsettled_chain(
                tenant,
                (prepared.entry.seq - 1, prepared.entry.prev_hash.clone()),
                p.clone(),
            );
        }
        let mut hold = None;
        if done.as_ref().is_ok_and(|d| d.created.is_some()) {
            // Before a pass can read the prune record, as in a prune of the default chain.
            hold = Some(inner.signer.hold_hooks(chain, prepared.entry.seq));
            // The prune record is the chain's head, written by this store; its "before"
            // checkpoint covers rows it checked in this transaction.
            inner.signer.hand_off_chain(tenant, p.clone(), None);
            inner.signer.trust_chain(tenant, prepared.head);
            inner.single.committed_chain(tenant, p);
        }
        drop(conn);
        #[cfg(test)]
        audit.run_prune_committed_hook();
        let pruned = done?;
        // After the synced commit: the hooks only queue. Both name the tenant.
        // The hooks of an earlier prune of this chain go first, its anchor too: its hold is at
        // its record, at or below the head this prune began from, and this prune's own is one
        // past that head.
        if pruned.created.is_some() || pruned.created_before.is_some() {
            inner.signer.wait_for_prune_hooks(chain, prepared.head);
        }
        if let Some(cp) = &pruned.created_before {
            if let Some(hook) = &c.on_created {
                super::signer::run_hook(&inner.signer, "checkpoint", cp.seq, || hook(cp));
            }
        }
        if let Some(anchor) = &pruned.created {
            if let Some(hook) = &c.on_anchor {
                let seq = anchor.prune_seq;
                super::signer::run_hook(&inner.signer, "anchor", seq, || hook(anchor));
            }
        }
        drop(hold);
        let mut outcome = pruned.outcome;
        if pruned.created.is_some() {
            // 4. The "after" checkpoint, the signer's; its error leaves it for a later pass.
            let deadline = std::time::Instant::now() + super::SIGNING_BUDGET;
            let _ = audit.request_chain_pass(chain, deadline, None);
            let conn = audit.read_conn()?;
            outcome.checkpoint_after = TenantTx::new(&conn, chain)
                .ok_or_else(|| AuditError::ChainNotServed("not a tenant chain".into()))?
                .checkpoint_at(prepared.entry.seq)?;
        }
        Ok(outcome)
    }

    /// Up to `limit` entries of the chain with `from <= seq <= to`, above its anchor.
    fn entries_between(
        &self,
        from: u64,
        to: u64,
        limit: usize,
    ) -> Result<Vec<crate::log::AuditEntry>, AuditError> {
        let conn = self.audit.read_conn()?;
        let mut stmt = conn.prepare_cached(&format!(
            "SELECT {ENTRY_COLUMNS} FROM tenant_audit WHERE tenant = ?1 AND seq >= ?2 \
             AND seq <= ?3 AND seq > COALESCE((SELECT MAX(n.through_seq) \
             FROM tenant_audit_anchors n WHERE n.tenant = ?1), 0) ORDER BY seq LIMIT ?4"
        ))?;
        let rows = stmt.query_map(
            params![
                self.tenant.as_str(),
                i64::try_from(from).unwrap_or(i64::MAX),
                i64::try_from(to).unwrap_or(i64::MAX),
                usize_to_i64(limit)
            ],
            |row| Ok(entry_from_row(row)),
        )?;
        rows.map(|r| r?).collect()
    }
}

impl AuditRetention for TenantRetention<'_> {
    fn pruned_through(&self) -> Result<Option<u64>, AuditError> {
        Ok(self.newest_anchor()?.map(|a| a.anchor.through_seq))
    }

    fn first_retained_seq(&self) -> Result<u64, AuditError> {
        Ok(self.pruned_through()?.map_or(1, |b| b.saturating_add(1)))
    }

    fn newest_anchor(&self) -> Result<Option<StoredAnchor>, AuditError> {
        let conn = self.audit.read_conn()?;
        tenant_newest_anchor(&conn, &self.tenant)
    }

    fn anchors_before(&self, before: u64, limit: usize) -> Result<Vec<StoredAnchor>, AuditError> {
        let conn = self.audit.read_conn()?;
        let chain = stored_chain(&conn, &self.tenant)?;
        let mut stmt = conn.prepare_cached(&format!(
            "SELECT {ANCHOR_COLUMNS} FROM tenant_audit_anchors WHERE tenant = ?1 \
             AND through_seq < ?2 ORDER BY through_seq DESC LIMIT ?3"
        ))?;
        let rows = stmt.query_map(
            params![
                self.tenant.as_str(),
                i64::try_from(before).unwrap_or(i64::MAX),
                usize_to_i64(limit)
            ],
            anchor_of(&chain),
        )?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn unshipped_anchors(&self) -> Result<Vec<StoredAnchor>, AuditError> {
        let conn = self.audit.read_conn()?;
        let mut stmt = conn.prepare_cached(&format!(
            "SELECT {ANCHOR_COLUMNS} FROM tenant_audit_anchors WHERE tenant = ?1 \
             AND shipped_at IS NULL ORDER BY through_seq"
        ))?;
        let chain = stored_chain(&conn, &self.tenant)?;
        let rows = stmt.query_map([self.tenant.as_str()], anchor_of(&chain))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn mark_anchor_shipped(&self, through_seq: u64, at: OffsetDateTime) -> Result<(), AuditError> {
        let conn = self.audit.inner.conn.lock()?;
        let _gate = self.audit.inner.gate.hold();
        conn.execute(
            "UPDATE tenant_audit_anchors SET shipped_at = ?3 \
             WHERE tenant = ?1 AND through_seq = ?2 AND shipped_at IS NULL",
            params![self.tenant.as_str(), seq_to_i64(through_seq)?, fmt_utc(at)],
        )?;
        Ok(())
    }

    fn prune_plan(&self, bound: PlanBound, limits: &PruneLimits) -> Result<PrunePlan, AuditError> {
        let mut conn = self.audit.read_conn()?;
        let tx = conn.transaction()?;
        let mut ttx = TenantTx::new(&tx, &self.chain)
            .ok_or_else(|| AuditError::ChainNotServed("not a tenant chain".into()))?;
        let plan = plan_in(&mut ttx, &self.chain, bound, limits, PLAN_SCAN)?;
        drop(tx);
        Ok(plan)
    }

    fn prune_through_expecting(
        &self,
        through: u64,
        archive_sha256: Option<String>,
        expect: &PruneExpect,
        limits: &PruneLimits,
        record: &dyn Fn(&Value) -> DecisionRecord,
    ) -> Result<PruneOutcome, AuditError> {
        crate::chains::refuse_platform_prune(&self.tenant)?;
        self.prune(through, archive_sha256, expect, limits, record)
    }

    fn verify_retained_through(
        &self,
        through: u64,
        keys: &CheckpointKeys,
    ) -> Result<SignedVerifyReport, AuditError> {
        let super::tenant_chain::TenantSnapshot {
            upper: head,
            checkpoints,
            anchors,
            chain,
        } = self.snapshot()?;
        let newest_prune = anchors.last().map_or(0, |a| a.anchor.prune_seq);
        let upper = i64::try_from(through.max(newest_prune))
            .unwrap_or(i64::MAX)
            .min(head);
        let checkpoints: Vec<Checkpoint> = checkpoints
            .into_iter()
            .filter(|c| i64::try_from(c.seq).is_ok_and(|s| s <= upper))
            .collect();
        self.verify_from(&chain, upper, &checkpoints, &anchors, keys)
    }

    /// The chain's records `from..=through`, then its checkpoints in that range, under a
    /// header that carries the chain's anchor when the range starts right after it: the
    /// format of the default chain's export, with the tenant in every record, checkpoint and
    /// anchor.
    fn write_export(
        &self,
        from: u64,
        through: u64,
        exported_at: String,
        out: &mut dyn std::io::Write,
    ) -> Result<u64, AuditError> {
        const PAGE: usize = 1_000;
        let io = |e: std::io::Error| AuditError::Storage(format!("writing the export: {e}"));
        let head = crate::AuditChainsIn::chain_head(self.audit, &self.tenant)?.map_or(0, |h| h.seq);
        if from == 0 || through < from || through > head {
            return Err(AuditError::Export(format!(
                "cannot export seq {from}..={through} of a chain whose head is {head}"
            )));
        }
        // An imported section the store cannot check under the keys it trusts for the chain
        // fails an export that reaches into it, as on Postgres: the export would carry the
        // source's signatures as if the store had checked them. A range wholly in the
        // tenant's own section holds nothing of it.
        let stored = {
            let conn = self.audit.read_conn()?;
            let stored = stored_chain(&conn, &self.tenant)?;
            if from < stored.meta().v2_from_seq() {
                let keys =
                    crate::AuditChainsIn::chain_trust(self.audit, &self.tenant).uncapped_keys();
                if let Some(seq) = imported_unverified_in(&conn, &stored, &keys)? {
                    return Err(crate::chains::imported_unverified_refused(
                        &stored,
                        seq,
                        "an export",
                    ));
                }
            }
            stored
        };
        let anchor = self.newest_anchor()?.map(|a| a.anchor);
        let floor = anchor.as_ref().map(|a| a.through_seq);
        if floor.is_some_and(|f| from <= f) {
            return Err(AuditError::Export(format!(
                "seq {from} is pruned: the chain starts after seq {}",
                floor.unwrap_or(0)
            )));
        }
        let header_anchor = anchor.filter(|a| from == a.through_seq + 1);
        // The archive of a tenant's chain names the chain and its form. Its format goes by the
        // rows of the range, so the archive made again is the same bytes.
        let sealed =
            crate::AuditChainsIn::chain_holds_sealed(self.audit, &self.tenant, from, through)?;
        let header = crate::ExportHeader::new_in(&stored, from, through, exported_at)
            .with_sealed(sealed)
            .with_anchor(header_anchor);
        out.write_all(crate::header_line(&header).as_bytes())
            .map_err(io)?;
        let mut next = from;
        let mut written = 0u64;
        while next <= through {
            let want = usize::try_from(through - next + 1)
                .unwrap_or(PAGE)
                .min(PAGE);
            let page = self.entries_between(next, through, want)?;
            if self.pruned_through()? != floor {
                return Err(AuditError::Export(
                    "the chain was pruned while the export was written".to_string(),
                ));
            }
            let Some(last) = page.last().map(|e| e.seq) else {
                break;
            };
            header.admits(&page)?;
            let mut text = String::new();
            for e in &page {
                text.push_str(&crate::entry_line(e));
                written += 1;
            }
            out.write_all(text.as_bytes()).map_err(io)?;
            next = last + 1;
        }
        let mut text = String::new();
        for c in crate::AuditChainsIn::chain_checkpoints_between(
            self.audit,
            &self.tenant,
            from,
            through,
        )? {
            text.push_str(&crate::checkpoint_line(&c));
        }
        out.write_all(text.as_bytes()).map_err(io)?;
        Ok(written)
    }

    fn prune_step(&self, batch_rows: usize) -> Result<PruneStep, AuditError> {
        let inner = &self.audit.inner;
        inner.single.refuse_if_latched()?;
        let t = self.tenant.as_str();
        if self.audit.reader.is_some()
            && tenant_deleting_anchor(&*self.audit.read_conn()?, &self.tenant)?.is_none()
        {
            return Ok(PruneStep::default());
        }
        let mut conn = inner.conn.lock()?;
        let _gate = inner.gate.hold();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        inner.check_single_writer_chain_head(&tx, &self.tenant)?;
        let Some(a) = tenant_deleting_anchor(&tx, &self.tenant)? else {
            return Ok(PruneStep::default());
        };
        // Nothing is deleted under an anchor that does not verify under what the store trusts
        // for the chain, as on Postgres. Trusted keys are read here, under the gate, so a key
        // dropped meanwhile counts for no delete after it. The key of the store's own signer
        // counts for a chain it signs, one never given keys: this store's trust does not list
        // it by itself, as the one on Postgres does.
        let stored = stored_chain(&tx, &self.tenant)?;
        let mut trust = crate::AuditChainsIn::chain_trust(self.audit, &self.tenant);
        if let (crate::chain_keys::ChainSigner::Store, Some(c)) = (
            inner.chain_keys.signer_for(&self.tenant),
            inner.checkpointing.as_ref(),
        ) {
            let s = c.signer();
            trust = trust.with_key(s.kid(), s.public_key());
        }
        if trust
            .uncapped_keys()
            .verify_anchor_in(&stored, &a.anchor)
            .is_err()
        {
            return Err(crate::prune::anchor_refused(
                &stored,
                a.anchor.through_seq,
                crate::prune::ANCHOR_UNSIGNED,
            ));
        }
        let b = seq_to_i64(a.anchor.through_seq)?;
        let n = usize_to_i64(batch_rows.max(1));
        let deleted = tx
            .prepare_cached(
                "DELETE FROM tenant_audit WHERE tenant = ?1 AND seq IN \
                 (SELECT seq FROM tenant_audit WHERE tenant = ?1 AND seq <= ?2 \
                  ORDER BY seq LIMIT ?3)",
            )?
            .execute(params![t, b, n])?;
        let deleted = deleted as u64;
        let done = deleted < u64_of(n);
        if done {
            tx.execute(
                "DELETE FROM tenant_checkpoints WHERE tenant = ?1 AND seq < ?2",
                params![t, b],
            )?;
            tx.execute(
                "UPDATE tenant_audit_anchors SET state = 'done' \
                 WHERE tenant = ?1 AND through_seq = ?2",
                params![t, b],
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
    /// The signed verify of `tenant`'s chain up to `upper`: from its genesis when it has no
    /// anchor, else from its newest anchor (`chain_engine::verify_pruned_in`), every anchor and
    /// checkpoint a version 2 one of the tenant.
    pub(super) fn tenant_verify_signed_from(
        &self,
        chain: &ChainRef,
        tenant: &TenantId,
        upper: i64,
        checkpoints: &[Checkpoint],
        anchors: &[StoredAnchor],
        keys: &CheckpointKeys,
    ) -> Result<SignedVerifyReport, AuditError> {
        if anchors.is_empty() {
            return verify_with_checkpoints_in(
                chain,
                self.tenant_entries_through(tenant, None, upper),
                checkpoints,
                keys,
                Start::Genesis,
            );
        }
        chain_engine::verify_pruned_in(
            chain,
            |after| self.tenant_entries_through(tenant, after, upper),
            checkpoints,
            anchors,
            keys,
        )
    }
}

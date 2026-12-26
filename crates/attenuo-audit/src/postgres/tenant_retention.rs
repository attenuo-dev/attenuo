//! Audit retention of a tenant's chain on Postgres (ADR-0039 section 6, point 13; plan PR 5,
//! part 5c): pruning a prefix of one tenant's chain behind that chain's own anchor, as the
//! default chain is pruned (`retention.rs`), and as SQLite prunes a tenant's chain
//! (`sqlite/tenant_retention.rs`).
//!
//! **The same prune.** The guards, the "before" checkpoint, the prune record at `H + 1` and
//! the anchor are the chain engine's (`chain_engine::prune_prepare`, `prune_sign_in`,
//! `prune_commit`), run over the tenant's tables ([`PgTenantTx`]). What differs:
//!
//! - the "before" checkpoint and the anchor are version 2, naming the tenant, and only such
//!   an anchor is trusted for the tenant's own section (`Trust::tenant_anchor`);
//! - every transaction is one of the tenant's own scope (row-level security), and every
//!   statement names `tenant_audit`, `tenant_checkpoints` or `tenant_audit_anchors` and binds
//!   the tenant: a prune of one tenant reads, writes and deletes that tenant's rows only;
//! - the live-run guard reads the tenant's own root leases and the first record of each of its
//!   runs in its own chain (`tenant_audit_chain_id_idx`, migration 15);
//! - the sink guards read the delivery rows of the tenant's chain (`checkpoint_deliveries.chain`);
//! - the tenant's own `[[audit.export]]` cursors (`tenant_export_cursors`, plan PR 12) hold
//!   its prune back and record its drops, never the default chain's cursors;
//! - the signer's hand-off is told of the tenant's head.
//!
//! The deletes run as the prune login when one is set, under the tenant's oldest anchor still
//! deleting, checked first (`trust::tenant_lock_deleting_anchor`). The delete guards of
//! migration 15 refuse a delete above the tenant's newest anchor, so a statement that forgot
//! its tenant fails rather than reach another tenant's rows.

use attenuo_core::{DecisionRecord, TenantId};
use serde_json::Value;
use time::OffsetDateTime;

use super::log::{seq_of, PostgresAudit};
use super::retention::{first_too_new, Started};
use super::tenant_chain::PgTenantTx;
use super::trust::{self, AnchorList};
use super::{get, limit, parse_time, Tx};
use crate::audit_store::AuditRetention;
use crate::chain::ChainRef;
use crate::chain_engine::{self, age_cutoff, fmt_utc, ChainTx, PruneTx};
use crate::chains::stamped;
use crate::checkpoint::{Anchor, Checkpoint, CheckpointKeys, SignedVerifyReport};
use crate::error::AuditError;
use crate::prune::{
    AnchorState, PlanBound, PlanGuards, PruneExpect, PruneGuard, PruneLimits, PruneOutcome,
    PrunePlan, PruneStep, StoredAnchor,
};
use crate::AuditChainsIn;

/// Times a prune is tried when another handle's append moved the head between its signatures
/// and its transaction, as for the default chain.
const PRUNE_TRIES: usize = 4;

/// Most checkpoints a plan looks at below the tightest bound, as for the default chain.
const PLAN_SCAN: i64 = 100_000;

/// `(entry_hash, at)` of the entry of `tenant`'s chain at `seq`.
fn entry_link(
    tx: &mut Tx<'_>,
    tenant: &str,
    seq: u64,
) -> Result<Option<(String, String)>, AuditError> {
    let Ok(seq) = i64::try_from(seq) else {
        return Ok(None);
    };
    tx.query_opt(
        "SELECT entry_hash, at FROM tenant_audit WHERE tenant = $1 AND seq = $2",
        &[&tenant, &seq],
    )?
    .map(|r| Ok((get(&r, 0)?, get(&r, 1)?)))
    .transpose()
}

/// The first record of any run of `tenant` whose root lease is still in the registry, in that
/// tenant's chain: one lookup per root lease of the tenant, on `tenant_audit_chain_id_idx`.
fn live_run_seq(tx: &mut Tx<'_>, tenant: &str) -> Result<Option<u64>, AuditError> {
    let min: Option<i64> = get(
        &tx.query_one(
            "SELECT MIN((SELECT a.seq FROM tenant_audit a WHERE a.tenant = $1 \
             AND a.chain_id = l.id ORDER BY a.seq LIMIT 1)) \
             FROM leases l WHERE l.tenant = $1 AND l.parent IS NULL",
            &[&tenant],
        )?,
        0,
    )?;
    min.map(seq_of).transpose()
}

/// The chain engine's view of a prune's transaction on one tenant's chain.
impl PruneTx for PgTenantTx<'_, '_> {
    /// Under the chain's own trust, the one this transaction was made with.
    fn refuse_imported_unverified(&mut self) -> Result<(), AuditError> {
        self.flush()?;
        let stored = self.stored()?;
        trust::refuse_imported_unverified(self.tx, self.trust, &stored, "a prune")
    }

    /// Only an anchor that verifies as one of this chain: a row there that does not is an
    /// error.
    fn anchor_at(&mut self, through: u64) -> Result<Option<StoredAnchor>, AuditError> {
        self.flush()?;
        let stored = self.stored()?;
        trust::tenant_anchor_at(self.tx, self.trust, &stored, through)
    }

    /// The prune in progress, verified (`trust::tenant_prune_blocker`).
    fn deleting_anchor(&mut self) -> Result<Option<StoredAnchor>, AuditError> {
        self.flush()?;
        let stored = self.stored()?;
        trust::tenant_prune_blocker(self.tx, self.trust, &stored)
    }

    fn entry_link(&mut self, seq: u64) -> Result<Option<(String, String)>, AuditError> {
        self.flush()?;
        entry_link(self.tx, self.tenant.as_str(), seq)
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
        let t = self.tenant.as_str();
        first_too_new(self.tx, self.walk, floor, through, cutoff, None, Some(t))
    }

    fn live_run_seq(&mut self) -> Result<Option<u64>, AuditError> {
        self.flush()?;
        live_run_seq(self.tx, self.tenant.as_str())
    }

    /// The tenant's own `[[audit.export]]` sinks (plan PR 12), never the default chain's.
    fn export_prune_bound(&mut self, head: u64) -> Result<Option<(u64, String)>, AuditError> {
        self.flush()?;
        super::tenant_export_cursor::prune_bound(self.tx, self.tenant, head)
    }

    /// The tenant's own active sinks below the boundary move to it, counting a drop.
    fn record_prune_drops(
        &mut self,
        through: u64,
        through_hash: &str,
        now: OffsetDateTime,
    ) -> Result<(), AuditError> {
        self.flush()?;
        super::tenant_export_cursor::record_prune_drops(
            self.tx,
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
        let problem =
            crate::checkpoint::version_problem(&stored, a.through_seq, a.tenant.as_deref())
                .or_else(|| {
                    crate::checkpoint::version_problem(
                        self.chain,
                        a.through_seq,
                        a.tenant.as_deref(),
                    )
                });
        if let Some(problem) = problem {
            return Err(AuditError::ChainNotServed(problem));
        }
        self.flush()?;
        trust::tenant_insert_anchor(self.tx, &stored, a, state)
    }
}

/// The retention of one tenant's chain ([`crate::AuditChainsIn::chain_retention`]).
pub(super) struct PgTenantRetention<'a> {
    pub(super) audit: &'a PostgresAudit,
    pub(super) chain: ChainRef,
    pub(super) tenant: TenantId,
}

impl PgTenantRetention<'_> {
    /// As the default chain's plan, in one fenced snapshot of the tenant, over checkpoints of
    /// the chain that verify only.
    fn plan(&self, bound: PlanBound, limits: &PruneLimits) -> Result<PrunePlan, AuditError> {
        let inner = &self.audit.inner;
        // The chain's own trust (plan PR 7).
        let keys = &*inner.trust_of(&self.tenant);
        let walk = inner.walk;
        let t = self.tenant.as_str();
        inner.store.tenant_fenced_snapshot(&self.tenant, |tx| {
            // In its stored form: an imported section is no boundary.
            let stored = super::tenant_chain::stored_in(tx, &self.tenant)?;
            let chain = &stored;
            let signed_from = crate::chains::signed_floor(stored.meta()).saturating_add(1);
            let in_progress = trust::tenant_prune_blocker(tx, keys, chain)?.is_some();
            let anchor = trust::tenant_signed_anchor(tx, keys, chain)?;
            let floor = anchor.as_ref().map_or(0, |a| a.anchor.through_seq);
            let head: Option<i64> = tx
                .query_opt(
                    "SELECT seq FROM tenant_audit_heads WHERE tenant = $1",
                    &[&t],
                )?
                .map(|r| get(&r, 0))
                .transpose()?;
            let head = head.map_or(Ok(0), seq_of)?;
            let (requested, before) = match bound {
                PlanBound::Through(b) => (b.min(head), None),
                PlanBound::Before(at) => (head, Some(at)),
            };
            let cutoff = age_cutoff(limits);
            let live = live_run_seq(tx, t)?;
            let delivery_sink = inner.delivery_sink.as_deref();
            // Delivery rows are signed by the node's key (it records what its sink delivered),
            // so they verify under the store's trust, as in the prune itself (plan PR 7).
            let node = &*inner.trust;
            let durable =
                super::deliveries::durable_limits_in(tx, node, chain, delivery_sink, limits)?;
            let sink = durable.sink;
            let mut anchor = anchor;
            if let (Some(id), Some(a)) = (delivery_sink, anchor.as_mut()) {
                super::deliveries::mark_shipped_in(tx, node, chain, id, a)?;
            }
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
            if let Some((b, _)) = super::tenant_export_cursor::prune_bound(tx, &self.tenant, head)?
            {
                limit(b, PruneGuard::ExportBehind.code(), &mut upper);
            }
            if let Some(l) = live {
                limit(l.saturating_sub(1), PruneGuard::LiveRun.code(), &mut upper);
            }
            limit(
                floor.saturating_add(walk.max_rows),
                PruneGuard::TooLarge.code(),
                &mut upper,
            );
            if upper > floor {
                if let Some((seq, at)) =
                    first_too_new(tx, walk, floor, upper, cutoff, before, Some(t))?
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
                let lowest = (floor + 1).max(signed_from);
                for cp in trust::tenant_signed_down(tx, keys, chain, lowest, upper, PLAN_SCAN)? {
                    let Some((hash, at)) = entry_link(tx, t, cp.seq)? else {
                        passed_over.get_or_insert(PruneGuard::NotAtCheckpoint.code());
                        continue;
                    };
                    let when = parse_time(&at)?;
                    let why = if hash != cp.head_hash {
                        Some(PruneGuard::NotAtCheckpoint.code())
                    } else if when > cutoff {
                        Some(PruneGuard::TooRecent.code())
                    } else if before.is_some_and(|b| when >= b) {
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
                entries: through.map_or(0, |th| th - floor),
                through,
                at: found.as_ref().map(|(_, at)| at.clone()),
                checkpoint: found.map(|(cp, _)| cp),
                guards,
                anchor,
            })
        })
    }

    /// A prune through `through` (see the module docs). `record` is called at most once.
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
        let chain = &self.chain;
        let tenant = &self.tenant;
        let c = inner
            .checkpointing
            .as_ref()
            .ok_or(AuditError::NoCheckpointSigner)?;
        audit.ensure_threads();
        let sink = inner.delivery_sink.as_deref();
        // The chain's checkpoints and anchors verify under its own trust (plan PR 7); the
        // delivery rows, which the node signs, under the store's.
        let chain_trust = inner.trust_of(tenant);
        // With the chain's own key (plan PR 7), or the store's for a chain never given keys.
        let signer = match inner.chain_keys.signer_for(tenant) {
            crate::chain_keys::ChainSigner::Store => Some(c.signer()),
            crate::chain_keys::ChainSigner::Own(s) => Some(s),
            crate::chain_keys::ChainSigner::None => None,
        };
        // 1. The guards and what is signed, in one snapshot of the tenant.
        let start = audit.start_prune(chain, signer.as_ref(), through, |sealed| {
            // Before the snapshot, so that it holds every row they name: appends may go on.
            let handed = inner.handed_off_chain(tenant);
            inner.store.tenant_fenced_snapshot(tenant, |tx| {
                let limits =
                    super::deliveries::durable_limits_in(tx, &inner.trust, chain, sink, limits)?;
                let mut ctx = PgTenantTx::new(tx, chain, &chain_trust, false)
                    .ok_or_else(|| AuditError::ChainNotServed("not a tenant chain".into()))?;
                ctx.walk = inner.walk;
                ctx.deliveries = sink.map(|id| (id, &*inner.trust));
                let stored = ctx.stored()?;
                crate::chains::refuse_imported_boundary(&stored, through)?;
                inner.check_handed_off_chain_from(&mut ctx, &handed)?;
                chain_engine::prune_prepare(
                    &mut ctx,
                    chain,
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
        // The record is the tenant's: it carries the tenant, inside its entry hash. A record
        // that names another tenant is refused before anything is signed.
        let prepared = checked.prepared(|a| seal.item(stamped(chain, record(a))?))?;
        let signer = signer.ok_or(AuditError::NoCheckpointSigner)?;
        // 2. The two signatures, version 2 for this chain, with no transaction open.
        let signed = chain_engine::prune_sign_in(&prepared, &signer, chain, limits.now)?;
        // 3. Everything checked again, then written, in one transaction of the tenant that
        // locks its head first. The key in force is held from its kid read to the commit.
        let current = c
            .signer
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let held = inner.chain_keys.hold();
        let kid = inner
            .chain_keys
            .kid_in(&held, tenant, &current.kid())
            .ok_or(AuditError::NoCheckpointSigner)?;
        let mut hold = None;
        let done = inner.store.tenant_write_with(tenant, |tx| {
            tx.batch("SET LOCAL synchronous_commit = on")?;
            let limits =
                super::deliveries::durable_limits_in(tx, &inner.trust, chain, sink, limits)?;
            let mut ctx = PgTenantTx::new(tx, chain, &chain_trust, true)
                .ok_or_else(|| AuditError::ChainNotServed("not a tenant chain".into()))?;
            ctx.walk = inner.walk;
            ctx.deliveries = sink.map(|id| (id, &*inner.trust));
            ctx.head_link()?;
            inner.check_handed_off_chain(&mut ctx)?;
            let pruned = chain_engine::prune_commit(
                &mut ctx, chain, &prepared, &signed, expect, &limits, &kid,
            )?;
            ctx.flush()?;
            Ok(if pruned.wrote() {
                // Before a pass can read the prune record, as in a prune of the default chain.
                hold = Some(inner.signer.hold_hooks(chain, prepared.entry.seq));
                super::End::Commit(pruned)
            } else {
                super::End::Rollback(pruned)
            })
        });
        drop(held);
        drop(current);
        #[cfg(any(test, feature = "testing"))]
        super::log::take_hook(&inner.hooks.on_prune_committed);
        if done.as_ref().is_ok_and(|p| p.created.is_some()) {
            inner.signer.hand_off_chain(
                tenant,
                (prepared.entry.seq, prepared.entry.entry_hash.clone()),
                None,
            );
            // Its "before" checkpoint covers rows it checked in this transaction.
            inner.signer.trust_chain(tenant, prepared.head);
        }
        drop(gate);
        let pruned = done?;
        // Both name the tenant: the hooks route them to the chain's own place.
        // The hooks of an earlier prune of this chain go first, its anchor too: its hold is at
        // its record, at or below the head this prune began from, and this prune's own is one
        // past that head.
        if pruned.created.is_some() || pruned.created_before.is_some() {
            inner.signer.wait_for_prune_hooks(chain, prepared.head);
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
        drop(hold);
        let mut outcome = pruned.outcome;
        if pruned.created.is_some() {
            // 4. The "after" checkpoint, the signer's; its error leaves it for a later pass.
            let deadline = std::time::Instant::now() + chain_engine::SIGNING_BUDGET;
            let _ = audit.request_chains_pass(std::slice::from_ref(tenant), deadline, None);
            outcome.checkpoint_after =
                match audit.chain_checkpoint_covering(tenant, prepared.entry.seq) {
                    Ok(cp) => cp.filter(|cp| cp.seq == prepared.entry.seq),
                    Err(AuditError::NotLeader { .. } | AuditError::LeaderFenced { .. }) => None,
                    Err(e) => return Err(e),
                };
        }
        Ok(outcome)
    }
}

impl AuditRetention for PgTenantRetention<'_> {
    fn pruned_through(&self) -> Result<Option<u64>, AuditError> {
        Ok(self.newest_anchor()?.map(|a| a.anchor.through_seq))
    }

    fn first_retained_seq(&self) -> Result<u64, AuditError> {
        Ok(self.pruned_through()?.map_or(1, |b| b.saturating_add(1)))
    }

    /// The newest anchor of the chain this handle trusts: one that is still deleting and that
    /// nobody signed is passed over. The chain is read in its stored form, here and below, so
    /// an anchor of an imported section names no tenant, as it was signed.
    fn newest_anchor(&self) -> Result<Option<StoredAnchor>, AuditError> {
        let inner = &self.audit.inner;
        inner.store.tenant_fenced_snapshot(&self.tenant, |tx| {
            let chain = super::tenant_chain::stored_in(tx, &self.tenant)?;
            trust::tenant_trusted_anchor(tx, &inner.trust_of(&self.tenant), &chain)
        })
    }

    fn anchors_before(&self, before: u64, n: usize) -> Result<Vec<StoredAnchor>, AuditError> {
        if n == 0 {
            return Ok(Vec::new());
        }
        let inner = &self.audit.inner;
        let chain_trust = inner.trust_of(&self.tenant);
        inner.store.tenant_fenced_snapshot(&self.tenant, |tx| {
            let chain = super::tenant_chain::stored_in(tx, &self.tenant)?;
            trust::tenant_listed_anchors(tx, &chain_trust, &chain, AnchorList::Before(before, n))
        })
    }

    /// The trusted ones only; with a delivery sink, one a verified delivery row of the chain
    /// names left the host already and is not listed.
    fn unshipped_anchors(&self) -> Result<Vec<StoredAnchor>, AuditError> {
        let inner = &self.audit.inner;
        let sink = inner.delivery_sink.as_deref();
        let chain_trust = inner.trust_of(&self.tenant);
        inner.store.tenant_fenced_snapshot(&self.tenant, |tx| {
            let chain = super::tenant_chain::stored_in(tx, &self.tenant)?;
            let mut out = Vec::new();
            for mut a in
                trust::tenant_listed_anchors(tx, &chain_trust, &chain, AnchorList::Unshipped)?
            {
                if let Some(id) = sink {
                    super::deliveries::mark_shipped_in(tx, &inner.trust, &chain, id, &mut a)?;
                }
                if a.shipped_at.is_none() {
                    out.push(a);
                }
            }
            Ok(out)
        })
    }

    /// As the prune login when one is set: only the prune role may mark an anchor shipped.
    fn mark_anchor_shipped(&self, through_seq: u64, at: OffsetDateTime) -> Result<(), AuditError> {
        let inner = &self.audit.inner;
        let through = super::big(through_seq, "seq")?;
        let at = fmt_utc(at);
        let store = inner.prune.as_ref().unwrap_or(&inner.store);
        store.tenant_write(&self.tenant, |tx| {
            trust::tenant_mark_anchor_shipped(tx, &self.chain, through, &at)
        })
    }

    fn prune_plan(&self, bound: PlanBound, limits: &PruneLimits) -> Result<PrunePlan, AuditError> {
        self.plan(bound, limits)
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
        // `record` is called at most once, as for the default chain.
        let made: std::cell::RefCell<Option<DecisionRecord>> = std::cell::RefCell::new(None);
        let once = |arguments: &Value| -> DecisionRecord {
            let mut made = made.borrow_mut();
            if let Some(r) = made.as_ref() {
                return r.clone();
            }
            let r = record(arguments);
            *made = Some(r.clone());
            r
        };
        let mut tries = 0;
        loop {
            tries += 1;
            match self.prune(through, archive_sha256.clone(), expect, limits, &once) {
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
        let (head, top, checkpoints, anchors, chain) =
            self.audit.tenant_verify_snapshot(&self.tenant)?;
        let newest_prune = anchors.last().map_or(0, |a| a.anchor.prune_seq);
        let upper = through.max(newest_prune).min(head);
        let checkpoints: Vec<Checkpoint> =
            checkpoints.into_iter().filter(|c| c.seq <= upper).collect();
        self.audit.tenant_verify_from(
            &chain,
            &self.tenant,
            (upper, top.min(upper)),
            &checkpoints,
            &anchors,
            keys,
        )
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
        let head = self.audit.chain_head(&self.tenant)?.map_or(0, |h| h.seq);
        if from == 0 || through < from || through > head {
            return Err(AuditError::Export(format!(
                "cannot export seq {from}..={through} of a chain whose head is {head}"
            )));
        }
        // An imported section whose signatures this handle cannot check fails an export that
        // reaches into it: the checkpoint read below keeps to the keys it trusts, and would
        // leave them out. A range wholly in the tenant's own section holds nothing of it.
        let inner = &self.audit.inner;
        let chain_trust = inner.trust_of(&self.tenant);
        let stored = inner.store.tenant_fenced_snapshot(&self.tenant, |tx| {
            let stored = super::tenant_chain::stored_in(tx, &self.tenant)?;
            if from >= stored.meta().v2_from_seq() {
                return Ok(stored);
            }
            trust::refuse_imported_unverified(tx, &chain_trust, &stored, "an export")?;
            Ok(stored)
        })?;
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
            let page = self.audit.chain_range(&self.tenant, next, want)?;
            if self.pruned_through()? != floor {
                return Err(AuditError::Export(
                    "the chain was pruned while the export was written".to_string(),
                ));
            }
            // A page starts at `next` and skips no seq: an export never covers a hole.
            super::log::contiguous(&page, next, floor.unwrap_or(0))?;
            let Some(last) = page.last().map(|e| e.seq) else {
                return Err(trust::missing(next, floor.unwrap_or(0)));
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
        for c in self
            .audit
            .chain_checkpoints_between(&self.tenant, from, through)?
        {
            text.push_str(&crate::checkpoint_line(&c));
        }
        out.write_all(text.as_bytes()).map_err(io)?;
        Ok(written)
    }

    fn prune_step(&self, batch_rows: usize) -> Result<PruneStep, AuditError> {
        let inner = &self.audit.inner;
        let store = inner.prune.as_ref().unwrap_or(&inner.store);
        let chain = &self.chain;
        if !store
            .tenant_fenced_snapshot(&self.tenant, |tx| trust::tenant_any_deleting(tx, chain))?
        {
            return Ok(PruneStep::default());
        }
        let n = limit(batch_rows.max(1));
        let t = self.tenant.as_str();
        let chain_trust = inner.trust_of(&self.tenant);
        store.tenant_write(&self.tenant, |tx| {
            // Row-locked, and checked: nothing is deleted under an anchor that does not check
            // out as one of this chain.
            let Some(a) = trust::tenant_lock_deleting_anchor(tx, &chain_trust, chain)? else {
                return Ok(PruneStep::default());
            };
            let b = super::big(a.anchor.through_seq, "seq")?;
            let deleted = tx.execute(
                "DELETE FROM tenant_audit WHERE tenant = $1 AND seq IN \
                 (SELECT seq FROM tenant_audit WHERE tenant = $1 AND seq <= $2 \
                  ORDER BY seq LIMIT $3)",
                &[&t, &b, &n],
            )?;
            let done = i64::try_from(deleted).unwrap_or(i64::MAX) < n;
            if done {
                trust::tenant_finish_prune(tx, chain, b)?;
            }
            Ok(PruneStep {
                through_seq: Some(a.anchor.through_seq),
                deleted,
                done,
            })
        })
    }
}

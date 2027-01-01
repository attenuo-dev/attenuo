//! Lease registry: the revocation half of accountability.
//!
//! Every delegation hop holds a [`LeaseId`]. Leases form a tree through their `parent` link, so
//! revoking one revokes everything delegated from it. A lease the store does not know is
//! reported as `unknown` and counts as inactive: a store that lost rows fails closed.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};

use attenuo_core::fingerprint::Fingerprint;
use attenuo_core::limits::MAX_LIMIT;
use attenuo_core::{Charge, DelegationChain, LeaseId, LimitKind, TenantId, WindowCharge};
use time::OffsetDateTime;

use crate::approval::{
    rules, Approval, ApprovalFacts, ApprovalState, ApprovalTake, Approver, Holder, LeaseCnf,
};
use crate::budget::{
    plan, summarize, ChargeOutcome, CounterKey, CounterSummary, HopLimit, ValueKey,
    DISTINCT_VALUE_KIND, USAGE_KINDS,
};
use crate::error::AuditError;
use crate::spans::{
    distinct_hashes, evictions, message_room, SpanHit, SpanKey, MAX_SEQS_PER_PROBE,
    MAX_SPANS_PER_RUN,
};
use crate::sqlite::SpanCountMismatch;
use crate::window::{plan_windows, window_prunable, UserKey, WindowKey, WindowPrune};

/// The store traits live in [`crate::store`]; re-exported so `attenuo_audit::lease::LeaseStore`
/// keeps resolving.
pub use crate::store::LeaseStore;
use crate::store::{
    ApprovalStore, ApprovalStoreIn, LeaseRegistry, LeaseRegistryIn, LeaseTreeIn, RunLimits,
    RunLimitsIn, RunState, RunStateIn, StoreRetention,
};

/// Outcome of checking a set of leases together (typically every lease in a chain).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LeaseStatus {
    /// `true` only when every lease is known, unrevoked and unexpired.
    pub active: bool,
    /// The leases that have been revoked.
    pub revoked: Vec<LeaseId>,
    /// The leases past their expiry.
    pub expired: Vec<LeaseId>,
    /// The leases the store has no row for, which count as inactive.
    pub unknown: Vec<LeaseId>,
    /// What [`LeaseRegistry::bind`] recorded for each lease asked about, in the order they were
    /// asked in: the digest of the chain the lease was issued for, or `None` for a lease with
    /// none and for an unknown one. Read with the state above, from one snapshot of the store.
    /// Compared with a chain by [`first_hop_not_issued`](Self::first_hop_not_issued); `active`
    /// says nothing about it.
    pub bindings: Vec<Option<String>>,
}

impl LeaseStatus {
    /// The first hop of `chain` whose lease was not issued for the chain up to that hop, or
    /// `None` when `chain` is the chain its leases were issued for. `self` is what
    /// [`LeaseRegistry::check_all`] answered for `chain.leases()`.
    ///
    /// A hop holds when the binding of its lease equals the digest of the chain up to it
    /// ([`DelegationChain::prefix_digests`]). A lease with no binding does not hold, and
    /// neither does a hop this status has no answer for (a status of other leases, or of a
    /// store that fills in no bindings): the check fails closed.
    ///
    /// Every lease a token was handed out for has a binding, since the first release (0.1.0):
    /// the server records it before it answers with the token, a renewal leaves it as it is, a
    /// store or tenant import copies it, and it is deleted only with its lease.
    pub fn first_hop_not_issued(&self, chain: &DelegationChain) -> Option<usize> {
        chain
            .prefix_digests()
            .iter()
            .enumerate()
            .find(|(i, issued)| self.bindings.get(*i).and_then(Option::as_ref) != Some(issued))
            .map(|(i, _)| i)
    }
}

/// Which leases a selector revocation names (`POST /admin/leases/revoke`).
///
/// A selector matches leases that are not revoked. An expired lease matches too: while its
/// token is valid, `POST /token/renew` can bring it back, so an incident revocation must not
/// leave it out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeaseSelector {
    /// Every lease issued for this originating user (`sub`), as recorded by
    /// [`LeaseRegistry::record_subject`]. The subject is matched under every issuer.
    Subject(String),
    /// Every lease of one delegation chain: the chain id is the lease of the chain's first
    /// hop (`attenuo_core::chain_id_of`), so this is that lease and everything delegated
    /// from it. A lease that has a parent is not a chain id and matches nothing. Found
    /// through the parent links, so leases registered before subjects were recorded match.
    Chain(LeaseId),
    /// Every lease of the chains an MCP session was opened by, as recorded by
    /// [`RunState::record_session`]: the value is the session digest (SHA-256 of the
    /// `Mcp-Session-Id`, lowercase hex), and each bound chain is matched as
    /// [`LeaseSelector::Chain`] matches it. A session opened through more than one upstream
    /// can name more than one chain; an unknown session matches nothing.
    Session(String),
}

/// One recorded session binding ([`RunState::record_session`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionBinding {
    /// The upstream server the session was opened with.
    pub server: String,
    /// The chain id (the lease of the chain's first hop) of the caller that opened it.
    pub chain_id: LeaseId,
    /// When the proxy bound it.
    pub bound_at: OffsetDateTime,
}

/// What one [`StoreRetention::prune_sessions`] pass did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SessionPrune {
    /// Bindings the pass looked at (at most its `max_rows`).
    pub examined: u64,
    /// Bindings it deleted.
    pub pruned: u64,
    /// The pass reached the last binding; the next one starts from the first.
    pub wrapped: bool,
}

/// Whether a session binding may be deleted, given the row of its chain's root lease: the
/// root is revoked (a revoked lease is never renewed, so the chain can never be used again),
/// has been expired for longer than `retention` (an expired lease can be renewed while its
/// token is valid, so the grace period must cover the longest token lifetime the issuer
/// grants), or is unknown (a store that lost the row; an unknown lease is inactive). A
/// binding whose root is live, or expired within the grace period, is kept, so revoking by
/// session keeps working for every session that is or may again be in use.
pub fn session_prunable(
    root: Option<&LeaseRow>,
    now: OffsetDateTime,
    retention: time::Duration,
) -> bool {
    match root {
        None => true,
        Some(row) => row.revoked_at.is_some() || row.expires_at.saturating_add(retention) < now,
    }
}

/// What one [`StoreRetention::prune_leases`] pass did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LeasePrune {
    /// Leases the pass's window looked at, tops or not.
    pub examined: u64,
    /// Leases it read outside its window, walking a run from its top to decide whether the
    /// run may go.
    pub walked: u64,
    /// Leases it deleted, descendants outside the window included. A run too wide for one
    /// pass is deleted over several, children first and its top last.
    ///
    /// `examined + walked + pruned` is at most the pass's `max_rows` (at least 1).
    pub pruned: u64,
    /// The pass reached the last lease; the next one starts from the first.
    pub wrapped: bool,
}

/// When a lease stopped being usable: when it was revoked, or when it expired if it never was.
/// An expired lease that is revoked later was renewable until the revocation, so the
/// revocation is its end.
pub fn lease_end(row: &LeaseRow) -> OffsetDateTime {
    row.revoked_at.unwrap_or(row.expires_at)
}

/// Whether a whole lease tree (a chain's root and everything delegated from it) may be
/// deleted, given the rows of all its leases: every lease ended (see [`lease_end`]) longer
/// than `retention` ago. So every lease is revoked or expired, and none can come back: a
/// revoked lease is never renewed, and an expired one can be renewed only while its token is
/// valid, which the grace period must outlast (retention above the longest token lifetime the
/// issuer grants). One lease still live, or ended within the grace period, keeps the whole
/// tree, so a child is never left without its parent row. Revoked leases wait out the grace
/// period too: deleting them would change nothing a caller can do, but it keeps them in the
/// console tree and in `lease_revoked` refusals (not `lease_unknown`) for that long. An empty
/// tree is not prunable.
pub fn tree_prunable<'a>(
    rows: impl IntoIterator<Item = &'a LeaseRow>,
    now: OffsetDateTime,
    retention: time::Duration,
) -> bool {
    let mut any = false;
    for row in rows {
        any = true;
        if lease_end(row).saturating_add(retention) >= now {
            return false;
        }
    }
    any
}

/// What a store gives [`prune_pass`]: its leases in a fixed order (SQLite `rowid`, the memory
/// store's id order), the children of one lease, one row, and the delete of one lease with
/// everything keyed by it. Every call runs inside the pass's transaction.
pub(crate) trait PruneOps {
    /// Where the window stands: the position of the last lease a pass looked at.
    type Pos: Clone;
    /// Up to `limit` leases after `after` (from the first for `None`): position, id, whether
    /// it is a top (no parent, or a parent row the store does not have), and row.
    #[allow(clippy::type_complexity)]
    fn window(
        &mut self,
        after: Option<&Self::Pos>,
        limit: usize,
    ) -> Result<Vec<(Self::Pos, LeaseId, bool, LeaseRow)>, AuditError>;
    /// Up to `limit` children of `parent`, in a fixed order, after the child `after` (from
    /// the first for `None`, or when `after` is no longer there), each with whether it has
    /// children of its own (so a leaf costs no query of its own).
    #[allow(clippy::type_complexity)]
    fn children(
        &mut self,
        parent: &LeaseId,
        after: Option<&LeaseId>,
        limit: usize,
    ) -> Result<Vec<(LeaseId, LeaseRow, bool)>, AuditError>;
    /// One lease's row.
    fn row(&mut self, lease: &LeaseId) -> Result<Option<LeaseRow>, AuditError>;
    /// Delete `lease` with its subject, chain binding, session bindings, hop limits, run
    /// labels and span index. Whether the lease row was there.
    fn delete(&mut self, lease: &LeaseId) -> Result<bool, AuditError>;
}

/// The lease-retention state a store keeps between [`StoreRetention::prune_leases`] passes: the
/// window's position and the run being pruned, if one is.
#[derive(Debug)]
pub(crate) struct LeasePruneState<P> {
    /// The last lease the window looked at; `None` to start from the first.
    pub(crate) cursor: Option<P>,
    /// A run that did not fit in one pass, being walked or deleted.
    pub(crate) sweep: Option<RunSweep>,
}

impl<P> Default for LeasePruneState<P> {
    fn default() -> Self {
        Self {
            cursor: None,
            sweep: None,
        }
    }
}

impl<P> LeasePruneState<P> {
    /// Before `lease` is renewed or registered again. While its run is being deleted this is
    /// refused as [`AuditError::UnknownLease`]: the run was found prunable, it reads as pruned
    /// to anything that would revive it, and no part of it can become live again. While its
    /// run is being walked, the walk is abandoned and the run is decided again from its top
    /// on a later sweep, as a renewal inside one pass's transaction would have kept it.
    pub(crate) fn before_revival(&mut self, lease: &LeaseId) -> Result<(), AuditError> {
        match self.sweep.as_mut() {
            Some(s) => s.before_revival(lease),
            None => Ok(()),
        }
    }

    /// After `lease` was revoked, or a lease was registered with `lease` as its parent. A
    /// walk that has seen it is abandoned: a late revocation restarts the grace period, and a
    /// new child would be missed. Nothing changes while the run is being deleted: a revoked
    /// lease cannot come back, and a child registered under a lease being deleted becomes the
    /// top of its own run once its parent is gone, like a child registered after its parent
    /// was pruned.
    pub(crate) fn after_write(&mut self, lease: &LeaseId) {
        if let Some(s) = self.sweep.as_mut() {
            s.after_write(lease);
        }
    }

    /// Forget the run being pruned (after a failed pass, whose transaction rolled back). What
    /// earlier passes deleted is gone children first, so what is left is a whole run again,
    /// decided from its top on a later sweep.
    pub(crate) fn abandon_sweep(&mut self) {
        self.sweep = None;
    }
}

/// A run being pruned across passes. First it is walked from its top, breadth-first, checking
/// that every lease ended longer than the retention ago. Once the whole run has been seen and
/// no write touched it meanwhile, it is deleted children before parents, the top last. Both
/// take a bounded number of rows per pass. The Postgres store keeps it in its database between
/// passes (`lease_prune_state`), so it can be written and read back.
#[derive(Debug)]
#[cfg_attr(feature = "postgres", derive(serde::Serialize, serde::Deserialize))]
pub(crate) struct RunSweep {
    /// The parent the top names, if any (a store that lost rows): registering it again would
    /// make the top part of another run.
    top_parent: Option<LeaseId>,
    /// Every lease of the run found so far, breadth-first, the top first, with whether it has
    /// children to read. While deleting, what is left to delete, taken from the end.
    order: Vec<(LeaseId, bool)>,
    /// The leases in `order`.
    #[cfg_attr(feature = "postgres", serde(skip))]
    members: HashSet<LeaseId>,
    phase: SweepPhase,
}

#[derive(Debug)]
#[cfg_attr(feature = "postgres", derive(serde::Serialize, serde::Deserialize))]
enum SweepPhase {
    /// `order[next]` is the lease whose children are being read, `after` the last child read.
    /// `tainted`: a write touched a lease already seen, so the walk is abandoned.
    Walk {
        next: usize,
        after: Option<LeaseId>,
        tainted: bool,
    },
    Delete,
}

/// How far [`RunSweep::advance`] got.
enum SweepStep {
    /// The budget ran out first.
    Pending,
    /// The run is deleted.
    Done,
    /// The run is kept: a lease in it is live or ended within the retention, or a write
    /// touched it during the walk. Nothing of it was deleted.
    Kept,
}

impl RunSweep {
    fn new(top: LeaseId, top_parent: Option<LeaseId>) -> Self {
        Self {
            top_parent,
            members: HashSet::from([top.clone()]),
            order: vec![(top, true)],
            phase: SweepPhase::Walk {
                next: 0,
                after: None,
                tainted: false,
            },
        }
    }

    /// The run's top: the lease it is decided at, deleted last.
    #[cfg(feature = "postgres")]
    pub(crate) fn top(&self) -> Option<&LeaseId> {
        self.order.first().map(|(id, _)| id)
    }

    /// The parent the top names, if any.
    #[cfg(feature = "postgres")]
    pub(crate) fn top_parent(&self) -> Option<&LeaseId> {
        self.top_parent.as_ref()
    }

    /// Whether the run is being deleted (no longer walked).
    #[cfg(feature = "postgres")]
    pub(crate) fn deleting(&self) -> bool {
        matches!(self.phase, SweepPhase::Delete)
    }

    /// Fill `members` again from `order`, after the sweep was read back from a database.
    #[cfg(feature = "postgres")]
    pub(crate) fn restore_members(&mut self) {
        self.members = self.order.iter().map(|(id, _)| id.clone()).collect();
    }

    fn before_revival(&mut self, lease: &LeaseId) -> Result<(), AuditError> {
        match &mut self.phase {
            SweepPhase::Walk { tainted, .. } => {
                if self.members.contains(lease) || self.top_parent.as_ref() == Some(lease) {
                    *tainted = true;
                }
                Ok(())
            }
            SweepPhase::Delete if self.members.contains(lease) => {
                Err(AuditError::UnknownLease(lease.0.clone()))
            }
            SweepPhase::Delete => Ok(()),
        }
    }

    fn after_write(&mut self, lease: &LeaseId) {
        if let SweepPhase::Walk { tainted, .. } = &mut self.phase {
            if self.members.contains(lease) {
                *tainted = true;
            }
        }
    }

    /// Spend at most `budget` lease rows on the run: each child read while walking and each
    /// lease deleted costs one, and so does reading the children of a lease that turned out
    /// to have none left. Counts them in `out`.
    fn advance(
        &mut self,
        ops: &mut impl PruneOps,
        now: OffsetDateTime,
        retention: time::Duration,
        budget: &mut usize,
        out: &mut LeasePrune,
    ) -> Result<SweepStep, AuditError> {
        while let SweepPhase::Walk {
            next,
            after,
            tainted,
        } = &mut self.phase
        {
            if *tainted {
                return Ok(SweepStep::Kept);
            }
            let Some((parent, has_kids)) = self.order.get(*next).cloned() else {
                self.phase = SweepPhase::Delete;
                break;
            };
            if !has_kids {
                *next += 1;
                continue;
            }
            if *budget == 0 {
                return Ok(SweepStep::Pending);
            }
            let limit = *budget;
            let kids = ops.children(&parent, after.as_ref(), limit)?;
            *budget -= kids.len().max(1);
            out.walked += kids.len() as u64;
            let more = kids.len() == limit;
            for (id, row, has_kids) in kids {
                if !tree_prunable([&row], now, retention) {
                    return Ok(SweepStep::Kept);
                }
                if self.members.insert(id.clone()) {
                    self.order.push((id.clone(), has_kids));
                }
                *after = Some(id);
            }
            if !more {
                *next += 1;
                *after = None;
            }
        }
        // Children before parents: breadth-first, every lease comes after its parent, so
        // taking from the end never leaves a lease whose parent row is gone, and the top goes
        // last.
        while let Some((id, _)) = self.order.last().cloned() {
            if *budget == 0 {
                return Ok(SweepStep::Pending);
            }
            *budget -= 1;
            // Defence in depth: revivals through this store are refused above, so a lease
            // that can be used again here was changed by another writer of the same file.
            // What is left is still whole (every parent is there), and is decided again.
            if let Some(row) = ops.row(&id)? {
                if row.revoked_at.is_none() && row.expires_at.saturating_add(retention) >= now {
                    return Ok(SweepStep::Kept);
                }
            }
            if ops.delete(&id)? {
                out.pruned += 1;
            }
            self.order.pop();
            self.members.remove(&id);
        }
        Ok(SweepStep::Done)
    }
}

/// One [`StoreRetention::prune_leases`] pass over `ops`: both stores' logic. The pass spends at
/// most `max_rows` lease rows (at least one): each lease the window looks at, each lease read
/// while walking a run from its top, and each lease deleted costs one. A run that does not fit
/// in what is left is carried over in `state.sweep` and continued first by the next pass; the
/// window waits at its top until it is done.
pub(crate) fn prune_pass<O: PruneOps>(
    ops: &mut O,
    state: &mut LeasePruneState<O::Pos>,
    now: OffsetDateTime,
    retention: time::Duration,
    max_rows: usize,
) -> Result<LeasePrune, AuditError> {
    let mut budget = max_rows.max(1);
    let mut out = LeasePrune::default();
    if let Some(sweep) = state.sweep.as_mut() {
        match sweep.advance(ops, now, retention, &mut budget, &mut out)? {
            SweepStep::Pending => return Ok(out),
            SweepStep::Done | SweepStep::Kept => state.sweep = None,
        }
    }
    if budget == 0 {
        return Ok(out);
    }
    let limit = budget;
    let window = ops.window(state.cursor.as_ref(), limit)?;
    let reached_end = window.len() < limit;
    for (pos, id, is_top, row) in window {
        if budget == 0 {
            return Ok(out);
        }
        budget -= 1;
        out.examined += 1;
        state.cursor = Some(pos);
        // A live top keeps its run without a walk: the common case costs its one row.
        if !is_top || !tree_prunable([&row], now, retention) {
            continue;
        }
        let mut sweep = RunSweep::new(id, row.parent);
        if let SweepStep::Pending = sweep.advance(ops, now, retention, &mut budget, &mut out)? {
            state.sweep = Some(sweep);
            return Ok(out);
        }
    }
    if reached_end {
        out.wrapped = true;
        state.cursor = None;
    }
    Ok(out)
}

/// What one [`StoreRetention::prune_run_state`] pass did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RunStatePrune {
    /// Rows the pass looked at across the charge log, the counters and the approvals (at most
    /// its `max_rows`). The memory store counts one per charged decision in the log.
    pub examined: u64,
    /// Run-limit and run-usage counters deleted.
    pub pruned_counters: u64,
    /// Charge-log entries deleted, one per charged decision (however many counters it
    /// charged).
    pub pruned_charges: u64,
    /// Approvals deleted.
    pub pruned_approvals: u64,
    /// The pass reached the last approval; the next one starts from the charge log again.
    pub wrapped: bool,
}

/// Whether per-run state (a decision's charge log entry, an approval) may be deleted:
/// `lease_known` is whether any lease it is kept under (the leases a decision charged; an
/// approval's lease and its run's chain id) is still in the registry, and `last` the newest
/// time it records (a charge and its refund; an approval's creation, decision and expiry).
/// State of a lease the registry still holds is always kept: the lease registry keeps a run
/// until it has been over for `[leases] retention_seconds`, and this retention starts only
/// after that. A lease the registry does not know (pruned, or a store that lost rows) leaves
/// its state for `retention` past `last`, so the charge log stays available to an operator
/// refund and to incident review for that long. Counters have no time of their own: a counter
/// goes once its lease is unknown and no charge under that lease is left in the log.
pub fn run_state_prunable(
    lease_known: bool,
    last: OffsetDateTime,
    now: OffsetDateTime,
    retention: time::Duration,
) -> bool {
    !lease_known && last.saturating_add(retention) < now
}

/// The newest time an approval records: its creation, its decision and its expiry. An
/// approval is never pruned before it has expired.
pub fn approval_last_touched(approval: &Approval) -> OffsetDateTime {
    let mut last = approval.created_at.max(approval.expires_at);
    if let Some(d) = approval.decided_at {
        last = last.max(d);
    }
    last
}

/// The result of [`LeaseRegistry::revoke_selected`] or [`LeaseRegistry::preview_selected`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SelectorRevocation {
    /// The unrevoked leases the selector named, ordered by id.
    pub matched: Vec<LeaseId>,
    /// Every lease the revocation changed (or would change) from unrevoked to revoked: the
    /// matches first, ordered by id, then the descendants revoked by the cascade that were not
    /// matches themselves, ordered by id.
    pub revoked: Vec<LeaseId>,
}

impl SelectorRevocation {
    /// Build from the matches and the cascade's ids (in any order, duplicates allowed).
    pub(crate) fn from_parts(
        mut matched: Vec<LeaseId>,
        cascade: impl IntoIterator<Item = LeaseId>,
    ) -> Self {
        matched.sort();
        matched.dedup();
        let first: BTreeSet<&LeaseId> = matched.iter().collect();
        let rest: BTreeSet<LeaseId> = cascade.into_iter().filter(|l| !first.contains(l)).collect();
        let revoked = matched.iter().cloned().chain(rest).collect();
        Self { matched, revoked }
    }

    /// This revocation and `next`, a later one of the same selector, as one.
    #[must_use]
    pub fn joined(mut self, next: Self) -> Self {
        if next.revoked.is_empty() {
            return self;
        }
        self.matched.extend(next.matched);
        self.revoked.extend(next.revoked);
        Self::from_parts(self.matched, self.revoked)
    }
}

/// A lease as the issuer registers it, with everything recorded with it: what
/// [`LeaseRegistry::register_issued`] writes, all of it or none of it. Plain data, so that any
/// backend can take it. Built with [`new`](Self::new) and the `with_` methods, so that a field
/// added later is not a breaking change; the fields can be read and changed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct IssuedLease {
    /// The new lease.
    pub lease: LeaseId,
    /// The lease it was delegated from; `None` for a run's root.
    pub parent: Option<LeaseId>,
    /// When it stops being active (the server's initial lease expiry).
    pub expires_at: OffsetDateTime,
    /// The digest of the chain the lease was issued for, as
    /// [`bind`](LeaseRegistry::bind) records it.
    pub binding: String,
    /// The RFC 8707 resources of its token (ADR-0032), as
    /// [`record_resources`](LeaseRegistry::record_resources) records them: empty records
    /// nothing.
    pub resources: Vec<String>,
    /// The proof-of-possession binding of its token (ADR-0033), `None` for a bearer token, as
    /// [`record_cnf`](LeaseRegistry::record_cnf) records it.
    pub cnf: Option<attenuo_token::Confirmation>,
    /// The originating user's IdP issuer, as
    /// [`record_originating_user`](LeaseRegistry::record_originating_user) records it.
    pub issuer: String,
    /// The originating user's subject, which [`LeaseSelector::Subject`] matches.
    pub subject: String,
    /// When the lease is issued: the `now` its tenant's live leases are counted at, against
    /// the tenant's quota ([`crate::TenantQuotas`]). `None`: the store's clock. Not stored.
    pub issued_at: Option<OffsetDateTime>,
}

impl IssuedLease {
    /// A lease of a bearer token bound to no resource: `lease` under `parent` (`None` for a
    /// root), active until `expires_at`, bound to the chain digest `binding`, for the
    /// originating user `subject` of the IdP `issuer`.
    pub fn new(
        lease: LeaseId,
        parent: Option<LeaseId>,
        expires_at: OffsetDateTime,
        binding: impl Into<String>,
        issuer: impl Into<String>,
        subject: impl Into<String>,
    ) -> Self {
        Self {
            lease,
            parent,
            expires_at,
            binding: binding.into(),
            resources: Vec::new(),
            cnf: None,
            issuer: issuer.into(),
            subject: subject.into(),
            issued_at: None,
        }
    }

    /// When the lease is issued ([`issued_at`](Self::issued_at)).
    pub fn with_issued_at(mut self, now: OffsetDateTime) -> Self {
        self.issued_at = Some(now);
        self
    }

    /// The `now` of the quota count: [`issued_at`](Self::issued_at), else the clock.
    pub(crate) fn counted_at(&self) -> OffsetDateTime {
        self.issued_at.unwrap_or_else(OffsetDateTime::now_utc)
    }

    /// The token's RFC 8707 resources.
    pub fn with_resources(mut self, resources: Vec<String>) -> Self {
        self.resources = resources;
        self
    }

    /// The token's proof-of-possession binding.
    pub fn with_cnf(mut self, cnf: Option<attenuo_token::Confirmation>) -> Self {
        self.cnf = cnf;
        self
    }
}

/// Tests: what a store holds of one lease, read inside [`LeaseRegistry::register_issued`]
/// just before it commits (on SQLite, through its transaction) or lets go of its locks (in
/// memory). [`of`](Self::of) is what a complete issue must have written by then.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedRecords {
    /// The lease row's parent and expiry.
    pub row: Option<(Option<LeaseId>, OffsetDateTime)>,
    pub binding: Option<String>,
    pub resources: Vec<String>,
    pub cnf: LeaseCnf,
    /// The recorded issuer (if any) and subject.
    pub user: Option<(Option<String>, String)>,
}

#[cfg(any(test, feature = "testing"))]
impl IssuedRecords {
    /// Everything `issued` writes.
    pub fn of(issued: &IssuedLease) -> Self {
        Self {
            row: Some((issued.parent.clone(), issued.expires_at)),
            binding: Some(issued.binding.clone()),
            resources: issued.resources.clone(),
            cnf: LeaseCnf::Recorded(issued.cnf.clone()),
            user: Some((Some(issued.issuer.clone()), issued.subject.clone())),
        }
    }
}

/// Tests: a hook run once by the next [`LeaseRegistry::register_issued`] at one point of the
/// write, with the store's locks held (on SQLite, inside the write transaction). An `Err`
/// fails the call at that point, as a store fault would, and nothing of it stays.
#[cfg(any(test, feature = "testing"))]
pub(crate) struct Hook<A>(Mutex<Option<HookFn<A>>>);

/// What a [`Hook`] runs.
#[cfg(any(test, feature = "testing"))]
type HookFn<A> = Box<dyn FnOnce(&A) -> Result<(), AuditError> + Send>;

/// A hook given nothing.
#[cfg(any(test, feature = "testing"))]
pub(crate) type IssueHook = Hook<()>;

#[cfg(any(test, feature = "testing"))]
impl<A> Default for Hook<A> {
    fn default() -> Self {
        Self(Mutex::new(None))
    }
}

#[cfg(any(test, feature = "testing"))]
impl<A> std::fmt::Debug for Hook<A> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Hook")
    }
}

#[cfg(any(test, feature = "testing"))]
impl<A> Hook<A> {
    pub(crate) fn set(&self, f: impl FnOnce(&A) -> Result<(), AuditError> + Send + 'static) {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(f));
    }

    pub(crate) fn is_set(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }

    pub(crate) fn run(&self, arg: &A) -> Result<(), AuditError> {
        let hook = self.0.lock()?.take();
        match hook {
            Some(f) => f(arg),
            None => Ok(()),
        }
    }
}

/// One logged charge: the counter and what was added to it.
#[derive(Debug, Clone)]
struct LoggedCharge {
    counter: CounterKey,
    amount: u64,
}

/// What a decision charged, when, and whether it was refunded.
#[derive(Debug, Clone)]
struct ChargeLog {
    charges: Vec<LoggedCharge>,
    /// When the decision was charged.
    at: OffsetDateTime,
    /// When it was refunded, if it was.
    refunded_at: Option<OffsetDateTime>,
}

/// One output label on a delegation run: an untrusted result the run read (ADR-0009).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunLabel {
    /// `<server>/<tool>` of the call whose result carried the label.
    pub source: String,
    /// Id of the decision record that allowed that call.
    pub decision_id: String,
    /// Audit `seq` of the `tool_result` record of the result: the label's provenance.
    pub seq: u64,
    /// When the result was recorded.
    pub at: OffsetDateTime,
    /// The span index may not hold all that the run's results held: a result of this source was
    /// cut when it was indexed, or the store had no room for one of the run
    /// ([`RunState::add_spans`]). Once set it stays set. A run's index is complete only when no
    /// label of the run has it.
    pub left_out: bool,
}

/// What a store holds per lease. Shared by the memory and SQLite implementations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseRow {
    /// The lease this one was delegated from; `None` for a run's root.
    pub parent: Option<LeaseId>,
    /// When the lease stops being active.
    pub expires_at: OffsetDateTime,
    /// When it was revoked, directly or as a descendant of a revoked lease.
    pub revoked_at: Option<OffsetDateTime>,
    /// The reason given with the revocation. `None` when none could be stored, and
    /// [`REASON_KEY_UNAVAILABLE`](crate::value_seal::REASON_KEY_UNAVAILABLE) while the key it is
    /// sealed under cannot be used. For people: nothing may decide on it.
    pub revoke_reason: Option<String>,
}

impl LeaseRow {
    /// Unrevoked and not yet expired at `now`.
    pub fn is_active(&self, now: OffsetDateTime) -> bool {
        self.revoked_at.is_none() && self.expires_at > now
    }
}

/// One lease in a [`LeaseSubtree`]: its id and its registry row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseNode {
    /// The lease.
    pub id: LeaseId,
    /// Its row as the store holds it (parent, expiry, revocation).
    pub row: LeaseRow,
}

/// Read-only picture of what revoking a lease would touch: the lease, everything delegated
/// from it, and the leases it was delegated from. Built by `subtree` on the lease stores; the
/// admin console shows it before an operator confirms a revocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseSubtree {
    /// The lease asked about first, then its descendants breadth-first (each level ordered
    /// by id). Breadth-first so that a truncated answer keeps the leases closest to it.
    pub nodes: Vec<LeaseNode>,
    /// The lease's ancestors, nearest first: its parent, then the parent's parent, up to the
    /// root of the chain. The walk stops at a lease with no parent, at a parent the store
    /// does not know, or at a lease it has already seen (a cycle no real tree has).
    pub ancestors: Vec<LeaseNode>,
    /// Unrevoked leases in the whole subtree, counted without the `max_nodes` cap: exactly
    /// the number a revocation of this lease would report if run now.
    pub would_revoke: u64,
    /// `nodes` stops short of the whole subtree because it reached `max_nodes`.
    pub truncated: bool,
    /// A key that a reason of a revoked lease here is sealed under cannot be used now, so
    /// reasons were left unopened ([`LeaseRow::revoke_reason`]). A caller that shows other
    /// sealed values with the tree need not ask for their keys.
    pub keys_unavailable: bool,
}

impl LeaseSubtree {
    /// The topmost lease reached by walking `parent`. For a well-formed tree this is the
    /// chain's first hop, which is also the audit records' `chain_id`.
    pub fn root(&self) -> &LeaseId {
        match self.ancestors.last() {
            Some(top) => &top.id,
            None => &self.nodes[0].id,
        }
    }
}

/// Order `rows` breadth-first from `start` along their parent links, children of one lease by
/// id. `rows` is a subtree found by a recursive query, whose own order is not something to
/// rely on; this gives both stores the same, stable order. Rows not reachable from `start`
/// are dropped and a lease is visited once, so a cycle cannot loop.
pub(crate) fn breadth_first(start: &LeaseId, rows: Vec<(LeaseId, LeaseRow)>) -> Vec<LeaseNode> {
    let mut children: BTreeMap<LeaseId, Vec<LeaseId>> = BTreeMap::new();
    for (id, row) in &rows {
        if let Some(parent) = &row.parent {
            children.entry(parent.clone()).or_default().push(id.clone());
        }
    }
    for kids in children.values_mut() {
        kids.sort();
    }
    let mut by_id: BTreeMap<LeaseId, LeaseRow> = rows.into_iter().collect();
    let mut out = Vec::with_capacity(by_id.len());
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::from([start.clone()]);
    while let Some(id) = queue.pop_front() {
        if !visited.insert(id.clone()) {
            continue;
        }
        let Some(row) = by_id.remove(&id) else {
            continue;
        };
        if let Some(kids) = children.get(&id) {
            queue.extend(kids.iter().cloned());
        }
        out.push(LeaseNode { id, row });
    }
    out
}

/// Walk `parent` links up from `row` (the row of `start`), nearest first. Stops at a lease
/// with no parent, an unknown parent, or a lease already seen, so a cycle terminates.
pub(crate) fn ancestors_of(
    start: &LeaseId,
    row: &LeaseRow,
    mut lookup: impl FnMut(&LeaseId) -> Result<Option<LeaseRow>, AuditError>,
) -> Result<Vec<LeaseNode>, AuditError> {
    let mut seen = BTreeSet::from([start.clone()]);
    let mut out = Vec::new();
    let mut next = row.parent.clone();
    while let Some(id) = next {
        if !seen.insert(id.clone()) {
            break;
        }
        let Some(row) = lookup(&id)? else {
            break;
        };
        next = row.parent.clone();
        out.push(LeaseNode { id, row });
    }
    Ok(out)
}

/// Walk `lease` and everything delegated from it, breadth-first over the parent links, and
/// return the unrevoked leases found. With `write`, mark them revoked with that reason and
/// time. `visited` is shared across calls so one revocation of several leases walks each
/// subtree once, and guards against a cycle a buggy caller might register; a real tree never
/// has one.
fn cascade(
    rows: &mut BTreeMap<LeaseId, LeaseRow>,
    lease: &LeaseId,
    write: Option<(&str, OffsetDateTime)>,
    visited: &mut BTreeSet<LeaseId>,
) -> Vec<LeaseId> {
    let mut changed = Vec::new();
    let mut queue = VecDeque::from([lease.clone()]);
    while let Some(id) = queue.pop_front() {
        if !visited.insert(id.clone()) {
            continue;
        }
        if let Some(row) = rows.get_mut(&id) {
            if row.revoked_at.is_none() {
                if let Some((reason, now)) = write {
                    row.revoked_at = Some(now);
                    row.revoke_reason = Some(reason.to_string());
                }
                changed.push(id.clone());
            }
        }
        queue.extend(
            rows.iter()
                .filter(|(_, r)| r.parent.as_ref() == Some(&id))
                .map(|(child, _)| child.clone()),
        );
    }
    changed
}

/// What [`LeaseSelector::Chain`] matches in the memory store: the unrevoked leases of the
/// subtree of `root`, or nothing when `root` is unknown or has a parent.
fn chain_matches(rows: &mut BTreeMap<LeaseId, LeaseRow>, root: &LeaseId) -> Vec<LeaseId> {
    match rows.get(root) {
        Some(r) if r.parent.is_none() => {
            let mut visited = BTreeSet::new();
            cascade(rows, root, None, &mut visited)
        }
        _ => Vec::new(),
    }
}

/// The register rule (both stores): the nearest revoked lease met walking up the parent links
/// from `parent`, or `None`. Each step is one lookup by id (`get`); the walk stops at a root,
/// at a lease the store does not know, and at a lease it has seen already (a cycle written
/// behind the store's back).
///
/// Only a revocation refuses. An unknown or expired ancestor does not: the server refuses
/// those before it mints ([`LeaseStatus`] of the subject token's whole chain, read at the
/// request's `now`), and the store must not be stricter than that check. What the check
/// cannot see is a revocation that lands after it and before the register; this closes that.
pub(crate) fn revoked_ancestor(
    parent: Option<&LeaseId>,
    mut get: impl FnMut(&LeaseId) -> Result<Option<LeaseRow>, AuditError>,
) -> Result<Option<LeaseId>, AuditError> {
    let mut seen = BTreeSet::new();
    let mut next = parent.cloned();
    while let Some(id) = next {
        if !seen.insert(id.clone()) {
            return Ok(None);
        }
        match get(&id)? {
            None => return Ok(None),
            Some(row) if row.revoked_at.is_some() => return Ok(Some(id)),
            Some(row) => next = row.parent,
        }
    }
    Ok(None)
}

/// Fold per-lease lookups (the row and the binding of a lease, both read in one snapshot) into
/// a [`LeaseStatus`].
pub(crate) fn classify(
    leases: &[&LeaseId],
    now: OffsetDateTime,
    mut lookup: impl FnMut(&LeaseId) -> Option<(LeaseRow, Option<String>)>,
) -> LeaseStatus {
    let mut status = LeaseStatus::default();
    for &lease in leases {
        let Some((row, binding)) = lookup(lease) else {
            status.unknown.push(lease.clone());
            status.bindings.push(None);
            continue;
        };
        status.bindings.push(binding);
        if row.revoked_at.is_some() {
            status.revoked.push(lease.clone());
        } else if row.expires_at <= now {
            status.expired.push(lease.clone());
        }
    }
    status.active =
        status.revoked.is_empty() && status.expired.is_empty() && status.unknown.is_empty();
    status
}

/// In-memory lease store: one part per tenant, made on first use. Every method of
/// the tenant-taking traits picks the tenant's own part and works on it alone, so nothing of one
/// tenant is visible to another; only the single-use credential markers, which are global on
/// purpose ([`crate::replay`]), are shared.
#[derive(Debug, Default)]
pub struct MemoryLeaseStore {
    /// Each tenant's part.
    tenants: Mutex<BTreeMap<TenantId, Arc<MemoryTenant>>>,
    /// The key `calls_per` values are hashed under, one for the whole store as on SQLite, so
    /// that two tenants' counters of one charge have one key (for [`MemoryLeaseStore::claim`]).
    value_key: Mutex<Option<ValueKey>>,
    /// Single-use credential markers ([`crate::replay`]).
    used_credentials: crate::replay::MemoryReplay,
    /// Console sign-ins, sessions, accounts and groups ([`crate::console`],
    /// [`crate::console_accounts`]), platform rows.
    console: crate::console::MemoryConsole,
    /// Each tenant's quotas ([`crate::quota`]), which every tenant's part reads.
    quotas: crate::TenantQuotas,
    /// The key rows of customer-held encryption keys ([`crate::key_rows`]), every tenant's.
    key_rows: crate::key_rows::MemoryKeyRows,
    /// The delegated token keys ([`crate::delegated_keys`]), every tenant's.
    delegated_keys: crate::delegated_keys::MemoryDelegatedKeys,
}

impl MemoryLeaseStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// The part of `tenant`, made empty on first use.
    fn part(&self, tenant: &TenantId) -> Result<Arc<MemoryTenant>, AuditError> {
        let mut parts = self.tenants.lock()?;
        self.part_in(&mut parts, tenant)
    }

    fn part_in(
        &self,
        parts: &mut BTreeMap<TenantId, Arc<MemoryTenant>>,
        tenant: &TenantId,
    ) -> Result<Arc<MemoryTenant>, AuditError> {
        if let Some(part) = parts.get(tenant) {
            return Ok(part.clone());
        }
        let key = {
            let mut slot = self.value_key.lock()?;
            match &mut *slot {
                Some(key) => key.clone(),
                slot => slot.insert(ValueKey::random()?).clone(),
            }
        };
        let part = Arc::new(MemoryTenant {
            quota: Some((tenant.clone(), self.quotas.clone())),
            ..MemoryTenant::default()
        });
        part.budgets.lock()?.key = Some(key);
        parts.insert(tenant.clone(), part.clone());
        Ok(part)
    }

    /// The part of `tenant` for a write under store-wide ids, as SQLite keys them: refused
    /// with [`AuditError::HeldByOtherTenant`] when another tenant's part holds one of `ids` in
    /// the same table. The parts stay locked (the guard) until the caller's write is done, so
    /// two tenants cannot take one id at once.
    fn claim<'a>(
        &'a self,
        tenant: &TenantId,
        held: impl Fn(&MemoryTenant) -> Result<Option<String>, AuditError>,
    ) -> Result<Claimed<'a>, AuditError> {
        let mut parts = self.tenants.lock()?;
        for (other, part) in parts.iter() {
            if other != tenant {
                if let Some(id) = held(part)? {
                    return Err(AuditError::HeldByOtherTenant(id));
                }
            }
        }
        let part = self.part_in(&mut parts, tenant)?;
        Ok((parts, part))
    }

    /// [`MemoryLeaseStore::claim`] for a lease id (the `leases` table's key).
    fn claim_lease(&self, tenant: &TenantId, lease: &LeaseId) -> Result<Claimed<'_>, AuditError> {
        self.claim(tenant, |p| {
            Ok(p.rows.lock()?.contains_key(lease).then(|| lease.0.clone()))
        })
    }

    /// [`MemoryLeaseStore::claim`] for the counters of `charges` (the `budget_counters` key).
    fn claim_counters(
        &self,
        tenant: &TenantId,
        charges: &[Charge],
    ) -> Result<Claimed<'_>, AuditError> {
        let keys = {
            let key = self.part(tenant)?.budgets.lock()?.key.clone();
            match key {
                Some(key) => charges
                    .iter()
                    .map(|c| key.counter(c))
                    .collect::<Result<Vec<_>, _>>()?,
                None => Vec::new(),
            }
        };
        self.claim(tenant, |p| {
            let budgets = p.budgets.lock()?;
            Ok(keys
                .iter()
                .find(|k| budgets.counters.contains_key(*k))
                .map(|k| k.lease.clone()))
        })
    }
}

/// What [`MemoryLeaseStore::claim`] holds for the caller's write: the tenants' parts, locked,
/// and the caller's own part.
type Claimed<'a> = (
    std::sync::MutexGuard<'a, BTreeMap<TenantId, Arc<MemoryTenant>>>,
    Arc<MemoryTenant>,
);

/// One tenant's part of a [`MemoryLeaseStore`]: a whole single-tenant store.
#[derive(Debug, Default)]
struct MemoryTenant {
    rows: Mutex<BTreeMap<LeaseId, LeaseRow>>,
    bindings: Mutex<BTreeMap<LeaseId, String>>,
    /// The originating user's subject of each lease (`record_subject`).
    subjects: Mutex<BTreeMap<LeaseId, String>>,
    /// The originating user's issuer of each lease recorded by `record_originating_user`.
    /// Taken after `subjects`.
    issuers: Mutex<BTreeMap<LeaseId, String>>,
    /// Session bindings by `(session digest, server)` (`record_session`).
    sessions: Mutex<BTreeMap<(String, String), (LeaseId, OffsetDateTime)>>,
    /// The last session binding a `prune_sessions` pass looked at; `None` to start from the
    /// first.
    session_cursor: Mutex<Option<(String, String)>>,
    /// Where the next `prune_leases` pass starts, and the run it is pruning, if any. Taken
    /// under the rows lock.
    lease_prune: Mutex<LeasePruneState<LeaseId>>,
    /// Where the next `prune_run_state` pass starts.
    run_state_cursor: Mutex<RunStateCursor>,
    /// Per run, the first label of each source.
    labels: Mutex<BTreeMap<LeaseId, BTreeMap<String, RunLabel>>>,
    /// Per run, the span index (ADR-0009 phase 2).
    spans: Mutex<Spans>,
    /// Approvals by id, each with its position (see [`ApprovalStore::approvals`]).
    approvals: Mutex<BTreeMap<String, (u64, Approval)>>,
    /// The position the last created approval got; read and bumped under `approvals`, never
    /// lowered (removing or pruning approvals leaves it), so no position is given twice.
    approval_pos: std::sync::atomic::AtomicU64,
    /// Run-limit counters and the charges of each decision, under one lock (ADR-0010).
    budgets: Mutex<Budgets>,
    /// The limited capabilities of each hop, as issued (display only).
    hop_limits: Mutex<BTreeMap<LeaseId, Vec<HopLimit>>>,
    /// The RFC 8707 resources of each bound lease (`record_resources`).
    resources: Mutex<BTreeMap<LeaseId, Vec<String>>>,
    /// The `cnf` of each lease's token, `None` for a bearer token (`record_cnf`, ADR-0033).
    cnf: Mutex<BTreeMap<LeaseId, Option<attenuo_token::Confirmation>>>,
    /// The part's tenant and the store's quotas ([`crate::quota`]); `None` for a part of no
    /// store, which has no quota.
    quota: Option<(TenantId, crate::TenantQuotas)>,
    /// Tests: run once by `register_issued` after the lease row is written.
    #[cfg(any(test, feature = "testing"))]
    issue_hook: IssueHook,
    /// Tests: run once by `register_issued` after every write, before the locks go.
    #[cfg(any(test, feature = "testing"))]
    commit_hook: Hook<IssuedRecords>,
}

/// Where a memory store's `prune_run_state` pass resumes: the table, and the last key a pass
/// looked at in it (`None` to start from its first).
#[derive(Debug, Clone)]
enum RunStateCursor {
    Charges(Option<String>),
    Counters(Option<CounterKey>),
    Approvals(Option<String>),
}

impl Default for RunStateCursor {
    fn default() -> Self {
        Self::Charges(None)
    }
}

/// The memory store's run-limit state.
#[derive(Debug, Default)]
struct Budgets {
    /// Created on first use: generating a key can fail, and `Default` cannot.
    key: Option<ValueKey>,
    counters: BTreeMap<CounterKey, u64>,
    log: BTreeMap<String, ChargeLog>,
    /// For each `distinct` value row, how many unrefunded decisions logged it: a refund frees
    /// the value only when it was the last (SR-62).
    holders: BTreeMap<CounterKey, usize>,
    /// Per-user windows ([`crate::window`]): created on first use, like `key`.
    user_key: Option<UserKey>,
    /// What each window counter holds.
    windows: BTreeMap<WindowKey, u64>,
    /// What each decision charged to windows (counter, amount), and whether it was refunded.
    window_log: BTreeMap<String, WindowLog>,
}

/// What one decision charged to windows (counter, amount), and when it was refunded.
type WindowLog = (Vec<(WindowKey, u64)>, Option<OffsetDateTime>);

impl Budgets {
    fn keys(&mut self, charges: &[Charge]) -> Result<Vec<CounterKey>, AuditError> {
        let key = match &mut self.key {
            Some(key) => key,
            slot => slot.insert(ValueKey::random()?),
        };
        charges.iter().map(|c| key.counter(c)).collect()
    }

    fn window_keys(&mut self, windows: &[WindowCharge]) -> Result<Vec<WindowKey>, AuditError> {
        let key = match &mut self.user_key {
            Some(key) => key,
            slot => slot.insert(UserKey::random()?),
        };
        windows.iter().map(|w| key.key(w)).collect()
    }
}

/// The memory store's span indexes.
#[derive(Debug, Default)]
struct Spans {
    /// Created on first use: generating a key can fail, and `Default` cannot.
    key: Option<SpanKey>,
    runs: BTreeMap<LeaseId, RunSpans>,
}

impl Spans {
    fn key(&mut self) -> Result<SpanKey, AuditError> {
        match &self.key {
            Some(key) => Ok(key.clone()),
            None => Ok(self.key.insert(SpanKey::random()?).clone()),
        }
    }
}

/// One run's span index: each result's hashes by `seq`, and the reverse map for lookups.
#[derive(Debug, Default)]
struct RunSpans {
    by_seq: BTreeMap<u64, Vec<[u8; 32]>>,
    index: HashMap<[u8; 32], BTreeSet<u64>>,
    len: usize,
}

impl RunSpans {
    fn remove(&mut self, seq: u64) {
        for h in self.by_seq.remove(&seq).unwrap_or_default() {
            if let Some(seqs) = self.index.get_mut(&h) {
                seqs.remove(&seq);
                if seqs.is_empty() {
                    self.index.remove(&h);
                }
            }
            self.len -= 1;
        }
    }
}

impl MemoryTenant {
    /// `record_subject` (`issuer` `None`: a recorded issuer is kept and not compared) or
    /// `record_originating_user` (`issuer` set: it must be the one recorded, and none
    /// recorded counts as a different one).
    fn record_user(
        &self,
        lease: &LeaseId,
        issuer: Option<&str>,
        subject: &str,
    ) -> Result<(), AuditError> {
        let rows = self.rows.lock()?;
        if !rows.contains_key(lease) {
            return Err(AuditError::UnknownLease(lease.0.clone()));
        }
        let mut subjects = self.subjects.lock()?;
        let mut issuers = self.issuers.lock()?;
        match subjects.get(lease) {
            Some(s)
                if s == subject
                    && (issuer.is_none()
                        || !issuers.contains_key(lease)
                        || issuers.get(lease).map(String::as_str) == issuer) =>
            {
                Ok(())
            }
            Some(_) => Err(AuditError::BindingConflict(lease.0.clone())),
            None => {
                subjects.insert(lease.clone(), subject.to_string());
                if let Some(i) = issuer {
                    issuers.insert(lease.clone(), i.to_string());
                }
                Ok(())
            }
        }
    }

    /// Say on every label of the run that its span index does not hold all ([`RunLabel::left_out`]).
    /// Lock order: rows, spans, labels.
    fn mark_left_out(&self, chain_id: &LeaseId) -> Result<(), AuditError> {
        if let Some(labels) = self.labels.lock()?.get_mut(chain_id) {
            labels.values_mut().for_each(|l| l.left_out = true);
        }
        Ok(())
    }

    /// After a revocation: a revoked run's span index ends with it (`crate::spans`), and so
    /// does its run usage (`crate::budget`). Called with the rows lock held, so the lock order
    /// is rows, spans, then rows, budgets.
    fn end_runs(&self, visited: &BTreeSet<LeaseId>) -> Result<(), AuditError> {
        let mut spans = self.spans.lock()?;
        for id in visited {
            spans.runs.remove(id);
        }
        drop(spans);
        let ended = |k: &CounterKey| {
            USAGE_KINDS.contains(&k.kind) && visited.contains(&LeaseId::new(&k.lease))
        };
        let mut b = self.budgets.lock()?;
        b.counters.retain(|k, _| !ended(k));
        for entry in b.log.values_mut() {
            entry.charges.retain(|c| !ended(&c.counter));
        }
        Ok(())
    }

    /// [`LeaseRegistry::preview_selected`] and [`LeaseRegistry::revoke_selected`]: `write` carries
    /// the reason and time of a real revocation, `None` for a preview.
    fn selected(
        &self,
        selector: &LeaseSelector,
        write: Option<(&str, OffsetDateTime)>,
    ) -> Result<SelectorRevocation, AuditError> {
        let mut rows = self.rows.lock()?;
        let matched: Vec<LeaseId> = match selector {
            LeaseSelector::Subject(subject) => {
                let subjects = self.subjects.lock()?;
                subjects
                    .iter()
                    .filter(|(_, s)| *s == subject)
                    .map(|(id, _)| id)
                    .filter(|id| rows.get(*id).is_some_and(|r| r.revoked_at.is_none()))
                    .cloned()
                    .collect()
            }
            LeaseSelector::Chain(root) => chain_matches(&mut rows, root),
            LeaseSelector::Session(session) => {
                let roots: Vec<LeaseId> = self
                    .sessions
                    .lock()?
                    .range((session.clone(), String::new())..)
                    .take_while(|((s, _), _)| s == session)
                    .map(|(_, (chain, _))| chain.clone())
                    .collect();
                roots
                    .iter()
                    .flat_map(|root| chain_matches(&mut rows, root))
                    .collect()
            }
        };
        let mut visited = BTreeSet::new();
        let mut changed = Vec::new();
        for m in &matched {
            changed.extend(cascade(&mut rows, m, write, &mut visited));
        }
        if write.is_some() {
            self.end_runs(&visited)?;
            let mut prune = self.lease_prune.lock()?;
            for id in &changed {
                prune.after_write(id);
            }
        }
        Ok(SelectorRevocation::from_parts(matched, changed))
    }

    /// Copy of one lease's row, if known.
    fn get(&self, lease: &LeaseId) -> Result<Option<LeaseRow>, AuditError> {
        Ok(self.rows.lock()?.get(lease).cloned())
    }

    /// What revoking `lease` would touch, without changing anything; `None` for an unknown
    /// lease. `nodes` holds at most `max_nodes` leases (at least 1); `would_revoke` counts
    /// the whole subtree. See [`LeaseSubtree`]; the SQLite store answers the same way.
    fn subtree(
        &self,
        lease: &LeaseId,
        max_nodes: usize,
    ) -> Result<Option<LeaseSubtree>, AuditError> {
        let rows = self.rows.lock()?;
        let Some(row) = rows.get(lease) else {
            return Ok(None);
        };
        // Same walk as `revoke`, without the writes.
        let mut found = Vec::new();
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::from([lease.clone()]);
        while let Some(id) = queue.pop_front() {
            if !visited.insert(id.clone()) {
                continue;
            }
            if let Some(r) = rows.get(&id) {
                found.push((id.clone(), r.clone()));
            }
            queue.extend(
                rows.iter()
                    .filter(|(_, r)| r.parent.as_ref() == Some(&id))
                    .map(|(child, _)| child.clone()),
            );
        }
        let would_revoke = found.iter().filter(|(_, r)| r.revoked_at.is_none()).count() as u64;
        let mut nodes = breadth_first(lease, found);
        let max_nodes = max_nodes.max(1);
        let truncated = nodes.len() > max_nodes;
        nodes.truncate(max_nodes);
        let ancestors = ancestors_of(lease, row, |id| Ok(rows.get(id).cloned()))?;
        Ok(Some(LeaseSubtree {
            nodes,
            ancestors,
            would_revoke,
            truncated,
            keys_unavailable: false,
        }))
    }
}

#[cfg(any(test, feature = "testing"))]
impl MemoryLeaseStore {
    /// Run `f` once, in the next [`register_issued`](LeaseRegistry::register_issued), after
    /// the lease row is written and before the records that go with it, with every lock of
    /// the write held: `f` must not call this store (start a thread that does, and do not
    /// wait for it). An `Err` from `f` fails the call there. For tests.
    #[doc(hidden)]
    pub fn in_next_issue(&self, f: impl FnOnce() -> Result<(), AuditError> + Send + 'static) {
        if let Ok(part) = self.part(&TenantId::default_tenant()) {
            part.issue_hook.set(move |_: &()| f());
        }
    }

    /// Run `f` once, in the next [`register_issued`](LeaseRegistry::register_issued) that
    /// writes a lease, after every write and before the locks are released, with what the
    /// store then holds of the lease. An `Err` from `f` fails the call and removes what it
    /// wrote. For tests.
    #[doc(hidden)]
    pub fn before_next_issue_commit(
        &self,
        f: impl FnOnce(&IssuedRecords) -> Result<(), AuditError> + Send + 'static,
    ) {
        if let Ok(part) = self.part(&TenantId::default_tenant()) {
            part.commit_hook.set(f);
        }
    }
}

/// The memory store's side of [`prune_pass`], with its rows lock held.
struct MemoryPrune<'a> {
    store: &'a MemoryTenant,
    rows: &'a mut BTreeMap<LeaseId, LeaseRow>,
}

impl PruneOps for MemoryPrune<'_> {
    type Pos = LeaseId;

    fn window(
        &mut self,
        after: Option<&LeaseId>,
        limit: usize,
    ) -> Result<Vec<(LeaseId, LeaseId, bool, LeaseRow)>, AuditError> {
        use std::ops::Bound;
        let start = match after {
            Some(id) => Bound::Excluded(id),
            None => Bound::Unbounded,
        };
        let rows = &*self.rows;
        Ok(rows
            .range::<LeaseId, _>((start, Bound::Unbounded))
            .take(limit)
            .map(|(id, row)| {
                let top = row.parent.as_ref().is_none_or(|p| !rows.contains_key(p));
                (id.clone(), id.clone(), top, row.clone())
            })
            .collect())
    }

    fn children(
        &mut self,
        parent: &LeaseId,
        after: Option<&LeaseId>,
        limit: usize,
    ) -> Result<Vec<(LeaseId, LeaseRow, bool)>, AuditError> {
        // Scans of every row: the memory store is for tests and development.
        let rows = &*self.rows;
        Ok(rows
            .iter()
            .filter(|(id, row)| {
                row.parent.as_ref() == Some(parent) && after.is_none_or(|a| *id > a)
            })
            .take(limit)
            .map(|(id, row)| {
                let kids = rows.values().any(|r| r.parent.as_ref() == Some(id));
                (id.clone(), row.clone(), kids)
            })
            .collect())
    }

    fn row(&mut self, lease: &LeaseId) -> Result<Option<LeaseRow>, AuditError> {
        Ok(self.rows.get(lease).cloned())
    }

    fn delete(&mut self, lease: &LeaseId) -> Result<bool, AuditError> {
        let s = self.store;
        let found = self.rows.remove(lease).is_some();
        s.bindings.lock()?.remove(lease);
        s.subjects.lock()?.remove(lease);
        s.issuers.lock()?.remove(lease);
        s.sessions.lock()?.retain(|_, (chain, _)| chain != lease);
        s.labels.lock()?.remove(lease);
        s.spans.lock()?.runs.remove(lease);
        s.hop_limits.lock()?.remove(lease);
        s.resources.lock()?.remove(lease);
        s.cnf.lock()?.remove(lease);
        Ok(found)
    }
}

impl LeaseRegistry for MemoryTenant {
    fn register(
        &self,
        lease: &LeaseId,
        parent: Option<&LeaseId>,
        expires_at: OffsetDateTime,
    ) -> Result<(), AuditError> {
        let mut rows = self.rows.lock()?;
        {
            let mut prune = self.lease_prune.lock()?;
            prune.before_revival(lease)?;
            if let Some(p) = parent {
                prune.after_write(p);
            }
        }
        // Under the rows lock, so a revocation lands wholly before (and is seen here) or
        // wholly after (and its cascade reaches this lease).
        if let Some(revoked) = revoked_ancestor(parent, |id| Ok(rows.get(id).cloned()))? {
            return Err(AuditError::LeaseRevoked(revoked.0));
        }
        let existing = rows.get(lease);
        let row = LeaseRow {
            parent: parent.cloned(),
            expires_at,
            revoked_at: existing.and_then(|r| r.revoked_at),
            revoke_reason: existing.and_then(|r| r.revoke_reason.clone()),
        };
        rows.insert(lease.clone(), row);
        Ok(())
    }

    fn register_issued(&self, issued: &IssuedLease) -> Result<(), AuditError> {
        crate::approval::check_cnf(issued.cnf.as_ref())?;
        let lease = &issued.lease;
        let parent = issued.parent.as_ref();
        // Every lock the write needs, taken up front in the store's order (rows first,
        // subjects before issuers) and held to the end: a revocation by selector, which reads
        // under the rows lock, sees the lease with all of its records or not at all, and so
        // does a reader of any one record.
        let mut rows = self.rows.lock()?;
        {
            let mut prune = self.lease_prune.lock()?;
            prune.before_revival(lease)?;
            if let Some(p) = parent {
                prune.after_write(p);
            }
        }
        let mut bindings = self.bindings.lock()?;
        let mut resources = self.resources.lock()?;
        let mut cnfs = self.cnf.lock()?;
        let mut subjects = self.subjects.lock()?;
        let mut issuers = self.issuers.lock()?;
        if let Some(revoked) = revoked_ancestor(parent, |id| Ok(rows.get(id).cloned()))? {
            return Err(AuditError::LeaseRevoked(revoked.0));
        }
        let conflict = || AuditError::BindingConflict(lease.0.clone());
        // A lease id is issued once: the same issue again, every field equal, is a no-op, and
        // anything else on a known id is refused, so nothing of a known lease is overwritten.
        if let Some(row) = rows.get(lease) {
            let same = row.parent.as_ref() == parent
                && row.expires_at == issued.expires_at
                && bindings.get(lease) == Some(&issued.binding)
                && resources.get(lease).map_or(&[][..], Vec::as_slice) == issued.resources
                && cnfs.get(lease) == Some(&issued.cnf)
                && subjects.get(lease) == Some(&issued.subject)
                && issuers.get(lease) == Some(&issued.issuer);
            return if same { Ok(()) } else { Err(conflict()) };
        }
        // A new lease has no records (they need a row, and deleting a lease deletes them).
        // One that is there anyway is held to the write-once rules, checked before anything is
        // written.
        let fits = |have: Option<bool>| have.is_none_or(|same| same);
        if !(fits(bindings.get(lease).map(|b| *b == issued.binding))
            && fits(resources.get(lease).map(|r| *r == issued.resources))
            && fits(cnfs.get(lease).map(|c| *c == issued.cnf))
            && fits(subjects.get(lease).map(|s| *s == issued.subject))
            && fits(issuers.get(lease).map(|i| *i == issued.issuer)))
        {
            return Err(conflict());
        }
        // The tenant's quota, counted under the rows lock the write holds.
        let now = issued.counted_at();
        if issued.expires_at > now {
            self.one_more(crate::QuotaKind::LiveLeases, Self::live(&rows, now))?;
        }
        rows.insert(
            lease.clone(),
            LeaseRow {
                parent: parent.cloned(),
                expires_at: issued.expires_at,
                revoked_at: None,
                revoke_reason: None,
            },
        );
        #[cfg(any(test, feature = "testing"))]
        if let Err(e) = self.issue_hook.run(&()) {
            // Nothing of a failed call stays.
            rows.remove(lease);
            return Err(e);
        }
        // Nothing below can fail: every lock is held and every rule was checked.
        if !issued.resources.is_empty() {
            resources.insert(lease.clone(), issued.resources.clone());
        }
        cnfs.insert(lease.clone(), issued.cnf.clone());
        subjects.insert(lease.clone(), issued.subject.clone());
        issuers.insert(lease.clone(), issued.issuer.clone());
        bindings.insert(lease.clone(), issued.binding.clone());
        #[cfg(any(test, feature = "testing"))]
        if self.commit_hook.is_set() {
            let records = IssuedRecords {
                row: rows.get(lease).map(|r| (r.parent.clone(), r.expires_at)),
                binding: bindings.get(lease).cloned(),
                resources: resources.get(lease).cloned().unwrap_or_default(),
                cnf: match cnfs.get(lease) {
                    Some(c) => LeaseCnf::Recorded(c.clone()),
                    None => LeaseCnf::Unrecorded,
                },
                user: subjects
                    .get(lease)
                    .map(|s| (issuers.get(lease).cloned(), s.clone())),
            };
            if let Err(e) = self.commit_hook.run(&records) {
                rows.remove(lease);
                bindings.remove(lease);
                resources.remove(lease);
                cnfs.remove(lease);
                subjects.remove(lease);
                issuers.remove(lease);
                return Err(e);
            }
        }
        Ok(())
    }

    fn revoke(
        &self,
        lease: &LeaseId,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<u64, AuditError> {
        let mut rows = self.rows.lock()?;
        if !rows.contains_key(lease) {
            return Err(AuditError::UnknownLease(lease.0.clone()));
        }
        self.lease_prune.lock()?.after_write(lease);
        let mut visited = BTreeSet::new();
        let changed = cascade(&mut rows, lease, Some((reason, now)), &mut visited);
        self.end_runs(&visited)?;
        Ok(changed.len() as u64)
    }

    fn renew(
        &self,
        lease: &LeaseId,
        new_expires_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<(), AuditError> {
        let mut rows = self.rows.lock()?;
        self.lease_prune.lock()?.before_revival(lease)?;
        let row = rows
            .get(lease)
            .ok_or_else(|| AuditError::UnknownLease(lease.0.clone()))?;
        if row.revoked_at.is_some() {
            return Err(AuditError::LeaseRevoked(lease.0.clone()));
        }
        // A lease made live again is one more live lease of the tenant.
        if !row.is_active(now) && new_expires_at > now {
            self.one_more(crate::QuotaKind::LiveLeases, Self::live(&rows, now))?;
        }
        if let Some(row) = rows.get_mut(lease) {
            row.expires_at = new_expires_at;
        }
        Ok(())
    }

    fn is_active(&self, lease: &LeaseId, now: OffsetDateTime) -> Result<bool, AuditError> {
        Ok(self
            .rows
            .lock()?
            .get(lease)
            .is_some_and(|r| r.is_active(now)))
    }

    fn bind(&self, lease: &LeaseId, binding: &str) -> Result<(), AuditError> {
        if !self.rows.lock()?.contains_key(lease) {
            return Err(AuditError::UnknownLease(lease.0.clone()));
        }
        let mut bindings = self.bindings.lock()?;
        match bindings.get(lease) {
            Some(b) if b == binding => Ok(()),
            Some(_) => Err(AuditError::BindingConflict(lease.0.clone())),
            None => {
                bindings.insert(lease.clone(), binding.to_owned());
                Ok(())
            }
        }
    }

    fn binding(&self, lease: &LeaseId) -> Result<Option<String>, AuditError> {
        Ok(self.bindings.lock()?.get(lease).cloned())
    }

    fn record_resources(&self, lease: &LeaseId, resources: &[String]) -> Result<(), AuditError> {
        if resources.is_empty() {
            return Ok(());
        }
        if !self.rows.lock()?.contains_key(lease) {
            return Err(AuditError::UnknownLease(lease.0.clone()));
        }
        let mut all = self.resources.lock()?;
        match all.get(lease) {
            Some(r) if r.as_slice() == resources => Ok(()),
            Some(_) => Err(AuditError::BindingConflict(lease.0.clone())),
            None => {
                all.insert(lease.clone(), resources.to_vec());
                Ok(())
            }
        }
    }

    fn resources(&self, lease: &LeaseId) -> Result<Vec<String>, AuditError> {
        Ok(self
            .resources
            .lock()?
            .get(lease)
            .cloned()
            .unwrap_or_default())
    }

    fn record_cnf(
        &self,
        lease: &LeaseId,
        cnf: Option<&attenuo_token::Confirmation>,
    ) -> Result<(), AuditError> {
        crate::approval::check_cnf(cnf)?;
        if !self.rows.lock()?.contains_key(lease) {
            return Err(AuditError::UnknownLease(lease.0.clone()));
        }
        let mut all = self.cnf.lock()?;
        match all.get(lease) {
            Some(have) if have.as_ref() == cnf => Ok(()),
            Some(_) => Err(AuditError::BindingConflict(lease.0.clone())),
            None => {
                all.insert(lease.clone(), cnf.cloned());
                Ok(())
            }
        }
    }

    fn lease_cnf(&self, lease: &LeaseId) -> Result<LeaseCnf, AuditError> {
        Ok(match self.cnf.lock()?.get(lease) {
            Some(c) => LeaseCnf::Recorded(c.clone()),
            None => LeaseCnf::Unrecorded,
        })
    }

    fn record_subject(&self, lease: &LeaseId, subject: &str) -> Result<(), AuditError> {
        self.record_user(lease, None, subject)
    }

    fn record_originating_user(
        &self,
        lease: &LeaseId,
        issuer: &str,
        subject: &str,
    ) -> Result<(), AuditError> {
        self.record_user(lease, Some(issuer), subject)
    }

    fn originating_user(&self, lease: &LeaseId) -> Result<Option<(String, String)>, AuditError> {
        let subjects = self.subjects.lock()?;
        let issuers = self.issuers.lock()?;
        Ok(subjects
            .get(lease)
            .zip(issuers.get(lease))
            .map(|(s, i)| (i.clone(), s.clone())))
    }

    fn subject(&self, lease: &LeaseId) -> Result<Option<String>, AuditError> {
        Ok(self.subjects.lock()?.get(lease).cloned())
    }

    fn subjects(&self, leases: &[&LeaseId]) -> Result<BTreeMap<LeaseId, String>, AuditError> {
        let subjects = self.subjects.lock()?;
        Ok(leases
            .iter()
            .filter_map(|l| Some(((*l).clone(), subjects.get(*l)?.clone())))
            .collect())
    }

    fn preview_selected(&self, selector: &LeaseSelector) -> Result<SelectorRevocation, AuditError> {
        self.selected(selector, None)
    }

    fn revoke_selected(
        &self,
        selector: &LeaseSelector,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<SelectorRevocation, AuditError> {
        self.selected(selector, Some((reason, now)))
    }

    fn check_all(
        &self,
        leases: &[&LeaseId],
        now: OffsetDateTime,
    ) -> Result<LeaseStatus, AuditError> {
        // Both under the rows lock, in the store's lock order: a lease is written and deleted
        // under it with its binding.
        let rows = self.rows.lock()?;
        let bindings = self.bindings.lock()?;
        Ok(classify(leases, now, |id| {
            let row = rows.get(id)?.clone();
            Some((row, bindings.get(id).cloned()))
        }))
    }
}

impl RunState for MemoryTenant {
    fn record_session(
        &self,
        session: &str,
        server: &str,
        chain_id: &LeaseId,
        now: OffsetDateTime,
    ) -> Result<bool, AuditError> {
        let rows = self.rows.lock()?;
        if !rows.contains_key(chain_id) {
            return Err(AuditError::UnknownLease(chain_id.0.clone()));
        }
        let mut sessions = self.sessions.lock()?;
        let key = (session.to_owned(), server.to_owned());
        if sessions.contains_key(&key) {
            return Ok(false);
        }
        sessions.insert(key, (chain_id.clone(), now));
        Ok(true)
    }

    fn sessions(&self, session: &str) -> Result<Vec<SessionBinding>, AuditError> {
        Ok(self
            .sessions
            .lock()?
            .range((session.to_owned(), String::new())..)
            .take_while(|((s, _), _)| s == session)
            .map(|((_, server), (chain_id, bound_at))| SessionBinding {
                server: server.clone(),
                chain_id: chain_id.clone(),
                bound_at: *bound_at,
            })
            .collect())
    }

    fn add_label(&self, chain_id: &LeaseId, label: &RunLabel) -> Result<(), AuditError> {
        // The rows lock is held across the insert, so the lease cannot appear or vanish in
        // between (the memory store's "transaction").
        let rows = self.rows.lock()?;
        if !rows.contains_key(chain_id) {
            return Err(AuditError::UnknownLease(chain_id.0.clone()));
        }
        let mut labels = self.labels.lock()?;
        let first = labels.entry(chain_id.clone()).or_default();
        match first.get_mut(&label.source) {
            Some(cur) if cur.seq <= label.seq => cur.left_out |= label.left_out,
            Some(cur) => {
                let left_out = cur.left_out || label.left_out;
                *cur = RunLabel {
                    left_out,
                    ..label.clone()
                };
            }
            None => {
                first.insert(label.source.clone(), label.clone());
            }
        }
        Ok(())
    }

    fn labels(&self, chain_id: &LeaseId) -> Result<Vec<RunLabel>, AuditError> {
        Ok(self
            .labels
            .lock()?
            .get(chain_id)
            .map(|first| {
                let mut out: Vec<RunLabel> = first.values().cloned().collect();
                out.sort_by_key(|l| l.seq);
                out
            })
            .unwrap_or_default())
    }

    fn add_spans(
        &self,
        chain_id: &LeaseId,
        seq: u64,
        spans: &[Fingerprint],
    ) -> Result<(), AuditError> {
        // As in `add_label`, the rows lock is held across the write.
        let rows = self.rows.lock()?;
        if !rows.contains_key(chain_id) {
            return Err(AuditError::UnknownLease(chain_id.0.clone()));
        }
        if spans.is_empty() {
            return Ok(());
        }
        let mut all = self.spans.lock()?;
        let key = all.key()?;
        let mut hashes = distinct_hashes(&key, spans);
        let mut left_out = hashes.len() > MAX_SPANS_PER_RUN;
        hashes.truncate(MAX_SPANS_PER_RUN);
        let run = all.runs.entry(chain_id.clone()).or_default();
        // `len` is the sum of the sets' sizes; the sets are read only as far as the drop goes.
        let stored = run
            .by_seq
            .iter()
            .map(|(s, v)| Ok::<_, std::convert::Infallible>((*s, v.len())));
        let Ok(gone) = evictions(run.len, stored, hashes.len());
        for old in gone {
            left_out |= old != seq;
            run.remove(old);
        }
        run.remove(seq);
        for h in &hashes {
            run.index.entry(*h).or_default().insert(seq);
        }
        run.len += hashes.len();
        run.by_seq.insert(seq, hashes);
        if left_out {
            self.mark_left_out(chain_id)?;
        }
        Ok(())
    }

    fn add_message_spans(
        &self,
        chain_id: &LeaseId,
        seq: u64,
        spans: &[Fingerprint],
    ) -> Result<usize, AuditError> {
        // As `add_spans`, with nothing evicted.
        let rows = self.rows.lock()?;
        if !rows.contains_key(chain_id) {
            return Err(AuditError::UnknownLease(chain_id.0.clone()));
        }
        if spans.is_empty() {
            return Ok(0);
        }
        let mut all = self.spans.lock()?;
        let key = all.key()?;
        let mut hashes = distinct_hashes(&key, spans);
        let run = all.runs.entry(chain_id.clone()).or_default();
        run.remove(seq);
        let room = message_room(run.len, hashes.len());
        if room < hashes.len() {
            self.mark_left_out(chain_id)?;
        }
        hashes.truncate(room);
        if hashes.is_empty() {
            return Ok(0);
        }
        for h in &hashes {
            run.index.entry(*h).or_default().insert(seq);
        }
        run.len += hashes.len();
        let kept = hashes.len();
        run.by_seq.insert(seq, hashes);
        Ok(kept)
    }

    fn find_spans(
        &self,
        chain_id: &LeaseId,
        probes: &[Fingerprint],
    ) -> Result<Vec<SpanHit>, AuditError> {
        let mut all = self.spans.lock()?;
        let key = all.key()?;
        let Some(run) = all.runs.get(chain_id) else {
            return Ok(Vec::new());
        };
        let mut hits = Vec::new();
        for (probe, f) in probes.iter().enumerate() {
            if let Some(seqs) = run.index.get(&key.hash(f)) {
                hits.extend(
                    seqs.iter()
                        .take(MAX_SEQS_PER_PROBE)
                        .map(|&seq| SpanHit { probe, seq }),
                );
            }
        }
        Ok(hits)
    }
}

impl MemoryTenant {
    /// Refuse one more of `kind` when the part's tenant holds `held` of them and its quota
    /// of `kind` is `held` or less ([`crate::quota`]).
    fn one_more(&self, kind: crate::QuotaKind, held: usize) -> Result<(), AuditError> {
        let Some((tenant, quotas)) = &self.quota else {
            return Ok(());
        };
        crate::quota::within(
            tenant.as_str(),
            kind,
            quotas.cap(tenant, kind),
            (held as u64).saturating_add(1),
        )
    }

    /// The live leases of `rows` at `now`.
    fn live(rows: &BTreeMap<LeaseId, LeaseRow>, now: OffsetDateTime) -> usize {
        rows.values().filter(|r| r.is_active(now)).count()
    }
}

impl ApprovalStore for MemoryTenant {
    fn create_approval(&self, approval: &Approval) -> Result<(Approval, bool), AuditError> {
        // Lock order as in `add_label`: rows, then approvals.
        let rows = self.rows.lock()?;
        let now = approval.created_at;
        let lease_expiry = rules::live_lease(&approval.lease, rows.get(&approval.lease), now)?;
        let mut approvals = self.approvals.lock()?;
        let calls = [approval.call_hash.clone()];
        if let Some((_, existing)) = approvals
            .values()
            .find(|(_, a)| rules::reusable(&ApprovalFacts::of(a), approval, &calls, now))
        {
            return Ok((existing.clone(), false));
        }
        let pending = approvals
            .values()
            .filter(|(_, a)| {
                rules::counts_as_pending(
                    &ApprovalFacts::of(a),
                    rows.get(&a.lease),
                    &approval.chain_id,
                    now,
                )
            })
            .count();
        rules::below_pending_cap(&approval.chain_id, pending)?;
        // The tenant's quota, counted under the same locks as the write.
        let held = approvals
            .values()
            .filter(|(_, a)| rules::holds_a_place(&ApprovalFacts::of(a), rows.get(&a.lease), now))
            .count();
        self.one_more(crate::QuotaKind::PendingApprovals, held)?;
        let mut stored = approval.clone();
        stored.state = ApprovalState::Pending;
        stored.approver = None;
        stored.decided_at = None;
        stored.consumed_by = None;
        stored.expires_at = stored.expires_at.min(lease_expiry);
        // Bumped under the `approvals` lock, so positions follow insertion order.
        let pos = self
            .approval_pos
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1;
        approvals.insert(stored.id.clone(), (pos, stored.clone()));
        Ok((stored, true))
    }

    fn approval(&self, id: &str) -> Result<Option<Approval>, AuditError> {
        Ok(self.approvals.lock()?.get(id).map(|(_, a)| a.clone()))
    }

    fn approvals(
        &self,
        chain_id: Option<&LeaseId>,
        state: Option<ApprovalState>,
        before: Option<u64>,
        limit: usize,
    ) -> Result<Vec<(u64, Approval)>, AuditError> {
        let mut out: Vec<(u64, Approval)> = self
            .approvals
            .lock()?
            .values()
            .filter(|(pos, a)| {
                before.is_none_or(|b| *pos < b)
                    && chain_id.is_none_or(|c| &a.chain_id == c)
                    && state.is_none_or(|s| a.state == s)
            })
            .cloned()
            .collect();
        out.sort_by_key(|(pos, _)| std::cmp::Reverse(*pos));
        out.truncate(limit);
        Ok(out)
    }

    fn decide_approval(
        &self,
        id: &str,
        grant: bool,
        approver: &Approver,
        now: OffsetDateTime,
    ) -> Result<Approval, AuditError> {
        let rows = self.rows.lock()?;
        let mut approvals = self.approvals.lock()?;
        let (_, a) = approvals
            .get_mut(id)
            .ok_or_else(|| AuditError::UnknownApproval(id.to_owned()))?;
        rules::decidable(&ApprovalFacts::of(a), now)?;
        rules::live_lease(&a.lease, rows.get(&a.lease), now)?;
        a.state = if grant {
            ApprovalState::Granted
        } else {
            ApprovalState::Declined
        };
        a.approver = Some(approver.clone());
        a.decided_at = Some(now);
        Ok(a.clone())
    }

    fn take_approval(
        &self,
        chain_id: &LeaseId,
        lease: &LeaseId,
        call_hash: &str,
        holder: Holder<'_>,
        decision_id: &str,
        now: OffsetDateTime,
    ) -> Result<ApprovalTake, AuditError> {
        let rows = self.rows.lock()?;
        if rules::live_lease(lease, rows.get(lease), now).is_err() {
            return Ok(ApprovalTake::Nothing);
        }
        let mut approvals = self.approvals.lock()?;
        let calls = [call_hash.to_owned()];
        let usable: Vec<String> = approvals
            .values()
            .map(|(_, a)| a)
            .filter(|a| rules::usable(&ApprovalFacts::of(a), chain_id, lease, &calls, now))
            .map(|a| a.id.clone())
            .collect();
        let picked = rules::pick(
            usable
                .iter()
                .enumerate()
                .filter_map(|(i, id)| approvals.get(id).map(|(_, a)| (i, ApprovalFacts::of(a)))),
            holder,
        );
        let id = match picked {
            Ok(i) => &usable[i],
            Err(other) => return Ok(other),
        };
        let Some((_, a)) = approvals.get_mut(id) else {
            return Ok(ApprovalTake::Nothing);
        };
        a.state = ApprovalState::Consumed;
        a.consumed_by = Some(decision_id.to_owned());
        Ok(ApprovalTake::Consumed(Box::new(a.clone())))
    }

    #[allow(clippy::too_many_arguments)]
    fn take_approval_by_id(
        &self,
        id: &str,
        chain_id: &LeaseId,
        lease: &LeaseId,
        call_hash: &str,
        holder: Holder<'_>,
        decision_id: &str,
        now: OffsetDateTime,
    ) -> Result<ApprovalTake, AuditError> {
        let rows = self.rows.lock()?;
        if rules::live_lease(lease, rows.get(lease), now).is_err() {
            return Ok(ApprovalTake::Nothing);
        }
        let mut approvals = self.approvals.lock()?;
        let calls = [call_hash.to_owned()];
        let Some(a) = approvals
            .get_mut(id)
            .map(|(_, a)| a)
            .filter(|a| rules::usable(&ApprovalFacts::of(a), chain_id, lease, &calls, now))
        else {
            return Ok(ApprovalTake::Nothing);
        };
        if !holder.satisfies(a) {
            return Ok(ApprovalTake::OtherHolder(a.id.clone()));
        }
        a.state = ApprovalState::Consumed;
        a.consumed_by = Some(decision_id.to_owned());
        Ok(ApprovalTake::Consumed(Box::new(a.clone())))
    }

    fn restore_approval(&self, id: &str, decision_id: &str) -> Result<(), AuditError> {
        if let Some((_, a)) = self.approvals.lock()?.get_mut(id) {
            if a.state == ApprovalState::Consumed && a.consumed_by.as_deref() == Some(decision_id) {
                a.state = ApprovalState::Granted;
                a.consumed_by = None;
            }
        }
        Ok(())
    }

    fn remove_approval(&self, id: &str) -> Result<(), AuditError> {
        self.approvals.lock()?.remove(id);
        Ok(())
    }

    fn pending_approvals(&self, limit: usize) -> Result<Vec<Approval>, AuditError> {
        // The `limit` oldest by position, kept in a max-heap of at most `limit` while the map
        // is scanned, so the read holds no more than `limit` copies.
        let mut oldest: std::collections::BinaryHeap<(u64, String)> =
            std::collections::BinaryHeap::new();
        let approvals = self.approvals.lock()?;
        for (pos, a) in approvals.values() {
            if a.state != ApprovalState::Pending {
                continue;
            }
            oldest.push((*pos, a.id.clone()));
            if oldest.len() > limit {
                oldest.pop();
            }
        }
        Ok(oldest
            .into_sorted_vec()
            .into_iter()
            .filter_map(|(_, id)| approvals.get(&id).map(|(_, a)| a.clone()))
            .collect())
    }
}

impl RunLimits for MemoryTenant {
    fn budget_used(&self, charges: &[Charge]) -> Result<Vec<u64>, AuditError> {
        let mut b = self.budgets.lock()?;
        let keys = b.keys(charges)?;
        Ok(keys
            .iter()
            .map(|k| b.counters.get(k).copied().unwrap_or(0))
            .collect())
    }

    fn charge(
        &self,
        decision_id: &str,
        charges: &[Charge],
        at: OffsetDateTime,
    ) -> Result<ChargeOutcome, AuditError> {
        self.charge_windowed(decision_id, charges, &[], at, false)
            .map(|(outcome, _)| outcome)
    }

    fn window_used(&self, windows: &[WindowCharge]) -> Result<Vec<u64>, AuditError> {
        let mut b = self.budgets.lock()?;
        let keys = b.window_keys(windows)?;
        Ok(keys
            .iter()
            .map(|k| b.windows.get(k).copied().unwrap_or(0))
            .collect())
    }

    fn charge_windowed(
        &self,
        decision_id: &str,
        charges: &[Charge],
        windows: &[WindowCharge],
        at: OffsetDateTime,
        _defer: bool,
    ) -> Result<(ChargeOutcome, bool), AuditError> {
        if charges.is_empty() && windows.is_empty() {
            let none = ChargeOutcome::Charged {
                used_after: Vec::new(),
            };
            return Ok((none, false));
        }
        // The lock is held from the check to the write: the memory store's transaction.
        let mut b = self.budgets.lock()?;
        if b.log.contains_key(decision_id) || b.window_log.contains_key(decision_id) {
            return Err(AuditError::Storage(format!(
                "decision `{decision_id}` is already charged"
            )));
        }
        let window_keys = b.window_keys(windows)?;
        let keys = b.keys(charges)?;
        let planned = match plan(&keys, charges, |k| {
            Ok(b.counters.get(k).copied().unwrap_or(0))
        })? {
            Ok(planned) => planned,
            Err(exhausted) => return Ok((exhausted, false)),
        };
        let window_writes = plan_windows(&window_keys, windows, |k| {
            Ok(b.windows.get(k).copied().unwrap_or(0))
        })?;
        if !window_writes.is_empty() {
            let mut logged = Vec::with_capacity(window_writes.len());
            for (key, after, amount) in window_writes {
                b.windows.insert(key.clone(), after);
                logged.push((key, amount));
            }
            b.window_log.insert(decision_id.to_owned(), (logged, None));
        }
        if charges.is_empty() {
            let none = ChargeOutcome::Charged {
                used_after: Vec::new(),
            };
            return Ok((none, false));
        }
        let mut log = ChargeLog {
            charges: Vec::new(),
            at,
            refunded_at: None,
        };
        for w in planned.writes {
            if w.key.kind == DISTINCT_VALUE_KIND {
                *b.holders.entry(w.key.clone()).or_insert(0) += 1;
            }
            b.counters.insert(w.key.clone(), w.after);
            log.charges.push(LoggedCharge {
                counter: w.key,
                amount: w.amount,
            });
        }
        b.log.insert(decision_id.to_owned(), log);
        let outcome = ChargeOutcome::Charged {
            used_after: planned.used_after,
        };
        Ok((outcome, false))
    }

    fn record_hop_limits(&self, lease: &LeaseId, limits: &[HopLimit]) -> Result<(), AuditError> {
        self.hop_limits
            .lock()?
            .insert(lease.clone(), limits.to_vec());
        Ok(())
    }

    fn hop_limits(&self, lease: &LeaseId) -> Result<Option<Vec<HopLimit>>, AuditError> {
        Ok(self.hop_limits.lock()?.get(lease).cloned())
    }

    fn budget_summary(&self, lease: &LeaseId) -> Result<Vec<CounterSummary>, AuditError> {
        let b = self.budgets.lock()?;
        Ok(summarize(
            b.counters
                .iter()
                .filter(|(k, _)| k.lease == lease.0)
                .map(|(k, v)| (k, *v)),
        ))
    }

    fn refund(&self, decision_id: &str, at: OffsetDateTime) -> Result<u64, AuditError> {
        let mut b = self.budgets.lock()?;
        let Budgets {
            counters,
            log,
            holders,
            windows,
            window_log,
            ..
        } = &mut *b;
        // Per-user windows the decision charged: returned with the rest, each recomputed from
        // the unrefunded charges left, since a window saturates like run usage.
        let windowed = match window_log.get(decision_id) {
            Some((_, Some(_))) => {
                return Err(AuditError::ChargeRefunded(decision_id.to_owned()));
            }
            Some((charged, None)) => Some(charged.clone()),
            None => None,
        };
        let refund_windows =
            |windows: &mut BTreeMap<WindowKey, u64>,
             window_log: &mut BTreeMap<String, WindowLog>| {
                let Some(charged) = &windowed else { return };
                if let Some(entry) = window_log.get_mut(decision_id) {
                    entry.1 = Some(at);
                }
                for (key, _) in charged {
                    let total = window_log
                        .values()
                        .filter(|(_, refunded)| refunded.is_none())
                        .flat_map(|(c, _)| c)
                        .filter(|(k, _)| k == key)
                        .fold(0u64, |t, (_, a)| t.saturating_add(*a))
                        .min(WindowCharge::MAX);
                    windows.insert(key.clone(), total);
                }
            };
        // An entry left empty by a revocation that ended its run's usage charged nothing now.
        let Some(entry) = log.get_mut(decision_id).filter(|e| !e.charges.is_empty()) else {
            if windowed.is_none() {
                return Err(AuditError::UnknownCharge(decision_id.to_owned()));
            }
            refund_windows(windows, window_log);
            return Ok(0);
        };
        if entry.refunded_at.is_some() {
            return Err(AuditError::ChargeRefunded(decision_id.to_owned()));
        }
        refund_windows(windows, window_log);
        let distinct = LimitKind::Distinct.as_str();
        let mut restored = 0u64;
        for c in &entry.charges {
            let key = &c.counter;
            if key.kind == DISTINCT_VALUE_KIND {
                // Free the value only when no other unrefunded decision used it (SR-62); the
                // limit's count moves with it.
                let left = holders.get_mut(key).map_or(0, |n| {
                    *n = n.saturating_sub(1);
                    *n
                });
                if left == 0 {
                    holders.remove(key);
                    if counters.get(key).is_some_and(|v| *v > 0) {
                        counters.insert(key.clone(), 0);
                        let count_key = CounterKey {
                            kind: distinct,
                            value: String::new(),
                            ..key.clone()
                        };
                        if let Some(v) = counters.get_mut(&count_key) {
                            *v = v.saturating_sub(1);
                        }
                        restored += 1;
                    }
                }
                continue;
            }
            if key.kind == distinct {
                continue;
            }
            if USAGE_KINDS.contains(&key.kind) {
                continue; // Recomputed below.
            }
            if let Some(v) = counters.get_mut(key) {
                *v = v.saturating_sub(c.amount);
            }
            restored += 1;
        }
        entry.refunded_at = Some(at);
        // A run-usage counter saturates at `MAX_LIMIT`, so what one decision logged is not
        // what it added once the counter was full: recompute it from the decisions left
        // (fuzzing round 2, FZ2-4).
        let usage: Vec<CounterKey> = entry
            .charges
            .iter()
            .filter(|c| USAGE_KINDS.contains(&c.counter.kind))
            .map(|c| c.counter.clone())
            .collect();
        for key in usage {
            let total = log
                .values()
                .filter(|e| e.refunded_at.is_none())
                .flat_map(|e| &e.charges)
                .filter(|c| c.counter == key)
                .fold(0u64, |t, c| t.saturating_add(c.amount))
                .min(MAX_LIMIT);
            counters.insert(key, total);
        }
        Ok(restored)
    }
}

impl LeaseRegistryIn for MemoryLeaseStore {
    fn register(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        parent: Option<&LeaseId>,
        expires_at: OffsetDateTime,
    ) -> Result<(), AuditError> {
        let (_parts, part) = self.claim_lease(tenant, lease)?;
        LeaseRegistry::register(&*part, lease, parent, expires_at)
    }

    fn register_issued(&self, tenant: &TenantId, issued: &IssuedLease) -> Result<(), AuditError> {
        let (_parts, part) = self.claim_lease(tenant, &issued.lease)?;
        LeaseRegistry::register_issued(&*part, issued)
    }

    fn revoke(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<u64, AuditError> {
        LeaseRegistry::revoke(&*self.part(tenant)?, lease, reason, now)
    }

    fn renew(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        new_expires_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<(), AuditError> {
        LeaseRegistry::renew(&*self.part(tenant)?, lease, new_expires_at, now)
    }

    fn is_active(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        now: OffsetDateTime,
    ) -> Result<bool, AuditError> {
        LeaseRegistry::is_active(&*self.part(tenant)?, lease, now)
    }

    fn bind(&self, tenant: &TenantId, lease: &LeaseId, binding: &str) -> Result<(), AuditError> {
        LeaseRegistry::bind(&*self.part(tenant)?, lease, binding)
    }

    fn binding(&self, tenant: &TenantId, lease: &LeaseId) -> Result<Option<String>, AuditError> {
        LeaseRegistry::binding(&*self.part(tenant)?, lease)
    }

    fn record_resources(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        resources: &[String],
    ) -> Result<(), AuditError> {
        LeaseRegistry::record_resources(&*self.part(tenant)?, lease, resources)
    }

    fn resources(&self, tenant: &TenantId, lease: &LeaseId) -> Result<Vec<String>, AuditError> {
        LeaseRegistry::resources(&*self.part(tenant)?, lease)
    }

    fn record_cnf(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        cnf: Option<&attenuo_token::Confirmation>,
    ) -> Result<(), AuditError> {
        LeaseRegistry::record_cnf(&*self.part(tenant)?, lease, cnf)
    }

    fn lease_cnf(&self, tenant: &TenantId, lease: &LeaseId) -> Result<LeaseCnf, AuditError> {
        LeaseRegistry::lease_cnf(&*self.part(tenant)?, lease)
    }

    fn record_subject(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        subject: &str,
    ) -> Result<(), AuditError> {
        LeaseRegistry::record_subject(&*self.part(tenant)?, lease, subject)
    }

    fn record_originating_user(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        issuer: &str,
        subject: &str,
    ) -> Result<(), AuditError> {
        LeaseRegistry::record_originating_user(&*self.part(tenant)?, lease, issuer, subject)
    }

    fn originating_user(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
    ) -> Result<Option<(String, String)>, AuditError> {
        LeaseRegistry::originating_user(&*self.part(tenant)?, lease)
    }

    fn subject(&self, tenant: &TenantId, lease: &LeaseId) -> Result<Option<String>, AuditError> {
        LeaseRegistry::subject(&*self.part(tenant)?, lease)
    }

    fn subjects(
        &self,
        tenant: &TenantId,
        leases: &[&LeaseId],
    ) -> Result<BTreeMap<LeaseId, String>, AuditError> {
        LeaseRegistry::subjects(&*self.part(tenant)?, leases)
    }

    fn preview_selected(
        &self,
        tenant: &TenantId,
        selector: &LeaseSelector,
    ) -> Result<SelectorRevocation, AuditError> {
        LeaseRegistry::preview_selected(&*self.part(tenant)?, selector)
    }

    fn revoke_selected(
        &self,
        tenant: &TenantId,
        selector: &LeaseSelector,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<SelectorRevocation, AuditError> {
        LeaseRegistry::revoke_selected(&*self.part(tenant)?, selector, reason, now)
    }

    fn check_all(
        &self,
        tenant: &TenantId,
        leases: &[&LeaseId],
        now: OffsetDateTime,
    ) -> Result<LeaseStatus, AuditError> {
        LeaseRegistry::check_all(&*self.part(tenant)?, leases, now)
    }

    fn tenant_quotas(&self) -> &crate::TenantQuotas {
        &self.quotas
    }

    fn check_quota(
        &self,
        tenant: &TenantId,
        kind: crate::QuotaKind,
        now: OffsetDateTime,
    ) -> Result<(), AuditError> {
        if self.quotas.cap(tenant, kind).is_none() {
            return Ok(());
        }
        let part = self.part(tenant)?;
        let rows = part.rows.lock()?;
        let held = match kind {
            crate::QuotaKind::LiveLeases => MemoryTenant::live(&rows, now),
            crate::QuotaKind::PendingApprovals => part
                .approvals
                .lock()?
                .values()
                .filter(|(_, a)| {
                    rules::holds_a_place(&ApprovalFacts::of(a), rows.get(&a.lease), now)
                })
                .count(),
        };
        part.one_more(kind, held)
    }
}

impl RunStateIn for MemoryLeaseStore {
    fn record_session(
        &self,
        tenant: &TenantId,
        session: &str,
        server: &str,
        chain_id: &LeaseId,
        now: OffsetDateTime,
    ) -> Result<bool, AuditError> {
        RunState::record_session(&*self.part(tenant)?, session, server, chain_id, now)
    }

    fn sessions(
        &self,
        tenant: &TenantId,
        session: &str,
    ) -> Result<Vec<SessionBinding>, AuditError> {
        RunState::sessions(&*self.part(tenant)?, session)
    }

    fn add_label(
        &self,
        tenant: &TenantId,
        chain_id: &LeaseId,
        label: &RunLabel,
    ) -> Result<(), AuditError> {
        RunState::add_label(&*self.part(tenant)?, chain_id, label)
    }

    fn labels(&self, tenant: &TenantId, chain_id: &LeaseId) -> Result<Vec<RunLabel>, AuditError> {
        RunState::labels(&*self.part(tenant)?, chain_id)
    }

    fn add_spans(
        &self,
        tenant: &TenantId,
        chain_id: &LeaseId,
        seq: u64,
        spans: &[Fingerprint],
    ) -> Result<(), AuditError> {
        RunState::add_spans(&*self.part(tenant)?, chain_id, seq, spans)
    }

    fn add_message_spans(
        &self,
        tenant: &TenantId,
        chain_id: &LeaseId,
        seq: u64,
        spans: &[Fingerprint],
    ) -> Result<usize, AuditError> {
        RunState::add_message_spans(&*self.part(tenant)?, chain_id, seq, spans)
    }

    fn find_spans(
        &self,
        tenant: &TenantId,
        chain_id: &LeaseId,
        probes: &[Fingerprint],
    ) -> Result<Vec<SpanHit>, AuditError> {
        RunState::find_spans(&*self.part(tenant)?, chain_id, probes)
    }

    fn span_count_mismatches(
        &self,
        tenant: &TenantId,
    ) -> Result<Vec<SpanCountMismatch>, AuditError> {
        RunState::span_count_mismatches(&*self.part(tenant)?)
    }
}

impl ApprovalStoreIn for MemoryLeaseStore {
    fn create_approval(
        &self,
        tenant: &TenantId,
        approval: &Approval,
    ) -> Result<(Approval, bool), AuditError> {
        ApprovalStore::create_approval(&*self.part(tenant)?, approval)
    }

    fn approval(&self, tenant: &TenantId, id: &str) -> Result<Option<Approval>, AuditError> {
        ApprovalStore::approval(&*self.part(tenant)?, id)
    }

    fn approvals_for_call(
        &self,
        tenant: &TenantId,
        chain_id: &LeaseId,
        call_hash: &str,
        state: ApprovalState,
    ) -> Result<Vec<Approval>, AuditError> {
        ApprovalStore::approvals_for_call(&*self.part(tenant)?, chain_id, call_hash, state)
    }

    fn approvals(
        &self,
        tenant: &TenantId,
        chain_id: Option<&LeaseId>,
        state: Option<ApprovalState>,
        before: Option<u64>,
        limit: usize,
    ) -> Result<Vec<(u64, Approval)>, AuditError> {
        ApprovalStore::approvals(&*self.part(tenant)?, chain_id, state, before, limit)
    }

    fn decide_approval(
        &self,
        tenant: &TenantId,
        id: &str,
        grant: bool,
        approver: &Approver,
        now: OffsetDateTime,
    ) -> Result<Approval, AuditError> {
        ApprovalStore::decide_approval(&*self.part(tenant)?, id, grant, approver, now)
    }

    fn take_approval(
        &self,
        tenant: &TenantId,
        chain_id: &LeaseId,
        lease: &LeaseId,
        call_hash: &str,
        holder: Holder<'_>,
        decision_id: &str,
        now: OffsetDateTime,
    ) -> Result<ApprovalTake, AuditError> {
        ApprovalStore::take_approval(
            &*self.part(tenant)?,
            chain_id,
            lease,
            call_hash,
            holder,
            decision_id,
            now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn take_approval_by_id(
        &self,
        tenant: &TenantId,
        id: &str,
        chain_id: &LeaseId,
        lease: &LeaseId,
        call_hash: &str,
        holder: Holder<'_>,
        decision_id: &str,
        now: OffsetDateTime,
    ) -> Result<ApprovalTake, AuditError> {
        ApprovalStore::take_approval_by_id(
            &*self.part(tenant)?,
            id,
            chain_id,
            lease,
            call_hash,
            holder,
            decision_id,
            now,
        )
    }

    fn restore_approval(
        &self,
        tenant: &TenantId,
        id: &str,
        decision_id: &str,
    ) -> Result<(), AuditError> {
        ApprovalStore::restore_approval(&*self.part(tenant)?, id, decision_id)
    }

    fn remove_approval(&self, tenant: &TenantId, id: &str) -> Result<(), AuditError> {
        ApprovalStore::remove_approval(&*self.part(tenant)?, id)
    }

    fn pending_approvals(
        &self,
        tenant: &TenantId,
        limit: usize,
    ) -> Result<Vec<Approval>, AuditError> {
        ApprovalStore::pending_approvals(&*self.part(tenant)?, limit)
    }
}

impl RunLimitsIn for MemoryLeaseStore {
    fn budget_used(&self, tenant: &TenantId, charges: &[Charge]) -> Result<Vec<u64>, AuditError> {
        RunLimits::budget_used(&*self.part(tenant)?, charges)
    }

    fn charge(
        &self,
        tenant: &TenantId,
        decision_id: &str,
        charges: &[Charge],
        at: OffsetDateTime,
    ) -> Result<ChargeOutcome, AuditError> {
        let (_parts, part) = self.claim_counters(tenant, charges)?;
        RunLimits::charge(&*part, decision_id, charges, at)
    }

    fn charge_sync_deferred(
        &self,
        tenant: &TenantId,
        decision_id: &str,
        charges: &[Charge],
        at: OffsetDateTime,
    ) -> Result<(ChargeOutcome, bool), AuditError> {
        let (_parts, part) = self.claim_counters(tenant, charges)?;
        RunLimits::charge_sync_deferred(&*part, decision_id, charges, at)
    }

    fn sync_file(&self) -> Option<&std::path::Path> {
        None
    }

    fn refund(
        &self,
        tenant: &TenantId,
        decision_id: &str,
        at: OffsetDateTime,
    ) -> Result<u64, AuditError> {
        RunLimits::refund(&*self.part(tenant)?, decision_id, at)
    }

    fn window_used(
        &self,
        tenant: &TenantId,
        windows: &[WindowCharge],
    ) -> Result<Vec<u64>, AuditError> {
        RunLimits::window_used(&*self.part(tenant)?, windows)
    }

    fn charge_windowed(
        &self,
        tenant: &TenantId,
        decision_id: &str,
        charges: &[Charge],
        windows: &[WindowCharge],
        at: OffsetDateTime,
        defer: bool,
    ) -> Result<(ChargeOutcome, bool), AuditError> {
        let (_parts, part) = self.claim_counters(tenant, charges)?;
        RunLimits::charge_windowed(&*part, decision_id, charges, windows, at, defer)
    }

    fn record_hop_limits(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        limits: &[HopLimit],
    ) -> Result<(), AuditError> {
        let (_parts, part) = self.claim(tenant, |p| {
            Ok(p.hop_limits
                .lock()?
                .contains_key(lease)
                .then(|| lease.0.clone()))
        })?;
        RunLimits::record_hop_limits(&*part, lease, limits)
    }

    fn hop_limits(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
    ) -> Result<Option<Vec<HopLimit>>, AuditError> {
        RunLimits::hop_limits(&*self.part(tenant)?, lease)
    }

    fn budget_summary(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
    ) -> Result<Vec<CounterSummary>, AuditError> {
        RunLimits::budget_summary(&*self.part(tenant)?, lease)
    }
}

impl StoreRetention for MemoryLeaseStore {
    fn prune_sessions(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
        retention: time::Duration,
        max_rows: usize,
    ) -> Result<SessionPrune, AuditError> {
        self.part(tenant)?.prune_sessions(now, retention, max_rows)
    }

    fn prune_leases(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
        retention: time::Duration,
        max_rows: usize,
    ) -> Result<LeasePrune, AuditError> {
        self.part(tenant)?.prune_leases(now, retention, max_rows)
    }

    fn prune_run_state(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
        retention: time::Duration,
        max_rows: usize,
    ) -> Result<RunStatePrune, AuditError> {
        self.part(tenant)?.prune_run_state(now, retention, max_rows)
    }

    fn prune_user_windows(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
        retention: time::Duration,
        max_rows: usize,
    ) -> Result<WindowPrune, AuditError> {
        self.part(tenant)?
            .prune_user_windows(now, retention, max_rows)
    }
}

impl LeaseTreeIn for MemoryLeaseStore {
    fn get(&self, tenant: &TenantId, lease: &LeaseId) -> Result<Option<LeaseRow>, AuditError> {
        self.part(tenant)?.get(lease)
    }

    fn rows(
        &self,
        tenant: &TenantId,
        leases: &[&LeaseId],
    ) -> Result<BTreeMap<LeaseId, LeaseRow>, AuditError> {
        let part = self.part(tenant)?;
        let rows = part.rows.lock()?;
        Ok(leases
            .iter()
            .filter_map(|l| rows.get(*l).map(|r| ((*l).clone(), r.clone())))
            .collect())
    }

    fn expires_at(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
    ) -> Result<Option<OffsetDateTime>, AuditError> {
        Ok(self.part(tenant)?.get(lease)?.map(|r| r.expires_at))
    }

    fn parents(
        &self,
        tenant: &TenantId,
        leases: &[&LeaseId],
    ) -> Result<BTreeMap<LeaseId, Option<LeaseId>>, AuditError> {
        let part = self.part(tenant)?;
        let rows = part.rows.lock()?;
        Ok(leases
            .iter()
            .filter_map(|l| rows.get(*l).map(|r| ((*l).clone(), r.parent.clone())))
            .collect())
    }

    fn subtree(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        max_nodes: usize,
    ) -> Result<Option<LeaseSubtree>, AuditError> {
        self.part(tenant)?.subtree(lease, max_nodes)
    }
}

impl crate::replay::ReplayStore for MemoryLeaseStore {
    fn use_all_once(
        &self,
        keys: &[(&str, i64)],
        now: i64,
        capacity: usize,
    ) -> Result<crate::replay::ReplayOutcome, AuditError> {
        self.used_credentials
            .use_all_once(&TenantId::default_tenant(), keys, now, capacity)
    }

    fn replay_markers(&self) -> Result<usize, AuditError> {
        self.used_credentials.len()
    }

    fn is_used(&self, key: &str, now: i64) -> Result<bool, AuditError> {
        self.used_credentials.is_used(key, now)
    }

    fn use_all_once_for(
        &self,
        tenant: &TenantId,
        keys: &[(&str, i64)],
        now: i64,
        capacity: usize,
    ) -> Result<crate::replay::ReplayOutcome, AuditError> {
        self.used_credentials
            .use_all_once(tenant, keys, now, capacity)
    }

    fn live_markers_of(
        &self,
        tenant: &TenantId,
        now: i64,
    ) -> Result<Vec<(i64, usize)>, AuditError> {
        self.used_credentials.live_of(tenant, now)
    }
}

impl crate::delegated_keys::DelegatedKeysIn for MemoryLeaseStore {
    fn insert_delegated_key(
        &self,
        tenant: &TenantId,
        row: &crate::delegated_keys::DelegatedKeyRow,
    ) -> Result<bool, AuditError> {
        self.delegated_keys.insert_delegated_key(tenant, row)
    }

    fn delegated_key(
        &self,
        tenant: &TenantId,
        kid: &str,
    ) -> Result<Option<crate::delegated_keys::DelegatedKeyRow>, AuditError> {
        self.delegated_keys.delegated_key(tenant, kid)
    }

    fn delegated_keys_in_force(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
    ) -> Result<Vec<crate::delegated_keys::DelegatedKeyRow>, AuditError> {
        self.delegated_keys.delegated_keys_in_force(tenant, now)
    }

    fn withdraw_delegated_keys(
        &self,
        tenant: &TenantId,
        at: OffsetDateTime,
    ) -> Result<Vec<String>, AuditError> {
        self.delegated_keys.withdraw_delegated_keys(tenant, at)
    }
}

/// Its keys live and end with the process, and are stored nowhere.
impl crate::hmac_keys::RunLimitKeysIn for MemoryLeaseStore {
    fn sealed_run_limit_keys(&self) -> Result<Option<[String; 3]>, AuditError> {
        Ok(None)
    }

    fn replace_run_limit_keys(
        &self,
        _before: &[String; 3],
        _now: &[String; 3],
    ) -> Result<bool, AuditError> {
        Ok(false)
    }
}

impl crate::key_rows::KeyRowsIn for MemoryLeaseStore {
    fn insert_key_row(
        &self,
        tenant: &TenantId,
        row: &crate::key_rows::KeyRow,
    ) -> Result<bool, AuditError> {
        self.key_rows.insert_key_row(tenant, row)
    }

    fn key_row(
        &self,
        tenant: &TenantId,
        id: &str,
    ) -> Result<Option<crate::key_rows::KeyRow>, AuditError> {
        self.key_rows.key_row(tenant, id)
    }

    fn key_rows(&self, tenant: &TenantId) -> Result<Vec<crate::key_rows::KeyRow>, AuditError> {
        self.key_rows.key_rows(tenant)
    }

    fn activate_spare(
        &self,
        tenant: &TenantId,
        id: &str,
        node: &str,
        epoch: u64,
    ) -> Result<bool, AuditError> {
        self.key_rows.activate_spare(tenant, id, node, epoch)
    }

    fn retire_key_row(
        &self,
        tenant: &TenantId,
        id: &str,
        at: OffsetDateTime,
    ) -> Result<bool, AuditError> {
        self.key_rows.retire_key_row(tenant, id, at)
    }

    fn retire_spare_row(
        &self,
        tenant: &TenantId,
        id: &str,
        at: OffsetDateTime,
    ) -> Result<bool, AuditError> {
        self.key_rows.retire_spare_row(tenant, id, at)
    }

    fn replace_wrapped_key(
        &self,
        tenant: &TenantId,
        id: &str,
        before: &[u8],
        now: &crate::key_rows::Rewrapped,
    ) -> Result<bool, AuditError> {
        self.key_rows.replace_wrapped_key(tenant, id, before, now)
    }

    fn values_sealed_at(&self, tenant: &TenantId) -> Result<Option<OffsetDateTime>, AuditError> {
        self.key_rows.values_sealed_at(tenant)
    }
}

#[cfg(any(test, feature = "testing"))]
impl crate::key_rows::SetValuesSealed for MemoryLeaseStore {
    fn set_values_sealed_at_for_tests(
        &self,
        tenant: &TenantId,
        at: Option<OffsetDateTime>,
    ) -> Result<(), AuditError> {
        self.key_rows.set_values_sealed_at_for_tests(tenant, at)
    }
}

impl crate::console::ConsoleSessionStore for MemoryLeaseStore {
    fn console_sign_in_counters(&self) -> Result<crate::console::SignInCounters, AuditError> {
        self.console.sign_in_counters()
    }

    fn console_create_session(
        &self,
        session: &crate::console::ConsoleSession,
        limits: &crate::console::ConsoleLimits,
        now: i64,
    ) -> Result<crate::console::SessionPut, AuditError> {
        self.console.create_session(session, limits, now)
    }

    fn console_finish_sign_in(
        &self,
        sign_in: &crate::console::ConsoleSignIn,
        session: &crate::console::ConsoleSession,
        rule: Option<&crate::console_accounts::AccountRule<'_>>,
        limits: &crate::console::ConsoleLimits,
        now: i64,
    ) -> Result<crate::console::SessionPut, AuditError> {
        self.console
            .finish_sign_in(sign_in, session, rule, limits, now)
    }

    fn console_touch_session(
        &self,
        id_sha256: &[u8; 32],
        limits: &crate::console::ConsoleLimits,
        now: i64,
    ) -> Result<Option<crate::console::ConsoleSession>, AuditError> {
        self.console.touch_session(id_sha256, limits, now)
    }

    fn console_peek_session(
        &self,
        id_sha256: &[u8; 32],
        limits: &crate::console::ConsoleLimits,
        now: i64,
    ) -> Result<Option<crate::console::ConsoleSession>, AuditError> {
        self.console.peek_session(id_sha256, limits, now)
    }

    fn console_delete_session(&self, id_sha256: &[u8; 32]) -> Result<bool, AuditError> {
        self.console.delete_session(id_sha256)
    }

    fn console_step_up_session(
        &self,
        id_sha256: &[u8; 32],
        sign_in: &crate::console::ConsoleSignIn,
        up: &crate::console::StepUpRequest<'_>,
        rule: Option<&crate::console_accounts::AccountRule<'_>>,
        limits: &crate::console::ConsoleLimits,
        now: i64,
    ) -> Result<crate::console::StepUp, AuditError> {
        self.console
            .step_up_session(id_sha256, sign_in, up, rule, limits, now)
    }

    fn console_undo_step_up(
        &self,
        id_sha256: &[u8; 32],
        up: &crate::console::StepUpRequest<'_>,
        undo: &crate::console::StepUpUndo,
    ) -> Result<bool, AuditError> {
        self.console.undo_step_up(id_sha256, up, undo)
    }

    fn console_revoke_subject(
        &self,
        issuer: &str,
        subject: &str,
        limits: &crate::console::ConsoleLimits,
        now: i64,
    ) -> Result<crate::console::ConsoleRevoke, AuditError> {
        self.console.revoke_subject(issuer, subject, limits, now)
    }

    fn console_revoke_all(
        &self,
        limits: &crate::console::ConsoleLimits,
        now: i64,
    ) -> Result<crate::console::ConsoleRevoke, AuditError> {
        self.console.revoke_all(limits, now)
    }

    fn console_apply_join_settings(
        &self,
        settings: Option<&crate::console_accounts::JoinSettings>,
        limits: &crate::console::ConsoleLimits,
        now: i64,
    ) -> Result<Option<crate::console::ConsoleRevoke>, AuditError> {
        self.console.apply_join_settings(settings, limits, now)
    }

    fn console_live_sessions(
        &self,
        limits: &crate::console::ConsoleLimits,
        now: i64,
    ) -> Result<usize, AuditError> {
        self.console.live_sessions(limits, now)
    }

    fn console_prune(
        &self,
        limits: &crate::console::ConsoleLimits,
        now: i64,
        max_rows: usize,
    ) -> Result<crate::console::ConsolePrune, AuditError> {
        self.console.prune(limits, now, max_rows)
    }
}

impl MemoryLeaseStore {
    fn account_write<R>(
        &self,
        f: impl Fn(&mut dyn crate::console_accounts::AccountRows) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        self.console.account_write(f)
    }

    fn account_read<R>(
        &self,
        f: impl Fn(&mut dyn crate::console_accounts::AccountRows) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        self.console.account_read(f)
    }
}

crate::console_accounts::impl_console_account_store!(MemoryLeaseStore);

/// The retention passes of one tenant's part ([`StoreRetention`], which the store forwards).
impl MemoryTenant {
    fn prune_sessions(
        &self,
        now: OffsetDateTime,
        retention: time::Duration,
        max_rows: usize,
    ) -> Result<SessionPrune, AuditError> {
        use std::ops::Bound;
        let max_rows = max_rows.max(1);
        // The lock order of `record_session`: rows, then sessions.
        let rows = self.rows.lock()?;
        let mut sessions = self.sessions.lock()?;
        let mut cursor = self.session_cursor.lock()?;
        let start = match cursor.take() {
            Some(key) => Bound::Excluded(key),
            None => Bound::Unbounded,
        };
        let seen: Vec<((String, String), bool)> = sessions
            .range((start, Bound::Unbounded))
            .take(max_rows)
            .map(|(key, (chain, _))| {
                let prunable = session_prunable(rows.get(chain), now, retention);
                (key.clone(), prunable)
            })
            .collect();
        let wrapped = seen.len() < max_rows;
        if !wrapped {
            *cursor = seen.last().map(|(key, _)| key.clone());
        }
        let mut pruned = 0;
        for (key, prunable) in &seen {
            if *prunable && sessions.remove(key).is_some() {
                pruned += 1;
            }
        }
        Ok(SessionPrune {
            examined: seen.len() as u64,
            pruned,
            wrapped,
        })
    }

    fn prune_leases(
        &self,
        now: OffsetDateTime,
        retention: time::Duration,
        max_rows: usize,
    ) -> Result<LeasePrune, AuditError> {
        // The rows lock is held for the whole pass (the memory store's transaction); every
        // other lock is taken under it, one at a time, as everywhere else in this store.
        let mut rows = self.rows.lock()?;
        let mut state = self.lease_prune.lock()?;
        let mut ops = MemoryPrune {
            store: self,
            rows: &mut rows,
        };
        let pass = prune_pass(&mut ops, &mut state, now, retention, max_rows);
        if pass.is_err() {
            state.abandon_sweep();
        }
        pass
    }

    fn prune_run_state(
        &self,
        now: OffsetDateTime,
        retention: time::Duration,
        max_rows: usize,
    ) -> Result<RunStatePrune, AuditError> {
        use std::ops::Bound;
        fn after<K: Ord + Clone>(k: &Option<K>) -> (Bound<K>, Bound<K>) {
            match k {
                Some(k) => (Bound::Excluded(k.clone()), Bound::Unbounded),
                None => (Bound::Unbounded, Bound::Unbounded),
            }
        }
        let max_rows = max_rows.max(1);
        // The rows lock is held for the whole pass (the memory store's transaction); budgets
        // and approvals are taken under it, one at a time, in the order used elsewhere.
        let rows = self.rows.lock()?;
        let known = |lease: &str| rows.contains_key(&LeaseId::new(lease));
        let mut cursor = self.run_state_cursor.lock()?;
        let mut out = RunStatePrune::default();
        let mut budget = max_rows;
        while budget > 0 {
            match cursor.clone() {
                RunStateCursor::Charges(from) => {
                    let mut b = self.budgets.lock()?;
                    let window: Vec<String> = b
                        .log
                        .range(after(&from))
                        .take(budget)
                        .map(|(d, _)| d.clone())
                        .collect();
                    for d in &window {
                        let entry = &b.log[d];
                        let lease_known = entry.charges.iter().any(|c| known(&c.counter.lease));
                        let last = entry.refunded_at.map_or(entry.at, |r| r.max(entry.at));
                        if !run_state_prunable(lease_known, last, now, retention) {
                            continue;
                        }
                        let entry = b.log.remove(d).expect("in the window");
                        if entry.refunded_at.is_none() {
                            // As if its rows were deleted: it no longer holds its values.
                            for c in &entry.charges {
                                if c.counter.kind == DISTINCT_VALUE_KIND {
                                    if let Some(n) = b.holders.get_mut(&c.counter) {
                                        *n = n.saturating_sub(1);
                                        if *n == 0 {
                                            b.holders.remove(&c.counter);
                                        }
                                    }
                                }
                            }
                        }
                        out.pruned_charges += 1;
                    }
                    out.examined += window.len() as u64;
                    if window.len() < budget {
                        *cursor = RunStateCursor::Counters(None);
                    } else {
                        *cursor = RunStateCursor::Charges(window.last().cloned());
                    }
                    budget -= window.len();
                }
                RunStateCursor::Counters(from) => {
                    let mut b = self.budgets.lock()?;
                    let logged: BTreeSet<&str> = b
                        .log
                        .values()
                        .flat_map(|e| &e.charges)
                        .map(|c| c.counter.lease.as_str())
                        .collect();
                    let window: Vec<(CounterKey, bool)> = b
                        .counters
                        .range(after(&from))
                        .take(budget)
                        .map(|(k, _)| {
                            (
                                k.clone(),
                                !known(&k.lease) && !logged.contains(k.lease.as_str()),
                            )
                        })
                        .collect();
                    drop(logged);
                    for (k, prunable) in &window {
                        if *prunable && b.counters.remove(k).is_some() {
                            b.holders.remove(k);
                            out.pruned_counters += 1;
                        }
                    }
                    out.examined += window.len() as u64;
                    if window.len() < budget {
                        *cursor = RunStateCursor::Approvals(None);
                    } else {
                        *cursor = RunStateCursor::Counters(window.last().map(|(k, _)| k.clone()));
                    }
                    budget -= window.len();
                }
                RunStateCursor::Approvals(from) => {
                    let mut approvals = self.approvals.lock()?;
                    let window: Vec<(String, bool)> = approvals
                        .range(after(&from))
                        .take(budget)
                        .map(|(id, (_, a))| {
                            let lease_known =
                                rows.contains_key(&a.lease) || rows.contains_key(&a.chain_id);
                            let prunable = run_state_prunable(
                                lease_known,
                                approval_last_touched(a),
                                now,
                                retention,
                            );
                            (id.clone(), prunable)
                        })
                        .collect();
                    for (id, prunable) in &window {
                        if *prunable && approvals.remove(id).is_some() {
                            out.pruned_approvals += 1;
                        }
                    }
                    out.examined += window.len() as u64;
                    if window.len() < budget {
                        *cursor = RunStateCursor::default();
                        out.wrapped = true;
                        break;
                    }
                    *cursor = RunStateCursor::Approvals(window.last().map(|(id, _)| id.clone()));
                    budget -= window.len();
                }
            }
        }
        Ok(out)
    }

    fn prune_user_windows(
        &self,
        now: OffsetDateTime,
        retention: time::Duration,
        max_rows: usize,
    ) -> Result<WindowPrune, AuditError> {
        let max_rows = max_rows.max(1);
        let mut b = self.budgets.lock()?;
        let gone: Vec<WindowKey> = b
            .windows
            .keys()
            .filter(|k| window_prunable(k.end(), now, retention))
            .take(max_rows)
            .cloned()
            .collect();
        for k in &gone {
            b.windows.remove(k);
        }
        let mut pruned_charges = 0u64;
        b.window_log.retain(|_, (charges, _)| {
            let before = charges.len();
            charges.retain(|(k, _)| !window_prunable(k.end(), now, retention));
            pruned_charges += (before - charges.len()) as u64;
            !charges.is_empty()
        });
        Ok(WindowPrune {
            pruned_windows: gone.len() as u64,
            pruned_charges,
            wrapped: gone.len() < max_rows,
        })
    }
}

//! What the server holds back in memory when the undo of an unrecorded change fails.
//!
//! Some routes change the lease store first and append the record after: an issuance
//! registers the new lease, a renewal moves the expiry, an approval decision grants, a gated
//! call stores its pending approval. When the append fails, the change is undone (the lease
//! revoked, the old expiry put back, the approval removed). On a failing disk the undo can
//! fail too, and then the store keeps a change the audit log does not show. The undo is
//! tried a few times ([`retry_undo`]); if it still fails, the change is refused here, in
//! memory, without another write:
//!
//! - a lease whose revocation failed is refused as `lease_revoked` by every lease check
//!   ([`Pipeline::check_leases`](super::Pipeline::check_leases), the renewal route and the
//!   approval read), until it expires or the server restarts;
//! - a lease whose renewal could not be undone is refused as `lease_expired` from its old
//!   expiry on, until a later renewal of it is recorded, it reaches the expiry it was given,
//!   or the server restarts;
//! - an approval whose grant or request could not be recorded is refused when a call takes
//!   it, and cannot be decided, until it expires or the server restarts. A grant whose
//!   decision ended with neither its record nor a failed append (a panic or an early return
//!   between the store's grant and the append) is held the same way, with no undo tried.
//!
//! Every such failure is logged at error level with the id and the store's error, counted in
//! `undo_failed_total{kind}`, and shown on `/readyz` as `degraded` while a hold is in force.
//!
//! Two holds are also taken before the change, so that nothing can use it before its record
//! is in: a renewal is held at the old expiry until its record is appended, and a call that
//! takes an approval whose grant is still being recorded waits for that record (at most
//! `[audit] append_timeout_seconds`) and is refused if it did not go in.
//!
//! The holds live in this process only. A restart, or a standby that takes over, does not
//! have them: the operator revokes such a lease with `POST /admin/leases/revoke`, and an
//! approval expires on its own (see the error log for each id).

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use attenuo_audit::AuditError;
use attenuo_core::LeaseId;
use time::OffsetDateTime;

use super::pipeline::{REASON_LEASE_EXPIRED, REASON_LEASE_REVOKED};
use crate::metrics::Metrics;

/// The pauses between the tries of an undo: three tries in all, about 30 ms. Long enough
/// for a lock or a pooled connection to come back, short enough that the request that
/// failed is not held up.
pub(crate) const UNDO_BACKOFF: [Duration; 2] =
    [Duration::from_millis(5), Duration::from_millis(25)];

/// How long a call that took an approval whose grant is still being recorded waits for that
/// record by default (`[audit] append_timeout_seconds` is used when the server is built).
pub(crate) const DEFAULT_DECIDE_WAIT: Duration = Duration::from_secs(10);

/// What an undo was for: the `kind` label of `undo_failed_total`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UndoKind {
    /// A pending approval whose `approval_request` record could not be written, removed.
    ApprovalRequest,
    /// An approval whose `approval_grant` record (a grant or a decline) could not be
    /// written, removed.
    ApprovalDecision,
    /// The lease of an issued token whose issuance record could not be written, revoked.
    LeaseIssue,
    /// A renewal whose `lease_renew` record could not be written, set back.
    LeaseRenew,
}

impl UndoKind {
    /// Every kind, in the order of [`crate::metrics::UNDO_KINDS`].
    #[cfg(test)]
    pub(crate) const ALL: [UndoKind; 4] = [
        UndoKind::ApprovalRequest,
        UndoKind::ApprovalDecision,
        UndoKind::LeaseIssue,
        UndoKind::LeaseRenew,
    ];

    /// The metric label.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            UndoKind::ApprovalRequest => "approval_request",
            UndoKind::ApprovalDecision => "approval_decision",
            UndoKind::LeaseIssue => "lease_issue",
            UndoKind::LeaseRenew => "lease_renew",
        }
    }
}

/// Run `undo` until it succeeds, at most `1 + backoff.len()` times, pausing `backoff[i]`
/// after try `i`. `Err` carries the last error and the number of tries.
pub(crate) fn retry_undo_with(
    backoff: &[Duration],
    mut undo: impl FnMut() -> Result<(), AuditError>,
) -> Result<(), (AuditError, usize)> {
    let mut tries = 0;
    loop {
        tries += 1;
        match undo() {
            Ok(()) => return Ok(()),
            Err(e) => match backoff.get(tries - 1) {
                Some(pause) => std::thread::sleep(*pause),
                None => return Err((e, tries)),
            },
        }
    }
}

/// [`retry_undo_with`] with [`UNDO_BACKOFF`]. Runs on the blocking pool, like the routes
/// that call it.
pub(crate) fn retry_undo(
    undo: impl FnMut() -> Result<(), AuditError>,
) -> Result<(), (AuditError, usize)> {
    retry_undo_with(&UNDO_BACKOFF, undo)
}

/// A lease refused here.
#[derive(Clone, Copy, Debug)]
struct LeaseHold {
    /// Refused from this time on; `None` refuses it at any time.
    from: Option<OffsetDateTime>,
    /// The lease reason the refusal carries.
    reason: &'static str,
    /// Forgotten after this time: the store refuses the lease by then by itself.
    until: OffsetDateTime,
    /// Left by an undo that failed (counted on `/readyz`), not only taken while a record
    /// is written.
    undo_failed: bool,
}

impl LeaseHold {
    /// Past `until` the store refuses the lease by itself, so the hold has nothing to add.
    fn refuses(&self, now: OffsetDateTime) -> bool {
        now < self.until && self.from.is_none_or(|from| now >= from)
    }
}

/// The hold a lease had before [`Quarantine::hold_renewal`], to put back with
/// [`Quarantine::restore`].
#[derive(Debug)]
pub(crate) struct PriorHold(Option<LeaseHold>);

/// An approval refused here.
#[derive(Clone, Copy, Debug)]
struct ApprovalHold {
    /// Forgotten after this time: the approval has expired by then.
    until: OffsetDateTime,
    /// Its removal failed (counted on `/readyz`), not only its record.
    undo_failed: bool,
}

/// How long after its `until` a hold is still kept before it is pruned. The store refuses
/// by itself from `until` on, so this only covers a clock that steps back a little.
const PRUNE_GRACE: time::Duration = time::Duration::minutes(5);

/// The holds, both maps under one lock.
#[derive(Debug, Default)]
struct Holds {
    leases: HashMap<LeaseId, LeaseHold>,
    approvals: HashMap<String, ApprovalHold>,
    /// The earliest `until` of a hold inserted since the last prune: nothing is due for
    /// pruning before it, so most calls do not walk the maps.
    earliest: Option<OffsetDateTime>,
}

impl Holds {
    fn len(&self) -> usize {
        self.leases.len() + self.approvals.len()
    }

    /// Note a hold that lasts until `until`, for [`prune`](Self::prune).
    fn added(&mut self, until: OffsetDateTime) {
        self.earliest = Some(self.earliest.map_or(until, |e| e.min(until)));
    }

    /// Forget the holds whose `until` passed more than [`PRUNE_GRACE`] before `now`.
    fn prune(&mut self, now: OffsetDateTime) {
        let kept = |until: OffsetDateTime| until.saturating_add(PRUNE_GRACE) > now;
        if self.earliest.is_none_or(kept) {
            return;
        }
        self.leases.retain(|_, h| kept(h.until));
        self.approvals.retain(|_, h| kept(h.until));
        self.earliest = self
            .leases
            .values()
            .map(|h| h.until)
            .chain(self.approvals.values().map(|h| h.until))
            .min();
    }
}

/// How many stripes [`Quarantine::renewal_lock`] spreads leases over.
const RENEWAL_STRIPES: usize = 64;

/// One stripe of the renewal locks: a flag and a condition variable, so that a renewal can
/// give up waiting for it after a deadline (a `Mutex` cannot).
#[derive(Debug, Default)]
struct Stripe {
    busy: Mutex<bool>,
    freed: Condvar,
}

/// A stripe taken by [`Quarantine::renewal_lock`]; dropping it frees the stripe.
#[derive(Debug)]
#[must_use = "the stripe is freed when this is dropped"]
pub(crate) struct RenewalGuard<'a>(&'a Stripe);

impl Drop for RenewalGuard<'_> {
    fn drop(&mut self) {
        *lock(&self.0.busy) = false;
        self.0.freed.notify_all();
    }
}

/// Where [`Quarantine`] calls its test hook.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HookPoint {
    /// In every write or read of the holds that takes the lock, after the lock is let go.
    AfterUnlock,
    /// In the pipeline, after a pending approval's request record failed, before its
    /// removal is tried.
    BeforeRequestUndo,
}

/// A test hook, called at each [`HookPoint`].
#[cfg(test)]
type Hook = std::sync::Arc<dyn Fn(HookPoint) + Send + Sync>;

/// The test hook of a [`Quarantine`], if one is set.
#[cfg(test)]
#[derive(Default)]
struct HookSlot(Mutex<Option<Hook>>);

#[cfg(test)]
impl std::fmt::Debug for HookSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HookSlot")
    }
}

/// The holds of this module. One per [`Pipeline`](super::Pipeline).
#[derive(Debug)]
pub(crate) struct Quarantine {
    holds: Mutex<Holds>,
    /// How many holds there are, written only while `holds` is locked: the lease check reads
    /// it before it takes the lock, so a server with no hold pays one atomic load per check.
    held: AtomicUsize,
    /// Renewals of one lease run one at a time (`routes::renew`), so that their holds do not
    /// overwrite each other.
    renewals: Box<[Stripe]>,
    /// Approvals whose grant is being recorded, by id, with how many deciders are at it.
    deciding: Mutex<HashMap<String, usize>>,
    decided: Condvar,
    /// `[audit] append_timeout_seconds`: the longest wait for a grant's record, and for a
    /// renewal lock.
    decide_wait: Duration,
    /// How many calls wait in [`await_decided`](Self::await_decided) now (tests watch it).
    waiting: AtomicUsize,
    /// How many renewals wait for [`renewal_lock`](Self::renewal_lock) now (tests watch it).
    renewals_waiting: AtomicUsize,
    #[cfg(test)]
    hook: HookSlot,
}

impl Default for Quarantine {
    fn default() -> Self {
        Self::new(DEFAULT_DECIDE_WAIT)
    }
}

/// Lock `m`, also when a thread panicked holding it: the maps hold no invariant a panic
/// can break halfway.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Quarantine {
    /// No holds; a call waits at most `decide_wait` for the record of a grant it took.
    pub(crate) fn new(decide_wait: Duration) -> Self {
        Self {
            holds: Mutex::default(),
            held: AtomicUsize::new(0),
            renewals: (0..RENEWAL_STRIPES).map(|_| Stripe::default()).collect(),
            deciding: Mutex::default(),
            decided: Condvar::new(),
            decide_wait,
            waiting: AtomicUsize::new(0),
            renewals_waiting: AtomicUsize::new(0),
            #[cfg(test)]
            hook: HookSlot::default(),
        }
    }

    /// Tests: call `hook` at each [`HookPoint`] from now on.
    #[cfg(test)]
    pub(crate) fn set_hook(&self, hook: impl Fn(HookPoint) + Send + Sync + 'static) {
        *lock(&self.hook.0) = Some(std::sync::Arc::new(hook));
    }

    /// Tests: run the hook, if one is set, at `at`. Not under any lock of this type.
    #[cfg(test)]
    pub(crate) fn run_hook(&self, at: HookPoint) {
        let hook = lock(&self.hook.0).clone();
        if let Some(h) = hook {
            h(at);
        }
    }

    /// Run `f` on the holds, pruned at `now`, and store their count before the lock is let
    /// go. With no hold at all (the count is 0) `f` is not run and `None` is returned, unless
    /// `write`.
    fn with_holds<R>(
        &self,
        now: OffsetDateTime,
        write: bool,
        f: impl FnOnce(&mut Holds) -> R,
    ) -> Option<R> {
        if !write && self.held.load(Ordering::Acquire) == 0 {
            return None;
        }
        let mut holds = lock(&self.holds);
        holds.prune(now);
        let r = f(&mut holds);
        self.held.store(holds.len(), Ordering::Release);
        drop(holds);
        #[cfg(test)]
        self.run_hook(HookPoint::AfterUnlock);
        Some(r)
    }

    /// Refuse `lease` (with `reason`) from `from` on (`None`: at once), until `until`. A hold
    /// already there is merged: the earlier `from`, the later `until`, the revocation over
    /// the expiry. Returns the hold that was there.
    fn hold_lease(&self, lease: &LeaseId, hold: LeaseHold, now: OffsetDateTime) -> PriorHold {
        let prior = self.with_holds(now, true, |holds| {
            let prior = holds.leases.get(lease).copied();
            let merged = match prior {
                None => hold,
                Some(old) => LeaseHold {
                    from: match (old.from, hold.from) {
                        (Some(a), Some(b)) => Some(a.min(b)),
                        _ => None,
                    },
                    reason: if old.reason == REASON_LEASE_REVOKED {
                        old.reason
                    } else {
                        hold.reason
                    },
                    until: old.until.max(hold.until),
                    undo_failed: old.undo_failed || hold.undo_failed,
                },
            };
            holds.added(merged.until);
            holds.leases.insert(lease.clone(), merged);
            prior
        });
        PriorHold(prior.flatten())
    }

    /// The lease of a token that was never answered, whose revocation failed: refused as
    /// `lease_revoked` at once, until `until` (the token's expiry).
    pub(crate) fn hold_unrevoked(
        &self,
        lease: &LeaseId,
        until: OffsetDateTime,
        now: OffsetDateTime,
    ) {
        let _prior = self.hold_lease(
            lease,
            LeaseHold {
                from: None,
                reason: REASON_LEASE_REVOKED,
                until,
                undo_failed: true,
            },
            now,
        );
    }

    /// The lock that makes renewals of `lease` run one at a time: taken by the renewal route
    /// around its read, store write, append, undo and hold changes, on the blocking thread.
    /// Leases share 64 stripes. A renewal waits for it at most `decide_wait` (`[audit]
    /// append_timeout_seconds`, as long as a stalled append makes it wait), and gets `None`
    /// once that has run out: so a stalled audit log does not queue renewals of one lease,
    /// or of the leases on its stripe, without bound.
    pub(crate) fn renewal_lock(&self, lease: &LeaseId) -> Option<RenewalGuard<'_>> {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        lease.0.hash(&mut h);
        // The remainder is below the stripe count, so it fits a usize.
        let n = self.renewals.len() as u64;
        let stripe = &self.renewals[usize::try_from(h.finish() % n).unwrap_or(0)];
        let mut busy = lock(&stripe.busy);
        if *busy {
            let deadline = Instant::now() + self.decide_wait;
            self.renewals_waiting.fetch_add(1, Ordering::AcqRel);
            while *busy {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                busy = stripe
                    .freed
                    .wait_timeout(busy, left)
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .0;
            }
            self.renewals_waiting.fetch_sub(1, Ordering::AcqRel);
            if *busy {
                return None;
            }
        }
        *busy = true;
        Some(RenewalGuard(stripe))
    }

    /// Tests: how many renewals wait for their lease's renewal lock now.
    #[cfg(test)]
    pub(crate) fn renewals_waiting(&self) -> usize {
        self.renewals_waiting.load(Ordering::Acquire)
    }

    /// A renewal about to be written: refused as `lease_expired` from `previous` (the expiry
    /// the record does not move yet) until `renewed_to`. Released by
    /// [`release_renewal`](Self::release_renewal) once its record is in, put back as it was
    /// by [`restore`](Self::restore) once it was undone, and kept, marked failed, by
    /// [`renewal_undo_failed`](Self::renewal_undo_failed). The caller holds
    /// [`renewal_lock`](Self::renewal_lock) for the lease from here to the release.
    #[must_use = "the hold that was there, to put back if the renewal is undone"]
    pub(crate) fn hold_renewal(
        &self,
        lease: &LeaseId,
        previous: OffsetDateTime,
        renewed_to: OffsetDateTime,
        now: OffsetDateTime,
    ) -> PriorHold {
        self.hold_lease(
            lease,
            LeaseHold {
                from: Some(previous),
                reason: REASON_LEASE_EXPIRED,
                until: renewed_to,
                undo_failed: false,
            },
            now,
        )
    }

    /// The renewal held by [`hold_renewal`](Self::hold_renewal) could not be undone: the hold
    /// stays, now counted on `/readyz`.
    pub(crate) fn renewal_undo_failed(
        &self,
        lease: &LeaseId,
        previous: OffsetDateTime,
        renewed_to: OffsetDateTime,
        now: OffsetDateTime,
    ) {
        let _prior = self.hold_lease(
            lease,
            LeaseHold {
                from: Some(previous),
                reason: REASON_LEASE_EXPIRED,
                until: renewed_to,
                undo_failed: true,
            },
            now,
        );
    }

    /// A renewal of `lease` is recorded: the store's expiry is covered by a record again, so
    /// an expiry hold on it goes. A revocation hold stays.
    pub(crate) fn release_renewal(&self, lease: &LeaseId, now: OffsetDateTime) {
        self.with_holds(now, true, |holds| {
            if holds
                .leases
                .get(lease)
                .is_some_and(|h| h.reason == REASON_LEASE_EXPIRED)
            {
                holds.leases.remove(lease);
            }
        });
    }

    /// A renewal held by [`hold_renewal`](Self::hold_renewal) was undone: the hold of `lease`
    /// is what it was before (an earlier renewal that could not be undone stays held). A
    /// revocation hold taken meanwhile stays.
    pub(crate) fn restore(&self, lease: &LeaseId, prior: PriorHold, now: OffsetDateTime) {
        self.with_holds(now, true, |holds| {
            if holds
                .leases
                .get(lease)
                .is_some_and(|h| h.reason == REASON_LEASE_REVOKED)
            {
                return;
            }
            match prior.0 {
                Some(h) => {
                    holds.added(h.until);
                    holds.leases.insert(lease.clone(), h)
                }
                None => holds.leases.remove(lease),
            };
        });
    }

    /// The first lease of `leases` held at `now`, as the store would answer it: the reason
    /// (`lease_revoked` before `lease_expired`) and a diagnostic with the ids, worded as the
    /// store's. That the server holds them (the store keeps a change its audit record does
    /// not show) is logged, never answered.
    pub(crate) fn lease_refusal(
        &self,
        leases: &[&LeaseId],
        now: OffsetDateTime,
    ) -> Option<(&'static str, Vec<String>)> {
        let mut refused: Vec<(&'static str, String)> = self
            .with_holds(now, false, |holds| {
                leases
                    .iter()
                    .filter_map(|l| {
                        holds
                            .leases
                            .get(*l)
                            .filter(|h| h.refuses(now))
                            .map(|h| (h.reason, l.0.clone()))
                    })
                    .collect()
            })
            .unwrap_or_default();
        if refused.is_empty() {
            return None;
        }
        let reason = if refused.iter().any(|(r, _)| *r == REASON_LEASE_REVOKED) {
            REASON_LEASE_REVOKED
        } else {
            REASON_LEASE_EXPIRED
        };
        refused.retain(|(r, _)| *r == reason);
        let ids = refused
            .iter()
            .map(|(_, l)| l.as_str())
            .collect::<Vec<_>>()
            .join(",");
        tracing::warn!(
            reason,
            leases = %ids,
            "lease refused: held by this server, since the store keeps a change its audit \
             record does not show"
        );
        let what = if reason == REASON_LEASE_REVOKED {
            "revoked"
        } else {
            "expired"
        };
        Some((reason, vec![format!("{what} leases: {ids}")]))
    }

    /// Whether `lease` is held at `now` (the admin lease views).
    pub(crate) fn lease_held(&self, lease: &LeaseId, now: OffsetDateTime) -> bool {
        self.with_holds(now, false, |holds| {
            holds.leases.get(lease).is_some_and(|h| h.refuses(now))
        })
        .unwrap_or(false)
    }

    /// Refuse approval `id` until `until` (its expiry): its grant or request was not
    /// recorded. `undo_failed` when its removal failed too.
    pub(crate) fn hold_approval(
        &self,
        id: &str,
        until: OffsetDateTime,
        undo_failed: bool,
        now: OffsetDateTime,
    ) {
        self.with_holds(now, true, |holds| {
            let hold = holds
                .approvals
                .entry(id.to_owned())
                .or_insert(ApprovalHold { until, undo_failed });
            hold.until = hold.until.max(until);
            hold.undo_failed |= undo_failed;
            holds.added(until);
        });
    }

    /// Whether approval `id` is held at `now`.
    pub(crate) fn approval_held(&self, id: &str, now: OffsetDateTime) -> bool {
        self.with_holds(now, false, |holds| {
            holds.approvals.get(id).is_some_and(|h| h.until > now)
        })
        .unwrap_or(false)
    }

    /// Whether a hold left by an undo that failed is still in force at `now` (`/readyz`).
    pub(crate) fn undo_failed(&self, now: OffsetDateTime) -> bool {
        self.with_holds(now, false, |holds| {
            holds
                .leases
                .values()
                .any(|h| h.undo_failed && h.until > now)
                || holds
                    .approvals
                    .values()
                    .any(|h| h.undo_failed && h.until > now)
        })
        .unwrap_or(false)
    }

    /// Tests: how many holds the fast path counts.
    #[cfg(test)]
    pub(crate) fn held_count(&self) -> usize {
        self.held.load(Ordering::Acquire)
    }

    /// A grant of approval `id` is about to be written: a call that takes it waits until the
    /// returned guard is dropped ([`await_decided`](Self::await_decided)). Once the grant is
    /// in the store, [`Deciding::granted`] arms the guard; [`Deciding::recorded`] once its
    /// record is in, or [`Deciding::undone`] once a failed append was dealt with. An armed
    /// guard dropped with neither (an early return, a panic) holds the approval before it
    /// wakes the waiting calls, and logs and counts that like a failed undo.
    pub(crate) fn begin_decide<'a>(&'a self, id: &str, metrics: &'a Metrics) -> Deciding<'a> {
        *lock(&self.deciding).entry(id.to_owned()).or_insert(0) += 1;
        Deciding {
            quarantine: self,
            metrics,
            id: id.to_owned(),
            armed: None,
            settled: false,
        }
    }

    /// Wait until no grant of approval `id` is being recorded, at most
    /// `decide_wait` (see [`new`](Self::new)). `false` when the wait ran out.
    pub(crate) fn await_decided(&self, id: &str) -> bool {
        let deadline = Instant::now() + self.decide_wait;
        let mut deciding = lock(&self.deciding);
        if !deciding.contains_key(id) {
            return true;
        }
        self.waiting.fetch_add(1, Ordering::AcqRel);
        let settled = loop {
            if !deciding.contains_key(id) {
                break true;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break false;
            }
            deciding = self
                .decided
                .wait_timeout(deciding, left)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        };
        self.waiting.fetch_sub(1, Ordering::AcqRel);
        settled
    }

    /// Tests: how many calls wait for a grant's record now.
    #[cfg(test)]
    pub(crate) fn waiting(&self) -> usize {
        self.waiting.load(Ordering::Acquire)
    }

    /// Tests: how many grants are being recorded now.
    #[cfg(test)]
    pub(crate) fn deciding_count(&self) -> usize {
        lock(&self.deciding).values().sum()
    }
}

/// A grant being recorded ([`Quarantine::begin_decide`]); dropping it ends the wait of the
/// calls that took the approval meanwhile.
#[derive(Debug)]
pub(crate) struct Deciding<'a> {
    quarantine: &'a Quarantine,
    metrics: &'a Metrics,
    id: String,
    /// Set once the grant is in the store: the approval's expiry and the time of the grant.
    armed: Option<(OffsetDateTime, OffsetDateTime)>,
    /// The grant was recorded, or its failed append was dealt with by the route.
    settled: bool,
}

impl Deciding<'_> {
    /// The grant is in the store; it expires at `expires_at`.
    pub(crate) fn granted(&mut self, expires_at: OffsetDateTime, now: OffsetDateTime) {
        self.armed = Some((expires_at, now));
    }

    /// The grant's record is in the log.
    pub(crate) fn recorded(&mut self) {
        self.settled = true;
    }

    /// The grant's record failed and the route removed the approval, or held it and
    /// counted the failed removal itself.
    pub(crate) fn undone(&mut self) {
        self.settled = true;
    }
}

impl Drop for Deciding<'_> {
    fn drop(&mut self) {
        if let (Some((until, now)), false) = (self.armed, self.settled) {
            // A grant in the store with no record and no undo tried: never let a waiting
            // call use it. Shown like a failed undo, since the store keeps it.
            self.quarantine.hold_approval(&self.id, until, true, now);
            self.metrics.undo_failed(UndoKind::ApprovalDecision);
            tracing::error!(
                approval = %self.id,
                expires_at = %until,
                "an approval grant ended with neither its audit record nor an undo; it is \
                 refused in memory until it expires or the server restarts"
            );
        }
        let mut deciding = lock(&self.quarantine.deciding);
        if let Some(n) = deciding.get_mut(&self.id) {
            *n -= 1;
            if *n == 0 {
                deciding.remove(&self.id);
            }
        }
        drop(deciding);
        self.quarantine.decided.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(s: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000 + s).unwrap()
    }

    #[test]
    fn an_undo_is_tried_again_and_then_given_up() {
        let mut calls = 0;
        let r = retry_undo_with(&[Duration::ZERO, Duration::ZERO], || {
            calls += 1;
            if calls < 2 {
                Err(AuditError::Storage("disk".into()))
            } else {
                Ok(())
            }
        });
        assert!(r.is_ok());
        assert_eq!(calls, 2);

        let mut calls = 0;
        let r = retry_undo_with(&[Duration::ZERO, Duration::ZERO], || {
            calls += 1;
            Err(AuditError::Storage(format!("disk {calls}")))
        });
        let (e, tries) = r.unwrap_err();
        assert_eq!(tries, 3);
        assert_eq!(calls, 3);
        assert!(e.to_string().contains("disk 3"), "{e}");
        assert_eq!(UNDO_BACKOFF.len(), 2);
    }

    #[test]
    fn the_kinds_are_the_metric_labels() {
        for (k, label) in UndoKind::ALL.iter().zip(crate::metrics::UNDO_KINDS) {
            assert_eq!(k.as_str(), label);
        }
        assert_eq!(UndoKind::ALL.len(), crate::metrics::UNDO_KINDS.len());
    }

    #[test]
    fn a_lease_whose_revocation_failed_is_refused_until_it_expires() {
        let q = Quarantine::default();
        let (a, b) = (LeaseId::new("a"), LeaseId::new("b"));
        assert!(q.lease_refusal(&[&a, &b], t(0)).is_none());
        assert!(!q.undo_failed(t(0)));
        q.hold_unrevoked(&b, t(100), t(0));
        let (reason, detail) = q.lease_refusal(&[&a, &b], t(1)).unwrap();
        assert_eq!(reason, REASON_LEASE_REVOKED);
        // Worded as the store would answer: nothing of the hold.
        assert_eq!(detail, ["revoked leases: b"]);
        assert!(q.lease_refusal(&[&a], t(1)).is_none());
        assert!(q.undo_failed(t(1)));
        // A renewal never lifts a revocation hold.
        q.release_renewal(&b, t(2));
        assert!(q.lease_refusal(&[&b], t(2)).is_some());
        // Past its expiry the store refuses it by itself.
        assert!(!q.undo_failed(t(100)));
        q.hold_unrevoked(&a, t(300), t(200));
        assert!(q.lease_refusal(&[&b], t(200)).is_none());
    }

    #[test]
    fn a_renewal_is_refused_from_the_old_expiry_until_released() {
        let q = Quarantine::default();
        let l = LeaseId::new("l");
        let _prior = q.hold_renewal(&l, t(10), t(100), t(0));
        assert!(q.lease_refusal(&[&l], t(9)).is_none());
        assert_eq!(
            q.lease_refusal(&[&l], t(10)).unwrap().0,
            REASON_LEASE_EXPIRED
        );
        // Held while the record is written: not an undo failure.
        assert!(!q.undo_failed(t(10)));
        q.renewal_undo_failed(&l, t(10), t(100), t(0));
        assert!(q.undo_failed(t(10)));
        // A later renewal of it that is undone puts the failed hold back.
        let again = q.hold_renewal(&l, t(100), t(200), t(0));
        q.restore(&l, again, t(0));
        assert!(q.undo_failed(t(10)));
        assert!(q.lease_refusal(&[&l], t(150)).is_none());
        assert!(q.lease_refusal(&[&l], t(10)).is_some());
        // One that is recorded releases it.
        q.release_renewal(&l, t(0));
        assert!(q.lease_refusal(&[&l], t(50)).is_none());
        assert!(!q.undo_failed(t(10)));
        // A renewal undone with no hold before leaves none.
        let none = q.hold_renewal(&l, t(10), t(100), t(0));
        q.restore(&l, none, t(0));
        assert!(q.lease_refusal(&[&l], t(50)).is_none());
        // A revocation hold wins over an expiry hold of the same lease.
        let _ = q.hold_renewal(&l, t(10), t(100), t(0));
        q.hold_unrevoked(&l, t(50), t(0));
        assert_eq!(
            q.lease_refusal(&[&l], t(5)).unwrap().0,
            REASON_LEASE_REVOKED
        );
    }

    #[test]
    fn an_approval_is_held_until_it_expires() {
        let q = Quarantine::default();
        q.hold_approval("x", t(10), false, t(0));
        assert!(q.approval_held("x", t(5)));
        assert!(!q.approval_held("y", t(5)));
        assert!(!q.undo_failed(t(5)));
        q.hold_approval("x", t(10), true, t(0));
        assert!(q.undo_failed(t(5)));
        assert!(!q.approval_held("x", t(10)));
    }

    #[test]
    fn a_call_waits_for_the_grant_being_recorded() {
        let m = Metrics::new();
        let q = std::sync::Arc::new(Quarantine::new(Duration::from_secs(30)));
        assert!(q.await_decided("x"));
        let guard = q.begin_decide("x", &m);
        let second = q.begin_decide("x", &m);
        assert_eq!(q.deciding_count(), 2);
        let (tx, rx) = std::sync::mpsc::channel();
        let waiter = {
            let q = q.clone();
            std::thread::spawn(move || {
                tx.send(()).unwrap();
                q.await_decided("x")
            })
        };
        rx.recv().unwrap();
        drop(guard);
        assert_eq!(q.deciding_count(), 1);
        drop(second);
        assert!(waiter.join().unwrap());
        assert_eq!(q.deciding_count(), 0);
        // A wait that runs out says so.
        let q = Quarantine::new(Duration::ZERO);
        let _guard = q.begin_decide("x", &m);
        assert!(!q.await_decided("x"));
    }

    /// A revocation hold taken while a renewal was being recorded stays when that renewal is
    /// undone and its prior hold put back.
    #[test]
    fn an_undone_renewal_keeps_a_revocation_hold_taken_meanwhile() {
        let q = Quarantine::default();
        let l = LeaseId::new("l");
        let prior = q.hold_renewal(&l, t(10), t(100), t(0));
        q.hold_unrevoked(&l, t(500), t(1));
        q.restore(&l, prior, t(2));
        assert_eq!(
            q.lease_refusal(&[&l], t(3)).unwrap().0,
            REASON_LEASE_REVOKED
        );
        assert!(q.undo_failed(t(3)));
    }

    /// A hold whose end is the latest time there is does not overflow the prune.
    #[test]
    fn a_hold_until_the_end_of_time_is_kept() {
        let q = Quarantine::default();
        let end = time::PrimitiveDateTime::MAX.assume_utc();
        q.hold_approval("x", end, true, t(0));
        assert!(q.approval_held("x", t(1)));
        assert!(q.undo_failed(end - time::Duration::seconds(1)));
    }

    /// A renewal waits for its lease's lock at most `decide_wait`, then gives up; leases on
    /// other stripes are not held up, and a freed stripe is taken again.
    #[test]
    fn a_renewal_lock_wait_runs_out() {
        let q = std::sync::Arc::new(Quarantine::new(Duration::from_millis(50)));
        let a = LeaseId::new("a");
        let held = q.renewal_lock(&a).expect("free");
        let other = (0..1000).map(|i| LeaseId::new(format!("o{i}"))).find(|l| {
            // A lease on another stripe: its lock is free at once.
            q.renewal_lock(l).is_some()
        });
        assert!(other.is_some());
        let started = Instant::now();
        let waiter = {
            let (q, a) = (q.clone(), a.clone());
            std::thread::spawn(move || q.renewal_lock(&a).is_some())
        };
        assert!(!waiter.join().unwrap(), "the wait should have run out");
        assert!(started.elapsed() >= Duration::from_millis(50));
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "waited past decide_wait"
        );
        drop(held);
        assert!(q.renewal_lock(&a).is_some());
        // A waiter is let in when the stripe is freed before its wait runs out.
        let q = std::sync::Arc::new(Quarantine::new(Duration::from_secs(30)));
        let held = q.renewal_lock(&a).expect("free");
        let waiter = {
            let (q, a) = (q.clone(), a.clone());
            std::thread::spawn(move || q.renewal_lock(&a).is_some())
        };
        while q.renewals_waiting() == 0 {
            std::thread::yield_now();
        }
        drop(held);
        assert!(waiter.join().unwrap());
    }

    /// The count is stored before the lock is let go: a thread that stops right after its
    /// unlock (the hook) cannot store an older count over a hold another thread took
    /// meanwhile. With the store after the unlock, this thread's late 0 would hide the hold.
    #[test]
    fn a_count_is_never_stored_after_the_lock_is_let_go() {
        use std::sync::atomic::AtomicBool;
        use std::sync::mpsc::channel;
        let q = std::sync::Arc::new(Quarantine::default());
        let other = LeaseId::new("other");
        let _ = q.hold_renewal(&other, t(10), t(100), t(0));
        let (paused_tx, paused) = channel();
        let (go, go_rx) = channel::<()>();
        let go_rx = Mutex::new(go_rx);
        let fired = AtomicBool::new(false);
        q.set_hook(move |at| {
            if at == HookPoint::AfterUnlock && !fired.swap(true, Ordering::SeqCst) {
                paused_tx.send(()).unwrap();
                lock(&go_rx).recv().unwrap();
            }
        });
        let releaser = {
            let (q, other) = (q.clone(), other.clone());
            std::thread::spawn(move || q.release_renewal(&other, t(0)))
        };
        paused.recv().unwrap();
        // The other thread has let the lock go with 0 holds; this one takes a hold now.
        let mine = LeaseId::new("mine");
        let _ = q.hold_renewal(&mine, t(10), t(100), t(0));
        go.send(()).unwrap();
        releaser.join().unwrap();
        assert!(
            q.lease_refusal(&[&mine], t(50)).is_some(),
            "a count stored late hid the hold"
        );
    }

    /// The fast path never misses a hold whose insert has returned, while other threads
    /// take and release renewal holds of other leases (the count is kept under the lock).
    /// Every thread brings the count back to 0 each round, so a count stored late by
    /// another thread would show 0 while this thread's hold is there. That needs the
    /// threads to interleave in a narrow window, so this test may miss a late store; the
    /// hook test above shows it every time.
    #[test]
    fn a_hold_is_seen_while_other_holds_come_and_go() {
        let q = std::sync::Arc::new(Quarantine::default());
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let churn: Vec<_> = (0..4)
            .map(|k| {
                let (q, stop) = (q.clone(), stop.clone());
                std::thread::spawn(move || {
                    let l = LeaseId::new(format!("churn{k}"));
                    while !stop.load(Ordering::Relaxed) {
                        let p = q.hold_renewal(&l, t(10), t(100), t(0));
                        q.restore(&l, p, t(0));
                        let _ = q.hold_renewal(&l, t(10), t(100), t(0));
                        q.release_renewal(&l, t(0));
                    }
                })
            })
            .collect();
        let lease = LeaseId::new("mine");
        for i in 0..100_000 {
            let _ = q.hold_renewal(&lease, t(10), t(100), t(0));
            assert!(
                q.lease_refusal(&[&lease], t(50)).is_some(),
                "round {i}: the hold was not seen"
            );
            q.release_renewal(&lease, t(0));
        }
        stop.store(true, Ordering::Relaxed);
        for c in churn {
            c.join().unwrap();
        }
        assert_eq!(q.held_count(), 0);
        // Holds that stay are seen too.
        for i in 0..1_000 {
            let id = format!("a{i}");
            q.hold_approval(&id, t(100), true, t(0));
            assert!(q.approval_held(&id, t(1)), "hold {id} not seen");
            assert!(q.undo_failed(t(1)));
        }
    }

    /// Holds whose time is long past are pruned on read, so the fast path goes back to 0.
    #[test]
    fn expired_holds_are_pruned_on_read() {
        let q = Quarantine::default();
        q.hold_approval("x", t(10), true, t(0));
        q.hold_unrevoked(&LeaseId::new("l"), t(10), t(0));
        assert_eq!(q.held_count(), 2);
        // Within the grace the holds stay (a clock that steps back), but refuse nothing.
        assert!(!q.approval_held("x", t(11)));
        assert_eq!(q.held_count(), 2);
        assert!(!q.undo_failed(t(10) + PRUNE_GRACE));
        assert_eq!(q.held_count(), 0);
        assert!(q.lease_refusal(&[&LeaseId::new("l")], t(9)).is_none());
    }

    /// A deciding guard armed by a grant and dropped without its record (an early return, a
    /// panic) holds the approval before the waiting calls wake, counts it in
    /// `undo_failed_total{kind="approval_decision"}` and shows it on `/readyz`; one dropped
    /// unarmed, recorded, or undone by the route does not.
    #[test]
    fn a_grant_dropped_without_its_record_is_held() {
        let m = Metrics::new();
        let counted = |m: &Metrics| {
            m.render()
                .contains("attenuo_undo_failed_total{kind=\"approval_decision\"} 1\n")
        };
        let q = Quarantine::default();
        {
            let _g = q.begin_decide("never-granted", &m);
        }
        assert!(!q.approval_held("never-granted", t(1)));
        {
            let mut g = q.begin_decide("recorded", &m);
            g.granted(t(100), t(0));
            g.recorded();
        }
        {
            let mut g = q.begin_decide("undone", &m);
            g.granted(t(100), t(0));
            g.undone();
        }
        assert!(!q.approval_held("recorded", t(1)));
        assert!(!q.approval_held("undone", t(1)));
        assert!(!q.undo_failed(t(1)));
        assert!(!counted(&m));
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut g = q.begin_decide("panicked", &m);
            g.granted(t(100), t(0));
            panic!("between the grant and its record");
        }));
        assert!(r.is_err());
        assert!(q.approval_held("panicked", t(1)));
        assert_eq!(q.deciding_count(), 0);
        assert!(q.undo_failed(t(1)));
        assert!(counted(&m));
    }
}

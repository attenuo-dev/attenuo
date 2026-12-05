//! [`RunLimits`] and the run-state and window passes of [`StoreRetention`] on Postgres.
//!
//! **Locks.** A counter row may not exist yet when a charge reads it, so a row lock cannot
//! order two charges of one counter. Every charge and refund instead takes a transaction
//! advisory lock per counter it reads or writes (and one on its decision id) before it reads
//! anything, all in one statement, in the order of the locks' ids ([`Tx::lock_keys`]). Under
//! `READ COMMITTED` the reads after the locks see every charge committed before them, so the
//! shared plan ([`plan`], [`plan_windows`]) runs on the same figures SQLite's single writer
//! would give it. A charge never locks a lease row, so these locks come after any lease lock
//! in every transaction that takes both.
//!
//! **Tenants** (ADR-0039 section 7). Every statement names the tenant of the call (`t`), as
//! on SQLite. A counter is keyed by its lease id, unique in the whole store, and a window by
//! a digest that holds the tenant for every tenant but the default ([`UserKey::key_in`]), so
//! the lock keys need no tenant. A write that would land on a row another tenant keeps
//! changes nothing and fails with [`AuditError::HeldByOtherTenant`].
//!
//! [`UserKey::key_in`]: crate::window::UserKey::key_in

use std::collections::BTreeSet;

use attenuo_core::limits::MAX_LIMIT;
use attenuo_core::{Charge, LeaseId, LimitKind, TenantId, WindowCharge};
use time::OffsetDateTime;

use super::{big, fmt_time, get, limit, parse_time, End, PostgresLeaseStore, Tx, Writer};
use crate::budget::{
    kind_static, plan, summarize, ChargeOutcome, CounterKey, CounterSummary, HopLimit,
    DISTINCT_VALUE_KIND, USAGE_KINDS,
};
use crate::error::AuditError;
use crate::lease::{run_state_prunable, LeasePrune, RunStatePrune, SessionPrune};
use crate::store::{RunLimitsIn, StoreRetention};
use crate::window::{plan_windows, WindowKey, WindowPrune};

/// An advisory lock key: its kind and parts.
type LockKey = (&'static str, Vec<String>);

fn counter_lock(lease: &str, cap: i64, kind: &str, arg: &str, value: &str) -> LockKey {
    (
        "counter",
        vec![
            lease.to_owned(),
            cap.to_string(),
            kind.to_owned(),
            arg.to_owned(),
            value.to_owned(),
        ],
    )
}

fn key_lock(k: &CounterKey) -> LockKey {
    counter_lock(&k.lease, k.cap, k.kind, &k.arg, &k.value)
}

/// The lock of a `distinct` limit's count row, which a charge or refund of one of its values
/// also changes.
fn count_lock(lease: &str, cap: i64, arg: &str) -> LockKey {
    counter_lock(lease, cap, LimitKind::Distinct.as_str(), arg, "")
}

fn window_lock(user: &str, kind: &str, start: i64, tool: &str, measure: &str) -> LockKey {
    (
        "window",
        vec![
            user.to_owned(),
            kind.to_owned(),
            start.to_string(),
            tool.to_owned(),
            measure.to_owned(),
        ],
    )
}

fn decision_lock(decision_id: &str) -> LockKey {
    ("decision", vec![decision_id.to_owned()])
}

/// Take every lock of `keys` in one statement (see [`Tx::lock_keys`]).
fn lock_all(tx: &mut Tx<'_>, keys: &[LockKey]) -> Result<(), AuditError> {
    tx.lock_keys(
        keys.iter()
            .map(|(kind, parts)| (*kind, parts.iter().map(String::as_str).collect())),
    )
}

fn used_of(v: i64, what: &str) -> Result<u64, AuditError> {
    u64::try_from(v).map_err(|_| AuditError::Storage(format!("{what} {v} is negative")))
}

/// What counter `key` holds (0 when it has never been charged).
fn counter_in(tx: &mut Tx<'_>, t: &str, key: &CounterKey) -> Result<u64, AuditError> {
    let used = tx
        .query_opt(
            "SELECT used FROM budget_counters \
             WHERE lease = $1 AND cap = $2 AND kind = $3 AND arg = $4 AND value = $5 \
             AND tenant = $6",
            &[&key.lease, &key.cap, &key.kind, &key.arg, &key.value, &t],
        )?
        .map(|r| get::<i64>(&r, 0))
        .transpose()?
        .unwrap_or(0);
    used_of(used, "budget counter")
}

/// What window counter `key` holds (0 when it has never been charged).
fn window_in(tx: &mut Tx<'_>, t: &str, key: &WindowKey) -> Result<u64, AuditError> {
    let used = tx
        .query_opt(
            "SELECT used FROM user_windows WHERE \"user\" = $1 AND window_kind = $2 \
             AND window_start = $3 AND tool = $4 AND measure = $5 AND tenant = $6",
            &[
                &key.user,
                &key.kind,
                &key.start,
                &key.tool,
                &key.measure,
                &t,
            ],
        )?
        .map(|r| get::<i64>(&r, 0))
        .transpose()?
        .unwrap_or(0);
    used_of(used, "window counter")
}

/// The sum of `amounts`, saturating, capped at `MAX_LIMIT`.
fn recount(amounts: impl IntoIterator<Item = i64>) -> u64 {
    amounts
        .into_iter()
        .fold(0u64, |t, a| t.saturating_add(u64::try_from(a).unwrap_or(0)))
        .min(MAX_LIMIT)
}

/// The charge, in the method's transaction.
#[allow(clippy::too_many_arguments)]
fn charge_in(
    tx: &mut Tx<'_>,
    t: &str,
    keys: &[CounterKey],
    decision_id: &str,
    charges: &[Charge],
    window_keys: &[WindowKey],
    windows: &[WindowCharge],
    at: &str,
) -> Result<End<ChargeOutcome>, AuditError> {
    let mut locks = vec![decision_lock(decision_id)];
    for k in keys {
        locks.push(key_lock(k));
        if k.kind == DISTINCT_VALUE_KIND {
            locks.push(count_lock(&k.lease, k.cap, &k.arg));
        }
    }
    for w in window_keys {
        locks.push(window_lock(&w.user, w.kind, w.start, &w.tool, w.measure));
    }
    lock_all(tx, &locks)?;
    let already: bool = get(
        &tx.query_one(
            "SELECT EXISTS (SELECT 1 FROM budget_charges WHERE decision_id = $1 \
                 AND tenant = $2) \
             OR EXISTS (SELECT 1 FROM user_window_charges WHERE decision_id = $1 \
                 AND tenant = $2)",
            &[&decision_id, &t],
        )?,
        0,
    )?;
    if already {
        return Err(AuditError::Storage(format!(
            "decision `{decision_id}` is already charged"
        )));
    }
    let planned = match plan(keys, charges, |k| counter_in(tx, t, k))? {
        Ok(planned) => planned,
        Err(exhausted) => return Ok(End::Rollback(exhausted)),
    };
    for w in &planned.writes {
        let key = &w.key;
        let after = big(w.after, "counter")?;
        let amount = big(w.amount, "charge")?;
        // Keyed by the lease id, unique in the whole store: a counter another tenant keeps
        // is not updated, and the charge fails (`Tx::upsert`).
        let done = tx.upsert(
            "INSERT INTO budget_counters (lease, cap, kind, arg, value, used, tenant) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT (lease, cap, kind, arg, value) DO NOTHING",
            "UPDATE budget_counters SET used = $6 WHERE lease = $1 AND cap = $2 AND kind = $3 \
             AND arg = $4 AND value = $5 AND tenant = $7",
            &[
                &key.lease, &key.cap, &key.kind, &key.arg, &key.value, &after, &t,
            ],
        )?;
        if done == super::Upsert::NotMine {
            return Err(AuditError::HeldByOtherTenant(key.lease.clone()));
        }
        tx.execute(
            "INSERT INTO budget_charges \
             (decision_id, lease, cap, kind, arg, value, amount, at, tenant) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
            &[
                &decision_id,
                &key.lease,
                &key.cap,
                &key.kind,
                &key.arg,
                &key.value,
                &amount,
                &at,
                &t,
            ],
        )?;
    }
    for (key, after, amount) in plan_windows(window_keys, windows, |k| window_in(tx, t, k))? {
        let after = big(after, "window counter")?;
        let amount = big(amount, "window charge")?;
        // The digest key holds the tenant for every tenant but the default, so a window of
        // another tenant never has this key; should one have it, it is not updated
        // (`Tx::upsert`).
        let done = tx.upsert(
            "INSERT INTO user_windows \
             (\"user\", window_kind, window_start, tool, measure, used, tenant) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT (\"user\", window_kind, window_start, tool, measure) DO NOTHING",
            "UPDATE user_windows SET used = $6 WHERE \"user\" = $1 AND window_kind = $2 \
             AND window_start = $3 AND tool = $4 AND measure = $5 AND tenant = $7",
            &[
                &key.user,
                &key.kind,
                &key.start,
                &key.tool,
                &key.measure,
                &after,
                &t,
            ],
        )?;
        if done == super::Upsert::NotMine {
            return Err(AuditError::HeldByOtherTenant(key.user.clone()));
        }
        tx.execute(
            "INSERT INTO user_window_charges \
             (decision_id, \"user\", window_kind, window_start, tool, measure, amount, at, \
             tenant) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
            &[
                &decision_id,
                &key.user,
                &key.kind,
                &key.start,
                &key.tool,
                &key.measure,
                &amount,
                &at,
                &t,
            ],
        )?;
    }
    Ok(End::Commit(ChargeOutcome::Charged {
        used_after: planned.used_after,
    }))
}

/// One logged charge row of a decision.
struct Logged {
    lease: String,
    cap: i64,
    kind: String,
    arg: String,
    value: String,
    amount: i64,
}

/// One logged window charge row of a decision.
struct LoggedWindow {
    user: String,
    kind: String,
    start: i64,
    tool: String,
    measure: String,
}

fn logged(tx: &mut Tx<'_>, t: &str, decision_id: &str) -> Result<(Vec<Logged>, i64), AuditError> {
    let rows = tx.query(
        "SELECT lease, cap, kind, arg, value, amount, refunded_at IS NOT NULL \
         FROM budget_charges WHERE decision_id = $1 AND tenant = $2",
        &[&decision_id, &t],
    )?;
    let mut out = Vec::with_capacity(rows.len());
    let mut refunded = 0;
    for r in &rows {
        if get::<bool>(r, 6)? {
            refunded += 1;
        }
        out.push(Logged {
            lease: get(r, 0)?,
            cap: get(r, 1)?,
            kind: get(r, 2)?,
            arg: get(r, 3)?,
            value: get(r, 4)?,
            amount: get(r, 5)?,
        });
    }
    Ok((out, refunded))
}

fn logged_windows(
    tx: &mut Tx<'_>,
    t: &str,
    decision_id: &str,
) -> Result<(Vec<LoggedWindow>, i64), AuditError> {
    let rows = tx.query(
        "SELECT \"user\", window_kind, window_start, tool, measure, refunded_at IS NOT NULL \
         FROM user_window_charges WHERE decision_id = $1 AND tenant = $2",
        &[&decision_id, &t],
    )?;
    let mut out = Vec::with_capacity(rows.len());
    let mut refunded = 0;
    for r in &rows {
        if get::<bool>(r, 5)? {
            refunded += 1;
        }
        out.push(LoggedWindow {
            user: get(r, 0)?,
            kind: get(r, 1)?,
            start: get(r, 2)?,
            tool: get(r, 3)?,
            measure: get(r, 4)?,
        });
    }
    Ok((out, refunded))
}

/// The locks a refund of a decision that logged `rows` and `windows` takes.
fn refund_locks(decision_id: &str, rows: &[Logged], windows: &[LoggedWindow]) -> Vec<LockKey> {
    let mut locks = vec![decision_lock(decision_id)];
    for l in rows {
        locks.push(counter_lock(&l.lease, l.cap, &l.kind, &l.arg, &l.value));
        if l.kind == DISTINCT_VALUE_KIND {
            locks.push(count_lock(&l.lease, l.cap, &l.arg));
        }
    }
    for w in windows {
        locks.push(window_lock(&w.user, &w.kind, w.start, &w.tool, &w.measure));
    }
    locks.sort();
    locks.dedup();
    locks
}

/// [`RunLimits::refund`] through `w`.
pub(super) fn refund_on(
    w: &impl Writer,
    tenant: &TenantId,
    decision_id: &str,
    at: OffsetDateTime,
) -> Result<u64, AuditError> {
    let t = tenant.as_str();
    let at = fmt_time(at)?;
    for _ in 0..2 {
        if let Some(n) = w.run_with(tenant, |tx| refund_in(tx, t, decision_id, &at))? {
            return Ok(n);
        }
    }
    Err(AuditError::Storage(format!(
        "the charges of decision `{decision_id}` kept changing while it was refunded"
    )))
}

/// [`RunLimits::record_hop_limits`] through `w`.
pub(super) fn hop_limits_on(
    w: &impl Writer,
    tenant: &TenantId,
    lease: &LeaseId,
    limits: &[HopLimit],
) -> Result<(), AuditError> {
    let t = tenant.as_str();
    let json = serde_json::to_string(limits)
        .map_err(|e| AuditError::Storage(format!("hop limits do not serialize: {e}")))?;
    // Keyed by the lease id, unique in the whole store: another tenant's row is not updated
    // (`Tx::upsert`).
    let done = w.run(tenant, |tx| {
        tx.upsert(
            "INSERT INTO hop_limits (lease, limits, tenant) VALUES ($1, $2, $3) \
             ON CONFLICT (lease) DO NOTHING",
            "UPDATE hop_limits SET limits = $2 WHERE lease = $1 AND tenant = $3",
            &[&lease.0, &json, &t],
        )
    })?;
    if done == super::Upsert::NotMine {
        return Err(AuditError::HeldByOtherTenant(lease.0.clone()));
    }
    Ok(())
}

/// The refund, in the method's transaction: the counters the decision logged are locked
/// (found by a first read, then read again under the locks), then as SQLite's refund. `None`
/// (and a rollback) when the read under the locks names counters the first read did not (the
/// charge was committing): the caller runs it again, and the first read then sees them all.
pub(super) fn refund_in(
    tx: &mut Tx<'_>,
    t: &str,
    decision_id: &str,
    at: &str,
) -> Result<End<Option<u64>>, AuditError> {
    let distinct = LimitKind::Distinct.as_str();
    let (rows, _) = logged(tx, t, decision_id)?;
    let (windows, _) = logged_windows(tx, t, decision_id)?;
    let locks = refund_locks(decision_id, &rows, &windows);
    lock_all(tx, &locks)?;
    // Read again under the locks: a concurrent refund or prune may have got there first, or
    // the charge's commit was pending at the first read. The charges of one decision are
    // written once, under its lock, so after this read the set cannot grow.
    let (rows, refunded) = logged(tx, t, decision_id)?;
    let (windows, window_refunded) = logged_windows(tx, t, decision_id)?;
    if refund_locks(decision_id, &rows, &windows)
        .iter()
        .any(|k| !locks.contains(k))
    {
        return Ok(End::Rollback(None));
    }
    if rows.is_empty() && windows.is_empty() {
        return Err(AuditError::UnknownCharge(decision_id.to_owned()));
    }
    if refunded > 0 || window_refunded > 0 {
        return Err(AuditError::ChargeRefunded(decision_id.to_owned()));
    }
    let limits = rows
        .iter()
        .filter(|l| {
            !USAGE_KINDS.contains(&l.kind.as_str())
                && l.kind != DISTINCT_VALUE_KIND
                && l.kind != distinct
        })
        .count() as u64;
    // Windows: mark refunded, then recompute each from the unrefunded charges left.
    if !windows.is_empty() {
        tx.execute(
            "UPDATE user_window_charges SET refunded_at = $2 WHERE decision_id = $1 \
             AND tenant = $3",
            &[&decision_id, &at, &t],
        )?;
        let keys: BTreeSet<(&str, &str, i64, &str, &str)> = windows
            .iter()
            .map(|w| {
                (
                    w.user.as_str(),
                    w.kind.as_str(),
                    w.start,
                    w.tool.as_str(),
                    w.measure.as_str(),
                )
            })
            .collect();
        for (user, kind, start, tool, measure) in keys {
            let amounts = tx
                .query(
                    "SELECT amount FROM user_window_charges WHERE \"user\" = $1 \
                     AND window_kind = $2 AND window_start = $3 AND tool = $4 \
                     AND measure = $5 AND tenant = $6 AND refunded_at IS NULL",
                    &[&user, &kind, &start, &tool, &measure, &t],
                )?
                .iter()
                .map(|r| get::<i64>(r, 0))
                .collect::<Result<Vec<_>, _>>()?;
            let total = big(recount(amounts), "window counter")?;
            tx.execute(
                "UPDATE user_windows SET used = $6 WHERE \"user\" = $1 AND window_kind = $2 \
                 AND window_start = $3 AND tool = $4 AND measure = $5 AND tenant = $7",
                &[&user, &kind, &start, &tool, &measure, &total, &t],
            )?;
        }
    }
    // The values of `distinct` limits this decision used: freed only when no other
    // unrefunded decision used them too (SR-62).
    let mut freed: u64 = 0;
    let values: BTreeSet<(&str, i64, &str, &str)> = rows
        .iter()
        .filter(|l| l.kind == DISTINCT_VALUE_KIND)
        .map(|l| (l.lease.as_str(), l.cap, l.arg.as_str(), l.value.as_str()))
        .collect();
    for (lease, cap, arg, value) in values {
        let shared: bool = get(
            &tx.query_one(
                "SELECT EXISTS (SELECT 1 FROM budget_charges WHERE lease = $1 AND cap = $2 \
                 AND kind = $3 AND arg = $4 AND value = $5 AND decision_id <> $6 \
                 AND tenant = $7 AND refunded_at IS NULL)",
                &[
                    &lease,
                    &cap,
                    &DISTINCT_VALUE_KIND,
                    &arg,
                    &value,
                    &decision_id,
                    &t,
                ],
            )?,
            0,
        )?;
        if shared {
            continue;
        }
        let cleared = tx.execute(
            "UPDATE budget_counters SET used = 0 WHERE lease = $1 AND cap = $2 AND kind = $3 \
             AND arg = $4 AND value = $5 AND tenant = $6 AND used > 0",
            &[&lease, &cap, &DISTINCT_VALUE_KIND, &arg, &value, &t],
        )?;
        if cleared > 0 {
            tx.execute(
                "UPDATE budget_counters SET used = greatest(0, used - 1) WHERE lease = $1 \
                 AND cap = $2 AND kind = $3 AND arg = $4 AND value = '' AND tenant = $5",
                &[&lease, &cap, &distinct, &arg, &t],
            )?;
            freed += 1;
        }
    }
    // Every other counter: what the decision logged, row by row, saturating at 0; run usage
    // is recomputed below from what is left, as it saturates at `MAX_LIMIT`.
    let mut usage: BTreeSet<(&str, i64, &str, &str, &str)> = BTreeSet::new();
    for l in &rows {
        if l.kind == DISTINCT_VALUE_KIND || l.kind == distinct {
            continue;
        }
        if USAGE_KINDS.contains(&l.kind.as_str()) {
            usage.insert((&l.lease, l.cap, &l.kind, &l.arg, &l.value));
            continue;
        }
        tx.execute(
            "UPDATE budget_counters SET used = greatest(0, used - $6) WHERE lease = $1 \
             AND cap = $2 AND kind = $3 AND arg = $4 AND value = $5 AND tenant = $7",
            &[&l.lease, &l.cap, &l.kind, &l.arg, &l.value, &l.amount, &t],
        )?;
    }
    tx.execute(
        "UPDATE budget_charges SET refunded_at = $2 WHERE decision_id = $1 AND tenant = $3",
        &[&decision_id, &at, &t],
    )?;
    for (lease, cap, kind, arg, value) in usage {
        let amounts = tx
            .query(
                "SELECT amount FROM budget_charges WHERE lease = $1 AND cap = $2 AND kind = $3 \
                 AND arg = $4 AND value = $5 AND tenant = $6 AND refunded_at IS NULL",
                &[&lease, &cap, &kind, &arg, &value, &t],
            )?
            .iter()
            .map(|r| get::<i64>(r, 0))
            .collect::<Result<Vec<_>, _>>()?;
        let total = big(recount(amounts), "usage counter")?;
        tx.execute(
            "UPDATE budget_counters SET used = $6 WHERE lease = $1 AND cap = $2 AND kind = $3 \
             AND arg = $4 AND value = $5 AND tenant = $7",
            &[&lease, &cap, &kind, &arg, &value, &total, &t],
        )?;
    }
    Ok(End::Commit(Some(limits + freed)))
}

impl PostgresLeaseStore {
    fn charge_with(
        &self,
        tenant: &TenantId,
        decision_id: &str,
        charges: &[Charge],
        windows: &[WindowCharge],
        at: OffsetDateTime,
    ) -> Result<ChargeOutcome, AuditError> {
        self.charge_on(self, tenant, decision_id, charges, windows, at)
    }

    /// [`RunLimits::charge_windowed`] through `w`.
    pub(super) fn charge_on(
        &self,
        w: &impl Writer,
        tenant: &TenantId,
        decision_id: &str,
        charges: &[Charge],
        windows: &[WindowCharge],
        at: OffsetDateTime,
    ) -> Result<ChargeOutcome, AuditError> {
        if charges.is_empty() && windows.is_empty() {
            return Ok(ChargeOutcome::Charged {
                used_after: Vec::new(),
            });
        }
        let keys = charges
            .iter()
            .map(|c| self.value_key.counter(c))
            .collect::<Result<Vec<_>, _>>()?;
        let window_keys = windows
            .iter()
            .map(|w| self.user_key.key_in(tenant, w))
            .collect::<Result<Vec<_>, _>>()?;
        let at = fmt_time(at)?;
        let t = tenant.as_str();
        w.run_with(tenant, |tx| {
            charge_in(
                tx,
                t,
                &keys,
                decision_id,
                charges,
                &window_keys,
                windows,
                &at,
            )
        })
    }
}

impl RunLimitsIn for PostgresLeaseStore {
    fn budget_used(&self, tenant: &TenantId, charges: &[Charge]) -> Result<Vec<u64>, AuditError> {
        let t = tenant.as_str();
        let keys = charges
            .iter()
            .map(|c| self.value_key.counter(c))
            .collect::<Result<Vec<_>, _>>()?;
        // One snapshot, so every counter is read at the same moment.
        self.tenant_fenced_snapshot(tenant, |tx| {
            keys.iter().map(|k| counter_in(tx, t, k)).collect()
        })
    }

    fn charge(
        &self,
        tenant: &TenantId,
        decision_id: &str,
        charges: &[Charge],
        at: OffsetDateTime,
    ) -> Result<ChargeOutcome, AuditError> {
        self.charge_with(tenant, decision_id, charges, &[], at)
    }

    /// Never defers: every commit is durable when it returns (`synchronous_commit` is the
    /// server's), and there is no file to share a sync with.
    fn charge_sync_deferred(
        &self,
        tenant: &TenantId,
        decision_id: &str,
        charges: &[Charge],
        at: OffsetDateTime,
    ) -> Result<(ChargeOutcome, bool), AuditError> {
        self.charge_with(tenant, decision_id, charges, &[], at)
            .map(|o| (o, false))
    }

    fn refund(
        &self,
        tenant: &TenantId,
        decision_id: &str,
        at: OffsetDateTime,
    ) -> Result<u64, AuditError> {
        refund_on(self, tenant, decision_id, at)
    }

    fn window_used(
        &self,
        tenant: &TenantId,
        windows: &[WindowCharge],
    ) -> Result<Vec<u64>, AuditError> {
        let t = tenant.as_str();
        let keys = windows
            .iter()
            .map(|w| self.user_key.key_in(tenant, w))
            .collect::<Result<Vec<_>, _>>()?;
        self.tenant_fenced_snapshot(tenant, |tx| {
            keys.iter().map(|k| window_in(tx, t, k)).collect()
        })
    }

    fn charge_windowed(
        &self,
        tenant: &TenantId,
        decision_id: &str,
        charges: &[Charge],
        windows: &[WindowCharge],
        at: OffsetDateTime,
        _defer: bool,
    ) -> Result<(ChargeOutcome, bool), AuditError> {
        self.charge_with(tenant, decision_id, charges, windows, at)
            .map(|o| (o, false))
    }

    fn record_hop_limits(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        limits: &[HopLimit],
    ) -> Result<(), AuditError> {
        hop_limits_on(self, tenant, lease, limits)
    }

    fn hop_limits(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
    ) -> Result<Option<Vec<HopLimit>>, AuditError> {
        let t = tenant.as_str();
        let json: Option<String> = self.tenant_fenced_snapshot(tenant, |tx| {
            tx.query_opt(
                "SELECT limits FROM hop_limits WHERE lease = $1 AND tenant = $2",
                &[&lease.0, &t],
            )?
            .map(|r| get(&r, 0))
            .transpose()
        })?;
        json.map(|j| {
            serde_json::from_str(&j)
                .map_err(|e| AuditError::Storage(format!("hop limits of `{}`: {e}", lease.0)))
        })
        .transpose()
    }

    fn budget_summary(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
    ) -> Result<Vec<CounterSummary>, AuditError> {
        let t = tenant.as_str();
        let rows = self.tenant_fenced_snapshot(tenant, |tx| {
            tx.query(
                "SELECT cap, kind, arg, value, used FROM budget_counters WHERE lease = $1 \
                 AND tenant = $2",
                &[&lease.0, &t],
            )
        })?;
        let mut keyed = Vec::with_capacity(rows.len());
        for r in &rows {
            let kind: String = get(r, 1)?;
            // A kind this version does not know is skipped rather than failing the read.
            let Some(kind) = kind_static(&kind) else {
                continue;
            };
            let key = CounterKey {
                lease: lease.0.clone(),
                cap: get(r, 0)?,
                kind,
                arg: get(r, 2)?,
                value: get(r, 3)?,
            };
            let used: i64 = get(r, 4)?;
            keyed.push((key, u64::try_from(used).unwrap_or(0)));
        }
        Ok(summarize(keyed.iter().map(|(k, v)| (k, *v))))
    }
}

/// The latest of a charge's time and its refund's.
fn later(last: Option<OffsetDateTime>, t: &str) -> Result<Option<OffsetDateTime>, AuditError> {
    let t = parse_time(t)?;
    Ok(Some(last.map_or(t, |l| l.max(t))))
}

impl PostgresLeaseStore {
    /// [`StoreRetention::prune_run_state`]: as SQLite's pass, over the `pos` columns (the
    /// `position` of approvals) where SQLite walks row ids. A counter is deleted under its
    /// advisory lock, so a charge of it is either seen by the delete's check or waits for it.
    fn prune_run_state_pass(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
        retention: time::Duration,
        max_rows: usize,
    ) -> Result<RunStatePrune, AuditError> {
        let t = tenant.as_str();
        let max_rows = max_rows.max(1);
        let mut cursors = self.run_state_cursor.lock()?;
        let cursor = cursors.entry(t.to_owned()).or_default();
        let start = *cursor;
        let (out, next) = self.tenant_write(tenant, |tx| {
            let mut out = RunStatePrune::default();
            let mut budget = max_rows;
            let (mut phase, mut from) = start;
            while budget > 0 {
                let lim = limit(budget);
                let seen: Vec<i64> = match phase {
                    0 => {
                        // The charge log, decided per decision: its rows share one run.
                        let window: Vec<(i64, String)> = tx
                            .query(
                                "SELECT pos, decision_id FROM budget_charges WHERE pos > $1 \
                                 AND tenant = $3 ORDER BY pos LIMIT $2",
                                &[&from, &lim, &t],
                            )?
                            .iter()
                            .map(|r| Ok((get(r, 0)?, get(r, 1)?)))
                            .collect::<Result<_, AuditError>>()?;
                        let decisions: BTreeSet<&str> =
                            window.iter().map(|(_, d)| d.as_str()).collect();
                        for decision in decisions {
                            let rows = tx.query(
                                "SELECT c.at, c.refunded_at, \
                                 EXISTS (SELECT 1 FROM leases l WHERE l.id = c.lease \
                                     AND l.tenant = c.tenant) \
                                 FROM budget_charges c WHERE c.decision_id = $1 \
                                 AND c.tenant = $2 FOR UPDATE OF c",
                                &[&decision, &t],
                            )?;
                            let mut lease_known = false;
                            let mut last = None;
                            for r in &rows {
                                lease_known |= get::<bool>(r, 2)?;
                                last = later(last, &get::<String>(r, 0)?)?;
                                if let Some(t) = get::<Option<String>>(r, 1)? {
                                    last = later(last, &t)?;
                                }
                            }
                            let Some(last) = last else { continue };
                            if run_state_prunable(lease_known, last, now, retention) {
                                tx.execute(
                                    "DELETE FROM budget_charges WHERE decision_id = $1 \
                                     AND tenant = $2",
                                    &[&decision, &t],
                                )?;
                                out.pruned_charges += 1;
                            }
                        }
                        window.into_iter().map(|(pos, _)| pos).collect()
                    }
                    1 => {
                        // A counter goes once its lease is gone and no charge under it is left.
                        let window = tx.query(
                            "SELECT b.pos, b.lease, b.cap, b.kind, b.arg, b.value, \
                             EXISTS (SELECT 1 FROM leases l WHERE l.id = b.lease \
                                 AND l.tenant = b.tenant) \
                             OR EXISTS (SELECT 1 FROM budget_charges c WHERE c.lease = b.lease \
                                 AND c.tenant = b.tenant) \
                             FROM budget_counters b WHERE b.pos > $1 AND b.tenant = $3 \
                             ORDER BY b.pos LIMIT $2",
                            &[&from, &lim, &t],
                        )?;
                        let mut seen = Vec::with_capacity(window.len());
                        let mut candidates = Vec::new();
                        let mut locks = Vec::new();
                        for r in &window {
                            let pos: i64 = get(r, 0)?;
                            seen.push(pos);
                            if !get::<bool>(r, 6)? {
                                let lease: String = get(r, 1)?;
                                let cap: i64 = get(r, 2)?;
                                let kind: String = get(r, 3)?;
                                let arg: String = get(r, 4)?;
                                let value: String = get(r, 5)?;
                                locks.push(counter_lock(&lease, cap, &kind, &arg, &value));
                                candidates.push(pos);
                            }
                        }
                        if !candidates.is_empty() {
                            lock_all(tx, &locks)?;
                            // Checked again under the locks, on a fresh snapshot.
                            out.pruned_counters += tx.execute(
                                "DELETE FROM budget_counters b WHERE b.pos = ANY($1) AND b.tenant = $2 \
                                 AND NOT EXISTS (SELECT 1 FROM leases l WHERE l.id = b.lease \
                                                 AND l.tenant = b.tenant) \
                                 AND NOT EXISTS (SELECT 1 FROM budget_charges c \
                                                 WHERE c.lease = b.lease \
                                                 AND c.tenant = b.tenant)",
                                &[&candidates, &t],
                            )?;
                        }
                        seen
                    }
                    _ => {
                        let window = tx.query(
                            "SELECT a.position, a.created_at, a.decided_at, a.expires_at, \
                             EXISTS (SELECT 1 FROM leases l WHERE (l.id = a.lease \
                                     OR l.id = a.chain_id) AND l.tenant = a.tenant) \
                             FROM approvals a WHERE a.position > $1 AND a.tenant = $3 \
                             ORDER BY a.position LIMIT $2",
                            &[&from, &lim, &t],
                        )?;
                        let mut seen = Vec::with_capacity(window.len());
                        let mut gone = Vec::new();
                        for r in &window {
                            let pos: i64 = get(r, 0)?;
                            seen.push(pos);
                            let created: String = get(r, 1)?;
                            let decided: Option<String> = get(r, 2)?;
                            let expires: String = get(r, 3)?;
                            let mut last = parse_time(&created)?.max(parse_time(&expires)?);
                            if let Some(d) = decided {
                                last = last.max(parse_time(&d)?);
                            }
                            if run_state_prunable(get(r, 4)?, last, now, retention) {
                                gone.push(pos);
                            }
                        }
                        if !gone.is_empty() {
                            out.pruned_approvals += tx.execute(
                                "DELETE FROM approvals a WHERE a.position = ANY($1) \
                                 AND a.tenant = $2 \
                                 AND NOT EXISTS (SELECT 1 FROM leases l WHERE (l.id = a.lease \
                                                 OR l.id = a.chain_id) \
                                                 AND l.tenant = a.tenant)",
                                &[&gone, &t],
                            )?;
                        }
                        seen
                    }
                };
                out.examined += seen.len() as u64;
                if seen.len() < budget {
                    // The end of this table: on to the next one, or back to the first.
                    if phase >= 2 {
                        (phase, from) = (0, 0);
                        out.wrapped = true;
                        break;
                    }
                    (phase, from) = (phase + 1, 0);
                } else {
                    from = *seen.last().expect("a full window");
                }
                budget -= seen.len();
            }
            Ok((out, (phase, from)))
        })?;
        *cursor = next;
        Ok(out)
    }

    /// [`StoreRetention::prune_user_windows`]: up to `max_rows` window counters whose window
    /// ended more than `retention` ago, then the charges logged against windows that old.
    fn prune_windows_pass(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
        retention: time::Duration,
        max_rows: usize,
    ) -> Result<WindowPrune, AuditError> {
        let t = tenant.as_str();
        let max = max_rows.max(1) as u64;
        let lim = limit(max_rows.max(1));
        // The window's end as `WindowKey::end` computes it (an unknown kind counts as a day),
        // compared with `now - retention`: the rule of `window_prunable`.
        let latest_end = now
            .unix_timestamp()
            .saturating_sub(retention.whole_seconds());
        let (windows, charges) = self.tenant_write(tenant, |tx| {
            let windows = tx.execute(
                "DELETE FROM user_windows WHERE tenant = $3 AND (\"user\", window_kind, \
                 window_start, tool, measure) IN (SELECT \"user\", window_kind, window_start, \
                 tool, measure FROM user_windows WHERE window_start + CASE window_kind \
                 WHEN 'hour' THEN 3600 ELSE 86400 END < $1 AND tenant = $3 LIMIT $2 \
                 FOR UPDATE SKIP LOCKED)",
                &[&latest_end, &lim, &t],
            )?;
            let charges = tx.execute(
                "DELETE FROM user_window_charges WHERE tenant = $3 AND pos IN (SELECT pos \
                 FROM user_window_charges WHERE window_start + CASE window_kind WHEN 'hour' \
                 THEN 3600 ELSE 86400 END < $1 AND tenant = $3 LIMIT $2 \
                 FOR UPDATE SKIP LOCKED)",
                &[&latest_end, &lim, &t],
            )?;
            Ok((windows, charges))
        })?;
        Ok(WindowPrune {
            pruned_windows: windows,
            pruned_charges: charges,
            wrapped: windows < max && charges < max,
        })
    }
}

impl StoreRetention for PostgresLeaseStore {
    fn prune_sessions(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
        retention: time::Duration,
        max_rows: usize,
    ) -> Result<SessionPrune, AuditError> {
        self.prune_sessions_pass(tenant, now, retention, max_rows)
    }

    fn prune_leases(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
        retention: time::Duration,
        max_rows: usize,
    ) -> Result<LeasePrune, AuditError> {
        self.prune_leases_pass(tenant, now, retention, max_rows)
    }

    fn prune_run_state(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
        retention: time::Duration,
        max_rows: usize,
    ) -> Result<RunStatePrune, AuditError> {
        self.prune_run_state_pass(tenant, now, retention, max_rows)
    }

    fn prune_user_windows(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
        retention: time::Duration,
        max_rows: usize,
    ) -> Result<WindowPrune, AuditError> {
        self.prune_windows_pass(tenant, now, retention, max_rows)
    }
}

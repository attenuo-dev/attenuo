//! The `[[audit.export]]` cursors of a tenant's chain on Postgres (ADR-0039 section 6, point
//! 12; plan PR 12): one row per sink of the tenant in `tenant_export_cursors`, keyed by the
//! tenant and the sink's name, as `audit_export_cursors` holds the default chain's
//! (`export_cursor.rs`) and as SQLite keeps a tenant's (`sqlite/tenant_export_cursor.rs`).
//!
//! Every transaction is one of the tenant's own scope (row-level security), and every
//! statement names `tenant_export_cursors` and binds the tenant: a tenant's sinks never see
//! the default chain's cursors or another tenant's. The head is the tenant's row of
//! `tenant_audit_heads` and the floor the chain's own trusted anchor
//! (`trust::tenant_trusted_anchor`). A registration takes an advisory lock of the tenant
//! only, so two registrations of one tenant run one after the other and those of two tenants
//! do not wait on each other; a cursor writer reads its row `FOR UPDATE` first, so a cursor
//! only moves forward. As for the default chain, a commit past the head is refused, and the
//! guard trigger of migration 17 refuses a cursor past the tenant's head in the database.
//!
//! A prune of the tenant's chain reads the tenant's active rows in its own transaction
//! ([`prune_bound`], [`record_prune_drops`]).

use attenuo_core::TenantId;
use time::OffsetDateTime;

use super::export_cursor::{allowed_through, cursor_columns, cursor_of, no_row};
use super::log::{seq_of, PostgresAudit};
use super::trust::Trust;
use super::{big, fmt_time, get, Tx};
use crate::audit_store::AuditExportCursors;
use crate::chain::ChainRef;
use crate::error::AuditError;
use crate::{ExportCursor, ExportProgress, ExportSinkSpec, ExportStart};

fn cursor_in(
    tx: &mut Tx<'_>,
    tenant: &str,
    name: &str,
) -> Result<Option<ExportCursor>, AuditError> {
    tx.query_opt(
        concat!(
            "SELECT ",
            cursor_columns!(),
            " FROM tenant_export_cursors WHERE tenant = $1 AND name = $2"
        ),
        &[&tenant, &name],
    )?
    .map(|r| cursor_of(&r))
    .transpose()
}

/// The cursor row of `name`, locked for the rest of the transaction.
fn cursor_locked(tx: &mut Tx<'_>, tenant: &str, name: &str) -> Result<ExportCursor, AuditError> {
    tx.query_opt(
        concat!(
            "SELECT ",
            cursor_columns!(),
            " FROM tenant_export_cursors WHERE tenant = $1 AND name = $2 FOR UPDATE"
        ),
        &[&tenant, &name],
    )?
    .map(|r| cursor_of(&r))
    .transpose()?
    .ok_or_else(|| no_row(name))
}

fn all_cursors(tx: &mut Tx<'_>, tenant: &str) -> Result<Vec<ExportCursor>, AuditError> {
    tx.query(
        concat!(
            "SELECT ",
            cursor_columns!(),
            " FROM tenant_export_cursors WHERE tenant = $1 ORDER BY name"
        ),
        &[&tenant],
    )?
    .iter()
    .map(cursor_of)
    .collect()
}

fn active_cursors(
    tx: &mut Tx<'_>,
    tenant: &str,
    lock: bool,
) -> Result<Vec<ExportCursor>, AuditError> {
    let sql = if lock {
        concat!(
            "SELECT ",
            cursor_columns!(),
            " FROM tenant_export_cursors WHERE tenant = $1 AND active ORDER BY name FOR UPDATE"
        )
    } else {
        concat!(
            "SELECT ",
            cursor_columns!(),
            " FROM tenant_export_cursors WHERE tenant = $1 AND active ORDER BY name"
        )
    };
    tx.query(sql, &[&tenant])?.iter().map(cursor_of).collect()
}

/// `(seq, entry_hash)` of the head of `tenant`'s chain; `(0, None)` for a chain never written.
fn head_of(tx: &mut Tx<'_>, tenant: &str) -> Result<(u64, Option<String>), AuditError> {
    match tx.query_opt(
        "SELECT seq, entry_hash FROM tenant_audit_heads WHERE tenant = $1",
        &[&tenant],
    )? {
        Some(r) => {
            let seq = seq_of(get(&r, 0)?)?;
            Ok((seq, (seq > 0).then(|| get(&r, 1)).transpose()?))
        }
        None => Ok((0, None)),
    }
}

/// `(through_seq, through_hash)` of the chain's trusted anchor; `(0, None)` for a chain never
/// pruned.
fn floor_of(
    tx: &mut Tx<'_>,
    trust: &Trust,
    chain: &ChainRef,
) -> Result<(u64, Option<String>), AuditError> {
    Ok(
        match super::trust::tenant_trusted_anchor(tx, trust, chain)? {
            Some(a) => (a.anchor.through_seq, Some(a.anchor.through_hash)),
            None => (0, None),
        },
    )
}

/// The largest boundary `tenant`'s active sinks let a prune of its chain reach with the head
/// at `head`, and the sink that sets it; `None` when none of its sinks is active.
pub(super) fn prune_bound(
    tx: &mut Tx<'_>,
    tenant: &TenantId,
    head: u64,
) -> Result<Option<(u64, String)>, AuditError> {
    Ok(active_cursors(tx, tenant.as_str(), false)?
        .into_iter()
        .map(|c| (allowed_through(&c, head), c.name))
        .min())
}

/// In the prune's transaction on `tenant`'s chain: move each of the tenant's active sinks
/// still below `through` to it and count the records after its cursor as dropped.
pub(super) fn record_prune_drops(
    tx: &mut Tx<'_>,
    tenant: &TenantId,
    through: u64,
    through_hash: &str,
    now: OffsetDateTime,
) -> Result<(), AuditError> {
    let t = tenant.as_str();
    for c in active_cursors(tx, t, true)? {
        if c.delivered_seq >= through {
            continue;
        }
        let from = c.delivered_seq + 1;
        drop_through(tx, t, &c, from, through, Some(through_hash), now)?;
    }
    Ok(())
}

/// Move `tenant`'s cursor `c` to `through`, counting `from..=through` as dropped.
fn drop_through(
    tx: &mut Tx<'_>,
    tenant: &str,
    c: &ExportCursor,
    from: u64,
    through: u64,
    through_hash: Option<&str>,
    now: OffsetDateTime,
) -> Result<(), AuditError> {
    let n = big(through + 1 - from, "count")?;
    tx.execute(
        "UPDATE tenant_export_cursors SET delivered_seq = $3, delivered_hash = $4, \
         pending_dropped = pending_dropped + $5, dropped_total = dropped_total + $5, \
         last_drop_from = $6, last_drop_through = $3, last_drop_at = $7, \
         inflight_through = NULL WHERE tenant = $1 AND name = $2",
        &[
            &tenant,
            &c.name,
            &big(through, "seq")?,
            &through_hash,
            &n,
            &big(from, "seq")?,
            &fmt_time(now)?,
        ],
    )?;
    Ok(())
}

/// The export cursors of one tenant's chain ([`crate::AuditChainsIn::chain_export_cursors`]).
pub(super) struct PgTenantExportCursors<'a> {
    pub(super) audit: &'a PostgresAudit,
    pub(super) chain: ChainRef,
    pub(super) tenant: TenantId,
}

impl AuditExportCursors for PgTenantExportCursors<'_> {
    fn export_register(
        &self,
        sinks: &[ExportSinkSpec],
        now: OffsetDateTime,
    ) -> Result<Vec<ExportCursor>, AuditError> {
        let inner = &self.audit.inner;
        let trust = inner.trust_of(&self.tenant);
        let t = self.tenant.as_str();
        let at = fmt_time(now)?;
        let lags = sinks
            .iter()
            .map(|s| {
                s.max_lag_records
                    .map(|l| big(l, "max_lag_records"))
                    .transpose()
            })
            .collect::<Result<Vec<_>, _>>()?;
        inner.store.tenant_write(&self.tenant, |tx| {
            // Two registrations of this tenant run one after the other; an advisory lock, not
            // a table lock, so a cursor writer holding its row is never waited on here.
            tx.lock_keys([("tenant_export_cursors", vec![t])])?;
            let (head, head_hash) = head_of(tx, t)?;
            let (floor, floor_hash) = floor_of(tx, &trust, &self.chain)?;
            tx.execute(
                "UPDATE tenant_export_cursors SET active = false WHERE tenant = $1",
                &[&t],
            )?;
            for (s, lag) in sinks.iter().zip(&lags) {
                if cursor_in(tx, t, &s.name)?.is_none() {
                    let (seq, hash) = match s.start {
                        ExportStart::Beginning => (floor, floor_hash.clone()),
                        ExportStart::Now => (head, head_hash.clone()),
                    };
                    let mut key = [0u8; 32];
                    aws_lc_rs::rand::SecureRandom::fill(
                        &aws_lc_rs::rand::SystemRandom::new(),
                        &mut key,
                    )
                    .map_err(|_| {
                        AuditError::Storage("no random bytes for an export blind key".into())
                    })?;
                    let bytes: &[u8] = &key;
                    let inserted = tx.execute(
                        "INSERT INTO tenant_export_cursors (tenant, name, delivered_seq, \
                         delivered_hash, max_lag_records, active, created_at, blind_key) \
                         VALUES ($1, $2, $3, $4, $5, true, $6, $7)",
                        &[&t, &s.name, &big(seq, "seq")?, &hash, lag, &at, &bytes],
                    );
                    key.fill(0);
                    inserted?;
                } else {
                    tx.execute(
                        "UPDATE tenant_export_cursors SET active = true, max_lag_records = $3 \
                         WHERE tenant = $1 AND name = $2",
                        &[&t, &s.name, lag],
                    )?;
                }
            }
            all_cursors(tx, t)
        })
    }

    fn export_cursor(&self, name: &str) -> Result<Option<ExportCursor>, AuditError> {
        let t = self.tenant.as_str();
        self.audit
            .inner
            .store
            .tenant_fenced_snapshot(&self.tenant, |tx| cursor_in(tx, t, name))
    }

    fn export_cursors(&self) -> Result<Vec<ExportCursor>, AuditError> {
        let t = self.tenant.as_str();
        self.audit
            .inner
            .store
            .tenant_fenced_snapshot(&self.tenant, |tx| all_cursors(tx, t))
    }

    fn export_mark_inflight(&self, name: &str, through: u64) -> Result<(), AuditError> {
        let t = self.tenant.as_str();
        let through = big(through, "seq")?;
        self.audit.inner.store.tenant_write(&self.tenant, |tx| {
            tx.batch("SET LOCAL synchronous_commit = on")?;
            let n = tx.execute(
                "UPDATE tenant_export_cursors SET inflight_through = $3 \
                 WHERE tenant = $1 AND name = $2",
                &[&t, &name, &through],
            )?;
            if n == 0 {
                return Err(no_row(name));
            }
            Ok(())
        })
    }

    fn export_blind_key(&self, name: &str) -> Result<Option<[u8; 32]>, AuditError> {
        let t = self.tenant.as_str();
        let v: Option<Vec<u8>> =
            self.audit
                .inner
                .store
                .tenant_fenced_snapshot(&self.tenant, |tx| {
                    tx.query_opt(
                    "SELECT blind_key FROM tenant_export_cursors WHERE tenant = $1 AND name = $2",
                    &[&t, &name],
                )?
                .map(|r| get(&r, 0))
                .transpose()
                })?;
        v.map(|mut v| {
            let key = <[u8; 32]>::try_from(v.as_slice()).map_err(|_| {
                AuditError::Storage(format!("audit export sink `{name}`: bad blind key"))
            });
            v.fill(0);
            key
        })
        .transpose()
    }

    fn export_prune_hold(&self) -> Result<Option<(u64, String)>, AuditError> {
        let tenant = &self.tenant;
        self.audit.inner.store.tenant_fenced_snapshot(tenant, |tx| {
            let (head, _) = head_of(tx, tenant.as_str())?;
            prune_bound(tx, tenant, head)
        })
    }

    fn export_commit(
        &self,
        name: &str,
        p: &ExportProgress,
        now: OffsetDateTime,
    ) -> Result<ExportCursor, AuditError> {
        let t = self.tenant.as_str();
        let at = fmt_time(now)?;
        self.audit.inner.store.tenant_write(&self.tenant, |tx| {
            let c = cursor_locked(tx, t, name)?;
            let (head, _) = head_of(tx, t)?;
            if p.through > head {
                return Err(AuditError::Storage(format!(
                    "audit export sink `{name}`: delivered through seq {}, past the head at \
                     seq {head}",
                    p.through
                )));
            }
            let raced = c.delivered_seq != p.after;
            let last_sent = p.last_sent.unwrap_or(c.last_sent_seq).max(c.last_sent_seq);
            let pending = if raced || p.last_sent.is_none() {
                c.pending_dropped
            } else {
                0
            };
            if p.through > c.delivered_seq {
                tx.execute(
                    "UPDATE tenant_export_cursors SET delivered_seq = $3, delivered_hash = $4, \
                     last_sent_seq = $5, pending_dropped = $6, inflight_through = NULL, \
                     delivered_at = $7 WHERE tenant = $1 AND name = $2",
                    &[
                        &t,
                        &name,
                        &big(p.through, "seq")?,
                        &p.through_hash,
                        &big(last_sent, "seq")?,
                        &big(pending, "count")?,
                        &at,
                    ],
                )?;
            } else {
                tx.execute(
                    "UPDATE tenant_export_cursors SET last_sent_seq = $3, pending_dropped = $4, \
                     inflight_through = NULL, delivered_at = $5 WHERE tenant = $1 AND name = $2",
                    &[
                        &t,
                        &name,
                        &big(last_sent, "seq")?,
                        &big(pending, "count")?,
                        &at,
                    ],
                )?;
            }
            cursor_in(tx, t, name)?.ok_or_else(|| no_row(name))
        })
    }

    fn export_skip_pruned(
        &self,
        name: &str,
        now: OffsetDateTime,
    ) -> Result<Option<(u64, u64)>, AuditError> {
        let inner = &self.audit.inner;
        let trust = inner.trust_of(&self.tenant);
        let t = self.tenant.as_str();
        let chain = &self.chain;
        let behind = inner.store.tenant_fenced_snapshot(&self.tenant, |tx| {
            let c = cursor_in(tx, t, name)?.ok_or_else(|| no_row(name))?;
            Ok(c.delivered_seq < floor_of(tx, &trust, chain)?.0)
        })?;
        if !behind {
            return Ok(None);
        }
        inner.store.tenant_write(&self.tenant, |tx| {
            let c = cursor_locked(tx, t, name)?;
            let (floor, floor_hash) = floor_of(tx, &trust, chain)?;
            if c.delivered_seq >= floor {
                return Ok(None);
            }
            let from = c.delivered_seq + 1;
            drop_through(tx, t, &c, from, floor, floor_hash.as_deref(), now)?;
            Ok(Some((from, floor)))
        })
    }

    fn export_head(&self) -> Result<u64, AuditError> {
        let t = self.tenant.as_str();
        self.audit
            .inner
            .store
            .tenant_fenced_snapshot(&self.tenant, |tx| Ok(head_of(tx, t)?.0))
    }
}

//! The `[[audit.export]]` cursors of a tenant's chain on SQLite (ADR-0039 section 6, point 12;
//! plan PR 12): one row per sink of the tenant in `tenant_export_cursors`, keyed by the tenant
//! and the sink's name, as `audit_export_cursors` holds the default chain's
//! (`export_cursor.rs`).
//!
//! Every statement names `tenant_export_cursors` and binds the tenant, and every head, floor
//! and record it reads is the tenant's chain's (`tenant_audit`, `tenant_audit_anchors`): a
//! tenant's sinks never see the default chain's cursors or records, nor another tenant's. A
//! registration marks inactive the tenant's other rows only. The writes run as the default
//! chain's do, each one short transaction under the store's lock and the write gate, and the
//! mark of a batch in flight syncs the WAL with no lock held (`SqliteAudit::export_sync`).
//!
//! Unlike the default chain's cursors on SQLite, and as on Postgres, a commit past the head of
//! the tenant's chain is refused ([`AuditError::Storage`]).
//!
//! A prune of the tenant's chain reads the tenant's active rows in its own transaction
//! ([`prune_bound`], [`record_prune_drops`]), as a prune of the default chain reads its own.

use attenuo_core::TenantId;
use rusqlite::{params, Connection, OptionalExtension};
use time::OffsetDateTime;

use super::export_cursor::{allowed_through, cursor_from_row, no_row, COLUMNS};
use super::tenant_chain::TenantTx;
use super::{fmt_time, seq_to_i64, SqliteAudit};
use crate::audit_store::AuditExportCursors;
use crate::chain::ChainRef;
use crate::chain_engine::ChainTx;
use crate::error::AuditError;
use crate::{ExportCursor, ExportProgress, ExportSinkSpec, ExportStart};

/// The table, created by migration 17: the columns of `audit_export_cursors`, keyed by the
/// tenant first.
pub(super) const TENANT_EXPORT_CURSOR_SCHEMA: &str = "
CREATE TABLE tenant_export_cursors (
    tenant            TEXT    NOT NULL,
    name              TEXT    NOT NULL,
    delivered_seq     INTEGER NOT NULL CHECK (delivered_seq >= 0),
    delivered_hash    TEXT NULL,
    last_sent_seq     INTEGER NOT NULL DEFAULT 0 CHECK (last_sent_seq >= 0),
    inflight_through  INTEGER NULL,
    pending_dropped   INTEGER NOT NULL DEFAULT 0 CHECK (pending_dropped >= 0),
    dropped_total     INTEGER NOT NULL DEFAULT 0 CHECK (dropped_total >= 0),
    last_drop_from    INTEGER NULL,
    last_drop_through INTEGER NULL,
    last_drop_at      TEXT NULL,
    max_lag_records   INTEGER NULL CHECK (max_lag_records IS NULL OR max_lag_records >= 0),
    active            INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    delivered_at      TEXT NULL,
    created_at        TEXT NOT NULL,
    blind_key         BLOB NOT NULL CHECK (length(blind_key) = 32),
    PRIMARY KEY (tenant, name)
);";

fn cursor_in(
    conn: &Connection,
    tenant: &TenantId,
    name: &str,
) -> Result<Option<ExportCursor>, AuditError> {
    Ok(conn
        .prepare_cached(&format!(
            "SELECT {COLUMNS} FROM tenant_export_cursors WHERE tenant = ?1 AND name = ?2"
        ))?
        .query_row(params![tenant.as_str(), name], cursor_from_row)
        .optional()?)
}

fn all_cursors(conn: &Connection, tenant: &TenantId) -> Result<Vec<ExportCursor>, AuditError> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {COLUMNS} FROM tenant_export_cursors WHERE tenant = ?1 ORDER BY name"
    ))?;
    let rows = stmt.query_map([tenant.as_str()], cursor_from_row)?;
    Ok(rows.collect::<Result<_, _>>()?)
}

fn active_cursors(conn: &Connection, tenant: &TenantId) -> Result<Vec<ExportCursor>, AuditError> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {COLUMNS} FROM tenant_export_cursors WHERE tenant = ?1 AND active = 1 \
         ORDER BY name"
    ))?;
    let rows = stmt.query_map([tenant.as_str()], cursor_from_row)?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// `(seq, entry_hash)` of the head of `chain`; `(0, None)` for a chain never written.
fn head_of(conn: &Connection, chain: &ChainRef) -> Result<(u64, Option<String>), AuditError> {
    let Some(mut tx) = TenantTx::new(conn, chain) else {
        return Err(AuditError::ChainNotServed(
            "the default chain's export cursors are not a tenant's".into(),
        ));
    };
    let (seq, hash) = tx.head_link()?;
    Ok((seq, (seq > 0).then_some(hash)))
}

/// `(through_seq, through_hash)` of the newest anchor of `tenant`'s chain; `(0, None)` for a
/// chain never pruned.
fn floor_of(conn: &Connection, tenant: &TenantId) -> Result<(u64, Option<String>), AuditError> {
    Ok(
        match super::tenant_retention::tenant_newest_anchor(conn, tenant)? {
            Some(a) => (a.anchor.through_seq, Some(a.anchor.through_hash)),
            None => (0, None),
        },
    )
}

/// The largest boundary `tenant`'s active sinks let a prune of its chain reach with the head
/// at `head`, and the sink that sets it; `None` when none of its sinks is active.
pub(super) fn prune_bound(
    conn: &Connection,
    tenant: &TenantId,
    head: u64,
) -> Result<Option<(u64, String)>, AuditError> {
    Ok(active_cursors(conn, tenant)?
        .into_iter()
        .map(|c| (allowed_through(&c, head), c.name))
        .min())
}

/// In the prune's transaction on `tenant`'s chain: move each of the tenant's active sinks
/// still below `through` to it and count the records after its cursor as dropped, as the
/// default chain's prune does for its own sinks.
pub(super) fn record_prune_drops(
    conn: &Connection,
    tenant: &TenantId,
    through: u64,
    through_hash: &str,
    now: OffsetDateTime,
) -> Result<(), AuditError> {
    for c in active_cursors(conn, tenant)? {
        if c.delivered_seq >= through {
            continue;
        }
        let from = c.delivered_seq + 1;
        drop_through(conn, tenant, &c, from, through, Some(through_hash), now)?;
    }
    Ok(())
}

/// Move `tenant`'s cursor `c` to `through`, counting `from..=through` as dropped.
fn drop_through(
    conn: &Connection,
    tenant: &TenantId,
    c: &ExportCursor,
    from: u64,
    through: u64,
    through_hash: Option<&str>,
    now: OffsetDateTime,
) -> Result<(), AuditError> {
    let n = through + 1 - from;
    conn.execute(
        "UPDATE tenant_export_cursors SET delivered_seq = ?3, delivered_hash = ?4, \
         pending_dropped = pending_dropped + ?5, dropped_total = dropped_total + ?5, \
         last_drop_from = ?6, last_drop_through = ?3, last_drop_at = ?7, \
         inflight_through = NULL WHERE tenant = ?1 AND name = ?2",
        params![
            tenant.as_str(),
            c.name,
            seq_to_i64(through)?,
            through_hash,
            seq_to_i64(n)?,
            seq_to_i64(from)?,
            fmt_time(now)?,
        ],
    )?;
    Ok(())
}

/// The export cursors of one tenant's chain ([`crate::AuditChainsIn::chain_export_cursors`]).
pub(super) struct TenantExportCursors<'a> {
    pub(super) audit: &'a SqliteAudit,
    pub(super) chain: ChainRef,
    pub(super) tenant: TenantId,
}

impl AuditExportCursors for TenantExportCursors<'_> {
    fn export_register(
        &self,
        sinks: &[ExportSinkSpec],
        now: OffsetDateTime,
    ) -> Result<Vec<ExportCursor>, AuditError> {
        let t = &self.tenant;
        let mut conn = self.audit.inner.conn.lock()?;
        let _gate = self.audit.inner.gate.hold();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let (head, head_hash) = head_of(&tx, &self.chain)?;
        let (floor, floor_hash) = floor_of(&tx, t)?;
        let at = fmt_time(now)?;
        tx.execute(
            "UPDATE tenant_export_cursors SET active = 0 WHERE tenant = ?1",
            [t.as_str()],
        )?;
        for s in sinks {
            let lag = s.max_lag_records.map(seq_to_i64).transpose()?;
            if cursor_in(&tx, t, &s.name)?.is_none() {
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
                let inserted = tx.execute(
                    "INSERT INTO tenant_export_cursors (tenant, name, delivered_seq, \
                     delivered_hash, max_lag_records, active, created_at, blind_key) \
                     VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?7)",
                    params![
                        t.as_str(),
                        s.name,
                        seq_to_i64(seq)?,
                        hash,
                        lag,
                        at,
                        &key[..]
                    ],
                );
                key.fill(0);
                inserted?;
            } else {
                tx.execute(
                    "UPDATE tenant_export_cursors SET active = 1, max_lag_records = ?3 \
                     WHERE tenant = ?1 AND name = ?2",
                    params![t.as_str(), s.name, lag],
                )?;
            }
        }
        let rows = all_cursors(&tx, t)?;
        tx.commit()?;
        Ok(rows)
    }

    fn export_cursor(&self, name: &str) -> Result<Option<ExportCursor>, AuditError> {
        let conn = self.audit.read_conn()?;
        cursor_in(&conn, &self.tenant, name)
    }

    fn export_cursors(&self) -> Result<Vec<ExportCursor>, AuditError> {
        let conn = self.audit.read_conn()?;
        all_cursors(&conn, &self.tenant)
    }

    fn export_mark_inflight(&self, name: &str, through: u64) -> Result<(), AuditError> {
        {
            let mut conn = self.audit.inner.conn.lock()?;
            let _gate = self.audit.inner.gate.hold();
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let n = tx.execute(
                "UPDATE tenant_export_cursors SET inflight_through = ?3 \
                 WHERE tenant = ?1 AND name = ?2",
                params![self.tenant.as_str(), name, seq_to_i64(through)?],
            )?;
            if n == 0 {
                return Err(no_row(name));
            }
            tx.commit()?;
        }
        self.audit.export_sync()
    }

    fn export_blind_key(&self, name: &str) -> Result<Option<[u8; 32]>, AuditError> {
        let conn = self.audit.read_conn()?;
        let v: Option<Vec<u8>> = conn
            .prepare_cached(
                "SELECT blind_key FROM tenant_export_cursors WHERE tenant = ?1 AND name = ?2",
            )?
            .query_row(params![self.tenant.as_str(), name], |r| r.get(0))
            .optional()?;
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
        let conn = self.audit.read_conn()?;
        let (head, _) = head_of(&conn, &self.chain)?;
        prune_bound(&conn, &self.tenant, head)
    }

    fn export_commit(
        &self,
        name: &str,
        p: &ExportProgress,
        now: OffsetDateTime,
    ) -> Result<ExportCursor, AuditError> {
        let t = &self.tenant;
        let mut conn = self.audit.inner.conn.lock()?;
        let _gate = self.audit.inner.gate.hold();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let c = cursor_in(&tx, t, name)?.ok_or_else(|| no_row(name))?;
        // Fail closed, as on Postgres: a batch is never committed past the chain's head.
        let (head, _) = head_of(&tx, &self.chain)?;
        if p.through > head {
            return Err(AuditError::Storage(format!(
                "audit export sink `{name}`: delivered through seq {}, past the head at seq \
                 {head}",
                p.through
            )));
        }
        let at = fmt_time(now)?;
        let raced = c.delivered_seq != p.after;
        let last_sent = p.last_sent.unwrap_or(c.last_sent_seq).max(c.last_sent_seq);
        let pending = if raced || p.last_sent.is_none() {
            c.pending_dropped
        } else {
            0
        };
        if p.through > c.delivered_seq {
            tx.execute(
                "UPDATE tenant_export_cursors SET delivered_seq = ?3, delivered_hash = ?4, \
                 last_sent_seq = ?5, pending_dropped = ?6, inflight_through = NULL, \
                 delivered_at = ?7 WHERE tenant = ?1 AND name = ?2",
                params![
                    t.as_str(),
                    name,
                    seq_to_i64(p.through)?,
                    p.through_hash,
                    seq_to_i64(last_sent)?,
                    seq_to_i64(pending)?,
                    at
                ],
            )?;
        } else {
            tx.execute(
                "UPDATE tenant_export_cursors SET last_sent_seq = ?3, pending_dropped = ?4, \
                 inflight_through = NULL, delivered_at = ?5 WHERE tenant = ?1 AND name = ?2",
                params![
                    t.as_str(),
                    name,
                    seq_to_i64(last_sent)?,
                    seq_to_i64(pending)?,
                    at
                ],
            )?;
        }
        let out = cursor_in(&tx, t, name)?.ok_or_else(|| no_row(name))?;
        tx.commit()?;
        Ok(out)
    }

    fn export_skip_pruned(
        &self,
        name: &str,
        now: OffsetDateTime,
    ) -> Result<Option<(u64, u64)>, AuditError> {
        let t = &self.tenant;
        {
            let conn = self.audit.read_conn()?;
            let c = cursor_in(&conn, t, name)?.ok_or_else(|| no_row(name))?;
            if c.delivered_seq >= floor_of(&conn, t)?.0 {
                return Ok(None);
            }
        }
        let mut conn = self.audit.inner.conn.lock()?;
        let _gate = self.audit.inner.gate.hold();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let c = cursor_in(&tx, t, name)?.ok_or_else(|| no_row(name))?;
        let (floor, floor_hash) = floor_of(&tx, t)?;
        if c.delivered_seq >= floor {
            return Ok(None);
        }
        let from = c.delivered_seq + 1;
        drop_through(&tx, t, &c, from, floor, floor_hash.as_deref(), now)?;
        tx.commit()?;
        Ok(Some((from, floor)))
    }

    fn export_head(&self) -> Result<u64, AuditError> {
        let conn = self.audit.read_conn()?;
        Ok(head_of(&conn, &self.chain)?.0)
    }
}

//! The key history (`key_history`): [`KeyHistoryIn`] for [`SqliteAudit`]. An add is one
//! `BEGIN IMMEDIATE` transaction on the writer's connection under the file's write gate,
//! committed with `synchronous=FULL`, so a row is on disk before its key signs. See
//! [`crate::key_history`] for what a row says and what it does not.

use attenuo_core::TenantId;
use rusqlite::{params, OptionalExtension, Row, TransactionBehavior};

use super::log::RETAINED_CHECKPOINT;
use super::SqliteAudit;
use crate::error::AuditError;
use crate::key_history::{
    check_new, check_next, read_limit, whole, KeyHistoryIn, KeyHistoryRow, StoredRow,
};

fn stored(v: u64, what: &str) -> Result<i64, AuditError> {
    i64::try_from(v)
        .map_err(|_| AuditError::Storage(format!("a key history row's {what} is out of range")))
}

/// The columns of a row. A value of another type than its column's, which only a writer past
/// the checks can leave, is an error that names the column.
fn read_row(r: &Row<'_>) -> Result<StoredRow, AuditError> {
    Ok(StoredRow {
        n: r.get(0)?,
        event: r.get(1)?,
        kid: r.get(2)?,
        public_key: r.get(3)?,
        source: r.get(4)?,
        at: r.get(5)?,
        longest: r.get(6)?,
        first_known: r.get(7)?,
        epoch: r.get(8)?,
    })
}

impl KeyHistoryIn for SqliteAudit {
    fn key_history(&self, tenant: &TenantId) -> Result<Vec<KeyHistoryRow>, AuditError> {
        let conn = self.read_conn()?;
        let mut stmt = conn.prepare(
            "SELECT n, event, kid, public_key, source, at, longest, first_known, epoch \
             FROM key_history WHERE tenant = ?1 ORDER BY n LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![tenant.as_str(), read_limit()], |r| Ok(read_row(r)))?
            .collect::<Result<Vec<_>, _>>()?;
        whole(tenant, rows)
    }

    fn add_key_history(&self, tenant: &TenantId, rows: &[KeyHistoryRow]) -> Result<(), AuditError> {
        check_new(tenant, rows)?;
        let Some(first) = rows.first() else {
            return Ok(());
        };
        let inner = &self.inner;
        let mut conn = inner.conn.lock()?;
        inner.end_open_transaction(&conn)?;
        let _gate = inner.gate.hold();
        super::connection::with_full_sync(&mut conn, inner.relaxed_sync, |conn| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let highest: Option<i64> = tx.query_row(
                "SELECT max(n) FROM key_history WHERE tenant = ?1",
                [tenant.as_str()],
                |r| r.get(0),
            )?;
            check_next(tenant, highest.unwrap_or(0), first.n)?;
            for row in rows {
                tx.execute(
                    "INSERT INTO key_history (tenant, n, event, kid, public_key, source, at, \
                     longest, first_known, epoch) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL)",
                    params![
                        tenant.as_str(),
                        stored(row.n, "n")?,
                        row.event.as_str(),
                        row.kid,
                        row.public_key.as_slice(),
                        row.source,
                        row.at,
                        row.longest.map(|l| stored(l, "longest")).transpose()?,
                        row.first_known,
                    ],
                )?;
            }
            tx.commit()?;
            Ok::<_, AuditError>(())
        })?
    }

    fn log_names_signer(&self, tenant: &TenantId, kid: &str) -> Result<bool, AuditError> {
        let conn = self.read_conn()?;
        if !tenant.is_default() {
            return Ok(conn
                .prepare_cached(
                    "SELECT EXISTS (SELECT 1 FROM tenant_checkpoints WHERE tenant = ?1 AND kid = ?2) \
                     OR EXISTS (SELECT 1 FROM tenant_audit_anchors WHERE tenant = ?1 AND kid = ?2)",
                )?
                .query_row(params![tenant.as_str(), kid], |r| r.get(0))?);
        }
        let own_log: Option<i64> = conn
            .prepare_cached(&format!(
                "SELECT 1 FROM checkpoints WHERE kid = ?1 AND {RETAINED_CHECKPOINT} \
                 UNION ALL SELECT 1 FROM audit_anchors WHERE kid = ?1 LIMIT 1"
            ))?
            .query_row([kid], |r| r.get(0))
            .optional()?;
        if own_log.is_some() {
            return Ok(true);
        }
        // The chains `signing_kids` counts too: those without keys of their own.
        let mut stmt = conn.prepare_cached(
            "SELECT tenant FROM tenant_checkpoints WHERE kid = ?1 \
             UNION SELECT tenant FROM tenant_audit_anchors WHERE kid = ?1",
        )?;
        let mut rows = stmt.query([kid])?;
        while let Some(r) = rows.next()? {
            let name: String = r.get(0)?;
            if TenantId::parse(&name).is_ok_and(|t| !self.inner.chain_keys.is_own(&t)) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key_history::KeyHistoryEvent;

    fn row(n: u64) -> KeyHistoryRow {
        KeyHistoryRow::new(n, KeyHistoryEvent::Audit, [1; 32], "file", 1, None, false).unwrap()
    }

    /// An add commits with `synchronous=FULL` on a log that otherwise runs relaxed: a trigger of
    /// the log's own connection notes the level inside the transaction. The connection goes back
    /// to its level.
    #[test]
    fn an_add_is_synced() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = SqliteAudit::open(dir.path().join("history.sqlite")).unwrap();
        std::sync::Arc::get_mut(&mut log.inner)
            .expect("no other handle")
            .relaxed_sync = Some(1);
        log.inner
            .conn
            .lock()
            .unwrap()
            .execute_batch(
                "PRAGMA synchronous = NORMAL;
                 CREATE TEMP TABLE seen (level INTEGER);
                 CREATE TEMP TRIGGER on_insert AFTER INSERT ON main.key_history BEGIN
                     INSERT INTO seen SELECT synchronous FROM pragma_synchronous;
                 END;",
            )
            .unwrap();
        log.add_key_history(&TenantId::default_tenant(), &[row(1), row(2)])
            .unwrap();
        let conn = log.inner.conn.lock().unwrap();
        let read = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap() };
        assert_eq!(read("SELECT count(*) FROM seen WHERE level = 2"), 2);
        assert_eq!(read("PRAGMA synchronous"), 1);
    }

    /// A transaction that a commit left open on the writer's connection is rolled back before an
    /// add, as before an append: its rows are not committed with the history.
    #[test]
    fn an_add_does_not_commit_what_was_left_open() {
        let log = SqliteAudit::open_in_memory().unwrap();
        let tenant = TenantId::default_tenant();
        log.add_key_history(&tenant, &[row(1)]).unwrap();
        log.inner
            .conn
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TABLE left_open (x); BEGIN IMMEDIATE; INSERT INTO left_open VALUES (1);",
            )
            .unwrap();
        log.add_key_history(&tenant, &[row(2)]).unwrap();
        let conn = log.inner.conn.lock().unwrap();
        assert!(conn.is_autocommit());
        let read = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap() };
        assert_eq!(read("SELECT count(*) FROM left_open"), 0);
        assert_eq!(read("SELECT count(*) FROM key_history"), 2);
    }

    /// An add that fails at its last row adds none, and the next one starts afresh.
    #[test]
    fn an_add_is_all_or_nothing() {
        let log = SqliteAudit::open_in_memory().unwrap();
        let tenant = TenantId::default_tenant();
        log.inner
            .conn
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TEMP TRIGGER fails BEFORE INSERT ON main.key_history WHEN NEW.n = 3
                 BEGIN SELECT RAISE(FAIL, 'no more'); END;",
            )
            .unwrap();
        let e = log
            .add_key_history(&tenant, &[row(1), row(2), row(3)])
            .unwrap_err();
        assert!(e.to_string().contains("no more"), "{e}");
        assert_eq!(log.key_history(&tenant).unwrap(), []);
        log.add_key_history(&tenant, &[row(1), row(2)]).unwrap();
        assert_eq!(log.key_history(&tenant).unwrap().len(), 2);
    }
}

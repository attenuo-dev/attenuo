//! The facts of [`crate::encryption_rows`] on SQLite.

use super::log::SqliteAudit;
use crate::encryption_rows::{EncryptionRow, CONSOLE_ACCOUNT_TABLES, ENCRYPTION_TABLES};
use crate::error::AuditError;

impl SqliteAudit {
    /// A row that says the content of this store is, or was, sealed, of any tenant; `None` when
    /// nothing in the store is sealed ([`crate::encryption_rows`] says why these rows tell).
    ///
    /// # Errors
    ///
    /// A store fault.
    pub fn encryption_row(&self) -> Result<Option<EncryptionRow>, AuditError> {
        let conn = self.read_conn()?;
        for table in ENCRYPTION_TABLES {
            let sql = format!("SELECT min(tenant) FROM {table}");
            if let Some(tenant) = conn.query_row(&sql, [], |r| r.get(0))? {
                return Ok(Some(EncryptionRow { table, tenant }));
            }
        }
        Ok(None)
    }

    /// The first of [`CONSOLE_ACCOUNT_TABLES`] that has a row.
    ///
    /// # Errors
    ///
    /// A store fault.
    pub fn console_account_rows(&self) -> Result<Option<&'static str>, AuditError> {
        let conn = self.read_conn()?;
        for table in CONSOLE_ACCOUNT_TABLES {
            // The console's tables have no tenant column.
            let sql = format!("SELECT EXISTS (SELECT 1 FROM {table})");
            if conn.query_row(&sql, [], |r| r.get(0))? {
                return Ok(Some(table));
            }
        }
        Ok(None)
    }
}

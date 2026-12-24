//! The facts of [`crate::encryption_rows`] on Postgres. The tables of the keys are under forced
//! row-level security, so they are read in the platform scope: without it a read sees no row,
//! and a sealed store would read as a clear one. There is no fence, since a node that does not
//! lead must not start over a sealed store either.

use super::{get, PostgresAudit};
use crate::encryption_rows::{EncryptionRow, CONSOLE_ACCOUNT_TABLES, ENCRYPTION_TABLES};
use crate::error::AuditError;

/// The first tenant by name in each of [`ENCRYPTION_TABLES`], in their order.
const FIRST_TENANT: [&str; ENCRYPTION_TABLES.len()] = [
    "SELECT min(tenant) FROM encryption_keys",
    "SELECT min(tenant) FROM encryption_state",
    "SELECT min(tenant) FROM encryption_forget",
];

/// Whether each of [`CONSOLE_ACCOUNT_TABLES`] has a row, in their order. They have no tenant
/// column.
const HAS_ROW: [&str; CONSOLE_ACCOUNT_TABLES.len()] = [
    "SELECT EXISTS (SELECT 1 FROM console_accounts)",
    "SELECT EXISTS (SELECT 1 FROM console_groups)",
    "SELECT EXISTS (SELECT 1 FROM console_group_members)",
];

impl PostgresAudit {
    /// A row that says the content of this store is, or was, sealed, of any tenant; `None` when
    /// nothing in the store is sealed ([`crate::encryption_rows`] says why these rows tell).
    ///
    /// # Errors
    ///
    /// A store fault.
    pub fn encryption_row(&self) -> Result<Option<EncryptionRow>, AuditError> {
        self.inner.store.platform_snapshot(|tx| {
            for (table, sql) in ENCRYPTION_TABLES.into_iter().zip(FIRST_TENANT) {
                let first: Option<String> = get(&tx.query_one(sql, &[])?, 0)?;
                if let Some(tenant) = first {
                    return Ok(Some(EncryptionRow { table, tenant }));
                }
            }
            Ok(None)
        })
    }

    /// The first of [`CONSOLE_ACCOUNT_TABLES`] that has a row.
    ///
    /// # Errors
    ///
    /// A store fault.
    pub fn console_account_rows(&self) -> Result<Option<&'static str>, AuditError> {
        self.inner.store.snapshot(|tx| {
            for (table, sql) in CONSOLE_ACCOUNT_TABLES.into_iter().zip(HAS_ROW) {
                if get(&tx.query_one(sql, &[])?, 0)? {
                    return Ok(Some(table));
                }
            }
            Ok(None)
        })
    }
}

//! [`ChainKeyRecords`] for [`SqliteAudit`]: the clear records of the tenants' keys, in the
//! default chain and in each tenant's.

use attenuo_core::{DecisionRecord, TenantId};
use rusqlite::params;

use super::log::{entry_from_row, ENTRY_COLUMNS, RETAINED};
use super::SqliteAudit;
use crate::chain::ChainRef;
use crate::chains::stamped;
use crate::error::AuditError;
use crate::log::AuditEntry;
use crate::record_seal::{check_key_record, check_key_tool, key_records_of, ChainKeyRecords};

impl ChainKeyRecords for SqliteAudit {
    fn append_key_record(
        &self,
        tenant: &TenantId,
        record: DecisionRecord,
    ) -> Result<AuditEntry, AuditError> {
        check_key_record(&record)?;
        let chain = ChainRef::of(tenant);
        let record = stamped(&chain, record)?;
        self.append_with(&chain, record, true, true)
    }

    fn key_records(
        &self,
        tenant: &TenantId,
        tool: &str,
    ) -> Result<Vec<DecisionRecord>, AuditError> {
        check_key_tool(tool)?;
        let conn = self.read_conn()?;
        // No key record names a chain id, which narrows the read by an index in both tables.
        let own = "chain_id IS NULL AND kind = 'admin' AND tool = ?1";
        let entries: Result<Vec<AuditEntry>, AuditError> = if tenant.is_default() {
            conn.prepare_cached(&format!(
                "SELECT {ENTRY_COLUMNS} FROM audit WHERE {own} AND {RETAINED} ORDER BY seq"
            ))?
            .query_map(params![tool], |row| Ok(entry_from_row(row)))?
            .map(|r| r?)
            .collect()
        } else {
            conn.prepare_cached(&format!(
                "SELECT {ENTRY_COLUMNS} FROM tenant_audit WHERE tenant = ?2 AND {own} \
                 AND seq > COALESCE((SELECT MAX(n.through_seq) FROM tenant_audit_anchors n \
                 WHERE n.tenant = ?2), 0) ORDER BY seq"
            ))?
            .query_map(params![tool, tenant.as_str()], |row| {
                Ok(entry_from_row(row))
            })?
            .map(|r| r?)
            .collect()
        };
        key_records_of(tenant, entries?)
    }
}

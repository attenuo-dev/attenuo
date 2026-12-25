//! [`ChainKeyRecords`] for [`SqliteAudit`]: the clear records of the tenants' keys, in the
//! default chain and in each tenant's.

use attenuo_core::{DecisionRecord, TenantId};

use super::SqliteAudit;
use crate::chain::ChainRef;
use crate::chains::stamped;
use crate::error::AuditError;
use crate::log::AuditEntry;
use crate::record_seal::{
    check_key_record, check_key_state, check_key_tool, check_rewrap, key_records_of, key_states_of,
    rewraps_of, ChainKeyRecords, HeaderOnlyCounts,
};
use crate::sealed_log::{KEY_STATE_TOOLS, REWRAP_TOOL};

impl SqliteAudit {
    /// The records this log wrote with their header only.
    pub fn header_only_counts(&self) -> HeaderOnlyCounts {
        self.inner.sealing.header_only.clone()
    }
}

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

    fn append_key_state(
        &self,
        tenant: &TenantId,
        record: DecisionRecord,
    ) -> Result<AuditEntry, AuditError> {
        check_key_state(&record)?;
        let chain = ChainRef::of(tenant);
        let record = stamped(&chain, record)?;
        self.append_with(&chain, record, true, false)
    }

    fn append_rewrap(
        &self,
        tenant: &TenantId,
        record: DecisionRecord,
    ) -> Result<AuditEntry, AuditError> {
        check_rewrap(self, tenant, &record)?;
        let chain = ChainRef::of(tenant);
        let record = stamped(&chain, record)?;
        self.append_with(&chain, record, true, false)
    }

    fn key_records(
        &self,
        tenant: &TenantId,
        tool: &str,
    ) -> Result<Vec<DecisionRecord>, AuditError> {
        check_key_tool(tool)?;
        let conn = self.read_conn()?;
        let of = (!tenant.is_default()).then_some(tenant);
        key_records_of(tenant, super::opening::key_entries(&conn, of, tool)?)
    }

    fn key_states(&self, tenant: &TenantId) -> Result<Vec<DecisionRecord>, AuditError> {
        let conn = self.read_conn()?;
        let of = (!tenant.is_default()).then_some(tenant);
        let mut entries = Vec::new();
        for tool in KEY_STATE_TOOLS {
            entries.extend(super::opening::key_entries(&conn, of, tool)?);
        }
        key_states_of(tenant, entries)
    }

    fn rewraps(&self, tenant: &TenantId) -> Result<Vec<DecisionRecord>, AuditError> {
        let conn = self.read_conn()?;
        let of = (!tenant.is_default()).then_some(tenant);
        rewraps_of(tenant, super::opening::key_entries(&conn, of, REWRAP_TOOL)?)
    }
}

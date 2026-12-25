//! [`ChainKeyRecords`] for [`PostgresAudit`]: the clear records of the tenants' keys, in the
//! default chain and in each tenant's.

use attenuo_core::{DecisionRecord, TenantId};

use super::log::PostgresAudit;
use super::opening::{key_entries, tenant_key_entries};
use crate::chain::ChainRef;
use crate::chains::{stamped, AuditChainsIn};
use crate::error::AuditError;
use crate::log::AuditEntry;
use crate::pending::ChainOptions;
use crate::record_seal::{
    check_key_record, check_key_state, check_key_tool, check_rewrap, key_records_of, key_states_of,
    rewraps_of, ChainKeyRecords, HeaderOnlyCounts,
};
use crate::sealed_log::{KEY_STATE_TOOLS, REWRAP_TOOL};

impl PostgresAudit {
    /// The records this log wrote with their header only.
    pub fn header_only_counts(&self) -> HeaderOnlyCounts {
        self.inner.sealing.header_only.clone()
    }

    /// The entries of `tenant`'s chain that name one of `tools`, above the anchor this handle
    /// trusts, as every read is.
    fn entries_of_tools(
        &self,
        tenant: &TenantId,
        tools: &[&str],
    ) -> Result<Vec<AuditEntry>, AuditError> {
        let mut entries = Vec::new();
        if tenant.is_default() {
            self.inner.store.fenced_snapshot(|tx| {
                for tool in tools {
                    entries.extend(key_entries(tx, &self.inner.trust, tool)?);
                }
                Ok(())
            })?;
        } else {
            let trust = self.inner.trust_of(tenant);
            let chain = ChainRef::of(tenant);
            self.inner.store.tenant_fenced_snapshot(tenant, |tx| {
                for tool in tools {
                    entries.extend(tenant_key_entries(tx, &trust, &chain, tool)?);
                }
                Ok(())
            })?;
        }
        Ok(entries)
    }
}

impl ChainKeyRecords for PostgresAudit {
    fn append_key_record(
        &self,
        tenant: &TenantId,
        record: DecisionRecord,
    ) -> Result<AuditEntry, AuditError> {
        check_key_record(&record)?;
        if tenant.is_default() {
            return self.append_with(stamped(&ChainRef::default_chain(), record)?, true);
        }
        let opts = ChainOptions {
            synced: true,
            slack: true,
        };
        self.chain_append(tenant, record, opts)
    }

    fn append_key_state(
        &self,
        tenant: &TenantId,
        record: DecisionRecord,
    ) -> Result<AuditEntry, AuditError> {
        check_key_state(&record)?;
        if tenant.is_default() {
            return self.append_with(stamped(&ChainRef::default_chain(), record)?, false);
        }
        let opts = ChainOptions {
            synced: true,
            slack: false,
        };
        self.chain_append(tenant, record, opts)
    }

    fn append_rewrap(
        &self,
        tenant: &TenantId,
        record: DecisionRecord,
    ) -> Result<AuditEntry, AuditError> {
        check_rewrap(self, tenant, &record)?;
        if tenant.is_default() {
            return self.append_with(stamped(&ChainRef::default_chain(), record)?, false);
        }
        let opts = ChainOptions {
            synced: true,
            slack: false,
        };
        self.chain_append(tenant, record, opts)
    }

    fn key_records(
        &self,
        tenant: &TenantId,
        tool: &str,
    ) -> Result<Vec<DecisionRecord>, AuditError> {
        check_key_tool(tool)?;
        key_records_of(tenant, self.entries_of_tools(tenant, &[tool])?)
    }

    fn key_states(&self, tenant: &TenantId) -> Result<Vec<DecisionRecord>, AuditError> {
        key_states_of(tenant, self.entries_of_tools(tenant, &KEY_STATE_TOOLS)?)
    }

    fn rewraps(&self, tenant: &TenantId) -> Result<Vec<DecisionRecord>, AuditError> {
        rewraps_of(tenant, self.entries_of_tools(tenant, &[REWRAP_TOOL])?)
    }
}

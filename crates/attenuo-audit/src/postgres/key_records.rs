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
use crate::record_seal::{check_key_record, check_key_tool, key_records_of, ChainKeyRecords};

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

    fn key_records(
        &self,
        tenant: &TenantId,
        tool: &str,
    ) -> Result<Vec<DecisionRecord>, AuditError> {
        check_key_tool(tool)?;
        // Above the anchor this handle trusts, as every read is.
        let entries = if tenant.is_default() {
            self.inner
                .store
                .fenced_snapshot(|tx| key_entries(tx, &self.inner.trust, tool))?
        } else {
            let trust = self.inner.trust_of(tenant);
            let chain = ChainRef::of(tenant);
            self.inner
                .store
                .tenant_fenced_snapshot(tenant, |tx| tenant_key_entries(tx, &trust, &chain, tool))?
        };
        key_records_of(tenant, entries)
    }
}

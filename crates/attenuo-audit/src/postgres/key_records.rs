//! [`ChainKeyRecords`] for [`PostgresAudit`]: the clear records of the tenants' keys, in the
//! default chain and in each tenant's.

use attenuo_core::{DecisionRecord, TenantId};

use super::big;
use super::log::{entry_columns, entry_of, PostgresAudit};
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
        // Above the anchor this handle trusts, as every read is. No key record names a
        // chain id, which narrows the read by an index in both tables.
        let rows = if tenant.is_default() {
            self.inner.store.fenced_snapshot(|tx| {
                let floor = self.inner.floor(tx)?;
                tx.query(
                    concat!(
                        "SELECT ",
                        entry_columns!(),
                        " FROM audit WHERE chain_id IS NULL AND kind = 'admin' AND tool = $1 \
                         AND seq > $2 AND seq <= (SELECT seq FROM audit_head WHERE id = 1) \
                         ORDER BY seq"
                    ),
                    &[&tool, &floor],
                )
            })?
        } else {
            let chain = ChainRef::of(tenant);
            let trust = self.inner.trust_of(tenant);
            let t = tenant.as_str();
            self.inner.store.tenant_fenced_snapshot(tenant, |tx| {
                let floor = super::trust::tenant_trusted_anchor(tx, &trust, &chain)?
                    .map_or(0, |a| a.anchor.through_seq);
                let floor = big(floor, "seq")?;
                tx.query(
                    concat!(
                        "SELECT ",
                        entry_columns!(),
                        " FROM tenant_audit WHERE tenant = $3 AND chain_id IS NULL \
                         AND kind = 'admin' AND tool = $1 AND seq > $2 AND seq <= \
                         (SELECT seq FROM tenant_audit_heads WHERE tenant = $3) ORDER BY seq"
                    ),
                    &[&tool, &floor, &t],
                )
            })?
        };
        let entries: Result<Vec<_>, _> = rows.iter().map(entry_of).collect();
        key_records_of(tenant, entries?)
    }
}

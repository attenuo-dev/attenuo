//! A server whose audit records are stored sealed (ADR-0040), with the test keys of
//! `attenuo-audit`: no released server turns this on.

use std::sync::Arc;

use attenuo_audit::record_seal::testing::TestRecordSealing;
use attenuo_audit::record_seal::ChainKeyRecords;
use attenuo_audit::{AuditEntry, AuditError, AuditStore, KeyRowsIn, SqliteAudit, SqliteLeaseStore};
use attenuo_core::{DecisionRecord, TenantId};
use attenuo_server::AppState;

/// What makes a store one that may hold sealed records, for its owner to run.
pub const RAISE_GATE: &str = "UPDATE audit_meta SET value = '3' WHERE key = 'min_reader_version'";

/// The server's own audit store, as the test keys write their records to it.
struct Own(Arc<dyn AuditStore>);

impl Own {
    fn records(&self) -> &dyn ChainKeyRecords {
        let any = (*self.0).as_any();
        #[cfg(feature = "postgres")]
        if let Some(log) = any.downcast_ref::<attenuo_audit::PostgresAudit>() {
            return log;
        }
        any.downcast_ref::<SqliteAudit>().expect("a known store")
    }
}

impl ChainKeyRecords for Own {
    fn append_key_record(
        &self,
        tenant: &TenantId,
        record: DecisionRecord,
    ) -> Result<AuditEntry, AuditError> {
        self.records().append_key_record(tenant, record)
    }

    fn key_records(
        &self,
        tenant: &TenantId,
        tool: &str,
    ) -> Result<Vec<DecisionRecord>, AuditError> {
        self.records().key_records(tenant, tool)
    }

    fn append_key_state(
        &self,
        tenant: &TenantId,
        record: DecisionRecord,
    ) -> Result<AuditEntry, AuditError> {
        self.records().append_key_state(tenant, record)
    }

    fn key_states(&self, tenant: &TenantId) -> Result<Vec<DecisionRecord>, AuditError> {
        self.records().key_states(tenant)
    }

    fn append_rewrap(
        &self,
        tenant: &TenantId,
        record: DecisionRecord,
    ) -> Result<AuditEntry, AuditError> {
        self.records().append_rewrap(tenant, record)
    }

    fn rewraps(&self, tenant: &TenantId) -> Result<Vec<DecisionRecord>, AuditError> {
        self.records().rewraps(tenant)
    }
}

/// The server's own store of leases, where the rows of keys are.
fn rows_of(state: &AppState) -> &dyn KeyRowsIn {
    let any = (**state.unscoped_leases()).as_any();
    #[cfg(feature = "postgres")]
    if let Some(rows) = any.downcast_ref::<attenuo_audit::PostgresLeaseStore>() {
        return rows;
    }
    any.downcast_ref::<SqliteLeaseStore>()
        .expect("a known store")
}

/// The keys of the default tenant, for as long as this is held.
pub struct Keys {
    _own: Arc<Own>,
    pub sealing: Arc<TestRecordSealing>,
}

/// Seal the default tenant's records from now on.
pub fn seal(state: &AppState) -> Keys {
    let rows = rows_of(state);
    let own = Arc::new(Own(state.unscoped_audit().clone()));
    let log: Arc<dyn ChainKeyRecords> = own.clone();
    let sealing = TestRecordSealing::new(&[TenantId::default_tenant()], rows, Arc::downgrade(&log));
    let any = (*own.0).as_any();
    if let Some(log) = any.downcast_ref::<SqliteAudit>() {
        log.set_record_sealing(sealing.clone()).unwrap();
    } else {
        #[cfg(feature = "postgres")]
        let log = own.0.postgres();
        #[cfg(feature = "postgres")]
        log.set_record_sealing(sealing.clone()).unwrap();
        #[cfg(not(feature = "postgres"))]
        panic!("not a SQLite log");
    }
    Keys { _own: own, sealing }
}

/// The header of an export file, its first line.
pub fn header(file: &str) -> serde_json::Value {
    serde_json::from_str(file.lines().next().unwrap()).unwrap()
}

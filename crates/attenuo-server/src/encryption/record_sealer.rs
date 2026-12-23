//! The sealer the audit log uses for one tenant's records, over the tenant's key ring (ADR-0040
//! sections 2 and 3, plan PR 5): [`RecordSealer`] for [`RingSealer`], which also seals the
//! tenant's column values, so that a key's record is written once for both.
//!
//! **Not reachable yet**, as the ring: nothing in the server builds one until plan PR 7.
//!
//! The errors are those of the column values' sealer (`sealer.rs`): they name the key and the
//! kind of failure, never the record or the key service's own words.

use std::sync::Arc;

use attenuo_audit::record_seal::{ReadyRecordSealer, RecordSealer};
use attenuo_audit::seal::{RecordEnvelope, TagField};
use attenuo_audit::AuditError;
use attenuo_core::DecisionRecord;

use super::ring::{KeyRing, ReadyKeys, RingError};
use super::sealer::{fault, RingSealer};

/// The keys got ready, with the ring that uses them.
struct ReadyRecords {
    ring: Arc<KeyRing>,
    keys: ReadyKeys,
}

fn not_opened(ring: &KeyRing, envelope: &RecordEnvelope, e: RingError) -> AuditError {
    let key = &envelope.header().dek;
    fault(
        ring.tenant(),
        format_args!("an audit record under key `{key}`"),
        e,
    )
}

impl RecordSealer for RingSealer {
    fn prepare(&self) -> Result<Arc<dyn ReadyRecordSealer>, AuditError> {
        Ok(Arc::new(ReadyRecords {
            ring: self.ring.clone(),
            keys: self.ready_keys()?,
        }))
    }

    fn open(&self, envelope: &RecordEnvelope) -> Result<DecisionRecord, AuditError> {
        let opened = self.ring.open_record(envelope);
        opened.map_err(|e| not_opened(&self.ring, envelope, e))
    }

    fn record_tags(&self, field: TagField, value: &str) -> Result<Vec<String>, AuditError> {
        self.ring
            .lookup_tags(field, value, true)
            .map_err(|e| fault(self.ring.tenant(), "a search of the audit log by tag", e))
    }
}

impl ReadyRecordSealer for ReadyRecords {
    fn seal(&self, record: &DecisionRecord) -> Result<RecordEnvelope, AuditError> {
        self.ring
            .seal_record_ready(&self.keys, record)
            .map_err(|e| {
                fault(
                    self.ring.tenant(),
                    format_args!("an audit record under key `{}`", self.keys.dek_id()),
                    e,
                )
            })
    }

    fn open(&self, envelope: &RecordEnvelope) -> Result<DecisionRecord, AuditError> {
        let opened = self.ring.open_record_ready(&self.keys, envelope);
        opened.map_err(|e| not_opened(&self.ring, envelope, e))
    }
}

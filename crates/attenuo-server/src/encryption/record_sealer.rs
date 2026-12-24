//! The sealer the audit log uses for one tenant's records, over the tenant's key ring (ADR-0040
//! sections 2 and 3, plan PR 5): [`RecordSealer`] for [`RingSealer`], which also seals the
//! tenant's column values, so that a key's record is written once for both.
//!
//! **Not reachable yet**, as the ring: no config that has `[encryption]` starts.
//!
//! The errors are those of the column values' sealer (`sealer.rs`): they name the key and the
//! kind of failure, never the record or the key service's own words.

use std::sync::Arc;
use std::time::Instant;

use attenuo_audit::record_seal::{PageOpener, ReadyRecordSealer, RecordSealer};
use attenuo_audit::seal::{RecordEnvelope, TagField};
use attenuo_audit::{AuditError, SealingFault};
use attenuo_core::DecisionRecord;
use attenuo_kms::WrapErrorKind;

use super::ring::{KeyRing, ReadPage, ReadyKeys, RingError};
use super::sealer::{fault, RingSealer};

/// The page of one answer, with the ring that opens it.
struct RingPage {
    ring: Arc<KeyRing>,
    page: ReadPage,
}

impl PageOpener for RingPage {
    fn open(&self, envelope: &RecordEnvelope) -> Result<Option<DecisionRecord>, AuditError> {
        match self.ring.open_record_on(&self.page, envelope) {
            Ok(record) => Ok(Some(record)),
            // A key that left the cache at that moment, for another use: nothing is known of it.
            Err(RingError::NotAsked | RingError::NotKept | RingError::Dropped) => Ok(None),
            Err(RingError::Unavailable(e)) if e.kind() == WrapErrorKind::BadResponse => {
                tracing::debug!(error = %e, "the key service gave no valid answer for a key");
                let key = &envelope.header().dek;
                Err(AuditError::Sealing {
                    kind: SealingFault::KeyRefused,
                    detail: format!(
                        "an audit record under key `{key}`: the key service gives no valid \
                         answer for one of its keys"
                    ),
                })
            }
            Err(e) => Err(not_opened(&self.ring, envelope, e)),
        }
    }
}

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

    fn page(&self, until: Option<Instant>) -> Result<Box<dyn PageOpener>, AuditError> {
        Ok(Box::new(RingPage {
            ring: self.ring.clone(),
            page: self.ring.page(until),
        }))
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

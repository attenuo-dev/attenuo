//! Opening the sealed records of an audit log for an answer (ADR-0040 section 8): the opened
//! export, the views of one entry, and the routes that read a member of a record that is not in
//! its clear header.
//!
//! [`Opener`] asks the chain's own keys through [`AuditLog::open_entry`], which may ask a key
//! service and wait for it. So nothing of the store may be held around a call: read the entries,
//! let the read end, then open them. A clear entry needs no key and none is asked for.

use attenuo_audit::{AuditEntry, AuditError, AuditLog, SealingFault, Unopened};
use attenuo_core::DecisionRecord;

/// Opens the entries of one answer, in the order it is asked.
pub(crate) struct Opener<'a> {
    audit: &'a dyn AuditLog,
    /// Why a key could not be had for now, once that was the answer.
    unavailable: Option<String>,
}

impl<'a> Opener<'a> {
    /// For entries of `audit`, a handle of their own chain.
    pub(crate) fn new(audit: &'a dyn AuditLog) -> Self {
        Self {
            audit,
            unavailable: None,
        }
    }

    /// The record of `entry`: its own when it is in the clear, the opened one when it is sealed.
    /// Once a key could not be had, no key is asked for again: a service that is gone would keep
    /// the caller waiting for each entry.
    ///
    /// # Errors
    ///
    /// As [`AuditLog::open_entry`], but for a log that has no keys: that says nothing of the
    /// entry, which may open once the log has them, so it is
    /// [`SealingFault::Unavailable`] here.
    pub(crate) fn record(&mut self, entry: &AuditEntry) -> Result<DecisionRecord, AuditError> {
        if !entry.is_sealed() {
            return Ok(entry.record.clone());
        }
        if let Some(detail) = &self.unavailable {
            return Err(unavailable(detail.clone()));
        }
        // Asked first: a log that gets its keys between the two answers for them, not for their
        // absence.
        let has_keys = self.audit.seals_records();
        match self.audit.open_entry(entry) {
            Err(AuditError::Sealing { kind, detail })
                if !has_keys
                    || !matches!(kind, SealingFault::Withdrawn | SealingFault::Refused) =>
            {
                self.unavailable = Some(detail.clone());
                Err(unavailable(detail))
            }
            other => other,
        }
    }

    /// The record of `entry`, or why it does not open, now or later: its key was withdrawn, or
    /// the entry is not what the key sealed.
    ///
    /// # Errors
    ///
    /// [`AuditError::Sealing`] when a key cannot be had for now, and the faults of the store.
    pub(crate) fn open(
        &mut self,
        entry: &AuditEntry,
    ) -> Result<Result<DecisionRecord, Unopened>, AuditError> {
        match self.record(entry) {
            Ok(record) => Ok(Ok(record)),
            Err(AuditError::Sealing {
                kind: SealingFault::Withdrawn,
                ..
            }) => Ok(Err(Unopened::KeyWithdrawn)),
            Err(AuditError::Sealing {
                kind: SealingFault::Refused,
                ..
            }) => Ok(Err(Unopened::NotOpened)),
            Err(e) => Err(e),
        }
    }
}

fn unavailable(detail: String) -> AuditError {
    AuditError::Sealing {
        kind: SealingFault::Unavailable,
        detail,
    }
}

//! Opening the sealed records of an audit log for an answer (ADR-0040 section 8): the opened
//! export, the views of one entry, and the routes that read a member of a record that is not in
//! its clear header.
//!
//! [`Opener`] asks the chain's own keys through [`AuditLog::open_entry`], which may ask a key
//! service and wait for it. So nothing of the store may be held around a call: read the entries,
//! let the read end, then open them. A clear entry needs no key and none is asked for.
//!
//! **How often a key is asked for.** Once a key cannot be had, none is asked for again. A key
//! that was withdrawn, or that the key service refuses alone, is not asked for again for the
//! other entries under it for a minute ([`RefusedKeys`]), while entries under other keys are
//! still opened. An entry that does not open says nothing of its key, so it stops nothing.
//!
//! **How long.** An answer holds a thread while it opens, and each key may take as long as the
//! ring lets a call take. So after [`MOST_TIME`] spent on opening, no further record is opened
//! and the rest counts as unavailable. The keys that were had stay in the ring, so the same
//! question asked again gets further.

use std::time::{Duration, Instant};

use attenuo_audit::{AuditEntry, AuditError, AuditLog, SealingFault, Unopened};
use attenuo_core::DecisionRecord;

use crate::refused_keys::RefusedKeys;

/// The time one answer may spend on opening records, looked at before each one: with keys at
/// hand a record takes well under a millisecond, so only a slow key service meets it.
const MOST_TIME: Duration = Duration::from_secs(10);

/// Opens the entries of one answer, in the order it is asked.
pub(crate) struct Opener<'a> {
    audit: &'a dyn AuditLog,
    /// Why a key could not be had for now, once that was the answer.
    unavailable: Option<String>,
    refused: RefusedKeys,
    /// What the records opened so far took.
    spent: Duration,
    most: Duration,
}

impl<'a> Opener<'a> {
    /// For entries of `audit`, a handle of their own chain.
    pub(crate) fn new(audit: &'a dyn AuditLog) -> Self {
        Self::resuming(audit, RefusedKeys::default())
    }

    /// For the next entries of an answer that is made in steps, with what
    /// [`Self::into_refused`] of the step before gave. The time counts for each step anew.
    pub(crate) fn resuming(audit: &'a dyn AuditLog, refused: RefusedKeys) -> Self {
        Self {
            audit,
            unavailable: None,
            refused,
            spent: Duration::ZERO,
            most: MOST_TIME,
        }
    }

    pub(crate) fn into_refused(self) -> RefusedKeys {
        self.refused
    }

    /// Tests: with `most` in place of [`MOST_TIME`].
    #[cfg(test)]
    pub(crate) fn within(self, most: Duration) -> Self {
        Self { most, ..self }
    }

    /// The record of `entry`: its own when it is in the clear, the opened one when it is sealed.
    /// See the module on when no key is asked for.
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
        let started = Instant::now();
        if let Some(kind) = self.refused.holds(entry, started) {
            return Err(AuditError::Sealing {
                kind,
                detail: "a key of this entry was refused for another one a moment ago".into(),
            });
        }
        if let Some(detail) = &self.unavailable {
            return Err(unavailable(detail.clone()));
        }
        if self.spent >= self.most {
            let detail = "the keys of the entries before took too long".to_owned();
            self.unavailable = Some(detail.clone());
            return Err(unavailable(detail));
        }
        // Asked first: a log that gets its keys between the two answers for them, not for their
        // absence.
        let has_keys = self.audit.seals_records();
        let opened = self.audit.open_entry(entry);
        self.spent += started.elapsed();
        match opened {
            Err(AuditError::Sealing { kind, detail }) => {
                if !has_keys || unopened(kind).is_none() {
                    self.unavailable = Some(detail.clone());
                    return Err(unavailable(detail));
                }
                self.refused.note(entry, kind, Instant::now());
                Err(AuditError::Sealing { kind, detail })
            }
            other => other,
        }
    }

    /// The record of `entry`, or why it does not open, now or later: its key was withdrawn or is
    /// refused alone, or the entry is not what the key sealed.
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
            Err(e) => match &e {
                AuditError::Sealing { kind, .. } => unopened(*kind).map(Err).ok_or(e),
                _ => Err(e),
            },
        }
    }
}

/// Why an entry that failed to open with `fault` does not open now or later. `None` for keys that
/// cannot be had for now, and for a fault this code does not know.
pub(crate) fn unopened(fault: SealingFault) -> Option<Unopened> {
    match fault {
        SealingFault::Withdrawn => Some(Unopened::KeyWithdrawn),
        // The key service gives the tenant's other keys back, so nobody withdrew them.
        SealingFault::KeyRefused | SealingFault::Refused => Some(Unopened::NotOpened),
        _ => None,
    }
}

fn unavailable(detail: String) -> AuditError {
    AuditError::Sealing {
        kind: SealingFault::Unavailable,
        detail,
    }
}

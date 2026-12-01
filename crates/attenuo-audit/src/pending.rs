//! Pending records (ADR-0037 section 5): a revocation, a refund or an approval grant written
//! together with its decision record, in one transaction, before the record is in the hash
//! chain.
//!
//! On SQLite the lease store and the audit log write through separate connections, so the
//! server writes the effect and then appends its record. On Postgres both are in one database,
//! and [`PendingRecords`] writes the effect and the record (into `audit_pending`) in one
//! transaction: the record is durable as soon as the effect is. The next append moves the
//! pending records into the chain, in id order, before its own records; a timer drains them
//! when nothing is appended. A pending row can be deleted only once its record is in the
//! chain (a trigger refuses any other delete).
//!
//! A revocation is defensive and always applies. A refund and a grant widen what an agent may
//! do, so they are refused, and change nothing, when the log is at its bound of unsigned
//! entries ([`ordinary_tail_limit`](crate::ordinary_tail_limit), counting the pending records
//! too): a grant then never exists without a durable record, and a refund is never applied
//! when its record cannot be written (ADR-0035 follow-up 5).
//!
//! Only the Postgres store implements it (`PostgresAudit`, feature `postgres`). The server is
//! not wired to it yet (plan PR 11).

use std::time::Duration;

use attenuo_core::{DecisionRecord, LeaseId};
use time::OffsetDateTime;

use crate::approval::{Approval, Approver};
use crate::error::AuditError;
use crate::lease::{LeaseSelector, SelectorRevocation};
use crate::log::AuditEntry;

/// What a [`PendingRecords`] method did, and the id of the record it wrote with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded<T> {
    /// The method's own answer (what the lease-store method answers).
    pub value: T,
    /// The `id` of the decision record written in the same transaction, pending until an
    /// append moves it into the chain ([`PendingRecords::wait_recorded`]).
    pub record_id: String,
}

/// The lease-store writes that carry their decision record in their own transaction (see the
/// module docs). Each `record` closure builds the record from what the write did; it may be
/// called more than once (a transaction run again after a deadlock), and only the record of
/// the transaction that commits is kept.
///
/// # Errors
///
/// Every method can fail as the lease-store method it wraps can, and on a store fault; nothing
/// is written then, neither the effect nor the record.
pub trait PendingRecords: Send + Sync {
    /// [`LeaseRegistry::revoke`](crate::LeaseRegistry::revoke), with its record. Never refused
    /// at the bound: the record may use the checkpoint slack when the revocation revoked a
    /// lease and the record is [`slack_eligible`](crate::slack_eligible).
    ///
    /// # Errors
    ///
    /// As [`LeaseRegistry::revoke`](crate::LeaseRegistry::revoke).
    fn revoke_recorded(
        &self,
        lease: &LeaseId,
        reason: &str,
        now: OffsetDateTime,
        record: &dyn Fn(u64) -> DecisionRecord,
    ) -> Result<Recorded<u64>, AuditError>;

    /// [`LeaseRegistry::revoke_selected`](crate::LeaseRegistry::revoke_selected), with its
    /// record. Never refused at the bound, as [`revoke_recorded`](Self::revoke_recorded).
    ///
    /// # Errors
    ///
    /// As [`LeaseRegistry::revoke_selected`](crate::LeaseRegistry::revoke_selected).
    fn revoke_selected_recorded(
        &self,
        selector: &LeaseSelector,
        reason: &str,
        now: OffsetDateTime,
        record: &dyn Fn(&SelectorRevocation) -> DecisionRecord,
    ) -> Result<Recorded<SelectorRevocation>, AuditError>;

    /// [`RunLimits::refund`](crate::RunLimits::refund), with its record. Refused at the bound.
    ///
    /// # Errors
    ///
    /// As [`RunLimits::refund`](crate::RunLimits::refund), and [`AuditError::Signer`] (kind
    /// `unavailable`) when the log is at its bound of unsigned entries: nothing is refunded.
    fn refund_recorded(
        &self,
        decision_id: &str,
        at: OffsetDateTime,
        record: &dyn Fn(u64) -> DecisionRecord,
    ) -> Result<Recorded<u64>, AuditError>;

    /// [`ApprovalStore::decide_approval`](crate::ApprovalStore::decide_approval) with `grant`
    /// set, with its record. Refused at the bound.
    ///
    /// # Errors
    ///
    /// As [`ApprovalStore::decide_approval`](crate::ApprovalStore::decide_approval), and
    /// [`AuditError::Signer`] (kind `unavailable`) when the log is at its bound of unsigned
    /// entries: the approval stays pending.
    fn grant_approval_recorded(
        &self,
        id: &str,
        approver: &Approver,
        now: OffsetDateTime,
        record: &dyn Fn(&Approval) -> DecisionRecord,
    ) -> Result<Recorded<Approval>, AuditError>;

    /// How many records are pending now.
    ///
    /// # Errors
    ///
    /// A store fault.
    fn pending_records(&self) -> Result<u64, AuditError>;

    /// Wait until the record `record_id` is in the chain, at most `timeout`, asking for a
    /// drain; its entry, or `None` when it is still pending then (the admin revocation answers
    /// `"audit_pending": true`).
    ///
    /// # Errors
    ///
    /// A store fault, or [`AuditError::Corrupt`] for a row that does not decode.
    fn wait_recorded(
        &self,
        record_id: &str,
        timeout: Duration,
    ) -> Result<Option<AuditEntry>, AuditError>;
}

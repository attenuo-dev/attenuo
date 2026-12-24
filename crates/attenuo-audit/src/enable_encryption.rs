//! The record that says customer-held encryption keys were turned on for a store (ADR-0040
//! section 8, plan PR 7). `attenuo store enable-encryption` writes it as the last clear full
//! record of the default chain. The command is a later step; the verifiers know its record
//! already ([`crate::sealed_log`]).

use attenuo_core::digest::sha256_json;
use attenuo_core::{Decision, DecisionRecord, RecordKind};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::enable::check_operator;
use crate::error::AuditError;
use crate::sealed_log::admin_record;

/// The tool of the record that says encryption was turned on.
pub const ENABLE_ENCRYPTION_TOOL: &str = "encryption.enable";

/// The subject of that record is this prefix and the operator the command was given.
pub const ENABLE_ENCRYPTION_SUBJECT_PREFIX: &str = "urn:attenuo:admin:";

/// The record of the step: an allowed admin record of the server, by `operator`, whose
/// arguments digest covers the KEK's backend and its reference.
///
/// # Errors
///
/// [`AuditError::Tenancy`] (`operator_invalid`) for an operator name
/// [`check_operator`] refuses.
pub fn enable_encryption_record(
    operator: &str,
    kek_backend: &str,
    kek_ref: &str,
    id: Uuid,
    at: OffsetDateTime,
) -> Result<DecisionRecord, AuditError> {
    check_operator(operator)?;
    let arguments = serde_json::json!({ "backend": kek_backend, "key_ref": kek_ref });
    Ok(admin_record(
        ENABLE_ENCRYPTION_TOOL,
        &format!("{ENABLE_ENCRYPTION_SUBJECT_PREFIX}{operator}"),
        sha256_json(&arguments),
        id,
        at,
    ))
}

/// Whether `r` is a record [`enable_encryption_record`] makes, member for member. Its arguments
/// digest is not looked at: a chain can have been enabled with another key service.
pub(crate) fn is_enable_record(r: &DecisionRecord) -> bool {
    let named = r
        .originating_subject
        .strip_prefix(ENABLE_ENCRYPTION_SUBJECT_PREFIX)
        .is_some_and(|operator| check_operator(operator).is_ok());
    named
        && r.kind == RecordKind::Admin
        && r.decision == Decision::Allow
        && *r
            == admin_record(
                ENABLE_ENCRYPTION_TOOL,
                &r.originating_subject,
                r.arguments_digest.clone(),
                r.id,
                r.at,
            )
}

#[cfg(test)]
mod tests;

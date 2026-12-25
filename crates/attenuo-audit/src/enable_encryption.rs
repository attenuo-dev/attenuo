//! Turning customer-held encryption keys on for a store (ADR-0040 section 8, plan PR 7): what
//! a store holds of the step, and the state that says ([`EncryptionState`]).
//!
//! **The step** (`attenuo store enable-encryption`, with the server stopped) writes, in this
//! order:
//!
//! 1. the record `encryption.enable` ([`ENABLE_ENCRYPTION_TOOL`]), the last clear full record of
//!    the default chain, and with it, in one transaction, `min_reader_version` 3;
//! 2. the first index key and the first data key of the default tenant: their rows, and their
//!    clear records in the chain;
//! 3. the three HMAC keys of `budget_meta`, sealed under that data key, in one transaction.
//!
//! **The state is judged from the rows and the chain** (`judge`), never from a flag of the
//! step's own, so a crash between any two writes is read back the same way, and the command
//! run again finishes what is missing.
//!
//! - *Not enabled*: no key row, and the HMAC keys are clear. A raised `min_reader_version` alone
//!   is not a trace of the step: another command can raise it.
//! - *Unfinished*: the record is there, and a key row or a sealed HMAC key is missing.
//! - *Enabled*: the record, an index key's row, and the three HMAC keys sealed under a data key
//!   whose row is there. The keys are sealed last, so the rest was written before them.
//!
//! A record that a prune took still counts: the chain has an anchor, and the rows of the step
//! are there. HMAC keys in the clear where a server ran since they were sealed (a sealed entry
//! is there, or the record was pruned) are such a change: they were put back, or replaced, and
//! the command does not take them for its own. What no order of these writes leaves is an error and
//! never a state: only a store changed outside attenuo holds it.

use attenuo_core::digest::sha256_json;
use attenuo_core::{Decision, DecisionRecord, RecordKind, RECORD_FORMAT_SEALED};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::enable::{check_operator, EnableCommandError};
use crate::error::AuditError;
use crate::hmac_keys::StoredForm;
use crate::sealed_log::admin_record;

/// The tool of the record that says encryption was turned on.
pub const ENABLE_ENCRYPTION_TOOL: &str = "encryption.enable";

/// The subject of that record is this prefix and the operator the command was given.
pub const ENABLE_ENCRYPTION_SUBJECT_PREFIX: &str = "urn:attenuo:admin:";

/// How far `attenuo store enable-encryption` came on a store
/// ([`SqliteAudit::encryption_state`](crate::SqliteAudit::encryption_state); the Postgres log
/// has the same method).
///
/// A server given customer keys starts on an `Enabled` store only, and one given none starts on
/// a `NotEnabled` store only. On an `Unfinished` store no server starts: the command has to be
/// run again, which finishes the step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptionState {
    /// Nothing of the step is there: no key row of any tenant, and the store's HMAC keys are
    /// clear.
    NotEnabled,
    /// The step began and did not end: its record is in the default chain (or was pruned from
    /// it), and a key row or a sealed HMAC key is missing.
    Unfinished,
    /// The step is done: the record, the index key's row, and the three HMAC keys sealed under
    /// a data key whose row the store holds.
    Enabled,
}

impl EncryptionState {
    /// `not_enabled`, `unfinished` or `enabled`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotEnabled => "not_enabled",
            Self::Unfinished => "unfinished",
            Self::Enabled => "enabled",
        }
    }
}

/// What a store holds of the step, read in one snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EncryptionFacts {
    /// `min_reader_version`, or `None` when it is missing or not a version.
    pub(crate) reader: Option<u32>,
    /// Where the first record of the step ([`is_enable_record`]) is in the default chain, when
    /// the chain keeps one. Read only when `reader` is that of sealed records: the two are
    /// written in one transaction.
    pub(crate) record: Option<u64>,
    /// The default chain has an anchor that a prune left (on Postgres one the store's trust
    /// takes), so a record it does not keep may have been pruned.
    pub(crate) pruned: bool,
    /// Some tenant has a key row.
    pub(crate) key_rows: bool,
    /// The default tenant has the row of an index key.
    pub(crate) index_key: bool,
    /// The HMAC keys.
    pub(crate) hmac_keys: HmacFacts,
    /// The default chain holds a sealed entry, which only a server on an enabled store writes.
    /// Read only when the HMAC keys are clear and the record of the step is there, and only
    /// after that record ([`EncryptionFacts::sealed_after`]).
    pub(crate) sealed_entry: bool,
}

impl EncryptionFacts {
    /// The seq after which a sealed entry is looked for, when [`judge`] needs to know of one:
    /// that of the step's record. None stands before it, since the record is refused after a
    /// sealed entry. So the search reads the few rows an unfinished step has after its record,
    /// and not the log before it, which can take longer to read than one statement may.
    pub(crate) fn sealed_after(&self) -> Option<u64> {
        self.record.filter(|_| self.hmac_keys == HmacFacts::Clear)
    }
}

/// The form of the three HMAC keys of `budget_meta`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HmacFacts {
    /// All three are clear.
    Clear,
    /// All three are sealed. `held`: the default tenant has the row of every data key they name.
    Sealed {
        /// See the variant.
        held: bool,
    },
}

impl HmacFacts {
    /// The facts of `form`; `held` answers whether the default tenant has the row of a data
    /// key.
    pub(crate) fn of(
        form: &StoredForm,
        mut held: impl FnMut(&str) -> Result<bool, AuditError>,
    ) -> Result<Self, AuditError> {
        let StoredForm::Sealed(envelopes) = form else {
            return Ok(Self::Clear);
        };
        let mut all = true;
        for e in envelopes {
            all &= held(e.dek())?;
        }
        Ok(Self::Sealed { held: all })
    }
}

/// The state `facts` describe.
///
/// # Errors
///
/// [`AuditError::Storage`] for what no order of the step's writes leaves: key rows or sealed
/// HMAC keys with a `min_reader_version` below that of sealed records, or with no record of the
/// step in a chain that was never pruned; HMAC keys sealed under a data key the store has no
/// row of; HMAC keys in the clear in a store where a server ran since the step ended.
pub(crate) fn judge(facts: &EncryptionFacts) -> Result<EncryptionState, AuditError> {
    let sealed = facts.hmac_keys != HmacFacts::Clear;
    let traces = facts.key_rows || sealed;
    if facts.record.is_none() && !traces {
        return Ok(EncryptionState::NotEnabled);
    }
    if facts.reader.is_none_or(|v| v < RECORD_FORMAT_SEALED) {
        return Err(changed(format_args!(
            "min_reader_version is not {RECORD_FORMAT_SEALED}"
        )));
    }
    if facts.record.is_none() && !facts.pruned {
        return Err(changed(
            "the audit log has no record that encryption was turned on",
        ));
    }
    // Before the HMAC keys are sealed no server starts, so none sealed an entry or pruned the
    // record of the step.
    if !sealed && (facts.sealed_entry || facts.record.is_none()) {
        return Err(changed(
            "the keys of its run limits are in the clear, and encryption was turned on for it \
             before",
        ));
    }
    Ok(match facts.hmac_keys {
        HmacFacts::Sealed { held: false } => {
            return Err(changed(
                "the data key its HMAC keys are sealed under is gone",
            ))
        }
        HmacFacts::Sealed { held: true } if facts.index_key => EncryptionState::Enabled,
        _ => EncryptionState::Unfinished,
    })
}

fn changed(why: impl std::fmt::Display) -> AuditError {
    AuditError::Storage(format!(
        "the store holds keys of `[encryption]` or values sealed under them, but {why}: the \
         store was changed outside attenuo"
    ))
}

/// A check's refusal: tenancy is on for the store, or it holds a tenant's chain. Each tenant's
/// own keys are a later step.
pub const REFUSED_TENANCY: &str = "tenancy";
/// A check's refusal: the store holds console accounts or groups, whose rows have no sealed form.
pub const REFUSED_CONSOLE_ACCOUNTS: &str = "console_accounts";
/// A check's refusal, on Postgres: a pending audit record cannot be written into the default
/// chain, where all of them go before encryption is turned on.
pub const REFUSED_PENDING_RECORDS: &str = "pending_records";
/// A check's refusal: a run-limit key is missing or is not 32 bytes in hex, so it cannot be
/// sealed as one.
pub const REFUSED_HMAC_KEYS: &str = "run_limit_keys";

/// One check of the store, made before the first write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptionCheck {
    /// The code of its refusal.
    pub code: &'static str,
    /// Why it refuses the store, for people; `None` when it passed.
    pub refused: Option<String>,
}

impl EncryptionCheck {
    /// The outcome `found` of the check whose refusal is `code`. A refusal with another code (of
    /// a check inside it) keeps its own.
    pub(crate) fn of(
        code: &'static str,
        found: Result<(), EnableCommandError>,
    ) -> Result<Self, EnableCommandError> {
        match found {
            Ok(()) => Ok(Self {
                code,
                refused: None,
            }),
            Err(EnableCommandError::Refused { code, detail }) => Ok(Self {
                code,
                refused: Some(detail),
            }),
            Err(e) => Err(e),
        }
    }
}

/// The first refusal of `checks`.
///
/// # Errors
///
/// [`EnableCommandError::Refused`] with its code.
pub(crate) fn first_refusal(checks: &[EncryptionCheck]) -> Result<(), EnableCommandError> {
    for c in checks {
        if let Some(detail) = &c.refused {
            return Err(EnableCommandError::refused(c.code, detail.clone()));
        }
    }
    Ok(())
}

/// The refusal `code` when `found` is true.
pub(crate) fn refuse_if(
    found: bool,
    code: &'static str,
    detail: &str,
) -> Result<(), EnableCommandError> {
    if found {
        Err(EnableCommandError::refused(code, detail))
    } else {
        Ok(())
    }
}

/// The error of a write after which the store would not be in the state it should.
pub(crate) fn not_the_state(now: EncryptionState, want: EncryptionState) -> AuditError {
    AuditError::Storage(format!(
        "the store would be {} and not {} after this write: nothing is written",
        now.as_str(),
        want.as_str()
    ))
}

/// Why a store with tenancy is refused.
pub(crate) const TENANCY_DETAIL: &str =
    "tenancy is on for this store: its tenants have no keys of their own yet";
/// Why a store with console accounts is refused.
pub(crate) const CONSOLE_ACCOUNTS_DETAIL: &str =
    "the store holds console accounts or groups, which are not stored sealed yet";
/// Why a run-limit key is not sealed.
pub(crate) const HMAC_KEYS_DETAIL: &str = "a run-limit key of `budget_meta` is missing or \
     is not 32 bytes in hex: the store was changed outside attenuo";
/// The error of a record given as the step's that is not.
pub(crate) const NOT_THE_RECORD: &str = "not the record of this step";
/// The error of keys sealed before the record is there.
pub(crate) const RECORD_FIRST: &str = "the record of this step goes before its sealed keys";
/// The error of keys that changed while they were sealed.
pub(crate) const KEYS_CHANGED: &str = "budget_meta changed while its keys were sealed";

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

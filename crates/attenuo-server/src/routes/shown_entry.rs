//! One audit entry as an admin route shows it (ADR-0040 section 8): the views of one entry
//! (`GET /admin/audit/entries/{seq}` and `/admin/audit/records/{id}`, of each chain), and any
//! route that shows a page of them. [`shown_entries`] is the one place that says how a sealed
//! entry looks in an answer.
//!
//! - An entry in the clear is shown as it is stored, with no member added.
//! - A sealed one that was opened has its record as `record`, and `"content": "opened"`.
//! - A sealed one that was not has its clear header as `record`: what the envelope says beside
//!   the ciphertext, with `sealed` in it, and the names as the tags they are stored as. So a
//!   reader that does not look at `content` finds members missing, never a record that looks
//!   whole. `content` says why: [`KEY_UNAVAILABLE`], or [`Unopened::as_str`].

use attenuo_audit::seal::RecordEnvelope;
use attenuo_audit::{AuditEntry, AuditError, AuditLog, Unopened};
use serde_json::{json, Value};

use crate::opened::Opener;

/// `content` of an entry whose key cannot be had for now, or was not asked for after another
/// one could not be had.
pub(crate) const KEY_UNAVAILABLE: &str = "key_unavailable";
const OPENED: &str = "opened";

/// A page of entries as [`shown_entries`] gives them.
pub(crate) struct Shown {
    /// The JSON of each entry, in the order of the page.
    pub(crate) entries: Vec<Value>,
    /// A key could not be had for now. Nothing else of this answer should ask for one.
    pub(crate) keys_unavailable: bool,
}

/// `entries` of the chain of `audit` as an answer shows them. It may ask a key service for the
/// chain's keys and wait for it, so the entries are read before, and nothing of the store is held
/// around it. After the first key that cannot be had, no other is asked for in the page.
///
/// # Errors
///
/// A fault of the store, never a key's: that is in the entry's `content`.
pub(crate) fn shown_entries(
    audit: &dyn AuditLog,
    entries: &[AuditEntry],
) -> Result<Shown, AuditError> {
    let mut opener = Opener::new(audit);
    let mut keys_unavailable = false;
    let entries = entries
        .iter()
        .map(|entry| {
            let mut shown = serde_json::to_value(entry)?;
            let Some(envelope) = entry.envelope() else {
                return Ok(shown);
            };
            let (record, content) = match opener.open(entry) {
                Ok(Ok(record)) => (serde_json::to_value(record)?, OPENED),
                Ok(Err(why)) => (header(envelope)?, Unopened::as_str(why)),
                Err(AuditError::Sealing { .. }) => {
                    keys_unavailable = true;
                    (header(envelope)?, KEY_UNAVAILABLE)
                }
                Err(e) => return Err(e),
            };
            shown["record"] = record;
            shown["content"] = json!(content);
            Ok(shown)
        })
        .collect::<Result<_, AuditError>>()?;
    Ok(Shown {
        entries,
        keys_unavailable,
    })
}

/// What `envelope` says in the clear: all of it but the ciphertext and its nonce.
fn header(envelope: &RecordEnvelope) -> Result<Value, AuditError> {
    let mut header: Value = serde_json::from_str(&envelope.to_json())?;
    if let Some(members) = header.as_object_mut() {
        members.remove("ct");
        members.remove("nonce");
    }
    Ok(header)
}

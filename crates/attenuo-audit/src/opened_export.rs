//! An opened copy of an audit log: what `attenuo audit export --open` writes (ADR-0040 section
//! 8), format [`OPENED_FORMAT`]. The records of sealed entries are in the clear in it, so that a
//! person, or another program, can read the log without its keys.
//!
//! **It is not evidence.** An entry hash of a sealed entry covers the envelope, which the copy
//! does not hold, so nobody can check an opened record against the log. The format is therefore
//! one of its own, and everything that reads an export as evidence refuses it at its header and
//! says what the file is: [`parse_export`](crate::parse_export), [`verify_export`](crate::verify_export)
//! and its variants, [`link_exports`](crate::link_exports), the imports, the CLI and both SDKs.
//!
//! JSON Lines, one object per line, each tagged by `type` and written as RFC 8785 canonical
//! JSON (members sorted, so `type` is not first):
//!
//! ```text
//! {"exported_at":"..","format":"attenuo-audit-opened-v1","from":1,"to":3,"type":"header"}
//! {"entry_hash":"..","prev_hash":"..","record":{..},"seq":1,"type":"entry"}
//! {"entry_hash":"..","prev_hash":"..","record":{..},"sealed":true,"seq":2,"type":"entry"}
//! {"entry_hash":"..","prev_hash":"..","record":{"ct":".."},"sealed":true,"seq":3,"type":"entry","unopened":"key_withdrawn"}
//! {"entries":3,"opened":1,"type":"end","unopened":1}
//! ```
//!
//! - The header ([`OpenedHeader`]) has the members of an export's, but no `anchor`. `filter` and
//!   `chain` are there as in an export.
//! - An entry in the clear is as in an export. A sealed one has `sealed: true`, and its record
//!   opened. One that was not opened has its envelope as `record`, as an export has it, and
//!   `unopened` says why ([`Unopened`]).
//! - The last line ([`OpenedEnd`]) counts them. A file without it was cut short.
//! - There are no checkpoints: there is nothing here that they could sign.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use attenuo_core::DecisionRecord;

use crate::chain::ChainRef;
use crate::error::AuditError;
use crate::export::{tagged, ExportChain, RecordFilter};
use crate::log::AuditEntry;

/// Value of the header's `format` field of an opened copy. No verifier and no import takes it.
pub const OPENED_FORMAT: &str = "attenuo-audit-opened-v1";

/// The refusal of a file of format [`OPENED_FORMAT`] where an export is asked for.
pub(crate) fn not_evidence() -> AuditError {
    AuditError::Export(format!(
        "this file is an opened copy of an audit log (`{OPENED_FORMAT}`, written by `attenuo \
         audit export --open`): a copy to read, with its sealed records in the clear. It is no \
         evidence, so it cannot be verified, linked or imported. Take an export without `--open`"
    ))
}

/// Refuse `header`, the header of an export as JSON, when it is an opened copy's. Asked before
/// anything else is read of the file, so that no other error hides what the file is.
pub(crate) fn refuse_opened(header: Option<&Value>) -> Result<(), AuditError> {
    match header.and_then(|h| h.get("format")).and_then(Value::as_str) {
        Some(OPENED_FORMAT) => Err(not_evidence()),
        _ => Ok(()),
    }
}

/// The longest header [`refuse_opened_file`] reads.
const MAX_HEADER: u64 = 64 * 1024;

/// Refuse the file at `path` when it starts as an opened copy does. A file that cannot be read is
/// for its reader to report.
pub(crate) fn refuse_opened_file(path: &std::path::Path) -> Result<(), AuditError> {
    use std::io::{BufRead, Read};

    let mut line = Vec::new();
    let read = std::fs::File::open(path)
        .and_then(|f| std::io::BufReader::new(f.take(MAX_HEADER)).read_until(b'\n', &mut line));
    let header: Option<Value> = match read {
        Ok(_) => serde_json::from_slice(&line).ok(),
        Err(_) => None,
    };
    refuse_opened(header.as_ref())
}

/// First line of an opened copy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OpenedHeader {
    format: &'static str,
    from: u64,
    to: u64,
    exported_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    filter: Option<RecordFilter>,
    #[serde(skip_serializing_if = "Option::is_none")]
    chain: Option<ExportChain>,
}

impl OpenedHeader {
    /// The header of a copy of `from..=to` of `chain`, taken at `exported_at` (RFC 3339 UTC),
    /// that holds the entries `filter` keeps (an empty filter is no filter). `chain` is named in
    /// it when it is not the default one.
    pub fn new(
        chain: &ChainRef,
        from: u64,
        to: u64,
        exported_at: String,
        filter: RecordFilter,
    ) -> Self {
        Self {
            format: OPENED_FORMAT,
            from,
            to,
            exported_at,
            filter: (!filter.is_empty()).then_some(filter),
            chain: ExportChain::of(chain),
        }
    }

    /// The header's line.
    pub fn line(&self) -> String {
        tagged("header", serde_json::to_value(self))
    }
}

/// Why a sealed entry is shown unopened, in an opened copy, an admin view and the line of a SIEM
/// sink. Keys that cannot be had for now are no such reason: a copy that needs them is not
/// finished, and a sink waits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unopened {
    /// The key service refuses the tenant's keys: they were withdrawn, disabled or destroyed.
    KeyWithdrawn,
    /// It does not open under the key it names, or does not match its header, or the key service
    /// refuses its key alone and gives the tenant's others back: the stored wrapped key may be
    /// damaged.
    NotOpened,
}

impl Unopened {
    /// The value as the file, the line, the metric and the log write it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::KeyWithdrawn => "key_withdrawn",
            Self::NotOpened => "not_opened",
        }
    }
}

/// Last line of an opened copy: what the lines before it hold. The writer makes the entries'
/// lines through it ([`OpenedEnd::entry_line`]), so it counts what was written.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenedEnd {
    /// Entry lines.
    pub entries: u64,
    /// The sealed entries among them that were opened.
    pub opened: u64,
    /// The sealed entries among them that were not: their `record` is the envelope.
    pub unopened: u64,
}

impl OpenedEnd {
    /// The line of `entry`, counted. `opened` is what a sealed entry holds, or why it was not
    /// opened; an entry in the clear is written as it is stored, whatever `opened` says.
    pub fn entry_line(
        &mut self,
        entry: &AuditEntry,
        opened: Result<&DecisionRecord, Unopened>,
    ) -> String {
        self.entries += 1;
        let mut v = serde_json::to_value(entry).expect("an entry serializes");
        if entry.is_sealed() {
            v["sealed"] = Value::Bool(true);
            match opened {
                Ok(record) => {
                    self.opened += 1;
                    v["record"] = serde_json::to_value(record).expect("a record serializes");
                }
                Err(why) => {
                    self.unopened += 1;
                    v["unopened"] = Value::String(why.as_str().to_owned());
                }
            }
        }
        tagged("entry", Ok(v))
    }

    /// The last line.
    pub fn line(&self) -> String {
        tagged("end", serde_json::to_value(self))
    }

    /// The counts `line` gives when it is the last line of an opened copy.
    pub fn parse(line: &str) -> Option<Self> {
        let v = crate::strict_json(line).ok()?;
        (v.get("type")? == "end")
            .then(|| serde_json::from_value(v).ok())
            .flatten()
    }
}

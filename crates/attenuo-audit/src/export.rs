//! Audit export: a self-contained slice of the log that can be verified offline.
//!
//! The export is JSON Lines, one object per line, each tagged by `type` and written as RFC 8785
//! canonical JSON (members sorted, so `type` is not first):
//!
//! ```text
//! {"exported_at":"...","format":"attenuo-audit-export-v2","from":1,"to":120,"type":"header"}
//! {"entry_hash":"..","prev_hash":"..","record":{..},"seq":1,"type":"entry"}
//! ...
//! {"at":"..","head_hash":"..","kid":"..","seq":100,"signature":"..","type":"checkpoint"}
//! ```
//!
//! The header comes first and is required: it declares the range `from..=to` the file holds.
//! Entries follow, in order, then the checkpoints whose seq falls inside the range. The same
//! content is also accepted as one JSON object, `{"header":..,"entries":[..],
//! "checkpoints":[..]}` (the CLI's `--format json`). [`verify_export`] needs nothing but the
//! JWKS: it re-hashes every entry, checks the links, verifies each checkpoint signature and
//! that its `head_hash` equals the entry hash at its seq, and checks that the entries are
//! exactly the declared range and are all countersigned (see [`VerifyOptions`]).
//!
//! A header may carry `filter` (`{"kind":..,"chain_id":..,"tool":..,"decision":..}`, each member
//! optional) when the export holds only the matching entries; [`verify_export_with`] refuses
//! such a file. `tool` and `decision` were added after `kind` and `chain_id` without a format
//! bump: a member that is absent means "not filtered on this", so a header written before
//! they existed reads exactly as it did, and a verifier that predates them still refuses a
//! file filtered on them because it refuses any header that has a `filter` at all.
//!
//! A header may carry `anchor` (an [`Anchor`], audit retention) when the export starts right
//! after a prune of the log: `from` is the anchor's `through_seq + 1`. [`verify_export_with`]
//! then checks the anchor's signature and that the first entry is `through_seq + 1` with
//! `prev_hash` equal to `through_hash`, and reports `from_anchor: true`. A verifier that does
//! not know the member ignores it and verifies the file as a window, as before. Added without
//! a format bump, as `filter`'s members were.
//!
//! Format `attenuo-audit-export-v2` goes with entry hash construction
//! [`ENTRY_HASH_VERSION`](crate::ENTRY_HASH_VERSION) (RFC 8785, SR-20). A `v1` export, hashed
//! the earlier way, is refused when parsed.
//!
//! **Format `attenuo-audit-export-v3`** ([`EXPORT_FORMAT_V3`]) is the export of a chain other
//! than the default: a tenant's chain or the platform chain (ADR-0039 section 6; the tenancy
//! design, section 4.1). Its header has one more member, `chain` ([`ExportChain`]): the
//! chain's name and form (`tenant`, `genesis_version`, `base_seq`, `v2_from_seq`), which an
//! offline verifier cannot know otherwise (where an imported chain turns from version 1 to
//! version 2, and where it starts). Lines, entries and checkpoints are as in version 2. The
//! default chain's export keeps format version 2 and its bytes: no header of it has `chain`.
//! A verifier is told which chain it expects ([`chain_of_export`]): the header names the
//! form, never the chain, so a file of one tenant is never taken as another's.
//!
//! **Format `attenuo-audit-export-v4`** ([`EXPORT_FORMAT_V4`]) is the export of a range that
//! holds a sealed entry (ADR-0040), of any chain. Its header has `chain` exactly when the chain
//! is not the default. Lines are as before, and the `record` of a sealed entry is its envelope
//! as it is stored: nothing is opened or sealed again, so an archive made twice is the same
//! bytes. A writer goes by the rows of the declared range (the store's `holds_sealed`), not by
//! the configuration, the clock or the filter: a filtered export of such a range is version 4
//! when no line of it is sealed. A reader refuses a sealed entry in a file of version 2 or 3,
//! and takes a version 4 file with none. A verifier older than version 4 refuses the file at
//! its header, not somewhere in the middle. No released server writes version 4: customer-held
//! keys cannot be turned on yet.
//!
//! **A record id once.** The record id of a sealed entry is on no other entry of its log. The
//! store keeps the ids of its retained rows apart, but it cannot do that for the ids in an
//! archive: a copy of an archived sealed record could be appended to the live chain. So
//! [`verify_export_with`] reports the second entry of a file with the record id of a sealed one
//! as the first bad entry, and [`link_exports`] looks for such an id over all the files it is
//! given. Two entries in the clear that share an id are not looked at.
//!
//! **An opened copy is not an export.** A file of format
//! [`OPENED_FORMAT`] (`attenuo audit export --open`) holds the records of
//! sealed entries in the clear. No entry hash covers those, so every reader here refuses it at
//! its header and says what it is.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::chain::{ChainMeta, ChainRef};

use crate::checkpoint::{
    verify_with_checkpoints_in, Anchor, BadAnchor, Checkpoint, CheckpointKeys, SignedVerifyReport,
    Start,
};
use crate::error::AuditError;
use crate::log::AuditEntry;
use crate::opened_export::{not_evidence, refuse_opened, OPENED_FORMAT};
use crate::sealed_log::{starts_own_section, AfterSealed};
use crate::strict_json::strict_json;
use attenuo_core::{Decision, RecordKind, TenantId};

/// Value of the header's `format` field for an export of the default chain.
pub const EXPORT_FORMAT: &str = "attenuo-audit-export-v2";

/// Value of the header's `format` field for an export of a chain other than the default (a
/// tenant's or the platform's), whose header names the chain's form ([`ExportChain`]).
pub const EXPORT_FORMAT_V3: &str = "attenuo-audit-export-v3";

/// Value of the header's `format` field for an export whose range holds a sealed entry, of any
/// chain. The header names the chain's form ([`ExportChain`]) exactly when the chain is not the
/// default. No released server writes it yet.
pub const EXPORT_FORMAT_V4: &str = "attenuo-audit-export-v4";

/// The header member `chain` of an export in format [`EXPORT_FORMAT_V3`], or of a tenant's or the
/// platform's in format [`EXPORT_FORMAT_V4`]: which chain other than the default the file holds, and its form as the store's `chain_meta` row gives it
/// ([`ChainMeta`]). Every member is required, and no other member is read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportChain {
    /// The chain's name: a tenant's name, or `platform` for the platform chain.
    pub tenant: String,
    /// 2 for a chain the store started (from its own genesis), 1 for an imported chain.
    pub genesis_version: i64,
    /// The last seq the source had pruned before an import (0 when none, and for a chain the
    /// store started).
    pub base_seq: u64,
    /// The first seq whose record names the tenant and whose checkpoints and anchors are
    /// version 2 (1 for a chain the store started).
    pub v2_from_seq: u64,
}

impl ExportChain {
    /// The member for an export of `chain`; `None` for the default chain, whose export has no
    /// such member.
    pub fn of(chain: &ChainRef) -> Option<Self> {
        let tenant = chain.tenant()?;
        let meta = chain.meta();
        Some(Self {
            tenant: tenant.as_str().to_owned(),
            genesis_version: meta.genesis_version(),
            base_seq: meta.base_seq(),
            v2_from_seq: meta.v2_from_seq(),
        })
    }

    /// The chain the member names, in its form.
    ///
    /// # Errors
    ///
    /// What is wrong, as text: a name that is neither a tenant's (`TenantId::parse`, which
    /// refuses `default`) nor `platform`, or a form no store holds ([`ChainMeta::from_row`],
    /// [`ChainRef::with_meta`], which refuses the platform chain in the imported form).
    pub fn chain_ref(&self) -> Result<ChainRef, String> {
        let tenant = if self.tenant == attenuo_core::tenant::PLATFORM {
            TenantId::platform()
        } else {
            TenantId::parse(&self.tenant)
                .map_err(|e| format!("the header's chain `{}`: {e}", self.tenant))?
        };
        let meta = ChainMeta::from_row(self.genesis_version, self.base_seq, self.v2_from_seq)?;
        ChainRef::with_meta(&tenant, meta)
    }
}

/// Which entries of the range an export holds, when it is not all of them. Set as the
/// header's `filter` member. Absent from an unfiltered export.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordFilter {
    /// Only records of this kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<RecordKind>,
    /// Only records of this delegation chain (`chain_id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_id: Option<String>,
    /// Only records for this tool (`tool`, for example `token.exchange`). Absent in headers
    /// written before this member existed, which means unfiltered on it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    /// Only records with this decision. Absent in headers written before this member
    /// existed, which means unfiltered on it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<Decision>,
}

impl RecordFilter {
    /// Whether no member is set, so the filter matches every record.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Does `record` pass?
    pub fn matches(&self, record: &attenuo_core::DecisionRecord) -> bool {
        self.kind.is_none_or(|k| k == record.kind)
            && self
                .chain_id
                .as_ref()
                .is_none_or(|c| record.chain_id.as_ref() == Some(c))
            && self.tool.as_ref().is_none_or(|t| *t == record.tool)
            && self.decision.as_ref().is_none_or(|d| *d == record.decision)
    }
}

/// First line of an export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportHeader {
    /// The export format version: [`EXPORT_FORMAT`], [`EXPORT_FORMAT_V3`] or
    /// [`EXPORT_FORMAT_V4`].
    pub format: String,
    /// First seq of the declared range `from..=to`.
    pub from: u64,
    /// Last seq of the declared range.
    pub to: u64,
    /// When the export was taken, RFC 3339 UTC.
    pub exported_at: String,
    /// Present when the export holds only the entries that match. Such a file has gaps in its
    /// hash chain by construction, so [`verify_export_with`] refuses it: verify an unfiltered
    /// export, then filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<RecordFilter>,
    /// The signed anchor of the prune the export starts after (`from` is its
    /// `through_seq + 1`), when the log was pruned and the export starts at its first
    /// retained entry. Absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<Anchor>,
    /// The chain and its form, in an export of a chain other than the default (format
    /// [`EXPORT_FORMAT_V3`] or [`EXPORT_FORMAT_V4`]). Absent from an export of the default chain,
    /// so its bytes in format [`EXPORT_FORMAT`] are as they were.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain: Option<ExportChain>,
}

impl ExportHeader {
    /// An unfiltered header for the range `from..=to` of the default chain, in format
    /// [`EXPORT_FORMAT`].
    pub fn new(from: u64, to: u64, exported_at: String) -> Self {
        Self {
            format: EXPORT_FORMAT.to_string(),
            from,
            to,
            exported_at,
            filter: None,
            anchor: None,
            chain: None,
        }
    }

    /// An unfiltered header for the range `from..=to` of `chain`: [`ExportHeader::new`] for the
    /// default chain; for any other, format [`EXPORT_FORMAT_V3`] with the chain's name and form
    /// ([`ExportChain`]).
    pub fn new_in(chain: &ChainRef, from: u64, to: u64, exported_at: String) -> Self {
        let mut h = Self::new(from, to, exported_at);
        if let Some(c) = ExportChain::of(chain) {
            h.format = EXPORT_FORMAT_V3.to_string();
            h.chain = Some(c);
        }
        h
    }

    /// The same header for an export whose range holds a sealed entry (`sealed`, as the store's
    /// `holds_sealed` answers for `from..=to`): in format [`EXPORT_FORMAT_V4`]. With `false`
    /// the header stays as it is.
    pub fn with_sealed(mut self, sealed: bool) -> Self {
        if sealed {
            self.format = EXPORT_FORMAT_V4.to_string();
        }
        self
    }

    /// `Ok` when a file with this header may hold `entries`: only a file of format
    /// [`EXPORT_FORMAT_V4`] holds a sealed one. The readers of a file ask it, and its writers
    /// before each page they write.
    ///
    /// # Errors
    ///
    /// [`AuditError::Export`] that names the first sealed entry and the format it needs.
    pub fn admits(&self, entries: &[AuditEntry]) -> Result<(), AuditError> {
        self.admits_sealed(entries.iter().find(|e| e.is_sealed()).map(|e| e.seq))
    }

    /// Refuse the header of an opened copy, which only a caller that made the [`Export`] itself
    /// can hand over ([`parse_export`] gives none).
    fn is_evidence(&self) -> Result<(), AuditError> {
        match self.format.as_str() {
            OPENED_FORMAT => Err(not_evidence()),
            _ => Ok(()),
        }
    }

    /// [`Self::admits`] for a file whose first sealed entry is at `sealed`.
    fn admits_sealed(&self, sealed: Option<u64>) -> Result<(), AuditError> {
        match sealed {
            Some(seq) if self.format != EXPORT_FORMAT_V4 => Err(bad(format!(
                "the entry at seq {seq} is sealed, and a file of format `{}` holds no sealed \
                 entry: an export of a range with one is of format `{EXPORT_FORMAT_V4}`",
                self.format
            ))),
            _ => Ok(()),
        }
    }

    /// The same header for an export that starts right after the prune `anchor` names.
    pub fn with_anchor(mut self, anchor: Option<Anchor>) -> Self {
        self.anchor = anchor;
        self
    }

    /// The same header for a filtered export (an empty filter is no filter).
    pub fn with_filter(mut self, filter: RecordFilter) -> Self {
        self.filter = (!filter.is_empty()).then_some(filter);
        self
    }
}

/// The record ids that are on a sealed entry, each with whether an entry with it was passed.
/// Only the ids of sealed entries are held, about 20 to 40 bytes for each, so a log in the clear
/// costs nothing.
#[derive(Default)]
struct SealedIds(HashMap<[u8; 16], bool>);

impl SealedIds {
    /// Note `e`, in a pass over every entry before the first [`Self::repeats`].
    fn note(&mut self, e: &AuditEntry) {
        if e.is_sealed() {
            self.0.insert(*e.record.id.as_bytes(), false);
        }
    }

    /// Whether `e` has the record id of an entry passed before, one of all that have the id
    /// being sealed. Asked of every entry once, in order.
    fn repeats(&mut self, e: &AuditEntry) -> bool {
        self.0
            .get_mut(e.record.id.as_bytes())
            .is_some_and(|passed| std::mem::replace(passed, true))
    }
}

/// A parsed export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Export {
    /// Always present in a parsed export; [`verify_export`] refuses an `Export` built without
    /// one, since nothing would say which range the file claims to hold.
    pub header: Option<ExportHeader>,
    /// The entries, in file order.
    pub entries: Vec<AuditEntry>,
    /// The checkpoints, in file order.
    pub checkpoints: Vec<Checkpoint>,
}

/// One JSONL line for the header.
pub fn header_line(h: &ExportHeader) -> String {
    tagged("header", serde_json::to_value(h))
}

/// One JSONL line for an entry.
pub fn entry_line(e: &AuditEntry) -> String {
    tagged("entry", serde_json::to_value(e))
}

/// One JSONL line for a checkpoint.
pub fn checkpoint_line(c: &Checkpoint) -> String {
    tagged("checkpoint", serde_json::to_value(c))
}

pub(crate) fn tagged(kind: &str, v: serde_json::Result<Value>) -> String {
    let mut v = v.expect("export types serialize");
    v["type"] = Value::String(kind.to_string());
    let mut s = attenuo_core::jcs::to_string(&v).expect("export lines have a canonical form");
    s.push('\n');
    s
}

fn bad(detail: impl Into<String>) -> AuditError {
    AuditError::Export(detail.into())
}

/// Parse an export in either shape (JSONL, or the single-object JSON form).
///
/// # Errors
///
/// [`AuditError::Export`] when a line (or the single JSON object) is not valid JSON, has an object
/// with a member twice or a reserved member name, or is not a header, entry or checkpoint, when
/// a JSONL file has a second header or a line of unknown `type`,
/// when the JSON form's `entries` or `checkpoints` is not an array, when there is no header, or
/// when the header's `format` is none of [`EXPORT_FORMAT`], [`EXPORT_FORMAT_V3`] and
/// [`EXPORT_FORMAT_V4`] (the earlier `attenuo-audit-export-v1` is refused too, and so is an opened
/// copy, [`OPENED_FORMAT`], with an error that says what it is), or when a
/// file of the first two holds a sealed entry.
pub fn parse_export(text: &str) -> Result<Export, AuditError> {
    let trimmed = text.trim_start();
    if trimmed.starts_with('{') {
        // A single object without a `type` tag is the JSON form; a JSONL file is a sequence
        // of tagged objects, which does not parse as one value unless it has a single line.
        match strict_json(text) {
            Ok(v @ Value::Object(_)) if v.get("type").is_none() => return parse_json_form(v),
            // One value with a member that no export has: one twice, or a reserved name.
            Err(e) if e.is_data() => return Err(bad(e.to_string())),
            _ => {}
        }
    }
    let mut export = Export {
        header: None,
        entries: Vec::new(),
        checkpoints: Vec::new(),
    };
    for (n, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let at = |e: serde_json::Error| bad(format!("line {}: {e}", n + 1));
        let v = strict_json(line).map_err(at)?;
        match v.get("type").and_then(Value::as_str) {
            Some("header") if export.header.is_none() => {
                refuse_opened(Some(&v))?;
                export.header = Some(serde_json::from_value(v).map_err(at)?)
            }
            Some("header") => return Err(bad(format!("line {}: second header", n + 1))),
            Some("entry") => export.entries.push(serde_json::from_value(v).map_err(at)?),
            Some("checkpoint") => export
                .checkpoints
                .push(serde_json::from_value(v).map_err(at)?),
            other => return Err(bad(format!("line {}: unknown line type {other:?}", n + 1))),
        }
    }
    check_header(&export)?.admits(&export.entries)?;
    Ok(export)
}

fn parse_json_form(v: Value) -> Result<Export, AuditError> {
    refuse_opened(v.get("header"))?;
    let get = |k: &str| v.get(k).cloned();
    let list = |k: &str| match get(k) {
        Some(Value::Array(a)) => Ok(a),
        None => Ok(Vec::new()),
        _ => Err(bad(format!("`{k}` must be an array"))),
    };
    let conv = |e: serde_json::Error| bad(e.to_string());
    let export = Export {
        header: get("header")
            .map(serde_json::from_value)
            .transpose()
            .map_err(conv)?,
        entries: list("entries")?
            .into_iter()
            .map(serde_json::from_value)
            .collect::<Result<_, _>>()
            .map_err(conv)?,
        checkpoints: list("checkpoints")?
            .into_iter()
            .map(serde_json::from_value)
            .collect::<Result<_, _>>()
            .map_err(conv)?,
    };
    check_header(&export)?.admits(&export.entries)?;
    Ok(export)
}

fn check_header(export: &Export) -> Result<&ExportHeader, AuditError> {
    let h = export.header.as_ref().ok_or_else(missing_header)?;
    match h.format.as_str() {
        "attenuo-audit-export-v1" => Err(bad(format!(
            "export format `attenuo-audit-export-v1` was written by an earlier attenuo whose \
             entry hashes were not RFC 8785 canonical; this version verifies only \
             `{EXPORT_FORMAT}`, `{EXPORT_FORMAT_V3}` and `{EXPORT_FORMAT_V4}` (export the log \
             again with this version)"
        ))),
        EXPORT_FORMAT => match &h.chain {
            None => Ok(h),
            Some(_) => Err(bad(format!(
                "a header of format `{EXPORT_FORMAT}` (the default chain's) has no `chain` \
                 member; an export of another chain is of format `{EXPORT_FORMAT_V3}`"
            ))),
        },
        EXPORT_FORMAT_V3 if h.chain.is_none() => Err(bad(format!(
            "a header of format `{EXPORT_FORMAT_V3}` names its chain in a `chain` member, \
             and this one has none"
        ))),
        EXPORT_FORMAT_V3 | EXPORT_FORMAT_V4 => {
            if let Some(c) = &h.chain {
                c.chain_ref().map_err(bad)?;
            }
            Ok(h)
        }
        other => Err(bad(format!(
            "unsupported export format `{other}` (expected `{EXPORT_FORMAT}`, \
             `{EXPORT_FORMAT_V3}` or `{EXPORT_FORMAT_V4}`)"
        ))),
    }
}

/// The chain to verify `export` as, when the caller expects the chain `expected` (`None`: the
/// default chain): the chain in the form the header names, or, for a header of format
/// [`EXPORT_FORMAT`], which has no `chain` member, `expected` as the store starts it. A header
/// of format [`EXPORT_FORMAT_V4`] with no `chain` member is the default chain's. The header names a
/// form, never which chain the caller gets: a file whose header names another chain than the
/// one expected is refused, so an export of one tenant is never verified as another's, nor a
/// tenant's as the default chain's.
///
/// # Errors
///
/// [`AuditError::Export`] when the export has no header, or its header names a chain other
/// than `expected`, or a form no store holds.
pub fn chain_of_export(
    export: &Export,
    expected: Option<&TenantId>,
) -> Result<ChainRef, AuditError> {
    let header = export.header.as_ref().ok_or_else(missing_header)?;
    header.is_evidence()?;
    chain_of_header(header, expected)
}

fn chain_of_header(
    header: &ExportHeader,
    expected: Option<&TenantId>,
) -> Result<ChainRef, AuditError> {
    let expected = expected.filter(|t| !t.is_default());
    let Some(named) = &header.chain else {
        let chain = expected.map_or_else(ChainRef::default_chain, ChainRef::of);
        header_names(header, &chain)?;
        return Ok(chain);
    };
    let chain = named.chain_ref().map_err(bad)?;
    // How a reader names the chain the header names (the CLI's flags).
    let flag = if chain.tenant().is_some_and(TenantId::is_platform) {
        "`--platform`".to_owned()
    } else {
        format!("`--tenant {}`", named.tenant)
    };
    match expected {
        Some(t) if chain.tenant() == Some(t) => Ok(chain),
        Some(t) => Err(bad(format!(
            "the export is of the chain `{}`, not of the chain `{t}` it was to be verified as \
             (verify it as that chain's: {flag})",
            named.tenant
        ))),
        None => Err(bad(format!(
            "the export is of the chain `{}`, not of the default chain (verify it as that \
             chain's: {flag})",
            named.tenant
        ))),
    }
}

/// `Ok` when a header that names its chain names `chain`, in `chain`'s form. A header of format
/// [`EXPORT_FORMAT_V4`] that names none is the default chain's.
fn header_names(header: &ExportHeader, chain: &ChainRef) -> Result<(), AuditError> {
    match &header.chain {
        None if header.format == EXPORT_FORMAT_V4 && chain.tenant().is_some() => Err(bad(format!(
            "a header of format `{EXPORT_FORMAT_V4}` without a `chain` member is of the \
                 default chain, not of {} it is to be verified as",
            chain.describe()
        ))),
        None => Ok(()),
        Some(named) => match named.chain_ref() {
            Ok(c) if c == *chain => Ok(()),
            Ok(_) => Err(bad(format!(
                "the export's header names the chain `{}` in the form {}, which is not {} as it \
                 is to be verified",
                named.tenant,
                form_text(named),
                chain.describe()
            ))),
            Err(e) => Err(bad(e)),
        },
    }
}

fn form_text(c: &ExportChain) -> String {
    format!(
        "genesis_version {}, base_seq {}, v2_from_seq {}",
        c.genesis_version, c.base_seq, c.v2_from_seq
    )
}

fn missing_header() -> AuditError {
    bad("the export has no header line; the header declares the range of entries the file holds")
}

/// The JSON form of an export (`--format json`).
pub fn to_json_form(export: &Export) -> Value {
    json!({
        "header": export.header,
        "entries": export.entries,
        "checkpoints": export.checkpoints,
    })
}

/// Result of verifying an export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportReport {
    /// Chain and checkpoint verification of the file's entries, flattened into the report.
    #[serde(flatten)]
    pub report: SignedVerifyReport,
    /// Seq of the first and last entry in the file, if any.
    pub first_seq: Option<u64>,
    /// Seq of the last entry in the file, if any.
    pub last_seq: Option<u64>,
    /// The file starts at seq 1 and its first `prev_hash` is the genesis value. When `false`
    /// the entries before `first_seq` are not covered by this file.
    pub from_genesis: bool,
    /// The header carries a prune anchor whose signature verifies, and the file starts right
    /// after it: its first entry is the anchor's `through_seq + 1` with `prev_hash` equal to
    /// its `through_hash`. The entries before were pruned from the log through the server.
    #[serde(default)]
    pub from_anchor: bool,
    /// Entries of the header's range are missing from the start or end of the file.
    pub truncated: bool,
    /// Entries whose seq lies outside the header's `from..=to`. Any makes the export fail:
    /// the file holds more than it declares (fuzzing F5).
    pub outside_range: u64,
    /// The export failed because entries after its last valid checkpoint
    /// ([`SignedVerifyReport::unsigned_tail`]) are not countersigned and
    /// [`VerifyOptions::allow_unsigned_tail`] was not set.
    pub unsigned_tail_rejected: bool,
    /// The export failed because it holds no entry, as its header says, and
    /// [`VerifyOptions::allow_empty`] was not set. A file that holds none although its header
    /// names some is `truncated` instead, whatever the option says.
    #[serde(default)]
    pub empty_rejected: bool,
}

impl ExportReport {
    /// Whether the one thing that keeps the export from `ok` is that it holds records with
    /// members this version does not know ([`SignedVerifyReport::only_newer`]). It is not a
    /// pass.
    pub fn only_newer(&self) -> bool {
        self.report.only_newer()
            && !self.truncated
            && self.outside_range == 0
            && !self.unsigned_tail_rejected
            && !self.empty_rejected
    }
}

/// How strict [`verify_export_with`] is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VerifyOptions {
    /// Accept entries after the last valid checkpoint, which only the hash chain covers (an
    /// export taken while the log was ahead of its newest checkpoint). Off by default: such
    /// entries could have been appended by anyone who can write the file, and an export that
    /// verifies should vouch for every entry in it. The CLI's `--allow-unsigned-tail`.
    pub allow_unsigned_tail: bool,
    /// Accept an export that holds no entry (the export of a log with none yet, or of a range
    /// past its head). Off by default: such a file shows nothing of what the log holds. The CLI's `--allow-empty`.
    pub allow_empty: bool,
}

/// Verify an export against the JWKS keys, offline, strictly: [`verify_export_with`] with the
/// default [`VerifyOptions`], so there must be entries and every one must be countersigned.
///
/// # Errors
///
/// As [`verify_export_with`].
pub fn verify_export(export: &Export, keys: &CheckpointKeys) -> Result<ExportReport, AuditError> {
    verify_export_with(export, keys, VerifyOptions::default())
}

/// Verify an export against the JWKS keys, offline.
///
/// Beyond [`verify_with_checkpoints`](crate::verify_with_checkpoints), the export is not ok when:
///
/// - it has no header (an error, not a report);
/// - its entries do not start at the header's `from` or stop short of its `to` (`truncated`);
/// - it holds an entry outside `from..=to` (`outside_range`);
/// - entries follow its last valid checkpoint (`unsigned_tail`) and
///   `options.allow_unsigned_tail` is not set (`unsigned_tail_rejected`);
/// - it holds no entry, its header names none, and `options.allow_empty` is not set
///   (`empty_rejected`);
/// - the record id of a sealed entry is on another entry too, sealed or in the clear: the
///   second of them is the first bad entry (`first_bad_seq`), unless the chain breaks before.
///
/// A checkpoint outside the file's entry range is ignored by the chain check but still has
/// its signature verified.
///
/// # Errors
///
/// [`AuditError::Export`] when the export has no header, when it holds a sealed entry and its
/// header's format is not [`EXPORT_FORMAT_V4`], or when its header carries a `filter` (a
/// filtered export has gaps, so its chain cannot be verified). Everything else that is wrong with
/// the export is reported in the [`ExportReport`], not as an error.
pub fn verify_export_with(
    export: &Export,
    keys: &CheckpointKeys,
    options: VerifyOptions,
) -> Result<ExportReport, AuditError> {
    verify_export_in(
        &crate::chain::ChainRef::default_chain(),
        export,
        keys,
        options,
    )
}

/// [`verify_export_with`] for an export of `chain`: a whole chain starts from that chain's
/// genesis hash, every record must name its tenant, and every checkpoint and the header's
/// anchor must be of the chain's version and tenant ([`CheckpointKeys::verify_in`],
/// [`CheckpointKeys::verify_anchor_in`]). An export of a tenant's chain verifies only here,
/// with that tenant named; as the default chain's it fails at its first entry.
///
/// A header that names its chain must name `chain`, in
/// `chain`'s form ([`chain_of_export`] gives the chain a header names). In the imported
/// section of an imported chain (below its `v2_from_seq`), a checkpoint or the header's anchor
/// counts only when a key `keys` holds as a source store's key signed it
/// ([`CheckpointKeys::as_source`]): the tenant's own keys never vouch for what the source
/// held, so a keys file that lists a source's key as an ordinary key does not make the
/// section pass. The form a header names is not signed by anything, so a source's key counts
/// only when `keys` also carries the operator's statement of where the import ended
/// ([`CheckpointKeys::with_imported_through`]) and the form agrees with it, and never in a
/// chain that is not imported. When the export holds the first of the tenant's own rows
/// (`v2_from_seq`), that entry must be the tenant's `tenant.import` record, and a checkpoint
/// of the tenant's own keys must cover it.
///
/// # Errors
///
/// As [`verify_export_with`], and [`AuditError::Export`] when the header names another chain
/// or another form than `chain`, or the entry at an imported chain's `v2_from_seq` is not its
/// `tenant.import` record, or the file holds an entry at or below an imported chain's
/// `base_seq`, or its header's anchor is in the imported section but not through `base_seq`.
pub fn verify_export_in(
    chain: &crate::chain::ChainRef,
    export: &Export,
    keys: &CheckpointKeys,
    options: VerifyOptions,
) -> Result<ExportReport, AuditError> {
    let header = export.header.as_ref().ok_or_else(missing_header)?;
    header.is_evidence()?;
    header.admits(&export.entries)?;
    refuse_filtered(header)?;
    header_names(header, chain)?;
    let mut facts = EntryFacts::of(chain);
    for e in &export.entries {
        facts.observe(header, e);
    }
    check_boundary(chain, &facts)?;
    check_base(chain, header, &facts)?;
    verify_parts(
        chain,
        header,
        facts,
        export.entries.iter().cloned().map(Ok),
        &export.checkpoints,
        keys,
        options,
    )
}

fn refuse_filtered(header: &ExportHeader) -> Result<(), AuditError> {
    if header.filter.is_some() {
        return Err(bad(
            "the export is filtered (its header has a `filter`), so its hash chain has gaps \
             and nothing proves it is complete; verify an export taken without --kind, \
             --chain-id, --tool or --decision, then filter that",
        ));
    }
    Ok(())
}

/// What [`verify_parts`] needs to know about the entries before it walks them: gathered in
/// one pass, so that a file can be checked without holding its entries in memory.
#[derive(Default)]
struct EntryFacts {
    /// Seq and `prev_hash` of the first entry.
    first: Option<(u64, String)>,
    /// Seq and entry hash of the last entry.
    last: Option<(u64, String)>,
    /// Entries outside the header's range.
    outside_range: u64,
    /// The first entry at the header anchor's `prune_seq`, if any.
    prune_entry: Option<AuditEntry>,
    /// Entries seen.
    count: u64,
    /// The seq of the first of the tenant's own rows, for an imported chain.
    boundary: Option<u64>,
    /// The first entry at `boundary`, if any.
    boundary_entry: Option<AuditEntry>,
    /// The `base_seq` of an imported chain.
    base: Option<u64>,
    /// The seq of the first entry at or below `base`, if any.
    below_base: Option<u64>,
    /// The seq of the first sealed entry, if any.
    first_sealed: Option<u64>,
    /// The record ids of the sealed entries.
    sealed_ids: SealedIds,
}

impl EntryFacts {
    fn of(chain: &ChainRef) -> Self {
        let meta = chain.meta();
        Self {
            boundary: meta.is_imported().then(|| meta.v2_from_seq()),
            base: meta.is_imported().then(|| meta.base_seq()),
            ..Self::default()
        }
    }

    fn observe(&mut self, header: &ExportHeader, e: &AuditEntry) {
        if self.boundary_entry.is_none() && self.boundary == Some(e.seq) {
            self.boundary_entry = Some(e.clone());
        }
        if self.below_base.is_none() && self.base.is_some_and(|b| e.seq <= b) {
            self.below_base = Some(e.seq);
        }
        if self.first.is_none() {
            self.first = Some((e.seq, e.prev_hash.clone()));
        }
        self.last = Some((e.seq, e.entry_hash.clone()));
        if e.seq < header.from || e.seq > header.to {
            self.outside_range += 1;
        }
        if self.prune_entry.is_none()
            && header.anchor.as_ref().is_some_and(|a| a.prune_seq == e.seq)
        {
            self.prune_entry = Some(e.clone());
        }
        if self.first_sealed.is_none() && e.is_sealed() {
            self.first_sealed = Some(e.seq);
        }
        self.sealed_ids.note(e);
        self.count += 1;
    }
}

/// The checks of [`verify_export_with`], on a header, the facts of a first pass over the
/// entries, the entries again (in file order) and the checkpoints.
fn verify_parts<I>(
    chain: &crate::chain::ChainRef,
    header: &ExportHeader,
    mut facts: EntryFacts,
    entries: I,
    checkpoints: &[Checkpoint],
    keys: &CheckpointKeys,
    options: VerifyOptions,
) -> Result<ExportReport, AuditError>
where
    I: IntoIterator<Item = Result<AuditEntry, AuditError>>,
{
    let first_seq = facts.first.as_ref().map(|(s, _)| *s);
    let last_seq = facts.last.as_ref().map(|(s, _)| *s);
    let from_genesis = facts
        .first
        .as_ref()
        .is_some_and(|(s, prev)| *s == 1 && *prev == chain.genesis_hash());
    // An anchor in the header: checked here, and the walk starts where it says.
    let mut bad_anchors = Vec::new();
    let anchor = header.anchor.as_ref();
    if let Some(a) = anchor {
        let fail = |reason: String| BadAnchor {
            through_seq: a.through_seq,
            reason,
        };
        if let Err(reason) = keys.verify_anchor_in(chain, a) {
            bad_anchors.push(fail(reason));
        } else if let Some(reason) = imported_trust(chain, keys, a.through_seq, &a.kid) {
            bad_anchors.push(fail(reason));
        } else if a.through_seq.checked_add(1) != Some(header.from) {
            bad_anchors.push(fail(format!(
                "the header's anchor is through seq {}, but the export starts at {}",
                a.through_seq, header.from
            )));
        } else if let Some(p) = &facts.prune_entry {
            if let Err(reason) = a.check_prune_record(p) {
                bad_anchors.push(fail(reason));
            }
        }
    }
    let anchored = anchor.filter(|_| bad_anchors.is_empty());
    let start = match anchored {
        Some(a) => Start::Anchored {
            seq: a.through_seq,
            hash: a.through_hash.clone(),
        },
        None if first_seq == Some(1) => Start::Genesis,
        None => Start::Window,
    };
    let from_anchor = anchored.is_some_and(|a| {
        facts.first.as_ref().is_some_and(|(s, prev)| {
            Some(*s) == a.through_seq.checked_add(1) && *prev == a.through_hash
        })
    });
    // Checkpoints beyond the window cannot be matched to an entry; only those inside count.
    let (lo, hi) = (first_seq.unwrap_or(0), last_seq.unwrap_or(0));
    let inside: Vec<Checkpoint> = checkpoints
        .iter()
        .filter(|c| c.seq >= lo && c.seq <= hi)
        .cloned()
        .collect();
    // The second entry with the record id of a sealed one is a break like any other: the walk
    // stops there.
    let entries = entries.into_iter().map(|e| {
        let e = e?;
        if facts.sealed_ids.repeats(&e) {
            return Err(AuditError::Corrupt {
                seq: e.seq,
                detail: "the record id is on an earlier entry too".into(),
            });
        }
        Ok(e)
    });
    let mut report = verify_with_checkpoints_in(chain, entries, &inside, keys, start)?;
    // Outside the window: still check the signature so a forged one is not silently dropped.
    for cp in checkpoints.iter().filter(|c| c.seq < lo || c.seq > hi) {
        if let Err(reason) = keys.verify_in(chain, cp) {
            report
                .bad_checkpoints
                .push(crate::checkpoint::BadCheckpoint {
                    seq: cp.seq,
                    reason,
                });
            report.ok = false;
        }
    }
    // The imported section of an imported chain: only a source store's key vouches for it,
    // and only where the operator says the import ended.
    for cp in checkpoints {
        if let Some(reason) = imported_trust(chain, keys, cp.seq, &cp.kid) {
            report.bad_checkpoints.retain(|b| b.seq != cp.seq);
            report
                .bad_checkpoints
                .push(crate::checkpoint::BadCheckpoint {
                    seq: cp.seq,
                    reason,
                });
            report.ok = false;
        }
    }
    // The first of the tenant's own rows (the `tenant.import` record) must be countersigned
    // by one of the tenant's own keys: a source's key never signs past the imported section,
    // so any valid checkpoint at or above it is one of the tenant's.
    if let Some(v2_from) = boundary_in(chain, first_seq, last_seq) {
        if report.last_signed_seq.is_none_or(|s| s < v2_from) {
            report
                .bad_checkpoints
                .push(crate::checkpoint::BadCheckpoint {
                    seq: v2_from,
                    reason: format!(
                        "no checkpoint signed by a key of the tenant's own covers seq \
                         {v2_from}, the first of {}'s own rows (its `tenant.import` record): \
                         where the imported section ends must be vouched for by the tenant's \
                         own key, not by the export's header",
                        chain.describe()
                    ),
                });
            report.ok = false;
        }
    }
    report.checkpoints = checkpoints.len() as u64;
    report.anchors = u64::from(anchor.is_some());
    if !bad_anchors.is_empty() {
        report.ok = false;
    }
    report.bad_anchors = bad_anchors;
    // The header says which range was asked for; a file that starts later or ends earlier has
    // had entries cut off, and one with entries outside it holds more than it declares.
    let truncated = match (first_seq, last_seq) {
        (Some(f), Some(l)) => f != header.from || l < header.to,
        _ => header.to >= header.from && header.to > 0,
    };
    let outside_range = facts.outside_range;
    let unsigned_tail_rejected = report.unsigned_tail > 0 && !options.allow_unsigned_tail;
    // With no entry the file shows nothing of what the log holds.
    let empty_rejected = facts.count == 0 && !truncated && !options.allow_empty;
    if truncated || outside_range > 0 || unsigned_tail_rejected || empty_rejected {
        report.ok = false;
    }
    Ok(ExportReport {
        report,
        first_seq,
        last_seq,
        from_genesis,
        from_anchor,
        truncated,
        outside_range,
        unsigned_tail_rejected,
        empty_rejected,
    })
}

/// Why a checkpoint or anchor at `seq` signed by `kid` does not count in `chain`, by who
/// signed it: [`imported_by_own_key`] or [`source_unpinned`].
fn imported_trust(chain: &ChainRef, keys: &CheckpointKeys, seq: u64, kid: &str) -> Option<String> {
    imported_by_own_key(chain, keys, seq, kid).or_else(|| source_unpinned(chain, keys, kid))
}

/// Why a checkpoint or anchor signed by `kid`, a source store's key in `keys`, does not count
/// in `chain`: the chain is not imported, so no source held any of it; or the operator did
/// not state where the import ended ([`CheckpointKeys::with_imported_through`]), or stated
/// another seq than the chain's form gives. The form comes from the export's header, which
/// nothing signs: were it taken alone, a header that moved `v2_from_seq` up would let the
/// source's keys vouch for rows the tenant's chain never held. `None` for a `kid` that is
/// not a source's key.
fn source_unpinned(chain: &ChainRef, keys: &CheckpointKeys, kid: &str) -> Option<String> {
    if !keys.is_source(kid) {
        return None;
    }
    let meta = chain.meta();
    if !meta.is_imported() {
        return Some(format!(
            "the key `{kid}` is given as a key of a source store, but {} is not an imported \
             chain: a source's key vouches for nothing in it",
            chain.describe()
        ));
    }
    let ends = meta.v2_from_seq() - 1;
    match keys.imported_through() {
        Some(t) if t == ends => None,
        Some(t) => Some(format!(
            "the export's header says the imported section of {} ends at seq {ends}, but the \
             import is stated to end at seq {t}: the source's keys vouch only for the section \
             as stated, so the key `{kid}` does not count",
            chain.describe()
        )),
        None => Some(format!(
            "the key `{kid}` is a source store's key, and where the imported section of {} \
             ends is not stated (`--imported-through`): the export's header alone does not \
             say which rows the source held, so the source's keys vouch for none",
            chain.describe()
        )),
    }
}

/// The first of the tenant's own rows of an imported `chain` (its `v2_from_seq`) when the
/// entries `first..=last` hold it; `None` for every other chain or range.
fn boundary_in(chain: &ChainRef, first: Option<u64>, last: Option<u64>) -> Option<u64> {
    let meta = chain.meta();
    let v2_from = meta.v2_from_seq();
    (meta.is_imported() && first? <= v2_from && v2_from <= last?).then_some(v2_from)
}

/// `Ok` unless `chain` is imported and the entry at its `v2_from_seq` (in `facts`) is not the
/// tenant's `tenant.import` record: the store writes that record as the first of the
/// tenant's own rows, so another record there means the header gives a form that is not the
/// chain's.
fn check_boundary(chain: &ChainRef, facts: &EntryFacts) -> Result<(), AuditError> {
    let Some(e) = &facts.boundary_entry else {
        return Ok(());
    };
    if starts_own_section(chain, e) {
        return Ok(());
    }
    Err(bad(format!(
        "the entry at seq {}, where the export's header says {}'s own rows start, is not the \
         tenant's `tenant.import` record: the header gives a form that is not the chain's",
        e.seq,
        chain.describe()
    )))
}

/// `Ok` unless `chain` is imported and the file speaks against its `base_seq`: the rows of an
/// imported chain start right after it, so no entry is at or below it, and an anchor in the
/// imported section is the one through it, since a store never prunes inside that section. A
/// file that holds neither says nothing of `base_seq`.
fn check_base(
    chain: &ChainRef,
    header: &ExportHeader,
    facts: &EntryFacts,
) -> Result<(), AuditError> {
    let meta = chain.meta();
    if !meta.is_imported() {
        return Ok(());
    }
    let base = meta.base_seq();
    if let Some(seq) = facts.below_base {
        return Err(bad(format!(
            "the export holds an entry at seq {seq}, and its header says the rows of {} start \
             after seq {base}: the header gives a form that is not the chain's",
            chain.describe()
        )));
    }
    match header.anchor.as_ref().map(|a| a.through_seq) {
        Some(through) if through < meta.v2_from_seq() && through != base => Err(bad(format!(
            "the header's anchor is through seq {through}, in the imported section of {}, and \
             the header says its rows start after seq {base}: the header gives a form that is \
             not the chain's",
            chain.describe()
        ))),
        _ => Ok(()),
    }
}

/// Why a checkpoint or anchor at `seq` signed by `kid` does not count: it is in the imported
/// section of `chain` (below its `v2_from_seq`) and `keys` holds `kid` as an ordinary key, not
/// as a source store's key. `None` for every other chain and seq, and for a `kid` `keys` does
/// not hold at all (the signature check reports that one).
fn imported_by_own_key(
    chain: &ChainRef,
    keys: &CheckpointKeys,
    seq: u64,
    kid: &str,
) -> Option<String> {
    let meta = chain.meta();
    let own = keys.contains(kid) && !keys.is_source(kid);
    (meta.is_imported() && seq < meta.v2_from_seq() && own).then(|| {
        format!(
            "seq {seq} is in the imported section of {chain} (below seq {}), and the key `{kid}` \
             that signed it is not given as a key of the source store: only the source's keys \
             vouch for what the source held",
            meta.v2_from_seq()
        )
    })
}

/// What [`verify_export_file`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportFileReport {
    /// The report [`verify_export_with`] gives for the same file.
    pub report: ExportReport,
    /// The file's header.
    pub header: ExportHeader,
    /// SHA-256 of the file's bytes, lower-case hex.
    pub sha256: String,
    /// Entry hash of the file's last entry, if any.
    pub last_entry_hash: Option<String>,
    /// Entries in the file.
    pub entries: u64,
}

/// [`verify_export_with`] on a JSON Lines export file, without loading its entries into
/// memory: one pass reads the header and the checkpoints, takes the SHA-256 of the bytes and
/// notes what the checks need of the entries, and a second pass walks the entries and takes
/// the SHA-256 again. Only the checkpoints and the record ids of the sealed entries are held. The header must be the first line (as every export this crate and
/// the server write has it); the single-object JSON form is not read here.
///
/// # Errors
///
/// [`AuditError::Storage`] when the file cannot be read; [`AuditError::Export`] when a line
/// does not parse (as for [`parse_export`]), the first line is not a header, the header
/// carries a `filter`, or the two passes read different bytes.
pub fn verify_export_file(
    path: &std::path::Path,
    keys: &CheckpointKeys,
    options: VerifyOptions,
) -> Result<ExportFileReport, AuditError> {
    verify_export_file_in(&ChainRef::default_chain(), path, keys, options)
}

/// [`verify_export_file`] for an export of `chain`, with the rules of [`verify_export_in`]: a
/// header that names its chain must name `chain` in its form.
///
/// # Errors
///
/// As [`verify_export_file`], and [`AuditError::Export`] when the header names another chain
/// or form than `chain`, or the file speaks against that form ([`verify_export_in`]).
pub fn verify_export_file_in(
    chain: &ChainRef,
    path: &std::path::Path,
    keys: &CheckpointKeys,
    options: VerifyOptions,
) -> Result<ExportFileReport, AuditError> {
    use sha2::{Digest, Sha256};
    use std::io::BufRead;

    let io = |e: std::io::Error| AuditError::Storage(format!("reading {}: {e}", path.display()));
    let open = || {
        std::fs::File::open(path)
            .map(|f| std::io::BufReader::with_capacity(1 << 16, f))
            .map_err(io)
    };
    // Pass 1: the header, the checkpoints, the digest and the facts.
    let mut reader = open()?;
    let mut hasher = Sha256::new();
    let mut line = String::new();
    let mut n = 0usize;
    let mut header: Option<ExportHeader> = None;
    let mut checkpoints = Vec::new();
    let mut facts = EntryFacts::of(chain);
    loop {
        line.clear();
        if reader.read_line(&mut line).map_err(io)? == 0 {
            break;
        }
        n += 1;
        hasher.update(line.as_bytes());
        if line.trim().is_empty() {
            continue;
        }
        let at = |e: serde_json::Error| bad(format!("line {n}: {e}"));
        let v = strict_json(&line).map_err(at)?;
        match (v.get("type").and_then(Value::as_str), &header) {
            (Some("header"), None) => {
                refuse_opened(Some(&v))?;
                header = Some(serde_json::from_value(v).map_err(at)?);
            }
            (Some("header"), Some(_)) => return Err(bad(format!("line {n}: second header"))),
            (_, None) => {
                return Err(bad(format!(
                    "line {n}: the first line of the file is not its header"
                )))
            }
            (Some("entry"), Some(h)) => {
                let e: AuditEntry = serde_json::from_value(v).map_err(at)?;
                facts.observe(h, &e);
            }
            (Some("checkpoint"), Some(_)) => {
                checkpoints.push(serde_json::from_value(v).map_err(at)?);
            }
            (other, Some(_)) => return Err(bad(format!("line {n}: unknown line type {other:?}"))),
        }
    }
    let export = Export {
        header,
        entries: Vec::new(),
        checkpoints: Vec::new(),
    };
    check_header(&export)?.admits_sealed(facts.first_sealed)?;
    let header = export.header.ok_or_else(missing_header)?;
    refuse_filtered(&header)?;
    header_names(&header, chain)?;
    check_boundary(chain, &facts)?;
    check_base(chain, &header, &facts)?;
    let sha256 = hex::encode(hasher.finalize());
    let last_entry_hash = facts.last.as_ref().map(|(_, h)| h.clone());
    let entries = facts.count;
    // Pass 2: the entries, one at a time, hashing the bytes again: the file must not change
    // between the passes.
    let mut reader = open()?;
    let mut n = 0usize;
    let second = std::cell::RefCell::new(Sha256::new());
    let walk = std::iter::from_fn(|| loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => return None,
            Ok(_) => {}
            Err(e) => return Some(Err(io(e))),
        }
        second.borrow_mut().update(line.as_bytes());
        n += 1;
        if line.trim().is_empty() {
            continue;
        }
        // Pass 1 parsed every line; the header and the checkpoints are passed over.
        let v = match strict_json(&line) {
            Ok(v) => v,
            Err(e) => return Some(Err(bad(format!("line {n}: {e}")))),
        };
        if v.get("type").and_then(Value::as_str) == Some("entry") {
            return Some(serde_json::from_value(v).map_err(|e| bad(format!("line {n}: {e}"))));
        }
    });
    let report = verify_parts(chain, &header, facts, walk, &checkpoints, keys, options)?;
    // The walk may stop early (a broken chain): read the rest for the digest.
    let mut second = second.into_inner();
    loop {
        line.clear();
        if reader.read_line(&mut line).map_err(io)? == 0 {
            break;
        }
        second.update(line.as_bytes());
    }
    if hex::encode(second.finalize()) != sha256 {
        return Err(bad(format!("{} changed while it was read", path.display())));
    }
    Ok(ExportFileReport {
        report,
        header,
        sha256,
        last_entry_hash,
        entries,
    })
}

/// Why the files given do not form one log ([`link_exports`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkProblem {
    /// Index of the earlier file, from 0, in the order given.
    pub earlier: usize,
    /// Index of the later file: the next one, but for a record id that is on two entries, which
    /// may be in any two files, or both in one (`later` is `earlier` then).
    pub later: usize,
    /// What does not link.
    pub reason: String,
}

/// Check that `exports`, in the order given (oldest first: the archives of the prunes, then
/// the retained export), form one log: for each file and the next,
///
/// - both hold entries;
/// - the later file's first seq is one above the earlier file's last;
/// - the later file's first `prev_hash` is the earlier file's last entry hash;
/// - the earlier file has a checkpoint at its last seq that names that hash (an archive ends
///   at the checkpoint its prune was made at);
/// - an anchor in the later file's header names the earlier file's end (`through_seq` and
///   `through_hash`);
/// - both headers name the same chain in the same form (or neither names one);
/// - no entry of the later file is in the clear when the log is sealed since an earlier one (it
///   holds a sealed entry, the record that encryption was turned on, or that of a key taken into
///   use), but the records that may be
///   ([`clear_after_sealed`](crate::sealed_log::clear_after_sealed)). In a chain of the imported
///   form this starts again at the header's `v2_from_seq`, when the entry there is the tenant's
///   `tenant.import` record.
///
/// And over all the files, whatever is between them: the record id of a sealed entry is on no
/// other entry, sealed or in the clear. The first entry of each file that repeats one is
/// reported, with the first entry that has the id. After a prune the store no longer has the
/// ids of what it pruned, so this is what finds a copy of an archived sealed record in the live
/// chain. Two entries in the clear with one id are not looked at. Of the files, only the record
/// ids of the sealed entries are held twice.
///
/// A file with the header of an opened copy ([`OPENED_FORMAT`]) is reported
/// as itself (`later` is `earlier`). [`parse_export`] gives no such [`Export`].
///
/// It checks only how the files join. Verify each one with [`verify_export_with`] as well: a
/// file whose own chain or checkpoints fail is reported there, at its seq.
pub fn link_exports(exports: &[&Export]) -> Vec<LinkProblem> {
    let mut out = Vec::new();
    for (i, export) in exports.iter().enumerate() {
        if let Some(Err(e)) = export.header.as_ref().map(ExportHeader::is_evidence) {
            out.push(LinkProblem {
                earlier: i,
                later: i,
                reason: e.to_string(),
            });
        }
    }
    let mut after_sealed = AfterSealed::default();
    for (i, pair) in exports.windows(2).enumerate() {
        let (a, b) = (pair[0], pair[1]);
        let form = form_of(a);
        for e in &a.entries {
            after_sealed.passed(&form, e);
        }
        let mut fail = |reason: String| {
            out.push(LinkProblem {
                earlier: i,
                later: i + 1,
                reason,
            });
        };
        let chain_of = |e: &Export| e.header.as_ref().and_then(|h| h.chain.clone());
        if chain_of(a) != chain_of(b) {
            let name = |c: Option<ExportChain>| {
                c.map_or("the default chain".to_owned(), |c| {
                    format!("the chain `{}` in the form {}", c.tenant, form_text(&c))
                })
            };
            fail(format!(
                "the files are of different chains or forms: the earlier names {}, the later {}",
                name(chain_of(a)),
                name(chain_of(b))
            ));
        }
        // Up to where the tenant's own section starts in the later file: past it the walk of that
        // file says what may be in the clear.
        let form = form_of(b);
        let mut held = b
            .entries
            .iter()
            .take_while(|e| !starts_own_section(&form, e));
        if let Some(e) = held.find(|e| !after_sealed.allows(&form, e)) {
            fail(format!(
                "the log is encrypted from an earlier file on, and the later file's entry at seq \
                 {} is in the clear",
                e.seq
            ));
        }
        let (Some(last), Some(first)) = (a.entries.last(), b.entries.first()) else {
            fail(if a.entries.is_empty() {
                "the earlier file holds no entries".to_string()
            } else {
                "the later file holds no entries".to_string()
            });
            continue;
        };
        if last.seq.checked_add(1) != Some(first.seq) {
            fail(format!(
                "the seqs are not contiguous: the earlier file ends at seq {}, the later one \
                 starts at seq {}",
                last.seq, first.seq
            ));
        } else if first.prev_hash != last.entry_hash {
            fail(format!(
                "the later file's first entry (seq {}) does not link to the earlier file's last \
                 (its prev_hash is not the entry hash at seq {})",
                first.seq, last.seq
            ));
        }
        match a.checkpoints.iter().find(|c| c.seq == last.seq) {
            Some(c) if c.head_hash == last.entry_hash => {}
            Some(_) => fail(format!(
                "the earlier file's checkpoint at its last seq {} names another hash than its \
                 entry",
                last.seq
            )),
            None => fail(format!(
                "the earlier file does not end at a checkpoint: none at its last seq {}",
                last.seq
            )),
        }
        if let Some(an) = b.header.as_ref().and_then(|h| h.anchor.as_ref()) {
            if an.through_seq != last.seq || an.through_hash != last.entry_hash {
                fail(format!(
                    "the later file's header anchor is through seq {}, not the earlier file's \
                     end at seq {} and its hash",
                    an.through_seq, last.seq
                ));
            }
        }
    }
    out.extend(repeated_ids(exports));
    out
}

/// The chain the header of `export` names, in its form. One it does not name, or in no form a chain
/// has, which the verify of the file refuses, is taken as the default chain, which is never an
/// imported one.
fn form_of(export: &Export) -> ChainRef {
    let named = export.header.as_ref().and_then(|h| h.chain.as_ref());
    named
        .and_then(|c| c.chain_ref().ok())
        .unwrap_or_else(ChainRef::default_chain)
}

/// The first entry of each file whose record id an entry before it has too, one of all that have
/// the id being sealed.
fn repeated_ids(exports: &[&Export]) -> Vec<LinkProblem> {
    let mut ids = SealedIds::default();
    for e in exports.iter().flat_map(|x| &x.entries) {
        ids.note(e);
    }
    let mut out = Vec::new();
    for (later, export) in exports.iter().enumerate() {
        // Every entry is asked, also after the first that repeats an id: the later files need
        // to know which ids were passed.
        let mut again = None;
        for e in &export.entries {
            if ids.repeats(e) && again.is_none() {
                again = Some(e);
            }
        }
        let Some(again) = again else { continue };
        let id = again.record.id;
        let first = exports.iter().enumerate().find_map(|(i, x)| {
            let e = x.entries.iter().find(|e| e.record.id == id)?;
            Some((i, e.seq))
        });
        let Some((earlier, seq)) = first else {
            continue;
        };
        let (a, b) = (seq, again.seq);
        let places = if earlier == later {
            format!("seq {a} and seq {b} of the file")
        } else {
            format!("seq {a} of the earlier file and seq {b} of the later one")
        };
        out.push(LinkProblem {
            earlier,
            later,
            reason: format!("the record id {id} of a sealed entry is on two entries: {places}"),
        });
    }
    out
}

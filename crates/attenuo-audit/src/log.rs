//! The hash chain: entry layout, hashing and verification shared by every sink.
//!
//! An entry's stored record is either a [`DecisionRecord`] in the clear or a sealed one, a
//! [`RecordEnvelope`] (ADR-0040 section 2). Each has its own entry hash construction, picked
//! by the stored JSON: an object with a member `sealed` is an envelope. This module reads and
//! checks a sealed entry without its key.

use attenuo_core::digest::sha256_bytes;
use attenuo_core::{jcs, DecisionRecord};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::chain::ChainRef;
use crate::error::AuditError;
use crate::newer::NewerRecord;
use crate::seal::{entry_hash_sealed, RecordEnvelope, SealError};
use crate::sealed_log::{clear_after_sealed, header_record, AfterSealed};

/// `prev_hash` of the first entry: 64 hex zeros.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// The entry hash construction, and the first element of the array it hashes (see
/// [`compute_entry_hash`]). Version 1 hashed `serde_json`'s output of `[seq, prev_hash,
/// record]` without a version tag; logs written that way are refused (SR-20).
pub const ENTRY_HASH_VERSION: &str = "attenuo-audit-entry-v2";

/// The record format this build reads (ADR-0037 section 9, ADR-0039 section 10): a store
/// whose `audit_meta` `min_reader_version` is above it may hold records this build cannot
/// read, and every store open refuses it. It is 2: this build reads record format 2 (the
/// members `tenancy` and `access`, [`attenuo_core::RECORD_FORMAT_TENANCY`]), so it opens a
/// store that `attenuo store enable-tenancy` turned tenancy on for. A build whose reader
/// version is 1 refuses that store. Record format 3, sealed records, is not read yet.
pub const READER_VERSION: u32 = attenuo_core::RECORD_FORMAT_TENANCY;

/// Tests only (`testing` feature): the reader version of a build that reads record format 3,
/// sealed records. No shipped code names it.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub const SEALED_READER_VERSION: u32 = attenuo_core::RECORD_FORMAT_SEALED;

/// The record format this build reads for the store at `place` (a SQLite file's path, or a
/// Postgres schema's name): [`READER_VERSION`]. In a build with the `testing` feature, a
/// place a test named with [`read_as_sealed_build_for_tests`] or [`read_as_for_tests`] is read
/// as a build that reads that format would, so that a test can run a store encryption was
/// turned on for, or open a store as an older build. A shipped build has no such list: this is
/// the constant.
pub(crate) fn reader_for(place: &str) -> u32 {
    #[cfg(any(test, feature = "testing"))]
    {
        let key = reader_place(place);
        let list = TEST_READERS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(version) = list.get(&key) {
            return *version;
        }
    }
    let _ = place;
    READER_VERSION
}

/// Whether this build reads sealed records (record format 3) in the store at `place` (a SQLite
/// file's path, or a Postgres schema's name). Without that, a store that encryption was turned
/// on for, or where turning it on began, does not open.
pub fn reads_sealed_records(place: &str) -> bool {
    reader_for(place) >= attenuo_core::RECORD_FORMAT_SEALED
}

/// Tests only: the places read as a build that reads another format, and that format.
#[cfg(any(test, feature = "testing"))]
static TEST_READERS: std::sync::Mutex<std::collections::BTreeMap<String, u32>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// `place` as the list keeps it: a path that exists, made canonical.
#[cfg(any(test, feature = "testing"))]
fn reader_place(place: &str) -> String {
    std::fs::canonicalize(place)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| place.to_owned())
}

/// Tests only (`testing` feature): [`read_as_for_tests`] for a build that reads record format
/// 3 ([`SEALED_READER_VERSION`]): what a test does to read a store that holds sealed records.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub fn read_as_sealed_build_for_tests(place: &str) {
    read_as_for_tests(place, SEALED_READER_VERSION);
}

/// Tests only (`testing` feature): from now on, every open of the store at `place` (a SQLite
/// file's path, or a Postgres schema's name) in this process reads it as a build whose reader
/// version is `version` would. A test that shows what an older build refuses names 1. Each
/// test names a place of its own.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub fn read_as_for_tests(place: &str, version: u32) {
    TEST_READERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(reader_place(place), version);
}

/// The record format gate of an append: refuse `record` when it needs readers of a format
/// above the store's `min_reader_version` (`store_min`). A store calls this for every record
/// before it is chained, so no store holds a record that a build it lets open cannot read.
///
/// # Errors
///
/// [`AuditError::FormatGate`], naming both versions. Nothing is written.
pub fn check_format_gate(record: &DecisionRecord, store_min: u32) -> Result<(), AuditError> {
    check_format(record.format_version(), store_min)
}

/// [`check_format_gate`] for a record that needs readers of the format `needed`.
pub(crate) fn check_format(needed: u32, store_min: u32) -> Result<(), AuditError> {
    if needed > store_min {
        return Err(AuditError::FormatGate {
            needed,
            min_reader_version: store_min,
        });
    }
    Ok(())
}

/// Refuse a store whose `min_reader_version` (`found`, `None` when it has none) is above
/// `reader`, the record format the opening build reads, or missing. Every open of a store
/// calls this with [`READER_VERSION`].
///
/// # Errors
///
/// [`AuditError::Storage`] saying what was found and that a newer attenuo is needed.
pub(crate) fn check_reader_version(found: Option<&str>, reader: u32) -> Result<(), AuditError> {
    let min = found.and_then(parse_reader_version);
    match min {
        Some(v) if v <= reader => Ok(()),
        Some(v) => Err(AuditError::Storage(format!(
            "audit_meta min_reader_version is {v}, this build reads records of version \
             {reader}: the store holds records only a newer attenuo reads; upgrade attenuo \
             before it runs on this store"
        ))),
        None => Err(AuditError::Storage(format!(
            "audit_meta min_reader_version is {:?}, not a version: the store was changed \
             outside attenuo",
            found.map(|v| v.chars().take(32).collect::<String>())
        ))),
    }
}

/// A `min_reader_version` value: a decimal integer from 1, with no sign and no leading zero.
pub(crate) fn parse_reader_version(value: &str) -> Option<u32> {
    let plain = !value.is_empty()
        && value.len() <= 9
        && value.bytes().all(|b| b.is_ascii_digit())
        && !value.starts_with('0');
    plain.then(|| value.parse().ok()).flatten()
}

/// One link in the audit chain. Sequence numbers start at 1 and are contiguous.
///
/// It is written as a JSON object of `seq`, `prev_hash`, `record` and `entry_hash`, where
/// `record` is what the chain hashes: the record, or for a sealed entry its envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    /// Position in the log, from 1.
    pub seq: u64,
    /// `entry_hash` of the entry before, or [`GENESIS_HASH`] for the first.
    pub prev_hash: String,
    /// The decision the entry records. Of a sealed entry ([`AuditEntry::is_sealed`]) only what
    /// its clear header says ([`header_record`]): the subject, the agents, the server and the
    /// tool are keyed tags, and the members the header does not have are empty.
    pub record: DecisionRecord,
    /// [`compute_entry_hash`] of the three fields above; of a sealed entry,
    /// [`entry_hash_sealed`] of its seq, `prev_hash` and envelope.
    pub entry_hash: String,
    form: Form,
}

/// How an entry's record is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Form {
    /// In the clear: `record` is what the chain hashes.
    Clear,
    /// Read from JSON that is not the canonical JSON of `record` (a time in another spelling, a
    /// member written out that is left out): no store writes it, so its hash never matches.
    NotAsWritten,
    /// Read from JSON that is the canonical JSON of `record` but for members this version does
    /// not know. [`AuditEntry::hash_matches`] is false for it, so that nothing is built on
    /// it; the signed verify asks [`AuditEntry::newer_members`] too.
    Newer(Box<NewerRecord>),
    /// Sealed: the envelope is what the chain hashes.
    Sealed(Box<RecordEnvelope>),
}

/// The JSON of an [`AuditEntry`].
#[derive(Serialize, Deserialize)]
struct EntryJson<R> {
    seq: u64,
    prev_hash: String,
    record: R,
    entry_hash: String,
}

impl Serialize for AuditEntry {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        #[serde(untagged)]
        enum Stored<'a> {
            Clear(&'a DecisionRecord),
            Newer(serde_json::Value),
            Sealed(&'a RecordEnvelope),
        }
        EntryJson {
            seq: self.seq,
            prev_hash: self.prev_hash.clone(),
            record: match &self.form {
                Form::Sealed(e) => Stored::Sealed(e),
                Form::Newer(n) => {
                    Stored::Newer(serde_json::from_str(&n.text).map_err(serde::ser::Error::custom)?)
                }
                Form::Clear | Form::NotAsWritten => Stored::Clear(&self.record),
            },
            entry_hash: self.entry_hash.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for AuditEntry {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let e = EntryJson::<serde_json::Value>::deserialize(deserializer)?;
        let text = jcs::to_string(&e.record).map_err(D::Error::custom)?;
        let (record, form) = if e.record.get("sealed").is_some() {
            let envelope = RecordEnvelope::parse(&text).map_err(D::Error::custom)?;
            let record = header_record(envelope.header()).map_err(D::Error::custom)?;
            (record, Form::Sealed(Box::new(envelope)))
        } else {
            let record: DecisionRecord =
                serde_json::from_value(e.record).map_err(D::Error::custom)?;
            let form = if canonical_record_json(&record) == text {
                Form::Clear
            } else {
                NewerRecord::read(&text, &record)
                    .map_or(Form::NotAsWritten, |n| Form::Newer(Box::new(n)))
            };
            (record, form)
        };
        Ok(Self {
            seq: e.seq,
            prev_hash: e.prev_hash,
            record,
            entry_hash: e.entry_hash,
            form,
        })
    }
}

impl AuditEntry {
    /// Build the entry that follows `prev` (or the genesis entry when `prev` is `None`) in the
    /// default chain.
    pub fn next(prev: Option<&AuditEntry>, record: DecisionRecord) -> Self {
        Self::next_in(&ChainRef::default_chain(), prev, record)
    }

    /// Build the entry that follows `prev` in `chain`, or the chain's first entry, linked to
    /// its genesis hash, when `prev` is `None`. The record is taken as it is: a record of a
    /// tenant's chain must name the tenant already ([`ChainRef::stamp`]).
    pub fn next_in(chain: &ChainRef, prev: Option<&AuditEntry>, record: DecisionRecord) -> Self {
        let (seq, prev_hash) = match prev {
            Some(p) => (p.seq + 1, p.entry_hash.clone()),
            None => (1, chain.genesis_hash()),
        };
        let entry_hash = compute_entry_hash(seq, &prev_hash, &record);
        Self::clear(seq, prev_hash, record, entry_hash)
    }

    /// [`next_in`](Self::next_in) for a sealed record.
    ///
    /// # Errors
    ///
    /// As [`header_record`].
    pub fn next_sealed_in(
        chain: &ChainRef,
        prev: Option<&AuditEntry>,
        envelope: RecordEnvelope,
    ) -> Result<Self, SealError> {
        let (seq, prev_hash) = match prev {
            Some(p) => (p.seq + 1, p.entry_hash.clone()),
            None => (1, chain.genesis_hash()),
        };
        let entry_hash = entry_hash_sealed(seq, &prev_hash, &envelope);
        Self::sealed(seq, prev_hash, envelope, entry_hash)
    }

    /// An entry whose record is stored in the clear, with the hash as given.
    pub(crate) fn clear(
        seq: u64,
        prev_hash: String,
        record: DecisionRecord,
        entry_hash: String,
    ) -> Self {
        Self {
            seq,
            prev_hash,
            record,
            entry_hash,
            form: Form::Clear,
        }
    }

    /// An entry whose record is stored sealed, with the hash as given.
    fn sealed(
        seq: u64,
        prev_hash: String,
        envelope: RecordEnvelope,
        entry_hash: String,
    ) -> Result<Self, SealError> {
        Ok(Self {
            seq,
            prev_hash,
            record: header_record(envelope.header())?,
            entry_hash,
            form: Form::Sealed(Box::new(envelope)),
        })
    }

    /// An entry whose record is stored sealed, with the hash as given; `header` is what
    /// [`header_record`] makes of the envelope.
    pub(crate) fn sealed_with(
        seq: u64,
        prev_hash: String,
        header: DecisionRecord,
        envelope: Box<RecordEnvelope>,
        entry_hash: String,
    ) -> Self {
        Self {
            seq,
            prev_hash,
            record: header,
            entry_hash,
            form: Form::Sealed(envelope),
        }
    }

    /// The entry's record, and its envelope when it is sealed.
    pub(crate) fn into_parts(self) -> (DecisionRecord, Option<Box<RecordEnvelope>>) {
        match self.form {
            Form::Sealed(e) => (self.record, Some(e)),
            Form::Clear | Form::NotAsWritten | Form::Newer(_) => (self.record, None),
        }
    }

    /// The envelope of a sealed entry, `None` for one in the clear.
    pub fn envelope(&self) -> Option<&RecordEnvelope> {
        match &self.form {
            Form::Sealed(e) => Some(e),
            Form::Clear | Form::NotAsWritten | Form::Newer(_) => None,
        }
    }

    /// The format of the entry's record: [`RECORD_FORMAT_SEALED`](attenuo_core::RECORD_FORMAT_SEALED)
    /// of a sealed one, or what its members need ([`DecisionRecord::format_version`]).
    pub fn format_version(&self) -> u32 {
        if self.is_sealed() {
            attenuo_core::RECORD_FORMAT_SEALED
        } else {
            self.record.format_version()
        }
    }

    /// The text of the entry's `policy_ids` column: empty for a sealed entry, whose header
    /// does not name them.
    pub(crate) fn policy_ids_column(&self) -> serde_json::Result<String> {
        if self.is_sealed() {
            Ok(String::new())
        } else {
            serde_json::to_string(&self.record.policy_ids)
        }
    }

    /// Whether the entry's record is sealed.
    pub fn is_sealed(&self) -> bool {
        self.envelope().is_some()
    }

    /// Whether the entry's record holds its header only: a denial or an operator's lease
    /// revocation written while the keys of its tenant could not be used
    /// ([`crate::record_seal`]). It is not what the caller of the append gave.
    pub fn is_header_only(&self) -> bool {
        self.record.encryption.is_none() && !self.is_sealed() && clear_after_sealed(&self.record)
    }

    /// The canonical JSON the store keeps for the record: what the chain hashes.
    pub fn stored_json(&self) -> String {
        match &self.form {
            Form::Sealed(e) => e.to_json(),
            Form::Newer(n) => n.text.clone(),
            Form::Clear | Form::NotAsWritten => canonical_record_json(&self.record),
        }
    }

    /// Recompute the hash from the stored fields and compare. For a sealed entry `record` must
    /// also be what the envelope's header says. False for a record with a member this version
    /// does not know, whatever its hash.
    pub fn hash_matches(&self) -> bool {
        match &self.form {
            Form::Clear => {
                compute_entry_hash(self.seq, &self.prev_hash, &self.record) == self.entry_hash
            }
            Form::NotAsWritten | Form::Newer(_) => false,
            Form::Sealed(e) => {
                header_record(e.header()).is_ok_and(|r| r == self.record)
                    && entry_hash_sealed(self.seq, &self.prev_hash, e) == self.entry_hash
            }
        }
    }

    /// Whether the record has members this version does not know.
    pub(crate) fn has_unknown_members(&self) -> bool {
        matches!(self.form, Form::Newer(_))
    }

    /// The members this version does not know, for a record that has some, is as this version
    /// writes it in everything else, and whose text as read hashes to `entry_hash`. `None` for
    /// any other entry.
    pub(crate) fn newer_members(&self) -> Option<&[String]> {
        match &self.form {
            Form::Newer(n)
                if entry_hash_from_json(self.seq, &self.prev_hash, &n.text) == self.entry_hash =>
            {
                Some(&n.members)
            }
            _ => None,
        }
    }
}

/// The entry hash (construction [`ENTRY_HASH_VERSION`]): SHA-256, hex, over the RFC 8785
/// canonical JSON ([`attenuo_core::jcs`]) of the array
/// `["attenuo-audit-entry-v2", seq, prev_hash, record]`.
///
/// The bytes depend only on the values, not on field order, map types or `serde_json`'s
/// `preserve_order` feature, so any RFC 8785 implementation can recompute the hash. The leading
/// tag keeps a hash of another construction from ever matching.
pub fn compute_entry_hash(seq: u64, prev_hash: &str, record: &DecisionRecord) -> String {
    entry_hash_from_json(seq, prev_hash, &canonical_record_json(record))
}

/// The canonical (RFC 8785) JSON text of a record: what [`compute_entry_hash`] hashes for it,
/// and what the SQLite sink stores as `record_json`.
pub fn canonical_record_json(record: &DecisionRecord) -> String {
    jcs::to_string(record).expect("a decision record has a canonical JSON form")
}

/// [`compute_entry_hash`] for a record that is already serialized (`record_json` must be
/// [`canonical_record_json`] of it). It hashes the same bytes,
/// `["attenuo-audit-entry-v2",seq,"prev_hash",record_json]` (canonical JSON of an array is
/// its canonical elements joined by commas), without serializing the record a second time.
pub fn entry_hash_from_json(seq: u64, prev_hash: &str, record_json: &str) -> String {
    let mut buf = Vec::with_capacity(record_json.len() + prev_hash.len() + 56);
    buf.push(b'[');
    jcs::write_str(&mut buf, ENTRY_HASH_VERSION);
    buf.push(b',');
    buf.extend_from_slice(seq.to_string().as_bytes());
    buf.push(b',');
    jcs::write_str(&mut buf, prev_hash);
    buf.push(b',');
    buf.extend_from_slice(record_json.as_bytes());
    buf.push(b']');
    sha256_bytes(&buf)
}

/// What the text of a stored row holds when it is read as a sealed one. A record in the clear has
/// no member `sealed` at any depth (`no_record_has_a_member_named_sealed`), and inside a string
/// the quotes would be escaped, so only an envelope has it, or text that no store writes.
pub(crate) const SEALED_MEMBER: &str = "\"sealed\":";

/// The columns of one stored audit row, as a database store reads them (SQLite and
/// Postgres keep the same columns), for [`entry_from_columns`].
pub(crate) struct EntryColumns {
    pub(crate) seq: i64,
    pub(crate) prev_hash: String,
    pub(crate) entry_hash: String,
    pub(crate) decision: String,
    pub(crate) reason: String,
    pub(crate) originating_subject: String,
    pub(crate) agents: String,
    pub(crate) chain_depth: i64,
    pub(crate) chain_digest: String,
    pub(crate) leases: String,
    pub(crate) server: String,
    pub(crate) tool: String,
    pub(crate) arguments_digest: String,
    pub(crate) session_id: Option<String>,
    pub(crate) policy_ids: String,
    pub(crate) record_json: String,
    pub(crate) kind: String,
    pub(crate) chain_id: Option<String>,
}

/// Rebuild an entry from its stored columns and cross-check the indexed columns against
/// `record_json`.
///
/// The hash covers `record_json`; the denormalized columns exist for queries. If someone edits a
/// column (say, flips `decision` from `deny` to `allow`) without touching the JSON, the hash would
/// still verify, so the mismatch is surfaced as a corrupt entry instead.
///
/// The columns of a sealed row are copies of its envelope's clear header, tags included. What
/// the header does not have is `''` there, NULL for `session_id` and 0 for `chain_depth`.
///
/// # Errors
///
/// [`AuditError::Corrupt`] for a negative seq, a `record_json` that does not decode or is not
/// the canonical encoding of its record or envelope, or a column that disagrees with it;
/// [`AuditError::Serde`] when a list cannot be encoded for the comparison.
pub(crate) fn entry_from_columns(c: EntryColumns) -> Result<AuditEntry, AuditError> {
    read_columns(c, false)
}

/// [`entry_from_columns`] for the walks of a verify only: a record with members this version
/// does not know comes back as an entry that says so ([`AuditEntry::newer_members`]), not as
/// [`AuditError::Corrupt`]. Its columns are checked as any other's.
///
/// # Errors
///
/// As [`entry_from_columns`].
pub(crate) fn entry_to_verify(c: EntryColumns) -> Result<AuditEntry, AuditError> {
    read_columns(c, true)
}

fn read_columns(c: EntryColumns, to_verify: bool) -> Result<AuditEntry, AuditError> {
    let seq = u64::try_from(c.seq).map_err(|_| AuditError::Corrupt {
        seq: 0,
        detail: format!("negative seq {}", c.seq),
    })?;
    let corrupt = |detail: String| AuditError::Corrupt { seq, detail };
    if c.record_json.contains(SEALED_MEMBER) {
        return sealed_from_columns(seq, c);
    }
    let record: DecisionRecord =
        serde_json::from_str(&c.record_json).map_err(|e| corrupt(format!("record_json: {e}")))?;
    // The hash covers the *decoded* record, and some decoders are lenient (RFC 3339 accepts any
    // date/time separator, for instance), so a byte-level edit could decode to the same value.
    // Rows are written in canonical (RFC 8785) form; anything that no longer round-trips was
    // edited.
    let newer = if canonical_record_json(&record) == c.record_json {
        None
    } else {
        let newer = to_verify
            .then(|| NewerRecord::read(&c.record_json, &record))
            .flatten();
        if newer.is_none() {
            return Err(corrupt(
                "record_json is not the canonical encoding of its record".into(),
            ));
        }
        newer
    };

    let policy_ids = serde_json::to_string(&record.policy_ids)?;
    check_columns(seq, &c, &record, &policy_ids)?;
    let mut entry = AuditEntry::clear(seq, c.prev_hash, record, c.entry_hash);
    if let Some(n) = newer {
        entry.form = Form::Newer(Box::new(n));
    }
    Ok(entry)
}

/// [`entry_from_columns`] for a row whose record is sealed: the envelope is parsed strictly
/// ([`RecordEnvelope::parse`]) and its header checked against the columns. No key is needed,
/// and nothing is said of what is sealed.
fn sealed_from_columns(seq: u64, c: EntryColumns) -> Result<AuditEntry, AuditError> {
    let corrupt = |e: SealError| AuditError::Corrupt {
        seq,
        detail: format!("record_json: {e}"),
    };
    let envelope = RecordEnvelope::parse(&c.record_json).map_err(corrupt)?;
    let record = header_record(envelope.header()).map_err(corrupt)?;
    check_columns(seq, &c, &record, "")?;
    AuditEntry::sealed(seq, c.prev_hash, envelope, c.entry_hash).map_err(corrupt)
}

/// Each indexed column of `c` against `record` (of a sealed row: what its header says), with
/// `policy_ids` as that column holds them.
fn check_columns(
    seq: u64,
    c: &EntryColumns,
    record: &DecisionRecord,
    policy_ids: &str,
) -> Result<(), AuditError> {
    let corrupt = |detail: String| AuditError::Corrupt { seq, detail };
    let expect = |name: &str, stored: &str, actual: &str| -> Result<(), AuditError> {
        if stored == actual {
            Ok(())
        } else {
            Err(corrupt(format!(
                "column `{name}` ({stored}) disagrees with record_json ({actual})"
            )))
        }
    };
    expect("decision", &c.decision, record.decision.as_str())?;
    expect("kind", &c.kind, record.kind.as_str())?;
    if c.chain_id != record.chain_id {
        return Err(corrupt(format!(
            "column `chain_id` ({:?}) disagrees with record_json ({:?})",
            c.chain_id, record.chain_id
        )));
    }
    expect("reason", &c.reason, &record.reason)?;
    expect(
        "originating_subject",
        &c.originating_subject,
        &record.originating_subject,
    )?;
    expect("agents", &c.agents, &serde_json::to_string(&record.agents)?)?;
    expect("chain_digest", &c.chain_digest, &record.chain_digest)?;
    expect("leases", &c.leases, &serde_json::to_string(&record.leases)?)?;
    expect("server", &c.server, &record.server)?;
    expect("tool", &c.tool, &record.tool)?;
    expect(
        "arguments_digest",
        &c.arguments_digest,
        &record.arguments_digest,
    )?;
    expect("policy_ids", &c.policy_ids, policy_ids)?;
    if c.session_id != record.session_id {
        return Err(corrupt(format!(
            "column `session_id` ({:?}) disagrees with record_json ({:?})",
            c.session_id, record.session_id
        )));
    }
    if u64::try_from(c.chain_depth).ok() != Some(record.chain_depth as u64) {
        return Err(corrupt(format!(
            "column `chain_depth` ({}) disagrees with record_json ({})",
            c.chain_depth, record.chain_depth
        )));
    }
    Ok(())
}

/// Result of walking the chain from the first entry to the head.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyReport {
    /// Entries examined (including the first bad one, if any).
    pub entries: u64,
    /// Every entry examined links to the one before and re-hashes to its `entry_hash`.
    pub ok: bool,
    /// Sequence number of the first entry that fails verification. For a deleted entry this is
    /// the seq of the entry that follows the gap, since the deleted one is no longer present.
    pub first_bad_seq: Option<u64>,
    /// Set for a pruned log: the walk started right after this seq, where the newest anchor
    /// row says the log starts, and that row's signature was **not** checked (this walk has no
    /// keys). `entries` counts from there. Only a signed verify authenticates the start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unauthenticated_start: Option<u64>,
}

/// Verify an ordered stream of entries. An entry is bad when its seq is not the previous seq + 1
/// (starting at 1), its `prev_hash` does not equal the previous `entry_hash`, its own hash
/// does not recompute, its seq is `u64::MAX` (no entry could follow it), or it is in the clear
/// where the chain is sealed and not one of the records that may be ([`clear_after_sealed`]): after
/// a sealed entry, the record that encryption was turned on or that of a key taken into use. A
/// sealed entry is checked without its key: its hash covers the envelope. An item carrying
/// [`AuditError::Corrupt`] (a row that could not be decoded) is reported as a break at that seq.
///
/// # Errors
///
/// The first error an item of `entries` carries other than [`AuditError::Corrupt`] (a store
/// fault while reading the log), propagated as it is. A broken chain is not an error but a
/// report with `ok: false`.
pub fn verify_entries<I>(entries: I) -> Result<VerifyReport, AuditError>
where
    I: IntoIterator<Item = Result<AuditEntry, AuditError>>,
{
    verify_entries_in(&ChainRef::default_chain(), entries)
}

/// [`verify_entries`] for the entries of `chain`: the first must link to the chain's genesis
/// hash, and every record must name the tenant the chain has at its seq
/// ([`ChainRef::check_record_at`]); a record that does not is a break at its seq. In a chain of
/// the imported form the rule on clear entries starts again at its `v2_from_seq`, when the entry
/// there is the tenant's `tenant.import` record: the entries before it are the source's.
///
/// # Errors
///
/// As [`verify_entries`].
pub fn verify_entries_in<I>(chain: &ChainRef, entries: I) -> Result<VerifyReport, AuditError>
where
    I: IntoIterator<Item = Result<AuditEntry, AuditError>>,
{
    walk_entries(chain, entries, Some((1, chain.genesis_hash())), |_| {})
}

/// The chain walk behind [`verify_entries`]. With `first` the run must start at that seq with
/// that `prev_hash` (seq 1 and the genesis hash for a whole log, `B + 1` and the hash at `B`
/// for a log pruned through `B`); without it (an export of a window of the log) the first
/// entry sets the expected seq and `prev_hash`, and only its own hash and everything after it
/// is checked. Every record must name the tenant `chain` has at its seq
/// ([`ChainRef::check_record_at`]). `on_ok`
/// sees each entry that passes, in order.
pub(crate) fn walk_entries<I>(
    chain: &ChainRef,
    entries: I,
    first: Option<(u64, String)>,
    on_ok: impl FnMut(&AuditEntry),
) -> Result<VerifyReport, AuditError>
where
    I: IntoIterator<Item = Result<AuditEntry, AuditError>>,
{
    walk_page(chain, entries, first, &mut AfterSealed::default(), on_ok)
}

/// [`walk_entries`] for a walk that holds the entries to signed checkpoints: it goes on past a
/// record with members this version does not know whose text hashes to its `entry_hash`
/// ([`AuditEntry::newer_members`]). `on_ok` sees it too, and the caller must not let it pass.
pub(crate) fn walk_signed<I>(
    chain: &ChainRef,
    entries: I,
    first: Option<(u64, String)>,
    on_ok: impl FnMut(&AuditEntry),
) -> Result<VerifyReport, AuditError>
where
    I: IntoIterator<Item = Result<AuditEntry, AuditError>>,
{
    let whole = |e: &AuditEntry| e.hash_matches() || e.newer_members().is_some();
    walk(
        chain,
        entries,
        first,
        &mut AfterSealed::default(),
        whole,
        on_ok,
    )
}

/// [`walk_entries`] for one page of a longer walk. `after_sealed` says whether the chain
/// is sealed before the page, and is moved on for the next page.
pub(crate) fn walk_page<I>(
    chain: &ChainRef,
    entries: I,
    first: Option<(u64, String)>,
    after_sealed: &mut AfterSealed,
    on_ok: impl FnMut(&AuditEntry),
) -> Result<VerifyReport, AuditError>
where
    I: IntoIterator<Item = Result<AuditEntry, AuditError>>,
{
    walk(
        chain,
        entries,
        first,
        after_sealed,
        AuditEntry::hash_matches,
        on_ok,
    )
}

/// The walk of [`walk_page`] and [`walk_signed`]. `whole` says whether an entry's own hash is
/// right.
fn walk<I>(
    chain: &ChainRef,
    entries: I,
    first: Option<(u64, String)>,
    after_sealed: &mut AfterSealed,
    whole: impl Fn(&AuditEntry) -> bool,
    mut on_ok: impl FnMut(&AuditEntry),
) -> Result<VerifyReport, AuditError>
where
    I: IntoIterator<Item = Result<AuditEntry, AuditError>>,
{
    let mut count = 0u64;
    let anchored = first.is_some();
    let (mut expected_seq, mut expected_prev) = first.unwrap_or((1, GENESIS_HASH.to_string()));
    let mut first = true;
    for item in entries {
        count += 1;
        let entry = match item {
            Ok(e) => e,
            Err(AuditError::Corrupt { seq, .. }) => {
                return Ok(VerifyReport {
                    entries: count,
                    ok: false,
                    first_bad_seq: Some(seq),
                    unauthenticated_start: None,
                })
            }
            Err(e) => return Err(e),
        };
        if first && !anchored {
            expected_seq = entry.seq;
            expected_prev = entry.prev_hash.clone();
        }
        first = false;
        // `u64::MAX` has no successor: an entry claiming it is bad (fuzzing F4), rather than
        // an overflow (a panic with overflow checks on, a wrap to 0 without).
        let next_seq = entry.seq.checked_add(1);
        let good = next_seq.is_some()
            && entry.seq == expected_seq
            && entry.prev_hash == expected_prev
            && chain.check_record_at(entry.seq, &entry.record).is_ok()
            && after_sealed.allows(chain, &entry)
            && whole(&entry);
        let Some(next_seq) = next_seq.filter(|_| good) else {
            return Ok(VerifyReport {
                entries: count,
                ok: false,
                first_bad_seq: Some(entry.seq),
                unauthenticated_start: None,
            });
        };
        after_sealed.passed(chain, &entry);
        on_ok(&entry);
        expected_seq = next_seq;
        expected_prev = entry.entry_hash;
    }
    Ok(VerifyReport {
        entries: count,
        ok: true,
        first_bad_seq: None,
        unauthenticated_start: None,
    })
}

/// An append-only, hash-chained decision log.
///
/// # Errors
///
/// Every method can fail on a sink fault, which each method's own `# Errors` section calls
/// that: [`AuditError::Poisoned`] when a writer panicked holding the sink's lock, and, for a
/// sink on a database, [`AuditError::Database`] when a query, commit or sync fails, [`AuditError::Serde`],
/// [`AuditError::TimeFormat`] or [`AuditError::TimeParse`] when a record cannot be encoded or
/// read back, [`AuditError::Corrupt`] when a stored row cannot be decoded, and
/// [`AuditError::Storage`] when the background writer has stopped or a figure is out of range.
pub trait AuditSink: Send + Sync {
    /// Append `record` as the next entry and return it.
    ///
    /// # Errors
    ///
    /// A sink fault (see [`AuditSink`]); nothing is appended then, with one exception:
    /// [`AuditError::OutcomeUnknown`], whose record may be in the log
    /// ([`AuditError::may_be_in_log`]). Only a sink whose commit can fail with its outcome
    /// open (the SQLite and Postgres stores; on Postgres also a commit that came back with
    /// the warning that it may not be replicated) gives it; the caller then keeps what it
    /// charged for the record (ADR-0037 section 10).
    fn append(&self, record: DecisionRecord) -> Result<AuditEntry, AuditError>;

    /// The most recent entry, or `None` for an empty log.
    ///
    /// # Errors
    ///
    /// A sink fault (see [`AuditSink`]); an empty log is `Ok(None)`.
    fn head(&self) -> Result<Option<AuditEntry>, AuditError>;

    /// Up to `limit` entries with `seq >= from_seq`, in ascending order.
    ///
    /// # Errors
    ///
    /// A sink fault (see [`AuditSink`]), including [`AuditError::Corrupt`] for a row in the range
    /// that cannot be read back.
    fn range(&self, from_seq: u64, limit: usize) -> Result<Vec<AuditEntry>, AuditError>;

    /// Walk the whole chain and report the first break, if any.
    ///
    /// For a pruned log (ADR-0015) the walk starts where the newest anchor row says the log
    /// starts, and that row is not authenticated here: there are no keys to check its
    /// signature, so a forged row is taken at its word. The report says so in
    /// [`VerifyReport::unauthenticated_start`]. The signed verify
    /// (`SqliteAudit::verify_chain_signed`) checks the anchor; no user-facing path calls this
    /// one.
    ///
    /// # Errors
    ///
    /// A sink fault (see [`AuditSink`]) other than a corrupt row: a row that cannot be read back is
    /// reported as the break, not as an error.
    fn verify_chain(&self) -> Result<VerifyReport, AuditError>;

    /// `(head_seq, head_hash)` for an external signer to countersign. An empty log checkpoints
    /// as `(0, GENESIS_HASH)`.
    ///
    /// # Errors
    ///
    /// As [`head`](Self::head).
    fn checkpoint(&self) -> Result<(u64, String), AuditError> {
        Ok(match self.head()? {
            Some(h) => (h.seq, h.entry_hash),
            None => (0, GENESIS_HASH.to_string()),
        })
    }

    /// [`append`](Self::append), and make the whole of [`sync_file`](Self::sync_file) durable
    /// before returning, whatever durability the sink runs at: the commit is synced, and with
    /// it every earlier commit to that file, from any connection. The pipeline uses it for a
    /// decision whose `sum` charge left its sync to the append (see
    /// [`RunLimits::charge_sync_deferred`](crate::RunLimits::charge_sync_deferred)). The
    /// default is a plain `append`, right for a sink with nothing to sync.
    ///
    /// # Errors
    ///
    /// As [`append`](Self::append), and a failed sync of the file is a sink fault too.
    fn append_synced(&self, record: DecisionRecord) -> Result<AuditEntry, AuditError> {
        self.append(record)
    }

    /// The database file that [`append_synced`](Self::append_synced) makes durable, if the
    /// sink is a file (canonical path). `None` (the default) for a sink without one.
    fn sync_file(&self) -> Option<&std::path::Path> {
        None
    }
}

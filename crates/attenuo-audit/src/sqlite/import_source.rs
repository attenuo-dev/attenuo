//! The SQLite side of `attenuo store import` (plan PR 9, ADR-0037 section 12): a stopped
//! server's file, opened read-only, checked, verified and read in one snapshot. The Postgres
//! side is `postgres/import.rs`.
//!
//! What [`Source::open`] makes sure of before anything is read for the copy:
//!
//! 1. The path is a regular file on a local filesystem (on a network filesystem the lock below
//!    cannot show that no other process has the file open).
//! 2. No attenuo server has it: the single-writer fence (`<database>.lock`), which a running
//!    server holds for as long as it runs, is taken and held until the import ends, so no
//!    server can start on the file meanwhile either.
//! 3. The file is opened read-only (`SQLITE_OPEN_READ_ONLY`, `query_only`, no checkpoint of the
//!    WAL when it closes): nothing here writes to it. Every read is in one read transaction,
//!    so the copy is of one snapshot, and [`Source::finish`] refuses when another connection
//!    committed to the file while the import ran (`PRAGMA data_version`).
//! 4. Everything in the file is understood, or the import is refused: the schema version is
//!    this build's, `PRAGMA integrity_check` answers `ok`, the tables are exactly the ones this
//!    build writes, each with exactly its columns, `audit_meta` holds only keys this build
//!    knows (a single-writer latch marker or an acknowledgement not yet in the log is refused:
//!    ADR-0038), `budget_meta` holds exactly the three keys, and every value has the type its
//!    column must have (see [`Source::rows`]).
//! 5. The `tenant` column of each lease-store table (schema 11, ADR-0039) is copied as any
//!    other column: the Postgres tables have it too (its schema 11), with the same keys, so
//!    every tenant's rows land as they were.
//!
//! No size or count is taken from the file: rows are streamed and counted as they are read,
//! and one value larger than [`MAX_VALUE_BYTES`] is refused.

use std::path::{Path, PathBuf};

use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};

use super::filesystem::{self, Filesystem};
use super::migrations::SCHEMA_VERSION;
use super::WriterFence;
use crate::checkpoint::Anchor;
use crate::checkpoint::{verify_with_checkpoints, Checkpoint, CheckpointKeys, SignedVerifyReport};
use crate::error::AuditError;
use crate::log::{entry_from_columns, AuditEntry, EntryColumns, ENTRY_HASH_VERSION};
use crate::postgres::digest::Value;
use crate::postgres::import::{ImportError, TableSpec, Ty, ANCHORS, AUDIT, CHECKPOINTS, TABLES};
use crate::prune::{AnchorState, StoredAnchor};

/// The largest single value the import reads: a value past it is refused, so a file cannot
/// make the import hold more than this per value in memory.
pub(crate) const MAX_VALUE_BYTES: usize = 16 * 1024 * 1024;

/// The `audit_meta` keys the import understands; any other is refused. The tenancy markers
/// (`tenancy`, `tenant_import:<tenant>`) are known and refused: this version does not import a
/// store tenancy was turned on for, or a tenant's import.
const META_KEYS: &[&str] = &[
    "entry_hash",
    "entry_hash_sealed",
    "dpop_max_iat",
    "min_reader_version",
];

/// The rows of the audit log read per page by the verify.
const VERIFY_PAGE: i64 = 1000;

fn refuse(code: &'static str, detail: impl Into<String>) -> ImportError {
    ImportError::Refused {
        code,
        detail: detail.into(),
    }
}

/// A stopped server's SQLite file, open read-only in one read transaction.
pub(crate) struct Source {
    conn: Connection,
    /// Held until the import ends: no server starts on the file meanwhile.
    _fence: WriterFence,
    data_version: i64,
    path: PathBuf,
    /// The newest anchor's `through_seq` (0 for a log never pruned): the rows and checkpoints
    /// below it are not in the retained log, and are not copied.
    pub(crate) floor: u64,
    /// The newest anchor's `through_hash` (the `prev_hash` of the first retained row).
    pub(crate) floor_hash: Option<String>,
    /// Every anchor, oldest first, as stored.
    pub(crate) anchors: Vec<StoredAnchor>,
    /// Every retained checkpoint (`seq >= floor`), oldest first, as stored.
    pub(crate) checkpoints: Vec<Checkpoint>,
    /// The `audit_meta` value `dpop_max_iat`, when the file has one.
    pub(crate) dpop_max_iat: Option<String>,
    /// The `audit_meta` value `min_reader_version` (schema 18): at most this build's
    /// [`READER_VERSION`](crate::READER_VERSION). The target gets the same.
    pub(crate) min_reader_version: u32,
    /// The record format this build reads: a file whose `min_reader_version` is higher is
    /// refused.
    reader: u32,
    /// The highest `approvals.position` SQLite ever gave (`sqlite_sequence`), when it has one.
    pub(crate) approvals_sequence: Option<i64>,
    /// The file's size and its `-wal`'s, in bytes, for the report.
    pub(crate) file_bytes: u64,
}

impl std::fmt::Debug for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Source")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

/// A SQLite error as the import reports it: a file that is not a SQLite database is a
/// refusal, anything else a failure.
fn sql(e: rusqlite::Error) -> ImportError {
    match e {
        rusqlite::Error::SqliteFailure(f, msg) if f.code == rusqlite::ErrorCode::NotADatabase => {
            refuse(
                "not_attenuo",
                format!(
                    "not a SQLite database: {}",
                    msg.unwrap_or_else(|| f.to_string())
                ),
            )
        }
        other => ImportError::from(AuditError::from(other)),
    }
}

fn quoted(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// The value at `i` of `row`, of type `ty`, or a refusal naming `table` and `key`.
fn value_of(
    row: &rusqlite::Row<'_>,
    i: usize,
    ty: Ty,
    table: &str,
    column: &str,
    key: &dyn Fn() -> String,
) -> Result<Value, ImportError> {
    let bad = |what: &str| {
        refuse(
            "bad_value",
            format!(
                "{table} row {}: column {column} {what}; this build does not copy it",
                key()
            ),
        )
    };
    let v = row.get_ref(i).map_err(sql)?;
    let nullable = matches!(ty, Ty::OptText | Ty::OptInt | Ty::OptBlob);
    match (v, ty) {
        (ValueRef::Null, _) if nullable => Ok(Value::Null),
        (ValueRef::Null, _) => Err(bad("is NULL")),
        (ValueRef::Integer(n), Ty::Int | Ty::OptInt) => Ok(Value::Int(n)),
        (ValueRef::Integer(n), Ty::Bool) if n == 0 || n == 1 => Ok(Value::Int(n)),
        (ValueRef::Integer(_), Ty::Bool) => Err(bad("is not 0 or 1")),
        (ValueRef::Text(t), Ty::Text | Ty::OptText) => {
            if t.len() > MAX_VALUE_BYTES {
                return Err(bad(&format!("is larger than {MAX_VALUE_BYTES} bytes")));
            }
            let s = std::str::from_utf8(t).map_err(|_| bad("is not UTF-8"))?;
            if s.contains('\0') {
                return Err(bad(
                    "holds a NUL character, which Postgres cannot store in text",
                ));
            }
            Ok(Value::Text(s.to_owned()))
        }
        (ValueRef::Blob(b), Ty::Blob | Ty::OptBlob) => {
            if b.len() > MAX_VALUE_BYTES {
                return Err(bad(&format!("is larger than {MAX_VALUE_BYTES} bytes")));
            }
            Ok(Value::Blob(b.to_vec()))
        }
        (other, _) => Err(bad(&format!(
            "holds {} where {} is expected",
            match other {
                ValueRef::Null => "NULL",
                ValueRef::Integer(_) => "an integer",
                ValueRef::Real(_) => "a real number",
                ValueRef::Text(_) => "text",
                ValueRef::Blob(_) => "bytes",
            },
            ty.name()
        ))),
    }
}

/// A short text of the first values of a row, as its key in a message: never a whole value
/// (a value may be a digest key or an argument).
fn key_text(values: &[Value]) -> String {
    match values.first() {
        Some(Value::Int(n)) => n.to_string(),
        Some(Value::Text(t)) => {
            let short: String = t.chars().take(64).collect();
            format!("{short:?}")
        }
        Some(Value::Blob(b)) => format!("x'{}'", hex::encode(&b[..b.len().min(16)])),
        _ => "?".into(),
    }
}

fn text(v: &Value) -> String {
    match v {
        Value::Text(t) => t.clone(),
        _ => String::new(),
    }
}

fn int(v: &Value) -> i64 {
    match v {
        Value::Int(n) => *n,
        _ => 0,
    }
}

fn u64_of(v: &Value, table: &str, column: &str) -> Result<u64, ImportError> {
    u64::try_from(int(v)).map_err(|_| {
        refuse(
            "bad_value",
            format!("{table}: column {column} is negative ({})", int(v)),
        )
    })
}

impl Source {
    /// Open and check `path` (see the module docs), for a build that reads records up to the
    /// format `reader` ([`READER_VERSION`](crate::READER_VERSION) outside the tests).
    pub(crate) fn open(path: &Path, reader: u32) -> Result<Self, ImportError> {
        let path = super::fence::resolve(path);
        match std::fs::metadata(&path) {
            Ok(m) if m.is_file() => {}
            Ok(_) => {
                return Err(refuse(
                    "not_a_file",
                    format!("{} is not a regular file", path.display()),
                ))
            }
            Err(e) => {
                return Err(
                    AuditError::Storage(format!("cannot read {}: {e}", path.display())).into(),
                )
            }
        }
        if let Ok(Filesystem::Network(kind)) = filesystem::probe(&path) {
            return Err(refuse(
                "network_filesystem",
                format!(
                    "{} is on a network filesystem ({kind}), where file locks cannot show that \
                     no server has it open; copy it to a local disk (with the server stopped) \
                     and import the copy",
                    path.display()
                ),
            ));
        }
        let fence = match WriterFence::acquire(&path) {
            Ok(f) => f,
            Err(AuditError::Fenced { lock, .. }) => {
                return Err(refuse(
                    "in_use",
                    format!(
                        "the database is in use; stop the server first ({} is held, by a \
                         running attenuo server or another tool)",
                        lock.display()
                    ),
                ))
            }
            Err(e) => return Err(e.into()),
        };
        let mut wal = path.as_os_str().to_owned();
        wal.push("-wal");
        let file_bytes = std::fs::metadata(&path).map_or(0, |m| m.len())
            + std::fs::metadata(PathBuf::from(wal)).map_or(0, |m| m.len());
        let conn = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(sql)?;
        conn.set_db_config(
            rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
            true,
        )
        .map_err(sql)?;
        conn.pragma_update(None, "query_only", "ON").map_err(sql)?;
        let data_version: i64 = conn
            .query_row("PRAGMA data_version", [], |r| r.get(0))
            .map_err(sql)?;
        conn.execute_batch("BEGIN DEFERRED").map_err(sql)?;
        let mut source = Self {
            conn,
            _fence: fence,
            data_version,
            path,
            floor: 0,
            floor_hash: None,
            anchors: Vec::new(),
            checkpoints: Vec::new(),
            dpop_max_iat: None,
            min_reader_version: 0,
            reader,
            approvals_sequence: None,
            file_bytes,
        };
        source.check()?;
        Ok(source)
    }

    /// The checks of step 4 (module docs), in the read transaction, and the anchors and
    /// checkpoints read.
    fn check(&mut self) -> Result<(), ImportError> {
        let conn = &self.conn;
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(sql)?;
        if version != i64::from(SCHEMA_VERSION) {
            return Err(refuse(
                "schema_version",
                if version > i64::from(SCHEMA_VERSION) {
                    format!(
                        "the file is at schema version {version}, written by a newer attenuo; \
                         this one reads version {SCHEMA_VERSION}. Import it with that newer \
                         version"
                    )
                } else {
                    format!(
                        "the file is at schema version {version}; this attenuo imports version \
                         {SCHEMA_VERSION} only and does not migrate the file. Start this \
                         version's server on it once (which migrates it), stop it, then import"
                    )
                },
            ));
        }
        let problems: Vec<String> = conn
            .prepare("PRAGMA integrity_check(20)")
            .and_then(|mut s| {
                s.query_map([], |r| r.get::<_, String>(0))?
                    .collect::<Result<Vec<_>, _>>()
            })
            .map_err(sql)?;
        if problems != ["ok"] {
            return Err(refuse(
                "integrity",
                format!(
                    "PRAGMA integrity_check found problems: {}",
                    problems.join("; ")
                ),
            ));
        }
        // The tables: exactly the ones this build writes (SQLite's own aside), each with
        // exactly its columns.
        let tables: Vec<String> = conn
            .prepare(
                "SELECT name FROM sqlite_schema WHERE type = 'table' \
                 AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY name",
            )
            .and_then(|mut s| s.query_map([], |r| r.get(0))?.collect())
            .map_err(sql)?;
        let mut expected: Vec<&str> = TABLES
            .iter()
            .chain([&AUDIT, &CHECKPOINTS, &ANCHORS])
            .map(|t| t.name)
            .chain(["audit_meta"])
            .chain(crate::postgres::import::NOT_COPIED_TABLES.iter().copied())
            .chain(super::tenant_chain::TENANT_CHAIN_TABLES.iter().copied())
            .chain(crate::postgres::import::ENCRYPTION_TABLES.iter().copied())
            .collect();
        expected.sort_unstable();
        let found: Vec<&str> = tables.iter().map(String::as_str).collect();
        if found != expected {
            let unknown: Vec<&str> = found
                .iter()
                .copied()
                .filter(|t| !expected.contains(t))
                .collect();
            let missing: Vec<&str> = expected
                .iter()
                .copied()
                .filter(|t| !found.contains(t))
                .collect();
            return Err(refuse(
                "unknown_schema",
                format!(
                    "the file's tables are not the ones this build writes (unknown: [{}], \
                     missing: [{}])",
                    unknown.join(", "),
                    missing.join(", ")
                ),
            ));
        }
        for spec in TABLES.iter().chain([&AUDIT, &CHECKPOINTS, &ANCHORS]) {
            let mut have: Vec<String> = conn
                .prepare("SELECT name FROM pragma_table_info(?1)")
                .and_then(|mut s| s.query_map([spec.name], |r| r.get(0))?.collect())
                .map_err(sql)?;
            have.sort_unstable();
            let mut want: Vec<&str> = spec.columns.iter().map(|(c, _)| *c).collect();
            want.sort_unstable();
            if have != want {
                return Err(refuse(
                    "unknown_schema",
                    format!(
                        "table {} has the columns [{}]; this build writes [{}]",
                        spec.name,
                        have.join(", "),
                        want.join(", ")
                    ),
                ));
            }
            if spec.columns.iter().any(|(c, _)| *c == "tenant") {
                // Every tenant named is a name a server could have written: the default tenant
                // (a reserved name) or a name `TenantId::parse` takes.
                let tenants: Vec<String> = conn
                    .prepare(&format!(
                        "SELECT DISTINCT CAST(tenant AS TEXT) FROM {} WHERE tenant IS NOT NULL",
                        quoted(spec.name)
                    ))
                    .and_then(|mut s| s.query_map([], |r| r.get(0))?.collect())
                    .map_err(sql)?;
                if let Some(Err(e)) = tenants
                    .iter()
                    .filter(|t| *t != attenuo_core::tenant::DEFAULT_TENANT)
                    .map(|t| attenuo_core::TenantId::parse(t))
                    .find(Result::is_err)
                {
                    return Err(refuse(
                        "bad_value",
                        format!(
                            "table {} holds a tenant that is not a tenant name: {e}",
                            spec.name
                        ),
                    ));
                }
            }
        }
        // A store tenancy was turned on for (the tenancy marker, schema 18) is not imported
        // by this version, whatever else it holds: said first, as the reason.
        let enabled: bool = conn
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM audit_meta WHERE key = 'tenancy')",
                [],
                |r| r.get(0),
            )
            .map_err(sql)?;
        if enabled {
            return Err(refuse(
                "tenancy_enabled",
                "the file is a store tenancy was turned on for (audit_meta holds the tenancy \
                 marker): this version does not import one",
            ));
        }
        // The tenants' chains (schema 14) are not imported by this version: a file that holds
        // a row of one is refused, never imported without it.
        for table in super::tenant_chain::TENANT_CHAIN_TABLES {
            let rows: i64 = conn
                .query_row(
                    &format!("SELECT EXISTS (SELECT 1 FROM {})", quoted(table)),
                    [],
                    |r| r.get(0),
                )
                .map_err(sql)?;
            if rows != 0 {
                return Err(refuse(
                    "tenant_chains",
                    format!(
                        "table {table} holds rows: the file has the audit chain of a tenant \
                         other than the default, which this version does not import"
                    ),
                ));
            }
        }
        // Customer-held encryption keys (schema 21) are not imported by this version: a file
        // that holds a key row, a sealing time or a forget marker, or an export cursor whose
        // blind key is wrapped, is refused, never imported without them.
        for table in crate::postgres::import::ENCRYPTION_TABLES
            .iter()
            .copied()
            .chain(["audit_export_cursors"])
        {
            let filter = if table == "audit_export_cursors" {
                " WHERE blind_key_wrapped IS NOT NULL"
            } else {
                ""
            };
            let rows: i64 = conn
                .query_row(
                    &format!("SELECT EXISTS (SELECT 1 FROM {}{filter})", quoted(table)),
                    [],
                    |r| r.get(0),
                )
                .map_err(sql)?;
            if rows != 0 {
                return Err(refuse(
                    "encryption",
                    format!(
                        "table {table} holds {}: the file was written with customer-held \
                         encryption keys, which this version does not import",
                        if filter.is_empty() {
                            "rows"
                        } else {
                            "a cursor whose blind key is wrapped"
                        }
                    ),
                ));
            }
        }
        // `audit_meta`: only keys this build knows; a latch marker or an acknowledgement that
        // is not in the log yet is refused (ADR-0038).
        let meta: Vec<(String, String)> = conn
            .prepare("SELECT key, value FROM audit_meta ORDER BY key")
            .and_then(|mut s| s.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect())
            .map_err(|_| {
                refuse(
                    "bad_value",
                    "audit_meta holds a key or value that is not text",
                )
            })?;
        let mut entry_hash = None;
        let mut entry_hash_sealed = None;
        let mut reader = None;
        for (key, value) in meta {
            match key.as_str() {
                "entry_hash" => entry_hash = Some(value),
                "entry_hash_sealed" => entry_hash_sealed = Some(value),
                "min_reader_version" => {
                    let Some(v) = crate::log::parse_reader_version(&value) else {
                        return Err(refuse(
                            "bad_value",
                            "audit_meta min_reader_version is not a decimal integer from 1",
                        ));
                    };
                    if v > self.reader {
                        return Err(refuse(
                            "unknown_schema",
                            format!(
                                "audit_meta min_reader_version is {v}: the file holds records \
                                 only a newer attenuo reads (this one reads version {})",
                                self.reader
                            ),
                        ));
                    }
                    reader = Some(v);
                }
                "tenancy" => {
                    return Err(refuse(
                        "tenancy_enabled",
                        "the file is a store tenancy was turned on for (audit_meta holds the \
                         tenancy marker): this version does not import one",
                    ))
                }
                k if k.starts_with("tenant_import:") => {
                    return Err(refuse(
                        "tenant_chains",
                        "the file holds the marker of a tenant's import: it has the audit \
                         chain of a tenant other than the default, which this version does not \
                         import",
                    ))
                }
                "dpop_max_iat" => {
                    let ok = !value.is_empty()
                        && value.len() <= 18
                        && value.bytes().all(|b| b.is_ascii_digit())
                        && (value == "0" || !value.starts_with('0'));
                    if !ok {
                        return Err(refuse(
                            "bad_value",
                            "audit_meta dpop_max_iat is not a decimal integer",
                        ));
                    }
                    self.dpop_max_iat = Some(value);
                }
                k if k == super::SINGLE_WRITER_MARKER_KEY => {
                    return Err(refuse(
                        "latched",
                        "the file holds a single-writer latch marker (ADR-0038): another \
                         process wrote to its audit log. Look into it and acknowledge it with \
                         `attenuo audit single-writer`, start the server on the file once so it \
                         records the acknowledgement, stop it, then import",
                    ))
                }
                k if k == super::SINGLE_WRITER_ACK_KEY => {
                    return Err(refuse(
                        "latched",
                        "the file holds an acknowledgement of the single-writer latch that is \
                         not in the audit log yet (ADR-0038): start the server on the file once \
                         so it records it, stop it, then import",
                    ))
                }
                other => {
                    let short: String = other.chars().take(64).collect();
                    return Err(refuse(
                        "unknown_schema",
                        format!(
                            "audit_meta holds the key {short:?}, which this build does not \
                             know (it knows {})",
                            META_KEYS.join(", ")
                        ),
                    ));
                }
            }
        }
        let Some(reader) = reader else {
            return Err(refuse(
                "unknown_schema",
                "audit_meta has no min_reader_version, which schema 18 always writes: the \
                 file was changed outside attenuo",
            ));
        };
        self.min_reader_version = reader;
        if entry_hash.as_deref() != Some(ENTRY_HASH_VERSION) {
            return Err(refuse(
                "unknown_schema",
                format!(
                    "audit_meta entry_hash is {:?}; this build imports logs hashed with \
                     {ENTRY_HASH_VERSION:?} only",
                    entry_hash.map(|v| v.chars().take(64).collect::<String>())
                ),
            ));
        }
        if entry_hash_sealed.as_deref() != Some(crate::seal::ENTRY_HASH_SEALED_VERSION) {
            return Err(refuse(
                "unknown_schema",
                format!(
                    "audit_meta entry_hash_sealed is {:?}, which schema 21 writes as {:?}: \
                     the file was changed outside attenuo",
                    entry_hash_sealed.map(|v| v.chars().take(64).collect::<String>()),
                    crate::seal::ENTRY_HASH_SEALED_VERSION
                ),
            ));
        }
        // `budget_meta`: the three keys, each 32 bytes in lower-case hex.
        let mut keys: Vec<String> = Vec::new();
        self.rows(&crate::postgres::import::BUDGET_META, |row| {
            let (Value::Text(k), Value::Text(v)) = (&row[0], &row[1]) else {
                unreachable!("typed by the spec");
            };
            if v.len() != 64
                || !v
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            {
                return Err(refuse(
                    "bad_value",
                    format!("budget_meta {k:?} is not 32 bytes in lower-case hex"),
                ));
            }
            keys.push(k.clone());
            Ok(())
        })?;
        if keys != ["span_key", "user_key", "value_key"] {
            return Err(refuse(
                "unknown_schema",
                "budget_meta does not hold exactly value_key, span_key and user_key",
            ));
        }
        // The anchors, oldest first, as stored; the floor is the newest one's boundary.
        let mut anchors = Vec::new();
        self.rows(&ANCHORS, |r| {
            let state = match text(&r[9]).as_str() {
                "deleting" => AnchorState::Deleting,
                "done" => AnchorState::Done,
                other => {
                    return Err(refuse(
                        "bad_value",
                        format!(
                            "audit_anchors row {}: state {:?} is not deleting or done",
                            int(&r[0]),
                            other.chars().take(16).collect::<String>()
                        ),
                    ))
                }
            };
            let t = "audit_anchors";
            anchors.push(StoredAnchor {
                anchor: Anchor {
                    through_seq: u64_of(&r[0], t, "through_seq")?,
                    through_hash: text(&r[1]),
                    prune_seq: u64_of(&r[2], t, "prune_seq")?,
                    prune_entry_hash: text(&r[3]),
                    previous_through_seq: match &r[4] {
                        Value::Null => None,
                        v => Some(u64_of(v, t, "previous_through_seq")?),
                    },
                    archive_sha256: match &r[5] {
                        Value::Null => None,
                        v => Some(text(v)),
                    },
                    at: text(&r[6]),
                    kid: text(&r[7]),
                    signature: text(&r[8]),
                    tenant: None,
                },
                state,
                shipped_at: match &r[10] {
                    Value::Null => None,
                    v => Some(text(v)),
                },
            });
            Ok(())
        })?;
        if let Some(newest) = anchors.last() {
            self.floor = newest.anchor.through_seq;
            self.floor_hash = Some(newest.anchor.through_hash.clone());
        }
        self.anchors = anchors;
        let mut checkpoints = Vec::new();
        self.rows(&CHECKPOINTS, |r| {
            checkpoints.push(Checkpoint {
                seq: u64_of(&r[0], "checkpoints", "seq")?,
                head_hash: text(&r[1]),
                at: text(&r[2]),
                kid: text(&r[3]),
                signature: text(&r[4]),
                tenant: None,
            });
            Ok(())
        })?;
        self.checkpoints = checkpoints;
        self.approvals_sequence = self
            .conn
            .query_row(
                "SELECT seq FROM sqlite_sequence WHERE name = 'approvals'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .map(Some)
            .or_else(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                // A file whose `approvals` never had a row has no `sqlite_sequence` row.
                rusqlite::Error::SqliteFailure(_, Some(m)) if m.contains("no such table") => {
                    Ok(None)
                }
                e => Err(e),
            })
            .map_err(sql)?;
        Ok(())
    }

    /// Every row of `spec` this import copies, in the spec's order, each as its values in the
    /// spec's column order, typed strictly: a value of another type than its column's (an
    /// integer in a text column, text that is not UTF-8 or holds a NUL, a `NULL` in a column
    /// that may not hold one, a real number anywhere) is refused with its table and key. Rows
    /// are read one at a time from the snapshot; nothing is counted or sized up front.
    pub(crate) fn rows(
        &self,
        spec: &TableSpec,
        mut f: impl FnMut(Vec<Value>) -> Result<(), ImportError>,
    ) -> Result<(), ImportError> {
        let columns: Vec<String> = spec.columns.iter().map(|(c, _)| quoted(c)).collect();
        let filter = match spec.name {
            "audit" => format!("WHERE seq > {}", self.floor),
            "checkpoints" => format!("WHERE seq >= {}", self.floor),
            _ => String::new(),
        };
        let select = format!(
            "SELECT {} FROM {} {filter} ORDER BY {}",
            columns.join(", "),
            quoted(spec.name),
            spec.sqlite_order
        );
        let mut stmt = self.conn.prepare(&select).map_err(sql)?;
        let mut rows = stmt.query([]).map_err(sql)?;
        while let Some(row) = rows.next().map_err(sql)? {
            let mut values = Vec::with_capacity(spec.columns.len());
            for (i, (column, ty)) in spec.columns.iter().enumerate() {
                let key = || match values.first() {
                    Some(_) => key_text(&values),
                    None => "(first column)".into(),
                };
                let v = value_of(row, i, *ty, spec.name, column, &key)?;
                values.push(v);
            }
            f(values)?;
        }
        Ok(())
    }

    /// The audit entries with `seq > after`, in order, a page at a time, each row decoded and
    /// cross-checked against its `record_json` (a row that does not decode is its error in its
    /// place, which the verify reports as the break).
    fn entries_after(
        &self,
        after: u64,
    ) -> impl Iterator<Item = Result<AuditEntry, AuditError>> + '_ {
        let mut next = i64::try_from(after).unwrap_or(i64::MAX).saturating_add(1);
        let mut page: std::collections::VecDeque<Result<AuditEntry, AuditError>> =
            std::collections::VecDeque::new();
        let mut done = false;
        std::iter::from_fn(move || loop {
            if let Some(item) = page.pop_front() {
                return Some(item);
            }
            if done {
                return None;
            }
            let read = (|| -> Result<Vec<Result<AuditEntry, AuditError>>, AuditError> {
                let mut stmt = self.conn.prepare_cached(
                    "SELECT seq, prev_hash, entry_hash, decision, reason, originating_subject, \
                     agents, chain_depth, chain_digest, leases, server, tool, arguments_digest, \
                     session_id, policy_ids, record_json, kind, chain_id FROM audit \
                     WHERE seq >= ?1 ORDER BY seq LIMIT ?2",
                )?;
                let rows = stmt.query_map([next, VERIFY_PAGE], |r| {
                    Ok(EntryColumns {
                        seq: r.get(0)?,
                        prev_hash: r.get(1)?,
                        entry_hash: r.get(2)?,
                        decision: r.get(3)?,
                        reason: r.get(4)?,
                        originating_subject: r.get(5)?,
                        agents: r.get(6)?,
                        chain_depth: r.get(7)?,
                        chain_digest: r.get(8)?,
                        leases: r.get(9)?,
                        server: r.get(10)?,
                        tool: r.get(11)?,
                        arguments_digest: r.get(12)?,
                        session_id: r.get(13)?,
                        policy_ids: r.get(14)?,
                        record_json: r.get(15)?,
                        kind: r.get(16)?,
                        chain_id: r.get(17)?,
                    })
                })?;
                let mut out = Vec::new();
                for row in rows {
                    match row {
                        Ok(c) => {
                            let seq = c.seq;
                            next = seq.saturating_add(1);
                            out.push(entry_from_columns(c));
                        }
                        Err(e) => {
                            // A value of another type: the row is reported as broken where
                            // it is; the walk ends there.
                            out.push(Err(AuditError::Corrupt {
                                seq: u64::try_from(next).unwrap_or(0),
                                detail: format!("a column does not decode: {e}"),
                            }));
                            done = true;
                            break;
                        }
                    }
                }
                Ok(out)
            })();
            match read {
                Ok(rows) => {
                    if rows.len() < usize::try_from(VERIFY_PAGE).unwrap_or(usize::MAX) {
                        done = true;
                    }
                    page.extend(rows);
                }
                Err(e) => {
                    done = true;
                    return Some(Err(e));
                }
            }
        })
    }

    /// The signed verify of the retained log under `keys` (the server's JWKS, retired keys
    /// too), as `attenuo audit verify` does it: the hash chain from genesis, or from the
    /// newest anchor, every retained checkpoint and every anchor.
    pub(crate) fn verify(&self, keys: &CheckpointKeys) -> Result<SignedVerifyReport, AuditError> {
        if self.anchors.is_empty() {
            verify_with_checkpoints(
                self.entries_after(0),
                &self.checkpoints,
                keys,
                crate::checkpoint::Start::Genesis,
            )
        } else {
            crate::chain_engine::verify_pruned(
                |after| self.entries_after(after.unwrap_or(0)),
                &self.checkpoints,
                &self.anchors,
                keys,
            )
        }
    }

    /// The newest retained entry's `(seq, entry_hash)`, or `None` for a log with no retained
    /// entry.
    pub(crate) fn head(&self) -> Result<Option<(u64, String)>, AuditError> {
        let row: Option<(i64, String)> = match self.conn.query_row(
            "SELECT seq, entry_hash FROM audit WHERE seq > ?1 ORDER BY seq DESC LIMIT 1",
            [i64::try_from(self.floor).unwrap_or(i64::MAX)],
            |r| Ok((r.get(0)?, r.get(1)?)),
        ) {
            Ok(r) => Some(r),
            Err(rusqlite::Error::QueryReturnedNoRows) => None,
            Err(e) => return Err(e.into()),
        };
        Ok(row.map(|(s, h)| (u64::try_from(s).unwrap_or(0), h)))
    }

    /// End the read transaction, and refuse when another connection committed to the file
    /// while the import read it: the server (or a tool) ran, and what it wrote is not in the
    /// copy.
    pub(crate) fn finish(&self) -> Result<(), ImportError> {
        self.conn.execute_batch("COMMIT").map_err(sql)?;
        let now: i64 = self
            .conn
            .query_row("PRAGMA data_version", [], |r| r.get(0))
            .map_err(sql)?;
        if now != self.data_version {
            return Err(refuse(
                "source_changed",
                "another process wrote to the SQLite file while it was imported; the copy is \
                 not used. Stop every process that uses the file, then import again",
            ));
        }
        Ok(())
    }

    /// The path, resolved.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

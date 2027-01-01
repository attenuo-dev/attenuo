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
//!    ADR-0038), `budget_meta` holds exactly the three keys, all clear or, in a file with
//!    encryption keys, all sealed, and every value has the type its column must have (see
//!    [`Source::rows`]).
//! 5. The `tenant` column of each lease-store table (schema 11, ADR-0039) is copied as any
//!    other column: the Postgres tables have it too (its schema 11), with the same keys, so
//!    every tenant's rows land as they were.
//! 6. The chains other than the default (the tenancy design, section 4.3) are read as hostile
//!    input: each `chain_meta` row is a form this build reads, of a name a chain may have,
//!    with the genesis its form names; every row, checkpoint and anchor of the tenant tables
//!    belongs to a chain `chain_meta` lists; an imported chain (version 1) has its imported
//!    anchors where the tables put them and the import marker of its tenant
//!    (`tenant_import:<tenant>`), and every import marker names such a chain; and the
//!    `tenancy` marker is judged against the chains as a start judges it
//!    ([`crate::enable::judge`]), with `min_reader_version` at least the format of the
//!    tenancy records. Each chain is verified under its own keys by the caller
//!    ([`Source::verify_chain`]). The file's own constraints are not relied on (its tables may
//!    have been made without them): two rows of one key of a tenant table, a tenant compared
//!    under another collation than the bytes, and a row or checkpoint of a chain at or below
//!    its newest anchor's boundary (which nothing verifies or copies) are refused.
//! 7. A file with rows of customer-held encryption keys (ADR-0040), or with a connection of a
//!    user, which is always sealed (ADR-0046), is refused, except by
//!    [`Source::open_with_keys`], and there only in a build that reads sealed records. The
//!    caller then checks the keys before it copies anything (`postgres/import/keys.rs`).
//!
//! No size or count is taken from the file: rows are streamed and counted as they are read,
//! and one value larger than [`MAX_VALUE_BYTES`] is refused: by [`Source::rows`] as it reads
//! a row, and, before they are read whole, in `audit_meta` (the tenancy markers), in the
//! tenants of the tenant tables (read back by the checks of their names) and in the rows the
//! tenancy judge reads (`audit`, `tenant_audit`), by SQLite's `length` of each value.

// The chains of a source that served tenants are `store import`'s, in a build with Postgres.
#![cfg_attr(not(feature = "postgres"), allow(dead_code))]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags, OptionalExtension};

use super::filesystem::{self, Filesystem};
use super::migrations::SCHEMA_VERSION;
use super::WriterFence;
use attenuo_core::TenantId;

use crate::chain::{genesis_v2, ChainMeta, ChainRef};
use crate::checkpoint::Anchor;
use crate::checkpoint::{
    verify_with_checkpoints, verify_with_checkpoints_in, Checkpoint, CheckpointKeys,
    SignedVerifyReport, Start,
};
use crate::enable::{
    TenancyState, TENANCY_MARKER_KEY, TENANCY_MARKER_MISMATCH, TENANT_ROWS_WITHOUT_TENANCY,
};
use crate::enable_encryption::{judge, EncryptionState};
use crate::error::AuditError;
use crate::hmac_keys::{StoredForm, HMAC_KEYS};
use crate::log::{entry_from_columns, AuditEntry, EntryColumns, ENTRY_HASH_VERSION, GENESIS_HASH};
use crate::prune::{AnchorState, StoredAnchor};
use crate::store_copy::digest::Value;
use crate::store_copy::{
    ImportError, TableSpec, Ty, ANCHORS, AUDIT, CHAIN_META, CHECKPOINTS, ENCRYPTION_SPECS, TABLES,
    TENANT_ANCHORS, TENANT_AUDIT, TENANT_CHECKPOINTS, TENANT_EXPORT_CURSORS, TENANT_NAMES,
    TENANT_SPECS, USER_CONNECTIONS,
};

/// The largest single value the import reads: a value past it is refused, so a file cannot
/// make the import hold more than this per value in memory.
pub(crate) const MAX_VALUE_BYTES: usize = 16 * 1024 * 1024;

/// The `audit_meta` keys the import understands; any other is refused. The tenancy markers
/// are copied once checked: `tenancy` ([`TENANCY_MARKER_KEY`]) and `tenant_import:<tenant>`
/// ([`IMPORT_MARKER_PREFIX`]).
const META_KEYS: &[&str] = &[
    "entry_hash",
    "entry_hash_sealed",
    "dpop_max_iat",
    "min_reader_version",
    "tenancy",
    "tenant_import:<tenant>",
    super::BACKUP_MARK_KEY,
];

/// Refusal: the source is an opened copy of an audit log
/// ([`OPENED_FORMAT`](crate::OPENED_FORMAT)), not a store.
const OPENED_COPY: &str = "opened_copy";

/// The prefix of the key of a tenant's import marker.
pub(crate) const IMPORT_MARKER_PREFIX: &str = "tenant_import:";

/// The largest import marker the import copies: a marker is a few hundred bytes and a JWK Set.
const IMPORT_MARKER_MAX: usize = 64 * 1024;

/// Refusal: a chain imported into a tenant (version 1) whose tenant has no import marker.
pub(crate) const TENANT_IMPORT_UNRECORDED: &str = "tenant_import_unrecorded";

/// Refusal: an import marker that names no imported chain, or is not a JSON object.
pub(crate) const TENANT_IMPORT_MISMATCH: &str = "tenant_import_mismatch";

/// One chain other than the default that the source holds (a tenant's, or the platform's),
/// checked when the source was opened ([`Source::open`]).
#[derive(Debug, Clone)]
pub(crate) struct SourceChain {
    /// The chain in its stored form.
    pub(crate) chain: ChainRef,
    /// Its tenant (`platform` for the platform chain).
    pub(crate) tenant: TenantId,
    /// The `through_seq` of its newest anchor, imported or its own; else where its rows start
    /// (0, or `base_seq` of an imported chain never pruned here, which has an imported anchor
    /// there): the rows and checkpoints below it are not retained, and are not copied.
    pub(crate) floor: u64,
    /// The hash at `floor`: the newest anchor's `through_hash`, or the chain's genesis.
    pub(crate) floor_hash: String,
    /// Every anchor, oldest first, as stored, each with the tenant its version names.
    pub(crate) anchors: Vec<StoredAnchor>,
    /// Every retained checkpoint (`seq >= floor`), oldest first, as stored, each with the
    /// tenant its version names.
    pub(crate) checkpoints: Vec<Checkpoint>,
}

impl SourceChain {
    /// Where the chain's head starts on Postgres before any row: `(0, its genesis)` for a
    /// chain started here, `(base_seq, the global genesis or the hash of the imported anchor
    /// at base_seq)` for an imported chain, as `tenant_audit_head_start` takes it.
    pub(crate) fn start(&self) -> (u64, String) {
        let meta = self.chain.meta();
        if !meta.is_imported() {
            return (0, self.chain.genesis_hash());
        }
        if meta.base_seq() == 0 {
            return (0, GENESIS_HASH.to_owned());
        }
        let hash = self
            .anchors
            .iter()
            .find(|a| a.anchor.through_seq == meta.base_seq())
            .map(|a| a.anchor.through_hash.clone())
            .unwrap_or_default();
        (meta.base_seq(), hash)
    }

    /// The anchors of the imported section (below `v2_from_seq`), and those of the chain's
    /// own (at or past it).
    pub(crate) fn split_anchors(&self) -> (Vec<&StoredAnchor>, Vec<&StoredAnchor>) {
        let v2_from = self.chain.meta().v2_from_seq();
        self.anchors
            .iter()
            .partition(|a| a.anchor.through_seq < v2_from)
    }
}

/// The tenant a chain other than the default is kept under: `platform`, or a name
/// [`TenantId::parse`] takes (never `default`, never another reserved name). Private: the
/// platform tenant is made here for the chains this reader reads, and no other file reaches it
/// through this function.
fn chain_tenant(name: &str) -> Result<TenantId, String> {
    if name == attenuo_core::tenant::PLATFORM {
        return Ok(TenantId::platform());
    }
    TenantId::parse(name).map_err(|e| e.to_string())
}

/// Whether `text` is a run-limit key in the clear: 32 bytes in lower-case hex.
fn is_clear_key(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// What [`Source::sealed_run_limit_keys`] says of the `stored` rows of `budget_meta`, by the code
/// a store reads them with: all three are sealed or none is.
fn sealed_run_limit_keys(
    stored: &BTreeMap<String, String>,
) -> Result<Vec<(&'static str, String)>, ImportError> {
    let form = StoredForm::of(stored)
        .map_err(|e| refuse("bad_value", format!("{e}; it cannot be imported as it is")))?;
    Ok(match form {
        StoredForm::Clear => Vec::new(),
        StoredForm::Sealed(envelopes) => HMAC_KEYS
            .into_iter()
            .zip(envelopes.iter().map(|e| e.dek().to_owned()))
            .collect(),
    })
}

/// The tenant a row of the encryption tables is kept under: `default` too.
pub(crate) fn key_tenant(name: &str) -> Result<TenantId, String> {
    if name == attenuo_core::tenant::DEFAULT_TENANT {
        return Ok(TenantId::default_tenant());
    }
    chain_tenant(name)
}

/// Whether `name` is the name of a chain other than the default ([`chain_tenant`]), without
/// making its tenant.
pub(crate) fn is_chain_name(name: &str) -> Result<(), String> {
    chain_tenant(name).map(|_| ())
}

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
    /// The mark of a backup, when the file has one. Not copied: each import says what it does
    /// with a file whose access the next server would end.
    pub(crate) backup_mark: Option<super::BackupMark>,
    /// The `audit_meta` value `min_reader_version` (schema 18): at most this build's
    /// [`READER_VERSION`](crate::READER_VERSION). The target gets the same.
    pub(crate) min_reader_version: u32,
    /// The record format this build reads: a file whose `min_reader_version` is higher is
    /// refused.
    reader: u32,
    /// The caller copies the rows of customer-held encryption keys and checks the keys
    /// itself ([`Source::open_with_keys`]); without it a file that holds any is refused.
    takes_keys: bool,
    /// A table of the encryption keys holds a row, or the one of the connections of users, whose
    /// values are always sealed: only with `takes_keys`.
    pub(crate) encryption_rows: bool,
    /// The three run-limit keys of `budget_meta` when they are sealed: the name of each and the
    /// data key it is under. Only with `encryption_rows`; empty when the keys are clear.
    pub(crate) sealed_run_limit_keys: Vec<(&'static str, String)>,
    /// The highest `approvals.position` SQLite ever gave (`sqlite_sequence`), when it has one.
    pub(crate) approvals_sequence: Option<i64>,
    /// The same for `user_connections.position`.
    pub(crate) connections_sequence: Option<i64>,
    /// The file's size and its `-wal`'s, in bytes, for the report.
    pub(crate) file_bytes: u64,
    /// The `tenancy` marker as stored, when the file has one.
    pub(crate) tenancy_marker: Option<String>,
    /// The import markers (`tenant_import:<tenant>`), key and value as stored, by key.
    pub(crate) import_markers: Vec<(String, String)>,
    /// The chains other than the default, by tenant name.
    pub(crate) chains: Vec<SourceChain>,
    /// Where the file is on the way to tenancy, judged against its chains; `None` for a file
    /// with no marker and no chain other than the default.
    pub(crate) tenancy: Option<TenancyState>,
    /// The seqs of the two tenancy records the judge found, when it found them: the platform
    /// chain's first record (`P1`) and the default chain's (`E`).
    pub(crate) tenancy_records: (Option<u64>, Option<u64>),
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
pub(crate) fn value_of(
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

/// The keys Postgres holds unique in each tenant table (`PRIMARY KEY`, `UNIQUE`). A file
/// made without its own constraints may hold two rows of one key, which the copy could not
/// write.
const TENANT_KEYS: &[(&TableSpec, &[&str])] = &[
    (&CHAIN_META, &["tenant"]),
    (&TENANT_AUDIT, &["tenant", "seq"]),
    (&TENANT_AUDIT, &["tenant", "entry_hash"]),
    (&TENANT_CHECKPOINTS, &["tenant", "seq"]),
    (&TENANT_ANCHORS, &["tenant", "through_seq"]),
    (&TENANT_ANCHORS, &["tenant", "prune_seq"]),
    (&TENANT_EXPORT_CURSORS, &["tenant", "name"]),
    (&TENANT_NAMES, &["tenant"]),
];

/// The same for the tables of the encryption keys and for the connections of users.
const ENCRYPTION_KEYS_OF: &[(&TableSpec, &[&str])] = &[
    (&ENCRYPTION_SPECS[0], &["tenant", "dek_id"]),
    (&ENCRYPTION_SPECS[1], &["tenant"]),
    (&ENCRYPTION_SPECS[2], &["tenant"]),
    (&USER_CONNECTIONS, &["tenant", "id"]),
    (&USER_CONNECTIONS, &["tenant", "user_tag", "provider"]),
    (&USER_CONNECTIONS, &["tenant", "position"]),
];

/// Refuse two rows of one key of the tables of `keys` ([`TENANT_KEYS`],
/// [`ENCRYPTION_KEYS_OF`]), compared byte for byte.
fn refuse_duplicates(conn: &Connection, keys: &[(&TableSpec, &[&str])]) -> Result<(), ImportError> {
    for (spec, key) in keys {
        let by: Vec<String> = key
            .iter()
            .map(|c| format!("{} COLLATE BINARY", quoted(c)))
            .collect();
        let two: bool = conn
            .query_row(
                &format!(
                    "SELECT EXISTS (SELECT 1 FROM {} GROUP BY {} HAVING count(*) > 1)",
                    quoted(spec.name),
                    by.join(", ")
                ),
                [],
                |r| r.get(0),
            )
            .map_err(sql)?;
        if two {
            return Err(refuse(
                "bad_value",
                format!(
                    "table {} holds two rows of one ({}), which the Postgres store holds unique",
                    spec.name,
                    key.join(", ")
                ),
            ));
        }
    }
    Ok(())
}

/// Refuse a value of the table of `spec` larger than [`MAX_VALUE_BYTES`], measured by SQLite
/// (`length` of its bytes) before any row of it is read whole outside [`Source::rows`].
fn refuse_oversized(conn: &Connection, spec: &TableSpec) -> Result<(), ImportError> {
    let columns: Vec<&str> = spec.columns.iter().map(|(c, _)| *c).collect();
    refuse_oversized_in(conn, spec, &columns)
}

/// [`refuse_oversized`] for the `columns` of `spec` only: those a query reads before the
/// table's rows are read whole.
fn refuse_oversized_in(
    conn: &Connection,
    spec: &TableSpec,
    columns: &[&str],
) -> Result<(), ImportError> {
    for column in columns {
        let found: bool = conn
            .query_row(
                &format!(
                    "SELECT EXISTS (SELECT 1 FROM {} WHERE length(CAST({} AS BLOB)) > ?1)",
                    quoted(spec.name),
                    quoted(column)
                ),
                [i64::try_from(MAX_VALUE_BYTES).unwrap_or(i64::MAX)],
                |r| r.get(0),
            )
            .map_err(sql)?;
        if found {
            return Err(refuse(
                "bad_value",
                format!(
                    "table {} holds a value larger than {MAX_VALUE_BYTES} bytes; this build \
                     does not copy it",
                    spec.name
                ),
            ));
        }
    }
    Ok(())
}

impl Source {
    /// Open and check `path` (see the module docs), for a build that reads records up to the
    /// format `reader` ([`READER_VERSION`](crate::READER_VERSION) outside the tests). A file
    /// with customer-held encryption keys is refused.
    pub(crate) fn open(path: &Path, reader: u32) -> Result<Self, ImportError> {
        Self::open_as(path, reader, false)
    }

    /// As [`Source::open`], for a caller that copies the rows of customer-held encryption keys
    /// and checks the keys before it writes anything. A build that does not read sealed
    /// records (every shipped one until encryption can be turned on) refuses such a file all
    /// the same: it could not verify what is sealed, nor serve the copy.
    pub(crate) fn open_with_keys(path: &Path, reader: u32) -> Result<Self, ImportError> {
        Self::open_as(path, reader, reader >= attenuo_core::RECORD_FORMAT_SEALED)
    }

    fn open_as(path: &Path, reader: u32, takes_keys: bool) -> Result<Self, ImportError> {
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
        // An opened copy is no store, and SQLite would only say that it is no database.
        crate::opened_export::refuse_opened_file(&path)
            .map_err(|e| refuse(OPENED_COPY, format!("{}: {e}", path.display())))?;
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
        // No function a view or a trigger of the file names runs with side effects here.
        conn.pragma_update(None, "trusted_schema", "OFF")
            .map_err(sql)?;
        // Read back: a build of SQLite that ignored the pragma would leave the file's views
        // and triggers free to call functions with side effects.
        let trusted: i64 = conn
            .query_row("PRAGMA trusted_schema", [], |r| r.get(0))
            .map_err(sql)?;
        if trusted != 0 {
            return Err(ImportError::Failed(AuditError::Storage(
                "SQLite did not turn trusted_schema off for the source".into(),
            )));
        }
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
            backup_mark: None,
            min_reader_version: 0,
            reader,
            takes_keys,
            encryption_rows: false,
            sealed_run_limit_keys: Vec::new(),
            approvals_sequence: None,
            connections_sequence: None,
            file_bytes,
            tenancy_marker: None,
            import_markers: Vec::new(),
            chains: Vec::new(),
            tenancy: None,
            tenancy_records: (None, None),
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
            .chain(crate::store_copy::NOT_COPIED_TABLES.iter().copied())
            .chain(super::tenant_chain::TENANT_CHAIN_TABLES.iter().copied())
            .chain(crate::store_copy::ENCRYPTION_TABLES.iter().copied())
            .chain([super::sink_notes::SINK_NOTES])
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
        for spec in TABLES
            .iter()
            .chain([&AUDIT, &CHECKPOINTS, &ANCHORS])
            .chain(TENANT_SPECS.iter().copied())
            .chain(ENCRYPTION_SPECS.iter().filter(|_| self.takes_keys))
        {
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
            if TABLES.iter().any(|t| t.name == spec.name)
                && spec.columns.iter().any(|(c, _)| *c == "tenant")
            {
                // Every tenant named is a name a server could have written: the default tenant
                // (a reserved name) or a name `TenantId::parse` takes, and in the key history
                // the platform, whose chain has keys of its own.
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
                    .filter(|t| spec.name != "key_history" || *t != attenuo_core::tenant::PLATFORM)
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
        // `audit_meta`: no key or value larger than the cap is read (the tenancy markers are
        // read from here); only keys this build knows; a latch marker or an acknowledgement
        // that is not in the log yet is refused (ADR-0038).
        let oversized: bool = conn
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM audit_meta WHERE length(CAST(key AS BLOB)) > ?1 \
                 OR length(CAST(value AS BLOB)) > ?1)",
                [i64::try_from(MAX_VALUE_BYTES).unwrap_or(i64::MAX)],
                |r| r.get(0),
            )
            .map_err(sql)?;
        if oversized {
            return Err(refuse(
                "bad_value",
                format!(
                    "audit_meta holds a key or value larger than {MAX_VALUE_BYTES} bytes; this \
                     build does not copy it"
                ),
            ));
        }
        // Customer-held encryption keys (schema 21): a file that holds a key row, a sealing
        // time or a forget marker is refused, never imported without them, unless the caller
        // takes them. So is one with a connection of a user, which nothing opens without its key.
        // An export cursor whose blind key is wrapped is always refused: nothing writes one yet,
        // so there is no form of it to check.
        for table in crate::store_copy::ENCRYPTION_TABLES.iter().copied().chain([
            USER_CONNECTIONS.name,
            "audit_export_cursors",
            "tenant_export_cursors",
        ]) {
            let filter = if table.ends_with("_export_cursors") {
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
            if rows != 0 && filter.is_empty() && self.takes_keys {
                self.encryption_rows = true;
            } else if rows != 0 {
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
        if self.encryption_rows {
            refuse_duplicates(conn, ENCRYPTION_KEYS_OF)?;
        }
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
                TENANCY_MARKER_KEY => self.tenancy_marker = Some(value),
                k if k.starts_with(IMPORT_MARKER_PREFIX) => {
                    self.import_markers.push((key.clone(), value));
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
                // The mark of a backup. Refused here, for every reader of a source: a file
                // whose access an operator wants ended, and one whose ending is not in the audit
                // log yet. An unchanged backup is the caller's to judge.
                k if k == super::BACKUP_MARK_KEY => {
                    let mark = super::restored::parse(&value);
                    if mark.ended.is_some() || (mark.ends_access() && mark.by_operator) {
                        return Err(refuse(
                            "restored",
                            "the file is marked as a restored backup whose access is to be \
                             ended, or whose ending is not in the audit log yet (`attenuo audit \
                             restore-mark` shows which): start the server on it once so it ends \
                             and records it, stop it, then import",
                        ));
                    }
                    self.backup_mark = Some(mark);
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
        // The command that writes the marker raises the record format gate in the same
        // transaction: a marker below it is a file changed outside attenuo, which a build that
        // reads only the first format would serve as a store tenancy is not on for.
        if self.tenancy_marker.is_some() && reader < attenuo_core::RECORD_FORMAT_TENANCY {
            return Err(refuse(
                TENANCY_MARKER_MISMATCH,
                format!(
                    "audit_meta holds the tenancy marker, but min_reader_version is {reader}, \
                     below {}, which the command that writes the marker sets with it: the file \
                     was changed outside attenuo",
                    attenuo_core::RECORD_FORMAT_TENANCY
                ),
            ));
        }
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
        // `budget_meta`: the three keys, each 32 bytes in lower-case hex. In a store with
        // customer-held keys they are three envelopes, taken only with the keys themselves.
        let not_the_three = || {
            refuse(
                "unknown_schema",
                "budget_meta does not hold exactly value_key, span_key and user_key",
            )
        };
        let not_a_key = |k: &str| {
            refuse(
                "bad_value",
                format!("budget_meta {k:?} is not 32 bytes in lower-case hex"),
            )
        };
        let mut keys: Vec<String> = Vec::new();
        let mut stored = BTreeMap::new();
        self.rows(&crate::store_copy::BUDGET_META, |row| {
            let (Value::Text(k), Value::Text(v)) = (&row[0], &row[1]) else {
                unreachable!("typed by the spec");
            };
            if !self.encryption_rows {
                if !is_clear_key(v) {
                    return Err(not_a_key(k));
                }
            } else if keys.len() == HMAC_KEYS.len() {
                // The values are held until all three are there, and no more than three.
                return Err(not_the_three());
            } else {
                stored.insert(k.clone(), v.clone());
            }
            keys.push(k.clone());
            Ok(())
        })?;
        if keys != ["span_key", "user_key", "value_key"] {
            return Err(not_the_three());
        }
        let sealed = sealed_run_limit_keys(&stored)?;
        if sealed.is_empty() {
            if let Some((k, _)) = stored.iter().find(|(_, v)| !is_clear_key(v)) {
                return Err(not_a_key(k));
            }
        }
        self.sealed_run_limit_keys = sealed;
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
        self.approvals_sequence = self.sequence("approvals")?;
        self.connections_sequence = self.sequence(USER_CONNECTIONS.name)?;
        self.check_chains()?;
        Ok(())
    }

    /// The checks of step 6 (module docs): the chains other than the default, their markers
    /// and the `tenancy` marker against them, and each chain's anchors and checkpoints read.
    fn check_chains(&mut self) -> Result<(), ImportError> {
        // `chain_meta`: each row a form this build reads, of a name a chain may have, with the
        // genesis its form names (SQLite stores the hash the store computed).
        let mut metas: Vec<(TenantId, ChainMeta)> = Vec::new();
        self.rows(&CHAIN_META, |r| {
            let name = text(&r[0]);
            let tenant = chain_tenant(&name).map_err(|e| {
                refuse(
                    "bad_value",
                    format!(
                        "chain_meta names {:?}, which is not the name of a chain: {e}",
                        name.chars().take(64).collect::<String>()
                    ),
                )
            })?;
            let form = u64::try_from(int(&r[2]))
                .ok()
                .zip(u64::try_from(int(&r[4])).ok())
                .ok_or_else(|| format!("negative seq in chain_meta of {tenant}"))
                .and_then(|(v2_from, base)| ChainMeta::from_row(int(&r[1]), base, v2_from));
            let meta = form
                .and_then(|m| ChainRef::with_meta(&tenant, m).map(|_| m))
                .map_err(|e| refuse("bad_value", format!("chain_meta of {tenant}: {e}")))?;
            let genesis = if meta.is_imported() {
                GENESIS_HASH.to_owned()
            } else {
                genesis_v2(tenant.as_str())
            };
            if text(&r[3]) != genesis {
                return Err(refuse(
                    "bad_value",
                    format!(
                        "chain_meta of {tenant}: its genesis_hash is not the genesis of its form"
                    ),
                ));
            }
            metas.push((tenant, meta));
            Ok(())
        })?;
        // The tenants the queries below read back (a chain chain_meta does not list, a name a
        // table may not hold) are no larger than any value the import reads.
        for spec in [
            &TENANT_AUDIT,
            &TENANT_CHECKPOINTS,
            &TENANT_ANCHORS,
            &TENANT_EXPORT_CURSORS,
            &TENANT_NAMES,
        ] {
            refuse_oversized_in(&self.conn, spec, &["tenant"])?;
        }
        // No two rows of one key in a tenant table, which Postgres holds unique.
        refuse_duplicates(&self.conn, TENANT_KEYS)?;
        // Every row, checkpoint and anchor of the tenant tables is of a chain listed there, the
        // tenants compared byte for byte whatever collation the file's columns declare.
        for table in [
            TENANT_AUDIT.name,
            TENANT_CHECKPOINTS.name,
            TENANT_ANCHORS.name,
        ] {
            let orphan: Option<String> = self
                .conn
                .query_row(
                    &format!(
                        "SELECT CAST(t.tenant AS TEXT) FROM {} t WHERE typeof(t.tenant) <> 'text' \
                         OR NOT EXISTS (SELECT 1 FROM chain_meta m \
                         WHERE m.tenant = t.tenant COLLATE BINARY) LIMIT 1",
                        quoted(table)
                    ),
                    [],
                    |r| r.get(0),
                )
                .optional()
                .map_err(sql)?;
            if let Some(t) = orphan {
                return Err(refuse(
                    "bad_value",
                    format!(
                        "table {table} holds rows of {:?}, a chain chain_meta does not list",
                        t.chars().take(64).collect::<String>()
                    ),
                ));
            }
        }
        // The export cursors are of a chain's name (its chain may not have a row yet), never
        // the default chain's, which `audit_export_cursors` holds; a tenant name is never a
        // reserved one.
        let names = |spec: &TableSpec, platform: bool| -> Result<(), ImportError> {
            let tenants: Vec<Option<String>> = self
                .conn
                .prepare(&format!(
                    "SELECT DISTINCT CASE WHEN typeof(tenant) = 'text' THEN tenant END FROM {}",
                    quoted(spec.name)
                ))
                .and_then(|mut s| s.query_map([], |r| r.get(0))?.collect())
                .map_err(sql)?;
            for t in tenants {
                let ok = t.as_deref().is_some_and(|t| {
                    if platform {
                        chain_tenant(t).is_ok()
                    } else {
                        TenantId::parse(t).is_ok()
                    }
                });
                if !ok {
                    return Err(refuse(
                        "bad_value",
                        format!(
                            "table {} holds {:?}, which is not a tenant name it may hold",
                            spec.name,
                            t.map(|t| t.chars().take(64).collect::<String>())
                        ),
                    ));
                }
            }
            Ok(())
        };
        names(&TENANT_EXPORT_CURSORS, true)?;
        names(&TENANT_NAMES, false)?;
        // Without the tenancy marker, no tenant table holds a row: a tenant's export cursor or
        // name in such a file was not written by a store that served tenants. (The chain
        // tables are judged below, as a start judges them.)
        if self.tenancy_marker.is_none() {
            for spec in [&TENANT_EXPORT_CURSORS, &TENANT_NAMES] {
                let any: bool = self
                    .conn
                    .query_row(
                        &format!("SELECT EXISTS (SELECT 1 FROM {})", quoted(spec.name)),
                        [],
                        |r| r.get(0),
                    )
                    .map_err(sql)?;
                if any {
                    return Err(refuse(
                        TENANT_ROWS_WITHOUT_TENANCY,
                        format!(
                            "table {} holds rows, but audit_meta holds no tenancy marker: only \
                             a store with tenancy on writes them",
                            spec.name
                        ),
                    ));
                }
            }
        }
        // The import markers: one per imported chain, each naming its chain.
        for (key, value) in &self.import_markers {
            let name = &key[IMPORT_MARKER_PREFIX.len()..];
            let imported = TenantId::parse(name).ok().and_then(|t| {
                metas
                    .iter()
                    .find(|(m, meta)| *m == t && meta.is_imported())
                    .map(|_| t)
            });
            let Some(tenant) = imported else {
                return Err(refuse(
                    TENANT_IMPORT_MISMATCH,
                    format!(
                        "audit_meta holds the import marker {:?}, which names no imported chain \
                         of the file",
                        key.chars().take(80).collect::<String>()
                    ),
                ));
            };
            let object = value.len() <= IMPORT_MARKER_MAX
                && serde_json::from_str::<serde_json::Value>(value).is_ok_and(|v| v.is_object());
            if !object {
                return Err(refuse(
                    TENANT_IMPORT_MISMATCH,
                    format!(
                        "the import marker of {tenant} is not a JSON object of at most \
                         {IMPORT_MARKER_MAX} bytes"
                    ),
                ));
            }
        }
        if let Some((tenant, _)) = metas.iter().find(|(t, meta)| {
            meta.is_imported()
                && !self
                    .import_markers
                    .iter()
                    .any(|(k, _)| k[IMPORT_MARKER_PREFIX.len()..] == *t.as_str())
        }) {
            return Err(refuse(
                TENANT_IMPORT_UNRECORDED,
                format!(
                    "the chain of {tenant} is an imported one (version 1), but audit_meta holds \
                     no import marker of it: no import of attenuo wrote it, and a start refuses \
                     it"
                ),
            ));
        }
        // The `tenancy` marker against the chains, as a start judges it.
        if self.tenancy_marker.is_some() || !metas.is_empty() {
            // The judge reads rows of both chain tables whole: none past the cap.
            refuse_oversized(&self.conn, &AUDIT)?;
            refuse_oversized(&self.conn, &TENANT_AUDIT)?;
            let facts = super::enable::facts_of(&self.conn).map_err(|e| match e {
                AuditError::Tenancy { code, detail } => refuse(code, detail),
                other => refuse(
                    "bad_value",
                    format!("the tenancy facts of the file do not read: {other}"),
                ),
            })?;
            let state = crate::enable::judge(&facts).map_err(|e| match e {
                AuditError::Tenancy { code, detail } => refuse(code, detail),
                other => ImportError::from(other),
            })?;
            self.tenancy = Some(state);
            self.tenancy_records = (
                facts.platform_record.as_ref().map(|e| e.seq),
                facts.default_record.as_ref().map(|e| e.seq),
            );
        }
        // Each chain's anchors and retained checkpoints.
        let mut chains = Vec::with_capacity(metas.len());
        for (tenant, meta) in metas {
            chains.push(self.read_chain(tenant, meta)?);
        }
        self.chains = chains;
        Ok(())
    }

    /// The anchors and retained checkpoints of the chain of `tenant`, checked: an anchor of the
    /// imported section is `done`, at or below `base_seq`, and the newest of them is at
    /// `base_seq` when it is above 0 (where the tables start the chain's rows); an anchor's
    /// state is `deleting` or `done`.
    fn read_chain(&self, tenant: TenantId, meta: ChainMeta) -> Result<SourceChain, ImportError> {
        let chain = ChainRef::with_meta(&tenant, meta)
            .map_err(|e| refuse("bad_value", format!("chain_meta of {tenant}: {e}")))?;
        let t = "tenant_audit_anchors";
        let mut anchors: Vec<StoredAnchor> = Vec::new();
        self.rows_where(
            &TENANT_ANCHORS,
            "WHERE tenant = ?1 COLLATE BINARY",
            &[&tenant.as_str()],
            |r| {
                let state = match text(&r[10]).as_str() {
                    "deleting" => AnchorState::Deleting,
                    "done" => AnchorState::Done,
                    other => {
                        return Err(refuse(
                            "bad_value",
                            format!(
                                "{t} of {tenant} through {}: state {:?} is not deleting or done",
                                int(&r[1]),
                                other.chars().take(16).collect::<String>()
                            ),
                        ))
                    }
                };
                let through_seq = u64_of(&r[1], t, "through_seq")?;
                anchors.push(StoredAnchor {
                    anchor: Anchor {
                        through_seq,
                        through_hash: text(&r[2]),
                        prune_seq: u64_of(&r[3], t, "prune_seq")?,
                        prune_entry_hash: text(&r[4]),
                        previous_through_seq: match &r[5] {
                            Value::Null => None,
                            v => Some(u64_of(v, t, "previous_through_seq")?),
                        },
                        archive_sha256: match &r[6] {
                            Value::Null => None,
                            v => Some(text(v)),
                        },
                        at: text(&r[7]),
                        kid: text(&r[8]),
                        signature: text(&r[9]),
                        tenant: chain.tenant_at(through_seq).map(|t| t.as_str().to_owned()),
                    },
                    state,
                    shipped_at: match &r[11] {
                        Value::Null => None,
                        v => Some(text(v)),
                    },
                });
                Ok(())
            },
        )?;
        let v2_from = meta.v2_from_seq();
        let imported: Vec<&StoredAnchor> = anchors
            .iter()
            .filter(|a| a.anchor.through_seq < v2_from)
            .collect();
        let misplaced = imported.iter().any(|a| {
            !meta.is_imported()
                || a.anchor.through_seq > meta.base_seq()
                || a.state != AnchorState::Done
                || a.anchor.prune_seq <= a.anchor.through_seq
        });
        // Each imported anchor names the one before it, as the anchor guard requires.
        let unlinked = imported
            .iter()
            .zip(std::iter::once(None).chain(imported.iter().map(|a| Some(a.anchor.through_seq))))
            .any(|(a, before)| a.anchor.previous_through_seq != before);
        let base_held = meta.base_seq() == 0
            || imported
                .last()
                .is_some_and(|a| a.anchor.through_seq == meta.base_seq());
        if misplaced || unlinked || !base_held {
            return Err(refuse(
                "bad_value",
                format!(
                    "the anchors of the imported section of {tenant} are not where an import \
                     puts them: done, at or below base_seq {}, the newest at it, each with its \
                     prune record past its boundary and naming the one before it",
                    meta.base_seq()
                ),
            ));
        }
        let (floor, floor_hash) = match anchors.last() {
            Some(a) => (a.anchor.through_seq, a.anchor.through_hash.clone()),
            None => (0, chain.genesis_hash()),
        };
        let floor_i = i64::try_from(floor).unwrap_or(i64::MAX);
        // Nothing of the chain at or below its floor: no row (a seq of 0 or below included),
        // no checkpoint below it. The verify starts at the floor and the copy takes nothing
        // under it, so such a row would be neither verified nor copied, while the tenancy
        // judge reads the rows of the platform chain wherever they are.
        // The seq is read as text: a file may hold a real number there, refused as any other.
        let below: Option<(String, String)> = self
            .conn
            .query_row(
                "SELECT 'row', CAST(seq AS TEXT) FROM tenant_audit WHERE tenant = ?1 \
                 COLLATE BINARY AND seq <= ?2 UNION ALL SELECT 'checkpoint', CAST(seq AS TEXT) \
                 FROM tenant_checkpoints WHERE tenant = ?1 COLLATE BINARY AND seq < ?2 LIMIT 1",
                rusqlite::params![tenant.as_str(), floor_i],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(sql)?;
        if let Some((what, seq)) = below {
            return Err(refuse(
                "bad_value",
                format!(
                    "the chain of {tenant} keeps a {what} at seq {seq}, at or below where its \
                     retained rows start (seq {floor}, its newest anchor's boundary, or 0): a \
                     prune not finished, or a row no store leaves; this build neither verifies \
                     nor copies it. Start the server on the file until its prunes are done, \
                     stop it, then import"
                ),
            ));
        }
        let mut checkpoints = Vec::new();
        self.rows_where(
            &TENANT_CHECKPOINTS,
            "WHERE tenant = ?1 COLLATE BINARY AND seq >= ?2",
            &[&tenant.as_str(), &floor_i],
            |r| {
                let seq = u64_of(&r[1], "tenant_checkpoints", "seq")?;
                checkpoints.push(Checkpoint {
                    seq,
                    head_hash: text(&r[2]),
                    at: text(&r[3]),
                    kid: text(&r[4]),
                    signature: text(&r[5]),
                    tenant: chain.tenant_at(seq).map(|t| t.as_str().to_owned()),
                });
                Ok(())
            },
        )?;
        Ok(SourceChain {
            chain,
            tenant,
            floor,
            floor_hash,
            anchors,
            checkpoints,
        })
    }

    /// Every row of `spec` this import copies, in the spec's order, each as its values in the
    /// spec's column order, typed strictly: a value of another type than its column's (an
    /// integer in a text column, text that is not UTF-8 or holds a NUL, a `NULL` in a column
    /// that may not hold one, a real number anywhere) is refused with its table and key. Rows
    /// are read one at a time from the snapshot; nothing is counted or sized up front.
    pub(crate) fn rows(
        &self,
        spec: &TableSpec,
        f: impl FnMut(Vec<Value>) -> Result<(), ImportError>,
    ) -> Result<(), ImportError> {
        let filter = match spec.name {
            "audit" => format!("WHERE seq > {}", self.floor),
            "checkpoints" => format!("WHERE seq >= {}", self.floor),
            _ => String::new(),
        };
        self.rows_where(spec, &filter, &[], f)
    }

    /// The rows of `spec` that `filter` (a `WHERE` clause over `params`, or nothing) keeps,
    /// read and typed as [`Source::rows`] reads them.
    pub(crate) fn rows_where(
        &self,
        spec: &TableSpec,
        filter: &str,
        params: &[&dyn rusqlite::ToSql],
        mut f: impl FnMut(Vec<Value>) -> Result<(), ImportError>,
    ) -> Result<(), ImportError> {
        let columns: Vec<String> = spec.columns.iter().map(|(c, _)| quoted(c)).collect();
        let select = format!(
            "SELECT {} FROM {} {filter} ORDER BY {}",
            columns.join(", "),
            quoted(spec.name),
            spec.sqlite_order
        );
        let mut stmt = self.conn.prepare(&select).map_err(sql)?;
        let mut rows = stmt.query(params).map_err(sql)?;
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

    /// The rows of the chain `c` this import copies (`seq > floor`), as [`Source::rows`] reads
    /// them.
    pub(crate) fn chain_rows(
        &self,
        c: &SourceChain,
        f: impl FnMut(Vec<Value>) -> Result<(), ImportError>,
    ) -> Result<(), ImportError> {
        let floor = i64::try_from(c.floor).unwrap_or(i64::MAX);
        self.rows_where(
            &TENANT_AUDIT,
            "WHERE tenant = ?1 COLLATE BINARY AND seq > ?2",
            &[&c.tenant.as_str(), &floor],
            f,
        )
    }

    /// The audit entries with `seq > after`, in order, a page at a time, each row decoded and
    /// cross-checked against its `record_json` (a row that does not decode is its error in its
    /// place, which the verify reports as the break).
    fn entries_after(
        &self,
        after: u64,
    ) -> impl Iterator<Item = Result<AuditEntry, AuditError>> + '_ {
        self.entries_in(None, after)
    }

    /// The entries of the default chain (`tenant` `None`) or of the chain of `tenant`, with
    /// `seq > after`, as [`Source::entries_after`] reads them.
    pub(crate) fn entries_in<'s>(
        &'s self,
        tenant: Option<&'s str>,
        after: u64,
    ) -> impl Iterator<Item = Result<AuditEntry, AuditError>> + 's {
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
                const COLUMNS: &str = "seq, prev_hash, entry_hash, decision, reason, \
                     originating_subject, agents, chain_depth, chain_digest, leases, server, \
                     tool, arguments_digest, session_id, policy_ids, record_json, kind, chain_id";
                let (mut stmt, tenant) = match tenant {
                    None => (
                        self.conn.prepare_cached(&format!(
                            "SELECT {COLUMNS} FROM audit WHERE seq >= ?1 AND ?3 = '' \
                             ORDER BY seq LIMIT ?2"
                        ))?,
                        "",
                    ),
                    Some(t) => (
                        self.conn.prepare_cached(&format!(
                            "SELECT {COLUMNS} FROM tenant_audit WHERE seq >= ?1 \
                             AND tenant = ?3 COLLATE BINARY ORDER BY seq LIMIT ?2"
                        ))?,
                        t,
                    ),
                };
                let rows = stmt.query_map(rusqlite::params![next, VERIFY_PAGE, tenant], |r| {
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

    /// The signed verify of the retained part of the chain `c` under `keys` (that chain's
    /// own, with a source store's keys marked as such for an imported section): the hash
    /// chain from its genesis or from its newest anchor, every retained checkpoint and every
    /// anchor, each of the version and tenant the chain's form names at its seq.
    pub(crate) fn verify_chain(
        &self,
        c: &SourceChain,
        keys: &CheckpointKeys,
    ) -> Result<SignedVerifyReport, AuditError> {
        let tenant = c.tenant.as_str();
        if c.anchors.is_empty() {
            verify_with_checkpoints_in(
                &c.chain,
                self.entries_in(Some(tenant), 0),
                &c.checkpoints,
                keys,
                Start::Genesis,
            )
        } else {
            crate::chain_engine::verify_pruned_in(
                &c.chain,
                |after| self.entries_in(Some(tenant), after.unwrap_or(0)),
                &c.checkpoints,
                &c.anchors,
                keys,
            )
        }
    }

    /// The newest retained entry of the chain `c`, `(seq, entry_hash)`, or `None` when it has
    /// none past its floor.
    pub(crate) fn chain_head(&self, c: &SourceChain) -> Result<Option<(u64, String)>, AuditError> {
        let row: Option<(i64, String)> = self
            .conn
            .query_row(
                "SELECT seq, entry_hash FROM tenant_audit WHERE tenant = ?1 COLLATE BINARY \
                 AND seq > ?2 ORDER BY seq DESC LIMIT 1",
                rusqlite::params![
                    c.tenant.as_str(),
                    i64::try_from(c.floor).unwrap_or(i64::MAX)
                ],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        Ok(row.map(|(s, h)| (u64::try_from(s).unwrap_or(0), h)))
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

    /// The highest number SQLite ever gave a row of `table`, one whose key counts up
    /// (`sqlite_sequence`), when it has given one.
    fn sequence(&self, table: &str) -> Result<Option<i64>, ImportError> {
        let given = self.conn.query_row(
            "SELECT seq FROM sqlite_sequence WHERE name = ?1",
            [table],
            |r| r.get::<_, i64>(0),
        );
        match given {
            Ok(n) => Ok(Some(n)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            // A file with no such table never had a row in any of these.
            Err(rusqlite::Error::SqliteFailure(_, Some(m))) if m.contains("no such table") => {
                Ok(None)
            }
            Err(e) => Err(sql(e)),
        }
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

    /// How far turning customer-held keys on came for the file, as a server judges it at its
    /// start ([`crate::enable_encryption`]).
    pub(crate) fn encryption_state(&self) -> Result<EncryptionState, AuditError> {
        judge(&super::enable_encryption::facts_of(&self.conn)?)
    }

    /// Whether the file may hold anything sealed: it has rows of encryption keys, or its
    /// `min_reader_version` lets it hold sealed records.
    pub(crate) fn is_encrypted(&self) -> bool {
        self.encryption_rows || self.min_reader_version >= attenuo_core::RECORD_FORMAT_SEALED
    }

    /// The path, resolved.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// The rows the table of `spec` holds, all of them.
    pub(crate) fn count(&self, spec: &TableSpec) -> Result<u64, ImportError> {
        let n: i64 = self
            .conn
            .query_row(
                &format!("SELECT count(*) FROM {}", quoted(spec.name)),
                [],
                |r| r.get(0),
            )
            .map_err(sql)?;
        Ok(u64::try_from(n).unwrap_or(0))
    }
}

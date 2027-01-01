//! `attenuo tenant import`: a stopped single-tenant server's SQLite file brought into a store
//! enabled for tenancy as the tenant `TENANT` (the tenancy design, section 4.2). The target is
//! a SQLite file ([`crate::sqlite`]) or a Postgres schema ([`crate::postgres`]); the reading
//! and the checks of the source, and the plan of the copy, are here.
//!
//! **The source is hostile.** It comes from another party. It is opened as `attenuo store
//! import` opens its source (`sqlite/import_source.rs`): read-only, `query_only`, under its
//! writer fence, with `trusted_schema` off, in one read snapshot, its tables and columns
//! exactly this build's, every value typed strictly and none over 16 MiB, every tenant
//! compared byte for byte. On top of that, before anything is written to the target:
//!
//! - it serves no tenant: no tenancy marker, no chain other than the default, no import
//!   marker, no row of another tenant than `default` (`source_has_tenants`);
//! - no table it gives more than `max_rows` rows (`too_large`);
//! - its records name no tenant, are of the first record format, decode to their bytes and
//!   carry no two ids (`bad_record`); no record, checkpoint or anchor is timed more than five
//!   minutes after now (`future_record`);
//! - each lease id, in `leases` and in the columns of `LEASE_REFS`, is 1 to 64 letters, digits,
//!   `-` and `_`, and the times of its leases read (`bad_record`); no lease was revoked more than
//!   five minutes after now (`future_record`); the subjects follow the rules of a `sub` and the
//!   reasons of revocations those of the HTTP API (`bad_lease`);
//! - no lease is live now (`live_leases`), and
//!   no approval is pending (`pending_approvals`) or granted (`granted_approvals`) that has not
//!   expired;
//! - every key that signed a retained checkpoint or anchor is in `--jwks`, which holds public
//!   keys only (`keys_missing`); the retained chain verifies under it, from its genesis or its
//!   newest anchor, every checkpoint and anchor, with its head signed (`source_unverified`).
//!
//! The `--jwks` keys are the operator's statement of which keys signed the source; the source
//! never names its own keys.
//!
//! **What is copied.** The retained chain, as stored, into the tenant's chain tables as an
//! imported chain (`chain_meta` version 1, [`crate::AuditChainsIn::chain_import`]'s form);
//! the leases with their bindings, subjects, resources, `cnf`, hop limits and run labels; the
//! approvals; the budget counters and charges; the open notices; the export cursors, as the
//! tenant's. Each row gets the tenant; approvals and notices get new positions and ids in the
//! target, in the source's order. Not copied: per-user windows, span indexes, replay markers,
//! MCP sessions (keyed to the source's store), console tables, budget keys, the DPoP marker.
//! Nor the key history (`key_history`): its rows speak of where another server's keys were, and
//! the import pins the keys that signed the chain itself. The report says how many rows stay
//! behind ([`ImportedRows::key_history_left`]).
//!
//! **The delegated token keys** (`delegated_keys`) are not copied either: their certificates
//! name the source's issuer and the tenant `default`, so the target could not trust one, and
//! no token of the source verifies there anyway. But the source's audit records name each
//! certificate by its digest only. So the rows go to a file the operator names
//! ([`TenantImport::delegated_keys_out`]), to be kept with the audit log, and a source that has
//! such rows is refused without one (`delegated_keys`).
//!
//! **One transaction** on the target: the checks of the target, the copy, then, read back in
//! the same transaction, each copied table's digest, the tenant chain's signed verify, the
//! triggers, and the source unchanged; then the marker, and the commit (a dry run rolls back).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use attenuo_core::display_text::{reason_problem, MAX_REASON};
use attenuo_core::TenantId;
use attenuo_token::subject::check_subject;
use time::OffsetDateTime;
use uuid::Uuid;

use super::{TenantImportMarker, IMPORT_MARKER_DONE, IMPORT_MARKER_MAX};
use crate::chain::ChainRef;
use crate::chains::ChainImport;
use crate::checkpoint::{CheckpointKeys, SignedVerifyReport};
use crate::enable::{shown_text, EnableCommandError};
use crate::error::AuditError;
#[cfg(feature = "postgres")]
use crate::postgres::PostgresConfig;
use crate::sqlite::import_source::Source;
use crate::store_copy::digest::{Digester, TableDigest, Value};
use crate::store_copy::{ImportError, TableSpec, AUDIT, TABLES};

/// The rows a table of the source may give by default.
pub const DEFAULT_MAX_ROWS: u64 = 50_000_000;

/// How far ahead of now a record, checkpoint, anchor or revocation of the source may be timed.
pub const FUTURE_SLACK: time::Duration = time::Duration::minutes(5);

/// The line printed after a dry run and after an import (the tenancy design, section 8).
pub const TOKENS_NOTE: &str =
    "tokens of the source do not verify at the tenant: agents must get new tokens from \
     /t/<TENANT>/token";

/// The refusal codes, each with nothing written.
pub mod codes {
    /// `--as` is not a tenant name.
    pub const BAD_NAME: &str = "bad_name";
    /// A server holds the source or the target.
    pub const IN_USE: &str = "in_use";
    /// The source served tenants.
    pub const SOURCE_HAS_TENANTS: &str = "source_has_tenants";
    /// The source holds delegated token keys, and no file to write their rows to is named, or
    /// the one named cannot be made or holds something else.
    pub const DELEGATED_KEYS: &str = "delegated_keys";
    /// The source's single-writer latch closed.
    pub const LATCHED: &str = "latched";
    /// The source holds a live lease.
    pub const LIVE_LEASES: &str = "live_leases";
    /// The source holds more rows than allowed.
    pub const TOO_LARGE: &str = "too_large";
    /// A record of the source is not one a single-tenant store writes.
    pub const BAD_RECORD: &str = "bad_record";
    /// The subject of a lease, or the reason of its revocation, breaks the rules for one.
    pub const BAD_LEASE: &str = "bad_lease";
    /// A record, checkpoint, anchor or revocation is timed in the future.
    pub const FUTURE_RECORD: &str = "future_record";
    /// The source holds a pending approval.
    pub const PENDING_APPROVALS: &str = "pending_approvals";
    /// The source holds a granted approval that has not expired: a call could still use it.
    pub const GRANTED_APPROVALS: &str = "granted_approvals";
    /// The source's chain does not verify under the keys given.
    pub const SOURCE_UNVERIFIED: &str = "source_unverified";
    /// The target is not enabled for tenancy.
    pub const TARGET_NOT_ENABLED: &str = "target_not_enabled";
    /// The target holds something of the tenant.
    pub const TENANT_EXISTS: &str = "tenant_exists";
    /// The tenant's name is retired.
    pub const TENANT_NAME_RETIRED: &str = "tenant_name_retired";
    /// A key that signed the source is not given, or a private key is given.
    pub const KEYS_MISSING: &str = "keys_missing";
    /// A key of the source is a key of the target.
    pub const KEY_SHARED: &str = "key_shared";
    /// An id of a copied row exists in the target.
    pub const UUID_COLLISION: &str = "uuid_collision";
    /// An open notice's event id exists in the target.
    pub const EVENT_ID_COLLISION: &str = "event_id_collision";
    /// The target's schema is not this build's.
    pub const SCHEMA_NOT_CURRENT: &str = "schema_not_current";
    /// The keys given are not a JWK Set of Ed25519 public keys.
    pub const JWKS_INVALID: &str = "jwks_invalid";
    /// The source or the target file is on a network filesystem.
    pub const NETWORK_FILESYSTEM: &str = crate::enable::REFUSED_NETWORK_FILESYSTEM;
    /// The platform key of the servers' config is not the one the target's platform chain was
    /// started with: the config is another deployment's.
    pub const CONFIG_MISMATCH: &str = "config_mismatch";
    /// The Postgres login does not have the rights of the role that owns the target's tables.
    pub const NOT_OWNER: &str = crate::enable::REFUSED_NOT_OWNER;
    /// The command's statements ran on more than one Postgres session (a pooler).
    pub const SESSION_MOVED: &str = crate::enable::REFUSED_SESSION_MOVED;
    /// The operator name is not allowed.
    pub const OPERATOR_INVALID: &str = "operator_invalid";
}

/// What `attenuo tenant import` is asked to do.
#[derive(Debug, Clone)]
pub struct TenantImport {
    /// `--as`: the tenant the source becomes, as given.
    pub tenant: String,
    /// `--from`: the stopped single-tenant server's SQLite file.
    pub source: PathBuf,
    /// `--jwks`: the source's public keys, retired ones too.
    pub jwks: serde_json::Value,
    /// `--operator`.
    pub operator: String,
    /// Make every check and write nothing.
    pub dry_run: bool,
    /// Where the rows of the source's delegated token keys go (module docs), one JSON object of
    /// the row's columns in each line. It is made only when the source has such rows, and is
    /// not written over: one that is there is taken when it holds these very rows, as it does
    /// when the command is run again, and refused otherwise. It holds public keys and
    /// certificates, nothing secret. An import that did not happen leaves none it made.
    pub delegated_keys_out: Option<PathBuf>,
    /// The rows a table of the source may give.
    pub max_rows: u64,
    /// Now, as the marker records it and the time checks take it.
    pub at: OffsetDateTime,
    /// Key ids the target's configuration holds, each with what holds it (its `[issuer]`
    /// key, the platform key, a tenant's keys): a key of the source among them is refused
    /// (`key_shared`). The store's own rows are read for the keys that signed them too.
    pub held_kids: BTreeMap<String, String>,
    /// The key ids of the platform chain in the configuration `held_kids` was read from. The
    /// key the target's platform chain was started with must be among them, as a server's
    /// start demands (`config_mismatch`); `None` compares nothing, for a caller with no
    /// configuration.
    pub platform_kids: Option<BTreeSet<String>>,
    /// The record format this build reads ([`crate::READER_VERSION`] outside the tests).
    pub reader: u32,
}

impl TenantImport {
    /// An import of `source` as `tenant`, under `jwks`, by `operator`, now.
    pub fn new(
        tenant: impl Into<String>,
        source: impl Into<PathBuf>,
        jwks: serde_json::Value,
        operator: impl Into<String>,
        at: OffsetDateTime,
    ) -> Self {
        Self {
            tenant: tenant.into(),
            source: source.into(),
            jwks,
            operator: operator.into(),
            dry_run: false,
            delegated_keys_out: None,
            max_rows: DEFAULT_MAX_ROWS,
            at,
            held_kids: BTreeMap::new(),
            platform_kids: None,
            reader: crate::log::READER_VERSION,
        }
    }
}

/// Where the source goes.
#[derive(Debug, Clone, Copy)]
pub enum TenantImportTarget<'a> {
    /// A stopped server's SQLite file, enabled for tenancy.
    Sqlite(&'a Path),
    /// A Postgres schema enabled for tenancy, logged in as its owner, every node stopped.
    /// In a build with the `postgres` feature.
    #[cfg(feature = "postgres")]
    Postgres(&'a PostgresConfig),
}

/// What an import copies from its source: the retained chain, and the rows of each table with
/// the digest the target's copy was held to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedRows {
    /// The records of the chain.
    pub entries: u64,
    /// Its checkpoints.
    pub checkpoints: u64,
    /// Its prune anchors.
    pub anchors: u64,
    /// The last seq its newest prune anchor covers: the records up to it are gone from the
    /// source and are not copied.
    pub pruned_through: Option<u64>,
    /// The other tables, by their names in the target.
    pub tables: Vec<TableDigest>,
    /// The rows of the source's delegated token keys, which are not copied and go to the file
    /// [`TenantImport::delegated_keys_out`] names.
    pub delegated_keys: u64,
    /// The rows of the source's key history, which are not copied: they speak of the keys of
    /// another server, and the import pins the keys that signed the chain itself.
    pub key_history_left: u64,
}

/// What the import did, with the marker and what the source gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TenantImportReport {
    /// Copied and committed, with the marker as stored.
    Imported(Box<TenantImportMarker>, ImportedRows),
    /// Every check and the copy passed, and were rolled back: nothing was written.
    DryRun(Box<TenantImportMarker>, ImportedRows),
    /// The same source was imported as this tenant already (its marker and digest): nothing
    /// was written.
    Already(Box<TenantImportMarker>, ImportedRows),
}

/// The line a dry run prints in place of the config lines.
pub const DRY_RUN_PIN_NOTE: &str =
    "the [tenancy.imports.<TENANT>] lines are known only after the import: its marker holds the \
     time of the import and the ids of the records to come";

/// The line before the config lines of an import.
pub const PIN_NOTE: &str =
    "add these lines to the platform's config on every node before it starts: without them the \
     tenant is not served";

impl TenantImportReport {
    /// What the output ends with, for the import into `tenant`: [`PIN_NOTE`] and the exact
    /// config lines that pin the marker, or [`DRY_RUN_PIN_NOTE`] after a dry run.
    pub fn pin_lines(&self, tenant: &TenantId) -> Vec<String> {
        match self {
            Self::Imported(marker, _) | Self::Already(marker, _) => {
                std::iter::once(PIN_NOTE.to_owned())
                    .chain(marker.config_lines(tenant))
                    .collect()
            }
            Self::DryRun(..) => vec![DRY_RUN_PIN_NOTE.to_owned()],
        }
    }
}

/// Why the import did not happen.
#[derive(Debug)]
pub enum TenantImportError {
    /// A check refused; nothing was written. Exit code 2.
    Refused {
        /// The check's code ([`codes`], or a code of the source's reader).
        code: &'static str,
        /// What was found, and what to do.
        detail: String,
    },
    /// It failed after it began writing; the transaction was rolled back and nothing is kept.
    /// Exit code 3.
    Failed(AuditError),
    /// The commit failed or its answer was lost: its outcome is not known. Run it again: the
    /// marker answers. Exit code 4.
    NotConfirmed(String),
    /// Any other error, before anything was written. Exit code 1.
    Error(AuditError),
}

impl TenantImportError {
    /// The command's exit code: 2 refused, 3 failed after it began writing, 4 commit not
    /// confirmed, 1 any other error.
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Refused { .. } => 2,
            Self::Failed(_) => 3,
            Self::NotConfirmed(_) => 4,
            Self::Error(_) => 1,
        }
    }

    /// The code of a refusal.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::Refused { code, .. } => Some(code),
            _ => None,
        }
    }

    /// A refusal. The source is hostile and its text reaches `detail` (a key id, an id, a
    /// decode error): every control character and every character that does not show is
    /// escaped and the text is cut ([`shown_text`]), so a detail is one line of bounded length
    /// wherever it is shown.
    pub(crate) fn refused(code: &'static str, detail: impl Into<String>) -> Self {
        Self::Refused {
            code,
            detail: shown_text(detail.into()),
        }
    }
}

/// The longest refusal detail, and the longest text of any other error, in characters.
#[cfg(test)]
pub(crate) use crate::enable::DETAIL_MAX;

/// A value of the source as a detail shows it: quoted and escaped, at most 64 characters.
fn shown(value: &str) -> String {
    format!("{:?}", value.chars().take(64).collect::<String>())
}

/// The text of a store's error can hold what the source or the database chose (a database's
/// error may quote a value of the source), so it is shown as a refusal's detail is
/// (`shown_text`), whatever the kind; the error itself is kept as it is.
impl std::fmt::Display for TenantImportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused { code, detail } => write!(f, "{code}: {}", shown_text(detail)),
            Self::Failed(e) => write!(
                f,
                "the import failed and nothing was kept: {}",
                shown_text(e)
            ),
            Self::NotConfirmed(d) => write!(f, "commit not confirmed: {}", shown_text(d)),
            Self::Error(e) => f.write_str(&shown_text(e)),
        }
    }
}

impl std::error::Error for TenantImportError {}

impl From<AuditError> for TenantImportError {
    fn from(e: AuditError) -> Self {
        Self::Error(e)
    }
}

impl From<EnableCommandError> for TenantImportError {
    /// An error of the checks both offline commands make of a target.
    fn from(e: EnableCommandError) -> Self {
        match e {
            EnableCommandError::Refused { code, detail } => Self::refused(code, detail),
            EnableCommandError::NotConfirmed(detail) => Self::NotConfirmed(detail),
            EnableCommandError::Failed(e) => Self::Error(e),
        }
    }
}

impl From<ImportError> for TenantImportError {
    fn from(e: ImportError) -> Self {
        match e {
            // A file that served tenants is not a single-tenant store.
            ImportError::Refused { code, detail }
                if [
                    crate::enable::TENANT_ROWS_WITHOUT_TENANCY,
                    crate::enable::TENANCY_MARKER_MISMATCH,
                    crate::enable::TENANCY_RECORDS_MISMATCH,
                    crate::tenant_import::TENANT_IMPORT_MISMATCH,
                    crate::tenant_import::TENANT_IMPORT_UNRECORDED,
                ]
                .contains(&code) =>
            {
                Self::refused(codes::SOURCE_HAS_TENANTS, detail)
            }
            ImportError::Refused { code, detail } => Self::refused(code, detail),
            ImportError::Failed(e) => Self::Error(e),
            other => Self::Error(AuditError::Storage(other.to_string())),
        }
    }
}

/// One table copied from the source: the source's spec, the target table, the columns of the
/// spec not copied (the tenant, which the copy sets, and an identity the target numbers), and
/// the rows kept.
pub(crate) struct Copied {
    /// The source's table.
    pub(crate) spec: &'static TableSpec,
    /// The target's table: the same, but for the export cursors.
    pub(crate) target: &'static str,
    /// Columns of `spec` that are not copied.
    pub(crate) skip: &'static [&'static str],
    /// The `WHERE` clause of the source's rows kept, or nothing.
    pub(crate) filter: &'static str,
    /// The column whose values must be new to the target, under any tenant (`uuid_collision`
    /// or, for the notices, `event_id_collision`).
    pub(crate) unique: Option<&'static str>,
}

impl Copied {
    /// The columns copied, in the spec's order.
    pub(crate) fn columns(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.spec
            .columns
            .iter()
            .map(|(c, _)| *c)
            .filter(|c| *c != "tenant" && !self.skip.contains(c))
    }

    /// The values copied of a row of `spec`.
    pub(crate) fn project(&self, values: Vec<Value>) -> Vec<Value> {
        self.spec
            .columns
            .iter()
            .zip(values)
            .filter(|((c, _), _)| *c != "tenant" && !self.skip.contains(c))
            .map(|(_, v)| v)
            .collect()
    }

    /// The order the target reads the copied rows back in, the same as the source's.
    pub(crate) fn order(&self) -> &'static str {
        match self.target {
            "approvals" => "position",
            "notice_outbox" => "id",
            "tenant_export_cursors" => "name",
            _ => self.spec.sqlite_order,
        }
    }
}

fn spec(name: &str) -> &'static TableSpec {
    TABLES
        .iter()
        .find(|t| t.name == name)
        .expect("a copied table has its spec")
}

/// The tables copied, in the order they are written.
pub(crate) fn copied() -> &'static [Copied] {
    static COPIED: std::sync::OnceLock<Vec<Copied>> = std::sync::OnceLock::new();
    COPIED.get_or_init(|| {
        let plain = |name: &'static str, unique: Option<&'static str>| Copied {
            spec: spec(name),
            target: spec(name).name,
            skip: &[],
            filter: "",
            unique,
        };
        vec![
            plain("leases", Some("id")),
            plain("lease_bindings", Some("id")),
            plain("lease_subjects", Some("id")),
            plain("lease_resources", Some("id")),
            plain("lease_cnf", Some("id")),
            plain("hop_limits", Some("lease")),
            plain("run_labels", Some("chain_id")),
            Copied {
                skip: &["position"],
                ..plain("approvals", Some("id"))
            },
            plain("budget_counters", Some("lease")),
            plain("budget_charges", Some("decision_id")),
            Copied {
                skip: &["id"],
                filter: "WHERE delivered_at IS NULL AND given_up_at IS NULL",
                ..plain("notice_outbox", Some("event_id"))
            },
            Copied {
                target: "tenant_export_cursors",
                ..plain("audit_export_cursors", None)
            },
        ]
    })
}

/// The tables of the source a tenant's rows may be in, beyond those copied: every one must
/// hold the default tenant's rows only.
const OTHER_TENANT_TABLES: &[&str] = &[
    "lease_sessions",
    "run_spans",
    "run_span_counts",
    "user_windows",
    "user_window_charges",
    "used_credentials",
    DELEGATED_KEYS,
    "key_history",
];

/// The table of the delegated token keys.
const DELEGATED_KEYS: &str = "delegated_keys";

/// The source, read and checked, and what the copy writes.
pub(crate) struct Prepared {
    pub(crate) tenant: TenantId,
    pub(crate) source: Source,
    pub(crate) import: ChainImport,
    pub(crate) chain: ChainRef,
    /// The source's keys (those `--jwks` gives that signed a retained row), unmarked: the
    /// verify of the copy is the source's.
    pub(crate) keys: CheckpointKeys,
    /// The source's verify report.
    pub(crate) report: SignedVerifyReport,
    /// The digest of each copied table of the source, in [`copied`]'s order.
    pub(crate) digests: Vec<TableDigest>,
    /// The rows of the source's delegated token keys.
    pub(crate) delegated_keys: u64,
    /// The values of each [`Copied::unique`] column, per table, in [`copied`]'s order.
    pub(crate) unique: Vec<Vec<String>>,
    /// The rows of the source's key history, which stay behind.
    pub(crate) key_history_left: u64,
    /// The marker to write.
    pub(crate) marker: TenantImportMarker,
    pub(crate) dry_run: bool,
    pub(crate) held_kids: BTreeMap<String, String>,
    pub(crate) platform_kids: Option<BTreeSet<String>>,
    pub(crate) reader: u32,
}

impl std::fmt::Debug for Prepared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Prepared")
            .field("tenant", &self.tenant)
            .finish_non_exhaustive()
    }
}

/// Import as `ask` says into `target` (module docs).
///
/// # Errors
///
/// [`TenantImportError::Refused`] for each check, with nothing written;
/// [`TenantImportError::Failed`] after the copy began (rolled back);
/// [`TenantImportError::NotConfirmed`] for a commit whose outcome is not known;
/// [`TenantImportError::Error`] otherwise.
pub fn tenant_import(
    target: TenantImportTarget<'_>,
    ask: &TenantImport,
) -> Result<TenantImportReport, TenantImportError> {
    let prepared = prepare(ask)?;
    // Before the copy: once it is committed nobody may look at the source again.
    let written = match &ask.delegated_keys_out {
        Some(path) => write_delegated_keys(&prepared.source, path, ask.dry_run)?,
        None => None,
    };
    let done = match target {
        TenantImportTarget::Sqlite(path) => crate::sqlite::tenant_import_into(path, prepared),
        #[cfg(feature = "postgres")]
        TenantImportTarget::Postgres(config) => {
            crate::postgres::tenant_import_into(config, prepared)
        }
    };
    match (&done, written) {
        // With a commit that may have happened the file stays.
        (Ok(_) | Err(TenantImportError::NotConfirmed(_)), _) | (Err(_), None) => {}
        (Err(_), Some(path)) => {
            if let Err(error) = std::fs::remove_file(path) {
                tracing::warn!(%error, "the file of the delegated token keys was not removed");
            }
        }
    }
    done
}

/// Refuse a source that holds delegated token keys, withdrawn and ended ones too, when `out`
/// names no file for them. How many it holds.
fn refuse_delegated_keys(source: &Source, out: Option<&Path>) -> Result<u64, TenantImportError> {
    let rows = source.count(spec(DELEGATED_KEYS))?;
    if rows == 0 || out.is_some() {
        return Ok(rows);
    }
    Err(TenantImportError::refused(
        codes::DELEGATED_KEYS,
        format!(
            "the source holds {rows} certificate(s) of delegated token keys. They are not \
             copied, because they are for the source's issuer; its audit records name them by a \
             digest only. Name a file to write them to (--delegated-keys-out), and keep it with \
             the audit log"
        ),
    ))
}

/// Write the rows of the source's delegated token keys to the new file `path`, synced to disk:
/// `path`, or `None` when this call made no file, because there is no row, for a dry run, or
/// because the file holds these rows already.
fn write_delegated_keys<'a>(
    source: &Source,
    path: &'a Path,
    dry_run: bool,
) -> Result<Option<&'a Path>, TenantImportError> {
    use std::io::{Read as _, Write as _};
    let refused = |why: String| {
        TenantImportError::refused(
            codes::DELEGATED_KEYS,
            format!(
                "the file for the delegated token keys, {}, {why}",
                path.display()
            ),
        )
    };
    let failed = |e: std::io::Error| refused(format!("cannot be written: {e}"));
    if source.count(spec(DELEGATED_KEYS))? == 0 {
        return Ok(None);
    }
    // One that is there: what an import that was not confirmed left, or somebody's own.
    match std::fs::symlink_metadata(path) {
        Ok(there) => {
            let mut same = there.is_file();
            if same {
                let file = std::fs::File::open(path).map_err(failed)?;
                let mut file = std::io::BufReader::new(file);
                let mut held = Vec::new();
                each_delegated_key(source, |line| {
                    held.resize(line.len(), 0);
                    same = same && file.read_exact(&mut held).is_ok() && held == line;
                    Ok(())
                })?
                .map_err(failed)?;
                same = same && file.read(&mut [0]).map_err(failed)? == 0;
            }
            return if same {
                Ok(None)
            } else {
                Err(refused(
                    "is there already and does not hold the certificates of this source: name \
                     another"
                        .to_owned(),
                ))
            };
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(failed(e)),
    }
    if dry_run {
        return Ok(None);
    }
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(failed)?;
    let mut out = std::io::BufWriter::new(file);
    let write = |out: &mut std::io::BufWriter<std::fs::File>| -> Result<(), TenantImportError> {
        each_delegated_key(source, |line| out.write_all(line))?.map_err(failed)?;
        out.flush().map_err(failed)?;
        out.get_ref().sync_all().map_err(failed)?;
        // The name of the file too.
        #[cfg(unix)]
        {
            let dir = path.parent().filter(|p| !p.as_os_str().is_empty());
            std::fs::File::open(dir.unwrap_or(Path::new(".")))
                .and_then(|d| d.sync_all())
                .map_err(failed)?;
        }
        Ok(())
    };
    let done = write(&mut out);
    drop(out);
    if done.is_err() {
        // It is this call's own file.
        let _ = std::fs::remove_file(path);
    }
    done.map(|()| Some(path))
}

/// `f` over the line of each row of the source's delegated token keys, its newline included,
/// until `f` fails: the inner result is `f`'s.
fn each_delegated_key(
    source: &Source,
    mut f: impl FnMut(&[u8]) -> std::io::Result<()>,
) -> Result<std::io::Result<()>, ImportError> {
    let spec = spec(DELEGATED_KEYS);
    let mut done = Ok(());
    source.rows(spec, |values| {
        if done.is_ok() {
            done = f(format!("{}\n", row_json(spec, values)).as_bytes());
        }
        Ok(())
    })?;
    Ok(done)
}

/// A row of `spec` as a JSON object of its columns, the texts as stored.
fn row_json(spec: &TableSpec, values: Vec<Value>) -> serde_json::Value {
    let columns = spec.columns.iter().map(|(c, _)| (*c).to_owned());
    let values = values.into_iter().map(|v| match v {
        Value::Null => serde_json::Value::Null,
        Value::Int(n) => n.into(),
        Value::Text(t) => t.into(),
        Value::Blob(b) => hex::encode(b).into(),
    });
    serde_json::Value::Object(columns.zip(values).collect())
}

/// The checks of the source, before the target is opened (module docs).
pub(crate) fn prepare(ask: &TenantImport) -> Result<Prepared, TenantImportError> {
    let tenant = TenantId::parse(&ask.tenant).map_err(|e| {
        TenantImportError::refused(
            codes::BAD_NAME,
            format!("the name given is not a tenant name: {e}"),
        )
    })?;
    crate::enable::check_operator(&ask.operator).map_err(|_| {
        TenantImportError::refused(
            codes::OPERATOR_INVALID,
            "an operator name is 1 to 64 characters of a-z, 0-9, '.', '_' and '-'",
        )
    })?;
    let given = given_keys(&ask.jwks)?;
    let source = Source::open(&ask.source, ask.reader)?;
    refuse_tenants(&source)?;
    let delegated_keys = refuse_delegated_keys(&source, ask.delegated_keys_out.as_deref())?;
    refuse_too_large(&source, ask.max_rows)?;
    let import = read_chain(&source, ask.at)?;
    refuse_live(&source, ask.at)?;
    // The keys that signed what is retained; each must be given.
    let signed: BTreeSet<String> = source
        .checkpoints
        .iter()
        .map(|c| c.kid.clone())
        .chain(source.anchors.iter().map(|a| a.anchor.kid.clone()))
        .collect();
    let missing: Vec<String> = signed
        .iter()
        .filter(|k| !given.contains(k))
        .take(10)
        .map(|k| shown(k))
        .collect();
    if !missing.is_empty() {
        return Err(TenantImportError::refused(
            codes::KEYS_MISSING,
            format!(
                "the keys given lack the key ids that signed a retained checkpoint or anchor of \
                 the source: {}",
                missing.join(", ")
            ),
        ));
    }
    let jwks = public_jwks(&ask.jwks, &signed);
    let keys = CheckpointKeys::from_jwks(&jwks)
        .map_err(|e| TenantImportError::refused(codes::JWKS_INVALID, e.to_string()))?;
    let report = source.verify(&keys)?;
    if !report.ok {
        return Err(TenantImportError::refused(
            codes::SOURCE_UNVERIFIED,
            format!("the source's audit chain does not verify under the keys given: {report:?}"),
        ));
    }
    let (_, chain) = crate::chains::check_import(&tenant, &import, &keys)
        .map_err(|e| TenantImportError::refused(codes::SOURCE_UNVERIFIED, e.to_string()))?;
    let head_seq = source.head()?.map_or(source.floor, |(s, _)| s);
    let (digests, unique) = digest_copied(&source, head_seq)?;
    let head = import
        .entries
        .last()
        .map(|e| (e.seq, e.entry_hash.clone()))
        .ok_or_else(|| {
            TenantImportError::refused(codes::SOURCE_UNVERIFIED, "the source holds no record")
        })?;
    let marker = TenantImportMarker {
        state: IMPORT_MARKER_DONE.to_owned(),
        source_head_seq: head.0,
        source_head_hash: head.1,
        source_digest: source_digest(&import, &digests),
        source_kids: signed.into_iter().collect(),
        source_jwks: jwks,
        operator: ask.operator.clone(),
        at: ask.at,
        tenant_record_id: Uuid::new_v4(),
        platform_record_id: Uuid::new_v4(),
    };
    if marker.to_text().len() > IMPORT_MARKER_MAX {
        return Err(TenantImportError::refused(
            codes::TOO_LARGE,
            format!(
                "the source was signed by {} keys: its import marker would be larger than {} \
                 bytes",
                marker.source_kids.len(),
                IMPORT_MARKER_MAX
            ),
        ));
    }
    let key_history_left = source.count(spec("key_history"))?;
    // Last, since the way out can be a long wait at the source.
    check_leases(&source)?;
    Ok(Prepared {
        tenant,
        source,
        import,
        chain,
        keys,
        report,
        digests,
        delegated_keys,
        unique,
        key_history_left,
        marker,
        dry_run: ask.dry_run,
        held_kids: ask.held_kids.clone(),
        platform_kids: ask.platform_kids.clone(),
        reader: ask.reader,
    })
}

/// The keys `jwks` holds: public Ed25519 keys only.
fn given_keys(jwks: &serde_json::Value) -> Result<CheckpointKeys, TenantImportError> {
    let private = jwks
        .get("keys")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|l| l.iter().any(|k| k.get("d").is_some()));
    if private {
        return Err(TenantImportError::refused(
            codes::KEYS_MISSING,
            "the keys given hold a private key: give the public keys only (the JWK Set the \
             source server published)",
        ));
    }
    let keys = CheckpointKeys::from_jwks(jwks)
        .map_err(|e| TenantImportError::refused(codes::JWKS_INVALID, e.to_string()))?;
    if keys.is_empty() {
        return Err(TenantImportError::refused(
            codes::JWKS_INVALID,
            "the keys given hold no Ed25519 key",
        ));
    }
    Ok(keys)
}

/// The public JWK Set of the keys of `jwks` named in `kids`, each with its `kty`, `crv`,
/// `kid` and `x` only, in `kid` order.
fn public_jwks(jwks: &serde_json::Value, kids: &BTreeSet<String>) -> serde_json::Value {
    let mut keys: Vec<serde_json::Value> = jwks
        .get("keys")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter(|k| {
            k.get("kty").and_then(serde_json::Value::as_str) == Some("OKP")
                && k.get("crv").and_then(serde_json::Value::as_str) == Some("Ed25519")
        })
        .filter_map(|k| {
            let kid = k.get("kid")?.as_str()?;
            let x = k.get("x")?.as_str()?;
            kids.contains(kid)
                .then(|| serde_json::json!({"kty": "OKP", "crv": "Ed25519", "kid": kid, "x": x}))
        })
        .collect();
    keys.sort_by(|a, b| a["kid"].as_str().cmp(&b["kid"].as_str()));
    keys.dedup_by(|a, b| a["kid"] == b["kid"]);
    serde_json::json!({ "keys": keys })
}

/// Refuse a source that served tenants (`source_has_tenants`).
fn refuse_tenants(source: &Source) -> Result<(), TenantImportError> {
    let tenants = |why: String| Err(TenantImportError::refused(codes::SOURCE_HAS_TENANTS, why));
    if source.tenancy_marker.is_some() {
        return tenants("the source holds a tenancy marker: it served tenants".into());
    }
    if !source.chains.is_empty() || !source.import_markers.is_empty() {
        return tenants("the source holds a chain other than the default".into());
    }
    for name in copied()
        .iter()
        .map(|c| c.spec.name)
        .chain(OTHER_TENANT_TABLES.iter().copied())
    {
        let spec = spec(name);
        if !spec.columns.iter().any(|(c, _)| *c == "tenant") {
            continue;
        }
        let mut other = false;
        source.rows_where(
            spec,
            "WHERE tenant IS NOT 'default' COLLATE BINARY",
            &[],
            |_| {
                other = true;
                Ok(())
            },
        )?;
        if other {
            return tenants(format!(
                "table {name} holds a row of a tenant other than the default"
            ));
        }
    }
    Ok(())
}

/// Refuse a table of the source with more rows than `max` (`too_large`).
fn refuse_too_large(source: &Source, max: u64) -> Result<(), TenantImportError> {
    let written = [&AUDIT, spec(DELEGATED_KEYS)];
    for spec in copied().iter().map(|c| c.spec).chain(written) {
        let n = source.count(spec)?;
        if n > max {
            return Err(TenantImportError::refused(
                codes::TOO_LARGE,
                format!(
                    "table {} of the source holds {n} rows, more than the {max} allowed",
                    spec.name
                ),
            ));
        }
    }
    Ok(())
}

fn rfc3339(at: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(at, &time::format_description::well_known::Rfc3339).ok()
}

/// The retained chain of the source, each record checked (`bad_record`, `future_record`).
fn read_chain(source: &Source, now: OffsetDateTime) -> Result<ChainImport, TenantImportError> {
    let late = now + FUTURE_SLACK;
    let future = |what: String| {
        Err(TenantImportError::refused(
            codes::FUTURE_RECORD,
            format!("{what} is timed more than five minutes after now: check the clocks"),
        ))
    };
    let bad = |what: String| Err(TenantImportError::refused(codes::BAD_RECORD, what));
    // What the Postgres store refuses of a row, and records of a later format.
    let head_seq = source.head()?.map_or(source.floor, |(s, _)| s);
    source.rows(&AUDIT, |values| {
        crate::store_copy::row_check(&AUDIT, &values, head_seq)?;
        crate::store_copy::format_check(&values, source.min_reader_version)
    })?;
    let mut entries = Vec::new();
    let mut ids = BTreeSet::new();
    for e in source.entries_in(None, source.floor) {
        let e = match e {
            Ok(e) => e,
            Err(err) => return bad(format!("a record of the source does not decode: {err}")),
        };
        if e.record.tenant.is_some() {
            return bad(format!(
                "the record at seq {} names a tenant, which no record of a single-tenant store \
                 does",
                e.seq
            ));
        }
        if e.format_version() != attenuo_core::RECORD_FORMAT_FIRST {
            return bad(format!(
                "the record at seq {} is of a record format past the first",
                e.seq
            ));
        }
        if !ids.insert(e.record.id) {
            return bad(format!(
                "the record at seq {} has the id of an earlier record",
                e.seq
            ));
        }
        if e.record.at > late {
            return future(format!("the record at seq {}", e.seq));
        }
        entries.push(e);
    }
    for cp in &source.checkpoints {
        match rfc3339(&cp.at) {
            Some(t) if t > late => return future(format!("the checkpoint at seq {}", cp.seq)),
            Some(_) => {}
            None => return bad(format!("the checkpoint at seq {} has no time", cp.seq)),
        }
    }
    for a in &source.anchors {
        match rfc3339(&a.anchor.at) {
            Some(t) if t > late => {
                return future(format!("the anchor through seq {}", a.anchor.through_seq))
            }
            Some(_) => {}
            None => {
                return bad(format!(
                    "the anchor through seq {} has no time",
                    a.anchor.through_seq
                ))
            }
        }
    }
    let import = ChainImport {
        entries,
        checkpoints: source.checkpoints.clone(),
        anchors: source.anchors.clone(),
    };
    Ok(import)
}

/// The most characters of a lease id: a UUID has 36.
const MAX_LEASE_ID: usize = 64;

/// Whether `id` can be a lease's: 1 to [`MAX_LEASE_ID`] letters, digits, `-` and `_`. attenuo
/// makes UUIDs; the rule is wider, and what it takes is one segment of a path as it is written.
fn lease_id_ok(id: &str) -> bool {
    (1..=MAX_LEASE_ID).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Check what the source's leases say of themselves: the subject by the rules of a `sub`
/// ([`check_subject`]) and the reason of a revocation by those of the HTTP API
/// ([`reason_problem`]) (`bad_lease`). An older attenuo and the dev mint took others, so such a
/// store is no sign of a change by hand. A subject under the reserved prefix `urn:attenuo:` is
/// taken, since the import makes no credential of it. The times are checked with the live leases
/// ([`refuse_live`]), the ids where they are gathered ([`digest_copied`]).
fn check_leases(source: &Source) -> Result<(), TenantImportError> {
    let text = |v: &[Value], spec: &TableSpec, column: &str| {
        let i = spec.columns.iter().position(|(c, _)| *c == column)?;
        match &v[i] {
            Value::Text(t) => Some(t.clone()),
            _ => None,
        }
    };
    let refused = |detail: String| {
        Err(ImportError::Refused {
            code: codes::BAD_LEASE,
            detail,
        })
    };
    let leases = spec("leases");
    source.rows(leases, |v| {
        match text(&v, leases, "revoke_reason").and_then(|r| reason_problem(&r)) {
            Some(problem) => refused(format!(
                "the reason of the revocation of lease {} {problem}: a reason is 1 to \
                 {MAX_REASON} characters, not all white space, with no control character and no \
                 invisible formatting character",
                shown(&text(&v, leases, "id").unwrap_or_default())
            )),
            None => Ok(()),
        }
    })?;
    let subjects = spec("lease_subjects");
    source.rows(subjects, |v| {
        let subject = text(&v, subjects, "subject").unwrap_or_default();
        check_subject(&subject).or_else(|rule| {
            refused(format!(
                "the subject of lease {} is refused: {rule}",
                shown(&text(&v, subjects, "id").unwrap_or_default())
            ))
        })
    })?;
    Ok(())
}

/// Refuse a lease live at `now` (`live_leases`), and an approval that has not expired and is
/// pending (`pending_approvals`) or granted and not used (`granted_approvals`). The import
/// brings history: nothing it copies can still be decided or used. The cutoff is the target's
/// now, never a time the source gives: a source whose clock was set back cannot hide a live
/// lease, and one whose records are timed ahead cannot make a live lease look ended. A lease's
/// end and revocation must be RFC 3339 times (`bad_record`), the revocation at most
/// [`FUTURE_SLACK`] after now (`future_record`); an approval whose end is none counts as not
/// expired.
fn refuse_live(source: &Source, cutoff: OffsetDateTime) -> Result<(), TenantImportError> {
    let leases = spec("leases");
    let at = |name: &str| leases.columns.iter().position(|(c, _)| *c == name);
    let (expires, revoked) = (at("expires_at"), at("revoked_at"));
    let mut live = 0u64;
    let mut unreadable = None;
    let mut ahead = None;
    source.rows(leases, |v| {
        let revoked = match revoked.map(|i| &v[i]) {
            None | Some(Value::Null) => false,
            Some(Value::Text(t)) => match rfc3339(t) {
                Some(t) if t > cutoff + FUTURE_SLACK => {
                    ahead = at("id").map(|i| match &v[i] {
                        Value::Text(id) => shown(id),
                        _ => String::new(),
                    });
                    return Ok(());
                }
                Some(_) => true,
                None => {
                    unreadable = Some("a revocation");
                    return Ok(());
                }
            },
            Some(_) => {
                unreadable = Some("a revocation");
                return Ok(());
            }
        };
        let expires = expires.and_then(|i| match &v[i] {
            Value::Text(t) => Some(t.clone()),
            _ => None,
        });
        match expires.as_deref().map(rfc3339) {
            Some(Some(t)) => {
                if !revoked && t > cutoff {
                    live += 1;
                }
            }
            _ => unreadable = Some("an end"),
        }
        Ok(())
    })?;
    if let Some(what) = unreadable {
        return Err(TenantImportError::refused(
            codes::BAD_RECORD,
            format!("a lease of the source has {what} that is not an RFC 3339 time"),
        ));
    }
    if let Some(id) = ahead {
        return Err(TenantImportError::refused(
            codes::FUTURE_RECORD,
            format!(
                "the revocation of lease {id} is timed more than five minutes after now: check \
                 the clocks"
            ),
        ));
    }
    if live > 0 {
        return Err(TenantImportError::refused(
            codes::LIVE_LEASES,
            format!(
                "the source holds {live} live lease(s): revoke them, or let them end, with its \
                 server running; then stop it and import"
            ),
        ));
    }
    let approvals = spec("approvals");
    let col = |name: &str| approvals.columns.iter().position(|(c, _)| *c == name);
    let (state, ends) = (col("state"), col("expires_at"));
    let (mut pending, mut granted) = (0u64, 0u64);
    let mut unknown = false;
    source.rows(approvals, |v| {
        let text = |i: Option<usize>| match i.map(|i| &v[i]) {
            Some(Value::Text(t)) => Some(t.as_str()),
            _ => None,
        };
        // An approval counts until it ends, by the same cutoff as a lease.
        let open = || text(ends).and_then(rfc3339).is_none_or(|t| t > cutoff);
        match text(state) {
            Some("declined" | "consumed") => {}
            Some("pending") => pending += u64::from(open()),
            Some("granted") => granted += u64::from(open()),
            _ => unknown = true,
        }
        Ok(())
    })?;
    if unknown {
        return Err(TenantImportError::refused(
            codes::BAD_RECORD,
            "an approval of the source is in a state this build does not know",
        ));
    }
    if pending > 0 {
        return Err(TenantImportError::refused(
            codes::PENDING_APPROVALS,
            format!(
                "the source holds {pending} pending approval(s): decide them, or let them \
                 expire, with its server running; then stop it and import"
            ),
        ));
    }
    if granted > 0 {
        return Err(TenantImportError::refused(
            codes::GRANTED_APPROVALS,
            format!(
                "the source holds {granted} granted approval(s) that no call has used and that \
                 have not expired: let them expire, then import"
            ),
        ));
    }
    Ok(())
}

/// The columns of the copied tables that name a lease, by table (a `chain_id` is the lease of a
/// run's first hop). Each value has the form of an id ([`lease_id_ok`]) and is checked against
/// every lease of the target (any tenant's): a row that names another tenant's lease would share
/// that lease's counters, so it is refused as a collision (`uuid_collision`). Not here: the
/// `approval_id` of an open notice, which names an approval or a lease by the notice's kind, and
/// the ids inside a JSON value (an approval's chain, a notice's body, a record).
const LEASE_REFS: &[(&str, &str)] = &[
    ("leases", "parent"),
    ("lease_bindings", "id"),
    ("lease_subjects", "id"),
    ("lease_resources", "id"),
    ("lease_cnf", "id"),
    ("hop_limits", "lease"),
    ("approvals", "lease"),
    ("approvals", "chain_id"),
    ("budget_counters", "lease"),
    ("budget_charges", "lease"),
    ("run_labels", "chain_id"),
];

/// Refuse an export cursor past the head of the source's chain, in any of its positions
/// (`bad_value`): copied as the tenant's, it would skip the tenant's own records, and a prune
/// would delete them unexported. The Postgres store refuses it only at the insert.
fn cursor_check(values: &[Value], head_seq: u64) -> Result<(), ImportError> {
    let columns = spec("audit_export_cursors").columns;
    let name = match values.first() {
        Some(Value::Text(t)) => shown(t),
        _ => String::new(),
    };
    for column in ["delivered_seq", "last_sent_seq", "inflight_through"] {
        let Some(i) = columns.iter().position(|(c, _)| *c == column) else {
            continue;
        };
        if let Value::Int(seq) = values[i] {
            if u64::try_from(seq).map_or(true, |s| s > head_seq) {
                return Err(ImportError::Refused {
                    code: "bad_value",
                    detail: format!(
                        "audit_export_cursors {name}: {column} {seq} is past the head of the \
                         source's chain (seq {head_seq}); this store cannot be imported as it is"
                    ),
                });
            }
        }
    }
    Ok(())
}

/// The digest of each copied table of the source, and the values of its unique column. The list
/// of the leases table also holds every lease id another column names ([`LEASE_REFS`]). What is
/// no lease id ([`lease_id_ok`]) is refused in both places (`bad_record`).
#[allow(clippy::type_complexity)]
fn digest_copied(
    source: &Source,
    head_seq: u64,
) -> Result<(Vec<TableDigest>, Vec<Vec<String>>), TenantImportError> {
    let mut digests = Vec::new();
    let mut unique = Vec::new();
    let mut lease_refs = Vec::new();
    for c in copied() {
        let mut d = Digester::new(c.target);
        let mut ids = Vec::new();
        let position = |u: &str| c.spec.columns.iter().position(|(n, _)| *n == u);
        let at = c.unique.and_then(position);
        let refs: Vec<usize> = LEASE_REFS
            .iter()
            .filter(|(t, _)| *t == c.spec.name)
            .filter_map(|(_, col)| position(col))
            .collect();
        let leases = c.spec.name == "leases";
        let cursors = c.spec.name == "audit_export_cursors";
        let lease_id = |id: &str| {
            if lease_id_ok(id) {
                return Ok(());
            }
            Err(ImportError::Refused {
                code: codes::BAD_RECORD,
                detail: format!(
                    "{} of the source names the lease {}: attenuo writes no such id",
                    c.spec.name,
                    shown(id)
                ),
            })
        };
        source.rows_where(c.spec, c.filter, &[], |values| {
            crate::store_copy::row_check(c.spec, &values, head_seq)?;
            if cursors {
                cursor_check(&values, head_seq)?;
            }
            if let Some(Value::Text(t)) = at.map(|i| &values[i]) {
                if leases {
                    lease_id(t)?;
                }
                ids.push(t.clone());
            }
            for i in &refs {
                if let Value::Text(t) = &values[*i] {
                    lease_id(t)?;
                    lease_refs.push(t.clone());
                }
            }
            d.row(&c.project(values));
            Ok(())
        })?;
        digests.push(d.finish());
        unique.push(ids);
    }
    if let Some(i) = copied().iter().position(|c| c.target == "leases") {
        unique[i].append(&mut lease_refs);
    }
    for ids in &mut unique {
        ids.sort_unstable();
        ids.dedup();
    }
    Ok((digests, unique))
}

/// The digest of what is copied: the chain's head, the number of its rows, checkpoints and
/// anchors, and each copied table's digest.
fn source_digest(import: &ChainImport, digests: &[TableDigest]) -> String {
    let mut chain = Digester::new("tenant_import_chain");
    for e in &import.entries {
        chain.row(&[
            Value::Int(i64::try_from(e.seq).unwrap_or(i64::MAX)),
            Value::Text(e.entry_hash.clone()),
        ]);
    }
    for c in &import.checkpoints {
        chain.row(&[
            Value::Int(i64::try_from(c.seq).unwrap_or(i64::MAX)),
            Value::Text(c.head_hash.clone()),
            Value::Text(c.kid.clone()),
            Value::Text(c.signature.clone()),
        ]);
    }
    for a in &import.anchors {
        chain.row(&[
            Value::Int(i64::try_from(a.anchor.through_seq).unwrap_or(i64::MAX)),
            Value::Text(a.anchor.through_hash.clone()),
            Value::Text(a.anchor.kid.clone()),
            Value::Text(a.anchor.signature.clone()),
        ]);
    }
    let chain = chain.finish();
    let mut all = String::new();
    for d in std::iter::once(&chain).chain(digests) {
        all.push_str(&format!("{} {} {}\n", d.table, d.rows, d.sha256));
    }
    attenuo_core::digest::sha256_bytes(all.as_bytes())
}

/// The kids an import marker's text names, in `source_kids` or in `source_jwks`, read as
/// loosely as JSON allows (nothing for text that is not JSON).
fn marker_kids(text: &str) -> Vec<String> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let listed = v
        .get("source_kids")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_str);
    let in_jwks = v
        .get("source_jwks")
        .and_then(|j| j.get("keys"))
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|k| k.get("kid").and_then(serde_json::Value::as_str));
    listed.chain(in_jwks).map(str::to_owned).collect()
}

impl Prepared {
    /// What the source gives, for the report.
    pub(crate) fn rows(&self) -> ImportedRows {
        let count = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
        ImportedRows {
            entries: count(self.import.entries.len()),
            checkpoints: count(self.import.checkpoints.len()),
            anchors: count(self.import.anchors.len()),
            pruned_through: self
                .import
                .anchors
                .iter()
                .map(|a| a.anchor.through_seq)
                .max(),
            tables: self.digests.clone(),
            delegated_keys: self.delegated_keys,
            key_history_left: self.key_history_left,
        }
    }

    /// Refuse a config that is another deployment's: `named` is the key the platform chain's
    /// first record names, and the keys the config gives for that chain must hold it. A record
    /// that is not kept names none, and no server starts on such a store.
    pub(crate) fn refuse_other_servers(
        &self,
        named: Option<&str>,
    ) -> Result<(), TenantImportError> {
        let Some(given) = &self.platform_kids else {
            return Ok(());
        };
        if named.is_some_and(|k| given.contains(k)) {
            return Ok(());
        }
        Err(TenantImportError::refused(
            codes::CONFIG_MISMATCH,
            format!(
                "the target's platform chain was started with the key {}, which is not a \
                 platform key of the config given: give the config of the target's own servers",
                named.map_or_else(|| "(its first record is not kept)".into(), shown)
            ),
        ))
    }

    /// Refuse a key of the source that the target holds: one `held_kids` names, one that
    /// signed a row of any chain of the target (`signed`), or one of another import's marker
    /// (`markers`, key and value).
    pub(crate) fn refuse_shared(
        &self,
        signed: &BTreeSet<String>,
        markers: &[(String, String)],
    ) -> Result<(), TenantImportError> {
        let mut holders: BTreeMap<&str, String> = BTreeMap::new();
        for (kid, what) in &self.held_kids {
            holders.insert(kid, what.clone());
        }
        for kid in signed {
            holders
                .entry(kid)
                .or_insert_with(|| "a chain of the target store".into());
        }
        // Every kid another marker names, read loosely: a marker in another form (or one that
        // does not parse) still names keys that are taken.
        let others: Vec<(&String, String)> = markers
            .iter()
            .flat_map(|(key, text)| marker_kids(text).into_iter().map(move |kid| (key, kid)))
            .collect();
        for (key, kid) in &others {
            holders
                .entry(kid)
                .or_insert_with(|| format!("the import {key}"));
        }
        if let Some((kid, what)) = self
            .marker
            .source_kids
            .iter()
            .find_map(|k| holders.get(k.as_str()).map(|w| (k, w)))
        {
            return Err(TenantImportError::refused(
                codes::KEY_SHARED,
                format!(
                    "the source's key {} is held by {what}: a key never serves two chains",
                    shown(kid)
                ),
            ));
        }
        Ok(())
    }

    /// The tables whose unique column holds a value the target holds too (`found`, per
    /// [`copied`] table), as a refusal naming the table and its first ten values.
    pub(crate) fn refuse_collisions(
        found: &[(usize, Vec<String>)],
    ) -> Result<(), TenantImportError> {
        for (i, values) in found {
            if values.is_empty() {
                continue;
            }
            let c = &copied()[*i];
            let values: Vec<String> = values.iter().take(10).map(|v| shown(v)).collect();
            let code = if c.target == "notice_outbox" {
                codes::EVENT_ID_COLLISION
            } else {
                codes::UUID_COLLISION
            };
            let what = if c.target == "leases" {
                "lease ids the source names (as a lease, or in a row that names a lease)".to_owned()
            } else {
                format!("{} of table {}", c.unique.unwrap_or("ids"), c.target)
            };
            return Err(TenantImportError::refused(
                code,
                format!("{what} already exist in the target: {}", values.join(", ")),
            ));
        }
        Ok(())
    }

    /// What to answer when the target holds the marker `text` for this tenant: the same
    /// source imported already, under the same keys, or `tenant_exists`. The keys count, since
    /// the answer ends with the lines that pin the marker found: one that names other keys is
    /// not this source's.
    pub(crate) fn already(&self, text: &str) -> Result<TenantImportReport, TenantImportError> {
        match TenantImportMarker::parse(text) {
            Ok(m)
                if m.source_digest == self.marker.source_digest
                    && m.source_head_seq == self.marker.source_head_seq
                    && m.source_head_hash == self.marker.source_head_hash
                    && m.source_kids == self.marker.source_kids
                    && m.source_jwks == self.marker.source_jwks =>
            {
                Ok(TenantImportReport::Already(Box::new(m), self.rows()))
            }
            _ => Err(TenantImportError::refused(
                codes::TENANT_EXISTS,
                format!(
                    "the target holds an import marker of another source, or one that names \
                     other keys, for tenant {}",
                    self.tenant
                ),
            )),
        }
    }

    /// Compare the digests read back from the target with the source's.
    pub(crate) fn check_digests(&self, found: &[TableDigest]) -> Result<(), AuditError> {
        if found != self.digests.as_slice() {
            let which: Vec<&str> = self
                .digests
                .iter()
                .zip(found)
                .filter(|(a, b)| a != b)
                .map(|(a, _)| a.table.as_str())
                .collect();
            return Err(AuditError::Storage(format!(
                "the copy read back differs from the source in: {}",
                which.join(", ")
            )));
        }
        Ok(())
    }

    /// Compare the verify of the chain read back with the source's.
    pub(crate) fn check_verify(&self, found: &SignedVerifyReport) -> Result<(), AuditError> {
        let same = found.ok
            && found.entries == self.report.entries
            && found.checkpoints == self.report.checkpoints
            && found.anchors == self.report.anchors
            && found.pruned_through == self.report.pruned_through
            && found.last_signed_seq == self.report.last_signed_seq
            && found.unsigned_tail == 0;
        if !same {
            return Err(AuditError::Storage(format!(
                "the tenant's chain read back does not verify as the source does: {found:?}"
            )));
        }
        Ok(())
    }
}

//! Customer-held encryption keys on a SQLite file ([`crate::enable_encryption`]): what the file
//! holds of the step that turns them on, read in one read transaction, and the file's side of
//! the step itself ([`SqliteEncryptionStep`]).
//!
//! **The step** holds the server's writer fence (`<db>.lock`) from its checks to its last write,
//! as `attenuo store enable-tenancy` does, so no server runs meanwhile. Each write is one
//! `BEGIN IMMEDIATE` transaction, committed with `synchronous=FULL`, that judges the state from
//! the rows again before it commits: a write that would not leave the state it should is rolled
//! back. The keys between the two writes are made by the caller's key ring.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use attenuo_core::{DecisionRecord, TenantId};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior};

use super::connection::WriteGate;
use super::enable::{
    default_chain_verifies, fenced, meta, not_latched, read_only, read_write, schema_current,
};
use super::log::SqliteTx;
use super::{SqliteAudit, WriterFence};
use crate::chain_engine::{append_in, Bound};
use crate::enable::{
    EnableCommandError, REFUSED_CHAIN_BROKEN, REFUSED_LATCHED, REFUSED_PRUNE_UNFINISHED,
    REFUSED_SCHEMA_NOT_CURRENT, TENANCY_MARKER_KEY,
};
use crate::enable_encryption::{
    first_refusal, is_enable_record, judge, not_the_state, refuse_if, EncryptionCheck,
    EncryptionFacts, EncryptionState, HmacFacts, CONSOLE_ACCOUNTS_DETAIL, ENABLE_ENCRYPTION_TOOL,
    HMAC_KEYS_DETAIL, KEYS_CHANGED, NOT_THE_RECORD, RECORD_FIRST, REFUSED_CONSOLE_ACCOUNTS,
    REFUSED_HMAC_KEYS, REFUSED_TENANCY, TENANCY_DETAIL,
};
use crate::error::AuditError;
use crate::hmac_keys::{StoredForm, HMAC_KEYS};
use crate::key_rows::KeyRow;
use crate::log::parse_reader_version;
use crate::value_seal::TenantSealer;

/// The rows of `budget_meta`, by name.
pub(super) fn budget_meta(conn: &Connection) -> Result<BTreeMap<String, String>, AuditError> {
    Ok(conn
        .prepare("SELECT key, value FROM budget_meta")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?)
}

/// The facts of [`crate::enable_encryption`], read on `conn` (in the caller's transaction).
pub(super) fn facts_of(conn: &Connection) -> Result<EncryptionFacts, AuditError> {
    let exists = |sql: &str| -> Result<bool, AuditError> {
        Ok(conn.query_row(&format!("SELECT EXISTS ({sql})"), [], |r| r.get(0))?)
    };
    let reader: Option<String> = conn
        .query_row(
            "SELECT value FROM audit_meta WHERE key = 'min_reader_version'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    let reader = reader.as_deref().and_then(parse_reader_version);
    let record = if reader.is_some_and(|v| v >= attenuo_core::RECORD_FORMAT_SEALED) {
        super::opening::key_entries(conn, None, ENABLE_ENCRYPTION_TOOL)?
            .iter()
            .find(|e| is_enable_record(&e.record))
            .map(|e| e.seq)
    } else {
        None
    };
    let hmac_keys = HmacFacts::of(&StoredForm::of(&budget_meta(conn)?)?, |dek| {
        Ok(conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM encryption_keys \
             WHERE tenant = 'default' AND purpose = 'dek' AND dek_id = ?1)",
            [dek],
            |r| r.get(0),
        )?)
    })?;
    let mut facts = EncryptionFacts {
        reader,
        record,
        pruned: super::retention::newest_anchor(conn)?.is_some(),
        key_rows: exists("SELECT 1 FROM encryption_keys LIMIT 1")?,
        index_key: exists(
            "SELECT 1 FROM encryption_keys WHERE tenant = 'default' AND purpose = 'index'",
        )?,
        hmac_keys,
        sealed_entry: false,
    };
    if let Some(record) = facts.sealed_after() {
        let through = u64::try_from(i64::MAX).unwrap_or_default();
        facts.sealed_entry = super::log::first_sealed_row(conn, None, record, through)?.is_some();
    }
    Ok(facts)
}

/// Every check of the file, in one read transaction, and the state it is in. A later check is
/// made whether or not an earlier one refuses, but for the schema: a file at another version is
/// read no further.
fn checks_of(conn: &Connection) -> Result<Checked, EnableCommandError> {
    let schema = EncryptionCheck::of(
        REFUSED_SCHEMA_NOT_CURRENT,
        schema_current(conn, attenuo_core::RECORD_FORMAT_SEALED),
    )?;
    if schema.refused.is_some() {
        return Ok(Checked {
            state: None,
            checks: vec![schema],
        });
    }
    let state = judge(&facts_of(conn)?)?;
    let mut checks = vec![schema];
    checks.extend(row_checks(conn)?);
    checks.push(EncryptionCheck::of(
        REFUSED_CHAIN_BROKEN,
        default_chain_verifies(conn),
    )?);
    Ok(Checked {
        state: Some(state),
        checks,
    })
}

/// The checks that look at a few rows each. Each write makes them again, beside that of the
/// schema.
fn row_checks(conn: &Connection) -> Result<Vec<EncryptionCheck>, EnableCommandError> {
    let any = |sql: &str| -> Result<bool, AuditError> {
        Ok(conn.query_row(&format!("SELECT EXISTS ({sql})"), [], |r| r.get(0))?)
    };
    let refuse = |found: bool, code: &'static str, detail: &str| {
        EncryptionCheck::of(code, refuse_if(found, code, detail))
    };
    let tenancy = meta(conn, TENANCY_MARKER_KEY)?.is_some()
        || any("SELECT 1 FROM chain_meta LIMIT 1")?
        || any("SELECT 1 FROM tenant_audit LIMIT 1")?;
    let accounts = any("SELECT 1 FROM console_accounts")?
        || any("SELECT 1 FROM console_groups")?
        || any("SELECT 1 FROM console_group_members")?;
    let keys = crate::hmac_keys::can_be_sealed(&budget_meta(conn)?)?;
    let deleting = super::retention::deleting_anchor(conn)?.is_some();
    Ok(vec![
        EncryptionCheck::of(REFUSED_LATCHED, not_latched(conn))?,
        refuse(
            deleting,
            REFUSED_PRUNE_UNFINISHED,
            "a prune of the audit log did not finish: start the server once, which finishes it, \
             and stop it",
        )?,
        refuse(tenancy, REFUSED_TENANCY, TENANCY_DETAIL)?,
        refuse(accounts, REFUSED_CONSOLE_ACCOUNTS, CONSOLE_ACCOUNTS_DETAIL)?,
        refuse(!keys, REFUSED_HMAC_KEYS, HMAC_KEYS_DETAIL)?,
    ])
}

/// What [`checks_of`] found: no state of a file whose schema is not this build's.
struct Checked {
    state: Option<EncryptionState>,
    checks: Vec<EncryptionCheck>,
}

/// The file's side of `attenuo store enable-encryption`, with the file's writer fence held until
/// it is dropped (see the module's text of [`crate::enable_encryption`]).
#[derive(Debug)]
pub struct SqliteEncryptionStep {
    path: PathBuf,
    _fence: WriterFence,
    state: Option<EncryptionState>,
    checks: Vec<EncryptionCheck>,
}

impl SqliteEncryptionStep {
    /// Take the writer fence of the file at `path` and make every check of it, on a read-only
    /// connection. Nothing of the file is written, so this is all a dry run does. The checks'
    /// refusals are in [`checks`](Self::checks); every write below is refused while there is one.
    ///
    /// # Errors
    ///
    /// [`EnableCommandError::Refused`] (`in_use`, `network_filesystem`) with nothing read;
    /// [`EnableCommandError::Failed`] for a path that is not an attenuo database, a file changed
    /// outside attenuo ([`SqliteAudit::encryption_state`]), and a fault of the file.
    pub fn begin(path: &Path) -> Result<Self, EnableCommandError> {
        let path = super::fence::resolve(path);
        let fence = fenced(&path, super::filesystem::probe(&path).ok())?;
        let mut conn = read_only(&path)?;
        let tx = conn.transaction().map_err(AuditError::from)?;
        let Checked { state, checks } = checks_of(&tx)?;
        drop(tx);
        Ok(Self {
            path,
            _fence: fence,
            state,
            checks,
        })
    }

    /// The file, with its links resolved.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The state the file was in at [`begin`](Self::begin); `None` when its schema is not this
    /// build's.
    pub fn state(&self) -> Option<EncryptionState> {
        self.state
    }

    /// Every check that was made, in order.
    pub fn checks(&self) -> &[EncryptionCheck] {
        &self.checks
    }

    /// The first refusal of the checks.
    ///
    /// # Errors
    ///
    /// [`EnableCommandError::Refused`] with its code.
    pub fn passed(&self) -> Result<(), EnableCommandError> {
        first_refusal(&self.checks)
    }

    /// The key rows of the default tenant: those an earlier run left. Nothing is written.
    ///
    /// # Errors
    ///
    /// A fault of the file.
    pub fn key_rows(&self) -> Result<Vec<KeyRow>, EnableCommandError> {
        let conn = read_only(&self.path)?;
        Ok(super::key_rows::rows_of(
            &conn,
            &TenantId::default_tenant(),
        )?)
    }

    /// The first write: append `record` ([`enable_encryption_record`](crate::enable_encryption_record))
    /// to the default chain and raise `min_reader_version` to that of sealed records, never
    /// lowering it, in one transaction. Answers `false`, with nothing written, when the step
    /// began before: its record is there, or was pruned.
    ///
    /// # Errors
    ///
    /// A refusal of the checks; [`EnableCommandError::NotConfirmed`] when the commit failed;
    /// [`EnableCommandError::Failed`] for a record that is not the step's, and a fault of the
    /// file.
    pub fn record(&self, record: DecisionRecord) -> Result<bool, EnableCommandError> {
        self.passed()?;
        if !is_enable_record(&record) {
            return Err(AuditError::Storage(NOT_THE_RECORD.into()).into());
        }
        self.write(EncryptionState::Unfinished, |tx, before| {
            if before != EncryptionState::NotEnabled {
                return Ok(false);
            }
            // No bound of unsigned entries: the command has no signer, and the next server signs
            // the record at its start.
            let mut chain = SqliteTx {
                conn: tx,
                log: None,
            };
            append_in(&mut chain, vec![record.into()], None, Bound::Unbounded)
                .map_err(|(e, _)| e)?;
            tx.execute(
                "UPDATE audit_meta SET value = ?1 \
                 WHERE key = 'min_reader_version' AND CAST(value AS INTEGER) < ?1",
                [attenuo_core::RECORD_FORMAT_SEALED],
            )
            .map_err(AuditError::from)?;
            Ok(true)
        })
    }

    /// The last write: store the three HMAC keys of `budget_meta` sealed by `sealer`, the default
    /// tenant's, whose keys are got ready first. The old texts are overwritten in the file
    /// (`secure_delete`), and the WAL that held them is written back and emptied, unless a
    /// program reads the file at the time: [`empty_wal`](Self::empty_wal) says so and tries
    /// again. Answers `false`, with nothing written, when they are sealed.
    ///
    /// # Errors
    ///
    /// As [`record`](Self::record); [`EnableCommandError::Refused`] (`run_limit_keys`) for a key
    /// that is not one; [`AuditError::Sealing`] when a key cannot be had.
    pub fn seal_hmac_keys(&self, sealer: &dyn TenantSealer) -> Result<bool, EnableCommandError> {
        self.passed()?;
        let rows = budget_meta(&read_only(&self.path)?)?;
        if let StoredForm::Sealed(_) = StoredForm::of(&rows)? {
            return Ok(false);
        }
        let Some(sealed) = crate::hmac_keys::seal(&rows, sealer)? else {
            return Err(EnableCommandError::refused(
                REFUSED_HMAC_KEYS,
                HMAC_KEYS_DETAIL,
            ));
        };
        self.write(EncryptionState::Enabled, |tx, before| {
            if before == EncryptionState::NotEnabled {
                return Err(AuditError::Storage(RECORD_FIRST.into()).into());
            }
            for (name, text) in HMAC_KEYS.into_iter().zip(&sealed) {
                // Only over the text that was sealed: nobody else writes while the fence is held.
                let n = tx
                    .execute(
                        "UPDATE budget_meta SET value = ?1 WHERE key = ?2 AND value = ?3",
                        [text.as_str(), name, rows[name].as_str()],
                    )
                    .map_err(AuditError::from)?;
                if n != 1 {
                    return Err(AuditError::Storage(KEYS_CHANGED.into()).into());
                }
            }
            Ok(true)
        })
    }

    /// Run `f` in one write transaction, given the state before it, and commit when it says that
    /// it wrote and the rows then read as `want`.
    fn write(
        &self,
        want: EncryptionState,
        f: impl FnOnce(&Connection, EncryptionState) -> Result<bool, EnableCommandError>,
    ) -> Result<bool, EnableCommandError> {
        let mut conn = read_write(&self.path)?;
        conn.pragma_update_and_check(None, "secure_delete", "ON", |_| Ok(()))
            .map_err(AuditError::from)?;
        let gate = WriteGate::for_file(Some(&self.path));
        let _turn = gate.hold();
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(AuditError::from)?;
        // The fence keeps a server away, not every program that writes the file.
        schema_current(&tx, attenuo_core::RECORD_FORMAT_SEALED)?;
        first_refusal(&row_checks(&tx)?)?;
        if !f(&tx, judge(&facts_of(&tx)?)?)? {
            return Ok(false);
        }
        let now = judge(&facts_of(&tx)?)?;
        if now != want {
            return Err(not_the_state(now, want).into());
        }
        // A commit that fails on a disk error may still be found in the file at the next open.
        tx.commit()
            .map_err(|e| EnableCommandError::NotConfirmed(AuditError::from(e).to_string()))?;
        // Committed whatever this says ([`Self::empty_wal`] is asked for it).
        let _ = empty_wal(&conn);
        Ok(true)
    }

    /// Write the file's WAL back and empty it, and say whether it is empty now: a program that
    /// reads the file at the time keeps it. While it is not, it can hold the text of a run-limit
    /// key from before it was sealed. Nothing is written when there is no WAL, or an empty one.
    ///
    /// # Errors
    ///
    /// A fault of the file.
    pub fn empty_wal(&self) -> Result<bool, EnableCommandError> {
        let mut wal = self.path.clone().into_os_string();
        wal.push("-wal");
        if std::fs::metadata(&wal).map_or(0, |m| m.len()) == 0 {
            return Ok(true);
        }
        Ok(empty_wal(&read_write(&self.path)?)?)
    }
}

/// Checkpoint the WAL of `conn`'s file and empty it; `false` when a reader or a writer of the
/// file kept it.
fn empty_wal(conn: &Connection) -> Result<bool, AuditError> {
    let busy: i64 = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
    Ok(busy == 0)
}

impl SqliteAudit {
    /// How far `attenuo store enable-encryption` came on this file, read from its rows and the
    /// default chain in one read transaction. It needs no key and calls no key service.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] and [`AuditError::Sealing`] (kind
    /// [`Refused`](crate::SealingFault::Refused)) for rows that no order of the step's writes
    /// leaves: the store was changed outside attenuo, and no server may start on it. A store
    /// fault.
    pub fn encryption_state(&self) -> Result<EncryptionState, AuditError> {
        let mut conn = self.read_conn()?;
        let tx = conn.transaction()?;
        judge(&facts_of(&tx)?)
    }
}

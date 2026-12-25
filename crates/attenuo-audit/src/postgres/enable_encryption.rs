//! Customer-held encryption keys on Postgres ([`crate::enable_encryption`]): what the schema
//! holds of the step that turns them on, read in one snapshot in the platform scope, and the
//! schema's side of the step itself ([`PostgresEncryptionStep`]).
//!
//! **The step** logs in as the schema's owner, as `attenuo store enable-tenancy` does, on one
//! connection whose session holds the migration's lock from the checks to the last write. The
//! checks are one read-only transaction and need no node to lead. Before the first write the
//! step takes the leader lease itself, as a node does, and renews it until it is dropped: every
//! row of the audit log is written at an epoch, and so no other node leads meanwhile, and the
//! key ring's own handles are fenced as a node's are. The takeover must raise the epoch the
//! checks saw by exactly one, so nobody led between the two; what the last leader still
//! committed then is found by the checks the first write makes again, and by the head of the log,
//! its lowest entry and the number of its anchors, which must be the ones that were checked.

use std::collections::BTreeMap;
use std::sync::mpsc;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use attenuo_core::{DecisionRecord, TenantId};

use super::enable::{
    begin_offline, check_login, commit_offline, default_chain_verifies, end, in_use, lock_offline,
    no_node_leads, not_current, session_moved, unlock_offline, HOLDS_LOCK,
};
use super::log::PgChainTx;
use super::migrations::POSTGRES_SCHEMA_VERSION;
use super::opening::key_entries;
use super::pool::{Deadline, PgConn};
use super::trust::{trusted_anchor, Trust};
use super::{
    big, get, lock_id, pooler_sign, Connector, Fence, LeaderConfig, LeaderLease, LeaderRole,
    PostgresAudit, PostgresConfig, Scope, Tx,
};
use crate::chain_engine::{append_in, Bound};
use crate::enable::{
    EnableCommandError, REFUSED_CHAIN_BROKEN, REFUSED_IMPORT_PENDING, REFUSED_IN_USE,
    REFUSED_PRUNE_UNFINISHED, REFUSED_SCHEMA_NOT_CURRENT,
};
use crate::enable_encryption::{
    first_refusal, is_enable_record, judge, not_the_state, refuse_if, EncryptionCheck,
    EncryptionFacts, EncryptionState, HmacFacts, CONSOLE_ACCOUNTS_DETAIL, ENABLE_ENCRYPTION_TOOL,
    HMAC_KEYS_DETAIL, KEYS_CHANGED, NOT_THE_RECORD, RECORD_FIRST, REFUSED_CONSOLE_ACCOUNTS,
    REFUSED_HMAC_KEYS, REFUSED_PENDING_RECORDS, REFUSED_TENANCY, TENANCY_DETAIL,
};
use crate::error::AuditError;
use crate::hmac_keys::{StoredForm, HMAC_KEYS};
use crate::key_rows::KeyRow;
use crate::log::parse_reader_version;
use crate::value_seal::TenantSealer;

/// The rows of `budget_meta`, by name.
pub(super) fn budget_meta(tx: &mut Tx<'_>) -> Result<BTreeMap<String, String>, AuditError> {
    tx.query("SELECT key, value FROM budget_meta", &[])?
        .iter()
        .map(|r| Ok((get(r, 0)?, get(r, 1)?)))
        .collect()
}

/// The facts of [`crate::enable_encryption`], read in `tx` (begun in the platform scope: the key
/// rows of every tenant are under row-level security). An anchor counts only when `trust` takes
/// it, since the runtime role may insert one.
pub(super) fn facts_in(tx: &mut Tx<'_>, trust: &Trust) -> Result<EncryptionFacts, AuditError> {
    let reader: Option<String> = tx
        .query_opt(
            "SELECT value FROM audit_meta WHERE key = 'min_reader_version'",
            &[],
        )?
        .map(|r| get(&r, 0))
        .transpose()?;
    let reader = reader.as_deref().and_then(parse_reader_version);
    let record = if reader.is_some_and(|v| v >= attenuo_core::RECORD_FORMAT_SEALED) {
        key_entries(tx, trust, ENABLE_ENCRYPTION_TOOL)?
            .iter()
            .find(|e| is_enable_record(&e.record))
            .map(|e| e.seq)
    } else {
        None
    };
    let form = StoredForm::of(&budget_meta(tx)?)?;
    let hmac_keys = HmacFacts::of(&form, |dek| {
        get(
            &tx.query_one(
                "SELECT EXISTS (SELECT 1 FROM encryption_keys \
                 WHERE tenant = 'default' AND purpose = 'dek' AND dek_id = $1)",
                &[&dek],
            )?,
            0,
        )
    })?;
    let rows = tx.query_one(
        "SELECT EXISTS (SELECT 1 FROM encryption_keys), \
         EXISTS (SELECT 1 FROM encryption_keys WHERE tenant = 'default' AND purpose = 'index')",
        &[],
    )?;
    let mut facts = EncryptionFacts {
        reader,
        record,
        pruned: trusted_anchor(tx, trust)?.is_some(),
        key_rows: get(&rows, 0)?,
        index_key: get(&rows, 1)?,
        hmac_keys,
        sealed_entry: false,
    };
    if let Some(record) = facts.sealed_after() {
        let after = big(record, "seq")?;
        facts.sealed_entry = super::log::first_sealed_in(tx, after, i64::MAX)?.is_some();
    }
    Ok(facts)
}

impl PostgresAudit {
    /// How far `attenuo store enable-encryption` came on this schema, read from its rows and
    /// the default chain in one snapshot. It needs no key and calls no key service. Not fenced:
    /// a node that does not lead reads it too.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] and [`AuditError::Sealing`] (kind
    /// [`Refused`](crate::SealingFault::Refused)) for rows that no order of the step's writes
    /// leaves: the store was changed outside attenuo, and no server may start on it. A store
    /// fault.
    pub fn encryption_state(&self) -> Result<EncryptionState, AuditError> {
        let trust = std::sync::Arc::clone(&self.inner.trust);
        judge(
            &self
                .inner
                .store
                .platform_snapshot(|tx| facts_in(tx, &trust))?,
        )
    }
}

/// How a transaction that only reads begins: one snapshot.
pub(super) const READ: &str = "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;";

/// The least time a statement of the step has: as `attenuo store enable-tenancy`.
const LEAST_BUDGET: Duration = Duration::from_secs(60);

/// The lease the step holds while it writes. Longer than a node's: nobody waits for the step to
/// fail over, and a slow answer of the database must not end it halfway. A step that was killed
/// keeps every node, and its own next run, waiting for as long. `node` is the name it leads under.
fn leader_config(node: &str) -> LeaderConfig {
    LeaderConfig {
        ttl: Duration::from_secs(15),
        renew_every: Duration::from_secs(3),
        margin: Duration::from_secs(3),
        ..LeaderConfig::new(node)
    }
}

/// What the checks read of the log and must find again at the first write.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    epoch: i64,
    head: (i64, String),
    /// The lowest entry, and how many anchors there are: a prune changes one of them.
    lowest: Option<i64>,
    anchors: i64,
}

impl Seen {
    fn read(tx: &mut Tx<'_>) -> Result<Self, AuditError> {
        let row = tx.query_one(
            "SELECT (SELECT epoch FROM cluster_epoch WHERE id = 1), h.seq, h.entry_hash, \
             (SELECT min(seq) FROM audit), (SELECT count(*) FROM audit_anchors) \
             FROM audit_head h WHERE h.id = 1",
            &[],
        )?;
        Ok(Self {
            epoch: get(&row, 0)?,
            head: (get(&row, 1)?, get(&row, 2)?),
            lowest: get(&row, 3)?,
            anchors: get(&row, 4)?,
        })
    }
}

/// Every check of the schema, in one snapshot, and the state it is in: of a schema that is not
/// this build's, that check alone.
struct Checked {
    state: Option<EncryptionState>,
    checks: Vec<EncryptionCheck>,
    seen: Option<Seen>,
}

fn checks_of(tx: &mut Tx<'_>, budget: Duration) -> Result<Checked, EnableCommandError> {
    let schema = EncryptionCheck::of(REFUSED_SCHEMA_NOT_CURRENT, schema_current(tx))?;
    if schema.refused.is_some() {
        return Ok(Checked {
            state: None,
            checks: vec![schema],
            seen: None,
        });
    }
    no_node_leads(tx, false)?;
    let seen = Seen::read(tx)?;
    let mut checks = vec![schema];
    // The step holds no key, so only an anchor the prune role marked done counts, and the state
    // of a store whose prune stopped halfway cannot be judged: the check below says so.
    let trust = Trust::default();
    let judged = judge(&facts_in(tx, &trust)?);
    checks.extend(row_checks(tx, judged.as_ref().ok().copied())?);
    let chain = default_chain_verifies(tx, budget);
    let unfinished = matches!(
        &chain,
        Err(EnableCommandError::Refused { code, .. }) if *code == REFUSED_PRUNE_UNFINISHED
    );
    let state = match judged {
        Ok(state) => Some(state),
        Err(_) if unfinished => None,
        Err(e) => return Err(e.into()),
    };
    let (prune, chain) = if unfinished {
        (chain, Ok(()))
    } else {
        (Ok(()), chain)
    };
    checks.push(EncryptionCheck::of(REFUSED_PRUNE_UNFINISHED, prune)?);
    checks.push(EncryptionCheck::of(REFUSED_CHAIN_BROKEN, chain)?);
    Ok(Checked {
        state,
        checks,
        seen: Some(seen),
    })
}

/// Refuse a schema at another version than this build's, or whose records it does not read.
pub(super) fn schema_current(tx: &mut Tx<'_>) -> Result<(), EnableCommandError> {
    let found = super::migrations::current(tx)?.map(|(v, _)| v);
    if found != Some(POSTGRES_SCHEMA_VERSION) {
        return Err(not_current(found));
    }
    let reader = meta(tx, "min_reader_version")?;
    crate::log::check_reader_version(reader.as_deref(), attenuo_core::RECORD_FORMAT_SEALED)
        .map_err(|e| EnableCommandError::refused(REFUSED_SCHEMA_NOT_CURRENT, e.to_string()))
}

fn meta(tx: &mut Tx<'_>, key: &str) -> Result<Option<String>, AuditError> {
    tx.query_opt("SELECT value FROM audit_meta WHERE key = $1", &[&key])?
        .map(|r| get(&r, 0))
        .transpose()
}

/// The checks that look at a few rows each. The first write makes them again.
fn row_checks(
    tx: &mut Tx<'_>,
    state: Option<EncryptionState>,
) -> Result<Vec<EncryptionCheck>, EnableCommandError> {
    let import = meta(tx, super::IMPORT_MARKER_KEY)?;
    let import = refuse_if(
        super::log::import_verdict(import.as_deref()).is_err(),
        REFUSED_IMPORT_PENDING,
        "an `attenuo store import` into this schema did not finish",
    );
    let found = tx.query_one(
        "SELECT EXISTS (SELECT 1 FROM audit_meta WHERE key = 'tenancy') \
         OR EXISTS (SELECT 1 FROM chain_meta) OR EXISTS (SELECT 1 FROM tenant_audit), \
         EXISTS (SELECT 1 FROM console_accounts) OR EXISTS (SELECT 1 FROM console_groups) \
         OR EXISTS (SELECT 1 FROM console_group_members), \
         EXISTS (SELECT 1 FROM audit_pending)",
        &[],
    )?;
    let (tenancy, accounts, waiting): (bool, bool, bool) =
        (get(&found, 0)?, get(&found, 1)?, get(&found, 2)?);
    let keys = crate::hmac_keys::can_be_sealed(&budget_meta(tx)?)?;
    let pending = match state {
        // They go into the log before anything else is written.
        Some(EncryptionState::NotEnabled) => super::pending::can_drain(tx),
        // The server drains them.
        Some(EncryptionState::Enabled) | None => Ok(()),
        // No node writes one on a store no server starts on, and a clear one has no place in the
        // log any more.
        Some(EncryptionState::Unfinished) if waiting => Err(AuditError::Corrupt {
            seq: 0,
            detail: "a pending record was written after the step began".into(),
        }),
        Some(EncryptionState::Unfinished) => Ok(()),
    };
    Ok(vec![
        EncryptionCheck::of(REFUSED_IMPORT_PENDING, import)?,
        EncryptionCheck::of(
            REFUSED_TENANCY,
            refuse_if(tenancy, REFUSED_TENANCY, TENANCY_DETAIL),
        )?,
        EncryptionCheck::of(
            REFUSED_CONSOLE_ACCOUNTS,
            refuse_if(accounts, REFUSED_CONSOLE_ACCOUNTS, CONSOLE_ACCOUNTS_DETAIL),
        )?,
        EncryptionCheck::of(
            REFUSED_HMAC_KEYS,
            refuse_if(!keys, REFUSED_HMAC_KEYS, HMAC_KEYS_DETAIL),
        )?,
        EncryptionCheck::of(REFUSED_PENDING_RECORDS, pending.map_err(not_drained))?,
    ])
}

/// A pending record that does not go into the log refuses the store; any other error is one.
fn not_drained(e: AuditError) -> EnableCommandError {
    match e {
        AuditError::Corrupt { detail, .. } => EnableCommandError::refused(
            REFUSED_PENDING_RECORDS,
            format!(
                "a record that waits to be written into the audit log cannot be: {detail}. Every \
                 record of a server fails on it too. The schema's owner repairs the row \
                 (docs/design/postgres-ha-plan.md, PR 6)"
            ),
        ),
        e => e.into(),
    }
}

/// The lease the step leads with, renewed on a thread of its own until this is dropped, which
/// lets it go so that a node can lead at once.
#[derive(Debug)]
struct Leading {
    fence: Fence,
    epoch: i64,
    stop: Option<mpsc::Sender<()>>,
    renewing: Option<std::thread::JoinHandle<()>>,
}

impl Leading {
    /// Take the lease over as `node` from epoch `seen`, the one the checks read.
    fn take(config: &PostgresConfig, node: &str, seen: i64) -> Result<Self, EnableCommandError> {
        let leader = leader_config(node);
        let every = leader.renew_every;
        let mut lease = LeaderLease::new(config, leader)?;
        let role = lease.try_take_over()?;
        let LeaderRole::Leader { epoch } = role else {
            if lease.skew_refusals() > 0 {
                return Err(AuditError::Storage(
                    "this machine's clock is too far from the database's to write into the \
                     store: set it right"
                        .into(),
                )
                .into());
            }
            return Err(in_use());
        };
        let epoch = i64::try_from(epoch).unwrap_or(i64::MAX);
        if Some(epoch) != seen.checked_add(1) {
            let _ = lease.step_down();
            return Err(moved());
        }
        let fence = lease.fence();
        let (stop, stopped) = mpsc::channel::<()>();
        let renewing = std::thread::Builder::new()
            .name("attenuo-lease".into())
            .spawn(move || {
                while let Err(mpsc::RecvTimeoutError::Timeout) = stopped.recv_timeout(every) {
                    // One that fails is tried again: the fence stops every write in time.
                    if let Ok(None) = lease.renew() {
                        return;
                    }
                }
                let _ = lease.step_down();
            })
            .map_err(|e| AuditError::Storage(format!("could not start a thread: {e}")))?;
        Ok(Self {
            fence,
            epoch,
            stop: Some(stop),
            renewing: Some(renewing),
        })
    }
}

impl Drop for Leading {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(t) = self.renewing.take() {
            let _ = t.join();
        }
    }
}

/// The refusal of a schema that changed between the checks and the first write.
fn moved() -> EnableCommandError {
    EnableCommandError::refused(
        REFUSED_IN_USE,
        "a node wrote into the store after it was checked: stop every node, then run this again",
    )
}

/// The schema's side of `attenuo store enable-encryption` (see the module's text). The
/// migration's lock, and the leader lease once there was a write, are held until it is dropped.
#[derive(Debug)]
pub struct PostgresEncryptionStep {
    config: PostgresConfig,
    /// The name it leads under.
    node: &'static str,
    // Dropped in this order: the lease is let go while the lock is still held.
    leading: Mutex<Option<Leading>>,
    session: Mutex<Session>,
    seen: Option<Seen>,
    state: Option<EncryptionState>,
    checks: Vec<EncryptionCheck>,
}

/// The connection that holds the migration's lock.
pub(super) struct Session {
    conn: PgConn,
    schema: String,
    migrate: i64,
    budget: Duration,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("schema", &self.schema)
            .finish_non_exhaustive()
    }
}

impl Session {
    pub(super) fn open(config: &PostgresConfig) -> Result<Self, EnableCommandError> {
        let mut session = Self {
            conn: Connector::new(config)?.connect()?,
            schema: config.schema.clone(),
            migrate: lock_id(&config.schema, "migrate", &[]),
            budget: config.io_timeout.max(LEAST_BUDGET),
        };
        let migrate = session.migrate;
        lock_offline(&mut session.tx(), migrate)?;
        Ok(session)
    }

    pub(super) fn tx(&mut self) -> Tx<'_> {
        Tx {
            conn: &mut self.conn,
            deadline: Deadline::after(self.budget),
            schema: &self.schema,
            open: false,
            epoch: None,
        }
    }

    /// Run `f` in one transaction begun with `mode`, in the platform scope, on the server
    /// session that holds the lock: committed when `f` says so, else rolled back.
    pub(super) fn run<R>(
        &mut self,
        mode: &str,
        f: impl FnOnce(&mut Tx<'_>) -> Result<(bool, R), EnableCommandError>,
    ) -> Result<R, EnableCommandError> {
        let (migrate, budget) = (self.migrate, self.budget);
        let mut tx = self.tx();
        let out = begin_offline(&mut tx, mode, budget)
            .map_err(EnableCommandError::from)
            .and_then(|()| {
                if !get::<bool>(&tx.query_one(HOLDS_LOCK, &[&migrate])?, 0)? {
                    return Err(session_moved());
                }
                f(&mut tx)
            });
        match out {
            Ok((true, r)) => commit_offline(&mut tx).map(|()| r),
            Ok((false, r)) => {
                end(&mut tx);
                Ok(r)
            }
            Err(e) => {
                end(&mut tx);
                // As `enable-tenancy`: a pooler can also answer that a statement the
                // connection prepared is not there.
                Err(match e {
                    EnableCommandError::Failed(e) if pooler_sign(&e) => session_moved(),
                    e => e,
                })
            }
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let migrate = self.migrate;
        unlock_offline(&mut self.tx(), migrate);
    }
}

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl PostgresEncryptionStep {
    /// Log in to the schema of `config` as its owner, take the migration's lock and make every
    /// check of the schema, in a read-only transaction. Nothing is written, so this is all a dry
    /// run does. The checks' refusals are in [`checks`](Self::checks); every write below is
    /// refused while there is one.
    ///
    /// # Errors
    ///
    /// [`EnableCommandError::Refused`] (`not_owner`, `in_use` while a node's lease runs or
    /// another offline command holds the lock, `session_moved`) with nothing else checked;
    /// [`EnableCommandError::Failed`] for a store changed outside attenuo
    /// ([`PostgresAudit::encryption_state`]), and an error of the database.
    pub fn begin(config: &PostgresConfig) -> Result<Self, EnableCommandError> {
        Self::begin_as(config, "store-enable-encryption")
    }

    /// [`begin`](Self::begin) for the command that leads under the name `node`: `attenuo store
    /// rewrap-keys` holds a store that the step is finished on in the same way.
    ///
    /// # Errors
    ///
    /// As [`begin`](Self::begin).
    pub fn begin_as(
        config: &PostgresConfig,
        node: &'static str,
    ) -> Result<Self, EnableCommandError> {
        let mut session = Session::open(config)?;
        check_login(&mut session.tx()).or_else(|e| match e {
            // Listed as a check, as on SQLite.
            EnableCommandError::Refused { code, .. } if code == REFUSED_SCHEMA_NOT_CURRENT => {
                Ok(())
            }
            e => Err(e),
        })?;
        let budget = session.budget;
        let Checked {
            state,
            checks,
            seen,
        } = session.run(READ, |tx| Ok((false, checks_of(tx, budget)?)))?;
        Ok(Self {
            config: config.clone(),
            node,
            session: Mutex::new(session),
            leading: Mutex::new(None),
            seen,
            state,
            checks,
        })
    }

    /// The state the schema was in at [`begin`](Self::begin); `None` when its version is not
    /// this build's, or a prune of it stopped halfway.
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
    /// An error of the database.
    pub fn key_rows(&self) -> Result<Vec<KeyRow>, EnableCommandError> {
        locked(&self.session).run(READ, |tx| {
            Ok((
                false,
                super::key_rows::rows_in(tx, &TenantId::default_tenant())?,
            ))
        })
    }

    /// The fence of the lease this step leads with, for the handles of the key ring. The lease
    /// is taken at the first call, or at the first write.
    ///
    /// # Errors
    ///
    /// A refusal of the checks; [`EnableCommandError::Refused`] (`in_use`) when a node leads, or
    /// led since the checks; an error of the database.
    pub fn fence(&self) -> Result<Fence, EnableCommandError> {
        self.lead().map(|(fence, _)| fence)
    }

    fn lead(&self) -> Result<(Fence, i64), EnableCommandError> {
        self.passed()?;
        let mut leading = locked(&self.leading);
        if leading.is_none() {
            let seen = self.seen.as_ref().ok_or_else(moved)?;
            *leading = Some(Leading::take(&self.config, self.node, seen.epoch)?);
        }
        leading
            .as_ref()
            .map(|l| (l.fence.clone(), l.epoch))
            .ok_or_else(moved)
    }

    /// The first write, in one transaction: every pending record goes into the default chain,
    /// then `record` ([`enable_encryption_record`](crate::enable_encryption_record)), and
    /// `min_reader_version` is raised to that of sealed records, never lowered. Answers `false`,
    /// with nothing written, when the step began before: its record is there, or was pruned.
    ///
    /// # Errors
    ///
    /// A refusal of the checks, or of [`fence`](Self::fence);
    /// [`EnableCommandError::Refused`] (`in_use`) when the log is not the one that was checked;
    /// [`EnableCommandError::NotConfirmed`] when the commit is not known to have been made;
    /// [`EnableCommandError::Failed`] for a record that is not the step's, and an error of the
    /// database.
    pub fn record(&self, record: DecisionRecord) -> Result<bool, EnableCommandError> {
        self.passed()?;
        if !is_enable_record(&record) {
            return Err(AuditError::Storage(NOT_THE_RECORD.into()).into());
        }
        self.write(EncryptionState::Unfinished, |tx, before| {
            if before != EncryptionState::NotEnabled {
                return Ok(false);
            }
            let now = Seen::read(tx)?;
            let same = self.seen.as_ref().is_some_and(|s| {
                (&s.head, s.lowest, s.anchors) == (&now.head, now.lowest, now.anchors)
            });
            if !same {
                return Err(moved());
            }
            first_refusal(&row_checks(tx, Some(before))?)?;
            // Pending records are rows of a tenant, which only its own scope writes.
            tx.batch(&Scope::Tenant(&TenantId::default_tenant()).settings_sql()?)?;
            let trust = Trust::default();
            let mut chain = PgChainTx::new(tx, true, &trust);
            super::pending::drain_all(&mut chain).map_err(not_drained)?;
            // No bound of unsigned entries: the command has no signer, and the next server signs
            // the record at its start.
            append_in(&mut chain, vec![record.into()], None, Bound::Unbounded)
                .map_err(|(e, _)| e)?;
            chain.flush()?;
            let version = attenuo_core::RECORD_FORMAT_SEALED;
            tx.execute(
                "UPDATE audit_meta SET value = $1 \
                 WHERE key = 'min_reader_version' AND value::bigint < $2",
                &[&version.to_string(), &i64::from(version)],
            )?;
            tx.batch(&Scope::Platform.settings_sql()?)?;
            let left: bool = get(
                &tx.query_one("SELECT EXISTS (SELECT 1 FROM audit_pending)", &[])?,
                0,
            )?;
            refuse_if(
                left,
                REFUSED_PENDING_RECORDS,
                "a pending record was not written into the audit log",
            )?;
            Ok(true)
        })
    }

    /// The last write: store the three HMAC keys of `budget_meta` sealed by `sealer`, the default
    /// tenant's, whose keys are got ready first. The rows are updated, so until Postgres reuses
    /// their space the old texts are still in the table's file, as they are in its WAL and in
    /// every backup made before. Answers `false`, with nothing written, when they are sealed.
    ///
    /// # Errors
    ///
    /// As [`record`](Self::record); [`EnableCommandError::Refused`] (`run_limit_keys`) for a key
    /// that is not one; [`AuditError::Sealing`] when a key cannot be had.
    pub fn seal_hmac_keys(&self, sealer: &dyn TenantSealer) -> Result<bool, EnableCommandError> {
        self.passed()?;
        let rows = locked(&self.session).run(READ, |tx| Ok((false, budget_meta(tx)?)))?;
        if let StoredForm::Sealed(_) = StoredForm::of(&rows)? {
            return Ok(false);
        }
        // No transaction is open here, and the ring has connections of its own.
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
                // Only over the text that was sealed.
                let n = tx.execute(
                    "UPDATE budget_meta SET value = $1 WHERE key = $2 AND value = $3",
                    &[text, &name, &rows[name]],
                )?;
                if n != 1 {
                    return Err(AuditError::Storage(KEYS_CHANGED.into()).into());
                }
            }
            Ok(true)
        })
    }

    /// Run `f` in one write transaction at the epoch the step leads with, given the state before
    /// it, and commit when it says that it wrote and the rows then read as `want`.
    fn write(
        &self,
        want: EncryptionState,
        f: impl FnOnce(&mut Tx<'_>, EncryptionState) -> Result<bool, EnableCommandError>,
    ) -> Result<bool, EnableCommandError> {
        let (_, epoch) = self.lead()?;
        locked(&self.session).run("BEGIN ISOLATION LEVEL READ COMMITTED;", |tx| {
            // As every write of a node: refused once another one leads, which waits for this one.
            if !get::<bool>(&tx.query_one("SELECT cluster_fence($1)", &[&epoch])?, 0)? {
                return Err(moved());
            }
            tx.epoch = Some(epoch);
            let trust = Trust::default();
            let before = judge(&facts_in(tx, &trust)?)?;
            if !f(tx, before)? {
                return Ok((false, false));
            }
            let now = judge(&facts_in(tx, &trust)?)?;
            if now != want {
                return Err(not_the_state(now, want).into());
            }
            Ok((true, true))
        })
    }
}

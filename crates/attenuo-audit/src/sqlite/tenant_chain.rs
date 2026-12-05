//! The chains of the tenants other than the default on SQLite (ADR-0039 section 6; plan PR 5,
//! part 5a): schema 14's tables and guards, the chain engine's transaction over them, and
//! [`AuditChainsIn`] for [`SqliteAudit`].
//!
//! **Two fixed table sets.** The default chain is `audit`, `checkpoints` and `audit_anchors`,
//! read and written as before (`log.rs`). Every other tenant's chain is the rows of its tenant
//! in `tenant_audit`, `tenant_checkpoints` and `tenant_audit_anchors`, with one row of
//! `chain_meta` made by its first write. The statements here name those tables literally and
//! take the tenant as a parameter; no table name is built from input.
//!
//! **Appends.** A tenant's append runs on the caller's thread, under the writer's connection
//! lock and the write gate, in its own `BEGIN IMMEDIATE` transaction, through the same chain
//! engine as the default chain ([`chain_engine::append_batch`] over [`chain_engine::append_in`]):
//! the same hashes, the same bound, the same outcome-unknown rule (ADR-0037 section 10). The
//! lock keeps every chain linear, whichever thread commits. What this release does not do for
//! a tenant's chain fails closed with [`AuditError::ChainNotServed`]: batching it with other
//! appends (part 5b), waiting at the bound for a signer (part 5b: a tenant's chain has no
//! automatic checkpoints yet, so at the bound its appends are refused until a checkpoint of its
//! head is asked for), and any append while the single-writer latch is on (part 5b).
//!
//! **The guards** ([`TENANT_CHAIN_SCHEMA`]) are what SQLite can hold of the Postgres triggers:
//! a row of a tenant's chain is the next seq of that tenant, links to the row before it (or to
//! the genesis `chain_meta` names at seq 1) and names the tenant in its record; a checkpoint
//! names a row of its tenant, or the genesis at seq 0 of an empty chain; nothing is updated or
//! deleted, and no anchor is written. SQLite cannot hash, so the entry hash itself is the
//! verify's to check, and `chain_meta` stores the genesis hash the store computed. As on the
//! default chain, these stop a bug in this crate, not someone who can write the file: such a
//! person can drop the triggers. A verify against the signed checkpoints is what catches that.

use attenuo_core::{DecisionRecord, TenantId};
use rusqlite::{params, Connection, OptionalExtension, Row};
use time::OffsetDateTime;

use super::connection::{restore_sync, SYNC_FULL};
use super::log::{entry_from_row, SqliteAudit, ENTRY_COLUMNS};
use super::{fmt_time, seq_to_i64, usize_to_i64};
use crate::chain::{ChainRef, CHAIN_GENESIS_VERSION};
use crate::chain_engine::{self, ChainTx, CheckpointTx, CommitFailure, HeadCheckpoint};
use crate::chains::{not_served, stamped, tenant_chain, AuditChainsIn};
use crate::checkpoint::{
    verify_with_checkpoints_in, version_problem, Checkpoint, CheckpointKeys, SignedVerifyReport,
    Start,
};
use crate::error::AuditError;
use crate::log::{verify_entries_in, AuditEntry, VerifyReport};
use crate::pending::ChainOptions;

/// Migration 14: the tables of the tenants' chains and their guards. Every table is `WITHOUT
/// ROWID`, keyed by the tenant first, so `attenuo audit compact` has no rowid to keep.
pub(super) const TENANT_CHAIN_SCHEMA: &str = r#"
CREATE TABLE chain_meta (
    tenant          TEXT    NOT NULL PRIMARY KEY
                    CHECK (length(tenant) BETWEEN 1 AND 40 AND tenant <> 'default'
                           AND tenant NOT GLOB '*[^a-z0-9-]*'),
    genesis_version INTEGER NOT NULL CHECK (genesis_version = 2),
    v2_from_seq     INTEGER NOT NULL CHECK (v2_from_seq = 1),
    genesis_hash    TEXT    NOT NULL CHECK (length(genesis_hash) = 64)
) WITHOUT ROWID;
CREATE TABLE tenant_audit (
    tenant              TEXT    NOT NULL,
    seq                 INTEGER NOT NULL CHECK (seq > 0),
    prev_hash           TEXT    NOT NULL,
    entry_hash          TEXT    NOT NULL,
    at                  TEXT    NOT NULL,
    decision            TEXT    NOT NULL,
    reason              TEXT    NOT NULL,
    originating_subject TEXT    NOT NULL,
    agents              TEXT    NOT NULL,
    chain_depth         INTEGER NOT NULL,
    chain_digest        TEXT    NOT NULL,
    leases              TEXT    NOT NULL,
    server              TEXT    NOT NULL,
    tool                TEXT    NOT NULL,
    arguments_digest    TEXT    NOT NULL,
    session_id          TEXT    NULL,
    policy_ids          TEXT    NOT NULL,
    record_json         TEXT    NOT NULL,
    kind                TEXT    NOT NULL,
    chain_id            TEXT    NULL,
    PRIMARY KEY (tenant, seq),
    UNIQUE (tenant, entry_hash)
) WITHOUT ROWID;
CREATE INDEX tenant_audit_record_id_idx ON tenant_audit
    (tenant, CASE WHEN json_valid(record_json) THEN json_extract(record_json, '$.id') END);
CREATE TABLE tenant_checkpoints (
    tenant    TEXT    NOT NULL,
    seq       INTEGER NOT NULL CHECK (seq >= 0),
    head_hash TEXT    NOT NULL,
    at        TEXT    NOT NULL,
    kid       TEXT    NOT NULL,
    signature TEXT    NOT NULL,
    PRIMARY KEY (tenant, seq)
) WITHOUT ROWID;
CREATE TABLE tenant_audit_anchors (
    tenant               TEXT    NOT NULL,
    through_seq          INTEGER NOT NULL CHECK (through_seq > 0),
    through_hash         TEXT    NOT NULL,
    prune_seq            INTEGER NOT NULL,
    prune_entry_hash     TEXT    NOT NULL,
    previous_through_seq INTEGER NULL,
    archive_sha256       TEXT    NULL,
    at                   TEXT    NOT NULL,
    kid                  TEXT    NOT NULL,
    signature            TEXT    NOT NULL,
    state                TEXT    NOT NULL,
    shipped_at           TEXT    NULL,
    PRIMARY KEY (tenant, through_seq),
    UNIQUE (tenant, prune_seq)
) WITHOUT ROWID;

CREATE TRIGGER chain_meta_no_change BEFORE UPDATE ON chain_meta BEGIN
    SELECT RAISE(ABORT, 'attenuo: chain_meta rows are never changed');
END;
CREATE TRIGGER chain_meta_no_delete BEFORE DELETE ON chain_meta BEGIN
    SELECT RAISE(ABORT, 'attenuo: chain_meta rows are never deleted');
END;

CREATE TRIGGER tenant_audit_chain BEFORE INSERT ON tenant_audit BEGIN
    SELECT RAISE(ABORT, 'attenuo: a tenant chain row needs its chain_meta row')
        WHERE NOT EXISTS (SELECT 1 FROM chain_meta m WHERE m.tenant = NEW.tenant);
    SELECT RAISE(ABORT, 'attenuo: a tenant chain row is not the next seq of its tenant')
        WHERE NEW.seq IS NOT (SELECT COALESCE(MAX(a.seq), 0) + 1 FROM tenant_audit a
                              WHERE a.tenant = NEW.tenant);
    SELECT RAISE(ABORT, 'attenuo: a tenant chain row does not link to the row before it')
        WHERE NEW.prev_hash IS NOT (CASE WHEN NEW.seq = 1
            THEN (SELECT m.genesis_hash FROM chain_meta m WHERE m.tenant = NEW.tenant)
            ELSE (SELECT a.entry_hash FROM tenant_audit a
                  WHERE a.tenant = NEW.tenant AND a.seq = NEW.seq - 1) END);
    SELECT RAISE(ABORT, 'attenuo: a tenant chain row names another tenant in its record')
        WHERE NOT json_valid(NEW.record_json)
           OR json_extract(NEW.record_json, '$.tenant') IS NOT NEW.tenant;
END;
CREATE TRIGGER tenant_audit_no_update BEFORE UPDATE ON tenant_audit BEGIN
    SELECT RAISE(ABORT, 'attenuo: UPDATE on tenant_audit is refused: the audit tables are append-only');
END;
CREATE TRIGGER tenant_audit_no_delete BEFORE DELETE ON tenant_audit BEGIN
    SELECT RAISE(ABORT, 'attenuo: DELETE on tenant_audit is refused: a tenant chain is not pruned by this version');
END;

CREATE TRIGGER tenant_checkpoints_insert BEFORE INSERT ON tenant_checkpoints BEGIN
    SELECT RAISE(ABORT, 'attenuo: a tenant checkpoint names another hash than the row there')
        WHERE NEW.head_hash IS NOT (CASE
            WHEN NEW.seq = 0 AND NOT EXISTS (SELECT 1 FROM tenant_audit a
                                             WHERE a.tenant = NEW.tenant)
            THEN (SELECT m.genesis_hash FROM chain_meta m WHERE m.tenant = NEW.tenant)
            ELSE (SELECT a.entry_hash FROM tenant_audit a
                  WHERE a.tenant = NEW.tenant AND a.seq = NEW.seq) END);
END;
CREATE TRIGGER tenant_checkpoints_no_update BEFORE UPDATE ON tenant_checkpoints BEGIN
    SELECT RAISE(ABORT, 'attenuo: UPDATE on tenant_checkpoints is refused: the audit tables are append-only');
END;
CREATE TRIGGER tenant_checkpoints_no_delete BEFORE DELETE ON tenant_checkpoints BEGIN
    SELECT RAISE(ABORT, 'attenuo: DELETE on tenant_checkpoints is refused: a tenant chain is not pruned by this version');
END;

CREATE TRIGGER tenant_audit_anchors_no_insert BEFORE INSERT ON tenant_audit_anchors BEGIN
    SELECT RAISE(ABORT, 'attenuo: a tenant chain is not pruned by this version: no anchor is written');
END;
CREATE TRIGGER tenant_audit_anchors_no_update BEFORE UPDATE ON tenant_audit_anchors BEGIN
    SELECT RAISE(ABORT, 'attenuo: UPDATE on tenant_audit_anchors is refused');
END;
CREATE TRIGGER tenant_audit_anchors_no_delete BEFORE DELETE ON tenant_audit_anchors BEGIN
    SELECT RAISE(ABORT, 'attenuo: DELETE on tenant_audit_anchors is refused');
END;
"#;

/// The names of migration 14's tables, which `attenuo store import` reads.
#[cfg(feature = "postgres")]
pub(crate) const TENANT_CHAIN_TABLES: &[&str] = &[
    "chain_meta",
    "tenant_audit",
    "tenant_checkpoints",
    "tenant_audit_anchors",
];

/// The entry columns of [`ENTRY_COLUMNS`], read from `tenant_audit`.
fn select_entries(rest: &str) -> String {
    format!("SELECT {ENTRY_COLUMNS} FROM tenant_audit WHERE tenant = ?1 {rest}")
}

/// A checkpoint row of `tenant`'s chain: a version 2 checkpoint of the tenant.
fn checkpoint_of(tenant: &TenantId) -> impl Fn(&Row<'_>) -> rusqlite::Result<Checkpoint> + '_ {
    move |row| {
        let seq: i64 = row.get(0)?;
        Ok(Checkpoint {
            seq: u64::try_from(seq.max(0)).unwrap_or(0),
            head_hash: row.get(1)?,
            at: row.get(2)?,
            kid: row.get(3)?,
            signature: row.get(4)?,
            tenant: Some(tenant.as_str().to_string()),
        })
    }
}

/// The chain engine's view of one SQLite transaction on the chain of one tenant (not the
/// default): every statement names `tenant_audit`, `tenant_checkpoints` or `chain_meta` and
/// binds the tenant.
pub(super) struct TenantTx<'a> {
    pub(super) conn: &'a Connection,
    pub(super) chain: &'a ChainRef,
    pub(super) tenant: &'a TenantId,
}

impl<'a> TenantTx<'a> {
    /// `None` for the default chain, which is never read or written through this.
    pub(super) fn new(conn: &'a Connection, chain: &'a ChainRef) -> Option<Self> {
        let tenant = chain.tenant()?;
        Some(Self {
            conn,
            chain,
            tenant,
        })
    }

    /// The chain's `chain_meta` row, made when it is missing: version 2, from seq 1, with the
    /// chain's genesis.
    fn ensure_meta(&self) -> Result<(), AuditError> {
        self.conn
            .prepare_cached(
                "INSERT OR IGNORE INTO chain_meta (tenant, genesis_version, v2_from_seq, \
                 genesis_hash) VALUES (?1, ?2, 1, ?3)",
            )?
            .execute(params![
                self.tenant.as_str(),
                CHAIN_GENESIS_VERSION,
                self.chain.genesis_hash()
            ])?;
        Ok(())
    }
}

impl ChainTx for TenantTx<'_> {
    /// `(0, genesis)` for a chain never written: a tenant's chain is never pruned in this
    /// release, so its newest row is its head.
    fn head_link(&mut self) -> Result<(u64, String), AuditError> {
        let link = self
            .conn
            .prepare_cached(
                "SELECT seq, entry_hash FROM tenant_audit WHERE tenant = ?1 \
                 ORDER BY seq DESC LIMIT 1",
            )?
            .query_row([self.tenant.as_str()], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
            })
            .optional()?;
        match link {
            None => Ok((0, self.chain.genesis_hash())),
            Some((seq, hash)) => match u64::try_from(seq) {
                Ok(seq) => Ok((seq, hash)),
                Err(_) => Err(AuditError::Corrupt {
                    seq: 0,
                    detail: format!("negative seq {seq}"),
                }),
            },
        }
    }

    fn newest_checkpoint_seq(&mut self) -> Result<u64, AuditError> {
        let seq: i64 = self
            .conn
            .prepare_cached(
                "SELECT COALESCE(MAX(seq), 0) FROM tenant_checkpoints WHERE tenant = ?1",
            )?
            .query_row([self.tenant.as_str()], |r| r.get(0))?;
        Ok(u64::try_from(seq).unwrap_or(0))
    }

    fn insert_entry(&mut self, entry: &AuditEntry, record_json: &str) -> Result<(), AuditError> {
        if entry.seq == 1 {
            self.ensure_meta()?;
        }
        let r = &entry.record;
        self.conn
            .prepare_cached(
                "INSERT INTO tenant_audit (tenant, seq, prev_hash, entry_hash, at, decision, \
                 reason, originating_subject, agents, chain_depth, chain_digest, leases, server, \
                 tool, arguments_digest, session_id, policy_ids, record_json, kind, chain_id) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, \
                 ?17, ?18, ?19, ?20)",
            )?
            .execute(params![
                self.tenant.as_str(),
                seq_to_i64(entry.seq)?,
                entry.prev_hash,
                entry.entry_hash,
                fmt_time(r.at)?,
                r.decision.as_str(),
                r.reason,
                r.originating_subject,
                serde_json::to_string(&r.agents)?,
                usize_to_i64(r.chain_depth),
                r.chain_digest,
                serde_json::to_string(&r.leases)?,
                r.server,
                r.tool,
                r.arguments_digest,
                r.session_id,
                serde_json::to_string(&r.policy_ids)?,
                record_json,
                r.kind.as_str(),
                r.chain_id,
            ])?;
        Ok(())
    }

    fn checkpoint_at(&mut self, seq: u64) -> Result<Option<Checkpoint>, AuditError> {
        let Ok(seq) = i64::try_from(seq) else {
            return Ok(None);
        };
        Ok(self
            .conn
            .prepare_cached(
                "SELECT seq, head_hash, at, kid, signature FROM tenant_checkpoints \
                 WHERE tenant = ?1 AND seq = ?2",
            )?
            .query_row(
                params![self.tenant.as_str(), seq],
                checkpoint_of(self.tenant),
            )
            .optional()?)
    }

    /// A checkpoint that is not a version 2 checkpoint of this chain's tenant is refused
    /// before anything is written.
    fn insert_checkpoint_if_absent(&mut self, cp: &Checkpoint) -> Result<bool, AuditError> {
        if let Some(problem) = version_problem(self.chain, cp.tenant.as_deref()) {
            return Err(AuditError::ChainNotServed(problem));
        }
        self.ensure_meta()?;
        let n = self
            .conn
            .prepare_cached(
                "INSERT OR IGNORE INTO tenant_checkpoints (tenant, seq, head_hash, at, kid, \
                 signature) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?
            .execute(params![
                self.tenant.as_str(),
                seq_to_i64(cp.seq)?,
                cp.head_hash,
                cp.at,
                cp.kid,
                cp.signature
            ])?;
        Ok(n == 1)
    }
}

impl CheckpointTx for TenantTx<'_> {
    fn entry(&mut self, seq: u64) -> Result<Option<AuditEntry>, AuditError> {
        let Ok(seq) = i64::try_from(seq) else {
            return Ok(None);
        };
        self.conn
            .prepare_cached(&select_entries("AND seq = ?2"))?
            .query_row(params![self.tenant.as_str(), seq], |row| {
                Ok(entry_from_row(row))
            })
            .optional()?
            .transpose()
    }

    /// A tenant's chain has no anchor in this release (its insert is refused).
    fn newest_anchor(&mut self) -> Result<Option<crate::prune::StoredAnchor>, AuditError> {
        Ok(None)
    }
}

impl SqliteAudit {
    /// One transaction of a tenant's append: [`chain_engine::append_in`] over [`TenantTx`]
    /// under the write gate, then the `COMMIT`, settled as the default chain's
    /// ([`chain_engine::settle_commit`]) when it fails.
    fn commit_tenant(
        &self,
        conn: &mut Connection,
        chain: &ChainRef,
        records: Vec<DecisionRecord>,
        slack: bool,
        sync: bool,
    ) -> chain_engine::Committed {
        let inner = &self.inner;
        if let Err(e) = inner.end_open_transaction(conn) {
            return Err(CommitFailure::NotCommitted(e, records));
        }
        if let Err(e) = inner.single.refuse_if_latched() {
            return Err(CommitFailure::NotCommitted(e, records));
        }
        let level = inner.relaxed_sync.filter(|_| sync);
        if level.is_some() {
            if let Err(e) = conn.pragma_update(None, "synchronous", SYNC_FULL) {
                return Err(CommitFailure::NotCommitted(e.into(), records));
            }
        }
        let out = self.commit_tenant_tx(conn, chain, records, slack);
        if let Some(level) = level {
            restore_sync(conn, level);
        }
        out
    }

    fn commit_tenant_tx(
        &self,
        conn: &mut Connection,
        chain: &ChainRef,
        records: Vec<DecisionRecord>,
        slack: bool,
    ) -> chain_engine::Committed {
        let inner = &self.inner;
        let gate = inner.gate.hold();
        let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(tx) => tx,
            Err(e) => return Err(CommitFailure::NotCommitted(e.into(), records)),
        };
        let every = inner.checkpointing.as_ref().map(|c| c.every);
        let Some(mut ttx) = TenantTx::new(&tx, chain) else {
            return Err(CommitFailure::NotCommitted(
                AuditError::ChainNotServed("the default chain is not a tenant chain".into()),
                records,
            ));
        };
        let appended = match chain_engine::append_in(&mut ttx, records, every, slack) {
            Ok(a) => a,
            Err(failure) => {
                drop(tx);
                return Err(failure.into());
            }
        };
        if appended.entries.is_empty() {
            drop(tx);
            return Ok((appended.entries, appended.rest));
        }
        let sent = inner.send_commit(tx);
        let failed = match sent {
            Ok(()) => None,
            Err((error, left_open)) => {
                let found = appended
                    .entries
                    .first()
                    .map_or(Ok(None), |first| self.lookup_tenant(conn, chain, first));
                let outcome = chain_engine::settle_commit(&appended.entries, left_open, found);
                Some((error, outcome))
            }
        };
        drop(gate);
        match failed {
            None => Ok((appended.entries, appended.rest)),
            Some((error, outcome)) => {
                tracing::error!(
                    chain = %chain,
                    head = appended.head,
                    error = %error,
                    outcome = ?outcome,
                    "attenuo-audit: a tenant chain's commit failed with its outcome open"
                );
                Err(CommitFailure::Uncertain(chain_engine::Uncertain {
                    outcome,
                    error,
                    written: appended.entries.len(),
                    rest: appended.rest.len(),
                }))
            }
        }
    }

    /// After a failed `COMMIT`: `(seq, entry_hash)` of the row of the chain that holds the
    /// record id of `first`, read on the writer's connection once any transaction left open
    /// is rolled back.
    fn lookup_tenant(
        &self,
        conn: &Connection,
        chain: &ChainRef,
        first: &AuditEntry,
    ) -> Result<Option<(u64, String)>, AuditError> {
        self.inner.end_open_transaction(conn)?;
        let Some(tenant) = chain.tenant() else {
            return Ok(None);
        };
        let row = conn
            .prepare_cached(
                "SELECT seq, entry_hash FROM tenant_audit WHERE tenant = ?1 AND \
                 (CASE WHEN json_valid(record_json) THEN json_extract(record_json, '$.id') END) \
                 = ?2 ORDER BY seq LIMIT 1",
            )?
            .query_row(params![tenant.as_str(), first.record.id.to_string()], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
            })
            .optional()?;
        Ok(row.map(|(seq, hash)| (u64::try_from(seq).unwrap_or(0), hash)))
    }

    /// The newest seq and the checkpoints of `tenant`'s chain, in one read transaction.
    fn tenant_snapshot(&self, tenant: &TenantId) -> Result<(i64, Vec<Checkpoint>), AuditError> {
        let mut conn = self.read_conn()?;
        let tx = conn.transaction()?;
        let upper: i64 = tx.query_row(
            "SELECT COALESCE(MAX(seq), 0) FROM tenant_audit WHERE tenant = ?1",
            [tenant.as_str()],
            |r| r.get(0),
        )?;
        let checkpoints: Vec<Checkpoint> = {
            let mut stmt = tx.prepare_cached(
                "SELECT seq, head_hash, at, kid, signature FROM tenant_checkpoints \
                 WHERE tenant = ?1 ORDER BY seq",
            )?;
            let rows = stmt.query_map([tenant.as_str()], checkpoint_of(tenant))?;
            rows.collect::<Result<_, _>>()?
        };
        let anchors: i64 = tx.query_row(
            "SELECT COUNT(*) FROM tenant_audit_anchors WHERE tenant = ?1",
            [tenant.as_str()],
            |r| r.get(0),
        )?;
        tx.commit()?;
        if anchors > 0 {
            return Err(AuditError::Corrupt {
                seq: 0,
                detail: format!(
                    "the chain of tenant `{tenant}` holds an anchor, which this version never \
                     writes"
                ),
            });
        }
        Ok((upper, checkpoints))
    }

    /// The entries of `tenant`'s chain with `seq <= upper`, in order, a page at a time (as
    /// [`SqliteAudit::entries_through`] for the default chain).
    fn tenant_entries_through<'a>(
        &'a self,
        tenant: &'a TenantId,
        upper: i64,
    ) -> impl Iterator<Item = Result<AuditEntry, AuditError>> + 'a {
        const PAGE: i64 = 1000;
        let sql = select_entries("AND seq >= ?2 AND seq <= ?3 ORDER BY seq LIMIT ?4");
        let mut next: i64 = 1;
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
            let read = (|| -> Result<(), AuditError> {
                let conn = self.read_conn()?;
                let mut stmt = conn.prepare_cached(&sql)?;
                let mut rows = stmt.query(params![tenant.as_str(), next, upper, PAGE])?;
                let mut n = 0;
                while let Some(row) = rows.next()? {
                    n += 1;
                    let seq: i64 = row.get(0)?;
                    next = seq.saturating_add(1);
                    page.push_back(entry_from_row(row));
                }
                if n < PAGE || next > upper {
                    done = true;
                }
                Ok(())
            })();
            if let Err(e) = read {
                done = true;
                page.push_back(Err(e));
            }
        })
    }
}

impl AuditChainsIn for SqliteAudit {
    fn chain_append(
        &self,
        tenant: &TenantId,
        record: DecisionRecord,
        opts: ChainOptions,
    ) -> Result<AuditEntry, AuditError> {
        let chain = tenant_chain(tenant)?;
        let record = stamped(&chain, record)?;
        // Latched: nothing more is written to any chain (ADR-0038).
        self.inner.single.refuse_if_latched()?;
        if self.inner.single.watching() {
            return Err(not_served(
                tenant,
                "an append while the single-writer latch is on",
            ));
        }
        self.inner.signer.yield_to_signer();
        let mut conn = self.inner.conn.lock()?;
        let mut results = chain_engine::append_batch(
            vec![record],
            &[opts.slack],
            |records, slack| self.commit_tenant(&mut conn, &chain, records, slack, opts.synced),
            || {
                Err(not_served(
                    tenant,
                    "a wait at the bound of unsigned entries (ask for a checkpoint of the \
                     chain's head)",
                ))
            },
        );
        results
            .pop()
            .unwrap_or_else(|| Err(chain_engine::no_entry_for_record()))
    }

    fn chain_head(&self, tenant: &TenantId) -> Result<Option<AuditEntry>, AuditError> {
        tenant_chain(tenant)?;
        let conn = self.read_conn()?;
        let head = conn
            .prepare_cached(&select_entries("ORDER BY seq DESC LIMIT 1"))?
            .query_row([tenant.as_str()], |row| Ok(entry_from_row(row)))
            .optional()?;
        head.transpose()
    }

    fn chain_range(
        &self,
        tenant: &TenantId,
        from_seq: u64,
        limit: usize,
    ) -> Result<Vec<AuditEntry>, AuditError> {
        tenant_chain(tenant)?;
        let conn = self.read_conn()?;
        let mut stmt =
            conn.prepare_cached(&select_entries("AND seq >= ?2 ORDER BY seq LIMIT ?3"))?;
        let rows = stmt.query_map(
            params![
                tenant.as_str(),
                i64::try_from(from_seq).unwrap_or(i64::MAX),
                usize_to_i64(limit)
            ],
            |row| Ok(entry_from_row(row)),
        )?;
        rows.map(|r| r?).collect()
    }

    fn chain_verify(&self, tenant: &TenantId) -> Result<VerifyReport, AuditError> {
        let chain = tenant_chain(tenant)?;
        let (upper, _) = self.tenant_snapshot(tenant)?;
        verify_entries_in(&chain, self.tenant_entries_through(tenant, upper))
    }

    fn chain_verify_signed(
        &self,
        tenant: &TenantId,
        keys: &CheckpointKeys,
    ) -> Result<SignedVerifyReport, AuditError> {
        let chain = tenant_chain(tenant)?;
        let (upper, checkpoints) = self.tenant_snapshot(tenant)?;
        verify_with_checkpoints_in(
            &chain,
            self.tenant_entries_through(tenant, upper),
            &checkpoints,
            keys,
            Start::Genesis,
        )
    }

    /// Read the head and what it owes in one transaction, sign with no lock held, then store
    /// the signature in a transaction of its own at `synchronous=FULL`, the signer's key held
    /// from its `kid` check to the commit (as the default chain's signer). The checkpoint is
    /// not handed to the checkpoint hook: the sink keeps one prefix per chain only from part
    /// 5c on.
    fn chain_checkpoint_signed(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
    ) -> Result<Checkpoint, AuditError> {
        let chain = tenant_chain(tenant)?;
        let c = self
            .inner
            .checkpointing
            .as_ref()
            .ok_or(AuditError::NoCheckpointSigner)?;
        let target = {
            let mut conn = self.inner.conn.lock()?;
            self.inner.end_open_transaction(&conn)?;
            let tx = conn.transaction()?;
            let Some(mut ttx) = TenantTx::new(&tx, &chain) else {
                return Err(AuditError::ChainNotServed("not a tenant chain".into()));
            };
            match chain_engine::head_target_in(&mut ttx, &chain, now)? {
                HeadCheckpoint::Stored(cp) => return Ok(cp),
                HeadCheckpoint::Owed(t) => t,
            }
        };
        let cp = chain_engine::sign_target_in(&c.signer(), &chain, &target, None)?;
        self.inner.single.refuse_if_latched()?;
        let mut conn = self.inner.conn.lock()?;
        self.inner.end_open_transaction(&conn)?;
        let key = c
            .signer
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let level = self.inner.relaxed_sync;
        if level.is_some() {
            conn.pragma_update(None, "synchronous", SYNC_FULL)?;
        }
        let stored = (|| {
            let _gate = self.inner.gate.hold();
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let Some(mut ttx) = TenantTx::new(&tx, &chain) else {
                return Err(AuditError::ChainNotServed("not a tenant chain".into()));
            };
            let (stored, _) = chain_engine::store_signed(&mut ttx, &cp, &key.kid())?;
            tx.commit()?;
            Ok(stored)
        })();
        if let Some(level) = level {
            restore_sync(&conn, level);
        }
        drop(key);
        stored
    }

    fn chain_checkpoints_between(
        &self,
        tenant: &TenantId,
        from: u64,
        to: u64,
    ) -> Result<Vec<Checkpoint>, AuditError> {
        tenant_chain(tenant)?;
        let conn = self.read_conn()?;
        let mut stmt = conn.prepare_cached(
            "SELECT seq, head_hash, at, kid, signature FROM tenant_checkpoints \
             WHERE tenant = ?1 AND seq >= ?2 AND seq <= ?3 ORDER BY seq",
        )?;
        let rows = stmt.query_map(
            params![
                tenant.as_str(),
                i64::try_from(from).unwrap_or(i64::MAX),
                i64::try_from(to).unwrap_or(i64::MAX)
            ],
            checkpoint_of(tenant),
        )?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

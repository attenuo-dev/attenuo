//! The chains of the tenants other than the default on SQLite (ADR-0039 section 6; plan PR 5,
//! part 5a): the tables of schema 14 and their guards as schemas 15, 18 and 19 left them
//! (prunes, the record format gate, imported chains), the chain engine's transaction over
//! them, and [`AuditChainsIn`] for [`SqliteAudit`].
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
//! **The guards** ([`TENANT_CHAIN_SCHEMA`], made again for both forms of a chain by
//! [`IMPORTED_CHAIN_SCHEMA`]) are what SQLite can hold of the Postgres triggers: a row of a
//! tenant's chain is the next seq of that tenant, links to the row before it (or, as its
//! first row, to the genesis `chain_meta` names or to the boundary of the imported anchor at
//! `base_seq`) and names the tenant in its record (no tenant in an imported section); a
//! checkpoint names a row of its tenant, or the genesis at seq 0 of an empty chain; nothing is
//! updated or deleted, and an anchor is a prune's or an imported one. SQLite cannot hash, so the entry hash itself is the
//! verify's to check, and `chain_meta` stores the genesis hash the store computed. As on the
//! default chain, these stop a bug in this crate, not someone who can write the file: such a
//! person can drop the triggers. A verify against the signed checkpoints is what catches that.

use std::collections::BTreeMap;
use std::time::Instant;

use attenuo_core::{DecisionRecord, LeaseId, TenantId};
use rusqlite::{params, Connection, OptionalExtension, Row};
use time::OffsetDateTime;

use super::log::{entry_from_row, query_entries, SqliteAudit, SqliteTx, ENTRY_COLUMNS};
use super::{fmt_time, seq_to_i64, usize_to_i64};
use crate::chain::{ChainMeta, ChainRef, CHAIN_GENESIS_VERSION};
use crate::chain_engine::{self, ChainTx, CheckpointTx, ImportedBy};
use crate::chain_keys::KeyHolders;
use crate::chains::{
    check_import, issuance_of, own_entries, refuse_imported_head, signed_floor, stamped,
    tenant_chain, AuditChainsIn, ChainImport, HeadNeeds,
};
use crate::checkpoint::{version_problem, Checkpoint, CheckpointKeys, SignedVerifyReport};
use crate::error::AuditError;
use crate::log::{verify_entries_in, AuditEntry, VerifyReport, GENESIS_HASH};
use crate::pending::ChainOptions;
use crate::prune::StoredAnchor;
use crate::query::{like_contains, EntryFilter, Order, Search};
use crate::record_seal::PageEntry;
use crate::seal::TagField;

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

/// Migration 15: a tenant's chain is pruned behind its own anchor (plan PR 5, part 5c). The
/// guards of migration 14 that refused every delete and every anchor are replaced by the
/// checks the Postgres triggers make on the default tables (`triggers.sql`), for one tenant's
/// rows at a time:
///
/// - a row of `tenant_audit` is deleted only at or below the `through_seq` of its tenant's
///   newest anchor, and a checkpoint only strictly below it (the checkpoint at the boundary
///   stays: the anchor names it);
/// - a new anchor is stored `deleting` and not shipped; its prune record is its tenant's
///   newest row; its boundary is past its tenant's newest anchor, which it names as the
///   previous one, and below the prune record, at a row and a checkpoint of its tenant that
///   both hold `through_hash`;
/// - an anchor changes only its `state` (from `deleting` to `done`) and `shipped_at` (set
///   once), and is never deleted.
///
/// SQLite has no roles, so there is no prune role to check, and it cannot tell which
/// transaction wrote a row; the default tables of SQLite have no guards at all. The index
/// serves the live-run guard of a tenant's prune (the first record of each of its runs).
pub(super) const TENANT_PRUNE_SCHEMA: &str = r#"
DROP TRIGGER tenant_audit_no_delete;
DROP TRIGGER tenant_checkpoints_no_delete;
DROP TRIGGER tenant_audit_anchors_no_insert;
DROP TRIGGER tenant_audit_anchors_no_update;

CREATE TRIGGER tenant_audit_delete BEFORE DELETE ON tenant_audit BEGIN
    SELECT RAISE(ABORT, 'attenuo: a tenant chain row is not covered by its tenant''s prune anchor')
        WHERE OLD.seq > COALESCE((SELECT MAX(n.through_seq) FROM tenant_audit_anchors n
                                  WHERE n.tenant = OLD.tenant), 0);
END;
CREATE TRIGGER tenant_checkpoints_delete BEFORE DELETE ON tenant_checkpoints BEGIN
    SELECT RAISE(ABORT, 'attenuo: a tenant checkpoint is not below its tenant''s prune anchor')
        WHERE OLD.seq >= COALESCE((SELECT MAX(n.through_seq) FROM tenant_audit_anchors n
                                   WHERE n.tenant = OLD.tenant), 0);
END;
CREATE TRIGGER tenant_audit_anchors_insert BEFORE INSERT ON tenant_audit_anchors BEGIN
    SELECT RAISE(ABORT, 'attenuo: an anchor is stored as deleting and not shipped')
        WHERE NEW.state IS NOT 'deleting' OR NEW.shipped_at IS NOT NULL;
    SELECT RAISE(ABORT, 'attenuo: an anchor''s prune record is its tenant''s head')
        WHERE NOT EXISTS (SELECT 1 FROM tenant_audit a
                          WHERE a.tenant = NEW.tenant AND a.seq = NEW.prune_seq
                            AND a.entry_hash = NEW.prune_entry_hash)
           OR NEW.prune_seq IS NOT (SELECT MAX(a.seq) FROM tenant_audit a
                                    WHERE a.tenant = NEW.tenant);
    SELECT RAISE(ABORT, 'attenuo: an anchor''s boundary is past the newest anchor and below its prune record, and names the newest anchor as the previous one')
        WHERE NEW.through_seq >= NEW.prune_seq
           OR NEW.through_seq <= COALESCE((SELECT MAX(n.through_seq) FROM tenant_audit_anchors n
                                           WHERE n.tenant = NEW.tenant), 0)
           OR NEW.previous_through_seq IS NOT (SELECT MAX(n.through_seq)
                                               FROM tenant_audit_anchors n
                                               WHERE n.tenant = NEW.tenant);
    SELECT RAISE(ABORT, 'attenuo: an anchor''s boundary is a row with a checkpoint, of its hash')
        WHERE NEW.through_hash IS NOT (SELECT a.entry_hash FROM tenant_audit a
                                       WHERE a.tenant = NEW.tenant AND a.seq = NEW.through_seq)
           OR NEW.through_hash IS NOT (SELECT c.head_hash FROM tenant_checkpoints c
                                       WHERE c.tenant = NEW.tenant AND c.seq = NEW.through_seq);
END;
CREATE TRIGGER tenant_audit_anchors_update BEFORE UPDATE ON tenant_audit_anchors BEGIN
    SELECT RAISE(ABORT, 'attenuo: an anchor changes only its state and shipped_at, once')
        WHERE NEW.tenant IS NOT OLD.tenant OR NEW.through_seq IS NOT OLD.through_seq
           OR NEW.through_hash IS NOT OLD.through_hash OR NEW.prune_seq IS NOT OLD.prune_seq
           OR NEW.prune_entry_hash IS NOT OLD.prune_entry_hash
           OR NEW.previous_through_seq IS NOT OLD.previous_through_seq
           OR NEW.archive_sha256 IS NOT OLD.archive_sha256 OR NEW.at IS NOT OLD.at
           OR NEW.kid IS NOT OLD.kid OR NEW.signature IS NOT OLD.signature
           OR NEW.state NOT IN ('deleting', 'done')
           OR (OLD.state = 'done' AND NEW.state IS NOT 'done')
           OR (OLD.shipped_at IS NOT NULL AND NEW.shipped_at IS NOT OLD.shipped_at);
END;

CREATE INDEX tenant_audit_chain_id_idx ON tenant_audit (tenant, chain_id, seq);
"#;

/// Migration 19: imported chains (ADR-0039 section 6, point 15; the tenancy design, section
/// 4.1). `chain_meta` is made again with a `base_seq` column and looser checks, its rows copied
/// as they are (`base_seq` 0), and the guards that name it are made again for both forms of a
/// chain:
///
/// - a chain started here: version 2, from seq 1, no base, its genesis computed by the store;
/// - an imported chain: version 1, `v2_from_seq` past `base_seq`, its genesis
///   [`GENESIS_HASH`].
///
/// The guards of a tenant's chain then hold:
///
/// - a row is the next seq of its tenant, from `base_seq + 1`, and links to the row before it;
///   the first row links to the genesis when `base_seq` is 0, else to the boundary hash of the
///   chain's anchor at `base_seq`;
/// - a row at or past `v2_from_seq` names its tenant in its record; a row below it names none;
/// - a checkpoint names the hash of the row at its seq; at seq 0 of an empty chain, or at
///   `base_seq` of an imported chain, the genesis or the boundary anchor's hash; one below
///   `v2_from_seq` (version 1) is refused once the chain has a row at or past it;
/// - an anchor at or past `v2_from_seq` is a prune's, checked as migration 15 checks it; one
///   below it is an imported anchor: of a version 1 chain, at or below `base_seq`, stored
///   `done`, past the newest anchor and naming it as the previous one, with its prune record
///   past its boundary, and only while the chain has no row yet.
///
/// The row checks hold an imported chain to at least one imported row and an imported head of
/// at most [`IMPORTED_HEAD_MAX`](crate::chain::IMPORTED_HEAD_MAX), and keep the platform chain
/// to the native form. The tenant's first row of its own needs a checkpoint of the imported
/// head (SQLite cannot check its signature: a verify does).
///
/// A checkpoint at a seq that has one already is ignored when it names the same hash, and
/// otherwise checked, and refused, as any other: the two triggers of `tenant_checkpoints` each
/// say whether they run, so the outcome does not depend on the order SQLite fires them in.
///
/// SQLite has no roles: what keeps an imported section to the import is that it is written
/// before any row of the chain's own tenant, and that `chain_meta` is written once. The table
/// is `WITHOUT ROWID`, as before, so the insert guards cover every `REPLACE`.
pub(super) const IMPORTED_CHAIN_SCHEMA: &str = r#"
DROP TRIGGER tenant_audit_chain;
DROP TRIGGER tenant_checkpoints_insert;
DROP TRIGGER tenant_audit_anchors_insert;
DROP TRIGGER chain_meta_no_change;
DROP TRIGGER chain_meta_no_delete;
DROP TRIGGER chain_meta_once;
DROP TRIGGER tenant_checkpoints_once;

CREATE TABLE chain_meta_v19 (
    tenant          TEXT    NOT NULL PRIMARY KEY
                    CHECK (typeof(tenant) = 'text' AND length(tenant) BETWEEN 1 AND 40
                           AND tenant <> 'default' AND tenant NOT GLOB '*[^a-z0-9-]*'),
    genesis_version INTEGER NOT NULL CHECK (genesis_version IN (1, 2)),
    v2_from_seq     INTEGER NOT NULL CHECK (typeof(v2_from_seq) = 'integer' AND v2_from_seq >= 1),
    genesis_hash    TEXT    NOT NULL CHECK (length(genesis_hash) = 64),
    base_seq        INTEGER NOT NULL DEFAULT 0
                    CHECK (typeof(base_seq) = 'integer' AND base_seq >= 0),
    CHECK ((genesis_version = 2 AND v2_from_seq = 1 AND base_seq = 0)
           OR (genesis_version = 1 AND v2_from_seq > base_seq + 1
               AND v2_from_seq <= 281474976710657)),
    CHECK (genesis_version = 2
           OR genesis_hash = hex(zeroblob(32))),
    CHECK (genesis_version = 2 OR tenant <> 'platform')
) WITHOUT ROWID;
INSERT INTO chain_meta_v19 (tenant, genesis_version, v2_from_seq, genesis_hash, base_seq)
    SELECT tenant, genesis_version, v2_from_seq, genesis_hash, 0 FROM chain_meta;
DROP TABLE chain_meta;
ALTER TABLE chain_meta_v19 RENAME TO chain_meta;

CREATE TRIGGER chain_meta_no_change BEFORE UPDATE ON chain_meta BEGIN
    SELECT RAISE(ABORT, 'attenuo: chain_meta rows are never changed');
END;
CREATE TRIGGER chain_meta_no_delete BEFORE DELETE ON chain_meta BEGIN
    SELECT RAISE(ABORT, 'attenuo: chain_meta rows are never deleted');
END;
CREATE TRIGGER chain_meta_once BEFORE INSERT ON chain_meta
WHEN EXISTS (SELECT 1 FROM chain_meta m WHERE m.tenant = NEW.tenant)
BEGIN
    SELECT RAISE(ABORT, 'attenuo: a tenant''s chain_meta row is written once and never replaced')
        WHERE NOT EXISTS (SELECT 1 FROM chain_meta m
                          WHERE m.tenant = NEW.tenant
                            AND m.genesis_version IS NEW.genesis_version
                            AND m.v2_from_seq IS NEW.v2_from_seq
                            AND m.genesis_hash IS NEW.genesis_hash
                            AND m.base_seq IS NEW.base_seq);
    SELECT RAISE(IGNORE);
END;

CREATE TRIGGER tenant_audit_chain BEFORE INSERT ON tenant_audit BEGIN
    SELECT RAISE(ABORT, 'attenuo: a tenant chain row needs its chain_meta row')
        WHERE NOT EXISTS (SELECT 1 FROM chain_meta m WHERE m.tenant = NEW.tenant);
    SELECT RAISE(ABORT, 'attenuo: a tenant chain row is not the next seq of its tenant')
        WHERE NEW.seq IS NOT (SELECT COALESCE((SELECT MAX(a.seq) FROM tenant_audit a
                                               WHERE a.tenant = NEW.tenant), m.base_seq) + 1
                              FROM chain_meta m WHERE m.tenant = NEW.tenant);
    SELECT RAISE(ABORT, 'attenuo: a tenant chain row does not link to the row before it')
        WHERE NEW.prev_hash IS NOT (SELECT CASE
            WHEN NEW.seq = m.base_seq + 1 AND m.base_seq = 0 THEN m.genesis_hash
            WHEN NEW.seq = m.base_seq + 1
            THEN (SELECT n.through_hash FROM tenant_audit_anchors n
                  WHERE n.tenant = NEW.tenant AND n.through_seq = m.base_seq)
            ELSE (SELECT a.entry_hash FROM tenant_audit a
                  WHERE a.tenant = NEW.tenant AND a.seq = NEW.seq - 1) END
            FROM chain_meta m WHERE m.tenant = NEW.tenant);
    SELECT RAISE(ABORT, 'attenuo: a tenant chain row names another tenant in its record')
        WHERE NOT json_valid(NEW.record_json)
           OR (NEW.seq >= (SELECT m.v2_from_seq FROM chain_meta m WHERE m.tenant = NEW.tenant)
               AND json_extract(NEW.record_json, '$.tenant') IS NOT NEW.tenant);
    SELECT RAISE(ABORT, 'attenuo: a row of an imported section names a tenant in its record')
        WHERE NEW.seq < (SELECT m.v2_from_seq FROM chain_meta m WHERE m.tenant = NEW.tenant)
          AND json_type(NEW.record_json, '$.tenant') IS NOT NULL;
    SELECT RAISE(ABORT, 'attenuo: the first row of the tenant after an imported section needs the checkpoint of its head')
        WHERE EXISTS (SELECT 1 FROM chain_meta m
                      WHERE m.tenant = NEW.tenant AND m.genesis_version = 1
                        AND NEW.seq = m.v2_from_seq
                        AND NOT EXISTS (SELECT 1 FROM tenant_checkpoints c
                                        WHERE c.tenant = NEW.tenant
                                          AND c.seq = m.v2_from_seq - 1));
END;

CREATE TRIGGER tenant_checkpoints_once BEFORE INSERT ON tenant_checkpoints
WHEN EXISTS (SELECT 1 FROM tenant_checkpoints c
             WHERE c.tenant = NEW.tenant AND c.seq = NEW.seq AND c.head_hash IS NEW.head_hash)
BEGIN
    SELECT RAISE(IGNORE);
END;

CREATE TRIGGER tenant_checkpoints_insert BEFORE INSERT ON tenant_checkpoints
WHEN NOT EXISTS (SELECT 1 FROM tenant_checkpoints c
                 WHERE c.tenant = NEW.tenant AND c.seq = NEW.seq AND c.head_hash IS NEW.head_hash)
BEGIN
    SELECT RAISE(ABORT, 'attenuo: a tenant checkpoint names another hash than the row there')
        WHERE NEW.head_hash IS NOT (SELECT CASE
            WHEN NEW.seq = 0 AND m.base_seq = 0
                 AND NOT EXISTS (SELECT 1 FROM tenant_audit a WHERE a.tenant = NEW.tenant)
            THEN m.genesis_hash
            WHEN m.genesis_version = 1 AND NEW.seq = m.base_seq AND m.base_seq = 0
            THEN m.genesis_hash
            WHEN m.genesis_version = 1 AND NEW.seq = m.base_seq
            THEN (SELECT n.through_hash FROM tenant_audit_anchors n
                  WHERE n.tenant = NEW.tenant AND n.through_seq = m.base_seq)
            ELSE (SELECT a.entry_hash FROM tenant_audit a
                  WHERE a.tenant = NEW.tenant AND a.seq = NEW.seq) END
            FROM chain_meta m WHERE m.tenant = NEW.tenant);
    SELECT RAISE(ABORT, 'attenuo: a checkpoint below v2_from_seq is written before the chain''s own rows')
        WHERE EXISTS (SELECT 1 FROM chain_meta m, tenant_audit a
                      WHERE m.tenant = NEW.tenant AND a.tenant = NEW.tenant
                        AND NEW.seq < m.v2_from_seq AND a.seq >= m.v2_from_seq);
END;

CREATE TRIGGER tenant_audit_anchors_insert BEFORE INSERT ON tenant_audit_anchors BEGIN
    SELECT RAISE(ABORT, 'attenuo: a tenant anchor needs its chain_meta row')
        WHERE NOT EXISTS (SELECT 1 FROM chain_meta m WHERE m.tenant = NEW.tenant);
    SELECT RAISE(ABORT, 'attenuo: an anchor below v2_from_seq is an imported one: of a version 1 chain, at or below its base_seq, before any row')
        WHERE EXISTS (SELECT 1 FROM chain_meta m WHERE m.tenant = NEW.tenant
                        AND NEW.through_seq < m.v2_from_seq
                        AND (m.genesis_version IS NOT 1 OR NEW.through_seq > m.base_seq
                             OR EXISTS (SELECT 1 FROM tenant_audit a WHERE a.tenant = NEW.tenant)));
    SELECT RAISE(ABORT, 'attenuo: an imported anchor is done, past the newest anchor and naming it as the previous one, with its prune record past its boundary')
        WHERE NEW.through_seq < (SELECT m.v2_from_seq FROM chain_meta m WHERE m.tenant = NEW.tenant)
          AND (NEW.state IS NOT 'done'
               OR NEW.prune_seq <= NEW.through_seq
               OR NEW.through_seq <= COALESCE((SELECT MAX(n.through_seq) FROM tenant_audit_anchors n
                                               WHERE n.tenant = NEW.tenant), 0)
               OR NEW.previous_through_seq IS NOT (SELECT MAX(n.through_seq)
                                                   FROM tenant_audit_anchors n
                                                   WHERE n.tenant = NEW.tenant));
    SELECT RAISE(ABORT, 'attenuo: an anchor is stored as deleting and not shipped')
        WHERE NEW.through_seq >= (SELECT m.v2_from_seq FROM chain_meta m WHERE m.tenant = NEW.tenant)
          AND (NEW.state IS NOT 'deleting' OR NEW.shipped_at IS NOT NULL);
    SELECT RAISE(ABORT, 'attenuo: an anchor''s prune record is its tenant''s head')
        WHERE NEW.through_seq >= (SELECT m.v2_from_seq FROM chain_meta m WHERE m.tenant = NEW.tenant)
          AND (NOT EXISTS (SELECT 1 FROM tenant_audit a
                           WHERE a.tenant = NEW.tenant AND a.seq = NEW.prune_seq
                             AND a.entry_hash = NEW.prune_entry_hash)
               OR NEW.prune_seq IS NOT (SELECT MAX(a.seq) FROM tenant_audit a
                                        WHERE a.tenant = NEW.tenant));
    SELECT RAISE(ABORT, 'attenuo: an anchor''s boundary is past the newest anchor and below its prune record, and names the newest anchor as the previous one')
        WHERE NEW.through_seq >= (SELECT m.v2_from_seq FROM chain_meta m WHERE m.tenant = NEW.tenant)
          AND (NEW.through_seq >= NEW.prune_seq
               OR NEW.through_seq <= COALESCE((SELECT MAX(n.through_seq) FROM tenant_audit_anchors n
                                               WHERE n.tenant = NEW.tenant), 0)
               OR NEW.previous_through_seq IS NOT (SELECT MAX(n.through_seq)
                                                   FROM tenant_audit_anchors n
                                                   WHERE n.tenant = NEW.tenant));
    SELECT RAISE(ABORT, 'attenuo: an anchor''s boundary is a row with a checkpoint, of its hash')
        WHERE NEW.through_seq >= (SELECT m.v2_from_seq FROM chain_meta m WHERE m.tenant = NEW.tenant)
          AND (NEW.through_hash IS NOT (SELECT a.entry_hash FROM tenant_audit a
                                        WHERE a.tenant = NEW.tenant AND a.seq = NEW.through_seq)
               OR NEW.through_hash IS NOT (SELECT c.head_hash FROM tenant_checkpoints c
                                           WHERE c.tenant = NEW.tenant AND c.seq = NEW.through_seq));
END;
"#;

/// The names of migration 14's tables, of the tenants' export cursors (migration 17) and of
/// the names of tenants (migration 18), which `attenuo store import` reads.
pub(crate) const TENANT_CHAIN_TABLES: &[&str] = &[
    "chain_meta",
    "tenant_audit",
    "tenant_checkpoints",
    "tenant_audit_anchors",
    "tenant_export_cursors",
    "tenant_names",
];

/// The entry columns of [`ENTRY_COLUMNS`], read from `tenant_audit`.
fn select_entries(rest: &str) -> String {
    format!("SELECT {ENTRY_COLUMNS} FROM tenant_audit WHERE tenant = ?1 {rest}")
}

/// A checkpoint row of the tenant chain `chain` (named with its stored form): a version 2
/// checkpoint of the tenant, or a version 1 checkpoint in the imported section of an imported
/// chain ([`ChainRef::tenant_at`]).
pub(super) fn checkpoint_of(
    chain: &ChainRef,
) -> impl Fn(&Row<'_>) -> rusqlite::Result<Checkpoint> + '_ {
    move |row| {
        let seq: i64 = row.get(0)?;
        let seq = u64::try_from(seq.max(0)).unwrap_or(0);
        Ok(Checkpoint {
            seq,
            head_hash: row.get(1)?,
            at: row.get(2)?,
            kid: row.get(3)?,
            signature: row.get(4)?,
            tenant: chain.tenant_at(seq).map(|t| t.as_str().to_string()),
        })
    }
}

/// The `chain_meta` row of `tenant`'s chain, read on `conn`: `None` before the chain's first
/// write.
///
/// # Errors
///
/// A database fault; [`AuditError::Corrupt`] for a row that is not a form this build reads
/// (the table's checks keep every row it holds to one).
pub(super) fn meta_in(
    conn: &Connection,
    tenant: &TenantId,
) -> Result<Option<ChainMeta>, AuditError> {
    let row = conn
        .prepare_cached(
            "SELECT genesis_version, base_seq, v2_from_seq FROM chain_meta WHERE tenant = ?1",
        )?
        .query_row([tenant.as_str()], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })
        .optional()?;
    row.map(|(version, base, v2_from)| {
        let base = u64::try_from(base).map_err(|_| format!("negative base_seq {base}"));
        let v2_from = u64::try_from(v2_from).map_err(|_| format!("negative v2_from_seq {v2_from}"));
        base.and_then(|b| v2_from.and_then(|v| ChainMeta::from_row(version, b, v)))
            .map_err(|detail| AuditError::Corrupt { seq: 0, detail })
    })
    .transpose()
}

/// The chain of `tenant` in its stored form, read on `conn`: as the store starts it
/// ([`ChainRef::of`]) before its first write.
///
/// # Errors
///
/// As [`meta_in`]; [`AuditError::ChainNotServed`] for the default tenant.
pub(super) fn stored_chain(conn: &Connection, tenant: &TenantId) -> Result<ChainRef, AuditError> {
    tenant_chain(tenant)?;
    match meta_in(conn, tenant)? {
        None => Ok(ChainRef::of(tenant)),
        Some(meta) => ChainRef::with_meta(tenant, meta).map_err(AuditError::ChainNotServed),
    }
}

/// The chain engine's view of one SQLite transaction on the chain of one tenant (not the
/// default): every statement names `tenant_audit`, `tenant_checkpoints` or `chain_meta` and
/// binds the tenant.
pub(super) struct TenantTx<'a> {
    pub(super) conn: &'a Connection,
    pub(super) chain: &'a ChainRef,
    pub(super) tenant: &'a TenantId,
    /// The chain in its stored form ([`stored_chain`]), read once in the transaction.
    stored: std::cell::OnceCell<ChainRef>,
    /// What the store trusts for the chain, with no ceiling ([`TenantTx::with_keys`]): a
    /// prune's transaction is given it, and refuses an imported chain without it.
    pub(super) keys: Option<CheckpointKeys>,
}

impl<'a> TenantTx<'a> {
    /// `None` for the default chain, which is never read or written through this.
    pub(super) fn new(conn: &'a Connection, chain: &'a ChainRef) -> Option<Self> {
        let tenant = chain.tenant()?;
        Some(Self {
            conn,
            chain,
            tenant,
            stored: std::cell::OnceCell::new(),
            keys: None,
        })
    }

    /// `self` with `keys`, what the store trusts for the chain: the keys the prune's check of
    /// an imported section verifies under (`PruneTx::refuse_imported_unverified`).
    pub(super) fn with_keys(mut self, keys: CheckpointKeys) -> Self {
        self.keys = Some(keys);
        self
    }

    /// The chain in its stored form: what its rows, checkpoints and anchors are read and
    /// checked as.
    pub(super) fn stored(&self) -> Result<&ChainRef, AuditError> {
        if let Some(chain) = self.stored.get() {
            return Ok(chain);
        }
        let chain = stored_chain(self.conn, self.tenant)?;
        Ok(self.stored.get_or_init(|| chain))
    }

    /// The chain's `chain_meta` row, made when it is missing: version 2, from seq 1, with the
    /// chain's genesis. An existing row is left as it is, never compared: it may be an
    /// imported chain's.
    fn ensure_meta(&self) -> Result<(), AuditError> {
        self.conn
            .prepare_cached(
                "INSERT INTO chain_meta (tenant, genesis_version, v2_from_seq, genesis_hash, \
                 base_seq) SELECT ?1, ?2, 1, ?3, 0 \
                 WHERE NOT EXISTS (SELECT 1 FROM chain_meta WHERE tenant = ?1)",
            )?
            .execute(params![
                self.tenant.as_str(),
                CHAIN_GENESIS_VERSION,
                ChainRef::of(self.tenant).genesis_hash()
            ])?;
        Ok(())
    }
}

impl ChainTx for TenantTx<'_> {
    /// `(0, genesis)` for a chain never written. A prune keeps its prune record, so a chain
    /// once written always has a row: its newest is its head. An imported chain with no row
    /// (none is ever left so) would start at `base_seq`, from its boundary anchor's hash.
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
            None => {
                let meta = self.stored()?.meta();
                if meta.base_seq() == 0 {
                    return Ok((0, self.stored()?.genesis_hash()));
                }
                let boundary =
                    super::tenant_retention::tenant_newest_anchor(self.conn, self.tenant)?
                        .filter(|a| a.anchor.through_seq == meta.base_seq())
                        .ok_or_else(|| AuditError::Corrupt {
                            seq: meta.base_seq(),
                            detail: "an imported chain has no anchor at its base_seq".into(),
                        })?;
                Ok((meta.base_seq(), boundary.anchor.through_hash))
            }
            Some((seq, hash)) => match u64::try_from(seq) {
                Ok(seq) => Ok((seq, hash)),
                Err(_) => Err(AuditError::Corrupt {
                    seq: 0,
                    detail: format!("negative seq {seq}"),
                }),
            },
        }
    }

    /// Never below [`signed_floor`]: an imported section's checkpoints are the source's.
    fn newest_checkpoint_seq(&mut self) -> Result<u64, AuditError> {
        let seq: i64 = self
            .conn
            .prepare_cached(
                "SELECT COALESCE(MAX(seq), 0) FROM tenant_checkpoints WHERE tenant = ?1",
            )?
            .query_row([self.tenant.as_str()], |r| r.get(0))?;
        let floor = signed_floor(self.stored()?.meta());
        Ok(u64::try_from(seq).unwrap_or(0).max(floor))
    }

    fn first_signed_seq(&mut self) -> Result<u64, AuditError> {
        let meta = self.stored()?.meta();
        Ok(if meta.is_imported() {
            meta.v2_from_seq()
        } else {
            0
        })
    }

    fn imported_by(&mut self) -> Result<Option<ImportedBy>, AuditError> {
        let marker = self
            .conn
            .prepare_cached("SELECT value FROM audit_meta WHERE key = ?1")?
            .query_row([crate::tenant_import::marker_key(self.tenant)], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(Some(ImportedBy {
            tenant: self.tenant.clone(),
            marker,
        }))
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
                entry.policy_ids_column()?,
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
                checkpoint_of(self.stored()?),
            )
            .optional()?)
    }

    /// A checkpoint that is not a version 2 checkpoint of this chain's tenant is refused
    /// before anything is written, and so is one below `v2_from_seq` of an imported chain:
    /// the store signs no checkpoint of an imported section.
    fn insert_checkpoint_if_absent(&mut self, cp: &Checkpoint) -> Result<bool, AuditError> {
        let stored = self.stored()?;
        let problem = version_problem(stored, cp.seq, cp.tenant.as_deref())
            .or_else(|| version_problem(self.chain, cp.seq, cp.tenant.as_deref()));
        if let Some(problem) = problem {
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

    fn min_reader_version(&mut self) -> Result<u32, AuditError> {
        super::migrations::min_reader_version(self.conn)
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

    fn newest_anchor(&mut self) -> Result<Option<crate::prune::StoredAnchor>, AuditError> {
        super::tenant_retention::tenant_newest_anchor(self.conn, self.tenant)
    }

    fn first_sealed_row(&mut self, after: u64, through: u64) -> Result<Option<u64>, AuditError> {
        super::log::first_sealed_row(self.conn, Some(self.tenant.as_str()), after, through)
    }
}

/// The chain engine's view of one SQLite transaction on either chain set: the default chain's
/// tables ([`SqliteTx`]) or a tenant's ([`TenantTx`]), picked once from the chain reference.
pub(super) enum AnyTx<'a> {
    Default(SqliteTx<'a>),
    Tenant(TenantTx<'a>),
}

impl<'a> AnyTx<'a> {
    pub(super) fn new(conn: &'a Connection, chain: &'a ChainRef) -> Self {
        match TenantTx::new(conn, chain) {
            Some(t) => Self::Tenant(t),
            None => Self::Default(SqliteTx { conn, log: None }),
        }
    }
}

impl ChainTx for AnyTx<'_> {
    fn head_link(&mut self) -> Result<(u64, String), AuditError> {
        match self {
            Self::Default(t) => t.head_link(),
            Self::Tenant(t) => t.head_link(),
        }
    }

    fn newest_checkpoint_seq(&mut self) -> Result<u64, AuditError> {
        match self {
            Self::Default(t) => t.newest_checkpoint_seq(),
            Self::Tenant(t) => t.newest_checkpoint_seq(),
        }
    }

    fn insert_entry(&mut self, entry: &AuditEntry, record_json: &str) -> Result<(), AuditError> {
        match self {
            Self::Default(t) => t.insert_entry(entry, record_json),
            Self::Tenant(t) => t.insert_entry(entry, record_json),
        }
    }

    fn first_signed_seq(&mut self) -> Result<u64, AuditError> {
        match self {
            Self::Default(t) => t.first_signed_seq(),
            Self::Tenant(t) => t.first_signed_seq(),
        }
    }

    fn imported_by(&mut self) -> Result<Option<ImportedBy>, AuditError> {
        match self {
            Self::Default(t) => t.imported_by(),
            Self::Tenant(t) => t.imported_by(),
        }
    }

    fn checkpoint_at(&mut self, seq: u64) -> Result<Option<Checkpoint>, AuditError> {
        match self {
            Self::Default(t) => t.checkpoint_at(seq),
            Self::Tenant(t) => t.checkpoint_at(seq),
        }
    }

    fn insert_checkpoint_if_absent(&mut self, cp: &Checkpoint) -> Result<bool, AuditError> {
        match self {
            Self::Default(t) => t.insert_checkpoint_if_absent(cp),
            Self::Tenant(t) => t.insert_checkpoint_if_absent(cp),
        }
    }

    fn min_reader_version(&mut self) -> Result<u32, AuditError> {
        match self {
            Self::Default(t) => t.min_reader_version(),
            Self::Tenant(t) => t.min_reader_version(),
        }
    }
}

/// The head of every tenant's chain the file holds, `(seq, entry_hash)` by tenant: what the
/// single-writer latch remembers when it is turned on. A chain whose name is not a tenant name
/// this version accepts (none is written by it) is left out.
pub(super) fn tenant_heads(
    conn: &Connection,
) -> Result<BTreeMap<TenantId, (u64, String)>, AuditError> {
    let mut stmt = conn.prepare(
        "SELECT a.tenant, a.seq, a.entry_hash FROM tenant_audit a \
         WHERE a.seq = (SELECT MAX(b.seq) FROM tenant_audit b WHERE b.tenant = a.tenant)",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, String>(2)?,
        ))
    })?;
    let mut out = BTreeMap::new();
    for row in rows {
        let (tenant, seq, hash) = row?;
        // The platform chain too: its name is no tenant's, and a head of it left out here
        // would read as one another process wrote at the first platform record after a start.
        if let Ok(t) = crate::chains::stored_chain_tenant(&tenant) {
            out.insert(t, (u64::try_from(seq).unwrap_or(0), hash));
        }
    }
    Ok(out)
}

/// Every tenant's chain and the platform chain, each with its head seq and the seq of its
/// newest checkpoint (never below [`signed_floor`]), by name: what the signer reads to find the
/// chains that owe a checkpoint. A name no chain is kept under
/// ([`stored_chain_tenant`](crate::chains::stored_chain_tenant)) is left out.
pub(super) fn chain_tails(conn: &Connection) -> Result<Vec<(TenantId, u64, u64)>, AuditError> {
    let mut stmt = conn.prepare_cached(
        "SELECT m.tenant, \
         COALESCE((SELECT a.seq FROM tenant_audit a WHERE a.tenant = m.tenant \
                   ORDER BY a.seq DESC LIMIT 1), 0), \
         MAX(COALESCE((SELECT MAX(c.seq) FROM tenant_checkpoints c WHERE c.tenant = m.tenant), 0), \
             CASE WHEN m.genesis_version = 1 THEN m.v2_from_seq - 1 ELSE 0 END) \
         FROM chain_meta m ORDER BY m.tenant",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, i64>(2)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (tenant, head, last) = row?;
        // The platform chain too: left out, nothing would sign its head as it moves.
        if let Ok(t) = crate::chains::stored_chain_tenant(&tenant) {
            out.push((
                t,
                u64::try_from(head).unwrap_or(0),
                u64::try_from(last).unwrap_or(0),
            ));
        }
    }
    Ok(out)
}

impl CheckpointTx for AnyTx<'_> {
    fn entry(&mut self, seq: u64) -> Result<Option<AuditEntry>, AuditError> {
        match self {
            Self::Default(t) => t.entry(seq),
            Self::Tenant(t) => t.entry(seq),
        }
    }

    fn newest_anchor(&mut self) -> Result<Option<crate::prune::StoredAnchor>, AuditError> {
        match self {
            Self::Default(t) => t.newest_anchor(),
            Self::Tenant(t) => t.newest_anchor(),
        }
    }

    fn first_sealed_row(&mut self, after: u64, through: u64) -> Result<Option<u64>, AuditError> {
        match self {
            Self::Default(t) => t.first_sealed_row(after, through),
            Self::Tenant(t) => t.first_sealed_row(after, through),
        }
    }
}

/// What [`SqliteAudit::tenant_snapshot`] reads of a tenant's chain in one transaction.
pub(super) struct TenantSnapshot {
    /// The newest seq, 0 for a chain never written.
    pub(super) upper: i64,
    /// Every checkpoint, oldest first.
    pub(super) checkpoints: Vec<Checkpoint>,
    /// Every anchor, oldest first.
    pub(super) anchors: Vec<StoredAnchor>,
    /// The chain in its stored form.
    pub(super) chain: ChainRef,
}

impl SqliteAudit {
    /// [`request_pass`](SqliteAudit::request_pass) for `chain`: ask for a signer pass that
    /// serves it (with a checkpoint of its head at `head_request`) and wait until `deadline`.
    pub(super) fn request_chain_pass(
        &self,
        chain: &ChainRef,
        deadline: std::time::Instant,
        head_request: Option<OffsetDateTime>,
    ) -> Result<(), AuditError> {
        match chain.tenant() {
            None => self.request_pass(deadline, head_request),
            Some(tenant) => {
                self.request_chains_pass(std::slice::from_ref(tenant), deadline, head_request)
            }
        }
    }

    /// What the head of each tenant's chain, and of the platform chain, needs of the signer, by
    /// name.
    fn heads_need(&self) -> Result<Vec<(TenantId, HeadNeeds)>, AuditError> {
        let conn = self.read_conn()?;
        let needs = |(t, head, last): (TenantId, u64, u64)| {
            // A chain with no key is signed by nothing (plan PR 7): it fails closed on its own, and
            // holds up none of the others.
            let signer = self.inner.chain_keys.signer_for(&t);
            let key = !matches!(signer, crate::chain_keys::ChainSigner::None);
            (t, HeadNeeds::of(head, || head <= last, key))
        };
        Ok(chain_tails(&conn)?.into_iter().map(needs).collect())
    }

    /// [`request_chains`](Self::request_chains): the first error of the passes of `tenants`.
    fn request_chains_pass(
        &self,
        tenants: &[TenantId],
        deadline: std::time::Instant,
        head_request: Option<OffsetDateTime>,
    ) -> Result<(), AuditError> {
        let answers = self.request_chains(tenants, deadline, head_request)?;
        answers.into_iter().collect()
    }

    /// Ask the signer for a pass that serves each of the chains of `tenants` (with a
    /// checkpoint of each head at `head_request`), and wait until one has, or until
    /// `deadline`: the answer of its own pass for each, in their order.
    fn request_chains(
        &self,
        tenants: &[TenantId],
        deadline: std::time::Instant,
        head_request: Option<OffsetDateTime>,
    ) -> Result<Vec<Result<(), AuditError>>, AuditError> {
        #[cfg(test)]
        if self.inner.inline_signer {
            // One pass serves a few chains: as many passes as the chains need, one round.
            let want = self.inner.signer.ask_chains(tenants, head_request);
            let mut last = Ok(());
            for _ in 0..=tenants.len() {
                let answers = tenants.iter().map(|t| {
                    let answer = self.inner.signer.chain_answer(t, want);
                    answer.map(|r| r.map_err(|e| e.to_audit()))
                });
                if let Some(answers) = answers.collect() {
                    return Ok(answers);
                }
                last = self
                    .inner
                    .sign_pass(super::signer::Conn::Lock(&self.inner.conn), Some(deadline));
            }
            last.map_err(|e| e.to_audit())?;
            return Err(AuditError::Storage(
                "no inline pass served every chain asked for".into(),
            ));
        }
        self.ensure_signer();
        self.inner.signer.request_chains(
            tenants,
            deadline,
            head_request,
            self.inner.signer_backend(),
        )
    }

    /// The newest seq, the checkpoints and the anchors of `tenant`'s chain, and the chain in
    /// its stored form, in one read transaction.
    pub(super) fn tenant_snapshot(&self, tenant: &TenantId) -> Result<TenantSnapshot, AuditError> {
        let mut conn = self.read_conn()?;
        let tx = conn.transaction()?;
        let chain = stored_chain(&tx, tenant)?;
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
            let rows = stmt.query_map([tenant.as_str()], checkpoint_of(&chain))?;
            rows.collect::<Result<_, _>>()?
        };
        let anchors = super::tenant_retention::tenant_anchors(&tx, tenant)?;
        tx.commit()?;
        Ok(TenantSnapshot {
            upper,
            checkpoints,
            anchors,
            chain,
        })
    }

    /// The entries of `tenant`'s chain with `after < seq <= upper` (from seq 1 when `after` is
    /// `None`), in order, a page at a time (as [`SqliteAudit::entries_through`] for the default
    /// chain).
    pub(super) fn tenant_entries_through<'a>(
        &'a self,
        tenant: &'a TenantId,
        after: Option<u64>,
        upper: i64,
    ) -> impl Iterator<Item = Result<AuditEntry, AuditError>> + 'a {
        const PAGE: i64 = 1000;
        let sql = select_entries("AND seq >= ?2 AND seq <= ?3 ORDER BY seq LIMIT ?4");
        let mut next: i64 = after.map_or(1, |a| {
            i64::try_from(a).unwrap_or(i64::MAX).saturating_add(1)
        });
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
                    page.push_back(super::log::entry_to_verify(row));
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

/// Checkpoints that a read of the newest one that verifies takes at a time.
const OWED_PAGE: usize = 64;

impl SqliteAudit {
    /// [`AuditChainsIn::chains_owed`] of one chain.
    fn owed_of(
        &self,
        tenant: &TenantId,
        store_keys: &CheckpointKeys,
    ) -> Result<crate::ChainOwed, AuditError> {
        let own;
        let (keys, chain) = if tenant.is_default() {
            (store_keys, ChainRef::default_chain())
        } else {
            own = self.chain_trust(tenant).uncapped_keys();
            (&own, stored_chain(&*self.read_conn()?, tenant)?)
        };
        let delivered = self.noted_delivery(&chain, keys)?;
        // The row of an imported section names no tenant: it is not the tenant's to ship.
        let names = |of: &Option<String>| of.is_some() != chain.is_default();
        let mut before = u64::MAX;
        let checkpoint = loop {
            let page = if chain.is_default() {
                crate::AuditLog::checkpoints_before(self, before, OWED_PAGE)?
            } else {
                self.chain_checkpoints_before(tenant, before, OWED_PAGE)?
            };
            let last = page.last().map(|cp| cp.seq);
            // Below a row of the imported section lie only others.
            let more = page.len() == OWED_PAGE && page.iter().all(|cp| names(&cp.tenant));
            if let Some(cp) = page
                .into_iter()
                .find(|cp| names(&cp.tenant) && keys.verify_in(&chain, cp).is_ok())
            {
                break Some(cp);
            }
            match last {
                Some(seq) if more => before = seq,
                _ => break None,
            }
        };
        let mut anchors = if chain.is_default() {
            crate::AuditRetention::unshipped_anchors(self)?
        } else {
            self.chain_retention(tenant)?.unshipped_anchors()?
        };
        anchors.retain(|a| {
            names(&a.anchor.tenant) && keys.verify_anchor_in(&chain, &a.anchor).is_ok()
        });
        Ok(crate::ChainOwed {
            anchors,
            checkpoint: checkpoint.filter(|cp| delivered.is_none_or(|d| d < cp.seq)),
            delivered,
        })
    }
}

impl SqliteAudit {
    /// Which chains hold each key now.
    fn holders(&self) -> KeyHolders {
        self.inner.chain_keys.holders(Clone::clone)
    }

    /// [`AuditChainsIn::chain_check_kids`], by `holders`.
    fn check_kids_in(
        &self,
        holders: &KeyHolders,
        tenant: &TenantId,
        kids: &[String],
    ) -> Result<(), AuditError> {
        if !self.inner.chain_keys.own_required() {
            return Ok(());
        }
        // The store's own keys matter only to a tenant's chain; for the store's own chain they
        // are not read (a prepared swap of its signer holds the signer's lock while its trust
        // is planned).
        let mut store = std::collections::BTreeSet::new();
        if !tenant.is_default() {
            store.extend(
                crate::AuditLog::checkpoint_trust(self)
                    .kids()
                    .map(str::to_owned),
            );
            store.extend(crate::AuditLog::checkpoint_signer_kid(self));
        }
        holders.check_kids(tenant, kids, &store, true)
    }

    /// Put what the chain of `tenant` holds now into `holders`, after a change of its keys.
    /// Nothing to do for a chain with no entry among the chains' keys: no step of a change
    /// removes one, so such a chain held no key before the change either.
    fn renew(&self, holders: &mut KeyHolders, tenant: &TenantId) {
        let keys = &self.inner.chain_keys;
        if let Some(trust) = keys.given_trust(tenant) {
            holders.renew(tenant, &trust, keys.own_kid(tenant));
        }
    }

    /// [`AuditChainsIn::chain_set_signer`] in a change of the chains' keys, whose lock the
    /// caller holds ([`ChainKeys::changing`](crate::chain_keys::ChainKeys::changing)).
    fn set_signer_in(
        &self,
        holders: &mut KeyHolders,
        tenant: &TenantId,
        signer: Option<attenuo_token::DetachedSigner>,
    ) -> Result<Option<String>, AuditError> {
        tenant_chain(tenant)?;
        if let Some(s) = &signer {
            self.check_kids_in(holders, tenant, &[s.kid()])?;
            let imported = crate::chain_share::key_step(|| {
                super::tenant_retention::imported_kids_in(&*self.read_conn()?, tenant)
            })?;
            let trust = self
                .inner
                .chain_keys
                .given_trust(tenant)
                .map(|t| (*t).clone())
                .unwrap_or_default();
            crate::chains::refuse_source_key_promoted(tenant, &imported, &trust, Some(&s.kid()))?;
        }
        // The store's set of known keys excuses a missing row of the default chain only, so a
        // tenant's key never joins it: a tenant key must not vouch for the default chain.
        let before = self.inner.chain_keys.set_signer_plain(tenant, signer);
        self.renew(holders, tenant);
        Ok(before)
    }

    /// [`AuditChainsIn::chain_apply_trust`], as [`set_signer_in`](Self::set_signer_in).
    fn apply_trust_in(
        &self,
        holders: &mut KeyHolders,
        tenant: &TenantId,
        plan: crate::CheckpointTrust,
    ) -> Result<(), AuditError> {
        if tenant.is_default() {
            return Ok(());
        }
        let kids: Vec<String> = plan.kids().map(str::to_owned).collect();
        self.check_kids_in(holders, tenant, &kids)?;
        let signer = self.chain_signer_kid(tenant);
        // A chain whose keys are taken away holds none a source store could have signed with:
        // nothing is read, so a store fault never leaves it trusting the keys it had.
        if signer.is_some() || !kids.is_empty() {
            let imported = crate::chain_share::key_step(|| {
                super::tenant_retention::imported_kids_in(&*self.read_conn()?, tenant)
            })?;
            crate::chains::refuse_source_key_promoted(
                tenant,
                &imported,
                &plan.clone().without_ceilings(),
                signer.as_deref(),
            )?;
        }
        self.inner.chain_keys.put_trust(tenant, plan);
        self.renew(holders, tenant);
        Ok(())
    }
}

impl AuditChainsIn for SqliteAudit {
    /// Through the writer, as an append to the log: on the caller's thread when nothing is
    /// queued and the connection is free, else in the writer's next batch, which takes the
    /// chains in turn and moves each chain's head in one transaction. At the chain's bound the
    /// record waits for a signer pass that serves this chain.
    fn chain_append(
        &self,
        tenant: &TenantId,
        record: DecisionRecord,
        opts: ChainOptions,
    ) -> Result<AuditEntry, AuditError> {
        let chain = tenant_chain(tenant)?;
        let record = stamped(&chain, record)?;
        self.append_with(&chain, record, opts.synced, opts.slack)
    }

    fn chain_shares(&self) -> &crate::chain_share::ChainShares {
        &self.inner.shares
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
        // Above the chain's newest anchor, as the default chain's range is.
        let mut stmt = conn.prepare_cached(&select_entries(
            "AND seq >= ?2 AND seq > COALESCE((SELECT MAX(n.through_seq) \
             FROM tenant_audit_anchors n WHERE n.tenant = ?1), 0) ORDER BY seq LIMIT ?3",
        ))?;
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
        tenant_chain(tenant)?;
        let TenantSnapshot {
            upper,
            anchors,
            chain,
            ..
        } = self.tenant_snapshot(tenant)?;
        match anchors.last() {
            None => verify_entries_in(&chain, self.tenant_entries_through(tenant, None, upper)),
            // From the newest anchor, unchecked without keys, as for the default chain.
            Some(a) => crate::log::walk_entries(
                &chain,
                self.tenant_entries_through(tenant, Some(a.anchor.through_seq), upper),
                Some((
                    a.anchor.through_seq.saturating_add(1),
                    a.anchor.through_hash.clone(),
                )),
                |_| {},
            )
            .map(|mut r| {
                r.unauthenticated_start = Some(a.anchor.through_seq);
                r
            }),
        }
    }

    fn chain_verify_signed(
        &self,
        tenant: &TenantId,
        keys: &CheckpointKeys,
    ) -> Result<SignedVerifyReport, AuditError> {
        tenant_chain(tenant)?;
        let snap = self.tenant_snapshot(tenant)?;
        self.tenant_verify_signed_from(
            &snap.chain,
            tenant,
            snap.upper,
            &snap.checkpoints,
            &snap.anchors,
            keys,
        )
    }

    /// Asked of the signer, as [`AuditLog::checkpoint_signed`](crate::AuditLog) for the
    /// default chain: the stored checkpoint when the head has one, else a pass that serves
    /// this chain signs its head at `now` (or a later head), waited for within the signing
    /// budget, holding no lock. A checkpoint the pass stores is handed to the checkpoint hook,
    /// which names the tenant (the sink keeps one prefix per chain, plan PR 5, part 5c).
    fn chain_checkpoint_signed(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
    ) -> Result<Checkpoint, AuditError> {
        let chain = tenant_chain(tenant)?;
        if self.inner.checkpointing.is_none() {
            return Err(AuditError::NoCheckpointSigner);
        }
        let head = {
            let mut conn = self.inner.conn.lock()?;
            self.inner.end_open_transaction(&conn)?;
            let tx = conn.transaction()?;
            let mut ttx = TenantTx::new(&tx, &chain)
                .ok_or_else(|| AuditError::ChainNotServed("not a tenant chain".into()))?;
            let (seq, hash) = ttx.head_link()?;
            refuse_imported_head(ttx.stored()?, seq)?;
            match ttx.checkpoint_at(seq)? {
                Some(cp) if cp.head_hash == hash => return Ok(cp),
                // Never sign over a conflict: the log and an earlier checkpoint disagree.
                Some(_) => {
                    return Err(AuditError::Corrupt {
                        seq,
                        detail: chain_engine::fault::CONFLICT.into(),
                    })
                }
                None => seq,
            }
        };
        let deadline = std::time::Instant::now() + crate::SIGNING_BUDGET;
        self.request_chain_pass(&chain, deadline, Some(now))?;
        // Read back on the writer's connection, as the default chain's checkpoint is: the
        // reader is not used, so a closed store leaves no write-ahead log behind.
        let found = {
            let conn = self.inner.conn.lock()?;
            let stored = stored_chain(&conn, tenant)?;
            covering_in(&conn, &stored, i64::try_from(head).unwrap_or(i64::MAX))?
        };
        found.ok_or_else(|| {
            AuditError::Signer(attenuo_token::SignerError::new(
                self.inner.signer_backend(),
                attenuo_token::SignerErrorKind::Timeout,
                "no checkpoint of the head was signed within the signing budget",
            ))
        })
    }

    fn chain_checkpoint_if_new(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
    ) -> Result<Option<Checkpoint>, AuditError> {
        tenant_chain(tenant)?;
        let (head, last) = {
            let conn = self.read_conn()?;
            let head: i64 = conn.query_row(
                "SELECT COALESCE(MAX(seq), 0) FROM tenant_audit WHERE tenant = ?1",
                [tenant.as_str()],
                |r| r.get(0),
            )?;
            let last: i64 = conn.query_row(
                "SELECT COALESCE(MAX(seq), 0) FROM tenant_checkpoints WHERE tenant = ?1",
                [tenant.as_str()],
                |r| r.get(0),
            )?;
            // An imported section is the source's to have signed: nothing is new there.
            let floor = meta_in(&conn, tenant)?.map_or(0, signed_floor);
            (head, last.max(i64::try_from(floor).unwrap_or(i64::MAX)))
        };
        if head == 0 || head <= last {
            return Ok(None);
        }
        self.chain_checkpoint_signed(tenant, now).map(Some)
    }

    fn chain_settle_checkpoints(&self, tenant: &TenantId) -> Result<(), AuditError> {
        let chain = tenant_chain(tenant)?;
        if self.inner.checkpointing.is_none() {
            return Ok(());
        }
        self.request_chain_pass(
            &chain,
            std::time::Instant::now() + crate::SIGNING_BUDGET,
            None,
        )
    }

    fn chain_checkpoints_before(
        &self,
        tenant: &TenantId,
        before: u64,
        limit: usize,
    ) -> Result<Vec<Checkpoint>, AuditError> {
        tenant_chain(tenant)?;
        let conn = self.read_conn()?;
        let stored = stored_chain(&conn, tenant)?;
        let mut stmt = conn.prepare_cached(
            "SELECT seq, head_hash, at, kid, signature FROM tenant_checkpoints \
             WHERE tenant = ?1 AND seq < ?2 ORDER BY seq DESC LIMIT ?3",
        )?;
        let rows = stmt.query_map(
            params![
                tenant.as_str(),
                i64::try_from(before).unwrap_or(i64::MAX),
                usize_to_i64(limit)
            ],
            checkpoint_of(&stored),
        )?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn chain_checkpoint_covering(
        &self,
        tenant: &TenantId,
        seq: u64,
    ) -> Result<Option<Checkpoint>, AuditError> {
        tenant_chain(tenant)?;
        let Ok(seq) = i64::try_from(seq) else {
            return Ok(None);
        };
        let conn = self.read_conn()?;
        let stored = stored_chain(&conn, tenant)?;
        covering_in(&conn, &stored, seq)
    }

    fn chains_checkpoint_if_new(&self, now: OffsetDateTime) -> Result<usize, AuditError> {
        let heads = self.heads_need()?.into_iter();
        let moved = heads.filter(|(_, needs)| *needs == HeadNeeds::Checkpoint);
        let moved: Vec<TenantId> = moved.map(|(t, _)| t).collect();
        if moved.is_empty() {
            return Ok(0);
        }
        if self.inner.checkpointing.is_none() {
            return Err(AuditError::NoCheckpointSigner);
        }
        let deadline = std::time::Instant::now() + crate::SIGNING_BUDGET;
        self.request_chains_pass(&moved, deadline, Some(now))?;
        Ok(moved.len())
    }

    fn chains_checkpoint_heads(
        &self,
        tenants: &[TenantId],
        now: OffsetDateTime,
    ) -> Result<Vec<Result<(), AuditError>>, AuditError> {
        tenants.iter().try_for_each(|t| tenant_chain(t).map(drop))?;
        let deadline = std::time::Instant::now() + crate::SIGNING_BUDGET;
        crate::chains::checkpoint_heads(tenants, self.heads_need()?, |owed| {
            if self.inner.checkpointing.is_none() {
                return Ok(owed
                    .iter()
                    .map(|_| Err(AuditError::NoCheckpointSigner))
                    .collect());
            }
            self.request_chains(owed, deadline, Some(now))
        })
    }

    fn chain_signing_kids(
        &self,
        tenant: &TenantId,
    ) -> Result<std::collections::BTreeSet<String>, AuditError> {
        tenant_chain(tenant)?;
        let conn = self.read_conn()?;
        let mut stmt =
            conn.prepare_cached("SELECT DISTINCT kid FROM tenant_checkpoints WHERE tenant = ?1")?;
        let rows = stmt.query_map([tenant.as_str()], |r| r.get::<_, String>(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn chain_checkpoints_between(
        &self,
        tenant: &TenantId,
        from: u64,
        to: u64,
    ) -> Result<Vec<Checkpoint>, AuditError> {
        tenant_chain(tenant)?;
        let conn = self.read_conn()?;
        let stored = stored_chain(&conn, tenant)?;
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
            checkpoint_of(&stored),
        )?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Each chain read on its own: its form, its newest checkpoints a page at a time until one
    /// verifies, and its anchors.
    fn chains_owed(
        &self,
        tenants: &[TenantId],
        store_keys: &CheckpointKeys,
    ) -> Result<Vec<Result<crate::ChainOwed, AuditError>>, AuditError> {
        Ok(tenants
            .iter()
            .map(|t| self.owed_of(t, store_keys))
            .collect())
    }

    fn chain_newest_checkpoint(
        &self,
        tenant: &TenantId,
        keys: &CheckpointKeys,
    ) -> Result<Option<crate::NewestCheckpoint>, AuditError> {
        let (chain, page) = if tenant.is_default() {
            (
                ChainRef::default_chain(),
                crate::AuditLog::checkpoints_before(self, u64::MAX, 1)?,
            )
        } else {
            // The read of the checkpoint takes the connection again.
            let chain = stored_chain(&*self.read_conn()?, tenant)?;
            (chain, self.chain_checkpoints_before(tenant, u64::MAX, 1)?)
        };
        Ok(page.into_iter().next().map(|cp| crate::NewestCheckpoint {
            refused: keys.verify_in(&chain, &cp).err(),
            seq: cp.seq,
            kid: cp.kid,
        }))
    }

    fn chain_note_delivered(
        &self,
        tenant: &TenantId,
        seq: u64,
        head_hash: &str,
        at: OffsetDateTime,
    ) -> Result<(), AuditError> {
        self.note_delivered(&ChainRef::of(tenant), seq, head_hash, at)
    }

    fn chain_retention<'a>(
        &'a self,
        tenant: &TenantId,
    ) -> Result<Box<dyn crate::audit_store::AuditRetention + 'a>, AuditError> {
        let chain = tenant_chain(tenant)?;
        Ok(Box::new(super::tenant_retention::TenantRetention {
            audit: self,
            chain,
            tenant: tenant.clone(),
        }))
    }

    fn chain_export_cursors<'a>(
        &'a self,
        tenant: &TenantId,
    ) -> Result<Box<dyn crate::audit_store::AuditExportCursors + 'a>, AuditError> {
        let chain = tenant_chain(tenant)?;
        Ok(Box::new(super::tenant_export_cursor::TenantExportCursors {
            audit: self,
            chain,
            tenant: tenant.clone(),
        }))
    }

    fn chain_set_signer(
        &self,
        tenant: &TenantId,
        signer: Option<attenuo_token::DetachedSigner>,
    ) -> Result<Option<String>, AuditError> {
        let _changing = self.inner.chain_keys.changing();
        self.set_signer_in(&mut self.holders(), tenant, signer)
    }

    fn chain_signer_kid(&self, tenant: &TenantId) -> Option<String> {
        if tenant.is_default() {
            return None;
        }
        match self.inner.chain_keys.signer_for(tenant) {
            crate::chain_keys::ChainSigner::Own(s) => Some(s.kid()),
            crate::chain_keys::ChainSigner::None => None,
            crate::chain_keys::ChainSigner::Store => crate::AuditLog::checkpoint_signer_kid(self),
        }
    }

    fn chain_apply_trust(
        &self,
        tenant: &TenantId,
        plan: crate::CheckpointTrust,
    ) -> Result<(), AuditError> {
        let _changing = self.inner.chain_keys.changing();
        self.apply_trust_in(&mut self.holders(), tenant, plan)
    }

    fn chains_give_keys(&self, chains: Vec<crate::GiveKeys>) -> Vec<Result<(), AuditError>> {
        let _changing = self.inner.chain_keys.changing();
        let holders = std::cell::RefCell::new(self.holders());
        crate::chains::give_each(
            chains,
            |t| self.chain_signer_kid(t),
            |t, signer| {
                self.set_signer_in(&mut holders.borrow_mut(), t, signer)
                    .map(drop)
            },
            |t, trust| self.apply_trust_in(&mut holders.borrow_mut(), t, trust),
        )
    }

    fn chain_trust(&self, tenant: &TenantId) -> crate::CheckpointTrust {
        if tenant.is_default() {
            return crate::CheckpointTrust::default();
        }
        (*self.inner.chain_keys.trust_of(
            tenant,
            &std::sync::Arc::new(crate::AuditLog::checkpoint_trust(self)),
        ))
        .clone()
    }

    fn chain_kids(&self) -> std::collections::BTreeSet<String> {
        self.inner
            .chain_keys
            .kids_by_chain(|t| self.chain_trust(t).kids().map(str::to_owned).collect())
            .into_values()
            .flatten()
            .collect()
    }

    fn chain_check_kids(&self, tenant: &TenantId, kids: &[String]) -> Result<(), AuditError> {
        self.check_kids_in(&self.holders(), tenant, kids)
    }

    fn chains_own_keys_required(&self) -> bool {
        self.inner.chain_keys.own_required()
    }

    fn chains_require_own_keys(&self) {
        self.inner.chain_keys.require_own();
    }

    fn chain_meta(&self, tenant: &TenantId) -> Result<Option<ChainMeta>, AuditError> {
        tenant_chain(tenant)?;
        meta_in(&*self.read_conn()?, tenant)
    }

    /// Under the writer's connection lock and the write gate, in one synced `BEGIN IMMEDIATE`
    /// transaction (`import_in`); refused while the single-writer latch is on.
    fn chain_import(
        &self,
        tenant: &TenantId,
        import: &ChainImport,
        keys: &CheckpointKeys,
    ) -> Result<ChainMeta, AuditError> {
        let (meta, chain) = check_import(tenant, import, keys)?;
        // No change of the chain's keys between the check below and the write.
        let _changing = self.inner.chain_keys.changing();
        crate::chains::refuse_own_kid(
            tenant,
            import,
            &self.chain_trust(tenant),
            self.chain_signer_kid(tenant).as_deref(),
        )?;
        let inner = &self.inner;
        inner.single.refuse_if_latched()?;
        let mut conn = inner.conn.lock()?;
        inner.end_open_transaction(&conn)?;
        let _gate = inner.gate.hold();
        super::connection::with_full_sync(&mut conn, inner.relaxed_sync, |conn| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            import_in(&tx, &chain, import)?;
            tx.commit()?;
            Ok::<_, AuditError>(())
        })??;
        Ok(meta)
    }

    /// Each through `tenant_audit_admin_idx`.
    fn chains_newest_admin(
        &self,
        tenants: &[TenantId],
        tool: &str,
        limit: usize,
    ) -> Result<Vec<Vec<AuditEntry>>, AuditError> {
        let batch = i64::try_from(limit).unwrap_or(i64::MAX);
        let newest = |tenant: &TenantId| {
            let chain = tenant_chain(tenant)?;
            let forms = self.inner.sealing.stored_as(&chain, TagField::Tool, tool)?;
            crate::chains::newest_admin(&forms, limit, |form| {
                let conn = self.read_conn()?;
                let rows = query_entries(&conn, NEWEST_ADMIN, &[&tenant.as_str(), &form, &batch])?;
                match rows.is_empty() {
                    true => Ok(rows),
                    false => own_entries(&stored_chain(&conn, tenant)?, rows),
                }
            })
        };
        tenants.iter().map(newest).collect()
    }

    /// As the default chain's (`log.rs`), on `tenant_audit` with the tenant bound as `?1` and
    /// `tenant_retained!` in place of the default chain's floor. The seq range is the primary
    /// key `(tenant, seq)`; the columns narrow it with `=` and escaped `LIKE`s only, and every
    /// row is matched again in Rust.
    fn chain_entries_matching(
        &self,
        tenant: &TenantId,
        lo: u64,
        hi: u64,
        filter: &EntryFilter,
        order: Order,
        limit: usize,
    ) -> Result<Vec<AuditEntry>, AuditError> {
        let chain = tenant_chain(tenant)?;
        let mut out = Vec::new();
        if limit == 0 {
            return Ok(out);
        }
        let sql = match order {
            Order::Ascending => MATCHING_ASC,
            Order::Descending => MATCHING_DESC,
        };
        let kinds = if filter.kinds.is_empty() {
            None
        } else {
            let names: Vec<&str> = filter.kinds.iter().map(|k| k.as_str()).collect();
            Some(serde_json::to_string(&names)?)
        };
        let decision = filter.decision.as_ref().map(attenuo_core::Decision::as_str);
        let search = Search::new(filter, &self.inner.sealing, &chain)?;
        let list = |of: &Option<Vec<String>>| of.as_ref().map(serde_json::to_string).transpose();
        let (subject, server) = (list(&search.subject)?, list(&search.server)?);
        let (tool, agent) = (list(&search.tool)?, list(&search.agent_patterns()?)?);
        // The column holds a JSON array of strings: look for the element as a quoted string.
        let lease = match &filter.lease {
            Some(l) => Some(like_contains(&serde_json::to_string(&l.0)?)),
            None => None,
        };
        let since = filter.since.map(fmt_time).transpose()?;
        let until = filter.until.map(fmt_time).transpose()?;
        let batch = i64::try_from(limit).unwrap_or(i64::MAX);
        let t = tenant.as_str();
        let stored = stored_chain(&*self.read_conn()?, tenant)?;
        let mut lo = i64::try_from(lo).unwrap_or(i64::MAX);
        let mut hi = i64::try_from(hi).unwrap_or(i64::MAX);
        while lo <= hi {
            let rows = {
                let conn = self.read_conn()?;
                query_entries(
                    &conn,
                    sql,
                    &[
                        &t,
                        &lo,
                        &hi,
                        &kinds,
                        &decision,
                        &filter.reason,
                        &subject,
                        &agent,
                        &lease,
                        &server,
                        &tool,
                        &filter.chain_id,
                        &since,
                        &until,
                        &batch,
                        &filter.arguments_digest,
                    ],
                )?
            };
            let rows = own_entries(&stored, rows)?;
            let read_all = rows.len() < limit;
            for entry in rows {
                let seq = seq_to_i64(entry.seq)?;
                match order {
                    Order::Ascending => lo = seq + 1,
                    Order::Descending => hi = seq - 1,
                }
                if search.matches(&entry.record) {
                    out.push(entry);
                    if out.len() == limit {
                        return Ok(out);
                    }
                }
            }
            if read_all {
                break;
            }
        }
        Ok(out)
    }

    fn chain_open_entry(
        &self,
        tenant: &TenantId,
        entry: &AuditEntry,
    ) -> Result<DecisionRecord, AuditError> {
        self.inner.sealing.open(&tenant_chain(tenant)?, entry)
    }

    fn chain_holds_sealed(
        &self,
        tenant: &TenantId,
        from: u64,
        through: u64,
    ) -> Result<bool, AuditError> {
        let chain = tenant_chain(tenant)?;
        chain_engine::holds_sealed(through, |through| {
            let conn = self.read_conn()?;
            let mut tx = TenantTx::new(&conn, &chain)
                .ok_or_else(|| AuditError::ChainNotServed("not a tenant chain".into()))?;
            chain_engine::look_for_sealed(&mut tx, from, through)
        })
    }

    fn chain_open_page(
        &self,
        tenant: &TenantId,
        entries: &[AuditEntry],
        until: Option<Instant>,
    ) -> Result<Vec<PageEntry>, AuditError> {
        let chain = tenant_chain(tenant)?;
        self.inner.sealing.open_page(&chain, entries, until)
    }

    fn chain_seals_records(&self, tenant: &TenantId) -> Result<bool, AuditError> {
        Ok(self.inner.sealing.seals(&tenant_chain(tenant)?))
    }

    /// Through `tenant_audit_record_id_idx (tenant, record id)`.
    fn chain_entry_by_record_id(
        &self,
        tenant: &TenantId,
        id: &str,
    ) -> Result<Option<AuditEntry>, AuditError> {
        tenant_chain(tenant)?;
        let conn = self.read_conn()?;
        let found = own_entries(
            &stored_chain(&conn, tenant)?,
            query_entries(&conn, BY_RECORD_ID, &[&tenant.as_str(), &id])?,
        )?;
        Ok(found.into_iter().find(|e| e.record.id.to_string() == id))
    }

    /// Through the primary key `(tenant, seq)` from `after` on: there is no index on a tenant
    /// row's kind (the default chain has one on `kind`), so the walk grows with the rows of
    /// the chain past `after` until a match.
    fn chain_first_entry_after(
        &self,
        tenant: &TenantId,
        after: u64,
        kind: attenuo_core::RecordKind,
        tool: &str,
        decision: &attenuo_core::Decision,
    ) -> Result<Option<AuditEntry>, AuditError> {
        let chain = tenant_chain(tenant)?;
        let Ok(after) = i64::try_from(after) else {
            return Ok(None);
        };
        let tools = self.inner.sealing.stored_as(&chain, TagField::Tool, tool)?;
        let tools = serde_json::to_string(&tools)?;
        let conn = self.read_conn()?;
        let found = query_entries(
            &conn,
            FIRST_AFTER,
            &[
                &tenant.as_str(),
                &kind.as_str(),
                &tools,
                &decision.as_str(),
                &after,
            ],
        )?;
        Ok(own_entries(&stored_chain(&conn, tenant)?, found)?.pop())
    }

    /// Through `tenant_audit_chain_id_idx (tenant, chain_id, seq)`.
    fn chain_issuance_records(
        &self,
        tenant: &TenantId,
        chain_id: &str,
        leases: &[&LeaseId],
    ) -> Result<Vec<AuditEntry>, AuditError> {
        tenant_chain(tenant)?;
        let conn = self.read_conn()?;
        let rows = query_entries(&conn, ISSUANCE, &[&tenant.as_str(), &chain_id])?;
        Ok(issuance_of(
            own_entries(&stored_chain(&conn, tenant)?, rows)?,
            leases,
        ))
    }
}

/// The condition that keeps a row of a tenant's chain (`?1`) in what a read sees: above that
/// tenant's newest anchor, as [`RETAINED`](super::log::RETAINED) is for the default chain.
macro_rules! tenant_retained {
    () => {
        "seq > COALESCE((SELECT MAX(n.through_seq) FROM tenant_audit_anchors n \
         WHERE n.tenant = ?1), 0)"
    };
}

/// The columns of a tenant's entry, as [`ENTRY_COLUMNS`] (checked equal in the tests).
macro_rules! tenant_columns {
    () => {
        "seq, prev_hash, entry_hash, decision, reason, originating_subject, \
         agents, chain_depth, chain_digest, leases, server, tool, arguments_digest, session_id, \
         policy_ids, record_json, kind, chain_id"
    };
}

/// [`AuditChainsIn::chain_entries_matching`]'s first cut, oldest first.
macro_rules! matching {
    ($direction:literal) => {
        concat!(
            "SELECT ",
            tenant_columns!(),
            " FROM tenant_audit WHERE tenant = ?1 AND seq >= ?2 AND seq <= ?3 \
             AND (?4 IS NULL OR kind IN (SELECT value FROM json_each(?4))) \
             AND (?5 IS NULL OR decision = ?5) \
             AND (?6 IS NULL OR reason = ?6) \
             AND (?7 IS NULL OR originating_subject IN (SELECT value FROM json_each(?7))) \
             AND (?8 IS NULL OR EXISTS (SELECT 1 FROM json_each(?8) p \
                  WHERE agents LIKE p.value ESCAPE '\\')) \
             AND (?9 IS NULL OR leases LIKE ?9 ESCAPE '\\') \
             AND (?10 IS NULL OR server IN (SELECT value FROM json_each(?10))) \
             AND (?11 IS NULL OR tool IN (SELECT value FROM json_each(?11))) \
             AND (?12 IS NULL OR chain_id = ?12) \
             AND (?16 IS NULL OR arguments_digest = ?16) \
             AND (?13 IS NULL OR julianday(at) >= julianday(?13) - 1.0 / 86400) \
             AND (?14 IS NULL OR julianday(at) <= julianday(?14) + 1.0 / 86400) \
             AND ",
            tenant_retained!(),
            " ORDER BY seq ",
            $direction,
            " LIMIT ?15"
        )
    };
}

const MATCHING_ASC: &str = matching!("ASC");
const MATCHING_DESC: &str = matching!("DESC");
const BY_RECORD_ID: &str = concat!(
    "SELECT ",
    tenant_columns!(),
    " FROM tenant_audit WHERE tenant = ?1 AND \
     CASE WHEN json_valid(record_json) THEN json_extract(record_json, '$.id') END = ?2 AND ",
    tenant_retained!(),
    " ORDER BY seq"
);
const FIRST_AFTER: &str = concat!(
    "SELECT ",
    tenant_columns!(),
    " FROM tenant_audit WHERE tenant = ?1 AND kind = ?2 \
     AND tool IN (SELECT value FROM json_each(?3)) AND decision = ?4 AND seq > ?5 AND ",
    tenant_retained!(),
    " ORDER BY seq LIMIT 1"
);
/// The allowed administrative records whose stored tool is `?2`, read by `tenant_audit_admin_idx`:
/// its conditions stand here word for word, so the statement can use it. The index is named
/// because SQLite, with no statistics of the table, takes the primary key for the bound on
/// `seq`, which reads every record of the chain.
pub(super) const NEWEST_ADMIN: &str = concat!(
    "SELECT ",
    tenant_columns!(),
    " FROM tenant_audit INDEXED BY tenant_audit_admin_idx WHERE tenant = ?1 AND tool = ?2 \
     AND kind = 'admin' AND decision = 'allow' AND ",
    tenant_retained!(),
    " ORDER BY seq DESC LIMIT ?3"
);
/// Every read statement of a tenant's chain above, for the tests.
#[cfg(test)]
pub(super) const READ_STATEMENTS: [&str; 6] = [
    NEWEST_ADMIN,
    MATCHING_ASC,
    MATCHING_DESC,
    BY_RECORD_ID,
    FIRST_AFTER,
    ISSUANCE,
];
const ISSUANCE: &str = concat!(
    "SELECT ",
    tenant_columns!(),
    " FROM tenant_audit WHERE tenant = ?1 AND chain_id = ?2 \
     AND kind IN ('root_token', 'exchange') AND ",
    tenant_retained!(),
    " ORDER BY seq"
);

/// The oldest checkpoint of the tenant chain `chain` (in its stored form) at or past `seq`,
/// read on `conn`.
fn covering_in(
    conn: &Connection,
    chain: &ChainRef,
    seq: i64,
) -> Result<Option<Checkpoint>, AuditError> {
    let Some(tenant) = chain.tenant() else {
        return Ok(None);
    };
    Ok(conn
        .prepare_cached(
            "SELECT seq, head_hash, at, kid, signature FROM tenant_checkpoints \
             WHERE tenant = ?1 AND seq >= ?2 ORDER BY seq LIMIT 1",
        )?
        .query_row(params![tenant.as_str(), seq], checkpoint_of(chain))
        .optional()?)
}

/// Write `import` as the imported chain `chain` (named with the form [`check_import`] gave it)
/// in the open write transaction `conn`, and read it back: the `chain_meta` row, the anchors
/// oldest first (`done`, as the source stored them), the rows, then the checkpoints. The
/// tables' guards hold each to the imported form (migration 19). Nothing is committed here.
///
/// # Errors
///
/// [`AuditError::ChainNotServed`] when the tenant holds any row of a chain already, or when
/// what was read back is not what was written; a database fault, including a guard's refusal.
pub(crate) fn import_in(
    conn: &Connection,
    chain: &ChainRef,
    import: &ChainImport,
) -> Result<(), AuditError> {
    let tenant = chain
        .tenant()
        .ok_or_else(|| AuditError::ChainNotServed("not a tenant chain".into()))?;
    let meta = chain.meta();
    if !meta.is_imported() {
        return Err(crate::chains::import_refused(
            tenant,
            "the chain is not of the imported form",
        ));
    }
    let t = tenant.as_str();
    let used: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM chain_meta WHERE tenant = ?1) \
             OR EXISTS (SELECT 1 FROM tenant_audit WHERE tenant = ?1) \
             OR EXISTS (SELECT 1 FROM tenant_checkpoints WHERE tenant = ?1) \
             OR EXISTS (SELECT 1 FROM tenant_audit_anchors WHERE tenant = ?1)",
        [t],
        |r| r.get(0),
    )?;
    if used {
        return Err(crate::chains::import_refused(
            tenant,
            "the tenant holds a chain already",
        ));
    }
    conn.execute(
        "INSERT INTO chain_meta (tenant, genesis_version, v2_from_seq, genesis_hash, base_seq) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            t,
            meta.genesis_version(),
            seq_to_i64(meta.v2_from_seq())?,
            GENESIS_HASH,
            seq_to_i64(meta.base_seq())?
        ],
    )?;
    for s in &import.anchors {
        let a = &s.anchor;
        conn.prepare_cached(&format!(
            "INSERT INTO tenant_audit_anchors (tenant, {}) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            super::retention::ANCHOR_COLUMNS
        ))?
        .execute(params![
            t,
            seq_to_i64(a.through_seq)?,
            a.through_hash,
            seq_to_i64(a.prune_seq)?,
            a.prune_entry_hash,
            a.previous_through_seq.map(seq_to_i64).transpose()?,
            a.archive_sha256,
            a.at,
            a.kid,
            a.signature,
            s.state.as_str(),
            s.shipped_at,
        ])?;
    }
    let mut ttx = TenantTx::new(conn, chain)
        .ok_or_else(|| AuditError::ChainNotServed("not a tenant chain".into()))?;
    for entry in &import.entries {
        let json = entry.stored_json();
        ttx.insert_entry(entry, &json)?;
    }
    for cp in &import.checkpoints {
        conn.prepare_cached(
            "INSERT INTO tenant_checkpoints (tenant, seq, head_hash, at, kid, signature) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?
        .execute(params![
            t,
            seq_to_i64(cp.seq)?,
            cp.head_hash,
            cp.at,
            cp.kid,
            cp.signature
        ])?;
    }
    // Read back in the same transaction: the form, the head and the counts.
    let head = import.entries.last().map(|e| (e.seq, e.entry_hash.clone()));
    let (rows, cps, anchors): (i64, i64, i64) = conn.query_row(
        "SELECT (SELECT count(*) FROM tenant_audit WHERE tenant = ?1), \
                (SELECT count(*) FROM tenant_checkpoints WHERE tenant = ?1), \
                (SELECT count(*) FROM tenant_audit_anchors WHERE tenant = ?1)",
        [t],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let found_head = ttx.head_link()?;
    let found_meta = meta_in(conn, tenant)?;
    let counts = |n: usize| i64::try_from(n).unwrap_or(i64::MAX);
    if found_meta != Some(meta)
        || head != Some(found_head)
        || rows != counts(import.entries.len())
        || cps != counts(import.checkpoints.len())
        || anchors != counts(import.anchors.len())
    {
        return Err(crate::chains::import_refused(
            tenant,
            "what was read back is not what was written",
        ));
    }
    Ok(())
}

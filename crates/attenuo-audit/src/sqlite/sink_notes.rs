//! The note SQLite keeps of the newest checkpoint of each chain that `[audit.sink]` delivered
//! (`sink_notes`, schema step [`SINK_NOTES_STEP`](crate::chains::SINK_NOTES_STEP)): one row for
//! each chain and sink.
//!
//! **What it is for.** The server sends each chain's newest checkpoint when no delivery of it is
//! known ([`AuditChainsIn::chains_owed`](crate::AuditChainsIn::chains_owed)). What a process
//! delivered is gone with it, so without the note every start would send every chain's newest
//! checkpoint once more. The note also tells a new process how far the sink got, which a prune
//! asks for.
//!
//! **It is a note and no proof.** Nothing signs it, and whoever can write the file can write it.
//! It counts only when it names a checkpoint that the chain holds now, with the same seq and
//! hash, that verifies under what the chain is judged by ([`SqliteAudit::noted_delivery`]). A
//! row that names anything else, or does not read, counts for nothing, is logged once and stops
//! nothing: the newest checkpoint is sent again, which harms nothing, and its delivery takes the
//! row's place. The same goes for a row that was lost, and for one whose checkpoint a prune
//! took: neither is logged.

use std::collections::BTreeMap;

use rusqlite::{params, Connection, OptionalExtension};
use time::OffsetDateTime;

use crate::chain::ChainRef;
use crate::chain_engine::{fmt_utc, ChainTx as _, CheckpointTx as _};
use crate::checkpoint::CheckpointKeys;
use crate::error::AuditError;

use super::backup::wrong_type;
use super::log::SqliteAudit;
use super::seq_to_i64;
use super::tenant_chain::AnyTx;

/// The table's name. Only SQLite has it, so an import into Postgres leaves its rows out.
pub(super) const SINK_NOTES: &str = "sink_notes";

/// The schema step's DDL. `tenant` is `default` for the log itself and `platform` for the
/// platform chain, as [`TenantId::as_str`](attenuo_core::TenantId::as_str) gives them.
pub(super) const SINK_NOTES_SCHEMA: &str = "
CREATE TABLE sink_notes (
    tenant       TEXT NOT NULL CHECK (typeof(tenant) = 'text' AND length(tenant) > 0),
    sink         TEXT NOT NULL CHECK (typeof(sink) = 'text' AND length(sink) BETWEEN 1 AND 64),
    seq          INTEGER NOT NULL CHECK (typeof(seq) = 'integer' AND seq >= 0),
    head_hash    TEXT NOT NULL CHECK (typeof(head_hash) = 'text' AND length(head_hash) = 64),
    delivered_at TEXT NOT NULL CHECK (typeof(delivered_at) = 'text'),
    PRIMARY KEY (tenant, sink)
) WITHOUT ROWID;
";

/// Write a note. It moves forward only, but for one that was read and counted for nothing: it is
/// replaced while it still holds what was read (`?6`, `?7`; the bytes, so that a value of any
/// type compares).
const NOTE: &str = "INSERT INTO sink_notes (tenant, sink, seq, head_hash, delivered_at) \
     VALUES (?1, ?2, ?3, ?4, ?5) \
     ON CONFLICT (tenant, sink) DO UPDATE SET seq = excluded.seq, \
         head_hash = excluded.head_hash, delivered_at = excluded.delivered_at \
     WHERE excluded.seq > sink_notes.seq \
        OR (CAST(sink_notes.seq AS BLOB) IS ?6 AND CAST(sink_notes.head_hash AS BLOB) IS ?7)";

/// The bytes of a note's seq and hash, as the file holds them.
pub(super) type NoteBytes = (Option<Vec<u8>>, Option<Vec<u8>>);

impl SqliteAudit {
    /// Keep a note of what the checkpoint sink delivers in `sink_notes`, under the sink id
    /// `sink` (the server makes it of the sink's destination: 1 to 64 characters). Without it
    /// nothing is noted, and no delivery is known when the store is opened.
    #[must_use]
    pub fn with_delivery_sink(mut self, sink: impl Into<String>) -> Self {
        self.inner_mut().delivery_sink = Some(sink.into());
        self
    }

    /// [`AuditChainsIn::chain_note_delivered`](crate::AuditChainsIn::chain_note_delivered).
    pub(super) fn note_delivered(
        &self,
        chain: &ChainRef,
        seq: u64,
        head_hash: &str,
        at: OffsetDateTime,
    ) -> Result<(), AuditError> {
        let Some(sink) = self.inner.delivery_sink.as_deref() else {
            return Ok(());
        };
        let conn = self.inner.conn.lock()?;
        let _gate = self.inner.gate.hold();
        let unfit = self.unfit_notes().get(name_of(chain)).cloned();
        let (unfit_seq, unfit_hash) = unfit.unwrap_or_default();
        conn.prepare_cached(NOTE)?.execute(params![
            name_of(chain),
            sink,
            seq_to_i64(seq)?,
            head_hash,
            fmt_utc(at),
            unfit_seq,
            unfit_hash
        ])?;
        Ok(())
    }

    /// The notes that counted for nothing when they were last read, by the chain's name: the next
    /// delivery takes the place of such a note.
    fn unfit_notes(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, NoteBytes>> {
        self.inner
            .unfit_notes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The seq of the newest checkpoint of `chain` that this store's sink is noted to have.
    /// `None` without a sink or a note, and for a note that names no checkpoint of the chain's
    /// own that the chain holds and that verifies under `keys`.
    ///
    /// # Errors
    ///
    /// A store fault.
    pub(super) fn noted_delivery(
        &self,
        chain: &ChainRef,
        keys: &CheckpointKeys,
    ) -> Result<Option<u64>, AuditError> {
        let Some(sink) = self.inner.delivery_sink.as_deref() else {
            return Ok(None);
        };
        let mut conn = self.read_conn()?;
        // One snapshot: a prune must not take the checkpoint between the reads.
        let tx = conn.transaction()?;
        let Some((bytes, note)) = note_of(&tx, name_of(chain), sink)? else {
            return Ok(None);
        };
        let judged = match note {
            Ok((seq, hash)) => match u64::try_from(seq) {
                Ok(seq) => judge(&tx, chain, keys, seq, &hash)?,
                Err(_) => Err("does not read".to_owned()),
            },
            Err(e) if wrong_type(&e) => Err("does not read".to_owned()),
            Err(e) => return Err(e.into()),
        };
        match judged {
            Ok(delivered) => {
                // It may have counted for nothing under the keys in force before.
                self.unfit_notes().remove(name_of(chain));
                Ok(delivered)
            }
            Err(why) => {
                let before = self
                    .unfit_notes()
                    .insert(name_of(chain).to_owned(), bytes.clone());
                if before != Some(bytes) {
                    tracing::warn!(
                        "[audit.sink] the note of what was delivered of the chain {:?} {why}: it \
                         counts for nothing, as if no delivery were noted",
                        name_of(chain)
                    );
                }
                Ok(None)
            }
        }
    }
}

/// What a note of the checkpoint at `seq` with `hash` says of `chain`: the seq when it counts,
/// `None` when a prune took the checkpoint, and `Err` with the reason when the note is unfit.
fn judge(
    tx: &Connection,
    chain: &ChainRef,
    keys: &CheckpointKeys,
    seq: u64,
    hash: &str,
) -> Result<Result<Option<u64>, String>, AuditError> {
    let unreadable = |e: &AuditError| match e {
        AuditError::Database(e) => e.downcast_ref().is_some_and(wrong_type),
        _ => false,
    };
    let mut rows = AnyTx::new(tx, chain);
    let why = match rows.checkpoint_at(seq) {
        Err(e) if unreadable(&e) => "whose row does not read",
        Err(e) => return Err(e),
        Ok(None) => match rows.newest_anchor() {
            // A prune made with another sink set takes the checkpoint of an old note with it.
            Ok(Some(a)) if a.anchor.through_seq > seq => return Ok(Ok(None)),
            Ok(_) => "which the chain does not have",
            Err(e) if unreadable(&e) => {
                "which the chain does not have, and its newest prune anchor does not read"
            }
            Err(e) => return Err(e),
        },
        Ok(Some(cp)) if cp.head_hash != hash => "which has another hash",
        Ok(Some(cp)) if cp.tenant.is_some() == chain.is_default() => {
            "which is in the section that was imported"
        }
        Ok(Some(cp)) if keys.verify_in(chain, &cp).is_err() => {
            "which does not verify under the keys in force"
        }
        Ok(Some(_)) => return Ok(Ok(Some(seq))),
    };
    Ok(Err(format!("names the checkpoint at seq {seq}, {why}")))
}

/// The chain's name in `sink_notes`.
fn name_of(chain: &ChainRef) -> &str {
    chain
        .tenant()
        .map_or(attenuo_core::tenant::DEFAULT_TENANT, |t| t.as_str())
}

/// The note of `sink` on the chain named `tenant`: its bytes, and its seq and hash if they read.
#[allow(clippy::type_complexity)]
fn note_of(
    conn: &Connection,
    tenant: &str,
    sink: &str,
) -> rusqlite::Result<Option<(NoteBytes, rusqlite::Result<(i64, String)>)>> {
    conn.prepare_cached(
        "SELECT seq, head_hash, CAST(seq AS BLOB), CAST(head_hash AS BLOB) \
         FROM sink_notes WHERE tenant = ?1 AND sink = ?2",
    )?
    .query_row(params![tenant, sink], |r| {
        let read = r.get(0).and_then(|seq| Ok((seq, r.get(1)?)));
        Ok(((r.get(2)?, r.get(3)?), read))
    })
    .optional()
}

//! What the checkpoint sink delivered, kept in the database (plan PR 8): `checkpoint_deliveries`.
//!
//! **Why in the database.** The prune's "sink caught up" guard (ADR-0015) and the full
//! rollback check (ADR-0037 section 7) must know what left the host whichever node shipped
//! it. On SQLite one process ships everything and keeps it in memory; on Postgres any node may
//! have shipped a checkpoint before it stopped.
//!
//! **Who may write a row.** The database cannot tell one login of the runtime role from
//! another, so a row says only what its signature says:
//!
//! - A row is inserted only at the leader epoch now, in the name of the node that holds it,
//!   and only for a checkpoint (or prune anchor) stored with that seq and hash (a trigger). It
//!   is never changed or removed.
//! - It is signed with the leader's issuer key under [`DELIVERY_CONTEXT`] over its kind, seq,
//!   hash and sink, and counts only when that verifies under a key the reader trusts. So
//!   whoever holds the runtime credential cannot make a row that unlocks a prune or that the
//!   rollback check takes as a delivery: it can insert rows that do not verify (passed over,
//!   at most [`DELIVERY_SCAN_MAX`] of them looked at, past which the guard fails closed), or
//!   none at all.
//! - A row is a claim the node made after the sink answered 2xx. It is not the sink's own
//!   word: the rollback check reads the sink back for that.
//!
//! **The sink.** Each row names the sink it went to by an id the server makes of the sink's
//! destination ([`PostgresAudit::with_delivery_sink`]), so a delivery to an old sink does not
//! count for a new one.

use attenuo_token::DetachedSigner;

use super::log::{seq_of, PostgresAudit};
use super::{big, get, Tx};
use crate::error::AuditError;

/// Domain separation of the signature of a delivery row.
pub const DELIVERY_CONTEXT: &str = "attenuo-checkpoint-delivery-v1";

/// Delivery rows of one sink and kind a reader looks at, newest first, at most: rows that do
/// not verify (a runtime login can insert them) are passed over up to this many.
pub const DELIVERY_SCAN_MAX: i64 = 256;

/// What a delivery row says was delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryKind {
    /// A signed checkpoint: `seq` is its seq, `digest` its `head_hash`.
    Checkpoint,
    /// A prune anchor: `seq` is its `through_seq`, `digest` its `through_hash`.
    Anchor,
}

impl DeliveryKind {
    /// `checkpoint` or `anchor`, as the table stores it.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Checkpoint => "checkpoint",
            Self::Anchor => "anchor",
        }
    }
}

/// One row of `checkpoint_deliveries`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delivery {
    /// What was delivered.
    pub kind: DeliveryKind,
    /// Its seq (a checkpoint's) or `through_seq` (an anchor's).
    pub seq: u64,
    /// Its `head_hash` (a checkpoint's) or `through_hash` (an anchor's).
    pub digest: String,
    /// The id of the sink it went to.
    pub sink: String,
    /// The key that signed the row.
    pub kid: String,
    /// The signature, base64url.
    pub signature: String,
    /// The leader epoch it was recorded at (none before it is stored).
    pub epoch: Option<u64>,
    /// The node that recorded it (none before it is stored).
    pub node_id: Option<String>,
    /// When it was recorded, by the database's clock (none before it is stored).
    pub delivered_at: Option<String>,
}

impl Delivery {
    /// The bytes the signature covers.
    pub fn signing_payload(kind: DeliveryKind, seq: u64, digest: &str, sink: &str) -> Vec<u8> {
        format!(
            "attenuo checkpoint delivery\nkind {}\nseq {seq}\ndigest {digest}\nsink {sink}",
            kind.as_str()
        )
        .into_bytes()
    }

    /// A row of `kind`, `seq`, `digest` to `sink`, signed by `signer`, before it is stored.
    ///
    /// # Errors
    ///
    /// A signer that gave no signature.
    pub fn signed(
        kind: DeliveryKind,
        seq: u64,
        digest: &str,
        sink: &str,
        signer: &DetachedSigner,
    ) -> Result<Self, AuditError> {
        let signature = signer
            .sign(
                DELIVERY_CONTEXT,
                &Self::signing_payload(kind, seq, digest, sink),
            )
            .map_err(|e| AuditError::Storage(format!("signing a delivery row: {e}")))?;
        Ok(Self {
            kind,
            seq,
            digest: digest.to_owned(),
            sink: sink.to_owned(),
            kid: signer.kid(),
            signature,
            epoch: None,
            node_id: None,
            delivered_at: None,
        })
    }
}

fn delivery_of(row: &tokio_postgres::Row) -> Result<Delivery, AuditError> {
    let kind: String = get(row, 0)?;
    Ok(Delivery {
        kind: if kind == "anchor" {
            DeliveryKind::Anchor
        } else {
            DeliveryKind::Checkpoint
        },
        seq: seq_of(get(row, 1)?)?,
        digest: get(row, 2)?,
        sink: get(row, 3)?,
        kid: get(row, 4)?,
        signature: get(row, 5)?,
        epoch: Some(u64::try_from(get::<i64>(row, 6)?).unwrap_or(0)),
        node_id: Some(get(row, 7)?),
        delivered_at: get(row, 8)?,
    })
}

/// The rows of `sink` and `kind`, newest seq first, at most [`DELIVERY_SCAN_MAX`]; with `seq`,
/// only those of that seq.
pub(super) fn rows(
    tx: &mut Tx<'_>,
    sink: &str,
    kind: DeliveryKind,
    seq: Option<u64>,
) -> Result<Vec<Delivery>, AuditError> {
    let at: i64 = seq.map_or(-1, super::log::bound);
    let sql = concat!(
        "SELECT kind, seq, digest, sink, kid, signature, epoch, node_id, ",
        "to_char(delivered_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') ",
        "FROM checkpoint_deliveries WHERE sink = $1 AND kind = $2 AND ($3::bigint < 0 OR seq = $3::bigint) ",
        "ORDER BY seq DESC, id DESC LIMIT $4"
    );
    tx.query(sql, &[&sink, &kind.as_str(), &at, &DELIVERY_SCAN_MAX])?
        .iter()
        .map(delivery_of)
        .collect()
}

/// The newest delivery row of `sink` and `kind` whose signature `trust` verifies (and, for a
/// checkpoint, whose seq is at or below its key's ceiling), if any.
///
/// # Errors
///
/// [`AuditError::Storage`] when [`DELIVERY_SCAN_MAX`] rows were looked at and none verifies:
/// rows that do not verify (which the runtime login can insert) may hide one that does, so
/// "nothing delivered" cannot be told. The prune guard and the rollback check then fail
/// closed.
pub(super) fn newest_verified(
    tx: &mut Tx<'_>,
    trust: &super::trust::Trust,
    sink: &str,
    kind: DeliveryKind,
) -> Result<Option<Delivery>, AuditError> {
    let rows = rows(tx, sink, kind, None)?;
    let full = i64::try_from(rows.len()).is_ok_and(|n| n >= DELIVERY_SCAN_MAX);
    match rows.into_iter().find(|d| trust.delivery(d)) {
        Some(d) => Ok(Some(d)),
        None if full => Err(AuditError::Storage(format!(
            "the newest {DELIVERY_SCAN_MAX} {} delivery rows of the sink do not verify under a \
             trusted key: a delivery that does verify may be behind them, so what the sink \
             received cannot be read (rows that do not verify were inserted outside attenuo; \
             see the Postgres durability guide)",
            kind.as_str()
        ))),
        None => Ok(None),
    }
}

/// `limits` with the sink's progress read from the verified delivery rows of `sink` on `tx`,
/// whichever node wrote them, in place of what the caller's process delivered (plan PR 8).
/// Unchanged without a sink id or without a sink in `limits`.
pub(super) fn durable_limits(
    tx: &mut Tx<'_>,
    trust: &super::trust::Trust,
    sink: Option<&str>,
    limits: &crate::PruneLimits,
) -> Result<crate::PruneLimits, AuditError> {
    let mut out = *limits;
    if let (Some(sink), Some(progress)) = (sink, out.sink.as_mut()) {
        progress.delivered_through =
            newest_verified(tx, trust, sink, DeliveryKind::Checkpoint)?.map(|d| d.seq);
    }
    Ok(out)
}

/// When `a` is not recorded as shipped and a verified delivery row of `sink` names it, its
/// `shipped_at` is that row's time: it left the host, whichever node shipped it.
pub(super) fn mark_shipped(
    tx: &mut Tx<'_>,
    trust: &super::trust::Trust,
    sink: &str,
    a: &mut crate::StoredAnchor,
) -> Result<(), AuditError> {
    if a.shipped_at.is_some() {
        return Ok(());
    }
    let found = rows(tx, sink, DeliveryKind::Anchor, Some(a.anchor.through_seq))?
        .into_iter()
        .find(|d| d.digest == a.anchor.through_hash && trust.delivery(d));
    if let Some(d) = found {
        a.shipped_at = Some(d.delivered_at.unwrap_or_default());
    }
    Ok(())
}

impl PostgresAudit {
    /// Keep what the checkpoint sink delivers in `checkpoint_deliveries`, under the sink id
    /// `sink` (the server makes it of the sink's destination: 1 to 64 printable ASCII
    /// bytes). With it, the prune's "sink caught up" guard reads the rows of that sink that
    /// verify, whichever node wrote them, in place of what the caller's process delivered
    /// ([`crate::SinkProgress::delivered_through`]), and an anchor counts as shipped when such
    /// a row names it. Call before the first call.
    #[must_use]
    pub fn with_delivery_sink(mut self, sink: impl Into<String>) -> Self {
        self.inner_mut().delivery_sink = Some(sink.into());
        self
    }

    /// The sink id given to [`with_delivery_sink`](Self::with_delivery_sink), if any.
    pub fn delivery_sink(&self) -> Option<&str> {
        self.inner.delivery_sink.as_deref()
    }

    /// Record that the sink delivered `kind` at `seq` with `digest` (a checkpoint's
    /// `head_hash`, an anchor's `through_hash`), signed by this handle's checkpoint signer: a
    /// fenced write at the node's epoch. True when a row was inserted, false when the same
    /// signed row was there already.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] with no sink id or no signer; [`AuditError::LeaderFenced`]
    /// when the node does not lead; the trigger's refusal of a seq and hash no checkpoint (or
    /// anchor) row has; a store fault.
    pub fn record_delivery(
        &self,
        kind: DeliveryKind,
        seq: u64,
        digest: &str,
    ) -> Result<bool, AuditError> {
        let sink = self
            .inner
            .delivery_sink
            .clone()
            .ok_or_else(|| AuditError::Storage("no delivery sink id was given".into()))?;
        let signer = self
            .inner
            .checkpointing
            .as_ref()
            .map(|c| c.signer())
            .ok_or(AuditError::NoCheckpointSigner)?;
        let row = Delivery::signed(kind, seq, digest, &sink, &signer)?;
        self.inner.store.write(|tx| insert(tx, &row))
    }

    /// The delivery rows of this handle's sink and `kind`, newest first, at most
    /// [`DELIVERY_SCAN_MAX`], whether or not they verify. A plain read.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] with no sink id; a store fault.
    pub fn deliveries(&self, kind: DeliveryKind) -> Result<Vec<Delivery>, AuditError> {
        let sink = self
            .inner
            .delivery_sink
            .clone()
            .ok_or_else(|| AuditError::Storage("no delivery sink id was given".into()))?;
        self.inner.store.snapshot(|tx| rows(tx, &sink, kind, None))
    }

    /// The highest checkpoint seq a verified delivery row of this handle's sink names, if
    /// any. A plain read.
    ///
    /// # Errors
    ///
    /// A store fault.
    pub fn delivered_through(&self) -> Result<Option<u64>, AuditError> {
        let Some(sink) = self.inner.delivery_sink.clone() else {
            return Ok(None);
        };
        let trust = &self.inner.trust;
        self.inner.store.snapshot(|tx| {
            Ok(newest_verified(tx, trust, &sink, DeliveryKind::Checkpoint)?.map(|d| d.seq))
        })
    }

    /// What the full rollback check compares with the sink's newest checkpoint at
    /// `reference_seq` (ADR-0037 section 7), read in one plain `REPEATABLE READ` snapshot:
    /// the head, the row and the checkpoint at that seq, the newest prune anchor that
    /// verifies, the newest verified delivery of this handle's sink, and the highest export
    /// cursor. Not fenced: a standby and a node taking over read it.
    ///
    /// # Errors
    ///
    /// A store fault.
    pub fn rollback_view(
        &self,
        reference_seq: Option<u64>,
    ) -> Result<super::RollbackView, AuditError> {
        let trust = &self.inner.trust;
        let sink = self.inner.delivery_sink.clone();
        self.inner.store.snapshot(|tx| {
            let head = tx.query_one("SELECT seq, entry_hash FROM audit_head WHERE id = 1", &[])?;
            let mut view = super::RollbackView {
                head_seq: seq_of(get(&head, 0)?)?,
                head_hash: get(&head, 1)?,
                ..Default::default()
            };
            if let Some(seq) = reference_seq {
                let s = big(seq, "seq")?;
                view.entry_at_reference = tx
                    .query_opt("SELECT entry_hash FROM audit WHERE seq = $1", &[&s])?
                    .map(|r| get(&r, 0))
                    .transpose()?;
                // Through `trust.rs`, as every read of the table: a row that does not verify
                // is not the sink's (which verified), so it stands as a row that differs.
                view.checkpoint_at_reference = match super::trust::checkpoint_at(tx, trust, seq)? {
                    super::trust::Stored::Empty => None,
                    super::trust::Stored::Signed(cp) => Some((cp.head_hash, cp.signature)),
                    super::trust::Stored::Unsigned => Some((String::new(), String::new())),
                };
            }
            view.anchor = super::trust::signed_anchor(tx, trust)?
                .map(|a| (a.anchor.through_seq, a.anchor.through_hash));
            if let Some(sink) = &sink {
                view.delivered_seq =
                    newest_verified(tx, trust, sink, DeliveryKind::Checkpoint)?.map(|d| d.seq);
            }
            view.export_cursor_seq = tx
                .query_one("SELECT max(delivered_seq) FROM audit_export_cursors", &[])
                .and_then(|r| get::<Option<i64>>(&r, 0))?
                .map(seq_of)
                .transpose()?;
            Ok(view)
        })
    }
}

/// Insert `row` on `tx` (a fenced write: its epoch is the transaction's), in the name of the
/// node that holds that epoch; false when the same signed row was there already.
fn insert(tx: &mut Tx<'_>, row: &Delivery) -> Result<bool, AuditError> {
    let Some(epoch) = tx.epoch else {
        return Err(AuditError::LeaderFenced { epoch: None });
    };
    let seq = big(row.seq, "seq")?;
    let inserted = tx.query_opt(
        "INSERT INTO checkpoint_deliveries \
         (kind, seq, digest, sink, epoch, node_id, kid, signature, delivered_at) \
         SELECT $1, $2, $3, $4, $5, e.node_id, $6, $7, now() FROM cluster_epoch e WHERE e.id = 1 \
         ON CONFLICT (kind, seq, sink, signature) DO NOTHING RETURNING id",
        &[
            &row.kind.as_str(),
            &seq,
            &row.digest,
            &row.sink,
            &epoch,
            &row.kid,
            &row.signature,
        ],
    )?;
    Ok(inserted.is_some())
}

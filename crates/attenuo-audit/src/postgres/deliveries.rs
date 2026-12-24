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

use std::collections::BTreeMap;
use std::sync::Arc;

use attenuo_core::TenantId;
use attenuo_token::DetachedSigner;

use super::log::{seq_of, Inner, PostgresAudit};
use super::{big, get, Tx};
use crate::chain::ChainRef;
use crate::error::AuditError;

/// Domain separation of the signature of a delivery row.
pub const DELIVERY_CONTEXT: &str = "attenuo-checkpoint-delivery-v1";

/// Delivery rows of one sink and kind a reader looks at, newest first, at most: rows that do
/// not verify (a runtime login can insert them) are passed over up to this many.
pub const DELIVERY_SCAN_MAX: i64 = 256;

/// Chains whose rows one shared read takes, at most
/// ([`RollbackReads::delivered_through_each`], [`RollbackReads::rollback_view_each`]).
pub const CHAINS_PER_READ: usize = 256;

/// What a shared read found of one chain; the error is of that chain's own read.
type OfChain<T> = Result<T, AuditError>;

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
    /// The tenant whose chain it is of; `None` for the default chain (schema 15).
    pub chain: Option<String>,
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

    /// The bytes the signature of a row of the chain `chain` covers: those of
    /// [`Delivery::signing_payload`] for the default chain (unchanged), and with the line
    /// `chain <tenant>` after them for a tenant's, so a row of one chain never verifies as a
    /// row of another (schema 15).
    pub fn signing_payload_in(
        chain: &ChainRef,
        kind: DeliveryKind,
        seq: u64,
        digest: &str,
        sink: &str,
    ) -> Vec<u8> {
        let mut out = Self::signing_payload(kind, seq, digest, sink);
        if let Some(t) = chain.tenant() {
            out.extend_from_slice(format!("\nchain {t}").as_bytes());
        }
        out
    }

    /// The bytes this row's signature covers.
    pub fn payload(&self) -> Vec<u8> {
        Self::signing_payload_in(
            &self.chain_ref(),
            self.kind,
            self.seq,
            &self.digest,
            &self.sink,
        )
    }

    /// The chain this row is of: a tenant's, the platform chain, or the default chain. A
    /// `chain` no chain is kept under stands for no chain a reader asks for (it is read only
    /// where its column matches).
    fn chain_ref(&self) -> ChainRef {
        match self
            .chain
            .as_deref()
            .map(crate::chains::stored_chain_tenant)
        {
            Some(Ok(t)) => ChainRef::of(&t),
            _ => ChainRef::default_chain(),
        }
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
        Self::signed_in(&ChainRef::default_chain(), kind, seq, digest, sink, signer)
    }

    /// [`Delivery::signed`] for a row of the chain `chain`.
    ///
    /// # Errors
    ///
    /// A signer that gave no signature.
    pub fn signed_in(
        chain: &ChainRef,
        kind: DeliveryKind,
        seq: u64,
        digest: &str,
        sink: &str,
        signer: &DetachedSigner,
    ) -> Result<Self, AuditError> {
        let signature = signer
            .sign(
                DELIVERY_CONTEXT,
                &Self::signing_payload_in(chain, kind, seq, digest, sink),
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
            chain: chain.tenant().map(|t| t.as_str().to_owned()),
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
        chain: get(row, 9)?,
    })
}

/// The rows of `sink` and `kind` of the chain `chain`, newest seq first, at most
/// [`DELIVERY_SCAN_MAX`]; with `seq`, only those of that seq. A row of the default chain names
/// no chain (schema 15), a row of a tenant's names it.
pub(super) fn rows(
    tx: &mut Tx<'_>,
    chain: &ChainRef,
    sink: &str,
    kind: DeliveryKind,
    seq: Option<u64>,
) -> Result<Vec<Delivery>, AuditError> {
    let at: i64 = seq.map_or(-1, super::log::bound);
    let rows = match chain.tenant() {
        None => tx.query(
            concat!(
                "SELECT kind, seq, digest, sink, kid, signature, epoch, node_id, ",
                "to_char(delivered_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"'), ",
                "chain FROM checkpoint_deliveries WHERE sink = $1 AND kind = $2 AND chain IS NULL ",
                "AND ($3::bigint < 0 OR seq = $3::bigint) ORDER BY seq DESC, id DESC LIMIT $4"
            ),
            &[&sink, &kind.as_str(), &at, &DELIVERY_SCAN_MAX],
        )?,
        Some(t) => tx.query(
            concat!(
                "SELECT kind, seq, digest, sink, kid, signature, epoch, node_id, ",
                "to_char(delivered_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"'), ",
                "chain FROM checkpoint_deliveries WHERE sink = $1 AND kind = $2 AND chain = $5 ",
                "AND ($3::bigint < 0 OR seq = $3::bigint) ORDER BY seq DESC, id DESC LIMIT $4"
            ),
            &[&sink, &kind.as_str(), &at, &DELIVERY_SCAN_MAX, &t.as_str()],
        )?,
    };
    rows.iter().map(delivery_of).collect()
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
    newest_verified_in(tx, trust, &ChainRef::default_chain(), sink, kind)
}

/// [`newest_verified`] among the rows of the chain `chain`.
///
/// # Errors
///
/// As [`newest_verified`].
pub(super) fn newest_verified_in(
    tx: &mut Tx<'_>,
    trust: &super::trust::Trust,
    chain: &ChainRef,
    sink: &str,
    kind: DeliveryKind,
) -> Result<Option<Delivery>, AuditError> {
    let rows = rows(tx, chain, sink, kind, None)?;
    let full = i64::try_from(rows.len()).is_ok_and(|n| n >= DELIVERY_SCAN_MAX);
    match rows.into_iter().find(|d| trust.delivery(chain, d)) {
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

/// The newest delivery row of `sink` and `kind` of each chain of `tenants`, by the tenant the
/// row names, whether or not it verifies: one statement, one row for each chain.
fn newest_of_each(
    tx: &mut Tx<'_>,
    tenants: &[&str],
    sink: &str,
    kind: DeliveryKind,
) -> Result<BTreeMap<String, Delivery>, AuditError> {
    tx.query(
        concat!(
            "SELECT d.* FROM unnest($3::text[]) AS c(name) CROSS JOIN LATERAL (",
            "SELECT kind, seq, digest, sink, kid, signature, epoch, node_id, ",
            "to_char(delivered_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"'), ",
            "chain FROM checkpoint_deliveries WHERE sink = $1 AND kind = $2 AND chain = c.name ",
            "ORDER BY seq DESC, id DESC LIMIT 1) d"
        ),
        &[&sink, &kind.as_str(), &tenants],
    )?
    .iter()
    .map(|r| {
        let d = delivery_of(r)?;
        Ok((d.chain.clone().unwrap_or_default(), d))
    })
    .collect()
}

/// The seq of `newest`, the newest delivery row of the chain `chain`, when that settles what
/// was delivered: there is none, or it verifies. `None` when it does not verify: a row behind
/// it may, so the chain's rows are read on their own ([`newest_verified_in`]).
fn settled(
    trust: &super::trust::Trust,
    chain: &ChainRef,
    newest: Option<&Delivery>,
) -> Option<Option<u64>> {
    match newest {
        None => Some(None),
        Some(d) if trust.delivery(chain, d) => Some(Some(d.seq)),
        Some(_) => None,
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
    durable_limits_in(tx, trust, &ChainRef::default_chain(), sink, limits)
}

/// [`durable_limits`] from the delivery rows of the chain `chain`: a tenant's prune waits for
/// that tenant's checkpoints to reach the sink, not the default chain's.
pub(super) fn durable_limits_in(
    tx: &mut Tx<'_>,
    trust: &super::trust::Trust,
    chain: &ChainRef,
    sink: Option<&str>,
    limits: &crate::PruneLimits,
) -> Result<crate::PruneLimits, AuditError> {
    let mut out = *limits;
    if let (Some(sink), Some(progress)) = (sink, out.sink.as_mut()) {
        progress.delivered_through =
            newest_verified_in(tx, trust, chain, sink, DeliveryKind::Checkpoint)?.map(|d| d.seq);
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
    mark_shipped_in(tx, trust, &ChainRef::default_chain(), sink, a)
}

/// [`mark_shipped`] from the delivery rows of the chain `chain`.
pub(super) fn mark_shipped_in(
    tx: &mut Tx<'_>,
    trust: &super::trust::Trust,
    chain: &ChainRef,
    sink: &str,
    a: &mut crate::StoredAnchor,
) -> Result<(), AuditError> {
    if a.shipped_at.is_some() {
        return Ok(());
    }
    let found = rows(
        tx,
        chain,
        sink,
        DeliveryKind::Anchor,
        Some(a.anchor.through_seq),
    )?
    .into_iter()
    .find(|d| d.digest == a.anchor.through_hash && trust.delivery(chain, d));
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
        self.inner
            .store
            .snapshot(|tx| rows(tx, &ChainRef::default_chain(), &sink, kind, None))
    }

    /// [`deliveries`](Self::deliveries) of the chain `chain`: the rows that name it (none for
    /// the default chain), whether or not they verify. A plain read.
    ///
    /// # Errors
    ///
    /// [`AuditError::Storage`] with no sink id; a store fault.
    pub fn deliveries_in(
        &self,
        chain: &ChainRef,
        kind: DeliveryKind,
    ) -> Result<Vec<Delivery>, AuditError> {
        let sink = self
            .inner
            .delivery_sink
            .clone()
            .ok_or_else(|| AuditError::Storage("no delivery sink id was given".into()))?;
        self.inner
            .store
            .snapshot(|tx| rows(tx, chain, &sink, kind, None))
    }

    /// [`record_delivery`](Self::record_delivery) of a checkpoint or anchor of the chain
    /// `chain`: for a tenant's chain the row names the chain, is signed over it, and is
    /// written in a transaction of that tenant (the trigger finds the tenant's checkpoint or
    /// anchor under row-level security).
    ///
    /// # Errors
    ///
    /// As [`record_delivery`](Self::record_delivery).
    pub fn record_delivery_in(
        &self,
        chain: &ChainRef,
        kind: DeliveryKind,
        seq: u64,
        digest: &str,
    ) -> Result<bool, AuditError> {
        let Some(tenant) = chain.tenant() else {
            return self.record_delivery(kind, seq, digest);
        };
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
        let row = Delivery::signed_in(chain, kind, seq, digest, &sink, &signer)?;
        self.inner.store.tenant_write(tenant, |tx| insert(tx, &row))
    }

    /// The reads of the full rollback check, a delivery row counting when it verifies under a
    /// key this handle trusts.
    pub fn rollback_reads(&self) -> RollbackReads {
        RollbackReads {
            inner: Arc::clone(&self.inner),
            node: Arc::clone(&self.inner.trust),
        }
    }

    /// [`rollback_reads`](Self::rollback_reads) under `node` in place of the trust of this
    /// handle: the delivery rows of every chain, and the checkpoints and anchors of the default
    /// chain, which the node's key signs. A tenant's own rows stay under its own keys. For a
    /// node that must judge what a leader signed with a key made since; nothing is installed.
    pub fn rollback_reads_under(&self, node: crate::CheckpointTrust) -> RollbackReads {
        RollbackReads {
            inner: Arc::clone(&self.inner),
            node: Arc::new(super::trust::Trust::of(node)),
        }
    }

    /// [`RollbackReads::delivered_through`] under this handle's trust.
    ///
    /// # Errors
    ///
    /// A store fault.
    pub fn delivered_through(&self) -> Result<Option<u64>, AuditError> {
        self.rollback_reads().delivered_through()
    }

    /// [`RollbackReads::delivered_through_in`] under this handle's trust.
    ///
    /// # Errors
    ///
    /// A store fault.
    pub fn delivered_through_in(&self, chain: &ChainRef) -> Result<Option<u64>, AuditError> {
        self.rollback_reads().delivered_through_in(chain)
    }

    /// [`RollbackReads::delivered_through_each`] under this handle's trust.
    ///
    /// # Errors
    ///
    /// A fault of a shared read: it says nothing of any chain.
    pub fn delivered_through_each(
        &self,
        tenants: &[TenantId],
    ) -> Result<Vec<OfChain<Option<u64>>>, AuditError> {
        self.rollback_reads().delivered_through_each(tenants)
    }

    /// [`RollbackReads::rollback_view_each`] under this handle's trust.
    ///
    /// # Errors
    ///
    /// A fault of a shared read: it says nothing of any chain.
    pub fn rollback_view_each(
        &self,
        asked: &[(TenantId, Option<u64>)],
    ) -> Result<Vec<OfChain<super::RollbackView>>, AuditError> {
        self.rollback_reads().rollback_view_each(asked)
    }

    /// [`RollbackReads::rollback_view_each_under`] under this handle's trust.
    ///
    /// # Errors
    ///
    /// As [`rollback_view_each`](Self::rollback_view_each).
    pub fn rollback_view_each_under(
        &self,
        asked: &[(TenantId, Option<u64>)],
        under: &BTreeMap<TenantId, crate::CheckpointTrust>,
    ) -> Result<Vec<OfChain<super::RollbackView>>, AuditError> {
        self.rollback_reads().rollback_view_each_under(asked, under)
    }

    /// [`RollbackReads::rollback_view_in`] under this handle's trust.
    ///
    /// # Errors
    ///
    /// A store fault.
    pub fn rollback_view_in(
        &self,
        chain: &ChainRef,
        reference_seq: Option<u64>,
    ) -> Result<super::RollbackView, AuditError> {
        self.rollback_reads().rollback_view_in(chain, reference_seq)
    }

    /// [`RollbackReads::rollback_view`] under this handle's trust.
    ///
    /// # Errors
    ///
    /// A store fault.
    pub fn rollback_view(
        &self,
        reference_seq: Option<u64>,
    ) -> Result<super::RollbackView, AuditError> {
        self.rollback_reads().rollback_view(reference_seq)
    }
}

/// What the full rollback check reads of the database (ADR-0037 section 7), under one trust for
/// what the node's key signs ([`PostgresAudit::rollback_reads`]).
#[derive(Clone)]
pub struct RollbackReads {
    inner: Arc<Inner>,
    /// The keys that vouch for the delivery rows, and for the default chain's checkpoints and
    /// anchors.
    node: Arc<super::trust::Trust>,
}

impl std::fmt::Debug for RollbackReads {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RollbackReads").finish_non_exhaustive()
    }
}

impl RollbackReads {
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
        let trust = &*self.node;
        self.inner.store.snapshot(|tx| {
            Ok(newest_verified(tx, trust, &sink, DeliveryKind::Checkpoint)?.map(|d| d.seq))
        })
    }

    /// Whether the newest delivery row of the default chain counts, as
    /// [`delivered_through`](Self::delivered_through) reads them; also when there is none. A row
    /// that does not may be of a key these reads do not have.
    ///
    /// # Errors
    ///
    /// A store fault.
    pub fn newest_delivery_counts(&self) -> Result<bool, AuditError> {
        let Some(sink) = self.inner.delivery_sink.clone() else {
            return Ok(true);
        };
        let chain = ChainRef::default_chain();
        let rows = self
            .inner
            .store
            .snapshot(|tx| rows(tx, &chain, &sink, DeliveryKind::Checkpoint, None))?;
        Ok(settled(&self.node, &chain, rows.first()).is_some())
    }

    /// The keys that vouch for what the node's key signs, as they are now.
    pub fn node_trust(&self) -> crate::CheckpointTrust {
        self.node.state()
    }

    /// [`delivered_through`](Self::delivered_through) of the chain `chain`: the highest
    /// checkpoint seq of that chain a verified delivery row of this handle's sink names. For a
    /// tenant's chain it is a step of the check that decides whether the tenant has keys
    /// ([`crate::key_step`]), as [`rollback_view_in`](Self::rollback_view_in) is; for the
    /// default chain it is a call like any other.
    ///
    /// # Errors
    ///
    /// A store fault.
    pub fn delivered_through_in(&self, chain: &ChainRef) -> Result<Option<u64>, AuditError> {
        if chain.tenant().is_none() {
            return self.delivered_through();
        }
        let Some(sink) = self.inner.delivery_sink.clone() else {
            return Ok(None);
        };
        let trust = &*self.node;
        crate::chain_share::key_step(|| {
            self.inner.store.snapshot(|tx| {
                Ok(
                    newest_verified_in(tx, trust, chain, &sink, DeliveryKind::Checkpoint)?
                        .map(|d| d.seq),
                )
            })
        })
    }

    /// [`delivered_through_in`](Self::delivered_through_in) of the chain of each of `tenants`,
    /// in their order: one statement for [`CHAINS_PER_READ`] chains, read under the platform
    /// scope. The rows of the default chain, and of a chain whose newest row does not verify,
    /// are read on their own, as [`delivered_through_in`](Self::delivered_through_in) reads
    /// them, and an error of that read is that chain's alone.
    ///
    /// # Errors
    ///
    /// A fault of a shared read: it says nothing of any chain.
    pub fn delivered_through_each(
        &self,
        tenants: &[TenantId],
    ) -> Result<Vec<OfChain<Option<u64>>>, AuditError> {
        let mut out = Vec::with_capacity(tenants.len());
        let Some(sink) = self.inner.delivery_sink.clone() else {
            out.resize_with(tenants.len(), || Ok(None));
            return Ok(out);
        };
        for page in tenants.chunks(CHAINS_PER_READ) {
            let names: Vec<&str> = page.iter().map(TenantId::as_str).collect();
            let newest = crate::chain_share::key_step(|| {
                self.inner.store.platform_snapshot(|tx| {
                    newest_of_each(tx, &names, &sink, DeliveryKind::Checkpoint)
                })
            })?;
            for t in page {
                let chain = ChainRef::of(t);
                // The rows of the default chain name no tenant: the shared read has none of it.
                let seq = (!t.is_default())
                    .then(|| settled(&self.node, &chain, newest.get(t.as_str())))
                    .flatten();
                out.push(match seq {
                    Some(seq) => Ok(seq),
                    None => self.delivered_through_in(&chain),
                });
            }
        }
        Ok(out)
    }

    /// [`rollback_view_in`](Self::rollback_view_in) of the chain of each of `asked` (a tenant
    /// and the reference seq), in their order: five statements in one snapshot for
    /// [`CHAINS_PER_READ`] chains, read under the platform scope. Each row is put with its chain
    /// by the tenant it names, and is judged under that chain's own keys. Some chains are read
    /// on their own, as [`rollback_view_in`](Self::rollback_view_in) reads them, and an error
    /// of that read is that chain's alone: one whose newest anchor or newest delivery does not
    /// verify, one whose row at the reference does not decode, one named twice, and the
    /// default chain.
    ///
    /// # Errors
    ///
    /// A fault of a shared read: it says nothing of any chain.
    pub fn rollback_view_each(
        &self,
        asked: &[(TenantId, Option<u64>)],
    ) -> Result<Vec<OfChain<super::RollbackView>>, AuditError> {
        self.rollback_view_each_under(asked, &BTreeMap::new())
    }

    /// [`rollback_view_each`](Self::rollback_view_each), with the chain of each tenant of
    /// `under` judged under the trust beside it and not under the one it has here now: the keys
    /// it is about to be given, or those it had when its checkpoint in the sink was verified. A
    /// chain with no key, or with other ones, vouches for none of the checkpoints and anchors
    /// that those keys signed.
    ///
    /// # Errors
    ///
    /// As [`rollback_view_each`](Self::rollback_view_each).
    pub fn rollback_view_each_under(
        &self,
        asked: &[(TenantId, Option<u64>)],
        under: &BTreeMap<TenantId, crate::CheckpointTrust>,
    ) -> Result<Vec<OfChain<super::RollbackView>>, AuditError> {
        let given: BTreeMap<&TenantId, Arc<super::trust::Trust>> = under
            .iter()
            .map(|(t, trust)| (t, Arc::new(super::trust::Trust::of(trust.clone()))))
            .collect();
        // The keys of each chain once for a read: a reload in between judges no chain by two
        // sets of them.
        let trust_of = |t: &TenantId| {
            given
                .get(t)
                .map_or_else(|| self.inner.trust_of(t), Arc::clone)
        };
        let mut out = Vec::with_capacity(asked.len());
        for page in asked.chunks(CHAINS_PER_READ) {
            let views = crate::chain_share::key_step(|| {
                self.inner
                    .store
                    .platform_snapshot(|tx| self.views_of_page(tx, page, &trust_of))
            })?;
            for ((t, seq), view) in page.iter().zip(views) {
                out.push(match view {
                    Some(v) => Ok(v),
                    None => self.view_under(&ChainRef::of(t), *seq, &trust_of(t)),
                });
            }
        }
        Ok(out)
    }

    /// The views of [`rollback_view_each`](Self::rollback_view_each) for one page, read in
    /// `tx`, a platform snapshot; `None` for a chain the page's rows do not settle.
    fn views_of_page(
        &self,
        tx: &mut Tx<'_>,
        page: &[(TenantId, Option<u64>)],
        trust_of: &dyn Fn(&TenantId) -> Arc<super::trust::Trust>,
    ) -> Result<Vec<Option<super::RollbackView>>, AuditError> {
        let tenants: Vec<&TenantId> = page.iter().map(|(t, _)| t).collect();
        let names: Vec<&str> = tenants.iter().map(|t| t.as_str()).collect();
        let heads: BTreeMap<String, (u64, String)> = tx
            .query(
                "SELECT tenant, seq, entry_hash FROM tenant_audit_heads WHERE tenant = ANY($1)",
                &[&names],
            )?
            .iter()
            .map(|r| Ok((get(r, 0)?, (seq_of(get(r, 1)?)?, get(r, 2)?))))
            .collect::<Result<_, AuditError>>()?;
        // A seq past `bigint` is on no row.
        let at: Vec<(&TenantId, i64)> = page
            .iter()
            .filter_map(|(t, seq)| Some((t, i64::try_from((*seq)?).ok()?)))
            .collect();
        let entries = super::tenant_chain::tenant_entries_at(tx, &at)?;
        let trusts: Vec<_> = tenants.iter().map(|t| trust_of(t)).collect();
        let trust_of: BTreeMap<&str, _> = names.iter().copied().zip(&trusts).collect();
        let mut checkpoints = super::trust::tenant_checkpoint_rows_at(tx, &at, &trust_of)?;
        let mut anchors = super::trust::tenant_newest_anchors(tx, &tenants)?;
        let deliveries = match &self.inner.delivery_sink {
            Some(sink) => newest_of_each(tx, &names, sink, DeliveryKind::Checkpoint)?,
            None => BTreeMap::new(),
        };
        let mut named = BTreeMap::new();
        for name in &names {
            *named.entry(*name).or_insert(0_usize) += 1;
        }
        Ok(page
            .iter()
            .zip(&trusts)
            .map(|((t, _), trust)| {
                let (name, chain) = (t.as_str(), ChainRef::of(t));
                if t.is_default() || named.get(name) != Some(&1) {
                    return None;
                }
                let entry_at_reference = match entries.get(name) {
                    None => None,
                    Some(Ok(hash)) => Some(hash.clone()),
                    Some(Err(_)) => return None,
                };
                let delivered_seq = settled(&self.node, &chain, deliveries.get(name))?;
                let anchor = match anchors.remove(name) {
                    None => None,
                    Some(a) if trust.tenant_anchor(&chain, &a.anchor) => {
                        Some((a.anchor.through_seq, a.anchor.through_hash))
                    }
                    Some(_) => return None,
                };
                let (head_seq, head_hash) = heads
                    .get(name)
                    .cloned()
                    .unwrap_or_else(|| (0, chain.genesis_hash()));
                Some(super::RollbackView {
                    head_seq,
                    head_hash,
                    entry_at_reference,
                    checkpoint_at_reference: checkpoints.remove(name),
                    anchor,
                    delivered_seq,
                    export_cursor_seq: None,
                })
            })
            .collect())
    }

    /// [`rollback_view`](Self::rollback_view) of the chain `chain`: for a tenant's chain, its
    /// head, its row and checkpoint at `reference_seq`, its newest anchor that verifies and
    /// the newest verified delivery of its checkpoints, read in one snapshot of that tenant.
    /// The export cursors of the tenant's own sinks (`tenant_export_cursors`, plan PR 12) are
    /// not part of the view.
    ///
    /// # Errors
    ///
    /// A store fault.
    pub fn rollback_view_in(
        &self,
        chain: &ChainRef,
        reference_seq: Option<u64>,
    ) -> Result<super::RollbackView, AuditError> {
        let Some(tenant) = chain.tenant() else {
            return self.rollback_view(reference_seq);
        };
        self.view_under(chain, reference_seq, &self.inner.trust_of(tenant))
    }

    /// [`rollback_view_in`](Self::rollback_view_in), the chain's checkpoints and anchor under
    /// `chain_trust` (its own keys, plan PR 7); the delivery rows, which the node signs, under
    /// the store's.
    fn view_under(
        &self,
        chain: &ChainRef,
        reference_seq: Option<u64>,
        chain_trust: &super::trust::Trust,
    ) -> Result<super::RollbackView, AuditError> {
        let Some(tenant) = chain.tenant() else {
            return self.rollback_view(reference_seq);
        };
        let trust = &*self.node;
        let sink = self.inner.delivery_sink.clone();
        let t = tenant.as_str();
        // The platform's check of the chain, which decides whether its tenant has keys: not on
        // the tenants' share of the connections.
        crate::chain_share::key_step(|| {
            self.inner.store.tenant_snapshot(tenant, |tx| {
                let head = tx.query_opt(
                    "SELECT seq, entry_hash FROM tenant_audit_heads WHERE tenant = $1",
                    &[&t],
                )?;
                let mut view = match head {
                    Some(h) => super::RollbackView {
                        head_seq: seq_of(get(&h, 0)?)?,
                        head_hash: get(&h, 1)?,
                        ..Default::default()
                    },
                    None => super::RollbackView {
                        head_seq: 0,
                        head_hash: chain.genesis_hash(),
                        ..Default::default()
                    },
                };
                if let Some(seq) = reference_seq {
                    view.entry_at_reference =
                        super::tenant_chain::tenant_entry_at(tx, chain, seq)?.map(|e| e.entry_hash);
                    view.checkpoint_at_reference =
                        super::trust::tenant_checkpoint_row_at(tx, chain_trust, chain, seq)?;
                }
                view.anchor = super::trust::tenant_signed_anchor(tx, chain_trust, chain)?
                    .map(|a| (a.anchor.through_seq, a.anchor.through_hash));
                if let Some(sink) = &sink {
                    view.delivered_seq =
                        newest_verified_in(tx, trust, chain, sink, DeliveryKind::Checkpoint)?
                            .map(|d| d.seq);
                }
                Ok(view)
            })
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
        let trust = &*self.node;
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
         (kind, seq, digest, sink, epoch, node_id, kid, signature, delivered_at, chain) \
         SELECT $1, $2, $3, $4, $5, e.node_id, $6, $7, now(), $8 FROM cluster_epoch e \
         WHERE e.id = 1 ON CONFLICT (kind, seq, sink, signature) DO NOTHING RETURNING id",
        &[
            &row.kind.as_str(),
            &seq,
            &row.digest,
            &row.sink,
            &epoch,
            &row.kid,
            &row.signature,
            &row.chain,
        ],
    )?;
    Ok(inserted.is_some())
}

//! What the opening of sealed entries reads of a chain in Postgres ([`crate::opening`]).

use uuid::Uuid;

use super::log::{entry_columns, entry_of, retained, Inner, PgChainTx};
use super::tenant_chain::PgTenantTx;
use super::trust::Trust;
use super::{big, get, Tx};
use crate::chain::ChainRef;
use crate::chain_engine::ChainTx as _;
use crate::checkpoint::{Checkpoint, CheckpointKeys};
use crate::error::AuditError;
use crate::log::AuditEntry;
use crate::opening::{OpenTx, Reads};

/// The entries of the default chain that name `tool` in the clear, oldest first, above the
/// newest anchor `trust` knows. No key record names a chain id, which narrows the read by an
/// index in both tables.
pub(super) fn key_entries(
    tx: &mut Tx<'_>,
    trust: &Trust,
    tool: &str,
) -> Result<Vec<AuditEntry>, AuditError> {
    let floor = big(super::trust::read_floor(tx, trust)?, "seq")?;
    tx.query(
        concat!(
            "SELECT ",
            entry_columns!(),
            " FROM audit WHERE chain_id IS NULL AND kind = 'admin' AND tool = $1 AND ",
            retained!("$2"),
            " ORDER BY seq"
        ),
        &[&tool, &floor],
    )?
    .iter()
    .map(entry_of)
    .collect()
}

/// [`key_entries`] of the tenant chain `chain`.
pub(super) fn tenant_key_entries(
    tx: &mut Tx<'_>,
    trust: &Trust,
    chain: &ChainRef,
    tool: &str,
) -> Result<Vec<AuditEntry>, AuditError> {
    let tenant = chain
        .tenant()
        .ok_or_else(|| AuditError::ChainNotServed("not a tenant chain".into()))?;
    let floor = super::trust::tenant_trusted_anchor(tx, trust, chain)?;
    let floor = big(floor.map_or(0, |a| a.anchor.through_seq), "seq")?;
    tx.query(
        concat!(
            "SELECT ",
            entry_columns!(),
            " FROM tenant_audit WHERE tenant = $3 AND chain_id IS NULL AND kind = 'admin' \
             AND tool = $1 AND seq > $2 AND seq <= \
             (SELECT seq FROM tenant_audit_heads WHERE tenant = $3) ORDER BY seq"
        ),
        &[&tool, &floor, &tenant.as_str()],
    )?
    .iter()
    .map(entry_of)
    .collect()
}

fn seqs(rows: &[tokio_postgres::Row]) -> Result<Vec<u64>, AuditError> {
    rows.iter()
        .map(|row| get::<i64>(row, 0).map(|seq| u64::try_from(seq).unwrap_or(0)))
        .collect()
}

impl OpenTx for PgChainTx<'_, '_> {
    fn stored_form(&mut self) -> Result<ChainRef, AuditError> {
        Ok(ChainRef::default_chain())
    }

    fn entries_after(
        &mut self,
        after: u64,
        through: u64,
        limit: usize,
    ) -> Result<Vec<AuditEntry>, AuditError> {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        self.tx
            .query(
                concat!(
                    "SELECT ",
                    entry_columns!(),
                    " FROM audit WHERE seq > $1 AND seq <= $2 ORDER BY seq LIMIT $3"
                ),
                &[&big(after, "seq")?, &big(through, "seq")?, &limit],
            )?
            .iter()
            .map(entry_of)
            .collect()
    }

    fn seqs_of_record(&mut self, id: Uuid) -> Result<Vec<u64>, AuditError> {
        seqs(&self.tx.query(
            "SELECT seq FROM audit WHERE record_id = $1",
            &[&id.to_string()],
        )?)
    }

    fn key_entries(&mut self, tool: &str) -> Result<Vec<AuditEntry>, AuditError> {
        key_entries(self.tx, self.trust, tool)
    }

    /// The handle's trust holds its own key.
    fn verified_checkpoint(
        &mut self,
        _own: &CheckpointKeys,
    ) -> Result<Option<Checkpoint>, AuditError> {
        let seq = self.newest_checkpoint_seq()?;
        self.checkpoint_at(seq)
    }
}

impl OpenTx for PgTenantTx<'_, '_> {
    fn stored_form(&mut self) -> Result<ChainRef, AuditError> {
        self.stored()
    }

    fn entries_after(
        &mut self,
        after: u64,
        through: u64,
        limit: usize,
    ) -> Result<Vec<AuditEntry>, AuditError> {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let tenant = self.tenant.as_str();
        self.tx
            .query(
                concat!(
                    "SELECT ",
                    entry_columns!(),
                    " FROM tenant_audit WHERE tenant = $4 AND seq > $1 AND seq <= $2 \
                     ORDER BY seq LIMIT $3"
                ),
                &[&big(after, "seq")?, &big(through, "seq")?, &limit, &tenant],
            )?
            .iter()
            .map(entry_of)
            .collect()
    }

    fn seqs_of_record(&mut self, id: Uuid) -> Result<Vec<u64>, AuditError> {
        seqs(&self.tx.query(
            "SELECT seq FROM tenant_audit WHERE tenant = $2 AND record_id = $1",
            &[&id.to_string(), &self.tenant.as_str()],
        )?)
    }

    fn key_entries(&mut self, tool: &str) -> Result<Vec<AuditEntry>, AuditError> {
        tenant_key_entries(self.tx, self.trust, self.chain, tool)
    }

    /// The handle's trust of the chain holds the chain's own key.
    fn verified_checkpoint(
        &mut self,
        _own: &CheckpointKeys,
    ) -> Result<Option<Checkpoint>, AuditError> {
        let seq = self.newest_checkpoint_seq()?;
        self.checkpoint_at(seq)
    }
}

/// The reads of `chain`, each a snapshot of its own behind the fence.
pub(super) struct ChainReads<'a> {
    pub(super) inner: &'a Inner,
    pub(super) chain: &'a ChainRef,
}

impl Reads for ChainReads<'_> {
    fn read<R>(
        &mut self,
        f: impl FnOnce(&mut dyn OpenTx) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        let Self { inner, chain } = *self;
        let Some(tenant) = chain.tenant() else {
            return inner
                .store
                .fenced_snapshot(|tx| f(&mut PgChainTx::new(tx, false, &inner.trust)));
        };
        let trust = inner.trust_of(tenant);
        inner.store.tenant_fenced_snapshot(tenant, |tx| {
            let mut tx = PgTenantTx::new(tx, chain, &trust, false)
                .ok_or_else(|| AuditError::ChainNotServed("not a tenant chain".into()))?;
            f(&mut tx)
        })
    }
}

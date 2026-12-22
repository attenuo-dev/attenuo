//! What the SQLite and the Postgres store share to keep their values sealed (ADR-0040
//! section 6, plan PR 6): which sealer an operation uses, and the rows it reads before it
//! opens anything.
//!
//! **The rule of both stores.** A tenant's keys are rows of the same store, and its key
//! records entries of its audit chain. So everything that can call the key service (getting
//! keys ready, opening a value, the tags of a lookup) runs with no lock of the store held and
//! no transaction open. A read therefore fetches its rows as stored, ends its transaction and
//! then opens them; a write gets its keys ready first ([`TenantSealer::prepare`]) and seals
//! inside its transaction from memory.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use attenuo_core::{LeaseId, TenantId};

use crate::error::AuditError;
use crate::lease::{LeaseRow, LeaseSubtree};
use crate::value_seal::{TenantSealer, ValueReader, ValueSealing};

/// The sealing a store was given, or none: every value is then clear, as without customer
/// keys.
#[derive(Clone, Default)]
pub(crate) struct StoreSealing(Option<Arc<dyn ValueSealing>>);

impl fmt::Debug for StoreSealing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_some() {
            "StoreSealing(set)"
        } else {
            "StoreSealing(none)"
        })
    }
}

impl StoreSealing {
    /// The sealer of `tenant`, or `None` when it is not encrypted.
    pub(crate) fn tenant(&self, tenant: &TenantId) -> Option<Arc<dyn TenantSealer>> {
        self.0.as_ref()?.tenant(tenant)
    }
}

/// How one operation reads and looks up the values of one tenant.
pub(crate) struct TenantValues {
    tenant: TenantId,
    sealer: Option<Arc<dyn TenantSealer>>,
    /// Whether every value of the tenant is sealed (`values_sealed_at`).
    values_sealed: bool,
}

impl TenantValues {
    /// The values of `tenant`, whose sealer is `sealer`. `values_sealed` is read only when
    /// there is one.
    pub(crate) fn new(
        tenant: &TenantId,
        sealer: Option<Arc<dyn TenantSealer>>,
        values_sealed: impl FnOnce() -> Result<bool, AuditError>,
    ) -> Result<Self, AuditError> {
        let values_sealed = sealer.is_some() && values_sealed()?;
        Ok(Self {
            tenant: tenant.clone(),
            sealer,
            values_sealed,
        })
    }

    /// The reader of the tenant's rows. With a sealer it can call the key service: no lock of
    /// the store may be held and no transaction open.
    pub(crate) fn reader(&self) -> Result<ValueReader<'_>, AuditError> {
        ValueReader::new(
            self.tenant.as_str(),
            self.sealer.as_deref(),
            self.values_sealed,
        )
    }
}

/// A row of `leases` as stored. `row` never holds the reason of a revocation: every check on a
/// lease is made on clear columns, and a reason that was left unopened cannot be taken for one
/// that was. Only the views of a lease open it ([`open`](Self::open)).
pub(crate) struct StoredLease {
    /// The row, with no `revoke_reason`.
    pub(crate) row: LeaseRow,
    /// `leases.revoke_reason` as stored.
    pub(crate) reason: Option<String>,
}

impl StoredLease {
    /// The row with its reason opened.
    pub(crate) fn open(
        self,
        lease: &LeaseId,
        values: impl FnOnce() -> Result<TenantValues, AuditError>,
    ) -> Result<LeaseRow, AuditError> {
        let mut row = self.row;
        if let Some(stored) = &self.reason {
            row.revoke_reason = Some(values()?.reader()?.revoke_reason(&lease.0, stored)?);
        }
        Ok(row)
    }
}

/// The reasons, as stored, of the leases a view read inside its transaction.
#[derive(Default)]
pub(crate) struct StoredReasons(BTreeMap<LeaseId, String>);

impl StoredReasons {
    /// Keep the reason of `lease` for later, and give its row.
    pub(crate) fn keep(&mut self, lease: &LeaseId, stored: StoredLease) -> LeaseRow {
        if let Some(reason) = stored.reason {
            self.0.insert(lease.clone(), reason);
        }
        stored.row
    }

    /// Open the reasons of the leases `tree` shows.
    pub(crate) fn open_into(
        self,
        tree: &mut LeaseSubtree,
        values: impl FnOnce() -> Result<TenantValues, AuditError>,
    ) -> Result<(), AuditError> {
        if self.0.is_empty() {
            return Ok(());
        }
        let values = values()?;
        let reader = values.reader()?;
        for node in tree.nodes.iter_mut().chain(&mut tree.ancestors) {
            if let Some(stored) = self.0.get(&node.id) {
                node.row.revoke_reason = Some(reader.revoke_reason(&node.id.0, stored)?);
            }
        }
        Ok(())
    }
}

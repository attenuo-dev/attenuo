//! The approvals of the SQLite and the Postgres store as they are stored, and how a write uses
//! them inside its transaction, where nothing sealed is opened (see [`crate::sealed_rows`]).
//!
//! The rules of an approval's life read clear columns and the `call_hash` column
//! ([`ApprovalFacts`]), so they apply to a row as stored. What a write answers is the whole
//! approval. An encrypted tenant's is opened before the transaction, and inside it the write
//! takes only a row whose cells are the ones opened ([`Seen`]): an approval that does not open
//! is never consumed or decided.

use std::collections::{BTreeMap, BTreeSet};

use attenuo_core::{LeaseId, TenantId};
use time::OffsetDateTime;

use crate::approval::{
    rules, Approval, ApprovalFacts, ApprovalMethod, ApprovalState, ApprovalTake, Approver, Holder,
};
use crate::error::AuditError;
use crate::seal::TagField;
use crate::sealed_rows::TenantValues;
use crate::value_seal::{ApprovalCells, ApprovalContent, ValueReader};

/// A row of `approvals` as stored: its clear columns decoded, the others as they are.
#[derive(Clone)]
pub(crate) struct ApprovalRow {
    pub(crate) id: String,
    pub(crate) chain_id: LeaseId,
    pub(crate) lease: LeaseId,
    pub(crate) decision_id: String,
    pub(crate) created_at: OffsetDateTime,
    pub(crate) expires_at: OffsetDateTime,
    pub(crate) state: ApprovalState,
    pub(crate) approver_method: Option<String>,
    pub(crate) decided_at: Option<OffsetDateTime>,
    pub(crate) consumed_by: Option<String>,
    pub(crate) jkt: Option<String>,
    pub(crate) x5t_s256: Option<String>,
    pub(crate) index_incomplete: bool,
    pub(crate) untrusted_args_left_out: u64,
    pub(crate) cells: ApprovalCells,
}

impl ApprovalRow {
    pub(crate) fn facts(&self) -> ApprovalFacts<'_> {
        ApprovalFacts {
            id: &self.id,
            chain_id: &self.chain_id,
            lease: &self.lease,
            call_hash: &self.cells.call_hash,
            created_at: self.created_at,
            expires_at: self.expires_at,
            state: self.state,
            jkt: self.jkt.as_deref(),
            x5t_s256: self.x5t_s256.as_deref(),
        }
    }

    /// The approval, its cells opened by `reader`.
    pub(crate) fn open(self, reader: &ValueReader<'_>) -> Result<Approval, AuditError> {
        let content = reader.approval(&self.id, &self.cells)?;
        self.with(content)
    }

    fn with(self, content: ApprovalContent) -> Result<Approval, AuditError> {
        let approver = match (content.approver_subject, self.approver_method) {
            (Some(subject), Some(method)) => Some(Approver {
                subject,
                method: ApprovalMethod::parse(&method)?,
            }),
            _ => None,
        };
        Ok(Approval {
            id: self.id,
            chain_id: self.chain_id,
            lease: self.lease,
            call_hash: content.call_hash,
            server: content.server,
            tool: content.tool,
            arguments: content.arguments,
            labels: content.labels,
            untrusted_args: content.untrusted_args,
            untrusted_args_left_out: self.untrusted_args_left_out,
            index_incomplete: self.index_incomplete,
            decision_id: self.decision_id,
            chain: content.chain,
            created_at: self.created_at,
            expires_at: self.expires_at,
            state: self.state,
            approver,
            decided_at: self.decided_at,
            consumed_by: self.consumed_by,
            jkt: self.jkt,
            x5t_s256: self.x5t_s256,
        })
    }
}

/// The approvals of `rows`, opened with no lock of the store held and no transaction open.
pub(crate) fn open_all(
    rows: Vec<ApprovalRow>,
    values: impl FnOnce() -> Result<TenantValues, AuditError>,
) -> Result<Vec<Approval>, AuditError> {
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let values = values()?;
    let reader = values.reader()?;
    rows.into_iter().map(|r| r.open(&reader)).collect()
}

/// The approvals among `rows` for the call with the hash `call_hash`, looked up under every
/// index key of the tenant, read again: a list that missed one would not say so. No key is used
/// when there is no row.
pub(crate) fn open_for_call(
    mut rows: Vec<ApprovalRow>,
    call_hash: &str,
    values: impl FnOnce() -> Result<TenantValues, AuditError>,
) -> Result<Vec<Approval>, AuditError> {
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let values = values()?;
    let calls = values.lookup(TagField::CallHash, call_hash, true)?;
    rows.retain(|r| r.facts().is_for_call(&calls));
    open_all(rows, move || Ok(values))
}

/// What a write knew of the approvals before its transaction.
pub(crate) struct Seen {
    tenant: TenantId,
    /// The values the `call_hash` column can have for the call.
    pub(crate) calls: Vec<String>,
    /// For an encrypted tenant, the rows opened, by id. `None`: the tenant's rows are clear,
    /// and are decoded inside the transaction.
    opened: Option<BTreeMap<String, (ApprovalCells, ApprovalContent)>>,
}

impl Seen {
    /// For a tenant that is not encrypted.
    pub(crate) fn clear(tenant: &TenantId, call_hash: &str) -> Self {
        Self {
            tenant: tenant.clone(),
            calls: vec![call_hash.to_owned()],
            opened: None,
        }
    }

    /// Whether the tenant is encrypted.
    #[cfg(feature = "postgres")]
    pub(crate) fn sealed(&self) -> bool {
        self.opened.is_some()
    }

    /// For the decision of the approval `row` of an encrypted tenant: it is opened here.
    pub(crate) fn one(
        tenant: &TenantId,
        row: &ApprovalRow,
        values: &TenantValues,
    ) -> Result<Self, AuditError> {
        let content = values.reader()?.approval(&row.id, &row.cells)?;
        Ok(Self {
            tenant: tenant.clone(),
            calls: Vec::new(),
            opened: Some([(row.id.clone(), (row.cells.clone(), content))].into()),
        })
    }

    /// The whole approval of `row`, read inside the transaction: `None` when it is not one of
    /// the rows opened before.
    pub(crate) fn whole(&self, row: &ApprovalRow) -> Result<Option<Approval>, AuditError> {
        let Some(opened) = &self.opened else {
            // No sealer, so this reads nothing but the cells.
            let clear = ValueReader::new(self.tenant.as_str(), None, false)?;
            return row.clone().open(&clear).map(Some);
        };
        match opened.get(&row.id) {
            Some((cells, content)) if *cells == row.cells => {
                row.clone().with(content.clone()).map(Some)
            }
            _ => Ok(None),
        }
    }
}

/// The hop's call a take is for.
#[derive(Clone, Copy)]
pub(crate) struct Taking<'a> {
    pub(crate) chain_id: &'a LeaseId,
    pub(crate) lease: &'a LeaseId,
    pub(crate) call_hash: &'a str,
    pub(crate) holder: Holder<'a>,
    pub(crate) now: OffsetDateTime,
}

impl Taking<'_> {
    /// What an encrypted tenant's take sees before its transaction, given the granted `rows`
    /// it may take: `None` when none can be for the call, so nothing is to be taken. No key is
    /// used unless the hop has a granted approval, so a normal decision uses none.
    ///
    /// Each approval it may take is opened here. One that does not open is an error, before
    /// anything is consumed, and it stays granted.
    pub(crate) fn look(
        &self,
        tenant: &TenantId,
        mut rows: Vec<ApprovalRow>,
        values: impl FnOnce() -> Result<TenantValues, AuditError>,
    ) -> Result<Option<Seen>, AuditError> {
        rows.retain(|r| rules::usable_by_hop(&r.facts(), self.chain_id, self.lease, self.now));
        if rows.is_empty() {
            return Ok(None);
        }
        let values = values()?;
        // The index keys in memory first: they nearly always find it. An approval of exactly
        // this holder is the one taken, whatever a newer key would find.
        let mut calls = values.lookup(TagField::CallHash, self.call_hash, false)?;
        let exact = |r: &ApprovalRow| {
            r.jkt.is_some() == self.holder.jkt.is_some()
                && r.x5t_s256.is_some() == self.holder.x5t_s256.is_some()
                && self.holder.satisfies_facts(&r.facts())
        };
        if !rows
            .iter()
            .any(|r| r.facts().is_for_call(&calls) && exact(r))
        {
            calls = values.lookup(TagField::CallHash, self.call_hash, true)?;
        }
        rows.retain(|r| r.facts().is_for_call(&calls));
        if rows.is_empty() {
            return Ok(None);
        }
        let reader = values.reader()?;
        let mut opened = BTreeMap::new();
        for row in rows {
            if self.holder.satisfies_facts(&row.facts()) {
                let content = reader.approval(&row.id, &row.cells)?;
                opened.insert(row.id, (row.cells, content));
            }
        }
        Ok(Some(Seen {
            tenant: tenant.clone(),
            calls,
            opened: Some(opened),
        }))
    }

    /// Whether one of `rows` can be taken (a tenant that is not encrypted).
    pub(crate) fn any(&self, seen: &Seen, rows: &[ApprovalRow]) -> Result<bool, AuditError> {
        let mut any = false;
        for row in rows {
            seen.whole(row)?;
            any |= self.usable(seen, row);
        }
        Ok(any)
    }

    fn usable(&self, seen: &Seen, row: &ApprovalRow) -> bool {
        rules::usable(
            &row.facts(),
            self.chain_id,
            self.lease,
            &seen.calls,
            self.now,
        )
    }

    /// The one of `rows`, read inside the transaction, to consume, or the answer when there is
    /// none. A row the holder could take but that was not opened before, granted since, is left
    /// for the next call.
    pub(crate) fn pick(
        &self,
        seen: &Seen,
        rows: Vec<ApprovalRow>,
    ) -> Result<Result<Approval, ApprovalTake>, AuditError> {
        let mut usable = Vec::new();
        for row in rows {
            let whole = seen.whole(&row)?;
            if self.usable(seen, &row)
                && (whole.is_some() || !self.holder.satisfies_facts(&row.facts()))
            {
                usable.push((row, whole));
            }
        }
        // A request without the binding an approval was asked for with consumes nothing.
        let facts = usable.iter().map(|(r, _)| r.facts()).enumerate();
        Ok(match rules::pick(facts, self.holder) {
            Ok(i) => usable.swap_remove(i).1.ok_or(ApprovalTake::Nothing),
            Err(other) => Err(other),
        })
    }
}

/// How one transaction of a new approval ended.
pub(crate) enum Created {
    /// It is stored.
    New(Box<Approval>),
    /// Nothing is stored: this one is pending already for the same call.
    Twin(Box<ApprovalRow>),
    /// Nothing is stored: an approval the tags were not looked up for was created since. The
    /// caller looks again.
    LookAgain,
}

/// How a new approval finds its twin, the approval pending already for the same call.
pub(crate) struct Twins {
    pub(crate) calls: Vec<String>,
    /// For an encrypted tenant, the pending approvals of the hop that `calls` was looked up
    /// for: a tag made under a newer key can only be on another one.
    known: Option<BTreeSet<String>>,
}

impl Twins {
    /// For a tenant that is not encrypted: the call hash itself is looked up.
    pub(crate) fn clear(new: &Approval) -> Self {
        Self {
            calls: vec![new.call_hash.clone()],
            known: None,
        }
    }

    /// For an encrypted tenant, given the pending `rows` of the run. No tag is looked up when
    /// none is of the hop.
    pub(crate) fn look(
        new: &Approval,
        rows: &[ApprovalRow],
        values: impl FnOnce() -> Result<TenantValues, AuditError>,
    ) -> Result<Self, AuditError> {
        let known: BTreeSet<String> = rows
            .iter()
            .filter(|r| rules::reusable_by_hop(&r.facts(), new, new.created_at))
            .map(|r| r.id.clone())
            .collect();
        let calls = if known.is_empty() {
            Vec::new()
        } else {
            values()?.lookup(TagField::CallHash, &new.call_hash, true)?
        };
        Ok(Self {
            calls,
            known: Some(known),
        })
    }

    /// Whether the rows to look at are found by the call hash ([`calls`](Self::calls)) or are
    /// all the pending ones of the run.
    pub(crate) fn by_call_hash(&self) -> bool {
        self.known.is_none()
    }

    /// The answer `rows`, read inside the transaction, give without storing anything: the twin
    /// of `new`, or that the caller must look again. `None`: store it.
    pub(crate) fn find(&self, new: &Approval, rows: Vec<ApprovalRow>) -> Option<Created> {
        let now = new.created_at;
        let mut unknown = false;
        for row in rows {
            let facts = row.facts();
            if rules::reusable(&facts, new, &self.calls, now) {
                return Some(Created::Twin(Box::new(row)));
            }
            unknown |= rules::reusable_by_hop(&facts, new, now)
                && self.known.as_ref().is_some_and(|k| !k.contains(&row.id));
        }
        unknown.then_some(Created::LookAgain)
    }
}

/// How often a new approval looks for its twin again ([`Created::LookAgain`]).
const LOOKS: usize = 8;

/// Create `new`: `look` finds its twins with no transaction open, `store` is the transaction.
/// Answers the stored approval and whether it is new.
pub(crate) fn create(
    new: &Approval,
    look: impl Fn() -> Result<Twins, AuditError>,
    mut store: impl FnMut(&Twins) -> Result<Created, AuditError>,
    values: impl FnOnce() -> Result<TenantValues, AuditError>,
) -> Result<(Approval, bool), AuditError> {
    for _ in 0..LOOKS {
        match store(&look()?)? {
            Created::New(a) => return Ok((*a, true)),
            Created::Twin(row) => return Ok((row.open(&values()?.reader()?)?, false)),
            Created::LookAgain => {}
        }
    }
    Err(AuditError::Storage(format!(
        "the pending approvals of run `{}` kept changing while one was created",
        new.chain_id.0
    )))
}

/// `approval` as it is first stored: pending, and expiring with its lease at the latest.
pub(crate) fn as_pending(approval: &Approval, lease_expiry: OffsetDateTime) -> Approval {
    let mut stored = approval.clone();
    stored.state = ApprovalState::Pending;
    stored.approver = None;
    stored.decided_at = None;
    stored.consumed_by = None;
    stored.expires_at = stored.expires_at.min(lease_expiry);
    stored
}

/// The error of a decision whose approval changed since it was opened.
pub(crate) fn changed_since(id: &str) -> AuditError {
    AuditError::Storage(format!(
        "approval `{id}` changed while it was opened to be decided; it stays as it is"
    ))
}

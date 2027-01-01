//! [`LeaseRegistry`], [`LeaseTree`], [`RunState`] and the lease and session passes of
//! [`StoreRetention`] on Postgres.
//!
//! **Locks** (plan section 2). Every write to a lease tree takes the row of the tree's root
//! (the topmost lease the store knows above it) `FOR UPDATE` first, after the fence and, for
//! an issue of a run's root and a revocation by user, after the subject lock. Under `READ
//! COMMITTED` each statement after the lock reads a fresh snapshot, so a register and a
//! revocation in one tree are ordered: the register sees the revocation and is refused, or the
//! revocation's subtree statement sees the new lease and revokes it. A lease's root is found
//! by walking up, locked, and the walk is read again under the lock; if the root changed
//! meanwhile (a parent registered above it), the new root is locked too.
//!
//! A register changes which row is a tree's root in two ways, and locks for both, so that two
//! writes of one tree always meet on a lock:
//!
//! * **A new lease above existing ones.** Rows whose parent is the new id are roots until it
//!   commits, and a write in their trees locks them. The register locks those rows too (with
//!   the other roots, in id order), so it waits for such a write, and such a write waits for
//!   it and then finds the new root above.
//! * **A parent not known yet.** A register under an unknown parent has no root row to lock
//!   in the parent's tree. Every register takes a transaction advisory lock on its own id and
//!   on its parent's (after the subject lock, before any row lock), so a register of that
//!   parent waits for it, and then finds its row among the rows it locks above.
//!
//! Lease ids are assumed to form no cycle (a lease is never registered under one of its own
//! descendants): the server mints a fresh id for every lease, so the walk up a tree is not
//! guarded against one.
//!
//! **The subject lock.** A revocation by user reads the leases of a subject. A lease whose
//! issue is committing meanwhile is not in that read's snapshot, and nothing it would wait for
//! covers it when it has no known ancestor (a run's root). So both take a transaction advisory
//! lock on the subject before any row lock: the revocation commits first and the issue is a
//! later grant, or the issue commits first and the revocation finds it.
//!
//! **The lease-prune sweep** lives in the database (`lease_prune_state`, `lease_prune_runs`),
//! not in the handle as on SQLite, so every handle refuses to revive a run another handle is
//! deleting. Each tenant has its own sweep, as on SQLite: its row of `lease_prune_state`.
//!
//! **Tenants** (ADR-0039 section 7). Every statement here names the tenant of the call (`t`):
//! a lease, a session, a label or a span of another tenant is not read, not walked through and
//! not changed. A tree is one tenant's: a lease whose parent id is another tenant's lease is
//! a lease under an unknown parent. Lease ids are unique in the whole store, so a write under
//! an id another tenant holds is refused ([`AuditError::HeldByOtherTenant`]).

use std::collections::{BTreeMap, BTreeSet};

use attenuo_core::fingerprint::Fingerprint;
use attenuo_core::{LeaseId, TenantId};
use time::OffsetDateTime;
use tokio_postgres::Row;

use super::{fmt_time, get, limit, parse_time, End, PostgresLeaseStore, Tx, Writer};
use crate::approval::LeaseCnf;
use crate::budget::USAGE_KINDS;
use crate::error::AuditError;
use crate::hmac_keys;
use crate::lease::{
    ancestors_of, breadth_first, classify, prune_pass, revoked_ancestor, session_prunable,
    IssuedLease, LeasePrune, LeasePruneState, LeaseRow, LeaseSelector, LeaseStatus, LeaseSubtree,
    PruneOps, RunLabel, RunSweep, SelectorRevocation, SessionBinding, SessionPrune,
};
use crate::sealed_rows::{
    open_rows, open_subjects, revoke_until_stable, wanted, with_user, Ready, Reason, StoredLease,
    StoredReason, StoredReasons, UserWrite, Wanted,
};
use crate::spans::{evictions, message_room, SpanHit, MAX_SEQS_PER_PROBE, MAX_SPANS_PER_RUN};
use crate::sqlite::SpanCountMismatch;
use crate::store::{LeaseRegistryIn, LeaseTreeIn, RunStateIn};
use crate::value_seal::{LeaseUser, LeaseUserCells, ValueWriter};

/// `lease` and its ancestors of tenant `$2`, nearest first, up to a root or a parent the
/// tenant does not hold; a cycle stops at its first repeat.
const PATH_UP: &str =
    "WITH RECURSIVE up (id, parent, expires_at, revoked_at, revoke_reason, depth) AS ( \
         SELECT id, parent, expires_at, revoked_at, revoke_reason, 0 FROM leases \
         WHERE id = $1 AND tenant = $2 \
       UNION ALL \
         SELECT l.id, l.parent, l.expires_at, l.revoked_at, l.revoke_reason, up.depth + 1 \
         FROM leases l JOIN up ON l.id = up.parent AND l.tenant = $2 \
     ) CYCLE id SET cyc USING trail \
     SELECT id, parent, expires_at, revoked_at, revoke_reason FROM up WHERE NOT cyc ORDER BY depth";

/// The ids of `$1` and every lease of tenant `$2` descended from it (`UNION`, so a cycle
/// ends).
const SUBTREE: &str = "WITH RECURSIVE sub (id) AS ( \
         SELECT id FROM leases WHERE id = $1 AND tenant = $2 \
       UNION \
         SELECT l.id FROM leases l JOIN sub ON l.parent = sub.id AND l.tenant = $2 \
     ) SELECT id FROM sub";

/// A lease row: `id, parent, expires_at, revoked_at, revoke_reason` from column `at`, with no
/// reason of its revocation ([`StoredLease`]).
fn lease_row(r: &Row, at: usize) -> Result<(LeaseId, LeaseRow), AuditError> {
    stored_lease(r, at).map(|(id, s)| (id, s.row))
}

/// A lease row as stored, of the columns [`lease_row`] reads.
fn stored_lease(r: &Row, at: usize) -> Result<(LeaseId, StoredLease), AuditError> {
    let id: String = get(r, at)?;
    let parent: Option<String> = get(r, at + 1)?;
    let expires_at: String = get(r, at + 2)?;
    let revoked_at: Option<String> = get(r, at + 3)?;
    Ok((
        LeaseId(id),
        StoredLease {
            row: LeaseRow {
                parent: parent.map(LeaseId),
                expires_at: parse_time(&expires_at)?,
                revoked_at: revoked_at.as_deref().map(parse_time).transpose()?,
                revoke_reason: None,
            },
            reason: get(r, at + 4)?,
        },
    ))
}

/// The row of `lease` for a check of it: with no reason of its revocation.
pub(super) fn get_row(
    tx: &mut Tx<'_>,
    t: &str,
    lease: &LeaseId,
) -> Result<Option<LeaseRow>, AuditError> {
    Ok(stored_row(tx, t, lease)?.map(|s| s.row))
}

/// The row of `lease` as stored.
fn stored_row(
    tx: &mut Tx<'_>,
    t: &str,
    lease: &LeaseId,
) -> Result<Option<StoredLease>, AuditError> {
    tx.query_opt(
        "SELECT id, parent, expires_at, revoked_at, revoke_reason FROM leases \
         WHERE id = $1 AND tenant = $2",
        &[&lease.0, &t],
    )?
    .map(|r| stored_lease(&r, 0).map(|(_, stored)| stored))
    .transpose()
}

/// `lease` and its ancestors (see [`PATH_UP`]); empty for an unknown lease.
fn path_up(
    tx: &mut Tx<'_>,
    t: &str,
    lease: &LeaseId,
) -> Result<Vec<(LeaseId, LeaseRow)>, AuditError> {
    tx.query(PATH_UP, &[&lease.0, &t])?
        .iter()
        .map(|r| lease_row(r, 0))
        .collect()
}

/// The paths up from each of `starts`, read under a `FOR UPDATE` lock on the root of each
/// (locked in id order). A path is empty for an unknown lease.
pub(super) fn lock_roots(
    tx: &mut Tx<'_>,
    t: &str,
    starts: &[&LeaseId],
) -> Result<Vec<Vec<(LeaseId, LeaseRow)>>, AuditError> {
    lock_roots_above(tx, t, starts, None)
}

/// [`lock_roots`], and with `new` an id the store does not know (a lease being registered),
/// the rows whose parent is `new` too: roots until `new` is stored.
fn lock_roots_above(
    tx: &mut Tx<'_>,
    t: &str,
    starts: &[&LeaseId],
    new: Option<&LeaseId>,
) -> Result<Vec<Vec<(LeaseId, LeaseRow)>>, AuditError> {
    let mut locked: BTreeSet<String> = BTreeSet::new();
    for _ in 0..16 {
        let paths = starts
            .iter()
            .map(|s| path_up(tx, t, s))
            .collect::<Result<Vec<_>, _>>()?;
        let mut roots: BTreeSet<String> = paths
            .iter()
            .filter_map(|p| p.last().map(|(id, _)| id.0.clone()))
            .collect();
        if let Some(new) = new {
            if path_up(tx, t, new)?.is_empty() {
                for r in tx.query(
                    "SELECT id FROM leases WHERE parent = $1 AND tenant = $2",
                    &[&new.0, &t],
                )? {
                    roots.insert(get(&r, 0)?);
                }
            }
        }
        if roots.is_subset(&locked) {
            return Ok(paths);
        }
        let wanted: Vec<String> = roots.difference(&locked).cloned().collect();
        // Only the rows the statement returned are locked: a row deleted meanwhile is not,
        // and the paths are read again.
        for r in tx.query(
            "SELECT id FROM leases WHERE id = ANY($1) AND tenant = $2 ORDER BY id FOR UPDATE",
            &[&wanted, &t],
        )? {
            locked.insert(get(&r, 0)?);
        }
    }
    Err(AuditError::Storage(
        "the lease tree kept changing while its root was locked".into(),
    ))
}

/// What a write does to a run the lease-prune sweep carries from one pass to the next:
/// `path` holds the leases the write touches and their ancestors. With `revived` (a renewal
/// or a registration of that lease), a run being deleted refuses it as unknown, as SQLite's
/// handle does; a run being walked is marked touched, so the walk is abandoned and the run
/// decided again later.
fn prune_guard(
    tx: &mut Tx<'_>,
    t: &str,
    path: &[String],
    revived: Option<&LeaseId>,
) -> Result<(), AuditError> {
    let revived_id = revived.map(|l| l.0.as_str());
    let rows = tx.query(
        "SELECT top, deleting FROM lease_prune_runs WHERE tenant = $3 \
         AND (top = ANY($1) OR ($2::text IS NOT NULL AND top_parent = $2)) FOR UPDATE",
        &[&path, &revived_id, &t],
    )?;
    let mut walked = Vec::new();
    for r in rows {
        let top: String = get(&r, 0)?;
        let deleting: bool = get(&r, 1)?;
        if deleting {
            if let Some(lease) = revived {
                if path.contains(&top) {
                    return Err(AuditError::UnknownLease(lease.0.clone()));
                }
            }
        } else {
            walked.push(top);
        }
    }
    if !walked.is_empty() {
        tx.execute(
            "UPDATE lease_prune_runs SET tainted = true WHERE top = ANY($1) AND tenant = $2",
            &[&walked, &t],
        )?;
    }
    Ok(())
}

fn ids(path: &[(LeaseId, LeaseRow)]) -> Vec<String> {
    path.iter().map(|(id, _)| id.0.clone()).collect()
}

/// `LeaseRevoked` naming the nearest revoked lease of `path` from `parent` up.
fn refuse_revoked_ancestor(
    parent: Option<&LeaseId>,
    path: &[(LeaseId, LeaseRow)],
) -> Result<(), AuditError> {
    let rows: BTreeMap<&LeaseId, &LeaseRow> = path.iter().map(|(id, r)| (id, r)).collect();
    match revoked_ancestor(parent, |id| Ok(rows.get(id).map(|r| (*r).clone())))? {
        Some(revoked) => Err(AuditError::LeaseRevoked(revoked.0)),
        None => Ok(()),
    }
}

/// Take the row of `lease` `FOR KEY SHARE` (no prune deletes it before this commits), or
/// refuse an unknown lease.
fn known(tx: &mut Tx<'_>, t: &str, lease: &LeaseId) -> Result<(), AuditError> {
    match tx.query_opt(
        "SELECT 1 FROM leases WHERE id = $1 AND tenant = $2 FOR KEY SHARE",
        &[&lease.0, &t],
    )? {
        Some(_) => Ok(()),
        None => Err(AuditError::UnknownLease(lease.0.clone())),
    }
}

fn binding_of(tx: &mut Tx<'_>, t: &str, lease: &LeaseId) -> Result<Option<String>, AuditError> {
    tx.query_opt(
        "SELECT binding FROM lease_bindings WHERE id = $1 AND tenant = $2",
        &[&lease.0, &t],
    )?
    .map(|r| get(&r, 0))
    .transpose()
}

fn resources_of(tx: &mut Tx<'_>, t: &str, lease: &LeaseId) -> Result<Vec<String>, AuditError> {
    let have: Option<String> = tx
        .query_opt(
            "SELECT resources FROM lease_resources WHERE id = $1 AND tenant = $2",
            &[&lease.0, &t],
        )?
        .map(|r| get(&r, 0))
        .transpose()?;
    match have {
        None => Ok(Vec::new()),
        Some(h) => match serde_json::from_str::<Vec<String>>(&h) {
            Ok(list) if !list.is_empty() => Ok(list),
            Ok(_) => Err(AuditError::Storage(format!(
                "lease_resources of {}: an empty list",
                lease.0
            ))),
            Err(e) => Err(AuditError::Storage(format!(
                "lease_resources of {}: {e}",
                lease.0
            ))),
        },
    }
}

fn cnf_of(tx: &mut Tx<'_>, t: &str, lease: &LeaseId) -> Result<LeaseCnf, AuditError> {
    let have = tx.query_opt(
        "SELECT member, thumbprint FROM lease_cnf WHERE id = $1 AND tenant = $2",
        &[&lease.0, &t],
    )?;
    let fault = |what: &str| AuditError::Storage(format!("lease_cnf of {}: {what}", lease.0));
    let Some(r) = have else {
        return Ok(LeaseCnf::Unrecorded);
    };
    let member: Option<String> = get(&r, 0)?;
    let thumbprint: Option<String> = get(&r, 1)?;
    let cnf = match (member, thumbprint) {
        (None, None) => None,
        (Some(m), Some(t)) => {
            let c = match m.as_str() {
                attenuo_token::dpop::CNF_JKT => attenuo_token::Confirmation::Jkt(t),
                attenuo_token::dpop::CNF_X5T_S256 => attenuo_token::Confirmation::X5tS256(t),
                _ => return Err(fault("an unknown cnf member")),
            };
            if !c.is_well_formed() {
                return Err(fault("not a SHA-256 thumbprint"));
            }
            Some(c)
        }
        _ => {
            return Err(fault(
                "a member without a thumbprint, or the other way round",
            ))
        }
    };
    Ok(LeaseCnf::Recorded(cnf))
}

/// The recorded user of `lease`, as stored.
fn user_of(
    tx: &mut Tx<'_>,
    t: &str,
    lease: &LeaseId,
) -> Result<Option<LeaseUserCells>, AuditError> {
    tx.query_opt(
        "SELECT issuer, subject FROM lease_subjects WHERE id = $1 AND tenant = $2",
        &[&lease.0, &t],
    )?
    .map(|r| {
        Ok(LeaseUserCells {
            issuer: get(&r, 0)?,
            subject: get(&r, 1)?,
        })
    })
    .transpose()
}

/// The write-once write of `bind`, for a lease known to exist: insert unless a row is there
/// (a concurrent insert of the same key is waited for), then compare with what is stored.
fn bind_in(tx: &mut Tx<'_>, t: &str, lease: &LeaseId, binding: &str) -> Result<(), AuditError> {
    tx.execute(
        "INSERT INTO lease_bindings (tenant, id, binding) VALUES ($1, $2, $3) \
         ON CONFLICT (id) DO NOTHING",
        &[&t, &lease.0, &binding],
    )?;
    match binding_of(tx, t, lease)? {
        Some(b) if b == binding => Ok(()),
        _ => Err(AuditError::BindingConflict(lease.0.clone())),
    }
}

fn resources_in(
    tx: &mut Tx<'_>,
    t: &str,
    lease: &LeaseId,
    resources: &[String],
) -> Result<(), AuditError> {
    if resources.is_empty() {
        return Ok(());
    }
    let json = serde_json::to_string(resources)
        .map_err(|e| AuditError::Storage(format!("resources: {e}")))?;
    tx.execute(
        "INSERT INTO lease_resources (tenant, id, resources) VALUES ($1, $2, $3) \
         ON CONFLICT (id) DO NOTHING",
        &[&t, &lease.0, &json],
    )?;
    let have: Option<String> = tx
        .query_opt(
            "SELECT resources FROM lease_resources WHERE id = $1 AND tenant = $2",
            &[&lease.0, &t],
        )?
        .map(|r| get(&r, 0))
        .transpose()?;
    if have.as_deref() == Some(json.as_str()) {
        Ok(())
    } else {
        Err(AuditError::BindingConflict(lease.0.clone()))
    }
}

fn cnf_in(
    tx: &mut Tx<'_>,
    t: &str,
    lease: &LeaseId,
    cnf: Option<&attenuo_token::Confirmation>,
) -> Result<(), AuditError> {
    let (member, thumbprint) = match cnf {
        Some(c) => (Some(c.member()), Some(c.value())),
        None => (None, None),
    };
    tx.execute(
        "INSERT INTO lease_cnf (tenant, id, member, thumbprint) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (id) DO NOTHING",
        &[&t, &lease.0, &member, &thumbprint],
    )?;
    // A row of another tenant under this id (it cannot be one of this tenant's leases, which
    // the caller checked) is not read: no row, and the write is refused as a conflict.
    let have = tx
        .query_opt(
            "SELECT member, thumbprint FROM lease_cnf WHERE id = $1 AND tenant = $2",
            &[&lease.0, &t],
        )?
        .ok_or_else(|| AuditError::BindingConflict(lease.0.clone()))
        .and_then(|r| Ok((get::<Option<String>>(&r, 0)?, get::<Option<String>>(&r, 1)?)))?;
    if have.0.as_deref() == member && have.1.as_deref() == thumbprint {
        Ok(())
    } else {
        Err(AuditError::BindingConflict(lease.0.clone()))
    }
}

/// The write-once write of `user`, whose `cells` are what is stored for it
/// (`record_subject` or `record_originating_user`), for a lease known to exist. A row given
/// back is a sealed one the caller must open to compare, with its transaction rolled back
/// ([`with_user`]).
fn user_in(
    tx: &mut Tx<'_>,
    t: &str,
    lease: &LeaseId,
    user: &UserWrite<'_>,
    cells: &LeaseUserCells,
    w: &ValueWriter<'_>,
    accepted: Option<&LeaseUserCells>,
) -> Result<Option<LeaseUserCells>, AuditError> {
    let inserted = tx.execute(
        "INSERT INTO lease_subjects (tenant, id, subject, issuer) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (id) DO NOTHING",
        &[&t, &lease.0, &cells.subject, &cells.issuer],
    )?;
    match user_of(tx, t, lease)? {
        Some(have) if inserted == 1 && have == *cells => Ok(None),
        Some(have) => user.write_once().compare(w, lease, have, accepted),
        None => Err(AuditError::BindingConflict(lease.0.clone())),
    }
}

/// The unrevoked leases of the subtree of `lease`.
fn unrevoked_subtree(
    tx: &mut Tx<'_>,
    t: &str,
    lease: &LeaseId,
) -> Result<Vec<LeaseId>, AuditError> {
    tx.query(
        "WITH RECURSIVE sub (id) AS ( \
             SELECT id FROM leases WHERE id = $1 AND tenant = $2 \
           UNION \
             SELECT l.id FROM leases l JOIN sub ON l.parent = sub.id AND l.tenant = $2 \
         ) SELECT l.id FROM leases l JOIN sub ON sub.id = l.id \
         WHERE l.revoked_at IS NULL AND l.tenant = $2",
        &[&lease.0, &t],
    )?
    .iter()
    .map(|r| get::<String>(r, 0).map(LeaseId))
    .collect()
}

fn chain_matches(tx: &mut Tx<'_>, t: &str, root: &LeaseId) -> Result<Vec<LeaseId>, AuditError> {
    match get_row(tx, t, root)? {
        Some(row) if row.parent.is_none() => unrevoked_subtree(tx, t, root),
        _ => Ok(Vec::new()),
    }
}

fn sessions_of(tx: &mut Tx<'_>, t: &str, session: &str) -> Result<Vec<SessionBinding>, AuditError> {
    tx.query(
        "SELECT server, chain_id, bound_at FROM lease_sessions \
         WHERE tenant = $1 AND session = $2 ORDER BY server",
        &[&t, &session],
    )?
    .iter()
    .map(|r| {
        let at: String = get(r, 2)?;
        Ok(SessionBinding {
            server: get(r, 0)?,
            chain_id: LeaseId(get(r, 1)?),
            bound_at: parse_time(&at)?,
        })
    })
    .collect()
}

/// The unrevoked leases `wanted` names.
fn matches(tx: &mut Tx<'_>, t: &str, wanted: &Wanted<'_>) -> Result<Vec<LeaseId>, AuditError> {
    match wanted.selector {
        LeaseSelector::Subject(_) => {
            let mut out = Vec::new();
            for subject in wanted.subject_values() {
                for r in tx.query(
                    "SELECT l.id FROM lease_subjects s JOIN leases l \
                     ON l.id = s.id AND l.tenant = s.tenant \
                     WHERE s.subject = $1 AND s.tenant = $2 AND l.revoked_at IS NULL ORDER BY l.id",
                    &[subject, &t],
                )? {
                    out.push(LeaseId(get(&r, 0)?));
                }
            }
            Ok(out)
        }
        LeaseSelector::Chain(root) => chain_matches(tx, t, root),
        LeaseSelector::Session(session) => {
            let mut out = Vec::new();
            for b in sessions_of(tx, t, session)? {
                out.extend(chain_matches(tx, t, &b.chain_id)?);
            }
            Ok(out)
        }
    }
}

/// What `wanted` matches and every lease a revocation would change.
pub(super) fn selected(
    tx: &mut Tx<'_>,
    t: &str,
    wanted: &Wanted<'_>,
) -> Result<SelectorRevocation, AuditError> {
    let matched = matches(tx, t, wanted)?;
    let mut cascade = Vec::new();
    for m in &matched {
        cascade.extend(unrevoked_subtree(tx, t, m)?);
    }
    Ok(SelectorRevocation::from_parts(matched, cascade))
}

/// The writes of a revocation of `lease`: its unrevoked subtree marked revoked, the runs' span
/// indexes and run usage ended. Returns how many leases changed. The caller holds the root's
/// lock.
fn revoke_subtree(
    tx: &mut Tx<'_>,
    t: &str,
    lease: &LeaseId,
    reason: &StoredReason<'_>,
    now: OffsetDateTime,
) -> Result<u64, AuditError> {
    let sub: Vec<String> = tx
        .query(SUBTREE, &[&lease.0, &t])?
        .iter()
        .map(|r| get(r, 0))
        .collect::<Result<_, _>>()?;
    let now = fmt_time(now)?;
    let changed = if reason.per_lease() {
        // The leases left to revoke cannot change under the root's lock.
        let live = unrevoked_subtree(tx, t, lease)?;
        let reasons = live
            .iter()
            .map(|id| reason.of(id))
            .collect::<Result<Vec<_>, _>>()?;
        let live: Vec<&str> = live.iter().map(|id| id.0.as_str()).collect();
        tx.query(
            "UPDATE leases SET revoked_at = $2, revoke_reason = r.reason \
             FROM unnest($1::text[], $3::text[]) AS r (id, reason) \
             WHERE leases.id = r.id AND leases.tenant = $4 AND leases.revoked_at IS NULL \
             RETURNING leases.id",
            &[&live, &now, &reasons, &t],
        )?
    } else {
        tx.query(
            "UPDATE leases SET revoked_at = $2, revoke_reason = $3 \
             WHERE id = ANY($1) AND tenant = $4 AND revoked_at IS NULL RETURNING id",
            &[&sub, &now, &reason.of(lease)?, &t],
        )?
    }
    .len() as u64;
    // A revoked run's span index ends with it, and its count (chain ids are root leases).
    tx.execute(
        "DELETE FROM run_spans WHERE chain_id = ANY($1) AND tenant = $2",
        &[&sub, &t],
    )?;
    tx.execute(
        "DELETE FROM run_span_counts WHERE chain_id = ANY($1) AND tenant = $2",
        &[&sub, &t],
    )?;
    // And its run usage; token-limit counters stay readable.
    let usage: Vec<&str> = USAGE_KINDS.to_vec();
    tx.execute(
        "DELETE FROM budget_counters WHERE kind = ANY($2) AND lease = ANY($1) AND tenant = $3",
        &[&sub, &usage, &t],
    )?;
    tx.execute(
        "DELETE FROM budget_charges WHERE kind = ANY($2) AND lease = ANY($1) AND tenant = $3",
        &[&sub, &usage, &t],
    )?;
    Ok(changed)
}

/// The locks of a registration of `lease` under `parent` (see the module docs): the advisory
/// locks of both ids, then the roots' rows, the rows below `lease` included when it is new.
/// Returns the path of `parent` read under them, after the prune guard.
fn register_locks(
    tx: &mut Tx<'_>,
    t: &str,
    lease: &LeaseId,
    parent: Option<&LeaseId>,
) -> Result<Vec<(LeaseId, LeaseRow)>, AuditError> {
    let mut ids_locked = vec![("lease", vec![lease.0.as_str()])];
    ids_locked.extend(parent.map(|p| ("lease", vec![p.0.as_str()])));
    tx.lock_keys(ids_locked)?;
    let mut starts = vec![lease];
    starts.extend(parent);
    let paths = lock_roots_above(tx, t, &starts, Some(lease))?;
    let parent_path = paths.get(1).cloned().unwrap_or_default();
    // The lease's run as it is (a lease registered again) and the run it joins.
    let mut guard: Vec<String> = ids(&paths[0]);
    guard.push(lease.0.clone());
    guard.extend(ids(&parent_path));
    guard.sort();
    guard.dedup();
    prune_guard(tx, t, &guard, Some(lease))?;
    Ok(parent_path)
}

/// The subject lock of `subject` in tenant `t` (see the module docs): the default tenant's
/// key is the subject alone, as before tenants; another tenant's names the tenant too, so a
/// revocation by user in one tenant never waits for an issue in another. For an encrypted
/// tenant `subject` is the subject's keyed tag, never the subject: `pg_locks` shows a digest of
/// what is locked. An issue locks the tag it stores and a revocation by user every tag it looks
/// up, so the two meet on it.
pub(crate) fn subject_lock<'a>(t: &'a str, subject: &'a str) -> (&'static str, Vec<&'a str>) {
    if t == attenuo_core::tenant::DEFAULT_TENANT {
        ("subject", vec![subject])
    } else {
        ("subject", vec![t, subject])
    }
}

/// Take the lock that orders the writes counted against tenant `t`'s quota of `kind`
/// ([`crate::quota`]): a transaction-scoped advisory lock, held to the commit or the roll back.
/// A write that may add one more (an issuance, a renewal that makes a lease live again, a new
/// approval) takes it before it counts, so of two writes at the cap the second counts only once
/// the first has committed or rolled back (each statement of a `READ COMMITTED` transaction sees
/// every commit before it). The order of the locks of such a write: the epoch fence's share lock
/// on `cluster_epoch`, which the transaction takes as it begins, then this lock, then the
/// subject lock and the row locks. The fence's share lock never waits on a quota holder (only a
/// takeover takes it exclusively), so the order holds as long as the quota-checked write is
/// the first write of its transaction: every change unit that makes one (an issuance, a
/// renewal, a new approval) makes it first, which `PgUnit` checks in debug builds. It is in the
/// database, so it
/// holds across every path (a change unit or a write of its own) and every node. Taken only
/// for a tenant with a cap of `kind`. A wait past `lock_timeout`, or past `statement_timeout`
/// when that ends it first (as it does with the defaults, both 5 s), is
/// [`AuditError::Overloaded`] ([`crate::chain_share::QUOTA_BUSY`]): the tenant's writes are
/// busy, nothing was written, and the caller may try again.
pub(super) fn lock_quota(
    tx: &mut Tx<'_>,
    t: &str,
    kind: crate::QuotaKind,
) -> Result<(), AuditError> {
    tx.lock_keys([("tenant_quota", vec![t, kind.lock_part()])])
        .map_err(|e| super::busy_on_wait(e, crate::chain_share::QUOTA_BUSY))
}

/// How many live leases tenant `t` holds at `now` (not revoked, expiry after `now`), read
/// through the partial indexes of the leases not revoked (schema 16), from the second of `now`
/// on: neither a revoked lease nor an expired one is read. The first arm reads the expiries
/// written in UTC (`Z`) from the second of `now` on, through `leases_tenant_expiry_idx`: those
/// at or past the second after `now` are counted in SQL, those of the second of `now` are
/// compared with `now` here (`quota::second_bounds`). The second arm reads those written with
/// another offset (`leases_tenant_offset_idx`, whose text does not sort as time), each compared
/// here. The expiry is compared byte by byte (`COLLATE "C"`, as the index orders it).
pub(super) fn live_leases(
    tx: &mut Tx<'_>,
    t: &str,
    now: OffsetDateTime,
) -> Result<u64, AuditError> {
    let (floor, next) = crate::quota::second_bounds(now);
    let row = tx.query_one(LIVE_LEASES, &[&t, &floor, &next])?;
    count_after(&row, now)
}

/// The statement of [`live_leases`]: `$1` the tenant, `$2` and `$3` the bounds of
/// `quota::second_bounds`.
pub(crate) const LIVE_LEASES: &str =
    "SELECT count(*) FILTER (WHERE utc AND e COLLATE \"C\" >= $3), \
     coalesce(array_agg(e) FILTER (WHERE NOT utc OR e COLLATE \"C\" < $3), '{}') \
     FROM (SELECT expires_at AS e, true AS utc FROM leases \
     WHERE tenant = $1 AND revoked_at IS NULL AND expires_at COLLATE \"C\" >= $2 \
     AND right(expires_at, 1) = 'Z' \
     UNION ALL SELECT expires_at, false FROM leases \
     WHERE tenant = $1 AND revoked_at IS NULL AND right(expires_at, 1) <> 'Z') x";

/// A count row of [`live_leases`] (and of the approvals' count): the times surely after `now`,
/// and those of the second of `now`, each compared with it.
pub(super) fn count_after(row: &Row, now: OffsetDateTime) -> Result<u64, AuditError> {
    let sure: i64 = get(row, 0)?;
    let edge: Vec<String> = get(row, 1)?;
    let mut n = u64::try_from(sure).unwrap_or(0);
    for at in &edge {
        if parse_time(at)? > now {
            n += 1;
        }
    }
    Ok(n)
}

/// How one transaction of an issue ended.
enum Issue {
    /// The lease is issued, now or before.
    Done,
    /// Rolled back: the subject lock was not taken and the parent's tree is gone under the
    /// locks. The caller runs it again with the lock.
    LockSubject,
    /// Rolled back: the lease is known, and its sealed user must be opened to compare it.
    Unopened(LeaseUserCells),
}

/// The user of an issue: its cells as this issue stores them, and the row the caller compared
/// already, if any ([`with_user`]).
struct IssuedUser<'a> {
    user: &'a UserWrite<'a>,
    cells: LeaseUserCells,
    writer: &'a ValueWriter<'a>,
    accepted: Option<&'a LeaseUserCells>,
}

/// The issue of `issued`, in the method's transaction. With `subject_lock`, the subject lock
/// is taken whatever the parent; without, only when no ancestor is known.
fn issue_in(
    tx: &mut Tx<'_>,
    t: &str,
    issued: &IssuedLease,
    expires: &str,
    subject_lock: bool,
    cap: Option<u64>,
    user: &IssuedUser<'_>,
) -> Result<End<Issue>, AuditError> {
    let lease = &issued.lease;
    let parent = issued.parent.as_ref();
    let parent_id = parent.map(|p| p.0.as_str());
    // The tenant's quota: its lock after the epoch fence's share lock and before the subject
    // and row locks of the issue (`lock_quota`).
    if cap.is_some() {
        lock_quota(tx, t, crate::QuotaKind::LiveLeases)?;
    }
    // An issue with no known ancestor (a run's root) takes the subject lock before any row
    // lock, as a revocation by user does; a child is covered by the root-row lock its
    // ancestor check takes.
    let has_ancestor = match parent {
        Some(p) if !subject_lock => !path_up(tx, t, p)?.is_empty(),
        _ => false,
    };
    if !has_ancestor {
        tx.lock_keys([self::subject_lock(t, &user.cells.subject)])?;
    }
    let path = register_locks(tx, t, lease, parent)?;
    if has_ancestor && path.is_empty() {
        return Ok(End::Rollback(Issue::LockSubject));
    }
    refuse_revoked_ancestor(parent, &path)?;
    // A lease id is issued once: the same issue again is a no-op, anything else on a known
    // id is refused. `ON CONFLICT DO NOTHING` waits for a concurrent insert of the same id,
    // which is then compared like any known lease.
    let inserted = tx.execute(
        "INSERT INTO leases (tenant, id, parent, expires_at) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (id) DO NOTHING",
        &[&t, &lease.0, &parent_id, &expires],
    )?;
    if inserted == 0 {
        let row = get_row(tx, t, lease)?;
        let same = match row {
            Some(row) => {
                row.parent == issued.parent
                    && row.expires_at == parse_time(expires)?
                    && binding_of(tx, t, lease)?.as_deref() == Some(issued.binding.as_str())
                    && resources_of(tx, t, lease)? == issued.resources
                    && cnf_of(tx, t, lease)? == LeaseCnf::Recorded(issued.cnf.clone())
            }
            // The insert met a row under this id that this tenant does not hold: a lease id
            // is unique in the whole store, so another tenant holds it. Its row is not read
            // (row-level security hides it from this transaction).
            None => return Err(AuditError::HeldByOtherTenant(lease.0.clone())),
        };
        return match user_of(tx, t, lease)? {
            Some(have) if same => Ok(
                match user.user.compare(user.writer, lease, have, user.accepted)? {
                    None => End::Commit(Issue::Done),
                    Some(unopened) => End::Rollback(Issue::Unopened(unopened)),
                },
            ),
            _ => Err(AuditError::BindingConflict(lease.0.clone())),
        };
    }
    // Counted with the new lease, under the quota's lock: an error rolls the issue back.
    let now = issued.counted_at();
    if cap.is_some() && issued.expires_at > now {
        crate::quota::within(
            t,
            crate::QuotaKind::LiveLeases,
            cap,
            live_leases(tx, t, now)?,
        )?;
    }
    resources_in(tx, t, lease, &issued.resources)?;
    cnf_in(tx, t, lease, issued.cnf.as_ref())?;
    let unopened = user_in(
        tx,
        t,
        lease,
        user.user,
        &user.cells,
        user.writer,
        user.accepted,
    )?;
    if let Some(unopened) = unopened {
        return Ok(End::Rollback(Issue::Unopened(unopened)));
    }
    bind_in(tx, t, lease, &issued.binding)?;
    Ok(End::Commit(Issue::Done))
}

impl PostgresLeaseStore {
    /// The recorded user of `lease`.
    fn user(&self, tenant: &TenantId, lease: &LeaseId) -> Result<Option<LeaseUser>, AuditError> {
        let t = tenant.as_str();
        self.tenant_snapshot(tenant, |tx| user_of(tx, t, lease))?
            .map(|cells| self.values(tenant)?.reader()?.lease_user(&lease.0, &cells))
            .transpose()
    }

    /// `record_subject` (`issuer` `None`: a recorded issuer is kept and not compared) or
    /// `record_originating_user`.
    fn record_user(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        issuer: Option<&str>,
        subject: &str,
    ) -> Result<(), AuditError> {
        let t = tenant.as_str();
        let user = UserWrite {
            issuer,
            subject,
            exact: false,
        };
        with_user(
            &user,
            lease,
            || self.values(tenant),
            |accepted| {
                self.sealing_write(tenant, |w| {
                    let cells = w.lease_user(&lease.0, issuer, subject)?;
                    self.tenant_write_with(tenant, |tx| {
                        known(tx, t, lease)?;
                        let unopened = user_in(tx, t, lease, &user, &cells, w, accepted)?;
                        Ok(match unopened {
                            None => End::Commit(None),
                            unopened => End::Rollback(unopened),
                        })
                    })
                })
            },
        )
    }
}

impl LeaseRegistryIn for PostgresLeaseStore {
    fn register(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        parent: Option<&LeaseId>,
        expires_at: OffsetDateTime,
    ) -> Result<(), AuditError> {
        let t = tenant.as_str();
        let expires = fmt_time(expires_at)?;
        let parent_id = parent.map(|p| p.0.as_str());
        self.tenant_write(tenant, |tx| {
            let path = register_locks(tx, t, lease, parent)?;
            refuse_revoked_ancestor(parent, &path)?;
            // Never clears a revocation. A lease id is unique in the whole store: when another
            // tenant holds this one, nothing is inserted or updated and the registration is
            // refused, so nothing of the other tenant's lease changes (`Tx::upsert`).
            let done = tx.upsert(
                "INSERT INTO leases (tenant, id, parent, expires_at) VALUES ($1, $2, $3, $4) \
                 ON CONFLICT (id) DO NOTHING",
                "UPDATE leases SET parent = $3, expires_at = $4 WHERE id = $2 AND tenant = $1",
                &[&t, &lease.0, &parent_id, &expires],
            )?;
            if done == super::Upsert::NotMine {
                return Err(AuditError::HeldByOtherTenant(lease.0.clone()));
            }
            Ok(())
        })
    }

    fn register_issued(&self, tenant: &TenantId, issued: &IssuedLease) -> Result<(), AuditError> {
        register_issued_on(self, tenant, issued)
    }

    fn tenant_quotas(&self) -> &crate::TenantQuotas {
        &self.quotas
    }

    fn check_quota(
        &self,
        tenant: &TenantId,
        kind: crate::QuotaKind,
        now: OffsetDateTime,
    ) -> Result<(), AuditError> {
        let t = tenant.as_str();
        let Some(cap) = self.quotas.cap(tenant, kind) else {
            return Ok(());
        };
        let held = self.tenant_fenced_snapshot(tenant, |tx| match kind {
            crate::QuotaKind::LiveLeases => live_leases(tx, t, now),
            crate::QuotaKind::PendingApprovals => super::approvals::pending_of_tenant(tx, t, now),
        })?;
        crate::quota::within(t, kind, Some(cap), held.saturating_add(1))
    }

    fn revoke(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<u64, AuditError> {
        revoke_on(self, tenant, lease, reason, now)
    }

    fn renew(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        new_expires_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<(), AuditError> {
        renew_on(self, tenant, lease, new_expires_at, now)
    }

    fn is_active(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        now: OffsetDateTime,
    ) -> Result<bool, AuditError> {
        let t = tenant.as_str();
        // A fenced read (plan section 2): from PR 7 a node that is no longer the leader
        // answers no lease check.
        self.tenant_fenced_snapshot(tenant, |tx| {
            Ok(get_row(tx, t, lease)?.is_some_and(|r| r.is_active(now)))
        })
    }

    fn bind(&self, tenant: &TenantId, lease: &LeaseId, binding: &str) -> Result<(), AuditError> {
        let t = tenant.as_str();
        self.tenant_write(tenant, |tx| {
            known(tx, t, lease)?;
            bind_in(tx, t, lease, binding)
        })
    }

    fn binding(&self, tenant: &TenantId, lease: &LeaseId) -> Result<Option<String>, AuditError> {
        let t = tenant.as_str();
        self.tenant_snapshot(tenant, |tx| binding_of(tx, t, lease))
    }

    fn record_resources(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        resources: &[String],
    ) -> Result<(), AuditError> {
        let t = tenant.as_str();
        if resources.is_empty() {
            return Ok(());
        }
        self.tenant_write(tenant, |tx| {
            known(tx, t, lease)?;
            resources_in(tx, t, lease, resources)
        })
    }

    fn resources(&self, tenant: &TenantId, lease: &LeaseId) -> Result<Vec<String>, AuditError> {
        let t = tenant.as_str();
        self.tenant_snapshot(tenant, |tx| resources_of(tx, t, lease))
    }

    fn record_cnf(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        cnf: Option<&attenuo_token::Confirmation>,
    ) -> Result<(), AuditError> {
        let t = tenant.as_str();
        crate::approval::check_cnf(cnf)?;
        self.tenant_write(tenant, |tx| {
            known(tx, t, lease)?;
            cnf_in(tx, t, lease, cnf)
        })
    }

    fn lease_cnf(&self, tenant: &TenantId, lease: &LeaseId) -> Result<LeaseCnf, AuditError> {
        let t = tenant.as_str();
        self.tenant_snapshot(tenant, |tx| cnf_of(tx, t, lease))
    }

    fn record_subject(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        subject: &str,
    ) -> Result<(), AuditError> {
        self.record_user(tenant, lease, None, subject)
    }

    fn record_originating_user(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        issuer: &str,
        subject: &str,
    ) -> Result<(), AuditError> {
        self.record_user(tenant, lease, Some(issuer), subject)
    }

    fn originating_user(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
    ) -> Result<Option<(String, String)>, AuditError> {
        let user = self.user(tenant, lease)?;
        Ok(user.and_then(|u| Some((u.issuer?, u.subject))))
    }

    fn subject(&self, tenant: &TenantId, lease: &LeaseId) -> Result<Option<String>, AuditError> {
        Ok(self.user(tenant, lease)?.map(|u| u.subject))
    }

    fn subjects(
        &self,
        tenant: &TenantId,
        leases: &[&LeaseId],
    ) -> Result<BTreeMap<LeaseId, String>, AuditError> {
        let t = tenant.as_str();
        let wanted: Vec<&str> = leases.iter().map(|l| l.0.as_str()).collect();
        let stored = self.tenant_snapshot(tenant, |tx| {
            tx.query(
                "SELECT id, subject, issuer FROM lease_subjects WHERE id = ANY($1) AND tenant = $2",
                &[&wanted, &t],
            )?
            .iter()
            .map(|r| {
                let cells = LeaseUserCells {
                    subject: get(r, 1)?,
                    issuer: get(r, 2)?,
                };
                Ok((LeaseId(get(r, 0)?), cells))
            })
            .collect::<Result<_, AuditError>>()
        })?;
        open_subjects(stored, || self.values(tenant))
    }

    fn preview_selected(
        &self,
        tenant: &TenantId,
        selector: &LeaseSelector,
    ) -> Result<SelectorRevocation, AuditError> {
        let t = tenant.as_str();
        let wanted = wanted(selector, || self.values(tenant))?;
        self.tenant_fenced_snapshot(tenant, |tx| selected(tx, t, &wanted))
    }

    fn revoke_selected(
        &self,
        tenant: &TenantId,
        selector: &LeaseSelector,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<SelectorRevocation, AuditError> {
        revoke_selected_on(self, tenant, selector, reason, now)
    }

    fn check_all(
        &self,
        tenant: &TenantId,
        leases: &[&LeaseId],
        now: OffsetDateTime,
    ) -> Result<LeaseStatus, AuditError> {
        let t = tenant.as_str();
        let wanted: Vec<&str> = leases.iter().map(|l| l.0.as_str()).collect();
        // Behind the fence: the lease check of a node that is no longer the leader must fail
        // (ADR-0037 section 11). Each lease with its binding, one statement and one snapshot.
        let rows = self.tenant_fenced_snapshot(tenant, |tx| {
            tx.query(
                "SELECT l.id, l.parent, l.expires_at, l.revoked_at, l.revoke_reason, b.binding \
                 FROM leases l LEFT JOIN lease_bindings b \
                 ON b.id = l.id AND b.tenant = l.tenant \
                 WHERE l.id = ANY($1) AND l.tenant = $2",
                &[&wanted, &t],
            )?
            .iter()
            .map(|r| {
                let (id, row) = lease_row(r, 0)?;
                Ok((id, row, get::<Option<String>>(r, 5)?))
            })
            .collect::<Result<Vec<_>, AuditError>>()
        })?;
        Ok(classify(leases, now, |id| {
            rows.iter()
                .find(|(r, ..)| r == id)
                .map(|(_, row, binding)| (row.clone(), binding.clone()))
        }))
    }
}

/// [`RunState::add_label`] through `w`.
pub(super) fn add_label_on(
    w: &impl Writer,
    tenant: &TenantId,
    chain_id: &LeaseId,
    label: &RunLabel,
) -> Result<(), AuditError> {
    let t = tenant.as_str();
    let at = fmt_time(label.at)?;
    w.run(tenant, |tx| {
        known(tx, t, chain_id)?;
        let seq = i64::try_from(label.seq)
            .map_err(|_| AuditError::Storage(format!("label seq {} out of range", label.seq)))?;
        // One row per source: the label with the smallest seq wins, and `left_out` stays once
        // any of them had it. A row of another tenant
        // under this run's id is never updated (`Tx::upsert`); the run is this tenant's
        // (`known` above), so there is none.
        tx.upsert(
            "INSERT INTO run_labels (chain_id, source, decision_id, seq, at, tenant, left_out) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (chain_id, source) DO NOTHING",
            "UPDATE run_labels SET \
               decision_id = CASE WHEN $4 < seq THEN $3 ELSE decision_id END, \
               at = CASE WHEN $4 < seq THEN $5 ELSE at END, \
               seq = LEAST(seq, $4), \
               left_out = left_out OR $7 \
             WHERE chain_id = $1 AND source = $2 AND tenant = $6 \
               AND ($4 < seq OR ($7 AND NOT left_out))",
            &[
                &chain_id.0,
                &label.source,
                &label.decision_id,
                &seq,
                &at,
                &t,
                &label.left_out,
            ],
        )?;
        Ok(())
    })
}

/// Say on every label of the run that its span index does not hold all
/// ([`RunLabel::left_out`]), in the transaction that leaves something out.
fn mark_left_out(tx: &mut Tx<'_>, t: &str, chain_id: &LeaseId) -> Result<(), AuditError> {
    tx.execute(
        "UPDATE run_labels SET left_out = true \
         WHERE chain_id = $1 AND tenant = $2 AND NOT left_out",
        &[&chain_id.0, &t],
    )?;
    Ok(())
}

impl PostgresLeaseStore {
    /// [`RunState::add_spans`] through `w`.
    pub(super) fn add_spans_on(
        &self,
        w: &impl Writer,
        tenant: &TenantId,
        chain_id: &LeaseId,
        seq: u64,
        spans: &[Fingerprint],
    ) -> Result<(), AuditError> {
        let t = tenant.as_str();
        let seq = i64::try_from(seq)
            .map_err(|_| AuditError::Storage(format!("span seq {seq} out of range")))?;
        let mut hashes = hmac_keys::spans(spans, || w.hmac_keys())?;
        let over_cap = hashes.len() > MAX_SPANS_PER_RUN;
        hashes.truncate(MAX_SPANS_PER_RUN);
        let hashes: Vec<Vec<u8>> = hashes.iter().map(|h| h.to_vec()).collect();
        w.run(tenant, |tx| {
            // The run's root row, as every write to the run takes it.
            if tx
                .query_opt(
                    "SELECT 1 FROM leases WHERE id = $1 AND tenant = $2 FOR UPDATE",
                    &[&chain_id.0, &t],
                )?
                .is_none()
            {
                return Err(AuditError::UnknownLease(chain_id.0.clone()));
            }
            if hashes.is_empty() {
                return Ok(());
            }
            let recorded: u64 = tx
                .query_opt(
                    "SELECT spans FROM run_span_counts WHERE chain_id = $1 AND tenant = $2",
                    &[&chain_id.0, &t],
                )?
                .map(|r| get::<i64>(&r, 0))
                .transpose()?
                .map_or(0, |n| u64::try_from(n).unwrap_or(0));
            let mut total = recorded;
            let mut gone = Vec::new();
            if usize::try_from(total)
                .unwrap_or(usize::MAX)
                .saturating_add(hashes.len())
                > MAX_SPANS_PER_RUN
            {
                // The run's results oldest first, with their sizes; the count is checked
                // against them on the way.
                let results: Vec<(u64, usize)> = tx
                    .query(
                        "SELECT seq, count(*) FROM run_spans WHERE chain_id = $1 AND tenant = $2 \
                         GROUP BY seq ORDER BY seq",
                        &[&chain_id.0, &t],
                    )?
                    .iter()
                    .map(|r| {
                        let s: i64 = get(r, 0)?;
                        let n: i64 = get(r, 1)?;
                        Ok((
                            u64::try_from(s).unwrap_or_default(),
                            usize::try_from(n).unwrap_or_default(),
                        ))
                    })
                    .collect::<Result<_, AuditError>>()?;
                let counted: u64 = results.iter().map(|(_, n)| *n as u64).sum();
                if counted != recorded {
                    tracing::error!(
                        chain_id = %chain_id.0,
                        recorded,
                        counted,
                        "span count of a run differs from its span index; recounted"
                    );
                    total = counted;
                }
                gone = evictions(
                    usize::try_from(total).unwrap_or(usize::MAX),
                    results.into_iter().map(Ok::<_, AuditError>),
                    hashes.len(),
                )?
                .into_iter()
                .map(|s| i64::try_from(s).unwrap_or(i64::MAX))
                .collect();
            }
            if over_cap || gone.iter().any(|old| *old != seq) {
                mark_left_out(tx, t, chain_id)?;
            }
            gone.push(seq);
            let deleted = tx.execute(DELETE_SEQS, &[&chain_id.0, &gone, &t])?;
            if deleted > total {
                let counted: i64 = get(&tx.query_one(RECOUNT, &[&chain_id.0, &t])?, 0)?;
                tracing::error!(
                    chain_id = %chain_id.0,
                    recorded = total,
                    "span count of a run is lower than the rows deleted; recounted"
                );
                total = u64::try_from(counted).unwrap_or(0) + deleted;
            }
            let inserted = tx.execute(INSERT_SPANS, &[&chain_id.0, &hashes, &seq, &t])?;
            let now = super::big(total - deleted + inserted, "span count")?;
            // Keyed by the run's id, unique in the whole store: a count another tenant keeps
            // under it is not changed, and the write is refused (rolled back whole).
            let done = tx.upsert(
                "INSERT INTO run_span_counts (chain_id, spans, tenant) VALUES ($1, $2, $3) \
                 ON CONFLICT (chain_id) DO NOTHING",
                "UPDATE run_span_counts SET spans = $2 WHERE chain_id = $1 AND tenant = $3",
                &[&chain_id.0, &now, &t],
            )?;
            if done == super::Upsert::NotMine {
                return Err(AuditError::HeldByOtherTenant(chain_id.0.clone()));
            }
            Ok(())
        })
    }

    /// [`RunState::add_message_spans`] through `w`: as [`Self::add_spans_on`], with nothing
    /// evicted and only what fits in the messages' room kept.
    pub(super) fn add_message_spans_on(
        &self,
        w: &impl Writer,
        tenant: &TenantId,
        chain_id: &LeaseId,
        seq: u64,
        spans: &[Fingerprint],
    ) -> Result<usize, AuditError> {
        let t = tenant.as_str();
        let seq = i64::try_from(seq)
            .map_err(|_| AuditError::Storage(format!("span seq {seq} out of range")))?;
        let hashes = hmac_keys::spans(spans, || w.hmac_keys())?;
        w.run(tenant, |tx| {
            // The run's root row, as every write to the run takes it.
            if tx
                .query_opt(
                    "SELECT 1 FROM leases WHERE id = $1 AND tenant = $2 FOR UPDATE",
                    &[&chain_id.0, &t],
                )?
                .is_none()
            {
                return Err(AuditError::UnknownLease(chain_id.0.clone()));
            }
            if hashes.is_empty() {
                return Ok(0);
            }
            let recorded: u64 = tx
                .query_opt(
                    "SELECT spans FROM run_span_counts WHERE chain_id = $1 AND tenant = $2",
                    &[&chain_id.0, &t],
                )?
                .map(|r| get::<i64>(&r, 0))
                .transpose()?
                .map_or(0, |n| u64::try_from(n).unwrap_or(0));
            let mut total = recorded;
            let deleted = tx.execute(DELETE_SEQS, &[&chain_id.0, &[seq].as_slice(), &t])?;
            if deleted > total {
                let counted: i64 = get(&tx.query_one(RECOUNT, &[&chain_id.0, &t])?, 0)?;
                tracing::error!(
                    chain_id = %chain_id.0,
                    recorded = total,
                    "span count of a run is lower than the rows deleted; recounted"
                );
                total = u64::try_from(counted).unwrap_or(0) + deleted;
            }
            let held = usize::try_from(total - deleted).unwrap_or(usize::MAX);
            let room = message_room(held, hashes.len());
            if room < hashes.len() {
                mark_left_out(tx, t, chain_id)?;
            }
            let kept: Vec<Vec<u8>> = hashes[..room].iter().map(|h| h.to_vec()).collect();
            let inserted = if kept.is_empty() {
                0
            } else {
                tx.execute(INSERT_SPANS, &[&chain_id.0, &kept, &seq, &t])?
            };
            if deleted == 0 && inserted == 0 {
                return Ok(0);
            }
            if total - deleted + inserted == 0 {
                tx.execute(
                    "DELETE FROM run_span_counts WHERE chain_id = $1 AND tenant = $2",
                    &[&chain_id.0, &t],
                )?;
                return Ok(0);
            }
            let now = super::big(total - deleted + inserted, "span count")?;
            let done = tx.upsert(
                "INSERT INTO run_span_counts (chain_id, spans, tenant) VALUES ($1, $2, $3) \
                 ON CONFLICT (chain_id) DO NOTHING",
                "UPDATE run_span_counts SET spans = $2 WHERE chain_id = $1 AND tenant = $3",
                &[&chain_id.0, &now, &t],
            )?;
            if done == super::Upsert::NotMine {
                return Err(AuditError::HeldByOtherTenant(chain_id.0.clone()));
            }
            Ok(usize::try_from(inserted).unwrap_or(usize::MAX))
        })
    }
}

/// The span-index rows of the results `$2` (an array of `seq`) of run `$1` in tenant `$3`: a
/// result written again, and the results [`evictions`] chose. Shared by `add_spans` and
/// `add_message_spans`, which write `run_span_counts` with it in the same transaction.
const DELETE_SEQS: &str =
    "DELETE FROM run_spans WHERE seq = ANY($2) AND chain_id = $1 AND tenant = $3";

/// The new span-index rows `$2` (hashes) of the result or message `$3` of run `$1` in tenant
/// `$4`; a hash the run holds already is left as it is.
const INSERT_SPANS: &str = "INSERT INTO run_spans (chain_id, hash, seq, tenant) \
     SELECT $1, h, $3, $4 FROM unnest($2::bytea[]) AS h ON CONFLICT DO NOTHING";

/// How many span-index rows run `$1` of tenant `$2` holds, when its count is found wrong.
const RECOUNT: &str = "SELECT count(*) FROM run_spans WHERE chain_id = $1 AND tenant = $2";

/// [`LeaseRegistry::register_issued`] through `w`.
pub(super) fn register_issued_on(
    w: &impl Writer,
    tenant: &TenantId,
    issued: &IssuedLease,
) -> Result<(), AuditError> {
    let t = tenant.as_str();
    crate::approval::check_cnf(issued.cnf.as_ref())?;
    let expires = fmt_time(issued.expires_at)?;
    let cap = w.quotas().cap(tenant, crate::QuotaKind::LiveLeases);
    // Run again with the subject lock when the parent's tree went away (a prune) between
    // the first read and the locks: the lease is then a run's root after all.
    let user = UserWrite {
        issuer: Some(&issued.issuer),
        subject: &issued.subject,
        exact: true,
    };
    with_user(
        &user,
        &issued.lease,
        || w.values(tenant),
        |accepted| {
            w.sealing_write(tenant, |values| {
                let user = IssuedUser {
                    user: &user,
                    cells: values.lease_user(&issued.lease.0, user.issuer, user.subject)?,
                    writer: values,
                    accepted,
                };
                for subject_lock in [false, true] {
                    match w.run_with(tenant, |tx| {
                        issue_in(tx, t, issued, &expires, subject_lock, cap, &user)
                    })? {
                        Issue::Done => return Ok(None),
                        Issue::Unopened(cells) => return Ok(Some(cells)),
                        Issue::LockSubject => {}
                    }
                }
                Err(AuditError::Storage(format!(
                    "the tree of lease `{}` kept changing while it was issued",
                    issued.lease.0
                )))
            })
        },
    )
}

/// The text of a revocation through `w` ([`Reason`]).
pub(super) fn reason_on<'a>(
    w: &'a impl Writer,
    tenant: &'a TenantId,
    text: &'a str,
) -> Reason<'a, impl FnMut(bool) -> Result<Ready, AuditError> + 'a> {
    Reason::new(text, move |again| w.ready(tenant, again))
}

/// [`LeaseRegistry::revoke`] through `w`.
pub(super) fn revoke_on(
    w: &impl Writer,
    tenant: &TenantId,
    lease: &LeaseId,
    reason: &str,
    now: OffsetDateTime,
) -> Result<u64, AuditError> {
    let t = tenant.as_str();
    reason_on(w, tenant, reason)
        .run(|reason| w.run(tenant, |tx| revoke_in(tx, t, lease, reason, now)))
}

/// [`LeaseRegistry::revoke_selected`] through `w`. A unit reads the tenant's index keys once,
/// before its transaction, and again after its commit ([`Writer::reread_at_commit`]).
pub(super) fn revoke_selected_on(
    w: &impl Writer,
    tenant: &TenantId,
    selector: &LeaseSelector,
    reason: &str,
    now: OffsetDateTime,
) -> Result<SelectorRevocation, AuditError> {
    let t = tenant.as_str();
    let mut reason = reason_on(w, tenant, reason);
    let mut pass = |wanted: &Wanted<'_>| {
        reason.run(|reason| w.run(tenant, |tx| revoke_selected_in(tx, t, wanted, reason, now)))
    };
    if w.commits() {
        return revoke_until_stable(selector, || w.values(tenant), pass);
    }
    let wanted = wanted(selector, || w.values(tenant))?;
    let out = pass(&wanted)?;
    w.reread_at_commit(&wanted);
    Ok(out)
}

/// [`LeaseRegistry::renew`] through `w`.
pub(super) fn renew_on(
    w: &impl Writer,
    tenant: &TenantId,
    lease: &LeaseId,
    new_expires_at: OffsetDateTime,
    now: OffsetDateTime,
) -> Result<(), AuditError> {
    let t = tenant.as_str();
    let expires = fmt_time(new_expires_at)?;
    let cap = w.quotas().cap(tenant, crate::QuotaKind::LiveLeases);
    w.run(tenant, |tx| {
        // The tenant's quota: its lock before the lease's row lock (`lock_quota`), as an issue
        // takes it before its own, so the two never wait on each other in a cycle.
        if cap.is_some() {
            lock_quota(tx, t, crate::QuotaKind::LiveLeases)?;
        }
        let path = lock_roots(tx, t, &[lease])?.swap_remove(0);
        let Some((_, row)) = path.first() else {
            return Err(AuditError::UnknownLease(lease.0.clone()));
        };
        let revoked = row.revoked_at.is_some();
        let revived = !row.is_active(now) && new_expires_at > now;
        prune_guard(tx, t, &ids(&path), Some(lease))?;
        if revoked {
            return Err(AuditError::LeaseRevoked(lease.0.clone()));
        }
        // A lease made live again is one more live lease of the tenant (it is not in the
        // count: it is not live).
        if revived && cap.is_some() {
            crate::quota::within(
                t,
                crate::QuotaKind::LiveLeases,
                cap,
                live_leases(tx, t, now)?.saturating_add(1),
            )?;
        }
        let renewed = tx.execute(
            "UPDATE leases SET expires_at = $2 WHERE id = $1 AND tenant = $3 \
             AND revoked_at IS NULL",
            &[&lease.0, &expires, &t],
        )?;
        if renewed == 0 {
            // Revoked (or gone) after the read: never answered as renewed.
            return Err(match get_row(tx, t, lease)? {
                Some(_) => AuditError::LeaseRevoked(lease.0.clone()),
                None => AuditError::UnknownLease(lease.0.clone()),
            });
        }
        Ok(())
    })
}

/// [`LeaseRegistry::revoke`] in the caller's write transaction (the lease store's, or a
/// pending record's, `postgres/pending.rs`).
pub(super) fn revoke_in(
    tx: &mut Tx<'_>,
    t: &str,
    lease: &LeaseId,
    reason: &StoredReason<'_>,
    now: OffsetDateTime,
) -> Result<u64, AuditError> {
    let path = lock_roots(tx, t, &[lease])?.swap_remove(0);
    if path.is_empty() {
        return Err(AuditError::UnknownLease(lease.0.clone()));
    }
    prune_guard(tx, t, &ids(&path), None)?;
    revoke_subtree(tx, t, lease, reason, now)
}

/// [`LeaseRegistry::revoke_selected`] in the caller's write transaction.
pub(super) fn revoke_selected_in(
    tx: &mut Tx<'_>,
    t: &str,
    wanted: &Wanted<'_>,
    reason: &StoredReason<'_>,
    now: OffsetDateTime,
) -> Result<SelectorRevocation, AuditError> {
    let locks = &wanted.subjects.locks;
    if !locks.is_empty() {
        tx.lock_keys(locks.iter().map(|s| subject_lock(t, s)))?;
    }
    // Lock the roots of what the selector names now, then read it again under the locks: a
    // register in one of these trees has committed or waits.
    let first = matches(tx, t, wanted)?;
    let starts: Vec<&LeaseId> = first.iter().collect();
    let paths = lock_roots(tx, t, &starts)?;
    let out = selected(tx, t, wanted)?;
    let mut guard: Vec<String> = paths.iter().flat_map(|p| ids(p)).collect();
    guard.extend(out.revoked.iter().map(|l| l.0.clone()));
    guard.sort();
    guard.dedup();
    prune_guard(tx, t, &guard, None)?;
    for m in &out.matched {
        revoke_subtree(tx, t, m, reason, now)?;
    }
    Ok(out)
}

impl LeaseTreeIn for PostgresLeaseStore {
    fn get(&self, tenant: &TenantId, lease: &LeaseId) -> Result<Option<LeaseRow>, AuditError> {
        Ok(self.rows(tenant, &[lease])?.remove(lease))
    }

    fn rows(
        &self,
        tenant: &TenantId,
        leases: &[&LeaseId],
    ) -> Result<BTreeMap<LeaseId, LeaseRow>, AuditError> {
        let t = tenant.as_str();
        let wanted: Vec<&str> = leases.iter().map(|l| l.0.as_str()).collect();
        let stored = self.tenant_fenced_snapshot(tenant, |tx| {
            tx.query(
                "SELECT id, parent, expires_at, revoked_at, revoke_reason FROM leases \
                 WHERE id = ANY($1) AND tenant = $2",
                &[&wanted, &t],
            )?
            .iter()
            .map(|r| stored_lease(r, 0))
            .collect::<Result<Vec<_>, AuditError>>()
        })?;
        open_rows(stored, || self.values(tenant))
    }

    fn expires_at(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
    ) -> Result<Option<OffsetDateTime>, AuditError> {
        let t = tenant.as_str();
        let row = self.tenant_fenced_snapshot(tenant, |tx| get_row(tx, t, lease))?;
        Ok(row.map(|r| r.expires_at))
    }

    fn parents(
        &self,
        tenant: &TenantId,
        leases: &[&LeaseId],
    ) -> Result<BTreeMap<LeaseId, Option<LeaseId>>, AuditError> {
        let t = tenant.as_str();
        let mut out = BTreeMap::new();
        // One query per chunk, each on its own, so a long list holds nothing back.
        for chunk in leases.chunks(1000) {
            let wanted: Vec<&str> = chunk.iter().map(|l| l.0.as_str()).collect();
            let rows = self.tenant_fenced_snapshot(tenant, |tx| {
                tx.query(
                    "SELECT id, parent FROM leases WHERE id = ANY($1) AND tenant = $2",
                    &[&wanted, &t],
                )
            })?;
            for r in rows {
                let parent: Option<String> = get(&r, 1)?;
                out.insert(LeaseId(get(&r, 0)?), parent.map(LeaseId));
            }
        }
        Ok(out)
    }

    fn subtree(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        max_nodes: usize,
    ) -> Result<Option<LeaseSubtree>, AuditError> {
        let t = tenant.as_str();
        let read = self.tenant_fenced_snapshot(tenant, |tx| {
            // The reasons of the revoked leases, as stored: opened after the snapshot.
            let mut reasons = StoredReasons::default();
            let Some(row) = get_row(tx, t, lease)? else {
                return Ok(None);
            };
            let would_revoke = unrevoked_subtree(tx, t, lease)?.len() as u64;
            let max_nodes = max_nodes.max(1);
            let fetch = limit(max_nodes.saturating_add(1));
            let found = tx
                .query(
                    "WITH RECURSIVE sub (id) AS ( \
                         SELECT id FROM leases WHERE id = $1 AND tenant = $3 \
                       UNION \
                         SELECT l.id FROM leases l JOIN sub ON l.parent = sub.id \
                         WHERE l.tenant = $3 \
                     ) SELECT l.id, l.parent, l.expires_at, l.revoked_at, l.revoke_reason \
                     FROM leases l JOIN (SELECT id FROM sub LIMIT $2) s ON s.id = l.id \
                     WHERE l.tenant = $3",
                    &[&lease.0, &fetch, &t],
                )?
                .iter()
                .map(|r| {
                    let (id, stored) = stored_lease(r, 0)?;
                    let row = reasons.keep(&id, stored);
                    Ok((id, row))
                })
                .collect::<Result<Vec<_>, AuditError>>()?;
            let truncated = found.len() > max_nodes;
            let mut nodes = breadth_first(lease, found);
            nodes.truncate(max_nodes);
            let ancestors = ancestors_of(lease, &row, |id| {
                Ok(stored_row(tx, t, id)?.map(|s| reasons.keep(id, s)))
            })?;
            let tree = LeaseSubtree {
                nodes,
                ancestors,
                would_revoke,
                truncated,
                keys_unavailable: false,
            };
            Ok(Some((tree, reasons)))
        })?;
        let Some((mut tree, reasons)) = read else {
            return Ok(None);
        };
        reasons.open_tree(&mut tree, || self.values(tenant))?;
        Ok(Some(tree))
    }
}

impl RunStateIn for PostgresLeaseStore {
    fn record_session(
        &self,
        tenant: &TenantId,
        session: &str,
        server: &str,
        chain_id: &LeaseId,
        now: OffsetDateTime,
    ) -> Result<bool, AuditError> {
        let t = tenant.as_str();
        let at = fmt_time(now)?;
        self.tenant_write(tenant, |tx| {
            known(tx, t, chain_id)?;
            let n = tx.execute(
                "INSERT INTO lease_sessions (tenant, session, server, chain_id, bound_at) \
                 VALUES ($5, $1, $2, $3, $4) ON CONFLICT (tenant, session, server) DO NOTHING",
                &[&session, &server, &chain_id.0, &at, &t],
            )?;
            Ok(n == 1)
        })
    }

    fn sessions(
        &self,
        tenant: &TenantId,
        session: &str,
    ) -> Result<Vec<SessionBinding>, AuditError> {
        let t = tenant.as_str();
        self.tenant_fenced_snapshot(tenant, |tx| sessions_of(tx, t, session))
    }

    fn add_label(
        &self,
        tenant: &TenantId,
        chain_id: &LeaseId,
        label: &RunLabel,
    ) -> Result<(), AuditError> {
        add_label_on(self, tenant, chain_id, label)
    }

    fn labels(&self, tenant: &TenantId, chain_id: &LeaseId) -> Result<Vec<RunLabel>, AuditError> {
        let t = tenant.as_str();
        self.tenant_fenced_snapshot(tenant, |tx| {
            tx.query(
                "SELECT source, decision_id, seq, at, left_out FROM run_labels WHERE chain_id = $1 \
                 AND tenant = $2 ORDER BY seq",
                &[&chain_id.0, &t],
            )?
            .iter()
            .map(|r| {
                let seq: i64 = get(r, 2)?;
                let at: String = get(r, 3)?;
                Ok(RunLabel {
                    source: get(r, 0)?,
                    decision_id: get(r, 1)?,
                    seq: u64::try_from(seq).map_err(|_| {
                        AuditError::Storage(format!("label seq {seq} out of range"))
                    })?,
                    at: parse_time(&at)?,
                    left_out: get(r, 4)?,
                })
            })
            .collect()
        })
    }

    fn add_spans(
        &self,
        tenant: &TenantId,
        chain_id: &LeaseId,
        seq: u64,
        spans: &[Fingerprint],
    ) -> Result<(), AuditError> {
        self.add_spans_on(self, tenant, chain_id, seq, spans)
    }

    fn add_message_spans(
        &self,
        tenant: &TenantId,
        chain_id: &LeaseId,
        seq: u64,
        spans: &[Fingerprint],
    ) -> Result<usize, AuditError> {
        self.add_message_spans_on(self, tenant, chain_id, seq, spans)
    }

    fn find_spans(
        &self,
        tenant: &TenantId,
        chain_id: &LeaseId,
        probes: &[Fingerprint],
    ) -> Result<Vec<SpanHit>, AuditError> {
        let t = tenant.as_str();
        let hashes = hmac_keys::probes(probes, || self.hmac_keys())?;
        let hashes: Vec<Vec<u8>> = hashes.iter().map(|h| h.to_vec()).collect();
        let per = limit(MAX_SEQS_PER_PROBE);
        self.tenant_fenced_snapshot(tenant, |tx| {
            tx.query(
                "SELECT p.i, s.seq FROM unnest($2::bytea[]) WITH ORDINALITY AS p (h, i) \
                 CROSS JOIN LATERAL ( \
                     SELECT seq FROM run_spans WHERE chain_id = $1 AND hash = p.h \
                     AND tenant = $4 ORDER BY seq LIMIT $3 \
                 ) s ORDER BY p.i, s.seq",
                &[&chain_id.0, &hashes, &per, &t],
            )?
            .iter()
            .map(|r| {
                let i: i64 = get(r, 0)?;
                let seq: i64 = get(r, 1)?;
                Ok(SpanHit {
                    probe: usize::try_from(i - 1).unwrap_or(0),
                    seq: u64::try_from(seq)
                        .map_err(|_| AuditError::Storage(format!("span seq {seq} out of range")))?,
                })
            })
            .collect()
        })
    }

    fn span_count_mismatches(
        &self,
        tenant: &TenantId,
    ) -> Result<Vec<SpanCountMismatch>, AuditError> {
        let t = tenant.as_str();
        self.tenant_fenced_snapshot(tenant, |tx| {
            tx.query(
                "SELECT coalesce(c.chain_id, r.chain_id), coalesce(r.n, 0), c.spans \
                 FROM (SELECT chain_id, spans FROM run_span_counts WHERE tenant = $1) c \
                 FULL JOIN (SELECT chain_id, count(*) AS n FROM run_spans WHERE tenant = $1 \
                   GROUP BY chain_id) r \
                   ON r.chain_id = c.chain_id \
                 WHERE coalesce(r.n, 0) <> coalesce(c.spans, 0) OR c.spans < 0 \
                 ORDER BY 1",
                &[&t],
            )?
            .iter()
            .map(|r| {
                let counted: i64 = get(r, 1)?;
                let spans: Option<i64> = get(r, 2)?;
                let recorded = spans.and_then(|s| u64::try_from(s).ok());
                Ok(SpanCountMismatch {
                    chain_id: get(r, 0)?,
                    counted: u64::try_from(counted).unwrap_or(0),
                    recorded: recorded.unwrap_or(0),
                    recorded_unreadable: spans.is_some() && recorded.is_none(),
                })
            })
            .collect()
        })
    }
}

/// The Postgres side of [`prune_pass`], inside the pass's transaction.
struct PgPrune<'a, 'c> {
    tx: &'a mut Tx<'c>,
    /// The tenant of the pass: it reads and deletes only this tenant's rows.
    t: &'a str,
}

impl PruneOps for PgPrune<'_, '_> {
    type Pos = i64;

    fn window(
        &mut self,
        after: Option<&i64>,
        limit: usize,
    ) -> Result<Vec<(i64, LeaseId, bool, LeaseRow)>, AuditError> {
        // The window's rows are locked, skipping any a write holds: a top a register or a
        // renewal is working on is decided on a later sweep.
        let after = after.copied().unwrap_or(0);
        let limit = super::limit(limit);
        self.tx
            .query(
                "SELECT l.pos, l.id, (l.parent IS NULL OR NOT EXISTS \
                 (SELECT 1 FROM leases p WHERE p.id = l.parent AND p.tenant = l.tenant)), \
                 l.parent, l.expires_at, l.revoked_at FROM leases l \
                 WHERE l.pos > $1 AND l.tenant = $3 ORDER BY l.pos LIMIT $2 \
                 FOR UPDATE OF l SKIP LOCKED",
                &[&after, &limit, &self.t],
            )?
            .iter()
            .map(|r| {
                let parent: Option<String> = get(r, 3)?;
                let expires_at: String = get(r, 4)?;
                let revoked_at: Option<String> = get(r, 5)?;
                Ok((
                    get(r, 0)?,
                    LeaseId(get(r, 1)?),
                    get(r, 2)?,
                    LeaseRow {
                        parent: parent.map(LeaseId),
                        expires_at: parse_time(&expires_at)?,
                        revoked_at: revoked_at.as_deref().map(parse_time).transpose()?,
                        revoke_reason: None,
                    },
                ))
            })
            .collect()
    }

    fn children(
        &mut self,
        parent: &LeaseId,
        after: Option<&LeaseId>,
        limit: usize,
    ) -> Result<Vec<(LeaseId, LeaseRow, bool)>, AuditError> {
        let after = after.map(|a| a.0.as_str());
        let limit = super::limit(limit);
        self.tx
            .query(
                "SELECT l.id, l.expires_at, l.revoked_at, \
                 EXISTS (SELECT 1 FROM leases c WHERE c.parent = l.id AND c.tenant = l.tenant) \
                 FROM leases l WHERE l.parent = $1 AND l.tenant = $4 \
                 AND l.pos > coalesce((SELECT pos FROM leases WHERE id = $2 AND tenant = $4), 0) \
                 ORDER BY l.pos LIMIT $3",
                &[&parent.0, &after, &limit, &self.t],
            )?
            .iter()
            .map(|r| {
                let expires_at: String = get(r, 1)?;
                let revoked_at: Option<String> = get(r, 2)?;
                Ok((
                    LeaseId(get(r, 0)?),
                    LeaseRow {
                        parent: Some(parent.clone()),
                        expires_at: parse_time(&expires_at)?,
                        revoked_at: revoked_at.as_deref().map(parse_time).transpose()?,
                        revoke_reason: None,
                    },
                    get(r, 3)?,
                ))
            })
            .collect()
    }

    fn row(&mut self, lease: &LeaseId) -> Result<Option<LeaseRow>, AuditError> {
        get_row(self.tx, self.t, lease)
    }

    fn delete(&mut self, lease: &LeaseId) -> Result<bool, AuditError> {
        // Everything keyed by the lease first, the lease row last.
        for sql in [
            "DELETE FROM lease_subjects WHERE id = $1 AND tenant = $2",
            "DELETE FROM lease_bindings WHERE id = $1 AND tenant = $2",
            "DELETE FROM lease_sessions WHERE chain_id = $1 AND tenant = $2",
            "DELETE FROM hop_limits WHERE lease = $1 AND tenant = $2",
            "DELETE FROM lease_resources WHERE id = $1 AND tenant = $2",
            "DELETE FROM lease_cnf WHERE id = $1 AND tenant = $2",
            "DELETE FROM run_labels WHERE chain_id = $1 AND tenant = $2",
            "DELETE FROM run_spans WHERE chain_id = $1 AND tenant = $2",
            "DELETE FROM run_span_counts WHERE chain_id = $1 AND tenant = $2",
        ] {
            self.tx.execute(sql, &[&lease.0, &self.t])?;
        }
        Ok(self.tx.execute(
            "DELETE FROM leases WHERE id = $1 AND tenant = $2",
            &[&lease.0, &self.t],
        )? > 0)
    }
}

impl PostgresLeaseStore {
    /// [`StoreRetention::prune_sessions`](crate::StoreRetention::prune_sessions).
    pub(super) fn prune_sessions_pass(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
        retention: time::Duration,
        max_rows: usize,
    ) -> Result<SessionPrune, AuditError> {
        let t = tenant.as_str();
        let max_rows = max_rows.max(1);
        let mut cursors = self.session_cursor.lock()?;
        let cursor = cursors.entry(t.to_owned()).or_default();
        let from = *cursor;
        let (seen, pruned, last) = self.tenant_write(tenant, |tx| {
            let window: Vec<(i64, String)> = tx
                .query(
                    "SELECT pos, chain_id FROM lease_sessions WHERE pos > $1 AND tenant = $3 \
                     ORDER BY pos LIMIT $2 FOR UPDATE SKIP LOCKED",
                    &[&from, &limit(max_rows), &t],
                )?
                .iter()
                .map(|r| Ok((get(r, 0)?, get(r, 1)?)))
                .collect::<Result<_, AuditError>>()?;
            // The chains' rows `FOR SHARE`, so a renewal waits for this pass and the
            // classification holds until the delete.
            let chains: Vec<&str> = window.iter().map(|(_, c)| c.as_str()).collect();
            let rows: BTreeMap<String, LeaseRow> = tx
                .query(
                    "SELECT id, parent, expires_at, revoked_at, revoke_reason FROM leases \
                     WHERE id = ANY($1) AND tenant = $2 FOR SHARE",
                    &[&chains, &t],
                )?
                .iter()
                .map(|r| lease_row(r, 0).map(|(id, row)| (id.0, row)))
                .collect::<Result<_, _>>()?;
            let gone: Vec<i64> = window
                .iter()
                .filter(|(_, chain)| session_prunable(rows.get(chain), now, retention))
                .map(|(pos, _)| *pos)
                .collect();
            let pruned = tx.execute(
                "DELETE FROM lease_sessions WHERE pos = ANY($1) AND tenant = $2",
                &[&gone, &t],
            )?;
            Ok((window.len(), pruned, window.last().map(|(p, _)| *p)))
        })?;
        let wrapped = seen < max_rows;
        *cursor = match last {
            Some(pos) if !wrapped => pos,
            _ => 0,
        };
        Ok(SessionPrune {
            examined: seen as u64,
            pruned,
            wrapped,
        })
    }

    /// [`StoreRetention::prune_leases`](crate::StoreRetention::prune_leases), with the sweep's
    /// state read from and written back to the database in the pass's transaction.
    pub(super) fn prune_leases_pass(
        &self,
        tenant: &TenantId,
        now: OffsetDateTime,
        retention: time::Duration,
        max_rows: usize,
    ) -> Result<LeasePrune, AuditError> {
        let t = tenant.as_str();
        self.tenant_write(tenant, |tx| {
            // One pass per tenant at a time, across every handle. The tenant's state row is
            // made on its first pass.
            tx.execute(
                "INSERT INTO lease_prune_state (tenant) VALUES ($1) ON CONFLICT (tenant) DO NOTHING",
                &[&t],
            )?;
            let r = tx.query_one(
                "SELECT cursor, sweep FROM lease_prune_state WHERE tenant = $1 FOR UPDATE",
                &[&t],
            )?;
            let cursor: Option<i64> = get(&r, 0)?;
            let sweep: Option<String> = get(&r, 1)?;
            let sweep: Option<RunSweep> = sweep
                .map(|s| {
                    serde_json::from_str::<RunSweep>(&s).map(|mut s| {
                        s.restore_members();
                        s
                    })
                })
                .transpose()?;
            let mut state = LeasePruneState { cursor, sweep };
            let old_top = state.sweep.as_ref().and_then(|s| s.top().cloned());
            if let Some(top) = &old_top {
                // The run's top row, as every write to the run takes it; then whether a write
                // touched the run since the last pass.
                tx.query(
                    "SELECT 1 FROM leases WHERE id = $1 AND tenant = $2 FOR UPDATE",
                    &[&top.0, &t],
                )?;
                let tainted = tx
                    .query_opt(
                        "SELECT tainted FROM lease_prune_runs WHERE top = $1 AND tenant = $2",
                        &[&top.0, &t],
                    )?
                    .map(|r| get::<bool>(&r, 0))
                    .transpose()?
                    .unwrap_or(true);
                if tainted {
                    state.after_write(top);
                    if let Some(parent) = state.sweep.as_ref().and_then(|s| s.top_parent()).cloned()
                    {
                        // A walk abandoned by a write of the top's parent is the same.
                        let _ = state.before_revival(&parent);
                    }
                }
            }
            let pass = prune_pass(
                &mut PgPrune { tx: &mut *tx, t },
                &mut state,
                now,
                retention,
                max_rows,
            )?;
            let new_top = state.sweep.as_ref().and_then(|s| s.top().cloned());
            if let Some(top) = old_top.filter(|o| Some(o) != new_top.as_ref()) {
                tx.execute(
                    "DELETE FROM lease_prune_runs WHERE top = $1 AND tenant = $2",
                    &[&top.0, &t],
                )?;
            }
            if let Some(s) = &state.sweep {
                let top = new_top.as_ref().map(|n| n.0.as_str());
                let parent = s.top_parent().map(|p| p.0.as_str());
                // A top is a lease id, and ids are unique across tenants: the row is this
                // tenant's or new. Another tenant's row is kept as it is all the same
                // (`Tx::upsert`).
                tx.upsert(
                    "INSERT INTO lease_prune_runs (tenant, top, top_parent, deleting, tainted) \
                     VALUES ($4, $1, $2, $3, false) ON CONFLICT (top) DO NOTHING",
                    "UPDATE lease_prune_runs SET top_parent = $2, deleting = $3, tainted = false \
                     WHERE top = $1 AND tenant = $4",
                    &[&top, &parent, &s.deleting(), &t],
                )?;
            }
            let sweep = state
                .sweep
                .as_ref()
                .map(serde_json::to_string)
                .transpose()?;
            tx.execute(
                "UPDATE lease_prune_state SET cursor = $1, sweep = $2 WHERE tenant = $3",
                &[&state.cursor, &sweep, &t],
            )?;
            Ok(pass)
        })
    }
}

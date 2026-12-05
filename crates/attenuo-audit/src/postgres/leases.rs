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
//! deleting.

use std::collections::{BTreeMap, BTreeSet};

use attenuo_core::fingerprint::Fingerprint;
use attenuo_core::{LeaseId, TenantId};
use time::OffsetDateTime;
use tokio_postgres::Row;

use super::{fmt_time, get, limit, parse_time, End, PostgresLeaseStore, Tx, Writer};
use crate::approval::LeaseCnf;
use crate::budget::USAGE_KINDS;
use crate::error::AuditError;
use crate::lease::{
    ancestors_of, breadth_first, classify, prune_pass, revoked_ancestor, session_prunable,
    IssuedLease, LeasePrune, LeasePruneState, LeaseRow, LeaseSelector, LeaseStatus, LeaseSubtree,
    PruneOps, RunLabel, RunSweep, SelectorRevocation, SessionBinding, SessionPrune,
};
use crate::spans::{distinct_hashes, evictions, SpanHit, MAX_SEQS_PER_PROBE, MAX_SPANS_PER_RUN};
use crate::sqlite::SpanCountMismatch;
use crate::store::{LeaseRegistryIn, LeaseTreeIn, RunStateIn};

/// `lease` and its ancestors, nearest first, up to a root or a parent the store does not
/// know; a cycle stops at its first repeat.
const PATH_UP: &str =
    "WITH RECURSIVE up (id, parent, expires_at, revoked_at, revoke_reason, depth) AS ( \
         SELECT id, parent, expires_at, revoked_at, revoke_reason, 0 FROM leases WHERE id = $1 \
       UNION ALL \
         SELECT l.id, l.parent, l.expires_at, l.revoked_at, l.revoke_reason, up.depth + 1 \
         FROM leases l JOIN up ON l.id = up.parent \
     ) CYCLE id SET cyc USING trail \
     SELECT id, parent, expires_at, revoked_at, revoke_reason FROM up WHERE NOT cyc ORDER BY depth";

/// The ids of `$1` and every lease descended from it (`UNION`, so a cycle ends).
const SUBTREE: &str = "WITH RECURSIVE sub (id) AS ( \
         SELECT id FROM leases WHERE id = $1 \
       UNION \
         SELECT l.id FROM leases l JOIN sub ON l.parent = sub.id \
     ) SELECT id FROM sub";

/// A lease row: `id, parent, expires_at, revoked_at, revoke_reason` from column `at`.
fn lease_row(r: &Row, at: usize) -> Result<(LeaseId, LeaseRow), AuditError> {
    let id: String = get(r, at)?;
    let parent: Option<String> = get(r, at + 1)?;
    let expires_at: String = get(r, at + 2)?;
    let revoked_at: Option<String> = get(r, at + 3)?;
    Ok((
        LeaseId(id),
        LeaseRow {
            parent: parent.map(LeaseId),
            expires_at: parse_time(&expires_at)?,
            revoked_at: revoked_at.as_deref().map(parse_time).transpose()?,
            revoke_reason: get(r, at + 4)?,
        },
    ))
}

pub(super) fn get_row(tx: &mut Tx<'_>, lease: &LeaseId) -> Result<Option<LeaseRow>, AuditError> {
    tx.query_opt(
        "SELECT id, parent, expires_at, revoked_at, revoke_reason FROM leases WHERE id = $1",
        &[&lease.0],
    )?
    .map(|r| lease_row(&r, 0).map(|(_, row)| row))
    .transpose()
}

/// `lease` and its ancestors (see [`PATH_UP`]); empty for an unknown lease.
fn path_up(tx: &mut Tx<'_>, lease: &LeaseId) -> Result<Vec<(LeaseId, LeaseRow)>, AuditError> {
    tx.query(PATH_UP, &[&lease.0])?
        .iter()
        .map(|r| lease_row(r, 0))
        .collect()
}

/// The paths up from each of `starts`, read under a `FOR UPDATE` lock on the root of each
/// (locked in id order). A path is empty for an unknown lease.
pub(super) fn lock_roots(
    tx: &mut Tx<'_>,
    starts: &[&LeaseId],
) -> Result<Vec<Vec<(LeaseId, LeaseRow)>>, AuditError> {
    lock_roots_above(tx, starts, None)
}

/// [`lock_roots`], and with `new` an id the store does not know (a lease being registered),
/// the rows whose parent is `new` too: roots until `new` is stored.
fn lock_roots_above(
    tx: &mut Tx<'_>,
    starts: &[&LeaseId],
    new: Option<&LeaseId>,
) -> Result<Vec<Vec<(LeaseId, LeaseRow)>>, AuditError> {
    let mut locked: BTreeSet<String> = BTreeSet::new();
    for _ in 0..16 {
        let paths = starts
            .iter()
            .map(|s| path_up(tx, s))
            .collect::<Result<Vec<_>, _>>()?;
        let mut roots: BTreeSet<String> = paths
            .iter()
            .filter_map(|p| p.last().map(|(id, _)| id.0.clone()))
            .collect();
        if let Some(new) = new {
            if path_up(tx, new)?.is_empty() {
                for r in tx.query("SELECT id FROM leases WHERE parent = $1", &[&new.0])? {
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
            "SELECT id FROM leases WHERE id = ANY($1) ORDER BY id FOR UPDATE",
            &[&wanted],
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
    path: &[String],
    revived: Option<&LeaseId>,
) -> Result<(), AuditError> {
    let revived_id = revived.map(|l| l.0.as_str());
    let rows = tx.query(
        "SELECT top, deleting FROM lease_prune_runs \
         WHERE top = ANY($1) OR ($2::text IS NOT NULL AND top_parent = $2) FOR UPDATE",
        &[&path, &revived_id],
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
            "UPDATE lease_prune_runs SET tainted = true WHERE top = ANY($1)",
            &[&walked],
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
fn known(tx: &mut Tx<'_>, lease: &LeaseId) -> Result<(), AuditError> {
    match tx.query_opt(
        "SELECT 1 FROM leases WHERE id = $1 FOR KEY SHARE",
        &[&lease.0],
    )? {
        Some(_) => Ok(()),
        None => Err(AuditError::UnknownLease(lease.0.clone())),
    }
}

fn binding_of(tx: &mut Tx<'_>, lease: &LeaseId) -> Result<Option<String>, AuditError> {
    tx.query_opt(
        "SELECT binding FROM lease_bindings WHERE id = $1",
        &[&lease.0],
    )?
    .map(|r| get(&r, 0))
    .transpose()
}

fn resources_of(tx: &mut Tx<'_>, lease: &LeaseId) -> Result<Vec<String>, AuditError> {
    let have: Option<String> = tx
        .query_opt(
            "SELECT resources FROM lease_resources WHERE id = $1",
            &[&lease.0],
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

fn cnf_of(tx: &mut Tx<'_>, lease: &LeaseId) -> Result<LeaseCnf, AuditError> {
    let have = tx.query_opt(
        "SELECT member, thumbprint FROM lease_cnf WHERE id = $1",
        &[&lease.0],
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

type User = (Option<String>, String);

fn user_of(tx: &mut Tx<'_>, lease: &LeaseId) -> Result<Option<User>, AuditError> {
    tx.query_opt(
        "SELECT issuer, subject FROM lease_subjects WHERE id = $1",
        &[&lease.0],
    )?
    .map(|r| Ok((get(&r, 0)?, get(&r, 1)?)))
    .transpose()
}

/// The write-once write of `bind`, for a lease known to exist: insert unless a row is there
/// (a concurrent insert of the same key is waited for), then compare with what is stored.
fn bind_in(tx: &mut Tx<'_>, lease: &LeaseId, binding: &str) -> Result<(), AuditError> {
    tx.execute(
        "INSERT INTO lease_bindings (id, binding) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING",
        &[&lease.0, &binding],
    )?;
    match binding_of(tx, lease)? {
        Some(b) if b == binding => Ok(()),
        _ => Err(AuditError::BindingConflict(lease.0.clone())),
    }
}

fn resources_in(tx: &mut Tx<'_>, lease: &LeaseId, resources: &[String]) -> Result<(), AuditError> {
    if resources.is_empty() {
        return Ok(());
    }
    let json = serde_json::to_string(resources)
        .map_err(|e| AuditError::Storage(format!("resources: {e}")))?;
    tx.execute(
        "INSERT INTO lease_resources (id, resources) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING",
        &[&lease.0, &json],
    )?;
    let have: Option<String> = tx
        .query_opt(
            "SELECT resources FROM lease_resources WHERE id = $1",
            &[&lease.0],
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
    lease: &LeaseId,
    cnf: Option<&attenuo_token::Confirmation>,
) -> Result<(), AuditError> {
    let (member, thumbprint) = match cnf {
        Some(c) => (Some(c.member()), Some(c.value())),
        None => (None, None),
    };
    tx.execute(
        "INSERT INTO lease_cnf (id, member, thumbprint) VALUES ($1, $2, $3) \
         ON CONFLICT (id) DO NOTHING",
        &[&lease.0, &member, &thumbprint],
    )?;
    let have = tx
        .query_one(
            "SELECT member, thumbprint FROM lease_cnf WHERE id = $1",
            &[&lease.0],
        )
        .and_then(|r| Ok((get::<Option<String>>(&r, 0)?, get::<Option<String>>(&r, 1)?)))?;
    if have.0.as_deref() == member && have.1.as_deref() == thumbprint {
        Ok(())
    } else {
        Err(AuditError::BindingConflict(lease.0.clone()))
    }
}

/// The write-once write of `record_subject` (`issuer` `None`: a recorded issuer is kept and
/// not compared) or `record_originating_user`.
fn user_in(
    tx: &mut Tx<'_>,
    lease: &LeaseId,
    issuer: Option<&str>,
    subject: &str,
) -> Result<(), AuditError> {
    tx.execute(
        "INSERT INTO lease_subjects (id, subject, issuer) VALUES ($1, $2, $3) \
         ON CONFLICT (id) DO NOTHING",
        &[&lease.0, &subject, &issuer],
    )?;
    match user_of(tx, lease)? {
        // A row without an issuer (from before issuers were kept) accepts the same subject
        // and stays as it is.
        Some((i, s))
            if s == subject && (issuer.is_none() || i.is_none() || i.as_deref() == issuer) =>
        {
            Ok(())
        }
        _ => Err(AuditError::BindingConflict(lease.0.clone())),
    }
}

/// The unrevoked leases of the subtree of `lease`.
fn unrevoked_subtree(tx: &mut Tx<'_>, lease: &LeaseId) -> Result<Vec<LeaseId>, AuditError> {
    tx.query(
        "WITH RECURSIVE sub (id) AS ( \
             SELECT id FROM leases WHERE id = $1 \
           UNION \
             SELECT l.id FROM leases l JOIN sub ON l.parent = sub.id \
         ) SELECT l.id FROM leases l JOIN sub ON sub.id = l.id WHERE l.revoked_at IS NULL",
        &[&lease.0],
    )?
    .iter()
    .map(|r| get::<String>(r, 0).map(LeaseId))
    .collect()
}

fn chain_matches(tx: &mut Tx<'_>, root: &LeaseId) -> Result<Vec<LeaseId>, AuditError> {
    match get_row(tx, root)? {
        Some(row) if row.parent.is_none() => unrevoked_subtree(tx, root),
        _ => Ok(Vec::new()),
    }
}

fn sessions_of(tx: &mut Tx<'_>, session: &str) -> Result<Vec<SessionBinding>, AuditError> {
    tx.query(
        "SELECT server, chain_id, bound_at FROM lease_sessions WHERE session = $1 ORDER BY server",
        &[&session],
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

/// The unrevoked leases `selector` names.
fn matches(tx: &mut Tx<'_>, selector: &LeaseSelector) -> Result<Vec<LeaseId>, AuditError> {
    match selector {
        LeaseSelector::Subject(subject) => tx
            .query(
                "SELECT l.id FROM lease_subjects s JOIN leases l ON l.id = s.id \
                 WHERE s.subject = $1 AND l.revoked_at IS NULL ORDER BY l.id",
                &[subject],
            )?
            .iter()
            .map(|r| get::<String>(r, 0).map(LeaseId))
            .collect(),
        LeaseSelector::Chain(root) => chain_matches(tx, root),
        LeaseSelector::Session(session) => {
            let mut out = Vec::new();
            for b in sessions_of(tx, session)? {
                out.extend(chain_matches(tx, &b.chain_id)?);
            }
            Ok(out)
        }
    }
}

/// What `selector` matches and every lease a revocation would change.
fn selected(tx: &mut Tx<'_>, selector: &LeaseSelector) -> Result<SelectorRevocation, AuditError> {
    let matched = matches(tx, selector)?;
    let mut cascade = Vec::new();
    for m in &matched {
        cascade.extend(unrevoked_subtree(tx, m)?);
    }
    Ok(SelectorRevocation::from_parts(matched, cascade))
}

/// The writes of a revocation of `lease`: its unrevoked subtree marked revoked, the runs' span
/// indexes and run usage ended. Returns how many leases changed. The caller holds the root's
/// lock.
fn revoke_subtree(
    tx: &mut Tx<'_>,
    lease: &LeaseId,
    reason: &str,
    now: OffsetDateTime,
) -> Result<u64, AuditError> {
    let sub: Vec<String> = tx
        .query(SUBTREE, &[&lease.0])?
        .iter()
        .map(|r| get(r, 0))
        .collect::<Result<_, _>>()?;
    let now = fmt_time(now)?;
    let changed = tx
        .query(
            "UPDATE leases SET revoked_at = $2, revoke_reason = $3 \
             WHERE id = ANY($1) AND revoked_at IS NULL RETURNING id",
            &[&sub, &now, &reason],
        )?
        .len() as u64;
    // A revoked run's span index ends with it, and its count (chain ids are root leases).
    tx.execute("DELETE FROM run_spans WHERE chain_id = ANY($1)", &[&sub])?;
    tx.execute(
        "DELETE FROM run_span_counts WHERE chain_id = ANY($1)",
        &[&sub],
    )?;
    // And its run usage; token-limit counters stay readable.
    let usage: Vec<&str> = USAGE_KINDS.to_vec();
    tx.execute(
        "DELETE FROM budget_counters WHERE kind = ANY($2) AND lease = ANY($1)",
        &[&sub, &usage],
    )?;
    tx.execute(
        "DELETE FROM budget_charges WHERE kind = ANY($2) AND lease = ANY($1)",
        &[&sub, &usage],
    )?;
    Ok(changed)
}

/// The locks of a registration of `lease` under `parent` (see the module docs): the advisory
/// locks of both ids, then the roots' rows, the rows below `lease` included when it is new.
/// Returns the path of `parent` read under them, after the prune guard.
fn register_locks(
    tx: &mut Tx<'_>,
    lease: &LeaseId,
    parent: Option<&LeaseId>,
) -> Result<Vec<(LeaseId, LeaseRow)>, AuditError> {
    let mut ids_locked = vec![("lease", vec![lease.0.as_str()])];
    ids_locked.extend(parent.map(|p| ("lease", vec![p.0.as_str()])));
    tx.lock_keys(ids_locked)?;
    let mut starts = vec![lease];
    starts.extend(parent);
    let paths = lock_roots_above(tx, &starts, Some(lease))?;
    let parent_path = paths.get(1).cloned().unwrap_or_default();
    // The lease's run as it is (a lease registered again) and the run it joins.
    let mut guard: Vec<String> = ids(&paths[0]);
    guard.push(lease.0.clone());
    guard.extend(ids(&parent_path));
    guard.sort();
    guard.dedup();
    prune_guard(tx, &guard, Some(lease))?;
    Ok(parent_path)
}

/// The issue of `issued`, in the method's transaction. With `subject_lock`, the subject lock
/// is taken whatever the parent; without, only when no ancestor is known. `None` (and a
/// rollback) when it was not taken and the parent's tree is gone under the locks: the caller
/// runs it again with the lock.
fn issue_in(
    tx: &mut Tx<'_>,
    issued: &IssuedLease,
    expires: &str,
    subject_lock: bool,
) -> Result<End<Option<()>>, AuditError> {
    let lease = &issued.lease;
    let parent = issued.parent.as_ref();
    let parent_id = parent.map(|p| p.0.as_str());
    // An issue with no known ancestor (a run's root) takes the subject lock before any row
    // lock, as a revocation by user does; a child is covered by the root-row lock its
    // ancestor check takes.
    let has_ancestor = match parent {
        Some(p) if !subject_lock => !path_up(tx, p)?.is_empty(),
        _ => false,
    };
    if !has_ancestor {
        tx.lock_keys([("subject", vec![issued.subject.as_str()])])?;
    }
    let path = register_locks(tx, lease, parent)?;
    if has_ancestor && path.is_empty() {
        return Ok(End::Rollback(None));
    }
    refuse_revoked_ancestor(parent, &path)?;
    // A lease id is issued once: the same issue again is a no-op, anything else on a known
    // id is refused. `ON CONFLICT DO NOTHING` waits for a concurrent insert of the same id,
    // which is then compared like any known lease.
    let inserted = tx.execute(
        "INSERT INTO leases (id, parent, expires_at) VALUES ($1, $2, $3) \
         ON CONFLICT (id) DO NOTHING",
        &[&lease.0, &parent_id, &expires],
    )?;
    if inserted == 0 {
        let row = get_row(tx, lease)?;
        let same = match row {
            Some(row) => {
                row.parent == issued.parent
                    && row.expires_at == parse_time(expires)?
                    && binding_of(tx, lease)?.as_deref() == Some(issued.binding.as_str())
                    && resources_of(tx, lease)? == issued.resources
                    && cnf_of(tx, lease)? == LeaseCnf::Recorded(issued.cnf.clone())
                    && user_of(tx, lease)?
                        == Some((Some(issued.issuer.clone()), issued.subject.clone()))
            }
            None => false,
        };
        return if same {
            Ok(End::Commit(Some(())))
        } else {
            Err(AuditError::BindingConflict(lease.0.clone()))
        };
    }
    resources_in(tx, lease, &issued.resources)?;
    cnf_in(tx, lease, issued.cnf.as_ref())?;
    user_in(tx, lease, Some(&issued.issuer), &issued.subject)?;
    bind_in(tx, lease, &issued.binding)?;
    Ok(End::Commit(Some(())))
}

impl LeaseRegistryIn for PostgresLeaseStore {
    fn register(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        parent: Option<&LeaseId>,
        expires_at: OffsetDateTime,
    ) -> Result<(), AuditError> {
        super::default_only(tenant)?;
        let expires = fmt_time(expires_at)?;
        let parent_id = parent.map(|p| p.0.as_str());
        self.write(|tx| {
            let path = register_locks(tx, lease, parent)?;
            refuse_revoked_ancestor(parent, &path)?;
            // Never clears a revocation.
            tx.execute(
                "INSERT INTO leases (id, parent, expires_at) VALUES ($1, $2, $3) \
                 ON CONFLICT (id) DO UPDATE SET parent = excluded.parent, \
                 expires_at = excluded.expires_at",
                &[&lease.0, &parent_id, &expires],
            )?;
            Ok(())
        })
    }

    fn register_issued(&self, tenant: &TenantId, issued: &IssuedLease) -> Result<(), AuditError> {
        super::default_only(tenant)?;
        register_issued_on(self, issued)
    }

    fn revoke(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<u64, AuditError> {
        super::default_only(tenant)?;
        revoke_on(self, lease, reason, now)
    }

    fn renew(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        new_expires_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<(), AuditError> {
        super::default_only(tenant)?;
        renew_on(self, lease, new_expires_at, now)
    }

    fn is_active(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        now: OffsetDateTime,
    ) -> Result<bool, AuditError> {
        super::default_only(tenant)?;
        // A fenced read (plan section 2): from PR 7 a node that is no longer the leader
        // answers no lease check.
        self.fenced_snapshot(|tx| Ok(get_row(tx, lease)?.is_some_and(|r| r.is_active(now))))
    }

    fn bind(&self, tenant: &TenantId, lease: &LeaseId, binding: &str) -> Result<(), AuditError> {
        super::default_only(tenant)?;
        self.write(|tx| {
            known(tx, lease)?;
            bind_in(tx, lease, binding)
        })
    }

    fn binding(&self, tenant: &TenantId, lease: &LeaseId) -> Result<Option<String>, AuditError> {
        super::default_only(tenant)?;
        self.read(|tx| binding_of(tx, lease))
    }

    fn record_resources(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        resources: &[String],
    ) -> Result<(), AuditError> {
        super::default_only(tenant)?;
        if resources.is_empty() {
            return Ok(());
        }
        self.write(|tx| {
            known(tx, lease)?;
            resources_in(tx, lease, resources)
        })
    }

    fn resources(&self, tenant: &TenantId, lease: &LeaseId) -> Result<Vec<String>, AuditError> {
        super::default_only(tenant)?;
        self.read(|tx| resources_of(tx, lease))
    }

    fn record_cnf(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        cnf: Option<&attenuo_token::Confirmation>,
    ) -> Result<(), AuditError> {
        super::default_only(tenant)?;
        crate::approval::check_cnf(cnf)?;
        self.write(|tx| {
            known(tx, lease)?;
            cnf_in(tx, lease, cnf)
        })
    }

    fn lease_cnf(&self, tenant: &TenantId, lease: &LeaseId) -> Result<LeaseCnf, AuditError> {
        super::default_only(tenant)?;
        self.read(|tx| cnf_of(tx, lease))
    }

    fn record_subject(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        subject: &str,
    ) -> Result<(), AuditError> {
        super::default_only(tenant)?;
        self.write(|tx| {
            known(tx, lease)?;
            user_in(tx, lease, None, subject)
        })
    }

    fn record_originating_user(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
        issuer: &str,
        subject: &str,
    ) -> Result<(), AuditError> {
        super::default_only(tenant)?;
        self.write(|tx| {
            known(tx, lease)?;
            user_in(tx, lease, Some(issuer), subject)
        })
    }

    fn originating_user(
        &self,
        tenant: &TenantId,
        lease: &LeaseId,
    ) -> Result<Option<(String, String)>, AuditError> {
        super::default_only(tenant)?;
        let user = self.read(|tx| user_of(tx, lease))?;
        Ok(user.and_then(|(issuer, subject)| Some((issuer?, subject))))
    }

    fn subject(&self, tenant: &TenantId, lease: &LeaseId) -> Result<Option<String>, AuditError> {
        super::default_only(tenant)?;
        Ok(self.read(|tx| user_of(tx, lease))?.map(|(_, s)| s))
    }

    fn subjects(
        &self,
        tenant: &TenantId,
        leases: &[&LeaseId],
    ) -> Result<BTreeMap<LeaseId, String>, AuditError> {
        super::default_only(tenant)?;
        let wanted: Vec<&str> = leases.iter().map(|l| l.0.as_str()).collect();
        self.read(|tx| {
            tx.query(
                "SELECT id, subject FROM lease_subjects WHERE id = ANY($1)",
                &[&wanted],
            )?
            .iter()
            .map(|r| Ok((LeaseId(get(r, 0)?), get(r, 1)?)))
            .collect()
        })
    }

    fn preview_selected(
        &self,
        tenant: &TenantId,
        selector: &LeaseSelector,
    ) -> Result<SelectorRevocation, AuditError> {
        super::default_only(tenant)?;
        self.fenced_snapshot(|tx| selected(tx, selector))
    }

    fn revoke_selected(
        &self,
        tenant: &TenantId,
        selector: &LeaseSelector,
        reason: &str,
        now: OffsetDateTime,
    ) -> Result<SelectorRevocation, AuditError> {
        super::default_only(tenant)?;
        revoke_selected_on(self, selector, reason, now)
    }

    fn check_all(
        &self,
        tenant: &TenantId,
        leases: &[&LeaseId],
        now: OffsetDateTime,
    ) -> Result<LeaseStatus, AuditError> {
        super::default_only(tenant)?;
        let wanted: Vec<&str> = leases.iter().map(|l| l.0.as_str()).collect();
        // Behind the fence: the lease check of a node that is no longer the leader must fail
        // (ADR-0037 section 11).
        let rows = self.fenced_snapshot(|tx| {
            tx.query(
                "SELECT id, parent, expires_at, revoked_at, revoke_reason FROM leases \
                 WHERE id = ANY($1)",
                &[&wanted],
            )?
            .iter()
            .map(|r| lease_row(r, 0))
            .collect::<Result<Vec<_>, _>>()
        })?;
        classify(leases, now, |id| {
            Ok(rows
                .iter()
                .find(|(r, _)| r == id)
                .map(|(_, row)| row.clone()))
        })
    }
}

/// [`RunState::add_label`] through `w`.
pub(super) fn add_label_on(
    w: &impl Writer,
    chain_id: &LeaseId,
    label: &RunLabel,
) -> Result<(), AuditError> {
    let at = fmt_time(label.at)?;
    w.run(|tx| {
        known(tx, chain_id)?;
        let seq = i64::try_from(label.seq)
            .map_err(|_| AuditError::Storage(format!("label seq {} out of range", label.seq)))?;
        // One row per source: the label with the smallest seq wins.
        tx.execute(
            "INSERT INTO run_labels (chain_id, source, decision_id, seq, at) \
             VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (chain_id, source) DO UPDATE SET \
               decision_id = excluded.decision_id, seq = excluded.seq, at = excluded.at \
             WHERE excluded.seq < run_labels.seq",
            &[&chain_id.0, &label.source, &label.decision_id, &seq, &at],
        )?;
        Ok(())
    })
}

impl PostgresLeaseStore {
    /// [`RunState::add_spans`] through `w`.
    pub(super) fn add_spans_on(
        &self,
        w: &impl Writer,
        chain_id: &LeaseId,
        seq: u64,
        spans: &[Fingerprint],
    ) -> Result<(), AuditError> {
        let seq = i64::try_from(seq)
            .map_err(|_| AuditError::Storage(format!("span seq {seq} out of range")))?;
        let mut hashes = distinct_hashes(&self.span_key, spans);
        hashes.truncate(MAX_SPANS_PER_RUN);
        let hashes: Vec<Vec<u8>> = hashes.iter().map(|h| h.to_vec()).collect();
        w.run(|tx| {
            // The run's root row, as every write to the run takes it.
            if tx
                .query_opt(
                    "SELECT 1 FROM leases WHERE id = $1 FOR UPDATE",
                    &[&chain_id.0],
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
                    "SELECT spans FROM run_span_counts WHERE chain_id = $1",
                    &[&chain_id.0],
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
                        "SELECT seq, count(*) FROM run_spans WHERE chain_id = $1 \
                         GROUP BY seq ORDER BY seq",
                        &[&chain_id.0],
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
            gone.push(seq);
            let deleted = tx.execute(
                "DELETE FROM run_spans WHERE seq = ANY($2) AND chain_id = $1",
                &[&chain_id.0, &gone],
            )?;
            if deleted > total {
                let counted: i64 = get(
                    &tx.query_one(
                        "SELECT count(*) FROM run_spans WHERE chain_id = $1",
                        &[&chain_id.0],
                    )?,
                    0,
                )?;
                tracing::error!(
                    chain_id = %chain_id.0,
                    recorded = total,
                    "span count of a run is lower than the rows deleted; recounted"
                );
                total = u64::try_from(counted).unwrap_or(0) + deleted;
            }
            let inserted = tx.execute(
                "INSERT INTO run_spans (chain_id, hash, seq) \
                 SELECT $1, h, $3 FROM unnest($2::bytea[]) AS h ON CONFLICT DO NOTHING",
                &[&chain_id.0, &hashes, &seq],
            )?;
            let now = super::big(total - deleted + inserted, "span count")?;
            tx.execute(
                "INSERT INTO run_span_counts (chain_id, spans) VALUES ($1, $2) \
                 ON CONFLICT (chain_id) DO UPDATE SET spans = excluded.spans",
                &[&chain_id.0, &now],
            )?;
            Ok(())
        })
    }
}

/// [`LeaseRegistry::register_issued`] through `w`.
pub(super) fn register_issued_on(w: &impl Writer, issued: &IssuedLease) -> Result<(), AuditError> {
    crate::approval::check_cnf(issued.cnf.as_ref())?;
    let expires = fmt_time(issued.expires_at)?;
    // Run again with the subject lock when the parent's tree went away (a prune) between
    // the first read and the locks: the lease is then a run's root after all.
    for subject_lock in [false, true] {
        if let Some(()) = w.run_with(|tx| issue_in(tx, issued, &expires, subject_lock))? {
            return Ok(());
        }
    }
    Err(AuditError::Storage(format!(
        "the tree of lease `{}` kept changing while it was issued",
        issued.lease.0
    )))
}

/// [`LeaseRegistry::revoke`] through `w`.
pub(super) fn revoke_on(
    w: &impl Writer,
    lease: &LeaseId,
    reason: &str,
    now: OffsetDateTime,
) -> Result<u64, AuditError> {
    w.run(|tx| revoke_in(tx, lease, reason, now))
}

/// [`LeaseRegistry::revoke_selected`] through `w`.
pub(super) fn revoke_selected_on(
    w: &impl Writer,
    selector: &LeaseSelector,
    reason: &str,
    now: OffsetDateTime,
) -> Result<SelectorRevocation, AuditError> {
    w.run(|tx| revoke_selected_in(tx, selector, reason, now))
}

/// [`LeaseRegistry::renew`] through `w`.
pub(super) fn renew_on(
    w: &impl Writer,
    lease: &LeaseId,
    new_expires_at: OffsetDateTime,
    _now: OffsetDateTime,
) -> Result<(), AuditError> {
    let expires = fmt_time(new_expires_at)?;
    w.run(|tx| {
        let path = lock_roots(tx, &[lease])?.swap_remove(0);
        let Some((_, row)) = path.first() else {
            return Err(AuditError::UnknownLease(lease.0.clone()));
        };
        let revoked = row.revoked_at.is_some();
        prune_guard(tx, &ids(&path), Some(lease))?;
        if revoked {
            return Err(AuditError::LeaseRevoked(lease.0.clone()));
        }
        let renewed = tx.execute(
            "UPDATE leases SET expires_at = $2 WHERE id = $1 AND revoked_at IS NULL",
            &[&lease.0, &expires],
        )?;
        if renewed == 0 {
            // Revoked (or gone) after the read: never answered as renewed.
            return Err(match get_row(tx, lease)? {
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
    lease: &LeaseId,
    reason: &str,
    now: OffsetDateTime,
) -> Result<u64, AuditError> {
    let path = lock_roots(tx, &[lease])?.swap_remove(0);
    if path.is_empty() {
        return Err(AuditError::UnknownLease(lease.0.clone()));
    }
    prune_guard(tx, &ids(&path), None)?;
    revoke_subtree(tx, lease, reason, now)
}

/// [`LeaseRegistry::revoke_selected`] in the caller's write transaction.
pub(super) fn revoke_selected_in(
    tx: &mut Tx<'_>,
    selector: &LeaseSelector,
    reason: &str,
    now: OffsetDateTime,
) -> Result<SelectorRevocation, AuditError> {
    if let LeaseSelector::Subject(subject) = selector {
        tx.lock_keys([("subject", vec![subject.as_str()])])?;
    }
    // Lock the roots of what the selector names now, then read it again under the locks: a
    // register in one of these trees has committed or waits.
    let first = matches(tx, selector)?;
    let starts: Vec<&LeaseId> = first.iter().collect();
    let paths = lock_roots(tx, &starts)?;
    let out = selected(tx, selector)?;
    let mut guard: Vec<String> = paths.iter().flat_map(|p| ids(p)).collect();
    guard.extend(out.revoked.iter().map(|l| l.0.clone()));
    guard.sort();
    guard.dedup();
    prune_guard(tx, &guard, None)?;
    for m in &out.matched {
        revoke_subtree(tx, m, reason, now)?;
    }
    Ok(out)
}

impl LeaseTreeIn for PostgresLeaseStore {
    fn get(&self, tenant: &TenantId, lease: &LeaseId) -> Result<Option<LeaseRow>, AuditError> {
        super::default_only(tenant)?;
        self.fenced_snapshot(|tx| get_row(tx, lease))
    }

    fn parents(
        &self,
        tenant: &TenantId,
        leases: &[&LeaseId],
    ) -> Result<BTreeMap<LeaseId, Option<LeaseId>>, AuditError> {
        super::default_only(tenant)?;
        let mut out = BTreeMap::new();
        // One query per chunk, each on its own, so a long list holds nothing back.
        for chunk in leases.chunks(1000) {
            let wanted: Vec<&str> = chunk.iter().map(|l| l.0.as_str()).collect();
            let rows = self.fenced_snapshot(|tx| {
                tx.query(
                    "SELECT id, parent FROM leases WHERE id = ANY($1)",
                    &[&wanted],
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
        super::default_only(tenant)?;
        self.fenced_snapshot(|tx| {
            let Some(row) = get_row(tx, lease)? else {
                return Ok(None);
            };
            let would_revoke = unrevoked_subtree(tx, lease)?.len() as u64;
            let max_nodes = max_nodes.max(1);
            let fetch = limit(max_nodes.saturating_add(1));
            let found = tx
                .query(
                    "WITH RECURSIVE sub (id) AS ( \
                         SELECT id FROM leases WHERE id = $1 \
                       UNION \
                         SELECT l.id FROM leases l JOIN sub ON l.parent = sub.id \
                     ) SELECT l.id, l.parent, l.expires_at, l.revoked_at, l.revoke_reason \
                     FROM leases l JOIN (SELECT id FROM sub LIMIT $2) s ON s.id = l.id",
                    &[&lease.0, &fetch],
                )?
                .iter()
                .map(|r| lease_row(r, 0))
                .collect::<Result<Vec<_>, _>>()?;
            let truncated = found.len() > max_nodes;
            let mut nodes = breadth_first(lease, found);
            nodes.truncate(max_nodes);
            let ancestors = ancestors_of(lease, &row, |id| get_row(tx, id))?;
            Ok(Some(LeaseSubtree {
                nodes,
                ancestors,
                would_revoke,
                truncated,
            }))
        })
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
        super::default_only(tenant)?;
        let at = fmt_time(now)?;
        self.write(|tx| {
            known(tx, chain_id)?;
            let n = tx.execute(
                "INSERT INTO lease_sessions (session, server, chain_id, bound_at) \
                 VALUES ($1, $2, $3, $4) ON CONFLICT (session, server) DO NOTHING",
                &[&session, &server, &chain_id.0, &at],
            )?;
            Ok(n == 1)
        })
    }

    fn sessions(
        &self,
        tenant: &TenantId,
        session: &str,
    ) -> Result<Vec<SessionBinding>, AuditError> {
        super::default_only(tenant)?;
        self.fenced_snapshot(|tx| sessions_of(tx, session))
    }

    fn add_label(
        &self,
        tenant: &TenantId,
        chain_id: &LeaseId,
        label: &RunLabel,
    ) -> Result<(), AuditError> {
        super::default_only(tenant)?;
        add_label_on(self, chain_id, label)
    }

    fn labels(&self, tenant: &TenantId, chain_id: &LeaseId) -> Result<Vec<RunLabel>, AuditError> {
        super::default_only(tenant)?;
        self.fenced_snapshot(|tx| {
            tx.query(
                "SELECT source, decision_id, seq, at FROM run_labels WHERE chain_id = $1 \
                 ORDER BY seq",
                &[&chain_id.0],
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
        super::default_only(tenant)?;
        self.add_spans_on(self, chain_id, seq, spans)
    }

    fn find_spans(
        &self,
        tenant: &TenantId,
        chain_id: &LeaseId,
        probes: &[Fingerprint],
    ) -> Result<Vec<SpanHit>, AuditError> {
        super::default_only(tenant)?;
        let hashes: Vec<Vec<u8>> = probes
            .iter()
            .map(|f| self.span_key.hash(f).to_vec())
            .collect();
        let per = limit(MAX_SEQS_PER_PROBE);
        self.fenced_snapshot(|tx| {
            tx.query(
                "SELECT p.i, s.seq FROM unnest($2::bytea[]) WITH ORDINALITY AS p (h, i) \
                 CROSS JOIN LATERAL ( \
                     SELECT seq FROM run_spans WHERE chain_id = $1 AND hash = p.h \
                     ORDER BY seq LIMIT $3 \
                 ) s ORDER BY p.i, s.seq",
                &[&chain_id.0, &hashes, &per],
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
        super::default_only(tenant)?;
        self.fenced_snapshot(|tx| {
            tx.query(
                "SELECT coalesce(c.chain_id, r.chain_id), coalesce(r.n, 0), c.spans \
                 FROM run_span_counts c \
                 FULL JOIN (SELECT chain_id, count(*) AS n FROM run_spans GROUP BY chain_id) r \
                   ON r.chain_id = c.chain_id \
                 WHERE coalesce(r.n, 0) <> coalesce(c.spans, 0) OR c.spans < 0 \
                 ORDER BY 1",
                &[],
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
                 (SELECT 1 FROM leases p WHERE p.id = l.parent)), l.parent, l.expires_at, \
                 l.revoked_at FROM leases l WHERE l.pos > $1 ORDER BY l.pos LIMIT $2 \
                 FOR UPDATE OF l SKIP LOCKED",
                &[&after, &limit],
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
                 EXISTS (SELECT 1 FROM leases c WHERE c.parent = l.id) \
                 FROM leases l WHERE l.parent = $1 \
                 AND l.pos > coalesce((SELECT pos FROM leases WHERE id = $2), 0) \
                 ORDER BY l.pos LIMIT $3",
                &[&parent.0, &after, &limit],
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
        get_row(self.tx, lease)
    }

    fn delete(&mut self, lease: &LeaseId) -> Result<bool, AuditError> {
        // Everything keyed by the lease first, the lease row last.
        for sql in [
            "DELETE FROM lease_subjects WHERE id = $1",
            "DELETE FROM lease_bindings WHERE id = $1",
            "DELETE FROM lease_sessions WHERE chain_id = $1",
            "DELETE FROM hop_limits WHERE lease = $1",
            "DELETE FROM lease_resources WHERE id = $1",
            "DELETE FROM lease_cnf WHERE id = $1",
            "DELETE FROM run_labels WHERE chain_id = $1",
            "DELETE FROM run_spans WHERE chain_id = $1",
            "DELETE FROM run_span_counts WHERE chain_id = $1",
        ] {
            self.tx.execute(sql, &[&lease.0])?;
        }
        Ok(self
            .tx
            .execute("DELETE FROM leases WHERE id = $1", &[&lease.0])?
            > 0)
    }
}

impl PostgresLeaseStore {
    /// [`StoreRetention::prune_sessions`](crate::StoreRetention::prune_sessions).
    pub(super) fn prune_sessions_pass(
        &self,
        now: OffsetDateTime,
        retention: time::Duration,
        max_rows: usize,
    ) -> Result<SessionPrune, AuditError> {
        let max_rows = max_rows.max(1);
        let mut cursor = self.session_cursor.lock()?;
        let from = *cursor;
        let (seen, pruned, last) = self.write(|tx| {
            let window: Vec<(i64, String)> = tx
                .query(
                    "SELECT pos, chain_id FROM lease_sessions WHERE pos > $1 ORDER BY pos \
                     LIMIT $2 FOR UPDATE SKIP LOCKED",
                    &[&from, &limit(max_rows)],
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
                     WHERE id = ANY($1) FOR SHARE",
                    &[&chains],
                )?
                .iter()
                .map(|r| lease_row(r, 0).map(|(id, row)| (id.0, row)))
                .collect::<Result<_, _>>()?;
            let gone: Vec<i64> = window
                .iter()
                .filter(|(_, chain)| session_prunable(rows.get(chain), now, retention))
                .map(|(pos, _)| *pos)
                .collect();
            let pruned = tx.execute("DELETE FROM lease_sessions WHERE pos = ANY($1)", &[&gone])?;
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
        now: OffsetDateTime,
        retention: time::Duration,
        max_rows: usize,
    ) -> Result<LeasePrune, AuditError> {
        self.write(|tx| {
            // One pass at a time, across every handle.
            let r = tx.query_one(
                "SELECT cursor, sweep FROM lease_prune_state WHERE id = 1 FOR UPDATE",
                &[],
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
                tx.query("SELECT 1 FROM leases WHERE id = $1 FOR UPDATE", &[&top.0])?;
                let tainted = tx
                    .query_opt(
                        "SELECT tainted FROM lease_prune_runs WHERE top = $1",
                        &[&top.0],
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
                &mut PgPrune { tx: &mut *tx },
                &mut state,
                now,
                retention,
                max_rows,
            )?;
            let new_top = state.sweep.as_ref().and_then(|s| s.top().cloned());
            if let Some(top) = old_top.filter(|t| Some(t) != new_top.as_ref()) {
                tx.execute("DELETE FROM lease_prune_runs WHERE top = $1", &[&top.0])?;
            }
            if let Some(s) = &state.sweep {
                let top = new_top.as_ref().map(|t| t.0.as_str());
                let parent = s.top_parent().map(|p| p.0.as_str());
                tx.execute(
                    "INSERT INTO lease_prune_runs (top, top_parent, deleting, tainted) \
                     VALUES ($1, $2, $3, false) ON CONFLICT (top) DO UPDATE SET \
                     top_parent = excluded.top_parent, deleting = excluded.deleting, \
                     tainted = false",
                    &[&top, &parent, &s.deleting()],
                )?;
            }
            let sweep = state
                .sweep
                .as_ref()
                .map(serde_json::to_string)
                .transpose()?;
            tx.execute(
                "UPDATE lease_prune_state SET cursor = $1, sweep = $2 WHERE id = 1",
                &[&state.cursor, &sweep],
            )?;
            Ok(pass)
        })
    }
}

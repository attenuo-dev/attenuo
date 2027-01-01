//! What a Postgres audit handle trusts (ADR-0037 section 8): a checkpoint or a prune anchor
//! counts only when its signature verifies under a key the handle knows. The runtime role may
//! insert checkpoints and anchors (the signer and the prune write them), and the triggers can
//! check where such a row points but not its signature, so the store checks it before it
//! relies on one.
//!
//! **This module is the only reader of the `checkpoints` and `audit_anchors` tables**, and of
//! their twins for the tenants' chains, `tenant_checkpoints` and `tenant_audit_anchors`
//! (schema 14, ADR-0039 section 6). The
//! row decoders are private to it, and what it hands out is a checkpoint or an anchor it
//! verified, or an error (fail closed). The one exception is [`rows_for_verify`], whose rows
//! come wrapped in [`Unverified`]: the signed verify checks each signature itself, against the
//! keys it is given, and reports what does not hold. A test reads the other modules' source
//! and fails when one of them selects from either table.
//!
//! - The bound of unsigned entries counts from the newest checkpoint that verifies
//!   ([`newest_signed_seq`]), never from a row someone inserted past it. It looks at the
//!   newest [`SCAN_MAX`] checkpoint rows at most: past that it counts from 0, so the log
//!   stops at its bound until the rows are removed (see the ADR's repairs).
//! - Reads start after the newest anchor that verifies, or that the prune role marked done
//!   ([`trusted_anchor`]). An anchor nobody signed hides no row. Past [`ANCHOR_SCAN_MAX`]
//!   such anchors above the trusted one, a read fails (it never starts from 0 instead).
//! - The signer and a prune take an anchor's values only from one that verifies
//!   ([`signed_anchor`]); a prune refuses to run past a newest anchor row that does not
//!   verify ([`prune_blocker`]), and deletes under an anchor only when the anchor, the
//!   checkpoint at its boundary and its prune record all check out ([`lock_deleting_anchor`]).
//! - Every checkpoint a reader gets verifies ([`checkpoint_at`], [`SignedScan`]): a prune
//!   boundary, the checkpoint of the head, the checkpoints an export ships.
//!
//! The keys are the ones this handle signed with, and those given with
//! [`PostgresAudit::with_trusted_keys`](super::PostgresAudit::with_trusted_keys) (the JWKS,
//! with the keys retired by a rotation). A checkpoint signed by a key the handle does not
//! know counts as unsigned: fail closed.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use attenuo_core::TenantId;
use tokio_postgres::Row;

use super::log::{bound, seq_of};
use super::{big, get, Tx};
use crate::chain::ChainRef;
use crate::checkpoint::{
    Anchor, Checkpoint, CheckpointKeys, CheckpointTrust, ANCHOR_CONTEXT, CHECKPOINT_CONTEXT,
};
use crate::error::AuditError;
use crate::prune::{AnchorState, StoredAnchor};

/// The columns of a checkpoint, in the order [`checkpoint_of`] reads them.
macro_rules! checkpoint_columns {
    () => {
        "seq, head_hash, at, kid, signature"
    };
}

/// The columns of an anchor, in the order [`anchor_of`] reads them.
macro_rules! anchor_columns {
    () => {
        "through_seq, through_hash, prune_seq, prune_entry_hash, previous_through_seq, \
         archive_sha256, at, kid, signature, state, shipped_at"
    };
}

/// Signatures remembered as verified, and as not verified, at most each (a set is emptied
/// when full).
const SEEN_MAX: usize = 4096;

/// Checkpoint rows a search for the newest signed one looks at, at most: past that the bound
/// counts from 0 (fail closed) until a new checkpoint is signed or the rows are removed.
pub(super) const SCAN_MAX: i64 = 256;

/// Anchor rows that do not verify a read passes over before it fails: the runtime role can
/// insert anchors, and a cap it could fill would move every read to the start of the log.
pub(super) const ANCHOR_SCAN_MAX: usize = 256;

/// Rows one statement of a scan reads.
const PAGE: i64 = 64;

/// The keys a handle trusts, and the signatures it checked already: the rows are never
/// changed (only an anchor's state and `shipped_at`, which no signature covers), so a row
/// checked once needs no second check under the same keys. Rows that do not verify are
/// remembered too, so that rows the runtime role inserts cost each read a lookup, not a
/// signature check (ADR-0037's update of PR 6).
#[derive(Debug, Default)]
pub(super) struct Trust {
    /// The keys, and the ceilings of the keys the file dropped (see [`CheckpointTrust`]).
    keys: Mutex<CheckpointTrust>,
    seen: Mutex<BTreeSet<[u8; 32]>>,
    failed: Mutex<BTreeSet<[u8; 32]>>,
    /// Whether a row that does not verify was logged: once per trust (a read under a trust given
    /// to it logs it again).
    warned: AtomicBool,
    /// Bumped by each change of the keys, under their lock.
    generation: AtomicU64,
    /// Reads that found delivery rows of a chain and none that counts. Shared with a trust made
    /// for other keys on the same handle ([`Trust::counting_with`]).
    deliveries_unknown: Arc<AtomicU64>,
    /// Signature checks made (tests).
    #[cfg(any(test, feature = "testing"))]
    pub(super) checks: std::sync::atomic::AtomicU64,
}

/// Which delivery rows of a chain a key may vouch for ([`Trust::delivery_keys`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DeliveryBound {
    /// Every row.
    Every,
    /// Those at or below this seq: a key under a ceiling of the chain itself.
    Through(u64),
    /// Those the database recorded before it recorded the drop of the key (`nodes::drops`).
    BeforeDrop,
}

impl Trust {
    /// The trust that holds `keys` as they are, ceilings and source's keys included.
    pub(super) fn of(keys: CheckpointTrust) -> Self {
        Self {
            keys: Mutex::new(keys),
            ..Self::default()
        }
    }

    /// `self`, counting its reads of deliveries where `other` counts its own.
    pub(super) fn counting_with(mut self, other: &Self) -> Self {
        self.deliveries_unknown = Arc::clone(&other.deliveries_unknown);
        self
    }

    /// Count a read that found delivery rows of a chain and none that counts.
    pub(super) fn delivery_unknown(&self) {
        self.deliveries_unknown.fetch_add(1, Ordering::Relaxed);
    }

    /// The count [`delivery_unknown`](Self::delivery_unknown) adds to.
    pub(super) fn deliveries_unknown(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.deliveries_unknown)
    }

    /// Trust `key` under `kid` from now on, for every seq (a ceiling it had goes). A row that
    /// did not verify may now: the ones remembered as not verified are forgotten. A source's
    /// key stays one ([`CheckpointTrust::with_source_keys`]): the mark wins.
    pub(super) fn add(&self, kid: String, key: Vec<u8>) {
        {
            let mut t = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
            t.ceilings.remove(&kid);
            t.keys.insert(kid, key);
            self.generation.fetch_add(1, Ordering::SeqCst);
        }
        self.failed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// Stop trusting `kid` in any way the trust holds it: for every row, under a ceiling, or
    /// as a source store's key; `true` when it held it. Every signature remembered as checked
    /// is forgotten, so a row `kid` signed is checked again, and no longer verifies.
    pub(super) fn drop_key(&self, kid: &str) -> bool {
        {
            let mut t = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
            let held = t.keys.remove(kid).is_some() | t.source.remove(kid).is_some();
            t.ceilings.remove(kid);
            t.stored.remove(kid);
            if t.ceilings.is_empty() {
                t.ceilings_of = None;
            }
            if !held {
                return false;
            }
            self.generation.fetch_add(1, Ordering::SeqCst);
        }
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.failed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        true
    }

    /// What is trusted now.
    pub(super) fn state(&self) -> CheckpointTrust {
        let mut t = self
            .keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        t.exact = true;
        t
    }

    /// The `kid`s trusted now.
    fn kids(&self) -> Vec<String> {
        self.keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .kids()
            .map(str::to_owned)
            .collect()
    }

    /// Put `plan` in force (see [`AuditLog::apply_checkpoint_trust`]), `own` (the handle's
    /// signer) trusted for every seq unless the plan is put back as it is. The signatures
    /// remembered as checked (verified or not) are forgotten, so each row is checked again
    /// under the new set.
    ///
    /// [`AuditLog::apply_checkpoint_trust`]: crate::AuditLog::apply_checkpoint_trust
    pub(super) fn apply(&self, plan: CheckpointTrust, own: Option<(String, Vec<u8>)>) {
        {
            let mut t = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
            let mut next = if plan.exact {
                plan
            } else {
                let mut next = CheckpointTrust::default();
                for (kid, key) in plan.keys {
                    match plan.ceilings.get(&kid) {
                        None => {
                            next.keys.insert(kid, key);
                        }
                        // A ceiling stored in the database, signed by a key the file lists:
                        // trusted up to it, and never higher than this handle had it.
                        // A tenant's or the platform's chain (`ceilings_of` set) takes the
                        // ceiling the stored rows give now, as a node that starts reads it:
                        // the rows only ever add a lower one, and a row whose signer the keys
                        // dropped no longer counts, on a running node as after a restart.
                        // So does the default chain when this handle had 0, which says only
                        // when the key was dropped (`nodes::verified_ceilings`).
                        Some(&ceiling) if plan.stored.contains(&kid) => {
                            let ceiling = match (t.keys.get(&kid), t.ceilings.get(&kid)) {
                                _ if plan.ceilings_of.is_some() => ceiling,
                                (Some(k), Some(&c)) if *k == key && c > 0 => c.min(ceiling),
                                _ => ceiling,
                            };
                            next.ceilings.insert(kid.clone(), ceiling);
                            next.stored.insert(kid.clone());
                            next.keys.insert(kid, key);
                        }
                        // Kept under a ceiling: only while it is still trusted, the same key,
                        // and never higher than it was (a 0 on the default chain is no such
                        // bound, as above).
                        Some(&ceiling) => {
                            if t.keys.get(&kid) != Some(&key) {
                                continue;
                            }
                            let had = t.ceilings.get(&kid).copied();
                            let ceiling = had
                                .filter(|&c| c > 0 || plan.ceilings_of.is_some())
                                .map_or(ceiling, |c| c.min(ceiling));
                            next.ceilings.insert(kid.clone(), ceiling);
                            next.keys.insert(kid, key);
                        }
                    }
                }
                // A source store's key stays one (it vouches for an imported section only),
                // kept apart from the keys above, whatever they hold.
                next.source = plan.source;
                if let Some((kid, key)) = own {
                    next.ceilings.remove(&kid);
                    next.keys.insert(kid, key);
                }
                // The ceilings above are of the plan's chain. With none, the trust names no
                // chain, as a trust with no ceiling does wherever it was made, so a trust read
                // and put back is the same.
                if !next.ceilings.is_empty() {
                    next.ceilings_of = plan.ceilings_of;
                }
                next
            };
            next.exact = false;
            *t = next;
            self.generation.fetch_add(1, Ordering::SeqCst);
        }
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.failed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// Whether a row of a tenant's chain signed by `kid` over a payload that names `tenant`
    /// (version 2: the tenant's own section) is one `kid` may not vouch for: a key trusted as
    /// a source store's key only vouches for the imported section
    /// ([`CheckpointTrust::with_source_keys`]).
    fn source_only_for(&self, kid: &str, tenant: Option<&str>) -> bool {
        tenant.is_some()
            && self
                .keys
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_source_only(kid)
    }

    /// Whether `kid` may vouch for a row at `seq` of a tenant's chain whose payload names
    /// `tenant` ([`CheckpointTrust::vouches_in_tenant_chain`]): a source store's key for the
    /// imported section only, any other key with no ceiling, or under a ceiling of that very
    /// chain at or below it.
    fn vouches_in_tenant_chain(&self, kid: &str, tenant: Option<&str>, seq: u64) -> bool {
        self.keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .vouches_in_tenant_chain(kid, tenant, seq)
    }

    /// Whether a row `kid` signed at `seq` is above that key's ceiling.
    fn above_ceiling(&self, kid: &str, seq: u64) -> bool {
        self.keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .ceilings
            .get(kid)
            .is_some_and(|&c| seq > c)
    }

    /// Whether `cp` carries a valid signature by a trusted key, at or below that key's
    /// ceiling.
    fn checkpoint(&self, cp: &Checkpoint) -> bool {
        !self.above_ceiling(&cp.kid, cp.seq)
            && self.verifies(
                &cp.kid,
                CHECKPOINT_CONTEXT,
                &cp.signing_payload(),
                &cp.signature,
            )
    }

    /// Whether `cp` is a checkpoint of the tenant chain `chain` (a version 2 checkpoint naming
    /// its tenant, or a version 1 one of its imported section) with a valid signature by a key
    /// that may vouch for it ([`CheckpointTrust::vouches_in_tenant_chain`]): a key the chain's
    /// keys dropped counts only under a stored ceiling of that chain (schema 20), and only for
    /// a checkpoint at or below it; a ceiling of the default chain counts for none.
    pub(super) fn tenant_checkpoint(&self, chain: &ChainRef, cp: &Checkpoint) -> bool {
        chain.tenant().is_some()
            && crate::checkpoint::version_problem(chain, cp.seq, cp.tenant.as_deref()).is_none()
            && self.vouches_in_tenant_chain(&cp.kid, cp.tenant.as_deref(), cp.seq)
            && self.verifies(&cp.kid, cp.context(), &cp.signing_payload(), &cp.signature)
    }

    /// Whether `cp`, the checkpoint row of the tenant chain `chain` at the seq of the rollback
    /// check's reference, verifies under the rule the check applies to the reference itself
    /// ([`crate::CheckpointKeys::verify_in`]): a version 2 checkpoint of that chain signed by a
    /// key this handle trusts, whatever its ceiling. [`Trust::tenant_checkpoint`] refuses a key
    /// under a ceiling of another chain, and one above a ceiling of this chain; judging the row
    /// so while the reference signed by the same key passes would call a healthy chain rolled
    /// back.
    fn tenant_checkpoint_as_reference(&self, chain: &ChainRef, cp: &Checkpoint) -> bool {
        chain.tenant().is_some()
            && crate::checkpoint::version_problem(chain, cp.seq, cp.tenant.as_deref()).is_none()
            && !self.source_only_for(&cp.kid, cp.tenant.as_deref())
            && self.verifies(&cp.kid, cp.context(), &cp.signing_payload(), &cp.signature)
    }

    /// Whether `a` carries a valid signature by a trusted key, its prune record at or below
    /// that key's ceiling.
    pub(super) fn anchor(&self, a: &Anchor) -> bool {
        !self.above_ceiling(&a.kid, a.prune_seq)
            && self.verifies(&a.kid, ANCHOR_CONTEXT, &a.signing_payload(), &a.signature)
    }

    /// What each key this handle holds may vouch for among the delivery rows of the default
    /// chain (`of_default`) or of any other chain (schema 15), and the keys trusted for every
    /// row, which a stored ceiling must be signed by: both as they are at one moment. A delivery
    /// row is signed by the node that recorded it, with the store's key, and every read judges
    /// it under the store's trust, whose ceilings are of the default chain. So for the default
    /// chain a key under a ceiling vouches for the seqs at or below it; a ceiling of the default
    /// chain says nothing of a tenant's seqs, so for a tenant's chain (or the platform's) such a
    /// key vouches for what was recorded before the key was dropped. A source store's key
    /// vouches for no row of a tenant's chain and is left out.
    pub(super) fn delivery_keys(
        &self,
        of_default: bool,
    ) -> (BTreeMap<String, DeliveryBound>, CheckpointKeys) {
        let t = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        let bounds = t
            .kids()
            .filter(|kid| of_default || !t.is_source_only(kid))
            .map(|kid| {
                let bound = match t.ceilings.get(kid) {
                    None => DeliveryBound::Every,
                    Some(&c) if of_default => DeliveryBound::Through(c),
                    Some(_) => DeliveryBound::BeforeDrop,
                };
                (kid.to_owned(), bound)
            })
            .collect();
        (bounds, t.own_uncapped_keys())
    }

    /// Whether the delivery row `d`, read for the chain `chain`, carries a valid signature by
    /// the key it names over the payload of that chain. Which rows that key may vouch for is
    /// [`delivery_keys`](Self::delivery_keys)'s.
    pub(super) fn delivery_signed(
        &self,
        chain: &ChainRef,
        d: &super::deliveries::Delivery,
    ) -> bool {
        self.verifies(
            &d.kid,
            super::deliveries::DELIVERY_CONTEXT,
            &super::deliveries::Delivery::signing_payload_in(
                chain, d.kind, d.seq, &d.digest, &d.sink,
            ),
            &d.signature,
        )
    }

    /// Whether `a` counts for a read: it verifies, or the prune role marked it done (only it
    /// may, after it checked the anchor under its keys).
    fn anchor_trusted(&self, a: &StoredAnchor) -> bool {
        a.state == AnchorState::Done || self.anchor(&a.anchor)
    }

    fn verifies(&self, kid: &str, context: &str, payload: &[u8], signature: &str) -> bool {
        let mut d = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
        for part in [
            kid.as_bytes(),
            context.as_bytes(),
            payload,
            signature.as_bytes(),
        ] {
            d.update(&(part.len() as u64).to_be_bytes());
            d.update(part);
        }
        let mut id = [0u8; 32];
        id.copy_from_slice(d.finish().as_ref());
        if self
            .seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&id)
        {
            return true;
        }
        // Held across the check, so that a key added meanwhile empties the set after this
        // row is put in it, never before.
        let mut failed = self.failed.lock().unwrap_or_else(PoisonError::into_inner);
        if failed.contains(&id) {
            return false;
        }
        #[cfg(any(test, feature = "testing"))]
        self.checks
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (ok, generation) = {
            let t = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
            let ok = t.key_of(kid).is_some_and(|key| {
                attenuo_token::verify_detached(key, context, payload, signature)
            });
            (ok, self.generation.load(Ordering::SeqCst))
        };
        if ok {
            drop(failed);
            let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
            // Not when the keys changed meanwhile: the change empties the set after it, so a
            // row checked under the keys before would stay in it.
            if self.generation.load(Ordering::SeqCst) == generation {
                if seen.len() >= SEEN_MAX {
                    seen.clear();
                }
                seen.insert(id);
            }
        } else {
            if failed.len() >= SEEN_MAX {
                failed.clear();
            }
            failed.insert(id);
            drop(failed);
            if !self.warned.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    kid,
                    "a checkpoint or prune anchor row in the Postgres audit log does not verify \
                     under a key this handle trusts; it is passed over. If a retired key \
                     signed it, give that key to the handle (the JWKS); otherwise the schema \
                     owner removes the row (ADR-0037, repairs). Logged once by each reader."
                );
            }
        }
        ok
    }
}

/// A row read from `checkpoints` or `audit_anchors` that nobody checked. Only
/// [`for_verify`](Self::for_verify) opens it, for a verifier that checks every signature
/// itself against the keys it is given and reports what does not hold.
#[derive(Debug)]
pub(super) struct Unverified<T>(T);

impl<T> Unverified<T> {
    /// The row, for a signed verify (`verify_chain_signed`, `verify_retained_through`): it
    /// checks the signature itself. Nothing else may act on it.
    pub(super) fn for_verify(self) -> T {
        self.0
    }
}

fn checkpoint_of(row: &Row) -> Result<Checkpoint, AuditError> {
    Ok(Checkpoint {
        seq: seq_of(get(row, 0)?)?,
        head_hash: get(row, 1)?,
        at: get(row, 2)?,
        kid: get(row, 3)?,
        signature: get(row, 4)?,
        tenant: None,
    })
}

fn anchor_of(row: &Row) -> Result<StoredAnchor, AuditError> {
    let state: String = get(row, 9)?;
    Ok(StoredAnchor {
        anchor: Anchor {
            through_seq: seq_of(get(row, 0)?)?,
            through_hash: get(row, 1)?,
            prune_seq: seq_of(get(row, 2)?)?,
            prune_entry_hash: get(row, 3)?,
            previous_through_seq: get::<Option<i64>>(row, 4)?.map(seq_of).transpose()?,
            archive_sha256: get(row, 5)?,
            at: get(row, 6)?,
            kid: get(row, 7)?,
            signature: get(row, 8)?,
            tenant: None,
        },
        state: if state == "done" {
            AnchorState::Done
        } else {
            AnchorState::Deleting
        },
        shipped_at: get(row, 10)?,
    })
}

/// What `checkpoints` holds at one seq.
#[derive(Debug)]
pub(super) enum Stored {
    /// No row.
    Empty,
    /// A row whose signature verifies.
    Signed(Checkpoint),
    /// A row whose signature does not verify under a trusted key.
    Unsigned,
}

/// The checkpoint row at `seq`, verified.
///
/// # Errors
///
/// A store fault.
pub(super) fn checkpoint_at(
    tx: &mut Tx<'_>,
    trust: &Trust,
    seq: u64,
) -> Result<Stored, AuditError> {
    let Ok(seq) = i64::try_from(seq) else {
        return Ok(Stored::Empty);
    };
    let Some(row) = tx.query_opt(
        concat!(
            "SELECT ",
            checkpoint_columns!(),
            " FROM checkpoints WHERE seq = $1"
        ),
        &[&seq],
    )?
    else {
        return Ok(Stored::Empty);
    };
    let cp = checkpoint_of(&row)?;
    Ok(if trust.checkpoint(&cp) {
        Stored::Signed(cp)
    } else {
        Stored::Unsigned
    })
}

/// The checkpoint at `seq` when its signature verifies; `None` when there is none or it does
/// not verify.
///
/// # Errors
///
/// A store fault.
pub(super) fn signed_checkpoint_at(
    tx: &mut Tx<'_>,
    trust: &Trust,
    seq: u64,
) -> Result<Option<Checkpoint>, AuditError> {
    Ok(match checkpoint_at(tx, trust, seq)? {
        Stored::Signed(cp) => Some(cp),
        Stored::Empty | Stored::Unsigned => None,
    })
}

/// A walk over the checkpoints with `lo <= seq <= hi`, up or down, that yields the ones that
/// verify and passes over the others, reading at most `max_rows` rows.
#[derive(Debug)]
pub(super) struct SignedScan {
    lo: i64,
    hi: i64,
    down: bool,
    rows_left: i64,
    buf: VecDeque<Checkpoint>,
    exhausted: bool,
}

impl SignedScan {
    /// From `hi` down to `lo` when `down`, else from `lo` up to `hi`.
    pub(super) fn new(lo: u64, hi: u64, down: bool, max_rows: i64) -> Self {
        Self {
            lo: bound(lo),
            hi: bound(hi),
            down,
            rows_left: max_rows,
            buf: VecDeque::new(),
            exhausted: false,
        }
    }

    /// The next checkpoint that verifies, or `None` at the end of the range or once it read
    /// `max_rows` rows.
    ///
    /// # Errors
    ///
    /// A store fault.
    pub(super) fn next(
        &mut self,
        tx: &mut Tx<'_>,
        trust: &Trust,
    ) -> Result<Option<Checkpoint>, AuditError> {
        loop {
            if let Some(cp) = self.buf.pop_front() {
                return Ok(Some(cp));
            }
            if self.exhausted || self.lo > self.hi {
                return Ok(None);
            }
            if self.rows_left <= 0 {
                return Ok(None);
            }
            let n = PAGE.min(self.rows_left);
            let rows = tx.query(
                if self.down {
                    concat!(
                        "SELECT ",
                        checkpoint_columns!(),
                        " FROM checkpoints WHERE seq >= $1 AND seq <= $2 \
                         ORDER BY seq DESC LIMIT $3"
                    )
                } else {
                    concat!(
                        "SELECT ",
                        checkpoint_columns!(),
                        " FROM checkpoints WHERE seq >= $1 AND seq <= $2 ORDER BY seq LIMIT $3"
                    )
                },
                &[&self.lo, &self.hi, &n],
            )?;
            let got = i64::try_from(rows.len()).unwrap_or(i64::MAX);
            self.rows_left -= got;
            if got < n {
                self.exhausted = true;
            }
            for row in &rows {
                let cp = checkpoint_of(row)?;
                let s = big(cp.seq, "seq")?;
                if self.down {
                    self.hi = s - 1;
                } else {
                    self.lo = s.saturating_add(1);
                }
                if trust.checkpoint(&cp) {
                    self.buf.push_back(cp);
                }
            }
        }
    }
}

/// The seq of the newest checkpoint at or below the head whose signature `trust` verifies,
/// or 0: what the bound of unsigned entries counts from. A checkpoint row nobody signed (or
/// signed by a key this handle does not know) is passed over.
///
/// # Errors
///
/// A store fault.
pub(super) fn newest_signed_seq(tx: &mut Tx<'_>, trust: &Trust) -> Result<u64, AuditError> {
    Ok(newest_signed(tx, trust)?.map_or(0, |cp| cp.seq))
}

/// The newest checkpoint at or below the head whose signature `trust` verifies, among the
/// newest [`SCAN_MAX`] rows.
///
/// # Errors
///
/// A store fault.
pub(super) fn newest_signed(
    tx: &mut Tx<'_>,
    trust: &Trust,
) -> Result<Option<Checkpoint>, AuditError> {
    let head = head_seq(tx)?;
    SignedScan::new(0, head, true, SCAN_MAX).next(tx, trust)
}

/// The anchor rows, newest first, below `below` (exclusive), [`PAGE`] at a time.
fn anchors_below(
    tx: &mut Tx<'_>,
    below: i64,
    state: Option<&str>,
) -> Result<Vec<StoredAnchor>, AuditError> {
    match state {
        None => tx.query(
            concat!(
                "SELECT ",
                anchor_columns!(),
                " FROM audit_anchors WHERE through_seq < $1 ORDER BY through_seq DESC LIMIT $2"
            ),
            &[&below, &PAGE],
        )?,
        Some(s) => tx.query(
            concat!(
                "SELECT ",
                anchor_columns!(),
                " FROM audit_anchors WHERE through_seq < $1 AND state = $3 \
                 ORDER BY through_seq DESC LIMIT $2"
            ),
            &[&below, &PAGE, &s],
        )?,
    }
    .iter()
    .map(anchor_of)
    .collect()
}

fn too_many_unsigned(above: u64) -> AuditError {
    AuditError::Storage(format!(
        "more than {ANCHOR_SCAN_MAX} prune anchor rows above seq {above} do not verify under a \
         key this handle trusts; no read is answered until the schema owner removes them \
         (ADR-0037, repairs)"
    ))
}

/// The newest anchor a read may start after: the newest one the prune role marked done, or
/// a newer one whose signature `trust` verifies (a prune still deleting). An anchor that is
/// neither is passed over, and hides no row. Every row above the done one is looked at, up to
/// [`ANCHOR_SCAN_MAX`] that do not verify: past that it fails, as no cap the runtime role can
/// fill may push the trusted anchor out of sight.
///
/// # Errors
///
/// [`AuditError::Storage`] past [`ANCHOR_SCAN_MAX`] anchor rows that do not verify; a store
/// fault.
pub(super) fn trusted_anchor(
    tx: &mut Tx<'_>,
    trust: &Trust,
) -> Result<Option<StoredAnchor>, AuditError> {
    Ok(trusted_and_passed(tx, trust)?.0)
}

/// [`trusted_anchor`], and whether a `deleting` anchor that does not verify was passed over.
fn trusted_and_passed(
    tx: &mut Tx<'_>,
    trust: &Trust,
) -> Result<(Option<StoredAnchor>, bool), AuditError> {
    let done = anchors_below(tx, i64::MAX, Some("done"))?
        .into_iter()
        .next();
    let floor = done.as_ref().map_or(-1, |a| bound(a.anchor.through_seq));
    let mut below = i64::MAX;
    let mut passed = 0usize;
    loop {
        let rows = anchors_below(tx, below, Some("deleting"))?;
        let full = i64::try_from(rows.len()).unwrap_or(i64::MAX) >= PAGE;
        for a in rows {
            let t = bound(a.anchor.through_seq);
            if t <= floor {
                return Ok((done, passed > 0));
            }
            below = t;
            if trust.anchor(&a.anchor) {
                return Ok((Some(a), passed > 0));
            }
            passed += 1;
            if passed > ANCHOR_SCAN_MAX {
                return Err(too_many_unsigned(done.map_or(0, |d| d.anchor.through_seq)));
            }
        }
        if !full {
            return Ok((done, passed > 0));
        }
    }
}

/// The newest anchor whose signature `trust` verifies, among the ones [`trusted_anchor`]
/// takes: what the signer and a prune take values from (the time of a prune record, the
/// previous boundary). A done anchor that does not verify gives `None` here.
///
/// # Errors
///
/// As [`trusted_anchor`].
pub(super) fn signed_anchor(
    tx: &mut Tx<'_>,
    trust: &Trust,
) -> Result<Option<StoredAnchor>, AuditError> {
    Ok(trusted_anchor(tx, trust)?.filter(|a| trust.anchor(&a.anchor)))
}

fn untrusted(through: u64) -> AuditError {
    AuditError::Storage(format!(
        "the prune anchor through seq {through} does not verify under a key this handle \
         trusts; no prune runs past it. If a retired key signed it, give that key to the \
         handle (the JWKS); otherwise the schema owner removes the row (ADR-0037, repairs)"
    ))
}

/// What stops a prune, read before anything is signed and again in its transaction: an
/// error when the newest anchor row does not verify (a row the runtime role inserted, or one
/// marked done by hand: a prune would sign over it), or when the oldest anchor still
/// deleting does not; otherwise that anchor, verified, if any (the in-progress guard).
///
/// # Errors
///
/// [`AuditError::Storage`] naming the anchor that does not verify; a store fault.
pub(super) fn prune_blocker(
    tx: &mut Tx<'_>,
    trust: &Trust,
) -> Result<Option<StoredAnchor>, AuditError> {
    if let Some(top) = anchors_below(tx, i64::MAX, None)?.into_iter().next() {
        if !trust.anchor(&top.anchor) {
            return Err(untrusted(top.anchor.through_seq));
        }
    }
    let Some(oldest) = tx
        .query_opt(
            concat!(
                "SELECT ",
                anchor_columns!(),
                " FROM audit_anchors WHERE state = 'deleting' ORDER BY through_seq LIMIT 1"
            ),
            &[],
        )?
        .map(|r| anchor_of(&r))
        .transpose()?
    else {
        return Ok(None);
    };
    if !trust.anchor(&oldest.anchor) {
        return Err(untrusted(oldest.anchor.through_seq));
    }
    Ok(Some(oldest))
}

/// The anchor through `through`, when its signature verifies (a repeat of a prune answers
/// with it).
///
/// # Errors
///
/// [`AuditError::Storage`] for a row there that does not verify; a store fault.
pub(super) fn anchor_at(
    tx: &mut Tx<'_>,
    trust: &Trust,
    through: u64,
) -> Result<Option<StoredAnchor>, AuditError> {
    let Ok(t) = i64::try_from(through) else {
        return Ok(None);
    };
    let Some(a) = tx
        .query_opt(
            concat!(
                "SELECT ",
                anchor_columns!(),
                " FROM audit_anchors WHERE through_seq = $1"
            ),
            &[&t],
        )?
        .map(|r| anchor_of(&r))
        .transpose()?
    else {
        return Ok(None);
    };
    if !trust.anchor(&a.anchor) {
        return Err(untrusted(through));
    }
    Ok(Some(a))
}

/// Whether an anchor is still deleting, read without its content: a prune step that finds
/// none needs no write transaction ([`lock_deleting_anchor`] checks the one it finds).
///
/// # Errors
///
/// A store fault.
pub(super) fn any_deleting(tx: &mut Tx<'_>) -> Result<bool, AuditError> {
    get(
        &tx.query_one(
            "SELECT EXISTS (SELECT 1 FROM audit_anchors WHERE state = 'deleting')",
            &[],
        )?,
        0,
    )
}

/// The oldest anchor still deleting, row-locked (the lock orders two steps of the same
/// prune), checked before any delete (ADR-0037 section 8), since the runtime role may insert
/// anchors and the triggers cannot check a signature: its signature under a key `trust`
/// holds; a stored checkpoint at its boundary, of its `through_hash`, signed by a trusted
/// key; its prune record at `prune_seq`, of its `prune_entry_hash`, the record of this prune;
/// and the anchor before it, as it names it.
///
/// # Errors
///
/// [`AuditError::Storage`] naming what does not hold; a store fault.
pub(super) fn lock_deleting_anchor(
    tx: &mut Tx<'_>,
    trust: &Trust,
) -> Result<Option<StoredAnchor>, AuditError> {
    let Some(a) = tx
        .query_opt(
            concat!(
                "SELECT ",
                anchor_columns!(),
                " FROM audit_anchors WHERE state = 'deleting' ORDER BY through_seq \
                 LIMIT 1 FOR UPDATE"
            ),
            &[],
        )?
        .map(|r| anchor_of(&r))
        .transpose()?
    else {
        return Ok(None);
    };
    check_anchor(tx, trust, &a)?;
    Ok(Some(a))
}

fn check_anchor(tx: &mut Tx<'_>, trust: &Trust, a: &StoredAnchor) -> Result<(), AuditError> {
    let anchor = &a.anchor;
    let refuse = |why: &str| {
        AuditError::Storage(format!(
            "the prune anchor through seq {} is not trusted ({why}); nothing was deleted",
            anchor.through_seq
        ))
    };
    if !trust.anchor(anchor) {
        return Err(refuse("its signature does not verify under a trusted key"));
    }
    let through = big(anchor.through_seq, "seq")?;
    let cp = signed_checkpoint_at(tx, trust, anchor.through_seq)?;
    if !cp.is_some_and(|cp| cp.head_hash == anchor.through_hash) {
        return Err(refuse("no signed checkpoint of its hash at its boundary"));
    }
    let record = super::log::entry_at(tx, anchor.prune_seq)?;
    if !record.is_some_and(|e| {
        e.entry_hash == anchor.prune_entry_hash && anchor.check_prune_record(&e).is_ok()
    }) {
        return Err(refuse("its prune record is not in the log"));
    }
    let previous: Option<i64> = get(
        &tx.query_one(
            "SELECT max(through_seq) FROM audit_anchors WHERE through_seq < $1",
            &[&through],
        )?,
        0,
    )?;
    if previous.map(seq_of).transpose()? != anchor.previous_through_seq {
        return Err(refuse("it does not name the anchor before it"));
    }
    Ok(())
}

/// The anchors a read lists (for the sink, for `GET /admin/audit/anchors`): the ones
/// [`Trust::anchor_trusted`] takes, below `before` newest first, or not shipped yet oldest
/// first. A row that is not trusted is left out; it is never shipped.
///
/// # Errors
///
/// A store fault.
pub(super) fn listed_anchors(
    tx: &mut Tx<'_>,
    trust: &Trust,
    list: AnchorList,
) -> Result<Vec<StoredAnchor>, AuditError> {
    let mut out = Vec::new();
    match list {
        // A page at a time, so that a read of a few reads a few pages, not every row.
        AnchorList::Before(before, n) => {
            let mut below = bound(before);
            while out.len() < n {
                let rows = anchors_below(tx, below, None)?;
                let full = i64::try_from(rows.len()).unwrap_or(i64::MAX) >= PAGE;
                for a in rows {
                    below = bound(a.anchor.through_seq);
                    if trust.anchor_trusted(&a) {
                        out.push(a);
                        if out.len() >= n {
                            break;
                        }
                    }
                }
                if !full {
                    break;
                }
            }
        }
        AnchorList::Unshipped => {
            let rows = tx.query(
                concat!(
                    "SELECT ",
                    anchor_columns!(),
                    " FROM audit_anchors WHERE shipped_at IS NULL ORDER BY through_seq"
                ),
                &[],
            )?;
            for row in &rows {
                let a = anchor_of(row)?;
                if trust.anchor_trusted(&a) {
                    out.push(a);
                }
            }
        }
    }
    Ok(out)
}

/// Which anchors [`listed_anchors`] lists.
#[derive(Debug, Clone, Copy)]
pub(super) enum AnchorList {
    /// Below the seq, newest first, at most the count.
    Before(u64, usize),
    /// Not shipped yet, oldest first.
    Unshipped,
}

/// Every checkpoint and anchor row, oldest first, unverified: for a signed verify only.
///
/// # Errors
///
/// A store fault.
#[allow(clippy::type_complexity)]
pub(super) fn rows_for_verify(tx: &mut Tx<'_>) -> Result<VerifyRows, AuditError> {
    let checkpoints = tx
        .query(
            concat!(
                "SELECT ",
                checkpoint_columns!(),
                " FROM checkpoints ORDER BY seq"
            ),
            &[],
        )?
        .iter()
        .map(|r| checkpoint_of(r).map(Unverified))
        .collect::<Result<Vec<_>, _>>()?;
    let anchors = tx
        .query(
            concat!(
                "SELECT ",
                anchor_columns!(),
                " FROM audit_anchors ORDER BY through_seq"
            ),
            &[],
        )?
        .iter()
        .map(|r| anchor_of(r).map(Unverified))
        .collect::<Result<Vec<_>, _>>()?;
    Ok((checkpoints, anchors))
}

/// A checkpoint row of the chain of a tenant (`tenant_checkpoints`): a version 2 checkpoint of
/// that tenant, as the row's `tenant` column says, or a version 1 checkpoint of the imported
/// section of an imported chain ([`ChainRef::tenant_at`]). A chain named without its stored
/// form reads every row as version 2: a row of an imported section then fails its signature
/// check, which leaves it unsigned to the read, never trusted.
fn tenant_checkpoint_of(chain: &ChainRef, row: &Row) -> Result<Checkpoint, AuditError> {
    let seq = seq_of(get(row, 0)?)?;
    Ok(Checkpoint {
        seq,
        head_hash: get(row, 1)?,
        at: get(row, 2)?,
        kid: get(row, 3)?,
        signature: get(row, 4)?,
        tenant: chain.tenant_at(seq).map(|t| t.as_str().to_string()),
    })
}

/// The tenant of `chain`, which must be a tenant's chain.
fn tenant_of(chain: &ChainRef) -> Result<&str, AuditError> {
    chain
        .tenant()
        .map(attenuo_core::TenantId::as_str)
        .ok_or_else(|| AuditError::ChainNotServed("not a tenant's chain".into()))
}

/// The checkpoint of the tenant chain `chain` at `seq` when its signature verifies
/// ([`Trust::tenant_checkpoint`]); `None` when there is none or it does not verify.
///
/// # Errors
///
/// A store fault.
pub(super) fn tenant_signed_checkpoint_at(
    tx: &mut Tx<'_>,
    trust: &Trust,
    chain: &ChainRef,
    seq: u64,
) -> Result<Option<Checkpoint>, AuditError> {
    let t = tenant_of(chain)?;
    let Ok(seq) = i64::try_from(seq) else {
        return Ok(None);
    };
    let Some(row) = tx.query_opt(
        concat!(
            "SELECT ",
            checkpoint_columns!(),
            " FROM tenant_checkpoints WHERE tenant = $1 AND seq = $2"
        ),
        &[&t, &seq],
    )?
    else {
        return Ok(None);
    };
    let cp = tenant_checkpoint_of(chain, &row)?;
    Ok(trust.tenant_checkpoint(chain, &cp).then_some(cp))
}

/// The seq of the newest checkpoint of the tenant chain `chain` at or below `head` that
/// verifies, among the newest [`SCAN_MAX`] rows, or 0: as [`newest_signed_seq`] for the
/// default chain, a row nobody signed does not shorten the unsigned tail.
///
/// # Errors
///
/// A store fault.
pub(super) fn tenant_newest_signed_seq(
    tx: &mut Tx<'_>,
    trust: &Trust,
    chain: &ChainRef,
    head: u64,
) -> Result<u64, AuditError> {
    let t = tenant_of(chain)?;
    let head = big(head, "seq")?;
    let rows = tx.query(
        concat!(
            "SELECT ",
            checkpoint_columns!(),
            " FROM tenant_checkpoints WHERE tenant = $1 AND seq <= $2 ORDER BY seq DESC LIMIT $3"
        ),
        &[&t, &head, &SCAN_MAX],
    )?;
    for row in &rows {
        let cp = tenant_checkpoint_of(chain, row)?;
        if trust.tenant_checkpoint(chain, &cp) {
            return Ok(cp.seq);
        }
    }
    Ok(0)
}

/// The checkpoint each chain of `chains` has at the seq named beside it, verified or not, in one
/// statement for them all; a chain with none there, or with one that does not decode, is not in
/// the answer. Each is read as a version 2 checkpoint of its chain.
///
/// # Errors
///
/// A store fault.
pub(super) fn tenants_checkpoints_at(
    tx: &mut Tx<'_>,
    chains: &[(TenantId, u64)],
) -> Result<BTreeMap<TenantId, Checkpoint>, AuditError> {
    if chains.is_empty() {
        return Ok(BTreeMap::new());
    }
    let (mut names, mut seqs) = (Vec::new(), Vec::new());
    for (tenant, seq) in chains {
        names.push(tenant.as_str());
        seqs.push(big(*seq, "seq")?);
    }
    let asked = by_name(chains.iter().map(|(t, _)| t));
    let mut out = BTreeMap::new();
    for row in &tx.query(
        concat!(
            "SELECT k.* FROM unnest($1::text[], $2::bigint[]) AS r(t, s) CROSS JOIN LATERAL \
             (SELECT ",
            checkpoint_columns!(),
            ", tenant FROM tenant_checkpoints WHERE tenant = r.t AND seq = r.s LIMIT 1) k"
        ),
        &[&names, &seqs],
    )? {
        let tenant = named(&asked, row, 5)?;
        if let Ok(cp) = tenant_checkpoint_of(&ChainRef::of(tenant), row) {
            out.insert(tenant.clone(), cp);
        }
    }
    Ok(out)
}

/// The `kid`s named by the checkpoint and anchor rows of the imported section of the tenant
/// chain `chain` (named with its stored form: below its `v2_from_seq`); empty for a chain that
/// is not imported. Only a member of the schema owner's role writes those rows. The keys of a
/// chain refuse them as its signer, or trusted for every row
/// ([`crate::chains::refuse_source_key_promoted`]).
///
/// # Errors
///
/// A store fault.
pub(super) fn tenant_imported_kids(
    tx: &mut Tx<'_>,
    chain: &ChainRef,
) -> Result<BTreeSet<String>, AuditError> {
    if !chain.meta().is_imported() {
        return Ok(BTreeSet::new());
    }
    let t = tenant_of(chain)?;
    let v2_from = big(chain.meta().v2_from_seq(), "seq")?;
    let rows = tx.query(
        "SELECT kid FROM tenant_checkpoints WHERE tenant = $1 AND seq < $2 \
         UNION SELECT kid FROM tenant_audit_anchors WHERE tenant = $1 AND through_seq < $2",
        &[&t, &v2_from],
    )?;
    rows.iter().map(|row| get::<String>(row, 0)).collect()
}

/// [`tenant_imported_kids`] of each chain of `chains`, by tenant, in one statement for them all:
/// a chain that is not imported, or that no key signed there, is not in the answer.
///
/// # Errors
///
/// A store fault.
pub(super) fn tenants_imported_kids(
    tx: &mut Tx<'_>,
    chains: &BTreeMap<TenantId, ChainRef>,
) -> Result<BTreeMap<TenantId, BTreeSet<String>>, AuditError> {
    let imported = chains.iter().filter(|(_, c)| c.meta().is_imported());
    let (mut names, mut v2_from) = (Vec::new(), Vec::new());
    for (tenant, chain) in imported {
        names.push(tenant.as_str());
        v2_from.push(big(chain.meta().v2_from_seq(), "seq")?);
    }
    let mut out: BTreeMap<TenantId, BTreeSet<String>> = BTreeMap::new();
    if names.is_empty() {
        return Ok(out);
    }
    let asked = by_name(chains.keys());
    for row in &tx.query(
        "SELECT i.t, k.kid FROM unnest($1::text[], $2::bigint[]) AS i(t, v2_from) \
         CROSS JOIN LATERAL \
         (SELECT kid FROM tenant_checkpoints WHERE tenant = i.t AND seq < i.v2_from \
          UNION SELECT kid FROM tenant_audit_anchors \
          WHERE tenant = i.t AND through_seq < i.v2_from) k",
        &[&names, &v2_from],
    )? {
        let tenant = named(&asked, row, 0)?.clone();
        out.entry(tenant).or_default().insert(get(row, 1)?);
    }
    Ok(out)
}

/// Every `kid` that signed a checkpoint or an anchor of any chain the schema holds (the
/// default chain, every tenant's and the platform's), read in `tx` begun in the platform
/// scope: `attenuo tenant import` refuses a source key among them (`key_shared`). Only the
/// key ids are read, never a row acted on.
///
/// # Errors
///
/// A store fault.
pub(super) fn every_signing_kid(tx: &mut Tx<'_>) -> Result<BTreeSet<String>, AuditError> {
    let rows = tx.query(
        "SELECT kid FROM checkpoints UNION SELECT kid FROM audit_anchors \
         UNION SELECT kid FROM tenant_checkpoints UNION SELECT kid FROM tenant_audit_anchors",
        &[],
    )?;
    rows.iter().map(|row| get::<String>(row, 0)).collect()
}

/// The seq of the first checkpoint or anchor row of the imported section of the tenant chain
/// `chain` (named with its stored form: below its `v2_from_seq`) whose signature does not
/// verify under `trust`; `None` when each one does, and for a chain that is not imported: the
/// rows read here, judged by the rule every store shares ([`crate::chains::imported_unverified`]),
/// under the keys `trust` holds with no ceiling. The anchors count while the chain has no
/// anchor of its own (it still starts at an imported one); the checkpoints while they are kept
/// (a prune past the imported section deletes them). The export and the prune of an imported
/// chain fail closed on it: a read that keeps to the keys it trusts would otherwise leave the
/// source's rows out without saying so.
///
/// # Errors
///
/// A store fault.
pub(super) fn tenant_imported_unverified(
    tx: &mut Tx<'_>,
    trust: &Trust,
    chain: &ChainRef,
) -> Result<Option<u64>, AuditError> {
    if !chain.meta().is_imported() {
        return Ok(None);
    }
    let t = tenant_of(chain)?;
    let v2_from = big(chain.meta().v2_from_seq(), "seq")?;
    let rows = tx.query(
        concat!(
            "SELECT ",
            checkpoint_columns!(),
            " FROM tenant_checkpoints WHERE tenant = $1 AND seq < $2 ORDER BY seq"
        ),
        &[&t, &v2_from],
    )?;
    let checkpoints = rows
        .iter()
        .map(|row| tenant_checkpoint_of(chain, row))
        .collect::<Result<Vec<_>, _>>()?;
    let rows = tx.query(
        concat!(
            "SELECT ",
            anchor_columns!(),
            " FROM tenant_audit_anchors WHERE tenant = $1 AND through_seq < $2 \
             ORDER BY through_seq"
        ),
        &[&t, &v2_from],
    )?;
    let anchors = rows
        .iter()
        .map(|row| tenant_anchor_of(chain, row).map(|a| a.anchor))
        .collect::<Result<Vec<_>, _>>()?;
    let own_anchor: bool = get(
        &tx.query_one(
            "SELECT EXISTS (SELECT 1 FROM tenant_audit_anchors \
             WHERE tenant = $1 AND through_seq >= $2)",
            &[&t, &v2_from],
        )?,
        0,
    )?;
    Ok(crate::chains::imported_unverified(
        chain,
        &checkpoints,
        &anchors,
        own_anchor,
        &trust.state().uncapped_keys(),
    ))
}

/// [`tenant_imported_unverified`] as a refusal of `what` (an export, a prune).
///
/// # Errors
///
/// [`AuditError::ChainNotServed`] naming the first row that does not verify; a store fault.
pub(super) fn refuse_imported_unverified(
    tx: &mut Tx<'_>,
    trust: &Trust,
    chain: &ChainRef,
    what: &str,
) -> Result<(), AuditError> {
    match tenant_imported_unverified(tx, trust, chain)? {
        None => Ok(()),
        Some(seq) => Err(crate::chains::imported_unverified_refused(chain, seq, what)),
    }
}

/// The checkpoints of the tenant chain `chain` with `lo <= seq <= hi` that verify, in order.
///
/// # Errors
///
/// A store fault.
pub(super) fn tenant_signed_between(
    tx: &mut Tx<'_>,
    trust: &Trust,
    chain: &ChainRef,
    lo: i64,
    hi: i64,
) -> Result<Vec<Checkpoint>, AuditError> {
    let t = tenant_of(chain)?;
    let rows = tx.query(
        concat!(
            "SELECT ",
            checkpoint_columns!(),
            " FROM tenant_checkpoints WHERE tenant = $1 AND seq >= $2 AND seq <= $3 ORDER BY seq"
        ),
        &[&t, &lo, &hi],
    )?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let cp = tenant_checkpoint_of(chain, row)?;
        if trust.tenant_checkpoint(chain, &cp) {
            out.push(cp);
        }
    }
    Ok(out)
}

/// Up to `n` checkpoints of the tenant chain `chain` with `seq < before` that verify, newest
/// first, read a page at a time (the rows that do not verify are passed over).
///
/// # Errors
///
/// A store fault.
pub(super) fn tenant_signed_before(
    tx: &mut Tx<'_>,
    trust: &Trust,
    chain: &ChainRef,
    before: u64,
    n: usize,
) -> Result<Vec<Checkpoint>, AuditError> {
    let t = tenant_of(chain)?;
    let mut below = bound(before);
    let mut out = Vec::new();
    while out.len() < n {
        let rows = tx.query(
            concat!(
                "SELECT ",
                checkpoint_columns!(),
                " FROM tenant_checkpoints WHERE tenant = $1 AND seq < $2 \
                 ORDER BY seq DESC LIMIT $3"
            ),
            &[&t, &below, &PAGE],
        )?;
        let full = i64::try_from(rows.len()).unwrap_or(i64::MAX) >= PAGE;
        for row in &rows {
            let cp = tenant_checkpoint_of(chain, row)?;
            below = big(cp.seq, "seq")?;
            if trust.tenant_checkpoint(chain, &cp) && out.len() < n {
                out.push(cp);
            }
        }
        if !full {
            break;
        }
    }
    Ok(out)
}

/// The first checkpoint of the tenant chain `chain` at or after `seq` that verifies.
///
/// # Errors
///
/// A store fault.
pub(super) fn tenant_signed_covering(
    tx: &mut Tx<'_>,
    trust: &Trust,
    chain: &ChainRef,
    seq: u64,
) -> Result<Option<Checkpoint>, AuditError> {
    let t = tenant_of(chain)?;
    let mut from = bound(seq);
    loop {
        let rows = tx.query(
            concat!(
                "SELECT ",
                checkpoint_columns!(),
                " FROM tenant_checkpoints WHERE tenant = $1 AND seq >= $2 ORDER BY seq LIMIT $3"
            ),
            &[&t, &from, &PAGE],
        )?;
        let full = i64::try_from(rows.len()).unwrap_or(i64::MAX) >= PAGE;
        for row in &rows {
            let cp = tenant_checkpoint_of(chain, row)?;
            from = big(cp.seq, "seq")?.saturating_add(1);
            if trust.tenant_checkpoint(chain, &cp) {
                return Ok(Some(cp));
            }
        }
        if !full {
            return Ok(None);
        }
    }
}

/// The checkpoint row of the tenant chain `chain` at `seq`, verified
/// ([`Trust::tenant_checkpoint`]).
///
/// # Errors
///
/// A store fault.
pub(super) fn tenant_checkpoint_at(
    tx: &mut Tx<'_>,
    trust: &Trust,
    chain: &ChainRef,
    seq: u64,
) -> Result<Stored, AuditError> {
    let t = tenant_of(chain)?;
    let Ok(seq) = i64::try_from(seq) else {
        return Ok(Stored::Empty);
    };
    let Some(row) = tx.query_opt(
        concat!(
            "SELECT ",
            checkpoint_columns!(),
            " FROM tenant_checkpoints WHERE tenant = $1 AND seq = $2"
        ),
        &[&t, &seq],
    )?
    else {
        return Ok(Stored::Empty);
    };
    let cp = tenant_checkpoint_of(chain, &row)?;
    Ok(if trust.tenant_checkpoint(chain, &cp) {
        Stored::Signed(cp)
    } else {
        Stored::Unsigned
    })
}

/// The trusted keys that signed a checkpoint of the tenant chain `chain` that verifies. For
/// each key its rows are read newest first, as [`named_kids`] reads the default chain's, and
/// past [`SCAN_MAX`] rows of a key that do not verify the read fails (fail closed).
///
/// # Errors
///
/// [`AuditError::Storage`] past that cap; a store fault.
pub(super) fn tenant_named_kids(
    tx: &mut Tx<'_>,
    trust: &Trust,
    chain: &ChainRef,
) -> Result<BTreeSet<String>, AuditError> {
    let t = tenant_of(chain)?;
    let mut out = BTreeSet::new();
    for kid in trust.kids() {
        let rows = tx.query(
            concat!(
                "SELECT ",
                checkpoint_columns!(),
                " FROM tenant_checkpoints WHERE tenant = $1 AND kid = $2 \
                 ORDER BY seq DESC LIMIT $3"
            ),
            &[&t, &kid, &SCAN_MAX.saturating_add(1)],
        )?;
        let mut read = 0i64;
        for row in &rows {
            let cp = tenant_checkpoint_of(chain, row)?;
            if trust.tenant_checkpoint(chain, &cp) {
                out.insert(kid.clone());
                break;
            }
            read += 1;
            if read > SCAN_MAX {
                return Err(too_many_named(
                    &kid,
                    "tenant checkpoint",
                    usize::try_from(SCAN_MAX).unwrap_or(usize::MAX),
                ));
            }
        }
    }
    Ok(out)
}

/// Rows naming one key that do not verify, of each table, a retained-row search passes over
/// before it gives up ([`tenant_signed_at_or_below`]): the runtime role can insert a
/// checkpoint at any retained seq that has none, naming any key with any signature, so a
/// search that stopped at its first page could be filled. 16 pages of [`SCAN_MAX`].
pub(super) const RETAINED_SCAN_MAX: i64 = 16 * SCAN_MAX;

/// Whether `kid`, with the public key `key`, signed a retained version 2 checkpoint of the
/// tenant chain `chain` at or below `ceiling`, or a version 2 anchor of it whose prune record
/// is at or below `ceiling`, that verifies under that key alone. A stored ceiling of the chain
/// is admitted only for such a key (schema 20): a ceiling names a key the chain itself used.
/// A chain pruned past every row the key signed leaves the ceiling nothing to vouch for, so
/// the key is not admitted.
///
/// The rows naming `kid` are read newest first, a page of [`SCAN_MAX`] at a time, passing
/// over those that do not verify, up to [`RETAINED_SCAN_MAX`] rows of each table; past that
/// the answer is `false` (fail closed: the key is not trusted), and it is logged. Each page is
/// a read of the table's rows of the chain at or below the ceiling filtered by `kid`, which no
/// index covers.
///
/// # Errors
///
/// A store fault.
pub(super) fn tenant_signed_at_or_below(
    tx: &mut Tx<'_>,
    chain: &ChainRef,
    kid: &str,
    key: &[u8],
    ceiling: u64,
) -> Result<bool, AuditError> {
    let t = tenant_of(chain)?;
    let keys = CheckpointTrust::default()
        .with_key(kid.to_owned(), key.to_vec())
        .uncapped_keys();
    let top = i64::try_from(ceiling).unwrap_or(i64::MAX);
    // Checkpoints, by seq, below `below` on each page after the first.
    let (mut below, mut read) = (i64::MAX, 0_i64);
    loop {
        let rows = tx.query(
            concat!(
                "SELECT ",
                checkpoint_columns!(),
                " FROM tenant_checkpoints WHERE tenant = $1 AND kid = $2 AND seq <= $3 \
                 AND seq < $4 ORDER BY seq DESC LIMIT $5"
            ),
            &[&t, &kid, &top, &below, &SCAN_MAX],
        )?;
        for row in &rows {
            let cp = tenant_checkpoint_of(chain, row)?;
            if cp.tenant.is_some() && keys.verify_in(chain, &cp).is_ok() {
                return Ok(true);
            }
            below = i64::try_from(cp.seq).unwrap_or(i64::MAX);
        }
        read += i64::try_from(rows.len()).unwrap_or(i64::MAX);
        if i64::try_from(rows.len()).unwrap_or(i64::MAX) < SCAN_MAX {
            break;
        }
        if read >= RETAINED_SCAN_MAX {
            retained_scan_full(t, kid, "checkpoints");
            break;
        }
    }
    // Anchors, by the seq they prune through, below `below` on each page after the first.
    let (mut below, mut read) = (i64::MAX, 0_i64);
    loop {
        let rows = tx.query(
            concat!(
                "SELECT ",
                anchor_columns!(),
                " FROM tenant_audit_anchors WHERE tenant = $1 AND kid = $2 AND prune_seq <= $3 \
                 AND through_seq < $4 ORDER BY through_seq DESC LIMIT $5"
            ),
            &[&t, &kid, &top, &below, &SCAN_MAX],
        )?;
        for row in &rows {
            let a = tenant_anchor_of(chain, row)?;
            if a.anchor.tenant.is_some() && keys.verify_anchor_in(chain, &a.anchor).is_ok() {
                return Ok(true);
            }
            below = i64::try_from(a.anchor.through_seq).unwrap_or(i64::MAX);
        }
        read += i64::try_from(rows.len()).unwrap_or(i64::MAX);
        if i64::try_from(rows.len()).unwrap_or(i64::MAX) < SCAN_MAX {
            break;
        }
        if read >= RETAINED_SCAN_MAX {
            retained_scan_full(t, kid, "anchors");
            break;
        }
    }
    Ok(false)
}

/// Log a retained-row search of [`tenant_signed_at_or_below`] that read its most rows of one
/// table without finding one that verifies.
fn retained_scan_full(tenant: &str, kid: &str, table: &str) {
    tracing::warn!(
        tenant = %tenant,
        kid = %kid,
        rows = RETAINED_SCAN_MAX,
        "the search for a retained row a key signed read its most {table} that name the key \
         and none verifies: the key is not trusted under its stored ceiling (rows that name \
         it with a signature it did not make may fill the search)"
    );
}

/// The checkpoint and anchor rows of a chain, as stored, for its verify.
type VerifyRows = (Vec<Unverified<Checkpoint>>, Vec<Unverified<StoredAnchor>>);

/// Every checkpoint and anchor row of the tenant chain `chain`, oldest first, unverified: for
/// a signed verify only.
///
/// # Errors
///
/// A store fault.
pub(super) fn tenant_rows_for_verify(
    tx: &mut Tx<'_>,
    chain: &ChainRef,
) -> Result<VerifyRows, AuditError> {
    let t = tenant_of(chain)?;
    let checkpoints = tx
        .query(
            concat!(
                "SELECT ",
                checkpoint_columns!(),
                " FROM tenant_checkpoints WHERE tenant = $1 ORDER BY seq"
            ),
            &[&t],
        )?
        .iter()
        .map(|r| tenant_checkpoint_of(chain, r).map(Unverified))
        .collect::<Result<Vec<_>, _>>()?;
    let anchors = tx
        .query(
            concat!(
                "SELECT ",
                anchor_columns!(),
                " FROM tenant_audit_anchors WHERE tenant = $1 ORDER BY through_seq"
            ),
            &[&t],
        )?
        .iter()
        .map(|r| tenant_anchor_of(chain, r).map(Unverified))
        .collect::<Result<Vec<_>, _>>()?;
    Ok((checkpoints, anchors))
}

/// Store `cp`, a checkpoint of the tenant chain `chain`, unless its seq has one: `true` when
/// this wrote it. What is stored at a seq that had one is the caller's to read back, through
/// [`tenant_signed_checkpoint_at`].
///
/// # Errors
///
/// A store fault; the triggers' refusal of a checkpoint that names another hash than the row
/// at its seq.
pub(super) fn tenant_insert_checkpoint(
    tx: &mut Tx<'_>,
    chain: &ChainRef,
    cp: &Checkpoint,
) -> Result<bool, AuditError> {
    let t = tenant_of(chain)?;
    let seq = big(cp.seq, "seq")?;
    let n = tx.execute(
        "INSERT INTO tenant_checkpoints (tenant, seq, head_hash, at, kid, signature) \
         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (tenant, seq) DO NOTHING",
        &[&t, &seq, &cp.head_hash, &cp.at, &cp.kid, &cp.signature],
    )?;
    Ok(n == 1)
}

/// An anchor row of the chain of a tenant (`tenant_audit_anchors`): a version 2 anchor of that
/// tenant, as the row's `tenant` column says (multi-tenancy plan PR 5, part 5c), or a version 1
/// anchor of the imported section of an imported chain, by its `through_seq`
/// ([`tenant_checkpoint_of`] says how a chain named without its form reads it).
fn tenant_anchor_of(chain: &ChainRef, row: &Row) -> Result<StoredAnchor, AuditError> {
    let mut a = anchor_of(row)?;
    a.anchor.tenant = chain
        .tenant_at(a.anchor.through_seq)
        .map(|t| t.as_str().to_string());
    Ok(a)
}

impl Trust {
    /// Whether `a` is an anchor of the tenant chain `chain` (a version 2 anchor naming its
    /// tenant, signed over that payload) with a valid signature by a key that may vouch for it,
    /// as [`Trust::tenant_checkpoint`]: under a ceiling of that chain, its prune record at or
    /// below the ceiling, as for the default chain's anchors.
    pub(super) fn tenant_anchor(&self, chain: &ChainRef, a: &Anchor) -> bool {
        chain.tenant().is_some()
            && crate::checkpoint::version_problem(chain, a.through_seq, a.tenant.as_deref())
                .is_none()
            && self.vouches_in_tenant_chain(&a.kid, a.tenant.as_deref(), a.prune_seq)
            && self.verifies(&a.kid, a.context(), &a.signing_payload(), &a.signature)
    }

    /// [`Trust::anchor_trusted`] for a tenant's chain.
    fn tenant_anchor_trusted(&self, chain: &ChainRef, a: &StoredAnchor) -> bool {
        a.state == AnchorState::Done || self.tenant_anchor(chain, &a.anchor)
    }
}

/// The anchors of `chain` below `below`, newest first, a page at most, of state `state` when
/// it is given.
fn tenant_anchors_below(
    tx: &mut Tx<'_>,
    chain: &ChainRef,
    below: i64,
    state: Option<&str>,
) -> Result<Vec<StoredAnchor>, AuditError> {
    let t = tenant_of(chain)?;
    match state {
        None => tx.query(
            concat!(
                "SELECT ",
                anchor_columns!(),
                " FROM tenant_audit_anchors WHERE tenant = $3 AND through_seq < $1 \
                 ORDER BY through_seq DESC LIMIT $2"
            ),
            &[&below, &PAGE, &t],
        )?,
        Some(s) => tx.query(
            concat!(
                "SELECT ",
                anchor_columns!(),
                " FROM tenant_audit_anchors WHERE tenant = $3 AND through_seq < $1 \
                 AND state = $4 ORDER BY through_seq DESC LIMIT $2"
            ),
            &[&below, &PAGE, &t, &s],
        )?,
    }
    .iter()
    .map(|r| tenant_anchor_of(chain, r))
    .collect()
}

/// [`trusted_anchor`] for the tenant chain `chain`: its newest anchor marked done, or a newer
/// one that verifies as an anchor of that chain ([`Trust::tenant_anchor`]).
///
/// # Errors
///
/// As [`trusted_anchor`].
pub(super) fn tenant_trusted_anchor(
    tx: &mut Tx<'_>,
    trust: &Trust,
    chain: &ChainRef,
) -> Result<Option<StoredAnchor>, AuditError> {
    let done = tenant_anchors_below(tx, chain, i64::MAX, Some("done"))?
        .into_iter()
        .next();
    let floor = done.as_ref().map_or(-1, |a| bound(a.anchor.through_seq));
    let mut below = i64::MAX;
    let mut passed = 0usize;
    loop {
        let rows = tenant_anchors_below(tx, chain, below, Some("deleting"))?;
        let full = i64::try_from(rows.len()).unwrap_or(i64::MAX) >= PAGE;
        for a in rows {
            let t = bound(a.anchor.through_seq);
            if t <= floor {
                return Ok(done);
            }
            below = t;
            if trust.tenant_anchor(chain, &a.anchor) {
                return Ok(Some(a));
            }
            passed += 1;
            if passed > ANCHOR_SCAN_MAX {
                return Err(too_many_unsigned(done.map_or(0, |d| d.anchor.through_seq)));
            }
        }
        if !full {
            return Ok(done);
        }
    }
}

/// [`signed_anchor`] for the tenant chain `chain`.
///
/// # Errors
///
/// As [`trusted_anchor`].
pub(super) fn tenant_signed_anchor(
    tx: &mut Tx<'_>,
    trust: &Trust,
    chain: &ChainRef,
) -> Result<Option<StoredAnchor>, AuditError> {
    Ok(tenant_trusted_anchor(tx, trust, chain)?.filter(|a| trust.tenant_anchor(chain, &a.anchor)))
}

/// The newest anchor of the tenant chain `chain` that verifies under `trust`, in either state.
/// Other than [`tenant_signed_anchor`], an anchor marked done that does not verify hides no
/// older one: this answers what a set of keys vouches for, not where a read may start. Only
/// anchors that name a key of `trust` are read.
///
/// # Errors
///
/// As [`trusted_anchor`].
pub(super) fn tenant_newest_signed(
    tx: &mut Tx<'_>,
    trust: &Trust,
    chain: &ChainRef,
) -> Result<Option<StoredAnchor>, AuditError> {
    let t = tenant_of(chain)?;
    let kids = trust.kids();
    let mut below = i64::MAX;
    let mut passed = 0usize;
    loop {
        let rows = tx.query(
            concat!(
                "SELECT ",
                anchor_columns!(),
                " FROM tenant_audit_anchors WHERE tenant = $3 AND through_seq < $1 \
                 AND kid = ANY($4) ORDER BY through_seq DESC LIMIT $2"
            ),
            &[&below, &PAGE, &t, &kids],
        )?;
        for r in &rows {
            let a = tenant_anchor_of(chain, r)?;
            if trust.tenant_anchor(chain, &a.anchor) {
                return Ok(Some(a));
            }
            below = bound(a.anchor.through_seq);
            passed += 1;
            if passed > ANCHOR_SCAN_MAX {
                return Err(too_many_unsigned(a.anchor.through_seq));
            }
        }
        if i64::try_from(rows.len()).unwrap_or(i64::MAX) < PAGE {
            return Ok(None);
        }
    }
}

/// The newest anchor stored for the tenant chain `chain`, in either state, when it does not
/// verify under `trust`; `None` when it does, or for a chain with no anchor.
///
/// # Errors
///
/// A store fault.
pub(super) fn tenant_newest_unsigned(
    tx: &mut Tx<'_>,
    trust: &Trust,
    chain: &ChainRef,
) -> Result<Option<crate::UnverifiedAnchor>, AuditError> {
    Ok(tenant_anchors_below(tx, chain, i64::MAX, None)?
        .into_iter()
        .next()
        .filter(|a| !trust.tenant_anchor(chain, &a.anchor))
        .map(|a| crate::UnverifiedAnchor {
            through_seq: a.anchor.through_seq,
            kid: a.anchor.kid,
        }))
}

/// The newest seq that a checkpoint or an anchor stored for the chain of `tenant` covers, of the
/// tenant's own part of it (an import's part is left out), 0 for the checkpoint of a chain that had
/// no record; `None` for none. Nothing is verified: it
/// is for a chain that may have no trust in force, and says how far the store holds signatures,
/// never that they are good.
///
/// # Errors
///
/// A store fault.
pub(super) fn tenant_signed_through(
    tx: &mut Tx<'_>,
    tenant: &TenantId,
) -> Result<Option<u64>, AuditError> {
    let row = tx.query_one(
        "SELECT GREATEST((SELECT max(seq) FROM tenant_checkpoints \
           WHERE tenant = $1 AND seq >= own.low), \
           (SELECT max(through_seq) FROM tenant_audit_anchors \
           WHERE tenant = $1 AND through_seq >= own.low)) \
         FROM (SELECT COALESCE((SELECT v2_from_seq FROM chain_meta \
           WHERE tenant = $1 AND genesis_version = 1), 0) AS low) own",
        &[&tenant.as_str()],
    )?;
    get::<Option<i64>>(&row, 0)?.map(seq_of).transpose()
}

/// [`prune_blocker`] for the tenant chain `chain`.
///
/// # Errors
///
/// As [`prune_blocker`].
pub(super) fn tenant_prune_blocker(
    tx: &mut Tx<'_>,
    trust: &Trust,
    chain: &ChainRef,
) -> Result<Option<StoredAnchor>, AuditError> {
    if let Some(top) = tenant_anchors_below(tx, chain, i64::MAX, None)?
        .into_iter()
        .next()
    {
        if !trust.tenant_anchor(chain, &top.anchor) {
            return Err(untrusted(top.anchor.through_seq));
        }
    }
    let t = tenant_of(chain)?;
    let Some(oldest) = tx
        .query_opt(
            concat!(
                "SELECT ",
                anchor_columns!(),
                " FROM tenant_audit_anchors WHERE tenant = $1 AND state = 'deleting' \
                 ORDER BY through_seq LIMIT 1"
            ),
            &[&t],
        )?
        .map(|r| tenant_anchor_of(chain, &r))
        .transpose()?
    else {
        return Ok(None);
    };
    if !trust.tenant_anchor(chain, &oldest.anchor) {
        return Err(untrusted(oldest.anchor.through_seq));
    }
    Ok(Some(oldest))
}

/// [`anchor_at`] for the tenant chain `chain`.
///
/// # Errors
///
/// As [`anchor_at`].
pub(super) fn tenant_anchor_at(
    tx: &mut Tx<'_>,
    trust: &Trust,
    chain: &ChainRef,
    through: u64,
) -> Result<Option<StoredAnchor>, AuditError> {
    let t = tenant_of(chain)?;
    let Ok(at) = i64::try_from(through) else {
        return Ok(None);
    };
    let Some(a) = tx
        .query_opt(
            concat!(
                "SELECT ",
                anchor_columns!(),
                " FROM tenant_audit_anchors WHERE tenant = $1 AND through_seq = $2"
            ),
            &[&t, &at],
        )?
        .map(|r| tenant_anchor_of(chain, &r))
        .transpose()?
    else {
        return Ok(None);
    };
    if !trust.tenant_anchor(chain, &a.anchor) {
        return Err(untrusted(through));
    }
    Ok(Some(a))
}

/// [`any_deleting`] for the tenant chain `chain`.
///
/// # Errors
///
/// A store fault.
pub(super) fn tenant_any_deleting(tx: &mut Tx<'_>, chain: &ChainRef) -> Result<bool, AuditError> {
    let t = tenant_of(chain)?;
    get(
        &tx.query_one(
            "SELECT EXISTS (SELECT 1 FROM tenant_audit_anchors \
             WHERE tenant = $1 AND state = 'deleting')",
            &[&t],
        )?,
        0,
    )
}

/// [`lock_deleting_anchor`] for the tenant chain `chain`: its oldest anchor still deleting,
/// row-locked and checked against that chain's own checkpoint, prune record and previous
/// anchor before any delete.
///
/// # Errors
///
/// As [`lock_deleting_anchor`].
pub(super) fn tenant_lock_deleting_anchor(
    tx: &mut Tx<'_>,
    trust: &Trust,
    chain: &ChainRef,
) -> Result<Option<StoredAnchor>, AuditError> {
    let t = tenant_of(chain)?;
    let Some(a) = tx
        .query_opt(
            concat!(
                "SELECT ",
                anchor_columns!(),
                " FROM tenant_audit_anchors WHERE tenant = $1 AND state = 'deleting' \
                 ORDER BY through_seq LIMIT 1 FOR UPDATE"
            ),
            &[&t],
        )?
        .map(|r| tenant_anchor_of(chain, &r))
        .transpose()?
    else {
        return Ok(None);
    };
    let anchor = &a.anchor;
    let refuse = |why: &str| crate::prune::anchor_refused(chain, anchor.through_seq, why);
    if !trust.tenant_anchor(chain, anchor) {
        return Err(refuse(crate::prune::ANCHOR_UNSIGNED));
    }
    let cp = tenant_signed_checkpoint_at(tx, trust, chain, anchor.through_seq)?;
    if !cp.is_some_and(|cp| cp.head_hash == anchor.through_hash) {
        return Err(refuse("no signed checkpoint of its hash at its boundary"));
    }
    let record = super::tenant_chain::tenant_entry_at(tx, chain, anchor.prune_seq)?;
    if !record.is_some_and(|e| {
        e.entry_hash == anchor.prune_entry_hash && anchor.check_prune_record(&e).is_ok()
    }) {
        return Err(refuse("its prune record is not in its chain"));
    }
    let through = big(anchor.through_seq, "seq")?;
    let previous: Option<i64> = get(
        &tx.query_one(
            "SELECT max(through_seq) FROM tenant_audit_anchors \
             WHERE tenant = $1 AND through_seq < $2",
            &[&t, &through],
        )?,
        0,
    )?;
    if previous.map(seq_of).transpose()? != anchor.previous_through_seq {
        return Err(refuse("it does not name the anchor before it"));
    }
    Ok(Some(a))
}

/// [`listed_anchors`] for the tenant chain `chain`.
///
/// # Errors
///
/// A store fault.
pub(super) fn tenant_listed_anchors(
    tx: &mut Tx<'_>,
    trust: &Trust,
    chain: &ChainRef,
    list: AnchorList,
) -> Result<Vec<StoredAnchor>, AuditError> {
    let mut out = Vec::new();
    match list {
        AnchorList::Before(before, n) => {
            let mut below = bound(before);
            while out.len() < n {
                let rows = tenant_anchors_below(tx, chain, below, None)?;
                let full = i64::try_from(rows.len()).unwrap_or(i64::MAX) >= PAGE;
                for a in rows {
                    below = bound(a.anchor.through_seq);
                    if trust.tenant_anchor_trusted(chain, &a) {
                        out.push(a);
                        if out.len() >= n {
                            break;
                        }
                    }
                }
                if !full {
                    break;
                }
            }
        }
        AnchorList::Unshipped => {
            let t = tenant_of(chain)?;
            let rows = tx.query(
                concat!(
                    "SELECT ",
                    anchor_columns!(),
                    " FROM tenant_audit_anchors WHERE tenant = $1 AND shipped_at IS NULL \
                     ORDER BY through_seq"
                ),
                &[&t],
            )?;
            for row in &rows {
                let a = tenant_anchor_of(chain, row)?;
                if trust.tenant_anchor_trusted(chain, &a) {
                    out.push(a);
                }
            }
        }
    }
    Ok(out)
}

/// The checkpoints of `chain` with `lo <= seq <= hi` that verify, newest first, among the
/// newest `max_rows` rows there: the boundaries a prune's plan looks at.
///
/// # Errors
///
/// A store fault.
pub(super) fn tenant_signed_down(
    tx: &mut Tx<'_>,
    trust: &Trust,
    chain: &ChainRef,
    lo: u64,
    hi: u64,
    max_rows: i64,
) -> Result<Vec<Checkpoint>, AuditError> {
    let t = tenant_of(chain)?;
    let (lo, hi) = (bound(lo), bound(hi));
    let rows = tx.query(
        concat!(
            "SELECT ",
            checkpoint_columns!(),
            " FROM tenant_checkpoints WHERE tenant = $1 AND seq >= $2 AND seq <= $3 \
             ORDER BY seq DESC LIMIT $4"
        ),
        &[&t, &lo, &hi, &max_rows],
    )?;
    let mut out = Vec::new();
    for row in &rows {
        let cp = tenant_checkpoint_of(chain, row)?;
        if trust.tenant_checkpoint(chain, &cp) {
            out.push(cp);
        }
    }
    Ok(out)
}

/// Store the anchor `a` of the tenant chain `chain` with `state`, in a prune's transaction
/// (the insert trigger of schema 15 holds it to the prune).
///
/// # Errors
///
/// A store fault; the trigger's refusal.
pub(super) fn tenant_insert_anchor(
    tx: &mut Tx<'_>,
    chain: &ChainRef,
    a: &Anchor,
    state: AnchorState,
) -> Result<(), AuditError> {
    let t = tenant_of(chain)?;
    let through = big(a.through_seq, "seq")?;
    let prune = big(a.prune_seq, "seq")?;
    let previous = a.previous_through_seq.map(|p| big(p, "seq")).transpose()?;
    tx.execute(
        "INSERT INTO tenant_audit_anchors (tenant, through_seq, through_hash, prune_seq, \
         prune_entry_hash, previous_through_seq, archive_sha256, at, kid, signature, state, \
         shipped_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, NULL)",
        &[
            &t,
            &through,
            &a.through_hash,
            &prune,
            &a.prune_entry_hash,
            &previous,
            &a.archive_sha256,
            &a.at,
            &a.kid,
            &a.signature,
            &state.as_str(),
        ],
    )?;
    Ok(())
}

/// The end of a prune's deletes on the tenant chain `chain` under the anchor through `b`: its
/// checkpoints below `b` deleted and the anchor marked done (the prune role's, schema 15).
///
/// # Errors
///
/// A store fault; the triggers' refusal.
pub(super) fn tenant_finish_prune(
    tx: &mut Tx<'_>,
    chain: &ChainRef,
    b: i64,
) -> Result<(), AuditError> {
    let t = tenant_of(chain)?;
    tx.execute(
        "DELETE FROM tenant_checkpoints WHERE tenant = $1 AND seq < $2",
        &[&t, &b],
    )?;
    tx.execute(
        "UPDATE tenant_audit_anchors SET state = 'done' WHERE tenant = $1 AND through_seq = $2",
        &[&t, &b],
    )?;
    Ok(())
}

/// Mark the anchor of the tenant chain `chain` through `through` shipped at `at`, once.
///
/// # Errors
///
/// A store fault; the trigger's refusal of a role that is not the prune role.
pub(super) fn tenant_mark_anchor_shipped(
    tx: &mut Tx<'_>,
    chain: &ChainRef,
    through: i64,
    at: &str,
) -> Result<(), AuditError> {
    let t = tenant_of(chain)?;
    tx.execute(
        "UPDATE tenant_audit_anchors SET shipped_at = $3 \
         WHERE tenant = $1 AND through_seq = $2 AND shipped_at IS NULL",
        &[&t, &through, &at],
    )?;
    Ok(())
}

/// What the rollback check reads of the checkpoint row of the tenant chain `chain` at `seq`:
/// `None` when there is none, its `(head_hash, signature)` when it verifies as one of that
/// chain under the rule of the reference ([`Trust::tenant_checkpoint_as_reference`]: a key's
/// ceiling does not count here), and two empty strings when it does not (a row that differs
/// from the sink's).
///
/// # Errors
///
/// A store fault.
pub(super) fn tenant_checkpoint_row_at(
    tx: &mut Tx<'_>,
    trust: &Trust,
    chain: &ChainRef,
    seq: u64,
) -> Result<Option<(String, String)>, AuditError> {
    let t = tenant_of(chain)?;
    let Ok(at) = i64::try_from(seq) else {
        return Ok(None);
    };
    let Some(row) = tx.query_opt(
        concat!(
            "SELECT ",
            checkpoint_columns!(),
            " FROM tenant_checkpoints WHERE tenant = $1 AND seq = $2"
        ),
        &[&t, &at],
    )?
    else {
        return Ok(None);
    };
    let cp = tenant_checkpoint_of(chain, &row)?;
    Ok(Some(if trust.tenant_checkpoint_as_reference(chain, &cp) {
        (cp.head_hash, cp.signature)
    } else {
        (String::new(), String::new())
    }))
}

/// [`tenant_checkpoint_row_at`] for many chains in one statement, by the tenant the row names:
/// the row of each tenant of `asked` at the seq beside it, judged under the trust `trust_of` has
/// for that tenant. A chain with no such row is not in the answer.
///
/// # Errors
///
/// A store fault; a row that names a tenant not asked for.
pub(super) fn tenant_checkpoint_rows_at(
    tx: &mut Tx<'_>,
    asked: &[(&TenantId, i64)],
    trust_of: &BTreeMap<&str, &std::sync::Arc<Trust>>,
) -> Result<BTreeMap<String, (String, String)>, AuditError> {
    let (tenants, seqs): (Vec<&str>, Vec<i64>) =
        asked.iter().map(|(t, seq)| (t.as_str(), *seq)).unzip();
    let asked = by_name(asked.iter().map(|(t, _)| *t));
    tx.query(
        concat!(
            "SELECT k.* FROM unnest($1::text[], $2::bigint[]) AS r(t, s) CROSS JOIN LATERAL \
             (SELECT ",
            checkpoint_columns!(),
            ", tenant FROM tenant_checkpoints WHERE tenant = r.t AND seq = r.s LIMIT 1) k"
        ),
        &[&tenants, &seqs],
    )?
    .iter()
    .map(|row| {
        let tenant = named(&asked, row, 5)?;
        let chain = ChainRef::of(tenant);
        let cp = tenant_checkpoint_of(&chain, row)?;
        let vouched = trust_of
            .get(tenant.as_str())
            .is_some_and(|trust| trust.tenant_checkpoint_as_reference(&chain, &cp));
        let found = if vouched {
            (cp.head_hash, cp.signature)
        } else {
            (String::new(), String::new())
        };
        Ok((tenant.as_str().to_owned(), found))
    })
    .collect()
}

/// The newest checkpoint row of each of `chains`, whether or not it verifies, by the tenant the
/// row names: one statement, one row for each chain. When it verifies it is the newest of
/// [`tenant_signed_before`]; when it does not, one behind it may.
///
/// # Errors
///
/// As [`tenant_checkpoint_rows_at`].
pub(super) fn tenant_newest_checkpoints(
    tx: &mut Tx<'_>,
    chains: &BTreeMap<String, ChainRef>,
) -> Result<BTreeMap<String, Checkpoint>, AuditError> {
    let names: Vec<&str> = chains.keys().map(String::as_str).collect();
    tx.query(
        concat!(
            "SELECT p.* FROM unnest($1::text[]) AS c(name) CROSS JOIN LATERAL (SELECT ",
            checkpoint_columns!(),
            ", tenant FROM tenant_checkpoints WHERE tenant = c.name \
             ORDER BY seq DESC LIMIT 1) p"
        ),
        &[&names],
    )?
    .iter()
    .map(|row| {
        let name: String = get(row, 5)?;
        let chain = chains.get(&name).ok_or_else(not_asked_for)?;
        let cp = tenant_checkpoint_of(chain, row)?;
        Ok((name, cp))
    })
    .collect()
}

/// The newest anchor of each chain of `tenants`, whatever its state and whether or not it
/// verifies, by the tenant the row names: one statement, one row for each chain. When it
/// verifies it is [`tenant_signed_anchor`]'s answer; when it does not, that chain's anchors are
/// to be read on their own.
///
/// # Errors
///
/// As [`tenant_checkpoint_rows_at`].
pub(super) fn tenant_newest_anchors(
    tx: &mut Tx<'_>,
    tenants: &[&TenantId],
) -> Result<BTreeMap<String, StoredAnchor>, AuditError> {
    let names: Vec<&str> = tenants.iter().map(|t| t.as_str()).collect();
    let asked = by_name(tenants.iter().copied());
    tx.query(
        concat!(
            "SELECT a.* FROM unnest($1::text[]) AS c(name) CROSS JOIN LATERAL (SELECT ",
            anchor_columns!(),
            ", tenant FROM tenant_audit_anchors WHERE tenant = c.name \
             ORDER BY through_seq DESC LIMIT 1) a"
        ),
        &[&names],
    )?
    .iter()
    .map(|row| {
        let tenant = named(&asked, row, 11)?;
        let anchor = tenant_anchor_of(&ChainRef::of(tenant), row)?;
        Ok((tenant.as_str().to_owned(), anchor))
    })
    .collect()
}

/// By `(kid, ceiling)`, whether a chain used the key at or below the ceiling.
pub(super) type Used = BTreeMap<(String, u64), bool>;

/// [`tenant_signed_at_or_below`] for many keys of many chains, in one statement for the
/// checkpoints and one for the anchors: the newest row of each that names the key. A chain used
/// the key when such a row verifies, and did not when neither table has one. A key with rows of
/// which none of these two verifies is not in the answer: older ones may, so it is to be asked
/// on its own. So is a key with one that does not decode.
///
/// # Errors
///
/// A store fault.
pub(super) fn tenants_signed_at_or_below(
    tx: &mut Tx<'_>,
    asked: &[super::chain_key_reads::Asked<'_>],
) -> Result<BTreeMap<TenantId, Used>, AuditError> {
    let mut out: BTreeMap<TenantId, Used> = BTreeMap::new();
    if asked.is_empty() {
        return Ok(out);
    }
    let (mut names, mut kids, mut tops) = (Vec::new(), Vec::new(), Vec::new());
    for (chain, kid, _, ceiling) in asked {
        names.push(tenant_of(chain)?);
        kids.push(kid.as_str());
        tops.push(i64::try_from(*ceiling).unwrap_or(i64::MAX));
    }
    let checkpoints = tx.query(
        concat!(
            "SELECT k.*, r.n FROM unnest($1::text[], $2::text[], $3::bigint[]) \
             WITH ORDINALITY AS r(t, kid, top, n) CROSS JOIN LATERAL (SELECT ",
            checkpoint_columns!(),
            " FROM tenant_checkpoints WHERE tenant = r.t AND kid = r.kid \
             AND seq <= r.top ORDER BY seq DESC LIMIT 1) k"
        ),
        &[&names, &kids, &tops],
    )?;
    let anchors = tx.query(
        concat!(
            "SELECT a.*, r.n FROM unnest($1::text[], $2::text[], $3::bigint[]) \
             WITH ORDINALITY AS r(t, kid, top, n) CROSS JOIN LATERAL (SELECT ",
            anchor_columns!(),
            " FROM tenant_audit_anchors WHERE tenant = r.t AND kid = r.kid \
             AND prune_seq <= r.top ORDER BY through_seq DESC LIMIT 1) a"
        ),
        &[&names, &kids, &tops],
    )?;
    // For each of `asked`, of each row found: whether it verifies, `None` when it does not
    // decode.
    let mut found: Vec<Vec<Option<bool>>> = vec![Vec::new(); asked.len()];
    let place = |row: &Row, at: usize| -> Result<usize, AuditError> {
        let n: i64 = get(row, at)?;
        usize::try_from(n - 1)
            .ok()
            .filter(|i| *i < asked.len())
            .ok_or_else(|| AuditError::Storage("a row of a key that was not asked for".into()))
    };
    let only = |i: usize| {
        let (chain, kid, key, _) = &asked[i];
        let keys = CheckpointTrust::default()
            .with_key(kid.clone(), key.clone())
            .uncapped_keys();
        (*chain, keys)
    };
    for row in &checkpoints {
        let i = place(row, 5)?;
        let (chain, keys) = only(i);
        let read = tenant_checkpoint_of(chain, row).ok();
        found[i].push(read.map(|cp| cp.tenant.is_some() && keys.verify_in(chain, &cp).is_ok()));
    }
    for row in &anchors {
        let i = place(row, 11)?;
        let (chain, keys) = only(i);
        let read = tenant_anchor_of(chain, row).ok();
        found[i].push(
            read.map(|a| {
                a.anchor.tenant.is_some() && keys.verify_anchor_in(chain, &a.anchor).is_ok()
            }),
        );
    }
    for ((chain, kid, _, ceiling), rows) in asked.iter().zip(found) {
        let used = rows.contains(&Some(true));
        // Not settled here: that chain's own read finds an older row, or answers the error.
        if rows.contains(&None) || (!used && !rows.is_empty()) {
            continue;
        }
        if let Some(tenant) = chain.tenant() {
            let of = out.entry(tenant.clone()).or_default();
            of.insert((kid.clone(), *ceiling), used);
        }
    }
    Ok(out)
}

/// `tenants` by their names.
fn by_name<'a>(tenants: impl Iterator<Item = &'a TenantId>) -> BTreeMap<&'a str, &'a TenantId> {
    tenants.map(|t| (t.as_str(), t)).collect()
}

/// The one of `asked` that column `i` of `row` names.
fn named<'a>(
    asked: &BTreeMap<&str, &'a TenantId>,
    row: &Row,
    i: usize,
) -> Result<&'a TenantId, AuditError> {
    let name: String = get(row, i)?;
    asked.get(name.as_str()).copied().ok_or_else(not_asked_for)
}

fn not_asked_for() -> AuditError {
    AuditError::Storage("a row of a tenant's chain that was not asked for".into())
}

/// Names on rows that do not verify that [`named_kids`] reports, at most, from each table (they
/// are for a warning only).
const OTHER_KIDS_MAX: i64 = 64;

fn too_many_named(kid: &str, table: &str, max: usize) -> AuditError {
    AuditError::Storage(format!(
        "more than {max} {table} rows name the trusted kid `{kid}` above the newest one that \
         verifies under it, and none of them verifies: the keys in force are not changed. Check \
         first whether a node whose keys file is stale signs with that key (its rows are \
         honest); only rows that are forged may be removed, by the schema owner (ADR-0037, \
         repairs)"
    ))
}

/// The keys the handle trusts that signed a checkpoint at or past `floor`, or an anchor, that
/// verifies, each with the highest seq it signed (an anchor counts at its prune record's seq);
/// then up to [`OTHER_KIDS_MAX`] names the other rows carry (a key the handle does not hold
/// cannot be told from a forged name, so these are for a warning only). The server refuses to
/// start, or to drop a key, while a row that verifies names it, and a key the file drops keeps
/// the seq found here as its ceiling ([`AuditLog::plan_checkpoint_trust`]).
///
/// The scan is bounded: for each trusted key it reads its rows newest first, and fails at the
/// first row past [`SCAN_MAX`] checkpoints (or [`ANCHOR_SCAN_MAX`] anchors) that do not verify
/// (fail closed, as no cap the runtime role can fill may hide a key's real rows): 256 rows that
/// do not verify above a real one still find it. Of a key under a ceiling it reads no row above
/// it: none of those counts, whoever signed it. There is no index on `kid`: on a key with few
/// rows, the checkpoint query walks the rows at or past `floor` (the retained ones), which the
/// log's bound and its prunes bound, not this cap.
///
/// # Errors
///
/// [`AuditError::Storage`] past those caps; a store fault.
///
/// [`AuditLog::plan_checkpoint_trust`]: crate::AuditLog::plan_checkpoint_trust
pub(super) fn named_kids(
    tx: &mut Tx<'_>,
    trust: &Trust,
    floor: i64,
) -> Result<(BTreeMap<String, u64>, BTreeSet<String>), AuditError> {
    let mut verified: BTreeMap<String, u64> = BTreeMap::new();
    let ceilings: BTreeMap<String, u64> = trust.state().ceilings;
    for kid in trust.kids() {
        let through = ceilings.get(&kid).map_or(i64::MAX, |&c| bound(c));
        let mut below = through.saturating_add(1);
        let mut read = 0i64;
        'checkpoints: loop {
            let rows = tx.query(
                concat!(
                    "SELECT ",
                    checkpoint_columns!(),
                    " FROM checkpoints WHERE kid = $1 AND seq >= $2 AND seq < $3 \
                     ORDER BY seq DESC LIMIT $4"
                ),
                &[&kid, &floor, &below, &PAGE],
            )?;
            let full = i64::try_from(rows.len()).unwrap_or(i64::MAX) >= PAGE;
            for row in &rows {
                let cp = checkpoint_of(row)?;
                below = big(cp.seq, "seq")?;
                if trust.checkpoint(&cp) {
                    verified.insert(kid.clone(), cp.seq);
                    break 'checkpoints;
                }
                read += 1;
                if read > SCAN_MAX {
                    return Err(too_many_named(
                        &kid,
                        "checkpoint",
                        usize::try_from(SCAN_MAX).unwrap_or(usize::MAX),
                    ));
                }
            }
            if !full {
                break;
            }
        }
        let mut below = i64::MAX;
        let mut read = 0usize;
        'anchors: loop {
            let rows = tx.query(
                concat!(
                    "SELECT ",
                    anchor_columns!(),
                    " FROM audit_anchors WHERE kid = $1 AND through_seq < $2 AND prune_seq <= $4 \
                     ORDER BY through_seq DESC LIMIT $3"
                ),
                &[&kid, &below, &PAGE, &through],
            )?;
            let full = i64::try_from(rows.len()).unwrap_or(i64::MAX) >= PAGE;
            for row in &rows {
                let a = anchor_of(row)?;
                below = bound(a.anchor.through_seq);
                if trust.anchor(&a.anchor) {
                    let seq = verified.entry(kid.clone()).or_insert(0);
                    *seq = (*seq).max(a.anchor.prune_seq);
                    break 'anchors;
                }
                read += 1;
                if read > ANCHOR_SCAN_MAX {
                    return Err(too_many_named(&kid, "anchor", ANCHOR_SCAN_MAX));
                }
            }
            if !full {
                break;
            }
        }
    }
    let mut other = BTreeSet::new();
    for row in tx.query(
        "SELECT DISTINCT kid FROM checkpoints WHERE seq >= $1 ORDER BY kid LIMIT $2",
        &[&floor, &OTHER_KIDS_MAX],
    )? {
        other.insert(get::<String>(&row, 0)?);
    }
    for row in tx.query(
        "SELECT DISTINCT kid FROM audit_anchors ORDER BY kid LIMIT $1",
        &[&OTHER_KIDS_MAX],
    )? {
        other.insert(get::<String>(&row, 0)?);
    }
    other.retain(|k| !verified.contains_key(k));
    Ok((verified, other))
}

/// Whether a prune anchor of the default chain names `kid`, verified or not. The anchors have
/// no floor, as in [`named_kids`].
pub(super) fn anchor_names(tx: &mut Tx<'_>, kid: &str) -> Result<bool, AuditError> {
    get(
        &tx.query_one(
            "SELECT EXISTS (SELECT 1 FROM audit_anchors WHERE kid = $1)",
            &[&kid],
        )?,
        0,
    )
}

/// Whether a checkpoint of the default chain at or past `floor` names `kid`, verified or not:
/// the rows [`named_kids`] walks.
pub(super) fn checkpoint_names(tx: &mut Tx<'_>, kid: &str, floor: i64) -> Result<bool, AuditError> {
    get(
        &tx.query_one(
            "SELECT EXISTS (SELECT 1 FROM checkpoints WHERE kid = $1 AND seq >= $2)",
            &[&kid, &floor],
        )?,
        0,
    )
}

/// The tenants, of all that `tx` may read or `tenant` alone, with a checkpoint or a prune
/// anchor in their chain that names `kid`, verified or not. As [`tenant_named_kids`], with no
/// floor: a prune of such a chain deletes the checkpoints below it.
pub(super) fn chains_naming(
    tx: &mut Tx<'_>,
    tenant: Option<&TenantId>,
    kid: &str,
) -> Result<Vec<String>, AuditError> {
    let t = tenant.map(TenantId::as_str);
    tx.query(
        "SELECT tenant FROM tenant_checkpoints WHERE kid = $1 AND ($2::text IS NULL OR tenant = $2) \
         UNION SELECT tenant FROM tenant_audit_anchors \
         WHERE kid = $1 AND ($2::text IS NULL OR tenant = $2)",
        &[&kid, &t],
    )?
    .iter()
    .map(|r| get(r, 0))
    .collect()
}

/// The first seq a read returns is past this: the trusted anchor's `through_seq`, or 0.
///
/// When a `deleting` anchor above it does not verify, a prune this handle cannot check may
/// have deleted rows past the floor (another handle's, signed by a key this one lacks, or rows
/// deleted by hand): then the row past the floor must be there, or the read fails rather than
/// answer over a hole. The deletes go from the oldest row up, so a step's hole starts there.
///
/// # Errors
///
/// As [`trusted_anchor`]; [`AuditError::Corrupt`] when the row past the floor is missing
/// in that case.
pub(super) fn read_floor(tx: &mut Tx<'_>, trust: &Trust) -> Result<u64, AuditError> {
    let (anchor, passed) = trusted_and_passed(tx, trust)?;
    let floor = anchor.map_or(0, |a| a.anchor.through_seq);
    if passed {
        let next = floor.saturating_add(1);
        if next <= head_seq(tx)? && !row_there(tx, next)? {
            return Err(missing(next, floor));
        }
    }
    Ok(floor)
}

/// Whether `audit` holds a row at `seq`.
fn row_there(tx: &mut Tx<'_>, seq: u64) -> Result<bool, AuditError> {
    get(
        &tx.query_one(
            "SELECT EXISTS (SELECT 1 FROM audit WHERE seq = $1)",
            &[&bound(seq)],
        )?,
        0,
    )
}

/// The error of a read that finds the row at `seq` missing past the floor at `floor`.
pub(super) fn missing(seq: u64, floor: u64) -> AuditError {
    AuditError::Corrupt {
        seq,
        detail: format!(
            "the row is missing, past the newest prune anchor this handle trusts (through seq \
             {floor}): a prune under an anchor this handle cannot verify deleted rows. Give \
             the handle every key of the JWKS; otherwise see ADR-0037, repairs"
        ),
    }
}

/// The head's seq, read in `tx`.
pub(super) fn head_seq(tx: &mut Tx<'_>) -> Result<u64, AuditError> {
    seq_of(get(
        &tx.query_one("SELECT seq FROM audit_head WHERE id = 1", &[])?,
        0,
    )?)
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    /// Files that may name the two tables anywhere: this module, the schema (`migrations.rs`,
    /// the SQL it runs) and the SQLite store, which has tables of its own of the same names.
    const FREE: &[&str] = &[
        "postgres/trust.rs",
        "postgres/migrations.rs",
        "postgres/triggers.sql",
        "postgres/tenant_chains.sql",
        "postgres/tenant_prune.sql",
        "postgres/roles.sql",
        "sqlite/",
    ];

    /// Every other string in the crate's source that names either table, word for word (white
    /// space aside), with the one file it may be in: the writes the signer and a prune make,
    /// and messages. A new one fails the test until it is added here, after a look at whether
    /// it reads a row.
    const ALLOWED: &[(&str, &str)] = &[
        // `attenuo store enable-encryption` counts the anchors, to refuse its first write when a
        // prune wrote one after the checks. It reads nothing of them.
        (
            "postgres/enable_encryption.rs",
            "SELECT (SELECT epoch FROM cluster_epoch WHERE id = 1), h.seq, h.entry_hash, \
             (SELECT min(seq) FROM audit), (SELECT count(*) FROM audit_anchors) \
             FROM audit_head h WHERE h.id = 1",
        ),
        // The start-up privilege check: the table grants of the migration, by name, compared
        // with the privileges the catalogue reports. It reads no row of either table.
        ("postgres/privileges.rs", "checkpoints"),
        ("postgres/privileges.rs", "audit_anchors"),
        ("postgres/privileges.rs", "audit_anchors(state)"),
        ("postgres/privileges.rs", "audit_anchors(shipped_at)"),
        // The tables of the tenants' chains (schema 14) by name: the start-up privilege check
        // and the list of tenant tables row-level security covers. They read no row.
        ("postgres/privileges.rs", "tenant_checkpoints"),
        ("postgres/privileges.rs", "tenant_audit_anchors"),
        ("postgres/privileges.rs", "tenant_audit_anchors(state)"),
        ("postgres/privileges.rs", "tenant_audit_anchors(shipped_at)"),
        ("postgres/mod.rs", "tenant_checkpoints"),
        ("postgres/mod.rs", "tenant_audit_anchors"),
        // The tables a copy reads and writes, by name: the specs of `attenuo store import` and
        // `attenuo tenant import`, and the tables of a tenant's chain (`CHAIN_TABLES`). They
        // read no row.
        ("store_copy.rs", "checkpoints"),
        ("store_copy.rs", "audit_anchors"),
        ("store_copy.rs", "tenant_checkpoints"),
        ("store_copy.rs", "tenant_audit_anchors"),
        // `attenuo store import`: the copy's inserts, the check that the target is empty
        // (`NON_EMPTY`), and the one trigger it turns off and on again (and checks on). It
        // reads the rows back for its verify through `rows_for_verify`.
        (
            "postgres/import.rs",
            "INSERT INTO checkpoints (seq, head_hash, at, kid, signature) SELECT * FROM \
             unnest($1::bigint[], $2::text[], $3::text[], $4::text[], $5::text[])",
        ),
        (
            "postgres/import.rs",
            "INSERT INTO audit_anchors (through_seq, through_hash, prune_seq, prune_entry_hash, \
             previous_through_seq, archive_sha256, at, kid, signature, state, shipped_at) VALUES \
             ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        ),
        ("postgres/import.rs", crate::postgres::import::NON_EMPTY),
        (
            "postgres/import.rs",
            "ALTER TABLE audit_anchors DISABLE TRIGGER audit_anchors_insert",
        ),
        (
            "postgres/import.rs",
            "ALTER TABLE audit_anchors ENABLE TRIGGER audit_anchors_insert",
        ),
        (
            "postgres/import.rs",
            "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t WHERE t.tgrelid = \
             to_regclass('audit_anchors') AND t.tgname = 'audit_anchors_insert' AND \
             t.tgenabled IN ('O', 'A'))",
        ),
        // The same for the anchors of the tenants' chains: the one trigger it turns off and on
        // again around their insert, and checks on. It reads their rows back through
        // `tenant_rows_for_verify`.
        (
            "postgres/import.rs",
            "ALTER TABLE tenant_audit_anchors DISABLE TRIGGER tenant_audit_anchors_insert",
        ),
        (
            "postgres/import.rs",
            "ALTER TABLE tenant_audit_anchors ENABLE TRIGGER tenant_audit_anchors_insert",
        ),
        (
            "postgres/import.rs",
            "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t WHERE t.tgrelid = \
             to_regclass('tenant_audit_anchors') AND t.tgname = 'tenant_audit_anchors_insert' \
             AND t.tgenabled IN ('O', 'A'))",
        ),
        // The signer stores a checkpoint it signed.
        (
            "postgres/log.rs",
            "INSERT INTO checkpoints (seq, head_hash, at, kid, signature) VALUES ($1, $2, $3, \
             $4, $5) ON CONFLICT (seq) DO NOTHING",
        ),
        // A prune inserts its anchor, a step deletes and marks done, the sink's delivery
        // marks shipped.
        (
            "postgres/retention.rs",
            "INSERT INTO audit_anchors (through_seq, through_hash, prune_seq, prune_entry_hash, \
             previous_through_seq, archive_sha256, at, kid, signature, state, shipped_at) VALUES \
             ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NULL)",
        ),
        (
            "postgres/retention.rs",
            "UPDATE audit_anchors SET shipped_at = $2 WHERE through_seq = $1 AND shipped_at IS \
             NULL",
        ),
        (
            "postgres/retention.rs",
            "DELETE FROM checkpoints WHERE seq < $1",
        ),
        (
            "postgres/retention.rs",
            "UPDATE audit_anchors SET state = 'done' WHERE through_seq = $1",
        ),
        // Messages, and the JSON key of an export.
        (
            "chain_engine.rs",
            "the checkpoint at seq {} was signed by kid `{}`, but kid `{current_kid}` signs \
             checkpoints now; it is not stored and is signed again",
        ),
        ("chain_engine.rs", "the key that signs checkpoints"),
        ("shipped.rs", "checkpoints have a canonical form"),
        ("shipped.rs", "shipped checkpoints have a canonical form"),
        ("shipped.rs", "shipped checkpoints, line {}: {e}"),
        (
            "shipped.rs",
            "the sink holds two different checkpoints for this seq (lines {} and {}): the seq \
             was signed again after the first was shipped",
        ),
        ("export.rs", "checkpoints"),
        (
            "postgres/signer.rs",
            "attenuo-audit: a thread of the Postgres audit log did not stop within {} s and is \
             abandoned; the checkpoints owed are signed at the next start",
        ),
        (
            "postgres/signer.rs",
            "attenuo-audit: the checkpoint signer recovered; the checkpoints owed are signed, \
             except those of a tenant whose chain has no key now",
        ),
        // The store's tenancy state: whether the platform chain was pruned past a seq, by its
        // newest anchor's `through_seq`, so that a prune past the enable records keeps the
        // store enabled. No checkpoint or signature is read; the anchors themselves are judged
        // by the rollback check of the start and the takeover. The default chain's anchor is
        // taken through `trusted_anchor` here, not read raw.
        (
            "postgres/enable.rs",
            "SELECT max(through_seq) FROM tenant_audit_anchors WHERE tenant = 'platform'",
        ),
        // The enable command's hash walk of the default chain starts at the anchor
        // `trusted_anchor` gives without keys. When the first rows after it are missing, this
        // tells a prune that did not finish from a broken chain: either way the command
        // refuses, so an anchor taken here at its word lets nothing pass.
        (
            "postgres/enable.rs",
            "SELECT (SELECT min(a.through_seq) FROM audit_anchors a WHERE a.state = 'deleting' \
             AND x.low > $1 AND a.through_seq >= x.low - 1) \
             FROM (SELECT min(seq) AS low FROM audit WHERE seq >= $1) x",
        ),
        // The import of a tenant's chain (schema 19), as the owner: whether the tenant holds
        // a chain already, the imported anchors written as they were stored (`done`, in
        // order: the trigger refuses any other), and the counts read back before the commit.
        (
            "postgres/tenant_chain.rs",
            "SELECT EXISTS (SELECT 1 FROM chain_meta WHERE tenant = $1) \
             OR EXISTS (SELECT 1 FROM tenant_audit_heads WHERE tenant = $1) \
             OR EXISTS (SELECT 1 FROM tenant_audit WHERE tenant = $1) \
             OR EXISTS (SELECT 1 FROM tenant_checkpoints WHERE tenant = $1) \
             OR EXISTS (SELECT 1 FROM tenant_audit_anchors WHERE tenant = $1)",
        ),
        (
            "postgres/tenant_chain.rs",
            "INSERT INTO tenant_audit_anchors (tenant, through_seq, through_hash, prune_seq, \
             prune_entry_hash, previous_through_seq, archive_sha256, at, kid, signature, state, \
             shipped_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        ),
        (
            "postgres/tenant_chain.rs",
            "SELECT (SELECT count(*) FROM tenant_checkpoints WHERE tenant = $1), \
                (SELECT count(*) FROM tenant_audit_anchors WHERE tenant = $1)",
        ),
    ];

    fn files(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                files(&path, out);
            } else {
                out.push(path);
            }
        }
    }

    /// The string literals of Rust source `src`, a line continuation (`\` and a line end)
    /// taken out, comments left out.
    fn literals(src: &str) -> Vec<String> {
        let b: Vec<char> = src.chars().collect();
        let mut out = Vec::new();
        let mut i = 0;
        while i < b.len() {
            match b[i] {
                '/' if b.get(i + 1) == Some(&'/') => {
                    while i < b.len() && b[i] != '\n' {
                        i += 1;
                    }
                }
                '/' if b.get(i + 1) == Some(&'*') => {
                    i += 2;
                    while i + 1 < b.len() && !(b[i] == '*' && b[i + 1] == '/') {
                        i += 1;
                    }
                    i += 2;
                }
                '\'' => {
                    // A char literal ('x', '\n', '\u{..}'), or a lifetime.
                    if b.get(i + 1) == Some(&'\\') {
                        i += 2;
                        while i < b.len() && b[i] != '\'' {
                            i += 1;
                        }
                        i += 1;
                    } else if b.get(i + 2) == Some(&'\'') {
                        i += 3;
                    } else {
                        i += 1;
                    }
                }
                'r' if (b.get(i + 1) == Some(&'"') || b.get(i + 1) == Some(&'#'))
                    && (i == 0 || !(b[i - 1].is_alphanumeric() || b[i - 1] == '_')) =>
                {
                    let mut j = i + 1;
                    let mut hashes = 0;
                    while b.get(j) == Some(&'#') {
                        hashes += 1;
                        j += 1;
                    }
                    if b.get(j) != Some(&'"') {
                        i += 1;
                        continue;
                    }
                    j += 1;
                    let start = j;
                    let end = loop {
                        if b[j] == '"' && (1..=hashes).all(|k| b.get(j + k) == Some(&'#')) {
                            break j;
                        }
                        j += 1;
                    };
                    out.push(b[start..end].iter().collect());
                    i = end + 1 + hashes;
                }
                '"' => {
                    let mut j = i + 1;
                    let mut text = String::new();
                    while b[j] != '"' {
                        if b[j] == '\\' {
                            if b[j + 1] == '\n' {
                                j += 2;
                                while b[j].is_whitespace() {
                                    j += 1;
                                }
                                text.push(' ');
                                continue;
                            }
                            text.push(b[j]);
                            j += 1;
                        }
                        text.push(b[j]);
                        j += 1;
                    }
                    out.push(text);
                    i = j + 1;
                }
                _ => i += 1,
            }
        }
        out
    }

    /// Whether `text` names either table: any case, quoted or schema-qualified.
    fn names_a_table(text: &str) -> bool {
        let lower = text.to_ascii_lowercase();
        [
            "checkpoints",
            "audit_anchors",
            "tenant_checkpoints",
            "tenant_audit_anchors",
        ]
        .iter()
        .any(|t| {
            lower.match_indices(t).any(|(i, _)| {
                let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
                let before = i.checked_sub(1).map(|k| lower.as_bytes()[k]);
                let after = lower.as_bytes().get(i + t.len()).copied();
                !before.is_some_and(word) && !after.is_some_and(word)
            })
        })
    }

    fn flat(s: &str) -> String {
        s.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    /// The [`ALLOWED`] entry for `text` in the file `name`: an entry for another file
    /// does not count.
    fn allowed_at(allowed: &[(&str, String)], name: &str, text: &str) -> Option<usize> {
        allowed.iter().position(|(f, a)| *f == name && *a == text)
    }

    /// No code but this module reads the checkpoint or anchor tables: every checkpoint or
    /// anchor the store acts on comes through the verified readers above. Any string in the
    /// crate's source that names either table, in any form, fails the test unless its file
    /// is in [`FREE`] or the string is one of [`ALLOWED`] for its file.
    #[test]
    fn only_trust_reads_checkpoints_and_anchors() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut all = Vec::new();
        files(&root, &mut all);
        let allowed: Vec<(&str, String)> = ALLOWED.iter().map(|(f, a)| (*f, flat(a))).collect();
        let mut used = vec![false; allowed.len()];
        let mut rust = 0;
        for path in &all {
            let name = path
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let src = std::fs::read_to_string(path).unwrap();
            if FREE
                .iter()
                .any(|f| name == *f || (f.ends_with('/') && name.starts_with(f)))
            {
                continue;
            }
            if !name.ends_with(".rs") {
                assert!(
                    !names_a_table(&src),
                    "{name} names a checkpoint or anchor table"
                );
                continue;
            }
            rust += 1;
            for decoder in ["checkpoint_of", "anchor_of"] {
                assert!(
                    !src.contains(decoder),
                    "{name} names {decoder}, which only trust.rs may use"
                );
            }
            for text in literals(&src) {
                if !names_a_table(&text) {
                    continue;
                }
                let text = flat(&text);
                let Some(k) = allowed_at(&allowed, &name, &text) else {
                    panic!("{name} names a checkpoint or anchor table outside trust.rs: {text}");
                };
                used[k] = true;
            }
        }
        assert!(rust >= 30, "found {rust} Rust files in {}", root.display());
        // Every directory of the source is looked at, not only this one's.
        for entry in std::fs::read_dir(&root).unwrap() {
            let dir = entry.unwrap().path();
            if dir.is_dir() {
                assert!(
                    all.iter().any(|f| f.starts_with(&dir)),
                    "{} was not scanned",
                    dir.display()
                );
            }
        }
        for ((f, a), used) in ALLOWED.iter().zip(used) {
            assert!(used, "no longer in {f}, take it out of ALLOWED: {a}");
        }
    }

    /// A string allowed in one file is refused in every other: the bare table name is
    /// allowed in export.rs only.
    #[test]
    fn an_allowed_string_counts_only_in_its_own_file() {
        let allowed: Vec<(&str, String)> = ALLOWED.iter().map(|(f, a)| (*f, flat(a))).collect();
        assert!(allowed_at(&allowed, "export.rs", "checkpoints").is_some());
        for other in ["log.rs", "retention.rs", "postgres/log.rs", "lib.rs"] {
            assert_eq!(allowed_at(&allowed, other, "checkpoints"), None, "{other}");
        }
    }

    /// The scan finds the forms a plain search for `FROM <table>` misses.
    #[test]
    fn the_scan_finds_every_form_of_a_name() {
        let src = r##"
            // checkpoints in a comment is no read
            let lifetime: &'a str = "x"; let c = '"';
            let a = "SELECT 1 FROM audit a JOIN Checkpoints c ON true";
            let b = "SELECT 1 FROM audit a, \
                     checkpoints c";
            let c = "SELECT 1 FROM attenuo.\"audit_anchors\"";
            let d = r#"UPDATE x SET y = 1 RETURNING (SELECT 1 FROM CHECKPOINTS)"#;
            let e = "audit_anchorsx and xcheckpoints";
        "##;
        let found: Vec<bool> = literals(src).iter().map(|t| names_a_table(t)).collect();
        assert_eq!(found, [false, true, true, true, true, false]);
    }
}

#[cfg(test)]
mod source_key_tests {
    use super::super::deliveries::{Delivery, DeliveryKind};
    use super::{DeliveryBound, Trust};
    use crate::chain::{ChainMeta, ChainRef};
    use crate::checkpoint::{Anchor, Checkpoint, CheckpointTrust};
    use crate::CheckpointKeys;
    use attenuo_core::TenantId;

    const HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    fn signer() -> attenuo_token::DetachedSigner {
        attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
            issuer: "https://attenuo.example".into(),
            audience: "attenuo-test".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        })
        .detached_signer()
    }

    fn keys_of(s: &attenuo_token::DetachedSigner) -> CheckpointKeys {
        use base64::Engine;
        let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s.public_key());
        CheckpointKeys::from_jwks(&serde_json::json!({"keys": [
            {"kty": "OKP", "crv": "Ed25519", "kid": s.kid(), "x": x}
        ]}))
        .unwrap()
    }

    /// A key under a ceiling of a tenant's chain vouches for that chain's anchor by its prune
    /// record: at or below the ceiling it counts, above it not, whatever its boundary. For the
    /// delivery rows, which the store's trust judges, a key under a ceiling is bound by that
    /// seq on the default chain and by the time of its drop on every other, and a key with none
    /// is not bound.
    #[test]
    fn a_capped_key_vouches_for_an_anchor_by_its_prune_record_and_for_older_deliveries() {
        let (own, old) = (signer(), signer());
        let acme = TenantId::parse("acme").unwrap();
        let chain = ChainRef::of(&acme);
        let now = time::OffsetDateTime::now_utc();
        let mut plan =
            CheckpointTrust::of_keys(&keys_of(&own)).with_key(old.kid(), old.public_key());
        plan.ceilings.insert(old.kid(), 5);
        plan.stored.insert(old.kid());
        plan.ceilings_of = Some(acme.clone());
        let trust = Trust::default();
        trust.apply(plan, None);
        let anchor = |through: u64, prune: u64| {
            Anchor::sign_in(&old, &chain, through, HASH, prune, HASH, None, None, now).unwrap()
        };
        assert!(trust.tenant_anchor(&chain, &anchor(3, 4)));
        assert!(trust.tenant_anchor(&chain, &anchor(3, 5)));
        assert!(!trust.tenant_anchor(&chain, &anchor(3, 6)));
        assert!(!trust.tenant_anchor(&chain, &anchor(5, 9)));
        for (of_default, bound) in [
            (true, DeliveryBound::Through(5)),
            (false, DeliveryBound::BeforeDrop),
        ] {
            let (bounds, listed) = trust.delivery_keys(of_default);
            assert_eq!(bounds.get(&old.kid()), Some(&bound));
            assert_eq!(bounds.get(&own.kid()), Some(&DeliveryBound::Every));
            assert_eq!(bounds.len(), 2);
            assert_eq!(listed.kids().collect::<Vec<_>>(), [own.kid()]);
        }
    }

    /// A source store's key vouches for a tenant's imported section only, in every read of a
    /// trust: a version 2 checkpoint, anchor or delivery row it signed counts for nothing on a
    /// tenant's chain, though its signature is good, and trusting the key again (`add`, or a
    /// plan applied with it as the own signer) does not lift the mark. A version 1 checkpoint
    /// of the imported section counts; the same key with no mark counts for every row.
    #[test]
    fn a_source_key_vouches_for_nothing_of_a_tenants_own_section() {
        let (own, source) = (signer(), signer());
        let acme = TenantId::parse("acme").unwrap();
        let chain = ChainRef::with_meta(&acme, ChainMeta::imported(0, 5).unwrap()).unwrap();
        let now = time::OffsetDateTime::now_utc();
        let v1 = Checkpoint::sign(&source, 4, HASH, now).unwrap();
        let v2 = Checkpoint::sign_in(&source, &chain, 6, HASH, now).unwrap();
        let a2 = Anchor::sign_in(&source, &chain, 6, HASH, 7, HASH, None, None, now).unwrap();
        let d2 = Delivery::signed_in(&chain, DeliveryKind::Checkpoint, 6, HASH, "sink-a", &source)
            .unwrap();
        let counts = |t: &Trust| {
            [
                t.tenant_checkpoint(&chain, &v2),
                t.tenant_anchor(&chain, &a2),
                t.delivery_keys(false).0.contains_key(&d2.kid) && t.delivery_signed(&chain, &d2),
            ]
        };
        let plan = CheckpointTrust::of_keys(&keys_of(&own)).with_source_keys(&keys_of(&source));
        let trust = Trust::default();
        trust.apply(plan.clone(), None);
        assert!(trust.tenant_checkpoint(&chain, &v1));
        assert_eq!(counts(&trust), [false; 3]);
        trust.add(source.kid(), source.public_key());
        assert_eq!(counts(&trust), [false; 3], "`add` lifted the mark");
        let again = Trust::default();
        again.apply(plan, Some((source.kid(), source.public_key())));
        assert_eq!(counts(&again), [false; 3], "the own signer lifted the mark");
        // Unmarked, the same rows count.
        let full = Trust::default();
        full.apply(CheckpointTrust::of_keys(&keys_of(&source)), None);
        assert_eq!(counts(&full), [true; 3]);
    }
}

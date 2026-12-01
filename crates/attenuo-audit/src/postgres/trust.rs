//! What a Postgres audit handle trusts (ADR-0037 section 8): a checkpoint or a prune anchor
//! counts only when its signature verifies under a key the handle knows. The runtime role may
//! insert checkpoints and anchors (the signer and the prune write them), and the triggers can
//! check where such a row points but not its signature, so the store checks it before it
//! relies on one:
//!
//! - the bound of unsigned entries counts from the newest checkpoint that verifies
//!   ([`newest_signed_seq`]), never from a row someone inserted past it;
//! - reads start after the newest anchor that verifies, or that the prune role marked done
//!   ([`trusted_anchor`]): an anchor nobody signed hides no row;
//! - a prune deletes under an anchor only when the anchor, the checkpoint at its boundary and
//!   its prune record all check out (`retention.rs`).
//!
//! The keys are the ones this handle signed with, and those given with
//! [`PostgresAudit::with_trusted_keys`](super::PostgresAudit::with_trusted_keys) (the JWKS,
//! with the keys retired by a rotation). A checkpoint signed by a key the handle does not
//! know counts as unsigned: fail closed.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, PoisonError};

use super::log::{checkpoint_of, seq_of};
use super::{get, Tx};
use crate::checkpoint::{Anchor, Checkpoint, ANCHOR_CONTEXT, CHECKPOINT_CONTEXT};
use crate::error::AuditError;
use crate::prune::{AnchorState, StoredAnchor};

/// Signatures remembered as verified, at most (the set is emptied when full).
const SEEN_MAX: usize = 4096;

/// Checkpoints a search for the newest signed one looks at, at most: past that the bound
/// counts from 0 (fail closed) until a new checkpoint is signed.
const SCAN_MAX: i64 = 256;

/// The keys a handle trusts, and the signatures it verified already.
#[derive(Debug, Default)]
pub(super) struct Trust {
    keys: Mutex<BTreeMap<String, Vec<u8>>>,
    seen: Mutex<BTreeSet<[u8; 32]>>,
}

impl Trust {
    /// Trust `key` under `kid` from now on.
    pub(super) fn add(&self, kid: String, key: Vec<u8>) {
        self.keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(kid, key);
    }

    /// Whether `cp` carries a valid signature by a trusted key.
    pub(super) fn checkpoint(&self, cp: &Checkpoint) -> bool {
        self.verifies(
            &cp.kid,
            CHECKPOINT_CONTEXT,
            &cp.signing_payload(),
            &cp.signature,
        )
    }

    /// Whether `a` carries a valid signature by a trusted key.
    pub(super) fn anchor(&self, a: &Anchor) -> bool {
        self.verifies(&a.kid, ANCHOR_CONTEXT, &a.signing_payload(), &a.signature)
    }

    fn verifies(&self, kid: &str, context: &str, payload: &[u8], signature: &str) -> bool {
        let mut d = ring::digest::Context::new(&ring::digest::SHA256);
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
        let ok = self
            .keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(kid)
            .is_some_and(|key| attenuo_token::verify_detached(key, context, payload, signature));
        if ok {
            let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
            if seen.len() >= SEEN_MAX {
                seen.clear();
            }
            seen.insert(id);
        }
        ok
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
/// newest [`SCAN_MAX`].
///
/// # Errors
///
/// A store fault.
pub(super) fn newest_signed(
    tx: &mut Tx<'_>,
    trust: &Trust,
) -> Result<Option<Checkpoint>, AuditError> {
    const PAGE: i64 = 16;
    let mut offset = 0i64;
    while offset < SCAN_MAX {
        let rows = tx.query(
            "SELECT seq, head_hash, at, kid, signature FROM checkpoints \
             WHERE seq <= (SELECT seq FROM audit_head WHERE id = 1) \
             ORDER BY seq DESC LIMIT $1 OFFSET $2",
            &[&PAGE, &offset],
        )?;
        for row in &rows {
            let cp = checkpoint_of(row)?;
            if trust.checkpoint(&cp) {
                return Ok(Some(cp));
            }
        }
        if i64::try_from(rows.len()).unwrap_or(0) < PAGE {
            break;
        }
        offset += PAGE;
    }
    Ok(None)
}

/// The newest anchor a read may start after: one whose signature `trust` verifies, or one
/// the prune role marked done (it verified the anchor before it deleted anything, and only it
/// may mark one done). An anchor that is neither is passed over, and hides no row.
///
/// # Errors
///
/// A store fault.
pub(super) fn trusted_anchor(
    tx: &mut Tx<'_>,
    trust: &Trust,
) -> Result<Option<StoredAnchor>, AuditError> {
    for a in super::retention::newest_anchors(tx, 16)? {
        if a.state == AnchorState::Done || trust.anchor(&a.anchor) {
            return Ok(Some(a));
        }
    }
    Ok(None)
}

/// The first seq a read returns is past this: the trusted anchor's `through_seq`, or 0.
///
/// # Errors
///
/// A store fault.
pub(super) fn read_floor(tx: &mut Tx<'_>, trust: &Trust) -> Result<u64, AuditError> {
    Ok(trusted_anchor(tx, trust)?.map_or(0, |a| a.anchor.through_seq))
}

/// The head's seq, read in `tx`.
pub(super) fn head_seq(tx: &mut Tx<'_>) -> Result<u64, AuditError> {
    seq_of(get(
        &tx.query_one("SELECT seq FROM audit_head WHERE id = 1", &[])?,
        0,
    )?)
}

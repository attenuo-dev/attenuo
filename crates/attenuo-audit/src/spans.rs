//! The span index of a delegation run (output labelling phase 2; ADR-0009,
//! `docs/design/output-labelling.md` section 3.4).
//!
//! For every untrusted result a run reads, the server stores the result's fingerprints
//! ([`attenuo_core::fingerprint`]) under the run's `chain_id`, tagged with the audit `seq` of
//! the result's `tool_result` record. A later call (a destructive one, or any call when a
//! policy reads argument taint) looks its arguments' fingerprints up here ([`RunState::find_spans`](crate::RunState::find_spans)); a hit names the result.
//!
//! - **Keyed.** The store hashes every fingerprint again with HMAC-SHA-256 under a key it
//!   generates once and keeps (the SQLite store in its key table, the memory store in memory),
//!   as it does for `calls_per` values. The index holds no result content. The key lives in the
//!   same store, so this keeps content off the index rows, not out of reach of someone who
//!   holds the whole store and a list of guesses.
//! - **Bounded.** At most [`MAX_SPANS_PER_RUN`] fingerprints per run, and at most
//!   [`attenuo_core::fingerprint::MAX_FINGERPRINTS_PER_VALUE`] per result. A result whose
//!   fingerprints would take the run past the cap evicts the oldest results' sets (smallest
//!   `seq`) first, whole. An evicted result's label stays in the run's taint state, so eviction
//!   can drop an argument match but never makes a run look untainted, and the same transaction
//!   says on the run's labels that its index does not hold all ([`RunLabel::left_out`](crate::RunLabel::left_out)), as a
//!   message that does not fit does. The check costs the same
//!   in a run of any size: the SQLite store keeps each run's row count in `run_span_counts`
//!   (schema version 10, written by each writer of `run_spans`), and both stores read the oldest
//!   results only as far as the eviction goes (`evictions`). A lookup returns at most
//!   [`MAX_SEQS_PER_PROBE`] results per fingerprint, lowest `seq` first, so one fingerprint
//!   that many results share cannot make one call's lookup large; the server also bounds the
//!   fingerprints it looks up per call (`MAX_ARG_PROBES` in `attenuo-server`, SR-91).
//! - **Ends with the run.** Revoking the run's root lease (the lease whose id is the
//!   `chain_id`) deletes its index in the same transaction. A run whose lease merely expires
//!   keeps its index, like its labels and budget counters: an expired lease that was not
//!   revoked may still be renewed, and nothing sweeps expired runs yet.

use attenuo_core::fingerprint::Fingerprint;
use aws_lc_rs::hmac;

use crate::error::AuditError;

/// The schema version whose step adds `run_labels.left_out` ([`RunLabel::left_out`]), and what an
/// approval shows of it (`approvals.index_incomplete`) and of the arguments its list leaves out
/// (`approvals.args_left_out`).
///
/// [`RunLabel::left_out`]: crate::RunLabel::left_out
pub(crate) const LEFT_OUT_SCHEMA: u32 = crate::console::SIGN_INS_SCHEMA + 1;

/// Most fingerprints the span index keeps for one run. At 32 bytes of hash and a `seq` per
/// entry, about 1 MB of index rows per run in SQLite; ten results at the per-result cap.
pub const MAX_SPANS_PER_RUN: usize = 20_000;

/// The share of [`MAX_SPANS_PER_RUN`] the messages an upstream sends on its own may fill
/// ([`RunState::add_message_spans`](crate::RunState::add_message_spans)): a message's
/// fingerprints are kept only while the run's index holds at most this many, and a message
/// never evicts anything, so results always have the other half to themselves.
pub const MESSAGE_SPAN_ROOM: usize = MAX_SPANS_PER_RUN / 2;

/// How many of `incoming` fingerprints of a message fit, given `held`, the fingerprints the
/// run holds now (none evicted): what is left of [`MESSAGE_SPAN_ROOM`].
pub(crate) fn message_room(held: usize, incoming: usize) -> usize {
    MESSAGE_SPAN_ROOM.saturating_sub(held).min(incoming)
}

/// Most results [`RunState::find_spans`](crate::RunState::find_spans) returns for one
/// probe: the lowest `seq`s. A decision record keeps 64 `untrusted_args` entries and Cedar
/// only sees which arguments matched, so more results per fingerprint add nothing a decision
/// uses; without a bound, a short string that hundreds of results hold made one lookup return
/// millions of hits (SR-91).
pub const MAX_SEQS_PER_PROBE: usize = 8;

/// One argument fingerprint found in a run's span index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SpanHit {
    /// Index of the fingerprint in the `probes` passed to `find_spans`.
    pub probe: usize,
    /// Audit `seq` of the `tool_result` record of a result that held it.
    pub seq: u64,
}

/// The key fingerprints are hashed under before they are stored or looked up.
#[derive(Clone)]
pub(crate) struct SpanKey(hmac::Key);

impl std::fmt::Debug for SpanKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SpanKey(..)")
    }
}

impl SpanKey {
    pub(crate) fn new(secret: &[u8]) -> Self {
        Self(hmac::Key::new(hmac::HMAC_SHA256, secret))
    }

    /// Whether `other` is the same key.
    pub(crate) fn is(&self, other: &Self) -> bool {
        crate::hmac_keys::same(&self.0, &other.0)
    }

    /// A fresh random key (the memory store's, which lives as long as its index).
    pub(crate) fn random() -> Result<Self, AuditError> {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let key = hmac::Key::generate(hmac::HMAC_SHA256, &rng)
            .map_err(|_| AuditError::Storage("could not generate a span key".into()))?;
        Ok(Self(key))
    }

    /// The stored form of `f`: HMAC-SHA-256 of its digest (which already covers its kind).
    pub(crate) fn hash(&self, f: &Fingerprint) -> [u8; 32] {
        let tag = hmac::sign(&self.0, &f.digest);
        let mut out = [0u8; 32];
        out.copy_from_slice(tag.as_ref());
        out
    }
}

/// The stored hashes of `spans`, without duplicates, in first-seen order.
pub(crate) fn distinct_hashes(key: &SpanKey, spans: &[Fingerprint]) -> Vec<[u8; 32]> {
    let mut seen = std::collections::HashSet::with_capacity(spans.len());
    spans
        .iter()
        .map(|f| key.hash(f))
        .filter(|h| seen.insert(*h))
        .collect()
}

/// The `seq`s of the oldest results to drop so that `incoming` more fingerprints fit under
/// [`MAX_SPANS_PER_RUN`], given `total`, the fingerprints the run holds now, and each stored
/// result's `(seq, count)` in ascending `seq`. `stored` is read only as far as the drop goes:
/// a result that fits reads none of it, so callers pass it lazily (the SQLite store passes
/// its query's rows, so a call reads only the rows it then deletes, and one more).
pub(crate) fn evictions<E>(
    mut total: usize,
    stored: impl IntoIterator<Item = Result<(u64, usize), E>>,
    incoming: usize,
) -> Result<Vec<u64>, E> {
    let mut stored = stored.into_iter();
    let mut out = Vec::new();
    while total.saturating_add(incoming) > MAX_SPANS_PER_RUN {
        let Some(row) = stored.next() else { break };
        let (seq, n) = row?;
        total = total.saturating_sub(n);
        out.push(seq);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drop_from(stored: &[(u64, usize)], incoming: usize) -> Vec<u64> {
        let total = stored.iter().map(|(_, n)| n).sum();
        let rows = stored.iter().map(|&r| Ok::<_, ()>(r));
        evictions(total, rows, incoming).unwrap()
    }

    #[test]
    fn a_message_takes_what_is_left_of_its_share_only() {
        assert_eq!(message_room(0, 10), 10);
        assert_eq!(message_room(MESSAGE_SPAN_ROOM - 3, 10), 3);
        assert_eq!(message_room(MESSAGE_SPAN_ROOM, 10), 0);
        assert_eq!(message_room(MAX_SPANS_PER_RUN, 10), 0);
    }

    #[test]
    fn evicts_oldest_whole_results_until_it_fits() {
        let half = MAX_SPANS_PER_RUN / 2;
        assert!(drop_from(&[(1, half)], half).is_empty());
        assert_eq!(drop_from(&[(1, half), (2, half)], 1), vec![1]);
        assert_eq!(
            drop_from(&[(1, 10), (2, 10), (3, half + half - 20)], 15),
            vec![1, 2]
        );
        assert!(drop_from(&[], MAX_SPANS_PER_RUN).is_empty());
        assert_eq!(drop_from(&[(1, 1)], MAX_SPANS_PER_RUN), vec![1]);
    }

    /// The stored results are read only while something must go: none for a result that
    /// fits, and none past the last one dropped.
    #[test]
    fn reads_the_stored_results_only_as_far_as_it_drops() {
        let read = std::cell::Cell::new(0);
        let rows = |stored: Vec<(u64, usize)>| {
            stored.into_iter().map(|r| {
                read.set(read.get() + 1);
                Ok::<_, ()>(r)
            })
        };
        let full: Vec<(u64, usize)> = (1..=10_000).map(|s| (s, 2)).collect();
        assert!(evictions(MAX_SPANS_PER_RUN - 2, rows(full.clone()), 2)
            .unwrap()
            .is_empty());
        assert_eq!(read.get(), 0);
        assert_eq!(
            evictions(MAX_SPANS_PER_RUN, rows(full), 3).unwrap(),
            vec![1, 2]
        );
        assert_eq!(read.get(), 2);
        // A row that cannot be read is the call's error, never a smaller drop.
        let failing = [Ok((1, 5)), Err("unreadable")];
        assert_eq!(evictions(MAX_SPANS_PER_RUN, failing, 6), Err("unreadable"));
    }
}

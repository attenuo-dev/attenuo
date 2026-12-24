//! Which sealed entries need no question to the key service, because their key was refused a
//! short while ago (ADR-0040 section 4).
//!
//! A refused key opens none of the entries sealed under it, and there can be many in a row: a
//! long log whose old key was withdrawn, or whose key row is damaged. Each question costs calls
//! to the key service, and each refusal drops every key the tenant has in the cache, also those
//! that requests seal with. So whoever opens entry after entry asks once, and again when
//! [`HOLD`] has passed: a withdrawal can be undone.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use attenuo_audit::{AuditEntry, SealingFault};

/// How long a refusal answers for the other entries under the same keys.
const HOLD: Duration = Duration::from_secs(60);

/// The most refusals held; one more takes the place of the one that ends first. Each process
/// makes about a data key a day, so a long backlog can meet many keys within one [`HOLD`]: each
/// is asked for once, however many records are sealed under it.
const MAX_HELD: usize = 1024;

/// The refusals one reader of a chain met. Not shared between chains: a key's id is its
/// tenant's own.
#[derive(Default)]
pub(crate) struct RefusedKeys {
    /// The data key and the index key of the entry that was refused, when the refusal ends, and
    /// what it was. The answer does not say which of the two keys it was, so only the same two
    /// are held.
    until: HashMap<(String, String), (Instant, SealingFault)>,
}

impl RefusedKeys {
    /// What the refusal of the keys of `entry` less than [`HOLD`] before `now` was. `None` with
    /// no such refusal, and for an entry in the clear.
    pub(crate) fn holds(&self, entry: &AuditEntry, now: Instant) -> Option<SealingFault> {
        if self.until.is_empty() {
            return None;
        }
        let (end, fault) = self.until.get(&keys_of(entry)?)?;
        (now < *end).then_some(*fault)
    }

    /// Opening `entry` failed with `fault` at `now`. Held only when it is a refusal of a key:
    /// another fault says nothing of the next entry.
    pub(crate) fn note(&mut self, entry: &AuditEntry, fault: SealingFault, now: Instant) {
        if !matches!(fault, SealingFault::Withdrawn | SealingFault::KeyRefused) {
            return;
        }
        let Some(keys) = keys_of(entry) else {
            return;
        };
        self.until.retain(|_, (end, _)| now < *end);
        if self.until.len() >= MAX_HELD {
            let first = self.until.iter().min_by_key(|(_, (end, _))| *end);
            if let Some(first) = first.map(|(k, _)| k.clone()) {
                self.until.remove(&first);
            }
        }
        self.until.insert(keys, (now + HOLD, fault));
    }
}

fn keys_of(entry: &AuditEntry) -> Option<(String, String)> {
    let header = entry.envelope()?.header();
    Some((header.dek.clone(), header.ix.clone()))
}

#[cfg(test)]
mod tests {
    use attenuo_audit::seal::{IndexKey, SealingDek};
    use attenuo_audit::AuditEntry;
    use attenuo_core::{DecisionRecord, RecordKind};

    use super::*;

    fn record() -> DecisionRecord {
        attenuo_audit::sealed_log::header_only_denial(
            RecordKind::Decision,
            None,
            Vec::new(),
            uuid::Uuid::new_v4(),
            time::OffsetDateTime::now_utc(),
        )
    }

    fn sealed(dek: &SealingDek, index: &IndexKey) -> AuditEntry {
        let envelope = dek.seal_record(index, &record()).unwrap();
        AuditEntry::next_sealed_in(
            &attenuo_audit::chain::ChainRef::default_chain(),
            None,
            envelope,
        )
        .unwrap()
    }

    #[test]
    fn a_refusal_answers_for_the_same_two_keys_and_for_a_minute() {
        let dek = |id| SealingDek::generate("default", id).unwrap().0;
        let index = |id| IndexKey::generate("default", id).unwrap().0;
        let (d1, d2, i1, i2) = (dek("d1"), dek("d2"), index("i1"), index("i2"));
        let now = Instant::now();
        let mut refused = RefusedKeys::default();
        assert_eq!(refused.holds(&sealed(&d1, &i1), now), None);

        // Neither says anything of the next entry under the same keys.
        for other in [SealingFault::Unavailable, SealingFault::Refused] {
            refused.note(&sealed(&d1, &i1), other, now);
            assert_eq!(refused.holds(&sealed(&d1, &i1), now), None);
        }
        let last = now + HOLD - Duration::from_millis(1);
        for fault in [SealingFault::Withdrawn, SealingFault::KeyRefused] {
            refused.note(&sealed(&d1, &i1), fault, now);
            assert_eq!(refused.holds(&sealed(&d1, &i1), now), Some(fault));
            assert_eq!(refused.holds(&sealed(&d2, &i1), now), None);
            assert_eq!(refused.holds(&sealed(&d1, &i2), now), None);
            assert_eq!(refused.holds(&sealed(&d1, &i1), last), Some(fault));
            assert_eq!(refused.holds(&sealed(&d1, &i1), now + HOLD), None);
        }
        let clear = AuditEntry::next(None, record());
        refused.note(&clear, SealingFault::Withdrawn, now);
        assert_eq!(refused.holds(&clear, now), None);
    }

    #[test]
    fn the_refusals_held_are_bounded_and_the_oldest_goes() {
        let index = IndexKey::generate("default", "i1").unwrap().0;
        let entry = |n: usize| {
            let dek = SealingDek::generate("default", &format!("d{n}")).unwrap().0;
            sealed(&dek, &index)
        };
        let start = Instant::now();
        let mut refused = RefusedKeys::default();
        let entries: Vec<AuditEntry> = (0..=MAX_HELD).map(entry).collect();
        for (n, e) in entries.iter().enumerate() {
            let at = start + Duration::from_millis(n as u64);
            refused.note(e, SealingFault::Withdrawn, at);
        }
        let now = start + Duration::from_secs(2);
        assert_eq!(refused.until.len(), MAX_HELD);
        assert_eq!(refused.holds(&entries[0], now), None);
        assert!(entries[1..].iter().all(|e| refused.holds(e, now).is_some()));
        // What has ended makes room.
        refused.note(&entries[0], SealingFault::Withdrawn, start + HOLD * 2);
        assert_eq!(refused.until.len(), 1);
    }
}

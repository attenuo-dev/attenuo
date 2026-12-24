//! Which sealed entries need no question to the key service, because their key was refused a
//! short while ago (ADR-0040 section 4).
//!
//! A refused key opens none of the entries sealed under it, and there can be many in a row: a
//! long log whose old key was withdrawn. Each question costs calls to the key service, and each
//! refusal drops every key the tenant has in the cache, also those that requests seal with. So
//! whoever opens entry after entry asks once, and again when [`HOLD`] has passed: a withdrawal
//! can be undone.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use attenuo_audit::AuditEntry;

/// How long a refusal answers for the other entries under the same keys.
const HOLD: Duration = Duration::from_secs(60);

/// The most refusals held; one more takes the place of the one that ends first. Each process
/// makes about a data key a day, and entries are read in order, so few keys come up in one
/// [`HOLD`].
const MAX_HELD: usize = 1024;

/// The refusals one reader of a chain met. Not shared between chains: a key's id is its
/// tenant's own.
#[derive(Default)]
pub(crate) struct RefusedKeys {
    /// The data key and the index key of the entry that was refused, and when the refusal ends.
    /// The answer does not say which of the two it was, so only the same two are held.
    until: HashMap<(String, String), Instant>,
}

impl RefusedKeys {
    /// Whether the keys of `entry` were refused less than [`HOLD`] before `now`. `false` for an
    /// entry in the clear.
    pub(crate) fn holds(&self, entry: &AuditEntry, now: Instant) -> bool {
        !self.until.is_empty()
            && keys_of(entry).is_some_and(|k| self.until.get(&k).is_some_and(|end| now < *end))
    }

    /// The keys of `entry` were refused at `now`.
    pub(crate) fn note(&mut self, entry: &AuditEntry, now: Instant) {
        let Some(keys) = keys_of(entry) else {
            return;
        };
        self.until.retain(|_, end| now < *end);
        if self.until.len() >= MAX_HELD {
            let first = self.until.iter().min_by_key(|(_, end)| **end);
            if let Some(first) = first.map(|(k, _)| k.clone()) {
                self.until.remove(&first);
            }
        }
        self.until.insert(keys, now + HOLD);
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
        assert!(!refused.holds(&sealed(&d1, &i1), now));

        refused.note(&sealed(&d1, &i1), now);
        assert!(refused.holds(&sealed(&d1, &i1), now));
        assert!(!refused.holds(&sealed(&d2, &i1), now));
        assert!(!refused.holds(&sealed(&d1, &i2), now));
        let clear = AuditEntry::next(None, record());
        refused.note(&clear, now);
        assert!(!refused.holds(&clear, now));

        let last = now + HOLD - Duration::from_millis(1);
        assert!(refused.holds(&sealed(&d1, &i1), last));
        assert!(!refused.holds(&sealed(&d1, &i1), now + HOLD));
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
            refused.note(e, start + Duration::from_millis(n as u64));
        }
        let now = start + Duration::from_secs(2);
        assert_eq!(refused.until.len(), MAX_HELD);
        assert!(!refused.holds(&entries[0], now));
        assert!(entries[1..].iter().all(|e| refused.holds(e, now)));
        // What has ended makes room.
        refused.note(&entries[0], start + HOLD * 2);
        assert_eq!(refused.until.len(), 1);
    }
}

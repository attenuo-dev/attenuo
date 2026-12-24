//! When a tenant's keys cannot be used (ADR-0040 section 7): the state readiness shows, the log
//! line at each change of it, and the records about an outage.
//!
//! An outage begins when the keys to seal with cannot be had: `encryption.key_unreachable`
//! says that the key service cannot be used, `encryption.key_withdrawn` that it refuses the
//! keys. An outage that turns from one into the other has both records, each once. It ends,
//! with `encryption.key_restored`, once the keys have worked for [`SETTLED`]: a key service
//! that comes and goes is one outage. An outage is the tenant's, not the process's: a server
//! that starts, and a node that takes over, reads from the chain whether one is open and which
//! faults it has a record of ([`Outages::recall`]). So a restart during an outage does not
//! record it again, and the end of one that another process recorded is written.
//!
//! A store whose newest keys are not those its chain vouches for keeps the keys away too
//! ([`KeyFault::StoreChanged`]). A start refuses it; one that is let in while the key service is
//! out can find it later. That is no outage: it has no record, and it does not end one.
//!
//! The outcomes are noted where the keys are asked for, in memory; the records are written by
//! the timer, which holds nothing then.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use attenuo_audit::sealed_log::{KEY_RESTORED_TOOL, KEY_UNREACHABLE_TOOL, KEY_WITHDRAWN_TOOL};
use attenuo_kms::{Clock, ClockReading};
use time::OffsetDateTime;
use uuid::Uuid;

use super::ring::{wall_of, RingError};

/// How long the keys must have worked before an outage is over.
pub const SETTLED: Duration = Duration::from_secs(60);

/// Why the keys cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyFault {
    /// The key service cannot be used, or refuses attenuo's own credential.
    Unreachable,
    /// The key service refuses the tenant's keys.
    Withdrawn,
    /// The key service has another key than the one that wrapped the tenant's keys. Its record
    /// is that of refused keys.
    WrongKey,
    /// The newest keys of the store are not those its chain vouches for: a key has no row or no
    /// record, or is not the one its record names. The key service has no part in it, so it has
    /// no record.
    StoreChanged,
}

impl KeyFault {
    fn of(e: &RingError) -> Option<Self> {
        match e {
            RingError::Unavailable(_) => Some(Self::Unreachable),
            RingError::Withdrawn(_) | RingError::RowRefused { .. } => Some(Self::Withdrawn),
            RingError::WrongKey(_) => Some(Self::WrongKey),
            e if e.is_changed_store() => Some(Self::StoreChanged),
            _ => None,
        }
    }

    /// The tool of the record of an outage with this fault.
    fn tool(self) -> Option<&'static str> {
        match self {
            Self::Unreachable => Some(KEY_UNREACHABLE_TOOL),
            Self::Withdrawn | Self::WrongKey => Some(KEY_WITHDRAWN_TOOL),
            Self::StoreChanged => None,
        }
    }
}

/// Whether a tenant's keys work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyState {
    /// They do.
    Up,
    /// The last call to the key service failed, and the keys kept from before still serve.
    Degraded,
    /// They do, but the keys of the run limits do not open: the data key they are sealed under is
    /// damaged or gone (`run_limits.rs`). What needs them is refused.
    RunLimitKeys,
    /// They do not: nothing can be sealed, and nothing sealed can be read.
    Down(KeyFault),
}

/// A record about an outage that is to be written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Due {
    /// One of `attenuo_audit::sealed_log::KEY_STATE_TOOLS`.
    pub tool: &'static str,
    /// The record's id: the same at every try.
    pub id: Uuid,
    /// When it happened.
    pub at: OffsetDateTime,
}

/// An outage that is not over.
#[derive(Default)]
struct Outage {
    /// The records of the faults it had.
    noted: Vec<&'static str>,
    /// Since when the keys work again.
    works_since: Option<ClockReading>,
}

#[derive(Default)]
struct Noted {
    down: Option<KeyFault>,
    outage: Option<Outage>,
    due: VecDeque<Due>,
}

/// What is known of the outages of one tenant's keys.
pub struct Outages {
    clock: Arc<dyn Clock>,
    noted: Mutex<Noted>,
    wake: tokio::sync::Notify,
}

impl Outages {
    /// The keys work until they are seen not to. Times are read from `clock`.
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            noted: Mutex::default(),
            wake: tokio::sync::Notify::new(),
        }
    }

    fn noted(&self) -> MutexGuard<'_, Noted> {
        self.noted.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn due(&self, noted: &mut Noted, tool: &'static str, now: &ClockReading) {
        noted.due.push_back(Due {
            tool,
            id: Uuid::new_v4(),
            at: wall_of(now),
        });
        self.wake.notify_one();
    }

    /// Note that the keys were asked for: they came, or failed with an error. An error that is
    /// not about the keys changes nothing.
    pub fn seen(&self, failed: Option<&RingError>) {
        let now = self.clock.now();
        let Some(e) = failed else {
            let mut noted = self.noted();
            if let Some(outage) = &mut noted.outage {
                outage.works_since.get_or_insert(now);
            }
            if noted.down.take().is_some() {
                drop(noted);
                tracing::info!("the keys of [encryption] can be used again");
            }
            return;
        };
        let Some(fault) = KeyFault::of(e) else {
            return;
        };
        let mut noted = self.noted();
        let changed = noted.down.replace(fault) != Some(fault);
        if let Some(tool) = fault.tool() {
            let outage = noted.outage.get_or_insert_with(Outage::default);
            outage.works_since = None;
            if !outage.noted.contains(&tool) {
                outage.noted.push(tool);
                self.due(&mut noted, tool, &now);
            }
        } else if let Some(outage) = &mut noted.outage {
            outage.works_since = None;
        }
        drop(noted);
        if !changed {
            return;
        }
        match fault {
            KeyFault::WrongKey => tracing::error!(
                error = %e,
                "the keys of [encryption] cannot be used, and will not be until the right key is \
                 there again: every decision that needs a sealed record is denied"
            ),
            KeyFault::StoreChanged => tracing::error!(
                error = %e,
                "the keys of [encryption] cannot be used, although the key service answers: the \
                 newest keys of this store are not those its audit chain vouches for. A key row is \
                 gone or was changed. Every decision that needs a sealed record is denied until \
                 the store is put right"
            ),
            KeyFault::Unreachable | KeyFault::Withdrawn => tracing::warn!(
                error = %e,
                "the keys of [encryption] cannot be used: every decision that needs a sealed \
                 record is denied until they are back"
            ),
        }
    }

    /// Take the outage from `tools`, those of the records about outages in the tenant's chain,
    /// oldest first, in place of what this process knew: another may have written since. A record
    /// that still waits here is of a term that is over, and is not written. What the keys do now
    /// is not in the chain, so the state stays as last seen.
    pub fn recall<'a>(&self, tools: impl IntoIterator<Item = &'a str>) {
        let mut faults = Vec::new();
        for tool in tools {
            match tool {
                KEY_UNREACHABLE_TOOL => faults.push(KEY_UNREACHABLE_TOOL),
                KEY_WITHDRAWN_TOOL => faults.push(KEY_WITHDRAWN_TOOL),
                KEY_RESTORED_TOOL => faults.clear(),
                _ => {}
            }
        }
        let mut noted = self.noted();
        noted.due.clear();
        noted.outage = (!faults.is_empty()).then_some(Outage {
            noted: faults,
            works_since: None,
        });
    }

    /// This node does not lead: it asks for no keys, so it has no state of them. The outage
    /// stays: the next term reads from the chain whether it is over.
    pub fn rest(&self) {
        self.noted().down = None;
    }

    /// Whether an outage is not over yet.
    pub fn open(&self) -> bool {
        self.noted().outage.is_some()
    }

    /// Whether the timer is to ask for the keys: an outage is not over, or they did not work when
    /// they were last asked for.
    pub fn ask_again(&self) -> bool {
        let noted = self.noted();
        noted.outage.is_some() || noted.down.is_some()
    }

    /// End the outage once the keys have worked for [`SETTLED`].
    pub fn settle(&self) {
        let now = self.clock.now();
        let mut noted = self.noted();
        let works_since = noted.outage.as_ref().and_then(|o| o.works_since);
        if works_since.is_some_and(|since| now.since(&since) >= SETTLED) {
            noted.outage = None;
            self.due(&mut noted, KEY_RESTORED_TOOL, &now);
        }
    }

    /// The state, where `failing` says whether the last call to the key service failed.
    pub fn state(&self, failing: bool) -> KeyState {
        match self.noted().down {
            Some(fault) => KeyState::Down(fault),
            None if failing => KeyState::Degraded,
            None => KeyState::Up,
        }
    }

    /// The oldest record that waits to be written. It waits until [`Outages::written`].
    pub fn next_due(&self) -> Option<Due> {
        self.noted().due.front().cloned()
    }

    /// `due` was written, or is not to be written any more.
    pub fn written(&self, due: &Due) {
        self.noted().due.retain(|d| d.id != due.id);
    }

    /// Resolves when a record was added since the last call resolved.
    pub async fn record_due(&self) {
        self.wake.notified().await;
    }
}

#[cfg(test)]
mod tests {
    use attenuo_audit::AuditError;
    use attenuo_kms::testing::ManualClock;
    use attenuo_kms::{WrapError, WrapErrorKind};

    use super::*;

    fn gone() -> RingError {
        RingError::Unavailable(WrapError::new(WrapErrorKind::Unavailable, "away"))
    }

    fn withdrawn() -> RingError {
        RingError::Withdrawn(WrapErrorKind::KeyDisabled)
    }

    struct Seen {
        outages: Outages,
        clock: Arc<ManualClock>,
    }

    impl Seen {
        fn new() -> Self {
            let clock = Arc::new(ManualClock::default());
            Self {
                outages: Outages::new(clock.clone()),
                clock,
            }
        }

        /// The tools of the records that wait, which are then written.
        fn written(&self) -> Vec<&'static str> {
            let next = || self.outages.next_due().inspect(|d| self.outages.written(d));
            std::iter::from_fn(next).map(|d| d.tool).collect()
        }

        fn after(&self, seconds: u64) {
            self.clock.advance(Duration::from_secs(seconds));
            self.outages.settle();
        }
    }

    /// The timer is woken for a record that waits.
    #[tokio::test]
    async fn a_record_that_waits_wakes_the_timer() {
        let s = Seen::new();
        s.outages.seen(Some(&gone()));
        let due = s.outages.record_due();
        let woken = tokio::time::timeout(Duration::from_secs(30), due).await;
        assert!(woken.is_ok());
    }

    /// A key service that refuses one row of a key alone keeps the keys to seal with away too.
    #[test]
    fn a_refusal_of_one_row_is_a_withdrawal() {
        let s = Seen::new();
        s.outages.seen(Some(&RingError::RowRefused {
            id: "dek-1".into(),
            kind: WrapErrorKind::KeyDisabled,
        }));
        assert_eq!(s.outages.state(false), KeyState::Down(KeyFault::Withdrawn));
        assert_eq!(s.written(), [KEY_WITHDRAWN_TOOL]);
    }

    #[test]
    fn each_kind_of_an_outage_is_recorded_once() {
        let s = Seen::new();
        s.outages.seen(None);
        assert!(!s.outages.open());
        for e in [gone(), gone(), withdrawn(), gone(), withdrawn()] {
            s.outages.seen(Some(&e));
        }
        assert_eq!(s.written(), [KEY_UNREACHABLE_TOOL, KEY_WITHDRAWN_TOOL]);
        assert_eq!(
            s.outages.state(false),
            KeyState::Down(KeyFault::Withdrawn),
            "the last one seen"
        );
        // It is not over while the keys do not work, however long that is.
        s.after(3600);
        assert_eq!(s.written(), [""; 0]);
        s.outages.seen(None);
        assert_eq!(s.outages.state(false), KeyState::Up);
        s.after(60);
        assert_eq!(s.written(), [KEY_RESTORED_TOOL]);
        // The next one is another.
        s.outages.seen(Some(&gone()));
        assert_eq!(s.written(), [KEY_UNREACHABLE_TOOL]);
    }

    #[test]
    fn keys_that_come_and_go_are_one_outage() {
        let s = Seen::new();
        for _ in 0..5 {
            s.outages.seen(Some(&gone()));
            s.after(30);
            s.outages.seen(None);
            s.after(59);
            // Seen to work again: the time runs from the first time.
            s.outages.seen(None);
        }
        assert_eq!(s.written(), [KEY_UNREACHABLE_TOOL]);
        s.after(1);
        assert_eq!(s.written(), [KEY_RESTORED_TOOL]);
        s.after(3600);
        assert_eq!(s.written(), [""; 0]);
    }

    /// What the chain says of an outage takes the place of what the process knew: one that is
    /// open is not recorded again and has an end, one that ended is over.
    #[test]
    fn an_outage_another_process_recorded_goes_on() {
        let s = Seen::new();
        s.outages
            .recall([KEY_WITHDRAWN_TOOL, KEY_RESTORED_TOOL, KEY_UNREACHABLE_TOOL]);
        assert!(s.outages.open());
        assert_eq!(s.outages.state(false), KeyState::Up, "none seen here yet");
        s.after(3600);
        assert_eq!(s.written(), [""; 0], "whether the keys work is not known");
        s.outages.seen(Some(&gone()));
        assert_eq!(s.written(), [""; 0]);
        s.outages.seen(Some(&withdrawn()));
        assert_eq!(s.written(), [KEY_WITHDRAWN_TOOL], "of the one before");
        s.outages.seen(None);
        s.after(60);
        assert_eq!(s.written(), [KEY_RESTORED_TOOL]);

        // The keys work from the start on.
        s.outages.recall([KEY_UNREACHABLE_TOOL]);
        s.outages.seen(None);
        s.after(59);
        s.outages.seen(None);
        assert_eq!(s.written(), [""; 0]);
        s.after(1);
        assert_eq!(s.written(), [KEY_RESTORED_TOOL]);

        // Another node ended the outage this one had noted, and has its records.
        s.outages.seen(Some(&gone()));
        s.outages.recall([KEY_UNREACHABLE_TOOL, KEY_RESTORED_TOOL]);
        assert!(!s.outages.open());
        assert_eq!(s.written(), [""; 0]);
        s.outages.recall([]);
        assert!(!s.outages.open());
    }

    /// A record keeps its id and its time until it is written.
    #[test]
    fn a_record_waits_as_it_is() {
        let s = Seen::new();
        s.outages.seen(Some(&gone()));
        let first = s.outages.next_due().unwrap();
        s.clock.advance(Duration::from_secs(600));
        assert_eq!(s.outages.next_due(), Some(first.clone()));
        s.outages.written(&first);
        assert_eq!(s.outages.next_due(), None);
    }

    /// A store whose keys are not those its chain vouches for is a fault with no record. It opens
    /// no outage, and one that is open does not end meanwhile.
    #[test]
    fn a_changed_store_is_a_fault_with_no_record() {
        let changed = |n: usize| match n {
            0 => RingError::NoKeys("data key"),
            1 => RingError::UnknownKey("dek-1".into()),
            2 => RingError::WrongPurpose("dek-1".into()),
            3 => RingError::NotCommitted("dek-1".into()),
            _ => RingError::CommitmentMismatch("dek-1".into()),
        };
        let down = KeyState::Down(KeyFault::StoreChanged);
        for n in 0..5 {
            let s = Seen::new();
            assert!(!s.outages.ask_again());
            s.outages.seen(Some(&changed(n)));
            assert_eq!(s.outages.state(false), down);
            assert!(!s.outages.open() && s.outages.ask_again());
            s.outages.seen(None);
            assert_eq!(s.outages.state(false), KeyState::Up);
            s.after(60);
            assert_eq!(s.written(), [""; 0]);

            s.outages.seen(Some(&gone()));
            s.outages.seen(None);
            s.after(30);
            s.outages.seen(Some(&changed(n)));
            s.after(60);
            assert_eq!(s.written(), [KEY_UNREACHABLE_TOOL], "not over");
            s.outages.seen(None);
            s.after(60);
            assert_eq!(s.written(), [KEY_RESTORED_TOOL]);
        }
    }

    #[test]
    fn a_fault_of_the_store_is_no_outage() {
        let s = Seen::new();
        for e in [
            RingError::Store(AuditError::Storage("full".into())),
            RingError::Dropped,
            RingError::NotKept,
        ] {
            s.outages.seen(Some(&e));
        }
        assert!(!s.outages.open());
        assert_eq!(s.outages.state(false), KeyState::Up);
        assert_eq!(s.outages.state(true), KeyState::Degraded);
    }
}

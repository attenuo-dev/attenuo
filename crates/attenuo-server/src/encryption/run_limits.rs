//! Whether the keys of the run limits open (ADR-0040 section 3).
//!
//! The three keys of `budget_meta` are sealed under one data key, the one `store
//! enable-encryption` made when it sealed them, and a store opens them at the first operation that
//! needs one. When the row of that data key is damaged, or the key service no longer allows the
//! old version of the KEK it was wrapped with, the tenant's other keys can be had all the same:
//! decisions are sealed and
//! the log is read, and what needs one of the three is refused: a call under a run limit or a limit
//! of a user, and the result of an untrusted tool, whose text is remembered under one of them.
//! Without a question of its own the server would say nothing of it, and a backup that still holds
//! the row grows old.
//!
//! So the server opens them before it serves: at a start on SQLite, at each takeover on Postgres.
//! When they do not open and the key service has a part in it (it cannot be used, or refuses the
//! tenant's keys), nothing is said here: `outage.rs` tells that. When the others do open, the log
//! says so once, and readiness until they open. The timer asks again until then, so a row that is
//! put back is found with no restart. The three rows of `budget_meta` are read when
//! the store opens, and on Postgres at each takeover: when one of those is damaged, a restart is
//! needed after it is put back (on Postgres another takeover does as well), and the log says so. A store whose key row is gone altogether is refused at a start before this
//! (`start.rs`).
//!
//! **Other keys.** On Postgres the rows are read again at each takeover. A node whose keys are open
//! and that finds others there would count under the wrong ones, or refuse every call that is
//! counted, so it does not lead: the takeover fails, or, when they could not be opened then and
//! the timer opens them later, the node gives up its lead
//! ([`Encryption::has_other_run_limit_keys`]).
//! Another node, or this one once it is restarted, reads the keys that stand in the store and
//! leads. The rule is the one that clear keys have.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use attenuo_audit::{AuditError, RunLimitKeys, SealingFault};
use attenuo_kms::WrapErrorKind;

use super::outage::KeyState;
use super::ring::{KeyRing, RingError};
use super::service::Encryption;

/// What the server knows of them.
#[derive(Default)]
pub(super) struct RunLimits {
    /// Those of each store that has a copy of its own.
    keys: OnceLock<Vec<RunLimitKeys>>,
    /// They did not open though the tenant's other keys do.
    refused: AtomicBool,
}

impl RunLimits {
    pub(super) fn are_refused(&self) -> bool {
        self.refused.load(Ordering::SeqCst)
    }

    /// This node does not lead, so it does not ask for them. The next term asks again.
    pub(super) fn rest(&self) {
        self.refused.store(false, Ordering::SeqCst);
    }

    /// Tests: how many of the watched copies are open.
    #[cfg(test)]
    pub(super) fn open_copies(&self) -> usize {
        let watched = self.keys.get().unwrap().iter();
        watched.filter(|k| k.are_open()).count()
    }

    /// They are open.
    fn opened(&self) {
        if self.refused.swap(false, Ordering::SeqCst) {
            tracing::info!("the keys of the run limits open again");
        }
    }

    /// They do not open, for `why`, although the tenant's other keys do. `id` is the data key they
    /// are sealed under.
    fn refuse(&self, id: &str, cause: Cause, why: &dyn std::fmt::Display) {
        if !self.refused.swap(true, Ordering::SeqCst) {
            tracing::error!(
                key_id = id,
                error = %why,
                "the keys of the run limits do not open, although the key service gives the other \
                 keys of this store: {}. Until then calls under a run limit are refused, and the \
                 results of untrusted tools withheld: see docs/guides/lost-encryption-key.md",
                cause.what_to_do()
            );
        }
    }
}

/// Why the keys of the run limits do not open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cause {
    /// The key service does not allow the version of the KEK that wrapped their data key.
    OldVersion,
    /// The row of their data key is damaged.
    KeyRow,
    /// Their data key opens, and a row of `budget_meta` does not.
    SealedRow,
}

impl Cause {
    /// Of `e`, met as their data key was asked for.
    fn of(e: &RingError) -> Self {
        match e {
            RingError::RowRefused {
                kind: WrapErrorKind::KeyDisabled,
                ..
            } => Self::OldVersion,
            _ => Self::KeyRow,
        }
    }

    fn what_to_do(self) -> &'static str {
        match self {
            Self::OldVersion => {
                "it refuses the data key they are sealed under, which was wrapped with an older \
                 version of the key than it allows now. Allow that version again (with Vault, \
                 lower min_decryption_version)"
            }
            Self::KeyRow => {
                "the row in encryption_keys of the data key they are sealed under is damaged. Put \
                 that row back from a backup"
            }
            Self::SealedRow => {
                "the data key they are sealed under opens, and a row of budget_meta that holds one \
                 of them is damaged. Put the rows value_key, span_key and user_key back from a \
                 backup made after the store was encrypted, and restart the server"
            }
        }
    }
}

impl Encryption {
    /// Watch `keys`, those of the stores just opened. Called once.
    pub(super) fn watch_run_limits(&self, keys: Vec<RunLimitKeys>) {
        let _ = self.0.run_limits.keys.set(keys);
    }

    /// Open the keys of the run limits that are not open yet (the module docs). It asks the key
    /// service and reads the store: call it with no lock of a store held and no transaction open.
    ///
    /// # Errors
    ///
    /// The store holds other keys than the ones this node opened; a store fault. That they do not
    /// open is none: the state says so ([`Encryption::state`]).
    pub fn open_run_limit_keys(&self) -> Result<(), AuditError> {
        let watched = &self.0.run_limits;
        let all = || watched.keys.get().into_iter().flatten();
        if let Some(others) = all().find(|k| k.were_replaced()) {
            // It says so, and asks for no key.
            return others.open(Arc::new(self.clone()));
        }
        let left: Vec<_> = all().filter(|k| !k.are_open()).collect();
        if left.is_empty() {
            watched.opened();
            return Ok(());
        }
        if let KeyState::Down(_) = self.0.outages.state(false) {
            return Ok(());
        }
        let ring = self.0.current()?.ring.clone();
        for keys in left {
            let deks = keys.sealed_under();
            for id in &deks {
                match ring.dek_opens(id) {
                    Ok(()) => {}
                    Err(RingError::Store(e)) => return Err(e),
                    Err(e) => {
                        if is_of_the_key_alone(&ring, &e) {
                            watched.refuse(id, Cause::of(&e), &e);
                        }
                        return Ok(());
                    }
                }
            }
            match keys.open(Arc::new(self.clone())) {
                Ok(()) => {}
                Err(AuditError::Sealing {
                    kind: SealingFault::Unavailable | SealingFault::Withdrawn,
                    ..
                }) => return Ok(()),
                Err(e @ AuditError::Sealing { .. }) => {
                    let id = deks.first().map_or("", String::as_str);
                    watched.refuse(id, Cause::SealedRow, &e);
                    return Ok(());
                }
                Err(e) => return Err(e),
            }
        }
        watched.opened();
        Ok(())
    }

    /// Whether the store was found to hold other keys of the run limits than the ones this node
    /// opened: it must not lead (the module docs).
    pub fn has_other_run_limit_keys(&self) -> bool {
        let mut watched = self.0.run_limits.keys.get().into_iter().flatten();
        watched.any(RunLimitKeys::were_replaced)
    }
}

/// Whether `e`, met as `ring` asked for one data key, is of that key alone: the key service gives
/// the tenant's others.
fn is_of_the_key_alone(ring: &KeyRing, e: &RingError) -> bool {
    match e {
        // An answer that is no key can be of one row, or of a key service that is not well.
        RingError::Unavailable(e) if e.kind() == WrapErrorKind::BadResponse => {
            ring.check_newest().is_ok()
        }
        RingError::Unavailable(_)
        | RingError::Withdrawn(_)
        | RingError::WrongKey(_)
        | RingError::NotKept
        | RingError::Dropped
        | RingError::NotAsked => false,
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::super::ring_tests::{Fx, ACME};
    use super::*;

    /// A failure is of the one key when the key service gives the tenant's others. An answer that
    /// is no key says nothing of that, so the others are asked for.
    #[test]
    fn a_failure_is_of_the_one_key_when_the_others_are_given() {
        let mut fx = Fx::new();
        let old = fx.seal_and_write(&fx.ring(ACME), ACME);
        let old = old.envelope().header().dek.clone();
        fx.clock.advance(Duration::from_secs(1));
        fx.restart();
        fx.seal_and_write(&fx.ring(ACME), ACME);
        let mut alone = |of_one: Option<WrapErrorKind>, of_all: Option<WrapErrorKind>| {
            let fx = &mut fx;
            fx.restart();
            fx.wrapper.fail_all(of_all);
            fx.wrapper.refuse_keys.lock().unwrap().clear();
            if let Some(kind) = of_one {
                fx.wrapper.refuse_key(&old, kind);
            }
            let ring = fx.ring(ACME);
            ring.dek_opens(&old)
                .err()
                .map(|e| is_of_the_key_alone(&ring, &e).then(|| Cause::of(&e)))
        };
        assert_eq!(alone(None, None), None);
        for (kind, cause) in [
            (WrapErrorKind::UnwrapRefused, Some(Cause::KeyRow)),
            (WrapErrorKind::KeyDisabled, Some(Cause::OldVersion)),
            (WrapErrorKind::BadResponse, Some(Cause::KeyRow)),
            (WrapErrorKind::Unavailable, None),
            (WrapErrorKind::Timeout, None),
        ] {
            assert_eq!(alone(Some(kind), None), Some(cause), "{kind:?}");
            assert_eq!(alone(None, Some(kind)), Some(None), "{kind:?}");
        }
        assert!(is_of_the_key_alone(
            &fx.ring(ACME),
            &RingError::UnknownKey(old)
        ));
    }
}

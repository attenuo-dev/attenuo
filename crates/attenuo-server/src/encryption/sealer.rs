//! The sealer a store uses for one tenant's column values, over the tenant's key ring
//! (ADR-0040 section 6, plan PR 6): [`TenantSealer`] for [`KeyRing`].
//!
//! **Not reachable yet**, as the ring: no config that has `[encryption]` starts.
//!
//! # Key records before values
//!
//! No value is stored under a key the tenant's audit chain does not vouch for. A value
//! is stored in another transaction, or another database, than the chain, so its keys' records
//! are written first, through a [`KeyRecorder`]; the audit records take the same way
//! (`record_sealer.rs`). [`RingSealer::prepare`] gives keys to seal with only once every
//! record of theirs is in the chain. A recorder that fails confirms nothing: no value is
//! sealed, and the next call hands the same records out again.
//!
//! # Errors
//!
//! Every [`RingError`] becomes an [`AuditError`]: a store fault stays what it is, the others
//! become [`AuditError::Sealing`]. Its kind is `Unavailable` for a key service out of reach,
//! and also for keys that were dropped, or left the cache, while they were in use and for a
//! data key that makes no more encryptions: for all of them the operation is to be run again.
//! It is `Withdrawn` when the tenant's key was, or the key service has another key than the one
//! that wrapped the tenant's, and `KeyRefused` when the key service refuses
//! the key of one row and nothing says that it refuses the tenant's others.
//! A use of ready keys never answers `Withdrawn`: the next [`RingSealer::prepare`] asks the
//! key service, and says so if that is what happened. The text names the
//! column, the key's id and the kind of failure, never a value, a tag, an envelope or the
//! key service's own words, which can name a file or an address; those go to the log at
//! `debug`.

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use attenuo_audit::seal::{Cell, SealError, TagField, ValueEnvelope};
use attenuo_audit::value_seal::{IndexTag, ReadySealer, TenantSealer, ValueTag};
use attenuo_audit::{AuditError, SealingFault};
use attenuo_core::TenantId;
use zeroize::Zeroizing;

use super::outage::Outages;
use super::ring::{KeyRecord, KeyRing, ReadyKeys, RingError};

/// Writes key records to a tenant's audit chain. [`super::chain_keys::ChainKeys`]
/// implements it.
pub trait KeyRecorder: Send + Sync {
    /// Append `records` to the chain of `tenant`, in their order (an index key's comes before
    /// the data key's), and return only once all of them are durable there. A record whose
    /// key id the chain already holds is not appended again: a call that failed may have
    /// written it.
    ///
    /// It is called with no lock of the store or the ring held and no transaction open, so it
    /// may use both. It must not call [`RingSealer::prepare`] of the same sealer, which waits
    /// for it.
    ///
    /// # Errors
    ///
    /// Any fault: the records are then handed out again.
    fn record(&self, tenant: &TenantId, records: &[KeyRecord]) -> Result<(), AuditError>;
}

/// [`TenantSealer`] over a tenant's [`KeyRing`]. See the module docs.
pub struct RingSealer {
    pub(super) ring: Arc<KeyRing>,
    recorder: Arc<dyn KeyRecorder>,
    /// Told each time the keys are asked for.
    outages: Option<Arc<Outages>>,
    /// Held while key records are written, so that two operations that find the same records
    /// pending write them once.
    recording: Mutex<()>,
}

impl fmt::Debug for RingSealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RingSealer")
            .field("ring", &self.ring)
            .finish_non_exhaustive()
    }
}

impl RingSealer {
    /// The sealer of the tenant of `ring`, whose key records `recorder` writes.
    pub fn new(ring: Arc<KeyRing>, recorder: Arc<dyn KeyRecorder>) -> Self {
        Self {
            ring,
            recorder,
            outages: None,
            recording: Mutex::new(()),
        }
    }

    /// Have `outages` told each time the keys to seal with came or did not.
    pub(super) fn noted_by(mut self, outages: Arc<Outages>) -> Self {
        self.outages = Some(outages);
        self
    }

    fn ask(&self) -> Result<(ReadyKeys, Vec<KeyRecord>), AuditError> {
        let keys = self.ring.prepare_values();
        if let Some(outages) = &self.outages {
            outages.seen(keys.as_ref().err());
        }
        keys.map_err(|e| self.fault("the keys to seal with", e))
    }

    /// Get the keys of one operation ready, their records in the chain (the module docs).
    ///
    /// # Errors
    ///
    /// As [`TenantSealer::prepare`].
    pub(super) fn ready_keys(&self) -> Result<ReadyKeys, AuditError> {
        let (keys, pending) = self.ask()?;
        if pending.is_empty() {
            return Ok(keys);
        }
        let _recording = self
            .recording
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // Asked again under the lock: another operation may have written them meanwhile.
        let (keys, pending) = self.ask()?;
        if !pending.is_empty() {
            self.recorder.record(self.ring.tenant(), &pending)?;
            self.ring.confirm_recorded(&pending);
        }
        Ok(keys)
    }

    /// Have it noted whether the keys to seal with can be had again, for the timer. The ring's own
    /// are asked for when it holds them. A process that sealed nothing since it started holds none,
    /// and makes none for the question ([`KeyRing::could_make_a_key`]).
    pub(super) fn ask_again(&self) {
        if self.ring.has_keys_to_seal() {
            // Its outcome is noted, and logged when it is a change.
            let _ = self.ready_keys();
        } else if let Some(outages) = &self.outages {
            outages.seen(self.ring.could_make_a_key().as_ref().err());
        }
    }

    fn fault(&self, what: impl fmt::Display, e: RingError) -> AuditError {
        fault(self.ring.tenant(), what, e)
    }
}

/// The keys [`RingSealer::prepare`] got ready, with the ring that uses them.
struct ReadyRing {
    ring: Arc<KeyRing>,
    keys: ReadyKeys,
}

/// `table.column` of a cell.
fn column(cell: &Cell<'_>) -> String {
    format!("{}.{}", cell.table, cell.column)
}

/// The store's error for `e`, met while doing `what` for `tenant`. See the module docs.
pub(super) fn fault(tenant: &TenantId, what: impl fmt::Display, e: RingError) -> AuditError {
    let (kind, why) = match e {
        RingError::Store(e) => return e,
        RingError::Unavailable(e) => {
            tracing::debug!(tenant = tenant.as_str(), error = %e, "a sealed value's key cannot be had");
            (
                SealingFault::Unavailable,
                format!("the key service cannot be used ({})", e.kind()),
            )
        }
        e @ (RingError::Dropped
        | RingError::NotKept
        | RingError::Seal(SealError::UseLimitReached)) => {
            (SealingFault::Unavailable, e.to_string())
        }
        e @ (RingError::Withdrawn(_) | RingError::WrongKey(_)) => {
            (SealingFault::Withdrawn, e.to_string())
        }
        e @ RingError::RowRefused { .. } => (SealingFault::KeyRefused, e.to_string()),
        e => (SealingFault::Refused, e.to_string()),
    };
    AuditError::Sealing {
        kind,
        detail: format!("{what}: {why}"),
    }
}

impl TenantSealer for RingSealer {
    fn tenant(&self) -> &str {
        self.ring.tenant().as_str()
    }

    fn prepare(&self) -> Result<Arc<dyn ReadySealer>, AuditError> {
        Ok(Arc::new(ReadyRing {
            ring: self.ring.clone(),
            keys: self.ready_keys()?,
        }))
    }

    fn open(&self, cell: &Cell<'_>, text: &str) -> Result<Zeroizing<Vec<u8>>, AuditError> {
        let envelope =
            ValueEnvelope::parse(text).map_err(|e| self.fault(column(cell), RingError::Seal(e)))?;
        self.ring.open_value(cell, &envelope).map_err(|e| {
            self.fault(
                format_args!("{} under key `{}`", column(cell), envelope.dek()),
                e,
            )
        })
    }

    fn tag_under(&self, ix: &str, field: TagField, value: &str) -> Result<String, AuditError> {
        self.ring
            .tag_under(ix, field, value)
            .map_err(|e| self.fault(format_args!("a tag under index key `{ix}`"), e))
    }

    fn lookup_tags(
        &self,
        field: TagField,
        value: &str,
        fresh: bool,
    ) -> Result<Vec<String>, AuditError> {
        self.ring
            .lookup_tags(field, value, fresh)
            .map_err(|e| self.fault("a lookup by tag", e))
    }

    fn lookup_each(&self, field: TagField, value: &str) -> Result<Vec<IndexTag>, AuditError> {
        let found = self
            .ring
            .lookup_each(field, value)
            .map_err(|e| self.fault("a lookup by tag", e))?;
        Ok(found
            .into_iter()
            .map(|(ix, tag)| IndexTag {
                tag: tag.map_err(|e| self.fault(format_args!("a tag under index key `{ix}`"), e)),
                ix,
            })
            .collect())
    }
}

impl ReadySealer for ReadyRing {
    fn seal(&self, cell: &Cell<'_>, plain: &[u8]) -> Result<String, AuditError> {
        self.ring
            .seal_value_ready(&self.keys, cell, plain)
            .map(|envelope| envelope.to_json())
            .map_err(|e| {
                fault(
                    self.ring.tenant(),
                    format_args!("{} under key `{}`", column(cell), self.keys.dek_id()),
                    e,
                )
            })
    }

    fn tag(&self, field: TagField, value: &str) -> Result<ValueTag, AuditError> {
        let ix = self.keys.index_key_id();
        self.ring
            .tag_ready(&self.keys, field, value)
            .map(|tag| ValueTag {
                tag,
                ix: ix.to_owned(),
            })
            .map_err(|e| {
                fault(
                    self.ring.tenant(),
                    format_args!("a tag under index key `{ix}`"),
                    e,
                )
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use attenuo_kms::{WrapError, WrapErrorKind};

    /// Every kind of ring error: what a store is told, and that the key service's own words
    /// are not in it.
    #[test]
    fn each_error_of_the_ring_has_its_kind() {
        let words = "/etc/attenuo/kek of 10.0.0.7";
        let id = || "dek-1".to_owned();
        let unavailable = SealingFault::Unavailable;
        let refused = SealingFault::Refused;
        let cases = [
            (
                RingError::Unavailable(WrapError::new(WrapErrorKind::Unavailable, words)),
                unavailable,
            ),
            (RingError::Dropped, unavailable),
            (RingError::NotKept, unavailable),
            (RingError::Seal(SealError::UseLimitReached), unavailable),
            (
                RingError::Withdrawn(WrapErrorKind::KeyDisabled),
                SealingFault::Withdrawn,
            ),
            (RingError::WrongKey(id()), SealingFault::Withdrawn),
            (RingError::NoKeys("data key"), refused),
            (
                RingError::RowRefused {
                    id: id(),
                    kind: WrapErrorKind::UnwrapRefused,
                },
                SealingFault::KeyRefused,
            ),
            (RingError::UnknownKey(id()), refused),
            (RingError::WrongPurpose(id()), refused),
            (RingError::NotCommitted(id()), refused),
            (RingError::CommitmentMismatch(id()), refused),
            (RingError::Seal(SealError::OpenFailed), refused),
            (RingError::Invalid("key id"), refused),
        ];
        let tenant = TenantId::default_tenant();
        for (e, want) in cases {
            let name = format!("{e:?}");
            let AuditError::Sealing { kind, detail } = fault(&tenant, "leases.revoke_reason", e)
            else {
                panic!("{name}: not a sealing fault");
            };
            assert_eq!(kind, want, "{name}");
            assert!(
                detail.starts_with("leases.revoke_reason: "),
                "{name}: {detail}"
            );
            assert!(!detail.contains("/etc"), "{name}: {detail}");
            assert!(!detail.contains("10.0"), "{name}: {detail}");
        }
        let store = RingError::Store(AuditError::Storage("the disk is full".into()));
        assert!(matches!(
            fault(&tenant, "leases.revoke_reason", store),
            AuditError::Storage(s) if s == "the disk is full"
        ));
    }
}

//! The JSON of audit entries as an answer shows them, sealed ones opened (ADR-0040 section 4).
//!
//! A clear entry is shown as it is stored, and no key is asked for it. A sealed one is shown
//! with the record it holds, or, when that cannot be had, with its clear header, and with the
//! member `content` ([`OPENED`] and the others here), which no clear entry has: the
//! `entry_hash` of a sealed entry covers its envelope, not the `record` that is shown.
//!
//! # What a page may cost
//!
//! Anyone who may read the audit log can ask for page after page, and a key service can be slow.
//! So the opening is bounded, and none of it takes from the calls what they need to decide:
//!
//! - One page makes at most `[encryption] max_unwraps_per_request` calls to the key service, and
//!   none that could end later than [`PAGE_TIME`] after the opening began. Entries whose keys it
//!   does not ask for are [`NOT_ASKED`].
//! - At most [`PAGES_AT_ONCE`] pages of a process ask for keys at the same time
//!   ([`KeyReaders`]), and with tenancy on at most [`PAGES_OF_ONE_TENANT`] of one tenant. The
//!   others wait without a thread of their own, for [`PLACE_WAIT`] at most, and are then shown with
//!   the keys that are in memory already. A request that is given up keeps its place until its
//!   work ends.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use attenuo_audit::record_seal::PageEntry;
use attenuo_audit::{AuditEntry, AuditError, AuditLog, SealingFault};
use attenuo_core::TenantId;
use serde_json::{json, Value};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// `content` of a sealed entry whose `record` is the one it holds.
pub(crate) const OPENED: &str = "opened";
/// `content` of a sealed entry whose key cannot be had now. A later read may show the record.
pub(crate) const KEY_UNAVAILABLE: &str = "key_unavailable";
/// `content` of a sealed entry whose key the key service refuses: the tenant's key was
/// withdrawn, disabled or destroyed.
pub(crate) const KEY_WITHDRAWN: &str = "key_withdrawn";
/// `content` of a sealed entry that does not open for another cause: its envelope does not
/// open or does not match its header, its hash does not fit it, there is no key for it, or its
/// one key is refused.
pub(crate) const NOT_OPENED: &str = "not_opened";
/// `content` of a sealed entry whose key was not asked for, for the bounds of the page. A page
/// that starts at this entry asks for it.
pub(crate) const NOT_ASKED: &str = "not_asked";

/// How many pages ask for keys at the same time in one process.
pub(crate) const PAGES_AT_ONCE: usize = 4;
/// How many of them may be of one tenant's chain with tenancy on, so that the readers of one
/// tenant never take every place from the others. The one tenant of a server without tenancy may
/// have them all.
pub(crate) const PAGES_OF_ONE_TENANT: usize = 2;
/// How long a page waits for its place among them.
pub(crate) const PLACE_WAIT: Duration = Duration::from_secs(5);
/// How long the calls of one page may take in all. With the wait for a place it stays under the
/// 30 seconds after which the admin clients give up, and it is twice the longest single call, so
/// that a page always gets to ask for the two keys of one entry.
pub(crate) const PAGE_TIME: Duration = Duration::from_secs(20);

/// The places of the pages that ask for keys, one set for a server.
#[derive(Debug)]
pub(crate) struct KeyReaders {
    places: Arc<Semaphore>,
    /// The most places of one tenant: `None` without tenancy.
    of_one: Option<usize>,
    /// What each tenant whose pages have a place, or wait for one, may still take. `None` is the
    /// platform's own chain, which has a share like a tenant's.
    shares: Mutex<HashMap<Option<TenantId>, Arc<Semaphore>>>,
    wait: Duration,
}

/// A place among the [`KeyReaders`], held by the work of a page until it ends.
#[derive(Debug)]
pub(crate) struct Place {
    _place: OwnedSemaphorePermit,
    _share: Option<OwnedSemaphorePermit>,
}

impl KeyReaders {
    /// The places of a server, with tenancy on (`tenants`) or off.
    pub(crate) fn of_server(tenants: bool) -> Self {
        Self {
            places: Arc::new(Semaphore::new(PAGES_AT_ONCE)),
            of_one: tenants.then_some(PAGES_OF_ONE_TENANT),
            shares: Mutex::default(),
            wait: PLACE_WAIT,
        }
    }

    /// The share of `tenant`, `None` for the platform's chain. The shares nobody uses are dropped.
    fn share(&self, tenant: Option<&TenantId>) -> Option<Arc<Semaphore>> {
        let of_one = self.of_one?;
        let mut shares = self.shares.lock().unwrap_or_else(PoisonError::into_inner);
        shares.retain(|_, s| Arc::strong_count(s) > 1);
        let share = shares.entry(tenant.cloned());
        Some(
            share
                .or_insert_with(|| Arc::new(Semaphore::new(of_one)))
                .clone(),
        )
    }

    /// A place for a page of the chain of `tenant` (`None` for the platform's own chain), or
    /// `None` when none is free in time.
    pub(crate) async fn place(&self, tenant: Option<&TenantId>) -> Option<Place> {
        let share = self.share(tenant);
        // Its tenant's share first: a page that waits for that has no place of the others.
        let place = async {
            let share = match share {
                Some(share) => Some(share.acquire_owned().await.ok()?),
                None => None,
            };
            let place = self.places.clone().acquire_owned().await.ok()?;
            Some(Place {
                _place: place,
                _share: share,
            })
        };
        tokio::time::timeout(self.wait, place).await.ok().flatten()
    }

    /// How many tenants a share is kept for.
    #[cfg(test)]
    pub(crate) fn tenants(&self) -> usize {
        self.shares.lock().unwrap().len()
    }

    /// How many places are free.
    #[cfg(test)]
    pub(crate) fn free(&self) -> usize {
        self.places.available_permits()
    }
}

/// What to show for a sealed entry that did not open for `fault`.
fn marker(fault: SealingFault) -> &'static str {
    match fault {
        SealingFault::Unavailable => KEY_UNAVAILABLE,
        SealingFault::Withdrawn => KEY_WITHDRAWN,
        // `Refused`, `KeyRefused`, and any other: nothing says that a later read helps.
        _ => NOT_OPENED,
    }
}

/// The entries of one page as JSON.
#[derive(Debug)]
pub(crate) struct Shown {
    pub(crate) entries: Vec<Value>,
    /// The seq of the first entry of the page that is [`NOT_ASKED`].
    pub(crate) not_asked: Option<u64>,
}

/// The JSON of each of `entries`, all of the one chain that `log` reads, with the keys that are
/// in memory and those the holder of `place` may ask for ([`AuditLog::open_page`]).
///
/// It may ask a key service and wait for it, so it is called on a blocking thread, with no lock,
/// connection or chain turn held. An outage costs one wait: after the key service could not be
/// used it is not asked again, and the entries under keys that are not in memory are
/// [`KEY_UNAVAILABLE`]. A key that is refused is asked for once, and the entries under other keys
/// are still opened.
///
/// # Errors
///
/// A store fault or [`AuditError::Corrupt`] while a key's row or its record in the chain is
/// read. That a sealed entry does not open is no error.
pub(crate) fn shown<L>(
    log: &L,
    entries: &[AuditEntry],
    place: Option<&Place>,
) -> Result<Shown, AuditError>
where
    L: AuditLog + ?Sized,
{
    shown_until(log, entries, place.map(|_| Instant::now() + PAGE_TIME))
}

/// [`shown`], asking for keys until `until`.
pub(crate) fn shown_until<L>(
    log: &L,
    entries: &[AuditEntry],
    until: Option<Instant>,
) -> Result<Shown, AuditError>
where
    L: AuditLog + ?Sized,
{
    if !entries.iter().any(AuditEntry::is_sealed) {
        return Ok(Shown {
            entries: entries.iter().map(|e| json!(e)).collect(),
            not_asked: None,
        });
    }
    let opened = log.open_page(entries, until)?;
    let not_asked = entries
        .iter()
        .zip(&opened)
        .find_map(|(e, o)| matches!(o, PageEntry::NotAsked).then_some(e.seq));
    let one = |(entry, opened): (&AuditEntry, PageEntry)| {
        let (record, content) = match &opened {
            PageEntry::Clear => return json!(entry),
            PageEntry::Opened(record) => (&**record, OPENED),
            PageEntry::NotOpened(fault) => (&entry.record, marker(*fault)),
            PageEntry::NotAsked => (&entry.record, NOT_ASKED),
        };
        json!({
            "seq": entry.seq,
            "prev_hash": entry.prev_hash,
            "record": record,
            "entry_hash": entry.entry_hash,
            "content": content,
        })
    };
    Ok(Shown {
        entries: entries.iter().zip(opened).map(one).collect(),
        not_asked,
    })
}

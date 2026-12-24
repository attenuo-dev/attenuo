//! Audit entries as an admin route shows them (ADR-0040 sections 4 and 8): a page of the list
//! ([`shown`]) and the views of one entry ([`shown_alone`]), of each chain. This module is the one
//! place that says how a sealed entry looks in an answer.
//!
//! - An entry in the clear is shown as it is stored, with no member added, and no key is asked for.
//! - A sealed one that was opened has its record as `record`, and `"content": "opened"`.
//! - A sealed one that was not has its clear header as `record`: what the envelope says beside
//!   the ciphertext, with `sealed` in it, and the names as the tags they are stored as. So a
//!   reader that does not look at `content` finds members missing, never a record that looks
//!   whole. `content` says why: [`KEY_UNAVAILABLE`], [`NOT_ASKED`] or [`Unopened::as_str`].
//!
//! `entry_hash` of a sealed entry covers its envelope, not the `record` that is shown.
//!
//! # What a page may cost
//!
//! Anyone who may read the audit log can ask for page after page, and a key service can be slow.
//! So the opening of a page is bounded, and none of it takes from the calls what they need to
//! decide:
//!
//! - One page makes at most `[encryption] max_unwraps_per_request` calls to the key service, and
//!   none that could end later than [`PAGE_TIME`] after the opening began. Entries whose keys it
//!   does not ask for are [`NOT_ASKED`].
//! - At most [`PAGES_AT_ONCE`] pages of a process ask for keys at the same time
//!   ([`KeyReaders`]), and with tenancy on at most [`PAGES_OF_ONE_TENANT`] of one tenant. The
//!   others wait without a thread of their own, for [`PLACE_WAIT`] at most, and are then shown with
//!   the keys that are in memory already. A request that is given up keeps its place until its
//!   work ends.
//!
//! A search by a member that is sealed needs the index keys of the chain before it can read, so it
//! takes its place first and is refused without one ([`place_for_keys`]). Its calls for index keys
//! are made one after the other, each with its own deadline, and count for neither bound of the
//! page: those begin with the opening.
//!
//! A view of one entry is such a search too: it asks for the two keys of its entry
//! ([`crate::opened::Opener`]), and then looks for a reload of the policies by the tag of its tool.
//! So it takes its place in the same way, before it reads. Views that need the same key share one
//! call, but each waits for it on a blocking thread of its own, and the places bound those.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use attenuo_audit::record_seal::PageEntry;
use attenuo_audit::seal::RecordEnvelope;
use attenuo_audit::{AuditEntry, AuditError, AuditLog, Unopened};
use attenuo_core::{DecisionRecord, TenantId};
use axum::http::StatusCode;
use serde_json::{json, Value};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::admin::ChainView;
use crate::error::ApiError;
use crate::opened::{unopened, Opener};
use crate::state::AppState;

/// `content` of a sealed entry whose `record` is the one it holds.
pub(crate) const OPENED: &str = "opened";
/// `content` of a sealed entry whose key cannot be had now. A later read may show the record.
pub(crate) const KEY_UNAVAILABLE: &str = "key_unavailable";
/// `content` of a sealed entry whose key was not asked for, for the bounds of the page. A page
/// that starts at this entry asks for it.
pub(crate) const NOT_ASKED: &str = "not_asked";

/// How many reads of the log (pages, searches and views of one entry) ask for keys at the same time
/// in one process.
pub(crate) const PAGES_AT_ONCE: usize = 4;
/// How many of them may be of one tenant's chain with tenancy on, so that the readers of one
/// tenant never take every place from the others. The one tenant of a server without tenancy may
/// have them all.
pub(crate) const PAGES_OF_ONE_TENANT: usize = 2;
/// How long a read waits for its place among them.
pub(crate) const PLACE_WAIT: Duration = Duration::from_secs(5);
/// How long the calls of one page may take in all. With the wait for a place it stays under the
/// 30 seconds after which the admin clients give up, and it is twice the longest single call, so
/// that a page always gets to ask for the two keys of one entry.
pub(crate) const PAGE_TIME: Duration = Duration::from_secs(20);

/// The places of the reads of the log that ask for keys, one set for a server.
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

/// The `detail` of a read that found no place among the [`KeyReaders`] and needs one.
pub(crate) const NO_PLACE_DETAIL: &str = "other reads of the audit log are asking the key \
     service for keys, and none ended in time; retry later. Only the list of entries without a \
     filter by subject, agent, server or tool is answered without a turn";

/// The place of a read of `view` that asks for keys before its answer is known: a search by a
/// member that is sealed, or a view of one entry. `None` on a server that has no keys, which asks
/// nobody.
///
/// # Errors
///
/// 503 `overloaded` when none is free in time.
pub(crate) async fn place_for_keys(
    state: &AppState,
    view: &ChainView,
) -> Result<Option<Place>, ApiError> {
    let encryption = state.encryption();
    if encryption.keys().is_none() {
        return Ok(None);
    }
    // The platform's own chain has no tenant.
    let whose = view.tenant().map(|t| t.id());
    let place = encryption.readers.place(whose).await;
    place.map(Some).ok_or_else(no_place)
}

/// The answer to a read that found no place and needs one: an overload, as that of the in-flight
/// cap, and no fault of the keys.
fn no_place() -> ApiError {
    tracing::debug!("a read of the audit log is refused: other reads are asking for keys");
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        NO_PLACE_DETAIL,
    )
    .with_description(crate::limits::OVERLOADED)
    .with_retry_after(1)
}

/// The JSON of `entry`, a sealed one with what became of opening it: its record, or the `content`
/// that says why there is none.
///
/// # Errors
///
/// None that is expected: the entry cannot be written as JSON.
fn shown_one(
    entry: &AuditEntry,
    opened: Result<&DecisionRecord, &'static str>,
) -> Result<Value, AuditError> {
    let mut shown = serde_json::to_value(entry)?;
    let Some(envelope) = entry.envelope() else {
        return Ok(shown);
    };
    let (record, content) = match opened {
        Ok(record) => (serde_json::to_value(record)?, OPENED),
        Err(why) => (header(envelope)?, why),
    };
    shown["record"] = record;
    shown["content"] = json!(content);
    Ok(shown)
}

/// What `envelope` says in the clear: all of it but the ciphertext and its nonce.
fn header(envelope: &RecordEnvelope) -> Result<Value, AuditError> {
    let mut header: Value = serde_json::from_str(&envelope.to_json())?;
    if let Some(members) = header.as_object_mut() {
        members.remove("ct");
        members.remove("nonce");
    }
    Ok(header)
}

/// One entry as [`shown_alone`] gives it.
pub(crate) struct ShownAlone {
    pub(crate) entry: Value,
    /// A key could not be had for now. Nothing else of this answer should ask for one.
    pub(crate) keys_unavailable: bool,
}

/// `entry` of the chain of `log` as a view of it alone shows it. As for [`shown`], nothing of the
/// store is held around it.
///
/// # Errors
///
/// A fault of the store, never a key's: that is in the entry's `content`.
pub(crate) fn shown_alone(
    log: &dyn AuditLog,
    entry: &AuditEntry,
) -> Result<ShownAlone, AuditError> {
    let opened = match Opener::new(log).open(entry) {
        Ok(opened) => opened.map_err(Unopened::as_str),
        Err(AuditError::Sealing { .. }) => Err(KEY_UNAVAILABLE),
        Err(e) => return Err(e),
    };
    Ok(ShownAlone {
        entry: shown_one(entry, opened.as_ref().map_err(|why| *why))?,
        keys_unavailable: opened == Err(KEY_UNAVAILABLE),
    })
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
        let entries = entries.iter().map(serde_json::to_value);
        return Ok(Shown {
            entries: entries.collect::<Result<_, _>>()?,
            not_asked: None,
        });
    }
    // Asked first: a log that gets its keys between the two answers for them, not for their
    // absence.
    let has_keys = log.seals_records();
    let opened = log.open_page(entries, until)?;
    let not_asked = entries
        .iter()
        .zip(&opened)
        .find_map(|(e, o)| matches!(o, PageEntry::NotAsked).then_some(e.seq));
    let one = |(entry, opened): (&AuditEntry, &PageEntry)| {
        let opened = match opened {
            PageEntry::Clear => Ok(&entry.record),
            PageEntry::Opened(record) => Ok(&**record),
            // A log without keys refuses every sealed entry. That says nothing of the entry, which
            // may open once the log has them.
            PageEntry::NotOpened(_) if !has_keys => Err(KEY_UNAVAILABLE),
            PageEntry::NotOpened(fault) => {
                Err(unopened(*fault).map_or(KEY_UNAVAILABLE, Unopened::as_str))
            }
            PageEntry::NotAsked => Err(NOT_ASKED),
        };
        shown_one(entry, opened)
    };
    Ok(Shown {
        entries: entries
            .iter()
            .zip(&opened)
            .map(one)
            .collect::<Result<_, AuditError>>()?,
        not_asked,
    })
}

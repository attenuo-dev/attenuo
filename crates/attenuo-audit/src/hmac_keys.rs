//! The three HMAC keys of `budget_meta` (`value_key`, `span_key`, `user_key`): the platform's
//! own keys, which the run limits, the span index and the per-user windows digest under.
//!
//! They are 32 random bytes each, in lowercase hex. On a store with customer-held keys the
//! texts are sealed (ADR-0040 section 3, plan PR 7): each row's value is a value envelope of the
//! hex text, under a data key of the default tenant, for the cell of its row. The keys
//! themselves are the ones from before, so every digest stays what it was.
//!
//! A store reads the rows once, when it opens. Clear keys are held from then on
//! ([`HmacSlot::clear`]). Sealed ones are opened at the first operation that needs one
//! ([`HmacSlot::get`]) and held for the life of the store, so a server starts while the key
//! service is down, and works once the keys can be had. A server asks for them at its start and
//! at each takeover, before an operation does ([`RunLimitKeys`]). Opening can call the key service
//! and read the store: like every call of a [`TenantSealer`](crate::value_seal::TenantSealer) it is
//! made with no lock of the store held and no transaction open.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, OnceLock};

use attenuo_core::fingerprint::Fingerprint;
use attenuo_core::tenant::DEFAULT_TENANT;
use attenuo_core::{Charge, TenantId, WindowCharge};
use zeroize::Zeroizing;

use crate::budget::{CounterKey, ValueKey};
use crate::error::{AuditError, SealingFault};
use crate::seal::{Cell, KeyPart, ValueEnvelope};
use crate::sealed_rows::StoreSealing;
use crate::spans::{distinct_hashes, SpanKey};
use crate::value_seal::{self, TenantSealer, ValueSealing};
use crate::window::{UserKey, WindowKey};

/// The rows of `budget_meta` that hold a key.
pub(crate) const HMAC_KEYS: [&str; 3] = ["value_key", "span_key", "user_key"];

/// What the three rows hold.
pub(crate) enum StoredForm {
    /// Every row that is there is clear.
    Clear,
    /// The three envelopes, in the order of [`HMAC_KEYS`].
    Sealed([ValueEnvelope; 3]),
}

impl StoredForm {
    /// The form of `rows`, name and value as stored. A row that is missing is not told here:
    /// the reader of the clear keys refuses it.
    ///
    /// # Errors
    ///
    /// [`AuditError::Sealing`] of kind `Refused` for a broken envelope, and for sealed rows
    /// beside clear or missing ones: the three are sealed in one transaction.
    pub(crate) fn of(rows: &BTreeMap<String, String>) -> Result<Self, AuditError> {
        let mut sealed = Vec::new();
        for name in HMAC_KEYS {
            let Some(text) = rows.get(name) else { continue };
            // Whether the reader has a sealer is its own matter: here one is assumed, so that
            // an envelope is told from a clear value and from a broken one.
            match value_seal::stored_form(&value_seal::HMAC_KEY, text.as_bytes(), true, false)? {
                value_seal::StoredForm::Clear => {}
                value_seal::StoredForm::Envelope(e) => sealed.push(e),
            }
        }
        if sealed.is_empty() {
            return Ok(Self::Clear);
        }
        <[ValueEnvelope; 3]>::try_from(sealed)
            .map(Self::Sealed)
            .map_err(|_| {
                refused(
                    "some of the keys are sealed and some are not: the store was changed outside \
                     attenuo",
                )
            })
    }
}

/// [`AuditError::Sealing`] of kind `Refused`: `why` never holds a key.
fn refused(why: &str) -> AuditError {
    AuditError::Sealing {
        kind: SealingFault::Refused,
        detail: format!("{}: {why}", value_seal::HMAC_KEY),
    }
}

/// The cell of the key in the row `name`.
pub(crate) fn cell<'a>(row_key: &'a [KeyPart<'a>]) -> Cell<'a> {
    Cell {
        tenant: DEFAULT_TENANT,
        table: value_seal::HMAC_KEY.table,
        column: value_seal::HMAC_KEY.column,
        row_key,
    }
}

/// Whether the row `name` holds a clear key: 32 bytes in lowercase hex.
fn clear_key<'r>(rows: &'r BTreeMap<String, String>, name: &str) -> Option<&'r String> {
    rows.get(name).filter(|t| {
        t.len() == 64
            && t.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// Whether [`seal`] takes `rows`, or they are sealed already.
///
/// # Errors
///
/// As [`StoredForm::of`].
pub(crate) fn can_be_sealed(rows: &BTreeMap<String, String>) -> Result<bool, AuditError> {
    Ok(match StoredForm::of(rows)? {
        StoredForm::Sealed(_) => true,
        StoredForm::Clear => HMAC_KEYS.iter().all(|n| clear_key(rows, n).is_some()),
    })
}

/// The three clear `rows` sealed by `sealer`, the default tenant's, in the order of
/// [`HMAC_KEYS`]: each envelope was opened again and compared. `Ok(None)` when one is not 32 bytes
/// in lowercase hex, which would not be read back. It asks for keys: call it with no lock of the
/// store held and no transaction open.
///
/// # Errors
///
/// [`AuditError::Sealing`], and a store or chain fault.
pub(crate) fn seal(
    rows: &BTreeMap<String, String>,
    sealer: &dyn TenantSealer,
) -> Result<Option<[String; 3]>, AuditError> {
    if sealer.tenant() != DEFAULT_TENANT {
        return Err(refused("they are sealed under a key of the default tenant"));
    }
    let ready = sealer.prepare()?;
    let mut sealed = [const { String::new() }; 3];
    for (name, out) in HMAC_KEYS.into_iter().zip(&mut sealed) {
        let Some(text) = clear_key(rows, name) else {
            return Ok(None);
        };
        let row_key = [KeyPart::Text(name)];
        let cell = cell(&row_key);
        *out = ready.seal(&cell, text.as_bytes())?;
        if sealer.open(&cell, out)?.as_slice() != text.as_bytes() {
            return Err(refused("a sealed key does not open to itself"));
        }
    }
    Ok(Some(sealed))
}

/// The three keys, ready to use.
#[derive(Clone, Debug)]
pub(crate) struct HmacKeys {
    /// The key `calls_per` values are hashed under (ADR-0010).
    pub(crate) value: ValueKey,
    /// The key span-index fingerprints are hashed under (ADR-0009 phase 2).
    pub(crate) span: SpanKey,
    /// The key per-user window users are digested under (run limits phase 3).
    pub(crate) user: UserKey,
}

/// Whether a store that holds sealed keys opens, and with what.
pub(crate) enum SealedKeys {
    /// It does not: the store was given no sealing.
    Refused,
    /// It does. They are opened with the store's sealing, when it has one by then.
    Kept,
}

/// The three keys as one store has them.
pub(crate) struct HmacSlot {
    /// The rows as stored, in the order of [`HMAC_KEYS`], when they are sealed.
    sealed: Option<[String; 3]>,
    held: OnceLock<HmacKeys>,
}

impl fmt::Debug for HmacSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HmacSlot")
            .field("sealed", &self.sealed.is_some())
            .field("held", &self.held.get().is_some())
            .finish()
    }
}

impl HmacSlot {
    /// Keys that are there now.
    pub(crate) fn clear(keys: HmacKeys) -> Self {
        Self {
            sealed: None,
            held: OnceLock::from(keys),
        }
    }

    /// The keys of `rows`, name and value as stored: clear ones read by `clear`, the store's own
    /// reader, and sealed ones kept as they are, when `sealed` allows it.
    ///
    /// # Errors
    ///
    /// Those of `clear` and of [`StoredForm::of`]; [`AuditError::Sealing`] of kind `Refused` for
    /// sealed keys that `sealed` refuses.
    pub(crate) fn read(
        rows: &BTreeMap<String, String>,
        sealed: SealedKeys,
        clear: impl FnOnce(&BTreeMap<String, String>) -> Result<HmacKeys, AuditError>,
    ) -> Result<Self, AuditError> {
        if let StoredForm::Clear = StoredForm::of(rows)? {
            return clear(rows).map(Self::clear);
        }
        if let SealedKeys::Refused = sealed {
            return Err(no_sealing());
        }
        Ok(Self {
            // All three are there: `StoredForm::of` counted them.
            sealed: Some(HMAC_KEYS.map(|name| rows.get(name).cloned().unwrap_or_default())),
            held: OnceLock::new(),
        })
    }

    /// The keys, opened now when they are sealed and were not opened yet. Call it with no lock
    /// of the store held and no transaction open. A failure is not kept: the next call tries
    /// again.
    ///
    /// # Errors
    ///
    /// [`AuditError::Sealing`] when they cannot be opened, or `sealing` has no sealer for the
    /// default tenant; a store or chain fault.
    pub(crate) fn get(&self, sealing: &StoreSealing) -> Result<&HmacKeys, AuditError> {
        let Some(sealed) = &self.sealed else {
            return self.held();
        };
        if let Some(keys) = self.held.get() {
            return Ok(keys);
        }
        let sealer = sealing
            .tenant(&TenantId::default_tenant())
            .ok_or_else(no_sealing)?;
        let open = |i: usize| -> Result<Zeroizing<[u8; 32]>, AuditError> {
            let row_key = [KeyPart::Text(HMAC_KEYS[i])];
            let hex = sealer.open(&cell(&row_key), &sealed[i])?;
            let mut key = Zeroizing::new([0; 32]);
            // The decoder's own error would name a character of the key.
            hex::decode_to_slice(&*hex, &mut *key)
                .map_err(|_| refused("a sealed key is not 32 bytes in hex"))?;
            Ok(key)
        };
        let keys = HmacKeys {
            value: ValueKey::new(&*open(0)?),
            span: SpanKey::new(&*open(1)?),
            user: UserKey::new(&*open(2)?),
        };
        Ok(self.held.get_or_init(|| keys))
    }

    /// The keys when they are there, from memory only: inside a transaction, where nothing can
    /// be opened.
    ///
    /// # Errors
    ///
    /// [`AuditError::Sealing`] of kind `Unavailable` for sealed keys not opened yet.
    pub(crate) fn held(&self) -> Result<&HmacKeys, AuditError> {
        self.held.get().ok_or_else(|| AuditError::Sealing {
            kind: SealingFault::Unavailable,
            detail: format!("{}: the keys are not opened yet", value_seal::HMAC_KEY),
        })
    }
}

/// The three keys of one store, for the server that opened it: whether they can be had, and
/// nothing of the keys themselves. A clone is the same keys; it does not hold the store.
#[derive(Clone, Debug)]
pub struct RunLimitKeys(Arc<HmacSlot>);

impl RunLimitKeys {
    pub(crate) fn of(slot: &Arc<HmacSlot>) -> Self {
        Self(slot.clone())
    }

    /// Whether the store has them: read in the clear when it opened, or opened since.
    pub fn are_open(&self) -> bool {
        self.0.held.get().is_some()
    }

    /// The ids of the data keys they are sealed under: one, but in a store that was changed
    /// outside attenuo. None when they are clear.
    pub fn sealed_under(&self) -> Vec<String> {
        let sealed = self.0.sealed.iter().flatten();
        let mut ids: Vec<_> = sealed
            .filter_map(|text| ValueEnvelope::parse(text).ok())
            .map(|e| e.dek().to_owned())
            .collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    }

    /// Open them for the store with the keys of `sealing`, the ones the store was given, as its
    /// first operation that needs one would. Call it with no lock of the store held and no
    /// transaction open.
    ///
    /// # Errors
    ///
    /// [`AuditError::Sealing`] when they cannot be opened; a store or chain fault.
    pub fn open(&self, sealing: Arc<dyn ValueSealing>) -> Result<(), AuditError> {
        self.0.get(&StoreSealing::new(sealing)).map(drop)
    }
}

fn no_sealing() -> AuditError {
    refused(
        "the keys of the run limits are sealed under a customer-held key, and this store was \
         given none: it needs the `[encryption]` it was enabled with",
    )
}

// What the operations of both stores ask of the keys. An operation that has nothing to digest
// does not ask for them, so it does not fail with them.

/// The counter key of each charge.
pub(crate) fn counters<'k>(
    charges: &[Charge],
    keys: impl FnOnce() -> Result<&'k HmacKeys, AuditError>,
) -> Result<Vec<CounterKey>, AuditError> {
    if charges.is_empty() {
        return Ok(Vec::new());
    }
    let key = &keys()?.value;
    charges.iter().map(|c| key.counter(c)).collect()
}

/// The window key of each window of a user of `tenant`.
pub(crate) fn users<'k>(
    tenant: &TenantId,
    windows: &[WindowCharge],
    keys: impl FnOnce() -> Result<&'k HmacKeys, AuditError>,
) -> Result<Vec<WindowKey>, AuditError> {
    if windows.is_empty() {
        return Ok(Vec::new());
    }
    let key = &keys()?.user;
    windows.iter().map(|w| key.key_in(tenant, w)).collect()
}

/// The stored hashes of `spans`, without duplicates.
pub(crate) fn spans<'k>(
    spans: &[Fingerprint],
    keys: impl FnOnce() -> Result<&'k HmacKeys, AuditError>,
) -> Result<Vec<[u8; 32]>, AuditError> {
    if spans.is_empty() {
        return Ok(Vec::new());
    }
    Ok(distinct_hashes(&keys()?.span, spans))
}

/// The stored hash of each of `probes`, duplicates too.
pub(crate) fn probes<'k>(
    probes: &[Fingerprint],
    keys: impl FnOnce() -> Result<&'k HmacKeys, AuditError>,
) -> Result<Vec<[u8; 32]>, AuditError> {
    if probes.is_empty() {
        return Ok(Vec::new());
    }
    let key = &keys()?.span;
    Ok(probes.iter().map(|f| key.hash(f)).collect())
}

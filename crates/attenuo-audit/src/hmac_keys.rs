//! The three HMAC keys of `budget_meta` (`value_key`, `span_key`, `user_key`): the platform's
//! own keys, which the run limits, the span index and the per-user windows digest under.
//!
//! They are 32 random bytes each, in lowercase hex. On a store with customer-held keys the
//! texts are sealed (ADR-0040 section 3, plan PR 7): each row's value is a value envelope of the
//! hex text, under a data key of the default tenant, for the cell of its row. The keys
//! themselves are the ones from before, so every digest stays what it was.
//!
//! A store reads the rows when it opens, and on Postgres sealed ones again at each takeover (below).
//! Clear keys are held from then on
//! ([`HmacSlot::clear`]). Sealed ones are opened at the first operation that needs one
//! ([`HmacSlot::get`]) and held for the life of the store, so a server starts while the key
//! service is down, and works once the keys can be had. A server asks for them at its start and
//! at each takeover, before an operation does ([`RunLimitKeys`]). Opening can call the key service
//! and read the store: like every call of a [`TenantSealer`](crate::value_seal::TenantSealer) it is
//! made with no lock of the store held and no transaction open.
//!
//! **Sealed again.** A rewrap seals the same three keys under a newer data key
//! ([`RunLimitKeysIn::reseal_run_limit_keys`]), and another node of a cluster can have done it. A
//! node that finds other envelopes at its takeover cannot tell that from an import, which puts
//! other keys there: under those every counter would start again at 0. A node that has not opened
//! its keys yet has used none, so it goes on with the texts that stand in the store now. One that
//! has takes the new texts beside its own ([`HmacSlot::take_up`]) and gives out no key until it
//! has opened them and found the same three keys. When they are others it gives out none again,
//! whatever it had, and does not lead: the node has to be restarted.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

use attenuo_core::fingerprint::Fingerprint;
use attenuo_core::tenant::DEFAULT_TENANT;
use attenuo_core::{Charge, TenantId, WindowCharge};
use aws_lc_rs::hmac;
use zeroize::Zeroizing;

use crate::budget::{CounterKey, ValueKey};
use crate::error::{AuditError, SealingFault};
use crate::seal::{Cell, KeyPart, OpenOnlyDek, ValueEnvelope};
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

/// Whether `text` is a clear key: 32 bytes in lowercase hex.
fn is_clear_key(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The clear key in the row `name`, if it holds one.
fn clear_key<'r>(rows: &'r BTreeMap<String, String>, name: &str) -> Option<&'r str> {
    rows.get(name)
        .map(String::as_str)
        .filter(|t| is_clear_key(t))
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
    let [Some(value), Some(span), Some(user)] = HMAC_KEYS.map(|name| clear_key(rows, name)) else {
        return Ok(None);
    };
    seal_texts([value, span, user], sealer).map(Some)
}

/// The clear `texts`, in the order of [`HMAC_KEYS`], sealed by `sealer`.
fn seal_texts(texts: [&str; 3], sealer: &dyn TenantSealer) -> Result<[String; 3], AuditError> {
    if sealer.tenant() != DEFAULT_TENANT {
        return Err(refused("they are sealed under a key of the default tenant"));
    }
    let ready = sealer.prepare()?;
    let mut sealed = [const { String::new() }; 3];
    for ((name, text), out) in HMAC_KEYS.into_iter().zip(texts).zip(&mut sealed) {
        let row_key = [KeyPart::Text(name)];
        let cell = cell(&row_key);
        *out = ready.seal(&cell, text.as_bytes())?;
        if sealer.open(&cell, out)?.as_slice() != text.as_bytes() {
            return Err(refused("a sealed key does not open to itself"));
        }
    }
    Ok(sealed)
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

impl HmacKeys {
    /// The keys that `texts`, in the order of [`HMAC_KEYS`], hold, opened by `sealer`.
    fn open(texts: &[String; 3], sealer: &dyn TenantSealer) -> Result<Self, AuditError> {
        let open = |i: usize| -> Result<Zeroizing<[u8; 32]>, AuditError> {
            let row_key = [KeyPart::Text(HMAC_KEYS[i])];
            let hex = sealer.open(&cell(&row_key), &texts[i])?;
            let mut key = Zeroizing::new([0; 32]);
            // The decoder's own error would name a character of the key.
            hex::decode_to_slice(&*hex, &mut *key)
                .map_err(|_| refused("a sealed key is not 32 bytes in hex"))?;
            Ok(key)
        };
        Ok(Self {
            value: ValueKey::new(&*open(0)?),
            span: SpanKey::new(&*open(1)?),
            user: UserKey::new(&*open(2)?),
        })
    }

    /// Whether `other` holds the same three keys.
    fn are(&self, other: &Self) -> bool {
        self.value.is(&other.value) && self.span.is(&other.span) && self.user.is(&other.user)
    }
}

/// Whether each of `sealed`, the three envelopes in the order the store has them, holds a key of
/// the run limits: it is opened with the data key of the default tenant that `dek` has for the id
/// it names. For the command that puts replaced keys back, which has the KEK and no key ring.
pub fn run_limit_keys_open<'d>(
    sealed: &[String; 3],
    dek: impl Fn(&str) -> Option<&'d OpenOnlyDek>,
) -> bool {
    HMAC_KEYS.iter().zip(sealed).all(|(name, text)| {
        let Ok(envelope) = ValueEnvelope::parse(text) else {
            return false;
        };
        let row_key = [KeyPart::Text(name)];
        dek(envelope.dek())
            .and_then(|dek| dek.open_value(&cell(&row_key), &envelope).ok())
            .is_some_and(|key| std::str::from_utf8(&key).is_ok_and(is_clear_key))
    })
}

/// Whether `a` and `b` are the same HMAC key. The library gives out no bytes of a key, so each
/// signs one text, which nothing else signs, and the two answers are compared.
pub(crate) fn same(a: &hmac::Key, b: &hmac::Key) -> bool {
    const TEXT: &[u8] = b"attenuo: is this the same run-limit key";
    let of = |key: &hmac::Key| hmac::sign(key, TEXT);
    hmac::verify(b, TEXT, of(a).as_ref()).is_ok()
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
    /// The rows as stored, when they are sealed.
    sealed: Option<RwLock<SealedTexts>>,
    held: OnceLock<HmacKeys>,
    /// How many reads of the rows began.
    reads: AtomicU64,
}

/// The envelopes of the three keys, each in the order of [`HMAC_KEYS`].
#[derive(Clone)]
struct SealedTexts {
    /// Those of the keys that are held, or, while none are, those the store held when last read.
    own: Arc<[String; 3]>,
    /// Those that stand in the store now, when they are others than those of the keys held.
    found: Option<Arc<[String; 3]>>,
    /// The store was found to hold other keys than `own`. Only the texts of `own` end it.
    other_keys: bool,
    /// The number of the read ([`HmacSlot::ask`]) that these came from.
    read: u64,
}

impl SealedTexts {
    /// The envelopes that stand in the store.
    fn standing(&self) -> &Arc<[String; 3]> {
        self.found.as_ref().unwrap_or(&self.own)
    }

    /// The store holds `now`; the keys of `own` are `held` or not.
    fn stand(&mut self, now: [String; 3], held: bool) {
        if **self.standing() == now {
            return;
        }
        if !held {
            self.own = Arc::new(now);
        } else if *self.own == now {
            self.found = None;
            self.other_keys = false;
        } else {
            self.found = Some(Arc::new(now));
        }
    }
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
            reads: AtomicU64::new(0),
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
            sealed: Some(RwLock::new(SealedTexts {
                own: Arc::new(texts_of(rows)),
                found: None,
                other_keys: false,
                read: 0,
            })),
            held: OnceLock::new(),
            reads: AtomicU64::new(0),
        })
    }

    /// The texts as they are now, or `None` for clear keys. The lock is held for this only.
    fn texts(&self) -> Result<Option<SealedTexts>, AuditError> {
        let Some(sealed) = &self.sealed else {
            return Ok(None);
        };
        Ok(Some(sealed.read()?.clone()))
    }

    /// Before the rows are read again: the number of that read, for
    /// [`take_up`](Self::take_up).
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub(crate) fn ask(&self) -> u64 {
        self.reads.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// `rows` are what the store holds, by the read that [`ask`](Self::ask) numbered. A read that
    /// began before the last one taken up changes nothing: a takeover that was cut off can end
    /// after the next one. When the slot's keys were opened and `rows` are other
    /// sealed texts than theirs, those are kept until they were opened and compared
    /// ([`get`](Self::get)); no key is given out before. Answers `false`, with nothing changed, when
    /// `rows` or the slot's keys are not sealed.
    ///
    /// # Errors
    ///
    /// As [`StoredForm::of`].
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    pub(crate) fn take_up(
        &self,
        read: u64,
        rows: &BTreeMap<String, String>,
    ) -> Result<bool, AuditError> {
        let (Some(sealed), StoredForm::Sealed(_)) = (&self.sealed, StoredForm::of(rows)?) else {
            return Ok(false);
        };
        // The keys are put in under this lock too ([`opened`](Self::opened)).
        let mut texts = sealed.write()?;
        if read > texts.read {
            texts.read = read;
            texts.stand(texts_of(rows), self.held.get().is_some());
        }
        Ok(true)
    }

    /// Whether the store was found to hold other keys than the ones this slot has.
    pub(crate) fn has_other_keys(&self) -> bool {
        matches!(self.texts(), Ok(Some(t)) if t.other_keys)
    }

    /// This process sealed the keys of `before` again as `now`, and the store took them. Nothing
    /// when the slot has other texts by then: a takeover read the store since, and knows better.
    pub(crate) fn resealed(
        &self,
        before: &[String; 3],
        now: &[String; 3],
    ) -> Result<(), AuditError> {
        let Some(sealed) = &self.sealed else {
            return Ok(());
        };
        let mut texts = sealed.write()?;
        if *texts.own == *before && texts.found.is_none() {
            texts.own = Arc::new(now.clone());
        }
        Ok(())
    }

    /// The keys, opened now when they are sealed and were not opened yet. Call it with no lock
    /// of the store held and no transaction open. A failure is not kept, but that the store holds
    /// other keys now: the next call tries again.
    ///
    /// # Errors
    ///
    /// [`AuditError::Sealing`] when they cannot be opened, or `sealing` has no sealer for the
    /// default tenant; [`AuditError::Storage`] when the store holds other keys than it did; a
    /// store or chain fault.
    pub(crate) fn get(&self, sealing: &StoreSealing) -> Result<&HmacKeys, AuditError> {
        // Again when they were opened, and when the texts changed meanwhile.
        loop {
            let Some(texts) = self.texts()? else {
                return self.held();
            };
            if texts.other_keys {
                return Err(other_keys());
            }
            if let (Some(keys), None) = (self.held.get(), &texts.found) {
                return Ok(keys);
            }
            let sealer = sealing
                .tenant(&TenantId::default_tenant())
                .ok_or_else(no_sealing)?;
            let keys = HmacKeys::open(texts.standing(), &*sealer)?;
            self.opened(texts.standing(), keys)?;
        }
    }

    /// `keys` came out of `texts`: they are the slot's own from now on, or the same ones it has,
    /// or others. Nothing when the store holds other texts by now.
    fn opened(&self, texts: &Arc<[String; 3]>, keys: HmacKeys) -> Result<(), AuditError> {
        let Some(sealed) = &self.sealed else {
            return Ok(());
        };
        let mut now = sealed.write()?;
        if now.standing() != texts {
            return Ok(());
        }
        if self.held.get_or_init(|| keys.clone()).are(&keys) {
            now.own = texts.clone();
            now.found = None;
        } else {
            now.other_keys = true;
        }
        Ok(())
    }

    /// The keys when they are there, from memory only: inside a transaction, where nothing can
    /// be opened.
    ///
    /// # Errors
    ///
    /// [`AuditError::Sealing`] of kind `Unavailable` for sealed keys not opened yet, or not
    /// compared yet with what the store holds; [`AuditError::Storage`] when it holds other keys.
    pub(crate) fn held(&self) -> Result<&HmacKeys, AuditError> {
        let texts = self.texts()?;
        if texts.as_ref().is_some_and(|t| t.other_keys) {
            return Err(other_keys());
        }
        let settled = texts.is_none_or(|t| t.found.is_none());
        let keys = self.held.get().filter(|_| settled);
        keys.ok_or_else(|| AuditError::Sealing {
            kind: SealingFault::Unavailable,
            detail: format!("{}: the keys are not opened yet", value_seal::HMAC_KEY),
        })
    }
}

/// The values of the three rows, in the order of [`HMAC_KEYS`]. The caller has looked that all
/// three are there ([`StoredForm::of`] counts them).
fn texts_of(rows: &BTreeMap<String, String>) -> [String; 3] {
    HMAC_KEYS.map(|name| rows.get(name).cloned().unwrap_or_default())
}

/// The keys in the store are not the ones this process opened it with.
pub(crate) fn other_keys() -> AuditError {
    AuditError::Storage(
        "the budget keys in budget_meta are not the ones this node read when it opened its stores \
         (an import replaced them since, for example): it does not lead with them, or every cap, run limit and \
         window would start again at 0; restart the node"
            .into(),
    )
}

/// The stores whose run-limit keys can be sealed again, for a rewrap (ADR-0040 section 3).
pub trait RunLimitKeysIn: Send + Sync {
    /// The three envelopes that stand in the store now, in the order `value_key`, `span_key`,
    /// `user_key`, or `None` when the keys are clear.
    ///
    /// # Errors
    ///
    /// [`AuditError::Sealing`] of kind `Refused` for rows that are not all sealed or all clear;
    /// a store fault.
    fn sealed_run_limit_keys(&self) -> Result<Option<[String; 3]>, AuditError>;

    /// Store the envelopes `now` over the envelopes `before`, all three in one transaction.
    /// Answers `false`, with nothing changed, when the store holds others than `before`. `now`
    /// must hold the same keys: [`reseal_run_limit_keys`](Self::reseal_run_limit_keys) is the
    /// caller that looks.
    ///
    /// # Errors
    ///
    /// [`AuditError::Sealing`] of kind `Refused` for a text that is no envelope; a store fault.
    fn replace_run_limit_keys(
        &self,
        before: &[String; 3],
        now: &[String; 3],
    ) -> Result<bool, AuditError>;

    /// Seal the three keys again under the key that `sealer`, the default tenant's, seals with
    /// now. The keys stay the same, so no counter moves. Answers `false`, with nothing changed,
    /// when they are clear, are under that key already, or were replaced by another process
    /// meanwhile. It asks for keys: call it with no lock of the store held and no transaction
    /// open.
    ///
    /// # Errors
    ///
    /// [`AuditError::Sealing`] when a key cannot be had or a text does not open; a store or
    /// chain fault.
    fn reseal_run_limit_keys(&self, sealer: &dyn TenantSealer) -> Result<bool, AuditError> {
        let Some(before) = self.sealed_run_limit_keys()? else {
            return Ok(false);
        };
        match sealed_again(&before, sealer)? {
            Some(now) => self.replace_run_limit_keys(&before, &now),
            None => Ok(false),
        }
    }
}

/// The envelopes `rows` are, when they are.
///
/// # Errors
///
/// As [`StoredForm::of`].
pub(crate) fn sealed_texts(
    rows: &BTreeMap<String, String>,
) -> Result<Option<[String; 3]>, AuditError> {
    Ok(match StoredForm::of(rows)? {
        StoredForm::Clear => None,
        StoredForm::Sealed(_) => Some(texts_of(rows)),
    })
}

/// Refuse `now` unless each is an envelope: a clear key is never stored over a sealed one.
pub(crate) fn check_envelopes(now: &[String; 3]) -> Result<(), AuditError> {
    match now.iter().all(|text| ValueEnvelope::parse(text).is_ok()) {
        true => Ok(()),
        false => Err(refused("only a sealed key is stored over a sealed key")),
    }
}

/// `before` opened and sealed again by `sealer`, or `None` when all three are under the key it
/// seals with. Each new envelope was opened again and compared.
fn sealed_again(
    before: &[String; 3],
    sealer: &dyn TenantSealer,
) -> Result<Option<[String; 3]>, AuditError> {
    let open = |i: usize| {
        let row_key = [KeyPart::Text(HMAC_KEYS[i])];
        sealer.open(&cell(&row_key), &before[i])
    };
    let opened = [open(0)?, open(1)?, open(2)?];
    let mut clear = [""; 3];
    for (key, text) in opened.iter().zip(&mut clear) {
        *text = std::str::from_utf8(key)
            .ok()
            .filter(|t| is_clear_key(t))
            .ok_or_else(|| refused("a sealed key is not 32 bytes in hex"))?;
    }
    let now = seal_texts(clear, sealer)?;
    let under = |texts: &[String; 3]| {
        texts.each_ref().map(|text| {
            let envelope = ValueEnvelope::parse(text).ok();
            envelope.map(|e| e.dek().to_owned())
        })
    };
    Ok((under(before) != under(&now)).then_some(now))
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
        self.0.held().is_ok()
    }

    /// Whether the store holds other keys than the ones that were opened: an import replaced
    /// them. They are given out no more, and the process has to be restarted.
    pub fn were_replaced(&self) -> bool {
        self.0.has_other_keys()
    }

    /// The ids of the data keys they are sealed under in the store. One, but in a store that was
    /// changed outside attenuo. None when they are clear.
    pub fn sealed_under(&self) -> Vec<String> {
        let texts = self.0.texts().ok().flatten();
        let sealed = texts.iter().flat_map(|t| t.standing().iter());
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
    /// [`AuditError::Sealing`] when they cannot be opened; [`AuditError::Storage`] when
    /// [they were replaced](Self::were_replaced); a store or chain fault.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::value_seal::testing::{unavailable, TestSealing};

    /// The rows of `budget_meta` with the keys made from `seed`, sealed under the data key that
    /// `sealing` seals the default tenant's values with now.
    fn rows(sealing: &TestSealing, seed: u8) -> BTreeMap<String, String> {
        let sealer = sealing.sealer(DEFAULT_TENANT);
        let of = |(i, name): (u8, &str)| {
            let text = hex::encode([seed + i; 32]);
            (name.to_owned(), sealer.hmac_key(name, &text))
        };
        (0..).zip(HMAC_KEYS).map(of).collect()
    }

    fn slot(rows: &BTreeMap<String, String>) -> HmacSlot {
        let clear = |_: &BTreeMap<String, String>| panic!("they are sealed");
        HmacSlot::read(rows, SealedKeys::Kept, clear).unwrap()
    }

    fn take_up(slot: &HmacSlot, rows: &BTreeMap<String, String>) -> Result<bool, AuditError> {
        slot.take_up(slot.ask(), rows)
    }

    fn is(got: Result<&HmacKeys, AuditError>, seed: u8) {
        let key = |i: u8| [seed + i; 32];
        let want = HmacKeys {
            value: ValueKey::new(&key(0)),
            span: SpanKey::new(&key(1)),
            user: UserKey::new(&key(2)),
        };
        assert!(got.unwrap().are(&want));
    }

    fn not_there(got: Result<&HmacKeys, AuditError>) {
        let kind = SealingFault::Unavailable;
        assert!(matches!(got, Err(AuditError::Sealing { kind: k, .. }) if k == kind));
    }

    fn are_others(got: Result<&HmacKeys, AuditError>) {
        let e = got.unwrap_err();
        assert!(matches!(&e, AuditError::Storage(why) if why.contains("restart the node")));
    }

    /// Texts of the same keys as the ones that are held: no key is given out until they were
    /// opened, also when the key service is down in between, and then the same ones go on.
    #[test]
    fn the_same_keys_sealed_again_are_taken_up_once_they_were_compared() {
        let sealing = Arc::new(TestSealing::default());
        let of_store = StoreSealing::new(sealing.clone());
        let before = rows(&sealing, 1);
        let slot = Arc::new(slot(&before));
        let watched = RunLimitKeys::of(&slot);
        is(slot.get(&of_store), 1);
        assert!(take_up(&slot, &before).unwrap());
        assert!(watched.are_open());
        assert_eq!(watched.sealed_under(), ["dek-1"]);

        sealing.sealer(DEFAULT_TENANT).rotate_dek();
        let now = rows(&sealing, 1);
        assert!(take_up(&slot, &now).unwrap());
        not_there(slot.held());
        assert!(!watched.are_open() && !watched.were_replaced());
        assert_eq!(watched.sealed_under(), ["dek-2"]);
        sealing.on_call(|_, _| Err(unavailable("no answer")));
        not_there(slot.get(&of_store));
        not_there(slot.held());

        sealing.no_hook();
        is(slot.get(&of_store), 1);
        is(slot.held(), 1);
        assert!(watched.are_open());
        sealing.on_call(|_, _| panic!("they are held"));
        is(slot.get(&of_store), 1);
        assert!(take_up(&slot, &now).unwrap());
        is(slot.held(), 1);
    }

    /// A slot that has not opened its keys has used none: it goes on with what stands in the
    /// store now, also when that changed while the keys from before were being opened.
    #[test]
    fn keys_that_were_not_opened_yet_are_read_again() {
        for meanwhile in [false, true] {
            let sealing = Arc::new(TestSealing::default());
            let of_store = StoreSealing::new(sealing.clone());
            let before = rows(&sealing, 1);
            sealing.sealer(DEFAULT_TENANT).rotate_dek();
            let now = rows(&sealing, 40);
            let slot = Arc::new(slot(&before));
            if meanwhile {
                let (slot, now) = (slot.clone(), now.clone());
                sealing.on_call(move |_, _| take_up(&slot, &now).map(drop));
            } else {
                assert!(take_up(&slot, &now).unwrap());
            }
            let watched = RunLimitKeys::of(&slot);
            is(slot.get(&of_store), 40);
            assert!(watched.are_open() && !watched.were_replaced());
            assert_eq!(watched.sealed_under(), ["dek-2"]);
        }
    }

    /// Texts of other keys than the ones that are held, one of the three or all: they are never
    /// given out, and neither are the ones from before, with no further call. Only the slot's own
    /// texts end that.
    #[test]
    fn other_keys_are_never_given_out() {
        for others in 0..4 {
            let sealing = Arc::new(TestSealing::default());
            let of_store = StoreSealing::new(sealing.clone());
            let before = rows(&sealing, 1);
            let slot = Arc::new(slot(&before));
            is(slot.get(&of_store), 1);
            let mut now = rows(&sealing, 40);
            if let Some(only) = HMAC_KEYS.get(others) {
                for (name, text) in &before {
                    if name != only {
                        now.insert(name.clone(), text.clone());
                    }
                }
            }
            assert!(take_up(&slot, &now).unwrap());
            not_there(slot.held());
            are_others(slot.get(&of_store));
            assert!(RunLimitKeys::of(&slot).were_replaced());
            sealing.on_call(|_, _| panic!("a key was asked for again"));
            are_others(slot.get(&of_store));
            are_others(slot.held());
            assert!(take_up(&slot, &now).unwrap());
            assert!(slot.has_other_keys());
            are_others(slot.get(&of_store));
            // The other keys sealed again, which this slot has not opened, are others still.
            let sealed_again = rows(&TestSealing::default(), 40);
            assert!(take_up(&slot, &sealed_again).unwrap());
            assert!(slot.has_other_keys());
            are_others(slot.held());
            assert!(take_up(&slot, &before).unwrap());
            is(slot.get(&of_store), 1);
        }
    }

    /// Clear keys are not taken up over sealed ones, nor sealed ones over clear ones.
    #[test]
    fn only_sealed_keys_are_taken_up_and_only_over_sealed_ones() {
        let sealing = Arc::new(TestSealing::default());
        let sealed = rows(&sealing, 1);
        let clear: BTreeMap<_, _> = sealed
            .keys()
            .map(|name| (name.clone(), "ab".repeat(32)))
            .collect();
        let slot = slot(&sealed);
        assert!(!take_up(&slot, &clear).unwrap());
        let of_store = StoreSealing::new(sealing.clone());
        let keys = slot.get(&of_store).unwrap().clone();
        assert!(!take_up(&HmacSlot::clear(keys), &sealed).unwrap());
        let mut mixed = sealed.clone();
        mixed.insert("span_key".into(), "ab".repeat(32));
        assert!(take_up(&slot, &mixed).is_err());
        is(slot.held(), 1);
    }

    /// What this process sealed again is its own, with no compare. It changes nothing when a
    /// takeover read the store since: neither other keys that were found then, nor, in a slot that
    /// opened none, the texts it has now.
    #[test]
    fn a_late_answer_of_a_rewrap_changes_nothing_that_was_read_since() {
        for opened in [true, false] {
            let sealing = Arc::new(TestSealing::default());
            let of_store = StoreSealing::new(sealing.clone());
            let first = rows(&sealing, 1);
            sealing.sealer(DEFAULT_TENANT).rotate_dek();
            let [second, third, others] = [1, 1, 40].map(|seed| rows(&sealing, seed));
            let slot = Arc::new(slot(&first));
            if opened {
                is(slot.get(&of_store), 1);
            }
            slot.resealed(&texts_of(&first), &texts_of(&second))
                .unwrap();
            assert_eq!(slot.held().is_ok(), opened);
            assert_eq!(RunLimitKeys::of(&slot).sealed_under(), ["dek-2"]);
            assert!(take_up(&slot, &others).unwrap());
            for before in [&second, &first] {
                slot.resealed(&texts_of(before), &texts_of(&third)).unwrap();
                not_there(slot.held());
            }
            if opened {
                are_others(slot.get(&of_store));
            } else {
                is(slot.get(&of_store), 40);
            }
        }
    }

    /// A takeover that was cut off after it had read the rows, and goes on after the next one, does
    /// not put its older texts in place of the newer ones.
    #[test]
    fn an_older_read_does_not_replace_a_newer_one() {
        let sealing = Arc::new(TestSealing::default());
        let of_store = StoreSealing::new(sealing.clone());
        let before = rows(&sealing, 1);
        let slot = slot(&before);
        is(slot.get(&of_store), 1);
        let cut_off = slot.ask();
        let others = rows(&sealing, 40);
        assert!(take_up(&slot, &others).unwrap());
        assert!(slot.take_up(cut_off, &before).unwrap());
        not_there(slot.held());
        are_others(slot.get(&of_store));
    }
}

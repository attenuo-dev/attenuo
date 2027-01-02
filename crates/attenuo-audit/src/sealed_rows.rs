//! What the SQLite and the Postgres store share to keep their values sealed (ADR-0040
//! section 6, plan PR 6): which sealer an operation uses, and the rows it reads before it
//! opens anything.
//!
//! **The rule of both stores.** A tenant's keys are rows of the same store, and its key
//! records entries of its audit chain. So everything that can call the key service (getting
//! keys ready, opening a value, the tags of a lookup) runs with no lock of the store held and
//! no transaction open. A read therefore fetches its rows as stored, ends its transaction and
//! then opens them; a write gets its keys ready first ([`TenantSealer::prepare`]) and seals
//! inside its transaction from memory.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use attenuo_core::tenant::PLATFORM;
use attenuo_core::{LeaseId, TenantId};

use crate::error::{AuditError, SealingFault};
use crate::lease::{LeaseRow, LeaseSelector, LeaseSubtree, SelectorRevocation};
use crate::seal::{Cell, TagField};
use crate::sqlite::OutboxNotice;
use crate::value_seal::{
    IndexTag, LeaseUser, LeaseUserCells, ReadySealer, TenantSealer, ValueReader, ValueSealing,
    ValueTag, ValueWriter, REASON_KEY_UNAVAILABLE,
};

/// The sealing a store was given, or none: every value is then clear, as without customer
/// keys.
#[derive(Clone, Default)]
pub(crate) struct StoreSealing(Option<Arc<dyn ValueSealing>>);

impl fmt::Debug for StoreSealing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_some() {
            "StoreSealing(set)"
        } else {
            "StoreSealing(none)"
        })
    }
}

impl StoreSealing {
    pub(crate) fn new(sealing: Arc<dyn ValueSealing>) -> Self {
        Self(Some(sealing))
    }

    /// Whether `tenant` is encrypted.
    pub(crate) fn seals(&self, tenant: &TenantId) -> bool {
        self.tenant(tenant).is_some()
    }

    /// The sealer of `tenant`, or `None` when it is not encrypted.
    pub(crate) fn tenant(&self, tenant: &TenantId) -> Option<Arc<dyn TenantSealer>> {
        self.0.as_ref()?.tenant(tenant)
    }

    /// The sealer of the platform's own tables, or `None` when the platform is not encrypted.
    pub(crate) fn platform(&self) -> Option<Arc<dyn TenantSealer>> {
        self.0.as_ref()?.platform()
    }
}

/// How one operation reads and looks up the values of one tenant.
pub(crate) struct TenantValues {
    /// The tenant's name, as its cells name it.
    tenant: String,
    sealer: Option<Arc<dyn TenantSealer>>,
    /// Whether every value of the tenant is sealed (`values_sealed_at`).
    values_sealed: bool,
}

impl TenantValues {
    /// The values of `tenant`, whose sealer is `sealer`. `values_sealed` is read only when
    /// there is one.
    pub(crate) fn new(
        tenant: &TenantId,
        sealer: Option<Arc<dyn TenantSealer>>,
        values_sealed: impl FnOnce() -> Result<bool, AuditError>,
    ) -> Result<Self, AuditError> {
        Self::named(tenant.as_str(), sealer, values_sealed)
    }

    /// [`new`](Self::new) for the platform's own rows, whose sealer is `sealer`.
    pub(crate) fn of_platform(
        sealer: Option<Arc<dyn TenantSealer>>,
        values_sealed: impl FnOnce() -> Result<bool, AuditError>,
    ) -> Result<Self, AuditError> {
        Self::named(PLATFORM, sealer, values_sealed)
    }

    fn named(
        tenant: &str,
        sealer: Option<Arc<dyn TenantSealer>>,
        values_sealed: impl FnOnce() -> Result<bool, AuditError>,
    ) -> Result<Self, AuditError> {
        let values_sealed = sealer.is_some() && values_sealed()?;
        Ok(Self {
            tenant: tenant.to_owned(),
            sealer,
            values_sealed,
        })
    }

    /// The reader of the tenant's rows. With a sealer it can call the key service: no lock of
    /// the store may be held and no transaction open.
    pub(crate) fn reader(&self) -> Result<ValueReader<'_>, AuditError> {
        ValueReader::new(&self.tenant, self.sealer.as_deref(), self.values_sealed)
    }

    /// Whether the tenant is encrypted.
    pub(crate) fn sealed(&self) -> bool {
        self.sealer.is_some()
    }

    /// What a tag column can hold in the rows whose value is `value`
    /// ([`ValueReader::lookup`]).
    pub(crate) fn lookup(
        &self,
        field: TagField,
        value: &str,
        fresh: bool,
    ) -> Result<Vec<String>, AuditError> {
        self.reader()?.lookup(field, value, fresh)
    }

    /// [`lookup`](Self::lookup) with `fresh`, key by key ([`ValueReader::lookup_each`]).
    pub(crate) fn lookup_each(
        &self,
        field: TagField,
        value: &str,
    ) -> Result<(Option<String>, Vec<IndexTag>), AuditError> {
        self.reader()?.lookup_each(field, value)
    }

    /// What `lease_subjects.subject` can hold in the rows of `subject`: see [`Subjects`].
    fn subjects(&self, subject: &str, fresh: bool) -> Result<Subjects, AuditError> {
        let values = self.lookup(TagField::Subject, subject, fresh)?;
        let locks = values
            .iter()
            .filter(|v| self.sealer.is_none() || *v != subject)
            .cloned()
            .collect();
        Ok(Subjects {
            values,
            locks,
            sealed: self.sealed(),
        })
    }

    /// [`subjects`](Self::subjects), read again from the tenant's audit chain, less `covered`.
    fn subjects_beyond(
        &self,
        subject: &str,
        covered: &BTreeSet<String>,
    ) -> Result<Subjects, AuditError> {
        let mut found = self.subjects(subject, true)?;
        found.values.retain(|v| !covered.contains(v));
        found.locks.retain(|v| !covered.contains(v));
        Ok(found)
    }
}

// ------------------------------------------------------------------------------------------
// The forms of one value under every index key.
// ------------------------------------------------------------------------------------------

/// The forms of one value in the rows, as far as the index keys were read: what the console's
/// sessions of an account and the connections of a user are looked up by.
pub(crate) struct Forms<'a> {
    field: TagField,
    value: &'a str,
    known: BTreeSet<String>,
}

impl<'a> Forms<'a> {
    pub(crate) fn new(field: TagField, value: &'a str) -> Self {
        Self {
            field,
            value,
            known: BTreeSet::new(),
        }
    }

    /// Read the index keys again, from the audit chain: the forms that were not known yet.
    pub(crate) fn newer(&mut self, values: &TenantValues) -> Result<Vec<String>, AuditError> {
        let mut found = values.lookup(self.field, self.value, true)?;
        found.retain(|form| self.known.insert(form.clone()));
        Ok(found)
    }

    pub(crate) fn all(&self) -> Vec<String> {
        self.known.iter().cloned().collect()
    }
}

/// [`Forms`], read key by key: also when some of the keys cannot be used.
pub(crate) struct FormsByKey<'a> {
    pub(crate) forms: Forms<'a>,
    /// The index keys whose form is known: what a key was good for once stays known.
    had: BTreeSet<String>,
    /// The others, and why each cannot be used.
    pub(crate) missing: BTreeMap<String, AuditError>,
}

impl<'a> FormsByKey<'a> {
    pub(crate) fn new(field: TagField, value: &'a str) -> Self {
        Self {
            forms: Forms::new(field, value),
            had: BTreeSet::new(),
            missing: BTreeMap::new(),
        }
    }

    /// Read the index keys again, from the audit chain: the forms that were not known yet.
    pub(crate) fn newer(&mut self, values: &TenantValues) -> Result<Vec<String>, AuditError> {
        let (clear, keys) = values.lookup_each(self.forms.field, self.forms.value)?;
        let mut found = Vec::from_iter(clear);
        for key in keys {
            match key.tag {
                Ok(tag) => {
                    self.missing.remove(&key.ix);
                    self.had.insert(key.ix);
                    found.push(tag);
                }
                Err(e) if !self.had.contains(&key.ix) => {
                    self.missing.insert(key.ix, e);
                }
                Err(_) => {}
            }
        }
        found.retain(|form| self.forms.known.insert(form.clone()));
        Ok(found)
    }
}

// ------------------------------------------------------------------------------------------
// Revocations by user.
// ------------------------------------------------------------------------------------------

/// The stored forms of one user's subject.
#[derive(Default)]
pub(crate) struct Subjects {
    /// What the column can hold: the subject itself, or its tag under each index key of the
    /// tenant (and the subject itself while clear rows are still read).
    values: Vec<String>,
    /// What the Postgres subject lock is taken on: `values` without the clear subject of an
    /// encrypted tenant, whose digest `pg_locks` would show. No new row holds it.
    pub(crate) locks: Vec<String>,
    /// Whether the tenant is encrypted.
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    sealed: bool,
}

/// A selector as a transaction looks it up: with the stored forms of its user, when it names
/// one.
pub(crate) struct Wanted<'a> {
    pub(crate) selector: &'a LeaseSelector,
    pub(crate) subjects: Subjects,
}

impl Wanted<'_> {
    /// The values of `lease_subjects.subject` a selector by user matches.
    pub(crate) fn subject_values(&self) -> &[String] {
        &self.subjects.values
    }
}

/// `selector` as it is looked up now, for a read of its own.
pub(crate) fn wanted(
    selector: &LeaseSelector,
    values: impl FnOnce() -> Result<TenantValues, AuditError>,
) -> Result<Wanted<'_>, AuditError> {
    let subjects = match selector {
        LeaseSelector::Subject(subject) => values()?.subjects(subject, true)?,
        LeaseSelector::Chain(_) | LeaseSelector::Session(_) => Subjects::default(),
    };
    Ok(Wanted { selector, subjects })
}

/// How many times a revocation by user reads the tenant's index keys. Each new key takes a
/// rotation, so more than a few in one call means something is wrong.
pub(crate) const READS_OF_THE_KEYS: usize = 8;

/// How many leases the log line of an unfinished revocation names.
const LOGGED_LEASES: usize = 100;

/// Run a revocation by `selector` until it covers every form its user is stored in. `pass`
/// revokes what one [`Wanted`] names and commits it.
///
/// A lease issued while a pass runs can be tagged under an index key made since the pass read
/// the tenant's keys. So after a pass has committed the keys are read again from the audit
/// chain, and a pass for the new ones follows, until there is none: a lease tagged under a
/// later key was then issued after the revocation. An index key is recorded in the chain
/// before anything is tagged under it, so none is missed.
///
/// # Errors
///
/// Of the first read, with nothing changed; of anything after it, though earlier passes stand:
/// what they revoked is then logged, and named in the error ([`AuditError::RevokedInPart`]).
pub(crate) fn revoke_until_stable(
    selector: &LeaseSelector,
    values: impl FnOnce() -> Result<TenantValues, AuditError>,
    mut pass: impl FnMut(&Wanted<'_>) -> Result<SelectorRevocation, AuditError>,
) -> Result<SelectorRevocation, AuditError> {
    let LeaseSelector::Subject(subject) = selector else {
        return pass(&Wanted {
            selector,
            subjects: Subjects::default(),
        });
    };
    let values = values()?;
    let mut subjects = values.subjects(subject, true)?;
    let mut covered = BTreeSet::new();
    let mut out = SelectorRevocation::default();
    let mut passes = || {
        for _ in 1..READS_OF_THE_KEYS {
            covered.extend(subjects.values.iter().cloned());
            let done = pass(&Wanted {
                selector,
                subjects: std::mem::take(&mut subjects),
            })?;
            out = std::mem::take(&mut out).joined(done);
            if !values.sealed() {
                return Ok(());
            }
            subjects = values.subjects_beyond(subject, &covered)?;
            if subjects.values.is_empty() {
                return Ok(());
            }
        }
        Err(keys_kept_changing())
    };
    let Err(e) = passes() else {
        return Ok(out);
    };
    if out.revoked.is_empty() {
        return Err(e);
    }
    // The caller answers with the error, which names them for its record; here for the operator.
    let named: Vec<&str> = out.revoked.iter().map(|l| l.0.as_str()).collect();
    tracing::error!(
        error = %e,
        revoked = named.len(),
        leases = ?&named[..named.len().min(LOGGED_LEASES)],
        "a revocation by user did not finish: these leases are revoked, others of the user \
         may be active; revoke again"
    );
    Err(e.after_a_revocation(Vec::new(), out.revoked))
}

/// A revocation by user a change unit made and did not commit yet: the keys are read again
/// once it has ([`revoke_until_stable`]).
#[cfg(feature = "postgres")]
pub(crate) struct OwedReread {
    selector: LeaseSelector,
    covered: BTreeSet<String>,
}

#[cfg(feature = "postgres")]
impl OwedReread {
    /// What the revocation of `wanted` owes: nothing unless it names a user of an encrypted
    /// tenant.
    pub(crate) fn of(wanted: &Wanted<'_>) -> Option<Self> {
        wanted.subjects.sealed.then(|| Self {
            selector: wanted.selector.clone(),
            covered: wanted.subjects.values.iter().cloned().collect(),
        })
    }

    /// Read the keys again: an error unless every lease of the user that `preview` finds under
    /// a new one is revoked already.
    pub(crate) fn settle(
        mut self,
        values: &TenantValues,
        mut preview: impl FnMut(&Wanted<'_>) -> Result<SelectorRevocation, AuditError>,
    ) -> Result<(), AuditError> {
        let LeaseSelector::Subject(subject) = &self.selector else {
            return Ok(());
        };
        for _ in 1..READS_OF_THE_KEYS {
            let subjects = values.subjects_beyond(subject, &self.covered)?;
            if subjects.values.is_empty() {
                return Ok(());
            }
            self.covered.extend(subjects.values.iter().cloned());
            let found = preview(&Wanted {
                selector: &self.selector,
                subjects,
            })?;
            if !found.matched.is_empty() {
                return Err(AuditError::Sealing {
                    kind: SealingFault::Unavailable,
                    detail: "leases of the user were issued under a new index key while they \
                             were revoked: revoke again"
                        .into(),
                });
            }
        }
        Err(keys_kept_changing())
    }
}

fn keys_kept_changing() -> AuditError {
    AuditError::Sealing {
        kind: SealingFault::Unavailable,
        detail: "the tenant's index keys kept changing during a revocation by user".into(),
    }
}

// ------------------------------------------------------------------------------------------
// The reason of a revocation.
// ------------------------------------------------------------------------------------------

/// The text of one revocation. A revocation is never refused for it: a text that cannot be
/// stored as the tenant's rows hold one is left out (`NULL`) and a warning logged. The audit
/// record holds only a digest that covers the text (`arguments_digest`), so the text is then in
/// the answer to the caller, in the `lease.revoked` notice and in the server's log line of the
/// revocation, and nowhere else.
pub(crate) struct Reason<'a, P> {
    text: &'a str,
    prepare: P,
    ready: Keys,
}

/// The keys a reason is sealed with.
enum Keys {
    /// Not asked for yet.
    NotAsked,
    Ready(Ready),
    /// The reason is left out, for this error until it was logged.
    LeftOut(Option<AuditError>),
}

impl Keys {
    fn of(ready: Result<Ready, AuditError>) -> Self {
        ready.map_or_else(|e| Self::LeftOut(Some(e)), Self::Ready)
    }
}

impl<'a, P: FnMut(bool) -> Result<Ready, AuditError>> Reason<'a, P> {
    /// `prepare` gets the tenant's keys ready ([`Ready::prepare`]), again when it is given
    /// `true`. The first [`run`](Self::run) calls it, not this: a revocation by user that fails
    /// at its lookup asks for no key to seal with.
    pub(crate) fn new(text: &'a str, prepare: P) -> Self {
        Self {
            text,
            prepare,
            ready: Keys::NotAsked,
        }
    }

    /// Run `op`, one whole transaction that stores the reason, with no lock held and no
    /// transaction open. When a key the reason is sealed with was dropped it has rolled back and
    /// runs again, once with keys got ready again, then without the reason. Any other fault is
    /// the caller's, that of a key for the audit record `op` writes among them; the warning that
    /// the reason is left out is logged only once `op` has done its work (in a change unit, before
    /// the unit commits).
    pub(crate) fn run<R>(
        &mut self,
        mut op: impl FnMut(&StoredReason<'_>) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        if matches!(self.ready, Keys::NotAsked) {
            self.ready = Keys::of((self.prepare)(false).and_then(|ready| {
                let writer = ready.writer();
                if !writer.seals() {
                    // With no sealer the text alone says whether it can be stored.
                    writer.revoke_reason("", self.text)?;
                }
                Ok(ready)
            }));
        }
        for last in [false, true] {
            let Keys::Ready(ready) = &self.ready else {
                break;
            };
            match op(&StoredReason(Some((ready.writer(), self.text)))) {
                Err(e @ AuditError::Sealing { .. }) if ready.refused() => {
                    self.ready = if key_unavailable(&e) && !last {
                        Keys::of((self.prepare)(true))
                    } else {
                        Keys::LeftOut(Some(e))
                    };
                }
                done => return done,
            }
        }
        let done = op(&StoredReason(None))?;
        if let Keys::LeftOut(why) = &mut self.ready {
            if let Some(e) = why.take() {
                tracing::warn!(
                    error = %e,
                    "the reason of a revocation cannot be stored beside the leases: they are \
                     revoked without it"
                );
            }
        }
        Ok(done)
    }
}

/// What `leases.revoke_reason` is set to by one transaction.
pub(crate) struct StoredReason<'a>(Option<(ValueWriter<'a>, &'a str)>);

impl StoredReason<'_> {
    /// Whether each lease needs a cell of its own ([`of`](Self::of)): its envelope names it.
    pub(crate) fn per_lease(&self) -> bool {
        self.0.as_ref().is_some_and(|(w, _)| w.seals())
    }

    /// The cell of `lease`: the same for every lease unless [`per_lease`](Self::per_lease).
    pub(crate) fn of(&self, lease: &LeaseId) -> Result<Option<String>, AuditError> {
        self.0
            .as_ref()
            .map(|(w, text)| w.revoke_reason(&lease.0, text))
            .transpose()
    }
}

// ------------------------------------------------------------------------------------------
// The user of a lease.
// ------------------------------------------------------------------------------------------

/// The originating user a write records for a lease, or compares with the one recorded.
#[derive(Clone, Copy)]
pub(crate) struct UserWrite<'a> {
    /// `None`: only the subject is given, and a recorded issuer is not compared.
    pub(crate) issuer: Option<&'a str>,
    pub(crate) subject: &'a str,
    /// The recorded user must be this one in every part (an issue repeated). Otherwise a row
    /// with no issuer, of a lease from before issuers were kept, agrees with the same subject
    /// and is left as it is.
    pub(crate) exact: bool,
}

impl UserWrite<'_> {
    /// The same user under the write-once rule: not `exact`.
    pub(crate) fn write_once(self) -> Self {
        Self {
            exact: false,
            ..self
        }
    }

    fn agrees(&self, have: &LeaseUser) -> bool {
        let issuer = have.issuer.as_deref();
        let issuer_agrees =
            issuer == self.issuer || (!self.exact && (self.issuer.is_none() || issuer.is_none()));
        have.subject == self.subject && issuer_agrees
    }

    /// Compare with the row `have` of `lease`, inside a transaction. A clear row is compared
    /// here. A sealed one agrees when it is `accepted`, the row the caller opened and compared
    /// before; any other is given back, for the caller to end its transaction and open
    /// ([`with_user`]).
    pub(crate) fn compare(
        &self,
        writer: &ValueWriter<'_>,
        lease: &LeaseId,
        have: LeaseUserCells,
        accepted: Option<&LeaseUserCells>,
    ) -> Result<Option<LeaseUserCells>, AuditError> {
        if writer.seals() {
            return Ok((accepted != Some(&have)).then_some(have));
        }
        // No sealer, so this reads nothing but the cells.
        let clear = ValueReader::new(writer.tenant(), None, false)?;
        self.agree(lease, &clear.lease_user(&lease.0, &have)?)?;
        Ok(None)
    }

    fn agree(&self, lease: &LeaseId, have: &LeaseUser) -> Result<(), AuditError> {
        if self.agrees(have) {
            Ok(())
        } else {
            Err(AuditError::BindingConflict(lease.0.clone()))
        }
    }
}

/// The subjects of the recorded users `stored`.
pub(crate) fn open_subjects(
    stored: BTreeMap<LeaseId, LeaseUserCells>,
    values: impl FnOnce() -> Result<TenantValues, AuditError>,
) -> Result<BTreeMap<LeaseId, String>, AuditError> {
    if stored.is_empty() {
        return Ok(BTreeMap::new());
    }
    let values = values()?;
    let reader = values.reader()?;
    stored
        .into_iter()
        .map(|(lease, cells)| {
            let user = reader.lease_user(&lease.0, &cells)?;
            Ok((lease, user.subject))
        })
        .collect()
}

/// Run `op`, a whole transaction that records or compares `user`. When it answers a sealed row
/// it has rolled back: the row is opened and compared here, with no transaction open, and `op`
/// runs again with that row as the accepted one.
pub(crate) fn with_user(
    user: &UserWrite<'_>,
    lease: &LeaseId,
    values: impl Fn() -> Result<TenantValues, AuditError>,
    mut op: impl FnMut(Option<&LeaseUserCells>) -> Result<Option<LeaseUserCells>, AuditError>,
) -> Result<(), AuditError> {
    let mut accepted = None;
    // A user is written once, so a second row follows only a prune and a new issue.
    for _ in 0..4 {
        let Some(cells) = op(accepted.as_ref())? else {
            return Ok(());
        };
        user.agree(lease, &values()?.reader()?.lease_user(&lease.0, &cells)?)?;
        accepted = Some(cells);
    }
    Err(AuditError::Storage(format!(
        "the user of lease `{}` kept changing while it was compared",
        lease.0
    )))
}

/// The keys one write seals with, in memory ([`ReadySealer`]), or none for a tenant that is not
/// encrypted. Safe to use inside a transaction.
#[derive(Clone)]
pub(crate) struct Ready {
    tenant: String,
    sealer: Option<Arc<Watched>>,
}

/// A [`ReadySealer`] that remembers whether it refused a use. The transaction of a write can
/// seal its audit record as well, with keys of the log's own ([`crate::record_seal`]), and an
/// error of those must not be taken for one of these.
struct Watched {
    sealer: Arc<dyn ReadySealer>,
    refused: AtomicBool,
}

impl Watched {
    fn seen<R>(&self, done: Result<R, AuditError>) -> Result<R, AuditError> {
        if done.is_err() {
            self.refused.store(true, Ordering::Relaxed);
        }
        done
    }
}

impl ReadySealer for Watched {
    fn seal(&self, cell: &Cell<'_>, plain: &[u8]) -> Result<String, AuditError> {
        self.seen(self.sealer.seal(cell, plain))
    }

    fn tag(&self, field: TagField, value: &str) -> Result<ValueTag, AuditError> {
        self.seen(self.sealer.tag(field, value))
    }
}

impl Ready {
    /// Get the keys of `tenant` ready. It can call the key service and write a key record: no
    /// lock of the store may be held and no transaction open.
    pub(crate) fn prepare(
        tenant: &TenantId,
        sealer: Option<Arc<dyn TenantSealer>>,
    ) -> Result<Self, AuditError> {
        Self::named(tenant.as_str(), sealer)
    }

    /// [`prepare`](Self::prepare) for the platform's own rows.
    pub(crate) fn of_platform(sealer: Option<Arc<dyn TenantSealer>>) -> Result<Self, AuditError> {
        Self::named(PLATFORM, sealer)
    }

    fn named(tenant: &str, sealer: Option<Arc<dyn TenantSealer>>) -> Result<Self, AuditError> {
        Ok(Self {
            tenant: tenant.to_owned(),
            sealer: sealer
                .map(|s| {
                    Ok::<_, AuditError>(Arc::new(Watched {
                        sealer: s.prepare()?,
                        refused: AtomicBool::new(false),
                    }))
                })
                .transpose()?,
        })
    }

    pub(crate) fn writer(&self) -> ValueWriter<'_> {
        let sealer = self.sealer.as_deref().map(|s| s as &dyn ReadySealer);
        ValueWriter::new(&self.tenant, sealer)
    }

    /// Whether a value could not be sealed or tagged since this was last asked.
    fn refused(&self) -> bool {
        self.sealer
            .as_ref()
            .is_some_and(|s| s.refused.swap(false, Ordering::Relaxed))
    }
}

/// Whether `e` says that a key cannot be had now, and the call may work later.
pub(crate) fn key_unavailable(e: &AuditError) -> bool {
    matches!(
        e,
        AuditError::Sealing {
            kind: SealingFault::Unavailable,
            ..
        }
    )
}

/// Run `op`, a whole transaction, with the keys `prepare` gets ready. When a key it seals with
/// was dropped since, or is at its limit of encryptions, `op` has rolled back: the keys are
/// got ready again and it runs once more, once. An error of anything else `op` does is the
/// caller's.
pub(crate) fn with_ready<R>(
    mut prepare: impl FnMut() -> Result<Ready, AuditError>,
    mut op: impl FnMut(&ValueWriter<'_>) -> Result<R, AuditError>,
) -> Result<R, AuditError> {
    let ready = prepare()?;
    match op(&ready.writer()) {
        Err(e) if ready.refused() && key_unavailable(&e) => op(&prepare()?.writer()),
        done => done,
    }
}

/// Open the bodies of `rows`, notices of one tenant.
pub(crate) fn open_notices(
    mut rows: Vec<OutboxNotice>,
    values: impl FnOnce() -> Result<TenantValues, AuditError>,
) -> Result<Vec<OutboxNotice>, AuditError> {
    if rows.is_empty() {
        return Ok(rows);
    }
    let values = values()?;
    let reader = values.reader()?;
    for n in &mut rows {
        n.body = reader.notice_body(&n.event_id, &n.body)?;
    }
    Ok(rows)
}

/// Opens the reasons of the revoked leases of one view. A lease is shown as revoked also while
/// the key of its reason cannot be had: [`REASON_KEY_UNAVAILABLE`] then stands in its place. The
/// key service is not asked again for the rest of the view, whatever key they need, so a view of
/// many leases waits for it once.
struct Reasons<'a> {
    reader: ValueReader<'a>,
    keys_unavailable: bool,
}

impl<'a> Reasons<'a> {
    fn new(reader: ValueReader<'a>) -> Self {
        Self {
            reader,
            keys_unavailable: false,
        }
    }

    /// The reason of `lease`, stored as `stored`. One that is refused for what is stored is an
    /// error.
    fn open(&mut self, lease: &LeaseId, stored: &str) -> Result<String, AuditError> {
        if !self.keys_unavailable {
            match self.reader.revoke_reason(&lease.0, stored) {
                Err(e) if e.is_key_unusable() => {
                    tracing::warn!(error = %e, "the reasons of revoked leases are shown sealed");
                    self.keys_unavailable = true;
                }
                done => return done,
            }
        }
        Ok(self
            .reader
            .clear_revoke_reason(stored)?
            .unwrap_or_else(|| REASON_KEY_UNAVAILABLE.to_owned()))
    }
}

/// A row of `leases` as stored. `row` never holds the reason of a revocation: every check on a
/// lease is made on clear columns, and a reason that was left unopened cannot be taken for one
/// that was. Only the views of a lease open it ([`StoredReasons`]).
pub(crate) struct StoredLease {
    /// The row, with no `revoke_reason`.
    pub(crate) row: LeaseRow,
    /// `leases.revoke_reason` as stored.
    pub(crate) reason: Option<String>,
}

/// The reasons, as stored, of the leases a view read inside its transaction.
#[derive(Default)]
pub(crate) struct StoredReasons(BTreeMap<LeaseId, String>);

impl StoredReasons {
    /// Keep the reason of `lease` for later, and give its row.
    pub(crate) fn keep(&mut self, lease: &LeaseId, stored: StoredLease) -> LeaseRow {
        if let Some(reason) = stored.reason {
            self.0.insert(lease.clone(), reason);
        }
        stored.row
    }

    /// Open the reasons of `rows`, with no lock of the store held and no transaction open.
    /// Whether a key was missing.
    fn open_into<'r>(
        &self,
        rows: impl IntoIterator<Item = (&'r LeaseId, &'r mut LeaseRow)>,
        values: impl FnOnce() -> Result<TenantValues, AuditError>,
    ) -> Result<bool, AuditError> {
        if self.0.is_empty() {
            return Ok(false);
        }
        let values = values()?;
        let mut reasons = Reasons::new(values.reader()?);
        for (lease, row) in rows {
            if let Some(stored) = self.0.get(lease) {
                row.revoke_reason = Some(reasons.open(lease, stored)?);
            }
        }
        Ok(reasons.keys_unavailable)
    }

    /// Open the reasons of the leases `tree` shows.
    pub(crate) fn open_tree(
        &self,
        tree: &mut LeaseSubtree,
        values: impl FnOnce() -> Result<TenantValues, AuditError>,
    ) -> Result<(), AuditError> {
        let nodes = tree.nodes.iter_mut().chain(&mut tree.ancestors);
        tree.keys_unavailable = self.open_into(nodes.map(|n| (&n.id, &mut n.row)), values)?;
        Ok(())
    }
}

/// The rows of a view of the leases `stored`, their reasons opened.
pub(crate) fn open_rows(
    stored: Vec<(LeaseId, StoredLease)>,
    values: impl FnOnce() -> Result<TenantValues, AuditError>,
) -> Result<BTreeMap<LeaseId, LeaseRow>, AuditError> {
    let mut reasons = StoredReasons::default();
    let mut rows: BTreeMap<LeaseId, LeaseRow> = stored
        .into_iter()
        .map(|(id, stored)| {
            let row = reasons.keep(&id, stored);
            (id, row)
        })
        .collect();
    reasons.open_into(&mut rows, values)?;
    Ok(rows)
}

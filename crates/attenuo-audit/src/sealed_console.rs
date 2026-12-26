//! The console's sessions of the SQLite and the Postgres store as they are stored, and what
//! both do outside their transactions to keep them sealed (ADR-0040 section 6, plan PR 6).
//!
//! `console_sessions` holds platform rows: no tenant column, and the platform's own keys
//! ([`ValueSealing::platform`](crate::value_seal::ValueSealing::platform)). Its `display` and
//! `claims` are sealed, and `subject` holds a tag. The issuer, the digests, the role, the times,
//! `external_id` and `client_id` stay clear, so whether a session ended, how many are live and
//! which to delete is decided with no key. A session can always be deleted by its id, and a
//! write of [`crate::console_accounts`] can always end the sessions of an account.
//!
//! The rule of [`crate::sealed_rows`] holds here too: everything that can call the key service
//! runs with no lock of the store held and no transaction open. So a write that needs what a
//! session says opens it first ([`Known`]), and inside its transaction uses only a row whose
//! cells are the ones it opened. When they are not, the session is opened again, once.
//!
//! With no sealer a row is decoded inside the transaction, or by the read of a [`touch`] that has
//! nothing to write.
//!
//! **An index key that cannot be used.** The sessions of an account are looked up by the tag of
//! its subject under each index key. One key that cannot be used must not keep the others from
//! being ended, so [`end_account`] asks for the tags key by key. The sessions it then cannot look
//! up it finds in another way: it opens the `display` of every session of the issuer that is
//! stored under none of the tags it has. That cell holds the subject and needs the data key only.
//! Everything else still asks for every tag, or fails.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};

use attenuo_core::tenant::PLATFORM;

use crate::console::{
    ConsoleLimits, ConsoleRevoke, ConsoleSession, SessionPut, StepUp, StepUpRequest, StepUpUndo,
};
use crate::error::{AuditError, SealingFault};
use crate::seal::{TagField, ValueEnvelope};
use crate::sealed_rows::{with_ready, Ready, TenantValues, READS_OF_THE_KEYS};
use crate::value_seal::{ConsoleCells, ConsoleContent, ValueReader, ValueWriter};

/// A row of `console_sessions` as stored: its clear columns decoded, the others as they are.
#[cfg_attr(test, derive(Clone))]
pub(crate) struct StoredSession {
    pub(crate) id_sha256: [u8; 32],
    pub(crate) issuer: String,
    pub(crate) role: String,
    pub(crate) csrf_sha256: [u8; 32],
    pub(crate) auth_time: Option<i64>,
    pub(crate) acr: Option<String>,
    pub(crate) created_at: i64,
    pub(crate) last_seen: i64,
    pub(crate) expires_at: i64,
    pub(crate) external_id: Option<String>,
    pub(crate) client_id: Option<String>,
    pub(crate) cells: ConsoleCells,
}

impl StoredSession {
    fn ended(&self, limits: &ConsoleLimits, now: i64) -> bool {
        limits.ended(self.last_seen, self.expires_at, now)
    }

    /// The session, its cells opened by `reader`.
    fn open(self, reader: &ValueReader<'_>) -> Result<ConsoleSession, AuditError> {
        let content = reader.console_session(&self.id_sha256, &self.cells)?;
        Ok(self.with(content))
    }

    fn with(self, content: ConsoleContent) -> ConsoleSession {
        ConsoleSession {
            id_sha256: self.id_sha256,
            issuer: self.issuer,
            subject: content.subject,
            display: content.display,
            claims: content.claims,
            role: self.role,
            csrf_sha256: self.csrf_sha256,
            auth_time: self.auth_time,
            acr: self.acr,
            created_at: self.created_at,
            last_seen: self.last_seen,
            expires_at: self.expires_at,
            external_id: self.external_id,
            client_id: self.client_id,
        }
    }
}

/// The reader of the rows of a platform that is not encrypted: it reads nothing but the cells,
/// so it may be used inside a transaction.
fn clear_reader() -> Result<ValueReader<'static>, AuditError> {
    ValueReader::new(PLATFORM, None, false)
}

/// What a store's transaction knows of the session it is about.
pub(crate) enum Known {
    /// The platform is not encrypted: the row is clear, and decoded inside the transaction.
    Clear,
    /// The platform is encrypted. The session as it was opened before the transaction, or
    /// `None` when there was no live one.
    Opened(Option<Box<Opened>>),
}

/// A session read and opened before a transaction.
pub(crate) struct Opened {
    issuer: String,
    cells: ConsoleCells,
    content: ConsoleContent,
}

/// A stored row, as a transaction finds it.
pub(crate) enum Found {
    /// It has ended.
    Ended,
    /// It is live, and this is what it says.
    Live(Box<ConsoleSession>),
    /// It is live but not the one that was opened: the caller rolls back and answers `None`,
    /// and it is opened again.
    Changed,
}

impl Known {
    /// Judge `row`, read inside the transaction. Uses no key.
    pub(crate) fn judge(
        &self,
        row: StoredSession,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<Found, AuditError> {
        match self {
            Self::Clear => {
                let s = row.open(&clear_reader()?)?;
                Ok(if limits.session_ended(&s, now) {
                    Found::Ended
                } else {
                    Found::Live(Box::new(s))
                })
            }
            Self::Opened(_) if row.ended(limits, now) => Ok(Found::Ended),
            Self::Opened(Some(o)) if o.cells == row.cells => {
                Ok(Found::Live(Box::new(row.with(o.content.clone()))))
            }
            Self::Opened(_) => Ok(Found::Changed),
        }
    }

    /// Whether a write for the account `up` names can be about to write this session.
    fn can_be_of(&self, up: &StepUpRequest<'_>) -> bool {
        match self {
            Self::Clear => true,
            Self::Opened(o) => o
                .as_ref()
                .is_some_and(|o| o.issuer == up.issuer && o.content.subject == up.subject),
        }
    }
}

/// How often a write looks at a session: once more when it changed after it was opened.
const LOOKS: usize = 2;

fn kept_changing() -> AuditError {
    AuditError::Storage("a console session kept changing while it was opened".into())
}

fn keys_kept_changing() -> AuditError {
    AuditError::Sealing {
        kind: SealingFault::Unavailable,
        detail: "the platform's index keys kept changing while the sessions of an account were \
                 looked up"
            .into(),
    }
}

/// What the functions of this module need of a store. None of these holds a lock or a
/// transaction once it has returned.
pub(crate) trait SessionRows {
    /// Whether the platform is encrypted.
    fn seals(&self) -> bool;

    /// How the platform's rows are read and looked up.
    fn values(&self) -> Result<TenantValues, AuditError>;

    /// Get the platform's keys ready to seal with.
    fn ready(&self) -> Result<Ready, AuditError>;

    /// The row of `id_sha256`, by a read that changes nothing.
    fn row(&self, id_sha256: &[u8; 32]) -> Result<Option<StoredSession>, AuditError>;

    /// The rows of `issuer` whose stored subject is none of `known` and whose id's digest is
    /// after `after`, in the order of that digest and at most `max` of them, by a read that
    /// changes nothing. An empty `after` is before every digest.
    fn others(
        &self,
        issuer: &str,
        known: &[String],
        after: &[u8],
        max: usize,
    ) -> Result<Vec<StoredSession>, AuditError>;

    /// Delete the session `id_sha256` if `still` holds for its row. One transaction, which
    /// calls `still` with the row it found and deletes.
    fn end_if(
        &self,
        id_sha256: &[u8; 32],
        still: &dyn Fn(&StoredSession) -> bool,
    ) -> Result<EndIf, AuditError>;
}

/// What [`SessionRows::end_if`] did.
pub(crate) enum EndIf {
    /// The session is deleted.
    Ended,
    /// There is no such session any more.
    Gone,
    /// The session is there, and this is its row: `still` did not hold for it.
    Other(Box<StoredSession>),
}

/// A session read only: `None` when there is no live one. With no sealer an ended one is
/// decoded too, as before.
pub(crate) fn peek(
    store: &impl SessionRows,
    id_sha256: &[u8; 32],
    limits: &ConsoleLimits,
    now: i64,
) -> Result<Option<ConsoleSession>, AuditError> {
    let Some(row) = store.row(id_sha256)? else {
        return Ok(None);
    };
    if store.seals() && row.ended(limits, now) {
        return Ok(None);
    }
    let s = row.open(&store.values()?.reader()?)?;
    Ok(Some(s).filter(|s| !limits.session_ended(s, now)))
}

/// A session in use. `once` is the transaction that marks it as seen, or deletes one that
/// ended; `None` when it is not the one it was told of. The row is read first, by a read that
/// takes no lock for writing, and the transaction runs only when there is something to write: an
/// id that no session has costs that one read. On an encrypted platform the session is opened
/// before the transaction too, so one that does not open is refused with nothing written.
pub(crate) fn touch(
    store: &impl SessionRows,
    id_sha256: &[u8; 32],
    limits: &ConsoleLimits,
    now: i64,
    mut once: impl FnMut(&Known) -> Result<Option<Option<ConsoleSession>>, AuditError>,
) -> Result<Option<ConsoleSession>, AuditError> {
    for _ in 0..LOOKS {
        let Some(row) = store.row(id_sha256)? else {
            return Ok(None);
        };
        if !store.seals() {
            if row.ended(limits, now) || limits.touch_due(row.last_seen, now) {
                return once(&Known::Clear)?.ok_or_else(kept_changing);
            }
            return Ok(Some(row.open(&store.values()?.reader()?)?));
        }
        let known = if row.ended(limits, now) {
            None
        } else {
            let (issuer, cells) = (row.issuer.clone(), row.cells.clone());
            let content = store
                .values()?
                .reader()?
                .console_session(id_sha256, &cells)?;
            if !limits.touch_due(row.last_seen, now) {
                return Ok(Some(row.with(content)));
            }
            Some(Box::new(Opened {
                issuer,
                cells,
                content,
            }))
        };
        if let Some(answer) = once(&Known::Opened(known))? {
            return Ok(answer);
        }
    }
    Err(kept_changing())
}

/// A step-up of a session. `once` is the whole transaction: it is given what is known of the
/// session and the cell of its new claims, and answers `None` when the session is not the one
/// it was told of. The cell is there whenever `once` can come to write it.
pub(crate) fn step_up(
    store: &impl SessionRows,
    id_sha256: &[u8; 32],
    up: &StepUpRequest<'_>,
    limits: &ConsoleLimits,
    now: i64,
    mut once: impl FnMut(&Known, Option<&str>) -> Result<Option<StepUp>, AuditError>,
) -> Result<StepUp, AuditError> {
    for _ in 0..LOOKS {
        let known = if store.seals() {
            let live = store.row(id_sha256)?.filter(|r| !r.ended(limits, now));
            Known::Opened(match live {
                None => None,
                Some(row) => {
                    let values = store.values()?;
                    let content = values.reader()?.console_session(id_sha256, &row.cells)?;
                    Some(Box::new(Opened {
                        issuer: row.issuer,
                        cells: row.cells,
                        content,
                    }))
                }
            })
        } else {
            Known::Clear
        };
        let done = match up.grant.filter(|_| known.can_be_of(up)) {
            None => once(&known, None)?,
            Some((claims, _)) => with_ready(
                || store.ready(),
                |w| once(&known, Some(&w.console_claims(id_sha256, claims)?)),
            )?,
        };
        if let Some(done) = done {
            return Ok(done);
        }
    }
    Err(kept_changing())
}

/// Undo a step-up. `put` is one statement: it puts back what `undo` holds, with the given cell
/// of the claims, only while the session still has every clear value the step-up wrote and the
/// given stored claims; whether it did.
///
/// A sealed cell is another text at each write, so what the step-up wrote cannot be compared in
/// SQL: the stored claims are opened and compared here, and the statement then holds only for
/// the very text that was compared. When the row changed after each look, it is not known whether
/// what the step-up wrote still stands: that is an error, and never `false`, which says that it
/// does not.
pub(crate) fn undo_step_up(
    store: &impl SessionRows,
    id_sha256: &[u8; 32],
    up: &StepUpRequest<'_>,
    undo: &StepUpUndo,
    mut put: impl FnMut(&str, &str) -> Result<bool, AuditError>,
) -> Result<bool, AuditError> {
    let Some((claims, role)) = up.grant else {
        return Ok(false);
    };
    if !store.seals() {
        let clear = ValueWriter::new(PLATFORM, None);
        let written = clear.console_claims(id_sha256, claims)?;
        return put(&written, &clear.console_claims(id_sha256, &undo.claims)?);
    }
    for _ in 0..LOOKS {
        let Some(row) = store.row(id_sha256)? else {
            return Ok(false);
        };
        if row.auth_time != Some(undo.raised_auth_time)
            || row.acr.as_deref() != up.acr
            || row.role != role
        {
            return Ok(false);
        }
        let stored = row.cells.claims.clone();
        if row.open(&store.values()?.reader()?)?.claims != *claims {
            return Ok(false);
        }
        let done = with_ready(
            || store.ready(),
            |w| put(&stored, &w.console_claims(id_sha256, &undo.claims)?),
        )?;
        if done {
            return Ok(true);
        }
    }
    // Each look found what the step-up wrote, so it cannot be said that the session changed.
    Err(kept_changing())
}

/// The forms of one account's subject in the rows, as far as the platform's index keys were
/// read.
struct Forms<'a> {
    subject: &'a str,
    known: BTreeSet<String>,
}

impl<'a> Forms<'a> {
    fn new(subject: &'a str) -> Self {
        Self {
            subject,
            known: BTreeSet::new(),
        }
    }

    /// Read the index keys again, from the audit chain: the forms that were not known yet.
    fn newer(&mut self, values: &TenantValues) -> Result<Vec<String>, AuditError> {
        let mut found = values.lookup(TagField::Subject, self.subject, true)?;
        found.retain(|form| self.known.insert(form.clone()));
        Ok(found)
    }

    fn all(&self) -> Vec<String> {
        self.known.iter().cloned().collect()
    }
}

/// Keep a new session. `once` is the whole transaction: it is given the cells of the session
/// and every form of its subject in the rows, by which it finds the sessions of the account.
/// `trim`, given every form, is a transaction that ends the account's least recently used
/// sessions beyond its cap, the new one left out, and answers how many.
///
/// Another sign-in of the account can store its session under an index key made after this one
/// read the keys, and neither then counts the other. So on an encrypted platform the keys are
/// read again once the session is committed, and `trim` runs when there is a new one. That the
/// cap holds to the last session is then all that is at stake, so a failure there does not
/// undo the sign-in: it is logged, and the account's next sign-in ends the rest.
///
/// # Errors
///
/// With nothing stored: the keys cannot be had or looked up, and a fault of `once`.
pub(crate) fn create(
    store: &impl SessionRows,
    session: &ConsoleSession,
    mut once: impl FnMut(&ConsoleCells, &[String]) -> Result<SessionPut, AuditError>,
    mut trim: impl FnMut(&[String]) -> Result<usize, AuditError>,
) -> Result<SessionPut, AuditError> {
    let forms = RefCell::new(Forms::new(&session.subject));
    let put = with_ready(
        || {
            let ready = store.ready()?;
            // After the keys are ready, so that the one the new row is tagged under is in it.
            forms.borrow_mut().newer(&store.values()?)?;
            Ok(ready)
        },
        |w| {
            let cells = w.console_session(
                &session.id_sha256,
                &session.subject,
                &session.display,
                &session.claims,
            )?;
            once(&cells, &forms.borrow().all())
        },
    )?;
    let SessionPut::Created { mut ended } = put else {
        return Ok(put);
    };
    if store.seals() {
        let mut forms = forms.into_inner();
        let mut again = || {
            for _ in 1..READS_OF_THE_KEYS {
                if forms.newer(&store.values()?)?.is_empty() {
                    return Ok(());
                }
                ended += trim(&forms.all())?;
            }
            Err(keys_kept_changing())
        };
        if let Err(e) = again() {
            tracing::warn!(
                error = %e,
                "a console sign-in is complete, but whether its account has more sessions than \
                 it may could not be checked again; its next sign-in ends them"
            );
        }
    }
    Ok(SessionPut::Created { ended })
}

/// The account whose sessions [`end_account`] ends, and what "live" means then.
#[derive(Clone, Copy)]
pub(crate) struct Ending<'a> {
    pub(crate) issuer: &'a str,
    pub(crate) subject: &'a str,
    pub(crate) limits: &'a ConsoleLimits,
    pub(crate) now: i64,
}

/// The forms of one account's subject, read key by key: also when some of the keys cannot be
/// used.
struct FormsByKey<'a> {
    forms: Forms<'a>,
    /// The index keys whose form is known: what a key was good for once stays known.
    had: BTreeSet<String>,
    /// The others, and why each cannot be used.
    missing: BTreeMap<String, AuditError>,
}

impl<'a> FormsByKey<'a> {
    fn new(subject: &'a str) -> Self {
        Self {
            forms: Forms::new(subject),
            had: BTreeSet::new(),
            missing: BTreeMap::new(),
        }
    }

    /// Read the index keys again, from the audit chain: the forms that were not known yet.
    fn newer(&mut self, values: &TenantValues) -> Result<Vec<String>, AuditError> {
        let (clear, keys) = values.lookup_each(TagField::Subject, self.forms.subject)?;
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

/// End every session of the account `of`. `pass` is one transaction, given forms of the
/// subject: it deletes every sign-in in progress, then the account's sessions stored under one of
/// the forms. When it fails it sets its second argument if the store may have committed it all
/// the same.
///
/// A callback can commit a session tagged under an index key that is newer than the ones the
/// pass knows, just before the pass cancels the sign-ins. So the keys are read again after each
/// pass, and another follows for the new ones, until there is none. An index key is in the
/// audit chain before anything is tagged under it, and a callback that did not commit before
/// the pass finds its sign-in gone, so none is missed.
///
/// The passes go on with the forms there are when an index key cannot be used. The sessions
/// under such a key are then found and ended one by one ([`end_unlisted`]), and when all of them
/// were, the call has done its work. A session a callback stored under it is there by then: it
/// was committed before the first pass, as above.
///
/// # Errors
///
/// With nothing changed: it cannot be read which index keys there are, or the first pass failed
/// and did not commit. On an encrypted platform [`AuditError::SessionsEndedInPart`] of anything
/// after the first pass, and of a first pass that may have committed: what was ended stays ended,
/// it is logged with the counts that are known, and the caller has to try again. A platform that
/// is not encrypted gives the plain error of a pass that may have committed. It never answers
/// that all are ended when that is not known.
pub(crate) fn end_account(
    store: &impl SessionRows,
    of: Ending<'_>,
    mut pass: impl FnMut(&[String], &Cell<bool>) -> Result<ConsoleRevoke, AuditError>,
) -> Result<ConsoleRevoke, AuditError> {
    let values = store.values()?;
    let mut keys = FormsByKey::new(of.subject);
    let mut new = keys.newer(&values)?;
    let mut out = ConsoleRevoke::default();
    let mut passed = false;
    let mut passes = || {
        for _ in 1..READS_OF_THE_KEYS {
            let may_stand = Cell::new(false);
            let done = pass(&new, &may_stand);
            passed |= done.is_ok() || (values.sealed() && may_stand.get());
            let done = done?;
            out.sessions += done.sessions;
            out.sign_ins += done.sign_ins;
            if !values.sealed() {
                return Ok(());
            }
            new = keys.newer(&values)?;
            if new.is_empty() {
                return Ok(());
            }
        }
        Err(keys_kept_changing())
    };
    let ended = passes().and_then(|()| {
        let Some((ix, why)) = keys.missing.first_key_value() else {
            return Ok(());
        };
        tracing::warn!(
            error = %why,
            index_key = %ix,
            index_keys = keys.missing.len(),
            "an index key of the platform cannot be used: the console sessions of an account are \
             looked for in every session of its issuer"
        );
        end_unlisted(store, &values, of, &keys.forms.all(), &mut out.sessions)
    });
    match ended {
        Ok(()) => Ok(out),
        Err(e) if passed => {
            tracing::error!(
                error = %e,
                ended = out.sessions,
                sign_ins_cancelled = out.sign_ins,
                "ending the console sessions of an account did not finish: others of the account \
                 may be live; end them again"
            );
            Err(AuditError::SessionsEndedInPart {
                ended: out,
                error: Box::new(e),
            })
        }
        Err(e) => Err(e),
    }
}

/// How many sessions the log line of [`end_unlisted`] names.
const LOGGED_SESSIONS: usize = 20;

/// End the sessions of the account `of` that are stored under none of its forms `known`, since
/// an index key cannot be used. Each session of the issuer that may be one is opened: its
/// `display` says whose it is, under the data key, and needs no index key. `sessions` counts the
/// live ones that were ended.
///
/// - A session of the account is deleted, while it is stored as it was when it was opened.
/// - A session whose `display`, or the data key it is sealed under, is refused
///   ([`SealingFault::Refused`], [`SealingFault::KeyRefused`]) cannot be used by anyone, and
///   cannot be told from one of the account. It is deleted too, counted with the account's, and
///   logged. That is one session when its own text was changed, and every session of the issuer
///   under a data key when the row of that key is damaged or gone: those would open again once
///   the row was put back, and their people sign in again instead.
/// - A session that has ended needs no key: it is deleted, and not counted.
/// - A session that cannot be opened, because the key service does not answer or the key was
///   withdrawn, stays, and so does one that kept changing.
///
/// The sessions are read in pages of at most `max_sessions`, by the digest of their id. A
/// session made meanwhile that is missed here belongs to a sign-in that began after the call.
///
/// # Errors
///
/// That of the first session that stays, once every other one was dealt with: of one that may
/// open later, if there is one, before one whose key was withdrawn. A fault of the store at once.
fn end_unlisted(
    store: &impl SessionRows,
    values: &TenantValues,
    of: Ending<'_>,
    known: &[String],
    sessions: &mut usize,
) -> Result<(), AuditError> {
    let reader = values.reader()?;
    let page = of.limits.max_sessions.max(1);
    let mut stays: Option<AuditError> = None;
    let mut refused: Vec<([u8; 32], AuditError)> = Vec::new();
    let mut withdrawn: BTreeSet<String> = BTreeSet::new();
    let mut after = Vec::new();
    let mut scan = || -> Result<(), AuditError> {
        loop {
            let rows = store.others(of.issuer, known, &after, page)?;
            let more = rows.len() >= page;
            after = rows.last().map_or(Vec::new(), |r| r.id_sha256.to_vec());
            for row in rows {
                let id = row.id_sha256;
                match end_unlisted_one(store, &reader, of, row, &mut withdrawn)? {
                    Unlisted::Ended { live, why } => {
                        *sessions += usize::from(live);
                        refused.extend(why.map(|e| (id, e)));
                    }
                    Unlisted::Another => {}
                    Unlisted::Stays(e) => {
                        let first = stays
                            .take()
                            .filter(|s| !is_withdrawn(s) || is_withdrawn(&e));
                        stays = first.or(Some(e));
                    }
                }
            }
            if !more {
                return Ok(());
            }
        }
    };
    let done = scan();
    if let Some((_, e)) = refused.first() {
        let ids: Vec<String> = refused.iter().map(|(id, _)| hex::encode(id)).collect();
        tracing::warn!(
            error = %e,
            ended = ids.len(),
            sessions = ?&ids[..ids.len().min(LOGGED_SESSIONS)],
            "console sessions whose stored values are refused were ended with the sessions of an \
             account: nobody could use them, and they do not say whose they were"
        );
    }
    done?;
    stays.map_or(Ok(()), Err)
}

/// Whether `e` is a key that was withdrawn, for which trying again does not help.
fn is_withdrawn(e: &AuditError) -> bool {
    matches!(
        e,
        AuditError::Sealing {
            kind: SealingFault::Withdrawn,
            ..
        }
    )
}

/// What [`end_unlisted`] did with one session.
enum Unlisted {
    /// It is deleted: whether it was live, and why it was refused if it was.
    Ended { live: bool, why: Option<AuditError> },
    /// It is another account's, or it is gone.
    Another,
    /// It is there, and it is not known whose it is.
    Stays(AuditError),
}

/// [`end_unlisted`] for the session of `row`. `withdrawn` are the data keys that were found
/// withdrawn: the key service is asked for each of them once, not for each of its sessions.
///
/// # Errors
///
/// A fault of the store.
fn end_unlisted_one(
    store: &impl SessionRows,
    reader: &ValueReader<'_>,
    of: Ending<'_>,
    mut row: StoredSession,
    withdrawn: &mut BTreeSet<String>,
) -> Result<Unlisted, AuditError> {
    let id = row.id_sha256;
    for _ in 0..LOOKS {
        let live = !row.ended(of.limits, of.now);
        let mut why = None;
        if live {
            let dek = ValueEnvelope::parse(&row.cells.display).map(|e| e.dek().to_owned());
            if dek.as_ref().is_ok_and(|dek| withdrawn.contains(dek)) {
                return Ok(Unlisted::Stays(AuditError::Sealing {
                    kind: SealingFault::Withdrawn,
                    detail: "the data key of a console session".into(),
                }));
            }
            match reader.console_subject(&id, &row.cells) {
                Ok(subject) if subject == of.subject => {}
                Ok(_) => return Ok(Unlisted::Another),
                Err(
                    e @ AuditError::Sealing {
                        kind: SealingFault::Refused | SealingFault::KeyRefused,
                        ..
                    },
                ) => why = Some(e),
                Err(e @ AuditError::Sealing { kind, .. }) => {
                    if kind == SealingFault::Withdrawn {
                        withdrawn.extend(dek);
                    }
                    return Ok(Unlisted::Stays(e));
                }
                Err(e) => return Err(e),
            }
        }
        // What was opened, or that it had ended, must still be so in the transaction.
        let still = |now: &StoredSession| {
            if live {
                now.cells.display == row.cells.display && now.cells.subject == row.cells.subject
            } else {
                now.ended(of.limits, of.now)
            }
        };
        match store.end_if(&id, &still)? {
            EndIf::Ended => return Ok(Unlisted::Ended { live, why }),
            EndIf::Gone => return Ok(Unlisted::Another),
            EndIf::Other(changed) => row = *changed,
        }
    }
    Ok(Unlisted::Stays(kept_changing()))
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use serde_json::{json, Map};

    use super::*;
    use crate::value_seal::testing::{Call, TestSealing};
    use crate::value_seal::ValueSealing;

    const NOW: i64 = 1_800_000_000;
    const ID: [u8; 32] = [7; 32];
    const LIMITS: ConsoleLimits = ConsoleLimits {
        idle_seconds: 900,
        touch_every_seconds: 60,
        clock_step_seconds: 60,
        max_sessions: 50,
        max_sessions_per_subject: 3,
        max_pending_logins: 50,
        max_pending_logins_per_client: 50,
    };

    /// One stored session of an encrypted platform, last used so long ago that it has ended
    /// until its use by another node, which comes after the first read of its row, is stored.
    struct UsedElsewhere {
        keys: TestSealing,
        cells: ConsoleCells,
        reads: Cell<usize>,
    }

    impl UsedElsewhere {
        fn new() -> Self {
            let keys = TestSealing::default();
            let ready = Ready::of_platform(keys.platform()).unwrap();
            let claims = Map::from_iter([("groups".to_owned(), json!(["admins"]))]);
            let cells = ready
                .writer()
                .console_session(&ID, "alice", "Alice", &claims)
                .unwrap();
            Self {
                keys,
                cells,
                reads: Cell::new(0),
            }
        }

        fn stored(&self, last_seen: i64) -> StoredSession {
            StoredSession {
                id_sha256: ID,
                issuer: "https://idp.example".into(),
                role: "admin".into(),
                csrf_sha256: [8; 32],
                auth_time: None,
                acr: None,
                created_at: NOW - 3600,
                last_seen,
                expires_at: NOW + 3600,
                external_id: None,
                client_id: None,
                cells: self.cells.clone(),
            }
        }
    }

    impl SessionRows for UsedElsewhere {
        fn seals(&self) -> bool {
            true
        }
        fn values(&self) -> Result<TenantValues, AuditError> {
            TenantValues::of_platform(self.keys.platform(), || Ok(true))
        }
        fn ready(&self) -> Result<Ready, AuditError> {
            Ready::of_platform(self.keys.platform())
        }
        fn row(&self, _: &[u8; 32]) -> Result<Option<StoredSession>, AuditError> {
            let ended = self.reads.replace(self.reads.get() + 1) == 0;
            let last_seen = if ended {
                NOW - LIMITS.idle_seconds
            } else {
                NOW - LIMITS.touch_every_seconds
            };
            Ok(Some(self.stored(last_seen)))
        }
        fn others(
            &self,
            _: &str,
            _: &[String],
            _: &[u8],
            _: usize,
        ) -> Result<Vec<StoredSession>, AuditError> {
            unreachable!("only the end of an account's sessions reads them")
        }
        fn end_if(
            &self,
            _: &[u8; 32],
            _: &dyn Fn(&StoredSession) -> bool,
        ) -> Result<EndIf, AuditError> {
            unreachable!("only the end of an account's sessions does this")
        }
    }

    /// A session that had ended when its row was read and is live when the transaction reads it
    /// was not opened: the transaction must not take it for ended, or for one that is known, and
    /// it is looked at again.
    #[test]
    fn a_session_found_live_after_it_was_read_as_ended_is_opened_again() {
        let store = UsedElsewhere::new();
        let live = || store.stored(NOW - LIMITS.touch_every_seconds);
        let found = Known::Opened(None).judge(live(), &LIMITS, NOW).unwrap();
        assert!(matches!(found, Found::Changed));

        let mut runs = 0;
        let got = touch(&store, &ID, &LIMITS, NOW, |known| {
            runs += 1;
            Ok(match known.judge(live(), &LIMITS, NOW)? {
                Found::Live(s) => Some(Some(*s)),
                Found::Ended => Some(None),
                Found::Changed => None,
            })
        });
        let got = got.unwrap().expect("the session is live");
        assert_eq!((got.subject.as_str(), runs), ("alice", 2));
        assert_eq!(store.reads.get(), 2);

        store.reads.set(0);
        let claims = Map::new();
        let up = StepUpRequest {
            issuer: "https://idp.example",
            subject: "alice",
            auth_time: NOW,
            acr: None,
            grant: Some((&claims, "admin")),
        };
        let mut cells = Vec::new();
        let got = step_up(&store, &ID, &up, &LIMITS, NOW, |known, cell| {
            cells.push(cell.is_some());
            Ok(match known.judge(live(), &LIMITS, NOW)? {
                Found::Live(_) => Some(StepUp::NoRole),
                Found::Ended => Some(StepUp::Gone),
                Found::Changed => None,
            })
        });
        assert!(matches!(got, Ok(StepUp::NoRole)), "{got:?}");
        assert_eq!(
            cells,
            [false, true],
            "the new claims are sealed once it is open"
        );
    }

    const ISSUER: &str = "https://idp.example";

    /// The sessions of an encrypted platform in memory, by the digest of their id, and what the
    /// end of an account's sessions asked of its keys.
    struct Table {
        keys: TestSealing,
        rows: Mutex<Vec<StoredSession>>,
        opens: Arc<Mutex<usize>>,
    }

    impl Table {
        /// A session of each of `subjects`, stored under the first index key, `ix-1`.
        fn new(subjects: &[&str]) -> Self {
            let keys = TestSealing::default();
            let ready = Ready::of_platform(keys.platform()).unwrap();
            let rows = (1..).zip(subjects).map(|(n, subject)| {
                let id = [n; 32];
                let cells = ready
                    .writer()
                    .console_session(&id, subject, "a name", &Map::new());
                StoredSession {
                    id_sha256: id,
                    issuer: ISSUER.into(),
                    role: "admin".into(),
                    csrf_sha256: [8; 32],
                    auth_time: None,
                    acr: None,
                    created_at: NOW,
                    last_seen: NOW,
                    expires_at: NOW + 3600,
                    external_id: None,
                    client_id: None,
                    cells: cells.unwrap(),
                }
            });
            Self {
                rows: Mutex::new(rows.collect()),
                opens: Arc::default(),
                keys,
            }
        }

        /// Count each open of a session, and answer it with `fault` if there is one.
        fn opened_with(self, fault: Option<SealingFault>) -> Self {
            let opens = self.opens.clone();
            self.keys.on_call(move |_, call| match (call, fault) {
                (Call::Open(..), fault) => {
                    *opens.lock().unwrap() += 1;
                    fault.map_or(Ok(()), |kind| {
                        Err(AuditError::Sealing {
                            kind,
                            detail: "a test".into(),
                        })
                    })
                }
                _ => Ok(()),
            });
            self
        }

        fn break_first_key(&self, fault: Option<SealingFault>) {
            self.keys.sealer(PLATFORM).break_index("ix-1", fault);
        }

        /// End the sessions of `alice`, `pass` first told of each pass.
        fn end(&self, max: usize, mut pass: impl FnMut()) -> Result<ConsoleRevoke, AuditError> {
            let of = Ending {
                issuer: ISSUER,
                subject: "alice",
                limits: &ConsoleLimits {
                    max_sessions: max,
                    ..LIMITS
                },
                now: NOW,
            };
            end_account(self, of, |forms, _| {
                pass();
                let mut rows = self.rows.lock().unwrap();
                let before = rows.len();
                rows.retain(|r| !forms.contains(&r.cells.subject));
                Ok(ConsoleRevoke {
                    sessions: before - rows.len(),
                    sign_ins: 1,
                })
            })
        }

        fn left(&self) -> Vec<u8> {
            let rows = self.rows.lock().unwrap();
            rows.iter().map(|r| r.id_sha256[0]).collect()
        }

        fn opens(&self) -> usize {
            *self.opens.lock().unwrap()
        }
    }

    impl SessionRows for Table {
        fn seals(&self) -> bool {
            true
        }
        fn values(&self) -> Result<TenantValues, AuditError> {
            TenantValues::of_platform(self.keys.platform(), || Ok(true))
        }
        fn ready(&self) -> Result<Ready, AuditError> {
            Ready::of_platform(self.keys.platform())
        }
        fn row(&self, id: &[u8; 32]) -> Result<Option<StoredSession>, AuditError> {
            let rows = self.rows.lock().unwrap();
            Ok(rows.iter().find(|r| r.id_sha256 == *id).cloned())
        }
        fn others(
            &self,
            issuer: &str,
            known: &[String],
            after: &[u8],
            max: usize,
        ) -> Result<Vec<StoredSession>, AuditError> {
            let rows = self.rows.lock().unwrap();
            let of = rows.iter().filter(|r| {
                r.issuer == issuer
                    && r.id_sha256.as_slice() > after
                    && !known.contains(&r.cells.subject)
            });
            Ok(of.take(max).cloned().collect())
        }
        fn end_if(
            &self,
            id: &[u8; 32],
            still: &dyn Fn(&StoredSession) -> bool,
        ) -> Result<EndIf, AuditError> {
            let mut rows = self.rows.lock().unwrap();
            let Some(i) = rows.iter().position(|r| r.id_sha256 == *id) else {
                return Ok(EndIf::Gone);
            };
            if !still(&rows[i]) {
                return Ok(EndIf::Other(Box::new(rows[i].clone())));
            }
            rows.remove(i);
            Ok(EndIf::Ended)
        }
    }

    /// The sessions under an index key that cannot be used are all looked at, however few of them
    /// one read gives, and only those of the account are ended.
    #[test]
    fn every_session_is_looked_at_when_an_index_key_cannot_be_used() {
        for page in [0, 1, 2, 5, 50] {
            let t = Table::new(&["bob", "alice", "bob", "alice", "alice"]).opened_with(None);
            t.break_first_key(Some(SealingFault::Refused));
            let done = t.end(page, || {}).unwrap();
            assert_eq!((done.sessions, done.sign_ins), (3, 1), "{page}");
            assert_eq!(t.left(), [1, 3], "{page}");
            assert_eq!(t.opens(), 5, "{page}");
        }
    }

    /// A key that gave its tag before it was lost has no session that was missed, and one that
    /// comes back gets a pass of its own: nothing is opened for either.
    #[test]
    fn a_key_whose_tag_was_had_once_is_not_missing() {
        let t = Table::new(&["bob", "alice"]).opened_with(None);
        let mut passes = 0;
        let done = t.end(50, || {
            passes += 1;
            t.break_first_key(Some(SealingFault::Unavailable));
        });
        assert_eq!(done.unwrap().sessions, 1);
        assert_eq!((passes, t.opens(), t.left()), (1, 0, vec![1]));

        let t = Table::new(&["bob", "alice"]).opened_with(None);
        t.break_first_key(Some(SealingFault::Unavailable));
        let mut passes = 0;
        let done = t.end(50, || {
            passes += 1;
            t.break_first_key(None);
        });
        assert_eq!(done.unwrap().sessions, 1);
        assert_eq!((passes, t.opens(), t.left()), (2, 0, vec![1]));
    }

    /// While the data key cannot be had the sessions stay, and the error says so with what was
    /// done. The key service is asked once for a key that was withdrawn, not for each session.
    #[test]
    fn sessions_that_cannot_be_opened_stay_and_are_no_success() {
        for (fault, asked) in [(SealingFault::Unavailable, 3), (SealingFault::Withdrawn, 1)] {
            let t = Table::new(&["bob", "alice", "alice"]).opened_with(Some(fault));
            t.break_first_key(Some(fault));
            match t.end(2, || {}) {
                Err(AuditError::SessionsEndedInPart { ended, error }) => {
                    assert_eq!((ended.sessions, ended.sign_ins), (0, 1));
                    let kind = match *error {
                        AuditError::Sealing { kind, .. } => kind,
                        e => panic!("{e}"),
                    };
                    assert_eq!(kind, fault);
                }
                other => panic!("{other:?}"),
            }
            assert_eq!((t.opens(), t.left()), (asked, vec![1, 2, 3]));
        }
    }

    /// Of a session that may open later and one whose key was withdrawn, the error is that of the
    /// first, whichever is read first: the same call can help.
    #[test]
    fn a_session_that_may_open_later_gives_the_error() {
        let faults = [SealingFault::Unavailable, SealingFault::Withdrawn];
        for turn in 0..2 {
            let t = Table::new(&["alice", "alice"]);
            // The second session names another data key, so that both are asked for.
            for row in t.rows.lock().unwrap().iter_mut().skip(1) {
                row.cells.display = row.cells.display.replace("dek-1", "dek-2");
            }
            t.break_first_key(Some(SealingFault::Refused));
            let opens = Mutex::new(turn);
            t.keys.on_call(move |_, call| match call {
                Call::Open(..) => {
                    let mut n = opens.lock().unwrap();
                    *n += 1;
                    Err(AuditError::Sealing {
                        kind: faults[*n % 2],
                        detail: "a test".into(),
                    })
                }
                _ => Ok(()),
            });
            match t.end(50, || {}) {
                Err(AuditError::SessionsEndedInPart { error, .. }) => assert!(
                    matches!(
                        *error,
                        AuditError::Sealing {
                            kind: SealingFault::Unavailable,
                            ..
                        }
                    ),
                    "{turn}: {error}"
                ),
                other => panic!("{other:?}"),
            }
        }
    }

    /// A first pass that failed, but may have been committed, did not leave everything as it was
    /// as far as anyone knows: the error says so. One that was not committed changed nothing.
    #[test]
    fn a_first_pass_that_may_stand_is_an_end_in_part() {
        for may_stand in [true, false] {
            let t = Table::new(&["alice"]);
            let of = Ending {
                issuer: ISSUER,
                subject: "alice",
                limits: &LIMITS,
                now: NOW,
            };
            let got = end_account(&t, of, |_, stands| {
                stands.set(may_stand);
                Err(AuditError::Storage("a test".into()))
            });
            match got {
                Err(AuditError::SessionsEndedInPart { ended, error }) if may_stand => {
                    assert_eq!(ended, ConsoleRevoke::default());
                    assert!(matches!(*error, AuditError::Storage(_)), "{error}");
                }
                Err(AuditError::Storage(_)) if !may_stand => {}
                other => panic!("{may_stand}: {other:?}"),
            }
        }
    }
}

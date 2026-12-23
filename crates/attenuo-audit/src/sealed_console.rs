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
//! With no sealer a row is decoded inside the transaction, as it was before customer keys.

use std::cell::RefCell;
use std::collections::BTreeSet;

use attenuo_core::tenant::PLATFORM;

use crate::console::{
    ConsoleLimits, ConsoleRevoke, ConsoleSession, SessionPut, StepUp, StepUpRequest, StepUpUndo,
};
use crate::error::{AuditError, SealingFault};
use crate::seal::TagField;
use crate::sealed_rows::{with_ready, Ready, TenantValues, READS_OF_THE_KEYS};
use crate::value_seal::{ConsoleCells, ConsoleContent, ValueReader, ValueWriter};

/// A row of `console_sessions` as stored: its clear columns decoded, the others as they are.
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
/// ended; `None` when it is not the one it was told of. On an encrypted platform the session
/// is opened first, so one that does not open is refused with nothing written, and the
/// transaction runs only when there is something to write.
pub(crate) fn touch(
    store: &impl SessionRows,
    id_sha256: &[u8; 32],
    limits: &ConsoleLimits,
    now: i64,
    mut once: impl FnMut(&Known) -> Result<Option<Option<ConsoleSession>>, AuditError>,
) -> Result<Option<ConsoleSession>, AuditError> {
    if !store.seals() {
        return once(&Known::Clear)?.ok_or_else(kept_changing);
    }
    for _ in 0..LOOKS {
        let Some(row) = store.row(id_sha256)? else {
            return Ok(None);
        };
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

/// End every session of the account whose subject is `subject`. `pass` is one transaction,
/// given forms of the subject: it deletes every sign-in in progress, then the account's
/// sessions stored under one of the forms.
///
/// A callback can commit a session tagged under an index key that is newer than the ones the
/// pass knows, just before the pass cancels the sign-ins. So the keys are read again after each
/// pass, and another follows for the new ones, until there is none. An index key is in the
/// audit chain before anything is tagged under it, and a callback that did not commit before
/// the pass finds its sign-in gone, so none is missed.
///
/// # Errors
///
/// Of the first read of the keys, with nothing changed. Of anything after the first pass,
/// though what it ended stays ended: it is then logged, and the caller has to try again. It
/// never answers that all are ended when that is not known.
pub(crate) fn end_account(
    store: &impl SessionRows,
    subject: &str,
    mut pass: impl FnMut(&[String]) -> Result<ConsoleRevoke, AuditError>,
) -> Result<ConsoleRevoke, AuditError> {
    let values = store.values()?;
    let mut forms = Forms::new(subject);
    let mut new = forms.newer(&values)?;
    let mut out = ConsoleRevoke::default();
    let mut passed = false;
    let mut passes = || {
        for _ in 1..READS_OF_THE_KEYS {
            let done = pass(&new)?;
            passed = true;
            out.sessions += done.sessions;
            out.sign_ins += done.sign_ins;
            if !values.sealed() {
                return Ok(());
            }
            new = forms.newer(&values)?;
            if new.is_empty() {
                return Ok(());
            }
        }
        Err(keys_kept_changing())
    };
    let ended = passes();
    if let (Err(e), true) = (&ended, passed) {
        tracing::error!(
            error = %e,
            ended = out.sessions,
            sign_ins_cancelled = out.sign_ins,
            "ending the console sessions of an account did not finish: others of the account may \
             be live, and the audit log may have no record of it; end them again"
        );
    }
    ended.map(|()| out)
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use serde_json::{json, Map};

    use super::*;
    use crate::value_seal::testing::TestSealing;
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
}

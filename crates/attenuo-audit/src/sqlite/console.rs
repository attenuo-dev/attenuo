//! The `console_logins` and `console_sessions` tables: [`ConsoleSessionStore`] for
//! [`SqliteLeaseStore`] (schema version 12, and the columns of version 22). Every write is one
//! `BEGIN IMMEDIATE` transaction under the file's write gate, so the bounds checked in it hold
//! against every other writer of the file. See [`crate::console`] for what is stored and why, and [`crate::sealed_console`] for
//! how an encrypted platform's sessions are sealed, opened and looked up.

use attenuo_core::tenant::PLATFORM;
use rusqlite::{
    params, params_from_iter, Connection, OptionalExtension, Row, ToSql, Transaction,
    TransactionBehavior,
};

use super::console_accounts::SqliteRows;
use super::leases::SqliteLeaseStore;
use super::usize_to_i64;
use crate::console::{
    check_client, digest32, raised_auth_time, same_account, session_for, taken_client,
    taken_login_key, ConsoleLimits, ConsoleLogin, ConsolePrune, ConsoleRevoke, ConsoleSession,
    ConsoleSessionStore, LoginPut, SessionPut, StepUp, StepUpRequest, StepUpUndo, TAKEN_CLIENT,
};
use crate::console_accounts::{check_rule, AccountRule, JoinSettings, UnknownAccounts};
use crate::error::AuditError;
use crate::sealed_console::{self as sealed, EndIf, Ending, Found, SessionRows, StoredSession};
use crate::sealed_rows::{Ready, TenantValues};
use crate::value_seal::ConsoleCells;

/// The tables and their indexes, created by migration 12. Platform rows: no `tenant` column.
pub(super) const CONSOLE_SCHEMA: &str = "CREATE TABLE console_logins (
    state_sha256   BLOB    PRIMARY KEY CHECK (length(state_sha256) = 32),
    binding_sha256 BLOB    NOT NULL CHECK (length(binding_sha256) = 32),
    client         TEXT    NOT NULL,
    created_at     INTEGER NOT NULL,
    expires_at     INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX console_logins_client_idx ON console_logins(client, created_at);
CREATE INDEX console_logins_expiry_idx ON console_logins(expires_at);
CREATE TABLE console_sessions (
    id_sha256   BLOB    PRIMARY KEY CHECK (length(id_sha256) = 32),
    issuer      TEXT    NOT NULL,
    subject     TEXT    NOT NULL,
    display     TEXT    NOT NULL,
    claims      TEXT    NOT NULL,
    role        TEXT    NOT NULL,
    csrf_sha256 BLOB    NOT NULL CHECK (length(csrf_sha256) = 32),
    auth_time   INTEGER NULL,
    acr         TEXT    NULL,
    created_at  INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX console_sessions_subject_idx ON console_sessions(issuer, subject, last_seen);
CREATE INDEX console_sessions_seen_idx ON console_sessions(last_seen);
CREATE INDEX console_sessions_expiry_idx ON console_sessions(expires_at);";

/// A sign-in that cannot be completed at `?1` (`now`), `?2` being `now + clock_step`.
const LOGIN_ENDED: &str = "(expires_at <= ?1 OR created_at > ?2)";

const SESSION_COLUMNS: &str = "id_sha256, issuer, subject, display, claims, role, csrf_sha256, \
    auth_time, acr, created_at, last_seen, expires_at, external_id, client_id";

fn session_row(r: &Row<'_>) -> Result<StoredSession, AuditError> {
    let id: Vec<u8> = r.get(0)?;
    let csrf: Vec<u8> = r.get(6)?;
    Ok(StoredSession {
        id_sha256: digest32(&id, "session id")?,
        issuer: r.get(1)?,
        cells: ConsoleCells {
            subject: r.get(2)?,
            display: r.get(3)?,
            claims: r.get(4)?,
        },
        role: r.get(5)?,
        csrf_sha256: digest32(&csrf, "CSRF token")?,
        auth_time: r.get(7)?,
        acr: r.get(8)?,
        created_at: r.get(9)?,
        last_seen: r.get(10)?,
        expires_at: r.get(11)?,
        external_id: r.get(12)?,
        client_id: r.get(13)?,
    })
}

/// The row of `id_sha256`, as stored.
fn session_in(
    conn: &Connection,
    id_sha256: &[u8; 32],
) -> Result<Option<StoredSession>, AuditError> {
    conn.query_row(
        &format!("SELECT {SESSION_COLUMNS} FROM console_sessions WHERE id_sha256 = ?1"),
        params![id_sha256.as_slice()],
        |r| Ok(session_row(r)),
    )
    .optional()?
    .transpose()
}

/// An account, by its issuer and every form its subject has in the rows: the subject itself,
/// or its tag under each index key.
struct Account<'a> {
    issuer: &'a str,
    subjects: &'a [String],
}

impl Account<'_> {
    /// The condition of the account's rows. Its parameters are the first of the statement
    /// ([`params`](Self::params)).
    fn condition(&self) -> String {
        if self.subjects.len() == 1 {
            return "issuer = ?1 AND subject = ?2".into();
        }
        let forms: Vec<String> = (0..self.subjects.len())
            .map(|i| format!("?{}", i + 2))
            .collect();
        format!("issuer = ?1 AND subject IN ({})", forms.join(", "))
    }

    /// The number of the statement's first parameter after the account's.
    fn next(&self) -> usize {
        self.subjects.len() + 2
    }

    fn params<'p>(&'p self, more: &[&'p dyn ToSql]) -> Vec<&'p dyn ToSql> {
        let mut out: Vec<&dyn ToSql> = vec![&self.issuer];
        out.extend(self.subjects.iter().map(|s| s as &dyn ToSql));
        out.extend(more);
        out
    }

    /// How many sessions it has.
    fn count(&self, tx: &Transaction<'_>) -> Result<i64, AuditError> {
        count(
            tx,
            &format!(
                "SELECT count(*) FROM console_sessions WHERE {}",
                self.condition()
            ),
            params_from_iter(self.params(&[])),
        )
    }

    /// Delete its `n` least recently used sessions.
    fn end_oldest(&self, tx: &Transaction<'_>, n: i64) -> Result<usize, AuditError> {
        Ok(tx.execute(
            &format!(
                "DELETE FROM console_sessions WHERE id_sha256 IN (SELECT id_sha256 FROM \
                 console_sessions WHERE {} \
                 ORDER BY last_seen, created_at, id_sha256 LIMIT ?{})",
                self.condition(),
                self.next()
            ),
            params_from_iter(self.params(&[&n])),
        )?)
    }

    /// Delete its sessions beyond the `per` most recently used, never `keep`.
    fn trim(&self, tx: &Transaction<'_>, per: i64, keep: &[u8; 32]) -> Result<usize, AuditError> {
        let over = self.count(tx)? - per;
        if over <= 0 {
            return Ok(0);
        }
        let next = self.next();
        Ok(tx.execute(
            &format!(
                "DELETE FROM console_sessions WHERE id_sha256 IN (SELECT id_sha256 FROM \
                 console_sessions WHERE {} AND id_sha256 <> ?{next} \
                 ORDER BY last_seen, created_at, id_sha256 LIMIT ?{})",
                self.condition(),
                next + 1
            ),
            params_from_iter(self.params(&[&keep.as_slice(), &over])),
        )?)
    }
}

/// Delete the sessions that ended at `now`, at most `max` of them (oldest `last_seen` first).
fn delete_ended_sessions(
    tx: &Transaction<'_>,
    limits: &ConsoleLimits,
    now: i64,
    max: i64,
) -> Result<usize, AuditError> {
    let (idle, step) = limits.cutoffs(now);
    Ok(tx.execute(
        "DELETE FROM console_sessions WHERE id_sha256 IN (SELECT id_sha256 FROM \
         console_sessions WHERE expires_at <= ?1 OR last_seen <= ?2 OR last_seen > ?3 \
         ORDER BY last_seen, id_sha256 LIMIT ?4)",
        params![now, idle, step, max],
    )?)
}

/// Delete the sign-ins that ended at `now`, at most `max` of them (soonest end first).
fn delete_ended_logins(
    tx: &Transaction<'_>,
    limits: &ConsoleLimits,
    now: i64,
    max: i64,
) -> Result<usize, AuditError> {
    let (_, step) = limits.cutoffs(now);
    Ok(tx.execute(
        &format!(
            "DELETE FROM console_logins WHERE state_sha256 IN (SELECT state_sha256 FROM \
             console_logins WHERE {LOGIN_ENDED} ORDER BY expires_at, state_sha256 LIMIT ?3)"
        ),
        params![now, step, max],
    )?)
}

fn count(tx: &Transaction<'_>, sql: &str, p: impl rusqlite::Params) -> Result<i64, AuditError> {
    Ok(tx.query_row(sql, p, |r| r.get(0))?)
}

/// Delete the sign-in taken from `login_state`; the change counter when it started, or `None`
/// when it was not there.
fn delete_taken(tx: &Transaction<'_>, login_state: &[u8; 32]) -> Result<Option<i64>, AuditError> {
    Ok(tx
        .query_row(
            "DELETE FROM console_logins WHERE state_sha256 = ?1 RETURNING started_at_change",
            params![taken_login_key(login_state).as_slice()],
            |r| r.get(0),
        )
        .optional()?)
}

/// Delete every sign-in in progress, mark every group and delete every session; how many
/// sign-ins and how many live sessions there were.
fn end_everything(
    tx: &Transaction<'_>,
    limits: &ConsoleLimits,
    now: i64,
) -> Result<ConsoleRevoke, AuditError> {
    let (idle, step) = limits.cutoffs(now);
    let live = count(
        tx,
        "SELECT count(*) FROM console_sessions WHERE expires_at > ?1 AND last_seen > ?2 \
         AND last_seen <= ?3",
        params![now, idle, step],
    )?;
    let (_, sign_ins) = delete_everything(tx)?;
    Ok(ConsoleRevoke {
        sessions: usize::try_from(live).unwrap_or(0),
        sign_ins,
    })
}

/// The writes of [`end_everything`]: how many sessions, those that had run out included, and
/// how many sign-ins were deleted.
pub(super) fn delete_everything(tx: &Transaction<'_>) -> Result<(usize, usize), AuditError> {
    let sign_ins = tx.execute("DELETE FROM console_logins", [])?;
    tx.execute(
        "UPDATE console_groups SET incomplete = 1 WHERE incomplete = 0",
        [],
    )?;
    let sessions = tx.execute("DELETE FROM console_sessions", [])?;
    Ok((sessions, sign_ins))
}

/// The create of [`ConsoleSessionStore::console_create_session`] in `tx`, not committed.
/// `subjects` are the forms the account's subject has in the rows.
fn create_in(
    tx: &Transaction<'_>,
    session: &ConsoleSession,
    cells: &ConsoleCells,
    subjects: &[String],
    limits: &ConsoleLimits,
    now: i64,
) -> Result<SessionPut, AuditError> {
    delete_ended_sessions(tx, limits, now, i64::MAX)?;
    let per = usize_to_i64(limits.max_sessions_per_subject.max(1));
    let account = Account {
        issuer: &session.issuer,
        subjects,
    };
    let mine = account.count(tx)?;
    let mut ended = 0;
    if mine >= per {
        ended = account.end_oldest(tx, mine - per + 1)?;
    }
    let all = count(tx, "SELECT count(*) FROM console_sessions", [])?;
    if all >= usize_to_i64(limits.max_sessions) {
        return Ok(SessionPut::Full);
    }
    tx.execute(
        &format!(
            "INSERT INTO console_sessions ({SESSION_COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, \
             ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)"
        ),
        params![
            session.id_sha256.as_slice(),
            session.issuer,
            cells.subject,
            cells.display,
            cells.claims,
            session.role,
            session.csrf_sha256.as_slice(),
            session.auth_time,
            session.acr,
            session.created_at,
            session.last_seen,
            session.expires_at,
            session.external_id,
            session.client_id
        ],
    )?;
    Ok(SessionPut::Created { ended })
}

/// The stored join settings; a missing row and a row without them are the same.
fn stored_join_settings(tx: &Transaction<'_>) -> Result<Option<JoinSettings>, AuditError> {
    let row: Option<(String, String, String, String)> = tx
        .query_row(
            "SELECT issuer, client_id, join_claim, unknown_accounts FROM console_scim_state \
             WHERE issuer IS NOT NULL",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    row.map(|(issuer, client_id, join_claim, unknown)| {
        Ok(JoinSettings {
            issuer,
            client_id,
            join_claim,
            unknown_accounts: UnknownAccounts::from_text(&unknown)?,
        })
    })
    .transpose()
}

impl SessionRows for SqliteLeaseStore {
    fn seals(&self) -> bool {
        self.sealing.platform().is_some()
    }

    fn values(&self) -> Result<TenantValues, AuditError> {
        TenantValues::of_platform(self.sealing.platform(), || {
            Ok(self.sealed_since_of(PLATFORM)?.is_some())
        })
    }

    fn ready(&self) -> Result<Ready, AuditError> {
        Ready::of_platform(self.sealing.platform())
    }

    fn row(&self, id_sha256: &[u8; 32]) -> Result<Option<StoredSession>, AuditError> {
        session_in(&*self.conn.lock()?, id_sha256)
    }

    fn others(
        &self,
        issuer: &str,
        known: &[String],
        after: &[u8],
        max: usize,
    ) -> Result<Vec<StoredSession>, AuditError> {
        let max = usize_to_i64(max);
        let known_at: Vec<String> = (0..known.len()).map(|i| format!("?{}", i + 4)).collect();
        let mut p: Vec<&dyn ToSql> = vec![&issuer, &after, &max];
        p.extend(known.iter().map(|k| k as &dyn ToSql));
        let conn = self.conn.lock()?;
        let mut stmt = conn.prepare(&format!(
            "SELECT {SESSION_COLUMNS} FROM console_sessions WHERE issuer = ?1 \
             AND id_sha256 > ?2 AND subject NOT IN ({}) ORDER BY id_sha256 LIMIT ?3",
            known_at.join(", ")
        ))?;
        let mut rows = stmt.query(params_from_iter(p))?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            out.push(session_row(r)?);
        }
        Ok(out)
    }

    fn end_if(
        &self,
        id_sha256: &[u8; 32],
        still: &dyn Fn(&StoredSession) -> bool,
    ) -> Result<EndIf, AuditError> {
        let _gate = self.gate.hold();
        let mut conn = self.conn.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(row) = session_in(&tx, id_sha256)? else {
            return Ok(EndIf::Gone);
        };
        if !still(&row) {
            return Ok(EndIf::Other(Box::new(row)));
        }
        tx.execute(
            "DELETE FROM console_sessions WHERE id_sha256 = ?1",
            params![id_sha256.as_slice()],
        )?;
        tx.commit()?;
        Ok(EndIf::Ended)
    }
}

impl SqliteLeaseStore {
    /// Run `f`, one transaction that makes `session` ([`create_in`]), and commit it unless
    /// there is no room or no sign-in for it.
    fn create(
        &self,
        session: &ConsoleSession,
        limits: &ConsoleLimits,
        mut f: impl FnMut(&Transaction<'_>, &ConsoleCells, &[String]) -> Result<SessionPut, AuditError>,
    ) -> Result<SessionPut, AuditError> {
        sealed::create(
            self,
            session,
            |cells, subjects| {
                let _gate = self.gate.hold();
                let mut conn = self.conn.lock()?;
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let put = f(&tx, cells, subjects)?;
                // Full, or the sign-in is gone: dropping `tx` rolls back, nothing changed. A
                // sign-in that the account rule refused is used up.
                if !matches!(put, SessionPut::Full | SessionPut::SignInGone) {
                    tx.commit()?;
                }
                Ok(put)
            },
            |subjects| {
                let _gate = self.gate.hold();
                let mut conn = self.conn.lock()?;
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let account = Account {
                    issuer: &session.issuer,
                    subjects,
                };
                let per = usize_to_i64(limits.max_sessions_per_subject.max(1));
                let ended = account.trim(&tx, per, &session.id_sha256)?;
                tx.commit()?;
                Ok(ended)
            },
        )
    }
}

impl ConsoleSessionStore for SqliteLeaseStore {
    fn console_put_login(
        &self,
        login: &ConsoleLogin,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<LoginPut, AuditError> {
        check_client(&login.client)?;
        let _gate = self.gate.hold();
        let mut conn = self.conn.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // The table never holds more than the cap (and a few the cap was lowered under), so
        // deleting every sign-in that ended is bounded by it.
        delete_ended_logins(&tx, limits, now, i64::MAX)?;
        let per = usize_to_i64(limits.max_pending_logins_per_client.max(1));
        // The client's taken sign-ins count, and never go.
        let over = count(
            &tx,
            "SELECT count(*) FROM console_logins WHERE client IN (?1, ?2)",
            params![login.client, taken_client(&login.client)],
        )? - per
            + 1;
        let mut displaced = 0;
        if over > 0 {
            displaced += tx.execute(
                "DELETE FROM console_logins WHERE state_sha256 IN (SELECT state_sha256 FROM \
                 console_logins WHERE client = ?1 ORDER BY created_at, state_sha256 LIMIT ?2)",
                params![login.client, over],
            )?;
            if usize_to_i64(displaced) < over {
                // Only taken sign-ins of the client are left: dropping `tx` rolls back.
                return Ok(LoginPut::Full);
            }
        }
        let max = usize_to_i64(limits.max_pending_logins.max(1));
        loop {
            let all = count(&tx, "SELECT count(*) FROM console_logins", [])?;
            if all < max {
                break;
            }
            // The oldest sign-in not yet taken of the client that holds the most, its taken ones
            // counted (ties: the client whose oldest not taken is oldest, then by name). Taken
            // ones count, never go.
            let n = tx.execute(
                "DELETE FROM console_logins WHERE state_sha256 = (SELECT state_sha256 FROM \
                 console_logins WHERE client = (SELECT o.client FROM console_logins o \
                 WHERE substr(o.client, 1, length(?1)) <> ?1 GROUP BY o.client \
                 ORDER BY count(*) + (SELECT count(*) FROM console_logins t \
                 WHERE t.client = ?1 || ' ' || o.client) DESC, min(o.created_at), o.client \
                 LIMIT 1) ORDER BY created_at, state_sha256 LIMIT 1)",
                params![TAKEN_CLIENT],
            )?;
            if n == 0 {
                // Only taken sign-ins are left: dropping `tx` rolls back, nothing changed.
                return Ok(LoginPut::Full);
            }
            displaced += n;
        }
        // The change counter of this moment: 0 while nobody was ever signed out by an account.
        tx.execute(
            "INSERT INTO console_logins (state_sha256, binding_sha256, client, created_at, \
             expires_at, started_at_change) VALUES (?1, ?2, ?3, ?4, ?5, \
             COALESCE((SELECT change_counter FROM console_scim_state), 0))",
            params![
                login.state_sha256.as_slice(),
                login.binding_sha256.as_slice(),
                login.client,
                login.created_at,
                login.expires_at
            ],
        )?;
        tx.commit()?;
        Ok(LoginPut::Kept { displaced })
    }

    fn console_take_login(
        &self,
        state_sha256: &[u8; 32],
        binding_sha256: &[u8; 32],
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<Option<ConsoleLogin>, AuditError> {
        let _gate = self.gate.hold();
        let mut conn = self.conn.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Read, then moved in the same transaction: the file's writers are serial.
        let found = tx
            .query_row(
                "SELECT client, created_at, expires_at FROM console_logins \
                 WHERE state_sha256 = ?1 AND binding_sha256 = ?2",
                params![state_sha256.as_slice(), binding_sha256.as_slice()],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()?;
        let Some((client, created_at, expires_at)) = found else {
            return Ok(None);
        };
        let l = ConsoleLogin {
            state_sha256: *state_sha256,
            binding_sha256: *binding_sha256,
            client,
            created_at,
            expires_at,
        };
        if !limits.login_live(&l, now) {
            tx.execute(
                "DELETE FROM console_logins WHERE state_sha256 = ?1",
                params![state_sha256.as_slice()],
            )?;
            tx.commit()?;
            return Ok(None);
        }
        tx.execute(
            "UPDATE console_logins SET state_sha256 = ?2, client = ?3 WHERE state_sha256 = ?1",
            params![
                state_sha256.as_slice(),
                taken_login_key(state_sha256).as_slice(),
                taken_client(&l.client)
            ],
        )?;
        tx.commit()?;
        Ok(Some(l))
    }

    fn console_drop_taken_login(&self, state_sha256: &[u8; 32]) -> Result<bool, AuditError> {
        let _gate = self.gate.hold();
        let conn = self.conn.lock()?;
        let n = conn.execute(
            "DELETE FROM console_logins WHERE state_sha256 = ?1",
            params![taken_login_key(state_sha256).as_slice()],
        )?;
        Ok(n > 0)
    }

    fn console_create_session(
        &self,
        session: &ConsoleSession,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<SessionPut, AuditError> {
        self.create(session, limits, |tx, cells, subjects| {
            create_in(tx, session, cells, subjects, limits, now)
        })
    }

    fn console_finish_sign_in(
        &self,
        login_state: &[u8; 32],
        session: &ConsoleSession,
        rule: Option<&AccountRule<'_>>,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<SessionPut, AuditError> {
        let session = &session_for(session, rule);
        self.create(session, limits, |tx, cells, subjects| {
            let Some(started) = delete_taken(tx, login_state)? else {
                return Ok(SessionPut::SignInGone);
            };
            if let Some(refusal) =
                check_rule(&mut SqliteRows(tx), &session.issuer, rule, Some(started))?
            {
                return Ok(refusal.into());
            }
            create_in(tx, session, cells, subjects, limits, now)
        })
    }

    fn console_touch_session(
        &self,
        id_sha256: &[u8; 32],
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<Option<ConsoleSession>, AuditError> {
        sealed::touch(self, id_sha256, limits, now, |known| {
            let _gate = self.gate.hold();
            let mut conn = self.conn.lock()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let Some(row) = session_in(&tx, id_sha256)? else {
                return Ok(Some(None));
            };
            let mut s = match known.judge(row, limits, now)? {
                Found::Live(s) => s,
                Found::Ended => {
                    tx.execute(
                        "DELETE FROM console_sessions WHERE id_sha256 = ?1",
                        params![id_sha256.as_slice()],
                    )?;
                    tx.commit()?;
                    return Ok(Some(None));
                }
                Found::Changed => return Ok(None),
            };
            if limits.touch_due(s.last_seen, now) {
                tx.execute(
                    "UPDATE console_sessions SET last_seen = ?2 WHERE id_sha256 = ?1",
                    params![id_sha256.as_slice(), now],
                )?;
                tx.commit()?;
                s.last_seen = now;
            }
            Ok(Some(Some(*s)))
        })
    }

    fn console_peek_session(
        &self,
        id_sha256: &[u8; 32],
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<Option<ConsoleSession>, AuditError> {
        sealed::peek(self, id_sha256, limits, now)
    }

    fn console_delete_session(&self, id_sha256: &[u8; 32]) -> Result<bool, AuditError> {
        let _gate = self.gate.hold();
        let conn = self.conn.lock()?;
        let n = conn.execute(
            "DELETE FROM console_sessions WHERE id_sha256 = ?1",
            params![id_sha256.as_slice()],
        )?;
        Ok(n > 0)
    }

    fn console_step_up_session(
        &self,
        id_sha256: &[u8; 32],
        login_state: &[u8; 32],
        up: &StepUpRequest<'_>,
        rule: Option<&AccountRule<'_>>,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<StepUp, AuditError> {
        sealed::step_up(self, id_sha256, up, limits, now, |known, claims| {
            let _gate = self.gate.hold();
            let mut conn = self.conn.lock()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if delete_taken(&tx, login_state)?.is_none() {
                return Ok(Some(StepUp::SignInGone));
            }
            // The taken sign-in is used up whatever comes next.
            let Some(row) = session_in(&tx, id_sha256)? else {
                tx.commit()?;
                return Ok(Some(StepUp::Gone));
            };
            let delete = |tx: &Transaction<'_>| {
                tx.execute(
                    "DELETE FROM console_sessions WHERE id_sha256 = ?1",
                    params![id_sha256.as_slice()],
                )
            };
            let found = known.judge(row, limits, now)?;
            // Of this session only: another account's stays, whatever the rule says.
            let refusal = match &found {
                Found::Live(s) if same_account(s, up, rule) => {
                    check_rule(&mut SqliteRows(&tx), up.issuer, rule, None)?
                }
                _ => None,
            };
            let outcome = match (found, up.grant, claims) {
                (Found::Ended, ..) => {
                    delete(&tx)?;
                    StepUp::Gone
                }
                (Found::Live(s), ..) if !same_account(&s, up, rule) => StepUp::OtherAccount,
                (Found::Live(_), ..) if refusal.is_some() => {
                    delete(&tx)?;
                    refusal.map_or(StepUp::Gone, StepUp::from)
                }
                (Found::Live(_), None, _) => {
                    delete(&tx)?;
                    StepUp::NoRole
                }
                (Found::Live(s), Some((_, role)), Some(claims)) => {
                    let raised = raised_auth_time(s.auth_time, up.auth_time, now);
                    tx.execute(
                        "UPDATE console_sessions SET auth_time = ?2, acr = ?3, claims = ?4, \
                         role = ?5, last_seen = ?6 WHERE id_sha256 = ?1",
                        params![id_sha256.as_slice(), raised, up.acr, claims, role, now],
                    )?;
                    StepUp::Raised {
                        undo: StepUpUndo {
                            auth_time: s.auth_time,
                            acr: s.acr,
                            claims: s.claims,
                            role: s.role,
                            raised_auth_time: raised,
                        },
                    }
                }
                // Not the session that was opened: dropping `tx` rolls back.
                (Found::Changed, ..) | (Found::Live(_), Some(_), None) => return Ok(None),
            };
            tx.commit()?;
            Ok(Some(outcome))
        })
    }

    fn console_undo_step_up(
        &self,
        id_sha256: &[u8; 32],
        up: &StepUpRequest<'_>,
        undo: &StepUpUndo,
    ) -> Result<bool, AuditError> {
        let role = up.grant.map(|(_, role)| role);
        sealed::undo_step_up(self, id_sha256, up, undo, |written, before| {
            let _gate = self.gate.hold();
            let conn = self.conn.lock()?;
            // One statement: it puts back only what still holds the step-up's values.
            let n = conn.execute(
                "UPDATE console_sessions SET auth_time = ?2, acr = ?3, claims = ?4, role = ?5 \
                 WHERE id_sha256 = ?1 AND auth_time IS ?6 AND acr IS ?7 AND claims = ?8 \
                 AND role = ?9",
                params![
                    id_sha256.as_slice(),
                    undo.auth_time,
                    undo.acr,
                    before,
                    undo.role,
                    undo.raised_auth_time,
                    up.acr,
                    written,
                    role
                ],
            )?;
            Ok(n > 0)
        })
    }

    fn console_revoke_subject(
        &self,
        issuer: &str,
        subject: &str,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<ConsoleRevoke, AuditError> {
        let (idle, step) = limits.cutoffs(now);
        let of = Ending {
            issuer,
            subject,
            limits,
            now,
        };
        // A failed commit of SQLite changed nothing.
        sealed::end_account(self, of, |subjects, _| {
            let _gate = self.gate.hold();
            let mut conn = self.conn.lock()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            // Every sign-in in progress first: none names its account yet.
            let sign_ins = tx.execute("DELETE FROM console_logins", [])?;
            let account = Account { issuer, subjects };
            let (of_account, n) = (account.condition(), account.next());
            let live = count(
                &tx,
                &format!(
                    "SELECT count(*) FROM console_sessions WHERE {of_account} \
                     AND expires_at > ?{n} AND last_seen > ?{} AND last_seen <= ?{}",
                    n + 1,
                    n + 2
                ),
                params_from_iter(account.params(&[&now, &idle, &step])),
            )?;
            tx.execute(
                &format!("DELETE FROM console_sessions WHERE {of_account}"),
                params_from_iter(account.params(&[])),
            )?;
            tx.commit()?;
            Ok(ConsoleRevoke {
                sessions: usize::try_from(live).unwrap_or(0),
                sign_ins,
            })
        })
    }

    fn console_revoke_all(
        &self,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<ConsoleRevoke, AuditError> {
        let _gate = self.gate.hold();
        let mut conn = self.conn.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let done = end_everything(&tx, limits, now)?;
        tx.commit()?;
        Ok(done)
    }

    fn console_apply_join_settings(
        &self,
        settings: Option<&JoinSettings>,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<Option<ConsoleRevoke>, AuditError> {
        let _gate = self.gate.hold();
        let mut conn = self.conn.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if stored_join_settings(&tx)?.as_ref() == settings {
            return Ok(None);
        }
        let done = end_everything(&tx, limits, now)?;
        tx.execute(
            "INSERT INTO console_scim_state (id, issuer, client_id, join_claim, \
             unknown_accounts) VALUES (1, ?1, ?2, ?3, ?4) ON CONFLICT (id) DO UPDATE SET \
             issuer = excluded.issuer, client_id = excluded.client_id, \
             join_claim = excluded.join_claim, unknown_accounts = excluded.unknown_accounts",
            params![
                settings.map(|s| &s.issuer),
                settings.map(|s| &s.client_id),
                settings.map(|s| &s.join_claim),
                settings.map(|s| s.unknown_accounts.as_str())
            ],
        )?;
        tx.commit()?;
        Ok(Some(done))
    }

    fn console_live_sessions(&self, limits: &ConsoleLimits, now: i64) -> Result<usize, AuditError> {
        let (idle, step) = limits.cutoffs(now);
        let conn = self.conn.lock()?;
        let n: i64 = conn.query_row(
            "SELECT count(*) FROM console_sessions WHERE expires_at > ?1 AND last_seen > ?2 \
             AND last_seen <= ?3",
            params![now, idle, step],
            |r| r.get(0),
        )?;
        Ok(usize::try_from(n).unwrap_or(0))
    }

    fn console_prune(
        &self,
        limits: &ConsoleLimits,
        now: i64,
        max_rows: usize,
    ) -> Result<ConsolePrune, AuditError> {
        let max = usize_to_i64(max_rows);
        let _gate = self.gate.hold();
        let mut conn = self.conn.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let logins = delete_ended_logins(&tx, limits, now, max)?;
        let sessions = delete_ended_sessions(&tx, limits, now, max)?;
        tx.commit()?;
        Ok(ConsolePrune { logins, sessions })
    }
}

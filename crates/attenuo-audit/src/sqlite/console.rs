//! The `console_logins` and `console_sessions` tables: [`ConsoleSessionStore`] for
//! [`SqliteLeaseStore`] (schema version 12). Every write is one `BEGIN IMMEDIATE` transaction
//! under the file's write gate, so the bounds checked in it hold against every other writer of
//! the file. See [`crate::console`] for what is stored and why.

use rusqlite::{params, OptionalExtension, Row, Transaction, TransactionBehavior};

use super::leases::SqliteLeaseStore;
use super::usize_to_i64;
use crate::console::{
    claims_from_text, claims_text, digest32, taken_login_key, ConsoleLimits, ConsoleLogin,
    ConsolePrune, ConsoleRevoke, ConsoleSession, ConsoleSessionStore, SessionPut, StepUp,
    StepUpRequest,
};
use crate::error::AuditError;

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
    auth_time, acr, created_at, last_seen, expires_at";

fn session_row(r: &Row<'_>) -> Result<ConsoleSession, AuditError> {
    let id: Vec<u8> = r.get(0)?;
    let claims: String = r.get(4)?;
    let csrf: Vec<u8> = r.get(6)?;
    Ok(ConsoleSession {
        id_sha256: digest32(&id, "session id")?,
        issuer: r.get(1)?,
        subject: r.get(2)?,
        display: r.get(3)?,
        claims: claims_from_text(&claims)?,
        role: r.get(5)?,
        csrf_sha256: digest32(&csrf, "CSRF token")?,
        auth_time: r.get(7)?,
        acr: r.get(8)?,
        created_at: r.get(9)?,
        last_seen: r.get(10)?,
        expires_at: r.get(11)?,
    })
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

/// Delete the sign-in taken from `login_state`; whether it was there.
fn delete_taken(tx: &Transaction<'_>, login_state: &[u8; 32]) -> Result<bool, AuditError> {
    let n = tx.execute(
        "DELETE FROM console_logins WHERE state_sha256 = ?1",
        params![taken_login_key(login_state).as_slice()],
    )?;
    Ok(n > 0)
}

/// The create of [`ConsoleSessionStore::console_create_session`] in `tx`, not committed.
fn create_in(
    tx: &Transaction<'_>,
    session: &ConsoleSession,
    claims: &str,
    limits: &ConsoleLimits,
    now: i64,
) -> Result<SessionPut, AuditError> {
    delete_ended_sessions(tx, limits, now, i64::MAX)?;
    let per = usize_to_i64(limits.max_sessions_per_subject.max(1));
    let mine = count(
        tx,
        "SELECT count(*) FROM console_sessions WHERE issuer = ?1 AND subject = ?2",
        params![session.issuer, session.subject],
    )?;
    let mut ended = 0;
    if mine >= per {
        ended = tx.execute(
            "DELETE FROM console_sessions WHERE id_sha256 IN (SELECT id_sha256 FROM \
             console_sessions WHERE issuer = ?1 AND subject = ?2 \
             ORDER BY last_seen, created_at, id_sha256 LIMIT ?3)",
            params![session.issuer, session.subject, mine - per + 1],
        )?;
    }
    let all = count(tx, "SELECT count(*) FROM console_sessions", [])?;
    if all >= usize_to_i64(limits.max_sessions) {
        return Ok(SessionPut::Full);
    }
    tx.execute(
        &format!(
            "INSERT INTO console_sessions ({SESSION_COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, \
             ?6, ?7, ?8, ?9, ?10, ?11, ?12)"
        ),
        params![
            session.id_sha256.as_slice(),
            session.issuer,
            session.subject,
            session.display,
            claims,
            session.role,
            session.csrf_sha256.as_slice(),
            session.auth_time,
            session.acr,
            session.created_at,
            session.last_seen,
            session.expires_at
        ],
    )?;
    Ok(SessionPut::Created { ended })
}

impl ConsoleSessionStore for SqliteLeaseStore {
    fn console_put_login(
        &self,
        login: &ConsoleLogin,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<usize, AuditError> {
        let _gate = self.gate.hold();
        let mut conn = self.conn.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // The table never holds more than the cap (and a few the cap was lowered under), so
        // deleting every sign-in that ended is bounded by it.
        delete_ended_logins(&tx, limits, now, i64::MAX)?;
        let per = usize_to_i64(limits.max_pending_logins_per_client.max(1));
        let mine = count(
            &tx,
            "SELECT count(*) FROM console_logins WHERE client = ?1",
            params![login.client],
        )?;
        let mut displaced = 0;
        if mine >= per {
            displaced += tx.execute(
                "DELETE FROM console_logins WHERE state_sha256 IN (SELECT state_sha256 FROM \
                 console_logins WHERE client = ?1 ORDER BY created_at, state_sha256 LIMIT ?2)",
                params![login.client, mine - per + 1],
            )?;
        }
        let max = usize_to_i64(limits.max_pending_logins.max(1));
        loop {
            let all = count(&tx, "SELECT count(*) FROM console_logins", [])?;
            if all < max {
                break;
            }
            // The oldest sign-in of the client that holds the most (ties: the client whose
            // oldest is oldest, then by name).
            displaced += tx.execute(
                "DELETE FROM console_logins WHERE state_sha256 = (SELECT state_sha256 FROM \
                 console_logins WHERE client = (SELECT client FROM console_logins GROUP BY \
                 client ORDER BY count(*) DESC, min(created_at), client LIMIT 1) \
                 ORDER BY created_at, state_sha256 LIMIT 1)",
                [],
            )?;
        }
        tx.execute(
            "INSERT INTO console_logins (state_sha256, binding_sha256, client, created_at, \
             expires_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                login.state_sha256.as_slice(),
                login.binding_sha256.as_slice(),
                login.client,
                login.created_at,
                login.expires_at
            ],
        )?;
        tx.commit()?;
        Ok(displaced)
    }

    fn console_take_login(
        &self,
        state_sha256: &[u8; 32],
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<Option<ConsoleLogin>, AuditError> {
        let _gate = self.gate.hold();
        let mut conn = self.conn.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let key = taken_login_key(state_sha256);
        let taken = tx
            .query_row(
                "UPDATE console_logins SET state_sha256 = ?2 WHERE state_sha256 = ?1 \
                 RETURNING binding_sha256, client, created_at, expires_at",
                params![state_sha256.as_slice(), key.as_slice()],
                |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()?;
        let Some((binding, client, created_at, expires_at)) = taken else {
            return Ok(None);
        };
        let l = ConsoleLogin {
            state_sha256: *state_sha256,
            binding_sha256: digest32(&binding, "sign-in binding")?,
            client,
            created_at,
            expires_at,
        };
        if !limits.login_live(&l, now) {
            tx.execute(
                "DELETE FROM console_logins WHERE state_sha256 = ?1",
                params![key.as_slice()],
            )?;
            tx.commit()?;
            return Ok(None);
        }
        tx.commit()?;
        Ok(Some(l))
    }

    fn console_create_session(
        &self,
        session: &ConsoleSession,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<SessionPut, AuditError> {
        let claims = claims_text(&session.claims)?;
        let _gate = self.gate.hold();
        let mut conn = self.conn.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let put = create_in(&tx, session, &claims, limits, now)?;
        // Full: dropping `tx` rolls back, nothing changed.
        if matches!(put, SessionPut::Created { .. }) {
            tx.commit()?;
        }
        Ok(put)
    }

    fn console_finish_sign_in(
        &self,
        login_state: &[u8; 32],
        session: &ConsoleSession,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<SessionPut, AuditError> {
        let claims = claims_text(&session.claims)?;
        let _gate = self.gate.hold();
        let mut conn = self.conn.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !delete_taken(&tx, login_state)? {
            return Ok(SessionPut::SignInGone);
        }
        let put = create_in(&tx, session, &claims, limits, now)?;
        // Full: dropping `tx` rolls back, the taken sign-in included.
        if matches!(put, SessionPut::Created { .. }) {
            tx.commit()?;
        }
        Ok(put)
    }

    fn console_touch_session(
        &self,
        id_sha256: &[u8; 32],
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<Option<ConsoleSession>, AuditError> {
        let _gate = self.gate.hold();
        let mut conn = self.conn.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let found = tx
            .query_row(
                &format!("SELECT {SESSION_COLUMNS} FROM console_sessions WHERE id_sha256 = ?1"),
                params![id_sha256.as_slice()],
                |r| Ok(session_row(r)),
            )
            .optional()?
            .transpose()?;
        let Some(mut s) = found else {
            return Ok(None);
        };
        if limits.session_ended(&s, now) {
            tx.execute(
                "DELETE FROM console_sessions WHERE id_sha256 = ?1",
                params![id_sha256.as_slice()],
            )?;
            tx.commit()?;
            return Ok(None);
        }
        if now.saturating_sub(s.last_seen) >= limits.touch_every_seconds {
            tx.execute(
                "UPDATE console_sessions SET last_seen = ?2 WHERE id_sha256 = ?1",
                params![id_sha256.as_slice(), now],
            )?;
            tx.commit()?;
            s.last_seen = now;
        }
        Ok(Some(s))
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
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<StepUp, AuditError> {
        let grant = match up.grant {
            Some((claims, role)) => Some((claims_text(claims)?, role)),
            None => None,
        };
        let _gate = self.gate.hold();
        let mut conn = self.conn.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !delete_taken(&tx, login_state)? {
            return Ok(StepUp::SignInGone);
        }
        let found = tx
            .query_row(
                &format!("SELECT {SESSION_COLUMNS} FROM console_sessions WHERE id_sha256 = ?1"),
                params![id_sha256.as_slice()],
                |r| Ok(session_row(r)),
            )
            .optional()?
            .transpose()?;
        // The taken sign-in is used up whatever comes next.
        let Some(s) = found else {
            tx.commit()?;
            return Ok(StepUp::Gone);
        };
        let delete = |tx: &Transaction<'_>| {
            tx.execute(
                "DELETE FROM console_sessions WHERE id_sha256 = ?1",
                params![id_sha256.as_slice()],
            )
        };
        let outcome = if limits.session_ended(&s, now) {
            delete(&tx)?;
            StepUp::Gone
        } else if s.issuer != up.issuer || s.subject != up.subject {
            StepUp::OtherAccount
        } else if let Some((claims, role)) = &grant {
            tx.execute(
                "UPDATE console_sessions SET auth_time = max(coalesce(auth_time, ?2), ?2), \
                 acr = ?3, claims = ?4, role = ?5, last_seen = ?6 WHERE id_sha256 = ?1",
                params![
                    id_sha256.as_slice(),
                    up.auth_time,
                    up.acr,
                    claims,
                    role,
                    now
                ],
            )?;
            StepUp::Raised
        } else {
            delete(&tx)?;
            StepUp::NoRole
        };
        tx.commit()?;
        Ok(outcome)
    }

    fn console_revoke_subject(
        &self,
        issuer: &str,
        subject: &str,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<ConsoleRevoke, AuditError> {
        let (idle, step) = limits.cutoffs(now);
        let _gate = self.gate.hold();
        let mut conn = self.conn.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Every sign-in in progress first: none names its account yet.
        let sign_ins = tx.execute("DELETE FROM console_logins", [])?;
        let live = count(
            &tx,
            "SELECT count(*) FROM console_sessions WHERE issuer = ?1 AND subject = ?2 \
             AND expires_at > ?3 AND last_seen > ?4 AND last_seen <= ?5",
            params![issuer, subject, now, idle, step],
        )?;
        tx.execute(
            "DELETE FROM console_sessions WHERE issuer = ?1 AND subject = ?2",
            params![issuer, subject],
        )?;
        tx.commit()?;
        Ok(ConsoleRevoke {
            sessions: usize::try_from(live).unwrap_or(0),
            sign_ins,
        })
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

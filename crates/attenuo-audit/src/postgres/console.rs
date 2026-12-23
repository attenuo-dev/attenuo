//! [`ConsoleSessionStore`] on Postgres: `console_logins` and `console_sessions` (schema
//! version 12). See [`crate::console`] for what is stored and why.
//!
//! Every write is a fenced write transaction ([`PostgresLeaseStore::write_with`]): a node that
//! does not lead changes nothing, and its reads are fenced reads, so it answers nothing either.
//! A put takes the advisory lock `console_logins` and a create the lock `console_sessions`
//! first, so the caps, which are counts, hold under concurrent sign-ins: two creates of one
//! account never both see room. A take is one statement that locks the row (`FOR UPDATE`) and
//! moves it to its taken key, marked taken: two callbacks with one `state` meet on the row,
//! the second waits for the first to commit and then finds nothing.
//! A touch locks its row (`FOR UPDATE`), so a delete that races it either goes first (the
//! touch finds nothing) or after (the session is gone once both returned).
//!
//! A take moves the row to its taken key (`UPDATE ... RETURNING`). A callback's create and a
//! step-up delete the taken row first, and a revocation deletes every sign-in first (under the
//! `console_logins` lock, so it waits for a put rather than meeting it row by row) and the
//! account's sessions in a later statement. Each transaction is `READ COMMITTED`, so the two
//! meet on the taken row: when the callback deleted it first, the revocation waits for the
//! callback to commit, and its sessions statement, which reads after that, deletes the new
//! session; when the revocation deleted it first, the callback waits, then finds nothing and
//! makes no session. They cannot deadlock: every path locks the taken row before any session
//! row (a callback's create and a step-up delete it first; a revocation deletes every sign-in
//! before its sessions statement), and no path takes both advisory locks (a put and a
//! revocation take `console_logins`, a create `console_sessions`, a step-up neither).
//!
//! [`crate::sealed_console`] seals, opens and looks up the sessions of an encrypted platform,
//! around these transactions and never inside one. Neither advisory lock is made of an
//! account's name, so `pg_locks` shows none.

use tokio_postgres::Row;

use super::{get, limit, End, PostgresLeaseStore, Tx};
use crate::console::{
    digest32, raised_auth_time, taken_login_key, ConsoleLimits, ConsoleLogin, ConsolePrune,
    ConsoleRevoke, ConsoleSession, ConsoleSessionStore, LoginPut, SessionPut, StepUp,
    StepUpRequest, StepUpUndo, TAKEN_CLIENT,
};
use crate::error::AuditError;
use crate::sealed_console::{self as sealed, Found, SessionRows, StoredSession};
use crate::sealed_rows::{Ready, TenantValues};
use crate::value_seal::ConsoleCells;

/// The sign-in a take moved, from `binding_sha256, client, created_at, expires_at`.
fn taken_row(state_sha256: &[u8; 32], r: &Row) -> Result<ConsoleLogin, AuditError> {
    let binding: Vec<u8> = get(r, 0)?;
    Ok(ConsoleLogin {
        state_sha256: *state_sha256,
        binding_sha256: digest32(&binding, "sign-in binding")?,
        client: get(r, 1)?,
        created_at: get(r, 2)?,
        expires_at: get(r, 3)?,
    })
}

/// Delete the sign-in taken from `login_state`; whether it was there.
fn delete_taken(tx: &mut Tx<'_>, login_state: &[u8; 32]) -> Result<bool, AuditError> {
    let key = taken_login_key(login_state).to_vec();
    Ok(tx.execute(
        "DELETE FROM console_logins WHERE state_sha256 = $1",
        &[&key],
    )? > 0)
}

/// The create of [`ConsoleSessionStore::console_create_session`] in `tx`, after its lock.
/// `subjects` are the forms the account's subject has in the rows: the subject itself, or its
/// tag under each index key.
fn create_in(
    tx: &mut Tx<'_>,
    session: &ConsoleSession,
    cells: &ConsoleCells,
    subjects: &[String],
    limits: &ConsoleLimits,
    now: i64,
) -> Result<End<SessionPut>, AuditError> {
    let per = limit(limits.max_sessions_per_subject.max(1));
    let max = limit(limits.max_sessions);
    let id = session.id_sha256.to_vec();
    let csrf = session.csrf_sha256.to_vec();
    delete_ended_sessions(tx, limits, now, i64::MAX)?;
    let mine = count_of(tx, &session.issuer, subjects)?;
    let mut ended = 0usize;
    if mine >= per {
        let over = mine - per + 1;
        let n = match subjects {
            [subject] => tx.execute(
                "DELETE FROM console_sessions WHERE id_sha256 IN (SELECT id_sha256 FROM \
                 console_sessions WHERE issuer = $1 AND subject = $2 \
                 ORDER BY last_seen, created_at, id_sha256 LIMIT $3)",
                &[&session.issuer, subject, &over],
            ),
            _ => tx.execute(
                "DELETE FROM console_sessions WHERE id_sha256 IN (SELECT id_sha256 FROM \
                 console_sessions WHERE issuer = $1 AND subject = ANY($2) \
                 ORDER BY last_seen, created_at, id_sha256 LIMIT $3)",
                &[&session.issuer, &subjects, &over],
            ),
        }?;
        ended = usize::try_from(n).unwrap_or(usize::MAX);
    }
    let all = count(tx, "SELECT count(*) FROM console_sessions", &[])?;
    if all >= max {
        return Ok(End::Rollback(SessionPut::Full));
    }
    tx.execute(
        "INSERT INTO console_sessions (id_sha256, issuer, subject, display, claims, \
         role, csrf_sha256, auth_time, acr, created_at, last_seen, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        &[
            &id,
            &session.issuer,
            &cells.subject,
            &cells.display,
            &cells.claims,
            &session.role,
            &csrf,
            &session.auth_time,
            &session.acr,
            &session.created_at,
            &session.last_seen,
            &session.expires_at,
        ],
    )?;
    Ok(End::Commit(SessionPut::Created { ended }))
}

/// How many sessions the account of `issuer` and `subjects` has.
fn count_of(tx: &mut Tx<'_>, issuer: &str, subjects: &[String]) -> Result<i64, AuditError> {
    match subjects {
        [subject] => count(
            tx,
            "SELECT count(*) FROM console_sessions WHERE issuer = $1 AND subject = $2",
            &[&issuer, subject],
        ),
        _ => count(
            tx,
            "SELECT count(*) FROM console_sessions WHERE issuer = $1 AND subject = ANY($2)",
            &[&issuer, &subjects],
        ),
    }
}

/// Delete the sessions of the account of `issuer` and `subjects` beyond the `per` most
/// recently used, never `keep`. In `tx`, after the lock of a create.
fn trim_in(
    tx: &mut Tx<'_>,
    issuer: &str,
    subjects: &[String],
    per: i64,
    keep: &[u8; 32],
) -> Result<usize, AuditError> {
    let over = count_of(tx, issuer, subjects)? - per;
    if over <= 0 {
        return Ok(0);
    }
    let n = tx.execute(
        "DELETE FROM console_sessions WHERE id_sha256 IN (SELECT id_sha256 FROM \
         console_sessions WHERE issuer = $1 AND subject = ANY($2) AND id_sha256 <> $3 \
         ORDER BY last_seen, created_at, id_sha256 LIMIT $4)",
        &[&issuer, &subjects, &keep.as_slice(), &over],
    )?;
    Ok(usize::try_from(n).unwrap_or(usize::MAX))
}

fn session_row(r: &Row) -> Result<StoredSession, AuditError> {
    let id: Vec<u8> = get(r, 0)?;
    let csrf: Vec<u8> = get(r, 6)?;
    Ok(StoredSession {
        id_sha256: digest32(&id, "session id")?,
        issuer: get(r, 1)?,
        cells: ConsoleCells {
            subject: get(r, 2)?,
            display: get(r, 3)?,
            claims: get(r, 4)?,
        },
        role: get(r, 5)?,
        csrf_sha256: digest32(&csrf, "CSRF token")?,
        auth_time: get(r, 7)?,
        acr: get(r, 8)?,
        created_at: get(r, 9)?,
        last_seen: get(r, 10)?,
        expires_at: get(r, 11)?,
    })
}

fn count(
    tx: &mut Tx<'_>,
    sql: &'static str,
    p: &[&(dyn tokio_postgres::types::ToSql + Sync)],
) -> Result<i64, AuditError> {
    get(&tx.query_one(sql, p)?, 0)
}

/// Delete up to `max` sessions that ended at `now`, oldest `last_seen` first.
fn delete_ended_sessions(
    tx: &mut Tx<'_>,
    limits: &ConsoleLimits,
    now: i64,
    max: i64,
) -> Result<usize, AuditError> {
    let (idle, step) = limits.cutoffs(now);
    let n = tx.execute(
        "DELETE FROM console_sessions WHERE id_sha256 IN (SELECT id_sha256 FROM \
         console_sessions WHERE expires_at <= $1 OR last_seen <= $2 OR last_seen > $3 \
         ORDER BY last_seen, id_sha256 LIMIT $4 FOR UPDATE SKIP LOCKED)",
        &[&now, &idle, &step, &max],
    )?;
    Ok(usize::try_from(n).unwrap_or(usize::MAX))
}

/// Delete up to `max` sign-ins that ended at `now`, soonest end first.
fn delete_ended_logins(
    tx: &mut Tx<'_>,
    limits: &ConsoleLimits,
    now: i64,
    max: i64,
) -> Result<usize, AuditError> {
    let (_, step) = limits.cutoffs(now);
    let n = tx.execute(
        "DELETE FROM console_logins WHERE state_sha256 IN (SELECT state_sha256 FROM \
         console_logins WHERE expires_at <= $1 OR created_at > $2 \
         ORDER BY expires_at, state_sha256 LIMIT $3 FOR UPDATE SKIP LOCKED)",
        &[&now, &step, &max],
    )?;
    Ok(usize::try_from(n).unwrap_or(usize::MAX))
}

/// The row of `id`, locked to the end of the transaction, as stored.
fn session_locked(tx: &mut Tx<'_>, id: &Vec<u8>) -> Result<Option<StoredSession>, AuditError> {
    tx.query_opt(
        "SELECT id_sha256, issuer, subject, display, claims, role, csrf_sha256, \
         auth_time, acr, created_at, last_seen, expires_at FROM console_sessions \
         WHERE id_sha256 = $1 FOR UPDATE",
        &[id],
    )?
    .map(|r| session_row(&r))
    .transpose()
}

impl SessionRows for PostgresLeaseStore {
    fn seals(&self) -> bool {
        self.sealing.platform().is_some()
    }

    fn values(&self) -> Result<TenantValues, AuditError> {
        TenantValues::of_platform(self.sealing.platform(), || {
            Ok(self.platform_sealed_since()?.is_some())
        })
    }

    fn ready(&self) -> Result<Ready, AuditError> {
        Ready::of_platform(self.sealing.platform())
    }

    fn row(&self, id_sha256: &[u8; 32]) -> Result<Option<StoredSession>, AuditError> {
        let id = id_sha256.to_vec();
        self.fenced_snapshot(|tx| {
            tx.query_opt(
                "SELECT id_sha256, issuer, subject, display, claims, role, csrf_sha256, \
                 auth_time, acr, created_at, last_seen, expires_at FROM console_sessions \
                 WHERE id_sha256 = $1",
                &[&id],
            )?
            .map(|r| session_row(&r))
            .transpose()
        })
    }
}

impl PostgresLeaseStore {
    /// Run `f`, one transaction that makes `session` ([`create_in`]), after the lock of a
    /// create.
    fn create(
        &self,
        session: &ConsoleSession,
        limits: &ConsoleLimits,
        mut f: impl FnMut(&mut Tx<'_>, &ConsoleCells, &[String]) -> Result<End<SessionPut>, AuditError>,
    ) -> Result<SessionPut, AuditError> {
        sealed::create(
            self,
            session,
            |cells, subjects| {
                self.write_with(|tx| {
                    tx.lock_keys([("console_sessions", Vec::new())])?;
                    f(tx, cells, subjects)
                })
            },
            |subjects| {
                let per = limit(limits.max_sessions_per_subject.max(1));
                self.write(|tx| {
                    tx.lock_keys([("console_sessions", Vec::new())])?;
                    trim_in(tx, &session.issuer, subjects, per, &session.id_sha256)
                })
            },
        )
    }
}

impl ConsoleSessionStore for PostgresLeaseStore {
    fn console_put_login(
        &self,
        login: &ConsoleLogin,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<LoginPut, AuditError> {
        if login.client == TAKEN_CLIENT {
            return Err(AuditError::Storage(
                "a console sign-in cannot be put with the taken address key".into(),
            ));
        }
        let per = limit(limits.max_pending_logins_per_client.max(1));
        let max = limit(limits.max_pending_logins.max(1));
        let state = login.state_sha256.to_vec();
        let binding = login.binding_sha256.to_vec();
        self.write_with(|tx| {
            tx.lock_keys([("console_logins", Vec::new())])?;
            delete_ended_logins(tx, limits, now, i64::MAX)?;
            let mut displaced = 0usize;
            // A taken sign-in has the address key `TAKEN_CLIENT`: it is never the client's. A
            // take does not wait for this lock, so a row picked here may be taken before it is
            // deleted: the delete then re-reads the row, finds its new key, and leaves it.
            let mine = count(
                tx,
                "SELECT count(*) FROM console_logins WHERE client = $1",
                &[&login.client],
            )?;
            if mine >= per {
                let n = tx.execute(
                    "DELETE FROM console_logins WHERE state_sha256 IN (SELECT state_sha256 FROM \
                     console_logins WHERE client = $1 \
                     ORDER BY created_at, state_sha256 LIMIT $2)",
                    &[&login.client, &(mine - per + 1)],
                )?;
                displaced += usize::try_from(n).unwrap_or(usize::MAX);
            }
            loop {
                let all = count(tx, "SELECT count(*) FROM console_logins", &[])?;
                if all < max {
                    break;
                }
                let n = tx.execute(
                    "DELETE FROM console_logins WHERE state_sha256 = (SELECT state_sha256 FROM \
                     console_logins WHERE client = (SELECT client FROM console_logins \
                     WHERE client <> $1 GROUP BY client ORDER BY count(*) DESC, \
                     min(created_at), client COLLATE \"C\" LIMIT 1) \
                     ORDER BY created_at, state_sha256 LIMIT 1)",
                    &[&TAKEN_CLIENT],
                )?;
                if n > 0 {
                    displaced += 1;
                    continue;
                }
                // Nothing deleted: the row picked was taken meanwhile, or none is left to go.
                let open = count(
                    tx,
                    "SELECT count(*) FROM console_logins WHERE client <> $1",
                    &[&TAKEN_CLIENT],
                )?;
                if open == 0 {
                    return Ok(End::Rollback(LoginPut::Full));
                }
            }
            tx.execute(
                "INSERT INTO console_logins (state_sha256, binding_sha256, client, created_at, \
                 expires_at) VALUES ($1, $2, $3, $4, $5)",
                &[
                    &state,
                    &binding,
                    &login.client,
                    &login.created_at,
                    &login.expires_at,
                ],
            )?;
            Ok(End::Commit(LoginPut::Kept { displaced }))
        })
    }

    fn console_take_login(
        &self,
        state_sha256: &[u8; 32],
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<Option<ConsoleLogin>, AuditError> {
        let state = state_sha256.to_vec();
        let key = taken_login_key(state_sha256).to_vec();
        self.write(|tx| {
            // The row is locked by the CTE, so its address key from before the move is the one
            // returned; a second take with the same `state` waits, then finds the new key.
            let Some(row) = tx.query_opt(
                "WITH old AS (SELECT state_sha256, client FROM console_logins \
                 WHERE state_sha256 = $1 FOR UPDATE) \
                 UPDATE console_logins c SET state_sha256 = $2, client = $3 FROM old \
                 WHERE c.state_sha256 = old.state_sha256 \
                 RETURNING c.binding_sha256, old.client, c.created_at, c.expires_at",
                &[&state, &key, &TAKEN_CLIENT],
            )?
            else {
                return Ok(None);
            };
            let l = taken_row(state_sha256, &row)?;
            if !limits.login_live(&l, now) {
                tx.execute(
                    "DELETE FROM console_logins WHERE state_sha256 = $1",
                    &[&key],
                )?;
                return Ok(None);
            }
            Ok(Some(l))
        })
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
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<SessionPut, AuditError> {
        self.create(session, limits, |tx, cells, subjects| {
            // The taken row first: a revocation meets the callback here (module docs).
            if !delete_taken(tx, login_state)? {
                return Ok(End::Rollback(SessionPut::SignInGone));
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
        let id = id_sha256.to_vec();
        sealed::touch(self, id_sha256, limits, now, |known| {
            self.write_with(|tx| {
                let Some(row) = session_locked(tx, &id)? else {
                    return Ok(End::Commit(Some(None)));
                };
                let mut s = match known.judge(row, limits, now)? {
                    Found::Live(s) => s,
                    Found::Ended => {
                        tx.execute("DELETE FROM console_sessions WHERE id_sha256 = $1", &[&id])?;
                        return Ok(End::Commit(Some(None)));
                    }
                    Found::Changed => return Ok(End::Rollback(None)),
                };
                if limits.touch_due(s.last_seen, now) {
                    tx.execute(
                        "UPDATE console_sessions SET last_seen = $2 WHERE id_sha256 = $1",
                        &[&id, &now],
                    )?;
                    s.last_seen = now;
                }
                Ok(End::Commit(Some(Some(*s))))
            })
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
        let id = id_sha256.to_vec();
        self.write(|tx| {
            Ok(tx.execute("DELETE FROM console_sessions WHERE id_sha256 = $1", &[&id])? > 0)
        })
    }

    fn console_step_up_session(
        &self,
        id_sha256: &[u8; 32],
        login_state: &[u8; 32],
        up: &StepUpRequest<'_>,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<StepUp, AuditError> {
        let id = id_sha256.to_vec();
        sealed::step_up(self, id_sha256, up, limits, now, |known, claims| {
            self.write_with(|tx| {
                if !delete_taken(tx, login_state)? {
                    return Ok(End::Rollback(Some(StepUp::SignInGone)));
                }
                let Some(row) = session_locked(tx, &id)? else {
                    return Ok(End::Commit(Some(StepUp::Gone)));
                };
                let s = match known.judge(row, limits, now)? {
                    Found::Live(s) => s,
                    Found::Ended => {
                        tx.execute("DELETE FROM console_sessions WHERE id_sha256 = $1", &[&id])?;
                        return Ok(End::Commit(Some(StepUp::Gone)));
                    }
                    Found::Changed => return Ok(End::Rollback(None)),
                };
                if s.issuer != up.issuer || s.subject != up.subject {
                    return Ok(End::Commit(Some(StepUp::OtherAccount)));
                }
                let Some((_, role)) = up.grant else {
                    tx.execute("DELETE FROM console_sessions WHERE id_sha256 = $1", &[&id])?;
                    return Ok(End::Commit(Some(StepUp::NoRole)));
                };
                let Some(claims) = claims else {
                    return Ok(End::Rollback(None));
                };
                let raised = raised_auth_time(s.auth_time, up.auth_time, now);
                tx.execute(
                    "UPDATE console_sessions SET auth_time = $2, acr = $3, claims = $4, \
                     role = $5, last_seen = $6 WHERE id_sha256 = $1",
                    &[&id, &raised, &up.acr, &claims, &role, &now],
                )?;
                Ok(End::Commit(Some(StepUp::Raised {
                    undo: StepUpUndo {
                        auth_time: s.auth_time,
                        acr: s.acr,
                        claims: s.claims,
                        role: s.role,
                        raised_auth_time: raised,
                    },
                })))
            })
        })
    }

    fn console_undo_step_up(
        &self,
        id_sha256: &[u8; 32],
        up: &StepUpRequest<'_>,
        undo: &StepUpUndo,
    ) -> Result<bool, AuditError> {
        let id = id_sha256.to_vec();
        let role = up.grant.map(|(_, role)| role);
        sealed::undo_step_up(self, id_sha256, up, undo, |written, before| {
            self.write(|tx| {
                // One statement: it puts back only what still holds the step-up's values.
                let n = tx.execute(
                    "UPDATE console_sessions SET auth_time = $2, acr = $3, claims = $4, \
                     role = $5 WHERE id_sha256 = $1 AND auth_time IS NOT DISTINCT FROM $6 \
                     AND acr IS NOT DISTINCT FROM $7 AND claims = $8 AND role = $9",
                    &[
                        &id,
                        &undo.auth_time,
                        &undo.acr,
                        &before,
                        &undo.role,
                        &undo.raised_auth_time,
                        &up.acr,
                        &written,
                        &role,
                    ],
                )?;
                Ok(n > 0)
            })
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
        sealed::end_account(self, subject, |subjects| {
            self.write(|tx| {
                // Every sign-in in progress first, under the put's lock (module docs).
                tx.lock_keys([("console_logins", Vec::new())])?;
                let sign_ins = tx.execute("DELETE FROM console_logins", &[])?;
                let live = match subjects {
                    [subject] => count(
                        tx,
                        "WITH gone AS (DELETE FROM console_sessions WHERE issuer = $1 \
                         AND subject = $2 RETURNING expires_at, last_seen) \
                         SELECT count(*) FROM gone \
                         WHERE expires_at > $3 AND last_seen > $4 AND last_seen <= $5",
                        &[&issuer, subject, &now, &idle, &step],
                    ),
                    _ => count(
                        tx,
                        "WITH gone AS (DELETE FROM console_sessions WHERE issuer = $1 \
                         AND subject = ANY($2) RETURNING expires_at, last_seen) \
                         SELECT count(*) FROM gone \
                         WHERE expires_at > $3 AND last_seen > $4 AND last_seen <= $5",
                        &[&issuer, &subjects, &now, &idle, &step],
                    ),
                }?;
                Ok(ConsoleRevoke {
                    sessions: usize::try_from(live).unwrap_or(0),
                    sign_ins: usize::try_from(sign_ins).unwrap_or(usize::MAX),
                })
            })
        })
    }

    fn console_live_sessions(&self, limits: &ConsoleLimits, now: i64) -> Result<usize, AuditError> {
        let (idle, step) = limits.cutoffs(now);
        let n: i64 = self.fenced_snapshot(|tx| {
            count(
                tx,
                "SELECT count(*) FROM console_sessions WHERE expires_at > $1 AND last_seen > $2 \
                 AND last_seen <= $3",
                &[&now, &idle, &step],
            )
        })?;
        Ok(usize::try_from(n).unwrap_or(0))
    }

    fn console_prune(
        &self,
        limits: &ConsoleLimits,
        now: i64,
        max_rows: usize,
    ) -> Result<ConsolePrune, AuditError> {
        let max = limit(max_rows);
        self.write(|tx| {
            let logins = delete_ended_logins(tx, limits, now, max)?;
            let sessions = delete_ended_sessions(tx, limits, now, max)?;
            Ok(ConsolePrune { logins, sessions })
        })
    }
}

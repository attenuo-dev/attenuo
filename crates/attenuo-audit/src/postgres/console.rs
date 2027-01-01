//! [`ConsoleSessionStore`] on Postgres: `console_sessions` (schema version 12, and the columns of
//! version 22), the marks of used sign-ins (`console_used_sign_ins`) and the cancel counter
//! ([`SIGN_INS_SCHEMA`](crate::console::SIGN_INS_SCHEMA)). See [`crate::console`] for what is
//! stored and why.
//!
//! Every write is a fenced write transaction ([`PostgresLeaseStore::write_with`]): a node that
//! does not lead changes nothing, and its reads are fenced reads, so it answers nothing either.
//! A create, a callback, a step-up and a revocation take the advisory lock `console_sessions`
//! first. So the caps, which are counts, hold under concurrent sign-ins: two creates of one
//! account never both see room.
//! A touch is a fenced read, and a write only when the last use is to be written or the session
//! has ended. That write locks its row (`FOR UPDATE`), so a delete that races it either goes
//! first (the touch finds nothing) or after (the session is gone once both returned).
//!
//! **A callback and a revocation.** Each transaction is `READ COMMITTED` and reads after it has
//! the lock, so of the two one runs after the other: when the callback was first, the revocation
//! deletes the new session; when the revocation was first, the callback reads the cancel counter
//! it moved, and makes no session. [`console_revoke_all`](ConsoleSessionStore::console_revoke_all)
//! meets a callback in the same way. Two callbacks of one sign-in meet on the lock too, and the
//! second finds the mark of the first. The mark is the key of its table and the insert is what
//! refuses, so this holds without the lock as well.
//!
//! **Accounts.** A write of an account or a group (`postgres/console_accounts.rs`), a callback
//! and a step-up with an account rule all take the lock `console_sessions` first, so one of two
//! runs after the other and sees what it committed: the account write deletes the session the
//! callback made, or the callback finds the account blocked, or signed out after its sign-in
//! started. A sign-in reads the counters at its start without that lock. When it reads before a
//! change commits, the sign-in is older than the change and has to start again, which is the safe
//! side.
//!
//! **No deadlock.** Every path takes its locks in one order: the advisory lock
//! `console_sessions`, the marks of used sign-ins, the rows of groups (by id), of accounts (by
//! id), the row of `console_scim_state`, the rows of sessions (by `id_sha256`), and leaves out
//! what it does not need:
//!
//! - the counters at a start: a read, no lock;
//! - a create, a callback: `console_sessions`, the mark, sessions (it reads the state row and
//!   locks nothing for that); its second look at the account's cap (encrypted platform):
//!   `console_sessions`, sessions;
//! - a step-up: `console_sessions`, the mark, one session;
//! - a revocation of one account: `console_sessions`, the state row, sessions; for each session
//!   it then has to open to know whose it is (encrypted platform): one session;
//! - a revocation of everyone, a change of the join settings: `console_sessions`, groups, the
//!   state row, sessions;
//! - a write of an account or a group: `console_sessions`, groups, accounts, the state row,
//!   sessions;
//! - a touch, a logout, the undo of a step-up: one session.
//!
//! A statement that deletes several sessions of a revocation, an account, a second look or
//! everyone comes after a `SELECT ... ORDER BY id_sha256 FOR UPDATE` of the same rows, because a
//! `DELETE` takes its rows in an order of its own choice. A create deletes the account's oldest
//! sessions without one: it holds the lock `console_sessions`, as a revocation does. The cleanup of ended rows skips
//! a locked row (`SKIP LOCKED`), so it waits for nobody.
//!
//! [`crate::sealed_console`] seals, opens and looks up the sessions of an encrypted platform,
//! around these transactions and never inside one. The account rule, and every write of an
//! account or a group, uses clear columns only (`issuer`, `external_id`, the times), so a block
//! never waits for a key. The advisory lock is not made of an
//! account's name, so `pg_locks` shows none.

use tokio_postgres::Row;

use super::console_accounts::{lock_accounts, PgRows};
use super::{get, limit, End, PostgresLeaseStore, Tx};
use crate::console::{
    digest32, raised_auth_time, same_account, session_for, ConsoleLimits, ConsolePrune,
    ConsoleRevoke, ConsoleSession, ConsoleSessionStore, ConsoleSignIn, SessionPut, SignInCounters,
    SignInRefusal, StepUp, StepUpRequest, StepUpUndo,
};
use crate::console_accounts::{check_rule, AccountRule, JoinSettings, UnknownAccounts};
use crate::error::AuditError;
use crate::sealed_console::{self as sealed, EndIf, Ending, Found, SessionRows, StoredSession};
use crate::sealed_rows::{Ready, TenantValues};
use crate::value_seal::ConsoleCells;

/// The counters; a missing row reads as zeros.
fn counters(tx: &mut Tx<'_>) -> Result<SignInCounters, AuditError> {
    tx.query_opt(
        "SELECT cancel_counter, change_counter FROM console_scim_state",
        &[],
    )?
    .map_or_else(
        || Ok(SignInCounters::default()),
        |r| {
            Ok(SignInCounters {
                cancelled: get(&r, 0)?,
                changes: get(&r, 1)?,
            })
        },
    )
}

/// Mark `sign_in` as used, or say why it cannot be, under the lock `console_sessions`. The insert
/// itself refuses a second mark.
fn use_sign_in(
    tx: &mut Tx<'_>,
    sign_in: &ConsoleSignIn,
) -> Result<Result<(), SignInRefusal>, AuditError> {
    if sign_in.counters.cancelled_at(&counters(tx)?) {
        return Ok(Err(SignInRefusal::Cancelled));
    }
    let marked = tx.execute(
        "INSERT INTO console_used_sign_ins (state_sha256, keep_until) VALUES ($1, $2) \
         ON CONFLICT (state_sha256) DO NOTHING",
        &[&sign_in.state_sha256.as_slice(), &sign_in.mark_until()],
    )?;
    Ok(if marked == 1 {
        Ok(())
    } else {
        Err(SignInRefusal::Used)
    })
}

/// Cancel every sign-in in progress, under the lock `console_sessions`: one more on the cancel
/// counter.
fn cancel_sign_ins(tx: &mut Tx<'_>) -> Result<(), AuditError> {
    tx.execute(
        "INSERT INTO console_scim_state AS s (id, cancel_counter) VALUES (1, 1) \
         ON CONFLICT (id) DO UPDATE SET cancel_counter = s.cancel_counter + 1",
        &[],
    )?;
    Ok(())
}

/// Cancel every sign-in in progress, mark every group and delete every session, under the lock
/// `console_sessions`; how many live sessions there were.
fn end_everything(
    tx: &mut Tx<'_>,
    limits: &ConsoleLimits,
    now: i64,
) -> Result<ConsoleRevoke, AuditError> {
    let (idle, step) = limits.cutoffs(now);
    tx.query(
        "SELECT 1 FROM console_groups ORDER BY id COLLATE \"C\" FOR UPDATE",
        &[],
    )?;
    tx.execute(
        "UPDATE console_groups SET incomplete = true WHERE NOT incomplete",
        &[],
    )?;
    cancel_sign_ins(tx)?;
    tx.query(
        "SELECT 1 FROM console_sessions ORDER BY id_sha256 FOR UPDATE",
        &[],
    )?;
    let live = count(
        tx,
        "WITH gone AS (DELETE FROM console_sessions RETURNING expires_at, last_seen) \
         SELECT count(*) FROM gone WHERE expires_at > $1 AND last_seen > $2 AND last_seen <= $3",
        &[&now, &idle, &step],
    )?;
    Ok(ConsoleRevoke {
        sessions: usize::try_from(live).unwrap_or(0),
    })
}

/// The stored join settings; a missing row and a row without them are the same.
fn stored_join_settings(tx: &mut Tx<'_>) -> Result<Option<JoinSettings>, AuditError> {
    tx.query_opt(
        "SELECT issuer, client_id, join_claim, unknown_accounts FROM console_scim_state \
         WHERE issuer IS NOT NULL",
        &[],
    )?
    .map(|r| {
        let unknown: String = get(&r, 3)?;
        Ok(JoinSettings {
            issuer: get(&r, 0)?,
            client_id: get(&r, 1)?,
            join_claim: get(&r, 2)?,
            unknown_accounts: UnknownAccounts::from_text(&unknown)?,
        })
    })
    .transpose()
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
         role, csrf_sha256, auth_time, acr, created_at, last_seen, expires_at, external_id, \
         client_id) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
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
            &session.external_id,
            &session.client_id,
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

/// Lock the sessions of the account of `issuer` and `subjects`, by `id_sha256` (module docs).
fn lock_sessions_of(tx: &mut Tx<'_>, issuer: &str, subjects: &[String]) -> Result<(), AuditError> {
    match subjects {
        [subject] => tx.query(
            "SELECT 1 FROM console_sessions WHERE issuer = $1 AND subject = $2 \
             ORDER BY id_sha256 FOR UPDATE",
            &[&issuer, subject],
        ),
        _ => tx.query(
            "SELECT 1 FROM console_sessions WHERE issuer = $1 AND subject = ANY($2) \
             ORDER BY id_sha256 FOR UPDATE",
            &[&issuer, &subjects],
        ),
    }?;
    Ok(())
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
    lock_sessions_of(tx, issuer, subjects)?;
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
        external_id: get(r, 12)?,
        client_id: get(r, 13)?,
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

/// Delete up to `max` marks of used sign-ins whose time is over at `now`, the soonest first.
fn delete_old_marks(tx: &mut Tx<'_>, now: i64, max: i64) -> Result<usize, AuditError> {
    let n = tx.execute(
        "DELETE FROM console_used_sign_ins WHERE state_sha256 IN (SELECT state_sha256 FROM \
         console_used_sign_ins WHERE keep_until <= $1 \
         ORDER BY keep_until, state_sha256 LIMIT $2 FOR UPDATE SKIP LOCKED)",
        &[&now, &max],
    )?;
    Ok(usize::try_from(n).unwrap_or(usize::MAX))
}

/// The row of `id`, locked to the end of the transaction, as stored.
fn session_locked(tx: &mut Tx<'_>, id: &Vec<u8>) -> Result<Option<StoredSession>, AuditError> {
    tx.query_opt(
        "SELECT id_sha256, issuer, subject, display, claims, role, csrf_sha256, \
         auth_time, acr, created_at, last_seen, expires_at, external_id, client_id \
         FROM console_sessions WHERE id_sha256 = $1 FOR UPDATE",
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
                 auth_time, acr, created_at, last_seen, expires_at, external_id, client_id \
                 FROM console_sessions WHERE id_sha256 = $1",
                &[&id],
            )?
            .map(|r| session_row(&r))
            .transpose()
        })
    }

    fn others(
        &self,
        issuer: &str,
        known: &[String],
        after: &[u8],
        max: usize,
    ) -> Result<Vec<StoredSession>, AuditError> {
        let max = limit(max);
        self.fenced_snapshot(|tx| {
            tx.query(
                "SELECT id_sha256, issuer, subject, display, claims, role, csrf_sha256, \
                 auth_time, acr, created_at, last_seen, expires_at, external_id, client_id \
                 FROM console_sessions WHERE issuer = $1 AND subject <> ALL($2) \
                 AND id_sha256 > $3 ORDER BY id_sha256 LIMIT $4",
                &[&issuer, &known, &after, &max],
            )?
            .iter()
            .map(session_row)
            .collect()
        })
    }

    fn end_if(
        &self,
        id_sha256: &[u8; 32],
        still: &dyn Fn(&StoredSession) -> bool,
    ) -> Result<EndIf, AuditError> {
        let id = id_sha256.to_vec();
        self.write_with(|tx| {
            let Some(row) = session_locked(tx, &id)? else {
                return Ok(End::Rollback(EndIf::Gone));
            };
            if !still(&row) {
                return Ok(End::Rollback(EndIf::Other(Box::new(row))));
            }
            tx.execute("DELETE FROM console_sessions WHERE id_sha256 = $1", &[&id])?;
            Ok(End::Commit(EndIf::Ended))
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
                    lock_accounts(tx)?;
                    f(tx, cells, subjects)
                })
            },
            |subjects| {
                let per = limit(limits.max_sessions_per_subject.max(1));
                self.write(|tx| {
                    lock_accounts(tx)?;
                    trim_in(tx, &session.issuer, subjects, per, &session.id_sha256)
                })
            },
        )
    }
}

impl ConsoleSessionStore for PostgresLeaseStore {
    fn console_sign_in_counters(&self) -> Result<SignInCounters, AuditError> {
        self.fenced_snapshot(counters)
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
        sign_in: &ConsoleSignIn,
        session: &ConsoleSession,
        rule: Option<&AccountRule<'_>>,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<SessionPut, AuditError> {
        let session = &session_for(session, rule);
        self.create(session, limits, |tx, cells, subjects| {
            if let Err(refused) = use_sign_in(tx, sign_in)? {
                return Ok(End::Rollback(refused.into()));
            }
            let started = Some(sign_in.counters.changes);
            if let Some(refusal) = check_rule(&mut PgRows(tx), &session.issuer, rule, started)? {
                // The refused sign-in is used up.
                return Ok(End::Commit(refusal.into()));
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
        sign_in: &ConsoleSignIn,
        up: &StepUpRequest<'_>,
        rule: Option<&AccountRule<'_>>,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<StepUp, AuditError> {
        let id = id_sha256.to_vec();
        sealed::step_up(self, id_sha256, up, limits, now, |known, claims| {
            self.write_with(|tx| {
                lock_accounts(tx)?;
                if let Err(refused) = use_sign_in(tx, sign_in)? {
                    return Ok(End::Rollback(Some(refused.into())));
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
                if !same_account(&s, up, rule) {
                    return Ok(End::Commit(Some(StepUp::OtherAccount)));
                }
                if let Some(refusal) = check_rule(&mut PgRows(tx), up.issuer, rule, None)? {
                    tx.execute("DELETE FROM console_sessions WHERE id_sha256 = $1", &[&id])?;
                    return Ok(End::Commit(Some(refusal.into())));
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
        let of = Ending {
            issuer,
            subject,
            limits,
            now,
        };
        sealed::end_account(self, of, |subjects, may_stand| {
            let done = self.write(|tx| {
                may_stand.set(false);
                // Every sign-in in progress first, under the callback's lock (module docs).
                lock_accounts(tx)?;
                cancel_sign_ins(tx)?;
                lock_sessions_of(tx, issuer, subjects)?;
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
                // The commit follows, and its failure does not say that nothing was committed.
                may_stand.set(true);
                Ok(ConsoleRevoke {
                    sessions: usize::try_from(live).unwrap_or(0),
                })
            });
            // Fenced before the commit: rolled back.
            if matches!(done, Err(AuditError::LeaderFenced { .. })) {
                may_stand.set(false);
            }
            done
        })
    }

    fn console_revoke_all(
        &self,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<ConsoleRevoke, AuditError> {
        self.write(|tx| {
            lock_accounts(tx)?;
            end_everything(tx, limits, now)
        })
    }

    fn console_apply_join_settings(
        &self,
        settings: Option<&JoinSettings>,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<Option<ConsoleRevoke>, AuditError> {
        self.write(|tx| {
            lock_accounts(tx)?;
            if stored_join_settings(tx)?.as_ref() == settings {
                return Ok(None);
            }
            let done = end_everything(tx, limits, now)?;
            tx.execute(
                "INSERT INTO console_scim_state (id, issuer, client_id, join_claim, \
                 unknown_accounts) VALUES (1, $1, $2, $3, $4) ON CONFLICT (id) DO UPDATE SET \
                 issuer = excluded.issuer, client_id = excluded.client_id, \
                 join_claim = excluded.join_claim, unknown_accounts = excluded.unknown_accounts",
                &[
                    &settings.map(|s| s.issuer.as_str()),
                    &settings.map(|s| s.client_id.as_str()),
                    &settings.map(|s| s.join_claim.as_str()),
                    &settings.map(|s| s.unknown_accounts.as_str()),
                ],
            )?;
            Ok(Some(done))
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
            let used_sign_ins = delete_old_marks(tx, now, max)?;
            let sessions = delete_ended_sessions(tx, limits, now, max)?;
            Ok(ConsolePrune {
                used_sign_ins,
                sessions,
            })
        })
    }
}

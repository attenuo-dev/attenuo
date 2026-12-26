//! [`ConsoleSessionStore`] on Postgres: `console_logins` and `console_sessions` (schema
//! version 12, and the columns of version 22). See [`crate::console`] for what is stored and why.
//!
//! Every write is a fenced write transaction ([`PostgresLeaseStore::write_with`]): a node that
//! does not lead changes nothing, and its reads are fenced reads, so it answers nothing either.
//! A put takes the advisory lock `console_logins` and a create the lock `console_sessions`
//! first, so the caps, which are counts, hold under concurrent sign-ins: two creates of one
//! account never both see room. A take is one statement that locks the row (`FOR UPDATE`) and
//! moves it to its taken key, marked taken: two callbacks with one `state` meet on the row,
//! the second waits for the first to commit and then finds nothing.
//! A touch is a fenced read, and a write only when the last use is to be written or the session
//! has ended. That write locks its row (`FOR UPDATE`), so a delete that races it either goes
//! first (the touch finds nothing) or after (the session is gone once both returned).
//!
//! A take moves the row to its taken key (`UPDATE ... RETURNING`). A callback's create and a
//! step-up delete the taken row first, and a revocation deletes every sign-in first (under the
//! `console_logins` lock, so it waits for a put rather than meeting it row by row) and the
//! account's sessions in a later statement. Each transaction is `READ COMMITTED`, so the two
//! meet on the taken row: when the callback deleted it first, the revocation waits for the
//! callback to commit, and its sessions statement, which reads after that, deletes the new
//! session; when the revocation deleted it first, the callback waits, then finds nothing and
//! makes no session. [`console_revoke_all`](ConsoleSessionStore::console_revoke_all) meets a
//! callback in the same way. A callback that ends without a session deletes its taken row with
//! one statement of its own.
//!
//! **Accounts.** A write of an account or a group (`postgres/console_accounts.rs`), a callback
//! and a step-up with an account rule all take the lock `console_sessions` first, so one of two
//! runs after the other and sees what it committed: the account write deletes the session the
//! callback made, or the callback finds the account blocked, or signed out after its sign-in
//! started. A put reads the change counter without that lock. When it reads before a change
//! commits, the sign-in is older than the change and has to start again, which is the safe side.
//!
//! **No deadlock.** Every path takes its locks in one order: the advisory lock
//! `console_sessions`, the advisory lock `console_logins`, the rows of sign-ins, of groups (by
//! id), of accounts (by id), the row of `console_scim_state`, the rows of sessions (by
//! `id_sha256`), and leaves out what it does not need:
//!
//! - a put: `console_logins`, sign-ins (it reads the state row and locks nothing for that);
//! - a create, a callback: `console_sessions`, the taken sign-in, sessions; its second look at
//!   the account's cap (encrypted platform): `console_sessions`, sessions;
//! - a step-up: `console_sessions` only with an account rule, the taken sign-in, one session;
//! - a revocation of one account: `console_logins`, sign-ins, sessions; for each session it then
//!   has to open to know whose it is (encrypted platform): one session;
//! - a revocation of everyone: `console_logins`, sign-ins, groups, sessions;
//! - a write of an account or a group: `console_sessions`, groups, accounts, the state row,
//!   sessions;
//! - a change of the join settings: both advisory locks, sign-ins, groups, sessions, and the
//!   state row last. That is the one place out of the order. It is safe because a running
//!   server writes the state row only under the lock `console_sessions`, and this path holds
//!   that lock from its start: while it runs, no other path can hold the state row;
//! - a take, the drop of a taken sign-in: one sign-in; a touch, a logout, the undo of a step-up:
//!   one session.
//!
//! A statement that deletes several sessions of a revocation, an account, a second look or
//! everyone comes after a `SELECT ... ORDER BY id_sha256 FOR UPDATE` of the same rows, because a
//! `DELETE` takes its rows in an order of its own choice. A create deletes the account's oldest
//! sessions without one: it holds the lock `console_sessions`, and a callback meets a revocation
//! on the taken sign-in, before either has the row of a session. The cleanup of ended rows skips
//! a locked row (`SKIP LOCKED`), so it waits for nobody.
//!
//! [`crate::sealed_console`] seals, opens and looks up the sessions of an encrypted platform,
//! around these transactions and never inside one. The account rule, and every write of an
//! account or a group, uses clear columns only (`issuer`, `external_id`, the times), so a block
//! never waits for a key. Neither advisory lock is made of an
//! account's name, so `pg_locks` shows none.

use tokio_postgres::Row;

use super::console_accounts::{lock_accounts, PgRows};
use super::{get, limit, End, PostgresLeaseStore, Tx};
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

/// Delete the sign-in taken from `login_state`; the change counter when it started, or `None`
/// when it was not there.
fn delete_taken(tx: &mut Tx<'_>, login_state: &[u8; 32]) -> Result<Option<i64>, AuditError> {
    let key = taken_login_key(login_state).to_vec();
    tx.query_opt(
        "DELETE FROM console_logins WHERE state_sha256 = $1 RETURNING started_at_change",
        &[&key],
    )?
    .map(|r| get(&r, 0))
    .transpose()
}

/// Delete every sign-in in progress, mark every group and delete every session, under the
/// `console_logins` lock; how many sign-ins and how many live sessions there were.
fn end_everything(
    tx: &mut Tx<'_>,
    limits: &ConsoleLimits,
    now: i64,
) -> Result<ConsoleRevoke, AuditError> {
    let (idle, step) = limits.cutoffs(now);
    let sign_ins = tx.execute("DELETE FROM console_logins", &[])?;
    tx.query(
        "SELECT 1 FROM console_groups ORDER BY id COLLATE \"C\" FOR UPDATE",
        &[],
    )?;
    tx.execute(
        "UPDATE console_groups SET incomplete = true WHERE NOT incomplete",
        &[],
    )?;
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
        sign_ins: usize::try_from(sign_ins).unwrap_or(usize::MAX),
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
        check_client(&login.client)?;
        let taken = taken_client(&login.client);
        let per = limit(limits.max_pending_logins_per_client.max(1));
        let max = limit(limits.max_pending_logins.max(1));
        let state = login.state_sha256.to_vec();
        let binding = login.binding_sha256.to_vec();
        self.write_with(|tx| {
            tx.lock_keys([("console_logins", Vec::new())])?;
            delete_ended_logins(tx, limits, now, i64::MAX)?;
            let mut displaced = 0usize;
            // The client's taken sign-ins count, and never go. A take does not wait for this
            // lock, so a row picked here may be taken before it is deleted: the delete then
            // re-reads the row, finds its new key, and leaves it, and the count is made again.
            loop {
                let mine = count(
                    tx,
                    "SELECT count(*) FROM console_logins WHERE client IN ($1, $2)",
                    &[&login.client, &taken],
                )?;
                if mine < per {
                    break;
                }
                let n = tx.execute(
                    "DELETE FROM console_logins WHERE state_sha256 IN (SELECT state_sha256 FROM \
                     console_logins WHERE client = $1 \
                     ORDER BY created_at, state_sha256 LIMIT $2)",
                    &[&login.client, &(mine - per + 1)],
                )?;
                if n > 0 {
                    displaced += usize::try_from(n).unwrap_or(usize::MAX);
                    continue;
                }
                let open = count(
                    tx,
                    "SELECT count(*) FROM console_logins WHERE client = $1",
                    &[&login.client],
                )?;
                if open == 0 {
                    return Ok(End::Rollback(LoginPut::Full));
                }
            }
            loop {
                let all = count(tx, "SELECT count(*) FROM console_logins", &[])?;
                if all < max {
                    break;
                }
                let n = tx.execute(
                    "DELETE FROM console_logins WHERE state_sha256 = (SELECT state_sha256 FROM \
                     console_logins WHERE client = (SELECT o.client FROM console_logins o \
                     WHERE NOT starts_with(o.client, $1) GROUP BY o.client \
                     ORDER BY count(*) + (SELECT count(*) FROM console_logins t \
                     WHERE t.client = $1::text || ' ' || o.client) DESC, \
                     min(o.created_at), o.client COLLATE \"C\" LIMIT 1) \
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
                    "SELECT count(*) FROM console_logins WHERE NOT starts_with(client, $1)",
                    &[&TAKEN_CLIENT],
                )?;
                if open == 0 {
                    return Ok(End::Rollback(LoginPut::Full));
                }
            }
            // The change counter of this moment: 0 while nobody was ever signed out by an
            // account.
            tx.execute(
                "INSERT INTO console_logins (state_sha256, binding_sha256, client, created_at, \
                 expires_at, started_at_change) VALUES ($1, $2, $3, $4, $5, \
                 COALESCE((SELECT change_counter FROM console_scim_state), 0))",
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
        binding_sha256: &[u8; 32],
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<Option<ConsoleLogin>, AuditError> {
        let state = state_sha256.to_vec();
        let binding = binding_sha256.to_vec();
        let key = taken_login_key(state_sha256).to_vec();
        self.write(|tx| {
            // The row is locked by the CTE, so its address key from before the move is the one
            // returned; a second take with the same `state` waits, then finds the new key.
            let Some(row) = tx.query_opt(
                "WITH old AS (SELECT state_sha256, client FROM console_logins \
                 WHERE state_sha256 = $1 AND binding_sha256 = $4 FOR UPDATE) \
                 UPDATE console_logins c SET state_sha256 = $2, \
                 client = $3::text || ' ' || old.client FROM old \
                 WHERE c.state_sha256 = old.state_sha256 \
                 RETURNING c.binding_sha256, old.client, c.created_at, c.expires_at",
                &[&state, &key, &TAKEN_CLIENT, &binding],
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

    fn console_drop_taken_login(&self, state_sha256: &[u8; 32]) -> Result<bool, AuditError> {
        let key = taken_login_key(state_sha256).to_vec();
        self.write(|tx| {
            Ok(tx.execute(
                "DELETE FROM console_logins WHERE state_sha256 = $1",
                &[&key],
            )? > 0)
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
        rule: Option<&AccountRule<'_>>,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<SessionPut, AuditError> {
        let session = &session_for(session, rule);
        self.create(session, limits, |tx, cells, subjects| {
            // The taken row first: a revocation meets the callback here (module docs).
            let Some(started) = delete_taken(tx, login_state)? else {
                return Ok(End::Rollback(SessionPut::SignInGone));
            };
            if let Some(refusal) =
                check_rule(&mut PgRows(tx), &session.issuer, rule, Some(started))?
            {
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
        login_state: &[u8; 32],
        up: &StepUpRequest<'_>,
        rule: Option<&AccountRule<'_>>,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<StepUp, AuditError> {
        let id = id_sha256.to_vec();
        sealed::step_up(self, id_sha256, up, limits, now, |known, claims| {
            self.write_with(|tx| {
                if rule.is_some() {
                    lock_accounts(tx)?;
                }
                if delete_taken(tx, login_state)?.is_none() {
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
                // Every sign-in in progress first, under the put's lock (module docs).
                tx.lock_keys([("console_logins", Vec::new())])?;
                let sign_ins = tx.execute("DELETE FROM console_logins", &[])?;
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
                    sign_ins: usize::try_from(sign_ins).unwrap_or(usize::MAX),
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
            tx.lock_keys([("console_logins", Vec::new())])?;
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
            // One call for each lock: one call would take them by the order of their ids.
            lock_accounts(tx)?;
            tx.lock_keys([("console_logins", Vec::new())])?;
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
            let logins = delete_ended_logins(tx, limits, now, max)?;
            let sessions = delete_ended_sessions(tx, limits, now, max)?;
            Ok(ConsolePrune { logins, sessions })
        })
    }
}

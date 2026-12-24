//! The accounts and groups of console operators on Postgres (schema version 22):
//! [`ConsoleAccountStore`](crate::ConsoleAccountStore) for [`PostgresLeaseStore`]. The rules are
//! in [`crate::console_accounts`]; this file has the statements.
//!
//! Every write is a fenced write transaction that takes the advisory lock `console_sessions`
//! first, so of two account writes, and of an account write and a callback or a step-up with an
//! account rule, one runs after the other. Then rows, in the order of `postgres/console.rs`, which
//! every console path keeps but a change of the join settings: groups by id, accounts by id, the
//! state row, sessions by `id_sha256`. The sessions are locked in that order by a statement of
//! their own and deleted by the next one, because a `DELETE` takes its rows in an order of its own
//! choice. Two paths that end several sessions do not take the lock, and they keep the same order:
//! a revocation of one account (sessions) and
//! [`console_revoke_all`](crate::ConsoleSessionStore::console_revoke_all) (groups, then sessions).
//! The other paths without it cannot be part of a circle: a touch, a logout, a step-up without an
//! account rule and the undo of a step-up lock one session row and wait for nothing after it, and
//! the cleanup of ended rows skips a locked row. A sign-in in progress is never touched here.

use std::collections::{BTreeMap, BTreeSet};

use tokio_postgres::Row;

use super::{get, limit, PostgresLeaseStore, Tx};
use crate::console::ConsoleLimits;
use crate::console_accounts::{
    impl_console_account_store, name_key, AccountCounts, AccountRows, AccountState, By,
    ConsoleAccount, ConsoleGroup, Text, Whom, ACCOUNTS_BUSY,
};
use crate::error::AuditError;

/// `SELECT` of every column of an account, in the order [`account_row`] reads.
macro_rules! accounts {
    ($($rest:literal),+) => {
        concat!(
            "SELECT id, issuer, external_id, user_name, state, held, last_change, created_at, \
             updated_at FROM console_accounts ",
            $($rest),+
        )
    };
}

/// `SELECT` of every column of a group, in the order [`group_row`] reads.
macro_rules! groups {
    ($($rest:literal),+) => {
        concat!(
            "SELECT id, issuer, display_name, external_id, incomplete, created_at, updated_at \
             FROM console_groups ",
            $($rest),+
        )
    };
}

/// One of the two `SELECT`s above, with ` FOR UPDATE` when `$lock`.
macro_rules! locked {
    ($lock:expr, $select:ident, $rest:literal) => {
        if $lock {
            $select!($rest, " FOR UPDATE")
        } else {
            $select!($rest)
        }
    };
}

fn account_row(r: &Row) -> Result<ConsoleAccount, AuditError> {
    let state: String = get(r, 4)?;
    Ok(ConsoleAccount {
        id: get(r, 0)?,
        issuer: get(r, 1)?,
        external_id: get(r, 2)?,
        user_name: get(r, 3)?,
        state: AccountState::from_text(&state)?,
        held: get(r, 5)?,
        last_change: get(r, 6)?,
        created_at: get(r, 7)?,
        updated_at: get(r, 8)?,
    })
}

fn group_row(r: &Row) -> Result<ConsoleGroup, AuditError> {
    Ok(ConsoleGroup {
        id: get(r, 0)?,
        issuer: get(r, 1)?,
        display_name: get(r, 2)?,
        external_id: get(r, 3)?,
        incomplete: get(r, 4)?,
        created_at: get(r, 5)?,
        updated_at: get(r, 6)?,
    })
}

fn count(r: &Row) -> Result<usize, AuditError> {
    let n: i64 = get(r, 0)?;
    Ok(usize::try_from(n).unwrap_or(0))
}

/// Take the lock every write of an account or a group holds, and every callback and step-up
/// that looks at an account.
pub(super) fn lock_accounts(tx: &mut Tx<'_>) -> Result<(), AuditError> {
    tx.lock_keys([("console_sessions", Vec::new())])
}

/// Plan every statement of this transaction for the values it is called with.
///
/// A connection keeps its prepared statements, and after a few calls Postgres may keep one plan
/// for all values. For `= ANY` on a list that plan compares every row with every item, while a
/// plan for the list at hand looks each row up in a hash table. The lists of a group can be as
/// long as the table of the accounts, so the kept plan can take seconds where the other takes
/// milliseconds.
fn plan_for_the_values(tx: &mut Tx<'_>) -> Result<(), AuditError> {
    tx.batch("SET LOCAL plan_cache_mode = force_custom_plan")
}

/// [`AccountRows`] on one transaction.
pub(super) struct PgRows<'a, 't>(pub(super) &'a mut Tx<'t>);

impl AccountRows for PgRows<'_, '_> {
    fn find_account(
        &mut self,
        issuer: &str,
        by: By<'_>,
        lock: bool,
    ) -> Result<Option<ConsoleAccount>, AuditError> {
        let (sql, value) = match by {
            By::Id(v) => (
                locked!(lock, accounts, "WHERE issuer = $1 AND id = $2"),
                v.text(),
            ),
            By::Name(v) => (
                locked!(
                    lock,
                    accounts,
                    "WHERE issuer = $1 AND user_name_key = $2 AND state <> 'deleted'"
                ),
                v.key(),
            ),
            By::ExternalId(v) => (
                locked!(lock, accounts, "WHERE issuer = $1 AND external_id = $2"),
                v.text(),
            ),
        };
        self.0
            .query_opt(sql, &[&issuer, &value])?
            .map(|r| account_row(&r))
            .transpose()
    }

    fn accounts_by_id(
        &mut self,
        issuer: &str,
        ids: &BTreeSet<String>,
    ) -> Result<BTreeMap<String, ConsoleAccount>, AuditError> {
        let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
        self.0
            .query(
                accounts!("WHERE issuer = $1 AND id = ANY($2) ORDER BY id COLLATE \"C\""),
                &[&issuer, &ids],
            )?
            .iter()
            .map(|r| account_row(r).map(|a| (a.id.clone(), a)))
            .collect()
    }

    fn count_accounts(&mut self, issuer: &str, with_deleted: bool) -> Result<usize, AuditError> {
        count(&self.0.query_one(
            "SELECT count(*) FROM console_accounts WHERE issuer = $1 \
             AND ($2 OR state <> 'deleted')",
            &[&issuer, &with_deleted],
        )?)
    }

    fn count_by_state(&mut self, issuer: &str) -> Result<AccountCounts, AuditError> {
        let mut counts = AccountCounts::default();
        for r in &self.0.query(
            "SELECT state, held, count(*) FROM console_accounts WHERE issuer = $1 \
             GROUP BY state, held",
            &[&issuer],
        )? {
            let state: String = get(r, 0)?;
            let n: i64 = get(r, 2)?;
            counts.add(
                AccountState::from_text(&state)?,
                get(r, 1)?,
                usize::try_from(n).unwrap_or(0),
            );
        }
        Ok(counts)
    }

    fn list_accounts(
        &mut self,
        issuer: &str,
        with_deleted: bool,
        offset: usize,
        max: usize,
    ) -> Result<Vec<ConsoleAccount>, AuditError> {
        self.0
            .query(
                accounts!(
                    "WHERE issuer = $1 AND ($2 OR state <> 'deleted') \
                     ORDER BY created_at, id COLLATE \"C\" LIMIT $3 OFFSET $4"
                ),
                &[&issuer, &with_deleted, &limit(max), &limit(offset)],
            )?
            .iter()
            .map(account_row)
            .collect()
    }

    fn insert_account(&mut self, a: &ConsoleAccount) -> Result<(), AuditError> {
        self.0.execute(
            "INSERT INTO console_accounts (id, issuer, external_id, user_name, user_name_key, \
             state, held, last_change, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
            &[
                &a.id,
                &a.issuer,
                &a.external_id,
                &a.user_name,
                &name_key(&a.user_name),
                &a.state.as_str(),
                &a.held,
                &a.last_change,
                &a.created_at,
                &a.updated_at,
            ],
        )?;
        Ok(())
    }

    fn write_account(&mut self, id: &str, a: &ConsoleAccount) -> Result<(), AuditError> {
        let n = self.0.execute(
            "UPDATE console_accounts SET id = $2, user_name = $3, user_name_key = $4, \
             state = $5, held = $6, created_at = $7, updated_at = $8 \
             WHERE id = $1 AND issuer = $9",
            &[
                &id,
                &a.id,
                &a.user_name,
                &name_key(&a.user_name),
                &a.state.as_str(),
                &a.held,
                &a.created_at,
                &a.updated_at,
                &a.issuer,
            ],
        )?;
        if n != 1 {
            return Err(AuditError::Storage(
                "the console account to change is gone".into(),
            ));
        }
        if a.id != id {
            self.0.execute(
                "UPDATE console_group_members SET account_id = $2 WHERE account_id = $1",
                &[&id, &a.id],
            )?;
        }
        Ok(())
    }

    fn find_group(
        &mut self,
        issuer: &str,
        by: By<'_>,
        lock: bool,
    ) -> Result<Option<ConsoleGroup>, AuditError> {
        let (sql, value) = match by {
            By::Id(v) => (
                locked!(lock, groups, "WHERE issuer = $1 AND id = $2"),
                v.text(),
            ),
            By::Name(v) => (
                locked!(
                    lock,
                    groups,
                    "WHERE issuer = $1 AND display_name_key = $2 AND external_id IS NULL"
                ),
                v.key(),
            ),
            By::ExternalId(v) => (
                locked!(lock, groups, "WHERE issuer = $1 AND external_id = $2"),
                v.text(),
            ),
        };
        self.0
            .query_opt(sql, &[&issuer, &value])?
            .map(|r| group_row(&r))
            .transpose()
    }

    fn groups_by_name(
        &mut self,
        issuer: &str,
        name: &Text<'_>,
    ) -> Result<Vec<ConsoleGroup>, AuditError> {
        self.0
            .query(
                groups!(
                    "WHERE issuer = $1 AND display_name_key = $2 \
                     ORDER BY created_at, id COLLATE \"C\""
                ),
                &[&issuer, &name.key()],
            )?
            .iter()
            .map(group_row)
            .collect()
    }

    fn groups_of(
        &mut self,
        issuer: &str,
        accounts: &[&str],
    ) -> Result<BTreeMap<String, Vec<ConsoleGroup>>, AuditError> {
        let mut found: BTreeMap<String, Vec<ConsoleGroup>> = BTreeMap::new();
        // The columns of a group, in the order that `group_row` reads, then the account.
        for r in &self.0.query(
            "SELECT g.id, g.issuer, g.display_name, g.external_id, g.incomplete, g.created_at, \
             g.updated_at, a.id FROM console_group_members m \
             JOIN console_accounts a ON a.id = m.account_id \
             JOIN console_groups g ON g.id = m.group_id \
             WHERE m.account_id = ANY($2) AND a.issuer = $1 AND a.state <> 'deleted' \
             AND g.issuer = $1 ORDER BY g.created_at, g.id COLLATE \"C\"",
            &[&issuer, &accounts],
        )? {
            found.entry(get(r, 7)?).or_default().push(group_row(r)?);
        }
        Ok(found)
    }

    fn count_shown_members(
        &mut self,
        issuer: &str,
        groups: &[&str],
    ) -> Result<BTreeMap<String, usize>, AuditError> {
        self.0
            .query(
                "SELECT count(*), g.id FROM console_group_members m \
                 JOIN console_accounts a ON a.id = m.account_id \
                 JOIN console_groups g ON g.id = m.group_id \
                 WHERE m.group_id = ANY($2) AND g.issuer = $1 AND a.issuer = $1 \
                 AND a.state <> 'deleted' GROUP BY g.id",
                &[&issuer, &groups],
            )?
            .iter()
            .map(|r| Ok((get(r, 1)?, count(r)?)))
            .collect()
    }

    fn count_groups(&mut self, issuer: &str) -> Result<usize, AuditError> {
        count(&self.0.query_one(
            "SELECT count(*) FROM console_groups WHERE issuer = $1",
            &[&issuer],
        )?)
    }

    fn list_groups(
        &mut self,
        issuer: &str,
        offset: usize,
        max: usize,
    ) -> Result<Vec<ConsoleGroup>, AuditError> {
        self.0
            .query(
                groups!(
                    "WHERE issuer = $1 ORDER BY created_at, id COLLATE \"C\" LIMIT $2 OFFSET $3"
                ),
                &[&issuer, &limit(max), &limit(offset)],
            )?
            .iter()
            .map(group_row)
            .collect()
    }

    fn insert_group(&mut self, g: &ConsoleGroup) -> Result<(), AuditError> {
        self.0.execute(
            "INSERT INTO console_groups (id, issuer, display_name, display_name_key, \
             external_id, incomplete, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            &[
                &g.id,
                &g.issuer,
                &g.display_name,
                &name_key(&g.display_name),
                &g.external_id,
                &g.incomplete,
                &g.created_at,
                &g.updated_at,
            ],
        )?;
        Ok(())
    }

    fn write_group(&mut self, g: &ConsoleGroup) -> Result<(), AuditError> {
        let n = self.0.execute(
            "UPDATE console_groups SET display_name = $2, display_name_key = $3, \
             external_id = $4, incomplete = $5, updated_at = $6 WHERE id = $1 AND issuer = $7",
            &[
                &g.id,
                &g.display_name,
                &name_key(&g.display_name),
                &g.external_id,
                &g.incomplete,
                &g.updated_at,
                &g.issuer,
            ],
        )?;
        if n != 1 {
            return Err(AuditError::Storage(
                "the console group to change is gone".into(),
            ));
        }
        Ok(())
    }

    fn delete_group(&mut self, issuer: &str, id: &str) -> Result<(), AuditError> {
        self.0.execute(
            "DELETE FROM console_group_members WHERE group_id = $1",
            &[&id],
        )?;
        let n = self.0.execute(
            "DELETE FROM console_groups WHERE id = $1 AND issuer = $2",
            &[&id, &issuer],
        )?;
        if n != 1 {
            return Err(AuditError::Storage(
                "the console group to delete is gone".into(),
            ));
        }
        Ok(())
    }

    fn member_ids(&mut self, group: &str) -> Result<BTreeSet<String>, AuditError> {
        self.0
            .query(
                "SELECT account_id FROM console_group_members WHERE group_id = $1",
                &[&group],
            )?
            .iter()
            .map(|r| get(r, 0))
            .collect()
    }

    fn count_members(&mut self, issuer: &str) -> Result<usize, AuditError> {
        count(&self.0.query_one(
            "SELECT count(*) FROM console_group_members m JOIN console_groups g \
             ON g.id = m.group_id WHERE g.issuer = $1",
            &[&issuer],
        )?)
    }

    fn add_members(&mut self, group: &str, accounts: &[String]) -> Result<(), AuditError> {
        self.0.execute(
            "INSERT INTO console_group_members (group_id, account_id) \
             SELECT $1, a FROM unnest($2::text[]) AS a",
            &[&group, &accounts],
        )?;
        Ok(())
    }

    fn remove_members(&mut self, group: &str, accounts: &[String]) -> Result<(), AuditError> {
        self.0.execute(
            "DELETE FROM console_group_members WHERE group_id = $1 AND account_id = ANY($2)",
            &[&group, &accounts],
        )?;
        Ok(())
    }

    fn unknown_change(&mut self) -> Result<i64, AuditError> {
        self.0
            .query_opt("SELECT unknown_change FROM console_scim_state", &[])?
            .map_or(Ok(0), |r| get(&r, 0))
    }

    fn sign_out(
        &mut self,
        issuer: &str,
        whom: Whom<'_>,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<(i64, usize), AuditError> {
        let parts = whom.parts();
        let ids: Vec<&str> = parts.ids.into_iter().collect();
        let external_ids: Vec<&str> = parts.external_ids.into_iter().collect();
        let all_but = parts.all_but;
        // `$3` turns the list round: the rows on it, or every row that is not.
        self.0.query(
            "SELECT 1 FROM console_accounts WHERE issuer = $1 AND (id = ANY($2)) <> $3 \
             ORDER BY id COLLATE \"C\" FOR UPDATE",
            &[&issuer, &ids, &all_but],
        )?;
        let change: i64 = get(
            &self.0.query_one(
                "INSERT INTO console_scim_state AS s (id, change_counter, unknown_change) \
                 VALUES (1, 1, CASE WHEN $1 THEN 1 ELSE 0 END) ON CONFLICT (id) DO UPDATE SET \
                 change_counter = s.change_counter + 1, unknown_change = CASE WHEN $1 \
                 THEN s.change_counter + 1 ELSE s.unknown_change END \
                 RETURNING change_counter",
                &[&parts.without_a_row],
            )?,
            0,
        )?;
        self.0.execute(
            "UPDATE console_accounts SET last_change = $4 \
             WHERE issuer = $1 AND (id = ANY($2)) <> $3",
            &[&issuer, &ids, &all_but, &change],
        )?;
        self.0.query(
            "SELECT 1 FROM console_sessions WHERE issuer = $1 \
             AND COALESCE(external_id = ANY($2), false) <> $3 ORDER BY id_sha256 FOR UPDATE",
            &[&issuer, &external_ids, &all_but],
        )?;
        let (idle, step) = limits.cutoffs(now);
        let live = count(&self.0.query_one(
            "WITH gone AS (DELETE FROM console_sessions WHERE issuer = $1 \
             AND COALESCE(external_id = ANY($2), false) <> $3 RETURNING expires_at, last_seen) \
             SELECT count(*) FROM gone \
             WHERE expires_at > $4 AND last_seen > $5 AND last_seen <= $6",
            &[&issuer, &external_ids, &all_but, &now, &idle, &step],
        )?)?;
        Ok((change, live))
    }
}

impl PostgresLeaseStore {
    /// Run `f` on the account rows in one write transaction, under the lock every account
    /// write takes, and commit it. When the wait for the lock passes `lock_timeout`, or
    /// `statement_timeout` where that ends it first, nothing is written and the answer is
    /// [`AuditError::Overloaded`] ([`ACCOUNTS_BUSY`]).
    fn account_write<R>(
        &self,
        f: impl Fn(&mut dyn AccountRows) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        self.write(|tx| {
            plan_for_the_values(tx)?;
            // The statement does nothing but wait, so a timeout says that others are at work.
            lock_accounts(tx).map_err(|e| super::busy_on_wait(e, ACCOUNTS_BUSY))?;
            f(&mut PgRows(tx))
        })
    }

    /// Run `f` on the account rows as one snapshot has them.
    fn account_read<R>(
        &self,
        f: impl Fn(&mut dyn AccountRows) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        self.fenced_snapshot(|tx| {
            plan_for_the_values(tx)?;
            f(&mut PgRows(tx))
        })
    }
}

impl_console_account_store!(PostgresLeaseStore);

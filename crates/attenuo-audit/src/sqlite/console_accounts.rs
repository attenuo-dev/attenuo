//! The accounts and groups of console operators on SQLite (schema version 22):
//! [`ConsoleAccountStore`](crate::ConsoleAccountStore) for [`SqliteLeaseStore`]. Every write is
//! one `BEGIN IMMEDIATE` transaction under the file's write gate. The rules are in
//! [`crate::console_accounts`]; this file has the statements.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{params, Connection, OptionalExtension, Params, Row, TransactionBehavior};

use super::leases::SqliteLeaseStore;
use super::usize_to_i64;
use crate::console::ConsoleLimits;
use crate::console_accounts::{
    impl_console_account_store, name_key, AccountCounts, AccountRows, AccountState, By,
    ConsoleAccount, ConsoleGroup, Text, Whom,
};
use crate::error::AuditError;

/// The tables, their indexes and the columns of the console tables, made by migration 22.
/// The two `_key` columns hold a name in the form in which names are compared
/// ([`name_key`]: lower case, then NFC). Platform rows: no `tenant` column. `console_scim_state` has at most one row, and none is
/// inserted: a missing row reads as zeros and no settings.
pub(super) const CONSOLE_ACCOUNTS_SCHEMA: &str = "ALTER TABLE console_logins
    ADD COLUMN started_at_change INTEGER NOT NULL DEFAULT 0;
ALTER TABLE console_sessions ADD COLUMN external_id TEXT NULL;
ALTER TABLE console_sessions ADD COLUMN client_id TEXT NULL;
CREATE INDEX console_sessions_account_idx ON console_sessions(issuer, external_id);
CREATE TABLE console_accounts (
    id            TEXT    NOT NULL PRIMARY KEY,
    issuer        TEXT    NOT NULL,
    external_id   TEXT    NOT NULL,
    user_name     TEXT    NOT NULL,
    user_name_key TEXT    NOT NULL,
    state         TEXT    NOT NULL CHECK (state IN ('active', 'inactive', 'deleted')),
    held          INTEGER NOT NULL DEFAULT 0 CHECK (held IN (0, 1)),
    last_change   INTEGER NOT NULL DEFAULT 0 CHECK (last_change >= 0),
    created_at    INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL
) WITHOUT ROWID;
CREATE UNIQUE INDEX console_accounts_external_idx ON console_accounts(issuer, external_id);
CREATE UNIQUE INDEX console_accounts_name_idx ON console_accounts(issuer, user_name_key)
    WHERE state <> 'deleted';
CREATE TABLE console_groups (
    id               TEXT    NOT NULL PRIMARY KEY,
    issuer           TEXT    NOT NULL,
    display_name     TEXT    NOT NULL,
    display_name_key TEXT    NOT NULL,
    external_id      TEXT    NULL,
    incomplete       INTEGER NOT NULL DEFAULT 0 CHECK (incomplete IN (0, 1)),
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL
) WITHOUT ROWID;
CREATE UNIQUE INDEX console_groups_external_idx ON console_groups(issuer, external_id)
    WHERE external_id IS NOT NULL;
CREATE UNIQUE INDEX console_groups_name_idx ON console_groups(issuer, display_name_key)
    WHERE external_id IS NULL;
CREATE TABLE console_group_members (
    group_id   TEXT NOT NULL,
    account_id TEXT NOT NULL,
    PRIMARY KEY (group_id, account_id)
) WITHOUT ROWID;
CREATE INDEX console_group_members_account_idx ON console_group_members(account_id);
CREATE TABLE console_scim_state (
    id               INTEGER PRIMARY KEY CHECK (id = 1),
    change_counter   INTEGER NOT NULL DEFAULT 0 CHECK (change_counter >= 0),
    unknown_change   INTEGER NOT NULL DEFAULT 0 CHECK (unknown_change >= 0),
    issuer           TEXT    NULL,
    client_id        TEXT    NULL,
    join_claim       TEXT    NULL,
    unknown_accounts TEXT    NULL CHECK (unknown_accounts IN ('refuse', 'allow')),
    CHECK ((issuer IS NULL) = (client_id IS NULL)
        AND (issuer IS NULL) = (join_claim IS NULL)
        AND (issuer IS NULL) = (unknown_accounts IS NULL))
);";

/// `SELECT` of every column of an account, in the order [`account_row`] reads.
macro_rules! accounts {
    ($rest:literal) => {
        concat!(
            "SELECT id, issuer, external_id, user_name, state, held, last_change, created_at, \
             updated_at FROM console_accounts ",
            $rest
        )
    };
}

/// `SELECT` of every column of a group, in the order [`group_row`] reads.
macro_rules! groups {
    ($rest:literal) => {
        concat!(
            "SELECT id, issuer, display_name, external_id, incomplete, created_at, updated_at \
             FROM console_groups ",
            $rest
        )
    };
}

fn account_row(r: &Row<'_>) -> Result<ConsoleAccount, AuditError> {
    let state: String = r.get(4)?;
    Ok(ConsoleAccount {
        id: r.get(0)?,
        issuer: r.get(1)?,
        external_id: r.get(2)?,
        user_name: r.get(3)?,
        state: AccountState::from_text(&state)?,
        held: r.get(5)?,
        last_change: r.get(6)?,
        created_at: r.get(7)?,
        updated_at: r.get(8)?,
    })
}

fn group_row(r: &Row<'_>) -> Result<ConsoleGroup, AuditError> {
    Ok(ConsoleGroup {
        id: r.get(0)?,
        issuer: r.get(1)?,
        display_name: r.get(2)?,
        external_id: r.get(3)?,
        incomplete: r.get(4)?,
        created_at: r.get(5)?,
        updated_at: r.get(6)?,
    })
}

/// [`AccountRows`] on one transaction (or, for a read, on one connection).
pub(super) struct SqliteRows<'a>(pub(super) &'a Connection);

impl SqliteRows<'_> {
    fn all<T>(
        &self,
        sql: &str,
        p: impl Params,
        read: fn(&Row<'_>) -> Result<T, AuditError>,
    ) -> Result<Vec<T>, AuditError> {
        let mut stmt = self.0.prepare_cached(sql)?;
        let mut rows = stmt.query(p)?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            out.push(read(r)?);
        }
        Ok(out)
    }

    fn count(&self, sql: &str, p: impl Params) -> Result<usize, AuditError> {
        let n: i64 = self.0.prepare_cached(sql)?.query_row(p, |r| r.get(0))?;
        Ok(usize::try_from(n).unwrap_or(0))
    }

    fn execute(&self, sql: &str, p: impl Params) -> Result<usize, AuditError> {
        Ok(self.0.prepare_cached(sql)?.execute(p)?)
    }
}

impl AccountRows for SqliteRows<'_> {
    fn find_account(
        &mut self,
        issuer: &str,
        by: By<'_>,
        _lock: bool,
    ) -> Result<Option<ConsoleAccount>, AuditError> {
        let (sql, value) = match by {
            By::Id(v) => (accounts!("WHERE issuer = ?1 AND id = ?2"), v.text()),
            By::Name(v) => (
                accounts!("WHERE issuer = ?1 AND user_name_key = ?2 AND state <> 'deleted'"),
                v.key(),
            ),
            By::ExternalId(v) => (
                accounts!("WHERE issuer = ?1 AND external_id = ?2"),
                v.text(),
            ),
        };
        Ok(self.all(sql, params![issuer, value], account_row)?.pop())
    }

    fn accounts_by_id(
        &mut self,
        issuer: &str,
        ids: &BTreeSet<String>,
    ) -> Result<BTreeMap<String, ConsoleAccount>, AuditError> {
        let mut found = BTreeMap::new();
        for id in ids {
            let row = self.all(
                accounts!("WHERE issuer = ?1 AND id = ?2"),
                params![issuer, id],
                account_row,
            )?;
            for a in row {
                found.insert(id.clone(), a);
            }
        }
        Ok(found)
    }

    fn count_accounts(&mut self, issuer: &str, with_deleted: bool) -> Result<usize, AuditError> {
        self.count(
            "SELECT count(*) FROM console_accounts WHERE issuer = ?1 \
             AND (?2 OR state <> 'deleted')",
            params![issuer, with_deleted],
        )
    }

    fn count_by_state(&mut self, issuer: &str) -> Result<AccountCounts, AuditError> {
        let mut counts = AccountCounts::default();
        for (state, held, n) in self.all(
            "SELECT state, held, count(*) FROM console_accounts WHERE issuer = ?1 \
             GROUP BY state, held",
            params![issuer],
            |r| Ok((r.get::<_, String>(0)?, r.get(1)?, r.get::<_, i64>(2)?)),
        )? {
            counts.add(
                AccountState::from_text(&state)?,
                held,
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
        limit: usize,
    ) -> Result<Vec<ConsoleAccount>, AuditError> {
        self.all(
            accounts!(
                "WHERE issuer = ?1 AND (?2 OR state <> 'deleted') ORDER BY created_at, id \
                 LIMIT ?3 OFFSET ?4"
            ),
            params![
                issuer,
                with_deleted,
                usize_to_i64(limit),
                usize_to_i64(offset)
            ],
            account_row,
        )
    }

    fn insert_account(&mut self, a: &ConsoleAccount) -> Result<(), AuditError> {
        self.execute(
            "INSERT INTO console_accounts (id, issuer, external_id, user_name, user_name_key, \
             state, held, last_change, created_at, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                a.id,
                a.issuer,
                a.external_id,
                a.user_name,
                name_key(&a.user_name),
                a.state.as_str(),
                a.held,
                a.last_change,
                a.created_at,
                a.updated_at
            ],
        )?;
        Ok(())
    }

    fn write_account(&mut self, id: &str, a: &ConsoleAccount) -> Result<(), AuditError> {
        let n = self.execute(
            "UPDATE console_accounts SET id = ?2, user_name = ?3, user_name_key = ?4, \
             state = ?5, held = ?6, created_at = ?7, updated_at = ?8 \
             WHERE id = ?1 AND issuer = ?9",
            params![
                id,
                a.id,
                a.user_name,
                name_key(&a.user_name),
                a.state.as_str(),
                a.held,
                a.created_at,
                a.updated_at,
                a.issuer
            ],
        )?;
        if n != 1 {
            return Err(AuditError::Storage(
                "the console account to change is gone".into(),
            ));
        }
        if a.id != id {
            self.execute(
                "UPDATE console_group_members SET account_id = ?2 WHERE account_id = ?1",
                params![id, a.id],
            )?;
        }
        Ok(())
    }

    fn find_group(
        &mut self,
        issuer: &str,
        by: By<'_>,
        _lock: bool,
    ) -> Result<Option<ConsoleGroup>, AuditError> {
        let (sql, value) = match by {
            By::Id(v) => (groups!("WHERE issuer = ?1 AND id = ?2"), v.text()),
            By::Name(v) => (
                groups!("WHERE issuer = ?1 AND display_name_key = ?2 AND external_id IS NULL"),
                v.key(),
            ),
            By::ExternalId(v) => (groups!("WHERE issuer = ?1 AND external_id = ?2"), v.text()),
        };
        Ok(self.all(sql, params![issuer, value], group_row)?.pop())
    }

    fn groups_by_name(
        &mut self,
        issuer: &str,
        name: &Text<'_>,
    ) -> Result<Vec<ConsoleGroup>, AuditError> {
        self.all(
            groups!("WHERE issuer = ?1 AND display_name_key = ?2 ORDER BY created_at, id"),
            params![issuer, name.key()],
            group_row,
        )
    }

    fn groups_of(
        &mut self,
        issuer: &str,
        accounts: &[&str],
    ) -> Result<BTreeMap<String, Vec<ConsoleGroup>>, AuditError> {
        let mut found = BTreeMap::new();
        for account in accounts {
            let rows = self.all(
                groups!(
                    "WHERE issuer = ?1 AND id IN (SELECT m.group_id FROM console_group_members m \
                     JOIN console_accounts a ON a.id = m.account_id WHERE a.id = ?2 \
                     AND a.issuer = ?1 AND a.state <> 'deleted') ORDER BY created_at, id"
                ),
                params![issuer, account],
                group_row,
            )?;
            if !rows.is_empty() {
                found.insert((*account).to_owned(), rows);
            }
        }
        Ok(found)
    }

    fn count_shown_members(
        &mut self,
        issuer: &str,
        groups: &[&str],
    ) -> Result<BTreeMap<String, usize>, AuditError> {
        let mut found = BTreeMap::new();
        for group in groups {
            let n = self.count(
                "SELECT count(*) FROM console_group_members m \
                 JOIN console_accounts a ON a.id = m.account_id \
                 JOIN console_groups g ON g.id = m.group_id \
                 WHERE m.group_id = ?2 AND g.issuer = ?1 AND a.issuer = ?1 \
                 AND a.state <> 'deleted'",
                params![issuer, group],
            )?;
            if n > 0 {
                found.insert((*group).to_owned(), n);
            }
        }
        Ok(found)
    }

    fn count_groups(&mut self, issuer: &str) -> Result<usize, AuditError> {
        self.count(
            "SELECT count(*) FROM console_groups WHERE issuer = ?1",
            params![issuer],
        )
    }

    fn list_groups(
        &mut self,
        issuer: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<ConsoleGroup>, AuditError> {
        self.all(
            groups!("WHERE issuer = ?1 ORDER BY created_at, id LIMIT ?2 OFFSET ?3"),
            params![issuer, usize_to_i64(limit), usize_to_i64(offset)],
            group_row,
        )
    }

    fn insert_group(&mut self, g: &ConsoleGroup) -> Result<(), AuditError> {
        self.execute(
            "INSERT INTO console_groups (id, issuer, display_name, display_name_key, \
             external_id, incomplete, created_at, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                g.id,
                g.issuer,
                g.display_name,
                name_key(&g.display_name),
                g.external_id,
                g.incomplete,
                g.created_at,
                g.updated_at
            ],
        )?;
        Ok(())
    }

    fn write_group(&mut self, g: &ConsoleGroup) -> Result<(), AuditError> {
        let n = self.execute(
            "UPDATE console_groups SET display_name = ?2, display_name_key = ?3, \
             external_id = ?4, incomplete = ?5, updated_at = ?6 WHERE id = ?1 AND issuer = ?7",
            params![
                g.id,
                g.display_name,
                name_key(&g.display_name),
                g.external_id,
                g.incomplete,
                g.updated_at,
                g.issuer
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
        self.execute(
            "DELETE FROM console_group_members WHERE group_id = ?1",
            params![id],
        )?;
        let n = self.execute(
            "DELETE FROM console_groups WHERE id = ?1 AND issuer = ?2",
            params![id, issuer],
        )?;
        if n != 1 {
            return Err(AuditError::Storage(
                "the console group to delete is gone".into(),
            ));
        }
        Ok(())
    }

    fn member_ids(&mut self, group: &str) -> Result<BTreeSet<String>, AuditError> {
        let ids = self.all(
            "SELECT account_id FROM console_group_members WHERE group_id = ?1",
            params![group],
            |r| Ok(r.get::<_, String>(0)?),
        )?;
        Ok(ids.into_iter().collect())
    }

    fn count_members(&mut self, issuer: &str) -> Result<usize, AuditError> {
        self.count(
            "SELECT count(*) FROM console_group_members m JOIN console_groups g \
             ON g.id = m.group_id WHERE g.issuer = ?1",
            params![issuer],
        )
    }

    fn add_members(&mut self, group: &str, accounts: &[String]) -> Result<(), AuditError> {
        for a in accounts {
            self.execute(
                "INSERT INTO console_group_members (group_id, account_id) VALUES (?1, ?2)",
                params![group, a],
            )?;
        }
        Ok(())
    }

    fn remove_members(&mut self, group: &str, accounts: &[String]) -> Result<(), AuditError> {
        for a in accounts {
            self.execute(
                "DELETE FROM console_group_members WHERE group_id = ?1 AND account_id = ?2",
                params![group, a],
            )?;
        }
        Ok(())
    }

    fn unknown_change(&mut self) -> Result<i64, AuditError> {
        Ok(self
            .0
            .query_row("SELECT unknown_change FROM console_scim_state", [], |r| {
                r.get(0)
            })
            .optional()?
            .unwrap_or(0))
    }

    fn sign_out(
        &mut self,
        issuer: &str,
        whom: Whom<'_>,
        limits: &ConsoleLimits,
        now: i64,
    ) -> Result<(i64, usize), AuditError> {
        let parts = whom.parts();
        let change: i64 = self.0.query_row(
            "INSERT INTO console_scim_state (id, change_counter, unknown_change) \
             VALUES (1, 1, CASE WHEN ?1 THEN 1 ELSE 0 END) ON CONFLICT (id) DO UPDATE SET \
             change_counter = change_counter + 1, unknown_change = CASE WHEN ?1 \
             THEN change_counter + 1 ELSE unknown_change END RETURNING change_counter",
            params![parts.without_a_row],
            |r| r.get(0),
        )?;
        // Decided here, not in SQL: a list of any length and any text needs no quoting.
        let accounts: Vec<String> = if parts.all_but {
            self.all(
                "SELECT id FROM console_accounts WHERE issuer = ?1",
                params![issuer],
                |r| Ok(r.get::<_, String>(0)?),
            )?
            .into_iter()
            .filter(|id| !parts.ids.contains(id.as_str()))
            .collect()
        } else {
            parts.ids.iter().map(|id| (*id).to_owned()).collect()
        };
        for id in &accounts {
            self.execute(
                "UPDATE console_accounts SET last_change = ?3 WHERE issuer = ?1 AND id = ?2",
                params![issuer, id, change],
            )?;
        }
        let listed = &parts.external_ids;
        let external_ids: Vec<Option<String>> = if parts.all_but {
            self.all(
                "SELECT DISTINCT external_id FROM console_sessions WHERE issuer = ?1",
                params![issuer],
                |r| Ok(r.get::<_, Option<String>>(0)?),
            )?
            .into_iter()
            .filter(|e| !e.as_deref().is_some_and(|e| listed.contains(e)))
            .collect()
        } else {
            listed.iter().map(|e| Some((*e).to_owned())).collect()
        };
        let (idle, step) = limits.cutoffs(now);
        let mut live = 0;
        for e in &external_ids {
            live += self.count(
                "SELECT count(*) FROM console_sessions WHERE issuer = ?1 AND external_id IS ?2 \
                 AND expires_at > ?3 AND last_seen > ?4 AND last_seen <= ?5",
                params![issuer, e, now, idle, step],
            )?;
            self.execute(
                "DELETE FROM console_sessions WHERE issuer = ?1 AND external_id IS ?2",
                params![issuer, e],
            )?;
        }
        Ok((change, live))
    }
}

impl SqliteLeaseStore {
    /// Run `f` on the account rows in one write transaction, and commit it.
    fn account_write<R>(
        &self,
        f: impl Fn(&mut dyn AccountRows) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        let _gate = self.gate.hold();
        let mut conn = self.conn.lock()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let done = f(&mut SqliteRows(&tx))?;
        tx.commit()?;
        Ok(done)
    }

    /// Run `f` on the account rows as one snapshot has them.
    fn account_read<R>(
        &self,
        f: impl Fn(&mut dyn AccountRows) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        let mut conn = self.conn.lock()?;
        let tx = conn.transaction()?;
        f(&mut SqliteRows(&tx))
    }
}

impl_console_account_store!(SqliteLeaseStore);

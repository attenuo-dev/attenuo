//! What a rewrap replaced, for the schema's owner ([`PostgresReplacedKeys`]): the kept rows of
//! `encryption_replaced` (schema 28) read beside the rows they came from, put back, and deleted
//! once they are older than an age. `attenuo store restore-keys` and `store purge-replaced-keys`
//! stand on it (ADR-0040, amendment of 2026-12-25 on the stores).
//!
//! The server's login can put bytes in the place of a wrapped key that open nothing. It can
//! neither read nor change what was there before, so the owner can put that back. Whether a row
//! opens is for the caller to find out, who has the KEK; nothing here can tell. That login can also
//! add as many kept rows as it likes, and rows that are no keys: neither stops a read.
//!
//! **What a restore replaces is kept too**, in the same transaction, so a restore can be undone
//! like a rewrap. It changes the three columns of the KEK and the bytes, never the id, the
//! commitment or the state, and only over the bytes that were read. No node leads meanwhile: the
//! transaction holds the lease's row.
//!
//! Only the default tenant has keys today (`[tenancy]` beside `[encryption]` is refused), so a
//! restore is of its rows. The purge goes through every tenant's.

use std::collections::{BTreeMap, HashSet};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use attenuo_core::TenantId;

use super::enable::{check_login, no_node_leads};
use super::enable_encryption::{budget_meta, schema_current, Session, READ};
use super::opening::key_entries;
use super::trust::Trust;
use super::{get, parse_time, PostgresConfig, Scope, Tx, TENANT_SETTING};
use crate::enable::EnableCommandError;
use crate::error::AuditError;
use crate::hmac_keys::{StoredForm, HMAC_KEYS};
use crate::key_rows::KeyRowPurpose;
use crate::replaced_keys::{HeldKeys, Kept, KeptKey, KeptRunLimitKeys, KeyInPlace, PutBack};
use crate::sealed_log::KEY_RECORD_TOOLS;

/// The owner's side of `encryption_replaced`. It holds the migration's lock until it is dropped,
/// so no other offline command works on the schema meanwhile.
#[derive(Debug)]
pub struct PostgresReplacedKeys {
    session: Mutex<Session>,
}

fn changed() -> EnableCommandError {
    EnableCommandError::Failed(AuditError::Storage(
        "a row changed after it was read: nothing was put back. Stop every server, then run this \
         again"
            .into(),
    ))
}

impl PostgresReplacedKeys {
    /// Log in to the schema of `config` as its owner and take the migration's lock. Nothing is
    /// written.
    ///
    /// # Errors
    ///
    /// [`EnableCommandError::Refused`] (`not_owner`, `schema_not_current`, `in_use` when another
    /// offline command holds the lock, `session_moved`); an error of the database.
    pub fn begin(config: &PostgresConfig) -> Result<Self, EnableCommandError> {
        let mut session = Session::open(config)?;
        check_login(&mut session.tx())?;
        session.run(READ, |tx| Ok((false, schema_current(tx)?)))?;
        Ok(Self {
            session: Mutex::new(session),
        })
    }

    fn run<R>(
        &self,
        mode: &str,
        f: impl FnOnce(&mut Tx<'_>) -> Result<(bool, R), EnableCommandError>,
    ) -> Result<R, EnableCommandError> {
        let mut session = self.session.lock().unwrap_or_else(PoisonError::into_inner);
        session.run(mode, f)
    }

    /// The keys of the default tenant as they are stored. What was kept of them is read through
    /// [`Kept`]. Nothing is written.
    ///
    /// # Errors
    ///
    /// [`EnableCommandError::Refused`] (`in_use`) while a node leads; an error of the database.
    pub fn held(&self) -> Result<HeldKeys, EnableCommandError> {
        self.run(READ, |tx| {
            no_node_leads(tx, false)?;
            let tenant = TenantId::default_tenant();
            // A log that cannot be read tells nothing about a key.
            let trust = Trust::default();
            let mut recorded = Some(HashSet::new());
            for tool in KEY_RECORD_TOOLS {
                let entries = key_entries(tx, &trust, tool);
                recorded = recorded.zip(entries.ok()).map(|(mut ids, entries)| {
                    let named = entries.into_iter().filter_map(|e| e.record.encryption);
                    ids.extend(named.map(|key| key.key_id));
                    ids
                });
            }
            // The columns that a restore needs, and no more: a damaged one stops nothing.
            let keys = tx
                .query(
                    "SELECT dek_id, purpose, kek_version, wrapped, commitment \
                     FROM encryption_keys WHERE tenant = $1 ORDER BY created_at, dek_id",
                    &[&tenant.as_str()],
                )?
                .iter()
                .map(|r| {
                    let (id, purpose): (String, String) = (get(r, 0)?, get(r, 1)?);
                    Ok(KeyInPlace {
                        recorded: recorded.as_ref().is_none_or(|ids| ids.contains(&id)),
                        id,
                        purpose: KeyRowPurpose::parse(&purpose)?,
                        kek_version: u32::try_from(get::<i64>(r, 2)?).ok(),
                        wrapped: get(r, 3)?,
                        commitment: get(r, 4)?,
                    })
                })
                .collect::<Result<_, AuditError>>()?;
            let meta = budget_meta(tx)?;
            let run_limits = three(&meta);
            let first: Option<i64> = get(&tx.query_one("SELECT min(seq) FROM audit", &[])?, 0)?;
            let held = HeldKeys {
                keys,
                clear: run_limits.is_some()
                    && matches!(StoredForm::of(&meta), Ok(StoredForm::Clear)),
                run_limits,
                // The first entry of a log has the number 1.
                pruned: first != Some(1),
            };
            Ok((false, held))
        })
    }

    /// Put `back` in the place of what stands there, in one transaction, and keep what it
    /// replaces. All of it, or nothing.
    ///
    /// # Errors
    ///
    /// [`EnableCommandError::Refused`] (`in_use`) while a node leads;
    /// [`EnableCommandError::Failed`] when a row is not as it was read, with nothing written;
    /// [`EnableCommandError::NotConfirmed`] when the commit is not known to have been made; an
    /// error of the database.
    pub fn put_back(&self, back: &PutBack<'_>) -> Result<(), EnableCommandError> {
        let tenant = TenantId::default_tenant();
        self.run("BEGIN ISOLATION LEVEL READ COMMITTED;", |tx| {
            no_node_leads(tx, true)?;
            tx.batch(&Scope::Tenant(&tenant).settings_sql()?)?;
            let t = tenant.as_str();
            for (row, kept) in &back.keys {
                if row.id != kept.id {
                    return Err(changed());
                }
                let held = tx.execute(
                    "INSERT INTO encryption_replaced \
                     (tenant, kind, id, kek_backend, kek_ref, kek_version, wrapped) \
                     SELECT tenant, 'key', dek_id, kek_backend, kek_ref, kek_version, wrapped \
                     FROM encryption_keys WHERE tenant = $1 AND dek_id = $2 AND wrapped = $3 \
                     FOR UPDATE",
                    &[&t, &row.id, &row.wrapped],
                )?;
                let put = tx.execute(
                    "UPDATE encryption_keys k SET kek_backend = r.kek_backend, \
                     kek_ref = r.kek_ref, kek_version = r.kek_version, wrapped = r.wrapped \
                     FROM encryption_replaced r WHERE k.tenant = $1 AND k.dek_id = $2 \
                     AND k.wrapped = $3 AND r.n = $4 AND r.tenant = $1 AND r.id = $2",
                    &[&t, &row.id, &row.wrapped, &kept.n],
                )?;
                if (held, put) != (1, 1) {
                    return Err(changed());
                }
            }
            if let Some((now, kept)) = &back.run_limits {
                for ((name, now), sealed) in HMAC_KEYS.iter().zip(*now).zip(&kept.sealed) {
                    let held = tx.execute(
                        "INSERT INTO encryption_replaced (tenant, kind, id, sealed) \
                         SELECT $1, 'run_limit_key', key, value FROM budget_meta \
                         WHERE key = $2 AND value = $3 FOR UPDATE",
                        &[&t, name, now],
                    )?;
                    let put = tx.execute(
                        "UPDATE budget_meta SET value = $3 WHERE key = $1 AND value = $2",
                        &[name, now, sealed],
                    )?;
                    if (held, put) != (1, 1) {
                        return Err(changed());
                    }
                }
            }
            Ok((true, ()))
        })
    }

    /// Delete every kept row, of every tenant, that was replaced longer ago than `age`, by the
    /// database's clock, and say how many there were. With `dry_run` it only counts them. Servers
    /// may run meanwhile.
    ///
    /// # Errors
    ///
    /// [`EnableCommandError::NotConfirmed`] when the commit is not known to have been made; an
    /// error of the database.
    pub fn purge(&self, age: Duration, dry_run: bool) -> Result<u64, EnableCommandError> {
        let secs = i64::try_from(age.as_secs()).unwrap_or(i64::MAX);
        self.run("BEGIN ISOLATION LEVEL REPEATABLE READ;", |tx| {
            let tenants = tx
                .query(
                    "SELECT tenant, count(*) FROM encryption_replaced \
                     WHERE replaced_at < now() - make_interval(secs => $1::bigint) \
                     GROUP BY tenant ORDER BY tenant",
                    &[&secs],
                )?
                .iter()
                .map(|r| Ok((get(r, 0)?, get(r, 1)?)))
                .collect::<Result<Vec<(String, i64)>, AuditError>>()?;
            let mut purged = 0;
            for (name, there) in tenants {
                if dry_run {
                    purged += u64::try_from(there).unwrap_or_default();
                    continue;
                }
                // Only the tenant's own scope deletes its rows. The name is taken as it stands: the
                // table allows some that no tenant can have, and one such row must not hold up the
                // others.
                tx.query_one("SELECT set_config($1, $2, true)", &[&TENANT_SETTING, &name])?;
                purged += tx.execute(
                    "DELETE FROM encryption_replaced WHERE tenant = $2 \
                     AND replaced_at < now() - make_interval(secs => $1::bigint)",
                    &[&secs, &name],
                )?;
            }
            Ok((!dry_run, purged))
        })
    }
}

impl Kept for PostgresReplacedKeys {
    fn keys_of(&self, id: &str) -> Result<Vec<i64>, EnableCommandError> {
        self.run(READ, |tx| {
            let rows = tx.query(
                "SELECT n FROM encryption_replaced \
                 WHERE tenant = $1 AND kind = 'key' AND id = $2 ORDER BY n",
                &[&TenantId::default_tenant().as_str(), &id],
            )?;
            let all = rows.iter().map(|r| get(r, 0)).collect::<Result<_, _>>()?;
            Ok((false, all))
        })
    }

    fn key(&self, n: i64) -> Result<Option<KeptKey>, EnableCommandError> {
        self.run(READ, |tx| {
            let row = tx.query_opt(
                "SELECT id, kek_version, wrapped, \
                 to_char(replaced_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') \
                 FROM encryption_replaced WHERE tenant = $1 AND kind = 'key' AND n = $2",
                &[&TenantId::default_tenant().as_str(), &n],
            )?;
            let Some(row) = row else {
                return Ok((false, None));
            };
            let Ok(kek_version) = u32::try_from(get::<i64>(&row, 1)?) else {
                return Ok((false, None));
            };
            let key = KeptKey {
                n,
                id: get(&row, 0)?,
                kek_version,
                wrapped: get(&row, 2)?,
                replaced_at: parse_time(&get::<String>(&row, 3)?)?,
            };
            Ok((false, Some(key)))
        })
    }

    fn run_limit_sets(&self) -> Result<Vec<[i64; 3]>, EnableCommandError> {
        self.run(READ, |tx| {
            let rows = tx.query(
                "SELECT n, id FROM encryption_replaced \
                 WHERE tenant = $1 AND kind = 'run_limit_key' ORDER BY n",
                &[&TenantId::default_tenant().as_str()],
            )?;
            let rows = rows
                .iter()
                .map(|r| Ok((get(r, 0)?, get(r, 1)?)))
                .collect::<Result<Vec<_>, AuditError>>()?;
            Ok((false, sets(&rows)))
        })
    }

    fn run_limit_set(&self, set: [i64; 3]) -> Result<Option<KeptRunLimitKeys>, EnableCommandError> {
        self.run(READ, |tx| {
            let rows = tx.query(
                "SELECT sealed, \
                 to_char(replaced_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') \
                 FROM encryption_replaced \
                 WHERE tenant = $1 AND kind = 'run_limit_key' AND n IN ($2, $3, $4) ORDER BY n",
                &[
                    &TenantId::default_tenant().as_str(),
                    &set[0],
                    &set[1],
                    &set[2],
                ],
            )?;
            let [value, span, user] = &rows[..] else {
                return Ok((false, None));
            };
            let kept = KeptRunLimitKeys {
                sealed: [get(value, 0)?, get(span, 0)?, get(user, 0)?],
                replaced_at: parse_time(&get::<String>(user, 1)?)?,
            };
            Ok((false, Some(kept)))
        })
    }
}

/// The three rows of the run limits' keys, in the order of [`HMAC_KEYS`].
fn three(meta: &BTreeMap<String, String>) -> Option<[String; 3]> {
    let [Some(value), Some(span), Some(user)] = HMAC_KEYS.map(|name| meta.get(name).cloned())
    else {
        return None;
    };
    Some([value, span, user])
}

/// The kept `rows` (`n` and name), oldest first, as the sets they were replaced in. The three of a
/// set are written in the order of [`HMAC_KEYS`] under the locks of the rows they came from, so no
/// other set is among them. What is no set is left out.
fn sets(rows: &[(i64, String)]) -> Vec<[i64; 3]> {
    let mut found = Vec::new();
    let mut at = 0;
    while let Some([value, span, user]) = rows.get(at..at + 3) {
        let names = [&value.1, &span.1, &user.1];
        if names
            .into_iter()
            .zip(HMAC_KEYS)
            .all(|(row, name)| row == name)
        {
            found.push([value.0, span.0, user.0]);
            at += 3;
        } else {
            at += 1;
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_set_is_the_three_that_were_replaced_together() {
        let [v, s, u] = HMAC_KEYS;
        let row = |n: i64, name: &str| (n, name.to_owned());
        // A purge can cut a set, and leaves its end.
        let rows = [
            (2, s),
            (3, u),
            (4, v),
            (5, s),
            (6, u),
            (9, v),
            (10, s),
            (11, u),
            (12, v),
        ];
        let rows = rows.map(|(n, name)| row(n, name));
        assert_eq!(sets(&rows), [[4, 5, 6], [9, 10, 11]]);
        assert!(sets(&[]).is_empty());
    }
}

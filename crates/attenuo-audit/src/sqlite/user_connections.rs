//! The connections of users (`user_connections`) on SQLite: the transactions of
//! [`crate::sealed_connections`], which says what runs between them. Every write is one
//! `BEGIN IMMEDIATE` transaction under the file's write gate, committed with `synchronous=FULL`:
//! a provider that replaced a refresh token takes the older one no more, so the new one must be
//! on disk before it is used.
//!
//! A commit whose sync fails is undone in this process, and can be whole in the file for the next
//! process that opens it, until something else is written there. So a deletion that finds nothing
//! writes too ([`write_over`]): what it did not find is then not in the file either.

use std::sync::Arc;

use attenuo_core::TenantId;
use rusqlite::{params, params_from_iter, OptionalExtension, Params, Row, ToSql, Transaction};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use super::key_rows::utc_text;
use super::leases::SqliteLeaseStore;
use super::usize_to_i64;
use crate::error::AuditError;
#[cfg(any(test, feature = "testing"))]
use crate::sealed_connections::UNTAGGED_PAGE;
use crate::sealed_connections::{
    user_connections_by_rows, wrote, ConnectionRows, ListedRow, NewConnection, NewCredential,
    StoredConnection, UserRow, Wrote,
};
use crate::store_copy::USER_CONNECTIONS;
use crate::user_connections::{
    stored_time, ConnectionChange, ConnectionRef, ConnectionState, DeletedConnection,
    ProviderDeletion,
};
use crate::value_seal::{ConnectionCells, TenantSealer};

/// `?n, ?n+1, ...` for `count` values.
fn places(from: usize, count: usize) -> String {
    let all: Vec<String> = (from..from + count).map(|i| format!("?{i}")).collect();
    all.join(", ")
}

/// `first`, then `tags`.
fn with_tags<'a>(first: &[&'a dyn ToSql], tags: &'a [String]) -> Vec<&'a dyn ToSql> {
    let mut all = first.to_vec();
    all.extend(tags.iter().map(|t| t as &dyn ToSql));
    all
}

fn version_of(stored: i64) -> Result<u64, AuditError> {
    u64::try_from(stored)
        .map_err(|_| AuditError::Storage("a user connection's version is out of range".into()))
}

/// The time `at`, as the table holds it.
fn time_text(at: OffsetDateTime) -> Result<String, AuditError> {
    utc_text(stored_time(at)?)
}

/// Run `sql`, a deletion that returns id, provider and state: what it deleted.
fn deleted(
    tx: &Transaction<'_>,
    sql: &str,
    params: impl Params,
) -> Result<Vec<DeletedConnection>, AuditError> {
    let mut stmt = tx.prepare(sql)?;
    let mut rows = stmt.query(params)?;
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        let state: String = r.get(2)?;
        out.push(DeletedConnection {
            id: r.get(0)?,
            provider: r.get(1)?,
            state: ConnectionState::parse(&state)?,
        });
    }
    Ok(out)
}

/// Write a page to the file and change no connection: the count of the positions goes up by one,
/// which leaves out a number and nothing else. The write takes the place in the write-ahead log of
/// a transaction whose sync failed. It has to change a value, since SQLite writes no page for an
/// update that leaves every value as it was.
fn write_over(tx: &Transaction<'_>) -> Result<(), AuditError> {
    let table = USER_CONNECTIONS.name;
    let counted = tx.execute(
        "UPDATE sqlite_sequence SET seq = seq + 1 WHERE name = ?1",
        [table],
    )?;
    // Nothing was counted yet: no connection was ever stored in this file.
    if counted == 0 {
        tx.execute(
            "INSERT INTO sqlite_sequence (name, seq) VALUES (?1, 1)",
            [table],
        )?;
    }
    Ok(())
}

/// [`deleted`], for a deletion whose "nothing" has to hold for the file too: it writes all the same
/// when it found nothing ([`write_over`]).
fn deletion(
    tx: &Transaction<'_>,
    sql: &str,
    params: impl Params,
) -> Result<Vec<DeletedConnection>, AuditError> {
    let gone = deleted(tx, sql, params)?;
    if gone.is_empty() {
        write_over(tx)?;
    }
    Ok(gone)
}

fn stored_row(r: &Row<'_>) -> Result<StoredConnection, AuditError> {
    let (created, updated): (String, String) = (r.get(5)?, r.get(6)?);
    Ok(StoredConnection {
        at: ConnectionRef {
            id: r.get(0)?,
            version: version_of(r.get(1)?)?,
        },
        provider: r.get(7)?,
        cells: ConnectionCells {
            user_tag: r.get(2)?,
            user_info: r.get(3)?,
            credential: r.get(4)?,
        },
        created_at: OffsetDateTime::parse(&created, &Rfc3339)?,
        updated_at: OffsetDateTime::parse(&updated, &Rfc3339)?,
    })
}

fn listed_row(r: &Row<'_>) -> Result<ListedRow, AuditError> {
    let (state, created, updated): (String, String, String) = (r.get(3)?, r.get(4)?, r.get(5)?);
    Ok(ListedRow {
        at: ConnectionRef {
            id: r.get(0)?,
            version: version_of(r.get(6)?)?,
        },
        provider: r.get(1)?,
        user_info: r.get(2)?,
        state: ConnectionState::parse(&state)?,
        position: r.get(7)?,
        created_at: OffsetDateTime::parse(&created, &Rfc3339)?,
        updated_at: OffsetDateTime::parse(&updated, &Rfc3339)?,
    })
}

impl SqliteLeaseStore {
    /// The rows of the query `sql`, each read by `row`.
    fn connections<T>(
        &self,
        sql: &str,
        params: impl Params,
        row: impl Fn(&Row<'_>) -> Result<T, AuditError>,
    ) -> Result<Vec<T>, AuditError> {
        let conn = self.conn.lock()?;
        let mut stmt = conn.prepare(sql)?;
        let mut rows = stmt.query(params)?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            out.push(row(r)?);
        }
        Ok(out)
    }

    /// [`key_write`](Self::key_write), which says of an error of its commit that it may stand.
    /// SQLite rolls back what it could not commit, as far as this process sees. After an error of
    /// the disk the file can hold the transaction all the same (module docs).
    fn connection_write<T>(
        &self,
        f: impl FnOnce(&Transaction<'_>) -> Result<T, AuditError>,
    ) -> Wrote<T> {
        let mut done = None;
        let ended = self.key_write(|tx| {
            done = Some(f(tx)?);
            Ok(())
        });
        wrote(ended, done)
    }
}

impl ConnectionRows for SqliteLeaseStore {
    fn sealer(&self, tenant: &TenantId) -> Option<Arc<dyn TenantSealer>> {
        self.sealing.tenant(tenant)
    }

    fn can_write(&self, _: &TenantId) -> Result<(), AuditError> {
        self.key_write(|_| Ok(()))
    }

    fn put_row(
        &self,
        tenant: &TenantId,
        new: &NewConnection<'_>,
        tags: &[String],
    ) -> Wrote<(i64, Vec<DeletedConnection>)> {
        let t = tenant.as_str();
        let at = time_text(new.at)?;
        self.connection_write(|tx| {
            let replaced = deleted(
                tx,
                &format!(
                    "DELETE FROM user_connections WHERE tenant = ?1 AND provider = ?2 \
                     AND user_tag IN (?3, {}) RETURNING id, provider, state",
                    places(4, tags.len())
                ),
                params_from_iter(with_tags(&[&t, &new.provider, &new.cells.user_tag], tags)),
            )?;
            tx.execute(
                "INSERT INTO user_connections (tenant, id, provider, user_tag, user_info, \
                 credential, state, version, created_at, updated_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'connected', 1, ?7, ?7)",
                params![
                    t,
                    new.id,
                    new.provider,
                    new.cells.user_tag,
                    new.cells.user_info,
                    new.cells.credential,
                    at,
                ],
            )?;
            Ok((tx.last_insert_rowid(), replaced))
        })
    }

    fn delete_older(
        &self,
        tenant: &TenantId,
        provider: &str,
        tags: &[String],
        before: i64,
    ) -> Wrote<Vec<DeletedConnection>> {
        let t = tenant.as_str();
        self.connection_write(|tx| {
            deleted(
                tx,
                &format!(
                    "DELETE FROM user_connections WHERE tenant = ?1 AND provider = ?2 \
                     AND position < ?3 AND user_tag IN ({}) RETURNING id, provider, state",
                    places(4, tags.len())
                ),
                params_from_iter(with_tags(&[&t, &provider, &before], tags)),
            )
        })
    }

    fn newest(
        &self,
        tenant: &TenantId,
        provider: &str,
        tags: &[String],
    ) -> Result<Option<StoredConnection>, AuditError> {
        let t = tenant.as_str();
        let found = self.connections(
            &format!(
                "SELECT id, version, user_tag, user_info, credential, created_at, updated_at, \
                 provider FROM user_connections WHERE tenant = ?1 AND provider = ?2 \
                 AND user_tag IN ({}) ORDER BY position DESC LIMIT 1",
                places(3, tags.len())
            ),
            params_from_iter(with_tags(&[&t, &provider], tags)),
            stored_row,
        )?;
        Ok(found.into_iter().next())
    }

    fn row(&self, tenant: &TenantId, id: &str) -> Result<Option<StoredConnection>, AuditError> {
        let found = self.connections(
            "SELECT id, version, user_tag, user_info, credential, created_at, updated_at, \
             provider FROM user_connections WHERE tenant = ?1 AND id = ?2",
            params![tenant.as_str(), id],
            stored_row,
        )?;
        Ok(found.into_iter().next())
    }

    fn tagged(&self, tenant: &TenantId, tags: &[String]) -> Result<Vec<ListedRow>, AuditError> {
        let t = tenant.as_str();
        // No column of the credential, and nothing made of it.
        self.connections(
            &format!(
                "SELECT id, provider, user_info, state, created_at, updated_at, version, \
                 position FROM user_connections WHERE tenant = ?1 AND user_tag IN ({}) \
                 ORDER BY position DESC",
                places(2, tags.len())
            ),
            params_from_iter(with_tags(&[&t], tags)),
            listed_row,
        )
    }

    fn change(
        &self,
        tenant: &TenantId,
        of: &ConnectionRef,
        credential: Option<NewCredential<'_>>,
        at: OffsetDateTime,
    ) -> Result<ConnectionChange, AuditError> {
        let t = tenant.as_str();
        let at = time_text(at)?;
        let state = if credential.is_some() {
            ConnectionState::Connected
        } else {
            ConnectionState::SignInNeeded
        };
        // A mark names no provider, and takes the row whatever it names.
        let provider = credential.map(|c| c.provider);
        // A version no row can have is one the row does not have.
        let version = i64::try_from(of.version).unwrap_or(-1);
        self.key_write(|tx| {
            let now: Option<i64> = tx
                .query_row(
                    "UPDATE user_connections SET credential = ?4, state = ?5, \
                     version = version + 1, updated_at = ?6 WHERE tenant = ?1 AND id = ?2 \
                     AND version = ?3 AND state = 'connected' \
                     AND (?7 IS NULL OR provider = ?7) RETURNING version",
                    params![
                        t,
                        of.id,
                        version,
                        credential.map(|c| c.cell),
                        state.as_str(),
                        at,
                        provider,
                    ],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(now) = now {
                return Ok(ConnectionChange::Done(ConnectionRef {
                    id: of.id.clone(),
                    version: version_of(now)?,
                }));
            }
            let there: bool = tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM user_connections WHERE tenant = ?1 AND id = ?2 \
                 AND (?3 IS NULL OR provider = ?3))",
                params![t, of.id, provider],
                |r| r.get(0),
            )?;
            Ok(if there {
                ConnectionChange::Changed
            } else {
                ConnectionChange::Gone
            })
        })
    }

    fn delete_row(&self, tenant: &TenantId, id: &str) -> Wrote<Option<DeletedConnection>> {
        self.connection_write(|tx| {
            deletion(
                tx,
                "DELETE FROM user_connections WHERE tenant = ?1 AND id = ?2 \
                 RETURNING id, provider, state",
                params![tenant.as_str(), id],
            )
            .map(|gone| gone.into_iter().next())
        })
    }

    fn delete_provider_rows(
        &self,
        tenant: &TenantId,
        provider: &str,
        max: usize,
    ) -> Wrote<ProviderDeletion> {
        let t = tenant.as_str();
        let limit = usize_to_i64(max);
        self.connection_write(|tx| {
            let deleted = deletion(
                tx,
                "DELETE FROM user_connections WHERE tenant = ?1 AND provider = ?2 \
                 AND id IN (SELECT id FROM user_connections WHERE tenant = ?1 \
                 AND provider = ?2 ORDER BY id LIMIT ?3) RETURNING id, provider, state",
                params![t, provider, limit],
            )?;
            Ok(ProviderDeletion {
                more: deleted.len() >= max,
                deleted,
            })
        })
    }

    fn delete_tagged(&self, tenant: &TenantId, tags: &[String]) -> Wrote<Vec<DeletedConnection>> {
        let t = tenant.as_str();
        self.connection_write(|tx| {
            deletion(
                tx,
                &format!(
                    "DELETE FROM user_connections WHERE tenant = ?1 AND user_tag IN ({}) \
                     RETURNING id, provider, state",
                    places(2, tags.len())
                ),
                params_from_iter(with_tags(&[&t], tags)),
            )
        })
    }

    #[cfg(any(test, feature = "testing"))]
    fn untagged_page(&self) -> usize {
        self.connection_page.unwrap_or(UNTAGGED_PAGE)
    }

    fn untagged(
        &self,
        tenant: &TenantId,
        tags: &[String],
        after: i64,
        max: usize,
    ) -> Result<Vec<UserRow>, AuditError> {
        let t = tenant.as_str();
        let max = usize_to_i64(max);
        self.connections(
            &format!(
                "SELECT position, id, provider, user_info FROM user_connections WHERE tenant = ?1 \
                 AND position > ?2 AND user_tag NOT IN ({}) ORDER BY position LIMIT ?3",
                places(4, tags.len())
            ),
            params_from_iter(with_tags(&[&t, &after, &max], tags)),
            |r| {
                Ok(UserRow {
                    position: r.get(0)?,
                    id: r.get(1)?,
                    provider: r.get(2)?,
                    user_info: r.get(3)?,
                })
            },
        )
    }

    fn page(
        &self,
        tenant: &TenantId,
        after: Option<&str>,
        max: usize,
    ) -> Result<Vec<ListedRow>, AuditError> {
        // No column of the credential, and nothing made of it.
        self.connections(
            "SELECT id, provider, user_info, state, created_at, updated_at, version, \
             position FROM user_connections WHERE tenant = ?1 AND id > ?2 ORDER BY id LIMIT ?3",
            params![
                tenant.as_str(),
                after.unwrap_or_default(),
                usize_to_i64(max)
            ],
            listed_row,
        )
    }
}

user_connections_by_rows!(SqliteLeaseStore);

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::Duration;

    use super::*;
    use crate::value_seal::testing::TestSealing;
    use crate::{
        ConnectionChange, ConnectionCredential, ConnectionUser, CredentialKind, NewConnectionId,
        UserConnectionsIn,
    };

    fn who() -> ConnectionUser {
        ConnectionUser::new("https://idp.example", "someone").unwrap()
    }

    fn credential() -> ConnectionCredential {
        let token = zeroize::Zeroizing::new("a-token".to_owned());
        ConnectionCredential::new(CredentialKind::RefreshToken, token, serde_json::Map::new())
            .unwrap()
    }

    fn open(dir: &tempfile::TempDir) -> SqliteLeaseStore {
        let store = SqliteLeaseStore::open(dir.path().join("connections.sqlite")).unwrap();
        store.with_value_sealing(Arc::new(TestSealing::default()))
    }

    /// Every write there is, each on a row of its own.
    fn each_write(store: &SqliteLeaseStore, mut done: impl FnMut(&'static str)) {
        let (t, now) = (TenantId::default_tenant(), OffsetDateTime::now_utc());
        store.can_write(&t).unwrap();
        done("ready");
        let mut put = |provider: &str| {
            let put = store.put_user_connection(
                &t,
                NewConnectionId::random().unwrap(),
                provider,
                &who(),
                &credential(),
                now,
            );
            done("put");
            put.unwrap().at
        };
        let (one, two, _, _) = (put("one"), put("two"), put("three"), put("four"));
        let got = store.replace_connection_credential(&t, "one", &one, &credential(), now);
        assert!(matches!(got, Ok(ConnectionChange::Done(_))), "{got:?}");
        done("replace");
        let got = store.mark_connection_sign_in_needed(&t, &two, now);
        assert!(matches!(got, Ok(ConnectionChange::Done(_))), "{got:?}");
        done("mark");
        assert!(store.delete_row(&t, &one.id).unwrap().is_some());
        done("delete by id");
        let gone = store.delete_provider_rows(&t, "two", 1).unwrap();
        assert_eq!(gone.deleted.len(), 1);
        done("delete by provider");
        let tags = store
            .connections("SELECT user_tag FROM user_connections", [], |r| {
                Ok(r.get::<_, String>(0)?)
            })
            .unwrap();
        let gone = store.delete_older(&t, "three", &tags, i64::MAX).unwrap();
        assert_eq!(gone.len(), 1);
        done("delete older");
        assert_eq!(store.delete_tagged(&t, &tags).unwrap().len(), 1);
        done("delete a user's");
    }

    /// Every write commits with `synchronous=FULL` on a store that otherwise runs relaxed: a
    /// trigger of the store's own connection notes the level inside each transaction.
    #[test]
    fn every_write_is_synced() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        let note = |event: &str| {
            format!(
                "CREATE TEMP TRIGGER on_{event} AFTER {event} ON main.user_connections BEGIN
                     INSERT INTO seen SELECT '{event}', synchronous FROM pragma_synchronous;
                 END;"
            )
        };
        let sql = format!(
            "PRAGMA synchronous = NORMAL; CREATE TEMP TABLE seen (what TEXT, level INTEGER); \
             {} {} {}",
            note("insert"),
            note("update"),
            note("delete")
        );
        store.conn.lock().unwrap().execute_batch(&sql).unwrap();
        each_write(&store, |_| {});
        let conn = store.conn.lock().unwrap();
        let text = |sql: &str| conn.query_row(sql, [], |r| r.get::<_, String>(0)).unwrap();
        assert_eq!(
            text(
                "SELECT group_concat(what || ' ' || level || ' ' || n, ', ') FROM \
                 (SELECT what, level, count(*) AS n FROM seen GROUP BY what, level ORDER BY what)"
            ),
            "delete 2 4, insert 2 4, update 2 2"
        );
        let left: i64 = conn
            .query_row("PRAGMA synchronous", [], |r| r.get(0))
            .unwrap();
        assert_eq!(left, 1, "the store is as it was");
    }

    /// Every write waits for the file's write gate, which other stores of the process write
    /// under too.
    #[test]
    fn every_write_waits_for_the_gate() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(open(&dir));
        let (told, writes) = mpsc::channel();
        let (go_on, wait) = mpsc::channel();
        let held = store.gate.hold();
        let writer = {
            let store = store.clone();
            std::thread::spawn(move || {
                each_write(&store, |what| {
                    told.send(what).unwrap();
                    // The gate is held again by then.
                    wait.recv().unwrap();
                });
            })
        };
        let mut held = Some(held);
        let mut seen = Vec::new();
        for _ in 0..11 {
            let early = writes.recv_timeout(Duration::from_millis(50));
            assert!(early.is_err(), "{early:?} did not wait after {seen:?}");
            drop(held.take());
            seen.push(writes.recv_timeout(Duration::from_secs(30)).unwrap());
            held = Some(store.gate.hold());
            go_on.send(()).unwrap();
        }
        writer.join().unwrap();
        assert_eq!(seen.last(), Some(&"delete a user's"));
    }
}

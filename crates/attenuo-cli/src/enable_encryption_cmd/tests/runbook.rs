//! The SQL that `docs/guides/lost-encryption-key.md` prints for one damaged key row, taken from
//! the page and run on a store that was just encrypted: on a file, and on a schema as a login
//! that owns it and has no other right, whom row-level security holds as it holds
//! `attenuo_migrate`.

use super::*;

/// The SQL blocks of the page, in order, as an operator copies them.
fn blocks() -> Vec<String> {
    let page = docs("guides/lost-encryption-key.md");
    let mut blocks = Vec::new();
    let mut block: Option<(usize, String)> = None;
    for line in page.lines() {
        let text = line.trim_start();
        match &mut block {
            None if text == "```sql" => block = Some((line.len() - text.len(), String::new())),
            None => {}
            Some(_) if text == "```" => blocks.extend(block.take().map(|(_, sql)| sql)),
            Some((indent, sql)) => {
                sql.push_str(line.get(*indent..).unwrap_or_default());
                sql.push('\n');
            }
        }
    }
    assert!(block.is_none(), "a block that does not end");
    blocks
}

/// Whether `block` is for Postgres, where the page names the schema.
fn on_postgres(block: &str) -> bool {
    block.contains("attenuo.encryption_keys") || block.contains("attenuo.budget_meta")
}

/// The page's one block for `postgres`, or for SQLite, that has `part`.
fn block(postgres: bool, part: &str) -> String {
    let mut found = blocks();
    found.retain(|b| on_postgres(b) == postgres && b.contains(part));
    assert_eq!(found.len(), 1, "{part}: {found:#?}");
    found.remove(0)
}

const LOOK: &str = "SELECT dek_id, purpose, created_at";
const VERSION: &str = "SELECT max(kek_version)";
const RUN_LIMITS: &str = "FROM budget_meta WHERE key = 'value_key'";

/// The members of a row that the page's update copies, each with another value, but for the bytes.
const DAMAGE: &str = "kek_backend = 'other', kek_ref = 'other', kek_version = 9, \
     commitment = 'abababababababababababababababababababababababababababababababab'";
/// What the live row has and the backup's has not: the update leaves it alone.
const SINCE: &str = "retired_at = '2026-12-02T00:00:00Z'";

/// The operations of the page on SQLite: its look into the backup, the write back of a damaged
/// row, and that of a row that is gone. The row is that of the key of the run limits, without
/// which the store decides no call that has one.
#[test]
fn the_sqlite_statements_of_the_page_bring_a_key_row_back() {
    for gone in [false, true] {
        let f = File::new();
        f.run(REAL);
        let id = f.rows(&block(false, RUN_LIMITS)).remove(0);
        let backup = f.dir.path().join("backup.sqlite");
        f.sql(&format!("VACUUM INTO '{}'", backup.display()));
        let from_page = |part: &str| {
            let sql = block(false, part).replace("KEY_ID", &id);
            let sql = sql.replace("/backups/attenuo.sqlite", backup.to_str().unwrap());
            assert!(sql.contains(&id) && sql.contains(backup.to_str().unwrap()));
            sql
        };

        // The look finds the row in the backup, and the version question has an answer.
        let conn = rusqlite::Connection::open(&backup).unwrap();
        let mut look = conn.prepare(&block(false, LOOK)).unwrap();
        let ids = look.query_map([], |r| r.get(0)).unwrap();
        let ids: Vec<String> = ids.collect::<Result<_, _>>().unwrap();
        assert_eq!(ids.len(), 2);
        assert!(ids.contains(&id));
        let version: i64 = conn
            .query_row(&block(false, VERSION), [], |r| r.get(0))
            .unwrap();
        assert_eq!(version, 1);
        drop(look);
        drop(conn);

        let row = "SELECT concat_ws(' ', dek_id, purpose, kek_backend, kek_ref, kek_version, \
                   hex(wrapped), commitment, state, created_at, retired_at) \
                   FROM encryption_keys ORDER BY dek_id";
        if !gone {
            let sql = format!("UPDATE encryption_keys SET {SINCE} WHERE dek_id = '{id}'");
            f.sql(&sql);
        }
        let whole = f.rows(row);
        let write = if gone {
            f.sql(&format!(
                "DELETE FROM encryption_keys WHERE dek_id = '{id}'"
            ));
            let e = SqliteAudit::open(f.db()).unwrap().encryption_state();
            the_page_quotes(&e.unwrap_err().to_string());
            from_page("INSERT INTO encryption_keys")
        } else {
            f.sql(&format!(
                "UPDATE encryption_keys SET {DAMAGE}, wrapped = zeroblob(length(wrapped)) \
                 WHERE dek_id = '{id}'"
            ));
            assert!(f.used_by_a_server().contains(&id));
            from_page("UPDATE encryption_keys")
        };
        assert_ne!(f.rows(row), whole);
        let conn = rusqlite::Connection::open(f.db()).unwrap();
        conn.execute_batch(&write).unwrap();
        assert_eq!(conn.changes(), 1);
        drop(conn);
        assert_eq!(f.rows(row), whole);
        f.a_server_goes_on();
    }
}

/// The page tells what a start says when the row is gone.
fn the_page_quotes(refusal: &str) {
    let quote = "the data key its HMAC keys are sealed under is gone";
    assert!(refusal.contains(quote), "{refusal}");
    let page = docs("guides/lost-encryption-key.md");
    assert!(page.contains(&format!("`{quote}`")));
}

impl File {
    /// Why a server that just started cannot read what a run used.
    fn used_by_a_server(&self) -> String {
        let log = Arc::new(SqliteAudit::open(self.db()).unwrap());
        assert_eq!(log.encryption_state().unwrap(), EncryptionState::Enabled);
        let rows = SqliteLeaseStore::open_for_key_rows(self.db(), Default::default()).unwrap();
        let rings = self.keys.ring(log, Arc::new(rows), 0);
        let store = SqliteLeaseStore::open_sealed(self.db(), Default::default(), rings).unwrap();
        store.budget_used(&[used("to")]).unwrap_err().to_string()
    }
}

/// Every statement of the page that reads or writes `encryption_keys` on Postgres is alone in a
/// transaction that names the tenant first.
#[test]
fn each_postgres_statement_on_the_key_rows_names_the_tenant() {
    let mut found = blocks();
    found.retain(|b| b.contains("attenuo.encryption_keys"));
    assert_eq!(found.len(), 5, "{found:#?}");
    for block in found {
        let begin = "BEGIN;\nSET LOCAL attenuo.tenant = 'default';\n";
        assert!(block.starts_with(begin), "{block}");
        assert!(block.ends_with("COMMIT;\n"), "{block}");
        assert_eq!(block.matches(';').count(), 4, "{block}");
    }
}

#[cfg(feature = "postgres")]
mod on_postgres {
    use attenuo_audit::postgres::lead_for_tests;
    use attenuo_audit::{AuditError, PostgresAudit, PostgresLeaseStore};

    use super::super::postgres::Db;
    use super::*;

    /// The statements of the page's block with `part`, for the schema of `db`, without the
    /// `BEGIN` and the `COMMIT`: those the handle of the test runs itself.
    fn statements(db: &Db, part: &str) -> Vec<String> {
        let schema = format!("{}.", db.s.config.schema);
        let block = block(true, part);
        let parts = block.split(';').map(str::trim).filter(|s| !s.is_empty());
        let named = parts.map(|s| {
            s.replace(
                "attenuo.encryption_keys",
                &format!("{schema}encryption_keys"),
            )
            .replace("attenuo.budget_meta", &format!("{schema}budget_meta"))
        });
        let mut all: Vec<String> = named.collect();
        if all[0] == "BEGIN" {
            assert_eq!(all.pop().as_deref(), Some("COMMIT"));
            all.remove(0);
        }
        all
    }

    /// Run `statements` in one transaction as the owner of the schema. The answer is that of the
    /// last one: the first column of a look, one line a row, or how many rows a write changed.
    fn run(db: &Db, statements: &[String]) -> Result<String, AuditError> {
        let (last, first) = statements.split_last().unwrap();
        let handle = db.s.handle.as_ref().unwrap();
        handle.with_raw_tx(|tx| {
            for s in first {
                tx.batch(s)?;
            }
            if last.starts_with("SELECT") {
                return tx.value_text(&format!(
                    "SELECT COALESCE(string_agg(q.a::text, chr(10)), '') FROM ({last}) q(a)"
                ));
            }
            tx.batch(&format!(
                "DO $do$ DECLARE n bigint; BEGIN {last}; GET DIAGNOSTICS n = ROW_COUNT; \
                 PERFORM set_config('attenuo.test_changed', n::text, true); END $do$"
            ))?;
            tx.value_text("SELECT current_setting('attenuo.test_changed')")
        })
    }

    /// [`run`], after the same without the line that names the tenant: the owner of the schema
    /// then sees nothing and changes nothing, so the test's login is held as an operator's is.
    fn from_page(db: &Db, statements: &[String]) -> String {
        let mut without = statements.to_vec();
        without.retain(|s| !s.starts_with("SET LOCAL"));
        match run(db, &without) {
            Ok(nothing) => assert!(nothing.is_empty() || nothing == "0", "{nothing}"),
            // Only an insert is told that it may not.
            Err(e) => {
                assert!(without.concat().starts_with("INSERT"), "{e}");
                assert!(e.to_string().contains("row-level security"), "{e}");
            }
        }
        run(db, statements).unwrap()
    }

    /// The node that led is gone, and its lease has run out.
    fn nobody_leads(db: &Db) {
        db.s.sql("UPDATE {schema}.cluster_lease SET lease_until = '-infinity'");
    }

    /// Why a node that just took the lease cannot read what a run used.
    fn used_by_a_node(db: &Db) -> String {
        let config = &db.s.config;
        let fence = lead_for_tests(config).unwrap();
        let log = Arc::new(PostgresAudit::open(config, &fence).unwrap());
        assert_eq!(log.encryption_state().unwrap(), EncryptionState::Enabled);
        let rows = PostgresLeaseStore::open_for_key_rows(config, &fence).unwrap();
        let epoch = fence.held_epoch().unwrap();
        let rings = db.keys.ring(log, Arc::new(rows), epoch);
        let store = PostgresLeaseStore::open_sealed(config, &fence, rings).unwrap();
        store.budget_used(&[used("to")]).unwrap_err().to_string()
    }

    /// The page's statements on Postgres, each as it stands there, as the owner of the schema.
    #[test]
    fn the_postgres_statements_of_the_page_bring_a_key_row_back() {
        let test = "the_postgres_statements_of_the_page_bring_a_key_row_back";
        for gone in [false, true] {
            let Some((_owner, db)) = Db::of_an_owner(test) else {
                return;
            };
            db.run(REAL);
            let id = run(&db, &statements(&db, "FROM attenuo.budget_meta")).unwrap();
            assert!(id.starts_with("dek-"), "{id}");
            let with = |part: &str, row: &str| -> Vec<String> {
                let all = statements(&db, part);
                all.iter()
                    .map(|s| s.replace("KEY_ID", &id).replace("ROW_JSON", row))
                    .collect()
            };

            // The backup is the store as it is now.
            let look = statements(&db, LOOK);
            let last = look.last().unwrap().replace(LOOK, "SELECT dek_id");
            let ids = from_page(&db, &[look[0].clone(), last]);
            assert_eq!(ids.lines().count(), 2, "{ids}");
            assert!(ids.lines().any(|i| i == id), "{ids}");
            assert_eq!(from_page(&db, &statements(&db, VERSION)), "1");
            let row = from_page(&db, &with("SELECT row_to_json", ""));
            assert!(row.contains(&id) && row.lines().count() == 1, "{row}");

            let keys = "SELECT string_agg(k::text, ';' ORDER BY dek_id) FROM encryption_keys k";
            let tenant = "SET attenuo.tenant = 'default'";
            if !gone {
                db.s.sql(&format!(
                    "{tenant}; UPDATE {{schema}}.encryption_keys SET {SINCE} \
                     WHERE dek_id = '{id}'; RESET attenuo.tenant"
                ));
            }
            let whole = db.text(keys);
            let write = if gone {
                db.s.sql(&format!(
                    "{tenant}; DELETE FROM {{schema}}.encryption_keys WHERE dek_id = '{id}'; \
                     RESET attenuo.tenant"
                ));
                let fence = lead_for_tests(&db.s.config).unwrap();
                let log = PostgresAudit::open(&db.s.config, &fence).unwrap();
                the_page_quotes(&log.encryption_state().unwrap_err().to_string());
                nobody_leads(&db);
                with("INSERT INTO attenuo.encryption_keys", &row)
            } else {
                db.s.sql(&format!(
                    "{tenant}; UPDATE {{schema}}.encryption_keys \
                     SET {DAMAGE}, wrapped = decode(repeat('00', length(wrapped)), 'hex') \
                     WHERE dek_id = '{id}'; RESET attenuo.tenant"
                ));
                assert!(used_by_a_node(&db).contains(&id));
                nobody_leads(&db);
                with("UPDATE attenuo.encryption_keys", &row)
            };
            assert_ne!(db.text(keys), whole);
            assert_eq!(from_page(&db, &write), "1");
            assert_eq!(db.text(keys), whole);
            db.a_server_goes_on();
        }
    }
}

//! What a rewrap writes on Postgres (ADR-0040 section 3), against a real server: a wrapped key and
//! the sealed run-limit keys are replaced only by the two functions of the schema, only over what
//! the caller read and only for the transaction's own tenant; what is replaced is kept in
//! `encryption_replaced`, which no login of the server reads or writes; and a shred takes it too.
//!
//! The statements of the runtime role run as the group roles of `roles.sql`, so most tests need
//! `ATTENUO_TEST_POSTGRES_THROWAWAY=1` (a cluster made for the tests).

use std::sync::{Arc, Barrier};

use attenuo_audit::value_seal::testing::TestSealer;
use attenuo_audit::{
    AuditError, KeyRow, KeyRowPurpose, KeyRowState, KeyRowsIn, PostgresLeaseStore, Rewrapped,
    RunLimitKeysIn,
};
use attenuo_core::TenantId;
use time::macros::datetime;

use crate::audit::refused_with;
use crate::tenant_chain::ready;
use crate::Schema;

const NAMES: [&str; 3] = ["value_key", "span_key", "user_key"];

fn tenant(name: &str) -> TenantId {
    TenantId::parse(name).unwrap()
}

fn row(id: &str) -> KeyRow {
    KeyRow {
        id: id.into(),
        purpose: KeyRowPurpose::Dek,
        kek_backend: "vault".into(),
        kek_ref: "transit/attenuo".into(),
        kek_version: 2,
        wrapped: b"before".to_vec(),
        commitment: "ab".repeat(32),
        state: KeyRowState::Active,
        claimed_by: None,
        claimed_epoch: None,
        created_at: datetime!(2026-12-01 00:00 UTC),
        retired_at: None,
    }
}

fn now(version: u32, bytes: &[u8]) -> Rewrapped {
    Rewrapped {
        kek_backend: "vault".into(),
        kek_ref: "transit/attenuo".into(),
        kek_version: version,
        wrapped: bytes.to_vec(),
    }
}

/// `sql`, one text or none, asked by `role` in the scope of the tenant `t`.
fn ask(schema: &Schema, role: &str, t: &str, sql: &str) -> Result<String, AuditError> {
    schema.admin.with_raw_tx(|tx| {
        tx.batch(&format!(
            "SET LOCAL ROLE {role}; SET LOCAL attenuo.tenant = '{t}'"
        ))?;
        tx.value_text(sql)
    })
}

fn as_runtime(schema: &Schema, t: &str, sql: &str) -> Result<String, AuditError> {
    ask(schema, "attenuo_runtime", t, sql)
}

/// Every kept row, oldest first, as `tenant/kind/id:what`, read by the superuser.
fn kept(schema: &Schema) -> Vec<String> {
    let sql = "SELECT coalesce(string_agg(tenant || '/' || kind || '/' || id || ':' || \
               coalesce(kek_backend || ' ' || kek_ref || ' ' || kek_version || ' ' || \
               pg_catalog.encode(wrapped, 'escape'), sealed), '|' ORDER BY n), '') \
               FROM encryption_replaced";
    let all = schema.admin.with_raw_tx(|tx| tx.value_text(sql)).unwrap();
    all.split('|')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The call of the first function, with the arguments given as SQL.
fn replace(args: &str) -> String {
    format!("SELECT encryption_replace_wrapped({args})::text")
}

const GOOD: &str = "'k1', 'before', 'vault', 'transit/attenuo', 3, 'after'";

/// The function changes one row of its own tenant over the bytes that were read, and keeps what
/// it replaced as it was. For anything else it changes and keeps nothing.
#[test]
fn a_wrapped_key_is_replaced_by_the_function_alone_and_what_it_was_is_kept() {
    let Some(schema) =
        ready("a_wrapped_key_is_replaced_by_the_function_alone_and_what_it_was_is_kept")
    else {
        return;
    };
    let store = PostgresLeaseStore::open(&schema.config, &schema.fence).unwrap();
    let (acme, other) = (tenant("acme"), tenant("other"));
    for (t, id) in [(&acme, "k1"), (&other, "k1"), (&other, "k2")] {
        assert!(store.insert_key_row(t, &row(id)).unwrap());
    }
    let rows = || {
        (
            store.key_rows(&acme).unwrap(),
            store.key_rows(&other).unwrap(),
        )
    };
    let before = rows();

    // No row of the tenant, other bytes, an older version, and what is missing.
    for args in [
        "'k2', 'before', 'vault', 'transit/attenuo', 3, 'after'",
        "'k1', 'befor', 'vault', 'transit/attenuo', 3, 'after'",
        "'k1', NULL, 'vault', 'transit/attenuo', 3, 'after'",
        "NULL, 'before', 'vault', 'transit/attenuo', 3, 'after'",
        "'k1', 'before', 'vault', 'transit/attenuo', 1, 'after'",
        "'k1', 'before', 'vault', 'transit/attenuo', NULL, 'after'",
    ] {
        let got = as_runtime(&schema, "acme", &replace(args)).unwrap();
        assert_eq!(got, "false", "{args}");
    }
    // Not of the stored form: the table's own checks.
    for (args, state) in [
        (
            "'k1', 'before', 'Vault', 'transit/attenuo', 3, 'after'",
            "23514",
        ),
        ("'k1', 'before', 'vault', '', 3, 'after'", "23514"),
        (
            "'k1', 'before', 'file', 'transit/attenuo', 0, 'after'",
            "23514",
        ),
        ("'k1', 'before', 'vault', 'transit/attenuo', 3, ''", "23514"),
        (
            "'k1', 'before', 'vault', 'transit/attenuo', 3, NULL",
            "23502",
        ),
        (
            "'k1', 'before', NULL, 'transit/attenuo', 3, 'after'",
            "23502",
        ),
        ("'k1', 'before', 'vault', 'other', NULL, 'after'", "23502"),
    ] {
        let e = as_runtime(&schema, "acme", &replace(args)).unwrap_err();
        assert_eq!(crate::sqlstate(&e).as_deref(), Some(state), "{args}: {e}");
    }
    // The transaction names no tenant.
    for scope in ["", "SET LOCAL attenuo.scope = 'platform'"] {
        let e = schema.admin.with_raw_tx(|tx| {
            tx.batch(&format!("SET LOCAL ROLE attenuo_runtime; {scope}"))?;
            tx.value_text(&replace(GOOD))
        });
        refused_with(e.map(drop), "P0001", "in a transaction of its tenant");
    }
    refused_with(
        ask(&schema, "attenuo_prune", "acme", &replace(GOOD)).map(drop),
        "42501",
        "permission denied",
    );
    assert_eq!(rows(), before);
    assert!(kept(&schema).is_empty());

    assert_eq!(as_runtime(&schema, "acme", &replace(GOOD)).unwrap(), "true");
    let want = KeyRow {
        kek_version: 3,
        wrapped: b"after".to_vec(),
        ..row("k1")
    };
    assert_eq!(rows(), (vec![want], before.1.clone()));
    let first = "acme/key/k1:vault transit/attenuo 2 before";
    assert_eq!(kept(&schema), [first]);
    // Again: the bytes are others now.
    assert_eq!(
        as_runtime(&schema, "acme", &replace(GOOD)).unwrap(),
        "false"
    );
    // Through the store, to another KEK, whose version may be lower.
    let moved = Rewrapped {
        kek_backend: "file".into(),
        kek_ref: "/etc/attenuo/kek".into(),
        ..now(1, b"moved")
    };
    assert!(store
        .replace_wrapped_key(&acme, "k1", b"after", &moved)
        .unwrap());
    assert_eq!(
        kept(&schema),
        [first, "acme/key/k1:vault transit/attenuo 3 after"]
    );
    // A transaction that does not commit leaves neither the new key nor the kept one.
    let undone = schema.admin.with_raw_tx(|tx| {
        tx.batch("SET LOCAL ROLE attenuo_runtime; SET LOCAL attenuo.tenant = 'other'")?;
        assert_eq!(tx.value_text(&replace(GOOD))?, "true");
        Err::<(), _>(AuditError::Storage("undone".into()))
    });
    undone.unwrap_err();
    assert_eq!(rows().1, before.1);
    assert_eq!(kept(&schema).len(), 2);
}

/// What was replaced is the owner's alone: a login of the server reads none of it, in its own
/// tenant's scope and in the platform's, and writes, changes and deletes none.
#[test]
fn what_was_replaced_is_out_of_reach_of_the_servers_logins() {
    let Some(schema) = ready("what_was_replaced_is_out_of_reach_of_the_servers_logins") else {
        return;
    };
    let store = PostgresLeaseStore::open(&schema.config, &schema.fence).unwrap();
    let acme = tenant("acme");
    store.insert_key_row(&acme, &row("k1")).unwrap();
    assert!(store
        .replace_wrapped_key(&acme, "k1", b"before", &now(3, b"after"))
        .unwrap());
    for role in ["attenuo_runtime", "attenuo_prune"] {
        for sql in [
            "SELECT count(*) FROM encryption_replaced",
            "INSERT INTO encryption_replaced (tenant, kind, id, sealed) \
             VALUES ('acme', 'run_limit_key', 'value_key', 'x')",
            "UPDATE encryption_replaced SET wrapped = 'x'",
            "DELETE FROM encryption_replaced",
            "TRUNCATE encryption_replaced",
        ] {
            for scope in ["attenuo.tenant = 'acme'", "attenuo.scope = 'platform'"] {
                let got = schema.admin.with_raw_tx(|tx| {
                    tx.batch(&format!("SET LOCAL ROLE {role}; SET LOCAL {scope}; {sql}"))
                });
                refused_with(got, "42501", "permission denied");
            }
        }
    }
    assert_eq!(kept(&schema).len(), 1);
}

/// Row-level security holds the table's owner too: it reaches the rows of the transaction's
/// tenant, reads all of them in the platform's scope, and writes none there.
#[test]
fn what_was_replaced_keeps_to_its_tenant() {
    let Some(schema) = ready("what_was_replaced_keeps_to_its_tenant") else {
        return;
    };
    let store = PostgresLeaseStore::open(&schema.config, &schema.fence).unwrap();
    for t in ["acme", "other"] {
        let t = tenant(t);
        store.insert_key_row(&t, &row("k1")).unwrap();
        let new = now(3, b"after");
        assert!(store
            .replace_wrapped_key(&t, "k1", b"before", &new)
            .unwrap());
    }
    // A role that is no superuser and has every privilege on the table, as its owner has: `sql`,
    // then the number of rows it sees.
    let as_owner = |scope: &str, sql: &str| {
        schema.admin.with_raw_tx(|tx| {
            tx.batch("GRANT ALL ON encryption_replaced TO attenuo_runtime")?;
            tx.batch(&format!(
                "SET LOCAL ROLE attenuo_runtime; SET LOCAL {scope}; {sql}"
            ))?;
            let seen = tx.value_i64("SELECT count(*) FROM encryption_replaced")?;
            tx.batch("RESET ROLE; REVOKE ALL ON encryption_replaced FROM attenuo_runtime")?;
            Ok::<_, AuditError>(seen)
        })
    };
    let (acme, platform) = ("attenuo.tenant = 'acme'", "attenuo.scope = 'platform'");
    assert_eq!(as_owner(acme, "").unwrap(), 1);
    assert_eq!(as_owner(platform, "").unwrap(), 2);
    let delete = "DELETE FROM encryption_replaced";
    assert_eq!(as_owner(platform, delete).unwrap(), 2);
    let theirs = "INSERT INTO encryption_replaced (tenant, kind, id, kek_backend, kek_ref, \
                  kek_version, wrapped) VALUES ('other', 'key', 'k', 'a', 'b', 1, 'x')";
    refused_with(
        as_owner(acme, theirs).map(drop),
        "42501",
        "row-level security",
    );
    assert_eq!(as_owner(acme, delete).unwrap(), 0);
    let left = "other/key/k1:vault transit/attenuo 2 before";
    assert_eq!(kept(&schema), [left]);
}

/// Two runs at once over the same bytes: one replaces the key, the other finds other bytes, and
/// what stood there first is kept once.
#[test]
fn of_two_runs_at_once_one_replaces_the_key() {
    let Some(schema) = ready("of_two_runs_at_once_one_replaces_the_key") else {
        return;
    };
    let store = Arc::new(PostgresLeaseStore::open(&schema.config, &schema.fence).unwrap());
    let acme = tenant("acme");
    for round in 0..10 {
        let id = format!("k{round}");
        store.insert_key_row(&acme, &row(&id)).unwrap();
        let start = Arc::new(Barrier::new(2));
        let runs = [b"one".as_slice(), b"two"].map(|bytes| {
            let (store, start, id) = (store.clone(), start.clone(), id.clone());
            std::thread::spawn(move || {
                start.wait();
                let new = now(3, bytes);
                store.replace_wrapped_key(&tenant("acme"), &id, b"before", &new)
            })
        });
        let won = runs.map(|run| run.join().unwrap().unwrap());
        assert_ne!(won[0], won[1], "{round}");
        let held = store.key_row(&acme, &id).unwrap().unwrap();
        assert_eq!(held.wrapped, if won[0] { b"one" } else { b"two" });
        assert_eq!(kept(&schema).len(), round + 1);
    }
}

/// The run-limit keys are replaced all three or not at all, sealed ones by sealed ones, in the
/// scope of the default tenant, and the three texts are kept.
#[test]
fn the_run_limit_keys_are_replaced_together_and_only_by_sealed_ones() {
    let Some(schema) = ready("the_run_limit_keys_are_replaced_together_and_only_by_sealed_ones")
    else {
        return;
    };
    let sealer = TestSealer::new("default");
    let texts = |byte: &str| NAMES.map(|name| sealer.hmac_key(name, &byte.repeat(32)));
    let (old, new) = (texts("ab"), texts("cd"));
    let stored = || {
        NAMES.map(|name| {
            let sql = format!("SELECT value FROM budget_meta WHERE key = '{name}'");
            schema.admin.with_raw_tx(|tx| tx.value_text(&sql)).unwrap()
        })
    };
    let array = |texts: &[String]| format!("ARRAY['{}']::text[]", texts.join("','"));
    let call = |before: &str, now: &str| {
        format!("SELECT encryption_replace_run_limit_keys({before}, {now})::text")
    };
    let good = || call(&array(&old), &array(&new));

    // Clear keys are not replaced, whatever the caller says stands there.
    let clear = stored();
    let got = as_runtime(&schema, "default", &call(&array(&clear), &array(&new)));
    assert_eq!(got.unwrap(), "false");
    assert_eq!(stored(), clear);
    for (name, text) in NAMES.iter().zip(&old) {
        let sql = format!("UPDATE budget_meta SET value = '{text}' WHERE key = '{name}'");
        schema.admin.execute_batch(&sql).unwrap();
    }

    for i in 0..3 {
        let mut other = old.clone();
        other[i].clone_from(&new[i]);
        let got = as_runtime(&schema, "default", &call(&array(&other), &array(&new)));
        assert_eq!(got.unwrap(), "false", "{i}: another text stands there");
        let spaced = format!(" {}", new[i]);
        for bad in [
            "ab".repeat(32),
            "{}".into(),
            "{\"sealed\":\"x\"}".into(),
            spaced,
        ] {
            let mut clear = new.clone();
            clear[i] = bad;
            let got = as_runtime(&schema, "default", &call(&array(&old), &array(&clear)));
            refused_with(got.map(drop), "P0001", "only by a sealed one");
        }
    }
    let with_null = format!("ARRAY['{}', NULL, '{}']::text[]", new[0], new[2]);
    let got = as_runtime(&schema, "default", &call(&array(&old), &with_null));
    refused_with(got.map(drop), "P0001", "only by a sealed one");
    let shifted = "('[0:2]={a,b,c}'::text[])".to_owned();
    for (before, now) in [
        (array(&old), array(&new[..2])),
        (array(&old), "NULL".into()),
        (array(&old), "ARRAY[]::text[]".into()),
        (array(&old), shifted),
        (array(&old), format!("ARRAY[{}]", array(&new))),
    ] {
        let got = as_runtime(&schema, "default", &call(&before, &now));
        refused_with(got.map(drop), "P0001", "are replaced together");
    }
    let got = as_runtime(&schema, "default", &call("NULL", &array(&new)));
    assert_eq!(got.unwrap(), "false");
    for t in ["acme", "platform", ""] {
        let got = as_runtime(&schema, t, &good());
        refused_with(got.map(drop), "P0001", "of the default tenant");
    }
    refused_with(
        ask(&schema, "attenuo_prune", "default", &good()).map(drop),
        "42501",
        "permission denied",
    );
    for sql in [
        "UPDATE budget_meta SET value = value",
        "DELETE FROM budget_meta",
    ] {
        let got = schema
            .admin
            .with_raw_tx(|tx| tx.batch(&format!("SET LOCAL ROLE attenuo_runtime; {sql}")));
        refused_with(got, "42501", "permission denied");
    }
    assert_eq!(stored(), old);
    assert!(kept(&schema).is_empty());

    assert_eq!(as_runtime(&schema, "default", &good()).unwrap(), "true");
    assert_eq!(stored(), new);
    let want: Vec<String> = NAMES
        .iter()
        .zip(&old)
        .map(|(name, text)| format!("default/run_limit_key/{name}:{text}"))
        .collect();
    assert_eq!(kept(&schema), want);
    assert_eq!(as_runtime(&schema, "default", &good()).unwrap(), "false");
}

/// A shred leaves nothing of the tenant's keys: the kept ones go with the rows. Those of
/// another tenant stay.
#[test]
fn a_shred_takes_what_was_replaced_too() {
    let Some(schema) = ready("a_shred_takes_what_was_replaced_too") else {
        return;
    };
    let store = PostgresLeaseStore::open(&schema.config, &schema.fence).unwrap();
    for t in ["acme", "other"] {
        let t = tenant(t);
        store.insert_key_row(&t, &row("k1")).unwrap();
        for (old, version, new) in [("before", 3, "then"), ("then", 4, "after")] {
            let new = now(version, new.as_bytes());
            assert!(store
                .replace_wrapped_key(&t, "k1", old.as_bytes(), &new)
                .unwrap());
        }
    }
    assert_eq!(kept(&schema).len(), 4);
    let shred = "SELECT encryption_shred('acme')::text";
    // One row of `encryption_keys`: the kept ones are not counted.
    assert_eq!(as_runtime(&schema, "acme", shred).unwrap(), "1");
    let left = kept(&schema);
    assert_eq!(left.len(), 2);
    assert!(left.iter().all(|r| r.starts_with("other/")), "{left:?}");
}

/// A record that is being sealed holds the row of its data key (`FOR KEY SHARE`): the key is
/// wrapped again meanwhile, with no wait for the record.
#[test]
fn a_key_in_use_is_replaced_without_a_wait() {
    let Some(schema) = ready("a_key_in_use_is_replaced_without_a_wait") else {
        return;
    };
    let store = PostgresLeaseStore::open(&schema.config, &schema.fence).unwrap();
    let acme = tenant("acme");
    store.insert_key_row(&acme, &row("k1")).unwrap();
    let replaced = schema.admin.with_raw_tx(|tx| {
        tx.batch("SELECT 1 FROM encryption_keys WHERE dek_id = 'k1' FOR KEY SHARE")?;
        store.replace_wrapped_key(&acme, "k1", b"before", &now(3, b"after"))
    });
    assert!(replaced.unwrap());
}

/// Neither a wrapped key nor the run-limit keys are replaced when they cannot be kept, and a store whose table has a trigger that no
/// migration made does not open.
#[test]
fn nothing_is_replaced_that_was_not_kept() {
    let Some(schema) = ready("nothing_is_replaced_that_was_not_kept") else {
        return;
    };
    let store = PostgresLeaseStore::open(&schema.config, &schema.fence).unwrap();
    let acme = tenant("acme");
    store.insert_key_row(&acme, &row("k1")).unwrap();
    schema
        .admin
        .execute_batch(
            "CREATE FUNCTION skip() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NULL; END'; \
             CREATE TRIGGER skip BEFORE INSERT ON encryption_replaced \
             FOR EACH ROW EXECUTE FUNCTION skip()",
        )
        .unwrap();
    let e = store
        .replace_wrapped_key(&acme, "k1", b"before", &now(3, b"after"))
        .unwrap_err();
    assert!(e.to_string().contains("was not kept"), "{e}");
    assert_eq!(store.key_rows(&acme).unwrap(), [row("k1")]);
    let sealer = TestSealer::new("default");
    let texts = |byte: &str| NAMES.map(|name| sealer.hmac_key(name, &byte.repeat(32)));
    let (old, new) = (texts("ab"), texts("cd"));
    for (name, text) in NAMES.iter().zip(&old) {
        let sql = format!("UPDATE budget_meta SET value = '{text}' WHERE key = '{name}'");
        schema.admin.execute_batch(&sql).unwrap();
    }
    let e = store.replace_run_limit_keys(&old, &new).unwrap_err();
    assert!(e.to_string().contains("was not kept"), "{e}");
    assert_eq!(store.sealed_run_limit_keys().unwrap(), Some(old));
    let e = PostgresLeaseStore::open(&schema.config, &schema.fence)
        .map(drop)
        .unwrap_err();
    assert!(e.to_string().contains("skip on encryption_replaced"), "{e}");
}

//! The key history on Postgres (the table `key_history`), against a real server: the forms of
//! a row, the guard that lets a row only be added, what the runtime role may do and the
//! start-up check of it, the fence, the durability and the epoch of an add, an add in a change
//! unit of the cluster's rows, two writers at once, which keys the log names, and the
//! migration. What the store's methods do is in the conformance suite, row security in
//! `row_security.rs`.
//!
//! The tests of the runtime role need `ATTENUO_TEST_POSTGRES_THROWAWAY=1` (a cluster made for
//! the tests), and those of the repairs `psql` too. The test login itself is a superuser: the guard holds it too, row-level
//! security and grants do not.

use std::path::Path;
use std::sync::Arc;

use attenuo_audit::key_history::KEY_HISTORY_SCHEMA;
use attenuo_audit::postgres::privileges::Login;
use attenuo_audit::postgres::{CommitFault, POSTGRES_SCHEMA_VERSION};
use attenuo_audit::{
    ordinary_tail_limit, AuditError, AuditLog, AuditRetention, AuditSink, ChainOptions,
    InForceDigests, KeyHistoryEvent, KeyHistoryIn, KeyHistoryRow, PostgresAudit,
    PostgresLeaseStore,
};
use attenuo_core::TenantId;

use crate::audit::{issuer, limits, log, prune_record, refused_with, signed, sql, switched_issuer};
use crate::cluster::Bare;
use crate::cluster_tables::led;
use crate::common::history::{
    correcting, history_sql, insert_sql, kept, kid_sql, log_names_sql, other_values, printed,
    psql_line, refused, refused_of_a_file, repaired, row, statements, taken, tenant_id, tokens_row,
    Repair, Stored, UNKNOWN_EVENTS,
};
use crate::common::record;
use crate::privileges::TestLogin;
use crate::tenant_chain::ready;
use crate::{base, hold, sqlstate, wait_blocked, Schema};

const PLAIN: ChainOptions = ChainOptions {
    slack: false,
    synced: false,
};

/// Run `stmt` as the runtime role with the tenant `tenant` set, in one transaction.
fn runtime(schema: &Schema, tenant: &str, stmt: &str) -> Result<(), AuditError> {
    sql(
        schema,
        &format!("SET LOCAL ROLE attenuo_runtime; SET LOCAL attenuo.tenant = '{tenant}'; {stmt}"),
    )
}

fn count(schema: &Schema) -> i64 {
    schema
        .admin
        .with_raw_tx(|tx| tx.value_i64("SELECT count(*) FROM key_history"))
        .unwrap()
}

/// `row` as it is read back from a writer at `epoch`.
fn at_epoch(row: KeyHistoryRow, epoch: u64) -> KeyHistoryRow {
    KeyHistoryRow {
        epoch: Some(epoch),
        ..row
    }
}

/// The schema holds each column to its form, `longest` to the rows of tokens, and `n` to the
/// next number; a refusal is that of a check, of a missing value or of the guard, which also
/// asks for the `kid` of the key. The checks hold without the guard too. Whatever the schema
/// takes, a read takes.
#[test]
fn every_check_of_a_history_row_holds() {
    let Some(config) = base("every_check_of_a_history_row_holds") else {
        return;
    };
    let schema = Schema::new(config);
    let taken = taken(true);
    for (i, changes) in taken.iter().enumerate() {
        let tenant = format!("'t{i}'");
        let mut changes: Vec<(&str, &str)> =
            changes.iter().map(|(c, v)| (*c, v.as_str())).collect();
        if !changes.iter().any(|(c, _)| *c == "tenant") {
            changes.push(("tenant", &tenant));
        }
        let stmt = insert_sql(true, &changes);
        sql(&schema, &stmt).unwrap_or_else(|e| panic!("{stmt}: {e}"));
    }
    let store = log(&schema);
    for (i, changes) in taken.iter().enumerate() {
        let tenant = TenantId::parse(&format!("t{i}")).unwrap();
        store
            .key_history(&tenant)
            .unwrap_or_else(|e| panic!("{changes:?}: {e}"));
    }
    let unguarded = "SET LOCAL session_replication_role = replica; ";
    for (column, value) in refused(true) {
        let stmt = insert_sql(true, &[(column, &value)]);
        for guarded in [true, false] {
            if !guarded && (column, value.as_str()) == ("n", "2") {
                continue; // The guard's alone.
            }
            let stmt = format!("{}{stmt}", if guarded { "" } else { unguarded });
            let err = sql(&schema, &stmt).expect_err(&stmt);
            let code = sqlstate(&err).unwrap_or_default();
            let guard = guarded
                && code == "P0001"
                && ["n", "tenant", "kid", "public_key"].contains(&column);
            assert!(
                guard || ["23514", "23502"].contains(&code.as_str()),
                "{stmt}: {err}"
            );
        }
    }
    let of_events = UNKNOWN_EVENTS.map(|event| vec![("event", event), ("longest", "NULL")]);
    let of_a_file = refused_of_a_file().map(|c| c.to_vec());
    for changes in of_events.iter().chain(&of_a_file) {
        let stmt = insert_sql(true, changes);
        let code = sqlstate(&sql(&schema, &stmt).expect_err(&stmt));
        assert_eq!(code.as_deref(), Some("23514"), "{stmt}");
    }
    assert_eq!(count(&schema), taken.len() as i64);
    let last = insert_sql(true, &[("n", "10000")]);
    sql(&schema, &format!("{unguarded}{last}")).unwrap();
}

/// The guard lets a row only be added, for the superuser too: no column changes, no row is
/// deleted, truncated or written twice, and only the next row is taken, also when one statement
/// adds several.
#[test]
fn a_history_row_is_only_added() {
    let Some(config) = base("a_history_row_is_only_added") else {
        return;
    };
    let schema = Schema::new(config);
    sql(&schema, &insert_sql(true, &[])).unwrap();
    let only = "key_history rows are only added";
    for (column, value) in other_values(true) {
        refused_with(
            sql(
                &schema,
                &format!("UPDATE key_history SET {column} = {value}"),
            ),
            "P0001",
            only,
        );
    }
    refused_with(sql(&schema, "DELETE FROM key_history"), "P0001", only);
    refused_with(sql(&schema, "TRUNCATE key_history"), "P0001", "TRUNCATE");
    for n in ["1", "3", "0", "-1"] {
        refused_with(
            sql(&schema, &insert_sql(true, &[("n", n)])),
            "P0001",
            "is not the next one",
        );
    }
    refused_with(
        sql(
            &schema,
            &format!(
                "{} ON CONFLICT (tenant, n) DO UPDATE SET source = 'file'",
                insert_sql(true, &[])
            ),
        ),
        "P0001",
        "is not the next one",
    );
    let several = |numbers: &str| {
        format!(
            "INSERT INTO key_history SELECT tenant, u.n, event, kid, public_key, source, at, \
             longest, first_known, epoch FROM key_history h, unnest(ARRAY[{numbers}]::bigint[]) \
             WITH ORDINALITY AS u(n, o) WHERE h.tenant = 'acme' AND h.n = 1 ORDER BY u.o"
        )
    };
    refused_with(
        sql(&schema, &several("2, 4")),
        "P0001",
        "is not the next one",
    );
    sql(&schema, &several("2, 3")).unwrap();
    assert_eq!(count(&schema), 3);
}

/// The guard makes the `kid` of a key as the store does, for keys of any bytes, and refuses a
/// row that names another key, from the runtime role too: such a row would end every read of
/// the history.
#[test]
fn the_guard_holds_a_kid_to_its_key() {
    let Some(schema) = ready("the_guard_holds_a_kid_to_its_key") else {
        return;
    };
    let store = log(&schema);
    let tenant = TenantId::parse("acme").unwrap();
    let mut keys = vec![[0u8; 32], [0xff; 32]];
    keys.extend((0..250).map(|_| {
        let mut key = [0u8; 32];
        key[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        key[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        key
    }));
    let rows: Vec<KeyHistoryRow> = keys
        .iter()
        .zip(1u64..)
        .map(|(key, n)| {
            KeyHistoryRow::new(n, KeyHistoryEvent::Audit, *key, "vault", 5, None, false).unwrap()
        })
        .collect();
    for c in ['-', '_'] {
        assert!(rows.iter().any(|r| r.kid.contains(c)), "a kid with {c}");
    }
    store.add_key_history(&tenant, &rows).unwrap();
    assert_eq!(store.key_history(&tenant).unwrap().len(), rows.len());

    let right = kid_sql(7);
    let mut cut = right.clone();
    cut.truncate(right.len() - 2);
    for kid in [kid_sql(8), right.to_lowercase(), cut + "'"] {
        let stmt = insert_sql(true, &[("tenant", "'zeta'"), ("kid", &kid)]);
        refused_with(
            runtime(&schema, "zeta", &stmt),
            "P0001",
            "does not name its own key",
        );
    }
    let stmt = insert_sql(true, &[("tenant", "'zeta'"), ("kid", &right)]);
    runtime(&schema, "zeta", &stmt).unwrap();
}

/// A run of `attenuo store migrate` takes back what the runtime role was granted beyond the
/// migration's grants on the table.
#[test]
fn a_migrate_run_takes_back_wider_grants_on_the_history() {
    let Some(schema) = ready("a_migrate_run_takes_back_wider_grants_on_the_history") else {
        return;
    };
    let held = || {
        schema
            .admin
            .with_raw_tx(|tx| {
                tx.value_text(
                    "SELECT coalesce(string_agg(p, ' ' ORDER BY p), '') FROM unnest(ARRAY['SELECT', \
                     'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE']) p \
                     WHERE has_table_privilege('attenuo_runtime', 'key_history', p)",
                )
            })
            .unwrap()
    };
    assert_eq!(held(), "INSERT SELECT");
    sql(
        &schema,
        "GRANT UPDATE, DELETE, TRUNCATE ON key_history TO attenuo_runtime",
    )
    .unwrap();
    assert_eq!(held(), "DELETE INSERT SELECT TRUNCATE UPDATE");
    PostgresLeaseStore::migrate(&schema.config).unwrap();
    assert_eq!(held(), "INSERT SELECT");
}

/// Run `stmts` past the guards of the tables.
fn past_the_guards(schema: &Schema, stmts: &str) {
    sql(
        schema,
        &format!("SET LOCAL session_replication_role = replica; {stmts}"),
    )
    .unwrap();
}

fn history(tenant: &str, numbers: impl Iterator<Item = u64>) -> String {
    history_sql(true, tenant, numbers)
}

/// A schema with these rows past the store, and a directory to run `psql` in. `None` after
/// saying why the test is skipped.
fn schema_with(test: &str, stmts: &str) -> Option<(Schema, tempfile::TempDir)> {
    let schema = ready(test)?;
    let psql = std::process::Command::new("psql").arg("--version").output();
    if !psql.is_ok_and(|o| o.status.success()) {
        let required = std::env::var(crate::REQUIRE_ENV).is_ok_and(|v| v == "1");
        assert!(!required, "{test} needs psql in the path");
        eprintln!("{test}: skipped, there is no psql in the path");
        return None;
    }
    past_the_guards(&schema, stmts);
    Some((schema, tempfile::tempdir().unwrap()))
}

/// Every row of the table, and what the repairs may not change of the schema: its tables, the
/// row security of `key_history`, and the triggers of it with whether they are on.
type State = (Vec<Stored>, String);

fn state(schema: &Schema) -> State {
    let text = |q: &str| schema.admin.with_raw_tx(|tx| tx.value_text(q)).unwrap();
    let rows = text(
        "SELECT coalesce(string_agg(concat_ws('|', tenant, n, \
         ROW(event, kid, public_key, source, at, longest, first_known, epoch)), \
         chr(10) ORDER BY tenant, n), '') FROM key_history",
    );
    let rows = rows
        .lines()
        .map(|line| {
            let mut parts = line.splitn(3, '|');
            let mut next = || parts.next().unwrap().to_owned();
            (next(), next().parse().unwrap(), next())
        })
        .collect();
    let objects = text(
        "SELECT (SELECT string_agg(concat_ws(' ', relname, relrowsecurity, relforcerowsecurity), \
         ', ' ORDER BY relname) FROM pg_class \
         WHERE relkind = 'r' AND relnamespace = current_schema()::regnamespace) || '; ' || \
         (SELECT string_agg(concat_ws(' ', tgenabled, pg_get_triggerdef(oid)), ', ' \
         ORDER BY tgname) FROM pg_trigger WHERE tgrelid = 'key_history'::regclass)",
    );
    (rows, objects)
}

/// Who runs a repair: a member of the schema's owner, whom row-level security holds, or a
/// superuser, whom it does not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum As {
    Owner,
    Superuser,
}

/// Run a line of the design that calls `psql`, in `dir`: the login, the host, the database and
/// the name of the schema are those of the test, and nothing else is another.
fn psql(schema: &Schema, dir: &Path, line: &str, who: As) -> std::process::Output {
    let owner = crate::row_security::owner_member_role(&schema.admin);
    let role = match who {
        As::Owner => format!(" -c role={owner}"),
        As::Superuser => String::new(),
    };
    let mut mine = line.replacen(
        "search_path=attenuo",
        &format!("search_path={}{role}", schema.config.schema),
        1,
    );
    assert_ne!(mine, line);
    let from = mine.find("-h db.internal ").expect("the host");
    let (_, after) = mine[from..].split_once("-d ").expect("the database");
    let after = after.split_once(' ').expect("more after it").1.to_owned();
    mine.truncate(from);
    // The settings of a person who has some, which the commands do not read.
    let settings = dir.join("psqlrc");
    std::fs::write(&settings, "\\echo psqlrc\n\\set ON_ERROR_ROLLBACK on\n").unwrap();
    let out = std::process::Command::new("sh")
        .args(["-c", &format!("{mine}-d \"$URL\" {after}")])
        .env("URL", &schema.config.url)
        .env("PSQLRC", settings)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(!out.stdout.starts_with(b"psqlrc"), "{out:?}");
    out
}

/// Run `script` with the command of the design, or without its `ON_ERROR_STOP`, so that `psql`
/// goes on after an error. What it prints, or its errors.
fn run(schema: &Schema, dir: &Path, script: &str, stop: bool, who: As) -> Result<String, String> {
    std::fs::write(dir.join("repair.sql"), script).unwrap();
    let mut line = psql_line("-f repair.sql");
    if !stop {
        line = line.replacen("-v ON_ERROR_STOP=1 ", "", 1);
    }
    assert_eq!(stop, line.contains("ON_ERROR_STOP"));
    let out = psql(schema, dir, &line, who);
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    let errors = text(&out.stderr);
    if errors.contains("ERROR") {
        assert_eq!(out.status.success(), !stop, "{errors}");
        return Err(errors);
    }
    assert!(out.status.success(), "{errors}");
    Ok(text(&out.stdout))
}

/// Run `script`, which must end without an error and print the rows of every tenant. The schema
/// is what it was, and a store opens on it, which refuses a trigger that is off. The rows after
/// it.
#[track_caller]
fn repair(schema: &Schema, dir: &Path, script: &str, who: As) -> Vec<Stored> {
    let objects = state(schema).1;
    let out = run(schema, dir, script, true, who).unwrap();
    let after = state(schema);
    assert_eq!(after.1, objects);
    PostgresAudit::open(&schema.config, &schema.fence).expect("the guards are in force");
    let lines: Vec<String> = out.lines().map(|l| l.replace(' ', "")).collect();
    for line in printed(&after.0) {
        assert!(lines.contains(&line), "{line} is not in {out}");
    }
    after.0
}

/// The store reads the history of `tenant` and adds the next row to it.
#[track_caller]
fn next_row_is_taken(schema: &Schema, tenant: &str, rows: usize) {
    let store = log(schema);
    let tenant = tenant_id(tenant);
    assert_eq!(store.key_history(&tenant).unwrap().len(), rows);
    let next = row(rows as u64 + 1, 2);
    store.add_key_history(&tenant, &[next]).unwrap();
}

/// A full history is shortened to its newest 1,000 rows and the older ones that are needed: of a
/// tenant, of the default tenant and of the platform, with one script. Every column of the rows
/// that stay is as it was, but for the number, and so is every row of the other tenants. A second
/// run changes nothing, and the history takes rows again.
#[test]
fn the_owner_shortens_a_history_as_the_design_says() {
    let Some((schema, dir)) = schema_with(
        "the_owner_shortens_a_history_as_the_design_says",
        &[
            log_names_sql(),
            history("acme", 1..=10_000),
            history("default", 1..=10_000),
            history("platform", 1..=1_200),
            history("zeta", 1..=1_300),
        ]
        .concat(),
    ) else {
        return;
    };
    for (tenant, rows) in [("acme", 10_000), ("default", 10_000), ("platform", 1_200)] {
        let script = Repair::Shorten.script(true, tenant);
        let want = repaired(&state(&schema).0, tenant, |n| kept(rows, n));
        for who in [As::Owner, As::Superuser] {
            assert!(
                repair(&schema, dir.path(), &script, who) == want,
                "{tenant}"
            );
        }
        let left = want.iter().filter(|r| r.0 == tenant).count();
        assert_eq!(left, 1_000 + if rows == 1_200 { 2 } else { 9 });
        next_row_is_taken(&schema, tenant, left);
    }
}

/// The newest 1,000 rows are counted as rows. A history with a gap keeps all of them, and is
/// whole again.
#[test]
fn a_shortened_history_counts_its_rows_and_not_their_numbers() {
    let few = || (1..=499).chain([5_000]);
    let many = || (1_001..=2_200).chain(5_001..=5_300);
    let Some((schema, dir)) = schema_with(
        "a_shortened_history_counts_its_rows_and_not_their_numbers",
        &[
            history("acme", few()),
            history("beta", many()),
            history("zeta", few()),
        ]
        .concat(),
    ) else {
        return;
    };
    for (tenant, first, left) in [("acme", 1, 500), ("beta", 1_501, 1_000)] {
        let want = repaired(&state(&schema).0, tenant, |n| n >= first);
        let script = Repair::Shorten.script(true, tenant);
        for who in [As::Owner, As::Superuser] {
            assert!(
                repair(&schema, dir.path(), &script, who) == want,
                "{tenant}"
            );
        }
        next_row_is_taken(&schema, tenant, left);
    }
}

/// One row is taken out or corrected, also in a history that is full, and a gap is closed. A
/// second run takes another row out, as the text warns. The only row of a history stays.
#[test]
fn the_owner_takes_one_row_out_or_corrects_it() {
    let rows = [
        history("acme", 1..=20),
        history("default", 1..=10_000),
        history("zeta", 1..=5),
    ];
    let test = "the_owner_takes_one_row_out_or_corrects_it";
    let Some((schema, dir)) = schema_with(test, &rows.concat()) else {
        return;
    };
    let dir = dir.path();
    let whole = state(&schema).0;
    let script = Repair::OneRow.script(true, "acme");
    // The table takes no row that a read refuses, so the damage is a wrong word.
    let damage = "UPDATE key_history SET source = 'file' WHERE tenant = 'acme' AND n = 3";
    past_the_guards(&schema, damage);
    assert!(repair(&schema, dir, &correcting(&script), As::Owner) == whole);

    past_the_guards(&schema, damage);
    let mut want = state(&schema).0;
    for who in [As::Owner, As::Superuser] {
        want = repaired(&want, "acme", |n| n != 3);
        assert!(repair(&schema, dir, &script, who) == want);
    }
    next_row_is_taken(&schema, "acme", 18);
    let want = repaired(&state(&schema).0, "default", |n| n != 3);
    let full = Repair::OneRow.script(true, "default");
    assert!(repair(&schema, dir, &full, As::Owner) == want);

    past_the_guards(
        &schema,
        "DELETE FROM key_history WHERE tenant = 'default' OR (tenant = 'acme' AND n = 3)",
    );
    let want = repaired(&state(&schema).0, "acme", |_| true);
    assert_eq!(repair(&schema, dir, &script, As::Owner), want);
    next_row_is_taken(&schema, "acme", 18);

    past_the_guards(
        &schema,
        "DELETE FROM key_history WHERE tenant = 'acme' AND n <> 3",
    );
    let before = state(&schema);
    for stop in [true, false] {
        let e = run(&schema, dir, &script, stop, As::Owner).unwrap_err();
        assert!(
            e.contains("the key history of tenant acme has no rows"),
            "{e}"
        );
        assert_eq!(state(&schema), before);
    }
}

/// The rows of a backup are put back, and those younger than it stay and close up. Other tenants
/// keep the rows they have now. A second run changes nothing. A backup with a gap is refused, and
/// so is a file without the rows of the tenant.
#[test]
fn the_owner_takes_a_history_from_a_backup() {
    let test = "the_owner_takes_a_history_from_a_backup";
    let Some((schema, dir)) = schema_with(test, "") else {
        return;
    };
    let dir = dir.path();
    let write_backup = || {
        let out = psql(&schema, dir, &psql_line("\\copy key_history TO"), As::Owner);
        assert!(out.status.success(), "{out:?}");
    };
    for tenant in ["acme", "default", "platform"] {
        past_the_guards(
            &schema,
            &[
                "DELETE FROM key_history;".into(),
                history(tenant, 1..=30),
                history("zeta", 1..=40),
                history("beta", 1..=5),
            ]
            .concat(),
        );
        write_backup();
        past_the_guards(
            &schema,
            &[
                history(tenant, (31..=33).chain([40])),
                history("zeta", 41..=44),
                "UPDATE key_history SET epoch = 8 WHERE tenant = 'beta';".into(),
            ]
            .concat(),
        );
        let want = repaired(&state(&schema).0, tenant, |_| true);
        past_the_guards(
            &schema,
            &format!(
                "DELETE FROM key_history WHERE tenant = '{tenant}' AND n IN (1, 17); \
                 UPDATE key_history SET kid = 'k' WHERE tenant = '{tenant}' AND n = 5;"
            ),
        );
        let script = Repair::FromBackup.script(true, tenant);
        for who in [As::Owner, As::Superuser] {
            assert_eq!(repair(&schema, dir, &script, who), want);
        }
        next_row_is_taken(&schema, tenant, 34);
        let other = Repair::FromBackup.script(true, "gamma");
        let e = run(&schema, dir, &other, true, As::Owner).unwrap_err();
        assert!(
            e.contains("the key history of tenant gamma has no rows"),
            "{e}"
        );

        past_the_guards(&schema, "DELETE FROM key_history WHERE n = 9");
        write_backup();
        let before = state(&schema);
        for stop in [true, false] {
            let e = run(&schema, dir, &script, stop, As::Owner).unwrap_err();
            assert!(e.contains("is not the next one"), "{e}");
            assert_eq!(state(&schema), before);
        }
    }
}

/// A schema with a history that each script changes, and the backup of it from before.
fn damaged_schema(test: &str) -> Option<(Schema, tempfile::TempDir)> {
    let (schema, dir) = schema_with(
        test,
        &[
            log_names_sql(),
            history("acme", 1..=1_100),
            history("default", 1..=5),
            history("platform", 1..=5),
            history("zeta", 1..=5),
        ]
        .concat(),
    )?;
    let out = psql(
        &schema,
        dir.path(),
        &psql_line("\\copy key_history TO"),
        As::Owner,
    );
    assert!(out.status.success(), "{out:?}");
    past_the_guards(
        &schema,
        &[
            history("acme", 1_101..=1_102),
            "UPDATE key_history SET source = 'file' WHERE tenant = 'acme' AND n = 3;".into(),
        ]
        .concat(),
    );
    Some((schema, dir))
}

/// The name of a tenant with no rows changes nothing and is an error, for a client that stops at
/// it and for one that goes on.
#[test]
fn a_tenant_name_written_wrong_is_an_error() {
    let test = "a_tenant_name_written_wrong_is_an_error";
    let Some((schema, dir)) = damaged_schema(test) else {
        return;
    };
    let before = state(&schema);
    for repair in Repair::ALL {
        let script = repair.script(true, "acne");
        for stop in [true, false] {
            let e = run(&schema, dir.path(), &script, stop, As::Owner).unwrap_err();
            assert!(
                e.contains("the key history of tenant acne has no rows"),
                "{e}"
            );
            assert_eq!(state(&schema), before, "{repair:?}");
        }
    }
}

/// Each script beside a writer that was forgotten and has added a row it did not commit yet: the
/// script waits for it. A row that is committed stays, as the newest one, and one that is taken
/// back is not there.
#[test]
fn a_repair_beside_a_writer_waits_and_keeps_its_row() {
    let test = "a_repair_beside_a_writer_waits_and_keeps_its_row";
    let Some((schema, dir)) = damaged_schema(test) else {
        return;
    };
    let gate = schema.open(|_| {});
    let insert = insert_sql(true, &[("n", "1103"), ("at", "777000777")]);
    let correct = correcting(&Repair::OneRow.script(true, "acme"));
    let scripts = Repair::ALL.map(|r| r.script(true, "acme"));
    for script in scripts.iter().chain([&correct]) {
        for commits in [true, false] {
            past_the_guards(
                &schema,
                &format!(
                    "DELETE FROM key_history WHERE tenant = 'acme'; {}",
                    history("acme", 1..=1_102)
                ),
            );
            let ran = std::thread::scope(|scope| {
                let held = hold(scope, &gate, insert.clone(), commits);
                let repair = scope.spawn(|| run(&schema, dir.path(), script, true, As::Owner));
                let waited = wait_blocked(&gate, held.pid, 1, || repair.is_finished());
                held.finish();
                let ran = repair.join().unwrap();
                assert!(waited, "{ran:?}");
                ran
            });
            ran.unwrap();
            let rows = state(&schema).0;
            let mine: Vec<&Stored> = rows.iter().filter(|r| r.0 == "acme").collect();
            let marked = |r: &&Stored| r.2.contains("777000777");
            let found = mine.iter().filter(|r| marked(r)).count();
            assert_eq!(found, usize::from(commits), "{script}");
            assert_eq!(mine.last().is_some_and(marked), commits, "{script}");
            assert_eq!(mine.last().unwrap().1, mine.len() as u64);
        }
    }
}

/// Each script with each of its statements broken in turn, and with a row that the guard does
/// not take: everything is as it was, whether `psql` stops at the first error or goes on.
#[test]
fn a_repair_that_fails_half_way_changes_nothing() {
    let test = "a_repair_that_fails_half_way_changes_nothing";
    let Some((schema, dir)) = damaged_schema(test) else {
        return;
    };
    let before = state(&schema);
    let fails = |script: &str, before: &State, what: &str| {
        for stop in [true, false] {
            for who in [As::Owner, As::Superuser] {
                run(&schema, dir.path(), script, stop, who).unwrap_err();
                assert!(state(&schema) == *before, "{who:?}, stop {stop}: {what}");
            }
        }
    };
    for repair in Repair::ALL {
        let script = repair.script(true, "acme");
        let mut scripts = vec![script.clone()];
        if repair == Repair::OneRow {
            scripts.push(correcting(&script));
        }
        for script in scripts {
            let all = statements(&script);
            for i in 0..all.len() {
                let mut broken = all.clone();
                broken[i] = "BROKEN;\n".into();
                fails(&broken.concat(), &before, &all[i]);
            }
        }
    }
    past_the_guards(
        &schema,
        "UPDATE key_history SET kid = 'k' WHERE tenant = 'acme' AND n = 1101",
    );
    let damaged = state(&schema);
    for repair in Repair::ALL {
        fails(&repair.script(true, "acme"), &damaged, "a wrong kid");
    }
}

/// The runtime role adds a row of its tenant and has no grant for anything else; the prune
/// role has none at all.
#[test]
fn the_runtime_role_only_adds_history_rows() {
    let Some(schema) = ready("the_runtime_role_only_adds_history_rows") else {
        return;
    };
    runtime(&schema, "acme", &insert_sql(true, &[])).unwrap();
    runtime(
        &schema,
        "platform",
        &insert_sql(true, &[("tenant", "'platform'")]),
    )
    .unwrap();
    for (column, value) in other_values(true) {
        refused_with(
            runtime(
                &schema,
                "acme",
                &format!("UPDATE key_history SET {column} = {value}"),
            ),
            "42501",
            "permission denied",
        );
    }
    for stmt in ["DELETE FROM key_history", "TRUNCATE key_history"] {
        refused_with(runtime(&schema, "acme", stmt), "42501", "permission denied");
    }
    refused_with(
        runtime(&schema, "acme", &insert_sql(true, &[("n", "3")])),
        "P0001",
        "is not the next one",
    );
    refused_with(
        runtime(&schema, "zeta", &insert_sql(true, &[])),
        "42501",
        "row-level security",
    );
    for stmt in ["SELECT 1 FROM key_history", &insert_sql(true, &[])] {
        refused_with(
            sql(
                &schema,
                &format!("SET LOCAL ROLE attenuo_prune; SET LOCAL attenuo.tenant = 'acme'; {stmt}"),
            ),
            "42501",
            "permission denied",
        );
    }
    assert_eq!(count(&schema), 2);
}

/// A log opened with a login of the runtime role does all the trait asks for with the grants of
/// the migration, for the default tenant, another one and the platform, and the start-up check
/// names each privilege it holds beyond them.
#[test]
fn a_runtime_login_has_what_the_history_needs_and_no_more() {
    let Some(schema) = ready("a_runtime_login_has_what_the_history_needs_and_no_more") else {
        return;
    };
    let login = TestLogin::new(&schema, "IN ROLE attenuo_runtime", &[]);
    let key = issuer();
    let log = PostgresAudit::open(&login.config, &schema.fence)
        .expect("open the log")
        .with_checkpointing(key.detached_signer(), 1);
    log.append(record(0)).unwrap();
    log.settle_checkpoints().unwrap();
    for (t, i) in [
        TenantId::default_tenant(),
        TenantId::parse("acme").unwrap(),
        TenantId::platform(),
    ]
    .iter()
    .zip(1u8..)
    {
        log.add_key_history(t, &[row(1, i), tokens_row(2, i)])
            .unwrap();
        let back = log.key_history(t).unwrap();
        assert_eq!(
            back,
            [at_epoch(row(1, i), 1), at_epoch(tokens_row(2, i), 1)],
            "{t}"
        );
        assert_eq!(
            log.log_names_signer(t, &key.key_id()).unwrap(),
            t.is_default(),
            "{t}"
        );
    }
    for (grant, held) in [
        ("DELETE", "DELETE key_history"),
        ("UPDATE", "UPDATE key_history"),
        ("TRUNCATE", "TRUNCATE key_history"),
        ("UPDATE (at)", "UPDATE key_history(at)"),
    ] {
        login.sql(&format!("GRANT {grant} ON {{s}}.key_history TO {{r}}"));
        let err = login.check(Login::Runtime).unwrap_err();
        assert!(err.contains(held), "{grant}: {err}");
        login.sql(&format!("REVOKE {grant} ON {{s}}.key_history FROM {{r}}"));
    }
    login.check(Login::Runtime).expect("nothing more is held");
}

/// An add is fenced: a node that no longer leads adds nothing, and still reads the history and
/// asks the log. The rows hold the epoch of the node that wrote them.
#[test]
fn a_node_that_was_replaced_adds_no_history() {
    let Some(config) = base("a_node_that_was_replaced_adds_no_history") else {
        return;
    };
    let schema = Schema::new(config);
    let tenant = TenantId::default_tenant();
    let old = log(&schema);
    old.add_key_history(&tenant, &[row(1, 1)]).unwrap();
    // The lease runs out, and another node takes it.
    sql(
        &schema,
        "UPDATE cluster_lease SET lease_until = '-infinity' WHERE id = 1",
    )
    .unwrap();
    let fence = attenuo_audit::postgres::lead_for_tests(&schema.config).unwrap();
    let new = PostgresAudit::open(&schema.config, &fence).unwrap();
    assert!(matches!(
        old.add_key_history(&tenant, &[row(2, 2)]),
        Err(AuditError::LeaderFenced { .. })
    ));
    new.add_key_history(&tenant, &[row(2, 3)]).unwrap();
    let want = [at_epoch(row(1, 1), 1), at_epoch(row(2, 3), 2)];
    for log in [&old, &new] {
        assert_eq!(log.key_history(&tenant).unwrap(), want);
        assert!(!log.log_names_signer(&tenant, "k").unwrap());
    }
}

/// An add commits with `synchronous_commit = on`, whatever the login's default says; one that
/// fails at its last row adds none.
#[test]
fn an_add_to_the_history_is_durable_and_whole() {
    let Some(schema) = ready("an_add_to_the_history_is_durable_and_whole") else {
        return;
    };
    let login = TestLogin::new(
        &schema,
        "SUPERUSER",
        &["ALTER ROLE {r} SET synchronous_commit = local"],
    );
    // Opened before the triggers of this test, which a store that opens would refuse.
    let log = PostgresAudit::open(&login.config, &schema.fence).unwrap();
    schema
        .admin
        .execute_batch(
            "CREATE TABLE seen (sync TEXT);
             CREATE FUNCTION note() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
                 INSERT INTO seen VALUES (current_setting('synchronous_commit'));
                 IF NEW.n = 4 THEN RAISE EXCEPTION 'no more'; END IF;
                 RETURN NULL;
             END $$;
             CREATE TRIGGER note AFTER INSERT ON key_history
                 FOR EACH ROW EXECUTE FUNCTION note();",
        )
        .unwrap();
    let tenant = TenantId::default_tenant();
    log.add_key_history(&tenant, &[row(1, 1), row(2, 2)])
        .unwrap();
    let err = log
        .add_key_history(&tenant, &[row(3, 3), row(4, 4)])
        .unwrap_err();
    assert!(err.to_string().contains("no more"), "{err}");
    assert_eq!(log.key_history(&tenant).unwrap().len(), 2);
    let seen = schema
        .admin
        .with_raw_tx(|tx| tx.value_text("SELECT string_agg(sync, ' ') FROM seen"))
        .unwrap();
    assert_eq!(seen, "on on");
}

/// Two writers of the store that add the same row at once: one of them adds it, the other is
/// told to read the history again. Two statements past the store, which take no lock, end in
/// one row too: the second waits for the first, and is refused when the first commits.
#[test]
fn two_writers_of_one_history_end_in_one_row() {
    let Some(config) = base("two_writers_of_one_history_end_in_one_row") else {
        return;
    };
    let schema = Schema::new(config);
    let tenant = TenantId::default_tenant();
    let (a, b) = (log(&schema), log(&schema));
    let barrier = std::sync::Barrier::new(2);
    for n in 1..=20u64 {
        let add = |log: &PostgresAudit, key: u8| {
            barrier.wait();
            log.add_key_history(&tenant, &[row(n, key)])
        };
        let ends = std::thread::scope(|s| {
            let x = s.spawn(|| add(&a, 1));
            let y = s.spawn(|| add(&b, 2));
            [x.join().unwrap(), y.join().unwrap()]
        });
        assert_eq!(ends.iter().filter(|e| e.is_ok()).count(), 1, "{ends:?}");
        let err = ends.into_iter().find_map(Result::err).unwrap();
        assert!(err.to_string().contains("read the history again"), "{err}");
    }
    assert_eq!(a.key_history(&tenant).unwrap().len(), 20);

    let gate = schema.open(|_| {});
    let insert = insert_sql(true, &[("tenant", "'default'"), ("n", "21")]);
    for commits in [false, true] {
        std::thread::scope(|scope| {
            let held = hold(scope, &gate, insert.clone(), commits);
            let second = scope.spawn(|| sql(&schema, &insert));
            let waited = wait_blocked(&gate, held.pid, 1, || second.is_finished());
            held.finish();
            let second = second.join().unwrap();
            assert!(waited, "{second:?}");
            if commits {
                refused_with(second, "23505", "key_history_pkey");
            } else {
                second.unwrap();
                // Out of the way of the second round, as nothing but a test may do.
                sql(
                    &schema,
                    "SET LOCAL session_replication_role = replica; \
                     DELETE FROM key_history WHERE n = 21",
                )
                .unwrap();
            }
        });
    }
    assert_eq!(count(&schema), 21);
}

/// Rows of the history in a change unit of the cluster's rows: they commit with the digests in
/// force and the unit's record, or none of them does. The unit is that of the default chain,
/// which has no tenant's scope, and the log runs as a member of the owner, which row-level
/// security holds: the write sets the default tenant's scope and puts the unit's back. A
/// refused row leaves the unit usable. The platform chain's unit writes the platform's history.
#[test]
fn history_rows_commit_with_their_change_unit_or_not_at_all() {
    let Some(db) = Bare::new("history_rows_commit_with_their_change_unit_or_not_at_all") else {
        return;
    };
    let (lease, store) = led(&db, "a");
    let mut config = db.config.clone();
    config.session_role = Some(crate::row_security::owner_member_role(&db.admin).into());
    let audit = Arc::new(PostgresAudit::open(&config, &lease.fence()).unwrap());
    audit.append(record(0)).unwrap();
    let store = store.with_records(Arc::clone(&audit));
    let signer = issuer().detached_signer();
    let default = TenantId::default_tenant();
    let platform = TenantId::platform();
    let rows = || {
        (
            db.value("SELECT count(*) FROM cluster_in_force"),
            db.value("SELECT count(*) FROM key_history"),
            db.value("SELECT count(*) FROM audit"),
        )
    };
    let unit = |history: &[KeyHistoryRow], fault: Option<CommitFault>| {
        let change = store.begin_change().unwrap();
        change.record_key_history(history).unwrap();
        change
            .record_in_force(1, &InForceDigests::of_text("{}"), &signer)
            .unwrap();
        change.chain(vec![record(1)], PLAIN).unwrap();
        if let Some(fault) = fault {
            audit.fail_next_commit(fault, true);
        }
        change.commit()
    };
    let history = [row(1, 1), tokens_row(2, 2)];
    for fault in [CommitFault::ServerRefused, CommitFault::LostBeforeCommit] {
        unit(&history, Some(fault)).expect_err("the commit fails");
        assert_eq!(rows(), (0, 0, 1), "{fault:?}: a row without the others");
    }
    // The scope of the unit after it wrote the rows: that of no tenant, as before. Made here,
    // since a store that opens refuses a trigger it does not know.
    db.sql(
        "CREATE TABLE seen (tenant TEXT, scope TEXT);
         CREATE FUNCTION note() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
             INSERT INTO seen VALUES (current_setting('attenuo.tenant', true),
                                      current_setting('attenuo.scope', true));
             RETURN NULL;
         END $$;
         CREATE TRIGGER note AFTER INSERT ON cluster_in_force
             FOR EACH ROW EXECUTE FUNCTION note();",
    )
    .unwrap();
    unit(&history, None).unwrap();
    assert_eq!(rows(), (1, 2, 2));
    assert_eq!(
        db.value(
            "SELECT count(*) FROM seen WHERE coalesce(tenant, '') = '' AND coalesce(scope, '') = ''"
        ),
        1
    );
    let want = history.clone().map(|r| at_epoch(r, 1));
    assert_eq!(audit.key_history(&default).unwrap(), want);

    // Refused rows, by the check of the store, of the history and of the row itself.
    let change = store.begin_change().unwrap();
    change.record_key_history(&[]).unwrap();
    let other_key = KeyHistoryRow {
        public_key: [9; 32],
        ..row(3, 3)
    };
    for (bad, text) in [
        (row(2, 3), "read the history again"),
        (row(4, 3), "read the history again"),
        (other_key, "public key of another"),
    ] {
        let err = change.record_key_history(&[bad]).unwrap_err();
        assert!(err.to_string().contains(text), "{err}");
    }
    change.record_key_history(&[row(3, 3)]).unwrap();
    // The unit goes on from its own rows.
    change.record_key_history(&[row(4, 4)]).unwrap();
    change.chain(vec![record(2)], PLAIN).unwrap();
    change.commit().unwrap();
    assert_eq!(rows(), (1, 4, 3));

    let change = store.begin_change().unwrap();
    change.record_key_history(&[row(5, 5)]).unwrap();
    drop(change.abandon(AuditError::Storage("given up".into())));
    assert_eq!(rows(), (1, 4, 3), "an abandoned unit leaves no row");

    let change = store.begin_change_in(&platform).unwrap();
    change.record_key_history(&[row(1, 6)]).unwrap();
    change.chain(vec![record(3)], PLAIN).unwrap();
    change.commit().unwrap();
    assert_eq!(
        audit.key_history(&platform).unwrap(),
        [at_epoch(row(1, 6), 1)]
    );
    assert_eq!(audit.key_history(&default).unwrap().len(), 4);
    assert!(audit.verify_chain().unwrap().ok);
}

/// `log_names_signer` answers from the names alone: it finds the key of a checkpoint and of an
/// anchor that do not verify, which `signing_kids` leaves out, and no key that is named only
/// below the floor of the reads. For another tenant it reads that tenant's chain.
#[test]
fn the_log_names_a_signer_that_does_not_verify() {
    let Some(schema) = ready("the_log_names_a_signer_that_does_not_verify") else {
        return;
    };
    let key = issuer();
    let a = signed(&schema, &key, 2);
    for i in 0..6 {
        a.append(record(i)).unwrap();
        a.settle_checkpoints().unwrap();
    }
    a.prune_through_expecting(4, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    while !a.prune_step(100).unwrap().done {}
    let (default, acme) = (TenantId::default_tenant(), TenantId::parse("acme").unwrap());
    let plant = |kid: &str, seq: u64| {
        format!(
            "INSERT INTO checkpoints (seq, head_hash, at, kid, signature) \
             VALUES ({seq}, repeat('0', 64), 't', '{kid}', 's')"
        )
    };
    sql(
        &schema,
        &format!(
            "SET LOCAL session_replication_role = replica; {}; {}; \
             UPDATE audit_anchors SET kid = 'in-anchor'; \
             INSERT INTO tenant_checkpoints SELECT (jsonb_populate_record(NULL::tenant_checkpoints, \
             to_jsonb(c) || '{{\"tenant\": \"acme\", \"kid\": \"of-acme\", \"v\": 2}}')).* \
             FROM checkpoints c WHERE seq = 5",
            plant("retained", 5),
            plant("below", 2),
        ),
    )
    .unwrap();
    let named =
        |log: &PostgresAudit, t: &TenantId, kid: &str| log.log_names_signer(t, kid).unwrap();
    let kids = a.signing_kids().unwrap();
    assert_eq!(kids.iter().collect::<Vec<_>>(), [&key.key_id()]);
    for (kid, want) in [
        (key.key_id().as_str(), true),
        ("retained", true),
        ("in-anchor", true),
        ("of-acme", true),
        ("below", false),
        ("nobody", false),
    ] {
        assert_eq!(named(&a, &default, kid), want, "{kid}");
    }
    assert!(named(&a, &acme, "of-acme"));
    assert!(!named(&a, &acme, "retained") && !named(&a, &acme, "in-anchor"));
    // The login of this test sees the rows of every tenant, so the statement names the tenant.
    let other = TenantId::parse("zeta").unwrap();
    assert!(!named(&a, &other, "of-acme"));
}

/// A handle that does not trust the key of a prune which is under way cannot tell where its
/// reads begin, so `signing_kids` fails. The key of the anchor is named all the same: the
/// anchors are asked first, and they have no floor.
#[test]
fn the_key_of_an_unfinished_prune_is_named_to_a_handle_that_lost_it() {
    let test = "the_key_of_an_unfinished_prune_is_named_to_a_handle_that_lost_it";
    let Some(schema) = ready(test) else {
        return;
    };
    let key = issuer();
    let a = signed(&schema, &key, 2);
    for i in 0..6 {
        a.append(record(i)).unwrap();
        a.settle_checkpoints().unwrap();
    }
    a.prune_through_expecting(4, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    // The first row is gone, the prune is not done.
    assert!(!a.prune_step(1).unwrap().done);
    let default = TenantId::default_tenant();
    let lost = signed(&schema, &switched_issuer().1, 2);
    let e = lost.signing_kids().unwrap_err();
    assert!(
        lost.log_names_signer(&default, &key.key_id()).unwrap(),
        "{e}"
    );
    assert!(lost.log_names_signer(&default, "nobody").is_err());
}

/// A log that takes no more entries still takes rows of the history: neither the stop of
/// the signer, after the head it committed was changed, nor the bound of the unsigned entries
/// is asked by a plain fenced write.
#[test]
fn a_log_that_refuses_entries_still_takes_history_rows() {
    let test = "a_log_that_refuses_entries_still_takes_history_rows";
    let Some(config) = base(test) else {
        return;
    };
    let tenant = TenantId::default_tenant();
    let refusal = |log: &PostgresAudit| {
        (0..=ordinary_tail_limit(4) as usize)
            .find_map(|i| log.append(record(i)).err())
            .expect("an append is refused at the bound")
    };
    let schema = Schema::new(config.clone());
    let a = signed(&schema, &issuer(), 4);
    a.append(record(0)).unwrap();
    a.append(record(1)).unwrap();
    // As in `a_rewritten_head_latches_the_signer`.
    sql(
        &schema,
        "SET LOCAL session_replication_role = replica; \
         UPDATE audit SET reason = 'rewritten-' || reason, record_json = replace(record_json, \
         '\"reason\":\"', '\"reason\":\"rewritten-') WHERE seq = 2; \
         UPDATE audit SET entry_hash = audit_entry_hash(seq, prev_hash, record_json) \
         WHERE seq = 2; \
         UPDATE audit_head SET entry_hash = (SELECT entry_hash FROM audit WHERE seq = 2) \
         WHERE id = 1",
    )
    .unwrap();
    // The append that finds it, then, at the bound of the unsigned entries, each one.
    for n in 1..=2 {
        let refused = refusal(&a);
        assert!(
            matches!(refused, AuditError::SignerLatched { seq: 2 }),
            "{refused:?}"
        );
        a.add_key_history(&tenant, &[row(n, 1)]).unwrap();
        assert_eq!(a.key_history(&tenant).unwrap().len() as u64, n);
    }

    let schema = Schema::new(config);
    let (switch, key) = switched_issuer();
    let b = signed(&schema, &key, 4);
    switch.set_down(true);
    let refused = refusal(&b);
    assert!(matches!(refused, AuditError::Signer(_)), "{refused:?}");
    b.add_key_history(&tenant, &[row(1, 1)]).unwrap();
    assert_eq!(b.key_history(&tenant).unwrap().len(), 1);
}

/// The migration on a schema of the version before that holds rows: one new table, empty, and
/// no other table rewritten; a build of the version before does not run on it.
#[test]
fn the_migration_adds_the_history_and_rewrites_no_table() {
    let Some(base) = base("the_migration_adds_the_history_and_rewrites_no_table") else {
        return;
    };
    let schema = Schema::new(base.clone());
    let mut config = base.clone();
    config.schema = crate::fresh("pghistory");
    let before = KEY_HISTORY_SCHEMA - 1;
    let at = PostgresLeaseStore::migrate_to_for_tests(&config, before).unwrap();
    assert_eq!(at.version, before);
    let s = &config.schema;
    let admin = &schema.admin;
    admin
        .execute_batch(&format!(
            "INSERT INTO {s}.leases (id, expires_at) VALUES ('l', '2030-01-01T00:00:00Z')"
        ))
        .unwrap();
    let text = |q: &str| admin.with_raw_tx(|tx| tx.value_text(q)).unwrap();
    // Each table with the name of its file, which a rewrite changes.
    let files = || {
        text(&format!(
            "SELECT string_agg(c.relname || '=' || pg_relation_filenode(c.oid), ' ' \
             ORDER BY c.relname) FROM pg_class c WHERE c.relkind = 'r' \
             AND c.relnamespace = '{s}'::regnamespace AND c.relname <> 'key_history'"
        ))
    };
    let old_files = files();
    let done = PostgresLeaseStore::migrate_to_for_tests(&config, KEY_HISTORY_SCHEMA).unwrap();
    assert_eq!(done.version, KEY_HISTORY_SCHEMA);
    assert_eq!(files(), old_files);
    assert_eq!(
        text(&format!(
            "SELECT (SELECT count(*) FROM {s}.key_history) || ' ' || \
             (SELECT count(*) FROM {s}.leases)"
        )),
        "0 1"
    );
    assert_eq!(
        text(&format!(
            "SELECT compatible_from::text FROM {s}.schema_migrations \
             WHERE version = {KEY_HISTORY_SCHEMA}"
        )),
        KEY_HISTORY_SCHEMA.to_string(),
        "a build of the version before is refused"
    );
    let done = PostgresLeaseStore::migrate(&config).unwrap();
    assert_eq!(done.version, POSTGRES_SCHEMA_VERSION);
    let fence = attenuo_audit::postgres::lead_for_tests(&config).unwrap();
    PostgresLeaseStore::open(&config, &fence).expect("the store opens after the migration");
    crate::drop_schema(admin, &config);
}

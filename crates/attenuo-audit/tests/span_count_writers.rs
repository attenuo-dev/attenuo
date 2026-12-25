//! Every piece of SQL in the workspace's code that names `run_spans` is one this test knows,
//! so a new writer of the span index cannot forget the run's span count (`run_span_counts`,
//! `attenuo-audit/src/sqlite/span_counts.rs`). Each writer writes the count in the same
//! transaction; the tests of `tests/span_counts.rs` fail when one of the known writers stops
//! doing so.
//!
//! The sources under every `crates/*/src` are read as text and every string literal (plain,
//! raw and byte) is taken out, with comments and char literals skipped, so that a quote in a
//! comment or a `'"'` cannot hide or fake one. Test code is left out: a module file declared
//! under `#[cfg(test)]` and an inline `#[cfg(test)] mod ... { ... }`. Each literal in which
//! the word `run_spans` appears, in any case (SQL names are not case-sensitive), must contain
//! the snippet of exactly one entry of [`KNOWN`], in that file, and each entry must be found
//! exactly once. A literal that is new fails: if it writes
//! the index (`INSERT`, `DELETE`, `UPDATE`, `REPLACE`, or a table name for SQL built at run
//! time), write the count with it, add a test of that writer to `tests/span_counts.rs`, and
//! add it here as a writer; if it only reads, add it as a read.
//!
//! What it cannot see: SQL that names the table without the word `run_spans` whole in one
//! literal: a name built from pieces with `format!` or `concat!` (`concat!("run_", "spans")`),
//! read from the database (a loop over `sqlite_master`), or taken from outside the code. And
//! code outside `crates/*/src`: tests, benches, examples, the fuzz crate and scripts.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Writes `run_spans`; the code that runs it writes the count in the same transaction.
    Writer,
    /// Reads it, or defines it (schema, migration, its description).
    Other,
}

/// `(file under crates, snippet, kind, the writer or what it is)`.
const KNOWN: &[(&str, &str, Kind, &str)] = &[
    // The writers.
    (
        "attenuo-audit/src/sqlite/span_counts.rs",
        "DELETE FROM run_spans WHERE chain_id = ?1 AND seq = ?2",
        Kind::Writer,
        "add_spans (span_counts::DELETE_RESULT)",
    ),
    (
        "attenuo-audit/src/sqlite/span_counts.rs",
        "INSERT OR IGNORE INTO run_spans (chain_id, hash, seq, tenant)",
        Kind::Writer,
        "add_spans (span_counts::INSERT_SPAN)",
    ),
    (
        "attenuo-audit/src/sqlite/leases.rs",
        "DELETE FROM run_spans WHERE tenant = ?2 AND chain_id IN (",
        Kind::Writer,
        "revoke_subtree",
    ),
    (
        "attenuo-audit/src/sqlite/leases.rs",
        "run_spans",
        Kind::Writer,
        "the registry prune's delete (a table name in its list)",
    ),
    (
        "attenuo-audit/src/sqlite/restored.rs",
        "DELETE FROM run_spans",
        Kind::Writer,
        "end_restored_access (every run's; it deletes every count too)",
    ),
    // Reads.
    (
        "attenuo-audit/src/sqlite/span_counts.rs",
        "SELECT EXISTS (SELECT 1 FROM run_spans WHERE chain_id = ?1 AND tenant = ?2)",
        Kind::Other,
        "span_counts::HAS_ROWS",
    ),
    (
        "attenuo-audit/src/sqlite/span_counts.rs",
        "SELECT COUNT(*) FROM run_spans WHERE chain_id = ?1",
        Kind::Other,
        "span_counts::RECOUNT",
    ),
    (
        "attenuo-audit/src/sqlite/span_counts.rs",
        "SELECT seq, COUNT(*) FROM run_spans WHERE chain_id = ?1 AND tenant = ?2",
        Kind::Other,
        "span_counts::OLDEST_RESULTS",
    ),
    (
        "attenuo-audit/src/sqlite/span_counts.rs",
        "SELECT tenant, chain_id, COUNT(*) AS counted, 0 AS recorded, 0 AS bad FROM run_spans",
        Kind::Other,
        "span_counts::MISMATCHES",
    ),
    (
        "attenuo-audit/src/sqlite/leases.rs",
        "SELECT seq FROM run_spans WHERE chain_id = ?1 AND hash = ?2",
        Kind::Other,
        "find_spans",
    ),
    // The schema.
    (
        "attenuo-audit/src/sqlite/schema.rs",
        "CREATE TABLE IF NOT EXISTS run_spans (",
        Kind::Other,
        "LEASE_SCHEMA",
    ),
    (
        "attenuo-audit/src/sqlite/migrations.rs",
        "run_spans",
        Kind::Other,
        "migration 11's tenant column (a table name in TENANT_TABLES)",
    ),
    (
        "attenuo-audit/src/sqlite/migrations.rs",
        "CREATE INDEX run_spans_seq_idx ON run_spans(chain_id, seq, tenant)",
        Kind::Other,
        "migration 11's index, made again with the tenant",
    ),
    (
        "attenuo-audit/src/sqlite/migrations.rs",
        "CREATE INDEX run_spans_seq_idx ON run_spans(chain_id, seq); ",
        Kind::Other,
        "the tests' way back to version 10 (undo_tenant_column_sql)",
    ),
    (
        "attenuo-audit/src/sqlite/migrations.rs",
        "CREATE INDEX IF NOT EXISTS run_spans_seq_idx ON run_spans(chain_id, seq);",
        Kind::Other,
        "the tests' way back to version 10 on a partial file (undo_tenant_column)",
    ),
    (
        "attenuo-audit/src/sqlite/migrations.rs",
        "SELECT chain_id, COUNT(*) FROM run_spans GROUP BY chain_id",
        Kind::Other,
        "migration 10's table, filled from the index (SPAN_COUNT_TABLE)",
    ),
    (
        "attenuo-audit/src/sqlite/migrations.rs",
        "SELECT tenant, chain_id, COUNT(*) FROM run_spans GROUP BY tenant, chain_id",
        Kind::Other,
        "the table made again at open, as migration 11 left it (restore_span_counts)",
    ),
    (
        "attenuo-audit/src/sqlite/migrations.rs",
        "CREATE TRIGGER run_spans_no_update BEFORE UPDATE ON run_spans",
        Kind::Other,
        "migration 10's trigger (SPAN_COUNT_TRIGGER)",
    ),
    (
        "attenuo-audit/src/sqlite/migrations.rs",
        "`run_span_counts`: how many span-index rows each run holds",
        Kind::Other,
        "migration 10's description",
    ),
    // The Postgres store (the `postgres` feature).
    (
        "attenuo-audit/src/postgres/leases.rs",
        "DELETE FROM run_spans WHERE seq = ANY($2) AND chain_id = $1",
        Kind::Writer,
        "Postgres add_spans and add_message_spans: the results evicted or written again (DELETE_SEQS)",
    ),
    (
        "attenuo-audit/src/postgres/leases.rs",
        "INSERT INTO run_spans (chain_id, hash, seq, tenant)",
        Kind::Writer,
        "Postgres add_spans and add_message_spans: the new rows (INSERT_SPANS)",
    ),
    (
        "attenuo-audit/src/postgres/leases.rs",
        "DELETE FROM run_spans WHERE chain_id = ANY($1)",
        Kind::Writer,
        "Postgres revoke_subtree",
    ),
    (
        "attenuo-audit/src/postgres/leases.rs",
        "DELETE FROM run_spans WHERE chain_id = $1",
        Kind::Writer,
        "Postgres registry prune's delete",
    ),
    (
        "attenuo-audit/src/postgres/leases.rs",
        "SELECT seq, count(*) FROM run_spans WHERE chain_id = $1",
        Kind::Other,
        "Postgres add_spans: the oldest results",
    ),
    (
        "attenuo-audit/src/postgres/leases.rs",
        "SELECT count(*) FROM run_spans WHERE chain_id = $1",
        Kind::Other,
        "Postgres add_spans and add_message_spans: the recount (RECOUNT)",
    ),
    (
        "attenuo-audit/src/postgres/leases.rs",
        "SELECT seq FROM run_spans WHERE chain_id = $1 AND hash = p.h",
        Kind::Other,
        "Postgres find_spans",
    ),
    (
        "attenuo-audit/src/postgres/leases.rs",
        "count(*) AS n FROM run_spans WHERE tenant = $1",
        Kind::Other,
        "Postgres span_count_mismatches",
    ),
    (
        "attenuo-audit/src/postgres/migrations.rs",
        "CREATE TABLE run_spans (",
        Kind::Other,
        "Postgres migration 1",
    ),
    (
        "attenuo-audit/src/postgres/migrations.rs",
        "CREATE TRIGGER run_spans_no_update BEFORE UPDATE ON run_spans",
        Kind::Other,
        "Postgres migration 10's trigger",
    ),
    (
        "attenuo-audit/src/postgres/migrations.rs",
        "ALTER TABLE run_spans ADD COLUMN tenant TEXT NOT NULL DEFAULT 'default';",
        Kind::Other,
        "Postgres migration 11's tenant column, and its index made again with the tenant",
    ),
    (
        "attenuo-audit/src/postgres/migrations.rs",
        "`run_span_counts`: how many span-index rows each run holds",
        Kind::Other,
        "Postgres migration 10's description",
    ),
    (
        "attenuo-audit/src/postgres/migrations.rs",
        "GRANT SELECT, INSERT, DELETE ON run_spans TO attenuo_runtime;",
        Kind::Other,
        "the runtime role's grants on run_spans, without UPDATE (grant_runtime)",
    ),
    // `attenuo store import`: copies `run_spans` and `run_span_counts` as the SQLite file
    // holds them, in the one transaction of the copy, and checks the digest of both
    // (`tests/postgres/import.rs`).
    (
        "attenuo-audit/src/store_copy.rs",
        "run_spans",
        Kind::Writer,
        "the import's copy (a table name in its list of tables)",
    ),
    (
        "attenuo-audit/src/tenant_import/command.rs",
        "run_spans",
        Kind::Other,
        "`attenuo tenant import`'s tables a tenant's rows may be in and that it does not copy \
         (OTHER_TENANT_TABLES): read on the read-only source only, to refuse a row of another \
         tenant; the import writes no span row and no count",
    ),
    (
        "attenuo-audit/src/postgres/migrations.rs",
        "run_spans",
        Kind::Other,
        "the table of the trigger run_spans_no_update, in the list audit_ready checks",
    ),
    (
        "attenuo-audit/src/postgres/mod.rs",
        "run_spans",
        Kind::Other,
        "the tables with a tenant column (tenant_tables!), which migration 13 secures and the \
         start-up check reads",
    ),
    (
        "attenuo-audit/src/postgres/privileges.rs",
        "run_spans",
        Kind::Other,
        "the runtime role's grants on run_spans, as the start-up privilege check expects them",
    ),
    (
        "attenuo-audit/src/postgres/import.rs",
        "CASE WHEN EXISTS (SELECT 1 FROM run_spans) THEN 'run_spans' END",
        Kind::Other,
        "the import's check that the target is empty (NON_EMPTY)",
    ),
];

mod source_scan;

use source_scan::{ident_byte, lex, literals, workspace_sources};

fn mentions_table(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    let b = lower.as_bytes();
    let word = "run_spans";
    lower.match_indices(word).any(|(at, _)| {
        let before = at == 0 || !ident_byte(b[at - 1]);
        let after = b.get(at + word.len()).is_none_or(|&c| !ident_byte(c));
        before && after
    })
}

/// Every literal that names `run_spans` in the non-test code of `files`:
/// `(file, line, literal)`.
fn mentions(files: &[(String, String)]) -> Result<Vec<(String, usize, String)>, String> {
    literals(files, mentions_table)
}

/// The problems: literals no entry knows or that two entries match, and entries found other
/// than once.
fn check(found: &[(String, usize, String)], known: &[(&str, &str, Kind, &str)]) -> Vec<String> {
    let mut problems = Vec::new();
    let mut used = vec![0usize; known.len()];
    for (file, line, s) in found {
        let hits: Vec<usize> = known
            .iter()
            .enumerate()
            .filter(|(_, (f, snippet, ..))| f == file && literal_matches(s, snippet))
            .map(|(k, _)| k)
            .collect();
        match hits.as_slice() {
            [k] => used[*k] += 1,
            [] => problems.push(format!(
                "{file}:{line}: SQL that names run_spans and is not known: {s:?}. If it writes \
                 the index, write run_span_counts with it in the same transaction, test that \
                 in tests/span_counts.rs, and list it in KNOWN as a writer; if it only reads, \
                 list it as a read"
            )),
            _ => problems.push(format!(
                "{file}:{line}: more than one entry of KNOWN matches {s:?}"
            )),
        }
    }
    for (k, (file, snippet, _, what)) in known.iter().enumerate() {
        if used[k] != 1 {
            problems.push(format!(
                "{file}: the entry {what} ({snippet:?}) was found {} times, not once",
                used[k]
            ));
        }
    }
    problems
}

/// A snippet that is only the table name matches only a literal that is only the name (SQL
/// built at run time); any other snippet matches a literal that contains it.
fn literal_matches(s: &str, snippet: &str) -> bool {
    if snippet == "run_spans" {
        s == snippet
    } else {
        s.contains(snippet)
    }
}

#[test]
fn every_sql_that_names_run_spans_is_known() {
    let files = workspace_sources();
    assert!(files.len() > 100, "found only {} sources", files.len());
    for krate in [
        "attenuo-audit/src/",
        "attenuo-server/src/",
        "attenuo-cli/src/",
    ] {
        assert!(
            files.iter().any(|(name, _)| name.starts_with(krate)),
            "no source under {krate}"
        );
    }
    let found = mentions(&files).unwrap();
    let problems = check(&found, KNOWN);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    let writers = KNOWN.iter().filter(|e| e.2 == Kind::Writer).count();
    assert_eq!(
        writers, 10,
        "add_spans (two statements), revoke_subtree and the prune, on SQLite and on Postgres; \
         the end of a restored backup's access; \
         the import's copy"
    );
}

// ---------------------------------------------------------------------------------------
// Self-tests: the scan finds what it must and only that.

fn one(name: &str, text: &str) -> Vec<(String, usize, String)> {
    mentions(&[(name.to_string(), text.to_string())]).unwrap()
}

#[test]
fn literals_are_found_in_every_form_and_comments_are_not() {
    let text = r####"
// "DELETE FROM run_spans" in a line comment
/* "DELETE FROM run_spans" in a block /* nested */ comment */
/// "UPDATE run_spans" in a doc comment
const A: &str = "DELETE FROM run_spans WHERE x";
const B: &str = r#"REPLACE INTO run_spans "quoted" VALUES (1)"#;
const C: &[u8] = b"INSERT INTO run_spans VALUES (1)";
const D: &str = "a \"run_spans\" quoted inside";
const Q: char = '"';
fn f<'a>(x: &'a str) -> &'a str { x }
const E: &str = "run_span_counts is another table";
const F: &str = "UPDATE run_spans SET seq = 1";
"####;
    let found: Vec<String> = one("x.rs", text).into_iter().map(|f| f.2).collect();
    assert_eq!(
        found,
        [
            "DELETE FROM run_spans WHERE x",
            r#"REPLACE INTO run_spans "quoted" VALUES (1)"#,
            "INSERT INTO run_spans VALUES (1)",
            r#"a \"run_spans\" quoted inside"#,
            "UPDATE run_spans SET seq = 1",
        ]
    );
}

#[test]
fn test_code_is_left_out() {
    let text = r#"
const A: &str = "DELETE FROM run_spans";
#[cfg(test)]
mod tests {
    fn t() { let _ = "DELETE FROM run_spans WHERE 1"; { "nested braces" ; } }
}
const B: &str = "UPDATE run_spans SET seq = 2";
"#;
    let found: Vec<String> = one("x.rs", text).into_iter().map(|f| f.2).collect();
    assert_eq!(
        found,
        ["DELETE FROM run_spans", "UPDATE run_spans SET seq = 2"]
    );
    // A module file declared under #[cfg(test)] is left out, and only that one.
    let files = vec![
        (
            "sqlite.rs".to_string(),
            "#[cfg(test)]\nmod tests;\nmod leases;\n".to_string(),
        ),
        (
            "sqlite/tests.rs".to_string(),
            "const T: &str = \"DELETE FROM run_spans\";".to_string(),
        ),
        (
            "attenuo-audit/src/sqlite/leases.rs".to_string(),
            "const L: &str = \"DELETE FROM run_spans\";".to_string(),
        ),
    ];
    let found: Vec<String> = mentions(&files).unwrap().into_iter().map(|f| f.0).collect();
    assert_eq!(found, ["attenuo-audit/src/sqlite/leases.rs"]);
}

#[test]
fn a_new_writer_and_a_stale_entry_fail() {
    let known = &[(
        "a.rs",
        "DELETE FROM run_spans WHERE chain_id = ?1",
        Kind::Writer,
        "w",
    )];
    let ok = one(
        "a.rs",
        "const A: &str = \"DELETE FROM run_spans WHERE chain_id = ?1\";",
    );
    assert!(check(&ok, known).is_empty());
    // A second writer, in the same file or another: not known.
    let more = one(
        "a.rs",
        "const A: &str = \"DELETE FROM run_spans WHERE chain_id = ?1\";\n\
         const B: &str = \"UPDATE run_spans SET seq = 1\";",
    );
    let p = check(&more, known);
    assert_eq!(p.len(), 1, "{p:?}");
    assert!(
        p[0].contains("a.rs:2") && p[0].contains("not known"),
        "{p:?}"
    );
    let elsewhere = one(
        "b.rs",
        "const A: &str = \"DELETE FROM run_spans WHERE chain_id = ?1\";",
    );
    assert_eq!(
        check(&elsewhere, known).len(),
        2,
        "unknown there, and the entry unused"
    );
    // The known one removed: the entry is stale.
    let p = check(&[], known);
    assert!(p[0].contains("found 0 times"), "{p:?}");
    // A bare table name matches only itself.
    assert!(literal_matches("run_spans", "run_spans"));
    assert!(!literal_matches("DELETE FROM run_spans", "run_spans"));
}

#[test]
fn the_name_is_found_in_any_case() {
    let text = r#"
const A: &str = "DELETE FROM RUN_SPANS WHERE 1";
const B: &str = "delete from Run_Spans";
const C: &str = "INSERT INTO \"run_SPANS\" VALUES (1)";
const D: &str = "RUN_SPAN_COUNTS and RUN_SPANS_NO_UPDATE are other names";
"#;
    let found: Vec<String> = one("x.rs", text).into_iter().map(|f| f.2).collect();
    assert_eq!(
        found,
        [
            "DELETE FROM RUN_SPANS WHERE 1",
            "delete from Run_Spans",
            r#"INSERT INTO \"run_SPANS\" VALUES (1)"#,
        ]
    );
    // A known writer written in upper case is not the known one.
    let known = &[(
        "a.rs",
        "DELETE FROM run_spans WHERE chain_id = ?1",
        Kind::Writer,
        "w",
    )];
    let upper = one(
        "a.rs",
        "const A: &str = \"DELETE FROM RUN_SPANS WHERE chain_id = ?1\";",
    );
    let p = check(&upper, known);
    assert!(p.iter().any(|p| p.contains("not known")), "{p:?}");
}

#[test]
fn a_writer_in_another_crate_fails() {
    // Paths as the workspace scan names them: under `crates/`.
    let files = vec![
        (
            "attenuo-audit/src/sqlite/leases.rs".to_string(),
            "const L: &str = \"DELETE FROM run_spans WHERE chain_id = ?1\";".to_string(),
        ),
        (
            "attenuo-server/src/routes/admin.rs".to_string(),
            "fn f(c: &Connection) { c.execute(\"DELETE FROM run_spans\", []); }".to_string(),
        ),
    ];
    let found = mentions(&files).unwrap();
    let known = &[(
        "attenuo-audit/src/sqlite/leases.rs",
        "DELETE FROM run_spans WHERE chain_id = ?1",
        Kind::Writer,
        "w",
    )];
    let p = check(&found, known);
    assert_eq!(p.len(), 1, "{p:?}");
    assert!(
        p[0].starts_with("attenuo-server/src/routes/admin.rs:1") && p[0].contains("not known"),
        "{p:?}"
    );
    // The real scan reads other crates: a file of attenuo-server is in it.
    assert!(workspace_sources()
        .iter()
        .any(|(name, _)| name == "attenuo-server/src/routes/admin.rs"));
}

#[test]
fn an_unterminated_literal_is_an_error() {
    assert!(lex("const A: &str = \"DELETE FROM run_spans").is_err());
    assert!(lex("/* never closed").is_err());
    assert!(lex("const A: &str = r#\"open").is_err());
}

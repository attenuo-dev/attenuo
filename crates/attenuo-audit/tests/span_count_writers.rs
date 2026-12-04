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

use std::path::{Path, PathBuf};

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
        "INSERT OR IGNORE INTO run_spans (chain_id, hash, seq)",
        Kind::Writer,
        "add_spans (span_counts::INSERT_SPAN)",
    ),
    (
        "attenuo-audit/src/sqlite/leases.rs",
        "DELETE FROM run_spans WHERE chain_id IN (",
        Kind::Writer,
        "revoke_subtree",
    ),
    (
        "attenuo-audit/src/sqlite/leases.rs",
        "run_spans",
        Kind::Writer,
        "the registry prune's delete (a table name in its list)",
    ),
    // Reads.
    (
        "attenuo-audit/src/sqlite/span_counts.rs",
        "SELECT EXISTS (SELECT 1 FROM run_spans WHERE chain_id = ?1)",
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
        "SELECT seq, COUNT(*) FROM run_spans WHERE chain_id = ?1 GROUP BY seq ORDER BY seq",
        Kind::Other,
        "span_counts::OLDEST_RESULTS",
    ),
    (
        "attenuo-audit/src/sqlite/span_counts.rs",
        "SELECT chain_id, COUNT(*) AS counted, 0 AS recorded, 0 AS bad FROM run_spans",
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
        "CREATE TABLE run_span_counts (",
        Kind::Other,
        "migration 10's table, filled from the index (SPAN_COUNT_TABLE)",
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
        "Postgres add_spans: the evicted results and the result written again",
    ),
    (
        "attenuo-audit/src/postgres/leases.rs",
        "INSERT INTO run_spans (chain_id, hash, seq)",
        Kind::Writer,
        "Postgres add_spans: the new rows",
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
        "Postgres add_spans: the recount",
    ),
    (
        "attenuo-audit/src/postgres/leases.rs",
        "SELECT seq FROM run_spans WHERE chain_id = $1 AND hash = p.h",
        Kind::Other,
        "Postgres find_spans",
    ),
    (
        "attenuo-audit/src/postgres/leases.rs",
        "(SELECT chain_id, count(*) AS n FROM run_spans GROUP BY chain_id)",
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
        "attenuo-audit/src/postgres/import.rs",
        "run_spans",
        Kind::Writer,
        "the import's copy (a table name in its list of tables)",
    ),
    (
        "attenuo-audit/src/postgres/migrations.rs",
        "run_spans",
        Kind::Other,
        "the table of the trigger run_spans_no_update, in the list audit_ready checks",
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

// ---------------------------------------------------------------------------------------
// The lexer.

fn ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
}

fn utf8_len(b: u8) -> usize {
    match b {
        0xF0..=0xFF => 4,
        0xE0..=0xEF => 3,
        0xC0..=0xDF => 2,
        _ => 1,
    }
}

/// What a source is made of: its string literals (start offset, contents as written), and
/// the text with every comment, string and char literal blanked (same offsets), for finding
/// `#[cfg(test)]` modules.
struct Lexed {
    strings: Vec<(usize, String)>,
    code: Vec<u8>,
}

fn lex(text: &str) -> Result<Lexed, String> {
    let b = text.as_bytes();
    let mut code = b.to_vec();
    let mut strings = Vec::new();
    let blank = |code: &mut Vec<u8>, from: usize, to: usize| {
        for c in &mut code[from..to] {
            if *c != b'\n' {
                *c = b' ';
            }
        }
    };
    let line = |at: usize| text[..at].matches('\n').count() + 1;
    let mut i = 0;
    while i < b.len() {
        let prev_ident = i > 0 && ident_byte(b[i - 1]);
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => {
                let end = text[i..].find('\n').map_or(b.len(), |n| i + n);
                blank(&mut code, i, end);
                i = end;
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let (start, mut depth) = (i, 0usize);
                loop {
                    if i + 1 >= b.len() {
                        return Err(format!("comment from line {} never ends", line(start)));
                    }
                    if b[i] == b'/' && b[i + 1] == b'*' {
                        depth += 1;
                        i += 2;
                    } else if b[i] == b'*' && b[i + 1] == b'/' {
                        depth -= 1;
                        i += 2;
                        if depth == 0 {
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
                blank(&mut code, start, i);
            }
            // Raw strings: r"..", r#".."#, br#".."#.
            b'r' | b'b' if !prev_ident && raw_start(b, i).is_some() => {
                let (open, hashes) = raw_start(b, i).unwrap_or_default();
                let close = format!("\"{}", "#".repeat(hashes));
                let body = open + 1;
                let end = text[body..]
                    .find(&close)
                    .map(|n| body + n)
                    .ok_or_else(|| format!("raw string from line {} never ends", line(i)))?;
                strings.push((i, text[body..end].to_string()));
                blank(&mut code, i, end + close.len());
                i = end + close.len();
            }
            b'"' => {
                let start = i;
                i += 1;
                loop {
                    match b.get(i) {
                        None => return Err(format!("string from line {} never ends", line(start))),
                        Some(b'\\') => i += 2,
                        Some(b'"') => break,
                        Some(&c) => i += utf8_len(c),
                    }
                }
                strings.push((start, text[start + 1..i].to_string()));
                i += 1;
                blank(&mut code, start, i);
            }
            b'\'' => {
                // A char literal ('x', '\n', '\u{..}', '"'), or a lifetime or label.
                let start = i;
                if b.get(i + 1) == Some(&b'\\') {
                    let end = text[i + 2..]
                        .find('\'')
                        .map(|n| i + 2 + n)
                        .ok_or_else(|| format!("char from line {} never ends", line(start)))?;
                    i = end + 1;
                    blank(&mut code, start, i);
                } else if let Some(&c) = b.get(i + 1) {
                    let after = i + 1 + utf8_len(c);
                    if b.get(after) == Some(&b'\'') {
                        i = after + 1;
                        blank(&mut code, start, i);
                    } else {
                        i += 1;
                    }
                } else {
                    i += 1;
                }
            }
            c => i += utf8_len(c),
        }
    }
    Ok(Lexed { strings, code })
}

/// At `i`, the start of a raw string: the offset of its opening quote and its `#` count.
fn raw_start(b: &[u8], i: usize) -> Option<(usize, usize)> {
    let mut j = i;
    if b[j] == b'b' {
        j += 1;
    }
    if b.get(j) != Some(&b'r') {
        return None;
    }
    j += 1;
    let mut hashes = 0;
    while b.get(j) == Some(&b'#') {
        hashes += 1;
        j += 1;
    }
    (b.get(j) == Some(&b'"')).then_some((j, hashes))
}

/// The byte ranges of `#[cfg(test)]` inline modules in the blanked code, and the names of the
/// module files declared under `#[cfg(test)]` (`mod tests;`).
fn test_code(code: &[u8]) -> (Vec<(usize, usize)>, Vec<String>) {
    let text = String::from_utf8_lossy(code);
    let mut ranges = Vec::new();
    let mut files = Vec::new();
    let mut from = 0;
    while let Some(n) = text[from..].find("#[cfg(test)]") {
        let at = from + n;
        let rest = text[at + "#[cfg(test)]".len()..].trim_start();
        from = at + 1;
        let Some(after_mod) = rest
            .strip_prefix("pub(crate) mod ")
            .or_else(|| rest.strip_prefix("mod "))
        else {
            continue;
        };
        let name: String = after_mod
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        let tail = after_mod[name.len()..].trim_start();
        if tail.starts_with(';') {
            files.push(name);
            continue;
        }
        if !tail.starts_with('{') {
            continue;
        }
        let open = text.len() - tail.len();
        let mut depth = 0usize;
        let mut end = text.len();
        for (k, c) in text[open..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = open + k + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        ranges.push((at, end));
    }
    (ranges, files)
}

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
    let mut test_files: Vec<String> = Vec::new();
    let mut lexed = Vec::new();
    for (name, text) in files {
        let l = lex(text).map_err(|e| format!("{name}: {e}"))?;
        let (_, declared) = test_code(&l.code);
        let dir = Path::new(name)
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default();
        // `mod x;` in `a.rs` is `a/x.rs`; in `a/mod.rs` or `lib.rs` it is next to it.
        let stem = Path::new(name)
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned());
        for d in declared {
            let base = match stem.as_deref() {
                Some("lib" | "mod" | "main") | None => dir.clone(),
                Some(s) => dir.join(s),
            };
            test_files.push(base.join(format!("{d}.rs")).to_string_lossy().into_owned());
            test_files.push(base.join(&d).join("mod.rs").to_string_lossy().into_owned());
        }
        lexed.push((name.clone(), text.clone(), l));
    }
    let mut out = Vec::new();
    for (name, text, l) in lexed {
        if test_files.contains(&name) {
            continue;
        }
        let (ranges, _) = test_code(&l.code);
        for (at, s) in l.strings {
            if ranges.iter().any(|&(a, e)| at >= a && at < e) || !mentions_table(&s) {
                continue;
            }
            out.push((name.clone(), text[..at].matches('\n').count() + 1, s));
        }
    }
    Ok(out)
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

fn sources(dir: &Path, root: &Path, out: &mut Vec<(String, String)>) {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            sources(&p, root, out);
        } else if p.extension().is_some_and(|e| e == "rs") {
            let name = p
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            out.push((name, std::fs::read_to_string(&p).unwrap()));
        }
    }
}

/// Every `crates/*/src` of the workspace, as `(path under crates, text)`.
fn workspace_sources() -> Vec<(String, String)> {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the crate sits in crates/")
        .to_path_buf();
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(&crates)
        .unwrap()
        .map(|e| e.unwrap().path().join("src"))
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    let mut files = Vec::new();
    for dir in dirs {
        sources(&dir, &crates, &mut files);
    }
    files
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
        writers, 9,
        "add_spans (two statements), revoke_subtree and the prune, on SQLite and on Postgres; \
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

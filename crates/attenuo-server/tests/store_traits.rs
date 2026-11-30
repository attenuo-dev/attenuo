//! The server reaches its stores only through the store traits (`attenuo_audit::AuditStore`
//! and `attenuo_audit::ServerStore`), so that a second backend can be added behind them. The
//! two SQLite types, `SqliteAudit` and `SqliteLeaseStore`, may be named in `src/state.rs`,
//! which opens the stores, and in unit tests; any other file of `src` that names one fails.
//!
//! The sources are read as text, as `reference_http_api.rs` reads the routes: a file named
//! `tests.rs` or `*_tests.rs` is a test module, and a `#[cfg(test)] mod <name> { ... }` block
//! is cut out of the file before it is searched.

use std::path::{Path, PathBuf};

/// The concrete SQLite store types.
const TYPES: &[&str] = &["SqliteAudit", "SqliteLeaseStore"];

/// The one file of `src` that may name them.
const ALLOWED: &str = "state.rs";

/// Every `.rs` file under `dir`, recursively, without its unit test modules.
fn sources(dir: &Path) -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|e| e == "rs") {
                let name = p.file_name().unwrap().to_string_lossy();
                if name == "tests.rs" || name.ends_with("_tests.rs") {
                    continue;
                }
                let text = std::fs::read_to_string(&p).unwrap();
                let kept = without_test_modules(&text);
                assert!(
                    !kept.contains("#[test]") && !kept.contains("#[tokio::test"),
                    "{}: a unit test is left after removing the test modules",
                    p.display()
                );
                out.push((p, kept));
            }
        }
    }
    out.sort();
    out
}

/// `text` without its `#[cfg(test)] mod <name> { ... }` modules.
fn without_test_modules(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find("#[cfg(test)]\nmod ") {
        out.push_str(&rest[..at]);
        let module = &rest[at..];
        let open = module.find('{').unwrap_or(module.len());
        if let Some(semi) = module[..open].find(';') {
            // `mod name;`: a file of its own, which `sources` leaves out by its name.
            let name = module["#[cfg(test)]\nmod ".len()..semi].trim();
            assert!(
                name == "tests" || name.ends_with("_tests"),
                "the test module `{name}` is a file whose name this test does not skip"
            );
            rest = &module[semi + 1..];
            continue;
        }
        // Match braces, skipping string literals and the char literals `'{'` and `'}'`.
        let bytes = module.as_bytes();
        let (mut depth, mut i, mut in_str) = (0usize, open, false);
        while i < bytes.len() {
            match bytes[i] {
                b'\\' if in_str => i += 1,
                b'"' => in_str = !in_str,
                b'\'' if !in_str && bytes.get(i + 2) == Some(&b'\'') => i += 2,
                b'{' if !in_str => depth += 1,
                b'}' if !in_str => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        rest = &module[(i + 1).min(module.len())..];
    }
    out.push_str(rest);
    out
}

/// Whether `text` names `ty` as a whole word.
fn names(text: &str, ty: &str) -> bool {
    text.match_indices(ty).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + ty.len()..].chars().next();
        let word = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
        !word(before) && !word(after)
    })
}

#[test]
fn the_sqlite_store_types_are_named_only_where_the_stores_are_opened() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let files = sources(&src);
    assert!(
        files.len() > 50,
        "found only {} files under src",
        files.len()
    );
    let mut found = Vec::new();
    for (path, text) in &files {
        let rel = path.strip_prefix(&src).unwrap();
        if rel == Path::new(ALLOWED) {
            continue;
        }
        for ty in TYPES {
            if names(text, ty) {
                found.push(format!("{}: {ty}", rel.display()));
            }
        }
    }
    assert!(
        found.is_empty(),
        "these files name a SQLite store type; use the store traits instead:\n{}",
        found.join("\n")
    );
    // The check is not empty: the file that opens the stores names both.
    let state = &files
        .iter()
        .find(|(p, _)| p.strip_prefix(&src).unwrap() == Path::new(ALLOWED))
        .expect("src/state.rs")
        .1;
    for ty in TYPES {
        assert!(names(state, ty), "src/{ALLOWED} no longer names {ty}");
    }
}

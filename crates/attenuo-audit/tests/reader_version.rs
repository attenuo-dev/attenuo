//! The record format this build reads stays 1 until tenancy can be turned on: the members of
//! record format 2 (`tenancy` and `access`) exist and are refused by every store's gate, and
//! no shipped code reads them as allowed. These tests fail when a change raises the shipped
//! reader version, or names the test-only reader of format 2 or the platform tenant outside
//! the places that define them.
//!
//! The scan reads every `crates/*/src` of the workspace without its test code (see
//! `tests/source_scan/mod.rs`): an identifier counts only in code, not in a comment or a
//! string.

mod source_scan;

use std::path::Path;

use source_scan::{ident_byte, lex, test_code, workspace_sources};

/// Every place `ident` is named as a whole identifier in the non-test code of the workspace:
/// `(file under crates, line)`.
fn named_in_code(ident: &str) -> Vec<(String, usize)> {
    let files = workspace_sources();
    let mut test_files: Vec<String> = Vec::new();
    let mut lexed = Vec::new();
    for (name, text) in &files {
        let l = lex(text).unwrap_or_else(|e| panic!("{name}: {e}"));
        let (_, declared) = test_code(&l.code);
        let dir = Path::new(name)
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default();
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
        lexed.push((name.clone(), l));
    }
    let mut out = Vec::new();
    for (name, l) in lexed {
        if test_files.contains(&name) {
            continue;
        }
        let (ranges, _) = test_code(&l.code);
        let code = &l.code;
        let needle = ident.as_bytes();
        let mut from = 0;
        while let Some(n) = code[from..].windows(needle.len()).position(|w| w == needle) {
            let at = from + n;
            from = at + 1;
            let before = at.checked_sub(1).map(|i| code[i]);
            let after = code.get(at + needle.len()).copied();
            if before.is_some_and(ident_byte) || after.is_some_and(ident_byte) {
                continue;
            }
            if ranges.iter().any(|&(a, e)| at >= a && at < e) {
                continue;
            }
            let line = code[..at].iter().filter(|&&b| b == b'\n').count() + 1;
            out.push((name.clone(), line));
        }
    }
    out
}

/// The shipped reader version is 1, on every store, until the configuration that turns
/// tenancy on is accepted.
#[test]
fn the_shipped_reader_version_is_one_until_the_config_is_accepted() {
    assert_eq!(attenuo_audit::READER_VERSION, 1);
    assert_eq!(
        attenuo_audit::READER_VERSION,
        attenuo_core::RECORD_FORMAT_FIRST
    );
    #[cfg(feature = "postgres")]
    assert_eq!(
        attenuo_audit::postgres::READER_VERSION,
        attenuo_audit::READER_VERSION
    );
    // The reader of format 2 is for tests only: defined in `log.rs`, exported from `lib.rs`
    // (both under the `testing` feature), and named by no other shipped code.
    let mut found: Vec<String> = named_in_code("TENANCY_READER_VERSION")
        .into_iter()
        .map(|(f, _)| f)
        .collect();
    found.dedup();
    assert_eq!(
        found,
        ["attenuo-audit/src/lib.rs", "attenuo-audit/src/log.rs"],
        "TENANCY_READER_VERSION is named in shipped code"
    );
}

/// The platform tenant is made only by its constructor in `tenant.rs`: no shipped code
/// outside it names it yet (the platform chain comes with turning tenancy on).
#[test]
fn the_platform_tenant_is_named_only_where_it_is_defined() {
    let found: Vec<(String, usize)> = named_in_code("platform")
        .into_iter()
        .filter(|(f, _)| f != "attenuo-core/src/tenant.rs")
        .collect();
    // `platform` is also an ordinary word in code (a field, a variant): only a call of the
    // constructor counts, so read each hit's line.
    let files = workspace_sources();
    let calls: Vec<String> = found
        .into_iter()
        .filter_map(|(f, line)| {
            let text = &files.iter().find(|(n, _)| *n == f)?.1;
            let l = text.lines().nth(line - 1)?;
            (l.contains("::platform()") || l.contains(".is_platform()"))
                .then(|| format!("{f}:{line}: {}", l.trim()))
        })
        .collect();
    assert!(calls.is_empty(), "{calls:#?}");
}
